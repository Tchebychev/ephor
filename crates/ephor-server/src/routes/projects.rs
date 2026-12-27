//! `Project` CRUD, default `TrackedBranch`, Security Gate override, and direct project membership routes.

use std::collections::{BTreeMap, HashMap, HashSet};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgPool, Postgres, QueryBuilder, Transaction};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::db::{self, Organization};
use crate::error::{ApiError, ApiErrorBody, ApiResult};
use crate::git_refs::GitRefKind;
use crate::integrations::github::client::{split_repo_full_name, GitHubApiClient};
use crate::integrations::public_scm::PublicScmProvider;
use crate::integrations::RemoteGitReference;
use crate::middleware::SessionUser;
use crate::rbac::{
    effective_org_role, require_org_role, require_project_role, QualityGateSeverity, RbacRole,
};
use crate::routes::organizations::UpsertMemberRoleRequest;
use crate::state::AppState;

/// Persistent `TrackedBranch` entity associated with a `Project`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, sqlx::FromRow, ToSchema)]
pub struct TrackedBranch {
    /// Unique tracked branch identifier.
    pub id: Uuid,
    /// Owning project identifier.
    pub project_id: Uuid,
    /// Git branch name (e.g. `main`).
    pub name: String,
    /// Whether this branch is the project's default `TrackedBranch`.
    pub is_default: bool,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

/// Last successful non-PR scan for a branch or tag available in a project's inventory.
#[derive(Debug, Serialize, ToSchema)]
pub struct ScannedGitReference {
    /// Full reference (`refs/heads/...` or `refs/tags/...`).
    pub git_ref: String,
    /// The short reference name.
    pub name: String,
    /// Branch or tag.
    pub kind: GitRefKind,
    /// Most recent successfully processed scan's commit SHA.
    pub last_commit_sha: String,
    /// Completion time, or creation time for legacy scans without a completion timestamp.
    pub last_scanned_at: DateTime<Utc>,
}

/// A page of scanned Git references.
#[derive(Debug, Serialize, ToSchema)]
pub struct ScannedGitReferencesPage {
    /// Scanned branches and tags in default-selection order.
    pub items: Vec<ScannedGitReference>,
    /// Number of scanned references across all pages.
    pub total: i64,
    /// Applied page size.
    pub limit: i64,
    /// Applied page offset.
    pub offset: i64,
    /// Canonical default reference regardless of page; absent on a project without scans.
    pub default_ref: Option<String>,
}

/// Current server-scan state for a remote Git reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GitReferenceScanStatus {
    /// No successful server scan exists and no scan is queued or running.
    Never,
    /// A server scan is waiting for a scanner worker.
    Queued,
    /// A server scan is currently being processed.
    Running,
    /// At least one successful server scan exists.
    Scanned,
}

/// Remote Git reference combined with branch activity and server-scan metadata.
#[derive(Debug, Serialize, ToSchema)]
pub struct GitReferenceInventoryItem {
    /// Full reference (`refs/heads/...` or `refs/tags/...`).
    pub git_ref: String,
    /// Short branch or tag name.
    pub name: String,
    /// Branch or tag.
    pub kind: GitRefKind,
    /// Commit timestamp at the head of a branch; `null` for tags.
    pub last_activity_at: Option<DateTime<Utc>>,
    /// Completion timestamp of the most recent successful server scan.
    pub last_scanned_at: Option<DateTime<Utc>>,
    /// Current server-scan state.
    pub scan_status: GitReferenceScanStatus,
}

/// Remote references available from the project's linked SCM provider.
#[derive(Debug, Serialize, ToSchema)]
pub struct GitReferenceInventoryResponse {
    /// All accessible branches and tags, ordered with the default branch first.
    pub items: Vec<GitReferenceInventoryItem>,
    /// Number of accessible references.
    pub total: i64,
    /// Canonical default branch reference, when configured.
    pub default_ref: Option<String>,
}

/// Pagination for a project's scanned branches and tags.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct GitReferencesQuery {
    /// Page size (`1..=200`, default `50`).
    pub limit: Option<i64>,
    /// Page offset (`>= 0`).
    pub offset: Option<i64>,
}

#[derive(Deserialize)]
struct ScannedGitReferenceRow {
    name: String,
    ref_kind: GitRefKind,
    last_commit_sha: String,
    last_scanned_at: DateTime<Utc>,
}

#[derive(Debug, sqlx::FromRow)]
struct SuccessfulReferenceScanRow {
    name: String,
    ref_kind: GitRefKind,
    last_scanned_at: DateTime<Utc>,
}

fn append_successful_scanned_references_cte(query: &mut QueryBuilder<Postgres>, project_id: Uuid) {
    query.push(
        "WITH scanned AS (
             SELECT tb.name, tb.ref_kind, tb.is_default,
                    sr.commit_sha AS last_commit_sha,
                    COALESCE(sr.completed_at, sr.created_at) AS last_scanned_at
             FROM tracked_branches tb
             JOIN LATERAL (
                 SELECT sr.commit_sha, sr.created_at, sr.completed_at
                 FROM scan_runs sr
                 WHERE sr.project_id = ",
    );
    query.push_bind(project_id);
    query.push(
        " AND sr.tracked_branch_id = tb.id
                   AND sr.pr_number IS NULL AND sr.status = 'completed'
                   AND sr.outcomes_json @> '[{\"status\":{\"state\":\"succeeded\"}}]'::jsonb
                 ORDER BY sr.created_at DESC, sr.id DESC
                 LIMIT 1
             ) sr ON TRUE
             WHERE tb.project_id = ",
    );
    query.push_bind(project_id);
    query.push(")");
}

fn merge_reference_inventory(
    remote_references: Vec<RemoteGitReference>,
    default_ref: Option<&str>,
    last_scans: &HashMap<String, DateTime<Utc>>,
    active_jobs: &HashMap<String, GitReferenceScanStatus>,
) -> Vec<GitReferenceInventoryItem> {
    let mut items: Vec<_> = remote_references
        .into_iter()
        .map(|reference| {
            let git_ref = reference.kind.qualify(&reference.name);
            let last_scanned_at = last_scans.get(&git_ref).copied();
            let scan_status = active_jobs.get(&git_ref).copied().unwrap_or_else(|| {
                if last_scanned_at.is_some() {
                    GitReferenceScanStatus::Scanned
                } else {
                    GitReferenceScanStatus::Never
                }
            });

            GitReferenceInventoryItem {
                git_ref,
                name: reference.name,
                kind: reference.kind,
                last_activity_at: reference.last_activity_at,
                last_scanned_at,
                scan_status,
            }
        })
        .collect();

    items.sort_by(|left, right| {
        let left_is_default = default_ref == Some(left.git_ref.as_str());
        let right_is_default = default_ref == Some(right.git_ref.as_str());
        right_is_default
            .cmp(&left_is_default)
            .then_with(|| right.last_activity_at.cmp(&left.last_activity_at))
            .then_with(|| right.last_scanned_at.cmp(&left.last_scanned_at))
            .then_with(|| left.kind.as_str().cmp(right.kind.as_str()))
            .then_with(|| left.name.cmp(&right.name))
    });

    items
}

async fn load_successful_reference_scans(
    pool: &PgPool,
    project_id: Uuid,
) -> ApiResult<Vec<SuccessfulReferenceScanRow>> {
    let mut query = QueryBuilder::<Postgres>::new("");
    append_successful_scanned_references_cte(&mut query, project_id);
    query.push(" SELECT name, ref_kind, last_scanned_at FROM scanned");
    Ok(query.build_query_as().fetch_all(pool).await?)
}

/// Raw database row for `projects`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ProjectRow {
    /// Unique project identifier.
    pub id: Uuid,
    /// Owning organization identifier.
    pub organization_id: Uuid,
    /// URL-safe project slug unique within the organization.
    pub slug: String,
    /// Human-readable project name.
    pub name: String,
    /// Optional relative subpath for monorepo projects.
    pub subpath: Option<String>,
    /// Default Git branch name.
    pub default_branch: String,
    /// Legacy project scalar threshold override retained for API compatibility.
    pub quality_gate_min_severity: Option<String>,
    /// Optional project-specific Security Gate override.
    pub security_gate_id: Option<Uuid>,
    /// Optional SCM provider binding.
    pub scm_provider: Option<String>,
    /// Optional immutable external SCM repository ID.
    pub scm_external_repo_id: Option<String>,
    /// Optional SCM full repo name (`owner/repo`).
    pub scm_repo_full_name: Option<String>,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

/// API representation of a `Project` with its `TrackedBranch`es and effective Security Gate threshold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ProjectResponse {
    /// Unique project identifier.
    pub id: Uuid,
    /// Owning organization identifier.
    pub organization_id: Uuid,
    /// Project slug unique within `(organization_id, slug)`.
    pub slug: String,
    /// Human-readable display name.
    pub name: String,
    /// Optional relative subpath for monorepos.
    pub subpath: Option<String>,
    /// Default tracked Git branch name.
    pub default_branch: String,
    /// Legacy project scalar threshold override retained for API compatibility.
    pub quality_gate_min_severity: Option<String>,
    /// Legacy scalar threshold projection; use `effective_security_gate_name` for the active policy.
    pub effective_quality_gate_min_severity: String,
    /// Optional project-specific Security Gate override.
    pub security_gate_id: Option<Uuid>,
    /// Effective Security Gate ID, or `null` for a legacy scalar threshold override.
    pub effective_security_gate_id: Option<Uuid>,
    /// Effective Security Gate name, including the organization's default when inherited.
    pub effective_security_gate_name: String,
    /// Optional bound SCM provider (`github` / `gitlab`).
    pub scm_provider: Option<String>,
    /// Optional immutable external SCM repository identifier.
    pub scm_external_repo_id: Option<String>,
    /// Optional SCM repository full name.
    pub scm_repo_full_name: Option<String>,
    /// `true` when this Project uses an anonymous public GitHub.com or GitLab.com link.
    pub is_public_scm: bool,
    /// Configured `TrackedBranch` entries for this project.
    pub tracked_branches: Vec<TrackedBranch>,
    /// Organization-defined key/value tags assigned to this project.
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
    /// Exact count of active (`open`, untriaged, non-suppressed) tracked-branch alerts on this project.
    #[serde(default)]
    pub open_alerts_count: i64,
    /// Exact count of active `critical` tracked-branch alerts on this project.
    #[serde(default)]
    pub critical_alerts_count: i64,
    /// `true` when this project is linked to a GitLab or GitHub integration with `server_scan_enabled = true`.
    #[serde(default)]
    pub server_scan_eligible: bool,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, sqlx::FromRow)]
struct RemoteReferenceInventoryCacheRow {
    items_json: serde_json::Value,
    cache_status: String,
    expires_at: DateTime<Utc>,
    stale_until: DateTime<Utc>,
}

/// Request payload for `POST /api/v1/organizations/{org}/projects`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateProjectRequest {
    /// URL-safe project slug unique within the organization.
    pub slug: String,
    /// Human-readable project name.
    pub name: String,
    /// Optional relative monorepo subpath (e.g. `"services/billing"`).
    #[serde(default)]
    pub subpath: Option<String>,
    /// Optional default branch name (defaults to `"main"`).
    #[serde(default)]
    pub default_branch: Option<String>,
    /// Legacy scalar override, restricted to organization Admins; prefer `security_gate_id`.
    #[serde(default)]
    pub quality_gate_min_severity: Option<QualityGateSeverity>,
    /// Optional Admin-only Security Gate override (inherits the organization default when omitted).
    #[serde(default)]
    pub security_gate_id: Option<Uuid>,
    /// Optional project tags, with keys and values chosen by the caller.
    #[serde(default)]
    pub tags: Option<BTreeMap<String, String>>,
}

/// Request payload for `PATCH /api/v1/organizations/{org}/projects/{project}`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpdateProjectRequest {
    /// Updated display name.
    #[serde(default)]
    pub name: Option<String>,
    /// Updated relative monorepo subpath (`Some(Some("..."))` sets, `Some(None)` clears).
    #[serde(default, deserialize_with = "deserialize_double_option")]
    #[schema(value_type = Option<String>)]
    pub subpath: Option<Option<String>>,
    /// Updated default branch name (automatically promoted in `tracked_branches`).
    #[serde(default)]
    pub default_branch: Option<String>,
    /// Legacy scalar override (`Admin` only); prefer `security_gate_id`.
    #[serde(default, deserialize_with = "deserialize_double_option")]
    #[schema(value_type = Option<QualityGateSeverity>)]
    pub quality_gate_min_severity: Option<Option<QualityGateSeverity>>,
    /// Updated Admin-only Security Gate override (`Some(Some(id))` sets, `Some(None)` inherits organization default).
    #[serde(default, deserialize_with = "deserialize_double_option")]
    #[schema(value_type = Option<Uuid>)]
    pub security_gate_id: Option<Option<Uuid>>,
    /// Replacement project tag map; omit to keep existing tags or send an empty map to clear them.
    #[serde(default)]
    pub tags: Option<BTreeMap<String, String>>,
}

/// Request payload for `POST /api/v1/organizations/{org}/projects/bulk-delete`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct BulkDeleteProjectsRequest {
    /// Project UUIDs to delete; must contain 1 to 1000 unique IDs from the organization.
    #[schema(min_items = 1, max_items = 1000)]
    pub project_ids: Vec<Uuid>,
}

/// Result of an atomic bulk project deletion.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct BulkDeleteProjectsResponse {
    /// Number of deleted projects.
    pub deleted_count: usize,
}

const MAX_PROJECT_TAGS: usize = 50;
const MAX_PROJECT_TAG_KEY_CHARS: usize = 64;
const MAX_PROJECT_TAG_VALUE_CHARS: usize = 256;
const MAX_BULK_PROJECT_DELETE: usize = 1000;

fn normalize_project_tags(tags: BTreeMap<String, String>) -> ApiResult<BTreeMap<String, String>> {
    if tags.len() > MAX_PROJECT_TAGS {
        return Err(ApiError::bad_request(format!(
            "a project can have at most {MAX_PROJECT_TAGS} tags"
        )));
    }

    let mut normalized = BTreeMap::new();
    for (key, value) in tags {
        let key = key.trim();
        let value = value.trim();
        if key.is_empty() || key.chars().count() > MAX_PROJECT_TAG_KEY_CHARS {
            return Err(ApiError::bad_request(format!(
                "tag keys must be 1..={MAX_PROJECT_TAG_KEY_CHARS} characters"
            )));
        }
        if value.is_empty() || value.chars().count() > MAX_PROJECT_TAG_VALUE_CHARS {
            return Err(ApiError::bad_request(format!(
                "tag values must be 1..={MAX_PROJECT_TAG_VALUE_CHARS} characters"
            )));
        }
        if normalized
            .insert(key.to_string(), value.to_string())
            .is_some()
        {
            return Err(ApiError::bad_request(
                "tag keys must be unique after trimming whitespace",
            ));
        }
    }

    Ok(normalized)
}

async fn validate_security_gate_ownership(
    pool: &PgPool,
    organization_id: Uuid,
    gate_id: Uuid,
) -> ApiResult<()> {
    let belongs_to_organization: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM security_gates
            WHERE organization_id = $1 AND id = $2
        )",
    )
    .bind(organization_id)
    .bind(gate_id)
    .fetch_one(pool)
    .await?;

    if !belongs_to_organization {
        return Err(ApiError::bad_request(
            "security_gate_id must refer to a Security Gate in this organization",
        ));
    }

    Ok(())
}

async fn replace_project_tags(
    tx: &mut Transaction<'_, Postgres>,
    project_id: Uuid,
    tags: &BTreeMap<String, String>,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM project_tags WHERE project_id = $1")
        .bind(project_id)
        .execute(&mut **tx)
        .await?;

    if tags.is_empty() {
        return Ok(());
    }

    let mut query =
        QueryBuilder::<Postgres>::new("INSERT INTO project_tags (project_id, tag_key, tag_value) ");
    query.push_values(tags, |mut row, (key, value)| {
        row.push_bind(project_id).push_bind(key).push_bind(value);
    });
    query.build().execute(&mut **tx).await?;
    Ok(())
}

#[allow(clippy::option_option)]
fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Resolves a `Project` within `organization_id` by slug (or UUID fallback).
pub async fn find_project(
    pool: &PgPool,
    organization_id: Uuid,
    project_ref: &str,
) -> ApiResult<ProjectRow> {
    let parsed_uuid = Uuid::parse_str(project_ref).ok();
    let row: Option<ProjectRow> = sqlx::query_as(
        "SELECT id, organization_id, slug, name, subpath, default_branch,
                quality_gate_min_severity, security_gate_id, scm_provider, scm_external_repo_id,
                scm_repo_full_name, created_at, updated_at
         FROM projects
         WHERE organization_id = $1
           AND (slug = $2 OR ($3::uuid IS NOT NULL AND id = $3))",
    )
    .bind(organization_id)
    .bind(project_ref)
    .bind(parsed_uuid)
    .fetch_optional(pool)
    .await?;

    row.ok_or_else(|| ApiError::not_found(format!("project '{project_ref}' not found")))
}

#[derive(Debug, sqlx::FromRow)]
struct ProjectAlertCountsRow {
    project_id: Uuid,
    open_alerts_count: i64,
    critical_alerts_count: i64,
}

#[derive(Debug, sqlx::FromRow)]
struct ProjectTagRow {
    project_id: Uuid,
    tag_key: String,
    tag_value: String,
}

async fn load_project_tags(
    pool: &PgPool,
    project_ids: &[Uuid],
) -> ApiResult<HashMap<Uuid, BTreeMap<String, String>>> {
    let rows: Vec<ProjectTagRow> = sqlx::query_as(
        "SELECT project_id, tag_key, tag_value
         FROM project_tags
         WHERE project_id = ANY($1)
         ORDER BY project_id, tag_key",
    )
    .bind(project_ids)
    .fetch_all(pool)
    .await?;

    let mut tags_by_project = HashMap::<Uuid, BTreeMap<String, String>>::new();
    for tag in rows {
        tags_by_project
            .entry(tag.project_id)
            .or_default()
            .insert(tag.tag_key, tag.tag_value);
    }

    Ok(tags_by_project)
}

async fn load_project_branches(
    pool: &PgPool,
    project_ids: &[Uuid],
) -> ApiResult<HashMap<Uuid, Vec<TrackedBranch>>> {
    let branches: Vec<TrackedBranch> = sqlx::query_as(
        "SELECT id, project_id, name, is_default, created_at, updated_at
         FROM tracked_branches
         WHERE project_id = ANY($1) AND ref_kind = 'branch'
         ORDER BY project_id, is_default DESC, name ASC",
    )
    .bind(project_ids)
    .fetch_all(pool)
    .await?;

    let mut branches_by_project = HashMap::<Uuid, Vec<TrackedBranch>>::new();
    for branch in branches {
        branches_by_project
            .entry(branch.project_id)
            .or_default()
            .push(branch);
    }

    Ok(branches_by_project)
}

async fn load_project_alert_counts(
    pool: &PgPool,
    project_ids: &[Uuid],
) -> ApiResult<HashMap<Uuid, (i64, i64)>> {
    let rows: Vec<ProjectAlertCountsRow> = sqlx::query_as(
        "SELECT
            a.project_id,
            COUNT(*) AS open_alerts_count,
            COUNT(*) FILTER (WHERE a.severity = 'critical') AS critical_alerts_count
         FROM alerts a
         LEFT JOIN triage_decisions td
             ON td.project_id = a.project_id
            AND td.fingerprint = a.fingerprint
            AND td.is_active = TRUE
            AND (td.expires_at IS NULL OR td.expires_at > now())
         WHERE a.project_id = ANY($1)
           AND a.tracked_branch_id IS NOT NULL
           AND a.pr_number IS NULL
           AND a.presence = 'open'
           AND td.id IS NULL
         GROUP BY a.project_id",
    )
    .bind(project_ids)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| {
            (
                row.project_id,
                (row.open_alerts_count, row.critical_alerts_count),
            )
        })
        .collect())
}

pub(crate) async fn hydrate_projects(
    pool: &PgPool,
    org: &Organization,
    rows: Vec<ProjectRow>,
) -> ApiResult<Vec<ProjectResponse>> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }

    let project_ids: Vec<Uuid> = rows.iter().map(|row| row.id).collect();
    let gate_names = load_project_security_gate_names(pool, org, &rows).await?;

    let mut branches_by_project = load_project_branches(pool, &project_ids).await?;
    let mut tags_by_project = load_project_tags(pool, &project_ids).await?;
    let counts_by_project = load_project_alert_counts(pool, &project_ids).await?;

    let eligible_ids: std::collections::HashSet<Uuid> = sqlx::query_scalar(
        "SELECT l.project_id
         FROM gitlab_project_links l
         JOIN gitlab_connections c ON c.id = l.connection_id
         WHERE l.project_id = ANY($1) AND c.server_scan_enabled = TRUE
         UNION
         SELECT l.project_id
         FROM github_project_links l
         JOIN github_installations i ON i.id = l.installation_id
         WHERE l.project_id = ANY($1) AND i.server_scan_enabled = TRUE
         UNION
         SELECT l.project_id
         FROM public_project_links l
         JOIN projects p ON p.id = l.project_id
         JOIN organization_public_scm_settings s ON s.organization_id = p.organization_id
         WHERE l.project_id = ANY($1)
           AND l.identity_status = 'active'
           AND s.enabled = TRUE",
    )
    .bind(&project_ids)
    .fetch_all(pool)
    .await?
    .into_iter()
    .collect();

    let public_scm_project_ids = load_public_scm_project_ids(pool, &project_ids).await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let effective_qg = row
            .quality_gate_min_severity
            .clone()
            .unwrap_or_else(|| org.quality_gate_min_severity.clone());
        let (effective_security_gate_id, effective_security_gate_name) =
            resolve_project_security_gate(&row, org, &gate_names)?;
        let branches = branches_by_project.remove(&row.id).unwrap_or_default();
        let (open_alerts_count, critical_alerts_count) =
            counts_by_project.get(&row.id).copied().unwrap_or((0, 0));
        let server_scan_eligible = eligible_ids.contains(&row.id);

        out.push(ProjectResponse {
            id: row.id,
            organization_id: row.organization_id,
            slug: row.slug,
            name: row.name,
            subpath: row.subpath,
            default_branch: row.default_branch,
            quality_gate_min_severity: row.quality_gate_min_severity,
            effective_quality_gate_min_severity: effective_qg,
            security_gate_id: row.security_gate_id,
            effective_security_gate_id,
            effective_security_gate_name,
            scm_provider: row.scm_provider,
            scm_external_repo_id: row.scm_external_repo_id,
            scm_repo_full_name: row.scm_repo_full_name,
            is_public_scm: public_scm_project_ids.contains(&row.id),
            tracked_branches: branches,
            tags: tags_by_project.remove(&row.id).unwrap_or_default(),
            open_alerts_count,
            critical_alerts_count,
            server_scan_eligible,
            created_at: row.created_at,
            updated_at: row.updated_at,
        });
    }

    Ok(out)
}

async fn load_public_scm_project_ids(
    pool: &PgPool,
    project_ids: &[Uuid],
) -> ApiResult<HashSet<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT project_id
         FROM public_project_links
         WHERE project_id = ANY($1)",
    )
    .bind(project_ids)
    .fetch_all(pool)
    .await?
    .into_iter()
    .collect())
}

async fn load_project_security_gate_names(
    pool: &PgPool,
    organization: &Organization,
    rows: &[ProjectRow],
) -> ApiResult<HashMap<Uuid, String>> {
    let mut gate_ids = vec![organization.default_security_gate_id];
    gate_ids.extend(rows.iter().filter_map(|row| row.security_gate_id));
    gate_ids.sort_unstable();
    gate_ids.dedup();

    Ok(sqlx::query_as(
        "SELECT id, name
         FROM security_gates
         WHERE organization_id = $1 AND id = ANY($2)",
    )
    .bind(organization.id)
    .bind(&gate_ids)
    .fetch_all(pool)
    .await?
    .into_iter()
    .collect())
}

fn resolve_project_security_gate(
    project: &ProjectRow,
    organization: &Organization,
    gate_names: &HashMap<Uuid, String>,
) -> ApiResult<(Option<Uuid>, String)> {
    if let Some(gate_id) = project.security_gate_id {
        let name = gate_names.get(&gate_id).cloned().ok_or_else(|| {
            ApiError::internal("project Security Gate is missing from its organization")
        })?;
        return Ok((Some(gate_id), name));
    }

    if let Some(legacy_severity) = &project.quality_gate_min_severity {
        return Ok((
            None,
            format!("Legacy override ({})", legacy_severity.to_ascii_uppercase()),
        ));
    }

    let default_gate_name = gate_names
        .get(&organization.default_security_gate_id)
        .cloned()
        .ok_or_else(|| ApiError::internal("organization default Security Gate is missing"))?;
    Ok((
        Some(organization.default_security_gate_id),
        default_gate_name,
    ))
}

pub(crate) async fn hydrate_project(
    pool: &PgPool,
    org: &Organization,
    row: ProjectRow,
) -> ApiResult<ProjectResponse> {
    let mut hydrated = hydrate_projects(pool, org, vec![row]).await?;
    hydrated
        .pop()
        .ok_or_else(|| ApiError::internal("failed to hydrate project"))
}

/// Lists all `Project`s inside `org` where the caller holds an effective role (`>= Viewer`).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/projects",
    tag = "projects",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    responses(
        (status = 200, description = "Accessible projects", body = [ProjectResponse]),
        (status = 403, description = "Not a member of this organization", body = ApiErrorBody),
    )
)]
pub async fn list_projects(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
) -> ApiResult<Json<Vec<ProjectResponse>>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    let org_role = effective_org_role(&state.pool, session.user.id, org.id).await?;

    let rows: Vec<ProjectRow> = if org_role.is_some() {
        sqlx::query_as(
            "SELECT id, organization_id, slug, name, subpath, default_branch,
                    quality_gate_min_severity, security_gate_id, scm_provider, scm_external_repo_id,
                    scm_repo_full_name, created_at, updated_at
             FROM projects
             WHERE organization_id = $1
             ORDER BY slug ASC",
        )
        .bind(org.id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as(
            "SELECT DISTINCT p.id, p.organization_id, p.slug, p.name, p.subpath, p.default_branch,
                    p.quality_gate_min_severity, p.security_gate_id, p.scm_provider, p.scm_external_repo_id,
                    p.scm_repo_full_name, p.created_at, p.updated_at
             FROM projects p
             WHERE p.organization_id = $1
               AND (
                   EXISTS (
                       SELECT 1 FROM project_members pm
                       WHERE pm.project_id = p.id AND pm.user_id = $2
                   )
                   OR EXISTS (
                       SELECT 1 FROM team_project_roles tpr
                       JOIN team_members tm ON tm.team_id = tpr.team_id
                       WHERE tpr.project_id = p.id AND tm.user_id = $2
                   )
               )
             ORDER BY p.slug ASC",
        )
        .bind(org.id)
        .bind(session.user.id)
        .fetch_all(&state.pool)
        .await?
    };

    let out = hydrate_projects(&state.pool, &org, rows).await?;
    Ok(Json(out))
}

/// Creates a `Project` with a default `TrackedBranch` (`SecurityLead+`; Gate assignment is `Admin` only).
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/projects",
    tag = "projects",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    request_body = CreateProjectRequest,
    responses(
        (status = 201, description = "Project created", body = ProjectResponse),
        (status = 400, description = "Invalid slug, subpath, or branch", body = ApiErrorBody),
        (status = 403, description = "Requires SecurityLead role; Security Gate overrides require Admin", body = ApiErrorBody),
        (status = 409, description = "Project slug already exists in organization", body = ApiErrorBody),
    )
)]
pub async fn create_project(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Json(payload): Json<CreateProjectRequest>,
) -> ApiResult<(StatusCode, Json<ProjectResponse>)> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::SecurityLead).await?;
    if payload.quality_gate_min_severity.is_some() || payload.security_gate_id.is_some() {
        require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;
    }

    let slug = db::normalize_slug(&payload.slug, "project slug")?;
    let name = payload.name.trim();
    if name.is_empty() || name.len() > 128 {
        return Err(ApiError::bad_request(
            "project name must be 1..=128 characters",
        ));
    }
    let subpath = db::normalize_subpath(payload.subpath.as_deref())?;
    let default_branch = payload
        .default_branch
        .as_deref()
        .map(str::trim)
        .filter(|b| !b.is_empty())
        .unwrap_or("main");
    if default_branch.len() > 255 {
        return Err(ApiError::bad_request(
            "default_branch must be at most 255 characters",
        ));
    }

    let qg_override = payload
        .quality_gate_min_severity
        .map(|s| s.as_str().to_string());
    let security_gate_id = payload.security_gate_id;
    if qg_override.is_some() && security_gate_id.is_some() {
        return Err(ApiError::bad_request(
            "choose either quality_gate_min_severity or security_gate_id",
        ));
    }
    if let Some(gate_id) = security_gate_id {
        validate_security_gate_ownership(&state.pool, org.id, gate_id).await?;
    }
    let tags = normalize_project_tags(payload.tags.unwrap_or_default())?;

    let mut tx = state.pool.begin().await?;
    let row: ProjectRow = sqlx::query_as(
        "INSERT INTO projects
            (organization_id, slug, name, subpath, default_branch,
             quality_gate_min_severity, security_gate_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, organization_id, slug, name, subpath, default_branch,
                   quality_gate_min_severity, security_gate_id, scm_provider, scm_external_repo_id,
                   scm_repo_full_name, created_at, updated_at",
    )
    .bind(org.id)
    .bind(&slug)
    .bind(name)
    .bind(&subpath)
    .bind(default_branch)
    .bind(&qg_override)
    .bind(security_gate_id)
    .fetch_one(&mut *tx)
    .await?;

    replace_project_tags(&mut tx, row.id, &tags).await?;

    sqlx::query(
        "INSERT INTO tracked_branches (project_id, name, is_default)
         VALUES ($1, $2, TRUE)",
    )
    .bind(row.id)
    .bind(default_branch)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    let target_id = row.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "project.created",
            target_type: "project",
            target_id: Some(&target_id),
            metadata: json!({
                "slug": row.slug,
                "name": row.name,
                "subpath": row.subpath,
                "default_branch": row.default_branch,
                "quality_gate_min_severity": row.quality_gate_min_severity,
                "security_gate_id": row.security_gate_id,
            }),
        },
    )
    .await;

    let response = hydrate_project(&state.pool, &org, row).await?;
    Ok((StatusCode::CREATED, Json(response)))
}

/// Fetches a single `Project` (requires effective project role `>= Viewer`).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/projects/{project}",
    tag = "projects",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("project" = String, Path, description = "Project slug or UUID"),
    ),
    responses(
        (status = 200, description = "Project details", body = ProjectResponse),
        (status = 403, description = "Access denied", body = ApiErrorBody),
        (status = 404, description = "Project not found", body = ApiErrorBody),
    )
)]
pub async fn get_project(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, project_ref)): Path<(String, String)>,
) -> ApiResult<Json<ProjectResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    let row = find_project(&state.pool, org.id, &project_ref).await?;
    require_project_role(
        &state.pool,
        session.user.id,
        org.id,
        row.id,
        RbacRole::Viewer,
    )
    .await?;

    let response = hydrate_project(&state.pool, &org, row).await?;
    Ok(Json(response))
}

/// Lists only branches and tags with a successful non-PR scan, requiring project Viewer access.
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/projects/{project}/refs",
    tag = "projects",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("project" = String, Path, description = "Project slug or UUID"),
        GitReferencesQuery
    ),
    responses(
        (status = 200, description = "Page of scanned Git references", body = ScannedGitReferencesPage),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Access denied", body = ApiErrorBody),
        (status = 404, description = "Organization or project not found", body = ApiErrorBody),
    )
)]
pub async fn list_scanned_references(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, project_ref)): Path<(String, String)>,
    Query(query): Query<GitReferencesQuery>,
) -> ApiResult<Json<ScannedGitReferencesPage>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    let project = find_project(&state.pool, org.id, &project_ref).await?;
    require_project_role(
        &state.pool,
        session.user.id,
        org.id,
        project.id,
        RbacRole::Viewer,
    )
    .await?;

    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);
    let mut query_builder = QueryBuilder::<Postgres>::new("");
    append_successful_scanned_references_cte(&mut query_builder, project.id);
    query_builder.push(
        " SELECT (SELECT COUNT(*) FROM scanned),
                (SELECT CASE ref_kind WHEN 'tag' THEN 'refs/tags/' ELSE 'refs/heads/' END || name
                 FROM scanned ORDER BY is_default DESC, last_scanned_at DESC, ref_kind, name LIMIT 1),
                COALESCE(
                    (SELECT jsonb_agg(to_jsonb(page) ORDER BY is_default DESC, last_scanned_at DESC, ref_kind, name)
                     FROM (SELECT * FROM scanned ORDER BY is_default DESC, last_scanned_at DESC, ref_kind, name
                           LIMIT ",
    );
    query_builder
        .push_bind(limit)
        .push(" OFFSET ")
        .push_bind(offset)
        .push(") page), '[]'::jsonb)");
    let (total, default_ref, page): (
        i64,
        Option<String>,
        sqlx::types::Json<Vec<ScannedGitReferenceRow>>,
    ) = query_builder
        .build_query_as()
        .fetch_one(&state.pool)
        .await?;

    let items = page
        .0
        .into_iter()
        .map(|row| ScannedGitReference {
            git_ref: row.ref_kind.qualify(&row.name),
            name: row.name,
            kind: row.ref_kind,
            last_commit_sha: row.last_commit_sha,
            last_scanned_at: row.last_scanned_at,
        })
        .collect();
    Ok(Json(ScannedGitReferencesPage {
        items,
        total,
        limit,
        offset,
        default_ref,
    }))
}

/// Lists all branches and tags from a linked SCM provider with activity and scan state.
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/projects/{project}/refs/inventory",
    tag = "projects",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("project" = String, Path, description = "Project slug or UUID"),
    ),
    responses(
        (status = 200, description = "Remote Git reference inventory", body = GitReferenceInventoryResponse),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Project Viewer access required", body = ApiErrorBody),
        (status = 404, description = "Organization or project not found", body = ApiErrorBody),
        (status = 409, description = "Project has no linked Git remote", body = ApiErrorBody),
        (status = 502, description = "Remote SCM provider could not return references", body = ApiErrorBody),
    )
)]
pub async fn list_project_reference_inventory(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, project_ref)): Path<(String, String)>,
) -> ApiResult<Json<GitReferenceInventoryResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    let project = find_project(&state.pool, org.id, &project_ref).await?;
    require_project_role(
        &state.pool,
        session.user.id,
        org.id,
        project.id,
        RbacRole::Viewer,
    )
    .await?;

    let remote_references = list_remote_references(&state, &project).await?;
    let successful_scans = load_successful_reference_scans(&state.pool, project.id).await?;
    let last_scans: HashMap<String, DateTime<Utc>> = successful_scans
        .into_iter()
        .map(|scan| (scan.ref_kind.qualify(&scan.name), scan.last_scanned_at))
        .collect();

    let active_job_rows: Vec<(GitRefKind, String, String)> = sqlx::query_as(
        "SELECT ref_kind, ref_short_name, status
         FROM scan_jobs
         WHERE project_id = $1 AND status IN ('queued', 'running')",
    )
    .bind(project.id)
    .fetch_all(&state.pool)
    .await?;
    let mut active_jobs = HashMap::with_capacity(active_job_rows.len());
    for (kind, name, status) in active_job_rows {
        let scan_status = match status.as_str() {
            "queued" => GitReferenceScanStatus::Queued,
            "running" => GitReferenceScanStatus::Running,
            _ => return Err(ApiError::internal("invalid active ScanJob status")),
        };
        active_jobs.insert(kind.qualify(&name), scan_status);
    }

    let default_ref = Some(GitRefKind::Branch.qualify(&project.default_branch));
    let items = merge_reference_inventory(
        remote_references,
        default_ref.as_deref(),
        &last_scans,
        &active_jobs,
    );
    let total = i64::try_from(items.len()).map_err(ApiError::internal)?;

    Ok(Json(GitReferenceInventoryResponse {
        items,
        total,
        default_ref,
    }))
}

async fn list_remote_references(
    state: &AppState,
    project: &ProjectRow,
) -> ApiResult<Vec<RemoteGitReference>> {
    let github_link: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT installation_id, repo_full_name
         FROM github_project_links
         WHERE project_id = $1",
    )
    .bind(project.id)
    .fetch_optional(&state.pool)
    .await?;
    let gitlab_link: Option<(Uuid, i64)> = sqlx::query_as(
        "SELECT connection_id, gitlab_project_id
         FROM gitlab_project_links
         WHERE project_id = $1",
    )
    .bind(project.id)
    .fetch_optional(&state.pool)
    .await?;
    let public_link: Option<(String, String, String)> = sqlx::query_as(
        "SELECT provider, identity_status, web_url
         FROM public_project_links
         WHERE project_id = $1",
    )
    .bind(project.id)
    .fetch_optional(&state.pool)
    .await?;

    let link_count = usize::from(github_link.is_some())
        + usize::from(gitlab_link.is_some())
        + usize::from(public_link.is_some());
    if link_count > 1 {
        return Err(ApiError::internal(
            "project is linked to multiple SCM providers",
        ));
    }
    if let Some((installation_id, repo_full_name)) = github_link {
        return list_github_references(state, project, installation_id, &repo_full_name).await;
    }
    if let Some((connection_id, gitlab_project_id)) = gitlab_link {
        return list_gitlab_references(state, project, connection_id, gitlab_project_id).await;
    }
    if let Some((provider, identity_status, web_url)) = public_link {
        if identity_status != "active" {
            return Err(ApiError::unprocessable(
                "public_repository_needs_confirmation",
                "public repository identity must be confirmed again before listing references",
            ));
        }
        let provider = match provider.as_str() {
            "github" => PublicScmProvider::GitHub,
            "gitlab" => PublicScmProvider::GitLab,
            _ => return Err(ApiError::internal("unknown public SCM provider")),
        };
        return list_public_references(state, project, provider, &web_url).await;
    }
    Err(ApiError::conflict(
        "project must be linked to a GitHub, GitLab, or public repository to list references",
    ))
}

async fn list_public_references(
    state: &AppState,
    project: &ProjectRow,
    provider: PublicScmProvider,
    web_url: &str,
) -> ApiResult<Vec<RemoteGitReference>> {
    let cache: Option<RemoteReferenceInventoryCacheRow> = sqlx::query_as(
        "SELECT items_json, cache_status, expires_at, stale_until
         FROM remote_reference_inventory_cache
         WHERE project_id = $1",
    )
    .bind(project.id)
    .fetch_optional(&state.pool)
    .await?;
    let now = Utc::now();
    if let Some(cache) = cache.as_ref() {
        if cache.cache_status == "fresh" && cache.expires_at > now {
            return cached_remote_references(cache);
        }
    }
    let stale_references = cache
        .as_ref()
        .filter(|cache| {
            matches!(cache.cache_status.as_str(), "fresh" | "unknown") && cache.stale_until > now
        })
        .map(cached_remote_references)
        .transpose()?;

    match crate::routes::public_scm::refresh_public_repository_references(
        state,
        project.organization_id,
        provider,
        web_url,
    )
    .await
    {
        Ok(probe) => {
            if !probe.is_stale {
                store_project_reference_inventory_cache(&state.pool, project.id, &probe).await?;
            }
            Ok(probe.references)
        }
        Err(error)
            if stale_references.is_some()
                && (error.status == StatusCode::TOO_MANY_REQUESTS
                    || error.status == StatusCode::BAD_GATEWAY
                    || error.status == StatusCode::SERVICE_UNAVAILABLE) =>
        {
            stale_references.ok_or_else(|| ApiError::internal("stale reference cache disappeared"))
        }
        Err(error) => {
            if error.code == "public_repository_not_public" || error.status == StatusCode::NOT_FOUND
            {
                sqlx::query(
                    "UPDATE public_project_links
                     SET identity_status = 'not_public', updated_at = now()
                     WHERE project_id = $1",
                )
                .bind(project.id)
                .execute(&state.pool)
                .await?;
            }
            Err(error)
        }
    }
}

fn cached_remote_references(
    cache: &RemoteReferenceInventoryCacheRow,
) -> ApiResult<Vec<RemoteGitReference>> {
    serde_json::from_value(cache.items_json.clone()).map_err(ApiError::internal)
}

async fn store_project_reference_inventory_cache(
    pool: &PgPool,
    project_id: Uuid,
    probe: &crate::routes::public_scm::PublicScmProbeResponse,
) -> ApiResult<()> {
    let items = serde_json::to_value(&probe.references).map_err(ApiError::internal)?;
    let stale_until = probe
        .expires_at
        .checked_add_signed(chrono::Duration::hours(24))
        .ok_or_else(|| ApiError::internal("public reference inventory expiry is out of range"))?;
    sqlx::query(
        "INSERT INTO remote_reference_inventory_cache (
            project_id, items_json, source_mode, fetched_at, expires_at,
            cache_status, stale_until, etag, last_modified,
            last_http_status, last_error_code
         )
         VALUES ($1, $2, 'git_smart_http', $3, $4, 'fresh', $5, NULL, NULL, NULL, NULL)
         ON CONFLICT (project_id) DO UPDATE SET
            items_json = EXCLUDED.items_json,
            source_mode = EXCLUDED.source_mode,
            fetched_at = EXCLUDED.fetched_at,
            expires_at = EXCLUDED.expires_at,
            cache_status = EXCLUDED.cache_status,
            stale_until = EXCLUDED.stale_until,
            etag = NULL,
            last_modified = NULL,
            last_http_status = NULL,
            last_error_code = NULL,
            updated_at = now()",
    )
    .bind(project_id)
    .bind(items)
    .bind(probe.checked_at)
    .bind(probe.expires_at)
    .bind(stale_until)
    .execute(pool)
    .await?;
    Ok(())
}

async fn list_github_references(
    state: &AppState,
    project: &ProjectRow,
    installation_id: Uuid,
    repo_full_name: &str,
) -> ApiResult<Vec<RemoteGitReference>> {
    let installation = crate::routes::github::find_installation(
        &state.pool,
        project.organization_id,
        installation_id,
    )
    .await?;
    let (owner, repository) = split_repo_full_name(repo_full_name)
        .ok_or_else(|| ApiError::internal("invalid repository name in GitHub project link"))?;
    let http = state
        .github
        .build_http_client(installation.custom_ca_pem.as_deref())
        .map_err(ApiError::internal)?;
    let api = GitHubApiClient::new(&installation.api_base_url, http);
    let token = state
        .github
        .get_installation_token(&state.pool, &installation, &api)
        .await
        .map_err(|error| {
            tracing::warn!(project_id = %project.id, error = %error, "failed to authenticate GitHub reference request");
            ApiError::bad_gateway("Unable to authenticate to the linked GitHub repository")
        })?;

    let references = match api
        .list_repository_references(&token, owner, repository)
        .await
    {
        Ok(references) => references,
        Err(error) if error.is_unauthorized() => {
            state.github.iat_cache.invalidate(installation.id).await;
            let refreshed_token = state
                .github
                .get_installation_token(&state.pool, &installation, &api)
                .await
                .map_err(|refresh_error| {
                    tracing::warn!(project_id = %project.id, error = %refresh_error, "failed to refresh GitHub reference token");
                    ApiError::bad_gateway("Unable to authenticate to the linked GitHub repository")
                })?;
            api.list_repository_references(&refreshed_token, owner, repository)
                .await
                .map_err(|retry_error| {
                    tracing::warn!(project_id = %project.id, error = %retry_error, "GitHub reference retry failed");
                    ApiError::bad_gateway("Unable to load references from the linked GitHub repository")
                })?
        }
        Err(error) => {
            tracing::warn!(project_id = %project.id, error = %error, "GitHub reference request failed");
            return Err(ApiError::bad_gateway(
                "Unable to load references from the linked GitHub repository",
            ));
        }
    };

    Ok(references
        .into_iter()
        .map(|reference| RemoteGitReference {
            name: reference.name,
            kind: reference.kind,
            last_activity_at: reference.last_activity_at,
        })
        .collect())
}

async fn list_gitlab_references(
    state: &AppState,
    project: &ProjectRow,
    connection_id: Uuid,
    gitlab_project_id: i64,
) -> ApiResult<Vec<RemoteGitReference>> {
    let connection =
        crate::routes::gitlab::find_connection(&state.pool, project.organization_id, connection_id)
            .await?;
    let client = crate::routes::gitlab::build_gitlab_client_for_connection(state, &connection)
        .await
        .map_err(|error| {
            tracing::warn!(
                project_id = %project.id,
                error_code = error.code,
                status = %error.status,
                "failed to initialize GitLab reference client"
            );
            ApiError::bad_gateway("Unable to authenticate to the linked GitLab project")
        })?;
    let references = client
        .list_project_references(gitlab_project_id)
        .await
        .map_err(|error| {
            tracing::warn!(project_id = %project.id, error = %error, "GitLab reference request failed");
            ApiError::bad_gateway("Unable to load references from the linked GitLab project")
        })?;

    Ok(references
        .into_iter()
        .map(|reference| RemoteGitReference {
            name: reference.name,
            kind: reference.kind,
            last_activity_at: reference.last_activity_at,
        })
        .collect())
}

/// Updates project metadata or its default `TrackedBranch` (`SecurityLead+`); Gate policy changes require `Admin`.
#[utoipa::path(
    patch,
    path = "/api/v1/organizations/{org}/projects/{project}",
    tag = "projects",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("project" = String, Path, description = "Project slug or UUID"),
    ),
    request_body = UpdateProjectRequest,
    responses(
        (status = 200, description = "Project updated", body = ProjectResponse),
        (status = 400, description = "Invalid input", body = ApiErrorBody),
        (status = 403, description = "Requires SecurityLead role; Security Gate changes require organization Admin", body = ApiErrorBody),
        (status = 404, description = "Project not found", body = ApiErrorBody),
    )
)]
pub async fn update_project(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, project_ref)): Path<(String, String)>,
    Json(payload): Json<UpdateProjectRequest>,
) -> ApiResult<Json<ProjectResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    let current = find_project(&state.pool, org.id, &project_ref).await?;
    require_project_role(
        &state.pool,
        session.user.id,
        org.id,
        current.id,
        RbacRole::SecurityLead,
    )
    .await?;
    if payload.quality_gate_min_severity.is_some() || payload.security_gate_id.is_some() {
        require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;
    }

    let next_name = resolve_updated_name(payload.name.as_deref(), &current.name)?;
    let next_subpath = match payload.subpath {
        Some(opt) => db::normalize_subpath(opt.as_deref())?,
        None => current.subpath.clone(),
    };
    let next_branch =
        resolve_updated_branch(payload.default_branch.as_deref(), &current.default_branch)?;
    let (next_qg, next_security_gate_id) =
        match (payload.quality_gate_min_severity, payload.security_gate_id) {
            (Some(_), Some(_)) => {
                return Err(ApiError::bad_request(
                    "choose either quality_gate_min_severity or security_gate_id",
                ));
            }
            (Some(Some(severity)), None) => (Some(severity.as_str().to_string()), None),
            (Some(None), None) | (None, Some(None)) => (None, None),
            (None, Some(Some(gate_id))) => (None, Some(gate_id)),
            (None, None) => (
                current.quality_gate_min_severity.clone(),
                current.security_gate_id,
            ),
        };
    if let Some(gate_id) = next_security_gate_id {
        validate_security_gate_ownership(&state.pool, org.id, gate_id).await?;
    }
    let next_tags = payload.tags.map(normalize_project_tags).transpose()?;

    let mut tx = state.pool.begin().await?;
    let updated: ProjectRow = sqlx::query_as(
        "UPDATE projects
         SET name = $2,
             subpath = $3,
             default_branch = $4,
             quality_gate_min_severity = $5,
             security_gate_id = $6,
             updated_at = now()
         WHERE id = $1
         RETURNING id, organization_id, slug, name, subpath, default_branch,
                   quality_gate_min_severity, security_gate_id, scm_provider, scm_external_repo_id,
                   scm_repo_full_name, created_at, updated_at",
    )
    .bind(current.id)
    .bind(&next_name)
    .bind(&next_subpath)
    .bind(&next_branch)
    .bind(&next_qg)
    .bind(next_security_gate_id)
    .fetch_one(&mut *tx)
    .await?;

    if let Some(tags) = &next_tags {
        replace_project_tags(&mut tx, current.id, tags).await?;
    }

    if next_branch != current.default_branch {
        promote_default_tracked_branch(&mut tx, current.id, &next_branch).await?;
    }

    tx.commit().await?;

    let target_id = updated.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "project.updated",
            target_type: "project",
            target_id: Some(&target_id),
            metadata: json!({
                "slug": updated.slug,
                "name": updated.name,
                "subpath": updated.subpath,
                "default_branch": updated.default_branch,
                "quality_gate_min_severity": updated.quality_gate_min_severity,
                "security_gate_id": updated.security_gate_id,
            }),
        },
    )
    .await;

    let response = hydrate_project(&state.pool, &org, updated).await?;
    Ok(Json(response))
}

fn resolve_updated_name(incoming: Option<&str>, current: &str) -> ApiResult<String> {
    match incoming {
        Some(n) => {
            let trimmed = n.trim();
            if trimmed.is_empty() || trimmed.len() > 128 {
                return Err(ApiError::bad_request(
                    "project name must be 1..=128 characters",
                ));
            }
            Ok(trimmed.to_string())
        }
        None => Ok(current.to_string()),
    }
}

fn resolve_updated_branch(incoming: Option<&str>, current: &str) -> ApiResult<String> {
    match incoming {
        Some(b) => {
            let trimmed = b.trim();
            if trimmed.is_empty() || trimmed.len() > 255 {
                return Err(ApiError::bad_request(
                    "default_branch must be 1..=255 characters",
                ));
            }
            Ok(trimmed.to_string())
        }
        None => Ok(current.to_string()),
    }
}

async fn promote_default_tracked_branch(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    project_id: Uuid,
    branch_name: &str,
) -> ApiResult<()> {
    sqlx::query(
        "UPDATE tracked_branches
         SET is_default = FALSE, updated_at = now()
         WHERE project_id = $1 AND is_default = TRUE",
    )
    .bind(project_id)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "INSERT INTO tracked_branches (project_id, name, is_default)
         VALUES ($1, $2, TRUE)
         ON CONFLICT (project_id, ref_kind, name)
         DO UPDATE SET is_default = TRUE, updated_at = now()",
    )
    .bind(project_id)
    .bind(branch_name)
    .execute(&mut **tx)
    .await?;

    Ok(())
}

/// Deletes multiple projects atomically (`Admin` only).
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/projects/bulk-delete",
    tag = "projects",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
    ),
    request_body = BulkDeleteProjectsRequest,
    responses(
        (status = 200, description = "Projects deleted", body = BulkDeleteProjectsResponse),
        (status = 400, description = "Invalid project ID list", body = ApiErrorBody),
        (status = 403, description = "Requires organization Admin role", body = ApiErrorBody),
        (status = 404, description = "One or more projects not found in the organization", body = ApiErrorBody),
    )
)]
pub async fn bulk_delete_projects(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Json(request): Json<BulkDeleteProjectsRequest>,
) -> ApiResult<Json<BulkDeleteProjectsResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    if request.project_ids.is_empty() || request.project_ids.len() > MAX_BULK_PROJECT_DELETE {
        return Err(ApiError::bad_request(format!(
            "project_ids must contain between 1 and {MAX_BULK_PROJECT_DELETE} project IDs"
        )));
    }

    if request.project_ids.iter().collect::<HashSet<_>>().len() != request.project_ids.len() {
        return Err(ApiError::bad_request(
            "project_ids must not contain duplicate IDs",
        ));
    }

    let mut tx = state.pool.begin().await?;
    let projects: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT id, slug FROM projects
         WHERE organization_id = $1 AND id = ANY($2)
         ORDER BY id
         FOR UPDATE",
    )
    .bind(org.id)
    .bind(&request.project_ids)
    .fetch_all(&mut *tx)
    .await?;

    if projects.len() != request.project_ids.len() {
        return Err(ApiError::not_found(
            "one or more projects were not found in this organization",
        ));
    }

    let deleted = sqlx::query("DELETE FROM projects WHERE organization_id = $1 AND id = ANY($2)")
        .bind(org.id)
        .bind(&request.project_ids)
        .execute(&mut *tx)
        .await?;
    if deleted.rows_affected() != projects.len() as u64 {
        return Err(ApiError::not_found(
            "one or more projects were not found in this organization",
        ));
    }

    for (project_id, slug) in &projects {
        let target_id = project_id.to_string();
        audit::record_event_tx(
            &mut tx,
            AuditEvent {
                organization_id: org.id,
                actor_user_id: Some(session.user.id),
                actor_label: &session.user.email,
                action: "project.deleted",
                target_type: "project",
                target_id: Some(&target_id),
                metadata: json!({ "slug": slug, "bulk": true }),
            },
        )
        .await?;
    }

    tx.commit().await?;
    Ok(Json(BulkDeleteProjectsResponse {
        deleted_count: projects.len(),
    }))
}

/// Deletes a `Project` (`Admin` only).
#[utoipa::path(
    delete,
    path = "/api/v1/organizations/{org}/projects/{project}",
    tag = "projects",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("project" = String, Path, description = "Project slug or UUID"),
    ),
    responses(
        (status = 204, description = "Project deleted"),
        (status = 403, description = "Requires Admin role", body = ApiErrorBody),
        (status = 404, description = "Project not found", body = ApiErrorBody),
    )
)]
pub async fn delete_project(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, project_ref)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    let project = find_project(&state.pool, org.id, &project_ref).await?;
    require_project_role(
        &state.pool,
        session.user.id,
        org.id,
        project.id,
        RbacRole::Admin,
    )
    .await?;

    sqlx::query("DELETE FROM projects WHERE id = $1")
        .bind(project.id)
        .execute(&state.pool)
        .await?;

    let target_id = project.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "project.deleted",
            target_type: "project",
            target_id: Some(&target_id),
            metadata: json!({ "slug": project.slug }),
        },
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

/// Assigns a direct `Project`-level RBAC role to a user (`Admin` only).
#[utoipa::path(
    put,
    path = "/api/v1/organizations/{org}/projects/{project}/members/{user_id}",
    tag = "projects",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("project" = String, Path, description = "Project slug or UUID"),
        ("user_id" = Uuid, Path, description = "Target user UUID"),
    ),
    request_body = UpsertMemberRoleRequest,
    responses(
        (status = 204, description = "Project member role upserted"),
        (status = 403, description = "Requires Admin role", body = ApiErrorBody),
        (status = 404, description = "Project or user not found", body = ApiErrorBody),
    )
)]
pub async fn upsert_project_member(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, project_ref, target_user_id)): Path<(String, String, Uuid)>,
    Json(payload): Json<UpsertMemberRoleRequest>,
) -> ApiResult<StatusCode> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    let project = find_project(&state.pool, org.id, &project_ref).await?;
    require_project_role(
        &state.pool,
        session.user.id,
        org.id,
        project.id,
        RbacRole::Admin,
    )
    .await?;

    let user_exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)")
        .bind(target_user_id)
        .fetch_one(&state.pool)
        .await?;
    if !user_exists {
        return Err(ApiError::not_found("user not found"));
    }

    sqlx::query(
        "INSERT INTO project_members (project_id, user_id, role)
         VALUES ($1, $2, $3)
         ON CONFLICT (project_id, user_id)
         DO UPDATE SET role = EXCLUDED.role, updated_at = now()",
    )
    .bind(project.id)
    .bind(target_user_id)
    .bind(payload.role.as_str())
    .execute(&state.pool)
    .await?;

    let target_id = format!("{}:{target_user_id}", project.id);
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "project.member.upserted",
            target_type: "membership",
            target_id: Some(&target_id),
            metadata: json!({
                "project_slug": project.slug,
                "user_id": target_user_id,
                "role": payload.role.as_str(),
            }),
        },
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

/// Removes a user's direct `Project`-level membership (`Admin` only).
#[utoipa::path(
    delete,
    path = "/api/v1/organizations/{org}/projects/{project}/members/{user_id}",
    tag = "projects",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("project" = String, Path, description = "Project slug or UUID"),
        ("user_id" = Uuid, Path, description = "Target user UUID"),
    ),
    responses(
        (status = 204, description = "Project member removed"),
        (status = 403, description = "Requires Admin role", body = ApiErrorBody),
        (status = 404, description = "Membership not found", body = ApiErrorBody),
    )
)]
pub async fn remove_project_member(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, project_ref, target_user_id)): Path<(String, String, Uuid)>,
) -> ApiResult<StatusCode> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    let project = find_project(&state.pool, org.id, &project_ref).await?;
    require_project_role(
        &state.pool,
        session.user.id,
        org.id,
        project.id,
        RbacRole::Admin,
    )
    .await?;

    let result = sqlx::query(
        "DELETE FROM project_members
         WHERE project_id = $1 AND user_id = $2",
    )
    .bind(project.id)
    .bind(target_user_id)
    .execute(&state.pool)
    .await?;

    if result.rows_affected() == 0 {
        return Err(ApiError::not_found("project membership not found"));
    }

    let target_id = format!("{}:{target_user_id}", project.id);
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "project.member.removed",
            target_type: "membership",
            target_id: Some(&target_id),
            metadata: json!({
                "project_slug": project.slug,
                "user_id": target_user_id,
            }),
        },
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn timestamp(value: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(value)
            .unwrap()
            .with_timezone(&Utc)
    }

    #[test]
    fn remote_reference_inventory_merges_activity_scans_and_active_jobs() {
        let remote_references = vec![
            RemoteGitReference {
                kind: GitRefKind::Branch,
                name: "feature/checkout".to_string(),
                last_activity_at: Some(timestamp("2026-12-23T21:10:00Z")),
            },
            RemoteGitReference {
                kind: GitRefKind::Tag,
                name: "v2.4.0".to_string(),
                last_activity_at: None,
            },
            RemoteGitReference {
                kind: GitRefKind::Branch,
                name: "main".to_string(),
                last_activity_at: Some(timestamp("2026-12-24T00:14:00Z")),
            },
            RemoteGitReference {
                kind: GitRefKind::Branch,
                name: "staging".to_string(),
                last_activity_at: Some(timestamp("2026-12-20T14:32:00Z")),
            },
        ];
        let last_scans = HashMap::from([(
            "refs/heads/main".to_string(),
            timestamp("2026-12-23T18:42:00Z"),
        )]);
        let active_jobs = HashMap::from([(
            "refs/heads/feature/checkout".to_string(),
            GitReferenceScanStatus::Queued,
        )]);

        let items = merge_reference_inventory(
            remote_references,
            Some("refs/heads/main"),
            &last_scans,
            &active_jobs,
        );

        assert_eq!(items[0].git_ref, "refs/heads/main");
        assert_eq!(items[0].scan_status, GitReferenceScanStatus::Scanned);
        assert_eq!(
            items[0].last_activity_at,
            Some(timestamp("2026-12-24T00:14:00Z"))
        );
        assert_eq!(
            items[0].last_scanned_at,
            Some(timestamp("2026-12-23T18:42:00Z"))
        );

        let feature = items
            .iter()
            .find(|item| item.git_ref == "refs/heads/feature/checkout")
            .unwrap();
        assert_eq!(feature.scan_status, GitReferenceScanStatus::Queued);
        assert!(feature.last_scanned_at.is_none());

        let tag = items
            .iter()
            .find(|item| item.git_ref == "refs/tags/v2.4.0")
            .unwrap();
        assert_eq!(tag.scan_status, GitReferenceScanStatus::Never);
        assert!(tag.last_activity_at.is_none());

        let staging = items
            .iter()
            .find(|item| item.git_ref == "refs/heads/staging")
            .unwrap();
        assert_eq!(staging.scan_status, GitReferenceScanStatus::Never);
        assert!(staging.last_scanned_at.is_none());
    }
}
