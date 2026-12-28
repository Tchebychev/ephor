//! Collaborative `Alert` search/filtering, detail views, triage decisions, and `AcceptedRisk`
//! expiration engine (`#55`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, QueryBuilder, Transaction};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::db::Organization;
use crate::error::{ApiError, ApiResult, ServerResult};
use crate::git_refs::{GitRefKind, GitReference};
use crate::ingestion::correlator::count_blocking_alerts_in_scope;
use crate::ingestion::redaction::is_already_redacted;
use crate::ingestion::{
    effective_bucket, EffectiveAlertBucket, PresenceState, QualityGateStatus, TriageDecisionKind,
};
use crate::rbac::{
    can_triage_accepted_risk, effective_org_role, has_any_access_to_org, require_project_role,
    QualityGateSeverity, RbacRole,
};
use crate::routes::projects::find_project;
use crate::security_gate::{
    evaluate_security_gate_expression, load_effective_security_gates_for_projects,
    SecurityGateFindingCount, SecurityGatePillar,
};

/// Maximum page size returned by Alert listing endpoints.
pub const MAX_ALERT_PAGE_LIMIT: i64 = 200;

/// Default page size returned by Alert listing endpoints.
pub const DEFAULT_ALERT_PAGE_LIMIT: i64 = 50;

/// Canonical security analysis pillar exposed on `Alert` API contracts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AlertPillar {
    /// Static application security testing (`SAST`).
    Sast,
    /// Software composition analysis (`SCA`).
    Sca,
    /// Hardcoded credentials and secret detection (`Secrets`).
    Secrets,
}

impl AlertPillar {
    /// Returns the canonical lowercase PostgreSQL text representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sast => "sast",
            Self::Sca => "sca",
            Self::Secrets => "secrets",
        }
    }
}

impl fmt::Display for AlertPillar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AlertPillar {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "sast" => Ok(Self::Sast),
            "sca" => Ok(Self::Sca),
            "secrets" => Ok(Self::Secrets),
            other => Err(format!(
                "invalid pillar '{other}' (expected sast, sca, or secrets)"
            )),
        }
    }
}

/// Filter value for `EffectiveAlertBucket` (`open`, `suppressed`, `triaged`, `fixed`, or `all`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AlertBucketFilter {
    /// Untriaged, unsuppressed open alerts.
    Open,
    /// Suppressed in Git (`ephor:ignore[...]` / `.ephor-baseline.json`) without active UI triage.
    Suppressed,
    /// Active non-expired `TriageDecision` on `(Project, Fingerprint)` (excluding `Fixed`).
    Triaged,
    /// Confirmed `Fixed`.
    Fixed,
    /// All effective buckets combined.
    #[default]
    All,
}

impl AlertBucketFilter {
    /// Returns the canonical lowercase query representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Suppressed => "suppressed",
            Self::Triaged => "triaged",
            Self::Fixed => "fixed",
            Self::All => "all",
        }
    }
}

impl FromStr for AlertBucketFilter {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "open" => Ok(Self::Open),
            "suppressed" | "suppressed_in_code" => Ok(Self::Suppressed),
            "triaged" => Ok(Self::Triaged),
            "fixed" => Ok(Self::Fixed),
            "all" => Ok(Self::All),
            other => Err(format!(
                "invalid bucket '{other}' (expected open, suppressed, triaged, fixed, or all)"
            )),
        }
    }
}

/// Canonical append-only `AlertEvent` event type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AlertEventType {
    /// Alert first opened during scan correlation.
    Opened,
    /// Alert severity changed between consecutive scans.
    SeverityChanged,
    /// Alert confirmed fixed on a full succeeded scan.
    Fixed,
    /// Alert reopened after being fixed, suppressed, or untriaged.
    Reopened,
    /// Alert detected as suppressed in Git (`ephor:ignore[...]` / baseline).
    SuppressedInCode,
    /// Collaborative human `TriageDecision` recorded on `(Project, Fingerprint)`.
    Triaged,
    /// `AcceptedRisk` triage decision automatically expired by the worker.
    TriageExpired,
    /// Collaborative human comment appended to the alert timeline.
    Commented,
}

impl AlertEventType {
    /// Returns the canonical lowercase PostgreSQL text representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Opened => "opened",
            Self::SeverityChanged => "severity_changed",
            Self::Fixed => "fixed",
            Self::Reopened => "reopened",
            Self::SuppressedInCode => "suppressed_in_code",
            Self::Triaged => "triaged",
            Self::TriageExpired => "triage_expired",
            Self::Commented => "commented",
        }
    }
}

impl FromStr for AlertEventType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "opened" => Ok(Self::Opened),
            "severity_changed" => Ok(Self::SeverityChanged),
            "fixed" => Ok(Self::Fixed),
            "reopened" => Ok(Self::Reopened),
            "suppressed_in_code" => Ok(Self::SuppressedInCode),
            "triaged" => Ok(Self::Triaged),
            "triage_expired" => Ok(Self::TriageExpired),
            "commented" => Ok(Self::Commented),
            other => Err(format!("invalid alert event_type '{other}'")),
        }
    }
}

/// Git code suppression metadata (`ephor:ignore[...]` or `.ephor-baseline.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CodeSuppressionInfo {
    /// Origin of the Git suppression (`inline`, `legacy_inline`, or `baseline`).
    pub source: String,
    /// Optional human rationale recorded alongside the suppression in Git.
    pub reason: Option<String>,
}

/// Active `(Project, Fingerprint)` collaborative `TriageDecision`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TriageDecisionResponse {
    /// Unique triage decision identifier.
    pub id: Uuid,
    /// Scoped project identifier.
    pub project_id: Uuid,
    /// SHA-256 `Fingerprint` shared across branches and PRs of the project.
    pub fingerprint: String,
    /// Canonical disposition (`false_positive`, `accepted_risk`, `mitigated`).
    pub decision: TriageDecisionKind,
    /// Mandatory non-empty human justification.
    pub reason: String,
    /// Optional expiration timestamp (UTC) for `accepted_risk` decisions.
    pub expires_at: Option<DateTime<Utc>>,
    /// Acting user identifier, if still present.
    pub actor_user_id: Option<Uuid>,
    /// Human-readable actor label (typically user email).
    pub actor_label: String,
    /// Whether this triage decision is currently active.
    pub is_active: bool,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

/// Immutable append-only `AlertEvent` entry in an `Alert` timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AlertEventResponse {
    /// Unique event identifier.
    pub id: Uuid,
    /// Owning alert identifier.
    pub alert_id: Uuid,
    /// Associated `ScanRun` identifier for scan-driven transitions.
    pub scan_run_id: Option<Uuid>,
    /// Acting user identifier for human triage/comment actions.
    pub actor_user_id: Option<Uuid>,
    /// Human-readable actor label (`email`, `system:ingestion`, or `system:triage_expiration`).
    pub actor_label: String,
    /// Canonical event type.
    pub event_type: AlertEventType,
    /// Structured JSON metadata for the event.
    pub details: Value,
    /// Event creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
}

/// Per-bucket alert counts for the Command Center left-rail quick views.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AlertBucketCounts {
    /// Count of alerts whose effective bucket is `open`.
    pub open: i64,
    /// Count of alerts whose effective bucket is `suppressed`.
    pub suppressed: i64,
    /// Count of alerts whose effective bucket is `triaged`.
    pub triaged: i64,
    /// Count of alerts whose effective bucket is `fixed`.
    pub fixed: i64,
    /// Total alerts across all four effective buckets.
    pub all: i64,
}

/// Current Security Gate evaluation summary for the queried scope (PR delta, branch, or org).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct QualityGateOverview {
    /// Live Security Gate verdict (`pending`, `pass`, or `fail`).
    pub status: QualityGateStatus,
    /// Effective named Security Gate when the query is project-scoped.
    pub gate_name: Option<String>,
    /// Legacy scalar severity projection retained for API compatibility.
    pub min_severity: QualityGateSeverity,
    /// Number of alerts violating the effective conditions; maximum-count rules count only the excess.
    pub blocking_alerts: i64,
    /// Pull Request / Merge Request number when viewing a PR delta scope.
    pub pr_number: Option<i32>,
    /// Most recent `ScanRun` identifier in scope, if any.
    pub latest_scan_run_id: Option<Uuid>,
    /// Commit SHA of the most recent `ScanRun` in scope, if any.
    pub latest_commit_sha: Option<String>,
}

/// High-density `Alert` row returned in paginated list responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AlertSummary {
    /// Unique persistent alert identifier.
    pub id: Uuid,
    /// Owning organization identifier.
    pub organization_id: Uuid,
    /// Owning project identifier.
    pub project_id: Uuid,
    /// Owning project slug.
    pub project_slug: String,
    /// Owning project display name.
    pub project_name: String,
    /// Associated `TrackedBranch` identifier (`null` for PR-delta alerts).
    pub tracked_branch_id: Option<Uuid>,
    /// Associated `TrackedBranch` name (`null` for PR-delta alerts).
    pub tracked_branch_name: Option<String>,
    /// Full Git reference for a branch or tag alert; absent on PR/MR deltas.
    pub git_ref: Option<String>,
    /// Pull Request / Merge Request number (`null` for `TrackedBranch` alerts).
    pub pr_number: Option<i32>,
    /// Deterministic SHA-256 `Fingerprint`.
    pub fingerprint: String,
    /// Security analysis pillar (`sast`, `sca`, or `secrets`).
    pub pillar: AlertPillar,
    /// Engine rule identifier (e.g. `sast.py.sqli`).
    pub rule_id: String,
    /// Short finding title.
    pub title: String,
    /// Detailed finding explanation.
    pub message: String,
    /// Current finding severity.
    pub severity: QualityGateSeverity,
    /// Repository-relative normalized file path.
    pub file_path: String,
    /// 1-based starting line number (`0` when unavailable).
    pub start_line: i32,
    /// Optional ending line number.
    pub end_line: Option<i32>,
    /// Scanner engine name (e.g. `opengrep`, `trivy`, `ephor-secrets`).
    pub engine: String,
    /// Optional SCA fixed dependency version.
    pub fixed_version: Option<String>,
    /// Structured finding metadata (CVE, CWE, package, etc.).
    pub metadata: Value,
    /// Persistent presence state (`open`, `suppressed_in_code`, `fixed`).
    pub presence: PresenceState,
    /// Canonical effective bucket matching the Command Center UI & Security Gate contract.
    pub bucket: EffectiveAlertBucket,
    /// Git suppression metadata when present (`SuppressedInCode`).
    pub suppression: Option<CodeSuppressionInfo>,
    /// Active non-expired `(Project, Fingerprint)` triage decision, if any.
    pub active_triage: Option<TriageDecisionResponse>,
    /// Timestamp when this alert was first seen (UTC, immutable).
    pub first_seen_at: DateTime<Utc>,
    /// Timestamp when this alert was most recently observed (UTC).
    pub last_seen_at: DateTime<Utc>,
    /// Number of times this alert was reopened after being fixed or suppressed.
    pub reopened_count: i32,
    /// Timestamp when the alert transitioned to `fixed` (UTC, `null` when not fixed).
    pub fixed_at: Option<DateTime<Utc>>,
}

/// Paginated `Alert` search response with left-rail bucket counts and Security Gate status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AlertListResponse {
    /// Current page of matching alerts ordered by severity DESC, `last_seen_at` DESC.
    pub items: Vec<AlertSummary>,
    /// Total matching alerts across all pages for the active filters (including `bucket`).
    pub total: i64,
    /// Applied page size limit.
    pub limit: i64,
    /// Applied pagination offset.
    pub offset: i64,
    /// Per-bucket totals for the active scope and non-bucket filters.
    pub bucket_counts: AlertBucketCounts,
    /// Current Security Gate evaluation for the queried scope.
    pub quality_gate: Option<QualityGateOverview>,
}

/// Full `Alert` detail returned by `GET /api/v1/alerts/{id}` and triage/reopen mutations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AlertDetailResponse {
    /// Unique persistent alert identifier.
    pub id: Uuid,
    /// Owning organization identifier.
    pub organization_id: Uuid,
    /// Owning organization slug.
    pub organization_slug: String,
    /// Owning project identifier.
    pub project_id: Uuid,
    /// Owning project slug.
    pub project_slug: String,
    /// Owning project display name.
    pub project_name: String,
    /// Associated `TrackedBranch` identifier (`null` for PR-delta alerts).
    pub tracked_branch_id: Option<Uuid>,
    /// Associated `TrackedBranch` name (`null` for PR-delta alerts).
    pub tracked_branch_name: Option<String>,
    /// Full Git reference for a branch or tag alert; absent on PR/MR deltas.
    pub git_ref: Option<String>,
    /// Pull Request / Merge Request number (`null` for `TrackedBranch` alerts).
    pub pr_number: Option<i32>,
    /// Deterministic SHA-256 `Fingerprint`.
    pub fingerprint: String,
    /// Security analysis pillar (`sast`, `sca`, or `secrets`).
    pub pillar: AlertPillar,
    /// Engine rule identifier.
    pub rule_id: String,
    /// Short finding title.
    pub title: String,
    /// Detailed finding explanation.
    pub message: String,
    /// Current finding severity.
    pub severity: QualityGateSeverity,
    /// Repository-relative normalized file path.
    pub file_path: String,
    /// 1-based starting line number (`0` when unavailable).
    pub start_line: i32,
    /// Optional ending line number.
    pub end_line: Option<i32>,
    /// Optional starting column number.
    pub start_column: Option<i32>,
    /// Optional ending column number.
    pub end_column: Option<i32>,
    /// Scanner engine name.
    pub engine: String,
    /// Short code or manifest snippet (guaranteed server-redacted on `Secrets` findings).
    pub snippet: Option<String>,
    /// Human-readable remediation guidance.
    pub remediation_summary: Option<String>,
    /// Optional SCA fixed dependency version.
    pub fixed_version: Option<String>,
    /// Optional external advisory or rule reference URL.
    pub reference_url: Option<String>,
    /// Optional SCM provider associated with the owning project (`github` or `gitlab`).
    #[serde(default)]
    pub scm_provider: Option<String>,
    /// Optional link to the finding's file or its history in the linked SCM repository.
    #[serde(default)]
    pub scm_file_url: Option<String>,
    /// Structured finding metadata (CVE, CWE, package, etc.).
    pub metadata: Value,
    /// Persistent presence state (`open`, `suppressed_in_code`, `fixed`).
    pub presence: PresenceState,
    /// Canonical effective bucket matching the Command Center UI & Security Gate contract.
    pub bucket: EffectiveAlertBucket,
    /// Git suppression metadata when present (`SuppressedInCode`).
    pub suppression: Option<CodeSuppressionInfo>,
    /// Active non-expired `(Project, Fingerprint)` triage decision, if any.
    pub active_triage: Option<TriageDecisionResponse>,
    /// Timestamp when this alert was first seen (UTC, immutable).
    pub first_seen_at: DateTime<Utc>,
    /// Git commit SHA where this alert was first seen (immutable).
    pub first_seen_commit: String,
    /// Timestamp when this alert was most recently observed (UTC).
    pub last_seen_at: DateTime<Utc>,
    /// Git commit SHA where this alert was most recently observed.
    pub last_seen_commit: String,
    /// Number of times this alert was reopened.
    pub reopened_count: i32,
    /// Timestamp when the alert transitioned to `fixed` (UTC).
    pub fixed_at: Option<DateTime<Utc>>,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp (UTC).
    pub updated_at: DateTime<Utc>,
    /// Ordered append-only `AlertEvent` audit timeline (oldest to newest).
    pub events: Vec<AlertEventResponse>,
}

/// Validated filter options for querying `Alert`s in an `Organization` or `Project`.
#[derive(Debug, Clone, Default)]
pub struct AlertQueryOptions {
    /// Optional project slug or UUID filter.
    pub project: Option<String>,
    /// Optional `TrackedBranch` name filter (mutually exclusive with `pr_number`).
    pub branch: Option<String>,
    /// Optional full branch or tag reference (mutually exclusive with `branch` and `pr_number`).
    pub git_ref: Option<String>,
    /// Optional Pull Request / Merge Request number filter (isolated PR-delta view).
    pub pr_number: Option<i32>,
    /// Optional security pillar filter (`sast`, `sca`, `secrets`).
    pub pillar: Option<AlertPillar>,
    /// Optional exact severity filter (`critical`, `high`, `medium`, `low`, `info`).
    pub severity: Option<QualityGateSeverity>,
    /// Optional effective bucket filter (`open`, `suppressed`, `triaged`, `fixed`, `all`).
    pub bucket: AlertBucketFilter,
    /// Optional case-insensitive substring query across rule, title, message, file, and metadata.
    pub q: Option<String>,
    /// Page size limit (clamped to `1..=200`, default `50`).
    pub limit: i64,
    /// Pagination offset (`>= 0`, default `0`).
    pub offset: i64,
}

/// Authorized caller for alert read queries (browser session or scoped Bearer API token with `alerts:read`).
#[derive(Debug, Clone, Copy)]
pub enum AlertCaller {
    /// Authenticated human user (session or personal token owner), evaluated against live RBAC.
    User(Uuid),
    /// Organization-scoped API token already validated for `alerts:read` in the target organization.
    OrganizationToken,
    /// Project-scoped API token already validated for `alerts:read` on a single project.
    ProjectToken(Uuid),
}

#[derive(Debug, Clone, Copy)]
enum AlertVisibility {
    AllOrgProjects,
    UserProjects(Uuid),
}

#[derive(Debug)]
struct ResolvedAlertScope<'a> {
    organization: Organization,
    visibility: AlertVisibility,
    project_id: Option<Uuid>,
    project_qg_override: Option<String>,
    git_ref: Option<GitReference<'a>>,
    pr_number: Option<i32>,
    pillar: Option<AlertPillar>,
    severity: Option<QualityGateSeverity>,
    search_pattern: Option<String>,
}

#[derive(Debug, sqlx::FromRow)]
struct AlertJoinedRow {
    id: Uuid,
    organization_id: Uuid,
    organization_slug: String,
    project_id: Uuid,
    project_slug: String,
    project_name: String,
    tracked_branch_id: Option<Uuid>,
    tracked_branch_name: Option<String>,
    ref_kind: Option<GitRefKind>,
    pr_number: Option<i32>,
    fingerprint: String,
    pillar: String,
    rule_id: String,
    title: String,
    message: String,
    severity: String,
    file_path: String,
    start_line: i32,
    end_line: Option<i32>,
    start_column: Option<i32>,
    end_column: Option<i32>,
    engine: String,
    snippet: Option<String>,
    remediation_summary: Option<String>,
    fixed_version: Option<String>,
    reference_url: Option<String>,
    metadata_json: Value,
    presence: String,
    suppression_source: Option<String>,
    suppression_reason: Option<String>,
    first_seen_at: DateTime<Utc>,
    first_seen_commit: String,
    last_seen_at: DateTime<Utc>,
    last_seen_commit: String,
    reopened_count: i32,
    fixed_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    td_id: Option<Uuid>,
    td_decision: Option<String>,
    td_reason: Option<String>,
    td_expires_at: Option<DateTime<Utc>>,
    td_actor_user_id: Option<Uuid>,
    td_actor_label: Option<String>,
    td_is_active: Option<bool>,
    td_created_at: Option<DateTime<Utc>>,
    td_updated_at: Option<DateTime<Utc>>,
}

#[derive(Debug, sqlx::FromRow)]
struct BucketCountsRow {
    open: i64,
    suppressed: i64,
    triaged: i64,
    fixed: i64,
}

#[derive(Debug, sqlx::FromRow)]
struct LatestScanRow {
    id: Uuid,
    commit_sha: String,
    status: String,
}

#[derive(Debug, sqlx::FromRow)]
struct SecurityGateCountRow {
    project_id: Uuid,
    pillar: String,
    severity: String,
    count: i64,
}

struct ParsedAlertMeta {
    pillar: AlertPillar,
    severity: QualityGateSeverity,
    presence: PresenceState,
    bucket: EffectiveAlertBucket,
    suppression: Option<CodeSuppressionInfo>,
    active_triage: Option<TriageDecisionResponse>,
}

#[derive(Debug, sqlx::FromRow)]
struct AlertEventDbRow {
    id: Uuid,
    alert_id: Uuid,
    scan_run_id: Option<Uuid>,
    actor_user_id: Option<Uuid>,
    actor_label: String,
    event_type: String,
    details_json: Value,
    created_at: DateTime<Utc>,
}

/// Queries filtered, paginated, RBAC-scoped `Alert`s for a human user along with left-rail bucket
/// counts and live Security Gate status.
pub async fn query_alerts(
    pool: &PgPool,
    organization: Organization,
    user_id: Uuid,
    options: AlertQueryOptions,
) -> ApiResult<AlertListResponse> {
    query_alerts_for_caller(pool, organization, AlertCaller::User(user_id), options).await
}

async fn resolve_caller_alert_visibility(
    pool: &PgPool,
    organization_id: Uuid,
    caller: AlertCaller,
    requested_project: Option<&str>,
) -> ApiResult<(AlertVisibility, Option<Uuid>, Option<String>)> {
    match caller {
        AlertCaller::User(user_id) => {
            let org_role = effective_org_role(pool, user_id, organization_id).await?;
            if org_role.is_none() && !has_any_access_to_org(pool, user_id, organization_id).await? {
                return Err(ApiError::forbidden(
                    "not authorized to access alerts in this organization",
                ));
            }
            let (project_id, project_qg_override) = if let Some(project_ref) = requested_project {
                let project = find_project(pool, organization_id, project_ref).await?;
                require_project_role(pool, user_id, organization_id, project.id, RbacRole::Viewer)
                    .await?;
                (Some(project.id), project.quality_gate_min_severity)
            } else {
                (None, None)
            };
            let visibility = if org_role.is_some() {
                AlertVisibility::AllOrgProjects
            } else {
                AlertVisibility::UserProjects(user_id)
            };
            Ok((visibility, project_id, project_qg_override))
        }
        AlertCaller::OrganizationToken => {
            let (project_id, project_qg_override) = if let Some(project_ref) = requested_project {
                let project = find_project(pool, organization_id, project_ref).await?;
                (Some(project.id), project.quality_gate_min_severity)
            } else {
                (None, None)
            };
            Ok((
                AlertVisibility::AllOrgProjects,
                project_id,
                project_qg_override,
            ))
        }
        AlertCaller::ProjectToken(bound_project_id) => {
            // Load the token's own project first so mismatched slugs return 403 without leaking
            // whether other project slugs exist in the organization.
            let bound_project: Option<(Uuid, String, Option<String>)> = sqlx::query_as(
                "SELECT id, slug, quality_gate_min_severity
                 FROM projects
                 WHERE id = $1 AND organization_id = $2",
            )
            .bind(bound_project_id)
            .bind(organization_id)
            .fetch_optional(pool)
            .await?;

            let Some((pid, slug, qg_override)) = bound_project else {
                return Err(ApiError::forbidden(
                    "API token is not authorized for this project",
                ));
            };

            if let Some(project_ref) = requested_project {
                let matches_bound =
                    project_ref == slug || Uuid::parse_str(project_ref).is_ok_and(|u| u == pid);
                if !matches_bound {
                    return Err(ApiError::forbidden(
                        "API token is not authorized for this project",
                    ));
                }
            }

            Ok((AlertVisibility::AllOrgProjects, Some(pid), qg_override))
        }
    }
}

/// Queries filtered, paginated `Alert`s for a human user or a scoped API token carrying `alerts:read`.
pub async fn query_alerts_for_caller(
    pool: &PgPool,
    organization: Organization,
    caller: AlertCaller,
    options: AlertQueryOptions,
) -> ApiResult<AlertListResponse> {
    if (options.branch.is_some() && options.pr_number.is_some())
        || (options.git_ref.is_some() && (options.branch.is_some() || options.pr_number.is_some()))
    {
        return Err(ApiError::bad_request(
            "choose at most one of 'ref', 'branch' and 'pr_number'",
        ));
    }
    if let Some(pr) = options.pr_number {
        if pr <= 0 {
            return Err(ApiError::bad_request(
                "pr_number must be a positive integer",
            ));
        }
    }

    let (visibility, project_id, project_qg_override) =
        resolve_caller_alert_visibility(pool, organization.id, caller, options.project.as_deref())
            .await?;

    let limit = options.limit.clamp(1, MAX_ALERT_PAGE_LIMIT);
    let offset = options.offset.max(0);
    let search_pattern = options
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(escape_ilike_pattern);
    let git_ref = if let Some(raw) = options.git_ref.as_deref() {
        Some(GitReference::parse_qualified(raw)?)
    } else {
        options
            .branch
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|name| GitReference::new(GitRefKind::Branch, name))
            .transpose()?
    };

    let scope = ResolvedAlertScope {
        organization,
        visibility,
        project_id,
        project_qg_override,
        git_ref,
        pr_number: options.pr_number,
        pillar: options.pillar,
        severity: options.severity,
        search_pattern,
    };

    let bucket_counts = compute_bucket_counts(pool, &scope).await?;
    let total = match options.bucket {
        AlertBucketFilter::Open => bucket_counts.open,
        AlertBucketFilter::Suppressed => bucket_counts.suppressed,
        AlertBucketFilter::Triaged => bucket_counts.triaged,
        AlertBucketFilter::Fixed => bucket_counts.fixed,
        AlertBucketFilter::All => bucket_counts.all,
    };

    let rows = fetch_alert_page(pool, &scope, options.bucket, limit, offset).await?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        items.push(row.into_summary()?);
    }

    let quality_gate = compute_quality_gate_overview(pool, &scope).await?;

    Ok(AlertListResponse {
        items,
        total,
        limit,
        offset,
        bucket_counts,
        quality_gate,
    })
}

/// Fetches the complete `Alert` detail (including redacted snippet, active triage, Git suppression,
/// and ordered append-only `AlertEvent` timeline) enforcing `>= Viewer` RBAC on the owning project.
pub async fn get_alert_detail(
    pool: &PgPool,
    alert_id: Uuid,
    user_id: Uuid,
) -> ApiResult<AlertDetailResponse> {
    let row = fetch_alert_joined_by_id(pool, alert_id)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("alert '{alert_id}' not found")))?;

    require_project_role(
        pool,
        user_id,
        row.organization_id,
        row.project_id,
        RbacRole::Viewer,
    )
    .await?;

    let events = fetch_alert_events(pool, alert_id).await?;
    let scm_link = fetch_project_scm_link(pool, row.project_id).await?;
    row.into_detail(events, scm_link.as_ref())
}

/// Fetches the complete `Alert` detail for an authenticated Bearer API token carrying `alerts:read`.
pub async fn get_alert_detail_for_token(
    pool: &PgPool,
    alert_id: Uuid,
    token: &crate::auth::token::AuthenticatedApiToken,
) -> ApiResult<AlertDetailResponse> {
    if !token.has_permission(crate::auth::token::ApiTokenPermission::AlertsRead) {
        return Err(ApiError::forbidden(
            "API token lacks required permission 'alerts:read'",
        ));
    }

    let row = fetch_alert_joined_by_id(pool, alert_id)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("alert '{alert_id}' not found")))?;

    token
        .authorize_project_action(
            pool,
            row.organization_id,
            row.project_id,
            crate::auth::token::ApiTokenPermission::AlertsRead,
            RbacRole::Viewer,
        )
        .await?;

    let events = fetch_alert_events(pool, alert_id).await?;
    let scm_link = fetch_project_scm_link(pool, row.project_id).await?;
    row.into_detail(events, scm_link.as_ref())
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct ProjectScmLinkRow {
    subpath: Option<String>,
    default_branch: String,
    scm_provider: Option<String>,
    scm_repo_full_name: Option<String>,
    gh_repo_full_name: Option<String>,
    gh_api_base_url: Option<String>,
    gl_path_with_namespace: Option<String>,
    gl_base_url: Option<String>,
}

async fn fetch_project_scm_link(
    pool: &PgPool,
    project_id: Uuid,
) -> ApiResult<Option<ProjectScmLinkRow>> {
    let row: Option<ProjectScmLinkRow> = sqlx::query_as(
        "SELECT p.subpath,
                p.default_branch,
                p.scm_provider,
                p.scm_repo_full_name,
                ghl.repo_full_name AS gh_repo_full_name,
                ghi.api_base_url AS gh_api_base_url,
                gll.path_with_namespace AS gl_path_with_namespace,
                glc.base_url AS gl_base_url
         FROM projects p
         LEFT JOIN github_project_links ghl ON ghl.project_id = p.id
         LEFT JOIN github_installations ghi ON ghi.id = ghl.installation_id
         LEFT JOIN gitlab_project_links gll ON gll.project_id = p.id
         LEFT JOIN gitlab_connections glc ON glc.id = gll.connection_id
         WHERE p.id = $1",
    )
    .bind(project_id)
    .fetch_optional(pool)
    .await?;

    Ok(row)
}

fn is_valid_http_base(url: &str) -> bool {
    url.starts_with("https://") || url.starts_with("http://")
}

fn github_api_to_web_base(api_base_url: &str) -> Option<String> {
    let trimmed = api_base_url.trim().trim_end_matches('/');
    if !is_valid_http_base(trimmed) {
        return None;
    }
    if trimmed.eq_ignore_ascii_case("https://api.github.com") {
        return Some("https://github.com".to_string());
    }
    if let Some(prefix) = trimmed.strip_suffix("/api/v3") {
        if is_valid_http_base(prefix) {
            return Some(prefix.trim_end_matches('/').to_string());
        }
    }
    Some(trimmed.to_string())
}

fn gitlab_web_base(base_url: &str) -> Option<String> {
    let trimmed = base_url.trim().trim_end_matches('/');
    if !is_valid_http_base(trimmed) {
        return None;
    }
    if let Some(prefix) = trimmed.strip_suffix("/api/v4") {
        if is_valid_http_base(prefix) {
            return Some(prefix.trim_end_matches('/').to_string());
        }
    }
    Some(trimmed.to_string())
}

fn is_git_commit_sha(raw: &str) -> bool {
    let trimmed = raw.trim();
    (7..=64).contains(&trimmed.len()) && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

fn encode_url_path_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.as_bytes() {
        let is_unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if is_unreserved {
            out.push(char::from(*byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn encode_slash_delimited(path: &str) -> Option<String> {
    let mut encoded = Vec::new();
    for raw_seg in path.replace('\\', "/").split('/') {
        let seg = raw_seg.trim();
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        encoded.push(encode_url_path_segment(seg));
    }
    (!encoded.is_empty()).then(|| encoded.join("/"))
}

fn join_repo_file_path(subpath: Option<&str>, file_path: &str) -> Option<String> {
    let normalized_file = file_path
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string();
    let combined = match subpath
        .map(|s| s.replace('\\', "/"))
        .map(|s| s.trim_matches('/').to_string())
        .filter(|s| !s.is_empty())
    {
        Some(sub) => {
            if normalized_file == sub || normalized_file.starts_with(&format!("{sub}/")) {
                normalized_file
            } else if normalized_file.is_empty() {
                sub
            } else {
                format!("{sub}/{normalized_file}")
            }
        }
        None => normalized_file,
    };
    encode_slash_delimited(&combined)
}

#[derive(Clone, Copy)]
struct ScmFindingContext<'a> {
    pillar: AlertPillar,
    metadata: &'a Value,
    ref_kind: Option<GitRefKind>,
}

fn resolve_scm_file_link(
    link: &ProjectScmLinkRow,
    file_path: &str,
    start_line: i32,
    end_line: Option<i32>,
    last_seen_commit: &str,
    tracked_branch_name: Option<&str>,
    finding: ScmFindingContext<'_>,
) -> (Option<String>, Option<String>) {
    let target: Option<(&'static str, String, &str)> =
        if let (Some(repo), Some(api_base)) = (&link.gh_repo_full_name, &link.gh_api_base_url) {
            github_api_to_web_base(api_base).map(|base| ("github", base, repo.as_str()))
        } else if let (Some(path_ns), Some(base_url)) =
            (&link.gl_path_with_namespace, &link.gl_base_url)
        {
            gitlab_web_base(base_url).map(|base| ("gitlab", base, path_ns.as_str()))
        } else if let (Some(provider), Some(repo)) = (
            link.scm_provider.as_deref(),
            link.scm_repo_full_name.as_deref(),
        ) {
            match provider.trim().to_ascii_lowercase().as_str() {
                "github" => Some(("github", "https://github.com".to_string(), repo)),
                "gitlab" => Some(("gitlab", "https://gitlab.com".to_string(), repo)),
                _ => None,
            }
        } else {
            None
        };

    let Some((provider, web_base, repo_path)) = target else {
        return (None, None);
    };

    let Some(encoded_repo) = encode_slash_delimited(repo_path) else {
        return (Some(provider.to_string()), None);
    };

    let finding_commit = if finding.pillar == AlertPillar::Secrets {
        finding.metadata.get("commit").and_then(Value::as_str)
    } else {
        None
    };
    let finding_commit_was_redacted = finding_commit
        .is_some_and(|commit| is_already_redacted(commit) || commit.contains("REDACTED"));
    let raw_ref = finding_commit
        .map(str::trim)
        .filter(|commit| is_git_commit_sha(commit))
        .or_else(|| is_git_commit_sha(last_seen_commit).then_some(last_seen_commit.trim()))
        .or_else(|| {
            tracked_branch_name
                .map(str::trim)
                .filter(|branch| !branch.is_empty())
        })
        .unwrap_or(link.default_branch.trim());
    let Some(encoded_file) = join_repo_file_path(link.subpath.as_deref(), file_path) else {
        return (Some(provider.to_string()), None);
    };

    if finding_commit_was_redacted {
        // Never restore a scrubbed SHA; browse the file's history on the tracked ref instead.
        let tracked_ref = tracked_branch_name
            .map(str::trim)
            .filter(|branch| !branch.is_empty());
        let (history_ref, ref_type) = match tracked_ref {
            Some(reference) => {
                if finding.ref_kind == Some(GitRefKind::Tag) {
                    (
                        reference.strip_prefix("refs/tags/").unwrap_or(reference),
                        "tags",
                    )
                } else {
                    (
                        reference.strip_prefix("refs/heads/").unwrap_or(reference),
                        "heads",
                    )
                }
            }
            None => (link.default_branch.trim(), "heads"),
        };
        let Some(encoded_history_ref) = encode_slash_delimited(history_ref) else {
            return (Some(provider.to_string()), None);
        };
        let history_url = if provider == "gitlab" {
            format!(
                "{web_base}/{encoded_repo}/-/commits/{encoded_history_ref}/{encoded_file}?ref_type={ref_type}"
            )
        } else {
            format!("{web_base}/{encoded_repo}/commits/{encoded_history_ref}/{encoded_file}")
        };
        return (Some(provider.to_string()), Some(history_url));
    }

    let Some(encoded_ref) = encode_slash_delimited(raw_ref) else {
        return (Some(provider.to_string()), None);
    };
    let line_anchor = if start_line > 0 {
        let valid_end = end_line.filter(|&e| e > start_line);
        match (provider, valid_end) {
            ("github", Some(end)) => format!("#L{start_line}-L{end}"),
            ("gitlab", Some(end)) => format!("#L{start_line}-{end}"),
            (_, _) => format!("#L{start_line}"),
        }
    } else {
        String::new()
    };

    let blob_prefix = if provider == "gitlab" {
        "/-/blob"
    } else {
        "/blob"
    };

    let url =
        format!("{web_base}/{encoded_repo}{blob_prefix}/{encoded_ref}/{encoded_file}{line_anchor}");
    (Some(provider.to_string()), Some(url))
}

async fn fetch_alert_joined_by_id(
    pool: &PgPool,
    alert_id: Uuid,
) -> ApiResult<Option<AlertJoinedRow>> {
    let row: Option<AlertJoinedRow> = sqlx::query_as(
        "SELECT a.id,
                p.organization_id,
                o.slug AS organization_slug,
                a.project_id,
                p.slug AS project_slug,
                p.name AS project_name,
                a.tracked_branch_id,
                tb.name AS tracked_branch_name,
                tb.ref_kind,
                a.pr_number,
                a.fingerprint,
                a.pillar,
                a.rule_id,
                a.title,
                a.message,
                a.severity,
                a.file_path,
                a.start_line,
                a.end_line,
                a.start_column,
                a.end_column,
                a.engine,
                a.snippet,
                a.remediation_summary,
                a.fixed_version,
                a.reference_url,
                a.metadata_json,
                a.presence,
                a.suppression_source,
                a.suppression_reason,
                a.first_seen_at,
                a.first_seen_commit,
                a.last_seen_at,
                a.last_seen_commit,
                a.reopened_count,
                a.fixed_at,
                a.created_at,
                a.updated_at,
                td.id AS td_id,
                td.decision AS td_decision,
                td.reason AS td_reason,
                td.expires_at AS td_expires_at,
                td.actor_user_id AS td_actor_user_id,
                td.actor_label AS td_actor_label,
                td.is_active AS td_is_active,
                td.created_at AS td_created_at,
                td.updated_at AS td_updated_at
         FROM alerts a
         JOIN projects p ON p.id = a.project_id
         JOIN organizations o ON o.id = p.organization_id
         LEFT JOIN tracked_branches tb ON tb.id = a.tracked_branch_id
         LEFT JOIN triage_decisions td
             ON td.project_id = a.project_id
            AND td.fingerprint = a.fingerprint
            AND td.is_active = TRUE
            AND (td.expires_at IS NULL OR td.expires_at > now())
         WHERE a.id = $1",
    )
    .bind(alert_id)
    .fetch_optional(pool)
    .await?;

    Ok(row)
}

async fn fetch_alert_events(pool: &PgPool, alert_id: Uuid) -> ApiResult<Vec<AlertEventResponse>> {
    let rows: Vec<AlertEventDbRow> = sqlx::query_as(
        "SELECT id, alert_id, scan_run_id, actor_user_id, actor_label,
                event_type, details_json, created_at
         FROM alert_events
         WHERE alert_id = $1
         ORDER BY created_at ASC, id ASC",
    )
    .bind(alert_id)
    .fetch_all(pool)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row.into_response()?);
    }
    Ok(out)
}

async fn compute_bucket_counts(
    pool: &PgPool,
    scope: &ResolvedAlertScope<'_>,
) -> ApiResult<AlertBucketCounts> {
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
        "SELECT
            COUNT(*) FILTER (WHERE bucket = 'open') AS open,
            COUNT(*) FILTER (WHERE bucket = 'suppressed') AS suppressed,
            COUNT(*) FILTER (WHERE bucket = 'triaged') AS triaged,
            COUNT(*) FILTER (WHERE bucket = 'fixed') AS fixed
         FROM (
            SELECT CASE
                WHEN a.presence = 'fixed' THEN 'fixed'
                WHEN td.id IS NOT NULL THEN 'triaged'
                WHEN a.presence = 'suppressed_in_code' THEN 'suppressed'
                ELSE 'open'
            END AS bucket
            FROM alerts a
            JOIN projects p ON p.id = a.project_id
            LEFT JOIN tracked_branches tb ON tb.id = a.tracked_branch_id
            LEFT JOIN triage_decisions td
                ON td.project_id = a.project_id
               AND td.fingerprint = a.fingerprint
               AND td.is_active = TRUE
               AND (td.expires_at IS NULL OR td.expires_at > now())
            WHERE p.organization_id = ",
    );
    qb.push_bind(scope.organization.id);
    push_scope_where(&mut qb, scope);
    qb.push(") sub");

    let row: BucketCountsRow = qb.build_query_as().fetch_one(pool).await?;
    let all = row.open + row.suppressed + row.triaged + row.fixed;

    Ok(AlertBucketCounts {
        open: row.open,
        suppressed: row.suppressed,
        triaged: row.triaged,
        fixed: row.fixed,
        all,
    })
}

async fn fetch_alert_page(
    pool: &PgPool,
    scope: &ResolvedAlertScope<'_>,
    bucket: AlertBucketFilter,
    limit: i64,
    offset: i64,
) -> ApiResult<Vec<AlertJoinedRow>> {
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
        "SELECT a.id,
                p.organization_id,
                o.slug AS organization_slug,
                a.project_id,
                p.slug AS project_slug,
                p.name AS project_name,
                a.tracked_branch_id,
                tb.name AS tracked_branch_name,
                tb.ref_kind,
                a.pr_number,
                a.fingerprint,
                a.pillar,
                a.rule_id,
                a.title,
                a.message,
                a.severity,
                a.file_path,
                a.start_line,
                a.end_line,
                a.start_column,
                a.end_column,
                a.engine,
                a.snippet,
                a.remediation_summary,
                a.fixed_version,
                a.reference_url,
                a.metadata_json,
                a.presence,
                a.suppression_source,
                a.suppression_reason,
                a.first_seen_at,
                a.first_seen_commit,
                a.last_seen_at,
                a.last_seen_commit,
                a.reopened_count,
                a.fixed_at,
                a.created_at,
                a.updated_at,
                td.id AS td_id,
                td.decision AS td_decision,
                td.reason AS td_reason,
                td.expires_at AS td_expires_at,
                td.actor_user_id AS td_actor_user_id,
                td.actor_label AS td_actor_label,
                td.is_active AS td_is_active,
                td.created_at AS td_created_at,
                td.updated_at AS td_updated_at
         FROM alerts a
         JOIN projects p ON p.id = a.project_id
         JOIN organizations o ON o.id = p.organization_id
         LEFT JOIN tracked_branches tb ON tb.id = a.tracked_branch_id
         LEFT JOIN triage_decisions td
             ON td.project_id = a.project_id
            AND td.fingerprint = a.fingerprint
            AND td.is_active = TRUE
            AND (td.expires_at IS NULL OR td.expires_at > now())
         WHERE p.organization_id = ",
    );
    qb.push_bind(scope.organization.id);
    push_scope_where(&mut qb, scope);

    match bucket {
        AlertBucketFilter::All => {}
        AlertBucketFilter::Fixed => {
            qb.push(" AND a.presence = 'fixed'");
        }
        AlertBucketFilter::Triaged => {
            qb.push(" AND a.presence <> 'fixed' AND td.id IS NOT NULL");
        }
        AlertBucketFilter::Suppressed => {
            qb.push(" AND a.presence = 'suppressed_in_code' AND td.id IS NULL");
        }
        AlertBucketFilter::Open => {
            qb.push(" AND a.presence = 'open' AND td.id IS NULL");
        }
    }

    qb.push(
        " ORDER BY CASE a.severity
                WHEN 'critical' THEN 5
                WHEN 'high' THEN 4
                WHEN 'medium' THEN 3
                WHEN 'low' THEN 2
                ELSE 1
            END DESC,
            a.last_seen_at DESC,
            a.id DESC
          LIMIT ",
    );
    qb.push_bind(limit);
    qb.push(" OFFSET ");
    qb.push_bind(offset);

    let rows: Vec<AlertJoinedRow> = qb.build_query_as().fetch_all(pool).await?;
    Ok(rows)
}

fn push_scope_where(qb: &mut QueryBuilder<Postgres>, scope: &ResolvedAlertScope<'_>) {
    push_project_and_reference_scope(qb, scope);

    if let Some(pillar) = scope.pillar {
        qb.push(" AND a.pillar = ");
        qb.push_bind(pillar.as_str().to_string());
    }

    if let Some(severity) = scope.severity {
        qb.push(" AND a.severity = ");
        qb.push_bind(severity.as_str().to_string());
    }

    if let Some(ref pattern) = scope.search_pattern {
        qb.push(" AND (a.rule_id ILIKE ");
        qb.push_bind(pattern.clone());
        qb.push(" ESCAPE '\\' OR a.title ILIKE ");
        qb.push_bind(pattern.clone());
        qb.push(" ESCAPE '\\' OR a.message ILIKE ");
        qb.push_bind(pattern.clone());
        qb.push(" ESCAPE '\\' OR a.file_path ILIKE ");
        qb.push_bind(pattern.clone());
        qb.push(" ESCAPE '\\' OR a.metadata_json::text ILIKE ");
        qb.push_bind(pattern.clone());
        qb.push(" ESCAPE '\\')");
    }
}

async fn compute_quality_gate_overview(
    pool: &PgPool,
    scope: &ResolvedAlertScope<'_>,
) -> ApiResult<Option<QualityGateOverview>> {
    let min_sev_str = scope
        .project_qg_override
        .as_deref()
        .unwrap_or(&scope.organization.quality_gate_min_severity);
    let min_severity = QualityGateSeverity::from_str(min_sev_str).map_err(ApiError::internal)?;

    let mut counts_qb: QueryBuilder<Postgres> = QueryBuilder::new(
        "SELECT a.project_id, a.pillar, a.severity, COUNT(*) AS count
         FROM alerts a
         JOIN projects p ON p.id = a.project_id
         LEFT JOIN tracked_branches tb ON tb.id = a.tracked_branch_id
         LEFT JOIN triage_decisions td
             ON td.project_id = a.project_id
            AND td.fingerprint = a.fingerprint
            AND td.is_active = TRUE
            AND (td.expires_at IS NULL OR td.expires_at > now())
         WHERE p.organization_id = ",
    );
    counts_qb.push_bind(scope.organization.id);
    push_project_and_reference_scope(&mut counts_qb, scope);
    counts_qb.push(
        " AND a.presence = 'open'
          AND td.id IS NULL
         GROUP BY a.project_id, a.pillar, a.severity",
    );
    let count_rows: Vec<SecurityGateCountRow> = counts_qb.build_query_as().fetch_all(pool).await?;

    let mut project_ids: BTreeSet<Uuid> = count_rows.iter().map(|row| row.project_id).collect();
    if let Some(project_id) = scope.project_id {
        project_ids.insert(project_id);
    }
    let project_ids: Vec<Uuid> = project_ids.into_iter().collect();
    let mut connection = pool.acquire().await?;
    let gates = load_effective_security_gates_for_projects(
        &mut connection,
        scope.organization.id,
        &project_ids,
    )
    .await?;

    let mut counts_by_project = HashMap::<Uuid, Vec<SecurityGateFindingCount>>::new();
    for row in count_rows {
        let pillar = SecurityGatePillar::from_str(&row.pillar).map_err(ApiError::internal)?;
        let severity = QualityGateSeverity::from_str(&row.severity).map_err(ApiError::internal)?;
        counts_by_project
            .entry(row.project_id)
            .or_default()
            .push(SecurityGateFindingCount {
                pillar,
                severity,
                count: row.count,
            });
    }

    let blocking_alerts = gates.iter().fold(0_i64, |total, (project_id, gate)| {
        let evaluation = evaluate_security_gate_expression(
            &gate.expression,
            counts_by_project.get(project_id).map_or(&[], Vec::as_slice),
        );
        total.saturating_add(evaluation.blocking_alerts)
    });
    let gate_name = scope
        .project_id
        .map(|project_id| {
            gates
                .get(&project_id)
                .map(|gate| gate.name.clone())
                .ok_or_else(|| ApiError::internal("project Security Gate could not be loaded"))
        })
        .transpose()?;
    let latest_scan = fetch_latest_scan_in_scope(pool, scope).await?;

    let status = if blocking_alerts > 0 {
        QualityGateStatus::Fail
    } else if let Some(ref scan) = latest_scan {
        if scan.status == "completed" {
            QualityGateStatus::Pass
        } else {
            QualityGateStatus::Pending
        }
    } else {
        QualityGateStatus::Pending
    };

    Ok(Some(QualityGateOverview {
        status,
        gate_name,
        min_severity,
        blocking_alerts,
        pr_number: scope.pr_number,
        latest_scan_run_id: latest_scan.as_ref().map(|s| s.id),
        latest_commit_sha: latest_scan.map(|s| s.commit_sha),
    }))
}

async fn fetch_latest_scan_in_scope(
    pool: &PgPool,
    scope: &ResolvedAlertScope<'_>,
) -> ApiResult<Option<LatestScanRow>> {
    let mut scan_qb: QueryBuilder<Postgres> = QueryBuilder::new(
        "SELECT sr.id, sr.commit_sha, sr.status
         FROM scan_runs sr
         JOIN projects p ON p.id = sr.project_id
         LEFT JOIN tracked_branches tb ON tb.id = sr.tracked_branch_id
         WHERE p.organization_id = ",
    );
    scan_qb.push_bind(scope.organization.id);
    if let Some(project_id) = scope.project_id {
        scan_qb.push(" AND sr.project_id = ");
        scan_qb.push_bind(project_id);
    } else if let AlertVisibility::UserProjects(user_id) = scope.visibility {
        scan_qb.push(
            " AND (
                EXISTS (
                    SELECT 1 FROM project_members pm
                    WHERE pm.project_id = p.id AND pm.user_id = ",
        );
        scan_qb.push_bind(user_id);
        scan_qb.push(
            "   )
                OR EXISTS (
                    SELECT 1 FROM team_project_roles tpr
                    JOIN team_members tm ON tm.team_id = tpr.team_id
                    WHERE tpr.project_id = p.id AND tm.user_id = ",
        );
        scan_qb.push_bind(user_id);
        scan_qb.push("   ))");
    }
    if let Some(pr_number) = scope.pr_number {
        scan_qb.push(" AND sr.pr_number = ");
        scan_qb.push_bind(pr_number);
    } else {
        scan_qb.push(" AND sr.pr_number IS NULL");
        push_git_ref_filter(&mut scan_qb, scope.git_ref.as_ref());
    }
    scan_qb.push(" ORDER BY sr.created_at DESC, sr.id DESC LIMIT 1");

    let row: Option<LatestScanRow> = scan_qb.build_query_as().fetch_optional(pool).await?;
    Ok(row)
}

fn push_project_and_reference_scope(
    qb: &mut QueryBuilder<Postgres>,
    scope: &ResolvedAlertScope<'_>,
) {
    if let Some(project_id) = scope.project_id {
        qb.push(" AND a.project_id = ");
        qb.push_bind(project_id);
    } else if let AlertVisibility::UserProjects(user_id) = scope.visibility {
        qb.push(
            " AND (
                EXISTS (
                    SELECT 1 FROM project_members pm
                    WHERE pm.project_id = p.id AND pm.user_id = ",
        );
        qb.push_bind(user_id);
        qb.push(
            "   )
                OR EXISTS (
                    SELECT 1 FROM team_project_roles tpr
                    JOIN team_members tm ON tm.team_id = tpr.team_id
                    WHERE tpr.project_id = p.id AND tm.user_id = ",
        );
        qb.push_bind(user_id);
        qb.push("   ))");
    }

    if let Some(pr_number) = scope.pr_number {
        qb.push(" AND a.tracked_branch_id IS NULL AND a.pr_number = ");
        qb.push_bind(pr_number);
    } else {
        qb.push(" AND a.tracked_branch_id IS NOT NULL AND a.pr_number IS NULL");
        push_git_ref_filter(qb, scope.git_ref.as_ref());
    }
}

fn push_git_ref_filter(qb: &mut QueryBuilder<Postgres>, git_ref: Option<&GitReference<'_>>) {
    if let Some(reference) = git_ref {
        qb.push(" AND tb.ref_kind = ")
            .push_bind(reference.kind.as_str());
        qb.push(" AND tb.name = ")
            .push_bind(reference.name.to_owned());
    }
}

fn escape_ilike_pattern(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('%');
    for ch in raw.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out.push('%');
    out
}

impl AlertJoinedRow {
    fn parse_shared(&self) -> ApiResult<ParsedAlertMeta> {
        let pillar = AlertPillar::from_str(&self.pillar).map_err(ApiError::internal)?;
        let severity = QualityGateSeverity::from_str(&self.severity).map_err(ApiError::internal)?;
        let presence = PresenceState::from_str(&self.presence).map_err(ApiError::internal)?;

        let active_triage = if let (
            Some(id),
            Some(decision_str),
            Some(reason),
            Some(actor_label),
            Some(is_active),
            Some(created_at),
            Some(updated_at),
        ) = (
            self.td_id,
            self.td_decision.as_deref(),
            self.td_reason.clone(),
            self.td_actor_label.clone(),
            self.td_is_active,
            self.td_created_at,
            self.td_updated_at,
        ) {
            let decision =
                TriageDecisionKind::from_str(decision_str).map_err(ApiError::internal)?;
            Some(TriageDecisionResponse {
                id,
                project_id: self.project_id,
                fingerprint: self.fingerprint.clone(),
                decision,
                reason,
                expires_at: self.td_expires_at,
                actor_user_id: self.td_actor_user_id,
                actor_label,
                is_active,
                created_at,
                updated_at,
            })
        } else {
            None
        };

        let bucket = effective_bucket(presence, active_triage.as_ref().map(|t| t.decision));

        let suppression = self
            .suppression_source
            .clone()
            .map(|source| CodeSuppressionInfo {
                source,
                reason: self.suppression_reason.clone(),
            });

        Ok(ParsedAlertMeta {
            pillar,
            severity,
            presence,
            bucket,
            suppression,
            active_triage,
        })
    }

    fn into_summary(self) -> ApiResult<AlertSummary> {
        let meta = self.parse_shared()?;
        let git_ref = self
            .ref_kind
            .zip(self.tracked_branch_name.as_deref())
            .map(|(kind, name)| kind.qualify(name));
        let is_tag = self.ref_kind == Some(GitRefKind::Tag);

        Ok(AlertSummary {
            id: self.id,
            organization_id: self.organization_id,
            project_id: self.project_id,
            project_slug: self.project_slug,
            project_name: self.project_name,
            tracked_branch_id: if is_tag { None } else { self.tracked_branch_id },
            tracked_branch_name: if is_tag {
                None
            } else {
                self.tracked_branch_name
            },
            git_ref,
            pr_number: self.pr_number,
            fingerprint: self.fingerprint,
            pillar: meta.pillar,
            rule_id: self.rule_id,
            title: self.title,
            message: self.message,
            severity: meta.severity,
            file_path: self.file_path,
            start_line: self.start_line,
            end_line: self.end_line,
            engine: self.engine,
            fixed_version: self.fixed_version,
            metadata: self.metadata_json,
            presence: meta.presence,
            bucket: meta.bucket,
            suppression: meta.suppression,
            active_triage: meta.active_triage,
            first_seen_at: self.first_seen_at,
            last_seen_at: self.last_seen_at,
            reopened_count: self.reopened_count,
            fixed_at: self.fixed_at,
        })
    }

    fn into_detail(
        self,
        events: Vec<AlertEventResponse>,
        scm_link: Option<&ProjectScmLinkRow>,
    ) -> ApiResult<AlertDetailResponse> {
        let meta = self.parse_shared()?;
        let git_ref = self
            .ref_kind
            .zip(self.tracked_branch_name.as_deref())
            .map(|(kind, name)| kind.qualify(name));
        let is_tag = self.ref_kind == Some(GitRefKind::Tag);
        let (scm_provider, scm_file_url) = scm_link.map_or((None, None), |link| {
            resolve_scm_file_link(
                link,
                &self.file_path,
                self.start_line,
                self.end_line,
                &self.last_seen_commit,
                if is_tag {
                    git_ref.as_deref()
                } else {
                    self.tracked_branch_name.as_deref()
                },
                ScmFindingContext {
                    pillar: meta.pillar,
                    metadata: &self.metadata_json,
                    ref_kind: self.ref_kind,
                },
            )
        });

        Ok(AlertDetailResponse {
            id: self.id,
            organization_id: self.organization_id,
            organization_slug: self.organization_slug,
            project_id: self.project_id,
            project_slug: self.project_slug,
            project_name: self.project_name,
            tracked_branch_id: if is_tag { None } else { self.tracked_branch_id },
            tracked_branch_name: if is_tag {
                None
            } else {
                self.tracked_branch_name
            },
            git_ref,
            pr_number: self.pr_number,
            fingerprint: self.fingerprint,
            pillar: meta.pillar,
            rule_id: self.rule_id,
            title: self.title,
            message: self.message,
            severity: meta.severity,
            file_path: self.file_path,
            start_line: self.start_line,
            end_line: self.end_line,
            start_column: self.start_column,
            end_column: self.end_column,
            engine: self.engine,
            snippet: self.snippet,
            remediation_summary: self.remediation_summary,
            fixed_version: self.fixed_version,
            reference_url: self.reference_url,
            scm_provider,
            scm_file_url,
            metadata: self.metadata_json,
            presence: meta.presence,
            bucket: meta.bucket,
            suppression: meta.suppression,
            active_triage: meta.active_triage,
            first_seen_at: self.first_seen_at,
            first_seen_commit: self.first_seen_commit,
            last_seen_at: self.last_seen_at,
            last_seen_commit: self.last_seen_commit,
            reopened_count: self.reopened_count,
            fixed_at: self.fixed_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
            events,
        })
    }
}

impl AlertEventDbRow {
    fn into_response(self) -> ApiResult<AlertEventResponse> {
        let event_type = AlertEventType::from_str(&self.event_type).map_err(ApiError::internal)?;
        Ok(AlertEventResponse {
            id: self.id,
            alert_id: self.alert_id,
            scan_run_id: self.scan_run_id,
            actor_user_id: self.actor_user_id,
            actor_label: self.actor_label,
            event_type,
            details: self.details_json,
            created_at: self.created_at,
        })
    }
}

/// Maximum length allowed for a human triage or reopen rationale.
pub const MAX_TRIAGE_REASON_LEN: usize = 2000;

/// Maximum length allowed for a collaborative alert comment body.
pub const MAX_COMMENT_BODY_LEN: usize = 4000;

/// Input for recording a `(Project, Fingerprint)` `TriageDecision`.
#[derive(Debug, Clone)]
pub struct TriageAlertInput {
    /// Canonical disposition (`false_positive`, `accepted_risk`, or `mitigated`).
    pub decision: TriageDecisionKind,
    /// Mandatory non-empty human justification.
    pub reason: String,
    /// Optional expiration timestamp (UTC), only valid for `accepted_risk` and must be in the future.
    pub expires_at: Option<DateTime<Utc>>,
}

/// Authenticated human actor context passed into triage/reopen/comment operations.
#[derive(Debug, Clone)]
pub struct TriageActor<'a> {
    /// Acting user UUID.
    pub user_id: Uuid,
    /// Human-readable actor label (typically normalized user email).
    pub actor_label: &'a str,
}

#[derive(Debug, sqlx::FromRow)]
struct AlertTargetContext {
    alert_id: Uuid,
    project_id: Uuid,
    project_slug: String,
    project_qg_min_severity: Option<String>,
    fingerprint: String,
    org_id: Uuid,
    org_slug: String,
    org_name: String,
    allow_developer_accepted_risk: bool,
    org_qg_min_severity: String,
    org_default_security_gate_id: Uuid,
    org_created_at: DateTime<Utc>,
    org_updated_at: DateTime<Utc>,
}

impl AlertTargetContext {
    fn organization(&self) -> Organization {
        Organization {
            id: self.org_id,
            slug: self.org_slug.clone(),
            name: self.org_name.clone(),
            allow_developer_accepted_risk: self.allow_developer_accepted_risk,
            quality_gate_min_severity: self.org_qg_min_severity.clone(),
            default_security_gate_id: self.org_default_security_gate_id,
            created_at: self.org_created_at,
            updated_at: self.org_updated_at,
        }
    }

    fn effective_qg_threshold(&self) -> QualityGateSeverity {
        let raw = self
            .project_qg_min_severity
            .as_deref()
            .unwrap_or(&self.org_qg_min_severity);
        QualityGateSeverity::from_str(raw).unwrap_or(QualityGateSeverity::High)
    }
}

#[derive(Debug, sqlx::FromRow)]
struct AffectedAlertScopeRow {
    id: Uuid,
    tracked_branch_id: Option<Uuid>,
    pr_number: Option<i32>,
}

async fn load_alert_target_context(pool: &PgPool, alert_id: Uuid) -> ApiResult<AlertTargetContext> {
    let ctx: Option<AlertTargetContext> = sqlx::query_as(
        "SELECT a.id AS alert_id,
                a.project_id,
                p.slug AS project_slug,
                p.quality_gate_min_severity AS project_qg_min_severity,
                a.fingerprint,
                o.id AS org_id,
                o.slug AS org_slug,
                o.name AS org_name,
                o.allow_developer_accepted_risk,
                o.quality_gate_min_severity AS org_qg_min_severity,
                o.default_security_gate_id AS org_default_security_gate_id,
                o.created_at AS org_created_at,
                o.updated_at AS org_updated_at
         FROM alerts a
         JOIN projects p ON p.id = a.project_id
         JOIN organizations o ON o.id = p.organization_id
         WHERE a.id = $1",
    )
    .bind(alert_id)
    .fetch_optional(pool)
    .await?;

    ctx.ok_or_else(|| ApiError::not_found(format!("alert '{alert_id}' not found")))
}

fn triage_advisory_lock_key(project_id: Uuid, fingerprint: &str) -> i64 {
    let mut hasher = Sha256::new();
    hasher.update(b"triage:");
    hasher.update(project_id.as_bytes());
    hasher.update(b"|");
    hasher.update(fingerprint.as_bytes());
    let digest = hasher.finalize();
    let bytes: [u8; 8] = digest[..8].try_into().expect("sha256 has 32 bytes");
    i64::from_be_bytes(bytes)
}

/// Records or replaces the active `(Project, Fingerprint)` `TriageDecision` for `alert_id`,
/// propagating immediately to every branch and PR delta sharing `(project_id, fingerprint)`,
/// recalculating affected Security Gates, and writing immutable `AlertEvent` + `AuditLog` entries.
#[allow(clippy::too_many_lines)]
pub async fn triage_alert(
    pool: &PgPool,
    alert_id: Uuid,
    actor: TriageActor<'_>,
    input: TriageAlertInput,
) -> ApiResult<AlertDetailResponse> {
    triage_alert_with_webhook_options(
        pool,
        alert_id,
        actor,
        input,
        None,
        crate::webhooks::DEFAULT_WEBHOOK_MAX_ATTEMPTS,
    )
    .await
}

/// Records a collaborative `(Project, Fingerprint)` `TriageDecision`, propagates across branches
/// and PRs, recalculates Security Gates, and enqueues matching `alert.triaged` outbound webhooks.
#[allow(clippy::too_many_lines)]
pub async fn triage_alert_with_webhook_options(
    pool: &PgPool,
    alert_id: Uuid,
    actor: TriageActor<'_>,
    input: TriageAlertInput,
    public_base_url: Option<&str>,
    webhook_max_attempts: i32,
) -> ApiResult<AlertDetailResponse> {
    let ctx = load_alert_target_context(pool, alert_id).await?;
    let org = ctx.organization();

    // Strict RBAC check first so Viewers and unauthorized users always get 403.
    let role = require_project_role(
        pool,
        actor.user_id,
        ctx.org_id,
        ctx.project_id,
        RbacRole::Developer,
    )
    .await?;

    if input.decision == TriageDecisionKind::AcceptedRisk && !can_triage_accepted_risk(&org, role) {
        return Err(ApiError::forbidden(
            "accepted_risk triage requires SecurityLead or Admin role unless enabled for Developers on the organization",
        ));
    }

    // Input validation.
    let reason = input.reason.trim();
    if reason.is_empty() {
        return Err(ApiError::bad_request("triage reason must not be empty"));
    }
    if reason.len() > MAX_TRIAGE_REASON_LEN {
        return Err(ApiError::bad_request(format!(
            "triage reason must not exceed {MAX_TRIAGE_REASON_LEN} characters"
        )));
    }

    let now = Utc::now();
    if let Some(exp) = input.expires_at {
        if input.decision != TriageDecisionKind::AcceptedRisk {
            return Err(ApiError::bad_request(
                "expires_at is only supported for accepted_risk triage decisions",
            ));
        }
        if exp <= now {
            return Err(ApiError::bad_request("expires_at must be in the future"));
        }
    }

    let mut tx = pool.begin().await?;
    let lock_key = triage_advisory_lock_key(ctx.project_id, &ctx.fingerprint);
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(lock_key)
        .execute(&mut *tx)
        .await?;

    // Deactivate any prior active decision for (project_id, fingerprint) while preserving history.
    let previous_decision: Option<String> = sqlx::query_scalar(
        "UPDATE triage_decisions
         SET is_active = FALSE, updated_at = $3
         WHERE project_id = $1 AND fingerprint = $2 AND is_active = TRUE
         RETURNING decision",
    )
    .bind(ctx.project_id)
    .bind(&ctx.fingerprint)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;

    let decision_id: Uuid = sqlx::query_scalar(
        "INSERT INTO triage_decisions
            (project_id, fingerprint, decision, reason, expires_at, actor_user_id, actor_label, is_active, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, TRUE, $8, $8)
         RETURNING id",
    )
    .bind(ctx.project_id)
    .bind(&ctx.fingerprint)
    .bind(input.decision.as_str())
    .bind(reason)
    .bind(input.expires_at)
    .bind(actor.user_id)
    .bind(actor.actor_label)
    .bind(now)
    .fetch_one(&mut *tx)
    .await?;

    // Propagate `triaged` AlertEvent across every branch & PR delta sharing (project_id, fingerprint).
    // Never modifies `alerts.presence` so Git suppression (`suppressed_in_code`) coexists intact.
    let affected_alerts: Vec<AffectedAlertScopeRow> = sqlx::query_as(
        "SELECT id, tracked_branch_id, pr_number
         FROM alerts
         WHERE project_id = $1 AND fingerprint = $2
         ORDER BY created_at ASC, id ASC",
    )
    .bind(ctx.project_id)
    .bind(&ctx.fingerprint)
    .fetch_all(&mut *tx)
    .await?;

    let mut affected_branches: BTreeSet<Uuid> = BTreeSet::new();
    let mut affected_prs: BTreeSet<i32> = BTreeSet::new();

    for affected in &affected_alerts {
        if let Some(branch_id) = affected.tracked_branch_id {
            affected_branches.insert(branch_id);
        }
        if let Some(pr) = affected.pr_number {
            affected_prs.insert(pr);
        }

        sqlx::query(
            "INSERT INTO alert_events
                (alert_id, scan_run_id, actor_user_id, actor_label, event_type, details_json, created_at)
             VALUES ($1, NULL, $2, $3, 'triaged', $4, $5)",
        )
        .bind(affected.id)
        .bind(actor.user_id)
        .bind(actor.actor_label)
        .bind(json!({
            "triage_decision_id": decision_id,
            "decision": input.decision.as_str(),
            "reason": reason,
            "expires_at": input.expires_at,
            "previous_decision": previous_decision,
            "source_alert_id": ctx.alert_id,
        }))
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }

    let threshold = ctx.effective_qg_threshold();
    let _ = recalculate_quality_gates_for_project_scopes(
        &mut tx,
        ctx.project_id,
        threshold,
        &affected_branches,
        &affected_prs,
        now,
    )
    .await?;

    let target_id = ctx.alert_id.to_string();
    let pr_list: Vec<i32> = affected_prs.into_iter().collect();
    audit::record_event_tx(
        &mut tx,
        AuditEvent {
            organization_id: ctx.org_id,
            actor_user_id: Some(actor.user_id),
            actor_label: actor.actor_label,
            action: "alert.triaged",
            target_type: "alert",
            target_id: Some(&target_id),
            metadata: json!({
                "project_id": ctx.project_id,
                "project_slug": ctx.project_slug,
                "fingerprint": ctx.fingerprint,
                "triage_decision_id": decision_id,
                "decision": input.decision.as_str(),
                "reason": reason,
                "expires_at": input.expires_at,
                "previous_decision": previous_decision,
                "affected_alerts": affected_alerts.len(),
                "affected_pr_numbers": pr_list,
            }),
        },
    )
    .await?;

    tx.commit().await?;

    let detail = get_alert_detail(pool, alert_id, actor.user_id).await?;
    let webhook_event = crate::webhooks::AlertTriagedWebhookEvent {
        organization_id: detail.organization_id,
        organization_slug: detail.organization_slug.clone(),
        organization_name: ctx.org_name,
        project_id: detail.project_id,
        project_slug: detail.project_slug.clone(),
        project_name: detail.project_name.clone(),
        alert_id: detail.id,
        rule_id: detail.rule_id.clone(),
        title: detail.title.clone(),
        pillar: detail.pillar.as_str().to_string(),
        severity: detail.severity.as_str().to_string(),
        file_path: detail.file_path.clone(),
        start_line: detail.start_line,
        decision: input.decision,
        actor_label: actor.actor_label.to_string(),
        reason: reason.to_string(),
        expires_at: input.expires_at,
        affected_alerts: affected_alerts.len(),
    };
    if let Err(err) = crate::webhooks::delivery::enqueue_alert_triaged_webhooks(
        pool,
        &webhook_event,
        public_base_url,
        webhook_max_attempts,
    )
    .await
    {
        tracing::warn!(
            %alert_id,
            error = %err,
            "failed to enqueue alert.triaged outbound webhooks after triage committed"
        );
    }

    Ok(detail)
}

/// Deactivates the active `(Project, Fingerprint)` `TriageDecision` for `alert_id`,
/// recalculates affected PR/branch Security Gates, and records `reopened` `AlertEvent` + `AuditLog`.
#[allow(clippy::too_many_lines)]
pub async fn reopen_alert(
    pool: &PgPool,
    alert_id: Uuid,
    actor: TriageActor<'_>,
    reason: Option<String>,
) -> ApiResult<AlertDetailResponse> {
    let ctx = load_alert_target_context(pool, alert_id).await?;

    require_project_role(
        pool,
        actor.user_id,
        ctx.org_id,
        ctx.project_id,
        RbacRole::Developer,
    )
    .await?;

    let cleaned_reason = reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref r) = cleaned_reason {
        if r.len() > MAX_TRIAGE_REASON_LEN {
            return Err(ApiError::bad_request(format!(
                "reopen reason must not exceed {MAX_TRIAGE_REASON_LEN} characters"
            )));
        }
    }

    let now = Utc::now();
    let mut tx = pool.begin().await?;
    let lock_key = triage_advisory_lock_key(ctx.project_id, &ctx.fingerprint);
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(lock_key)
        .execute(&mut *tx)
        .await?;

    let deactivated: Option<(Uuid, String)> = sqlx::query_as(
        "UPDATE triage_decisions
         SET is_active = FALSE, updated_at = $3
         WHERE project_id = $1 AND fingerprint = $2 AND is_active = TRUE
         RETURNING id, decision",
    )
    .bind(ctx.project_id)
    .bind(&ctx.fingerprint)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;

    let Some((previous_decision_id, previous_decision)) = deactivated else {
        return Err(ApiError::conflict(
            "no active triage decision exists for this alert",
        ));
    };

    let affected_alerts: Vec<AffectedAlertScopeRow> = sqlx::query_as(
        "SELECT id, tracked_branch_id, pr_number
         FROM alerts
         WHERE project_id = $1 AND fingerprint = $2
         ORDER BY created_at ASC, id ASC",
    )
    .bind(ctx.project_id)
    .bind(&ctx.fingerprint)
    .fetch_all(&mut *tx)
    .await?;

    let mut affected_branches: BTreeSet<Uuid> = BTreeSet::new();
    let mut affected_prs: BTreeSet<i32> = BTreeSet::new();

    for affected in &affected_alerts {
        if let Some(branch_id) = affected.tracked_branch_id {
            affected_branches.insert(branch_id);
        }
        if let Some(pr) = affected.pr_number {
            affected_prs.insert(pr);
        }

        sqlx::query(
            "INSERT INTO alert_events
                (alert_id, scan_run_id, actor_user_id, actor_label, event_type, details_json, created_at)
             VALUES ($1, NULL, $2, $3, 'reopened', $4, $5)",
        )
        .bind(affected.id)
        .bind(actor.user_id)
        .bind(actor.actor_label)
        .bind(json!({
            "triage_decision_id": previous_decision_id,
            "previous_decision": previous_decision,
            "reason": cleaned_reason,
            "source_alert_id": ctx.alert_id,
        }))
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }

    let threshold = ctx.effective_qg_threshold();
    let _ = recalculate_quality_gates_for_project_scopes(
        &mut tx,
        ctx.project_id,
        threshold,
        &affected_branches,
        &affected_prs,
        now,
    )
    .await?;

    let target_id = ctx.alert_id.to_string();
    let pr_list: Vec<i32> = affected_prs.into_iter().collect();
    audit::record_event_tx(
        &mut tx,
        AuditEvent {
            organization_id: ctx.org_id,
            actor_user_id: Some(actor.user_id),
            actor_label: actor.actor_label,
            action: "alert.reopened",
            target_type: "alert",
            target_id: Some(&target_id),
            metadata: json!({
                "project_id": ctx.project_id,
                "project_slug": ctx.project_slug,
                "fingerprint": ctx.fingerprint,
                "triage_decision_id": previous_decision_id,
                "previous_decision": previous_decision,
                "reason": cleaned_reason,
                "affected_alerts": affected_alerts.len(),
                "affected_pr_numbers": pr_list,
            }),
        },
    )
    .await?;

    tx.commit().await?;

    get_alert_detail(pool, alert_id, actor.user_id).await
}

/// Appends a collaborative comment `AlertEvent` (`commented`) and `AuditLog` (`alert.commented`)
/// to `alert_id` (`>= Developer` RBAC required).
pub async fn add_alert_comment(
    pool: &PgPool,
    alert_id: Uuid,
    actor: TriageActor<'_>,
    body: &str,
) -> ApiResult<AlertEventResponse> {
    let ctx = load_alert_target_context(pool, alert_id).await?;

    require_project_role(
        pool,
        actor.user_id,
        ctx.org_id,
        ctx.project_id,
        RbacRole::Developer,
    )
    .await?;

    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err(ApiError::bad_request("comment body must not be empty"));
    }
    if trimmed.len() > MAX_COMMENT_BODY_LEN {
        return Err(ApiError::bad_request(format!(
            "comment body must not exceed {MAX_COMMENT_BODY_LEN} characters"
        )));
    }

    let now = Utc::now();
    let mut tx = pool.begin().await?;

    let row: AlertEventDbRow = sqlx::query_as(
        "INSERT INTO alert_events
            (alert_id, scan_run_id, actor_user_id, actor_label, event_type, details_json, created_at)
         VALUES ($1, NULL, $2, $3, 'commented', $4, $5)
         RETURNING id, alert_id, scan_run_id, actor_user_id, actor_label, event_type, details_json, created_at",
    )
    .bind(ctx.alert_id)
    .bind(actor.user_id)
    .bind(actor.actor_label)
    .bind(json!({ "body": trimmed }))
    .bind(now)
    .fetch_one(&mut *tx)
    .await?;

    let target_id = ctx.alert_id.to_string();
    audit::record_event_tx(
        &mut tx,
        AuditEvent {
            organization_id: ctx.org_id,
            actor_user_id: Some(actor.user_id),
            actor_label: actor.actor_label,
            action: "alert.commented",
            target_type: "alert",
            target_id: Some(&target_id),
            metadata: json!({
                "project_id": ctx.project_id,
                "project_slug": ctx.project_slug,
                "fingerprint": ctx.fingerprint,
                "alert_event_id": row.id,
            }),
        },
    )
    .await?;

    tx.commit().await?;

    row.into_response()
}

pub(crate) async fn recalculate_quality_gates_for_project_scopes(
    tx: &mut Transaction<'_, Postgres>,
    project_id: Uuid,
    threshold: QualityGateSeverity,
    affected_branches: &BTreeSet<Uuid>,
    affected_prs: &BTreeSet<i32>,
    now: DateTime<Utc>,
) -> Result<usize, sqlx::Error> {
    let mut updated = 0usize;

    for &pr_number in affected_prs {
        let blocking =
            count_blocking_alerts_in_scope(tx, project_id, None, Some(pr_number), threshold)
                .await?;
        let blocking_i64 = i64::try_from(blocking).unwrap_or(i64::MAX);
        let qg_status = if blocking > 0 {
            QualityGateStatus::Fail
        } else {
            QualityGateStatus::Pass
        };

        let result = sqlx::query(
            "UPDATE scan_runs
             SET quality_gate_status = $3,
                 summary_json = jsonb_set(summary_json, '{blocking_alerts}', to_jsonb($4::bigint), true),
                 updated_at = $5
             WHERE id = (
                 SELECT id
                 FROM scan_runs
                 WHERE project_id = $1
                   AND pr_number = $2
                   AND status = 'completed'
                 ORDER BY created_at DESC, id DESC
                 LIMIT 1
             )",
        )
        .bind(project_id)
        .bind(pr_number)
        .bind(qg_status.as_str())
        .bind(blocking_i64)
        .bind(now)
        .execute(&mut **tx)
        .await?;

        updated += usize::try_from(result.rows_affected()).unwrap_or(0);
    }

    for &branch_id in affected_branches {
        let blocking =
            count_blocking_alerts_in_scope(tx, project_id, Some(branch_id), None, threshold)
                .await?;
        let blocking_i64 = i64::try_from(blocking).unwrap_or(i64::MAX);
        let qg_status = if blocking > 0 {
            QualityGateStatus::Fail
        } else {
            QualityGateStatus::Pass
        };

        let result = sqlx::query(
            "UPDATE scan_runs
             SET quality_gate_status = $3,
                 summary_json = jsonb_set(summary_json, '{blocking_alerts}', to_jsonb($4::bigint), true),
                 updated_at = $5
             WHERE id = (
                 SELECT id
                 FROM scan_runs
                 WHERE project_id = $1
                   AND tracked_branch_id = $2
                   AND pr_number IS NULL
                   AND status = 'completed'
                 ORDER BY created_at DESC, id DESC
                 LIMIT 1
             )",
        )
        .bind(project_id)
        .bind(branch_id)
        .bind(qg_status.as_str())
        .bind(blocking_i64)
        .bind(now)
        .execute(&mut **tx)
        .await?;

        updated += usize::try_from(result.rows_affected()).unwrap_or(0);
    }

    Ok(updated)
}

/// Fixed PostgreSQL advisory transaction lock key (`"ephor_tx"` in ASCII hex) protecting
/// multi-pod `AcceptedRisk` expiration sweeps from racing or emitting duplicate audit events.
pub const TRIAGE_EXPIRY_ADVISORY_LOCK_KEY: i64 = 0x6570_686F_725F_7478;

/// Actor label recorded on system-generated `AlertEvent` and `AuditLog` entries when an
/// `AcceptedRisk` decision expires automatically.
const EXPIRATION_ACTOR_LABEL: &str = "system:triage_expiration";

/// Summary counters returned by [`expire_accepted_risk_decisions`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExpirationSummary {
    /// Number of expired `AcceptedRisk` triage decisions deactivated.
    pub expired_decisions: usize,
    /// Number of `Alert` rows that received a `triage_expired` `AlertEvent`.
    pub affected_alerts: usize,
    /// Number of `ScanRun` Security Gates recalculated across affected PRs and branches.
    pub recalculated_scan_runs: usize,
}

#[derive(Debug, sqlx::FromRow)]
struct ExpiredTriageRow {
    id: Uuid,
    project_id: Uuid,
    organization_id: Uuid,
    project_slug: String,
    project_qg_min_severity: Option<String>,
    org_qg_min_severity: String,
    fingerprint: String,
    reason: String,
    expires_at: Option<DateTime<Utc>>,
    actor_label: String,
}

/// Sweeps active `AcceptedRisk` `TriageDecision` rows whose `expires_at <= now()`, marks them
/// inactive under `pg_advisory_xact_lock`, appends `triage_expired` `AlertEvent` rows on every
/// affected alert, recalculates affected PR/branch Security Gates, and records `triage.expired`
/// `AuditLog` entries atomically.
#[allow(clippy::too_many_lines)]
pub async fn expire_accepted_risk_decisions(pool: &PgPool) -> ServerResult<ExpirationSummary> {
    let mut tx = pool.begin().await?;

    // Serialize expiration sweeps across concurrent HA worker pods.
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(TRIAGE_EXPIRY_ADVISORY_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    let expired_rows: Vec<ExpiredTriageRow> = sqlx::query_as(
        "SELECT td.id,
                td.project_id,
                p.organization_id,
                p.slug AS project_slug,
                p.quality_gate_min_severity AS project_qg_min_severity,
                o.quality_gate_min_severity AS org_qg_min_severity,
                td.fingerprint,
                td.reason,
                td.expires_at,
                td.actor_label
         FROM triage_decisions td
         JOIN projects p ON p.id = td.project_id
         JOIN organizations o ON o.id = p.organization_id
         WHERE td.is_active = TRUE
           AND td.decision = 'accepted_risk'
           AND td.expires_at IS NOT NULL
           AND td.expires_at <= now()
         ORDER BY td.project_id ASC, td.fingerprint ASC, td.id ASC
         FOR UPDATE OF td",
    )
    .fetch_all(&mut *tx)
    .await?;

    if expired_rows.is_empty() {
        tx.commit().await?;
        return Ok(ExpirationSummary::default());
    }

    let now = Utc::now();
    let mut summary = ExpirationSummary::default();
    let mut project_scopes: BTreeMap<Uuid, (QualityGateSeverity, BTreeSet<Uuid>, BTreeSet<i32>)> =
        BTreeMap::new();

    for row in expired_rows {
        let fp_lock = triage_advisory_lock_key(row.project_id, &row.fingerprint);
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(fp_lock)
            .execute(&mut *tx)
            .await?;

        let updated = sqlx::query(
            "UPDATE triage_decisions
             SET is_active = FALSE, updated_at = $2
             WHERE id = $1 AND is_active = TRUE",
        )
        .bind(row.id)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        if updated.rows_affected() == 0 {
            continue;
        }
        summary.expired_decisions += 1;

        let threshold_raw = row
            .project_qg_min_severity
            .as_deref()
            .unwrap_or(&row.org_qg_min_severity);
        let threshold =
            QualityGateSeverity::from_str(threshold_raw).unwrap_or(QualityGateSeverity::High);

        let entry = project_scopes
            .entry(row.project_id)
            .or_insert_with(|| (threshold, BTreeSet::new(), BTreeSet::new()));

        let affected_alerts: Vec<AffectedAlertScopeRow> = sqlx::query_as(
            "SELECT id, tracked_branch_id, pr_number
             FROM alerts
             WHERE project_id = $1 AND fingerprint = $2
             ORDER BY created_at ASC, id ASC",
        )
        .bind(row.project_id)
        .bind(&row.fingerprint)
        .fetch_all(&mut *tx)
        .await?;

        for affected in &affected_alerts {
            if let Some(branch_id) = affected.tracked_branch_id {
                entry.1.insert(branch_id);
            }
            if let Some(pr) = affected.pr_number {
                entry.2.insert(pr);
            }

            sqlx::query(
                "INSERT INTO alert_events
                    (alert_id, scan_run_id, actor_user_id, actor_label, event_type, details_json, created_at)
                 VALUES ($1, NULL, NULL, $2, 'triage_expired', $3, $4)",
            )
            .bind(affected.id)
            .bind(EXPIRATION_ACTOR_LABEL)
            .bind(json!({
                "triage_decision_id": row.id,
                "previous_decision": TriageDecisionKind::AcceptedRisk.as_str(),
                "previous_reason": row.reason,
                "expired_at": row.expires_at,
                "original_actor": row.actor_label,
            }))
            .bind(now)
            .execute(&mut *tx)
            .await?;

            summary.affected_alerts += 1;
        }

        let target_id = row.id.to_string();
        audit::record_event_tx(
            &mut tx,
            AuditEvent {
                organization_id: row.organization_id,
                actor_user_id: None,
                actor_label: EXPIRATION_ACTOR_LABEL,
                action: "triage.expired",
                target_type: "triage_decision",
                target_id: Some(&target_id),
                metadata: json!({
                    "project_id": row.project_id,
                    "project_slug": row.project_slug,
                    "fingerprint": row.fingerprint,
                    "decision": TriageDecisionKind::AcceptedRisk.as_str(),
                    "expired_at": row.expires_at,
                    "affected_alerts": affected_alerts.len(),
                }),
            },
        )
        .await?;
    }

    for (project_id, (threshold, branches, prs)) in project_scopes {
        let recalculated = recalculate_quality_gates_for_project_scopes(
            &mut tx, project_id, threshold, &branches, &prs, now,
        )
        .await?;
        summary.recalculated_scan_runs += recalculated;
    }

    tx.commit().await?;
    Ok(summary)
}

#[cfg(test)]
mod scm_link_tests {
    use super::*;

    fn base_link() -> ProjectScmLinkRow {
        ProjectScmLinkRow {
            subpath: None,
            default_branch: "main".to_string(),
            scm_provider: None,
            scm_repo_full_name: None,
            gh_repo_full_name: None,
            gh_api_base_url: None,
            gl_path_with_namespace: None,
            gl_base_url: None,
        }
    }

    fn scm_finding(pillar: AlertPillar, metadata: &Value) -> ScmFindingContext<'_> {
        ScmFindingContext {
            pillar,
            metadata,
            ref_kind: None,
        }
    }

    #[test]
    fn builds_github_and_ghes_blob_permalinks_with_line_range_and_subpath() {
        let mut gh = base_link();
        gh.gh_repo_full_name = Some("acme/payments-api".to_string());
        gh.gh_api_base_url = Some("https://api.github.com".to_string());
        gh.subpath = Some("services/billing".to_string());

        let (provider, url) = resolve_scm_file_link(
            &gh,
            "src/invoices.py",
            47,
            Some(52),
            "abcdef1234567890",
            Some("main"),
            scm_finding(AlertPillar::Sast, &Value::Null),
        );
        assert_eq!(provider.as_deref(), Some("github"));
        assert_eq!(
            url.as_deref(),
            Some("https://github.com/acme/payments-api/blob/abcdef1234567890/services/billing/src/invoices.py#L47-L52")
        );

        let mut ghes = base_link();
        ghes.gh_repo_full_name = Some("corp/core".to_string());
        ghes.gh_api_base_url = Some("https://ghe.corp.internal/api/v3/".to_string());
        let (provider, url) = resolve_scm_file_link(
            &ghes,
            "cmd/server.go",
            12,
            Some(12),
            "unknown",
            Some("release/1.0"),
            scm_finding(AlertPillar::Sast, &Value::Null),
        );
        assert_eq!(provider.as_deref(), Some("github"));
        assert_eq!(
            url.as_deref(),
            Some("https://ghe.corp.internal/corp/core/blob/release/1.0/cmd/server.go#L12")
        );
    }

    #[test]
    fn builds_gitlab_self_managed_and_project_fallback_permalinks() {
        let mut gl = base_link();
        gl.gl_path_with_namespace = Some("acme/platform/ledger".to_string());
        gl.gl_base_url = Some("https://gitlab.corp.local/".to_string());

        let (provider, url) = resolve_scm_file_link(
            &gl,
            "src/handler file.rs",
            20,
            Some(25),
            "1234567",
            Some("main"),
            scm_finding(AlertPillar::Sast, &Value::Null),
        );
        assert_eq!(provider.as_deref(), Some("gitlab"));
        assert_eq!(
            url.as_deref(),
            Some("https://gitlab.corp.local/acme/platform/ledger/-/blob/1234567/src/handler%20file.rs#L20-25")
        );

        // Fallback via projects.scm_provider + projects.scm_repo_full_name without an app link
        let mut fallback = base_link();
        fallback.scm_provider = Some("github".to_string());
        fallback.scm_repo_full_name = Some("acme/web".to_string());
        let (provider, url) = resolve_scm_file_link(
            &fallback,
            "package-lock.json",
            1482,
            None,
            "main",
            None,
            scm_finding(AlertPillar::Sast, &Value::Null),
        );
        assert_eq!(provider.as_deref(), Some("github"));
        assert_eq!(
            url.as_deref(),
            Some("https://github.com/acme/web/blob/main/package-lock.json#L1482")
        );
    }

    #[test]
    fn historical_finding_permalink_uses_finding_commit_instead_of_scan_commit() {
        let mut gl = base_link();
        gl.gl_path_with_namespace = Some("acme/website".to_string());
        gl.gl_base_url = Some("https://gitlab.com".to_string());
        let finding_commit = "2222222222222222222222222222222222222222";
        let metadata = serde_json::json!({ "commit": finding_commit });

        let (provider, url) = resolve_scm_file_link(
            &gl,
            "backend/.env",
            57,
            None,
            "1111111111111111111111111111111111111111",
            Some("production"),
            scm_finding(AlertPillar::Secrets, &metadata),
        );

        assert_eq!(provider.as_deref(), Some("gitlab"));
        assert_eq!(
            url.as_deref(),
            Some(
                "https://gitlab.com/acme/website/-/blob/2222222222222222222222222222222222222222/backend/.env#L57"
            )
        );
    }

    #[test]
    fn historical_finding_permalink_accepts_sha256_git_commits() {
        let mut gl = base_link();
        gl.gl_path_with_namespace = Some("acme/website".to_string());
        gl.gl_base_url = Some("https://gitlab.com".to_string());
        let finding_commit = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let metadata = serde_json::json!({ "commit": finding_commit });

        let (_, url) = resolve_scm_file_link(
            &gl,
            "gitlab-ci/certs/domain.key",
            1,
            None,
            "a4a2680d5913be629267179d3d3e7c6cced809b6",
            Some("production"),
            scm_finding(AlertPillar::Secrets, &metadata),
        );

        let expected = format!(
            "https://gitlab.com/acme/website/-/blob/{finding_commit}/gitlab-ci/certs/domain.key#L1"
        );
        assert_eq!(url.as_deref(), Some(expected.as_str()));
    }

    #[test]
    fn invalid_finding_commit_falls_back_to_last_seen_commit() {
        let mut gl = base_link();
        gl.gl_path_with_namespace = Some("acme/website".to_string());
        gl.gl_base_url = Some("https://gitlab.com".to_string());
        let metadata = serde_json::json!({ "commit": "not-a-git-commit" });

        let (_, url) = resolve_scm_file_link(
            &gl,
            "backend/.env",
            57,
            None,
            "1111111111111111111111111111111111111111",
            Some("production"),
            scm_finding(AlertPillar::Secrets, &metadata),
        );

        assert_eq!(
            url.as_deref(),
            Some(
                "https://gitlab.com/acme/website/-/blob/1111111111111111111111111111111111111111/backend/.env#L57"
            )
        );
    }

    #[test]
    fn redacted_finding_commit_links_to_gitlab_file_history() {
        let mut gl = base_link();
        gl.gl_path_with_namespace = Some("hartemis-corp/website".to_string());
        gl.gl_base_url = Some("https://gitlab.com".to_string());

        for finding_commit in ["[REDACTED]", "a4a2***REDACTED***d3e"] {
            let metadata = serde_json::json!({ "commit": finding_commit });
            let (_, url) = resolve_scm_file_link(
                &gl,
                "gitlab-ci/certs/domain.key",
                1,
                None,
                "a4a2680d5913be629267179d3d3e7c6cced809b6",
                Some("production"),
                scm_finding(AlertPillar::Secrets, &metadata),
            );

            assert_eq!(
                url.as_deref(),
                Some(
                    "https://gitlab.com/hartemis-corp/website/-/commits/production/gitlab-ci/certs/domain.key?ref_type=heads"
                )
            );
        }
    }

    #[test]
    fn redacted_finding_commit_uses_tag_history_when_alert_is_on_a_tag() {
        let mut gl = base_link();
        gl.gl_path_with_namespace = Some("acme/website".to_string());
        gl.gl_base_url = Some("https://gitlab.com".to_string());
        let metadata = serde_json::json!({ "commit": "[REDACTED]" });

        let (_, url) = resolve_scm_file_link(
            &gl,
            "gitlab-ci/certs/domain.key",
            1,
            None,
            "a4a2680d5913be629267179d3d3e7c6cced809b6",
            Some("refs/tags/v1.2.3"),
            ScmFindingContext {
                pillar: AlertPillar::Secrets,
                metadata: &metadata,
                ref_kind: Some(GitRefKind::Tag),
            },
        );

        assert_eq!(
            url.as_deref(),
            Some(
                "https://gitlab.com/acme/website/-/commits/v1.2.3/gitlab-ci/certs/domain.key?ref_type=tags"
            )
        );
    }

    #[test]
    fn redacted_finding_commit_links_to_github_file_history() {
        let mut gh = base_link();
        gh.gh_repo_full_name = Some("hartemis-corp/website".to_string());
        gh.gh_api_base_url = Some("https://api.github.com".to_string());
        let metadata = serde_json::json!({ "commit": "[REDACTED]" });

        let (_, url) = resolve_scm_file_link(
            &gh,
            "gitlab-ci/certs/domain.key",
            1,
            None,
            "a4a2680d5913be629267179d3d3e7c6cced809b6",
            Some("production"),
            scm_finding(AlertPillar::Secrets, &metadata),
        );

        assert_eq!(
            url.as_deref(),
            Some(
                "https://github.com/hartemis-corp/website/commits/production/gitlab-ci/certs/domain.key"
            )
        );
    }

    #[test]
    fn rejects_path_traversal_and_unlinked_projects() {
        let unlinked = base_link();
        assert_eq!(
            resolve_scm_file_link(
                &unlinked,
                "src/a.py",
                1,
                None,
                "abcdef1",
                Some("main"),
                scm_finding(AlertPillar::Sast, &Value::Null)
            ),
            (None, None)
        );

        let mut gh = base_link();
        gh.scm_provider = Some("github".to_string());
        gh.scm_repo_full_name = Some("acme/web".to_string());
        assert_eq!(
            resolve_scm_file_link(
                &gh,
                "../etc/passwd",
                1,
                None,
                "abcdef1",
                Some("main"),
                scm_finding(AlertPillar::Sast, &Value::Null)
            ),
            (Some("github".to_string()), None)
        );
    }
}
