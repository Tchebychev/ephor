//! Dependency graphs of a `Project` reference, with the SCA `Alert`s affecting them.

use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::{DateTime, Utc};
use ephor_core::dependencies::DependencyGraph;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::db;
use crate::dependencies::load_snapshot;
use crate::error::{ApiError, ApiErrorBody, ApiResult};
use crate::git_refs::{GitRefKind, GitReference};
use crate::middleware::SessionUser;
use crate::rbac::{require_project_role, RbacRole};
use crate::routes::projects::find_project;
use crate::state::AppState;

/// Selects the tracked reference. Defaults to the project's default branch.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ProjectDependenciesQuery {
    /// Branch short name.
    #[serde(default)]
    pub branch: Option<String>,
    /// Full reference (`refs/heads/...` or `refs/tags/...`).
    #[serde(default)]
    pub git_ref: Option<String>,
}

/// One package of a dependency graph.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DependencyPackageSchema {
    pub name: String,
    pub version: String,
    pub classifier: Option<String>,
    /// `compile` when omitted.
    pub scope: Option<String>,
    /// `public`, `private_registry`, `git`, `path`, `workspace` or `unknown`.
    pub origin: String,
    pub registry_host: Option<String>,
    pub problem: Option<String>,
    /// Present and `true` when the package was never checked for vulnerabilities.
    pub unanalyzed: Option<bool>,
}

/// Dependency graph of one manifest; `edges` link `packages` indices from parent to child.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DependencyGraphSchema {
    pub manifest: String,
    /// OSV ecosystem name (`npm`, `crates.io`, `PyPI`, `Packagist`, `NuGet`, `Maven`, `Go`).
    pub ecosystem: String,
    /// `complete`, `partial` or `flat`.
    pub completeness: String,
    pub packages: Vec<DependencyPackageSchema>,
    pub roots: Vec<u64>,
    #[schema(value_type = Vec<Vec<u64>>)]
    pub edges: Vec<[u64; 2]>,
}

/// Open SCA `Alert` matching a package of the graphs.
#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct DependencyVulnerabilityResponse {
    pub alert_id: Uuid,
    pub manifest: String,
    pub ecosystem: String,
    pub package: String,
    pub version: String,
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub fixed_version: Option<String>,
    /// An active triage decision exists for this alert.
    pub triaged: bool,
    /// Index of the graph of `manifest`, when the snapshot has one.
    #[sqlx(skip)]
    pub graph: Option<usize>,
    /// Indices of the affected packages in that graph.
    #[sqlx(skip)]
    pub packages: Vec<usize>,
}

/// Latest dependency graphs of a tracked reference.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ProjectDependenciesResponse {
    pub ref_kind: GitRefKind,
    pub ref_name: String,
    /// `null` when no successful full SCA scan has stored a graph for this reference.
    pub collected_at: Option<DateTime<Utc>>,
    pub commit_sha: Option<String>,
    pub scan_run_id: Option<Uuid>,
    #[schema(value_type = Vec<DependencyGraphSchema>)]
    pub graphs: Vec<DependencyGraph>,
    pub vulnerabilities: Vec<DependencyVulnerabilityResponse>,
}

/// Returns the dependency graphs of a `Project` reference (`Viewer+`).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/projects/{project}/dependencies",
    tag = "dependencies",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("project" = String, Path, description = "Project slug or UUID"),
        ProjectDependenciesQuery
    ),
    responses(
        (status = 200, description = "Latest graphs and matching SCA alerts", body = ProjectDependenciesResponse),
        (status = 400, description = "Invalid Git reference", body = ApiErrorBody),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Not authorized for project", body = ApiErrorBody),
        (status = 404, description = "Organization or project not found", body = ApiErrorBody),
    )
)]
pub async fn get_project_dependencies(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, project_ref)): Path<(String, String)>,
    Query(query): Query<ProjectDependenciesQuery>,
) -> ApiResult<Json<ProjectDependenciesResponse>> {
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

    let reference = match (&query.git_ref, &query.branch) {
        (Some(_), Some(_)) => {
            return Err(ApiError::bad_request("use either 'branch' or 'git_ref'"));
        }
        (Some(git_ref), None) => GitReference::parse_qualified(git_ref)?,
        (None, Some(branch)) => GitReference::new(GitRefKind::Branch, branch)?,
        (None, None) => GitReference::new(GitRefKind::Branch, &project.default_branch)?,
    };

    let mut response = ProjectDependenciesResponse {
        ref_kind: reference.kind,
        ref_name: reference.name.to_string(),
        collected_at: None,
        commit_sha: None,
        scan_run_id: None,
        graphs: Vec::new(),
        vulnerabilities: Vec::new(),
    };

    let tracked_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM tracked_branches
         WHERE project_id = $1 AND ref_kind = $2 AND name = $3",
    )
    .bind(project.id)
    .bind(reference.kind.as_str())
    .bind(reference.name)
    .fetch_optional(&state.pool)
    .await?;
    let Some(tracked_id) = tracked_id else {
        return Ok(Json(response));
    };

    if let Some(snapshot) = load_snapshot(&state.pool, tracked_id).await? {
        response.collected_at = Some(snapshot.collected_at);
        response.commit_sha = Some(snapshot.commit_sha);
        response.scan_run_id = snapshot.scan_run_id;
        response.graphs = snapshot.graphs;
    }

    response.vulnerabilities = sqlx::query_as(
        "SELECT a.id AS alert_id,
                a.file_path AS manifest,
                COALESCE(a.metadata_json ->> 'ecosystem', '') AS ecosystem,
                COALESCE(a.metadata_json ->> 'package', '') AS package,
                COALESCE(a.metadata_json ->> 'version', '') AS version,
                a.rule_id,
                a.title,
                a.severity,
                a.fixed_version,
                (td.id IS NOT NULL) AS triaged
         FROM alerts a
         LEFT JOIN triage_decisions td
             ON td.project_id = a.project_id
            AND td.fingerprint = a.fingerprint
            AND td.is_active = TRUE
            AND (td.expires_at IS NULL OR td.expires_at > now())
         WHERE a.project_id = $1
           AND a.tracked_branch_id = $2
           AND a.pr_number IS NULL
           AND a.pillar = 'sca'
           AND a.presence = 'open'
         ORDER BY array_position(
                      ARRAY['critical', 'high', 'medium', 'low', 'info'], a.severity),
                  a.rule_id",
    )
    .bind(project.id)
    .bind(tracked_id)
    .fetch_all(&state.pool)
    .await?;
    locate_packages(&response.graphs, &mut response.vulnerabilities);

    Ok(Json(response))
}

fn locate_packages(
    graphs: &[DependencyGraph],
    vulnerabilities: &mut [DependencyVulnerabilityResponse],
) {
    for vulnerability in vulnerabilities {
        let graph = graphs.iter().enumerate().find(|(_, graph)| {
            graph.manifest == vulnerability.manifest
                && graph.ecosystem.osv_name() == vulnerability.ecosystem
        });
        if let Some((index, graph)) = graph {
            vulnerability.graph = Some(index);
            vulnerability.packages =
                graph.find_packages(&vulnerability.package, Some(&vulnerability.version));
        }
    }
}
