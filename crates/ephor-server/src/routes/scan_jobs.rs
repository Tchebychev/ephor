//! Server-side `ScanJob` triggering and status inspection routes (`ADR 0008`).

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::db;
use crate::error::{ApiError, ApiErrorBody, ApiResult};
use crate::git_refs::{GitRefKind, GitReference};
use crate::middleware::SessionUser;
use crate::rbac::{require_org_role, require_project_role, RbacRole};
use crate::routes::projects::find_project;
use crate::scanner::{
    cancel_scan_job as cancel_scan_job_db, count_organization_active_scanner_workers,
    create_or_deduplicate_scan_job, find_scan_job, list_organization_active_scan_jobs,
    list_project_scan_jobs, normalize_requested_pillars, scanner_worker_pool_status,
    OrganizationScanJobRow, ScanJobResponse, ScanJobTrigger, ScannerWorkerPoolStatus,
};
use crate::state::AppState;

/// Request payload for `POST /api/v1/organizations/{org}/projects/{project}/scan-jobs`.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
pub struct CreateScanJobRequest {
    /// Optional Git reference kind (`branch` or `tag`; defaults to `branch`).
    #[serde(default)]
    pub ref_kind: Option<GitRefKind>,
    /// Optional short Git reference name (or qualified `refs/heads/...` / `refs/tags/...`).
    /// Defaults to the project's configured `default_branch` when omitted.
    #[serde(default)]
    pub ref_name: Option<String>,
    /// Optional subset of pillars (`sast`, `sca`, `secrets`). Defaults to all three pillars.
    #[serde(default)]
    pub pillars: Option<Vec<String>>,
}

/// Optional pagination query parameters for `GET .../scan-jobs`.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListScanJobsQuery {
    /// Page size (`1..=200`, default `50`).
    #[serde(default)]
    pub limit: Option<i64>,
    /// Page offset (`>= 0`, default `0`).
    #[serde(default)]
    pub offset: Option<i64>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OrganizationActiveScanJobResponse {
    pub job: ScanJobResponse,
    pub project_slug: String,
    pub project_name: String,
    pub worker_id: Option<String>,
    pub worker_heartbeat_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OrganizationActiveScanJobsResponse {
    pub items: Vec<OrganizationActiveScanJobResponse>,
    pub active_worker_count: i64,
    pub scanner_worker_pool: ScannerWorkerPoolStatus,
    pub limit: i64,
    pub offset: i64,
    pub has_more: bool,
}

/// Triggers a manual server-side `ScanJob` on a linked `Project` (`Developer+`).
///
/// Deduplicates atomically per `(Project, TrackedReference)`: returns `202 Accepted` when a new
/// `ScanJob` is queued, or `200 OK` with the already-active `ScanJob` when one is queued/running.
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/projects/{project}/scan-jobs",
    tag = "scan_jobs",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("project" = String, Path, description = "Project slug or UUID"),
    ),
    request_body = CreateScanJobRequest,
    responses(
        (status = 202, description = "New ScanJob queued for isolated --role scanner execution", body = ScanJobResponse),
        (status = 200, description = "Deduplicated onto existing active ScanJob for this reference", body = ScanJobResponse),
        (status = 400, description = "Invalid Git reference or pillars", body = ApiErrorBody),
        (status = 403, description = "Requires Developer+ role on project", body = ApiErrorBody),
        (status = 404, description = "Organization or project not found", body = ApiErrorBody),
        (status = 422, description = "Project not linked to SCM or server_scan_enabled is false", body = ApiErrorBody),
    )
)]
pub async fn create_scan_job(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, project_ref)): Path<(String, String)>,
    payload: Option<Json<CreateScanJobRequest>>,
) -> ApiResult<(StatusCode, Json<ScanJobResponse>)> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    let project = find_project(&state.pool, org.id, &project_ref).await?;
    require_project_role(
        &state.pool,
        session.user.id,
        org.id,
        project.id,
        RbacRole::Developer,
    )
    .await?;

    let req = payload.map(|Json(v)| v).unwrap_or_default();
    let (ref_kind, ref_short_name) = resolve_requested_ref(
        req.ref_kind,
        req.ref_name.as_deref(),
        &project.default_branch,
    )?;
    let pillars = normalize_requested_pillars(req.pillars.as_deref())?;

    let outcome = create_or_deduplicate_scan_job(
        &state.pool,
        org.id,
        project.id,
        None,
        ScanJobTrigger::Manual,
        ref_kind,
        &ref_short_name,
        &pillars,
        Some(session.user.id),
    )
    .await?;

    let response = ScanJobResponse::try_from(outcome.job)?;

    if outcome.created {
        let target_id = response.id.to_string();
        let _ = audit::record_event(
            &state.pool,
            AuditEvent {
                organization_id: org.id,
                actor_user_id: Some(session.user.id),
                actor_label: &session.user.email,
                action: "scan_job.created",
                target_type: "scan_job",
                target_id: Some(&target_id),
                metadata: json!({
                    "project_slug": project.slug,
                    "trigger_kind": response.trigger_kind,
                    "git_ref": response.git_ref,
                    "pillars": response.requested_pillars,
                }),
            },
        )
        .await;
    }

    let status = if outcome.created {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(response)))
}

/// Lists server-side `ScanJob`s for a `Project`, newest first (`Viewer+`).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/projects/{project}/scan-jobs",
    tag = "scan_jobs",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("project" = String, Path, description = "Project slug or UUID"),
        ListScanJobsQuery,
    ),
    responses(
        (status = 200, description = "Project ScanJobs ordered newest first", body = [ScanJobResponse]),
        (status = 403, description = "Requires Viewer+ role on project", body = ApiErrorBody),
        (status = 404, description = "Organization or project not found", body = ApiErrorBody),
    )
)]
pub async fn list_scan_jobs(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, project_ref)): Path<(String, String)>,
    Query(query): Query<ListScanJobsQuery>,
) -> ApiResult<Json<Vec<ScanJobResponse>>> {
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

    let rows = list_project_scan_jobs(
        &state.pool,
        project.id,
        query.limit.unwrap_or(50),
        query.offset.unwrap_or(0),
    )
    .await?;

    let out = rows
        .into_iter()
        .map(ScanJobResponse::try_from)
        .collect::<ApiResult<Vec<_>>>()?;
    Ok(Json(out))
}

/// Lists queued and running organization `ScanJobs` for an `Admin`.
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/scan-jobs",
    tag = "scan_jobs",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ListScanJobsQuery,
    ),
    responses(
        (status = 200, description = "Active organization ScanJobs and instance-wide scanner capacity", body = OrganizationActiveScanJobsResponse),
        (status = 403, description = "Requires Admin role in the organization", body = ApiErrorBody),
        (status = 404, description = "Organization not found", body = ApiErrorBody),
    )
)]
pub async fn list_organization_scan_jobs(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Query(query): Query<ListScanJobsQuery>,
) -> ApiResult<Json<OrganizationActiveScanJobsResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);
    let (rows, has_more) =
        list_organization_active_scan_jobs(&state.pool, org.id, session.user.id, limit, offset)
            .await?;
    let active_worker_count =
        count_organization_active_scanner_workers(&state.pool, org.id).await?;
    let scanner_worker_pool = scanner_worker_pool_status(&state.pool).await?;
    let items = rows
        .into_iter()
        .map(
            |OrganizationScanJobRow {
                 job,
                 project_slug,
                 project_name,
                 worker_id,
                 worker_heartbeat_at,
             }| {
                Ok(OrganizationActiveScanJobResponse {
                    job: ScanJobResponse::try_from(job)?,
                    project_slug,
                    project_name,
                    worker_id,
                    worker_heartbeat_at,
                })
            },
        )
        .collect::<ApiResult<Vec<_>>>()?;

    Ok(Json(OrganizationActiveScanJobsResponse {
        items,
        active_worker_count,
        scanner_worker_pool,
        limit,
        offset,
        has_more,
    }))
}

/// Retrieves a single `ScanJob` by UUID scoped to `project` (`Viewer+`).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/projects/{project}/scan-jobs/{job_id}",
    tag = "scan_jobs",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("project" = String, Path, description = "Project slug or UUID"),
        ("job_id" = Uuid, Path, description = "ScanJob UUID"),
    ),
    responses(
        (status = 200, description = "ScanJob details", body = ScanJobResponse),
        (status = 403, description = "Requires Viewer+ role on project", body = ApiErrorBody),
        (status = 404, description = "Organization, project, or ScanJob not found", body = ApiErrorBody),
    )
)]
pub async fn get_scan_job(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, project_ref, job_id)): Path<(String, String, Uuid)>,
) -> ApiResult<Json<ScanJobResponse>> {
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

    let row = find_scan_job(&state.pool, project.id, job_id).await?;
    Ok(Json(ScanJobResponse::try_from(row)?))
}

/// Cancels a `Queued` or `Running` `ScanJob` (`Developer+`, recorded in `AuditLog`).
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/projects/{project}/scan-jobs/{job_id}/cancel",
    tag = "scan_jobs",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("project" = String, Path, description = "Project slug or UUID"),
        ("job_id" = Uuid, Path, description = "ScanJob UUID"),
    ),
    responses(
        (status = 200, description = "ScanJob cancelled or cancellation requested", body = ScanJobResponse),
        (status = 403, description = "Requires Developer+ role on project", body = ApiErrorBody),
        (status = 404, description = "Organization, project, or ScanJob not found", body = ApiErrorBody),
        (status = 409, description = "ScanJob is already succeeded or failed", body = ApiErrorBody),
    )
)]
pub async fn cancel_scan_job(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, project_ref, job_id)): Path<(String, String, Uuid)>,
) -> ApiResult<Json<ScanJobResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    let project = find_project(&state.pool, org.id, &project_ref).await?;
    require_project_role(
        &state.pool,
        session.user.id,
        org.id,
        project.id,
        RbacRole::Developer,
    )
    .await?;

    let row = cancel_scan_job_db(&state.pool, project.id, job_id).await?;
    let response = ScanJobResponse::try_from(row)?;

    let target_id = response.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "scan_job.cancelled",
            target_type: "scan_job",
            target_id: Some(&target_id),
            metadata: json!({
                "project_slug": project.slug,
                "status": response.status,
                "git_ref": response.git_ref,
            }),
        },
    )
    .await;

    Ok(Json(response))
}

fn resolve_requested_ref(
    kind: Option<GitRefKind>,
    raw_name: Option<&str>,
    default_branch: &str,
) -> ApiResult<(GitRefKind, String)> {
    let trimmed = raw_name.map(str::trim).filter(|s| !s.is_empty());
    let resolved_kind = kind.unwrap_or(GitRefKind::Branch);
    let parsed = if let Some(raw) = trimmed {
        GitReference::parse_upload(raw, resolved_kind)?
    } else {
        if resolved_kind == GitRefKind::Tag {
            return Err(ApiError::bad_request(
                "un nom de tag explicite est requis lorsque ref_kind vaut 'tag'",
            ));
        }
        GitReference::new(resolved_kind, default_branch)?
    };
    Ok((parsed.kind, parsed.name.to_string()))
}
