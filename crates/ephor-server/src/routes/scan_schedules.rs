//! Cron `ScanSchedule` CRUD and preview endpoints (`ADR 0008` / `#71`).

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::db;
use crate::error::{ApiError, ApiErrorBody, ApiResult};
use crate::git_refs::GitRefKind;
use crate::middleware::SessionUser;
use crate::rbac::{require_org_role, require_project_role, RbacRole};
use crate::routes::projects::find_project;
use crate::scanner::normalize_requested_pillars;
use crate::scanner::schedule::{
    compute_next_run_at, normalize_schedule_ref, validate_cron_and_timezone, ScanScheduleResponse,
    ScanScheduleRow,
};
use crate::state::AppState;

/// Request payload for `POST /api/v1/organizations/{org}/projects/{project}/scan-schedules`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateScanScheduleRequest {
    /// Optional target Git reference kind (`branch` or `tag`; defaults to `branch`).
    #[serde(default)]
    pub ref_kind: Option<GitRefKind>,
    /// Optional short reference name (or qualified `refs/heads/...` / `refs/tags/...`).
    /// Omit or pass empty string to track the project's `default_branch`.
    #[serde(default)]
    pub ref_name: Option<String>,
    /// 5-field POSIX cron expression (`minute hour dom month dow`, interval >= 1 hour).
    pub cron_expr: String,
    /// Optional IANA timezone identifier (defaults to `"UTC"`, e.g. `"Europe/Paris"`).
    #[serde(default)]
    pub timezone: Option<String>,
    /// Optional pillar subset (`sast`, `sca`, `secrets`); defaults to all three pillars.
    #[serde(default)]
    pub pillars: Option<Vec<String>>,
    /// Whether this schedule starts active (defaults to `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Request payload for `PUT /api/v1/organizations/{org}/projects/{project}/scan-schedules/{schedule_id}`.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
pub struct UpdateScanScheduleRequest {
    /// Updated target Git reference kind.
    #[serde(default)]
    pub ref_kind: Option<GitRefKind>,
    /// Updated short reference name (`""` resets to project's `default_branch`).
    #[serde(default)]
    pub ref_name: Option<String>,
    /// Updated 5-field POSIX cron expression (interval >= 1 hour).
    #[serde(default)]
    pub cron_expr: Option<String>,
    /// Updated IANA timezone identifier.
    #[serde(default)]
    pub timezone: Option<String>,
    /// Updated pillar subset.
    #[serde(default)]
    pub pillars: Option<Vec<String>>,
    /// Updated enabled/paused state.
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// Request payload for `POST /api/v1/organizations/{org}/scan-schedules/preview`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct PreviewScanScheduleRequest {
    /// 5-field POSIX cron expression to validate and preview.
    pub cron_expr: String,
    /// Optional IANA timezone identifier (defaults to `"UTC"`).
    #[serde(default)]
    pub timezone: Option<String>,
}

/// Response returned by `POST /api/v1/organizations/{org}/scan-schedules/preview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PreviewScanScheduleResponse {
    /// Normalized 5-field cron expression.
    pub cron_expr: String,
    /// Canonical IANA timezone identifier.
    pub timezone: String,
    /// Next 5 nominal execution timestamps in UTC (actual triggers add bounded anti-spike jitter).
    pub next_runs: Vec<DateTime<Utc>>,
}

const fn default_true() -> bool {
    true
}

/// Lists all `ScanSchedule`s configured for a `Project` (`Viewer+`).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/projects/{project}/scan-schedules",
    tag = "scan_schedules",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("project" = String, Path, description = "Project slug or UUID"),
    ),
    responses(
        (status = 200, description = "Configured ScanSchedules for this project", body = [ScanScheduleResponse]),
        (status = 403, description = "Requires Viewer+ role on project", body = ApiErrorBody),
        (status = 404, description = "Organization or project not found", body = ApiErrorBody),
    )
)]
pub async fn list_scan_schedules(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, project_ref)): Path<(String, String)>,
) -> ApiResult<Json<Vec<ScanScheduleResponse>>> {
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

    let rows: Vec<ScanScheduleRow> = sqlx::query_as(
        "SELECT id, organization_id, project_id, ref_kind, ref_short_name,
                cron_expr, timezone, pillars, enabled, next_run_at,
                last_run_at, last_job_id, created_by, created_at, updated_at
         FROM scan_schedules
         WHERE project_id = $1
         ORDER BY created_at DESC",
    )
    .bind(project.id)
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(
        rows.into_iter().map(ScanScheduleResponse::from).collect(),
    ))
}

/// Creates a periodic cron `ScanSchedule` on a `Project` (`SecurityLead+`, audited).
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/projects/{project}/scan-schedules",
    tag = "scan_schedules",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("project" = String, Path, description = "Project slug or UUID"),
    ),
    request_body = CreateScanScheduleRequest,
    responses(
        (status = 201, description = "ScanSchedule created", body = ScanScheduleResponse),
        (status = 400, description = "Invalid cron expression, interval < 1h, timezone, or reference", body = ApiErrorBody),
        (status = 403, description = "Requires SecurityLead+ role on project", body = ApiErrorBody),
        (status = 404, description = "Organization or project not found", body = ApiErrorBody),
    )
)]
pub async fn create_scan_schedule(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, project_ref)): Path<(String, String)>,
    Json(payload): Json<CreateScanScheduleRequest>,
) -> ApiResult<(StatusCode, Json<ScanScheduleResponse>)> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    let project = find_project(&state.pool, org.id, &project_ref).await?;
    require_project_role(
        &state.pool,
        session.user.id,
        org.id,
        project.id,
        RbacRole::SecurityLead,
    )
    .await?;

    let now = Utc::now();
    let (cron_expr, tz_name, tz, parsed) =
        validate_cron_and_timezone(&payload.cron_expr, payload.timezone.as_deref(), now)?;
    let (ref_kind, ref_short_name) =
        normalize_schedule_ref(payload.ref_kind, payload.ref_name.as_deref())?;
    let pillars = normalize_requested_pillars(payload.pillars.as_deref())?;
    let pillar_strings: Vec<String> = pillars.iter().map(|p| p.as_str().to_string()).collect();

    let schedule_id = Uuid::new_v4();
    let next_run_at = compute_next_run_at(&parsed, tz, schedule_id, now)?;

    let row: ScanScheduleRow = sqlx::query_as(
        "INSERT INTO scan_schedules (
            id, organization_id, project_id, ref_kind, ref_short_name,
            cron_expr, timezone, pillars, enabled, next_run_at, created_by
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id, organization_id, project_id, ref_kind, ref_short_name,
                   cron_expr, timezone, pillars, enabled, next_run_at,
                   last_run_at, last_job_id, created_by, created_at, updated_at",
    )
    .bind(schedule_id)
    .bind(org.id)
    .bind(project.id)
    .bind(ref_kind)
    .bind(&ref_short_name)
    .bind(&cron_expr)
    .bind(&tz_name)
    .bind(&pillar_strings)
    .bind(payload.enabled)
    .bind(next_run_at)
    .bind(session.user.id)
    .fetch_one(&state.pool)
    .await?;

    let response = ScanScheduleResponse::from(row);
    let target_id = response.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "scan_schedule.created",
            target_type: "scan_schedule",
            target_id: Some(&target_id),
            metadata: json!({
                "project_slug": project.slug,
                "cron_expr": response.cron_expr,
                "timezone": response.timezone,
                "git_ref": response.git_ref,
                "enabled": response.enabled,
            }),
        },
    )
    .await;

    Ok((StatusCode::CREATED, Json(response)))
}

/// Updates an existing `ScanSchedule` (`SecurityLead+`, audited).
#[utoipa::path(
    put,
    path = "/api/v1/organizations/{org}/projects/{project}/scan-schedules/{schedule_id}",
    tag = "scan_schedules",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("project" = String, Path, description = "Project slug or UUID"),
        ("schedule_id" = Uuid, Path, description = "ScanSchedule UUID"),
    ),
    request_body = UpdateScanScheduleRequest,
    responses(
        (status = 200, description = "ScanSchedule updated", body = ScanScheduleResponse),
        (status = 400, description = "Invalid cron expression, interval < 1h, timezone, or reference", body = ApiErrorBody),
        (status = 403, description = "Requires SecurityLead+ role on project", body = ApiErrorBody),
        (status = 404, description = "Organization, project, or schedule not found", body = ApiErrorBody),
    )
)]
pub async fn update_scan_schedule(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, project_ref, schedule_id)): Path<(String, String, Uuid)>,
    Json(payload): Json<UpdateScanScheduleRequest>,
) -> ApiResult<Json<ScanScheduleResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    let project = find_project(&state.pool, org.id, &project_ref).await?;
    require_project_role(
        &state.pool,
        session.user.id,
        org.id,
        project.id,
        RbacRole::SecurityLead,
    )
    .await?;

    let existing: ScanScheduleRow = sqlx::query_as(
        "SELECT id, organization_id, project_id, ref_kind, ref_short_name,
                cron_expr, timezone, pillars, enabled, next_run_at,
                last_run_at, last_job_id, created_by, created_at, updated_at
         FROM scan_schedules
         WHERE id = $1 AND project_id = $2",
    )
    .bind(schedule_id)
    .bind(project.id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::not_found(format!("scan schedule '{schedule_id}' not found")))?;

    let now = Utc::now();
    let cron_raw = payload.cron_expr.as_deref().unwrap_or(&existing.cron_expr);
    let tz_raw = payload.timezone.as_deref().unwrap_or(&existing.timezone);
    let (cron_expr, tz_name, tz, parsed) = validate_cron_and_timezone(cron_raw, Some(tz_raw), now)?;

    let (ref_kind, ref_short_name) = match payload.ref_name.as_deref() {
        Some(raw) => {
            normalize_schedule_ref(payload.ref_kind.or(Some(existing.ref_kind)), Some(raw))?
        }
        None => (
            payload.ref_kind.unwrap_or(existing.ref_kind),
            existing.ref_short_name.clone(),
        ),
    };

    let pillar_strings = match payload.pillars.as_deref() {
        Some(items) => normalize_requested_pillars(Some(items))?
            .into_iter()
            .map(|p| p.as_str().to_string())
            .collect(),
        None => existing.pillars.clone(),
    };
    let enabled = payload.enabled.unwrap_or(existing.enabled);
    let next_run_at = compute_next_run_at(&parsed, tz, existing.id, now)?;

    let updated: ScanScheduleRow = sqlx::query_as(
        "UPDATE scan_schedules
         SET ref_kind = $3,
             ref_short_name = $4,
             cron_expr = $5,
             timezone = $6,
             pillars = $7,
             enabled = $8,
             next_run_at = $9,
             updated_at = now()
         WHERE id = $1 AND project_id = $2
         RETURNING id, organization_id, project_id, ref_kind, ref_short_name,
                   cron_expr, timezone, pillars, enabled, next_run_at,
                   last_run_at, last_job_id, created_by, created_at, updated_at",
    )
    .bind(existing.id)
    .bind(project.id)
    .bind(ref_kind)
    .bind(&ref_short_name)
    .bind(&cron_expr)
    .bind(&tz_name)
    .bind(&pillar_strings)
    .bind(enabled)
    .bind(next_run_at)
    .fetch_one(&state.pool)
    .await?;

    let response = ScanScheduleResponse::from(updated);
    let target_id = response.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "scan_schedule.updated",
            target_type: "scan_schedule",
            target_id: Some(&target_id),
            metadata: json!({
                "project_slug": project.slug,
                "cron_expr": response.cron_expr,
                "timezone": response.timezone,
                "enabled": response.enabled,
            }),
        },
    )
    .await;

    Ok(Json(response))
}

/// Deletes a `ScanSchedule` (`SecurityLead+`, audited).
#[utoipa::path(
    delete,
    path = "/api/v1/organizations/{org}/projects/{project}/scan-schedules/{schedule_id}",
    tag = "scan_schedules",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("project" = String, Path, description = "Project slug or UUID"),
        ("schedule_id" = Uuid, Path, description = "ScanSchedule UUID"),
    ),
    responses(
        (status = 204, description = "ScanSchedule deleted"),
        (status = 403, description = "Requires SecurityLead+ role on project", body = ApiErrorBody),
        (status = 404, description = "Organization, project, or schedule not found", body = ApiErrorBody),
    )
)]
pub async fn delete_scan_schedule(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, project_ref, schedule_id)): Path<(String, String, Uuid)>,
) -> ApiResult<StatusCode> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    let project = find_project(&state.pool, org.id, &project_ref).await?;
    require_project_role(
        &state.pool,
        session.user.id,
        org.id,
        project.id,
        RbacRole::SecurityLead,
    )
    .await?;

    let res = sqlx::query("DELETE FROM scan_schedules WHERE id = $1 AND project_id = $2")
        .bind(schedule_id)
        .bind(project.id)
        .execute(&state.pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found(format!(
            "scan schedule '{schedule_id}' not found"
        )));
    }

    let target_id = schedule_id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "scan_schedule.deleted",
            target_type: "scan_schedule",
            target_id: Some(&target_id),
            metadata: json!({ "project_slug": project.slug }),
        },
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

/// Validates a cron expression + IANA timezone and returns the next 5 nominal execution dates
/// (`SecurityLead+` at organization level or any project in the org).
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/scan-schedules/preview",
    tag = "scan_schedules",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    request_body = PreviewScanScheduleRequest,
    responses(
        (status = 200, description = "Next 5 scheduled execution timestamps", body = PreviewScanScheduleResponse),
        (status = 400, description = "Invalid cron expression, interval < 1h, or unknown timezone", body = ApiErrorBody),
        (status = 403, description = "Requires SecurityLead+ role", body = ApiErrorBody),
    )
)]
pub async fn preview_scan_schedule(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Json(payload): Json<PreviewScanScheduleRequest>,
) -> ApiResult<Json<PreviewScanScheduleResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    // Permit org SecurityLead+ OR project-level SecurityLead+ on any project within this org.
    if require_org_role(&state.pool, session.user.id, org.id, RbacRole::SecurityLead)
        .await
        .is_err()
    {
        let has_project_lead: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM project_members pm
                 JOIN projects p ON p.id = pm.project_id
                 WHERE p.organization_id = $1 AND pm.user_id = $2
                   AND pm.role IN ('security_lead', 'admin')
                 UNION ALL
                 SELECT 1 FROM team_project_roles tpr
                 JOIN team_members tm ON tm.team_id = tpr.team_id
                 JOIN projects p ON p.id = tpr.project_id
                 WHERE p.organization_id = $1 AND tm.user_id = $2
                   AND tpr.role IN ('security_lead', 'admin')
             )",
        )
        .bind(org.id)
        .bind(session.user.id)
        .fetch_one(&state.pool)
        .await?;
        if !has_project_lead {
            return Err(ApiError::forbidden(
                "requires SecurityLead or Admin role to preview scan schedules",
            ));
        }
    }

    let now = Utc::now();
    let (cron_expr, timezone, tz, parsed) =
        validate_cron_and_timezone(&payload.cron_expr, payload.timezone.as_deref(), now)?;
    let next_runs = parsed.upcoming(now, tz, 5);

    Ok(Json(PreviewScanScheduleResponse {
        cron_expr,
        timezone,
        next_runs,
    }))
}
