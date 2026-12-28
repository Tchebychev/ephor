//! Cron `ScanSchedule` CRUD and preview endpoints (`ADR 0008` / `#71`).

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::db;
use crate::error::{ApiError, ApiErrorBody, ApiResult};
use crate::git_refs::GitRefKind;
use crate::middleware::SessionUser;
use crate::rbac::{
    effective_org_role, effective_project_role, require_any_org_or_project_role, require_org_role,
    require_project_role, RbacRole,
};
use crate::routes::projects::find_project;
use crate::scanner::normalize_requested_pillars;
use crate::scanner::schedule::{
    compute_next_run_at, normalize_schedule_ref, validate_cron_and_timezone, CronSchedule,
    ScanScheduleResponse, ScanScheduleRow,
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

/// One organization-level cron applied to all current and future projects or an explicit subset.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct OrganizationScanScheduleRequest {
    /// Apply to all projects that currently belong to the organization and any added later.
    pub all_projects: bool,
    /// Project UUIDs used when `all_projects` is false.
    #[serde(default)]
    pub project_ids: Vec<Uuid>,
    /// 5-field POSIX cron expression (`minute hour dom month dow`, interval >= 1 hour).
    pub cron_expr: String,
    /// Optional IANA timezone identifier (defaults to `"UTC"`).
    #[serde(default)]
    pub timezone: Option<String>,
    /// Optional target reference kind (defaults to `branch`).
    #[serde(default)]
    pub ref_kind: Option<GitRefKind>,
    /// Optional short reference name; omit to follow each project's default branch.
    #[serde(default)]
    pub ref_name: Option<String>,
    /// Optional pillar subset; defaults to all three pillars.
    #[serde(default)]
    pub pillars: Option<Vec<String>>,
    /// Whether this schedule is active.
    pub enabled: bool,
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct OrganizationScanScheduleRow {
    id: Uuid,
    organization_id: Uuid,
    all_projects: bool,
    ref_kind: GitRefKind,
    ref_short_name: Option<String>,
    cron_expr: String,
    timezone: String,
    pillars: Vec<String>,
    enabled: bool,
    project_ids: Vec<Uuid>,
    next_run_at: Option<DateTime<Utc>>,
    last_run_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct OrganizationScanScheduleHeader {
    all_projects: bool,
}

/// Public API representation of an organization-level cron.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct OrganizationScanScheduleResponse {
    pub id: Uuid,
    pub organization_id: Uuid,
    /// Whether this schedule includes all current and future organization projects.
    pub all_projects: bool,
    /// Project targets currently synchronized to per-project schedules.
    pub project_ids: Vec<Uuid>,
    pub ref_kind: GitRefKind,
    pub ref_short_name: Option<String>,
    pub git_ref: Option<String>,
    pub cron_expr: String,
    pub timezone: String,
    pub pillars: Vec<String>,
    pub enabled: bool,
    pub next_run_at: Option<DateTime<Utc>>,
    pub last_run_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<OrganizationScanScheduleRow> for OrganizationScanScheduleResponse {
    fn from(row: OrganizationScanScheduleRow) -> Self {
        let git_ref = row
            .ref_short_name
            .as_deref()
            .map(|name| row.ref_kind.qualify(name));
        Self {
            id: row.id,
            organization_id: row.organization_id,
            all_projects: row.all_projects,
            project_ids: row.project_ids,
            ref_kind: row.ref_kind,
            ref_short_name: row.ref_short_name,
            git_ref,
            cron_expr: row.cron_expr,
            timezone: row.timezone,
            pillars: row.pillars,
            enabled: row.enabled,
            next_run_at: row.next_run_at,
            last_run_at: row.last_run_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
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
         WHERE project_id = $1 AND organization_schedule_id IS NULL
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
         WHERE id = $1 AND project_id = $2 AND organization_schedule_id IS NULL",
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
           AND organization_schedule_id IS NULL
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

    let res = sqlx::query(
        "DELETE FROM scan_schedules
         WHERE id = $1 AND project_id = $2 AND organization_schedule_id IS NULL",
    )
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
    require_any_org_or_project_role(&state.pool, session.user.id, org.id, RbacRole::SecurityLead)
        .await?;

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

#[derive(Debug, Clone)]
struct ValidatedOrganizationScanSchedule {
    cron_expr: String,
    timezone: String,
    timezone_tz: Tz,
    parsed: CronSchedule,
    ref_kind: GitRefKind,
    ref_short_name: Option<String>,
    pillars: Vec<String>,
    enabled: bool,
}

fn validate_organization_schedule(
    payload: &OrganizationScanScheduleRequest,
    now: DateTime<Utc>,
) -> ApiResult<ValidatedOrganizationScanSchedule> {
    let (cron_expr, timezone, timezone_tz, parsed) =
        validate_cron_and_timezone(&payload.cron_expr, payload.timezone.as_deref(), now)?;
    let (ref_kind, ref_short_name) =
        normalize_schedule_ref(payload.ref_kind, payload.ref_name.as_deref())?;
    let pillars = normalize_requested_pillars(payload.pillars.as_deref())?
        .into_iter()
        .map(|pillar| pillar.as_str().to_string())
        .collect();
    Ok(ValidatedOrganizationScanSchedule {
        cron_expr,
        timezone,
        timezone_tz,
        parsed,
        ref_kind,
        ref_short_name,
        pillars,
        enabled: payload.enabled,
    })
}

async fn resolve_organization_schedule_projects(
    pool: &sqlx::PgPool,
    user_id: Uuid,
    organization_id: Uuid,
    all_projects: bool,
    requested_project_ids: &[Uuid],
) -> ApiResult<Vec<Uuid>> {
    let mut project_ids = if all_projects {
        if !requested_project_ids.is_empty() {
            return Err(ApiError::bad_request(
                "project_ids must be empty when all_projects is true",
            ));
        }
        require_org_role(pool, user_id, organization_id, RbacRole::SecurityLead).await?;
        sqlx::query_scalar("SELECT id FROM projects WHERE organization_id = $1 ORDER BY id")
            .bind(organization_id)
            .fetch_all(pool)
            .await?
    } else {
        if requested_project_ids.is_empty() {
            return Err(ApiError::bad_request(
                "select at least one project when all_projects is false",
            ));
        }
        if requested_project_ids
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != requested_project_ids.len()
        {
            return Err(ApiError::bad_request(
                "project_ids must not contain duplicates",
            ));
        }
        let found: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM projects
             WHERE organization_id = $1 AND id = ANY($2)",
        )
        .bind(organization_id)
        .bind(requested_project_ids)
        .fetch_all(pool)
        .await?;
        if found.len() != requested_project_ids.len() {
            return Err(ApiError::bad_request(
                "one or more project_ids do not belong to this organization",
            ));
        }
        require_organization_schedule_scope(
            pool,
            user_id,
            organization_id,
            false,
            requested_project_ids,
        )
        .await?;
        found
    };

    project_ids.sort_unstable();
    if project_ids.is_empty() {
        return Err(ApiError::bad_request(
            "an organization scan schedule requires at least one project",
        ));
    }
    Ok(project_ids)
}

async fn can_manage_organization_schedule_scope(
    pool: &sqlx::PgPool,
    user_id: Uuid,
    organization_id: Uuid,
    all_projects: bool,
    project_ids: &[Uuid],
) -> ApiResult<bool> {
    if all_projects || project_ids.is_empty() {
        return Ok(effective_org_role(pool, user_id, organization_id)
            .await?
            .is_some_and(|role| role.satisfies(RbacRole::SecurityLead)));
    }
    for project_id in project_ids {
        if !effective_project_role(pool, user_id, organization_id, *project_id)
            .await?
            .is_some_and(|role| role.satisfies(RbacRole::SecurityLead))
        {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn require_organization_schedule_scope(
    pool: &sqlx::PgPool,
    user_id: Uuid,
    organization_id: Uuid,
    all_projects: bool,
    project_ids: &[Uuid],
) -> ApiResult<()> {
    if can_manage_organization_schedule_scope(
        pool,
        user_id,
        organization_id,
        all_projects,
        project_ids,
    )
    .await?
    {
        Ok(())
    } else {
        Err(ApiError::forbidden(
            "requires SecurityLead role on the organization or every scheduled project",
        ))
    }
}

async fn load_organization_scan_schedule(
    pool: &sqlx::PgPool,
    organization_id: Uuid,
    schedule_id: Uuid,
) -> ApiResult<OrganizationScanScheduleRow> {
    sqlx::query_as(
        "SELECT os.id, os.organization_id, os.all_projects, os.ref_kind,
                os.ref_short_name, os.cron_expr, os.timezone, os.pillars, os.enabled,
                COALESCE(
                    array_agg(ss.project_id ORDER BY ss.project_id)
                        FILTER (WHERE ss.project_id IS NOT NULL),
                    ARRAY[]::UUID[]
                ) AS project_ids,
                MIN(ss.next_run_at) AS next_run_at,
                MAX(ss.last_run_at) AS last_run_at,
                os.created_at, os.updated_at
         FROM organization_scan_schedules os
         LEFT JOIN scan_schedules ss ON ss.organization_schedule_id = os.id
         WHERE os.id = $1 AND os.organization_id = $2
         GROUP BY os.id",
    )
    .bind(schedule_id)
    .bind(organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| {
        ApiError::not_found(format!(
            "organization scan schedule '{schedule_id}' not found"
        ))
    })
}

async fn sync_organization_schedule_projects(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    schedule_id: Uuid,
    organization_id: Uuid,
    project_ids: &[Uuid],
    schedule: &ValidatedOrganizationScanSchedule,
    now: DateTime<Utc>,
    created_by: Uuid,
) -> ApiResult<()> {
    let existing: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT id, project_id
         FROM scan_schedules
         WHERE organization_schedule_id = $1",
    )
    .bind(schedule_id)
    .fetch_all(&mut **tx)
    .await?;

    for (child_id, project_id) in &existing {
        if !project_ids.contains(project_id) {
            sqlx::query("DELETE FROM scan_schedules WHERE id = $1")
                .bind(child_id)
                .execute(&mut **tx)
                .await?;
        }
    }

    for project_id in project_ids {
        let child_id = existing
            .iter()
            .find_map(|(id, existing_project_id)| {
                (existing_project_id == project_id).then_some(*id)
            })
            .unwrap_or_else(Uuid::new_v4);
        let next_run_at =
            compute_next_run_at(&schedule.parsed, schedule.timezone_tz, child_id, now)?;
        if existing
            .iter()
            .any(|(_, existing_project_id)| existing_project_id == project_id)
        {
            sqlx::query(
                "UPDATE scan_schedules
                 SET ref_kind = $3, ref_short_name = $4, cron_expr = $5, timezone = $6,
                     pillars = $7, enabled = $8, next_run_at = $9, updated_at = now()
                 WHERE id = $1 AND organization_schedule_id = $2",
            )
            .bind(child_id)
            .bind(schedule_id)
            .bind(schedule.ref_kind)
            .bind(&schedule.ref_short_name)
            .bind(&schedule.cron_expr)
            .bind(&schedule.timezone)
            .bind(&schedule.pillars)
            .bind(schedule.enabled)
            .bind(next_run_at)
            .execute(&mut **tx)
            .await?;
        } else {
            sqlx::query(
                "INSERT INTO scan_schedules (
                    id, organization_id, project_id, organization_schedule_id,
                    ref_kind, ref_short_name, cron_expr, timezone, pillars,
                    enabled, next_run_at, created_by
                 )
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
            )
            .bind(child_id)
            .bind(organization_id)
            .bind(project_id)
            .bind(schedule_id)
            .bind(schedule.ref_kind)
            .bind(&schedule.ref_short_name)
            .bind(&schedule.cron_expr)
            .bind(&schedule.timezone)
            .bind(&schedule.pillars)
            .bind(schedule.enabled)
            .bind(next_run_at)
            .bind(created_by)
            .execute(&mut **tx)
            .await?;
        }
    }
    Ok(())
}

/// Lists organization cron schedules that the caller can manage (`SecurityLead+`).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/scan-schedules",
    tag = "scan_schedules",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    responses(
        (status = 200, description = "Organization cron schedules visible through RBAC", body = [OrganizationScanScheduleResponse]),
        (status = 403, description = "Requires SecurityLead+ role in the organization or on a project", body = ApiErrorBody),
        (status = 404, description = "Organization not found", body = ApiErrorBody),
    )
)]
pub async fn list_organization_scan_schedules(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
) -> ApiResult<Json<Vec<OrganizationScanScheduleResponse>>> {
    let organization = db::find_organization(&state.pool, &org_ref).await?;
    require_any_org_or_project_role(
        &state.pool,
        session.user.id,
        organization.id,
        RbacRole::SecurityLead,
    )
    .await?;
    let rows: Vec<OrganizationScanScheduleRow> = sqlx::query_as(
        "SELECT os.id, os.organization_id, os.all_projects, os.ref_kind,
                os.ref_short_name, os.cron_expr, os.timezone, os.pillars, os.enabled,
                COALESCE(
                    array_agg(ss.project_id ORDER BY ss.project_id)
                        FILTER (WHERE ss.project_id IS NOT NULL),
                    ARRAY[]::UUID[]
                ) AS project_ids,
                MIN(ss.next_run_at) AS next_run_at,
                MAX(ss.last_run_at) AS last_run_at,
                os.created_at, os.updated_at
         FROM organization_scan_schedules os
         LEFT JOIN scan_schedules ss ON ss.organization_schedule_id = os.id
         WHERE os.organization_id = $1
         GROUP BY os.id
         ORDER BY os.created_at DESC",
    )
    .bind(organization.id)
    .fetch_all(&state.pool)
    .await?;

    let mut visible = Vec::new();
    for row in rows {
        if can_manage_organization_schedule_scope(
            &state.pool,
            session.user.id,
            organization.id,
            row.all_projects,
            &row.project_ids,
        )
        .await?
        {
            visible.push(OrganizationScanScheduleResponse::from(row));
        }
    }
    Ok(Json(visible))
}

/// Creates one organization cron and its per-project worker schedules.
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/scan-schedules",
    tag = "scan_schedules",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    request_body = OrganizationScanScheduleRequest,
    responses(
        (status = 201, description = "Organization scan schedule created", body = OrganizationScanScheduleResponse),
        (status = 400, description = "Invalid cron, timezone, reference, or project scope", body = ApiErrorBody),
        (status = 403, description = "Requires SecurityLead+ role on the organization or selected projects", body = ApiErrorBody),
        (status = 404, description = "Organization not found", body = ApiErrorBody),
    )
)]
#[allow(clippy::too_many_lines)]
pub async fn create_organization_scan_schedule(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Json(payload): Json<OrganizationScanScheduleRequest>,
) -> ApiResult<(StatusCode, Json<OrganizationScanScheduleResponse>)> {
    let organization = db::find_organization(&state.pool, &org_ref).await?;
    let project_ids = resolve_organization_schedule_projects(
        &state.pool,
        session.user.id,
        organization.id,
        payload.all_projects,
        &payload.project_ids,
    )
    .await?;
    let now = Utc::now();
    let schedule = validate_organization_schedule(&payload, now)?;
    let schedule_id = Uuid::new_v4();
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "INSERT INTO organization_scan_schedules (
            id, organization_id, all_projects, ref_kind, ref_short_name,
            cron_expr, timezone, pillars, enabled, created_by
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(schedule_id)
    .bind(organization.id)
    .bind(payload.all_projects)
    .bind(schedule.ref_kind)
    .bind(&schedule.ref_short_name)
    .bind(&schedule.cron_expr)
    .bind(&schedule.timezone)
    .bind(&schedule.pillars)
    .bind(schedule.enabled)
    .bind(session.user.id)
    .execute(&mut *tx)
    .await?;
    sync_organization_schedule_projects(
        &mut tx,
        schedule_id,
        organization.id,
        &project_ids,
        &schedule,
        now,
        session.user.id,
    )
    .await?;
    let target_id = schedule_id.to_string();
    audit::record_event_tx(
        &mut tx,
        AuditEvent {
            organization_id: organization.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "organization_scan_schedule.created",
            target_type: "organization_scan_schedule",
            target_id: Some(&target_id),
            metadata: json!({
                "all_projects": payload.all_projects,
                "project_count": project_ids.len(),
                "cron_expr": schedule.cron_expr,
                "timezone": schedule.timezone,
                "enabled": schedule.enabled,
            }),
        },
    )
    .await?;
    tx.commit().await?;
    let response =
        load_organization_scan_schedule(&state.pool, organization.id, schedule_id).await?;
    Ok((StatusCode::CREATED, Json(response.into())))
}

/// Replaces an organization cron and its project scope (`SecurityLead+`).
#[utoipa::path(
    put,
    path = "/api/v1/organizations/{org}/scan-schedules/{schedule_id}",
    tag = "scan_schedules",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("schedule_id" = Uuid, Path, description = "Organization scan schedule UUID"),
    ),
    request_body = OrganizationScanScheduleRequest,
    responses(
        (status = 200, description = "Organization scan schedule updated", body = OrganizationScanScheduleResponse),
        (status = 400, description = "Invalid cron, timezone, reference, or project scope", body = ApiErrorBody),
        (status = 403, description = "Requires SecurityLead+ role on the organization or every scheduled project", body = ApiErrorBody),
        (status = 404, description = "Organization or schedule not found", body = ApiErrorBody),
    )
)]
#[allow(clippy::too_many_lines)]
pub async fn update_organization_scan_schedule(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, schedule_id)): Path<(String, Uuid)>,
    Json(payload): Json<OrganizationScanScheduleRequest>,
) -> ApiResult<Json<OrganizationScanScheduleResponse>> {
    let organization = db::find_organization(&state.pool, &org_ref).await?;
    let mut tx = state.pool.begin().await?;
    let existing: OrganizationScanScheduleHeader = sqlx::query_as(
        "SELECT all_projects
         FROM organization_scan_schedules
         WHERE id = $1 AND organization_id = $2
         FOR UPDATE",
    )
    .bind(schedule_id)
    .bind(organization.id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| {
        ApiError::not_found(format!(
            "organization scan schedule '{schedule_id}' not found"
        ))
    })?;
    let existing_project_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT project_id
         FROM scan_schedules
         WHERE organization_schedule_id = $1
         ORDER BY project_id",
    )
    .bind(schedule_id)
    .fetch_all(&mut *tx)
    .await?;
    require_organization_schedule_scope(
        &state.pool,
        session.user.id,
        organization.id,
        existing.all_projects,
        &existing_project_ids,
    )
    .await?;
    let project_ids = resolve_organization_schedule_projects(
        &state.pool,
        session.user.id,
        organization.id,
        payload.all_projects,
        &payload.project_ids,
    )
    .await?;
    let now = Utc::now();
    let schedule = validate_organization_schedule(&payload, now)?;

    sqlx::query(
        "UPDATE organization_scan_schedules
         SET all_projects = $3, ref_kind = $4, ref_short_name = $5,
             cron_expr = $6, timezone = $7, pillars = $8, enabled = $9,
             updated_at = now()
         WHERE id = $1 AND organization_id = $2",
    )
    .bind(schedule_id)
    .bind(organization.id)
    .bind(payload.all_projects)
    .bind(schedule.ref_kind)
    .bind(&schedule.ref_short_name)
    .bind(&schedule.cron_expr)
    .bind(&schedule.timezone)
    .bind(&schedule.pillars)
    .bind(schedule.enabled)
    .execute(&mut *tx)
    .await?;
    sync_organization_schedule_projects(
        &mut tx,
        schedule_id,
        organization.id,
        &project_ids,
        &schedule,
        now,
        session.user.id,
    )
    .await?;
    let target_id = schedule_id.to_string();
    audit::record_event_tx(
        &mut tx,
        AuditEvent {
            organization_id: organization.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "organization_scan_schedule.updated",
            target_type: "organization_scan_schedule",
            target_id: Some(&target_id),
            metadata: json!({
                "all_projects": payload.all_projects,
                "project_count": project_ids.len(),
                "cron_expr": schedule.cron_expr,
                "timezone": schedule.timezone,
                "enabled": schedule.enabled,
            }),
        },
    )
    .await?;
    tx.commit().await?;
    let response =
        load_organization_scan_schedule(&state.pool, organization.id, schedule_id).await?;
    Ok(Json(response.into()))
}

/// Deletes an organization cron and all of its per-project worker schedules.
#[utoipa::path(
    delete,
    path = "/api/v1/organizations/{org}/scan-schedules/{schedule_id}",
    tag = "scan_schedules",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("schedule_id" = Uuid, Path, description = "Organization scan schedule UUID"),
    ),
    responses(
        (status = 204, description = "Organization scan schedule deleted"),
        (status = 403, description = "Requires SecurityLead+ role on the organization or every scheduled project", body = ApiErrorBody),
        (status = 404, description = "Organization or schedule not found", body = ApiErrorBody),
    )
)]
pub async fn delete_organization_scan_schedule(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, schedule_id)): Path<(String, Uuid)>,
) -> ApiResult<StatusCode> {
    let organization = db::find_organization(&state.pool, &org_ref).await?;
    let mut tx = state.pool.begin().await?;
    let existing: OrganizationScanScheduleHeader = sqlx::query_as(
        "SELECT all_projects
         FROM organization_scan_schedules
         WHERE id = $1 AND organization_id = $2
         FOR UPDATE",
    )
    .bind(schedule_id)
    .bind(organization.id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| {
        ApiError::not_found(format!(
            "organization scan schedule '{schedule_id}' not found"
        ))
    })?;
    let project_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT project_id
         FROM scan_schedules
         WHERE organization_schedule_id = $1",
    )
    .bind(schedule_id)
    .fetch_all(&mut *tx)
    .await?;
    require_organization_schedule_scope(
        &state.pool,
        session.user.id,
        organization.id,
        existing.all_projects,
        &project_ids,
    )
    .await?;

    sqlx::query(
        "DELETE FROM organization_scan_schedules
         WHERE id = $1 AND organization_id = $2",
    )
    .bind(schedule_id)
    .bind(organization.id)
    .execute(&mut *tx)
    .await?;
    let target_id = schedule_id.to_string();
    audit::record_event_tx(
        &mut tx,
        AuditEvent {
            organization_id: organization.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "organization_scan_schedule.deleted",
            target_type: "organization_scan_schedule",
            target_id: Some(&target_id),
            metadata: json!({ "project_count": project_ids.len() }),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
