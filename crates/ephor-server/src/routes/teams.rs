//! `Team` CRUD, member assignment, and N:N `Team <-> Project` RBAC role binding endpoints.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::auth::UserSummary;
use crate::db;
use crate::error::{ApiError, ApiErrorBody, ApiResult};
use crate::middleware::SessionUser;
use crate::rbac::{effective_org_role, require_org_role, RbacRole};
use crate::routes::organizations::UpsertMemberRoleRequest;
use crate::routes::projects::find_project;
use crate::state::AppState;

/// Persistent `Team` entity within an `Organization`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, sqlx::FromRow, ToSchema)]
pub struct Team {
    /// Unique team identifier.
    pub id: Uuid,
    /// Owning organization identifier.
    pub organization_id: Uuid,
    /// URL-safe slug unique within the organization.
    pub slug: String,
    /// Human-readable team name.
    pub name: String,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

/// N:N binding granting a `Team` a specific `RbacRole` on a `Project`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TeamProjectRoleResponse {
    /// Team identifier.
    pub team_id: Uuid,
    /// Project identifier.
    pub project_id: Uuid,
    /// Project slug.
    pub project_slug: String,
    /// Granted RBAC role.
    pub role: RbacRole,
    /// Binding creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
}

/// Detailed `Team` view including members and N:N project role bindings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TeamDetailResponse {
    /// Core team record.
    pub team: Team,
    /// Users belonging to this team.
    pub members: Vec<UserSummary>,
    /// Projects bound to this team and their granted roles.
    pub project_roles: Vec<TeamProjectRoleResponse>,
}

/// Request payload for `POST /api/v1/organizations/{org}/teams`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateTeamRequest {
    /// URL-safe team slug unique within the organization.
    pub slug: String,
    /// Human-readable team name.
    pub name: String,
}

/// Request payload for `PATCH /api/v1/organizations/{org}/teams/{team}`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpdateTeamRequest {
    /// Updated display name.
    pub name: String,
}

async fn find_team(pool: &PgPool, organization_id: Uuid, team_ref: &str) -> ApiResult<Team> {
    let parsed_uuid = Uuid::parse_str(team_ref).ok();
    let row: Option<Team> = sqlx::query_as(
        "SELECT id, organization_id, slug, name, created_at, updated_at
         FROM teams
         WHERE organization_id = $1
           AND (slug = $2 OR ($3::uuid IS NOT NULL AND id = $3))",
    )
    .bind(organization_id)
    .bind(team_ref)
    .bind(parsed_uuid)
    .fetch_optional(pool)
    .await?;

    row.ok_or_else(|| ApiError::not_found(format!("team '{team_ref}' not found")))
}

/// Lists `Team`s visible to the caller inside `org`.
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/teams",
    tag = "teams",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    responses(
        (status = 200, description = "Visible teams", body = [Team]),
        (status = 403, description = "Access denied", body = ApiErrorBody),
    )
)]
pub async fn list_teams(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
) -> ApiResult<Json<Vec<Team>>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    let org_role = effective_org_role(&state.pool, session.user.id, org.id).await?;

    let teams: Vec<Team> = if org_role.is_some() {
        sqlx::query_as(
            "SELECT id, organization_id, slug, name, created_at, updated_at
             FROM teams
             WHERE organization_id = $1
             ORDER BY slug ASC",
        )
        .bind(org.id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as(
            "SELECT t.id, t.organization_id, t.slug, t.name, t.created_at, t.updated_at
             FROM teams t
             JOIN team_members tm ON tm.team_id = t.id
             WHERE t.organization_id = $1 AND tm.user_id = $2
             ORDER BY t.slug ASC",
        )
        .bind(org.id)
        .bind(session.user.id)
        .fetch_all(&state.pool)
        .await?
    };

    Ok(Json(teams))
}

/// Creates a new `Team` within `org` (`Admin` only).
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/teams",
    tag = "teams",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    request_body = CreateTeamRequest,
    responses(
        (status = 201, description = "Team created", body = Team),
        (status = 400, description = "Invalid slug or name", body = ApiErrorBody),
        (status = 403, description = "Requires organization Admin role", body = ApiErrorBody),
        (status = 409, description = "Team slug already exists", body = ApiErrorBody),
    )
)]
pub async fn create_team(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Json(payload): Json<CreateTeamRequest>,
) -> ApiResult<(StatusCode, Json<Team>)> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let slug = db::normalize_slug(&payload.slug, "team slug")?;
    let name = payload.name.trim();
    if name.is_empty() || name.len() > 128 {
        return Err(ApiError::bad_request(
            "team name must be 1..=128 characters",
        ));
    }

    let team: Team = sqlx::query_as(
        "INSERT INTO teams (organization_id, slug, name)
         VALUES ($1, $2, $3)
         RETURNING id, organization_id, slug, name, created_at, updated_at",
    )
    .bind(org.id)
    .bind(&slug)
    .bind(name)
    .fetch_one(&state.pool)
    .await?;

    let target_id = team.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "team.created",
            target_type: "team",
            target_id: Some(&target_id),
            metadata: json!({ "slug": team.slug, "name": team.name }),
        },
    )
    .await;

    Ok((StatusCode::CREATED, Json(team)))
}

#[derive(sqlx::FromRow)]
struct TeamBindingRow {
    team_id: Uuid,
    project_id: Uuid,
    project_slug: String,
    role: String,
    created_at: DateTime<Utc>,
}

/// Fetches a `Team` along with its members and N:N `Project` role bindings.
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/teams/{team}",
    tag = "teams",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("team" = String, Path, description = "Team slug or UUID"),
    ),
    responses(
        (status = 200, description = "Team details", body = TeamDetailResponse),
        (status = 403, description = "Access denied", body = ApiErrorBody),
        (status = 404, description = "Team not found", body = ApiErrorBody),
    )
)]
pub async fn get_team(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, team_ref)): Path<(String, String)>,
) -> ApiResult<Json<TeamDetailResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    let team = find_team(&state.pool, org.id, &team_ref).await?;

    let org_role = effective_org_role(&state.pool, session.user.id, org.id).await?;
    if org_role.is_none() {
        let is_member: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM team_members WHERE team_id = $1 AND user_id = $2)",
        )
        .bind(team.id)
        .bind(session.user.id)
        .fetch_one(&state.pool)
        .await?;
        if !is_member {
            return Err(ApiError::forbidden("not a member of this team"));
        }
    }

    let members: Vec<UserSummary> = sqlx::query_as(
        "SELECT u.id, u.email, u.display_name, u.is_active, u.is_break_glass
         FROM team_members tm
         JOIN users u ON u.id = tm.user_id
         WHERE tm.team_id = $1
         ORDER BY u.email ASC",
    )
    .bind(team.id)
    .fetch_all(&state.pool)
    .await?;

    let binding_rows: Vec<TeamBindingRow> = sqlx::query_as(
        "SELECT tpr.team_id, tpr.project_id, p.slug AS project_slug, tpr.role, tpr.created_at
         FROM team_project_roles tpr
         JOIN projects p ON p.id = tpr.project_id
         WHERE tpr.team_id = $1
         ORDER BY p.slug ASC",
    )
    .bind(team.id)
    .fetch_all(&state.pool)
    .await?;

    let mut project_roles = Vec::with_capacity(binding_rows.len());
    for row in binding_rows {
        let role = row.role.parse::<RbacRole>().map_err(ApiError::internal)?;
        project_roles.push(TeamProjectRoleResponse {
            team_id: row.team_id,
            project_id: row.project_id,
            project_slug: row.project_slug,
            role,
            created_at: row.created_at,
        });
    }

    Ok(Json(TeamDetailResponse {
        team,
        members,
        project_roles,
    }))
}

/// Updates a `Team`'s display name (`Admin` only).
#[utoipa::path(
    patch,
    path = "/api/v1/organizations/{org}/teams/{team}",
    tag = "teams",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("team" = String, Path, description = "Team slug or UUID"),
    ),
    request_body = UpdateTeamRequest,
    responses(
        (status = 200, description = "Team updated", body = Team),
        (status = 400, description = "Invalid name", body = ApiErrorBody),
        (status = 403, description = "Requires organization Admin role", body = ApiErrorBody),
        (status = 404, description = "Team not found", body = ApiErrorBody),
    )
)]
pub async fn update_team(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, team_ref)): Path<(String, String)>,
    Json(payload): Json<UpdateTeamRequest>,
) -> ApiResult<Json<Team>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;
    let team = find_team(&state.pool, org.id, &team_ref).await?;

    let name = payload.name.trim();
    if name.is_empty() || name.len() > 128 {
        return Err(ApiError::bad_request(
            "team name must be 1..=128 characters",
        ));
    }

    let updated: Team = sqlx::query_as(
        "UPDATE teams
         SET name = $2, updated_at = now()
         WHERE id = $1
         RETURNING id, organization_id, slug, name, created_at, updated_at",
    )
    .bind(team.id)
    .bind(name)
    .fetch_one(&state.pool)
    .await?;

    let target_id = updated.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "team.updated",
            target_type: "team",
            target_id: Some(&target_id),
            metadata: json!({ "slug": updated.slug, "name": updated.name }),
        },
    )
    .await;

    Ok(Json(updated))
}

/// Deletes a `Team` (`Admin` only).
#[utoipa::path(
    delete,
    path = "/api/v1/organizations/{org}/teams/{team}",
    tag = "teams",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("team" = String, Path, description = "Team slug or UUID"),
    ),
    responses(
        (status = 204, description = "Team deleted"),
        (status = 403, description = "Requires organization Admin role", body = ApiErrorBody),
        (status = 404, description = "Team not found", body = ApiErrorBody),
    )
)]
pub async fn delete_team(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, team_ref)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;
    let team = find_team(&state.pool, org.id, &team_ref).await?;

    sqlx::query("DELETE FROM teams WHERE id = $1")
        .bind(team.id)
        .execute(&state.pool)
        .await?;

    let target_id = team.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "team.deleted",
            target_type: "team",
            target_id: Some(&target_id),
            metadata: json!({ "slug": team.slug }),
        },
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

/// Adds a user to a `Team` (`Admin` only, idempotent).
#[utoipa::path(
    put,
    path = "/api/v1/organizations/{org}/teams/{team}/members/{user_id}",
    tag = "teams",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("team" = String, Path, description = "Team slug or UUID"),
        ("user_id" = Uuid, Path, description = "Target user UUID"),
    ),
    responses(
        (status = 204, description = "User added to team"),
        (status = 403, description = "Requires organization Admin role", body = ApiErrorBody),
        (status = 404, description = "Team or user not found", body = ApiErrorBody),
    )
)]
pub async fn add_team_member(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, team_ref, target_user_id)): Path<(String, String, Uuid)>,
) -> ApiResult<StatusCode> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;
    let team = find_team(&state.pool, org.id, &team_ref).await?;

    let user_exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)")
        .bind(target_user_id)
        .fetch_one(&state.pool)
        .await?;
    if !user_exists {
        return Err(ApiError::not_found("user not found"));
    }

    sqlx::query(
        "INSERT INTO team_members (team_id, user_id)
         VALUES ($1, $2)
         ON CONFLICT (team_id, user_id) DO NOTHING",
    )
    .bind(team.id)
    .bind(target_user_id)
    .execute(&state.pool)
    .await?;

    let target_id = format!("{}:{target_user_id}", team.id);
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "team.member.added",
            target_type: "membership",
            target_id: Some(&target_id),
            metadata: json!({
                "team_slug": team.slug,
                "user_id": target_user_id,
            }),
        },
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

/// Removes a user from a `Team` (`Admin` only).
#[utoipa::path(
    delete,
    path = "/api/v1/organizations/{org}/teams/{team}/members/{user_id}",
    tag = "teams",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("team" = String, Path, description = "Team slug or UUID"),
        ("user_id" = Uuid, Path, description = "Target user UUID"),
    ),
    responses(
        (status = 204, description = "User removed from team"),
        (status = 403, description = "Requires organization Admin role", body = ApiErrorBody),
        (status = 404, description = "Team membership not found", body = ApiErrorBody),
    )
)]
pub async fn remove_team_member(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, team_ref, target_user_id)): Path<(String, String, Uuid)>,
) -> ApiResult<StatusCode> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;
    let team = find_team(&state.pool, org.id, &team_ref).await?;

    let result = sqlx::query("DELETE FROM team_members WHERE team_id = $1 AND user_id = $2")
        .bind(team.id)
        .bind(target_user_id)
        .execute(&state.pool)
        .await?;

    if result.rows_affected() == 0 {
        return Err(ApiError::not_found("team membership not found"));
    }

    let target_id = format!("{}:{target_user_id}", team.id);
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "team.member.removed",
            target_type: "membership",
            target_id: Some(&target_id),
            metadata: json!({
                "team_slug": team.slug,
                "user_id": target_user_id,
            }),
        },
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

/// Upserts an N:N `Team <-> Project` RBAC role binding (`Admin` only).
#[utoipa::path(
    put,
    path = "/api/v1/organizations/{org}/teams/{team}/projects/{project}",
    tag = "teams",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("team" = String, Path, description = "Team slug or UUID"),
        ("project" = String, Path, description = "Project slug or UUID"),
    ),
    request_body = UpsertMemberRoleRequest,
    responses(
        (status = 200, description = "Team-Project role binding upserted", body = TeamProjectRoleResponse),
        (status = 403, description = "Requires organization Admin role", body = ApiErrorBody),
        (status = 404, description = "Team or project not found", body = ApiErrorBody),
    )
)]
pub async fn upsert_team_project_role(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, team_ref, project_ref)): Path<(String, String, String)>,
    Json(payload): Json<UpsertMemberRoleRequest>,
) -> ApiResult<Json<TeamProjectRoleResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;
    let team = find_team(&state.pool, org.id, &team_ref).await?;
    let project = find_project(&state.pool, org.id, &project_ref).await?;

    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO team_project_roles (team_id, project_id, role)
         VALUES ($1, $2, $3)
         ON CONFLICT (team_id, project_id)
         DO UPDATE SET role = EXCLUDED.role
         RETURNING created_at",
    )
    .bind(team.id)
    .bind(project.id)
    .bind(payload.role.as_str())
    .fetch_one(&state.pool)
    .await?;

    let target_id = format!("{}:{}", team.id, project.id);
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "team.project_role.upserted",
            target_type: "membership",
            target_id: Some(&target_id),
            metadata: json!({
                "team_slug": team.slug,
                "project_slug": project.slug,
                "role": payload.role.as_str(),
            }),
        },
    )
    .await;

    Ok(Json(TeamProjectRoleResponse {
        team_id: team.id,
        project_id: project.id,
        project_slug: project.slug,
        role: payload.role,
        created_at,
    }))
}

/// Removes an N:N `Team <-> Project` RBAC role binding (`Admin` only).
#[utoipa::path(
    delete,
    path = "/api/v1/organizations/{org}/teams/{team}/projects/{project}",
    tag = "teams",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("team" = String, Path, description = "Team slug or UUID"),
        ("project" = String, Path, description = "Project slug or UUID"),
    ),
    responses(
        (status = 204, description = "Team-Project role binding removed"),
        (status = 403, description = "Requires organization Admin role", body = ApiErrorBody),
        (status = 404, description = "Binding not found", body = ApiErrorBody),
    )
)]
pub async fn remove_team_project_role(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, team_ref, project_ref)): Path<(String, String, String)>,
) -> ApiResult<StatusCode> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;
    let team = find_team(&state.pool, org.id, &team_ref).await?;
    let project = find_project(&state.pool, org.id, &project_ref).await?;

    let result = sqlx::query(
        "DELETE FROM team_project_roles
         WHERE team_id = $1 AND project_id = $2",
    )
    .bind(team.id)
    .bind(project.id)
    .execute(&state.pool)
    .await?;

    if result.rows_affected() == 0 {
        return Err(ApiError::not_found("team-project role binding not found"));
    }

    let target_id = format!("{}:{}", team.id, project.id);
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "team.project_role.removed",
            target_type: "membership",
            target_id: Some(&target_id),
            metadata: json!({
                "team_slug": team.slug,
                "project_slug": project.slug,
            }),
        },
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}
