//! `Organization`, local user provisioning, and organization membership HTTP endpoints.

use std::fmt;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::auth::{normalize_email, password, UserSummary};
use crate::db::{self, Organization};
use crate::error::{ApiError, ApiErrorBody, ApiResult};
use crate::middleware::SessionUser;
use crate::rbac::{
    effective_org_role, has_any_access_to_org, is_any_org_admin, require_org_role,
    QualityGateSeverity, RbacRole,
};
use crate::security_gate;
use crate::state::AppState;

/// Request body for `POST /api/v1/organizations`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateOrganizationRequest {
    /// Stable URL-safe slug (`[a-z0-9-]`).
    pub slug: String,
    /// Human-readable display name.
    pub name: String,
    /// Optional policy allowing `Developer` users to record `AcceptedRisk` triage decisions.
    #[serde(default)]
    pub allow_developer_accepted_risk: Option<bool>,
    /// Legacy initial threshold used to seed the default Security Gate (`info|low|medium|high|critical`).
    #[serde(default)]
    pub quality_gate_min_severity: Option<QualityGateSeverity>,
}

/// Request body for `PATCH /api/v1/organizations/{org}`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpdateOrganizationRequest {
    /// Updated display name (`Admin` only).
    #[serde(default)]
    pub name: Option<String>,
    /// Updated `Developer` `AcceptedRisk` permission (`Admin` only).
    #[serde(default)]
    pub allow_developer_accepted_risk: Option<bool>,
    /// Legacy alias that replaces the default Gate's per-pillar severity thresholds (`Admin` only).
    #[serde(default)]
    pub quality_gate_min_severity: Option<QualityGateSeverity>,
}

/// Request body for `POST /api/v1/organizations/{org}/users`.
#[derive(Clone, Deserialize, ToSchema)]
pub struct CreateLocalUserRequest {
    /// User email address (stored normalized lowercase).
    pub email: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Plaintext password hashed immediately via `Argon2id` (min 8 chars).
    pub password: String,
    /// Optional initial `Organization`-level RBAC role.
    #[serde(default)]
    pub role: Option<RbacRole>,
    /// Optional break-glass flag (defaults to `false`).
    #[serde(default)]
    pub is_break_glass: bool,
}

impl fmt::Debug for CreateLocalUserRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateLocalUserRequest")
            .field("email", &self.email)
            .field("display_name", &self.display_name)
            .field("password", &"[REDACTED]")
            .field("role", &self.role)
            .field("is_break_glass", &self.is_break_glass)
            .finish()
    }
}

/// Request body for `PUT /api/v1/organizations/{org}/members/{user_id}`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpsertMemberRoleRequest {
    /// Assigned RBAC role (`admin`, `security_lead`, `developer`, `viewer`).
    pub role: RbacRole,
}

/// Organization member entry returned by `GET /api/v1/organizations/{org}/members`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct OrganizationMemberResponse {
    /// User identifier.
    pub user_id: Uuid,
    /// Normalized user email.
    pub email: String,
    /// Display name.
    pub display_name: String,
    /// Whether the user account is active.
    pub is_active: bool,
    /// Assigned `Organization`-level RBAC role.
    pub role: RbacRole,
    /// Membership creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
}

/// Lists all `Organization`s the authenticated user can access.
#[utoipa::path(
    get,
    path = "/api/v1/organizations",
    tag = "organizations",
    responses(
        (status = 200, description = "Accessible organizations", body = [Organization]),
        (status = 401, description = "Not authenticated", body = ApiErrorBody),
    )
)]
pub async fn list_organizations(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
) -> ApiResult<Json<Vec<Organization>>> {
    let orgs: Vec<Organization> = sqlx::query_as(
        "SELECT DISTINCT o.id, o.slug, o.name, o.allow_developer_accepted_risk,
            o.quality_gate_min_severity, o.default_security_gate_id, o.created_at, o.updated_at
         FROM organizations o
         WHERE EXISTS (
             SELECT 1 FROM organization_members om
             WHERE om.organization_id = o.id AND om.user_id = $1
         ) OR EXISTS (
             SELECT 1 FROM teams t
             JOIN team_members tm ON tm.team_id = t.id
             WHERE t.organization_id = o.id AND tm.user_id = $1
         ) OR EXISTS (
             SELECT 1 FROM projects p
             JOIN project_members pm ON pm.project_id = p.id
             WHERE p.organization_id = o.id AND pm.user_id = $1
         )
         ORDER BY o.slug ASC",
    )
    .bind(session.user.id)
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(orgs))
}

/// Creates a new `Organization` (requires being an `Admin` of at least one organization).
#[utoipa::path(
    post,
    path = "/api/v1/organizations",
    tag = "organizations",
    request_body = CreateOrganizationRequest,
    responses(
        (status = 201, description = "Organization created", body = Organization),
        (status = 400, description = "Invalid input", body = ApiErrorBody),
        (status = 403, description = "Requires Admin role", body = ApiErrorBody),
        (status = 409, description = "Organization slug already exists", body = ApiErrorBody),
    )
)]
pub async fn create_organization(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Json(payload): Json<CreateOrganizationRequest>,
) -> ApiResult<(StatusCode, Json<Organization>)> {
    if !is_any_org_admin(&state.pool, session.user.id).await? {
        return Err(ApiError::forbidden(
            "creating an organization requires Admin privileges",
        ));
    }

    let slug = db::normalize_slug(&payload.slug, "organization slug")?;
    let name = payload.name.trim();
    if name.is_empty() || name.len() > 128 {
        return Err(ApiError::bad_request(
            "organization name must be 1..=128 characters",
        ));
    }

    let allow_dev_ar = payload.allow_developer_accepted_risk.unwrap_or(false);
    let qg_sev = payload
        .quality_gate_min_severity
        .unwrap_or(QualityGateSeverity::High);

    let mut tx = state.pool.begin().await?;
    let organization_id: Uuid = sqlx::query_scalar(
        "INSERT INTO organizations (slug, name, allow_developer_accepted_risk, quality_gate_min_severity)
         VALUES ($1, $2, $3, $4)
         RETURNING id",
    )
    .bind(&slug)
    .bind(name)
    .bind(allow_dev_ar)
    .bind(qg_sev.as_str())
    .fetch_one(&mut *tx)
    .await?;

    let org: Organization = sqlx::query_as(
        "SELECT id, slug, name, allow_developer_accepted_risk,
                quality_gate_min_severity, default_security_gate_id, created_at, updated_at
         FROM organizations
         WHERE id = $1",
    )
    .bind(organization_id)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO organization_members (organization_id, user_id, role)
         VALUES ($1, $2, 'admin')",
    )
    .bind(org.id)
    .bind(session.user.id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    let target_id = org.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "organization.created",
            target_type: "organization",
            target_id: Some(&target_id),
            metadata: json!({
                "slug": org.slug,
                "name": org.name,
                "allow_developer_accepted_risk": org.allow_developer_accepted_risk,
                "quality_gate_min_severity": org.quality_gate_min_severity,
                "default_security_gate_id": org.default_security_gate_id,
            }),
        },
    )
    .await;

    Ok((StatusCode::CREATED, Json(org)))
}

/// Fetches a single `Organization` by slug or UUID.
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}",
    tag = "organizations",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    responses(
        (status = 200, description = "Organization details", body = Organization),
        (status = 403, description = "Access denied", body = ApiErrorBody),
        (status = 404, description = "Organization not found", body = ApiErrorBody),
    )
)]
pub async fn get_organization(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
) -> ApiResult<Json<Organization>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    if !has_any_access_to_org(&state.pool, session.user.id, org.id).await? {
        return Err(ApiError::forbidden("not a member of this organization"));
    }
    Ok(Json(org))
}

/// Updates `Organization` settings. Only an organization `Admin` may modify the default Security Gate policy.
#[utoipa::path(
    patch,
    path = "/api/v1/organizations/{org}",
    tag = "organizations",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    request_body = UpdateOrganizationRequest,
    responses(
        (status = 200, description = "Organization updated", body = Organization),
        (status = 400, description = "Invalid input", body = ApiErrorBody),
        (status = 403, description = "Insufficient permissions", body = ApiErrorBody),
        (status = 404, description = "Organization not found", body = ApiErrorBody),
    )
)]
pub async fn update_organization(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Json(payload): Json<UpdateOrganizationRequest>,
) -> ApiResult<Json<Organization>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    let role = effective_org_role(&state.pool, session.user.id, org.id).await?;

    match role {
        Some(RbacRole::Admin) => {}
        _ => {
            return Err(ApiError::forbidden(
                "insufficient permissions to update organization settings",
            ));
        }
    }

    let next_name = match payload.name {
        Some(ref n) => {
            let trimmed = n.trim();
            if trimmed.is_empty() || trimmed.len() > 128 {
                return Err(ApiError::bad_request(
                    "organization name must be 1..=128 characters",
                ));
            }
            trimmed.to_string()
        }
        None => org.name.clone(),
    };
    let next_allow_dev_ar = payload
        .allow_developer_accepted_risk
        .unwrap_or(org.allow_developer_accepted_risk);
    let next_qg = payload.quality_gate_min_severity.map_or_else(
        || org.quality_gate_min_severity.clone(),
        |s| s.as_str().to_string(),
    );

    let mut tx = state.pool.begin().await?;
    if let Some(minimum_severity) = payload.quality_gate_min_severity {
        security_gate::update_default_gate_thresholds(
            &mut tx,
            org.default_security_gate_id,
            minimum_severity,
        )
        .await?;
    }

    let updated: Organization = sqlx::query_as(
        "UPDATE organizations
         SET name = $2,
             allow_developer_accepted_risk = $3,
             quality_gate_min_severity = $4,
             updated_at = now()
         WHERE id = $1
         RETURNING id, slug, name, allow_developer_accepted_risk,
                   quality_gate_min_severity, default_security_gate_id, created_at, updated_at",
    )
    .bind(org.id)
    .bind(&next_name)
    .bind(next_allow_dev_ar)
    .bind(&next_qg)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

    let target_id = updated.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: updated.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "organization.updated",
            target_type: "organization",
            target_id: Some(&target_id),
            metadata: json!({
                "name": updated.name,
                "allow_developer_accepted_risk": updated.allow_developer_accepted_risk,
                "quality_gate_min_severity": updated.quality_gate_min_severity,
                "default_security_gate_id": updated.default_security_gate_id,
            }),
        },
    )
    .await;

    Ok(Json(updated))
}

/// Creates a local `Argon2id`-authenticated user account (and optional initial org membership) — `Admin` only.
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/users",
    tag = "organizations",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    request_body = CreateLocalUserRequest,
    responses(
        (status = 201, description = "User created", body = UserSummary),
        (status = 400, description = "Invalid input or weak password", body = ApiErrorBody),
        (status = 403, description = "Requires organization Admin role", body = ApiErrorBody),
        (status = 409, description = "Email already exists", body = ApiErrorBody),
    )
)]
pub async fn create_local_user(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Json(payload): Json<CreateLocalUserRequest>,
) -> ApiResult<(StatusCode, Json<UserSummary>)> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let email = normalize_email(&payload.email);
    if email.is_empty() || !email.contains('@') {
        return Err(ApiError::bad_request("valid email address is required"));
    }
    let display_name = payload.display_name.trim();
    if display_name.is_empty() || display_name.len() > 128 {
        return Err(ApiError::bad_request(
            "display_name must be 1..=128 characters",
        ));
    }

    let password_hash = password::hash_password(&payload.password).await?;

    let mut tx = state.pool.begin().await?;
    let user: UserSummary = sqlx::query_as(
        "INSERT INTO users (email, display_name, password_hash, is_active, is_break_glass)
         VALUES ($1, $2, $3, TRUE, $4)
         RETURNING id, email, display_name, is_active, is_break_glass",
    )
    .bind(&email)
    .bind(display_name)
    .bind(&password_hash)
    .bind(payload.is_break_glass)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO user_identities (user_id, provider_type, provider_id, subject)
         VALUES ($1, 'local', 'local', $2)",
    )
    .bind(user.id)
    .bind(user.id.to_string())
    .execute(&mut *tx)
    .await?;

    if let Some(role) = payload.role {
        sqlx::query(
            "INSERT INTO organization_members (organization_id, user_id, role)
             VALUES ($1, $2, $3)",
        )
        .bind(org.id)
        .bind(user.id)
        .bind(role.as_str())
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;

    let target_id = user.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "user.created",
            target_type: "user",
            target_id: Some(&target_id),
            metadata: json!({
                "email": user.email,
                "initial_org_role": payload.role.map(RbacRole::as_str),
                "is_break_glass": user.is_break_glass,
            }),
        },
    )
    .await;

    Ok((StatusCode::CREATED, Json(user)))
}

#[derive(sqlx::FromRow)]
struct OrgMemberRow {
    user_id: Uuid,
    email: String,
    display_name: String,
    is_active: bool,
    role: String,
    created_at: DateTime<Utc>,
}

/// Lists direct `Organization` members (`Admin` or org `SecurityLead`).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/members",
    tag = "organizations",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    responses(
        (status = 200, description = "Organization members", body = [OrganizationMemberResponse]),
        (status = 403, description = "Requires SecurityLead or Admin role", body = ApiErrorBody),
    )
)]
pub async fn list_org_members(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
) -> ApiResult<Json<Vec<OrganizationMemberResponse>>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::SecurityLead).await?;

    let rows: Vec<OrgMemberRow> = sqlx::query_as(
        "SELECT u.id AS user_id, u.email, u.display_name, u.is_active, om.role, om.created_at
         FROM organization_members om
         JOIN users u ON u.id = om.user_id
         WHERE om.organization_id = $1
         ORDER BY u.email ASC",
    )
    .bind(org.id)
    .fetch_all(&state.pool)
    .await?;

    let mut members = Vec::with_capacity(rows.len());
    for row in rows {
        let role = row.role.parse::<RbacRole>().map_err(ApiError::internal)?;
        members.push(OrganizationMemberResponse {
            user_id: row.user_id,
            email: row.email,
            display_name: row.display_name,
            is_active: row.is_active,
            role,
            created_at: row.created_at,
        });
    }

    Ok(Json(members))
}

/// Assigns or updates a user's `Organization`-level RBAC role (`Admin` only).
#[utoipa::path(
    put,
    path = "/api/v1/organizations/{org}/members/{user_id}",
    tag = "organizations",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("user_id" = Uuid, Path, description = "Target user UUID"),
    ),
    request_body = UpsertMemberRoleRequest,
    responses(
        (status = 200, description = "Membership upserted", body = OrganizationMemberResponse),
        (status = 400, description = "Cannot demote the last Admin", body = ApiErrorBody),
        (status = 403, description = "Requires organization Admin role", body = ApiErrorBody),
        (status = 404, description = "Organization or user not found", body = ApiErrorBody),
    )
)]
pub async fn upsert_org_member(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, target_user_id)): Path<(String, Uuid)>,
    Json(payload): Json<UpsertMemberRoleRequest>,
) -> ApiResult<Json<OrganizationMemberResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let user: Option<UserSummary> = sqlx::query_as(
        "SELECT id, email, display_name, is_active, is_break_glass
         FROM users WHERE id = $1",
    )
    .bind(target_user_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some(user) = user else {
        return Err(ApiError::not_found("user not found"));
    };

    let mut tx = state.pool.begin().await?;
    if payload.role != RbacRole::Admin {
        ensure_not_last_org_admin_tx(&mut tx, org.id, target_user_id).await?;
    }

    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO organization_members (organization_id, user_id, role)
         VALUES ($1, $2, $3)
         ON CONFLICT (organization_id, user_id)
         DO UPDATE SET role = EXCLUDED.role, updated_at = now()
         RETURNING created_at",
    )
    .bind(org.id)
    .bind(target_user_id)
    .bind(payload.role.as_str())
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;

    let target_id = target_user_id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "organization.member.upserted",
            target_type: "membership",
            target_id: Some(&target_id),
            metadata: json!({
                "target_email": user.email,
                "role": payload.role.as_str(),
            }),
        },
    )
    .await;

    Ok(Json(OrganizationMemberResponse {
        user_id: user.id,
        email: user.email,
        display_name: user.display_name,
        is_active: user.is_active,
        role: payload.role,
        created_at,
    }))
}

/// Removes a user's `Organization`-level membership (`Admin` only; refuses removing the sole Admin).
#[utoipa::path(
    delete,
    path = "/api/v1/organizations/{org}/members/{user_id}",
    tag = "organizations",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("user_id" = Uuid, Path, description = "Target user UUID"),
    ),
    responses(
        (status = 204, description = "Member removed"),
        (status = 400, description = "Cannot remove the last Admin", body = ApiErrorBody),
        (status = 403, description = "Requires organization Admin role", body = ApiErrorBody),
        (status = 404, description = "Membership not found", body = ApiErrorBody),
    )
)]
pub async fn remove_org_member(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, target_user_id)): Path<(String, Uuid)>,
) -> ApiResult<StatusCode> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let mut tx = state.pool.begin().await?;
    ensure_not_last_org_admin_tx(&mut tx, org.id, target_user_id).await?;

    let result = sqlx::query(
        "DELETE FROM organization_members
         WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(org.id)
    .bind(target_user_id)
    .execute(&mut *tx)
    .await?;

    if result.rows_affected() == 0 {
        tx.rollback().await?;
        return Err(ApiError::not_found("organization membership not found"));
    }

    tx.commit().await?;

    let target_id = target_user_id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "organization.member.removed",
            target_type: "membership",
            target_id: Some(&target_id),
            metadata: json!({}),
        },
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

async fn ensure_not_last_org_admin_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: Uuid,
    target_user_id: Uuid,
) -> ApiResult<()> {
    // Lock all current Admin rows for this organization so concurrent demotions/removals
    // cannot both observe `admin_count == 2` and leave the organization with zero Admins.
    let admin_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM organization_members
         WHERE organization_id = $1 AND role = 'admin'
         ORDER BY user_id ASC
         FOR UPDATE",
    )
    .bind(organization_id)
    .fetch_all(&mut **tx)
    .await?;

    if admin_ids.contains(&target_user_id) && admin_ids.len() <= 1 {
        return Err(ApiError::bad_request(
            "cannot remove or demote the sole remaining organization Admin",
        ));
    }
    Ok(())
}
