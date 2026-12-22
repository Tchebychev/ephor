//! Scoped API token management (`ephor_org_...`, `ephor_proj_...`, `ephor_user_...`) and Bearer self-inspection.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::auth::token::{
    generate_api_token_material, normalize_permissions, ApiTokenPermission, ApiTokenRow,
    ApiTokenScope, ApiTokenSummary, AuthenticatedApiToken, BearerApiToken, CreatedApiTokenResponse,
};
use crate::db;
use crate::error::{ApiError, ApiErrorBody, ApiResult};
use crate::middleware::SessionUser;
use crate::rbac::{
    effective_org_role, has_any_access_to_org, require_org_role, require_project_role, RbacRole,
};
use crate::routes::projects::find_project;
use crate::state::AppState;

/// Request body for `POST /api/v1/organizations/{org}/tokens`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateApiTokenRequest {
    /// Human-readable label for the token (e.g. `"github-actions-billing"`).
    pub name: String,
    /// Optional explicit token scope (`organization`, `project`, or `user`).
    /// When omitted, defaults to `project` if `project_id`/`project_slug` is provided,
    /// otherwise `organization`.
    #[serde(default)]
    pub scope: Option<ApiTokenScope>,
    /// Optional target project UUID for a project-scoped (`ephor_proj_...`) token.
    #[serde(default)]
    pub project_id: Option<Uuid>,
    /// Optional target project slug for a project-scoped (`ephor_proj_...`) token.
    #[serde(default)]
    pub project_slug: Option<String>,
    /// Optional explicit permissions (`scans:write`, `scans:read`, `alerts:read`).
    /// Omit to keep the legacy default (`["scans:write", "scans:read"]`). Empty arrays are rejected.
    #[serde(default)]
    pub permissions: Option<Vec<ApiTokenPermission>>,
    /// Optional UTC expiration timestamp (`null` = non-expiring until revoked).
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Optional filter for the revoked state of API tokens.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct ListApiTokensQuery {
    /// `true` lists only revoked tokens; `false` lists only non-revoked tokens; omitted lists all.
    pub revoked: Option<bool>,
}

/// Creates a scoped API token (`organization`, `project`, or personal `user`) and returns its raw
/// secret ONCE.
///
/// - Organization-scoped tokens (`ephor_org_...`): `Admin` only.
/// - Project-scoped tokens (`ephor_proj_...`): `Admin` or project `SecurityLead`.
/// - Personal tokens (`ephor_user_...`): any organization member, bound to their own account in this
///   organization with live RBAC enforcement at use time.
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/tokens",
    tag = "tokens",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    request_body = CreateApiTokenRequest,
    responses(
        (status = 201, description = "API token created; raw_token is shown ONLY once", body = CreatedApiTokenResponse),
        (status = 400, description = "Invalid input, empty permissions, mismatched scope, or past expiration timestamp", body = ApiErrorBody),
        (status = 403, description = "Insufficient permissions", body = ApiErrorBody),
        (status = 404, description = "Organization or project not found", body = ApiErrorBody),
    )
)]
#[allow(clippy::too_many_lines)]
pub async fn create_api_token(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Json(payload): Json<CreateApiTokenRequest>,
) -> ApiResult<(StatusCode, Json<CreatedApiTokenResponse>)> {
    let org = db::find_organization(&state.pool, &org_ref).await?;

    let name = payload.name.trim();
    if name.is_empty() || name.len() > 128 {
        return Err(ApiError::bad_request(
            "token name must be 1..=128 characters",
        ));
    }

    if payload.project_id.is_some() && payload.project_slug.is_some() {
        return Err(ApiError::bad_request(
            "specify at most one of project_id or project_slug",
        ));
    }

    if let Some(exp) = payload.expires_at {
        if exp <= Utc::now() {
            return Err(ApiError::bad_request("expires_at must be in the future"));
        }
    }

    let permissions = normalize_permissions(payload.permissions)?;
    let permissions_raw: Vec<String> = permissions.iter().map(|p| p.as_str().to_string()).collect();

    let project_ref = payload.project_id.map(|id| id.to_string()).or_else(|| {
        payload
            .project_slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    });

    let scope = match payload.scope {
        Some(ApiTokenScope::Project) => {
            if project_ref.is_none() {
                return Err(ApiError::bad_request(
                    "project-scoped tokens require project_id or project_slug",
                ));
            }
            ApiTokenScope::Project
        }
        Some(ApiTokenScope::Organization) => {
            if project_ref.is_some() {
                return Err(ApiError::bad_request(
                    "organization-scoped tokens must not specify project_id or project_slug",
                ));
            }
            ApiTokenScope::Organization
        }
        Some(ApiTokenScope::User) => {
            if project_ref.is_some() {
                return Err(ApiError::bad_request(
                    "personal (user) tokens must not specify project_id or project_slug",
                ));
            }
            ApiTokenScope::User
        }
        None => {
            if project_ref.is_some() {
                ApiTokenScope::Project
            } else {
                ApiTokenScope::Organization
            }
        }
    };

    let (resolved_project_id, resolved_project_slug, resolved_owner_user_id, resolved_owner_email) =
        match scope {
            ApiTokenScope::Project => {
                let target_ref = project_ref.as_deref().ok_or_else(|| {
                    ApiError::bad_request(
                        "project-scoped tokens require project_id or project_slug",
                    )
                })?;
                let project = find_project(&state.pool, org.id, target_ref).await?;
                require_project_role(
                    &state.pool,
                    session.user.id,
                    org.id,
                    project.id,
                    RbacRole::SecurityLead,
                )
                .await?;
                (Some(project.id), Some(project.slug), None, None)
            }
            ApiTokenScope::Organization => {
                require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;
                (None, None, None, None)
            }
            ApiTokenScope::User => {
                let org_role = effective_org_role(&state.pool, session.user.id, org.id).await?;
                if org_role.is_none()
                    && !has_any_access_to_org(&state.pool, session.user.id, org.id).await?
                {
                    return Err(ApiError::forbidden(
                        "creating a personal API token requires membership in this organization",
                    ));
                }
                (
                    None,
                    None,
                    Some(session.user.id),
                    Some(session.user.email.clone()),
                )
            }
        };

    let (raw_token, token_prefix, token_hash) = generate_api_token_material(scope);

    let mut row: ApiTokenRow = sqlx::query_as(
        "INSERT INTO api_tokens
            (organization_id, project_id, owner_user_id, permissions, name,
             token_prefix, token_hash, created_by, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         RETURNING id, organization_id, project_id,
                   NULL::text AS project_slug,
                   owner_user_id,
                   NULL::text AS owner_email,
                   permissions, name, token_prefix, created_by,
                   expires_at, last_used_at, revoked_at, created_at",
    )
    .bind(org.id)
    .bind(resolved_project_id)
    .bind(resolved_owner_user_id)
    .bind(&permissions_raw)
    .bind(name)
    .bind(&token_prefix)
    .bind(&token_hash)
    .bind(session.user.id)
    .bind(payload.expires_at)
    .fetch_one(&state.pool)
    .await?;
    row.project_slug = resolved_project_slug;
    row.owner_email = resolved_owner_email;

    let token = ApiTokenSummary::try_from(row)?;
    let target_id = token.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "api_token.created",
            target_type: "api_token",
            target_id: Some(&target_id),
            metadata: json!({
                "name": token.name,
                "scope": token.scope,
                "project_id": token.project_id,
                "owner_user_id": token.owner_user_id,
                "permissions": token.permissions,
                "token_prefix": token.token_prefix,
                "expires_at": token.expires_at,
            }),
        },
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Json(CreatedApiTokenResponse { token, raw_token }),
    ))
}

/// Lists API token metadata visible to the caller (never returns secrets):
/// - `Admin`: all tokens in the organization.
/// - `SecurityLead`: project tokens in their scope plus their own personal tokens.
/// - `Developer` / `Viewer`: their own personal tokens only.
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/tokens",
    tag = "tokens",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("revoked" = Option<bool>, Query, description = "Optional revoked-state filter; omitted preserves the all-token listing"),
    ),
    responses(
        (status = 200, description = "API token metadata list", body = [ApiTokenSummary]),
        (status = 403, description = "Not a member of this organization", body = ApiErrorBody),
    )
)]
pub async fn list_api_tokens(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Query(query): Query<ListApiTokensQuery>,
) -> ApiResult<Json<Vec<ApiTokenSummary>>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    let org_role = effective_org_role(&state.pool, session.user.id, org.id).await?;
    if org_role.is_none() && !has_any_access_to_org(&state.pool, session.user.id, org.id).await? {
        return Err(ApiError::forbidden(
            "listing API tokens requires membership in this organization",
        ));
    }

    let rows: Vec<ApiTokenRow> = match org_role {
        Some(RbacRole::Admin) => {
            sqlx::query_as(
                "SELECT t.id, t.organization_id, t.project_id, p.slug AS project_slug,
                        t.owner_user_id, u.email AS owner_email, t.permissions,
                        t.name, t.token_prefix, t.created_by,
                        t.expires_at, t.last_used_at, t.revoked_at, t.created_at
                 FROM api_tokens t
                 LEFT JOIN projects p ON p.id = t.project_id
                 LEFT JOIN users u ON u.id = t.owner_user_id
                 WHERE t.organization_id = $1
                   AND ($2::boolean IS NULL OR (t.revoked_at IS NOT NULL) = $2)
                 ORDER BY t.created_at DESC",
            )
            .bind(org.id)
            .bind(query.revoked)
            .fetch_all(&state.pool)
            .await?
        }
        Some(RbacRole::SecurityLead) => {
            sqlx::query_as(
                "SELECT t.id, t.organization_id, t.project_id, p.slug AS project_slug,
                        t.owner_user_id, u.email AS owner_email, t.permissions,
                        t.name, t.token_prefix, t.created_by,
                        t.expires_at, t.last_used_at, t.revoked_at, t.created_at
                 FROM api_tokens t
                 LEFT JOIN projects p ON p.id = t.project_id
                 LEFT JOIN users u ON u.id = t.owner_user_id
                 WHERE t.organization_id = $1
                   AND (t.project_id IS NOT NULL OR t.owner_user_id = $2)
                   AND ($3::boolean IS NULL OR (t.revoked_at IS NOT NULL) = $3)
                 ORDER BY t.created_at DESC",
            )
            .bind(org.id)
            .bind(session.user.id)
            .bind(query.revoked)
            .fetch_all(&state.pool)
            .await?
        }
        _ => {
            let lead_projects: Vec<Uuid> = sqlx::query_scalar(
                "SELECT DISTINCT p.id
                 FROM projects p
                 WHERE p.organization_id = $1
                   AND (
                       EXISTS (
                           SELECT 1 FROM project_members pm
                           WHERE pm.project_id = p.id
                             AND pm.user_id = $2
                             AND pm.role IN ('admin', 'security_lead')
                       )
                       OR EXISTS (
                           SELECT 1 FROM team_project_roles tpr
                           JOIN team_members tm ON tm.team_id = tpr.team_id
                           WHERE tpr.project_id = p.id
                             AND tm.user_id = $2
                             AND tpr.role IN ('admin', 'security_lead')
                       )
                   )",
            )
            .bind(org.id)
            .bind(session.user.id)
            .fetch_all(&state.pool)
            .await?;

            sqlx::query_as(
                "SELECT t.id, t.organization_id, t.project_id, p.slug AS project_slug,
                        t.owner_user_id, u.email AS owner_email, t.permissions,
                        t.name, t.token_prefix, t.created_by,
                        t.expires_at, t.last_used_at, t.revoked_at, t.created_at
                 FROM api_tokens t
                 LEFT JOIN projects p ON p.id = t.project_id
                 LEFT JOIN users u ON u.id = t.owner_user_id
                 WHERE t.organization_id = $1
                   AND (t.owner_user_id = $2 OR t.project_id = ANY($3))
                   AND ($4::boolean IS NULL OR (t.revoked_at IS NOT NULL) = $4)
                 ORDER BY t.created_at DESC",
            )
            .bind(org.id)
            .bind(session.user.id)
            .bind(&lead_projects)
            .bind(query.revoked)
            .fetch_all(&state.pool)
            .await?
        }
    };

    let summaries = rows
        .into_iter()
        .map(ApiTokenSummary::try_from)
        .collect::<ApiResult<Vec<_>>>()?;

    Ok(Json(summaries))
}

/// Immediately revokes an API token (`Admin` for org tokens; `Admin` or project `SecurityLead` for
/// project tokens; token owner or org `Admin` for personal tokens).
#[utoipa::path(
    delete,
    path = "/api/v1/organizations/{org}/tokens/{token_id}",
    tag = "tokens",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("token_id" = Uuid, Path, description = "API token UUID"),
    ),
    responses(
        (status = 204, description = "API token revoked immediately"),
        (status = 403, description = "Insufficient permissions", body = ApiErrorBody),
        (status = 404, description = "API token not found", body = ApiErrorBody),
    )
)]
pub async fn revoke_api_token(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, token_id)): Path<(String, Uuid)>,
) -> ApiResult<StatusCode> {
    let org = db::find_organization(&state.pool, &org_ref).await?;

    let row: Option<ApiTokenRow> = sqlx::query_as(
        "SELECT id, organization_id, project_id,
                NULL::text AS project_slug,
                owner_user_id,
                NULL::text AS owner_email,
                permissions, name, token_prefix, created_by,
                expires_at, last_used_at, revoked_at, created_at
         FROM api_tokens
         WHERE id = $1 AND organization_id = $2",
    )
    .bind(token_id)
    .bind(org.id)
    .fetch_optional(&state.pool)
    .await?;

    let Some(row) = row else {
        return Err(ApiError::not_found("API token not found"));
    };

    if let Some(owner_id) = row.owner_user_id {
        if owner_id != session.user.id {
            require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;
        }
    } else if let Some(pid) = row.project_id {
        require_project_role(
            &state.pool,
            session.user.id,
            org.id,
            pid,
            RbacRole::SecurityLead,
        )
        .await?;
    } else {
        require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;
    }

    sqlx::query(
        "UPDATE api_tokens
         SET revoked_at = now()
         WHERE id = $1 AND revoked_at IS NULL",
    )
    .bind(token_id)
    .execute(&state.pool)
    .await?;

    let target_id = token_id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "api_token.revoked",
            target_type: "api_token",
            target_id: Some(&target_id),
            metadata: json!({
                "name": row.name,
                "token_prefix": row.token_prefix,
                "project_id": row.project_id,
                "owner_user_id": row.owner_user_id,
            }),
        },
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

/// Verifies an `Authorization: Bearer ephor_...` token and returns its non-secret metadata.
#[utoipa::path(
    get,
    path = "/api/v1/tokens/self",
    tag = "tokens",
    responses(
        (status = 200, description = "Verified Bearer API token metadata", body = AuthenticatedApiToken),
        (status = 401, description = "Invalid, expired, or revoked Bearer API token", body = ApiErrorBody),
    )
)]
pub async fn token_self(BearerApiToken(token): BearerApiToken) -> Json<AuthenticatedApiToken> {
    Json(token)
}
