//! Scoped API token management (`ephor_org_...`, `ephor_proj_...`) and Bearer self-inspection.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::auth::token::{
    generate_api_token_material, ApiTokenRow, ApiTokenScope, ApiTokenSummary,
    AuthenticatedApiToken, BearerApiToken, CreatedApiTokenResponse,
};
use crate::db;
use crate::error::{ApiError, ApiErrorBody, ApiResult};
use crate::middleware::SessionUser;
use crate::rbac::{effective_org_role, require_org_role, require_project_role, RbacRole};
use crate::routes::projects::find_project;
use crate::state::AppState;

/// Request body for `POST /api/v1/organizations/{org}/tokens`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateApiTokenRequest {
    /// Human-readable label for the token (e.g. `"github-actions-billing"`).
    pub name: String,
    /// Optional target project UUID for a project-scoped (`ephor_proj_...`) token.
    #[serde(default)]
    pub project_id: Option<Uuid>,
    /// Optional target project slug for a project-scoped (`ephor_proj_...`) token.
    #[serde(default)]
    pub project_slug: Option<String>,
    /// Optional UTC expiration timestamp (`null` = non-expiring until revoked).
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Creates a scoped ingestion API token and returns its raw secret ONCE.
///
/// - Organization-scoped tokens (`ephor_org_...`): `Admin` only.
/// - Project-scoped tokens (`ephor_proj_...`): `Admin` or project `SecurityLead`.
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/tokens",
    tag = "tokens",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    request_body = CreateApiTokenRequest,
    responses(
        (status = 201, description = "API token created; raw_token is shown ONLY once", body = CreatedApiTokenResponse),
        (status = 400, description = "Invalid input or past expiration timestamp", body = ApiErrorBody),
        (status = 403, description = "Insufficient permissions", body = ApiErrorBody),
        (status = 404, description = "Organization or project not found", body = ApiErrorBody),
    )
)]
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

    let (scope, resolved_project_id) = if let Some(pid) = payload.project_id {
        let project = find_project(&state.pool, org.id, &pid.to_string()).await?;
        require_project_role(
            &state.pool,
            session.user.id,
            org.id,
            project.id,
            RbacRole::SecurityLead,
        )
        .await?;
        (ApiTokenScope::Project, Some(project.id))
    } else if let Some(ref pslug) = payload.project_slug {
        let project = find_project(&state.pool, org.id, pslug).await?;
        require_project_role(
            &state.pool,
            session.user.id,
            org.id,
            project.id,
            RbacRole::SecurityLead,
        )
        .await?;
        (ApiTokenScope::Project, Some(project.id))
    } else {
        require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;
        (ApiTokenScope::Organization, None)
    };

    let (raw_token, token_prefix, token_hash) = generate_api_token_material(scope);

    let row: ApiTokenRow = sqlx::query_as(
        "INSERT INTO api_tokens
            (organization_id, project_id, name, token_prefix, token_hash, created_by, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, organization_id, project_id, name, token_prefix, created_by,
                   expires_at, last_used_at, revoked_at, created_at",
    )
    .bind(org.id)
    .bind(resolved_project_id)
    .bind(name)
    .bind(&token_prefix)
    .bind(&token_hash)
    .bind(session.user.id)
    .bind(payload.expires_at)
    .fetch_one(&state.pool)
    .await?;

    let token = ApiTokenSummary::from(row);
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

/// Lists API token metadata visible to the caller (`Admin` or `SecurityLead` only; never returns secrets).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/tokens",
    tag = "tokens",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    responses(
        (status = 200, description = "API token metadata list", body = [ApiTokenSummary]),
        (status = 403, description = "Requires SecurityLead or Admin role", body = ApiErrorBody),
    )
)]
pub async fn list_api_tokens(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
) -> ApiResult<Json<Vec<ApiTokenSummary>>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    let org_role = effective_org_role(&state.pool, session.user.id, org.id).await?;

    let rows: Vec<ApiTokenRow> = match org_role {
        Some(RbacRole::Admin) => {
            sqlx::query_as(
                "SELECT id, organization_id, project_id, name, token_prefix, created_by,
                        expires_at, last_used_at, revoked_at, created_at
                 FROM api_tokens
                 WHERE organization_id = $1
                 ORDER BY created_at DESC",
            )
            .bind(org.id)
            .fetch_all(&state.pool)
            .await?
        }
        Some(RbacRole::SecurityLead) => {
            sqlx::query_as(
                "SELECT id, organization_id, project_id, name, token_prefix, created_by,
                        expires_at, last_used_at, revoked_at, created_at
                 FROM api_tokens
                 WHERE organization_id = $1 AND project_id IS NOT NULL
                 ORDER BY created_at DESC",
            )
            .bind(org.id)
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

            if lead_projects.is_empty() {
                return Err(ApiError::forbidden(
                    "listing API tokens requires SecurityLead or Admin role",
                ));
            }

            sqlx::query_as(
                "SELECT id, organization_id, project_id, name, token_prefix, created_by,
                        expires_at, last_used_at, revoked_at, created_at
                 FROM api_tokens
                 WHERE organization_id = $1 AND project_id = ANY($2)
                 ORDER BY created_at DESC",
            )
            .bind(org.id)
            .bind(&lead_projects)
            .fetch_all(&state.pool)
            .await?
        }
    };

    Ok(Json(rows.into_iter().map(ApiTokenSummary::from).collect()))
}

/// Immediately revokes an API token (`Admin` for org tokens; `Admin` or project `SecurityLead` for project tokens).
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
        "SELECT id, organization_id, project_id, name, token_prefix, created_by,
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

    if let Some(pid) = row.project_id {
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
