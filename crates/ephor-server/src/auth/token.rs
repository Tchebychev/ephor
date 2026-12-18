//! Scoped SHA-256 API tokens (`ephor_org_...`, `ephor_proj_...`) and reusable Bearer extractor.

use std::fmt;

use axum::extract::FromRequestParts;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth::session::{generate_random_token, sha256_hex};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// Token prefix for `Organization`-scoped API tokens.
pub const ORG_TOKEN_PREFIX: &str = "ephor_org_";

/// Token prefix for `Project`-scoped API tokens.
pub const PROJECT_TOKEN_PREFIX: &str = "ephor_proj_";

/// Scope of an ingestion API token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApiTokenScope {
    /// Authorized for any project within the owning `Organization`.
    Organization,
    /// Authorized only for a single `Project`.
    Project,
}

/// Non-secret metadata for a persisted API token (never includes raw secret or hash).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ApiTokenSummary {
    /// Unique token identifier.
    pub id: Uuid,
    /// Owning organization identifier.
    pub organization_id: Uuid,
    /// Optional target project identifier (`None` for organization-scoped tokens).
    pub project_id: Option<Uuid>,
    /// Derived token scope (`organization` or `project`).
    pub scope: ApiTokenScope,
    /// Human-readable token label.
    pub name: String,
    /// 8-character non-secret identifier prefix displayed in UI and logs.
    pub token_prefix: String,
    /// User who created the token, if still present.
    pub created_by: Option<Uuid>,
    /// Optional UTC expiration timestamp.
    pub expires_at: Option<DateTime<Utc>>,
    /// Timestamp of most recent authenticated Bearer request.
    pub last_used_at: Option<DateTime<Utc>>,
    /// Timestamp when the token was revoked, if revoked.
    pub revoked_at: Option<DateTime<Utc>>,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
}

/// One-time creation response exposing `raw_token` ONLY at creation time.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CreatedApiTokenResponse {
    /// Persisted token metadata.
    pub token: ApiTokenSummary,
    /// Raw Bearer secret (`ephor_org_...` or `ephor_proj_...`), displayed ONCE and never stored.
    pub raw_token: String,
}

impl fmt::Debug for CreatedApiTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedApiTokenResponse")
            .field("token", &self.token)
            .field("raw_token", &"[REDACTED]")
            .finish()
    }
}

/// Verified API token context returned by [`verify_bearer_token`] and [`BearerApiToken`].
///
/// Designed for reuse by scan ingestion endpoints (`#54`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AuthenticatedApiToken {
    /// Unique token identifier.
    pub id: Uuid,
    /// Owning organization identifier.
    pub organization_id: Uuid,
    /// Target project identifier (`None` for organization-scoped tokens).
    pub project_id: Option<Uuid>,
    /// Derived scope (`organization` or `project`).
    pub scope: ApiTokenScope,
    /// Human-readable token name.
    pub name: String,
    /// 8-character visible prefix.
    pub token_prefix: String,
    /// Optional expiration timestamp.
    pub expires_at: Option<DateTime<Utc>>,
    /// Updated `last_used_at` timestamp.
    pub last_used_at: Option<DateTime<Utc>>,
}

impl AuthenticatedApiToken {
    /// Returns `true` when this token is authorized to act on `(organization_id, project_id)`.
    pub fn authorizes_project(&self, organization_id: Uuid, project_id: Uuid) -> bool {
        if self.organization_id != organization_id {
            return false;
        }
        match self.project_id {
            None => true,
            Some(bound_project) => bound_project == project_id,
        }
    }
}

/// Raw database row for `api_tokens`.
#[derive(Debug, sqlx::FromRow)]
pub struct ApiTokenRow {
    /// Unique token identifier.
    pub id: Uuid,
    /// Owning organization identifier.
    pub organization_id: Uuid,
    /// Optional project identifier.
    pub project_id: Option<Uuid>,
    /// Token label.
    pub name: String,
    /// 8-character visible prefix.
    pub token_prefix: String,
    /// Creator user identifier.
    pub created_by: Option<Uuid>,
    /// Optional expiration timestamp.
    pub expires_at: Option<DateTime<Utc>>,
    /// Most recent authenticated usage timestamp.
    pub last_used_at: Option<DateTime<Utc>>,
    /// Revocation timestamp.
    pub revoked_at: Option<DateTime<Utc>>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

impl From<ApiTokenRow> for ApiTokenSummary {
    fn from(row: ApiTokenRow) -> Self {
        let scope = if row.project_id.is_some() {
            ApiTokenScope::Project
        } else {
            ApiTokenScope::Organization
        };
        Self {
            id: row.id,
            organization_id: row.organization_id,
            project_id: row.project_id,
            scope,
            name: row.name,
            token_prefix: row.token_prefix,
            created_by: row.created_by,
            expires_at: row.expires_at,
            last_used_at: row.last_used_at,
            revoked_at: row.revoked_at,
            created_at: row.created_at,
        }
    }
}

/// Generates a fresh `(raw_token, token_prefix_8, sha256_hash_64)` triple for the requested scope.
pub fn generate_api_token_material(scope: ApiTokenScope) -> (String, String, String) {
    let random_part = generate_random_token();
    let prefix_8 = random_part[..8].to_string();
    let scope_tag = match scope {
        ApiTokenScope::Organization => ORG_TOKEN_PREFIX,
        ApiTokenScope::Project => PROJECT_TOKEN_PREFIX,
    };
    let raw_token = format!("{scope_tag}{random_part}");
    let token_hash = sha256_hex(&raw_token);
    (raw_token, prefix_8, token_hash)
}

/// Verifies a raw Bearer API token against PostgreSQL (`api_tokens`), checking non-revocation
/// and expiration, and atomically updates `last_used_at`.
///
/// Reusable directly by downstream ingestion routes (`#54`).
pub async fn verify_bearer_token(
    pool: &PgPool,
    raw_token: &str,
) -> ApiResult<AuthenticatedApiToken> {
    let trimmed = raw_token.trim();
    if !(trimmed.starts_with(ORG_TOKEN_PREFIX) || trimmed.starts_with(PROJECT_TOKEN_PREFIX)) {
        return Err(ApiError::unauthorized("invalid API token"));
    }

    let token_hash = sha256_hex(trimmed);
    let row: Option<ApiTokenRow> = sqlx::query_as(
        "UPDATE api_tokens
         SET last_used_at = now()
         WHERE token_hash = $1
           AND revoked_at IS NULL
           AND (expires_at IS NULL OR expires_at > now())
         RETURNING id, organization_id, project_id, name, token_prefix, created_by,
                   expires_at, last_used_at, revoked_at, created_at",
    )
    .bind(&token_hash)
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        return Err(ApiError::unauthorized(
            "invalid, expired, or revoked API token",
        ));
    };

    let scope = if row.project_id.is_some() {
        ApiTokenScope::Project
    } else {
        ApiTokenScope::Organization
    };

    Ok(AuthenticatedApiToken {
        id: row.id,
        organization_id: row.organization_id,
        project_id: row.project_id,
        scope,
        name: row.name,
        token_prefix: row.token_prefix,
        expires_at: row.expires_at,
        last_used_at: row.last_used_at,
    })
}

/// `axum` extractor validating `Authorization: Bearer ephor_...` tokens on machine-to-machine routes.
#[derive(Debug, Clone)]
pub struct BearerApiToken(pub AuthenticatedApiToken);

impl FromRequestParts<AppState> for BearerApiToken {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let header_val = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| ApiError::unauthorized("missing Authorization Bearer token"))?;

        let raw_token = header_val
            .strip_prefix("Bearer ")
            .or_else(|| header_val.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| ApiError::unauthorized("invalid Authorization header scheme"))?;

        let verified = verify_bearer_token(&state.pool, raw_token).await?;
        Ok(Self(verified))
    }
}
