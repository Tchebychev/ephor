//! Scoped SHA-256 API tokens (`ephor_org_...`, `ephor_proj_...`, `ephor_user_...`) and Bearer extractors.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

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
use crate::rbac::{require_project_role, RbacRole};
use crate::state::AppState;

/// Token prefix for `Organization`-scoped API tokens.
pub const ORG_TOKEN_PREFIX: &str = "ephor_org_";

/// Token prefix for `Project`-scoped API tokens.
pub const PROJECT_TOKEN_PREFIX: &str = "ephor_proj_";

/// Token prefix for personal (`User`-scoped) API tokens.
pub const USER_TOKEN_PREFIX: &str = "ephor_user_";

/// Fine-grained capability granted to an API token.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
pub enum ApiTokenPermission {
    /// Upload scan reports (`POST /api/v1/projects/{org}/{project}/scans`).
    #[serde(rename = "scans:write")]
    ScansWrite,
    /// Read scan run status (`GET /api/v1/scans/{id}`).
    #[serde(rename = "scans:read")]
    ScansRead,
    /// Read alerts (`GET /api/v1/organizations/{org}/alerts`, `GET /api/v1/projects/{org}/{project}/alerts`, `GET /api/v1/alerts/{id}`).
    #[serde(rename = "alerts:read")]
    AlertsRead,
}

impl ApiTokenPermission {
    /// Default permissions applied when callers omit `permissions` (preserves legacy ingestion tokens).
    pub const DEFAULT_INGESTION: [Self; 2] = [Self::ScansWrite, Self::ScansRead];

    /// Canonical wire and PostgreSQL string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ScansWrite => "scans:write",
            Self::ScansRead => "scans:read",
            Self::AlertsRead => "alerts:read",
        }
    }
}

impl fmt::Display for ApiTokenPermission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ApiTokenPermission {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "scans:write" => Ok(Self::ScansWrite),
            "scans:read" => Ok(Self::ScansRead),
            "alerts:read" => Ok(Self::AlertsRead),
            other => Err(format!(
                "invalid API token permission '{other}' (expected scans:write, scans:read, or alerts:read)"
            )),
        }
    }
}

/// Validates, deduplicates, and canonically orders requested API token permissions.
pub fn normalize_permissions(
    requested: Option<Vec<ApiTokenPermission>>,
) -> ApiResult<Vec<ApiTokenPermission>> {
    let Some(list) = requested else {
        return Ok(ApiTokenPermission::DEFAULT_INGESTION.to_vec());
    };
    if list.is_empty() {
        return Err(ApiError::bad_request(
            "permissions must include at least one permission",
        ));
    }
    let unique: BTreeSet<ApiTokenPermission> = list.into_iter().collect();
    Ok(unique.into_iter().collect())
}

fn parse_db_permissions(raw: &[String]) -> ApiResult<Vec<ApiTokenPermission>> {
    let mut unique = BTreeSet::new();
    for entry in raw {
        unique.insert(ApiTokenPermission::from_str(entry).map_err(ApiError::internal)?);
    }
    if unique.is_empty() {
        return Err(ApiError::internal("api_tokens row has empty permissions"));
    }
    Ok(unique.into_iter().collect())
}

fn derive_scope(project_id: Option<Uuid>, owner_user_id: Option<Uuid>) -> ApiResult<ApiTokenScope> {
    match (project_id, owner_user_id) {
        (Some(_), Some(_)) => Err(ApiError::internal(
            "api_tokens row cannot set both project_id and owner_user_id",
        )),
        (Some(_), None) => Ok(ApiTokenScope::Project),
        (None, Some(_)) => Ok(ApiTokenScope::User),
        (None, None) => Ok(ApiTokenScope::Organization),
    }
}

/// Scope of an API token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApiTokenScope {
    /// Authorized for any project within the owning `Organization`.
    Organization,
    /// Authorized only for a single `Project`.
    Project,
    /// Personal token bound to an owning user's live RBAC permissions within the `Organization`.
    User,
}

/// Non-secret metadata for a persisted API token (never includes raw secret or hash).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ApiTokenSummary {
    /// Unique token identifier.
    pub id: Uuid,
    /// Owning organization identifier.
    pub organization_id: Uuid,
    /// Optional target project identifier (`None` for organization- and user-scoped tokens).
    pub project_id: Option<Uuid>,
    /// Optional target project slug for display on project-scoped tokens.
    #[serde(default)]
    pub project_slug: Option<String>,
    /// Owning user identifier for personal (`user`) tokens (`None` for org/project tokens).
    #[serde(default)]
    pub owner_user_id: Option<Uuid>,
    /// Owning user email for display on personal (`user`) tokens.
    #[serde(default)]
    pub owner_email: Option<String>,
    /// Derived token scope (`organization`, `project`, or `user`).
    pub scope: ApiTokenScope,
    /// Explicit permissions granted to this token (`scans:write`, `scans:read`, `alerts:read`).
    pub permissions: Vec<ApiTokenPermission>,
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
    /// Raw Bearer secret (`ephor_org_...`, `ephor_proj_...`, or `ephor_user_...`), displayed ONCE and never stored.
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AuthenticatedApiToken {
    /// Unique token identifier.
    pub id: Uuid,
    /// Owning organization identifier.
    pub organization_id: Uuid,
    /// Target project identifier (`None` for organization- and user-scoped tokens).
    pub project_id: Option<Uuid>,
    /// Owning user identifier for personal (`user`) tokens (`None` for org/project tokens).
    #[serde(default)]
    pub owner_user_id: Option<Uuid>,
    /// Derived scope (`organization`, `project`, or `user`).
    pub scope: ApiTokenScope,
    /// Explicit permissions granted to this token.
    pub permissions: Vec<ApiTokenPermission>,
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
    /// Returns `true` when this token carries `permission`.
    pub fn has_permission(&self, permission: ApiTokenPermission) -> bool {
        self.permissions.contains(&permission)
    }

    /// Returns `true` when this non-personal token is authorized for `(organization_id, project_id)`.
    ///
    /// Personal (`user`) tokens require live RBAC evaluation via [`Self::authorize_project_action`]
    /// and therefore always return `false` here (fail-closed).
    pub fn authorizes_project(&self, organization_id: Uuid, project_id: Uuid) -> bool {
        if self.organization_id != organization_id {
            return false;
        }
        match self.scope {
            ApiTokenScope::Organization => true,
            ApiTokenScope::Project => self.project_id == Some(project_id),
            ApiTokenScope::User => false,
        }
    }

    /// Enforces organization binding, explicit token permission, project scope, and (for personal
    /// tokens) live RBAC role evaluation against PostgreSQL.
    pub async fn authorize_project_action(
        &self,
        pool: &PgPool,
        organization_id: Uuid,
        project_id: Uuid,
        required_permission: ApiTokenPermission,
        min_user_role: RbacRole,
    ) -> ApiResult<()> {
        if self.organization_id != organization_id {
            return Err(ApiError::forbidden(
                "API token is not authorized for this organization",
            ));
        }
        if !self.has_permission(required_permission) {
            return Err(ApiError::forbidden(format!(
                "API token lacks required permission '{required_permission}'"
            )));
        }
        match self.scope {
            ApiTokenScope::Organization => Ok(()),
            ApiTokenScope::Project => {
                if self.project_id == Some(project_id) {
                    Ok(())
                } else {
                    Err(ApiError::forbidden(
                        "API token is not authorized for this project",
                    ))
                }
            }
            ApiTokenScope::User => {
                let owner_user_id = self.owner_user_id.ok_or_else(|| {
                    ApiError::unauthorized("personal API token is missing owner binding")
                })?;
                require_project_role(
                    pool,
                    owner_user_id,
                    organization_id,
                    project_id,
                    min_user_role,
                )
                .await?;
                Ok(())
            }
        }
    }
}

/// Raw database row for `api_tokens` (with optional joined display metadata).
#[derive(Debug, sqlx::FromRow)]
pub struct ApiTokenRow {
    /// Unique token identifier.
    pub id: Uuid,
    /// Owning organization identifier.
    pub organization_id: Uuid,
    /// Optional project identifier.
    pub project_id: Option<Uuid>,
    /// Optional joined project slug.
    pub project_slug: Option<String>,
    /// Optional owning user identifier for personal tokens.
    pub owner_user_id: Option<Uuid>,
    /// Optional joined owning user email.
    pub owner_email: Option<String>,
    /// Raw PostgreSQL permission array.
    pub permissions: Vec<String>,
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

impl TryFrom<ApiTokenRow> for ApiTokenSummary {
    type Error = ApiError;

    fn try_from(row: ApiTokenRow) -> ApiResult<Self> {
        let scope = derive_scope(row.project_id, row.owner_user_id)?;
        let permissions = parse_db_permissions(&row.permissions)?;
        Ok(Self {
            id: row.id,
            organization_id: row.organization_id,
            project_id: row.project_id,
            project_slug: row.project_slug,
            owner_user_id: row.owner_user_id,
            owner_email: row.owner_email,
            scope,
            permissions,
            name: row.name,
            token_prefix: row.token_prefix,
            created_by: row.created_by,
            expires_at: row.expires_at,
            last_used_at: row.last_used_at,
            revoked_at: row.revoked_at,
            created_at: row.created_at,
        })
    }
}

/// Generates a fresh `(raw_token, token_prefix_8, sha256_hash_64)` triple for the requested scope.
pub fn generate_api_token_material(scope: ApiTokenScope) -> (String, String, String) {
    let random_part = generate_random_token();
    let prefix_8 = random_part[..8].to_string();
    let scope_tag = match scope {
        ApiTokenScope::Organization => ORG_TOKEN_PREFIX,
        ApiTokenScope::Project => PROJECT_TOKEN_PREFIX,
        ApiTokenScope::User => USER_TOKEN_PREFIX,
    };
    let raw_token = format!("{scope_tag}{random_part}");
    let token_hash = sha256_hex(&raw_token);
    (raw_token, prefix_8, token_hash)
}

/// Verifies a raw Bearer API token against PostgreSQL (`api_tokens`), checking non-revocation,
/// expiration, and (for personal tokens) active owner account status, then atomically updates
/// `last_used_at`.
pub async fn verify_bearer_token(
    pool: &PgPool,
    raw_token: &str,
) -> ApiResult<AuthenticatedApiToken> {
    let trimmed = raw_token.trim();
    if !(trimmed.starts_with(ORG_TOKEN_PREFIX)
        || trimmed.starts_with(PROJECT_TOKEN_PREFIX)
        || trimmed.starts_with(USER_TOKEN_PREFIX))
    {
        return Err(ApiError::unauthorized("invalid API token"));
    }

    let token_hash = sha256_hex(trimmed);
    let row: Option<ApiTokenRow> = sqlx::query_as(
        "UPDATE api_tokens t
         SET last_used_at = now()
         WHERE t.token_hash = $1
           AND t.revoked_at IS NULL
           AND (t.expires_at IS NULL OR t.expires_at > now())
           AND (
               t.owner_user_id IS NULL
               OR EXISTS (
                   SELECT 1 FROM users u
                   WHERE u.id = t.owner_user_id AND u.is_active = TRUE
               )
           )
         RETURNING t.id, t.organization_id, t.project_id,
                   NULL::text AS project_slug,
                   t.owner_user_id,
                   NULL::text AS owner_email,
                   t.permissions, t.name, t.token_prefix, t.created_by,
                   t.expires_at, t.last_used_at, t.revoked_at, t.created_at",
    )
    .bind(&token_hash)
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        return Err(ApiError::unauthorized(
            "invalid, expired, or revoked API token",
        ));
    };

    let scope = derive_scope(row.project_id, row.owner_user_id)?;
    let permissions = parse_db_permissions(&row.permissions)?;

    Ok(AuthenticatedApiToken {
        id: row.id,
        organization_id: row.organization_id,
        project_id: row.project_id,
        owner_user_id: row.owner_user_id,
        scope,
        permissions,
        name: row.name,
        token_prefix: row.token_prefix,
        expires_at: row.expires_at,
        last_used_at: row.last_used_at,
    })
}

/// Extracts the raw Bearer token from an `Authorization` header value using RFC 7235
/// case-insensitive scheme matching (`Bearer`, `bearer`, `BEARER`, ...).
pub(crate) fn extract_bearer_token(header_val: &str) -> Option<&str> {
    let prefix = header_val.get(..7)?;
    if !prefix.eq_ignore_ascii_case("bearer ") {
        return None;
    }
    let token = header_val[7..].trim();
    (!token.is_empty()).then_some(token)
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

        let raw_token = extract_bearer_token(header_val)
            .ok_or_else(|| ApiError::unauthorized("invalid Authorization header scheme"))?;

        let verified = verify_bearer_token(&state.pool, raw_token).await?;
        Ok(Self(verified))
    }
}
