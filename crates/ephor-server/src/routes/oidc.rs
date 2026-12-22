//! `OpenID` Connect (OIDC) SSO Admin CRUD and public login discovery HTTP endpoints.

use std::fmt;

use axum::extract::{Path, Query, State};
use axum::http::header::{CACHE_CONTROL, HOST, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use chrono::{Duration as ChronoDuration, Utc};
use openidconnect::core::{CoreAuthenticationFlow, CoreResponseType};
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, Nonce, PkceCodeChallenge,
    PkceCodeVerifier, RedirectUrl, Scope,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::auth::oidc::{
    decrypt_pkce_verifier, encrypt_pkce_verifier, extract_groups_from_claims,
    fetch_discovery_metadata, normalize_groups_claim, normalize_scopes, parse_scopes_string,
    sanitize_redirect_to, test_oidc_provider_connection, validate_group_mappings,
    validate_pinned_jwks, verify_id_token, DynamicOidcClient, GroupMappingRule, OidcAuthProvider,
    OidcProviderResponse, OidcProviderRow, OutboundOidcHttpClient, PublicAuthProvider,
    OIDC_AUTH_STATE_TTL, OIDC_CLIENT_SECRET_PURPOSE,
};
use crate::auth::session::{
    build_session_cookie_header, create_session, generate_random_token, sha256_hex,
};
use crate::auth::{AuthCredentials, AuthError, AuthIdentity, AuthMethod, AuthProvider};
use crate::crypto::{
    delete_encrypted_secret, load_encrypted_secret, store_encrypted_secret,
    update_encrypted_secret, KeyRing,
};
use crate::db;
use crate::error::{ApiError, ApiErrorBody, ApiResult};
use crate::middleware::SessionUser;
use crate::rbac::{require_org_role, RbacRole};
use crate::routes::ConnectionTestResponse;
use crate::state::AppState;

const fn default_enabled_true() -> bool {
    true
}

/// Request body for `POST /api/v1/organizations/{org}/auth/oidc`.
#[derive(Clone, Deserialize, ToSchema)]
pub struct CreateOidcProviderRequest {
    /// Globally unique URL-safe slug (`/api/v1/auth/oidc/{slug}/login`).
    pub slug: String,
    /// Human-readable provider display name shown on the Login screen.
    pub display_name: String,
    /// Canonical OIDC issuer URL (validated against `SsrfPolicy`).
    pub issuer_url: String,
    /// Registered OAuth2/OIDC `client_id`.
    pub client_id: String,
    /// Optional OAuth2/OIDC `client_secret` (encrypted via AEAD `KeyRing`, never returned).
    #[serde(default)]
    pub client_secret: Option<String>,
    /// Requested OIDC scopes (defaults to `["openid", "profile", "email", "groups"]`).
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    /// Claim name or dot-path containing `IdP` group memberships (defaults to `"groups"`).
    #[serde(default)]
    pub groups_claim: Option<String>,
    /// Optional pinned public JWKS JSON for air-gapped networks (zero `/jwks` HTTP fetch).
    #[serde(default)]
    pub pinned_jwks_json: Option<Value>,
    /// Declarative `IdP` group -> `Team` / `Organization` role mapping rules.
    #[serde(default)]
    pub group_mappings: Vec<GroupMappingRule>,
    /// Whether this provider is active (defaults to `true`).
    #[serde(default = "default_enabled_true")]
    pub enabled: bool,
    /// When `true`, verifies live OIDC Discovery and JWKS before saving.
    #[serde(default)]
    pub verify_connection: bool,
}

impl fmt::Debug for CreateOidcProviderRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateOidcProviderRequest")
            .field("slug", &self.slug)
            .field("display_name", &self.display_name)
            .field("issuer_url", &self.issuer_url)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("scopes", &self.scopes)
            .field("groups_claim", &self.groups_claim)
            .field("pinned_jwks_json", &self.pinned_jwks_json.is_some())
            .field("group_mappings_count", &self.group_mappings.len())
            .field("enabled", &self.enabled)
            .field("verify_connection", &self.verify_connection)
            .finish()
    }
}

/// Request body for `PUT /api/v1/organizations/{org}/auth/oidc/{provider}`.
#[derive(Clone, Deserialize, ToSchema)]
pub struct UpdateOidcProviderRequest {
    /// Updated display name.
    #[serde(default)]
    pub display_name: Option<String>,
    /// Updated OIDC issuer URL (validated against `SsrfPolicy`).
    #[serde(default)]
    pub issuer_url: Option<String>,
    /// Updated OAuth2/OIDC `client_id`.
    #[serde(default)]
    pub client_id: Option<String>,
    /// Non-empty string to set or rotate the AEAD-encrypted `client_secret`; omit to keep unchanged.
    #[serde(default)]
    pub client_secret: Option<String>,
    /// Set to `true` to remove any stored `client_secret` (public PKCE client).
    #[serde(default)]
    pub clear_client_secret: bool,
    /// Updated OIDC scopes (`openid` is always ensured).
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    /// Updated groups claim name or dot-path.
    #[serde(default)]
    pub groups_claim: Option<String>,
    /// Updated pinned public JWKS JSON object for air-gapped verification.
    #[serde(default)]
    pub pinned_jwks_json: Option<Value>,
    /// Set to `true` to clear `pinned_jwks_json` and return to dynamic JWKS caching.
    #[serde(default)]
    pub clear_pinned_jwks: bool,
    /// Replacement declarative group mapping rules.
    #[serde(default)]
    pub group_mappings: Option<Vec<GroupMappingRule>>,
    /// Enable or disable this OIDC provider.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// When `true`, verifies live OIDC Discovery and JWKS before saving.
    #[serde(default)]
    pub verify_connection: bool,
}

impl fmt::Debug for UpdateOidcProviderRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateOidcProviderRequest")
            .field("display_name", &self.display_name)
            .field("issuer_url", &self.issuer_url)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("clear_client_secret", &self.clear_client_secret)
            .field("scopes", &self.scopes)
            .field("groups_claim", &self.groups_claim)
            .field("pinned_jwks_json", &self.pinned_jwks_json.is_some())
            .field("clear_pinned_jwks", &self.clear_pinned_jwks)
            .field("group_mappings_provided", &self.group_mappings.is_some())
            .field("enabled", &self.enabled)
            .field("verify_connection", &self.verify_connection)
            .finish()
    }
}

fn require_keyring(state: &AppState) -> ApiResult<&KeyRing> {
    state.keyring.as_deref().ok_or_else(|| {
        ApiError::service_unavailable(
            "encryption key ring is not configured (set EPHOR_ENCRYPTION_KEY)",
        )
    })
}

fn validate_issuer_url(state: &AppState, raw: &str) -> ApiResult<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err(ApiError::bad_request(
            "issuer_url must be a valid URL (1..=2048 characters)",
        ));
    }
    let validated = state
        .outbound_http
        .validate_url(trimmed)
        .map_err(|err| ApiError::bad_request(format!("invalid or blocked issuer_url: {err}")))?;
    if validated.query().is_some() || validated.fragment().is_some() {
        return Err(ApiError::bad_request(
            "issuer_url must not contain query parameters or fragments",
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_non_empty_field(raw: &str, field: &str, max_len: usize) -> ApiResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > max_len {
        return Err(ApiError::bad_request(format!(
            "{field} must be 1..={max_len} characters"
        )));
    }
    Ok(trimmed.to_string())
}

async fn find_oidc_provider(
    pool: &PgPool,
    organization_id: Uuid,
    provider_ref: &str,
) -> ApiResult<OidcProviderRow> {
    let parsed_uuid = Uuid::parse_str(provider_ref).ok();
    let row: Option<OidcProviderRow> = sqlx::query_as(
        "SELECT id, organization_id, slug, display_name, issuer_url, client_id,
                client_secret_secret_id, scopes, groups_claim, pinned_jwks_json,
                group_mappings_json, enabled, created_at, updated_at
         FROM oidc_providers
         WHERE organization_id = $1
           AND (slug = $2 OR ($3::uuid IS NOT NULL AND id = $3))",
    )
    .bind(organization_id)
    .bind(provider_ref)
    .bind(parsed_uuid)
    .fetch_optional(pool)
    .await?;

    row.ok_or_else(|| ApiError::not_found(format!("OIDC provider '{provider_ref}' not found")))
}

/// Lists all enabled SSO providers publicly for the Login screen (exposes NO secrets or `client_id`).
#[utoipa::path(
    get,
    path = "/api/v1/auth/providers",
    tag = "auth",
    responses(
        (status = 200, description = "Enabled public SSO providers", body = [PublicAuthProvider]),
    )
)]
pub async fn list_public_auth_providers(
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<PublicAuthProvider>>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        slug: String,
        display_name: String,
        organization_slug: String,
    }

    let rows: Vec<Row> = sqlx::query_as(
        "SELECT p.slug, p.display_name, o.slug AS organization_slug
         FROM oidc_providers p
         JOIN organizations o ON o.id = p.organization_id
         WHERE p.enabled = TRUE
         ORDER BY p.display_name ASC, p.slug ASC",
    )
    .fetch_all(&state.pool)
    .await?;

    let providers = rows
        .into_iter()
        .map(|r| {
            let login_url = format!("/api/v1/auth/oidc/{}/login", r.slug);
            PublicAuthProvider {
                slug: r.slug,
                display_name: r.display_name,
                provider_type: AuthMethod::Oidc,
                organization_slug: r.organization_slug,
                login_url,
            }
        })
        .collect();

    Ok(Json(providers))
}

/// Lists all OIDC SSO providers configured on `org` (`Admin` only).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/auth/oidc",
    tag = "auth",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    responses(
        (status = 200, description = "Configured OIDC providers", body = [OidcProviderResponse]),
        (status = 403, description = "Requires Admin role", body = ApiErrorBody),
    )
)]
pub async fn list_oidc_providers(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
) -> ApiResult<Json<Vec<OidcProviderResponse>>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let rows: Vec<OidcProviderRow> = sqlx::query_as(
        "SELECT id, organization_id, slug, display_name, issuer_url, client_id,
                client_secret_secret_id, scopes, groups_claim, pinned_jwks_json,
                group_mappings_json, enabled, created_at, updated_at
         FROM oidc_providers
         WHERE organization_id = $1
         ORDER BY slug ASC",
    )
    .bind(org.id)
    .fetch_all(&state.pool)
    .await?;

    let mut responses = Vec::with_capacity(rows.len());
    for row in rows {
        responses.push(row.into_response()?);
    }
    Ok(Json(responses))
}

/// Retrieves a single OIDC SSO provider on `org` (`Admin` only).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/auth/oidc/{provider}",
    tag = "auth",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("provider" = String, Path, description = "OIDC provider slug or UUID"),
    ),
    responses(
        (status = 200, description = "OIDC provider details", body = OidcProviderResponse),
        (status = 403, description = "Requires Admin role", body = ApiErrorBody),
        (status = 404, description = "OIDC provider not found", body = ApiErrorBody),
    )
)]
pub async fn get_oidc_provider(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, provider_ref)): Path<(String, String)>,
) -> ApiResult<Json<OidcProviderResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let row = find_oidc_provider(&state.pool, org.id, &provider_ref).await?;
    Ok(Json(row.into_response()?))
}

/// Creates a new OIDC SSO provider on `org` (`Admin` only; encrypts `client_secret` via AEAD).
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/auth/oidc",
    tag = "auth",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    request_body = CreateOidcProviderRequest,
    responses(
        (status = 201, description = "OIDC provider created", body = OidcProviderResponse),
        (status = 400, description = "Invalid input, blocked issuer URL, or invalid pinned JWKS", body = ApiErrorBody),
        (status = 403, description = "Requires Admin role", body = ApiErrorBody),
        (status = 409, description = "OIDC provider slug already exists", body = ApiErrorBody),
        (status = 503, description = "Encryption key ring not configured", body = ApiErrorBody),
    )
)]
#[allow(clippy::too_many_lines)]
pub async fn create_oidc_provider(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Json(payload): Json<CreateOidcProviderRequest>,
) -> ApiResult<(StatusCode, Json<OidcProviderResponse>)> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let slug = db::normalize_slug(&payload.slug, "oidc provider slug")?;
    let display_name = validate_non_empty_field(&payload.display_name, "display_name", 128)?;
    let issuer_url = validate_issuer_url(&state, &payload.issuer_url)?;
    let client_id = validate_non_empty_field(&payload.client_id, "client_id", 512)?;
    let scopes = normalize_scopes(payload.scopes)?;
    let groups_claim = normalize_groups_claim(payload.groups_claim.as_deref())?;
    let group_mappings = validate_group_mappings(&payload.group_mappings)?;
    let group_mappings_json = serde_json::to_value(&group_mappings).map_err(ApiError::internal)?;

    if let Some(ref jwks) = payload.pinned_jwks_json {
        let _ = validate_pinned_jwks(jwks)?;
    }

    if payload.verify_connection {
        test_oidc_provider_connection(
            &state.outbound_http,
            &issuer_url,
            payload.pinned_jwks_json.as_ref(),
        )
        .await
        .map_err(ApiError::connection_check_failed)?;
    }

    let client_secret_trimmed = payload
        .client_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let client_secret_secret_id = if let Some(secret_plain) = client_secret_trimmed {
        let keyring = require_keyring(&state)?;
        Some(
            store_encrypted_secret(
                &state.pool,
                keyring,
                org.id,
                OIDC_CLIENT_SECRET_PURPOSE,
                secret_plain.as_bytes(),
            )
            .await?,
        )
    } else {
        None
    };

    let insert_res: Result<OidcProviderRow, sqlx::Error> = sqlx::query_as(
        "INSERT INTO oidc_providers
            (organization_id, slug, display_name, issuer_url, client_id,
             client_secret_secret_id, scopes, groups_claim, pinned_jwks_json,
             group_mappings_json, enabled)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id, organization_id, slug, display_name, issuer_url, client_id,
                   client_secret_secret_id, scopes, groups_claim, pinned_jwks_json,
                   group_mappings_json, enabled, created_at, updated_at",
    )
    .bind(org.id)
    .bind(&slug)
    .bind(&display_name)
    .bind(&issuer_url)
    .bind(&client_id)
    .bind(client_secret_secret_id)
    .bind(&scopes)
    .bind(&groups_claim)
    .bind(&payload.pinned_jwks_json)
    .bind(&group_mappings_json)
    .bind(payload.enabled)
    .fetch_one(&state.pool)
    .await;

    let created = match insert_res {
        Ok(row) => row,
        Err(err) => {
            if let Some(secret_id) = client_secret_secret_id {
                let _ = delete_encrypted_secret(
                    &state.pool,
                    org.id,
                    OIDC_CLIENT_SECRET_PURPOSE,
                    secret_id,
                )
                .await;
            }
            return Err(ApiError::from(err));
        }
    };

    let target_id = created.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "oidc_provider.created",
            target_type: "oidc_provider",
            target_id: Some(&target_id),
            metadata: json!({
                "slug": created.slug,
                "issuer_url": created.issuer_url,
                "has_client_secret": created.client_secret_secret_id.is_some(),
                "pinned_jwks_enabled": created.pinned_jwks_json.is_some(),
                "group_mappings_count": group_mappings.len(),
                "enabled": created.enabled,
            }),
        },
    )
    .await;

    Ok((StatusCode::CREATED, Json(created.into_response()?)))
}

/// Updates an existing OIDC SSO provider on `org` (`Admin` only).
#[utoipa::path(
    put,
    path = "/api/v1/organizations/{org}/auth/oidc/{provider}",
    tag = "auth",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("provider" = String, Path, description = "OIDC provider slug or UUID"),
    ),
    request_body = UpdateOidcProviderRequest,
    responses(
        (status = 200, description = "OIDC provider updated", body = OidcProviderResponse),
        (status = 400, description = "Invalid input, blocked issuer URL, or invalid pinned JWKS", body = ApiErrorBody),
        (status = 403, description = "Requires Admin role", body = ApiErrorBody),
        (status = 404, description = "OIDC provider not found", body = ApiErrorBody),
        (status = 503, description = "Encryption key ring not configured", body = ApiErrorBody),
    )
)]
#[allow(clippy::too_many_lines)]
pub async fn update_oidc_provider(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, provider_ref)): Path<(String, String)>,
    Json(payload): Json<UpdateOidcProviderRequest>,
) -> ApiResult<Json<OidcProviderResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let existing = find_oidc_provider(&state.pool, org.id, &provider_ref).await?;

    let display_name = match payload.display_name {
        Some(ref name) => validate_non_empty_field(name, "display_name", 128)?,
        None => existing.display_name.clone(),
    };
    let issuer_url = match payload.issuer_url {
        Some(ref url) => validate_issuer_url(&state, url)?,
        None => existing.issuer_url.clone(),
    };
    let client_id = match payload.client_id {
        Some(ref cid) => validate_non_empty_field(cid, "client_id", 512)?,
        None => existing.client_id.clone(),
    };
    let scopes = match payload.scopes {
        Some(list) => normalize_scopes(Some(list))?,
        None => existing.scopes.clone(),
    };
    let groups_claim = match payload.groups_claim {
        Some(ref claim) => normalize_groups_claim(Some(claim))?,
        None => existing.groups_claim.clone(),
    };
    let group_mappings_json = match payload.group_mappings {
        Some(ref rules) => {
            let validated = validate_group_mappings(rules)?;
            serde_json::to_value(&validated).map_err(ApiError::internal)?
        }
        None => existing.group_mappings_json.clone(),
    };
    let pinned_jwks_json = if payload.clear_pinned_jwks {
        None
    } else if let Some(jwks) = payload.pinned_jwks_json {
        let _ = validate_pinned_jwks(&jwks)?;
        Some(jwks)
    } else {
        existing.pinned_jwks_json.clone()
    };
    let enabled = payload.enabled.unwrap_or(existing.enabled);

    if payload.verify_connection {
        test_oidc_provider_connection(&state.outbound_http, &issuer_url, pinned_jwks_json.as_ref())
            .await
            .map_err(ApiError::connection_check_failed)?;
    }

    let new_secret_plain = payload
        .client_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut secret_id_to_delete_after: Option<Uuid> = None;
    let updated_secret_id = if payload.clear_client_secret {
        secret_id_to_delete_after = existing.client_secret_secret_id;
        None
    } else if let Some(plain) = new_secret_plain {
        let keyring = require_keyring(&state)?;
        if let Some(existing_secret_id) = existing.client_secret_secret_id {
            let updated = update_encrypted_secret(
                &state.pool,
                keyring,
                org.id,
                OIDC_CLIENT_SECRET_PURPOSE,
                existing_secret_id,
                plain.as_bytes(),
            )
            .await?;
            if updated {
                Some(existing_secret_id)
            } else {
                Some(
                    store_encrypted_secret(
                        &state.pool,
                        keyring,
                        org.id,
                        OIDC_CLIENT_SECRET_PURPOSE,
                        plain.as_bytes(),
                    )
                    .await?,
                )
            }
        } else {
            Some(
                store_encrypted_secret(
                    &state.pool,
                    keyring,
                    org.id,
                    OIDC_CLIENT_SECRET_PURPOSE,
                    plain.as_bytes(),
                )
                .await?,
            )
        }
    } else {
        existing.client_secret_secret_id
    };

    let updated: OidcProviderRow = sqlx::query_as(
        "UPDATE oidc_providers
         SET display_name = $2,
             issuer_url = $3,
             client_id = $4,
             client_secret_secret_id = $5,
             scopes = $6,
             groups_claim = $7,
             pinned_jwks_json = $8,
             group_mappings_json = $9,
             enabled = $10,
             updated_at = now()
         WHERE id = $1
         RETURNING id, organization_id, slug, display_name, issuer_url, client_id,
                   client_secret_secret_id, scopes, groups_claim, pinned_jwks_json,
                   group_mappings_json, enabled, created_at, updated_at",
    )
    .bind(existing.id)
    .bind(&display_name)
    .bind(&issuer_url)
    .bind(&client_id)
    .bind(updated_secret_id)
    .bind(&scopes)
    .bind(&groups_claim)
    .bind(&pinned_jwks_json)
    .bind(&group_mappings_json)
    .bind(enabled)
    .fetch_one(&state.pool)
    .await?;

    if let Some(old_secret_id) = secret_id_to_delete_after {
        let _ = delete_encrypted_secret(
            &state.pool,
            org.id,
            OIDC_CLIENT_SECRET_PURPOSE,
            old_secret_id,
        )
        .await;
    }

    state.oidc_cache.invalidate_provider(updated.id);

    let target_id = updated.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "oidc_provider.updated",
            target_type: "oidc_provider",
            target_id: Some(&target_id),
            metadata: json!({
                "slug": updated.slug,
                "issuer_url": updated.issuer_url,
                "secret_rotated": new_secret_plain.is_some(),
                "secret_cleared": payload.clear_client_secret,
                "pinned_jwks_enabled": updated.pinned_jwks_json.is_some(),
                "enabled": updated.enabled,
            }),
        },
    )
    .await;

    Ok(Json(updated.into_response()?))
}

/// Tests live OIDC Discovery and JWKS resolution for a saved OIDC provider (`Admin` only, audited).
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/auth/oidc/{provider}/test",
    tag = "auth",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("provider" = String, Path, description = "OIDC provider slug or UUID"),
    ),
    responses(
        (status = 200, description = "OIDC provider connectivity test result", body = ConnectionTestResponse),
        (status = 403, description = "Requires Admin role", body = ApiErrorBody),
        (status = 404, description = "OIDC provider not found", body = ApiErrorBody),
    )
)]
pub async fn test_oidc_provider(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, provider_ref)): Path<(String, String)>,
) -> ApiResult<Json<ConnectionTestResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;
    let existing = find_oidc_provider(&state.pool, org.id, &provider_ref).await?;

    let started = std::time::Instant::now();
    let result = test_oidc_provider_connection(
        &state.outbound_http,
        &existing.issuer_url,
        existing.pinned_jwks_json.as_ref(),
    )
    .await;
    #[allow(clippy::cast_possible_truncation)]
    let latency_ms = started.elapsed().as_millis() as u64;

    let outcome = match result {
        Ok(message) => ConnectionTestResponse {
            ok: true,
            message,
            latency_ms,
        },
        Err(message) => ConnectionTestResponse {
            ok: false,
            message,
            latency_ms,
        },
    };

    let target_id = existing.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "oidc_provider.tested",
            target_type: "oidc_provider",
            target_id: Some(&target_id),
            metadata: json!({
                "slug": existing.slug,
                "issuer_url": existing.issuer_url,
                "ok": outcome.ok,
                "latency_ms": outcome.latency_ms,
            }),
        },
    )
    .await;

    Ok(Json(outcome))
}

/// Deletes an OIDC SSO provider and its encrypted `client_secret` (`Admin` only).
#[utoipa::path(
    delete,
    path = "/api/v1/organizations/{org}/auth/oidc/{provider}",
    tag = "auth",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("provider" = String, Path, description = "OIDC provider slug or UUID"),
    ),
    responses(
        (status = 204, description = "OIDC provider deleted"),
        (status = 403, description = "Requires Admin role", body = ApiErrorBody),
        (status = 404, description = "OIDC provider not found", body = ApiErrorBody),
    )
)]
pub async fn delete_oidc_provider(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, provider_ref)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let existing = find_oidc_provider(&state.pool, org.id, &provider_ref).await?;

    sqlx::query("DELETE FROM oidc_providers WHERE id = $1")
        .bind(existing.id)
        .execute(&state.pool)
        .await?;

    if let Some(secret_id) = existing.client_secret_secret_id {
        let _ = delete_encrypted_secret(&state.pool, org.id, OIDC_CLIENT_SECRET_PURPOSE, secret_id)
            .await;
    }

    state.oidc_cache.invalidate_provider(existing.id);

    let target_id = existing.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "oidc_provider.deleted",
            target_type: "oidc_provider",
            target_id: Some(&target_id),
            metadata: json!({
                "slug": existing.slug,
                "issuer_url": existing.issuer_url,
            }),
        },
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

/// Optional query parameters for `GET /api/v1/auth/oidc/{slug}/login`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OidcLoginQuery {
    /// Optional safe relative redirect path after authentication completes (defaults to `"/"`).
    pub redirect_to: Option<String>,
}

/// Query parameters delivered by the OIDC `IdP` to `GET /api/v1/auth/oidc/{slug}/callback`.
#[derive(Clone, Default, Deserialize)]
pub struct OidcCallbackQuery {
    /// Authorization code returned by the `IdP`.
    pub code: Option<String>,
    /// Opaque CSRF state parameter matching `oidc_auth_states.state_hash`.
    pub state: Option<String>,
    /// Optional OAuth2/OIDC error code returned by the `IdP`.
    pub error: Option<String>,
    /// Optional human-readable error description returned by the `IdP`.
    pub error_description: Option<String>,
}

impl fmt::Debug for OidcCallbackQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcCallbackQuery")
            .field("code", &self.code.as_ref().map(|_| "[REDACTED]"))
            .field("state", &self.state.as_ref().map(|_| "[REDACTED]"))
            .field("error", &self.error)
            .field("error_description", &self.error_description)
            .finish()
    }
}

async fn find_enabled_oidc_provider_by_slug(
    pool: &PgPool,
    slug: &str,
) -> ApiResult<OidcProviderRow> {
    let row: Option<OidcProviderRow> = sqlx::query_as(
        "SELECT id, organization_id, slug, display_name, issuer_url, client_id,
                client_secret_secret_id, scopes, groups_claim, pinned_jwks_json,
                group_mappings_json, enabled, created_at, updated_at
         FROM oidc_providers
         WHERE slug = $1 AND enabled = TRUE",
    )
    .bind(slug)
    .fetch_optional(pool)
    .await?;

    row.ok_or_else(|| ApiError::not_found(format!("enabled OIDC provider '{slug}' not found")))
}

fn resolve_callback_url(
    state: &AppState,
    headers: &HeaderMap,
    slug: &str,
) -> ApiResult<RedirectUrl> {
    let base = if let Some(ref configured) = state.public_base_url {
        configured.trim().trim_end_matches('/').to_string()
    } else {
        let host = headers
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .ok_or_else(|| ApiError::bad_request("missing Host header for OIDC callback URL"))?;
        let proto = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .map(str::trim)
            .filter(|p| matches!(*p, "http" | "https"))
            .unwrap_or(if state.session_cookie_secure {
                "https"
            } else {
                "http"
            });
        format!("{proto}://{host}")
    };

    let full = format!("{base}/api/v1/auth/oidc/{slug}/callback");
    RedirectUrl::new(full)
        .map_err(|err| ApiError::bad_request(format!("invalid OIDC callback URL: {err}")))
}

/// Initiates an OIDC Authorization Code + PKCE (`S256`) login flow for `{slug}`.
///
/// Persists the encrypted PKCE verifier, SHA-256 hashed `state`, and `nonce` in PostgreSQL
/// (`oidc_auth_states`) so multi-replica Kubernetes pods handle `/login` and `/callback`
/// across any pod seamlessly.
#[utoipa::path(
    get,
    path = "/api/v1/auth/oidc/{slug}/login",
    tag = "auth",
    params(
        ("slug" = String, Path, description = "Enabled OIDC provider slug"),
    ),
    responses(
        (status = 302, description = "Redirect to OIDC IdP authorization endpoint with PKCE S256"),
        (status = 404, description = "OIDC provider not found or disabled", body = ApiErrorBody),
        (status = 502, description = "Upstream OIDC discovery failed", body = ApiErrorBody),
        (status = 503, description = "Encryption key ring not configured", body = ApiErrorBody),
    )
)]
pub async fn oidc_login(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<OidcLoginQuery>,
) -> ApiResult<impl IntoResponse> {
    let provider = find_enabled_oidc_provider_by_slug(&state.pool, &slug).await?;
    let keyring = require_keyring(&state)?;
    let callback_url = resolve_callback_url(&state, &headers, &provider.slug)?;
    let metadata =
        fetch_discovery_metadata(&state.oidc_cache, &state.outbound_http, &provider).await?;

    let raw_state = generate_random_token();
    let state_hash = sha256_hex(&raw_state);
    let raw_nonce = generate_random_token();
    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    let pkce_verifier_enc =
        encrypt_pkce_verifier(keyring, &state_hash, provider.id, pkce_verifier.secret())?;

    let redirect_to = sanitize_redirect_to(query.redirect_to.as_deref());
    let ttl_chrono = ChronoDuration::from_std(OIDC_AUTH_STATE_TTL)
        .unwrap_or_else(|_| ChronoDuration::minutes(10));
    let expires_at = Utc::now() + ttl_chrono;

    // Opportunistically prune expired states and persist this single-use state in PostgreSQL.
    let _ = sqlx::query("DELETE FROM oidc_auth_states WHERE expires_at < now()")
        .execute(&state.pool)
        .await;

    sqlx::query(
        "INSERT INTO oidc_auth_states
            (state_hash, provider_id, pkce_verifier_enc, nonce, redirect_to, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&state_hash)
    .bind(provider.id)
    .bind(&pkce_verifier_enc)
    .bind(&raw_nonce)
    .bind(&redirect_to)
    .bind(expires_at)
    .execute(&state.pool)
    .await?;

    let oidc_client = DynamicOidcClient::from_provider_metadata(
        metadata,
        ClientId::new(provider.client_id.clone()),
        None,
    )
    .set_redirect_uri(callback_url);

    let csrf_for_url = CsrfToken::new(raw_state);
    let nonce_for_url = Nonce::new(raw_nonce);
    let mut auth_req = oidc_client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            move || csrf_for_url,
            move || nonce_for_url,
        )
        .set_pkce_challenge(pkce_challenge);

    for scope in parse_scopes_string(&provider.scopes) {
        if scope != "openid" {
            auth_req = auth_req.add_scope(Scope::new(scope));
        }
    }

    let (auth_url, _csrf, _nonce) = auth_req.url();

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        LOCATION,
        HeaderValue::from_str(auth_url.as_str()).map_err(ApiError::internal)?,
    );
    resp_headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));

    Ok((StatusCode::FOUND, resp_headers))
}

#[derive(sqlx::FromRow)]
struct ConsumedAuthStateRow {
    pkce_verifier_enc: Vec<u8>,
    nonce: String,
    redirect_to: Option<String>,
}

/// Completes the OIDC Authorization Code + PKCE (`S256`) callback for `{slug}`.
///
/// Atomically consumes the single-use `oidc_auth_states` row, exchanges the code through
/// [`crate::net::OutboundHttpClient`], verifies the ID token signature & claims (with bounded JWKS
/// caching + rate-limited unknown-`kid` re-fetch OR offline pinned JWKS), anchors identity
/// strictly on `(provider_id, sub)` (refusing silent email auto-merge), resyncs declarative
/// `Team` & `Organization` role mappings, and issues an opaque `SameSite=Lax` PostgreSQL session.
#[utoipa::path(
    get,
    path = "/api/v1/auth/oidc/{slug}/callback",
    tag = "auth",
    params(
        ("slug" = String, Path, description = "Enabled OIDC provider slug"),
    ),
    responses(
        (status = 302, description = "Authenticated via OIDC; sets HttpOnly SameSite=Lax session cookie and redirects"),
        (status = 400, description = "Invalid, expired, or replayed OIDC state / missing code", body = ApiErrorBody),
        (status = 401, description = "IdP error, token exchange failure, or ID token verification failure", body = ApiErrorBody),
        (status = 404, description = "OIDC provider not found or disabled", body = ApiErrorBody),
        (status = 409, description = "Email already belongs to a Local or other-provider account (silent auto-merge refused)", body = ApiErrorBody),
        (status = 502, description = "Upstream OIDC IdP request failed", body = ApiErrorBody),
    )
)]
#[allow(clippy::too_many_lines)]
pub async fn oidc_callback(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<OidcCallbackQuery>,
) -> ApiResult<impl IntoResponse> {
    let provider = find_enabled_oidc_provider_by_slug(&state.pool, &slug).await?;
    let keyring = require_keyring(&state)?;

    if let Some(ref idp_err) = query.error {
        record_oidc_failure(&state, &provider, "anonymous", idp_err).await;
        return Err(ApiError::unauthorized(format!(
            "OIDC identity provider returned error '{idp_err}'"
        )));
    }

    let raw_state = query
        .state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("missing OIDC state parameter"))?;
    let raw_code = query
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("missing OIDC authorization code"))?;

    let state_hash = sha256_hex(raw_state);
    let consumed: Option<ConsumedAuthStateRow> = sqlx::query_as(
        "DELETE FROM oidc_auth_states
         WHERE state_hash = $1
           AND provider_id = $2
           AND expires_at > now()
         RETURNING pkce_verifier_enc, nonce, redirect_to",
    )
    .bind(&state_hash)
    .bind(provider.id)
    .fetch_optional(&state.pool)
    .await?;

    let Some(consumed) = consumed else {
        record_oidc_failure(&state, &provider, "anonymous", "invalid_or_expired_state").await;
        return Err(ApiError::bad_request(
            "OIDC state is invalid, expired, or already consumed",
        ));
    };

    let pkce_verifier = decrypt_pkce_verifier(
        keyring,
        &state_hash,
        provider.id,
        &consumed.pkce_verifier_enc,
    )?;

    let client_secret = if let Some(secret_id) = provider.client_secret_secret_id {
        let plain = load_encrypted_secret(
            &state.pool,
            keyring,
            provider.organization_id,
            OIDC_CLIENT_SECRET_PURPOSE,
            secret_id,
        )
        .await?
        .ok_or_else(|| {
            ApiError::internal("OIDC provider references missing encrypted_secrets entry")
        })?;
        let text = String::from_utf8(plain.to_vec())
            .map_err(|_| ApiError::internal("decrypted OIDC client_secret is not UTF-8"))?;
        Some(ClientSecret::new(text))
    } else {
        None
    };

    let callback_url = resolve_callback_url(&state, &headers, &provider.slug)?;
    let metadata =
        fetch_discovery_metadata(&state.oidc_cache, &state.outbound_http, &provider).await?;

    // Verify the IdP actually supports Authorization Code flow cleanly.
    let _ = CoreResponseType::Code;
    let oidc_client = DynamicOidcClient::from_provider_metadata(
        metadata.clone(),
        ClientId::new(provider.client_id.clone()),
        client_secret,
    )
    .set_redirect_uri(callback_url);

    let http_adapter = OutboundOidcHttpClient::new(&state.outbound_http);
    let token_request = oidc_client
        .exchange_code(AuthorizationCode::new(raw_code.to_string()))
        .map_err(|err| ApiError::bad_gateway(format!("OIDC token endpoint not configured: {err}")))?
        .set_pkce_verifier(PkceCodeVerifier::new(pkce_verifier.to_string()));

    let token_response = token_request
        .request_async(&http_adapter)
        .await
        .map_err(|err| {
            tracing::warn!(provider = %provider.slug, error = %err, "OIDC code exchange failed");
            ApiError::unauthorized("OIDC token exchange failed")
        })?;

    let id_token = token_response
        .extra_fields()
        .id_token()
        .ok_or_else(|| ApiError::unauthorized("OIDC token response did not contain an id_token"))?;

    let claims = verify_id_token(
        &state.oidc_cache,
        &state.outbound_http,
        &provider,
        &metadata,
        id_token,
        &consumed.nonce,
    )
    .await?;

    let subject = claims.subject().as_str().trim().to_string();
    let email = claims
        .email()
        .map(|e| e.as_str().trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty() && e.contains('@'))
        .ok_or_else(|| ApiError::unauthorized("OIDC ID token is missing a valid email claim"))?;

    let display_name = claims
        .name()
        .and_then(|localized| localized.get(None))
        .map(|n| n.as_str().trim().to_string())
        .filter(|n| !n.is_empty())
        .or_else(|| {
            claims
                .preferred_username()
                .map(|u| u.as_str().trim().to_string())
                .filter(|u| !u.is_empty())
        })
        .unwrap_or_else(|| email.clone());

    let groups =
        extract_groups_from_claims(&claims.additional_claims().extra, &provider.groups_claim);

    let auth_provider = OidcAuthProvider::from_row(&provider)?;
    let identity = AuthIdentity {
        provider_type: AuthMethod::Oidc,
        provider_id: auth_provider.provider_key().to_string(),
        subject,
        email: email.clone(),
        display_name,
        groups: groups.clone(),
    };

    let user = match auth_provider
        .authenticate(&state.pool, AuthCredentials::ExternalIdentity(identity))
        .await
    {
        Ok(user) => user,
        Err(AuthError::IdentityConflict(msg)) => {
            record_oidc_failure(
                &state,
                &provider,
                &email,
                "identity_conflict_no_email_merge",
            )
            .await;
            return Err(ApiError::conflict(msg));
        }
        Err(AuthError::InactiveUser) => {
            record_oidc_failure(&state, &provider, &email, "inactive_user").await;
            return Err(ApiError::unauthorized("user account is inactive"));
        }
        Err(AuthError::MethodDisabled(msg)) => {
            record_oidc_failure(&state, &provider, &email, "provider_disabled").await;
            return Err(ApiError::forbidden(msg));
        }
        Err(AuthError::InvalidCredentials) => {
            record_oidc_failure(&state, &provider, &email, "invalid_credentials").await;
            return Err(ApiError::unauthorized("OIDC authentication failed"));
        }
        Err(AuthError::Internal(err)) => return Err(ApiError::internal(err)),
    };

    let created = create_session(
        &state.pool,
        user.clone(),
        AuthMethod::Oidc,
        state.session_sliding_ttl,
        state.session_absolute_ttl,
    )
    .await?;

    let session_id_str = created.session.session_id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: provider.organization_id,
            actor_user_id: Some(user.id),
            actor_label: &user.email,
            action: "auth.login.succeeded",
            target_type: "session",
            target_id: Some(&session_id_str),
            metadata: json!({
                "auth_method": "oidc",
                "provider_id": provider.id,
                "provider_slug": provider.slug,
                "groups_count": groups.len(),
            }),
        },
    )
    .await;

    let cookie_header = build_session_cookie_header(
        &created.raw_cookie_token,
        state.session_absolute_ttl,
        state.session_cookie_secure,
    );
    let redirect_to = sanitize_redirect_to(consumed.redirect_to.as_deref());

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        SET_COOKIE,
        HeaderValue::from_str(&cookie_header).map_err(ApiError::internal)?,
    );
    resp_headers.insert(
        LOCATION,
        HeaderValue::from_str(&redirect_to).map_err(ApiError::internal)?,
    );
    resp_headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));

    Ok((StatusCode::FOUND, resp_headers))
}

async fn record_oidc_failure(
    state: &AppState,
    provider: &OidcProviderRow,
    actor_label: &str,
    reason: &str,
) {
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: provider.organization_id,
            actor_user_id: None,
            actor_label,
            action: "auth.login.failed",
            target_type: "session",
            target_id: None,
            metadata: json!({
                "auth_method": "oidc",
                "provider_id": provider.id,
                "provider_slug": provider.slug,
                "reason": reason,
            }),
        },
    )
    .await;
}
