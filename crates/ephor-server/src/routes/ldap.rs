//! LDAP / Active Directory Admin CRUD, connection test, and login HTTP endpoints (#60).

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, Path, State};
use axum::http::header::SET_COOKIE;
use axum::http::{Extensions, HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::audit::{self, AuditEvent};
use crate::auth::ldap::{
    test_ldap_connection_params, test_ldap_connection_with_extra_ca, validate_attribute_name,
    validate_ca_cert_pem, validate_group_filter_template, validate_group_mappings,
    validate_ldap_url_and_tls, validate_non_empty_dn, validate_user_filter_template,
    LdapAuthProvider, LdapConnectionTestParams, LdapGroupMapping, LdapProviderRecord,
    LdapProviderResponse, LdapTestConnectionResponse, LdapTlsMode, PublicLdapProvider,
    DEFAULT_DISPLAY_NAME_ATTRIBUTE, DEFAULT_EMAIL_ATTRIBUTE, DEFAULT_GROUP_ATTRIBUTE,
    DEFAULT_UID_ATTRIBUTE, DEFAULT_USER_FILTER_TEMPLATE, LDAP_BIND_PASSWORD_PURPOSE,
};
use crate::auth::session::{build_session_cookie_header, create_session};
use crate::auth::{AuthError, AuthMethod};
use crate::crypto::{
    delete_encrypted_secret, load_encrypted_secret, store_encrypted_secret, update_encrypted_secret,
};
use crate::db;
use crate::error::{ApiError, ApiErrorBody, ApiResult};
use crate::middleware::SessionUser;
use crate::rbac::{list_user_org_roles, list_user_project_roles, require_org_role, RbacRole};
use crate::routes::auth::AuthMeResponse;
use crate::state::AppState;

/// Request payload for `POST /api/v1/organizations/{org}/auth/ldap`.
#[derive(Clone, Deserialize, ToSchema)]
pub struct CreateLdapProviderRequest {
    /// Globally unique URL-safe slug used in `/api/v1/auth/ldap/{slug}/login`.
    pub slug: String,
    /// Human-readable display name shown on the login form and admin panel.
    pub display_name: String,
    /// Directory URL (`ldaps://...` or `ldap://...`).
    pub url: String,
    /// Transport security mode (`ldaps` by default; `starttls` or explicit `insecure_dev_only`).
    #[serde(default)]
    pub tls_mode: LdapTlsMode,
    /// Optional private PEM CA certificate bundle trusted by `rustls`.
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
    /// Service account bind DN used to search users.
    pub bind_dn: String,
    /// Service account bind password (immediately encrypted with AEAD `AES-256-GCM`; never returned).
    pub bind_password: String,
    /// Base DN for user searches.
    pub user_base_dn: String,
    /// RFC 4515 filter template containing `{username}`.
    #[serde(default = "default_user_filter_template")]
    pub user_filter_template: String,
    /// Primary immutable UID attribute (`objectGUID` with automatic `entryUUID` fallback).
    #[serde(default = "default_uid_attribute")]
    pub uid_attribute: String,
    /// Email attribute name (`mail` by default).
    #[serde(default = "default_email_attribute")]
    pub email_attribute: String,
    /// Display name attribute name (`displayName` by default).
    #[serde(default = "default_display_name_attribute")]
    pub display_name_attribute: String,
    /// User entry group attribute (`memberOf` by default).
    #[serde(default = "default_group_attribute")]
    pub group_attribute: String,
    /// Optional base DN for secondary group searches (`groupOfNames`/`posixGroup`).
    #[serde(default)]
    pub group_base_dn: Option<String>,
    /// Optional RFC 4515 filter template for secondary group searches.
    #[serde(default)]
    pub group_filter: Option<String>,
    /// Dynamic LDAP group -> `Team` / `Organization` role mapping rules.
    #[serde(default)]
    pub group_mappings: Vec<LdapGroupMapping>,
    /// Whether this provider is active (`true` by default).
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// When `true`, verifies live TLS, service bind, and base DN reachability before saving.
    #[serde(default)]
    pub verify_connection: bool,
}

impl fmt::Debug for CreateLdapProviderRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateLdapProviderRequest")
            .field("slug", &self.slug)
            .field("display_name", &self.display_name)
            .field("url", &self.url)
            .field("tls_mode", &self.tls_mode)
            .field("ca_cert_pem", &self.ca_cert_pem.as_ref().map(|_| "[PEM]"))
            .field("bind_dn", &self.bind_dn)
            .field("bind_password", &"[REDACTED]")
            .field("user_base_dn", &self.user_base_dn)
            .field("user_filter_template", &self.user_filter_template)
            .field("uid_attribute", &self.uid_attribute)
            .field("email_attribute", &self.email_attribute)
            .field("display_name_attribute", &self.display_name_attribute)
            .field("group_attribute", &self.group_attribute)
            .field("group_base_dn", &self.group_base_dn)
            .field("group_filter", &self.group_filter)
            .field("group_mappings", &self.group_mappings)
            .field("enabled", &self.enabled)
            .field("verify_connection", &self.verify_connection)
            .finish()
    }
}

/// Request payload for `PUT /api/v1/organizations/{org}/auth/ldap/{id}`.
#[derive(Clone, Deserialize, ToSchema)]
pub struct UpdateLdapProviderRequest {
    /// Updated display name.
    pub display_name: String,
    /// Updated directory URL (`ldaps://...` or `ldap://...`).
    pub url: String,
    /// Enforced transport security mode (`ldaps`, `starttls`, or `insecure_dev_only`).
    #[serde(default)]
    pub tls_mode: LdapTlsMode,
    /// Optional private PEM CA certificate bundle (empty/omitted clears custom CA).
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
    /// Updated service account bind DN.
    pub bind_dn: String,
    /// Optional replacement bind password (when omitted or empty, existing encrypted secret is preserved).
    #[serde(default)]
    pub bind_password: Option<String>,
    /// Updated user search base DN.
    pub user_base_dn: String,
    /// RFC 4515 filter template containing `{username}`.
    #[serde(default = "default_user_filter_template")]
    pub user_filter_template: String,
    /// Primary immutable UID attribute.
    #[serde(default = "default_uid_attribute")]
    pub uid_attribute: String,
    /// Email attribute name.
    #[serde(default = "default_email_attribute")]
    pub email_attribute: String,
    /// Display name attribute name.
    #[serde(default = "default_display_name_attribute")]
    pub display_name_attribute: String,
    /// User entry group attribute.
    #[serde(default = "default_group_attribute")]
    pub group_attribute: String,
    /// Optional base DN for secondary group searches.
    #[serde(default)]
    pub group_base_dn: Option<String>,
    /// Optional filter template for secondary group searches.
    #[serde(default)]
    pub group_filter: Option<String>,
    /// Dynamic LDAP group -> `Team` / `Organization` role mapping rules.
    #[serde(default)]
    pub group_mappings: Vec<LdapGroupMapping>,
    /// Whether this provider is enabled.
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// When `true`, verifies live TLS, service bind, and base DN reachability before saving.
    #[serde(default)]
    pub verify_connection: bool,
}

impl fmt::Debug for UpdateLdapProviderRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateLdapProviderRequest")
            .field("display_name", &self.display_name)
            .field("url", &self.url)
            .field("tls_mode", &self.tls_mode)
            .field("ca_cert_pem", &self.ca_cert_pem.as_ref().map(|_| "[PEM]"))
            .field("bind_dn", &self.bind_dn)
            .field(
                "bind_password",
                &self.bind_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("user_base_dn", &self.user_base_dn)
            .field("user_filter_template", &self.user_filter_template)
            .field("uid_attribute", &self.uid_attribute)
            .field("email_attribute", &self.email_attribute)
            .field("display_name_attribute", &self.display_name_attribute)
            .field("group_attribute", &self.group_attribute)
            .field("group_base_dn", &self.group_base_dn)
            .field("group_filter", &self.group_filter)
            .field("group_mappings", &self.group_mappings)
            .field("enabled", &self.enabled)
            .field("verify_connection", &self.verify_connection)
            .finish()
    }
}

fn default_user_filter_template() -> String {
    DEFAULT_USER_FILTER_TEMPLATE.to_string()
}

fn default_uid_attribute() -> String {
    DEFAULT_UID_ATTRIBUTE.to_string()
}

fn default_email_attribute() -> String {
    DEFAULT_EMAIL_ATTRIBUTE.to_string()
}

fn default_display_name_attribute() -> String {
    DEFAULT_DISPLAY_NAME_ATTRIBUTE.to_string()
}

fn default_group_attribute() -> String {
    DEFAULT_GROUP_ATTRIBUTE.to_string()
}

const fn default_enabled() -> bool {
    true
}

/// Lists all LDAP providers configured for an `Organization` (`Admin` only).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/auth/ldap",
    tag = "ldap",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    responses(
        (status = 200, description = "Configured LDAP providers", body = [LdapProviderResponse]),
        (status = 403, description = "Requires Organization Admin role", body = ApiErrorBody),
        (status = 404, description = "Organization not found", body = ApiErrorBody),
    )
)]
pub async fn list_ldap_providers(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
) -> ApiResult<Json<Vec<LdapProviderResponse>>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let rows: Vec<LdapProviderRecord> = sqlx::query_as(
        "SELECT id, organization_id, slug, display_name, url, tls_mode, ca_cert_pem, bind_dn,
                bind_password_secret_id, user_base_dn, user_filter_template, uid_attribute,
                email_attribute, display_name_attribute, group_attribute, group_base_dn,
                group_filter, group_mappings_json, enabled, created_at, updated_at
         FROM ldap_providers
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

/// Gets a single LDAP provider configuration (`Admin` only).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/auth/ldap/{id}",
    tag = "ldap",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "LDAP provider UUID"),
    ),
    responses(
        (status = 200, description = "LDAP provider configuration", body = LdapProviderResponse),
        (status = 403, description = "Requires Organization Admin role", body = ApiErrorBody),
        (status = 404, description = "Organization or LDAP provider not found", body = ApiErrorBody),
    )
)]
pub async fn get_ldap_provider(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, provider_id)): Path<(String, Uuid)>,
) -> ApiResult<Json<LdapProviderResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let row = find_ldap_provider_in_org(&state, org.id, provider_id).await?;
    Ok(Json(row.into_response()?))
}

/// Creates a new LDAP / Active Directory authentication provider (`Admin` only).
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/auth/ldap",
    tag = "ldap",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    request_body = CreateLdapProviderRequest,
    responses(
        (status = 201, description = "LDAP provider created", body = LdapProviderResponse),
        (status = 400, description = "Invalid configuration or plaintext LDAP rejected", body = ApiErrorBody),
        (status = 403, description = "Requires Organization Admin role", body = ApiErrorBody),
        (status = 409, description = "LDAP provider slug already exists", body = ApiErrorBody),
    )
)]
#[allow(clippy::too_many_lines)]
pub async fn create_ldap_provider(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Json(payload): Json<CreateLdapProviderRequest>,
) -> ApiResult<(StatusCode, Json<LdapProviderResponse>)> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let keyring = state.keyring.as_deref().ok_or_else(|| {
        ApiError::bad_request(
            "AEAD encryption key is not configured; set EPHOR_ENCRYPTION_KEY before configuring LDAP providers",
        )
    })?;

    let slug = db::normalize_slug(&payload.slug, "slug")?;
    let display_name = payload.display_name.trim().to_string();
    if display_name.is_empty() || display_name.len() > 120 {
        return Err(ApiError::bad_request(
            "display_name must be 1..=120 characters",
        ));
    }

    let url = validate_ldap_url_and_tls(&payload.url, payload.tls_mode)?;
    let ca_cert_pem = validate_ca_cert_pem(payload.ca_cert_pem.as_deref())?;
    let bind_dn = validate_non_empty_dn(&payload.bind_dn, "bind_dn")?;
    if payload.bind_password.is_empty() {
        return Err(ApiError::bad_request("bind_password must not be empty"));
    }
    let user_base_dn = validate_non_empty_dn(&payload.user_base_dn, "user_base_dn")?;
    let user_filter_template = validate_user_filter_template(&payload.user_filter_template)?;
    let uid_attribute = validate_attribute_name(&payload.uid_attribute, "uid_attribute")?;
    let email_attribute = validate_attribute_name(&payload.email_attribute, "email_attribute")?;
    let display_name_attribute =
        validate_attribute_name(&payload.display_name_attribute, "display_name_attribute")?;
    let group_attribute = validate_attribute_name(&payload.group_attribute, "group_attribute")?;
    let group_base_dn = payload
        .group_base_dn
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| validate_non_empty_dn(s, "group_base_dn"))
        .transpose()?;
    let group_filter = validate_group_filter_template(payload.group_filter.as_deref())?;
    let group_mappings = validate_group_mappings(&payload.group_mappings)?;
    let group_mappings_json = serde_json::to_value(&group_mappings).map_err(ApiError::internal)?;

    if payload.verify_connection {
        let outcome = test_ldap_connection_params(LdapConnectionTestParams {
            url: &url,
            tls_mode: payload.tls_mode,
            ca_cert_pem: ca_cert_pem.as_deref(),
            bind_dn: &bind_dn,
            bind_password: Zeroizing::new(payload.bind_password.clone()),
            user_base_dn: &user_base_dn,
            extra_ca_certs_path: state.outbound_http_base.extra_ca_certs_path.as_deref(),
            extra_ca_certs_pem: &state.outbound_http_base.extra_ca_certs_pem,
        })
        .await;
        if !outcome.ok {
            return Err(ApiError::connection_check_failed(outcome.message));
        }
    }

    let secret_id = store_encrypted_secret(
        &state.pool,
        keyring,
        org.id,
        LDAP_BIND_PASSWORD_PURPOSE,
        payload.bind_password.as_bytes(),
    )
    .await?;

    let insert_result: Result<LdapProviderRecord, sqlx::Error> = sqlx::query_as(
        "INSERT INTO ldap_providers (
             organization_id, slug, display_name, url, tls_mode, ca_cert_pem,
             bind_dn, bind_password_secret_id, user_base_dn, user_filter_template,
             uid_attribute, email_attribute, display_name_attribute, group_attribute,
             group_base_dn, group_filter, group_mappings_json, enabled
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
         RETURNING id, organization_id, slug, display_name, url, tls_mode, ca_cert_pem, bind_dn,
                   bind_password_secret_id, user_base_dn, user_filter_template, uid_attribute,
                   email_attribute, display_name_attribute, group_attribute, group_base_dn,
                   group_filter, group_mappings_json, enabled, created_at, updated_at",
    )
    .bind(org.id)
    .bind(&slug)
    .bind(&display_name)
    .bind(&url)
    .bind(payload.tls_mode.as_str())
    .bind(&ca_cert_pem)
    .bind(&bind_dn)
    .bind(secret_id)
    .bind(&user_base_dn)
    .bind(&user_filter_template)
    .bind(&uid_attribute)
    .bind(&email_attribute)
    .bind(&display_name_attribute)
    .bind(&group_attribute)
    .bind(&group_base_dn)
    .bind(&group_filter)
    .bind(&group_mappings_json)
    .bind(payload.enabled)
    .fetch_one(&state.pool)
    .await;

    let created = match insert_result {
        Ok(row) => row,
        Err(err) => {
            let _ =
                delete_encrypted_secret(&state.pool, org.id, LDAP_BIND_PASSWORD_PURPOSE, secret_id)
                    .await;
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
            action: "ldap_provider.created",
            target_type: "ldap_provider",
            target_id: Some(&target_id),
            metadata: json!({
                "slug": created.slug,
                "url": created.url,
                "tls_mode": created.tls_mode,
                "enabled": created.enabled,
                "group_mappings_count": group_mappings.len(),
            }),
        },
    )
    .await;

    Ok((StatusCode::CREATED, Json(created.into_response()?)))
}

/// Updates an existing LDAP provider (`Admin` only). Preserves the existing encrypted bind password
/// when `bind_password` is omitted or empty.
#[utoipa::path(
    put,
    path = "/api/v1/organizations/{org}/auth/ldap/{id}",
    tag = "ldap",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "LDAP provider UUID"),
    ),
    request_body = UpdateLdapProviderRequest,
    responses(
        (status = 200, description = "LDAP provider updated", body = LdapProviderResponse),
        (status = 400, description = "Invalid configuration or plaintext LDAP rejected", body = ApiErrorBody),
        (status = 403, description = "Requires Organization Admin role", body = ApiErrorBody),
        (status = 404, description = "Organization or LDAP provider not found", body = ApiErrorBody),
    )
)]
#[allow(clippy::too_many_lines)]
pub async fn update_ldap_provider(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, provider_id)): Path<(String, Uuid)>,
    Json(payload): Json<UpdateLdapProviderRequest>,
) -> ApiResult<Json<LdapProviderResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let existing = find_ldap_provider_in_org(&state, org.id, provider_id).await?;

    let display_name = payload.display_name.trim().to_string();
    if display_name.is_empty() || display_name.len() > 120 {
        return Err(ApiError::bad_request(
            "display_name must be 1..=120 characters",
        ));
    }

    let url = validate_ldap_url_and_tls(&payload.url, payload.tls_mode)?;
    let ca_cert_pem = validate_ca_cert_pem(payload.ca_cert_pem.as_deref())?;
    let bind_dn = validate_non_empty_dn(&payload.bind_dn, "bind_dn")?;
    let user_base_dn = validate_non_empty_dn(&payload.user_base_dn, "user_base_dn")?;
    let user_filter_template = validate_user_filter_template(&payload.user_filter_template)?;
    let uid_attribute = validate_attribute_name(&payload.uid_attribute, "uid_attribute")?;
    let email_attribute = validate_attribute_name(&payload.email_attribute, "email_attribute")?;
    let display_name_attribute =
        validate_attribute_name(&payload.display_name_attribute, "display_name_attribute")?;
    let group_attribute = validate_attribute_name(&payload.group_attribute, "group_attribute")?;
    let group_base_dn = payload
        .group_base_dn
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| validate_non_empty_dn(s, "group_base_dn"))
        .transpose()?;
    let group_filter = validate_group_filter_template(payload.group_filter.as_deref())?;
    let group_mappings = validate_group_mappings(&payload.group_mappings)?;
    let group_mappings_json = serde_json::to_value(&group_mappings).map_err(ApiError::internal)?;

    let candidate_new_password = payload.bind_password.as_deref().filter(|p| !p.is_empty());

    if payload.verify_connection {
        let probe_password = if let Some(new_pwd) = candidate_new_password {
            Zeroizing::new(new_pwd.to_string())
        } else {
            let keyring = state.keyring.as_deref().ok_or_else(|| {
                ApiError::bad_request(
                    "AEAD encryption key is not configured; set EPHOR_ENCRYPTION_KEY",
                )
            })?;
            let secret_bytes = load_encrypted_secret(
                &state.pool,
                keyring,
                org.id,
                LDAP_BIND_PASSWORD_PURPOSE,
                existing.bind_password_secret_id,
            )
            .await?
            .ok_or_else(|| ApiError::internal("LDAP service bind password secret not found"))?;
            Zeroizing::new(
                String::from_utf8(secret_bytes.to_vec())
                    .map_err(|_| ApiError::internal("stored LDAP bind password is not UTF-8"))?,
            )
        };
        let outcome = test_ldap_connection_params(LdapConnectionTestParams {
            url: &url,
            tls_mode: payload.tls_mode,
            ca_cert_pem: ca_cert_pem.as_deref(),
            bind_dn: &bind_dn,
            bind_password: probe_password,
            user_base_dn: &user_base_dn,
            extra_ca_certs_path: state.outbound_http_base.extra_ca_certs_path.as_deref(),
            extra_ca_certs_pem: &state.outbound_http_base.extra_ca_certs_pem,
        })
        .await;
        if !outcome.ok {
            return Err(ApiError::connection_check_failed(outcome.message));
        }
    }

    let password_rotated = if let Some(new_password) = candidate_new_password {
        let keyring = state.keyring.as_deref().ok_or_else(|| {
            ApiError::bad_request("AEAD encryption key is not configured; set EPHOR_ENCRYPTION_KEY")
        })?;
        update_encrypted_secret(
            &state.pool,
            keyring,
            org.id,
            LDAP_BIND_PASSWORD_PURPOSE,
            existing.bind_password_secret_id,
            new_password.as_bytes(),
        )
        .await?;
        true
    } else {
        false
    };

    let updated: LdapProviderRecord = sqlx::query_as(
        "UPDATE ldap_providers
         SET display_name = $3,
             url = $4,
             tls_mode = $5,
             ca_cert_pem = $6,
             bind_dn = $7,
             user_base_dn = $8,
             user_filter_template = $9,
             uid_attribute = $10,
             email_attribute = $11,
             display_name_attribute = $12,
             group_attribute = $13,
             group_base_dn = $14,
             group_filter = $15,
             group_mappings_json = $16,
             enabled = $17,
             updated_at = now()
         WHERE id = $1 AND organization_id = $2
         RETURNING id, organization_id, slug, display_name, url, tls_mode, ca_cert_pem, bind_dn,
                   bind_password_secret_id, user_base_dn, user_filter_template, uid_attribute,
                   email_attribute, display_name_attribute, group_attribute, group_base_dn,
                   group_filter, group_mappings_json, enabled, created_at, updated_at",
    )
    .bind(provider_id)
    .bind(org.id)
    .bind(&display_name)
    .bind(&url)
    .bind(payload.tls_mode.as_str())
    .bind(&ca_cert_pem)
    .bind(&bind_dn)
    .bind(&user_base_dn)
    .bind(&user_filter_template)
    .bind(&uid_attribute)
    .bind(&email_attribute)
    .bind(&display_name_attribute)
    .bind(&group_attribute)
    .bind(&group_base_dn)
    .bind(&group_filter)
    .bind(&group_mappings_json)
    .bind(payload.enabled)
    .fetch_one(&state.pool)
    .await?;

    let target_id = updated.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "ldap_provider.updated",
            target_type: "ldap_provider",
            target_id: Some(&target_id),
            metadata: json!({
                "slug": updated.slug,
                "url": updated.url,
                "tls_mode": updated.tls_mode,
                "enabled": updated.enabled,
                "bind_password_updated": password_rotated,
                "group_mappings_count": group_mappings.len(),
            }),
        },
    )
    .await;

    Ok(Json(updated.into_response()?))
}

/// Deletes an LDAP provider and purges its AEAD-encrypted bind password (`Admin` only).
#[utoipa::path(
    delete,
    path = "/api/v1/organizations/{org}/auth/ldap/{id}",
    tag = "ldap",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "LDAP provider UUID"),
    ),
    responses(
        (status = 204, description = "LDAP provider deleted"),
        (status = 403, description = "Requires Organization Admin role", body = ApiErrorBody),
        (status = 404, description = "Organization or LDAP provider not found", body = ApiErrorBody),
    )
)]
pub async fn delete_ldap_provider(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, provider_id)): Path<(String, Uuid)>,
) -> ApiResult<StatusCode> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let existing = find_ldap_provider_in_org(&state, org.id, provider_id).await?;

    let mut tx = state.pool.begin().await?;
    sqlx::query("DELETE FROM ldap_providers WHERE id = $1 AND organization_id = $2")
        .bind(provider_id)
        .bind(org.id)
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        "DELETE FROM encrypted_secrets WHERE id = $1 AND organization_id = $2 AND purpose = $3",
    )
    .bind(existing.bind_password_secret_id)
    .bind(org.id)
    .bind(LDAP_BIND_PASSWORD_PURPOSE)
    .execute(&mut *tx)
    .await?;

    let target_id = existing.id.to_string();
    audit::record_event_tx(
        &mut tx,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "ldap_provider.deleted",
            target_type: "ldap_provider",
            target_id: Some(&target_id),
            metadata: json!({
                "slug": existing.slug,
                "url": existing.url,
            }),
        },
    )
    .await?;

    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Request payload for `POST /api/v1/auth/ldap/{slug}/login`.
#[derive(Clone, Deserialize, ToSchema)]
pub struct LdapLoginRequest {
    /// Directory username, `sAMAccountName`, `uid`, or email matched via RFC 4515 escaped filter.
    pub username: String,
    /// User password verified via LDAP re-bind (never persisted or logged).
    pub password: String,
}

impl fmt::Debug for LdapLoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LdapLoginRequest")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Tests live connectivity, TLS verification (`LDAPS`/`StartTLS`), and service bind for an LDAP
/// provider (`Admin` only, recorded in `AuditLog`).
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/auth/ldap/{id}/test",
    tag = "ldap",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "LDAP provider UUID"),
    ),
    responses(
        (status = 200, description = "LDAP connection test result", body = LdapTestConnectionResponse),
        (status = 400, description = "Encryption key not configured", body = ApiErrorBody),
        (status = 403, description = "Requires Organization Admin role", body = ApiErrorBody),
        (status = 404, description = "Organization or LDAP provider not found", body = ApiErrorBody),
    )
)]
pub async fn test_ldap_provider(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, provider_id)): Path<(String, Uuid)>,
) -> ApiResult<Json<LdapTestConnectionResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let keyring = state.keyring.as_deref().ok_or_else(|| {
        ApiError::bad_request(
            "AEAD encryption key is not configured; set EPHOR_ENCRYPTION_KEY to decrypt LDAP secrets",
        )
    })?;

    let record = find_ldap_provider_in_org(&state, org.id, provider_id).await?;
    let outcome = test_ldap_connection_with_extra_ca(
        &state.pool,
        &record,
        keyring,
        state.outbound_http_base.extra_ca_certs_path.as_deref(),
        &state.outbound_http_base.extra_ca_certs_pem,
    )
    .await?;

    let target_id = record.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "ldap_provider.tested",
            target_type: "ldap_provider",
            target_id: Some(&target_id),
            metadata: json!({
                "slug": record.slug,
                "url": record.url,
                "tls_mode": outcome.tls_mode.as_str(),
                "ok": outcome.ok,
                "latency_ms": outcome.latency_ms,
            }),
        },
    )
    .await;

    Ok(Json(outcome))
}

/// Public endpoint listing enabled LDAP providers (non-sensitive metadata for the login screen).
#[utoipa::path(
    get,
    path = "/api/v1/auth/ldap/providers",
    tag = "ldap",
    responses(
        (status = 200, description = "Enabled public LDAP providers", body = [PublicLdapProvider]),
    )
)]
pub async fn list_public_ldap_providers(
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<PublicLdapProvider>>> {
    let providers: Vec<PublicLdapProvider> = sqlx::query_as(
        "SELECT lp.slug, lp.display_name, o.slug AS organization_slug
         FROM ldap_providers lp
         JOIN organizations o ON o.id = lp.organization_id
         WHERE lp.enabled = TRUE
         ORDER BY lp.display_name ASC, lp.slug ASC",
    )
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(providers))
}

/// Authenticates a user against an enabled LDAP / Active Directory provider via service bind,
/// RFC 4515 escaped user DN lookup, user re-bind, immutable UID identity resolution, dynamic group
/// resync, and issues an opaque PostgreSQL session cookie.
#[utoipa::path(
    post,
    path = "/api/v1/auth/ldap/{slug}/login",
    tag = "ldap",
    params(("slug" = String, Path, description = "Enabled LDAP provider slug")),
    request_body = LdapLoginRequest,
    responses(
        (status = 200, description = "Authenticated via LDAP; sets opaque HttpOnly session cookie", body = AuthMeResponse),
        (status = 401, description = "Invalid LDAP credentials or inactive user", body = ApiErrorBody),
        (status = 403, description = "LDAP provider is disabled", body = ApiErrorBody),
        (status = 404, description = "LDAP provider not found", body = ApiErrorBody),
        (status = 409, description = "Email already owned by another identity provider (no silent merge)", body = ApiErrorBody),
        (status = 429, description = "Too many failed login attempts", body = ApiErrorBody),
    )
)]
#[allow(clippy::too_many_lines)]
pub async fn ldap_login(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    extensions: Extensions,
    headers: HeaderMap,
    Json(payload): Json<LdapLoginRequest>,
) -> ApiResult<impl IntoResponse> {
    let connect_info = extensions.get::<ConnectInfo<SocketAddr>>().copied();
    let client_ip = resolve_client_ip(connect_info, &headers);
    let normalized_slug = slug.trim().to_ascii_lowercase();
    let normalized_username = payload.username.trim().to_ascii_lowercase();
    let rate_limit_key = format!("ldap:{normalized_slug}:{normalized_username}");

    if let Err(retry_after) = state
        .login_rate_limiter
        .check_allowed(&client_ip, &rate_limit_key)
    {
        record_ldap_login_failure(
            &state,
            state.default_organization.id,
            &normalized_slug,
            &normalized_username,
            &client_ip,
            "rate_limited",
        )
        .await;
        return Err(ApiError::rate_limited(retry_after));
    }

    let record: LdapProviderRecord = sqlx::query_as(
        "SELECT id, organization_id, slug, display_name, url, tls_mode, ca_cert_pem, bind_dn,
                bind_password_secret_id, user_base_dn, user_filter_template, uid_attribute,
                email_attribute, display_name_attribute, group_attribute, group_base_dn,
                group_filter, group_mappings_json, enabled, created_at, updated_at
         FROM ldap_providers
         WHERE slug = $1",
    )
    .bind(&normalized_slug)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::not_found(format!("LDAP provider '{normalized_slug}' not found")))?;

    if !record.enabled {
        return Err(ApiError::forbidden(format!(
            "LDAP provider '{}' is disabled",
            record.slug
        )));
    }

    let keyring = state.keyring.as_ref().map(Arc::clone).ok_or_else(|| {
        ApiError::internal("AEAD encryption key is not configured for LDAP authentication")
    })?;

    let org_id = record.organization_id;
    let provider_id = record.id;
    let provider_slug = record.slug.clone();
    let provider = LdapAuthProvider::new(record, keyring).with_extra_ca(
        state.outbound_http_base.extra_ca_certs_path.clone(),
        state.outbound_http_base.extra_ca_certs_pem.clone(),
    );

    let (user, identity) = match provider
        .authenticate_with_identity(
            &state.pool,
            &payload.username,
            Zeroizing::new(payload.password),
        )
        .await
    {
        Ok(res) => {
            state.login_rate_limiter.record_success(&rate_limit_key);
            res
        }
        Err(AuthError::InvalidCredentials | AuthError::InactiveUser) => {
            state
                .login_rate_limiter
                .record_failure(&client_ip, &rate_limit_key);
            record_ldap_login_failure(
                &state,
                org_id,
                &provider_slug,
                &normalized_username,
                &client_ip,
                "invalid_credentials",
            )
            .await;
            return Err(ApiError::unauthorized("invalid LDAP credentials"));
        }
        Err(AuthError::MethodDisabled(msg)) => {
            record_ldap_login_failure(
                &state,
                org_id,
                &provider_slug,
                &normalized_username,
                &client_ip,
                "provider_disabled",
            )
            .await;
            return Err(ApiError::forbidden(msg));
        }
        Err(AuthError::IdentityConflict(msg)) => {
            record_ldap_login_failure(
                &state,
                org_id,
                &provider_slug,
                &normalized_username,
                &client_ip,
                "identity_conflict",
            )
            .await;
            return Err(ApiError::conflict(msg));
        }
        Err(AuthError::Internal(err)) => {
            record_ldap_login_failure(
                &state,
                org_id,
                &provider_slug,
                &normalized_username,
                &client_ip,
                "ldap_backend_error",
            )
            .await;
            return Err(ApiError::internal(err));
        }
    };

    let created = create_session(
        &state.pool,
        user.clone(),
        AuthMethod::Ldap,
        state.session_sliding_ttl,
        state.session_absolute_ttl,
    )
    .await?;

    let organization_roles = list_user_org_roles(&state.pool, user.id).await?;
    let project_roles = list_user_project_roles(&state.pool, user.id).await?;

    let session_id_str = created.session.session_id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org_id,
            actor_user_id: Some(user.id),
            actor_label: &user.email,
            action: "auth.login.succeeded",
            target_type: "session",
            target_id: Some(&session_id_str),
            metadata: json!({
                "auth_method": "ldap",
                "provider_id": provider_id,
                "provider_slug": provider_slug,
                "client_ip": client_ip,
                "groups_count": identity.groups.len(),
            }),
        },
    )
    .await;

    let cookie_header = build_session_cookie_header(
        &created.raw_cookie_token,
        state.session_absolute_ttl,
        state.session_cookie_secure,
    );
    let mut response_headers = HeaderMap::new();
    response_headers.insert(
        SET_COOKIE,
        HeaderValue::from_str(&cookie_header).map_err(ApiError::internal)?,
    );

    let body = AuthMeResponse {
        user,
        auth_method: created.session.auth_method,
        csrf_token: created.session.csrf_token,
        auth_modes: state.resolve_auth_modes().await,
        organization_roles,
        project_roles,
    };

    Ok((StatusCode::OK, response_headers, Json(body)))
}

async fn record_ldap_login_failure(
    state: &AppState,
    organization_id: Uuid,
    provider_slug: &str,
    username: &str,
    client_ip: &str,
    reason: &str,
) {
    let actor_label = if username.is_empty() {
        "anonymous"
    } else {
        username
    };
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id,
            actor_user_id: None,
            actor_label,
            action: "auth.login.failed",
            target_type: "session",
            target_id: None,
            metadata: json!({
                "auth_method": "ldap",
                "provider_slug": provider_slug,
                "reason": reason,
                "client_ip": client_ip,
            }),
        },
    )
    .await;
}

fn resolve_client_ip(connect_info: Option<ConnectInfo<SocketAddr>>, headers: &HeaderMap) -> String {
    if let Some(ConnectInfo(addr)) = connect_info {
        return addr.ip().to_string();
    }
    if let Some(xff) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return xff.to_string();
    }
    "unknown".to_string()
}

pub(crate) async fn find_ldap_provider_in_org(
    state: &AppState,
    organization_id: Uuid,
    provider_id: Uuid,
) -> ApiResult<LdapProviderRecord> {
    let row: Option<LdapProviderRecord> = sqlx::query_as(
        "SELECT id, organization_id, slug, display_name, url, tls_mode, ca_cert_pem, bind_dn,
                bind_password_secret_id, user_base_dn, user_filter_template, uid_attribute,
                email_attribute, display_name_attribute, group_attribute, group_base_dn,
                group_filter, group_mappings_json, enabled, created_at, updated_at
         FROM ldap_providers
         WHERE id = $1 AND organization_id = $2",
    )
    .bind(provider_id)
    .bind(organization_id)
    .fetch_optional(&state.pool)
    .await?;

    row.ok_or_else(|| ApiError::not_found(format!("LDAP provider '{provider_id}' not found")))
}
