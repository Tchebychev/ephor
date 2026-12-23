//! `Admin` management of the private registries used by dependency resolution (#105).

use std::fmt;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Transaction};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::auth::session::AuthenticatedSession;
use crate::crypto::{self, KeyRing};
use crate::db::{self, Organization};
use crate::error::{ApiError, ApiErrorBody, ApiResult};
use crate::middleware::SessionUser;
use crate::rbac::{require_org_role, RbacRole};
use crate::registries::{
    base_url, fetch_document, load_credential, registry_client, RegistryRow,
    REGISTRY_SECRET_PURPOSE,
};
use crate::state::AppState;

const MAX_NAME_LEN: usize = 100;
const MAX_URL_LEN: usize = 2048;
const MAX_USERNAME_LEN: usize = 256;
const MAX_PASSWORD_LEN: usize = 8192;

/// Registry protocol: Maven repository layout or `GOPROXY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "lowercase")]
#[sqlx(type_name = "text", rename_all = "lowercase")]
pub enum RegistryEcosystem {
    Maven,
    Go,
}

#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct RegistryResponse {
    pub id: Uuid,
    pub ecosystem: RegistryEcosystem,
    pub name: String,
    pub url: String,
    pub username: Option<String>,
    /// The password itself is never returned.
    pub has_password: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RegistriesResponse {
    /// Server `ScanJob`s only query these registries when enabled.
    pub resolution_enabled: bool,
    pub registries: Vec<RegistryResponse>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpdateResolutionRequest {
    pub enabled: bool,
}

#[derive(Clone, Deserialize, ToSchema)]
pub struct CreateRegistryRequest {
    pub ecosystem: RegistryEcosystem,
    /// Maven repository id (as in `settings.xml`), or a label for a Go proxy.
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
}

#[derive(Clone, Deserialize, ToSchema)]
pub struct UpdateRegistryRequest {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub username: Option<String>,
    /// Keeps the stored password when omitted.
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub clear_password: bool,
}

impl fmt::Debug for CreateRegistryRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateRegistryRequest")
            .field("ecosystem", &self.ecosystem)
            .field("name", &self.name)
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for UpdateRegistryRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateRegistryRequest")
            .field("name", &self.name)
            .field("username", &self.username)
            .field("clear_password", &self.clear_password)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RegistryTestResponse {
    pub ok: bool,
    pub message: String,
}

async fn admin_org(
    state: &AppState,
    session: &AuthenticatedSession,
    org_ref: &str,
) -> ApiResult<Organization> {
    let org = db::find_organization(&state.pool, org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;
    Ok(org)
}

/// Lists the registries of an `Organization` (`Admin` only).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/registries",
    tag = "registries",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    responses(
        (status = 200, description = "Registries and resolution switch", body = RegistriesResponse),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Requires organization Admin role", body = ApiErrorBody),
        (status = 404, description = "Organization not found", body = ApiErrorBody),
    )
)]
pub async fn list_registries(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
) -> ApiResult<Json<RegistriesResponse>> {
    let org = admin_org(&state, &session, &org_ref).await?;
    Ok(Json(fetch_registries(&state.pool, org.id).await?))
}

/// Turns registry resolution of server `ScanJob`s on or off (`Admin` only).
#[utoipa::path(
    put,
    path = "/api/v1/organizations/{org}/registries/resolution",
    tag = "registries",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    request_body = UpdateResolutionRequest,
    responses(
        (status = 200, description = "Resolution updated", body = RegistriesResponse),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Requires organization Admin role or CSRF failure", body = ApiErrorBody),
        (status = 404, description = "Organization not found", body = ApiErrorBody),
    )
)]
pub async fn update_resolution(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Json(payload): Json<UpdateResolutionRequest>,
) -> ApiResult<Json<RegistriesResponse>> {
    let org = admin_org(&state, &session, &org_ref).await?;
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "INSERT INTO registry_resolution (organization_id, enabled)
         VALUES ($1, $2)
         ON CONFLICT (organization_id) DO UPDATE SET enabled = $2, updated_at = now()",
    )
    .bind(org.id)
    .bind(payload.enabled)
    .execute(&mut *tx)
    .await?;
    record(
        &mut tx,
        &session,
        org.id,
        "registry.resolution_updated",
        org.id,
        json!({ "enabled": payload.enabled }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(fetch_registries(&state.pool, org.id).await?))
}

/// Adds a private registry, encrypting its password (`Admin` only).
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/registries",
    tag = "registries",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    request_body = CreateRegistryRequest,
    responses(
        (status = 201, description = "Registry created", body = RegistryResponse),
        (status = 400, description = "Invalid fields or URL blocked by the SSRF guard", body = ApiErrorBody),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Requires organization Admin role or CSRF failure", body = ApiErrorBody),
        (status = 409, description = "A registry of this ecosystem already has this name", body = ApiErrorBody),
        (status = 503, description = "AEAD encryption keyring is not configured", body = ApiErrorBody),
    )
)]
pub async fn create_registry(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Json(payload): Json<CreateRegistryRequest>,
) -> ApiResult<(StatusCode, Json<RegistryResponse>)> {
    let org = admin_org(&state, &session, &org_ref).await?;
    let name = validate_name(&payload.name)?;
    let url = validate_url(&state, &payload.url)?;
    let username = validate_username(payload.username.as_deref())?;
    let secret_id = store_password(&state, org.id, payload.password.as_deref()).await?;

    let created = async {
        let mut tx = state.pool.begin().await?;
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO package_registries
                 (organization_id, ecosystem, name, url, username, secret_id)
             VALUES ($1, $2, $3, $4, $5, $6)
             RETURNING id",
        )
        .bind(org.id)
        .bind(payload.ecosystem)
        .bind(&name)
        .bind(&url)
        .bind(&username)
        .bind(secret_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(name_conflict)?;
        record(
            &mut tx,
            &session,
            org.id,
            "registry.created",
            id,
            json!({
                "ecosystem": payload.ecosystem,
                "name": name,
                "url": url,
                "username": username,
                "has_password": secret_id.is_some(),
            }),
        )
        .await?;
        tx.commit().await?;
        Ok::<_, ApiError>(id)
    }
    .await;

    match created {
        Ok(id) => Ok((
            StatusCode::CREATED,
            Json(fetch_registry(&state.pool, org.id, id).await?),
        )),
        Err(err) => {
            delete_password(&state.pool, org.id, secret_id).await?;
            Err(err)
        }
    }
}

/// Updates a private registry (`Admin` only).
#[utoipa::path(
    put,
    path = "/api/v1/organizations/{org}/registries/{id}",
    tag = "registries",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "Registry UUID"),
    ),
    request_body = UpdateRegistryRequest,
    responses(
        (status = 200, description = "Registry updated", body = RegistryResponse),
        (status = 400, description = "Invalid fields, or password required for a new host", body = ApiErrorBody),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Requires organization Admin role or CSRF failure", body = ApiErrorBody),
        (status = 404, description = "Registry not found", body = ApiErrorBody),
        (status = 409, description = "A registry of this ecosystem already has this name", body = ApiErrorBody),
        (status = 503, description = "AEAD encryption keyring is not configured", body = ApiErrorBody),
    )
)]
pub async fn update_registry(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, id)): Path<(String, Uuid)>,
    Json(payload): Json<UpdateRegistryRequest>,
) -> ApiResult<Json<RegistryResponse>> {
    let org = admin_org(&state, &session, &org_ref).await?;
    let current = load_row(&state.pool, org.id, id).await?;
    let name = validate_name(&payload.name)?;
    let url = validate_url(&state, &payload.url)?;
    let username = validate_username(payload.username.as_deref())?;
    let password = payload.password.as_deref().filter(|p| !p.is_empty());

    // A stored password must never be sent to another host than the one it was entered for.
    let origin = |raw: &str| base_url(raw).map(|url| url.origin());
    if current.secret_id.is_some()
        && password.is_none()
        && !payload.clear_password
        && origin(&current.url) != origin(&url)
    {
        return Err(ApiError::bad_request(
            "enter the password again when changing the registry host",
        ));
    }

    let new_secret = store_password(&state, org.id, password).await?;
    let secret_id = if payload.clear_password || new_secret.is_some() {
        new_secret
    } else {
        current.secret_id
    };

    let updated = async {
        let mut tx = state.pool.begin().await?;
        sqlx::query(
            "UPDATE package_registries
             SET name = $3, url = $4, username = $5, secret_id = $6, updated_at = now()
             WHERE id = $1 AND organization_id = $2",
        )
        .bind(id)
        .bind(org.id)
        .bind(&name)
        .bind(&url)
        .bind(&username)
        .bind(secret_id)
        .execute(&mut *tx)
        .await
        .map_err(name_conflict)?;
        record(
            &mut tx,
            &session,
            org.id,
            "registry.updated",
            id,
            json!({
                "name": name,
                "url": url,
                "username": username,
                "password_changed": secret_id != current.secret_id,
            }),
        )
        .await?;
        tx.commit().await?;
        Ok::<_, ApiError>(())
    }
    .await;

    if let Err(err) = updated {
        delete_password(&state.pool, org.id, new_secret).await?;
        return Err(err);
    }
    if secret_id != current.secret_id {
        delete_password(&state.pool, org.id, current.secret_id).await?;
    }
    Ok(Json(fetch_registry(&state.pool, org.id, id).await?))
}

/// Removes a private registry and its password (`Admin` only).
#[utoipa::path(
    delete,
    path = "/api/v1/organizations/{org}/registries/{id}",
    tag = "registries",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "Registry UUID"),
    ),
    responses(
        (status = 204, description = "Registry deleted"),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Requires organization Admin role or CSRF failure", body = ApiErrorBody),
        (status = 404, description = "Registry not found", body = ApiErrorBody),
    )
)]
pub async fn delete_registry(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, id)): Path<(String, Uuid)>,
) -> ApiResult<StatusCode> {
    let org = admin_org(&state, &session, &org_ref).await?;
    let current = load_row(&state.pool, org.id, id).await?;
    let mut tx = state.pool.begin().await?;
    sqlx::query("DELETE FROM package_registries WHERE id = $1 AND organization_id = $2")
        .bind(id)
        .bind(org.id)
        .execute(&mut *tx)
        .await?;
    record(
        &mut tx,
        &session,
        org.id,
        "registry.deleted",
        id,
        json!({ "name": current.name, "url": current.url }),
    )
    .await?;
    tx.commit().await?;
    delete_password(&state.pool, org.id, current.secret_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Checks that a registry answers with its credential (`Admin` only).
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/registries/{id}/test",
    tag = "registries",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "Registry UUID"),
    ),
    responses(
        (status = 200, description = "Connection result", body = RegistryTestResponse),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Requires organization Admin role or CSRF failure", body = ApiErrorBody),
        (status = 404, description = "Registry not found", body = ApiErrorBody),
    )
)]
pub async fn test_registry(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, id)): Path<(String, Uuid)>,
) -> ApiResult<Json<RegistryTestResponse>> {
    let org = admin_org(&state, &session, &org_ref).await?;
    let row = load_row(&state.pool, org.id, id).await?;
    let response = check_connection(&state, org.id, &row).await;

    audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "registry.tested",
            target_type: "package_registry",
            target_id: Some(&id.to_string()),
            metadata: json!({ "ok": response.ok }),
        },
    )
    .await?;
    Ok(Json(response))
}

async fn check_connection(
    state: &AppState,
    org_id: Uuid,
    row: &RegistryRow,
) -> RegistryTestResponse {
    let failed = |message: String| RegistryTestResponse { ok: false, message };
    let probe = if row.ecosystem == RegistryEcosystem::Go {
        "golang.org/x/text/@v/list"
    } else {
        "org/apache/maven/apache-maven/maven-metadata.xml"
    };
    let Some(url) = base_url(&row.url).and_then(|base| base.join(probe).ok()) else {
        return failed("invalid registry URL".to_string());
    };
    let credential = match load_credential(&state.pool, state.keyring.as_deref(), org_id, row).await
    {
        Ok(credential) => credential,
        Err(err) => return failed(format!("credential unavailable: {err}")),
    };
    let client = match registry_client(&state.outbound_http_base) {
        Ok(client) => client,
        Err(err) => return failed(err.to_string()),
    };
    match fetch_document(&client, &url, credential.as_ref()).await {
        Ok(Some(_)) => RegistryTestResponse {
            ok: true,
            message: "connected".to_string(),
        },
        Ok(None) => RegistryTestResponse {
            ok: true,
            message: "connected (the test document is not in this registry)".to_string(),
        },
        Err(err) => failed(err.to_string()),
    }
}

async fn fetch_registries(pool: &PgPool, org_id: Uuid) -> ApiResult<RegistriesResponse> {
    let resolution_enabled: Option<bool> =
        sqlx::query_scalar("SELECT enabled FROM registry_resolution WHERE organization_id = $1")
            .bind(org_id)
            .fetch_optional(pool)
            .await?;
    let registries = sqlx::query_as(
        "SELECT id, ecosystem, name, url, username, secret_id IS NOT NULL AS has_password,
                created_at, updated_at
         FROM package_registries
         WHERE organization_id = $1
         ORDER BY ecosystem, name",
    )
    .bind(org_id)
    .fetch_all(pool)
    .await?;
    Ok(RegistriesResponse {
        resolution_enabled: resolution_enabled.unwrap_or(false),
        registries,
    })
}

async fn fetch_registry(pool: &PgPool, org_id: Uuid, id: Uuid) -> ApiResult<RegistryResponse> {
    sqlx::query_as(
        "SELECT id, ecosystem, name, url, username, secret_id IS NOT NULL AS has_password,
                created_at, updated_at
         FROM package_registries
         WHERE id = $1 AND organization_id = $2",
    )
    .bind(id)
    .bind(org_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| ApiError::not_found(format!("registry '{id}' not found")))
}

async fn load_row(pool: &PgPool, org_id: Uuid, id: Uuid) -> ApiResult<RegistryRow> {
    sqlx::query_as(
        "SELECT ecosystem, name, url, username, secret_id
         FROM package_registries
         WHERE id = $1 AND organization_id = $2",
    )
    .bind(id)
    .bind(org_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| ApiError::not_found(format!("registry '{id}' not found")))
}

async fn record(
    tx: &mut Transaction<'_, Postgres>,
    session: &AuthenticatedSession,
    org_id: Uuid,
    action: &str,
    target: Uuid,
    metadata: Value,
) -> ApiResult<()> {
    audit::record_event_tx(
        tx,
        AuditEvent {
            organization_id: org_id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action,
            target_type: "package_registry",
            target_id: Some(&target.to_string()),
            metadata,
        },
    )
    .await?;
    Ok(())
}

fn require_keyring(state: &AppState) -> ApiResult<&KeyRing> {
    state.keyring.as_deref().ok_or_else(|| {
        ApiError::service_unavailable(
            "EPHOR_ENCRYPTION_KEY (or EPHOR_ENCRYPTION_KEYS) must be configured to store registry passwords",
        )
    })
}

async fn store_password(
    state: &AppState,
    org_id: Uuid,
    password: Option<&str>,
) -> ApiResult<Option<Uuid>> {
    let Some(password) = password.filter(|password| !password.is_empty()) else {
        return Ok(None);
    };
    if password.len() > MAX_PASSWORD_LEN {
        return Err(ApiError::bad_request("password is too long"));
    }
    let keyring = require_keyring(state)?;
    let id = crypto::store_encrypted_secret(
        &state.pool,
        keyring,
        org_id,
        REGISTRY_SECRET_PURPOSE,
        password.as_bytes(),
    )
    .await?;
    Ok(Some(id))
}

async fn delete_password(pool: &PgPool, org_id: Uuid, secret_id: Option<Uuid>) -> ApiResult<()> {
    if let Some(secret_id) = secret_id {
        crypto::delete_encrypted_secret(pool, org_id, REGISTRY_SECRET_PURPOSE, secret_id).await?;
    }
    Ok(())
}

fn name_conflict(err: sqlx::Error) -> ApiError {
    if err
        .as_database_error()
        .is_some_and(sqlx::error::DatabaseError::is_unique_violation)
    {
        ApiError::conflict("a registry of this ecosystem already has this name")
    } else {
        ApiError::from(err)
    }
}

fn validate_name(raw: &str) -> ApiResult<String> {
    let name = raw.trim();
    let valid = !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    if !valid {
        return Err(ApiError::bad_request(format!(
            "name must be 1..={MAX_NAME_LEN} letters, digits, '.', '-' or '_'"
        )));
    }
    Ok(name.to_string())
}

fn validate_username(raw: Option<&str>) -> ApiResult<Option<String>> {
    let username = raw.map(str::trim).filter(|name| !name.is_empty());
    if username.is_some_and(|name| name.len() > MAX_USERNAME_LEN) {
        return Err(ApiError::bad_request("username is too long"));
    }
    Ok(username.map(str::to_string))
}

fn validate_url(state: &AppState, raw: &str) -> ApiResult<String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > MAX_URL_LEN {
        return Err(ApiError::bad_request(format!(
            "url must be 1..={MAX_URL_LEN} characters"
        )));
    }
    let url = state
        .outbound_http
        .validate_url(raw)
        .map_err(|err| ApiError::bad_request(err.to_string()))?;
    if url.query().is_some() || url.fragment().is_some() || !url.username().is_empty() {
        return Err(ApiError::bad_request(
            "url must not contain credentials, a query or a fragment",
        ));
    }
    Ok(url.to_string())
}
