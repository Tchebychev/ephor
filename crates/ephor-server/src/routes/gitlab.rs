//! GitLab integration admin CRUD, guided project browse/import, and incoming webhook routes.

use std::collections::{HashMap, HashSet};
use std::str::FromStr;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::PgPool;
use utoipa::IntoParams;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::audit::{self, AuditEvent};
use crate::crypto::{
    delete_encrypted_secret, load_encrypted_secret, store_encrypted_secret,
    update_encrypted_secret, KeyRing,
};
use crate::db;
use crate::error::{ApiError, ApiErrorBody, ApiResult};
use crate::integrations::gitlab::client::{
    build_connection_http_client, normalize_gitlab_base_url, GitLabClient, GitLabClientError,
};
use crate::integrations::gitlab::models::{
    CreateGitLabConnectionRequest, GitLabAuthKind, GitLabBrowseProject, GitLabConnectionResponse,
    GitLabConnectionRow, GitLabProjectLinkResponse, GitLabWebhookAckResponse,
    ImportGitLabProjectsRequest, ImportGitLabProjectsResponse, ImportedGitLabProjectResponse,
    UpdateGitLabConnectionRequest,
};
use crate::integrations::gitlab::oidc::validate_jwks_json;
use crate::integrations::gitlab::webhook::verify_gitlab_webhook;
use crate::integrations::gitlab::{SECRET_PURPOSE_GITLAB_TOKEN, SECRET_PURPOSE_GITLAB_WEBHOOK};
use crate::middleware::SessionUser;
use crate::net::SsrfPolicy;
use crate::rbac::{require_org_role, RbacRole};
use crate::routes::projects::{hydrate_project, ProjectRow};
use crate::routes::ConnectionTestResponse;
use crate::scanner::enqueue_post_import_scans;
use crate::state::AppState;
use url::Url;

/// Maximum incoming GitLab webhook payload size (5 MiB).
const MAX_WEBHOOK_BODY_BYTES: usize = 5 * 1024 * 1024;

/// Maximum projects importable in a single guided import request.
const MAX_IMPORT_BATCH_SIZE: usize = 50;

/// Optional query parameters for `GET /api/v1/organizations/{org}/integrations/gitlab/{id}/projects`.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
pub struct BrowseGitLabProjectsQuery {
    /// Optional search query forwarded to GitLab `GET /api/v4/projects?search=...`.
    #[serde(default)]
    pub search: Option<String>,
    /// 1-based page number (default `1`).
    #[serde(default)]
    pub page: Option<u32>,
    /// Results per page (`1..=100`, default `50`).
    #[serde(default)]
    pub per_page: Option<u32>,
}

/// Lists GitLab connections configured for an `Organization` (non-secret metadata only; `Admin` or `SecurityLead`).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/integrations/gitlab",
    tag = "gitlab",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    responses(
        (status = 200, description = "Configured GitLab connections", body = [GitLabConnectionResponse]),
        (status = 403, description = "Insufficient permissions", body = ApiErrorBody),
        (status = 404, description = "Organization not found", body = ApiErrorBody),
    )
)]
pub async fn list_gitlab_connections(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
) -> ApiResult<Json<Vec<GitLabConnectionResponse>>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::SecurityLead).await?;

    let rows: Vec<GitLabConnectionRow> = sqlx::query_as(
        "SELECT id, organization_id, display_name, base_url, auth_kind,
                token_secret_id, webhook_secret_id, extra_ca_pem,
                oidc_issuer_url, oidc_audience, pinned_jwks_json,
                auto_provision_enabled, allowed_namespace_ids_json,
                mr_note_enabled_default, server_scan_enabled, created_at, updated_at
         FROM gitlab_connections
         WHERE organization_id = $1
         ORDER BY created_at DESC",
    )
    .bind(org.id)
    .fetch_all(&state.pool)
    .await?;

    let counts = load_linked_project_counts(&state.pool, org.id).await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let count = counts.get(&row.id).copied().unwrap_or(0);
        out.push(to_connection_response(row, count)?);
    }

    Ok(Json(out))
}

#[derive(sqlx::FromRow)]
struct GitLabProjectLinkRow {
    project_id: Uuid,
    project_name: String,
    project_slug: String,
    default_branch: String,
    gitlab_project_id: i64,
    path_with_namespace: String,
    mr_note_enabled: Option<bool>,
}

/// Lists linked Ephor projects for one GitLab connection (`Admin` or `SecurityLead`).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/integrations/gitlab/{id}/links",
    tag = "gitlab",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "GitLab connection UUID"),
    ),
    responses(
        (status = 200, description = "Ephor projects linked to this GitLab connection", body = [GitLabProjectLinkResponse]),
        (status = 403, description = "Admin or SecurityLead role required", body = ApiErrorBody),
        (status = 404, description = "Organization or connection not found", body = ApiErrorBody),
    )
)]
pub async fn list_gitlab_project_links(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, connection_id)): Path<(String, Uuid)>,
) -> ApiResult<Json<Vec<GitLabProjectLinkResponse>>> {
    let organization = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(
        &state.pool,
        session.user.id,
        organization.id,
        RbacRole::SecurityLead,
    )
    .await?;
    let connection = find_connection(&state.pool, organization.id, connection_id).await?;

    let rows: Vec<GitLabProjectLinkRow> = sqlx::query_as(
        "SELECT p.id AS project_id, p.name AS project_name, p.slug AS project_slug,
                p.default_branch,
                l.gitlab_project_id, l.path_with_namespace, l.mr_note_enabled
         FROM gitlab_project_links l
         JOIN projects p ON p.id = l.project_id
         WHERE l.connection_id = $1 AND p.organization_id = $2
         ORDER BY p.name ASC, p.slug ASC",
    )
    .bind(connection.id)
    .bind(organization.id)
    .fetch_all(&state.pool)
    .await?;

    let links = rows
        .into_iter()
        .map(|row| {
            Ok(GitLabProjectLinkResponse {
                project_id: row.project_id,
                project_name: row.project_name,
                project_slug: row.project_slug,
                default_branch: row.default_branch,
                gitlab_project_id: row.gitlab_project_id,
                web_url: gitlab_project_web_url(&connection.base_url, &row.path_with_namespace)?,
                path_with_namespace: row.path_with_namespace,
                effective_mr_note_enabled: row
                    .mr_note_enabled
                    .unwrap_or(connection.mr_note_enabled_default),
                mr_note_enabled: row.mr_note_enabled,
            })
        })
        .collect::<ApiResult<Vec<_>>>()?;

    Ok(Json(links))
}

fn gitlab_project_web_url(base_url: &str, path_with_namespace: &str) -> ApiResult<String> {
    let mut url = Url::parse(base_url).map_err(ApiError::internal)?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(ApiError::internal(
            "GitLab connection has an invalid repository browser URL",
        ));
    }

    let path_segments: Vec<_> = path_with_namespace.split('/').collect();
    if path_segments.is_empty()
        || path_segments
            .iter()
            .any(|segment| segment.is_empty() || *segment == "." || *segment == "..")
    {
        return Err(ApiError::internal(
            "GitLab linked project has an invalid namespace path",
        ));
    }

    {
        let mut segments = url.path_segments_mut().map_err(|()| {
            ApiError::internal("GitLab connection URL cannot contain path segments")
        })?;
        segments.pop_if_empty();
        for segment in path_segments {
            segments.push(segment);
        }
    }

    Ok(url.to_string().trim_end_matches('/').to_string())
}

/// Creates a GitLab (`gitlab.com` or Self-Managed CE/EE) integration connection (`Admin` only).
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/integrations/gitlab",
    tag = "gitlab",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    request_body = CreateGitLabConnectionRequest,
    responses(
        (status = 201, description = "GitLab connection created", body = GitLabConnectionResponse),
        (status = 400, description = "Invalid configuration, SSRF violation, or missing encryption key", body = ApiErrorBody),
        (status = 403, description = "Admin role required", body = ApiErrorBody),
        (status = 404, description = "Organization not found", body = ApiErrorBody),
    )
)]
#[allow(clippy::too_many_lines)]
pub async fn create_gitlab_connection(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Json(payload): Json<CreateGitLabConnectionRequest>,
) -> ApiResult<(StatusCode, Json<GitLabConnectionResponse>)> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;
    let keyring = require_keyring(&state)?;

    let display_name = validate_display_name(&payload.display_name)?;
    let base_url = normalize_gitlab_base_url(payload.base_url.as_deref());
    validate_outbound_url(&state.outbound_http_base.ssrf_policy, &base_url, "base_url")?;

    let access_token = payload.access_token.trim();
    if access_token.is_empty() {
        return Err(ApiError::bad_request("access_token must not be empty"));
    }

    let extra_ca_pem = validate_optional_pem(payload.extra_ca_pem.as_deref())?;
    let pinned_jwks_json = validate_optional_jwks(payload.pinned_jwks_json)?;

    let oidc_issuer_url = payload
        .oidc_issuer_url
        .as_deref()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| base_url.clone());
    validate_oidc_issuer_url(
        &state.outbound_http_base.ssrf_policy,
        &oidc_issuer_url,
        pinned_jwks_json.is_some(),
    )?;

    let oidc_audience = payload
        .oidc_audience
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            state
                .public_base_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .ok_or_else(|| {
            ApiError::bad_request(
                "oidc_audience is required (set a dedicated audience for this ephor Server instance)",
            )
        })?;
    if oidc_audience.len() > 256 {
        return Err(ApiError::bad_request(
            "oidc_audience must be at most 256 characters",
        ));
    }

    if payload.verify_connection {
        let http = build_connection_http_client(&state.outbound_http_base, extra_ca_pem.as_deref())
            .map_err(|err| ApiError::bad_request(format!("GitLab HTTP client error: {err}")))?;
        let probe_client = GitLabClient::new(
            base_url.clone(),
            Zeroizing::new(access_token.to_string()),
            http,
        )
        .map_err(map_gitlab_client_error)?;
        probe_client
            .verify_connection_with_options(payload.auth_kind, payload.server_scan_enabled)
            .await
            .map_err(ApiError::connection_check_failed)?;
    }

    let token_secret_id = store_encrypted_secret(
        &state.pool,
        keyring,
        org.id,
        SECRET_PURPOSE_GITLAB_TOKEN,
        access_token.as_bytes(),
    )
    .await?;

    let webhook_secret_id = match payload
        .webhook_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(secret) => Some(
            store_encrypted_secret(
                &state.pool,
                keyring,
                org.id,
                SECRET_PURPOSE_GITLAB_WEBHOOK,
                secret.as_bytes(),
            )
            .await?,
        ),
        None => None,
    };

    let allowed_ns_json = Value::Array(
        payload
            .allowed_namespace_ids
            .iter()
            .copied()
            .map(Value::from)
            .collect(),
    );

    let row: GitLabConnectionRow = match sqlx::query_as(
        "INSERT INTO gitlab_connections (
            organization_id, display_name, base_url, auth_kind,
            token_secret_id, webhook_secret_id, extra_ca_pem,
            oidc_issuer_url, oidc_audience, pinned_jwks_json,
            auto_provision_enabled, allowed_namespace_ids_json,
            mr_note_enabled_default, server_scan_enabled
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
         RETURNING id, organization_id, display_name, base_url, auth_kind,
                   token_secret_id, webhook_secret_id, extra_ca_pem,
                   oidc_issuer_url, oidc_audience, pinned_jwks_json,
                   auto_provision_enabled, allowed_namespace_ids_json,
                   mr_note_enabled_default, server_scan_enabled, created_at, updated_at",
    )
    .bind(org.id)
    .bind(&display_name)
    .bind(&base_url)
    .bind(payload.auth_kind.as_str())
    .bind(token_secret_id)
    .bind(webhook_secret_id)
    .bind(&extra_ca_pem)
    .bind(&oidc_issuer_url)
    .bind(&oidc_audience)
    .bind(&pinned_jwks_json)
    .bind(payload.auto_provision_enabled)
    .bind(&allowed_ns_json)
    .bind(payload.mr_note_enabled_default)
    .bind(payload.server_scan_enabled)
    .fetch_one(&state.pool)
    .await
    {
        Ok(row) => row,
        Err(err) => {
            // Roll back freshly created secret rows if connection insert failed.
            let _ = delete_encrypted_secret(
                &state.pool,
                org.id,
                SECRET_PURPOSE_GITLAB_TOKEN,
                token_secret_id,
            )
            .await;
            if let Some(wh_id) = webhook_secret_id {
                let _ = delete_encrypted_secret(
                    &state.pool,
                    org.id,
                    SECRET_PURPOSE_GITLAB_WEBHOOK,
                    wh_id,
                )
                .await;
            }
            return Err(ApiError::from(err));
        }
    };

    let response = to_connection_response(row, 0)?;
    let target_id = response.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "gitlab.connection.created",
            target_type: "gitlab_connection",
            target_id: Some(&target_id),
            metadata: json!({
                "display_name": response.display_name,
                "base_url": response.base_url,
                "auth_kind": response.auth_kind,
                "oidc_issuer_url": response.oidc_issuer_url,
                "oidc_audience": response.oidc_audience,
                "has_webhook_secret": response.has_webhook_secret,
                "has_extra_ca_pem": response.has_extra_ca_pem,
                "has_pinned_jwks": response.has_pinned_jwks,
                "auto_provision_enabled": response.auto_provision_enabled,
                "server_scan_enabled": response.server_scan_enabled,
            }),
        },
    )
    .await;

    Ok((StatusCode::CREATED, Json(response)))
}

/// Updates an existing GitLab connection (`Admin` only).
#[utoipa::path(
    put,
    path = "/api/v1/organizations/{org}/integrations/gitlab/{id}",
    tag = "gitlab",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "GitLab connection UUID"),
    ),
    request_body = UpdateGitLabConnectionRequest,
    responses(
        (status = 200, description = "GitLab connection updated", body = GitLabConnectionResponse),
        (status = 400, description = "Invalid configuration or SSRF violation", body = ApiErrorBody),
        (status = 403, description = "Admin role required", body = ApiErrorBody),
        (status = 404, description = "Organization or connection not found", body = ApiErrorBody),
    )
)]
#[allow(clippy::too_many_lines)]
pub async fn update_gitlab_connection(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, connection_id)): Path<(String, Uuid)>,
    Json(payload): Json<UpdateGitLabConnectionRequest>,
) -> ApiResult<Json<GitLabConnectionResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;
    let existing = find_connection(&state.pool, org.id, connection_id).await?;

    let display_name = match payload.display_name.as_deref() {
        Some(raw) => validate_display_name(raw)?,
        None => existing.display_name.clone(),
    };

    let base_url = match payload.base_url.as_deref() {
        Some(raw) => {
            let normalized = normalize_gitlab_base_url(Some(raw));
            validate_outbound_url(
                &state.outbound_http_base.ssrf_policy,
                &normalized,
                "base_url",
            )?;
            normalized
        }
        None => existing.base_url.clone(),
    };

    let auth_kind = match payload.auth_kind {
        Some(kind) => kind,
        None => GitLabAuthKind::from_str(&existing.auth_kind).map_err(ApiError::internal)?,
    };

    let extra_ca_pem = if payload.clear_extra_ca_pem {
        None
    } else if let Some(raw_pem) = payload.extra_ca_pem.as_deref() {
        validate_optional_pem(Some(raw_pem))?
    } else {
        existing.extra_ca_pem.clone()
    };

    let pinned_jwks_json = if payload.clear_pinned_jwks {
        None
    } else if let Some(jwks) = payload.pinned_jwks_json {
        validate_optional_jwks(Some(jwks))?
    } else {
        existing.pinned_jwks_json.clone()
    };

    let oidc_issuer_url = match payload.oidc_issuer_url.as_deref() {
        Some(raw) => {
            let norm = raw.trim().trim_end_matches('/').to_string();
            validate_oidc_issuer_url(
                &state.outbound_http_base.ssrf_policy,
                &norm,
                pinned_jwks_json.is_some(),
            )?;
            norm
        }
        None => existing.oidc_issuer_url.clone(),
    };

    let oidc_audience = match payload.oidc_audience.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() > 256 {
                return Err(ApiError::bad_request(
                    "oidc_audience must be 1..=256 characters",
                ));
            }
            trimmed.to_string()
        }
        None => existing.oidc_audience.clone(),
    };

    let server_scan_enabled = payload
        .server_scan_enabled
        .unwrap_or(existing.server_scan_enabled);

    let candidate_new_token = payload
        .access_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if payload.verify_connection {
        let probe_token = if let Some(tok) = candidate_new_token {
            Zeroizing::new(tok.to_string())
        } else {
            let keyring = require_keyring(&state)?;
            let decrypted = load_encrypted_secret(
                &state.pool,
                keyring,
                org.id,
                SECRET_PURPOSE_GITLAB_TOKEN,
                existing.token_secret_id,
            )
            .await?
            .ok_or_else(|| ApiError::internal("GitLab bot token secret missing"))?;
            Zeroizing::new(
                String::from_utf8(decrypted.to_vec())
                    .map_err(|_| ApiError::internal("decrypted GitLab token is not valid UTF-8"))?,
            )
        };
        let http = build_connection_http_client(&state.outbound_http_base, extra_ca_pem.as_deref())
            .map_err(|err| ApiError::bad_request(format!("GitLab HTTP client error: {err}")))?;
        let probe_client = GitLabClient::new(base_url.clone(), probe_token, http)
            .map_err(map_gitlab_client_error)?;
        probe_client
            .verify_connection_with_options(auth_kind, server_scan_enabled)
            .await
            .map_err(ApiError::connection_check_failed)?;
    }

    if let Some(new_token) = candidate_new_token {
        let keyring = require_keyring(&state)?;
        update_encrypted_secret(
            &state.pool,
            keyring,
            org.id,
            SECRET_PURPOSE_GITLAB_TOKEN,
            existing.token_secret_id,
            new_token.as_bytes(),
        )
        .await?;
    }

    let mut webhook_secret_id = existing.webhook_secret_id;
    let mut old_webhook_secret_to_delete: Option<Uuid> = None;

    if payload.clear_webhook_secret {
        old_webhook_secret_to_delete = webhook_secret_id.take();
    } else if let Some(new_wh_secret) = payload
        .webhook_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let keyring = require_keyring(&state)?;
        if let Some(existing_wh_id) = webhook_secret_id {
            update_encrypted_secret(
                &state.pool,
                keyring,
                org.id,
                SECRET_PURPOSE_GITLAB_WEBHOOK,
                existing_wh_id,
                new_wh_secret.as_bytes(),
            )
            .await?;
        } else {
            webhook_secret_id = Some(
                store_encrypted_secret(
                    &state.pool,
                    keyring,
                    org.id,
                    SECRET_PURPOSE_GITLAB_WEBHOOK,
                    new_wh_secret.as_bytes(),
                )
                .await?,
            );
        }
    }

    let auto_provision_enabled = payload
        .auto_provision_enabled
        .unwrap_or(existing.auto_provision_enabled);
    let mr_note_enabled_default = payload
        .mr_note_enabled_default
        .unwrap_or(existing.mr_note_enabled_default);
    let allowed_ns_json = match payload.allowed_namespace_ids {
        Some(ids) => Value::Array(ids.into_iter().map(Value::from).collect()),
        None => existing.allowed_namespace_ids_json.clone(),
    };

    let updated: GitLabConnectionRow = sqlx::query_as(
        "UPDATE gitlab_connections
         SET display_name = $3,
             base_url = $4,
             auth_kind = $5,
             webhook_secret_id = $6,
             extra_ca_pem = $7,
             oidc_issuer_url = $8,
             oidc_audience = $9,
             pinned_jwks_json = $10,
             auto_provision_enabled = $11,
             allowed_namespace_ids_json = $12,
             mr_note_enabled_default = $13,
             server_scan_enabled = $14,
             updated_at = now()
         WHERE id = $1 AND organization_id = $2
         RETURNING id, organization_id, display_name, base_url, auth_kind,
                   token_secret_id, webhook_secret_id, extra_ca_pem,
                   oidc_issuer_url, oidc_audience, pinned_jwks_json,
                   auto_provision_enabled, allowed_namespace_ids_json,
                   mr_note_enabled_default, server_scan_enabled, created_at, updated_at",
    )
    .bind(connection_id)
    .bind(org.id)
    .bind(&display_name)
    .bind(&base_url)
    .bind(auth_kind.as_str())
    .bind(webhook_secret_id)
    .bind(&extra_ca_pem)
    .bind(&oidc_issuer_url)
    .bind(&oidc_audience)
    .bind(&pinned_jwks_json)
    .bind(auto_provision_enabled)
    .bind(&allowed_ns_json)
    .bind(mr_note_enabled_default)
    .bind(server_scan_enabled)
    .fetch_one(&state.pool)
    .await?;

    if let Some(old_wh_id) = old_webhook_secret_to_delete {
        let _ = delete_encrypted_secret(
            &state.pool,
            org.id,
            SECRET_PURPOSE_GITLAB_WEBHOOK,
            old_wh_id,
        )
        .await;
    }

    state.jwks_cache.invalidate_connection(connection_id).await;

    let linked_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM gitlab_project_links WHERE connection_id = $1")
            .bind(connection_id)
            .fetch_one(&state.pool)
            .await?;

    let response = to_connection_response(updated, linked_count)?;
    let target_id = response.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "gitlab.connection.updated",
            target_type: "gitlab_connection",
            target_id: Some(&target_id),
            metadata: json!({
                "display_name": response.display_name,
                "base_url": response.base_url,
                "auth_kind": response.auth_kind,
                "auto_provision_enabled": response.auto_provision_enabled,
                "mr_note_enabled_default": response.mr_note_enabled_default,
                "server_scan_enabled": response.server_scan_enabled,
                "previous_server_scan_enabled": existing.server_scan_enabled,
            }),
        },
    )
    .await;

    Ok(Json(response))
}

/// Deletes a GitLab connection and its encrypted secrets (`Admin` only).
#[utoipa::path(
    delete,
    path = "/api/v1/organizations/{org}/integrations/gitlab/{id}",
    tag = "gitlab",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "GitLab connection UUID"),
    ),
    responses(
        (status = 204, description = "GitLab connection deleted"),
        (status = 403, description = "Admin role required", body = ApiErrorBody),
        (status = 404, description = "Organization or connection not found", body = ApiErrorBody),
    )
)]
pub async fn delete_gitlab_connection(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, connection_id)): Path<(String, Uuid)>,
) -> ApiResult<StatusCode> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;
    let existing = find_connection(&state.pool, org.id, connection_id).await?;

    sqlx::query("DELETE FROM gitlab_connections WHERE id = $1 AND organization_id = $2")
        .bind(connection_id)
        .bind(org.id)
        .execute(&state.pool)
        .await?;

    let _ = delete_encrypted_secret(
        &state.pool,
        org.id,
        SECRET_PURPOSE_GITLAB_TOKEN,
        existing.token_secret_id,
    )
    .await;
    if let Some(wh_id) = existing.webhook_secret_id {
        let _ = delete_encrypted_secret(&state.pool, org.id, SECRET_PURPOSE_GITLAB_WEBHOOK, wh_id)
            .await;
    }

    state.jwks_cache.invalidate_connection(connection_id).await;

    let target_id = connection_id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "gitlab.connection.deleted",
            target_type: "gitlab_connection",
            target_id: Some(&target_id),
            metadata: json!({
                "display_name": existing.display_name,
                "base_url": existing.base_url,
            }),
        },
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

/// Tests live connectivity, bot authentication, and required `api` scope on a saved GitLab
/// connection (`Admin` only, recorded in `AuditLog`).
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/integrations/gitlab/{id}/test",
    tag = "gitlab",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "GitLab connection UUID"),
    ),
    responses(
        (status = 200, description = "GitLab connection test result", body = ConnectionTestResponse),
        (status = 400, description = "Encryption key not configured", body = ApiErrorBody),
        (status = 403, description = "Admin role required", body = ApiErrorBody),
        (status = 404, description = "Organization or connection not found", body = ApiErrorBody),
    )
)]
pub async fn test_gitlab_connection(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, connection_id)): Path<(String, Uuid)>,
) -> ApiResult<Json<ConnectionTestResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;
    let connection = find_connection(&state.pool, org.id, connection_id).await?;
    let auth_kind = GitLabAuthKind::from_str(&connection.auth_kind).map_err(ApiError::internal)?;
    let client = build_gitlab_client_for_connection(&state, &connection).await?;

    let started = std::time::Instant::now();
    let result = client
        .verify_connection_with_options(auth_kind, connection.server_scan_enabled)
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

    let target_id = connection.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "gitlab.connection.tested",
            target_type: "gitlab_connection",
            target_id: Some(&target_id),
            metadata: json!({
                "display_name": connection.display_name,
                "base_url": connection.base_url,
                "ok": outcome.ok,
                "latency_ms": outcome.latency_ms,
            }),
        },
    )
    .await;

    Ok(Json(outcome))
}

/// Browses remote GitLab projects accessible to a configured connection (`Admin` or `SecurityLead`).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/integrations/gitlab/{id}/projects",
    tag = "gitlab",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "GitLab connection UUID"),
        BrowseGitLabProjectsQuery,
    ),
    responses(
        (status = 200, description = "Accessible remote GitLab projects", body = [GitLabBrowseProject]),
        (status = 400, description = "Upstream GitLab API or SSRF error", body = ApiErrorBody),
        (status = 403, description = "Admin or SecurityLead role required", body = ApiErrorBody),
        (status = 404, description = "Organization or connection not found", body = ApiErrorBody),
    )
)]
pub async fn browse_gitlab_projects(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, connection_id)): Path<(String, Uuid)>,
    Query(query): Query<BrowseGitLabProjectsQuery>,
) -> ApiResult<Json<Vec<GitLabBrowseProject>>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::SecurityLead).await?;
    let connection = find_connection(&state.pool, org.id, connection_id).await?;
    let client = build_gitlab_client_for_connection(&state, &connection).await?;

    let remote_projects = client
        .list_projects(
            query.search.as_deref(),
            query.page.unwrap_or(1),
            query.per_page.unwrap_or(50),
        )
        .await
        .map_err(map_gitlab_client_error)?;

    let linked_rows: Vec<(i64, Uuid, String)> = sqlx::query_as(
        "SELECT l.gitlab_project_id, p.id, p.slug
         FROM gitlab_project_links l
         JOIN projects p ON p.id = l.project_id
         WHERE p.organization_id = $1 AND l.connection_id = $2",
    )
    .bind(org.id)
    .bind(connection.id)
    .fetch_all(&state.pool)
    .await?;

    let linked_map: HashMap<i64, (Uuid, String)> = linked_rows
        .into_iter()
        .map(|(gl_id, pid, slug)| (gl_id, (pid, slug)))
        .collect();

    let items: Vec<GitLabBrowseProject> = remote_projects
        .into_iter()
        .map(|rp| {
            let linked = linked_map.get(&rp.id);
            GitLabBrowseProject {
                gitlab_project_id: rp.id,
                name: rp.name,
                path: rp.path,
                path_with_namespace: rp.path_with_namespace,
                default_branch: rp
                    .default_branch
                    .filter(|b| !b.trim().is_empty())
                    .unwrap_or_else(|| "main".to_string()),
                web_url: rp.web_url,
                visibility: rp.visibility,
                namespace_id: rp.namespace.map(|n| n.id),
                already_imported: linked.is_some(),
                linked_project_id: linked.map(|(pid, _)| *pid),
                linked_project_slug: linked.map(|(_, slug)| slug.clone()),
            }
        })
        .collect();

    Ok(Json(items))
}

/// Guided import of one or more GitLab projects, binding immutable `gitlab_project_id` and default
/// `TrackedBranch` (`Admin` or `SecurityLead`).
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/integrations/gitlab/{id}/import",
    tag = "gitlab",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "GitLab connection UUID"),
    ),
    request_body = ImportGitLabProjectsRequest,
    responses(
        (status = 201, description = "GitLab projects imported and linked", body = ImportGitLabProjectsResponse),
        (status = 400, description = "Invalid import request or GitLab API error", body = ApiErrorBody),
        (status = 403, description = "Admin or SecurityLead role required", body = ApiErrorBody),
        (status = 404, description = "Organization, connection, or remote GitLab project not found", body = ApiErrorBody),
        (status = 409, description = "GitLab project or slug already imported", body = ApiErrorBody),
    )
)]
#[allow(clippy::too_many_lines)]
pub async fn import_gitlab_projects(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, connection_id)): Path<(String, Uuid)>,
    Json(payload): Json<ImportGitLabProjectsRequest>,
) -> ApiResult<(StatusCode, Json<ImportGitLabProjectsResponse>)> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::SecurityLead).await?;
    let connection = find_connection(&state.pool, org.id, connection_id).await?;

    if payload.projects.is_empty() || payload.projects.len() > MAX_IMPORT_BATCH_SIZE {
        return Err(ApiError::bad_request(format!(
            "projects list must contain between 1 and {MAX_IMPORT_BATCH_SIZE} items"
        )));
    }

    let mut seen_targets = HashSet::new();
    for item in &payload.projects {
        if item.gitlab_project_id <= 0 {
            return Err(ApiError::bad_request(
                "gitlab_project_id must be a positive integer",
            ));
        }
        let normalized_subpath = db::normalize_subpath(item.subpath.as_deref())?;
        if !seen_targets.insert((item.gitlab_project_id, normalized_subpath)) {
            return Err(ApiError::bad_request(format!(
                "duplicate (gitlab_project_id {}, subpath) in import request",
                item.gitlab_project_id
            )));
        }
    }

    let client = build_gitlab_client_for_connection(&state, &connection).await?;
    let mut imported = Vec::with_capacity(payload.projects.len());

    for item in payload.projects {
        let remote = client
            .get_project(item.gitlab_project_id)
            .await
            .map_err(map_gitlab_client_error)?;

        let slug = match item
            .slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(explicit) => db::normalize_slug(explicit, "project slug")?,
            None => derive_project_slug(&remote.path_with_namespace, remote.id)?,
        };

        let display_name = item
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&remote.name)
            .to_string();
        if display_name.len() > 128 {
            return Err(ApiError::bad_request(
                "project name must be at most 128 characters",
            ));
        }

        let subpath = db::normalize_subpath(item.subpath.as_deref())?;
        let default_branch = remote
            .default_branch
            .as_deref()
            .map(str::trim)
            .filter(|b| !b.is_empty() && b.len() <= 255)
            .unwrap_or("main")
            .to_string();

        let allowed_sources_json = Value::Array(
            item.allowed_source_project_ids
                .iter()
                .copied()
                .map(Value::from)
                .collect(),
        );

        let mut tx = state.pool.begin().await?;
        let duplicate_link: Option<Uuid> = sqlx::query_scalar(
            "SELECT gpl.project_id
             FROM gitlab_project_links gpl
             JOIN projects p ON p.id = gpl.project_id
             WHERE gpl.connection_id = $1
               AND gpl.gitlab_project_id = $2
               AND p.subpath IS NOT DISTINCT FROM $3
             LIMIT 1",
        )
        .bind(connection.id)
        .bind(remote.id)
        .bind(&subpath)
        .fetch_optional(&mut *tx)
        .await?;
        if duplicate_link.is_some() {
            return Err(ApiError::conflict(format!(
                "gitlab_project_id {} with the same subpath is already linked for this connection",
                remote.id
            )));
        }

        let project_row: ProjectRow = sqlx::query_as(
            "INSERT INTO projects (
                organization_id, slug, name, subpath, default_branch,
                scm_provider, scm_external_repo_id, scm_repo_full_name
             )
             VALUES ($1, $2, $3, $4, $5, 'gitlab', $6, $7)
             RETURNING id, organization_id, slug, name, subpath, default_branch,
                       quality_gate_min_severity, security_gate_id, scm_provider, scm_external_repo_id,
                       scm_repo_full_name, created_at, updated_at",
        )
        .bind(org.id)
        .bind(&slug)
        .bind(&display_name)
        .bind(&subpath)
        .bind(&default_branch)
        .bind(remote.id.to_string())
        .bind(&remote.path_with_namespace)
        .fetch_one(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO tracked_branches (project_id, name, is_default)
             VALUES ($1, $2, TRUE)",
        )
        .bind(project_row.id)
        .bind(&default_branch)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO gitlab_project_links (
                project_id, connection_id, gitlab_project_id, path_with_namespace,
                mr_note_enabled, require_protected_ref, allowed_source_project_ids_json
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(project_row.id)
        .bind(connection.id)
        .bind(remote.id)
        .bind(&remote.path_with_namespace)
        .bind(item.mr_note_enabled)
        .bind(item.require_protected_ref)
        .bind(&allowed_sources_json)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        let hydrated = hydrate_project(&state.pool, &org, project_row).await?;
        let target_id = hydrated.id.to_string();
        let _ = audit::record_event(
            &state.pool,
            AuditEvent {
                organization_id: org.id,
                actor_user_id: Some(session.user.id),
                actor_label: &session.user.email,
                action: "gitlab.project.imported",
                target_type: "project",
                target_id: Some(&target_id),
                metadata: json!({
                    "slug": hydrated.slug,
                    "connection_id": connection.id,
                    "gitlab_project_id": remote.id,
                    "path_with_namespace": remote.path_with_namespace,
                    "default_branch": default_branch,
                    "require_protected_ref": item.require_protected_ref,
                }),
            },
        )
        .await;

        imported.push(ImportedGitLabProjectResponse {
            project: hydrated,
            gitlab_project_id: remote.id,
            path_with_namespace: remote.path_with_namespace,
            mr_note_enabled: item.mr_note_enabled,
            require_protected_ref: item.require_protected_ref,
            allowed_source_project_ids: item.allowed_source_project_ids,
        });
    }

    let scan_job_ids = if payload.trigger_initial_scan && connection.server_scan_enabled {
        let targets: Vec<(Uuid, &str)> = imported
            .iter()
            .map(|item| (item.project.id, item.project.default_branch.as_str()))
            .collect();
        enqueue_post_import_scans(&state.pool, org.id, &targets, session.user.id).await
    } else {
        Vec::new()
    };

    Ok((
        StatusCode::CREATED,
        Json(ImportGitLabProjectsResponse {
            imported,
            scan_job_ids,
        }),
    ))
}

/// Incoming GitLab webhook receiver (`POST /api/v1/webhooks/gitlab/{connection_id}`).
///
/// Authenticates deliveries via Standard Webhooks v1.0.0 (`webhook-id`, `webhook-timestamp`,
/// `webhook-signature: v1,<HMAC-SHA256>`) OR constant-time `X-Gitlab-Token` fallback.
#[utoipa::path(
    post,
    path = "/api/v1/webhooks/gitlab/{connection_id}",
    tag = "gitlab",
    params(("connection_id" = Uuid, Path, description = "GitLab connection UUID")),
    responses(
        (status = 200, description = "Webhook verified and acknowledged", body = GitLabWebhookAckResponse),
        (status = 400, description = "Malformed JSON webhook payload", body = ApiErrorBody),
        (status = 401, description = "Invalid or missing webhook signature/token", body = ApiErrorBody),
        (status = 404, description = "GitLab connection not found", body = ApiErrorBody),
        (status = 413, description = "Webhook payload exceeds maximum allowed size", body = ApiErrorBody),
    )
)]
#[allow(clippy::too_many_lines)]
pub async fn receive_gitlab_webhook(
    State(state): State<AppState>,
    Path(connection_id): Path<Uuid>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<GitLabWebhookAckResponse>> {
    let raw_body = axum::body::to_bytes(body, MAX_WEBHOOK_BODY_BYTES)
        .await
        .map_err(|_| {
            ApiError::payload_too_large("GitLab webhook payload exceeds maximum allowed size")
        })?;

    let connection: Option<GitLabConnectionRow> = sqlx::query_as(
        "SELECT id, organization_id, display_name, base_url, auth_kind,
                token_secret_id, webhook_secret_id, extra_ca_pem,
                oidc_issuer_url, oidc_audience, pinned_jwks_json,
                auto_provision_enabled, allowed_namespace_ids_json,
                mr_note_enabled_default, server_scan_enabled, created_at, updated_at
         FROM gitlab_connections
         WHERE id = $1",
    )
    .bind(connection_id)
    .fetch_optional(&state.pool)
    .await?;

    let connection = connection.ok_or_else(|| {
        ApiError::not_found(format!("GitLab connection '{connection_id}' not found"))
    })?;

    let webhook_secret_id = connection.webhook_secret_id.ok_or_else(|| {
        ApiError::unauthorized(
            "webhook authentication secret is not configured for this connection",
        )
    })?;

    let keyring = state.keyring.as_deref().ok_or_else(|| {
        ApiError::internal("encryption keyring missing while verifying GitLab webhook")
    })?;

    let decrypted = load_encrypted_secret(
        &state.pool,
        keyring,
        connection.organization_id,
        SECRET_PURPOSE_GITLAB_WEBHOOK,
        webhook_secret_id,
    )
    .await?
    .ok_or_else(|| ApiError::unauthorized("webhook secret not found"))?;

    let secret_str = Zeroizing::new(
        String::from_utf8(decrypted.to_vec())
            .map_err(|_| ApiError::internal("decrypted webhook secret is not valid UTF-8"))?,
    );

    // Cryptographically verify BEFORE parsing untrusted JSON!
    let mode = verify_gitlab_webhook(&headers, &raw_body, &secret_str)?;

    let body_json: Value = serde_json::from_slice(&raw_body)
        .map_err(|err| ApiError::bad_request(format!("invalid GitLab webhook JSON: {err}")))?;

    let event = headers
        .get("x-gitlab-event")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            body_json
                .get("object_kind")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| "unknown".to_string());

    let gitlab_project_id = body_json
        .get("project")
        .and_then(|p| p.get("id"))
        .and_then(Value::as_i64)
        .or_else(|| body_json.get("project_id").and_then(Value::as_i64));

    // Keep informational `path_with_namespace` synchronized if a linked project was renamed/moved,
    // without ever weakening the immutable `gitlab_project_id` trust anchor.
    if let (Some(gl_pid), Some(new_path)) = (
        gitlab_project_id,
        body_json
            .get("project")
            .and_then(|p| p.get("path_with_namespace"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty()),
    ) {
        let updated_project_ids: Vec<Uuid> = sqlx::query_scalar(
            "UPDATE gitlab_project_links
             SET path_with_namespace = $3
             WHERE connection_id = $1 AND gitlab_project_id = $2
               AND path_with_namespace <> $3
             RETURNING project_id",
        )
        .bind(connection.id)
        .bind(gl_pid)
        .bind(new_path)
        .fetch_all(&state.pool)
        .await?;

        if !updated_project_ids.is_empty() {
            let _ = sqlx::query(
                "UPDATE projects
                 SET scm_repo_full_name = $2, updated_at = now()
                 WHERE id = ANY($1)",
            )
            .bind(&updated_project_ids)
            .bind(new_path)
            .execute(&state.pool)
            .await;
        }
    }

    let webhook_id = headers
        .get("webhook-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let target_id = connection.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: connection.organization_id,
            actor_user_id: None,
            actor_label: "webhook:gitlab",
            action: "gitlab.webhook.received",
            target_type: "gitlab_connection",
            target_id: Some(&target_id),
            metadata: json!({
                "event": event,
                "verification_mode": mode.as_str(),
                "gitlab_project_id": gitlab_project_id,
                "webhook_id": webhook_id,
            }),
        },
    )
    .await;

    Ok(Json(GitLabWebhookAckResponse {
        received: true,
        verification_mode: mode.as_str().to_string(),
        event,
        gitlab_project_id,
    }))
}

pub(crate) async fn find_connection(
    pool: &PgPool,
    organization_id: Uuid,
    connection_id: Uuid,
) -> ApiResult<GitLabConnectionRow> {
    let row: Option<GitLabConnectionRow> = sqlx::query_as(
        "SELECT id, organization_id, display_name, base_url, auth_kind,
                token_secret_id, webhook_secret_id, extra_ca_pem,
                oidc_issuer_url, oidc_audience, pinned_jwks_json,
                auto_provision_enabled, allowed_namespace_ids_json,
                mr_note_enabled_default, server_scan_enabled, created_at, updated_at
         FROM gitlab_connections
         WHERE id = $1 AND organization_id = $2",
    )
    .bind(connection_id)
    .bind(organization_id)
    .fetch_optional(pool)
    .await?;

    row.ok_or_else(|| ApiError::not_found(format!("GitLab connection '{connection_id}' not found")))
}

pub(crate) async fn build_gitlab_client_for_connection(
    state: &AppState,
    connection: &GitLabConnectionRow,
) -> ApiResult<GitLabClient> {
    let keyring = require_keyring(state)?;
    let decrypted = load_encrypted_secret(
        &state.pool,
        keyring,
        connection.organization_id,
        SECRET_PURPOSE_GITLAB_TOKEN,
        connection.token_secret_id,
    )
    .await?
    .ok_or_else(|| ApiError::internal("GitLab bot token secret missing"))?;

    let token_str = Zeroizing::new(
        String::from_utf8(decrypted.to_vec())
            .map_err(|_| ApiError::internal("decrypted GitLab token is not valid UTF-8"))?,
    );

    let http = build_connection_http_client(
        &state.outbound_http_base,
        connection.extra_ca_pem.as_deref(),
    )
    .map_err(|err| ApiError::bad_request(format!("GitLab HTTP client error: {err}")))?;

    GitLabClient::new(connection.base_url.clone(), token_str, http).map_err(map_gitlab_client_error)
}

async fn load_linked_project_counts(
    pool: &PgPool,
    organization_id: Uuid,
) -> ApiResult<HashMap<Uuid, i64>> {
    let rows: Vec<(Uuid, i64)> = sqlx::query_as(
        "SELECT l.connection_id, COUNT(*)
         FROM gitlab_project_links l
         JOIN gitlab_connections c ON c.id = l.connection_id
         WHERE c.organization_id = $1
         GROUP BY l.connection_id",
    )
    .bind(organization_id)
    .fetch_all(pool)
    .await?;

    Ok(rows.into_iter().collect())
}

fn to_connection_response(
    row: GitLabConnectionRow,
    linked_projects_count: i64,
) -> ApiResult<GitLabConnectionResponse> {
    let auth_kind = GitLabAuthKind::from_str(&row.auth_kind).map_err(ApiError::internal)?;
    let allowed_namespace_ids = row.allowed_namespace_ids();
    let webhook_path = format!("/api/v1/webhooks/gitlab/{}", row.id);
    Ok(GitLabConnectionResponse {
        id: row.id,
        organization_id: row.organization_id,
        display_name: row.display_name,
        base_url: row.base_url,
        auth_kind,
        has_webhook_secret: row.webhook_secret_id.is_some(),
        has_extra_ca_pem: row
            .extra_ca_pem
            .as_deref()
            .is_some_and(|p| !p.trim().is_empty()),
        has_pinned_jwks: row.pinned_jwks_json.is_some(),
        oidc_issuer_url: row.oidc_issuer_url,
        oidc_audience: row.oidc_audience,
        auto_provision_enabled: row.auto_provision_enabled,
        allowed_namespace_ids,
        mr_note_enabled_default: row.mr_note_enabled_default,
        server_scan_enabled: row.server_scan_enabled,
        webhook_path,
        linked_projects_count,
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}

fn require_keyring(state: &AppState) -> ApiResult<&KeyRing> {
    state.keyring.as_deref().ok_or_else(|| {
        ApiError::bad_request(
            "encryption keyring (EPHOR_ENCRYPTION_KEY) must be configured to store integration secrets",
        )
    })
}

fn validate_display_name(raw: &str) -> ApiResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(ApiError::bad_request(
            "display_name must be 1..=128 characters",
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_outbound_url(policy: &SsrfPolicy, raw_url: &str, field: &str) -> ApiResult<()> {
    policy
        .parse_and_validate_url(raw_url)
        .map(|_| ())
        .map_err(|err| ApiError::bad_request(format!("invalid {field}: {err}")))
}

fn validate_oidc_issuer_url(
    policy: &SsrfPolicy,
    issuer_url: &str,
    has_pinned_jwks: bool,
) -> ApiResult<()> {
    if has_pinned_jwks {
        let parsed = url::Url::parse(issuer_url)
            .map_err(|err| ApiError::bad_request(format!("invalid oidc_issuer_url: {err}")))?;
        match parsed.scheme() {
            "https" => Ok(()),
            "http" if policy.allows_http() => Ok(()),
            other => Err(ApiError::bad_request(format!(
                "unsupported oidc_issuer_url scheme '{other}'"
            ))),
        }
    } else {
        validate_outbound_url(policy, issuer_url, "oidc_issuer_url")
    }
}

fn validate_optional_pem(raw: Option<&str>) -> ApiResult<Option<String>> {
    let Some(pem) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let parsed = reqwest::Certificate::from_pem_bundle(pem.as_bytes()).map_err(|err| {
        ApiError::bad_request(format!("invalid extra_ca_pem certificate bundle: {err}"))
    })?;
    if parsed.is_empty() {
        return Err(ApiError::bad_request(
            "extra_ca_pem must contain at least one valid PEM certificate",
        ));
    }
    Ok(Some(pem.to_string()))
}

fn validate_optional_jwks(raw: Option<Value>) -> ApiResult<Option<Value>> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    validate_jwks_json(&val)?;
    Ok(Some(val))
}

fn derive_project_slug(path_with_namespace: &str, gitlab_project_id: i64) -> ApiResult<String> {
    let mut slug = String::with_capacity(path_with_namespace.len().min(64));
    let mut prev_hyphen = true;
    for ch in path_with_namespace.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_hyphen = false;
        } else if !prev_hyphen {
            slug.push('-');
            prev_hyphen = true;
        }
        if slug.len() >= 64 {
            break;
        }
    }
    let trimmed = slug.trim_matches('-');
    let candidate = if trimmed.is_empty() {
        format!("gitlab-{gitlab_project_id}")
    } else {
        trimmed.to_string()
    };
    db::normalize_slug(&candidate, "project slug")
}

fn map_gitlab_client_error(err: GitLabClientError) -> ApiError {
    match err {
        GitLabClientError::ApiStatus { status, message }
            if status == reqwest::StatusCode::NOT_FOUND =>
        {
            ApiError::not_found(format!("GitLab resource not found: {message}"))
        }
        GitLabClientError::ApiStatus { status, message }
            if status == reqwest::StatusCode::UNAUTHORIZED
                || status == reqwest::StatusCode::FORBIDDEN =>
        {
            ApiError::bad_request(format!(
                "GitLab rejected bot credentials (HTTP {}): {message}",
                status.as_u16()
            ))
        }
        other => ApiError::bad_request(format!("GitLab API request failed: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::gitlab_project_web_url;

    #[test]
    fn gitlab_project_web_url_preserves_self_managed_base_path() {
        assert_eq!(
            gitlab_project_web_url(
                "https://gitlab.example.test/gitlab/",
                "platform/billing-api",
            )
            .expect("build GitLab repository browser URL"),
            "https://gitlab.example.test/gitlab/platform/billing-api"
        );
    }

    #[test]
    fn gitlab_project_web_url_rejects_invalid_repository_path_segments() {
        assert!(
            gitlab_project_web_url("https://gitlab.example.test", "platform/../admin").is_err()
        );
    }
}
