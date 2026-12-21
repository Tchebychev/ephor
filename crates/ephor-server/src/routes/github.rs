//! GitHub & GHES integration administration, guided repository import, per-project link policy,
//! and incoming HMAC-SHA256 webhook routes.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::crypto::{
    delete_encrypted_secret, load_encrypted_secret, store_encrypted_secret,
    update_encrypted_secret, KeyRing,
};
use crate::db;
use crate::error::{ApiError, ApiErrorBody, ApiResult};
use crate::git_refs::GitRefKind;
use crate::integrations::github::client::{
    split_repo_full_name, validate_rsa_private_key_pem, GitHubApiClient, GitHubRepository,
    DEFAULT_GITHUB_API_BASE_URL, DEFAULT_GITHUB_OIDC_ISSUER_URL,
};
use crate::integrations::github::oidc::{normalize_url_base, validate_pinned_jwks};
use crate::integrations::github::webhook::{
    verify_webhook_signature, GITHUB_WEBHOOK_DELIVERY_HEADER, GITHUB_WEBHOOK_EVENT_HEADER,
    GITHUB_WEBHOOK_SIGNATURE_HEADER,
};
use crate::integrations::github::{
    GitHubInstallationRow, SECRET_PURPOSE_GITHUB_PRIVATE_KEY, SECRET_PURPOSE_GITHUB_WEBHOOK_SECRET,
};
use crate::middleware::SessionUser;
use crate::rbac::{require_org_role, RbacRole};
use crate::routes::projects::{find_project, ProjectRow};
use crate::routes::ConnectionTestResponse;
use crate::scanner::{create_or_deduplicate_scan_job, ScanJobTrigger};
use crate::state::AppState;

/// Non-secret API representation of a configured GitHub App / GHES installation.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct GitHubInstallationResponse {
    /// Internal installation UUID.
    pub id: Uuid,
    /// Owning organization UUID.
    pub organization_id: Uuid,
    /// Display name for this installation.
    pub name: String,
    /// GitHub App numeric ID.
    pub app_id: i64,
    /// Optional GitHub App Client ID.
    pub client_id: Option<String>,
    /// GitHub App installation numeric ID.
    pub installation_id: i64,
    /// REST API base URL (`https://api.github.com` or GHES `https://<host>/api/v3`).
    pub api_base_url: String,
    /// `true` when an encrypted webhook HMAC secret is configured.
    pub has_webhook_secret: bool,
    /// `true` when a private GHES CA PEM bundle is configured.
    pub has_custom_ca: bool,
    /// GitHub Actions OIDC issuer URL.
    pub oidc_issuer_url: String,
    /// Dedicated OIDC audience (`aud`) enforced on incoming CI tokens.
    pub oidc_audience: String,
    /// `true` when offline pinned JWKS JSON is configured (air-gapped mode).
    pub has_pinned_jwks: bool,
    /// Optional immutable numeric GitHub owner/org ID restricting auto-provisioning.
    pub oidc_allowed_owner_id: Option<i64>,
    /// Whether opt-in CI auto-provisioning of new projects is enabled.
    pub auto_provision_enabled: bool,
    /// Default PR comment toggle inherited by linked projects.
    pub pr_comment_enabled_default: bool,
    /// Whether opt-in server-side scanning (`ScanJob`) is enabled on this installation.
    pub server_scan_enabled: bool,
    /// Incoming webhook endpoint path (or full URL when `public_base_url` is set).
    pub webhook_url: String,
    /// Count of `ephor` projects currently linked to this installation.
    pub linked_projects_count: i64,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

/// Request payload for `POST /api/v1/organizations/{org}/integrations/github`.
#[derive(Clone, Deserialize, ToSchema)]
pub struct CreateGitHubInstallationRequest {
    /// Display name (defaults to `"GitHub App"`).
    #[serde(default)]
    pub name: Option<String>,
    /// GitHub App numeric ID.
    pub app_id: i64,
    /// Optional GitHub App Client ID (used as JWT `iss` when set).
    #[serde(default)]
    pub client_id: Option<String>,
    /// GitHub App installation numeric ID.
    pub installation_id: i64,
    /// Optional REST API base URL (defaults to `https://api.github.com`; set `https://<host>/api/v3` for GHES).
    #[serde(default)]
    pub api_base_url: Option<String>,
    /// RSA private key PEM downloaded from GitHub App settings (encrypted via AEAD, write-only).
    pub private_key_pem: String,
    /// Optional webhook HMAC-SHA256 secret (encrypted via AEAD, write-only).
    #[serde(default)]
    pub webhook_secret: Option<String>,
    /// Optional private PEM CA certificate bundle for GHES TLS verification.
    #[serde(default)]
    pub custom_ca_pem: Option<String>,
    /// Optional Actions OIDC issuer URL (defaults to `https://token.actions.githubusercontent.com`).
    #[serde(default)]
    pub oidc_issuer_url: Option<String>,
    /// Dedicated OIDC `aud` claim required on CI JWTs (defaults to `public_base_url` if configured).
    #[serde(default)]
    pub oidc_audience: Option<String>,
    /// Optional offline pinned JWKS JSON object for air-gapped OIDC verification.
    #[serde(default)]
    pub pinned_jwks_json: Option<Value>,
    /// Optional immutable numeric GitHub owner/org ID restricting CI auto-provisioning.
    #[serde(default)]
    pub oidc_allowed_owner_id: Option<i64>,
    /// Enable opt-in CI auto-provisioning of new `Project`s on first OIDC push (default `false`).
    #[serde(default)]
    pub auto_provision_enabled: Option<bool>,
    /// Enable 1 idempotent PR summary comment by default on linked projects (default `true`).
    #[serde(default)]
    pub pr_comment_enabled_default: Option<bool>,
    /// Enable opt-in server-side scanning (`ScanJob`) on linked projects (default `false`; requires `contents:read`).
    #[serde(default)]
    pub server_scan_enabled: Option<bool>,
    /// When `true`, verifies live GitHub App JWT exchange and repository access before saving.
    #[serde(default)]
    pub verify_connection: bool,
}

impl std::fmt::Debug for CreateGitHubInstallationRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateGitHubInstallationRequest")
            .field("name", &self.name)
            .field("app_id", &self.app_id)
            .field("client_id", &self.client_id)
            .field("installation_id", &self.installation_id)
            .field("api_base_url", &self.api_base_url)
            .field("private_key_pem", &"[REDACTED]")
            .field(
                "webhook_secret",
                &self.webhook_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("has_custom_ca", &self.custom_ca_pem.is_some())
            .field("oidc_issuer_url", &self.oidc_issuer_url)
            .field("oidc_audience", &self.oidc_audience)
            .field("has_pinned_jwks", &self.pinned_jwks_json.is_some())
            .field("oidc_allowed_owner_id", &self.oidc_allowed_owner_id)
            .field("auto_provision_enabled", &self.auto_provision_enabled)
            .field(
                "pr_comment_enabled_default",
                &self.pr_comment_enabled_default,
            )
            .field("server_scan_enabled", &self.server_scan_enabled)
            .field("verify_connection", &self.verify_connection)
            .finish()
    }
}

/// Request payload for `PUT /api/v1/organizations/{org}/integrations/github/{id}`.
#[derive(Clone, Default, Deserialize, ToSchema)]
pub struct UpdateGitHubInstallationRequest {
    /// Updated display name.
    #[serde(default)]
    pub name: Option<String>,
    /// Updated GitHub App numeric ID.
    #[serde(default)]
    pub app_id: Option<i64>,
    /// Updated optional Client ID (`""` clears).
    #[serde(default)]
    pub client_id: Option<String>,
    /// Updated installation numeric ID.
    #[serde(default)]
    pub installation_id: Option<i64>,
    /// Updated REST API base URL.
    #[serde(default)]
    pub api_base_url: Option<String>,
    /// Optional replacement RSA private key PEM (write-only; omitted preserves existing key).
    #[serde(default)]
    pub private_key_pem: Option<String>,
    /// Optional replacement webhook HMAC secret (`""` clears existing secret).
    #[serde(default)]
    pub webhook_secret: Option<String>,
    /// Optional replacement private CA PEM (`""` clears).
    #[serde(default)]
    pub custom_ca_pem: Option<String>,
    /// Updated OIDC issuer URL.
    #[serde(default)]
    pub oidc_issuer_url: Option<String>,
    /// Updated OIDC audience (`aud`).
    #[serde(default)]
    pub oidc_audience: Option<String>,
    /// Updated offline pinned JWKS JSON (`null` when explicitly cleared via `clear_pinned_jwks`).
    #[serde(default)]
    pub pinned_jwks_json: Option<Value>,
    /// Set `true` to remove any stored `pinned_jwks_json`.
    #[serde(default)]
    pub clear_pinned_jwks: bool,
    /// Optional updated immutable owner/org ID restriction for auto-provisioning.
    #[serde(default)]
    pub oidc_allowed_owner_id: Option<i64>,
    /// Set `true` to remove `oidc_allowed_owner_id`.
    #[serde(default)]
    pub clear_oidc_allowed_owner_id: bool,
    /// Updated opt-in CI auto-provisioning flag.
    #[serde(default)]
    pub auto_provision_enabled: Option<bool>,
    /// Updated default PR comment toggle.
    #[serde(default)]
    pub pr_comment_enabled_default: Option<bool>,
    /// Updated opt-in server-side scanning flag (`contents:read` required when `true`).
    #[serde(default)]
    pub server_scan_enabled: Option<bool>,
    /// When `true`, verifies live GitHub App JWT exchange and repository access before saving.
    #[serde(default)]
    pub verify_connection: bool,
}

impl std::fmt::Debug for UpdateGitHubInstallationRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateGitHubInstallationRequest")
            .field("name", &self.name)
            .field("app_id", &self.app_id)
            .field("installation_id", &self.installation_id)
            .field("api_base_url", &self.api_base_url)
            .field(
                "private_key_pem",
                &self.private_key_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "webhook_secret",
                &self.webhook_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish_non_exhaustive()
    }
}

/// Repository discovered from GitHub `/installation/repositories` annotated with import status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct GitHubImportableRepoResponse {
    /// Immutable numeric GitHub `repository_id`.
    pub repository_id: i64,
    /// Immutable numeric GitHub `repository_owner_id`.
    pub repository_owner_id: i64,
    /// Full repository name (`owner/repo`).
    pub full_name: String,
    /// Short repository name.
    pub name: String,
    /// Repository owner login.
    pub owner_login: String,
    /// Default Git branch name.
    pub default_branch: String,
    /// Whether the repository is private.
    pub private: bool,
    /// Optional browser URL on GitHub / GHES.
    pub html_url: Option<String>,
    /// `true` when this immutable `repository_id` is already linked to an `ephor` project.
    pub already_imported: bool,
    /// Slug of the linked `ephor` project if already imported in this organization.
    pub linked_project_slug: Option<String>,
}

/// Single repository specification submitted to guided repository import.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct ImportGitHubRepoItem {
    /// Immutable numeric GitHub `repository_id`.
    pub repository_id: i64,
    /// Full repository name (`owner/repo`).
    pub repo_full_name: String,
    /// Optional immutable numeric GitHub owner/org ID.
    #[serde(default)]
    pub repository_owner_id: Option<i64>,
    /// Optional default branch name (defaults to `"main"`).
    #[serde(default)]
    pub default_branch: Option<String>,
    /// Optional project slug override (defaults to normalized repo name).
    #[serde(default)]
    pub slug: Option<String>,
    /// Optional display name override (defaults to repo name).
    #[serde(default)]
    pub name: Option<String>,
    /// Optional monorepo subpath.
    #[serde(default)]
    pub subpath: Option<String>,
    /// Optional per-project PR comment override (`null` inherits installation default).
    #[serde(default)]
    pub pr_comment_enabled: Option<bool>,
    /// Optional OIDC `ref` glob allowlist (empty permits any ref).
    #[serde(default)]
    pub allowed_refs: Vec<String>,
    /// Optional OIDC `job_workflow_ref` glob allowlist (empty permits any workflow).
    #[serde(default)]
    pub allowed_workflow_refs: Vec<String>,
}

/// Request payload for `POST /api/v1/organizations/{org}/integrations/github/{id}/import`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct ImportGitHubRepositoriesRequest {
    /// One or more GitHub repositories to import and bind by immutable `repository_id`.
    pub repositories: Vec<ImportGitHubRepoItem>,
    /// When `true` and `server_scan_enabled = true` on this installation, enqueues an initial
    /// `ScanJob` (`trigger_kind = import`) on each imported project's default branch.
    #[serde(default)]
    pub trigger_initial_scan: bool,
}

/// API representation of a project's immutable GitHub link & PR/OIDC settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct GitHubProjectLinkResponse {
    /// Linked `ephor` project UUID.
    pub project_id: Uuid,
    /// Linked `ephor` project slug.
    pub project_slug: String,
    /// Linked `ephor` project display name.
    pub project_name: String,
    /// Project default tracked branch.
    pub default_branch: String,
    /// Owning `github_installations.id`.
    pub installation_id: Uuid,
    /// Immutable numeric GitHub `repository_id`.
    pub repository_id: i64,
    /// Optional immutable numeric GitHub `repository_owner_id`.
    pub repository_owner_id: Option<i64>,
    /// Current GitHub `owner/repo` full name.
    pub repo_full_name: String,
    /// Optional per-project PR comment override (`null` inherits installation default).
    pub pr_comment_enabled: Option<bool>,
    /// Effective PR comment setting after applying installation default.
    pub effective_pr_comment_enabled: bool,
    /// Configured OIDC `ref` glob allowlist.
    pub allowed_refs: Vec<String>,
    /// Configured OIDC `job_workflow_ref` glob allowlist.
    pub allowed_workflow_refs: Vec<String>,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
}

/// Response returned by `POST /api/v1/organizations/{org}/integrations/github/{id}/import`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ImportGitHubRepositoriesResponse {
    /// Newly imported and linked projects.
    pub imported: Vec<GitHubProjectLinkResponse>,
    /// `ScanJob` UUIDs enqueued when `trigger_initial_scan = true` and `server_scan_enabled = true`.
    #[serde(default)]
    pub scan_job_ids: Vec<Uuid>,
}

/// Request payload for `PUT /api/v1/organizations/{org}/projects/{project}/integrations/github`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpdateGitHubProjectLinkRequest {
    /// Per-project PR comment override (`Some(Some(true/false))` sets, `Some(None)` inherits default).
    #[serde(default, deserialize_with = "deserialize_double_option")]
    #[schema(value_type = Option<bool>)]
    pub pr_comment_enabled: Option<Option<bool>>,
    /// Optional updated OIDC `ref` glob allowlist.
    #[serde(default)]
    pub allowed_refs: Option<Vec<String>>,
    /// Optional updated OIDC `job_workflow_ref` glob allowlist.
    #[serde(default)]
    pub allowed_workflow_refs: Option<Vec<String>>,
}

/// Response body returned by `POST /api/v1/webhooks/github/{installation_uuid}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct GitHubWebhookAckResponse {
    /// Delivery status (`"ok"` or `"accepted"`).
    pub status: String,
    /// Received `X-GitHub-Event` name.
    pub event: String,
    /// Optional `X-GitHub-Delivery` UUID.
    pub delivery_id: Option<String>,
}

#[allow(clippy::option_option)]
fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Debug, sqlx::FromRow)]
struct LinkedProjectDetailRow {
    project_id: Uuid,
    project_slug: String,
    project_name: String,
    default_branch: String,
    installation_id: Uuid,
    repository_id: i64,
    repository_owner_id: Option<i64>,
    repo_full_name: String,
    pr_comment_enabled: Option<bool>,
    pr_comment_enabled_default: bool,
    allowed_refs_json: Value,
    allowed_workflow_refs_json: Value,
    created_at: DateTime<Utc>,
}

impl From<LinkedProjectDetailRow> for GitHubProjectLinkResponse {
    fn from(row: LinkedProjectDetailRow) -> Self {
        let effective = row
            .pr_comment_enabled
            .unwrap_or(row.pr_comment_enabled_default);
        let allowed_refs: Vec<String> =
            serde_json::from_value(row.allowed_refs_json).unwrap_or_default();
        let allowed_workflow_refs: Vec<String> =
            serde_json::from_value(row.allowed_workflow_refs_json).unwrap_or_default();
        Self {
            project_id: row.project_id,
            project_slug: row.project_slug,
            project_name: row.project_name,
            default_branch: row.default_branch,
            installation_id: row.installation_id,
            repository_id: row.repository_id,
            repository_owner_id: row.repository_owner_id,
            repo_full_name: row.repo_full_name,
            pr_comment_enabled: row.pr_comment_enabled,
            effective_pr_comment_enabled: effective,
            allowed_refs,
            allowed_workflow_refs,
            created_at: row.created_at,
        }
    }
}

/// Lists configured GitHub / GHES App installations for `org` (`Admin` or `SecurityLead`).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/integrations/github",
    tag = "github",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    responses(
        (status = 200, description = "Configured GitHub installations", body = [GitHubInstallationResponse]),
        (status = 403, description = "Requires SecurityLead or Admin role", body = ApiErrorBody),
    )
)]
pub async fn list_github_installations(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
) -> ApiResult<Json<Vec<GitHubInstallationResponse>>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::SecurityLead).await?;

    let rows: Vec<GitHubInstallationRow> = sqlx::query_as(
        "SELECT id, organization_id, name, app_id, client_id, installation_id, api_base_url,
                private_key_secret_id, webhook_secret_id, custom_ca_pem,
                oidc_issuer_url, oidc_audience, pinned_jwks_json, oidc_allowed_owner_id,
                auto_provision_enabled, pr_comment_enabled_default, server_scan_enabled, created_at, updated_at
         FROM github_installations
         WHERE organization_id = $1
         ORDER BY created_at DESC",
    )
    .bind(org.id)
    .fetch_all(&state.pool)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(hydrate_installation(&state, row).await?);
    }
    Ok(Json(out))
}

/// Creates a GitHub / GHES App installation with AEAD-encrypted private key and optional webhook secret (`Admin`).
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/integrations/github",
    tag = "github",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    request_body = CreateGitHubInstallationRequest,
    responses(
        (status = 201, description = "GitHub installation created", body = GitHubInstallationResponse),
        (status = 400, description = "Invalid configuration, PEM key, or SSRF-blocked URL", body = ApiErrorBody),
        (status = 403, description = "Requires Admin role", body = ApiErrorBody),
        (status = 409, description = "Installation already configured for this organization and API URL", body = ApiErrorBody),
    )
)]
#[allow(clippy::too_many_lines)]
pub async fn create_github_installation(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Json(payload): Json<CreateGitHubInstallationRequest>,
) -> ApiResult<(StatusCode, Json<GitHubInstallationResponse>)> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let keyring = require_keyring(&state)?;

    if payload.app_id <= 0 {
        return Err(ApiError::bad_request("app_id must be a positive integer"));
    }
    if payload.installation_id <= 0 {
        return Err(ApiError::bad_request(
            "installation_id must be a positive integer",
        ));
    }
    if let Some(owner_id) = payload.oidc_allowed_owner_id {
        if owner_id <= 0 {
            return Err(ApiError::bad_request(
                "oidc_allowed_owner_id must be a positive integer",
            ));
        }
    }

    let name = payload
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("GitHub App");
    if name.len() > 128 {
        return Err(ApiError::bad_request(
            "installation name must be at most 128 characters",
        ));
    }

    let client_id = payload
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let api_base_url = validate_outbound_url(
        &state,
        payload
            .api_base_url
            .as_deref()
            .unwrap_or(DEFAULT_GITHUB_API_BASE_URL),
        "api_base_url",
        false,
    )?;

    if let Some(ref jwks) = payload.pinned_jwks_json {
        validate_pinned_jwks(jwks).map_err(ApiError::bad_request)?;
    }

    let oidc_issuer_url = validate_outbound_url(
        &state,
        payload
            .oidc_issuer_url
            .as_deref()
            .unwrap_or(DEFAULT_GITHUB_OIDC_ISSUER_URL),
        "oidc_issuer_url",
        payload.pinned_jwks_json.is_some(),
    )?;

    let oidc_audience = payload
        .oidc_audience
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            state
                .public_base_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| {
            ApiError::bad_request(
                "oidc_audience is required (dedicated audience for this ephor Server instance)",
            )
        })?
        .to_string();

    if payload.private_key_pem.trim().is_empty() {
        return Err(ApiError::bad_request("private_key_pem must not be empty"));
    }
    validate_rsa_private_key_pem(payload.private_key_pem.as_bytes())
        .map_err(|err| ApiError::bad_request(err.to_string()))?;

    let custom_ca_pem = validate_optional_ca_pem(payload.custom_ca_pem.as_deref())?;
    let server_scan_enabled = payload.server_scan_enabled.unwrap_or(false);

    if payload.verify_connection {
        let http = state
            .github
            .build_http_client(custom_ca_pem.as_deref())
            .map_err(|err| ApiError::bad_request(format!("GitHub HTTP client error: {err}")))?;
        let api = GitHubApiClient::new(&api_base_url, http);
        let issuer = client_id
            .clone()
            .unwrap_or_else(|| payload.app_id.to_string());
        api.verify_installation_with_options(
            &issuer,
            payload.installation_id,
            payload.private_key_pem.as_bytes(),
            server_scan_enabled,
        )
        .await
        .map_err(ApiError::connection_check_failed)?;
    }

    let private_key_secret_id = store_encrypted_secret(
        &state.pool,
        keyring,
        org.id,
        SECRET_PURPOSE_GITHUB_PRIVATE_KEY,
        payload.private_key_pem.as_bytes(),
    )
    .await?;

    let webhook_secret_trimmed = payload
        .webhook_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let webhook_secret_id = match webhook_secret_trimmed {
        Some(secret) => match store_encrypted_secret(
            &state.pool,
            keyring,
            org.id,
            SECRET_PURPOSE_GITHUB_WEBHOOK_SECRET,
            secret.as_bytes(),
        )
        .await
        {
            Ok(id) => Some(id),
            Err(err) => {
                let _ = delete_encrypted_secret(
                    &state.pool,
                    org.id,
                    SECRET_PURPOSE_GITHUB_PRIVATE_KEY,
                    private_key_secret_id,
                )
                .await;
                return Err(err.into());
            }
        },
        None => None,
    };

    let auto_provision_enabled = payload.auto_provision_enabled.unwrap_or(false);
    let pr_comment_enabled_default = payload.pr_comment_enabled_default.unwrap_or(true);

    let insert_res: Result<GitHubInstallationRow, sqlx::Error> = sqlx::query_as(
        "INSERT INTO github_installations (
            organization_id, name, app_id, client_id, installation_id, api_base_url,
            private_key_secret_id, webhook_secret_id, custom_ca_pem,
            oidc_issuer_url, oidc_audience, pinned_jwks_json, oidc_allowed_owner_id,
            auto_provision_enabled, pr_comment_enabled_default, server_scan_enabled
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
         RETURNING id, organization_id, name, app_id, client_id, installation_id, api_base_url,
                   private_key_secret_id, webhook_secret_id, custom_ca_pem,
                   oidc_issuer_url, oidc_audience, pinned_jwks_json, oidc_allowed_owner_id,
                   auto_provision_enabled, pr_comment_enabled_default, server_scan_enabled, created_at, updated_at",
    )
    .bind(org.id)
    .bind(name)
    .bind(payload.app_id)
    .bind(&client_id)
    .bind(payload.installation_id)
    .bind(&api_base_url)
    .bind(private_key_secret_id)
    .bind(webhook_secret_id)
    .bind(&custom_ca_pem)
    .bind(&oidc_issuer_url)
    .bind(&oidc_audience)
    .bind(&payload.pinned_jwks_json)
    .bind(payload.oidc_allowed_owner_id)
    .bind(auto_provision_enabled)
    .bind(pr_comment_enabled_default)
    .bind(server_scan_enabled)
    .fetch_one(&state.pool)
    .await;

    let row = match insert_res {
        Ok(row) => row,
        Err(err) => {
            let _ = delete_encrypted_secret(
                &state.pool,
                org.id,
                SECRET_PURPOSE_GITHUB_PRIVATE_KEY,
                private_key_secret_id,
            )
            .await;
            if let Some(ws_id) = webhook_secret_id {
                let _ = delete_encrypted_secret(
                    &state.pool,
                    org.id,
                    SECRET_PURPOSE_GITHUB_WEBHOOK_SECRET,
                    ws_id,
                )
                .await;
            }
            return Err(err.into());
        }
    };

    let target_id = row.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "github.installation.created",
            target_type: "github_installation",
            target_id: Some(&target_id),
            metadata: json!({
                "name": row.name,
                "app_id": row.app_id,
                "installation_id": row.installation_id,
                "api_base_url": row.api_base_url,
                "oidc_issuer_url": row.oidc_issuer_url,
                "auto_provision_enabled": row.auto_provision_enabled,
                "pr_comment_enabled_default": row.pr_comment_enabled_default,
                "server_scan_enabled": row.server_scan_enabled,
            }),
        },
    )
    .await;

    let response = hydrate_installation(&state, row).await?;
    Ok((StatusCode::CREATED, Json(response)))
}

/// Fetches a single GitHub / GHES App installation (`Admin` or `SecurityLead`).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/integrations/github/{id}",
    tag = "github",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "GitHub installation UUID"),
    ),
    responses(
        (status = 200, description = "GitHub installation details", body = GitHubInstallationResponse),
        (status = 403, description = "Requires SecurityLead or Admin role", body = ApiErrorBody),
        (status = 404, description = "Installation not found", body = ApiErrorBody),
    )
)]
pub async fn get_github_installation(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, installation_uuid)): Path<(String, Uuid)>,
) -> ApiResult<Json<GitHubInstallationResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::SecurityLead).await?;

    let row = find_installation(&state.pool, org.id, installation_uuid).await?;
    Ok(Json(hydrate_installation(&state, row).await?))
}

/// Updates an existing GitHub / GHES App installation (`Admin`).
#[utoipa::path(
    put,
    path = "/api/v1/organizations/{org}/integrations/github/{id}",
    tag = "github",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "GitHub installation UUID"),
    ),
    request_body = UpdateGitHubInstallationRequest,
    responses(
        (status = 200, description = "GitHub installation updated", body = GitHubInstallationResponse),
        (status = 400, description = "Invalid configuration or SSRF-blocked URL", body = ApiErrorBody),
        (status = 403, description = "Requires Admin role", body = ApiErrorBody),
        (status = 404, description = "Installation not found", body = ApiErrorBody),
    )
)]
#[allow(clippy::too_many_lines)]
pub async fn update_github_installation(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, installation_uuid)): Path<(String, Uuid)>,
    Json(payload): Json<UpdateGitHubInstallationRequest>,
) -> ApiResult<Json<GitHubInstallationResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let existing = find_installation(&state.pool, org.id, installation_uuid).await?;

    let name = match payload.name {
        Some(ref raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() > 128 {
                return Err(ApiError::bad_request(
                    "installation name must be 1..=128 characters",
                ));
            }
            trimmed.to_string()
        }
        None => existing.name.clone(),
    };

    let app_id = payload.app_id.unwrap_or(existing.app_id);
    if app_id <= 0 {
        return Err(ApiError::bad_request("app_id must be a positive integer"));
    }

    let installation_id = payload.installation_id.unwrap_or(existing.installation_id);
    if installation_id <= 0 {
        return Err(ApiError::bad_request(
            "installation_id must be a positive integer",
        ));
    }

    let client_id = match payload.client_id {
        Some(ref raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        None => existing.client_id.clone(),
    };

    let api_base_url = match payload.api_base_url {
        Some(ref raw) => validate_outbound_url(&state, raw, "api_base_url", false)?,
        None => existing.api_base_url.clone(),
    };

    let pinned_jwks_json = if payload.clear_pinned_jwks {
        None
    } else if let Some(ref jwks) = payload.pinned_jwks_json {
        validate_pinned_jwks(jwks).map_err(ApiError::bad_request)?;
        Some(jwks.clone())
    } else {
        existing.pinned_jwks_json.clone()
    };

    let oidc_issuer_url = match payload.oidc_issuer_url {
        Some(ref raw) => {
            validate_outbound_url(&state, raw, "oidc_issuer_url", pinned_jwks_json.is_some())?
        }
        None => existing.oidc_issuer_url.clone(),
    };

    let oidc_audience = match payload.oidc_audience {
        Some(ref raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ApiError::bad_request("oidc_audience must not be empty"));
            }
            trimmed.to_string()
        }
        None => existing.oidc_audience.clone(),
    };

    let oidc_allowed_owner_id = if payload.clear_oidc_allowed_owner_id {
        None
    } else if let Some(owner_id) = payload.oidc_allowed_owner_id {
        if owner_id <= 0 {
            return Err(ApiError::bad_request(
                "oidc_allowed_owner_id must be a positive integer",
            ));
        }
        Some(owner_id)
    } else {
        existing.oidc_allowed_owner_id
    };

    let custom_ca_pem = match payload.custom_ca_pem {
        Some(ref raw) => validate_optional_ca_pem(Some(raw.as_str()))?,
        None => existing.custom_ca_pem.clone(),
    };

    let candidate_new_key = payload
        .private_key_pem
        .as_deref()
        .filter(|k| !k.trim().is_empty());
    if let Some(new_key) = candidate_new_key {
        validate_rsa_private_key_pem(new_key.as_bytes())
            .map_err(|err| ApiError::bad_request(err.to_string()))?;
    }

    let server_scan_enabled = payload
        .server_scan_enabled
        .unwrap_or(existing.server_scan_enabled);

    if payload.verify_connection {
        let probe_key_bytes: zeroize::Zeroizing<Vec<u8>> = if let Some(new_key) = candidate_new_key
        {
            zeroize::Zeroizing::new(new_key.as_bytes().to_vec())
        } else {
            let keyring = require_keyring(&state)?;
            load_encrypted_secret(
                &state.pool,
                keyring,
                org.id,
                SECRET_PURPOSE_GITHUB_PRIVATE_KEY,
                existing.private_key_secret_id,
            )
            .await?
            .ok_or_else(|| ApiError::internal("GitHub App private key secret missing"))?
        };
        let http = state
            .github
            .build_http_client(custom_ca_pem.as_deref())
            .map_err(|err| ApiError::bad_request(format!("GitHub HTTP client error: {err}")))?;
        let api = GitHubApiClient::new(&api_base_url, http);
        let issuer = client_id.clone().unwrap_or_else(|| app_id.to_string());
        api.verify_installation_with_options(
            &issuer,
            installation_id,
            &probe_key_bytes,
            server_scan_enabled,
        )
        .await
        .map_err(ApiError::connection_check_failed)?;
    }

    if let Some(new_key) = candidate_new_key {
        let keyring = require_keyring(&state)?;
        update_encrypted_secret(
            &state.pool,
            keyring,
            org.id,
            SECRET_PURPOSE_GITHUB_PRIVATE_KEY,
            existing.private_key_secret_id,
            new_key.as_bytes(),
        )
        .await?;
    }

    let mut webhook_secret_id = existing.webhook_secret_id;
    let mut old_webhook_secret_to_delete: Option<Uuid> = None;
    if let Some(ref new_ws) = payload.webhook_secret {
        let trimmed = new_ws.trim();
        if trimmed.is_empty() {
            old_webhook_secret_to_delete = webhook_secret_id.take();
        } else {
            let keyring = require_keyring(&state)?;
            if let Some(ws_id) = webhook_secret_id {
                update_encrypted_secret(
                    &state.pool,
                    keyring,
                    org.id,
                    SECRET_PURPOSE_GITHUB_WEBHOOK_SECRET,
                    ws_id,
                    trimmed.as_bytes(),
                )
                .await?;
            } else {
                let id = store_encrypted_secret(
                    &state.pool,
                    keyring,
                    org.id,
                    SECRET_PURPOSE_GITHUB_WEBHOOK_SECRET,
                    trimmed.as_bytes(),
                )
                .await?;
                webhook_secret_id = Some(id);
            }
        }
    }

    let auto_provision_enabled = payload
        .auto_provision_enabled
        .unwrap_or(existing.auto_provision_enabled);
    let pr_comment_enabled_default = payload
        .pr_comment_enabled_default
        .unwrap_or(existing.pr_comment_enabled_default);

    let updated: GitHubInstallationRow = sqlx::query_as(
        "UPDATE github_installations
         SET name = $3,
             app_id = $4,
             client_id = $5,
             installation_id = $6,
             api_base_url = $7,
             webhook_secret_id = $8,
             custom_ca_pem = $9,
             oidc_issuer_url = $10,
             oidc_audience = $11,
             pinned_jwks_json = $12,
             oidc_allowed_owner_id = $13,
             auto_provision_enabled = $14,
             pr_comment_enabled_default = $15,
             server_scan_enabled = $16,
             updated_at = now()
         WHERE id = $1 AND organization_id = $2
         RETURNING id, organization_id, name, app_id, client_id, installation_id, api_base_url,
                   private_key_secret_id, webhook_secret_id, custom_ca_pem,
                   oidc_issuer_url, oidc_audience, pinned_jwks_json, oidc_allowed_owner_id,
                   auto_provision_enabled, pr_comment_enabled_default, server_scan_enabled, created_at, updated_at",
    )
    .bind(existing.id)
    .bind(org.id)
    .bind(&name)
    .bind(app_id)
    .bind(&client_id)
    .bind(installation_id)
    .bind(&api_base_url)
    .bind(webhook_secret_id)
    .bind(&custom_ca_pem)
    .bind(&oidc_issuer_url)
    .bind(&oidc_audience)
    .bind(&pinned_jwks_json)
    .bind(oidc_allowed_owner_id)
    .bind(auto_provision_enabled)
    .bind(pr_comment_enabled_default)
    .bind(server_scan_enabled)
    .fetch_one(&state.pool)
    .await?;

    if let Some(old_ws_id) = old_webhook_secret_to_delete {
        let _ = delete_encrypted_secret(
            &state.pool,
            org.id,
            SECRET_PURPOSE_GITHUB_WEBHOOK_SECRET,
            old_ws_id,
        )
        .await;
    }

    state.github.iat_cache.invalidate(existing.id).await;
    state
        .github
        .jwks_cache
        .invalidate(&existing.oidc_issuer_url)
        .await;

    let target_id = updated.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "github.installation.updated",
            target_type: "github_installation",
            target_id: Some(&target_id),
            metadata: json!({
                "name": updated.name,
                "app_id": updated.app_id,
                "installation_id": updated.installation_id,
                "api_base_url": updated.api_base_url,
                "auto_provision_enabled": updated.auto_provision_enabled,
                "pr_comment_enabled_default": updated.pr_comment_enabled_default,
                "server_scan_enabled": updated.server_scan_enabled,
                "previous_server_scan_enabled": existing.server_scan_enabled,
            }),
        },
    )
    .await;

    Ok(Json(hydrate_installation(&state, updated).await?))
}

/// Tests live connectivity, RS256 App JWT exchange, required GitHub App permissions, and repository
/// listing access on a saved GitHub installation (`Admin` only, recorded in `AuditLog`).
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/integrations/github/{id}/test",
    tag = "github",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "GitHub installation UUID"),
    ),
    responses(
        (status = 200, description = "GitHub installation connection test result", body = ConnectionTestResponse),
        (status = 400, description = "Encryption key not configured", body = ApiErrorBody),
        (status = 403, description = "Requires Admin role", body = ApiErrorBody),
        (status = 404, description = "Installation not found", body = ApiErrorBody),
    )
)]
pub async fn test_github_installation(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, installation_uuid)): Path<(String, Uuid)>,
) -> ApiResult<Json<ConnectionTestResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;
    let existing = find_installation(&state.pool, org.id, installation_uuid).await?;
    let keyring = require_keyring(&state)?;

    let private_key_pem = load_encrypted_secret(
        &state.pool,
        keyring,
        org.id,
        SECRET_PURPOSE_GITHUB_PRIVATE_KEY,
        existing.private_key_secret_id,
    )
    .await?
    .ok_or_else(|| ApiError::internal("GitHub App private key secret missing"))?;

    let http = state
        .github
        .build_http_client(existing.custom_ca_pem.as_deref())
        .map_err(|err| ApiError::bad_request(format!("GitHub HTTP client error: {err}")))?;
    let api = GitHubApiClient::new(&existing.api_base_url, http);
    let issuer = existing
        .client_id
        .clone()
        .unwrap_or_else(|| existing.app_id.to_string());

    let started = std::time::Instant::now();
    let result = api
        .verify_installation_with_options(
            &issuer,
            existing.installation_id,
            &private_key_pem,
            existing.server_scan_enabled,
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
            action: "github.installation.tested",
            target_type: "github_installation",
            target_id: Some(&target_id),
            metadata: json!({
                "name": existing.name,
                "app_id": existing.app_id,
                "installation_id": existing.installation_id,
                "ok": outcome.ok,
                "latency_ms": outcome.latency_ms,
            }),
        },
    )
    .await;

    Ok(Json(outcome))
}

/// Deletes a GitHub / GHES App installation and its encrypted secrets (`Admin`).
#[utoipa::path(
    delete,
    path = "/api/v1/organizations/{org}/integrations/github/{id}",
    tag = "github",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "GitHub installation UUID"),
    ),
    responses(
        (status = 204, description = "GitHub installation deleted"),
        (status = 403, description = "Requires Admin role", body = ApiErrorBody),
        (status = 404, description = "Installation not found", body = ApiErrorBody),
    )
)]
pub async fn delete_github_installation(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, installation_uuid)): Path<(String, Uuid)>,
) -> ApiResult<StatusCode> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let existing = find_installation(&state.pool, org.id, installation_uuid).await?;

    sqlx::query("DELETE FROM github_installations WHERE id = $1 AND organization_id = $2")
        .bind(existing.id)
        .bind(org.id)
        .execute(&state.pool)
        .await?;

    let _ = delete_encrypted_secret(
        &state.pool,
        org.id,
        SECRET_PURPOSE_GITHUB_PRIVATE_KEY,
        existing.private_key_secret_id,
    )
    .await;
    if let Some(ws_id) = existing.webhook_secret_id {
        let _ = delete_encrypted_secret(
            &state.pool,
            org.id,
            SECRET_PURPOSE_GITHUB_WEBHOOK_SECRET,
            ws_id,
        )
        .await;
    }

    state.github.iat_cache.invalidate(existing.id).await;

    let target_id = existing.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "github.installation.deleted",
            target_type: "github_installation",
            target_id: Some(&target_id),
            metadata: json!({
                "app_id": existing.app_id,
                "installation_id": existing.installation_id,
                "api_base_url": existing.api_base_url,
            }),
        },
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

/// Lists repositories accessible to the configured GitHub App installation (`Admin` or `SecurityLead`).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/integrations/github/{id}/repositories",
    tag = "github",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "GitHub installation UUID"),
    ),
    responses(
        (status = 200, description = "Repositories accessible to the GitHub App installation", body = [GitHubImportableRepoResponse]),
        (status = 403, description = "Requires SecurityLead or Admin role", body = ApiErrorBody),
        (status = 404, description = "Installation not found", body = ApiErrorBody),
    )
)]
pub async fn list_github_installation_repositories(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, installation_uuid)): Path<(String, Uuid)>,
) -> ApiResult<Json<Vec<GitHubImportableRepoResponse>>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::SecurityLead).await?;

    let inst = find_installation(&state.pool, org.id, installation_uuid).await?;
    let http = state
        .github
        .build_http_client(inst.custom_ca_pem.as_deref())
        .map_err(|err| ApiError::bad_request(format!("GitHub HTTP client error: {err}")))?;
    let api = GitHubApiClient::new(&inst.api_base_url, http);

    let iat = state
        .github
        .get_installation_token(&state.pool, &inst, &api)
        .await
        .map_err(ApiError::bad_request)?;

    let repos: Vec<GitHubRepository> = match api.list_installation_repositories(&iat).await {
        Ok(list) => list,
        Err(err) if err.is_unauthorized() => {
            state.github.iat_cache.invalidate(inst.id).await;
            let refreshed = state
                .github
                .get_installation_token(&state.pool, &inst, &api)
                .await
                .map_err(ApiError::bad_request)?;
            api.list_installation_repositories(&refreshed)
                .await
                .map_err(|e| ApiError::bad_request(e.to_string()))?
        }
        Err(err) => return Err(ApiError::bad_request(err.to_string())),
    };

    let existing_links: Vec<(i64, String)> = sqlx::query_as(
        "SELECT gpl.repository_id, p.slug
         FROM github_project_links gpl
         JOIN projects p ON p.id = gpl.project_id
         WHERE p.organization_id = $1 AND gpl.installation_id = $2",
    )
    .bind(org.id)
    .bind(inst.id)
    .fetch_all(&state.pool)
    .await?;

    let linked_map: std::collections::HashMap<i64, String> = existing_links.into_iter().collect();

    let out = repos
        .into_iter()
        .map(|repo| {
            let linked_project_slug = linked_map.get(&repo.id).cloned();
            GitHubImportableRepoResponse {
                repository_id: repo.id,
                repository_owner_id: repo.owner.id,
                full_name: repo.full_name,
                name: repo.name,
                owner_login: repo.owner.login,
                default_branch: repo.default_branch,
                private: repo.private,
                html_url: repo.html_url,
                already_imported: linked_project_slug.is_some(),
                linked_project_slug,
            }
        })
        .collect();

    Ok(Json(out))
}

/// Guided import of one or more GitHub repositories, creating `Project`s + default `TrackedBranch`
/// + immutable `github_project_links` (`Admin` or `SecurityLead`).
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/integrations/github/{id}/import",
    tag = "github",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "GitHub installation UUID"),
    ),
    request_body = ImportGitHubRepositoriesRequest,
    responses(
        (status = 201, description = "Repositories imported and linked", body = ImportGitHubRepositoriesResponse),
        (status = 400, description = "Invalid repository payload", body = ApiErrorBody),
        (status = 403, description = "Requires SecurityLead or Admin role", body = ApiErrorBody),
        (status = 404, description = "Installation not found", body = ApiErrorBody),
        (status = 409, description = "Project slug or repository_id already exists", body = ApiErrorBody),
    )
)]
#[allow(clippy::too_many_lines)]
pub async fn import_github_repositories(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, installation_uuid)): Path<(String, Uuid)>,
    Json(payload): Json<ImportGitHubRepositoriesRequest>,
) -> ApiResult<(StatusCode, Json<ImportGitHubRepositoriesResponse>)> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::SecurityLead).await?;

    let inst = find_installation(&state.pool, org.id, installation_uuid).await?;

    if payload.repositories.is_empty() {
        return Err(ApiError::bad_request(
            "repositories list must contain at least one repository to import",
        ));
    }

    let mut tx = state.pool.begin().await?;
    let mut imported = Vec::with_capacity(payload.repositories.len());

    for item in &payload.repositories {
        if item.repository_id <= 0 {
            return Err(ApiError::bad_request(
                "repository_id must be a positive integer",
            ));
        }
        if let Some(owner_id) = item.repository_owner_id {
            if owner_id <= 0 {
                return Err(ApiError::bad_request(
                    "repository_owner_id must be a positive integer",
                ));
            }
        }
        let Some((_owner, repo_short)) = split_repo_full_name(&item.repo_full_name) else {
            return Err(ApiError::bad_request(format!(
                "invalid repo_full_name '{}' (expected 'owner/repo')",
                item.repo_full_name
            )));
        };

        let raw_slug = item
            .slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| sanitize_repo_slug(repo_short), str::to_string);
        let slug = db::normalize_slug(&raw_slug, "project slug")?;

        let display_name = item
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(repo_short);
        if display_name.len() > 128 {
            return Err(ApiError::bad_request(
                "project name must be at most 128 characters",
            ));
        }

        let subpath = db::normalize_subpath(item.subpath.as_deref())?;
        let default_branch = item
            .default_branch
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("main");
        if default_branch.len() > 255 {
            return Err(ApiError::bad_request(
                "default_branch must be at most 255 characters",
            ));
        }

        let allowed_refs = normalize_string_list(&item.allowed_refs);
        let allowed_workflow_refs = normalize_string_list(&item.allowed_workflow_refs);
        let external_repo_id = item.repository_id.to_string();
        let repo_full_name = item.repo_full_name.trim();

        let duplicate_link: Option<Uuid> = sqlx::query_scalar(
            "SELECT gpl.project_id
             FROM github_project_links gpl
             JOIN projects p ON p.id = gpl.project_id
             WHERE gpl.installation_id = $1
               AND gpl.repository_id = $2
               AND p.subpath IS NOT DISTINCT FROM $3
             LIMIT 1",
        )
        .bind(inst.id)
        .bind(item.repository_id)
        .bind(&subpath)
        .fetch_optional(&mut *tx)
        .await?;
        if duplicate_link.is_some() {
            return Err(ApiError::conflict(format!(
                "repository_id {} with the same subpath is already linked for this installation",
                item.repository_id
            )));
        }

        let project: ProjectRow = sqlx::query_as(
            "INSERT INTO projects (
                organization_id, slug, name, subpath, default_branch,
                scm_provider, scm_external_repo_id, scm_repo_full_name
             )
             VALUES ($1, $2, $3, $4, $5, 'github', $6, $7)
             RETURNING id, organization_id, slug, name, subpath, default_branch,
                       quality_gate_min_severity, scm_provider, scm_external_repo_id,
                       scm_repo_full_name, created_at, updated_at",
        )
        .bind(org.id)
        .bind(&slug)
        .bind(display_name)
        .bind(&subpath)
        .bind(default_branch)
        .bind(&external_repo_id)
        .bind(repo_full_name)
        .fetch_one(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO tracked_branches (project_id, name, is_default)
             VALUES ($1, $2, TRUE)",
        )
        .bind(project.id)
        .bind(default_branch)
        .execute(&mut *tx)
        .await?;

        let link_created_at: DateTime<Utc> = sqlx::query_scalar(
            "INSERT INTO github_project_links (
                project_id, installation_id, repository_id, repository_owner_id,
                repo_full_name, pr_comment_enabled, allowed_refs_json, allowed_workflow_refs_json
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             RETURNING created_at",
        )
        .bind(project.id)
        .bind(inst.id)
        .bind(item.repository_id)
        .bind(item.repository_owner_id)
        .bind(repo_full_name)
        .bind(item.pr_comment_enabled)
        .bind(json!(&allowed_refs))
        .bind(json!(&allowed_workflow_refs))
        .fetch_one(&mut *tx)
        .await?;

        imported.push(GitHubProjectLinkResponse {
            project_id: project.id,
            project_slug: project.slug,
            project_name: project.name,
            default_branch: project.default_branch,
            installation_id: inst.id,
            repository_id: item.repository_id,
            repository_owner_id: item.repository_owner_id,
            repo_full_name: repo_full_name.to_string(),
            pr_comment_enabled: item.pr_comment_enabled,
            effective_pr_comment_enabled: item
                .pr_comment_enabled
                .unwrap_or(inst.pr_comment_enabled_default),
            allowed_refs,
            allowed_workflow_refs,
            created_at: link_created_at,
        });
    }

    tx.commit().await?;

    for link in &imported {
        let target_id = link.project_id.to_string();
        let _ = audit::record_event(
            &state.pool,
            AuditEvent {
                organization_id: org.id,
                actor_user_id: Some(session.user.id),
                actor_label: &session.user.email,
                action: "github.project.imported",
                target_type: "project",
                target_id: Some(&target_id),
                metadata: json!({
                    "project_slug": link.project_slug,
                    "installation_id": link.installation_id,
                    "repository_id": link.repository_id,
                    "repo_full_name": link.repo_full_name,
                    "default_branch": link.default_branch,
                }),
            },
        )
        .await;
    }

    let mut scan_job_ids = Vec::new();
    if payload.trigger_initial_scan && inst.server_scan_enabled {
        let pillars = ephor_core::model::Pillar::all();
        for link in &imported {
            if let Ok(outcome) = create_or_deduplicate_scan_job(
                &state.pool,
                org.id,
                link.project_id,
                None,
                ScanJobTrigger::Import,
                GitRefKind::Branch,
                &link.default_branch,
                &pillars,
                Some(session.user.id),
            )
            .await
            {
                scan_job_ids.push(outcome.job.id);
            }
        }
    }

    Ok((
        StatusCode::CREATED,
        Json(ImportGitHubRepositoriesResponse {
            imported,
            scan_job_ids,
        }),
    ))
}

/// Lists projects linked to a GitHub installation (`Admin` or `SecurityLead`).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/integrations/github/{id}/links",
    tag = "github",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "GitHub installation UUID"),
    ),
    responses(
        (status = 200, description = "Projects linked to this GitHub installation", body = [GitHubProjectLinkResponse]),
        (status = 403, description = "Requires SecurityLead or Admin role", body = ApiErrorBody),
        (status = 404, description = "Installation not found", body = ApiErrorBody),
    )
)]
pub async fn list_github_installation_links(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, installation_uuid)): Path<(String, Uuid)>,
) -> ApiResult<Json<Vec<GitHubProjectLinkResponse>>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::SecurityLead).await?;

    let inst = find_installation(&state.pool, org.id, installation_uuid).await?;

    let rows: Vec<LinkedProjectDetailRow> = sqlx::query_as(
        "SELECT gpl.project_id,
                p.slug AS project_slug,
                p.name AS project_name,
                p.default_branch,
                gpl.installation_id,
                gpl.repository_id,
                gpl.repository_owner_id,
                gpl.repo_full_name,
                gpl.pr_comment_enabled,
                gi.pr_comment_enabled_default,
                gpl.allowed_refs_json,
                gpl.allowed_workflow_refs_json,
                gpl.created_at
         FROM github_project_links gpl
         JOIN projects p ON p.id = gpl.project_id
         JOIN github_installations gi ON gi.id = gpl.installation_id
         WHERE gpl.installation_id = $1
           AND p.organization_id = $2
         ORDER BY p.slug ASC",
    )
    .bind(inst.id)
    .bind(org.id)
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(rows.into_iter().map(Into::into).collect()))
}

/// Updates per-project GitHub feedback and OIDC allowlist settings (`Admin` or `SecurityLead`).
#[utoipa::path(
    put,
    path = "/api/v1/organizations/{org}/projects/{project}/integrations/github",
    tag = "github",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("project" = String, Path, description = "Project slug or UUID"),
    ),
    request_body = UpdateGitHubProjectLinkRequest,
    responses(
        (status = 200, description = "GitHub project link updated", body = GitHubProjectLinkResponse),
        (status = 403, description = "Requires SecurityLead or Admin role", body = ApiErrorBody),
        (status = 404, description = "Project or GitHub link not found", body = ApiErrorBody),
    )
)]
pub async fn update_github_project_link(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, project_ref)): Path<(String, String)>,
    Json(payload): Json<UpdateGitHubProjectLinkRequest>,
) -> ApiResult<Json<GitHubProjectLinkResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::SecurityLead).await?;
    let project = find_project(&state.pool, org.id, &project_ref).await?;

    let existing: Option<(Option<bool>, Value, Value)> = sqlx::query_as(
        "SELECT pr_comment_enabled, allowed_refs_json, allowed_workflow_refs_json
         FROM github_project_links
         WHERE project_id = $1",
    )
    .bind(project.id)
    .fetch_optional(&state.pool)
    .await?;

    let (curr_comment, curr_refs, curr_workflows) = existing
        .ok_or_else(|| ApiError::not_found("project is not linked to a GitHub repository"))?;

    let next_comment = match payload.pr_comment_enabled {
        Some(v) => v,
        None => curr_comment,
    };
    let next_refs = match payload.allowed_refs {
        Some(ref list) => json!(normalize_string_list(list)),
        None => curr_refs,
    };
    let next_workflows = match payload.allowed_workflow_refs {
        Some(ref list) => json!(normalize_string_list(list)),
        None => curr_workflows,
    };

    sqlx::query(
        "UPDATE github_project_links
         SET pr_comment_enabled = $2,
             allowed_refs_json = $3,
             allowed_workflow_refs_json = $4,
             updated_at = now()
         WHERE project_id = $1",
    )
    .bind(project.id)
    .bind(next_comment)
    .bind(&next_refs)
    .bind(&next_workflows)
    .execute(&state.pool)
    .await?;

    let row: LinkedProjectDetailRow = sqlx::query_as(
        "SELECT gpl.project_id,
                p.slug AS project_slug,
                p.name AS project_name,
                p.default_branch,
                gpl.installation_id,
                gpl.repository_id,
                gpl.repository_owner_id,
                gpl.repo_full_name,
                gpl.pr_comment_enabled,
                gi.pr_comment_enabled_default,
                gpl.allowed_refs_json,
                gpl.allowed_workflow_refs_json,
                gpl.created_at
         FROM github_project_links gpl
         JOIN projects p ON p.id = gpl.project_id
         JOIN github_installations gi ON gi.id = gpl.installation_id
         WHERE gpl.project_id = $1",
    )
    .bind(project.id)
    .fetch_one(&state.pool)
    .await?;

    let target_id = project.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "github.project_link.updated",
            target_type: "project",
            target_id: Some(&target_id),
            metadata: json!({
                "project_slug": project.slug,
                "pr_comment_enabled": next_comment,
                "allowed_refs": next_refs,
                "allowed_workflow_refs": next_workflows,
            }),
        },
    )
    .await;

    Ok(Json(row.into()))
}

/// Receives incoming GitHub App webhooks verified in constant time via HMAC-SHA256 `X-Hub-Signature-256`.
#[utoipa::path(
    post,
    path = "/api/v1/webhooks/github/{installation_uuid}",
    tag = "github",
    params(("installation_uuid" = Uuid, Path, description = "GitHub installation UUID")),
    request_body(content = Value, description = "Raw GitHub webhook JSON payload", content_type = "application/json"),
    responses(
        (status = 200, description = "Webhook signature verified and event accepted", body = GitHubWebhookAckResponse),
        (status = 400, description = "Malformed JSON payload", body = ApiErrorBody),
        (status = 401, description = "Missing or invalid X-Hub-Signature-256 signature", body = ApiErrorBody),
        (status = 404, description = "GitHub installation not found", body = ApiErrorBody),
    )
)]
#[allow(clippy::too_many_lines)]
pub async fn receive_github_webhook(
    State(state): State<AppState>,
    Path(installation_uuid): Path<Uuid>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> ApiResult<Json<GitHubWebhookAckResponse>> {
    let inst: Option<GitHubInstallationRow> = sqlx::query_as(
        "SELECT id, organization_id, name, app_id, client_id, installation_id, api_base_url,
                private_key_secret_id, webhook_secret_id, custom_ca_pem,
                oidc_issuer_url, oidc_audience, pinned_jwks_json, oidc_allowed_owner_id,
                auto_provision_enabled, pr_comment_enabled_default, server_scan_enabled, created_at, updated_at
         FROM github_installations
         WHERE id = $1",
    )
    .bind(installation_uuid)
    .fetch_optional(&state.pool)
    .await?;

    let inst = inst.ok_or_else(|| {
        ApiError::not_found(format!(
            "github installation '{installation_uuid}' not found"
        ))
    })?;

    let webhook_secret_id = inst.webhook_secret_id.ok_or_else(|| {
        ApiError::unauthorized("webhook secret is not configured for this GitHub installation")
    })?;

    let signature = headers
        .get(GITHUB_WEBHOOK_SIGNATURE_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::unauthorized("missing X-Hub-Signature-256 header"))?;

    let keyring = require_keyring(&state)?;
    let secret_bytes = load_encrypted_secret(
        &state.pool,
        keyring,
        inst.organization_id,
        SECRET_PURPOSE_GITHUB_WEBHOOK_SECRET,
        webhook_secret_id,
    )
    .await?
    .ok_or_else(|| ApiError::unauthorized("webhook secret could not be loaded"))?;

    if !verify_webhook_signature(&secret_bytes, &raw_body, signature) {
        return Err(ApiError::unauthorized(
            "invalid X-Hub-Signature-256 webhook signature",
        ));
    }

    let payload: Value = serde_json::from_slice(&raw_body)
        .map_err(|err| ApiError::bad_request(format!("invalid webhook JSON payload: {err}")))?;

    let event = headers
        .get(GITHUB_WEBHOOK_EVENT_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_string();

    let delivery_id = headers
        .get(GITHUB_WEBHOOK_DELIVERY_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if event == "repository" && payload.get("action").and_then(Value::as_str) == Some("renamed") {
        if let (Some(repo_id), Some(new_full_name)) = (
            payload.pointer("/repository/id").and_then(Value::as_i64),
            payload
                .pointer("/repository/full_name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        ) {
            let _ = sqlx::query(
                "UPDATE github_project_links
                 SET repo_full_name = $2, updated_at = now()
                 WHERE installation_id = $1 AND repository_id = $3",
            )
            .bind(inst.id)
            .bind(new_full_name)
            .bind(repo_id)
            .execute(&state.pool)
            .await;

            let _ = sqlx::query(
                "UPDATE projects
                 SET scm_repo_full_name = $2, updated_at = now()
                 WHERE id IN (
                     SELECT project_id FROM github_project_links
                     WHERE installation_id = $1 AND repository_id = $3
                 )",
            )
            .bind(inst.id)
            .bind(new_full_name)
            .bind(repo_id)
            .execute(&state.pool)
            .await;
        }
    }

    let target_id = inst.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: inst.organization_id,
            actor_user_id: None,
            actor_label: "webhook:github",
            action: "github.webhook.received",
            target_type: "github_installation",
            target_id: Some(&target_id),
            metadata: json!({
                "event": event,
                "delivery_id": delivery_id,
            }),
        },
    )
    .await;

    let status = if event == "ping" { "ok" } else { "accepted" }.to_string();
    Ok(Json(GitHubWebhookAckResponse {
        status,
        event,
        delivery_id,
    }))
}

async fn find_installation(
    pool: &PgPool,
    organization_id: Uuid,
    id: Uuid,
) -> ApiResult<GitHubInstallationRow> {
    let row: Option<GitHubInstallationRow> = sqlx::query_as(
        "SELECT id, organization_id, name, app_id, client_id, installation_id, api_base_url,
                private_key_secret_id, webhook_secret_id, custom_ca_pem,
                oidc_issuer_url, oidc_audience, pinned_jwks_json, oidc_allowed_owner_id,
                auto_provision_enabled, pr_comment_enabled_default, server_scan_enabled, created_at, updated_at
         FROM github_installations
         WHERE id = $1 AND organization_id = $2",
    )
    .bind(id)
    .bind(organization_id)
    .fetch_optional(pool)
    .await?;

    row.ok_or_else(|| ApiError::not_found(format!("github installation '{id}' not found")))
}

async fn hydrate_installation(
    state: &AppState,
    row: GitHubInstallationRow,
) -> ApiResult<GitHubInstallationResponse> {
    let linked_projects_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM github_project_links WHERE installation_id = $1")
            .bind(row.id)
            .fetch_one(&state.pool)
            .await?;

    let webhook_path = format!("/api/v1/webhooks/github/{}", row.id);
    let webhook_url = match state
        .public_base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(base) => format!("{}{webhook_path}", base.trim_end_matches('/')),
        None => webhook_path,
    };

    Ok(GitHubInstallationResponse {
        id: row.id,
        organization_id: row.organization_id,
        name: row.name,
        app_id: row.app_id,
        client_id: row.client_id,
        installation_id: row.installation_id,
        api_base_url: row.api_base_url,
        has_webhook_secret: row.webhook_secret_id.is_some(),
        has_custom_ca: row.custom_ca_pem.is_some(),
        oidc_issuer_url: row.oidc_issuer_url,
        oidc_audience: row.oidc_audience,
        has_pinned_jwks: row.pinned_jwks_json.is_some(),
        oidc_allowed_owner_id: row.oidc_allowed_owner_id,
        auto_provision_enabled: row.auto_provision_enabled,
        pr_comment_enabled_default: row.pr_comment_enabled_default,
        server_scan_enabled: row.server_scan_enabled,
        webhook_url,
        linked_projects_count,
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}

fn require_keyring(state: &AppState) -> ApiResult<&KeyRing> {
    state.github.encryption_keyring.as_deref().ok_or_else(|| {
        ApiError::bad_request(
            "encryption key is not configured on ephor-server (set EPHOR_ENCRYPTION_KEY)",
        )
    })
}

fn validate_outbound_url(
    state: &AppState,
    raw: &str,
    field: &str,
    offline_pinned: bool,
) -> ApiResult<String> {
    let trimmed = normalize_url_base(raw);
    if trimmed.is_empty() {
        return Err(ApiError::bad_request(format!("{field} must not be empty")));
    }

    if offline_pinned {
        let parsed = url::Url::parse(&trimmed)
            .map_err(|err| ApiError::bad_request(format!("invalid {field}: {err}")))?;
        if !matches!(parsed.scheme(), "https" | "http") {
            return Err(ApiError::bad_request(format!(
                "{field} must use https:// or http://"
            )));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(ApiError::bad_request(format!(
                "{field} must not contain userinfo credentials"
            )));
        }
        return Ok(trimmed);
    }

    state
        .github
        .ssrf_policy
        .parse_and_validate_url(&trimmed)
        .map_err(|err| ApiError::bad_request(format!("invalid or blocked {field}: {err}")))?;
    Ok(trimmed)
}

fn validate_optional_ca_pem(raw: Option<&str>) -> ApiResult<Option<String>> {
    let Some(pem) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let certs = reqwest::Certificate::from_pem_bundle(pem.as_bytes()).map_err(|err| {
        ApiError::bad_request(format!("invalid custom_ca_pem certificate bundle: {err}"))
    })?;
    if certs.is_empty() {
        return Err(ApiError::bad_request(
            "custom_ca_pem did not contain any valid PEM certificates",
        ));
    }
    Ok(Some(pem.to_string()))
}

fn sanitize_repo_slug(repo_name: &str) -> String {
    let mut out = String::new();
    let mut prev_hyphen = true;
    for ch in repo_name.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_hyphen = false;
        } else if !prev_hyphen {
            out.push('-');
            prev_hyphen = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.len() > 64 {
        out.truncate(64);
        while out.ends_with('-') {
            out.pop();
        }
    }
    if out.is_empty() {
        "repo".to_string()
    } else {
        out
    }
}

fn normalize_string_list(items: &[String]) -> Vec<String> {
    items
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}
