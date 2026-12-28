use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::audit::{self, AuditEvent};
use crate::crypto::{
    delete_encrypted_secret, load_encrypted_secret, store_encrypted_secret, KeyRing,
};
use crate::db;
use crate::error::{ApiError, ApiErrorBody, ApiResult};
use crate::integrations::git_smart_http::{
    GitSmartHttpClient, GitSmartHttpError, GitSmartHttpInventory,
};
use crate::integrations::public_scm::{
    assemble_public_repository_probe, parse_public_repository_url, PublicRepositoryMetadata,
    PublicRepositoryProbe, PublicRepositoryUrl, PublicRepositoryUrlError, PublicScmApiClient,
    PublicScmApiError, PublicScmApiJsonResponse, PublicScmProvider, DEFAULT_MAX_ACTIVE_SCAN_JOBS,
    SECRET_PURPOSE_PUBLIC_SCM_GITHUB_TOKEN, SECRET_PURPOSE_PUBLIC_SCM_GITLAB_TOKEN,
};
use crate::integrations::rate_limit::{
    earliest_active_host_lease_expiry, list_host_rate_limits, rate_limit_delay_secs,
    record_host_rate_limit, record_host_success, release_host_lease, reserve_host_api_request,
    reserve_host_request_with_reason, try_acquire_host_lease, HostRateLimitKey, RateLimitChannel,
    RateLimitHeaders, RateLimitRejectionReason, RateLimitScope, RequestPriority, ScmRateLimitHost,
    PUBLIC_GIT_MIN_INTERVAL_SECS,
};
use crate::integrations::RemoteGitReference;
use crate::middleware::SessionUser;
use crate::rbac::{require_org_role, RbacRole};
use crate::routes::projects::{hydrate_project, ProjectResponse, ProjectRow};
use crate::scanner::enqueue_public_import_scan_tx;
use crate::state::AppState;

const DEFAULT_INVENTORY_CACHE_TTL_SECS: i32 = 600;
const MAX_PUBLIC_SCM_TOKEN_BYTES: usize = 4096;
const MAX_PUBLIC_REPOSITORY_URL_BYTES: usize = 2048;
const NEGATIVE_PROBE_CACHE_TTL_SECS: i64 = 120;
const PUBLIC_PROBE_STALE_GRACE_SECS: i64 = 24 * 60 * 60;
const PUBLIC_PROBE_LEASE_SECS: i64 = 120;

/// Non-secret public SCM configuration for one organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PublicScmSettingsResponse {
    /// Whether an encrypted GitHub personal access token is configured.
    pub has_github_token: bool,
    /// Whether an encrypted GitLab personal access token is configured.
    pub has_gitlab_token: bool,
    /// Per-organization reference inventory cache duration, in seconds.
    pub inventory_cache_ttl_secs: i32,
    /// Maximum concurrent public `ScanJobs` for this organization; zero means unlimited.
    pub max_active_scan_jobs: i16,
    /// Provider quota/cooldown status for the scopes active in this organization.
    #[serde(default)]
    pub rate_limits: Vec<PublicScmQuotaStatus>,
}

/// API or Git transport whose quota is being reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PublicScmQuotaChannel {
    Api,
    Git,
}

/// Non-secret rate-limit status visible to authorized organization members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PublicScmQuotaStatus {
    /// Public SCM provider.
    pub provider: PublicScmProvider,
    /// Provider API or Git transport.
    pub channel: PublicScmQuotaChannel,
    /// Whether this API quota uses the organization's verified provider token.
    pub is_authenticated: bool,
    /// Provider quota limit for the current window.
    pub limit: Option<i64>,
    /// Provider quota remaining, or Ephor's conservative estimate if the latest response omitted headers.
    pub remaining: Option<i64>,
    /// Provider's current quota-window reset time.
    pub reset_at: Option<DateTime<Utc>>,
    /// Provider cooldown, if one is active.
    pub cooldown_until: Option<DateTime<Utc>>,
    /// Ephor's next locally reserved request slot.
    pub next_request_at: Option<DateTime<Utc>>,
    /// Last time Ephor observed this quota state.
    pub updated_at: Option<DateTime<Utc>>,
}

/// Partial update for public SCM settings; tokens are write-only and cleared explicitly.
#[derive(Clone, Deserialize, ToSchema)]
pub struct UpdatePublicScmSettingsRequest {
    /// Replace the GitHub token after provider identity validation.
    #[serde(default)]
    pub github_token: Option<String>,
    /// Remove the configured GitHub token.
    #[serde(default)]
    pub clear_github_token: bool,
    /// Replace the GitLab token after provider identity validation.
    #[serde(default)]
    pub gitlab_token: Option<String>,
    /// Remove the configured GitLab token.
    #[serde(default)]
    pub clear_gitlab_token: bool,
    /// Reference inventory cache duration (`60..=86400` seconds).
    #[serde(default)]
    pub inventory_cache_ttl_secs: Option<i32>,
    /// Concurrent public `ScanJob` limit (`0..=4`, where zero means unlimited).
    #[serde(default)]
    pub max_active_scan_jobs: Option<i16>,
}

/// Public repository identity and references returned by a probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PublicScmProbeResponse {
    /// Provider hosting the repository.
    pub provider: PublicScmProvider,
    /// Canonical repository path returned by the provider.
    pub repo_full_name: String,
    /// Immutable provider repository ID.
    pub external_repo_id: String,
    /// Canonical repository browser URL.
    pub web_url: String,
    /// Canonical anonymous Git clone URL.
    pub clone_url: String,
    /// Provider's default branch when it is present in the anonymous reference inventory.
    pub default_branch: Option<String>,
    /// Branches and tags found by Git Smart HTTP.
    pub references: Vec<RemoteGitReference>,
    /// Git Smart HTTP protocol that produced the inventory.
    pub source_mode: String,
    /// Whether this result came from the shared probe cache.
    pub is_cached: bool,
    /// Whether a stale cache was returned because the provider could not be contacted.
    pub is_stale: bool,
    /// Time the provider identity and references were checked.
    pub checked_at: DateTime<Utc>,
    /// Time after which a new probe should be performed.
    pub expires_at: DateTime<Utc>,
}

/// Request to prove anonymous Git access and provider identity for a public repository URL.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct PublicScmProbeRequest {
    /// URL on `github.com` or `gitlab.com`.
    pub url: String,
    /// Bypass the fresh shared cache and request current provider data.
    #[serde(default)]
    pub force_refresh: bool,
}

/// Request to import a public repository and queue its initial server scan.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct ImportPublicRepositoryRequest {
    /// Canonical repository URL on `github.com` or `gitlab.com`.
    pub url: String,
}

/// Imported project and its immutable public SCM identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ImportPublicRepositoryResponse {
    /// Newly created project.
    pub project: ProjectResponse,
    /// Provider hosting the public repository.
    pub provider: PublicScmProvider,
    /// Immutable provider repository ID.
    pub external_repo_id: String,
    /// Canonical provider repository path.
    pub repo_full_name: String,
    /// UUID of the mandatory initial `ScanJob`.
    #[serde(default)]
    pub scan_job_ids: Vec<Uuid>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct PublicScmSettingsRow {
    github_token_secret_id: Option<Uuid>,
    github_token_owner_id: Option<i64>,
    gitlab_token_secret_id: Option<Uuid>,
    gitlab_token_owner_id: Option<i64>,
    inventory_cache_ttl_secs: i32,
    max_active_scan_jobs: i16,
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct PublicRepositoryProbeCacheRow {
    provider: String,
    repo_full_name: String,
    status: String,
    external_repo_id: Option<String>,
    default_branch: Option<String>,
    clone_url: Option<String>,
    web_url: Option<String>,
    etag: Option<String>,
    last_modified: Option<String>,
    references_json: Value,
    source_mode: String,
    checked_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    stale_until: DateTime<Utc>,
}

impl Default for PublicScmSettingsRow {
    fn default() -> Self {
        Self {
            github_token_secret_id: None,
            github_token_owner_id: None,
            gitlab_token_secret_id: None,
            gitlab_token_owner_id: None,
            inventory_cache_ttl_secs: DEFAULT_INVENTORY_CACHE_TTL_SECS,
            max_active_scan_jobs: DEFAULT_MAX_ACTIVE_SCAN_JOBS,
        }
    }
}

impl From<&PublicScmSettingsRow> for PublicScmSettingsResponse {
    fn from(settings: &PublicScmSettingsRow) -> Self {
        Self {
            has_github_token: settings.github_token_secret_id.is_some(),
            has_gitlab_token: settings.gitlab_token_secret_id.is_some(),
            inventory_cache_ttl_secs: settings.inventory_cache_ttl_secs,
            max_active_scan_jobs: settings.max_active_scan_jobs,
            rate_limits: Vec::new(),
        }
    }
}

fn validate_settings_patch(payload: &UpdatePublicScmSettingsRequest) -> ApiResult<()> {
    if payload.github_token.is_none()
        && !payload.clear_github_token
        && payload.gitlab_token.is_none()
        && !payload.clear_gitlab_token
        && payload.inventory_cache_ttl_secs.is_none()
        && payload.max_active_scan_jobs.is_none()
    {
        return Err(ApiError::bad_request(
            "at least one public SCM setting must be provided",
        ));
    }
    if payload
        .inventory_cache_ttl_secs
        .is_some_and(|ttl| !(60..=86_400).contains(&ttl))
    {
        return Err(ApiError::bad_request(
            "inventory_cache_ttl_secs must be between 60 and 86400",
        ));
    }
    if payload
        .max_active_scan_jobs
        .is_some_and(|limit| !(0..=4).contains(&limit))
    {
        return Err(ApiError::bad_request(
            "max_active_scan_jobs must be between 0 and 4, where 0 means unlimited",
        ));
    }
    for (provider, token, clear) in [
        (
            "GitHub",
            payload.github_token.as_deref(),
            payload.clear_github_token,
        ),
        (
            "GitLab",
            payload.gitlab_token.as_deref(),
            payload.clear_gitlab_token,
        ),
    ] {
        if let Some(token) = token {
            if token.trim().is_empty()
                || token.len() > MAX_PUBLIC_SCM_TOKEN_BYTES
                || token.bytes().any(|byte| byte.is_ascii_control())
            {
                return Err(ApiError::bad_request(format!(
                    "{provider} token must be non-empty, at most {MAX_PUBLIC_SCM_TOKEN_BYTES} bytes, and contain no control characters",
                )));
            }
            if clear {
                return Err(ApiError::bad_request(format!(
                    "cannot replace and clear the {provider} token in the same request",
                )));
            }
        }
    }
    Ok(())
}

/// Reads the organization's public SCM settings without exposing configured credentials.
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/integrations/public-scm",
    tag = "public_scm",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    responses(
        (status = 200, description = "Non-secret public SCM settings", body = PublicScmSettingsResponse),
        (status = 403, description = "Organization SecurityLead role required", body = ApiErrorBody),
        (status = 404, description = "Organization not found", body = ApiErrorBody),
    )
)]
pub async fn get_public_scm_settings(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
) -> ApiResult<Json<PublicScmSettingsResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::SecurityLead).await?;
    let settings = load_public_scm_settings(&state.pool, org.id).await?;
    Ok(Json(
        build_public_scm_settings_response(&state.pool, &settings).await?,
    ))
}

async fn load_public_scm_settings(
    pool: &PgPool,
    organization_id: Uuid,
) -> ApiResult<PublicScmSettingsRow> {
    let settings = sqlx::query_as(
        "SELECT github_token_secret_id, github_token_owner_id,
                gitlab_token_secret_id, gitlab_token_owner_id,
                inventory_cache_ttl_secs, max_active_scan_jobs
         FROM organization_public_scm_settings
         WHERE organization_id = $1",
    )
    .bind(organization_id)
    .fetch_optional(pool)
    .await?;
    Ok(settings.unwrap_or_default())
}

async fn build_public_scm_settings_response(
    pool: &PgPool,
    settings: &PublicScmSettingsRow,
) -> ApiResult<PublicScmSettingsResponse> {
    let quota_states = list_host_rate_limits(pool).await?;
    let mut response = PublicScmSettingsResponse::from(settings);

    for provider in [PublicScmProvider::GitHub, PublicScmProvider::GitLab] {
        let (token_secret_id, token_owner_id) = match provider {
            PublicScmProvider::GitHub => (
                settings.github_token_secret_id,
                settings.github_token_owner_id,
            ),
            PublicScmProvider::GitLab => (
                settings.gitlab_token_secret_id,
                settings.gitlab_token_owner_id,
            ),
        };
        let (api_scope, api_is_authenticated) = if token_secret_id.is_some() {
            let owner_id = token_owner_id.ok_or_else(|| {
                ApiError::internal("configured public SCM token has no verified provider identity")
            })?;
            (format!("user:{owner_id}"), true)
        } else {
            ("anonymous".to_string(), false)
        };
        let host = probe_host(provider);

        for channel in [PublicScmQuotaChannel::Api, PublicScmQuotaChannel::Git] {
            let (channel_name, auth_scope, is_authenticated) = match channel {
                PublicScmQuotaChannel::Api => ("api", api_scope.as_str(), api_is_authenticated),
                PublicScmQuotaChannel::Git => ("git", "anonymous", false),
            };
            let state = quota_states.iter().find(|state| {
                state.host == host
                    && state.auth_scope == auth_scope
                    && state.channel == channel_name
            });
            response.rate_limits.push(PublicScmQuotaStatus {
                provider,
                channel,
                is_authenticated,
                limit: state.and_then(|state| state.rate_limit_limit),
                remaining: state.and_then(|state| state.rate_limit_remaining),
                reset_at: state.and_then(|state| state.rate_limit_reset_at),
                cooldown_until: state.and_then(|state| state.cooldown_until),
                next_request_at: state.and_then(|state| state.next_request_at),
                updated_at: state.map(|state| state.updated_at),
            });
        }
    }

    Ok(response)
}

async fn load_public_repository_probe_cache(
    pool: &PgPool,
    repository: &PublicRepositoryUrl,
) -> ApiResult<Option<PublicRepositoryProbeCacheRow>> {
    let normalized_repo_path = repository.repo_full_name.to_ascii_lowercase();
    Ok(sqlx::query_as(
        "SELECT provider, repo_full_name, status,
                external_repo_id, default_branch, clone_url, web_url, etag,
                last_modified, references_json, source_mode, checked_at,
                expires_at, stale_until
         FROM public_repository_probe_cache
         WHERE host = $1 AND normalized_repo_path = $2",
    )
    .bind(repository.host)
    .bind(normalized_repo_path)
    .fetch_optional(pool)
    .await?)
}

fn cache_is_fresh(
    cache: &PublicRepositoryProbeCacheRow,
    organization_ttl_secs: i32,
    now: DateTime<Utc>,
) -> bool {
    cache.expires_at > now
        && cache.checked_at + Duration::seconds(i64::from(organization_ttl_secs)) > now
}

fn public_probe_from_cache(
    cache: &PublicRepositoryProbeCacheRow,
    is_stale: bool,
) -> ApiResult<PublicScmProbeResponse> {
    if cache.status != "public" {
        return Err(match cache.status.as_str() {
            "not_found" => ApiError::not_found("public repository not found"),
            "not_public" => ApiError::unprocessable(
                "public_repository_not_public",
                "repository is not publicly accessible",
            ),
            "permission_error" => ApiError::unprocessable(
                "public_scm_permission_denied",
                "configured public SCM token lacks repository read permission",
            ),
            _ => ApiError::internal("unknown public repository probe cache status"),
        });
    }
    let provider = match cache.provider.as_str() {
        "github" => PublicScmProvider::GitHub,
        "gitlab" => PublicScmProvider::GitLab,
        _ => return Err(ApiError::internal("unknown provider in public probe cache")),
    };
    let external_repo_id = cache
        .external_repo_id
        .clone()
        .ok_or_else(|| ApiError::internal("public probe cache is missing repository identity"))?;
    let clone_url = cache
        .clone_url
        .clone()
        .ok_or_else(|| ApiError::internal("public probe cache is missing clone URL"))?;
    let web_url = cache
        .web_url
        .clone()
        .ok_or_else(|| ApiError::internal("public probe cache is missing web URL"))?;
    let references: Vec<RemoteGitReference> =
        serde_json::from_value(cache.references_json.clone()).map_err(ApiError::internal)?;

    Ok(PublicScmProbeResponse {
        provider,
        repo_full_name: cache.repo_full_name.clone(),
        external_repo_id,
        web_url,
        clone_url,
        default_branch: cache.default_branch.clone(),
        references,
        source_mode: cache.source_mode.clone(),
        is_cached: true,
        is_stale,
        checked_at: cache.checked_at,
        expires_at: cache.expires_at,
    })
}

fn public_probe_response(
    probe: PublicRepositoryProbe,
    checked_at: DateTime<Utc>,
    cache_ttl_secs: i32,
) -> ApiResult<PublicScmProbeResponse> {
    let expires_at = checked_at
        .checked_add_signed(Duration::seconds(i64::from(cache_ttl_secs)))
        .ok_or_else(|| ApiError::internal("public probe cache expiry is out of range"))?;
    Ok(PublicScmProbeResponse {
        provider: probe.provider,
        repo_full_name: probe.repo_full_name,
        external_repo_id: probe.external_repo_id,
        web_url: probe.web_url,
        clone_url: probe.clone_url,
        default_branch: probe.default_branch,
        references: probe.references,
        source_mode: probe.git_protocol.source_mode().to_string(),
        is_cached: false,
        is_stale: false,
        checked_at,
        expires_at,
    })
}

async fn store_negative_probe_cache(
    pool: &PgPool,
    repository: &PublicRepositoryUrl,
    status: &'static str,
) -> ApiResult<()> {
    let normalized_repo_path = repository.repo_full_name.to_ascii_lowercase();
    sqlx::query(
        "INSERT INTO public_repository_probe_cache (
            host, normalized_repo_path, provider, repo_full_name, status,
            checked_at, expires_at, last_error_code, references_json,
            source_mode, stale_until
         )
         VALUES (
            $1, $2, $3, $4, $5, now(),
            now() + ($6::bigint * interval '1 second'),
            $7, '[]'::jsonb, 'git_smart_http_v2',
            now() + ($6::bigint * interval '1 second')
         )
         ON CONFLICT (host, normalized_repo_path) DO UPDATE SET
            provider = EXCLUDED.provider,
            repo_full_name = EXCLUDED.repo_full_name,
            status = EXCLUDED.status,
            external_repo_id = NULL,
            default_branch = NULL,
            clone_url = NULL,
            web_url = NULL,
            etag = NULL,
            last_modified = NULL,
            checked_at = EXCLUDED.checked_at,
            expires_at = EXCLUDED.expires_at,
            stale_until = EXCLUDED.stale_until,
            last_http_status = NULL,
            last_error_code = EXCLUDED.last_error_code,
            references_json = EXCLUDED.references_json,
            source_mode = EXCLUDED.source_mode,
            updated_at = now()",
    )
    .bind(repository.host)
    .bind(normalized_repo_path)
    .bind(provider_name(repository.provider))
    .bind(&repository.repo_full_name)
    .bind(status)
    .bind(NEGATIVE_PROBE_CACHE_TTL_SECS)
    .bind(status)
    .execute(pool)
    .await?;
    Ok(())
}

async fn store_public_probe_cache(
    pool: &PgPool,
    repository: &PublicRepositoryUrl,
    probe: &PublicRepositoryProbe,
    ttl_secs: i32,
    checked_at: DateTime<Utc>,
) -> ApiResult<()> {
    let normalized_repo_path = repository.repo_full_name.to_ascii_lowercase();
    let references = serde_json::to_value(&probe.references).map_err(ApiError::internal)?;
    sqlx::query(
        "INSERT INTO public_repository_probe_cache (
            host, normalized_repo_path, provider, repo_full_name, status,
            external_repo_id, default_branch, clone_url, web_url, etag,
            last_modified, checked_at, expires_at, references_json,
            source_mode, stale_until
         )
         VALUES (
            $1, $2, $3, $4, 'public', $5, $6, $7, $8, $9, $10,
            $11, $11 + ($12::bigint * interval '1 second'),
            $13, $14,
            $11 + (($12::bigint + $15::bigint) * interval '1 second')
         )
         ON CONFLICT (host, normalized_repo_path) DO UPDATE SET
            provider = EXCLUDED.provider,
            repo_full_name = EXCLUDED.repo_full_name,
            status = EXCLUDED.status,
            external_repo_id = EXCLUDED.external_repo_id,
            default_branch = EXCLUDED.default_branch,
            clone_url = EXCLUDED.clone_url,
            web_url = EXCLUDED.web_url,
            etag = EXCLUDED.etag,
            last_modified = EXCLUDED.last_modified,
            checked_at = EXCLUDED.checked_at,
            expires_at = EXCLUDED.expires_at,
            stale_until = EXCLUDED.stale_until,
            references_json = EXCLUDED.references_json,
            source_mode = EXCLUDED.source_mode,
            last_http_status = NULL,
            last_error_code = NULL,
            updated_at = now()",
    )
    .bind(repository.host)
    .bind(normalized_repo_path)
    .bind(provider_name(probe.provider))
    .bind(&probe.repo_full_name)
    .bind(&probe.external_repo_id)
    .bind(&probe.default_branch)
    .bind(&probe.clone_url)
    .bind(&probe.web_url)
    .bind(&probe.etag)
    .bind(&probe.last_modified)
    .bind(checked_at)
    .bind(i64::from(ttl_secs))
    .bind(references)
    .bind(probe.git_protocol.source_mode())
    .bind(PUBLIC_PROBE_STALE_GRACE_SECS)
    .execute(pool)
    .await?;
    Ok(())
}

fn provider_name(provider: PublicScmProvider) -> &'static str {
    match provider {
        PublicScmProvider::GitHub => "github",
        PublicScmProvider::GitLab => "gitlab",
    }
}

/// Proves anonymous Git access and public provider identity before showing a repository for import.
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/integrations/public-scm/probe",
    tag = "public_scm",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    request_body = PublicScmProbeRequest,
    responses(
        (status = 200, description = "Public repository identity and reference inventory", body = PublicScmProbeResponse),
        (status = 400, description = "Invalid URL or organization setting", body = ApiErrorBody),
        (status = 403, description = "Organization SecurityLead role required", body = ApiErrorBody),
        (status = 404, description = "Organization or public repository not found", body = ApiErrorBody),
        (status = 409, description = "Public repository integration is disabled", body = ApiErrorBody),
        (status = 422, description = "Repository is not publicly accessible", body = ApiErrorBody),
        (status = 429, description = "Local pacing, a concurrent request, or provider rate limit; includes retry delay", body = ApiErrorBody),
        (status = 502, description = "Public SCM provider is temporarily unavailable", body = ApiErrorBody),
    )
)]
pub async fn probe_public_repository(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Json(payload): Json<PublicScmProbeRequest>,
) -> ApiResult<Json<PublicScmProbeResponse>> {
    if payload.url.trim().is_empty() || payload.url.len() > MAX_PUBLIC_REPOSITORY_URL_BYTES {
        return Err(ApiError::bad_request(
            "repository URL must be non-empty and at most 2048 bytes",
        ));
    }
    let repository =
        parse_public_repository_url(&payload.url).map_err(map_public_repository_url_error)?;
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::SecurityLead).await?;
    let settings = load_public_scm_settings(&state.pool, org.id).await?;

    let response = probe_public_repository_for_org(
        &state,
        org.id,
        &settings,
        &repository,
        payload.force_refresh,
    )
    .await?;
    Ok(Json(response))
}

async fn probe_public_repository_for_org(
    state: &AppState,
    organization_id: Uuid,
    settings: &PublicScmSettingsRow,
    repository: &PublicRepositoryUrl,
    force_refresh: bool,
) -> ApiResult<PublicScmProbeResponse> {
    let cache = load_public_repository_probe_cache(&state.pool, repository).await?;
    if !force_refresh {
        if let Some(cache) = cache.as_ref() {
            if cache_is_fresh(cache, settings.inventory_cache_ttl_secs, Utc::now()) {
                return public_probe_from_cache(cache, false);
            }
        }
    }
    let stale_cache = cache
        .as_ref()
        .filter(|row| row.status == "public" && row.stale_until > Utc::now())
        .cloned();
    let (token, scope) =
        load_public_scm_token(state, organization_id, settings, repository.provider).await?;
    let token_ref = token
        .as_ref()
        .map(|secret| {
            std::str::from_utf8(secret.as_slice())
                .map_err(|_| ApiError::internal("stored public SCM token is not valid UTF-8"))
        })
        .transpose()?;
    let api = PublicScmApiClient::new((*state.outbound_http).clone());
    let git = GitSmartHttpClient::new((*state.outbound_http).clone());

    let result = async {
        let metadata = fetch_public_repository_metadata(
            state,
            &api,
            repository,
            token_ref,
            scope,
            cache.as_ref(),
            RequestPriority::Interactive,
        )
        .await?;
        let inventory = fetch_public_git_inventory(&state.pool, &git, repository).await?;
        Ok::<_, ApiError>(assemble_public_repository_probe(
            repository, inventory, metadata,
        ))
    }
    .await;

    match result {
        Ok(probe) => {
            let checked_at = Utc::now();
            store_public_probe_cache(
                &state.pool,
                repository,
                &probe,
                settings.inventory_cache_ttl_secs,
                checked_at,
            )
            .await?;
            public_probe_response(probe, checked_at, settings.inventory_cache_ttl_secs)
        }
        Err(error) => {
            if !force_refresh
                && matches!(
                    error.status,
                    axum::http::StatusCode::TOO_MANY_REQUESTS
                        | axum::http::StatusCode::BAD_GATEWAY
                        | axum::http::StatusCode::SERVICE_UNAVAILABLE
                )
            {
                if let Some(cache) = stale_cache.as_ref() {
                    return public_probe_from_cache(cache, true);
                }
            }
            Err(error)
        }
    }
}

/// Imports a public repository and queues its initial scan after a fresh identity check.
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/integrations/public-scm/import",
    tag = "public_scm",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    request_body = ImportPublicRepositoryRequest,
    responses(
        (status = 201, description = "Public repository imported as a new project", body = ImportPublicRepositoryResponse),
        (status = 400, description = "Invalid repository URL or generated project name", body = ApiErrorBody),
        (status = 403, description = "Organization SecurityLead role required", body = ApiErrorBody),
        (status = 404, description = "Organization or public repository not found", body = ApiErrorBody),
        (status = 409, description = "Repository or project slug is already imported", body = ApiErrorBody),
        (status = 422, description = "Repository is not publicly accessible", body = ApiErrorBody),
        (status = 429, description = "Local pacing, a concurrent request, or provider rate limit; includes retry delay", body = ApiErrorBody),
        (status = 502, description = "Public SCM provider is temporarily unavailable", body = ApiErrorBody),
    )
)]
pub async fn import_public_repository(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Json(payload): Json<ImportPublicRepositoryRequest>,
) -> ApiResult<(StatusCode, Json<ImportPublicRepositoryResponse>)> {
    if payload.url.trim().is_empty() || payload.url.len() > MAX_PUBLIC_REPOSITORY_URL_BYTES {
        return Err(ApiError::bad_request(
            "repository URL must be non-empty and at most 2048 bytes",
        ));
    }
    let repository =
        parse_public_repository_url(&payload.url).map_err(map_public_repository_url_error)?;
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::SecurityLead).await?;
    let settings = load_public_scm_settings(&state.pool, org.id).await?;

    // The dialog already probes the URL before import. Reuse that result while it is fresh so an
    // anonymous import does not immediately spend the provider's shared request budget again.
    let probe =
        probe_public_repository_for_org(&state, org.id, &settings, &repository, false).await?;
    if probe.is_stale {
        return Err(ApiError::unprocessable(
            "stale_public_repository_probe",
            "a fresh provider identity check is required before importing",
        ));
    }
    if probe.default_branch.is_none() {
        return Err(ApiError::unprocessable(
            "public_repository_no_default_branch",
            "a public repository import requires a default branch for its initial server scan",
        ));
    }
    let (project, scan_job_id) = create_public_project_with_initial_scan(
        &state.pool,
        &org,
        session.user.id,
        &session.user.email,
        &probe,
        settings.max_active_scan_jobs,
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(ImportPublicRepositoryResponse {
            project,
            provider: probe.provider,
            external_repo_id: probe.external_repo_id,
            repo_full_name: probe.repo_full_name,
            scan_job_ids: vec![scan_job_id],
        }),
    ))
}

struct NewPublicProject {
    slug: String,
    name: String,
    default_branch: String,
    reference_inventory: Value,
    identity_lock_key: String,
}

fn prepare_public_project(
    organization_id: Uuid,
    probe: &PublicScmProbeResponse,
) -> ApiResult<NewPublicProject> {
    let repository_name = probe
        .repo_full_name
        .rsplit('/')
        .next()
        .filter(|name| !name.trim().is_empty())
        .ok_or_else(|| {
            ApiError::internal("public SCM probe returned an invalid repository path")
        })?;
    let slug = db::normalize_slug(&slugify_repository_name(repository_name), "project slug")?;
    let name = repository_name.trim();
    if name.len() > 128 {
        return Err(ApiError::bad_request(
            "project name must be at most 128 characters",
        ));
    }
    let reference_inventory =
        serde_json::to_value(&probe.references).map_err(ApiError::internal)?;
    let identity_lock_key =
        serde_json::to_string(&(organization_id, probe.provider, &probe.external_repo_id))
            .map_err(ApiError::internal)?;
    Ok(NewPublicProject {
        slug,
        name: name.to_string(),
        default_branch: probe.default_branch.clone().ok_or_else(|| {
            ApiError::unprocessable(
                "public_repository_no_default_branch",
                "a public repository import requires a default branch for its initial server scan",
            )
        })?,
        reference_inventory,
        identity_lock_key,
    })
}

fn slugify_repository_name(name: &str) -> String {
    let mut slug = String::new();
    for character in name.chars() {
        if character.is_ascii_alphanumeric() {
            slug.push(character.to_ascii_lowercase());
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches('-');
    let slug = slug
        .get(..slug.len().min(64))
        .unwrap_or(slug)
        .trim_end_matches('-');
    if slug.is_empty() {
        "project".to_string()
    } else {
        slug.to_string()
    }
}

#[cfg(test)]
async fn create_public_project(
    pool: &PgPool,
    organization: &crate::db::Organization,
    actor_user_id: Option<Uuid>,
    actor_label: &str,
    probe: &PublicScmProbeResponse,
) -> ApiResult<ProjectResponse> {
    let new_project = prepare_public_project(organization.id, probe)?;
    let (project, _) = persist_public_project(
        pool,
        organization,
        actor_user_id,
        actor_label,
        probe,
        &new_project,
        None,
    )
    .await?;
    hydrate_project(pool, organization, project).await
}

async fn create_public_project_with_initial_scan(
    pool: &PgPool,
    organization: &crate::db::Organization,
    actor_user_id: Uuid,
    actor_label: &str,
    probe: &PublicScmProbeResponse,
    max_active_scan_jobs: i16,
) -> ApiResult<(ProjectResponse, Uuid)> {
    let new_project = prepare_public_project(organization.id, probe)?;
    let (project, scan_job_id) = persist_public_project(
        pool,
        organization,
        Some(actor_user_id),
        actor_label,
        probe,
        &new_project,
        Some(max_active_scan_jobs),
    )
    .await?;
    let project = hydrate_project(pool, organization, project).await?;
    let scan_job_id = scan_job_id.ok_or_else(|| {
        ApiError::internal("public project import did not enqueue its initial scan")
    })?;
    Ok((project, scan_job_id))
}

async fn persist_public_project(
    pool: &PgPool,
    organization: &crate::db::Organization,
    actor_user_id: Option<Uuid>,
    actor_label: &str,
    probe: &PublicScmProbeResponse,
    new_project: &NewPublicProject,
    initial_scan_limit: Option<i16>,
) -> ApiResult<(ProjectRow, Option<Uuid>)> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(&new_project.identity_lock_key)
        .execute(&mut *tx)
        .await?;
    let slug_lock_key = format!("ephor-public-project-slug:{}", organization.id);
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(slug_lock_key)
        .execute(&mut *tx)
        .await?;
    let duplicate: Option<Uuid> = sqlx::query_scalar(
        "SELECT p.id
         FROM public_project_links l
         JOIN projects p ON p.id = l.project_id
         WHERE p.organization_id = $1
           AND l.host = $2
           AND l.external_repo_id = $3
           AND p.subpath IS NOT DISTINCT FROM $4
         LIMIT 1",
    )
    .bind(organization.id)
    .bind(probe_host(probe.provider))
    .bind(&probe.external_repo_id)
    .bind(Option::<String>::None)
    .fetch_optional(&mut *tx)
    .await?;
    if duplicate.is_some() {
        tx.rollback().await?;
        return Err(ApiError::conflict(
            "public repository is already imported for this organization and subpath",
        ));
    }

    let (project, slug) = loop {
        let slug = unique_public_project_slug(&mut tx, organization.id, &new_project.slug).await?;
        if let Some(project) =
            insert_public_project_tx(&mut tx, organization.id, probe, new_project, &slug).await?
        {
            break (project, slug);
        }
    };
    let scan_job_id = if let Some(max_active_scan_jobs) = initial_scan_limit {
        let requested_by = actor_user_id
            .ok_or_else(|| ApiError::internal("initial public scan requires an importing user"))?;
        Some(
            enqueue_public_import_scan_tx(
                &mut tx,
                organization.id,
                project.id,
                &new_project.default_branch,
                max_active_scan_jobs,
                requested_by,
            )
            .await?,
        )
    } else {
        None
    };
    let target_id = project.id.to_string();
    audit::record_event_tx(
        &mut tx,
        AuditEvent {
            organization_id: organization.id,
            actor_user_id,
            actor_label,
            action: "public_scm.project.imported",
            target_type: "project",
            target_id: Some(&target_id),
            metadata: json!({
                "slug": slug,
                "provider": provider_name(probe.provider),
                "external_repo_id": probe.external_repo_id,
                "repo_full_name": probe.repo_full_name,
                "default_branch": new_project.default_branch,
                "subpath": null,
                "reference_count": probe.references.len(),
            }),
        },
    )
    .await?;
    tx.commit().await?;
    Ok((project, scan_job_id))
}

async fn unique_public_project_slug(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: Uuid,
    base_slug: &str,
) -> ApiResult<String> {
    let mut suffix = 1_u64;
    loop {
        let candidate = if suffix == 1 {
            base_slug.to_string()
        } else {
            let suffix_text = format!("-{suffix}");
            let prefix_len = 64_usize.saturating_sub(suffix_text.len());
            let prefix = base_slug
                .get(..base_slug.len().min(prefix_len))
                .unwrap_or(base_slug)
                .trim_end_matches('-');
            format!("{prefix}{suffix_text}")
        };
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM projects
                WHERE organization_id = $1 AND slug = $2
             )",
        )
        .bind(organization_id)
        .bind(&candidate)
        .fetch_one(&mut **tx)
        .await?;
        if !exists {
            return Ok(candidate);
        }
        suffix = suffix
            .checked_add(1)
            .ok_or_else(|| ApiError::internal("failed to generate a unique public project slug"))?;
    }
}

async fn insert_public_project_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: Uuid,
    probe: &PublicScmProbeResponse,
    new_project: &NewPublicProject,
    slug: &str,
) -> ApiResult<Option<ProjectRow>> {
    let project: Option<ProjectRow> = sqlx::query_as(
        "INSERT INTO projects (
            organization_id, slug, name, subpath, default_branch,
            scm_provider, scm_external_repo_id, scm_repo_full_name
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (organization_id, slug) DO NOTHING
         RETURNING id, organization_id, slug, name, subpath, default_branch,
                   quality_gate_min_severity, security_gate_id, scm_provider,
                   scm_external_repo_id, scm_repo_full_name, created_at, updated_at",
    )
    .bind(organization_id)
    .bind(slug)
    .bind(&new_project.name)
    .bind(Option::<String>::None)
    .bind(&new_project.default_branch)
    .bind(provider_name(probe.provider))
    .bind(&probe.external_repo_id)
    .bind(&probe.repo_full_name)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(project) = project else {
        return Ok(None);
    };

    sqlx::query(
        "INSERT INTO tracked_branches (project_id, name, is_default)
         VALUES ($1, $2, TRUE)",
    )
    .bind(project.id)
    .bind(&new_project.default_branch)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO public_project_links (
            project_id, provider, host, repo_full_name, clone_url, web_url,
            external_repo_id, identity_status, last_identity_verified_at
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', $8)",
    )
    .bind(project.id)
    .bind(provider_name(probe.provider))
    .bind(probe_host(probe.provider))
    .bind(&probe.repo_full_name)
    .bind(&probe.clone_url)
    .bind(&probe.web_url)
    .bind(&probe.external_repo_id)
    .bind(probe.checked_at)
    .execute(&mut **tx)
    .await?;
    let stale_until = probe
        .expires_at
        .checked_add_signed(Duration::seconds(PUBLIC_PROBE_STALE_GRACE_SECS))
        .ok_or_else(|| ApiError::internal("public inventory cache expiry is out of range"))?;
    sqlx::query(
        "INSERT INTO remote_reference_inventory_cache (
            project_id, items_json, source_mode, fetched_at, expires_at,
            cache_status, stale_until
         )
         VALUES ($1, $2, 'git_smart_http', $3, $4, 'fresh', $5)",
    )
    .bind(project.id)
    .bind(&new_project.reference_inventory)
    .bind(probe.checked_at)
    .bind(probe.expires_at)
    .bind(stale_until)
    .execute(&mut **tx)
    .await?;
    Ok(Some(project))
}

fn probe_host(provider: PublicScmProvider) -> &'static str {
    match provider {
        PublicScmProvider::GitHub => "github.com",
        PublicScmProvider::GitLab => "gitlab.com",
    }
}

pub(crate) async fn refresh_public_repository_references(
    state: &AppState,
    organization_id: Uuid,
    provider: PublicScmProvider,
    web_url: &str,
) -> ApiResult<PublicScmProbeResponse> {
    let repository =
        parse_public_repository_url(web_url).map_err(map_public_repository_url_error)?;
    if repository.provider != provider {
        return Err(ApiError::internal(
            "public repository link provider does not match its stored URL",
        ));
    }
    let settings = load_public_scm_settings(&state.pool, organization_id).await?;
    probe_public_repository_for_org(state, organization_id, &settings, &repository, false).await
}

async fn load_public_scm_token(
    state: &AppState,
    organization_id: Uuid,
    settings: &PublicScmSettingsRow,
    provider: PublicScmProvider,
) -> ApiResult<(Option<Zeroizing<Vec<u8>>>, RateLimitScope)> {
    let (secret_id, owner_id, purpose) = match provider {
        PublicScmProvider::GitHub => (
            settings.github_token_secret_id,
            settings.github_token_owner_id,
            SECRET_PURPOSE_PUBLIC_SCM_GITHUB_TOKEN,
        ),
        PublicScmProvider::GitLab => (
            settings.gitlab_token_secret_id,
            settings.gitlab_token_owner_id,
            SECRET_PURPOSE_PUBLIC_SCM_GITLAB_TOKEN,
        ),
    };
    let Some(secret_id) = secret_id else {
        return Ok((None, RateLimitScope::Anonymous));
    };
    let owner_id = owner_id.ok_or_else(|| {
        ApiError::internal("configured public SCM token has no verified provider identity")
    })?;
    let keyring = require_keyring(state)?;
    let token = load_encrypted_secret(&state.pool, keyring, organization_id, purpose, secret_id)
        .await?
        .ok_or_else(|| ApiError::internal("configured public SCM token secret was not found"))?;
    Ok((Some(token), RateLimitScope::ProviderUser(owner_id)))
}

async fn fetch_public_git_inventory(
    pool: &PgPool,
    git: &GitSmartHttpClient,
    repository: &PublicRepositoryUrl,
) -> ApiResult<GitSmartHttpInventory> {
    let key = rate_limit_key(
        repository.provider,
        RateLimitScope::Anonymous,
        RateLimitChannel::Git,
    );
    let lease = acquire_public_request_lease(pool, key, PUBLIC_GIT_MIN_INTERVAL_SECS).await?;
    let response = git.list_references(&repository.clone_url).await;
    release_host_lease(pool, lease).await?;
    match response {
        Ok(inventory) => Ok(inventory),
        Err(GitSmartHttpError::NotPublic) => {
            store_negative_probe_cache(pool, repository, "not_public").await?;
            Err(ApiError::unprocessable(
                "public_repository_not_public",
                "repository is not publicly accessible",
            ))
        }
        Err(GitSmartHttpError::RateLimited { retry_after_secs }) => {
            let headers = RateLimitHeaders {
                retry_after_secs,
                ..RateLimitHeaders::default()
            };
            let retry_at = record_host_rate_limit(pool, key, 429, &headers).await?;
            Err(ApiError::public_scm_git_rate_limited(retry_delay_until(
                retry_at,
            )?))
        }
        Err(GitSmartHttpError::InvalidUrl) => {
            Err(ApiError::bad_request("invalid public Git clone URL"))
        }
        Err(error) => Err(ApiError::bad_gateway(error.to_string())),
    }
}

async fn fetch_public_repository_metadata(
    state: &AppState,
    api: &PublicScmApiClient,
    repository: &PublicRepositoryUrl,
    token: Option<&str>,
    scope: RateLimitScope,
    cache: Option<&PublicRepositoryProbeCacheRow>,
    priority: RequestPriority,
) -> ApiResult<PublicRepositoryMetadata> {
    let key = rate_limit_key(repository.provider, scope, RateLimitChannel::Api);
    let lease = acquire_public_api_request_lease(&state.pool, key, priority).await?;
    let etag = cache
        .filter(|row| row.status == "public")
        .and_then(|row| row.etag.as_deref());
    let response = api.get_repository_metadata(repository, token, etag).await;
    release_host_lease(&state.pool, lease).await?;

    match response {
        Ok(PublicScmApiJsonResponse::Fresh(metadata)) => {
            record_host_success(&state.pool, key, 200, &metadata.rate_limit).await?;
            Ok(metadata)
        }
        Ok(PublicScmApiJsonResponse::NotModified {
            rate_limit,
            etag,
            last_modified,
        }) => {
            record_host_success(&state.pool, key, 304, &rate_limit).await?;
            let cache = cache.filter(|row| row.status == "public").ok_or_else(|| {
                ApiError::internal("provider returned 304 without a public cache")
            })?;
            let external_repo_id = cache
                .external_repo_id
                .clone()
                .ok_or_else(|| ApiError::internal("public probe cache is missing repository ID"))?;
            Ok(PublicRepositoryMetadata {
                external_repo_id,
                repo_full_name: cache.repo_full_name.clone(),
                default_branch: cache.default_branch.clone(),
                web_url: repository.web_url.clone(),
                rate_limit,
                etag: etag.or_else(|| cache.etag.clone()),
                last_modified: last_modified.or_else(|| cache.last_modified.clone()),
            })
        }
        Err(PublicScmApiError::RateLimited {
            status, rate_limit, ..
        }) => {
            let retry_at = record_host_rate_limit(&state.pool, key, status, &rate_limit).await?;
            Err(ApiError::public_scm_provider_rate_limited(
                retry_delay_until(retry_at)?,
            ))
        }
        Err(error @ PublicScmApiError::NotFound) => {
            if token.is_none() {
                store_negative_probe_cache(&state.pool, repository, "not_found").await?;
            }
            Err(map_probe_api_error(error))
        }
        Err(error @ PublicScmApiError::NotPublic) => {
            if token.is_none() {
                store_negative_probe_cache(&state.pool, repository, "not_public").await?;
            }
            Err(map_probe_api_error(error))
        }
        Err(error) => Err(map_probe_api_error(error)),
    }
}

async fn active_public_scm_lease_retry_delay(
    pool: &PgPool,
    key: HostRateLimitKey,
) -> ApiResult<u64> {
    let retry_at = earliest_active_host_lease_expiry(pool, key)
        .await?
        .unwrap_or_else(|| Utc::now() + Duration::seconds(1));
    retry_delay_until(retry_at)
}

async fn acquire_public_request_lease(
    pool: &PgPool,
    key: HostRateLimitKey,
    min_interval_secs: u64,
) -> ApiResult<crate::integrations::rate_limit::HostRateLimitLease> {
    let Some(lease) = try_acquire_host_lease(pool, key, 1, PUBLIC_PROBE_LEASE_SECS).await? else {
        return Err(ApiError::public_scm_request_in_progress(
            active_public_scm_lease_retry_delay(pool, key).await?,
        ));
    };
    match reserve_host_request_with_reason(pool, key, min_interval_secs).await {
        Ok(None) => Ok(lease),
        Ok(Some(rejection)) => {
            release_host_lease(pool, lease).await?;
            let retry_after_secs = retry_delay_until(rejection.retry_at)?;
            Err(map_public_git_request_rejection(
                rejection.reason,
                retry_after_secs,
            ))
        }
        Err(error) => {
            release_host_lease(pool, lease).await?;
            Err(error.into())
        }
    }
}

async fn acquire_public_api_request_lease(
    pool: &PgPool,
    key: HostRateLimitKey,
    priority: RequestPriority,
) -> ApiResult<crate::integrations::rate_limit::HostRateLimitLease> {
    let Some(lease) = try_acquire_host_lease(pool, key, 1, PUBLIC_PROBE_LEASE_SECS).await? else {
        return Err(ApiError::public_scm_request_in_progress(
            active_public_scm_lease_retry_delay(pool, key).await?,
        ));
    };
    match reserve_host_api_request(pool, key, priority).await {
        Ok(None) => Ok(lease),
        Ok(Some(rejection)) => {
            release_host_lease(pool, lease).await?;
            let retry_after_secs = retry_delay_until(rejection.retry_at)?;
            Err(map_public_api_request_rejection(
                rejection.reason,
                retry_after_secs,
            ))
        }
        Err(error) => {
            release_host_lease(pool, lease).await?;
            Err(error.into())
        }
    }
}

fn rate_limit_key(
    provider: PublicScmProvider,
    scope: RateLimitScope,
    channel: RateLimitChannel,
) -> HostRateLimitKey {
    HostRateLimitKey {
        host: match provider {
            PublicScmProvider::GitHub => ScmRateLimitHost::GitHub,
            PublicScmProvider::GitLab => ScmRateLimitHost::GitLab,
        },
        scope,
        channel,
    }
}

fn retry_delay_until(retry_at: DateTime<Utc>) -> ApiResult<u64> {
    let milliseconds = (retry_at - Utc::now()).num_milliseconds().max(1);
    u64::try_from((milliseconds + 999) / 1000).map_err(ApiError::internal)
}

fn map_public_api_request_rejection(
    reason: RateLimitRejectionReason,
    retry_after_secs: u64,
) -> ApiError {
    match reason {
        RateLimitRejectionReason::ProviderCooldown => {
            ApiError::public_scm_provider_rate_limited(retry_after_secs)
        }
        RateLimitRejectionReason::LocalPacing | RateLimitRejectionReason::InteractiveReserve => {
            ApiError::public_scm_local_pacing(retry_after_secs)
        }
        RateLimitRejectionReason::ConcurrentRequest => {
            ApiError::public_scm_request_in_progress(retry_after_secs)
        }
        RateLimitRejectionReason::GitProviderRateLimited => {
            ApiError::public_scm_git_rate_limited(retry_after_secs)
        }
    }
}

fn map_public_git_request_rejection(
    reason: RateLimitRejectionReason,
    retry_after_secs: u64,
) -> ApiError {
    match reason {
        RateLimitRejectionReason::ProviderCooldown
        | RateLimitRejectionReason::GitProviderRateLimited => {
            ApiError::public_scm_git_rate_limited(retry_after_secs)
        }
        RateLimitRejectionReason::LocalPacing | RateLimitRejectionReason::InteractiveReserve => {
            ApiError::public_scm_local_pacing(retry_after_secs)
        }
        RateLimitRejectionReason::ConcurrentRequest => {
            ApiError::public_scm_request_in_progress(retry_after_secs)
        }
    }
}

fn map_public_repository_url_error(_: PublicRepositoryUrlError) -> ApiError {
    ApiError::bad_request("use a public github.com or gitlab.com repository URL")
}

fn map_probe_api_error(error: PublicScmApiError) -> ApiError {
    match error {
        PublicScmApiError::NotFound => ApiError::not_found("public repository not found"),
        PublicScmApiError::NotPublic => ApiError::unprocessable(
            "public_repository_not_public",
            "repository is not publicly accessible",
        ),
        error => map_public_scm_api_error(error),
    }
}

fn apply_public_scm_settings_values(
    payload: &UpdatePublicScmSettingsRequest,
    settings: &mut PublicScmSettingsRow,
) {
    if let Some(ttl) = payload.inventory_cache_ttl_secs {
        settings.inventory_cache_ttl_secs = ttl;
    }
    if let Some(limit) = payload.max_active_scan_jobs {
        settings.max_active_scan_jobs = limit;
    }
}

/// Updates the organization's public SCM settings and encrypted provider tokens.
#[utoipa::path(
    patch,
    path = "/api/v1/organizations/{org}/integrations/public-scm",
    tag = "public_scm",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    request_body = UpdatePublicScmSettingsRequest,
    responses(
        (status = 200, description = "Updated non-secret public SCM settings", body = PublicScmSettingsResponse),
        (status = 400, description = "Invalid settings or token payload", body = ApiErrorBody),
        (status = 403, description = "Organization Admin role required", body = ApiErrorBody),
        (status = 404, description = "Organization not found", body = ApiErrorBody),
        (status = 422, description = "Provider token could not be verified", body = ApiErrorBody),
        (status = 429, description = "Provider API verification was rate-limited; includes retry delay", body = ApiErrorBody),
        (status = 502, description = "Provider is temporarily unavailable", body = ApiErrorBody),
    )
)]
pub async fn patch_public_scm_settings(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Json(payload): Json<UpdatePublicScmSettingsRequest>,
) -> ApiResult<Json<PublicScmSettingsResponse>> {
    validate_settings_patch(&payload)?;
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let current = load_public_scm_settings(&state.pool, org.id).await?;
    let mut next = current.clone();
    apply_public_scm_settings_values(&payload, &mut next);

    let new_secrets = apply_public_scm_token_patch(&state, org.id, &payload, &mut next).await?;

    let result = persist_public_scm_settings(
        &state.pool,
        org.id,
        session.user.id,
        &session.user.email,
        &next,
        &payload,
    )
    .await;
    if let Err(error) = result {
        cleanup_public_scm_secrets(&state.pool, org.id, &new_secrets).await?;
        return Err(error.into());
    }

    let mut retired_secrets = Vec::new();
    if payload.github_token.is_some() || payload.clear_github_token {
        if let Some(id) = current.github_token_secret_id {
            retired_secrets.push((id, SECRET_PURPOSE_PUBLIC_SCM_GITHUB_TOKEN));
        }
    }
    if payload.gitlab_token.is_some() || payload.clear_gitlab_token {
        if let Some(id) = current.gitlab_token_secret_id {
            retired_secrets.push((id, SECRET_PURPOSE_PUBLIC_SCM_GITLAB_TOKEN));
        }
    }
    cleanup_public_scm_secrets(&state.pool, org.id, &retired_secrets).await?;

    let settings = load_public_scm_settings(&state.pool, org.id).await?;
    Ok(Json(
        build_public_scm_settings_response(&state.pool, &settings).await?,
    ))
}

async fn apply_public_scm_token_patch(
    state: &AppState,
    organization_id: Uuid,
    payload: &UpdatePublicScmSettingsRequest,
    settings: &mut PublicScmSettingsRow,
) -> ApiResult<Vec<(Uuid, &'static str)>> {
    let github_owner_id = if let Some(token) = payload.github_token.as_deref() {
        Some(verify_provider_token(state, PublicScmProvider::GitHub, token.trim()).await?)
    } else if payload.clear_github_token {
        None
    } else {
        settings.github_token_owner_id
    };
    let gitlab_owner_id = if let Some(token) = payload.gitlab_token.as_deref() {
        Some(verify_provider_token(state, PublicScmProvider::GitLab, token.trim()).await?)
    } else if payload.clear_gitlab_token {
        None
    } else {
        settings.gitlab_token_owner_id
    };
    let keyring = if payload.github_token.is_some() || payload.gitlab_token.is_some() {
        Some(require_keyring(state)?)
    } else {
        None
    };

    let mut new_secrets = Vec::new();
    if let Some(token) = payload.github_token.as_deref() {
        let keyring = keyring
            .ok_or_else(|| ApiError::internal("encryption keyring missing for public SCM token"))?;
        let id = store_encrypted_secret(
            &state.pool,
            keyring,
            organization_id,
            SECRET_PURPOSE_PUBLIC_SCM_GITHUB_TOKEN,
            token.trim().as_bytes(),
        )
        .await?;
        new_secrets.push((id, SECRET_PURPOSE_PUBLIC_SCM_GITHUB_TOKEN));
        settings.github_token_secret_id = Some(id);
    } else if payload.clear_github_token {
        settings.github_token_secret_id = None;
    }
    if let Some(token) = payload.gitlab_token.as_deref() {
        let keyring = keyring
            .ok_or_else(|| ApiError::internal("encryption keyring missing for public SCM token"))?;
        let id = match store_encrypted_secret(
            &state.pool,
            keyring,
            organization_id,
            SECRET_PURPOSE_PUBLIC_SCM_GITLAB_TOKEN,
            token.trim().as_bytes(),
        )
        .await
        {
            Ok(id) => id,
            Err(error) => {
                cleanup_public_scm_secrets(&state.pool, organization_id, &new_secrets).await?;
                return Err(error.into());
            }
        };
        new_secrets.push((id, SECRET_PURPOSE_PUBLIC_SCM_GITLAB_TOKEN));
        settings.gitlab_token_secret_id = Some(id);
    } else if payload.clear_gitlab_token {
        settings.gitlab_token_secret_id = None;
    }
    settings.github_token_owner_id = github_owner_id;
    settings.gitlab_token_owner_id = gitlab_owner_id;
    Ok(new_secrets)
}

async fn persist_public_scm_settings(
    pool: &PgPool,
    organization_id: Uuid,
    actor_user_id: Uuid,
    actor_label: &str,
    settings: &PublicScmSettingsRow,
    payload: &UpdatePublicScmSettingsRequest,
) -> Result<(), sqlx::Error> {
    let target_id = organization_id.to_string();
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO organization_public_scm_settings (
            organization_id, github_token_secret_id, github_token_owner_id,
            gitlab_token_secret_id, gitlab_token_owner_id,
            inventory_cache_ttl_secs, max_active_scan_jobs
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (organization_id) DO UPDATE SET
            github_token_secret_id = EXCLUDED.github_token_secret_id,
            github_token_owner_id = EXCLUDED.github_token_owner_id,
            gitlab_token_secret_id = EXCLUDED.gitlab_token_secret_id,
            gitlab_token_owner_id = EXCLUDED.gitlab_token_owner_id,
            inventory_cache_ttl_secs = EXCLUDED.inventory_cache_ttl_secs,
            max_active_scan_jobs = EXCLUDED.max_active_scan_jobs,
            updated_at = now()",
    )
    .bind(organization_id)
    .bind(settings.github_token_secret_id)
    .bind(settings.github_token_owner_id)
    .bind(settings.gitlab_token_secret_id)
    .bind(settings.gitlab_token_owner_id)
    .bind(settings.inventory_cache_ttl_secs)
    .bind(settings.max_active_scan_jobs)
    .execute(&mut *tx)
    .await?;
    audit::record_event_tx(
        &mut tx,
        AuditEvent {
            organization_id,
            actor_user_id: Some(actor_user_id),
            actor_label,
            action: "public_scm.settings.updated",
            target_type: "public_scm_settings",
            target_id: Some(&target_id),
            metadata: json!({
                "github_token_changed": payload.github_token.is_some() || payload.clear_github_token,
                "gitlab_token_changed": payload.gitlab_token.is_some() || payload.clear_gitlab_token,
                "inventory_cache_ttl_secs": settings.inventory_cache_ttl_secs,
                "max_active_scan_jobs": settings.max_active_scan_jobs,
            }),
        },
    )
    .await?;
    tx.commit().await
}

async fn verify_provider_token(
    state: &AppState,
    provider: PublicScmProvider,
    token: &str,
) -> ApiResult<i64> {
    let client = PublicScmApiClient::new((*state.outbound_http).clone());
    let anonymous_key = rate_limit_key(provider, RateLimitScope::Anonymous, RateLimitChannel::Api);
    let lease =
        acquire_public_api_request_lease(&state.pool, anonymous_key, RequestPriority::Interactive)
            .await?;
    let result = client.get_token_identity(provider, token).await;
    release_host_lease(&state.pool, lease).await?;
    let identity = match result {
        Ok(identity) => identity,
        Err(PublicScmApiError::RateLimited {
            status, rate_limit, ..
        }) => {
            let retry_at =
                record_host_rate_limit(&state.pool, anonymous_key, status, &rate_limit).await?;
            return Err(ApiError::public_scm_provider_rate_limited(
                retry_delay_until(retry_at)?,
            ));
        }
        Err(error) => return Err(map_public_scm_api_error(error)),
    };
    let key = rate_limit_key(
        provider,
        RateLimitScope::ProviderUser(identity.provider_user_id),
        RateLimitChannel::Api,
    );
    record_host_success(&state.pool, key, 200, &identity.rate_limit).await?;
    let _next_request_slot =
        reserve_host_api_request(&state.pool, key, RequestPriority::Interactive).await?;
    Ok(identity.provider_user_id)
}

fn map_public_scm_api_error(error: PublicScmApiError) -> ApiError {
    match error {
        PublicScmApiError::RateLimited { rate_limit, .. } => {
            ApiError::public_scm_provider_rate_limited(rate_limit_delay_secs(
                &rate_limit,
                Utc::now(),
                1,
            ))
        }
        error @ (PublicScmApiError::InvalidCredentials
        | PublicScmApiError::PermissionDenied
        | PublicScmApiError::NotFound
        | PublicScmApiError::NotPublic) => {
            ApiError::unprocessable("invalid_public_scm_token", error.to_string())
        }
        PublicScmApiError::Redirect
        | PublicScmApiError::InvalidResponse
        | PublicScmApiError::Transient => {
            ApiError::bad_gateway("public SCM provider could not verify the token")
        }
    }
}

fn require_keyring(state: &AppState) -> ApiResult<&KeyRing> {
    state
        .keyring
        .as_deref()
        .ok_or_else(|| ApiError::internal("encryption keyring missing for public SCM token"))
}

async fn cleanup_public_scm_secrets(
    pool: &PgPool,
    organization_id: Uuid,
    secrets: &[(Uuid, &'static str)],
) -> ApiResult<()> {
    for (id, purpose) in secrets {
        delete_encrypted_secret(pool, organization_id, purpose, *id).await?;
    }
    Ok(())
}

impl std::fmt::Debug for UpdatePublicScmSettingsRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("UpdatePublicScmSettingsRequest")
            .field(
                "github_token",
                &self.github_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("clear_github_token", &self.clear_github_token)
            .field(
                "gitlab_token",
                &self.gitlab_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("clear_gitlab_token", &self.clear_gitlab_token)
            .field("inventory_cache_ttl_secs", &self.inventory_cache_ttl_secs)
            .field("max_active_scan_jobs", &self.max_active_scan_jobs)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        apply_public_scm_settings_values, cache_is_fresh, create_public_project,
        create_public_project_with_initial_scan, map_public_api_request_rejection,
        map_public_git_request_rejection, validate_settings_patch, PublicRepositoryProbeCacheRow,
        PublicScmProbeResponse, PublicScmProvider, PublicScmSettingsRow,
        UpdatePublicScmSettingsRequest,
    };
    use crate::error::ApiResult;
    use crate::integrations::rate_limit::RateLimitRejectionReason;
    use crate::integrations::RemoteGitReference;
    use chrono::{Duration, Utc};
    use serde_json::json;
    use sqlx::PgPool;
    use uuid::Uuid;

    fn request(value: serde_json::Value) -> UpdatePublicScmSettingsRequest {
        serde_json::from_value(value).expect("deserialize public SCM settings patch")
    }

    #[test]
    fn settings_patch_requires_a_change_and_rejects_invalid_limits() {
        assert!(validate_settings_patch(&request(json!({}))).is_err());
        assert!(
            validate_settings_patch(&request(json!({"inventory_cache_ttl_secs": 59}))).is_err()
        );
        assert!(validate_settings_patch(&request(json!({"max_active_scan_jobs": 5}))).is_err());
        assert!(validate_settings_patch(&request(json!({"github_token": "  "}))).is_err());
    }

    #[test]
    fn settings_patch_accepts_unlimited_public_scan_jobs() {
        assert!(validate_settings_patch(&request(json!({"max_active_scan_jobs": 0}))).is_ok());
    }

    #[test]
    fn public_scm_request_rejections_map_to_distinct_api_error_codes() {
        assert_eq!(
            map_public_api_request_rejection(RateLimitRejectionReason::LocalPacing, 5).code,
            "public_scm_local_pacing"
        );
        assert_eq!(
            map_public_api_request_rejection(RateLimitRejectionReason::ProviderCooldown, 5).code,
            "public_scm_provider_rate_limited"
        );
        assert_eq!(
            map_public_api_request_rejection(RateLimitRejectionReason::ConcurrentRequest, 5).code,
            "public_scm_request_in_progress"
        );
        assert_eq!(
            map_public_git_request_rejection(RateLimitRejectionReason::ProviderCooldown, 5).code,
            "public_scm_git_rate_limited"
        );
    }

    #[test]
    fn settings_patch_rejects_simultaneous_token_replacement_and_clear() {
        let payload = request(json!({
            "github_token": "ghp_test_token",
            "clear_github_token": true
        }));
        assert!(validate_settings_patch(&payload).is_err());
    }

    #[test]
    fn settings_request_debug_redacts_provider_tokens() {
        let token = "ghp_sensitive_test_value";
        let payload = request(json!({"github_token": token}));
        let debug = format!("{payload:?}");

        assert!(!debug.contains(token));
        assert!(debug.contains("[REDACTED]"));
    }

    #[test]
    fn probe_freshness_respects_the_requesting_organizations_cache_ttl() {
        let now = Utc::now();
        let cache = PublicRepositoryProbeCacheRow {
            provider: "github".to_string(),
            repo_full_name: "octo/ephor".to_string(),
            status: "public".to_string(),
            external_repo_id: Some("12345".to_string()),
            default_branch: Some("main".to_string()),
            clone_url: Some("https://github.com/octo/ephor.git".to_string()),
            web_url: Some("https://github.com/octo/ephor".to_string()),
            etag: None,
            last_modified: None,
            references_json: json!([]),
            source_mode: "git_smart_http_v2".to_string(),
            checked_at: now - Duration::seconds(30),
            expires_at: now + Duration::seconds(3600),
            stale_until: now + Duration::hours(24),
        };

        assert!(cache_is_fresh(&cache, 60, now));
        assert!(!cache_is_fresh(&cache, 20, now));
    }

    #[tokio::test]
    async fn public_project_without_settings_is_scan_eligible_and_unlimited_by_default() {
        let Some(db) = crate::test_harness::TestDb::with_migrations().await else {
            return;
        };
        let organization = crate::db::bootstrap_default_organization(
            db.pool(),
            "public-import-test",
            "Public import test",
        )
        .await
        .expect("bootstrap public import test organization");
        let probe = public_repository_fixture();
        let project = create_public_project(db.pool(), &organization, None, "test", &probe)
            .await
            .expect("create project and immutable public SCM link");
        assert_eq!(project.slug, "ephor");
        assert_eq!(project.default_branch, "main");
        assert_eq!(project.tracked_branches.len(), 1);
        assert_eq!(project.scm_external_repo_id.as_deref(), Some("12345"));
        assert!(project.server_scan_eligible);

        assert_public_link_and_inventory(db.pool(), project.id).await;
        assert_public_scan_jobs_are_unlimited_by_default(
            db.pool(),
            &organization,
            project.id,
            &probe,
        )
        .await;

        let duplicate = create_public_project(db.pool(), &organization, None, "test", &probe).await;
        assert!(
            duplicate.is_err(),
            "same provider identity must not import twice"
        );

        db.cleanup().await;
    }

    #[tokio::test]
    async fn public_import_always_queues_initial_scan_with_the_project() {
        let Some(db) = crate::test_harness::TestDb::with_migrations().await else {
            return;
        };
        let organization = crate::db::bootstrap_default_organization(
            db.pool(),
            "public-import-scan-test",
            "Public import scan test",
        )
        .await
        .expect("bootstrap public import scan test organization");
        sqlx::query(
            "INSERT INTO organization_public_scm_settings (
                organization_id, max_active_scan_jobs
             )
             VALUES ($1, 1)",
        )
        .bind(organization.id)
        .execute(db.pool())
        .await
        .expect("enable public scanning for the test organization");
        let user = crate::auth::bootstrap_admin_user(
            db.pool(),
            organization.id,
            "public-import-scan-admin@ephor.local",
            "Public-Import-Scan-Admin-86!",
            "Public Import Scan Admin",
            false,
        )
        .await
        .expect("bootstrap public import scan admin");
        let probe = public_repository_fixture();
        let (project, scan_job_id) = create_public_project_with_initial_scan(
            db.pool(),
            &organization,
            user.id,
            &user.email,
            &probe,
            1,
        )
        .await
        .expect("create project and enqueue its initial scan");
        assert!(project.server_scan_eligible);
        let job: (String, String, String, Option<Uuid>) = sqlx::query_as(
            "SELECT trigger_kind, ref_kind, ref_short_name, requested_by
             FROM scan_jobs WHERE id = $1",
        )
        .bind(scan_job_id)
        .fetch_one(db.pool())
        .await
        .expect("read initial public ScanJob");
        assert_eq!(job.0, "import");
        assert_eq!(job.1, "branch");
        assert_eq!(job.2, "main");
        assert_eq!(job.3, Some(user.id));

        db.cleanup().await;
    }

    fn public_repository_fixture() -> PublicScmProbeResponse {
        let now = Utc::now();
        PublicScmProbeResponse {
            provider: PublicScmProvider::GitHub,
            repo_full_name: "octo/ephor".to_string(),
            external_repo_id: "12345".to_string(),
            web_url: "https://github.com/octo/ephor".to_string(),
            clone_url: "https://github.com/octo/ephor.git".to_string(),
            default_branch: Some("main".to_string()),
            references: vec![RemoteGitReference {
                name: "main".to_string(),
                kind: crate::git_refs::GitRefKind::Branch,
                last_activity_at: None,
            }],
            source_mode: "git_smart_http_v2".to_string(),
            is_cached: false,
            is_stale: false,
            checked_at: now,
            expires_at: now + Duration::minutes(10),
        }
    }

    async fn assert_public_link_and_inventory(pool: &PgPool, project_id: Uuid) {
        let link: (String, String, String, String, String) = sqlx::query_as(
            "SELECT provider, host, repo_full_name, external_repo_id, identity_status
             FROM public_project_links WHERE project_id = $1",
        )
        .bind(project_id)
        .fetch_one(pool)
        .await
        .expect("read imported public repository link");
        assert_eq!(
            link,
            (
                "github".to_string(),
                "github.com".to_string(),
                "octo/ephor".to_string(),
                "12345".to_string(),
                "active".to_string(),
            )
        );

        let inventory_source: String = sqlx::query_scalar(
            "SELECT source_mode FROM remote_reference_inventory_cache WHERE project_id = $1",
        )
        .bind(project_id)
        .fetch_one(pool)
        .await
        .expect("read imported reference inventory cache");
        assert_eq!(inventory_source, "git_smart_http");
    }

    async fn assert_public_scan_jobs_are_unlimited_by_default(
        pool: &PgPool,
        organization: &crate::db::Organization,
        project_id: Uuid,
        probe: &PublicScmProbeResponse,
    ) {
        let scan = create_test_public_scan_job(pool, organization.id, project_id)
            .await
            .expect("queue a public ScanJob under the organization limit");
        assert!(scan.created);
        let deduplicated = create_test_public_scan_job(pool, organization.id, project_id)
            .await
            .expect("deduplicate an already active public ScanJob");
        assert!(!deduplicated.created);

        let mut secondary_probe = probe.clone();
        secondary_probe.repo_full_name = "octo/ephor-secondary".to_string();
        secondary_probe.external_repo_id = "12346".to_string();
        secondary_probe.web_url = "https://github.com/octo/ephor-secondary".to_string();
        secondary_probe.clone_url = "https://github.com/octo/ephor-secondary.git".to_string();
        let secondary_project =
            create_public_project(pool, organization, None, "test", &secondary_probe)
                .await
                .expect("import another public repository");
        let secondary_scan =
            create_test_public_scan_job(pool, organization.id, secondary_project.id)
                .await
                .expect("queue a second public ScanJob without a default organization cap");
        assert!(secondary_scan.created);
    }

    #[test]
    fn settings_patch_preserves_unspecified_defaults() {
        let payload = request(json!({"inventory_cache_ttl_secs": 3600}));
        let mut settings = PublicScmSettingsRow::default();

        apply_public_scm_settings_values(&payload, &mut settings);

        assert_eq!(settings.inventory_cache_ttl_secs, 3600);
        assert_eq!(settings.max_active_scan_jobs, 0);
    }

    async fn create_test_public_scan_job(
        pool: &PgPool,
        organization_id: Uuid,
        project_id: Uuid,
    ) -> ApiResult<crate::scanner::EnqueueScanJobOutcome> {
        crate::scanner::create_or_deduplicate_scan_job(
            pool,
            organization_id,
            project_id,
            None,
            crate::scanner::ScanJobTrigger::Manual,
            crate::git_refs::GitRefKind::Branch,
            "main",
            &ephor_core::model::Pillar::all(),
            None,
        )
        .await
    }
}
