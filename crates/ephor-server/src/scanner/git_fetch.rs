//! Hardened, ephemeral, full-history Git repository fetcher for `--role scanner` (ADR 0008).

use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use sqlx::PgPool;
use tokio::process::Command;
use tokio_util::sync::CancellationToken;
use url::{Host, Url};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::load_encrypted_secret;
use crate::git_refs::GitRefKind;
use crate::integrations::github::client::GitHubApiClient;
use crate::integrations::github::GitHubInstallationRow;
use crate::integrations::gitlab::models::GitLabConnectionRow;
use crate::integrations::gitlab::SECRET_PURPOSE_GITLAB_TOKEN;
use crate::integrations::public_scm::{
    parse_public_repository_url, PublicRepositoryUrl, PublicScmApiClient, PublicScmApiError,
    PublicScmApiJsonResponse, PublicScmProvider, SECRET_PURPOSE_PUBLIC_SCM_GITHUB_TOKEN,
    SECRET_PURPOSE_PUBLIC_SCM_GITLAB_TOKEN,
};
use crate::integrations::rate_limit::{
    earliest_active_host_lease_expiry, record_host_rate_limit, record_host_success,
    release_host_lease, renew_host_lease, reserve_host_api_request,
    reserve_host_request_with_reason, try_acquire_host_lease, HostRateLimitKey, HostRateLimitLease,
    RateLimitChannel, RateLimitHeaders, RateLimitRejectionReason, RateLimitScope, RequestPriority,
    ScmRateLimitHost, PUBLIC_GIT_MIN_INTERVAL_SECS,
};
use crate::net::{OutboundHttpClient, ProxyMode, SsrfPolicy};
use crate::scanner::ScannerContext;

const MAX_GIT_PIPE_CAPTURE_BYTES: usize = 256 * 1024;

/// Structured failure returned by [`fetch_repo_reference`].
#[derive(Debug, Clone)]
pub enum GitFetchError {
    Cancelled,
    QuotaExceeded(String),
    RateLimited {
        retry_at: DateTime<Utc>,
        reason: String,
    },
    Transient(String),
    Failed(String),
}

impl fmt::Display for GitFetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("ScanJob annulé pendant le fetch Git."),
            Self::QuotaExceeded(msg) | Self::Failed(msg) => f.write_str(msg),
            Self::RateLimited { reason, .. } | Self::Transient(reason) => f.write_str(reason),
        }
    }
}

impl From<String> for GitFetchError {
    fn from(reason: String) -> Self {
        Self::Failed(reason)
    }
}

static WORKSPACE_SEQ: AtomicU64 = AtomicU64::new(0);

/// RAII temporary workspace that guarantees unconditional deletion of cloned code and temp CA files.
#[derive(Debug)]
pub struct TempWorkspace {
    root: PathBuf,
    repo_dir: PathBuf,
    ca_bundle_path: Option<PathBuf>,
}

impl TempWorkspace {
    /// Creates a fresh isolated temporary workspace directory for a single `ScanJob`.
    pub fn create(base_dir: Option<&Path>, job_id: Uuid) -> Result<Self, String> {
        let parent = base_dir.map_or_else(std::env::temp_dir, Path::to_path_buf);
        let seq = WORKSPACE_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = parent.join(format!("ephor-scan-{}-{seq}", job_id.simple()));
        let repo_dir = root.join("repo");
        fs::create_dir_all(&repo_dir)
            .map_err(|err| format!("failed to create ephemeral scan workspace: {err}"))?;
        Ok(Self {
            root,
            repo_dir,
            ca_bundle_path: None,
        })
    }

    /// Root directory of this ephemeral workspace.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Cloned Git working tree directory.
    pub fn repo_dir(&self) -> &Path {
        &self.repo_dir
    }

    /// Writes a temporary combined PEM CA bundle inside the workspace for `GIT_SSL_CAINFO`.
    pub fn write_ca_bundle(&mut self, pem_bytes: &[u8]) -> Result<PathBuf, String> {
        let path = self.root.join("ca-bundle.pem");
        fs::write(&path, pem_bytes)
            .map_err(|err| format!("failed to write temporary CA bundle: {err}"))?;
        self.ca_bundle_path = Some(path.clone());
        Ok(path)
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        remove_dir_force(&self.root);
    }
}

fn remove_dir_force(dir: &Path) {
    if !dir.exists() {
        return;
    }
    let mut last_err = None;
    for attempt in 0..30 {
        clear_readonly_recursive(dir);
        match fs::remove_dir_all(dir) {
            Ok(()) => return,
            Err(err) => {
                if !dir.exists() {
                    return;
                }
                last_err = Some(err);
            }
        }
        if attempt < 29 {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    if let Some(err) = last_err {
        tracing::warn!(path = %dir.display(), error = %err, "failed removing ephemeral workspace");
    }
}

async fn kill_child_tree(child: &mut tokio::process::Child) {
    #[cfg(windows)]
    if let Some(pid) = child.id() {
        let _ = Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }
    let _ = child.kill().await;
}

fn clear_readonly_recursive(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = if meta.is_dir() { 0o700 } else { 0o600 };
                perms.set_mode(mode);
            }
            #[cfg(not(unix))]
            {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
            }
            let _ = fs::set_permissions(path, perms);
        }
        if meta.is_dir() {
            if let Ok(entries) = fs::read_dir(path) {
                for entry in entries.flatten() {
                    clear_readonly_recursive(&entry.path());
                }
            }
        }
    }
}

/// Resolved SCM clone target and ephemeral credentials for a linked `Project`.
pub struct ScmGitTarget {
    /// Canonical HTTPS (or test loopback HTTP) repository clone URL without embedded credentials.
    pub clone_url: String,
    /// Optional relative monorepo subpath configured on the `Project`.
    pub subpath: Option<String>,
    /// Ephemeral SCM credentials; `None` means anonymous public Git access.
    pub auth: Option<GitBasicAuth>,
    /// Public cloud provider; set only for anonymous public repository targets.
    public_provider: Option<PublicScmProvider>,
    /// Optional combined PEM CA bundle (global CA + per-integration private CA).
    pub ca_pem: Option<Vec<u8>>,
}

/// Ephemeral HTTP Basic credentials used only for the Git fetch process.
pub struct GitBasicAuth {
    username: String,
    secret: Zeroizing<String>,
}

impl GitBasicAuth {
    fn new(username: impl Into<String>, secret: Zeroizing<String>) -> Self {
        Self {
            username: username.into(),
            secret,
        }
    }
}

impl fmt::Debug for GitBasicAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GitBasicAuth")
            .field("username", &self.username)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for ScmGitTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScmGitTarget")
            .field("clone_url", &self.clone_url)
            .field("subpath", &self.subpath)
            .field("has_auth", &self.auth.is_some())
            .field("public_provider", &self.public_provider)
            .field("has_ca_pem", &self.ca_pem.is_some())
            .finish()
    }
}

impl ScmGitTarget {
    fn anonymous_public(
        provider: PublicScmProvider,
        clone_url: String,
        subpath: Option<String>,
        ca_pem: Option<Vec<u8>>,
    ) -> Self {
        Self {
            clone_url,
            subpath,
            auth: None,
            public_provider: Some(provider),
            ca_pem,
        }
    }
}

/// Result of a hardened Git fetch ready to be scanned by `ephor-core`.
#[derive(Debug)]
pub struct FetchedWorkspace {
    /// Ephemeral workspace guard (deleted automatically when dropped).
    pub workspace: TempWorkspace,
    /// Target directory to pass to `ephor-core` (`repo_dir` or validated `repo_dir/subpath`).
    pub scan_target: PathBuf,
    /// Resolved 40-char commit SHA of the fetched canonical reference.
    pub commit_sha: String,
    /// Total workspace size measured after fetch (bytes).
    pub workspace_bytes: u64,
}

/// Resolves the SCM repository clone URL, ephemeral credentials, and private CA bundle for `project_id`.
#[allow(clippy::too_many_lines)]
pub async fn resolve_scm_git_target(
    pool: &PgPool,
    ctx: &ScannerContext,
    organization_id: Uuid,
    project_id: Uuid,
) -> Result<ScmGitTarget, GitFetchError> {
    let subpath: Option<String> =
        sqlx::query_scalar("SELECT subpath FROM projects WHERE id = $1 AND organization_id = $2")
            .bind(project_id)
            .bind(organization_id)
            .fetch_optional(pool)
            .await
            .map_err(|err| format!("failed loading project metadata: {err}"))?
            .flatten();

    let gitlab_link: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT connection_id, path_with_namespace
         FROM gitlab_project_links
         WHERE project_id = $1",
    )
    .bind(project_id)
    .fetch_optional(pool)
    .await
    .map_err(|err| format!("failed querying gitlab_project_links: {err}"))?;

    if let Some((connection_id, path_with_namespace)) = gitlab_link {
        let conn: GitLabConnectionRow = sqlx::query_as(
            "SELECT id, organization_id, display_name, base_url, auth_kind,
                    token_secret_id, webhook_secret_id, extra_ca_pem,
                    oidc_issuer_url, oidc_audience, pinned_jwks_json,
                    auto_provision_enabled, allowed_namespace_ids_json,
                    server_scan_enabled, created_at, updated_at
             FROM gitlab_connections
             WHERE id = $1 AND organization_id = $2",
        )
        .bind(connection_id)
        .bind(organization_id)
        .fetch_optional(pool)
        .await
        .map_err(|err| format!("failed loading GitLab connection: {err}"))?
        .ok_or_else(|| "GitLab connection no longer exists".to_string())?;

        if !conn.server_scan_enabled {
            return Err(
                "L’analyse côté serveur est désactivée sur la connexion GitLab associée."
                    .to_string()
                    .into(),
            );
        }

        let keyring = ctx
            .keyring
            .as_deref()
            .ok_or_else(|| "encryption keyring not configured on scanner worker".to_string())?;
        let decrypted = load_encrypted_secret(
            pool,
            keyring,
            organization_id,
            SECRET_PURPOSE_GITLAB_TOKEN,
            conn.token_secret_id,
        )
        .await
        .map_err(|err| format!("failed loading GitLab bot token: {err}"))?
        .ok_or_else(|| "GitLab bot token secret missing".to_string())?;
        let token = Zeroizing::new(
            String::from_utf8(decrypted.to_vec())
                .map_err(|_| "decrypted GitLab token is not valid UTF-8".to_string())?,
        );

        let clean_path = path_with_namespace
            .trim()
            .trim_start_matches('/')
            .trim_end_matches(".git");
        let clone_url = format!("{}/{clean_path}.git", conn.base_url.trim_end_matches('/'));
        let ca_pem = build_combined_ca_pem(
            ctx.outbound_http_base.extra_ca_certs_path.as_deref(),
            &ctx.outbound_http_base.extra_ca_certs_pem,
            conn.extra_ca_pem.as_deref(),
        )?;

        return Ok(ScmGitTarget {
            clone_url,
            subpath,
            auth: Some(GitBasicAuth::new("oauth2", token)),
            public_provider: None,
            ca_pem,
        });
    }

    let github_link: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT installation_id, repo_full_name
         FROM github_project_links
         WHERE project_id = $1",
    )
    .bind(project_id)
    .fetch_optional(pool)
    .await
    .map_err(|err| format!("failed querying github_project_links: {err}"))?;

    if let Some((installation_uuid, repo_full_name)) = github_link {
        let inst: GitHubInstallationRow = sqlx::query_as(
            "SELECT id, organization_id, name, app_id, client_id, installation_id, api_base_url,
                    private_key_secret_id, webhook_secret_id, custom_ca_pem,
                    oidc_issuer_url, oidc_audience, pinned_jwks_json, oidc_allowed_owner_id,
                    auto_provision_enabled, server_scan_enabled,
                    created_at, updated_at
             FROM github_installations
             WHERE id = $1 AND organization_id = $2",
        )
        .bind(installation_uuid)
        .bind(organization_id)
        .fetch_optional(pool)
        .await
        .map_err(|err| format!("failed loading GitHub installation: {err}"))?
        .ok_or_else(|| "GitHub installation no longer exists".to_string())?;

        if !inst.server_scan_enabled {
            return Err(
                "L’analyse côté serveur est désactivée sur l’installation GitHub associée."
                    .to_string()
                    .into(),
            );
        }

        let http = ctx
            .github
            .build_http_client(inst.custom_ca_pem.as_deref())
            .map_err(|err| format!("GitHub HTTP client error: {err}"))?;
        let api = GitHubApiClient::new(&inst.api_base_url, http);
        let iat = ctx
            .github
            .get_installation_token(pool, &inst, &api)
            .await
            .map_err(|err| format!("failed exchanging GitHub Installation Access Token: {err}"))?;

        let clone_url = derive_github_clone_url(&inst.api_base_url, &repo_full_name)?;
        let ca_pem = build_combined_ca_pem(
            ctx.outbound_http_base.extra_ca_certs_path.as_deref(),
            &ctx.outbound_http_base.extra_ca_certs_pem,
            inst.custom_ca_pem.as_deref(),
        )?;

        return Ok(ScmGitTarget {
            clone_url,
            subpath,
            auth: Some(GitBasicAuth::new("x-access-token", iat)),
            public_provider: None,
            ca_pem,
        });
    }

    let public_link: Option<(String, String, String, String, String, String, String)> =
        sqlx::query_as(
            "SELECT provider, host, repo_full_name, clone_url, web_url,
                    external_repo_id, identity_status
             FROM public_project_links
             WHERE project_id = $1",
        )
        .bind(project_id)
        .fetch_optional(pool)
        .await
        .map_err(|err| format!("failed querying public_project_links: {err}"))?;
    if let Some((provider, host, repo_full_name, clone_url, web_url, external_repo_id, status)) =
        public_link
    {
        return resolve_public_scm_target(
            pool,
            ctx,
            organization_id,
            project_id,
            subpath,
            &provider,
            &host,
            &repo_full_name,
            &clone_url,
            &web_url,
            &external_repo_id,
            &status,
        )
        .await;
    }

    Err(
        "Project is not linked to a GitLab, GitHub, or public SCM repository"
            .to_string()
            .into(),
    )
}

#[allow(clippy::too_many_arguments)]
async fn resolve_public_scm_target(
    pool: &PgPool,
    ctx: &ScannerContext,
    organization_id: Uuid,
    project_id: Uuid,
    subpath: Option<String>,
    provider_name: &str,
    host: &str,
    repo_full_name: &str,
    stored_clone_url: &str,
    web_url: &str,
    external_repo_id: &str,
    identity_status: &str,
) -> Result<ScmGitTarget, GitFetchError> {
    if identity_status != "active" {
        return Err(GitFetchError::Failed(
            "public repository identity must be confirmed before scanning".to_string(),
        ));
    }
    let provider = match provider_name {
        "github" => PublicScmProvider::GitHub,
        "gitlab" => PublicScmProvider::GitLab,
        _ => {
            return Err(GitFetchError::Failed(
                "unknown public SCM provider".to_string(),
            ))
        }
    };
    let repository = parse_public_repository_url(web_url)
        .map_err(|error| GitFetchError::Failed(error.to_string()))?;
    if repository.provider != provider
        || repository.host != host
        || !repository
            .repo_full_name
            .eq_ignore_ascii_case(repo_full_name)
        || repository.clone_url != stored_clone_url
    {
        mark_public_repository_identity_status(pool, project_id, "needs_confirmation").await?;
        return Err(GitFetchError::Failed(
            "stored public repository URL or provider identity does not match".to_string(),
        ));
    }

    revalidate_public_repository_identity(
        pool,
        ctx,
        organization_id,
        project_id,
        provider,
        &repository,
        external_repo_id,
    )
    .await?;
    let ca_pem = build_combined_ca_pem(
        ctx.outbound_http_base.extra_ca_certs_path.as_deref(),
        &ctx.outbound_http_base.extra_ca_certs_pem,
        None,
    )?;
    Ok(ScmGitTarget::anonymous_public(
        provider,
        repository.clone_url,
        subpath,
        ca_pem,
    ))
}

#[derive(Debug, Default, sqlx::FromRow)]
struct PublicScmScannerSettings {
    github_token_secret: Option<Uuid>,
    github_token_owner: Option<i64>,
    gitlab_token_secret: Option<Uuid>,
    gitlab_token_owner: Option<i64>,
}

struct PublicScmMetadataScanRequest<'a> {
    project_id: Uuid,
    provider: PublicScmProvider,
    scope: RateLimitScope,
    repository: &'a PublicRepositoryUrl,
    expected_external_repo_id: &'a str,
    token: Option<&'a str>,
}

async fn revalidate_public_repository_identity(
    pool: &PgPool,
    ctx: &ScannerContext,
    organization_id: Uuid,
    project_id: Uuid,
    provider: PublicScmProvider,
    repository: &PublicRepositoryUrl,
    expected_external_repo_id: &str,
) -> Result<(), GitFetchError> {
    let settings = load_public_scm_scanner_settings(pool, organization_id).await?;
    let (token, scope) =
        load_public_scm_api_token(pool, ctx, organization_id, provider, &settings).await?;
    let response = fetch_public_scm_metadata_for_scan(
        pool,
        ctx,
        PublicScmMetadataScanRequest {
            project_id,
            provider,
            scope,
            repository,
            expected_external_repo_id,
            token: token.as_deref().map(String::as_str),
        },
    )
    .await?;

    match response {
        PublicScmApiJsonResponse::Fresh(metadata) => {
            if metadata.external_repo_id != expected_external_repo_id {
                mark_public_repository_identity_status(pool, project_id, "needs_confirmation")
                    .await?;
                return Err(GitFetchError::Failed(
                    "public repository immutable identity changed; confirm the link again"
                        .to_string(),
                ));
            }
            update_public_repository_probe_validators(
                pool,
                repository,
                expected_external_repo_id,
                metadata.etag.as_deref(),
                metadata.last_modified.as_deref(),
                false,
            )
            .await?;
        }
        PublicScmApiJsonResponse::NotModified {
            etag,
            last_modified,
            ..
        } => {
            update_public_repository_probe_validators(
                pool,
                repository,
                expected_external_repo_id,
                etag.as_deref(),
                last_modified.as_deref(),
                true,
            )
            .await?;
        }
    }
    let updated = sqlx::query(
        "UPDATE public_project_links
         SET last_identity_verified_at = now(), updated_at = now()
         WHERE project_id = $1 AND identity_status = 'active'
           AND external_repo_id = $2",
    )
    .bind(project_id)
    .bind(expected_external_repo_id)
    .execute(pool)
    .await
    .map_err(|error| {
        GitFetchError::Failed(format!("failed recording public identity check: {error}"))
    })?;
    if updated.rows_affected() != 1 {
        return Err(GitFetchError::Failed(
            "public repository link changed during identity revalidation".to_string(),
        ));
    }
    Ok(())
}

async fn load_public_scm_scanner_settings(
    pool: &PgPool,
    organization_id: Uuid,
) -> Result<PublicScmScannerSettings, GitFetchError> {
    let settings: Option<PublicScmScannerSettings> = sqlx::query_as(
        "SELECT github_token_secret_id AS github_token_secret,
                github_token_owner_id AS github_token_owner,
                gitlab_token_secret_id AS gitlab_token_secret,
                gitlab_token_owner_id AS gitlab_token_owner
         FROM organization_public_scm_settings
         WHERE organization_id = $1",
    )
    .bind(organization_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        GitFetchError::Failed(format!("failed loading public SCM settings: {error}"))
    })?;
    Ok(settings.unwrap_or_default())
}

async fn load_public_scm_api_token(
    pool: &PgPool,
    ctx: &ScannerContext,
    organization_id: Uuid,
    provider: PublicScmProvider,
    settings: &PublicScmScannerSettings,
) -> Result<(Option<Zeroizing<String>>, RateLimitScope), GitFetchError> {
    let (secret_id, provider_user_id, purpose) = match provider {
        PublicScmProvider::GitHub => (
            settings.github_token_secret,
            settings.github_token_owner,
            SECRET_PURPOSE_PUBLIC_SCM_GITHUB_TOKEN,
        ),
        PublicScmProvider::GitLab => (
            settings.gitlab_token_secret,
            settings.gitlab_token_owner,
            SECRET_PURPOSE_PUBLIC_SCM_GITLAB_TOKEN,
        ),
    };
    let Some(secret_id) = secret_id else {
        return Ok((None, RateLimitScope::Anonymous));
    };
    let provider_user_id = provider_user_id.ok_or_else(|| {
        GitFetchError::Failed("public SCM token has no verified provider identity".to_string())
    })?;
    let keyring = ctx
        .keyring
        .as_deref()
        .ok_or_else(|| GitFetchError::Failed("scanner encryption keyring is missing".into()))?;
    let decrypted = load_encrypted_secret(pool, keyring, organization_id, purpose, secret_id)
        .await
        .map_err(|error| {
            GitFetchError::Failed(format!("failed loading public SCM token: {error}"))
        })?
        .ok_or_else(|| GitFetchError::Failed("public SCM token secret is missing".to_string()))?;
    let token = Zeroizing::new(
        String::from_utf8(decrypted.to_vec())
            .map_err(|_| GitFetchError::Failed("public SCM token is not valid UTF-8".into()))?,
    );
    Ok((Some(token), RateLimitScope::ProviderUser(provider_user_id)))
}

async fn load_public_scm_metadata_etag(
    pool: &PgPool,
    repository: &PublicRepositoryUrl,
    expected_external_repo_id: &str,
) -> Result<Option<String>, GitFetchError> {
    let provider = match repository.provider {
        PublicScmProvider::GitHub => "github",
        PublicScmProvider::GitLab => "gitlab",
    };
    let normalized_repo_path = repository.repo_full_name.to_ascii_lowercase();
    sqlx::query_scalar(
        "SELECT etag
         FROM public_repository_probe_cache
         WHERE host = $1 AND normalized_repo_path = $2 AND provider = $3
           AND status = 'public' AND external_repo_id = $4 AND etag IS NOT NULL",
    )
    .bind(repository.host)
    .bind(normalized_repo_path)
    .bind(provider)
    .bind(expected_external_repo_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        GitFetchError::Failed(format!(
            "failed loading cached public SCM validator: {error}"
        ))
    })
}

async fn update_public_repository_probe_validators(
    pool: &PgPool,
    repository: &PublicRepositoryUrl,
    expected_external_repo_id: &str,
    etag: Option<&str>,
    last_modified: Option<&str>,
    preserve_missing_validators: bool,
) -> Result<(), GitFetchError> {
    let provider = match repository.provider {
        PublicScmProvider::GitHub => "github",
        PublicScmProvider::GitLab => "gitlab",
    };
    let normalized_repo_path = repository.repo_full_name.to_ascii_lowercase();
    sqlx::query(
        "UPDATE public_repository_probe_cache
         SET etag = CASE WHEN $5 THEN COALESCE($6, etag) ELSE $6 END,
             last_modified = CASE WHEN $5 THEN COALESCE($7, last_modified) ELSE $7 END,
             updated_at = now()
         WHERE host = $1 AND normalized_repo_path = $2 AND provider = $3
           AND status = 'public' AND external_repo_id = $4",
    )
    .bind(repository.host)
    .bind(normalized_repo_path)
    .bind(provider)
    .bind(expected_external_repo_id)
    .bind(preserve_missing_validators)
    .bind(etag)
    .bind(last_modified)
    .execute(pool)
    .await
    .map_err(|error| {
        GitFetchError::Failed(format!(
            "failed updating cached public SCM validators: {error}"
        ))
    })?;
    Ok(())
}

async fn fetch_public_scm_metadata_for_scan(
    pool: &PgPool,
    ctx: &ScannerContext,
    request: PublicScmMetadataScanRequest<'_>,
) -> Result<
    crate::integrations::public_scm::PublicScmApiJsonResponse<
        crate::integrations::public_scm::PublicRepositoryMetadata,
    >,
    GitFetchError,
> {
    let PublicScmMetadataScanRequest {
        project_id,
        provider,
        scope,
        repository,
        expected_external_repo_id,
        token,
    } = request;
    let key = public_scm_api_rate_limit_key(provider, scope);
    let cached_etag = if token.is_some() {
        load_public_scm_metadata_etag(pool, repository, expected_external_repo_id).await?
    } else {
        None
    };
    let lease = acquire_public_scm_api_slot(pool, key, RequestPriority::Background).await?;
    let http = OutboundHttpClient::new(ctx.outbound_http_base.clone())
        .map_err(|error| GitFetchError::Failed(format!("public SCM HTTP client error: {error}")))?;
    let api = PublicScmApiClient::new(http);
    let response = api
        .get_repository_metadata(repository, token, cached_etag.as_deref())
        .await;
    release_host_lease(pool, lease).await.map_err(|error| {
        GitFetchError::Failed(format!("failed releasing public SCM lease: {error}"))
    })?;

    match response {
        Ok(PublicScmApiJsonResponse::Fresh(metadata)) => {
            record_host_success(pool, key, 200, &metadata.rate_limit)
                .await
                .map_err(|error| {
                    GitFetchError::Failed(format!("failed recording public SCM quota: {error}"))
                })?;
            Ok(PublicScmApiJsonResponse::Fresh(metadata))
        }
        Ok(PublicScmApiJsonResponse::NotModified {
            rate_limit,
            etag,
            last_modified,
        }) if token.is_some() && cached_etag.is_some() => {
            record_host_success(pool, key, 304, &rate_limit)
                .await
                .map_err(|error| {
                    GitFetchError::Failed(format!("failed recording public SCM quota: {error}"))
                })?;
            Ok(PublicScmApiJsonResponse::NotModified {
                rate_limit,
                etag,
                last_modified,
            })
        }
        Ok(PublicScmApiJsonResponse::NotModified { .. }) => Err(GitFetchError::Failed(
            "provider returned 304 without a cached authenticated repository ETag".to_string(),
        )),
        Err(PublicScmApiError::RateLimited {
            status, rate_limit, ..
        }) => {
            let retry_at = record_host_rate_limit(pool, key, status, &rate_limit)
                .await
                .map_err(|error| {
                    GitFetchError::Failed(format!("failed recording public SCM cooldown: {error}"))
                })?;
            Err(GitFetchError::RateLimited {
                retry_at,
                reason: "public SCM provider rate-limited the identity revalidation".to_string(),
            })
        }
        Err(PublicScmApiError::Transient) => Err(GitFetchError::Transient(
            "public SCM provider is temporarily unavailable during identity revalidation"
                .to_string(),
        )),
        Err(PublicScmApiError::NotPublic) => {
            mark_public_repository_identity_status(pool, project_id, "not_public").await?;
            Err(GitFetchError::Failed(
                "public repository is no longer publicly accessible".to_string(),
            ))
        }
        Err(PublicScmApiError::NotFound | PublicScmApiError::InvalidResponse) => {
            mark_public_repository_identity_status(pool, project_id, "needs_confirmation").await?;
            Err(GitFetchError::Failed(
                "public repository identity changed or could not be verified".to_string(),
            ))
        }
        Err(error) => Err(GitFetchError::Failed(format!(
            "public SCM token or provider permission error: {error}"
        ))),
    }
}

async fn public_scm_lease_retry_at(
    pool: &PgPool,
    key: HostRateLimitKey,
) -> Result<DateTime<Utc>, GitFetchError> {
    let retry_at = earliest_active_host_lease_expiry(pool, key)
        .await
        .map_err(|error| {
            GitFetchError::Failed(format!("failed reading public SCM lease expiry: {error}"))
        })?;
    Ok(retry_at.unwrap_or_else(|| Utc::now() + Duration::seconds(1)))
}

async fn acquire_public_scm_api_slot(
    pool: &PgPool,
    key: HostRateLimitKey,
    priority: RequestPriority,
) -> Result<HostRateLimitLease, GitFetchError> {
    let lease = match try_acquire_host_lease(pool, key, 1, 120).await {
        Ok(Some(lease)) => lease,
        Ok(None) => {
            return Err(GitFetchError::RateLimited {
                retry_at: public_scm_lease_retry_at(pool, key).await?,
                reason: "another public SCM request is currently in progress".to_string(),
            });
        }
        Err(error) => {
            return Err(GitFetchError::Failed(format!(
                "failed acquiring public SCM lease: {error}"
            )));
        }
    };
    match reserve_host_api_request(pool, key, priority).await {
        Ok(None) => Ok(lease),
        Ok(Some(rejection)) => {
            release_host_lease(pool, lease).await.map_err(|error| {
                GitFetchError::Failed(format!("failed releasing public SCM lease: {error}"))
            })?;
            Err(GitFetchError::RateLimited {
                retry_at: rejection.retry_at,
                reason: public_scm_rate_limit_reason(rejection.reason).to_string(),
            })
        }
        Err(error) => {
            release_host_lease(pool, lease)
                .await
                .map_err(|release_error| {
                    GitFetchError::Failed(format!(
                    "failed releasing public SCM lease after reservation error: {release_error}"
                ))
                })?;
            Err(GitFetchError::Failed(format!(
                "failed reserving public SCM request slot: {error}"
            )))
        }
    }
}

fn public_scm_rate_limit_reason(reason: RateLimitRejectionReason) -> &'static str {
    match reason {
        RateLimitRejectionReason::ProviderCooldown => {
            "public SCM provider quota is temporarily exhausted"
        }
        RateLimitRejectionReason::LocalPacing => "public SCM API requests are locally paced",
        RateLimitRejectionReason::InteractiveReserve => {
            "public SCM API budget is reserved for interactive requests"
        }
        RateLimitRejectionReason::ConcurrentRequest => {
            "another public SCM API request is currently in progress"
        }
        RateLimitRejectionReason::GitProviderRateLimited => {
            "public Git transport rate-limited the request"
        }
    }
}

fn public_scm_git_rate_limit_reason(reason: RateLimitRejectionReason) -> &'static str {
    match reason {
        RateLimitRejectionReason::ProviderCooldown
        | RateLimitRejectionReason::GitProviderRateLimited => {
            "public Git transport quota is temporarily exhausted"
        }
        RateLimitRejectionReason::LocalPacing => "public Git requests are locally paced",
        RateLimitRejectionReason::InteractiveReserve => {
            "public Git request budget is reserved for interactive work"
        }
        RateLimitRejectionReason::ConcurrentRequest => {
            "another public Git fetch is currently in progress"
        }
    }
}

fn public_scm_api_rate_limit_key(
    provider: PublicScmProvider,
    scope: RateLimitScope,
) -> HostRateLimitKey {
    HostRateLimitKey {
        host: match provider {
            PublicScmProvider::GitHub => ScmRateLimitHost::GitHub,
            PublicScmProvider::GitLab => ScmRateLimitHost::GitLab,
        },
        scope,
        channel: RateLimitChannel::Api,
    }
}

async fn mark_public_repository_identity_status(
    pool: &PgPool,
    project_id: Uuid,
    status: &'static str,
) -> Result<(), GitFetchError> {
    sqlx::query(
        "UPDATE public_project_links
         SET identity_status = $2, updated_at = now()
         WHERE project_id = $1",
    )
    .bind(project_id)
    .bind(status)
    .execute(pool)
    .await
    .map_err(|error| {
        GitFetchError::Failed(format!(
            "failed updating public repository identity status: {error}"
        ))
    })?;
    Ok(())
}

/// Derives the canonical Git HTTPS clone URL from a GitHub.com or GHES `api_base_url`.
pub fn derive_github_clone_url(api_base_url: &str, repo_full_name: &str) -> Result<String, String> {
    let trimmed = api_base_url.trim().trim_end_matches('/');
    let clean_repo = repo_full_name
        .trim()
        .trim_start_matches('/')
        .trim_end_matches(".git");
    if clean_repo.is_empty() {
        return Err("empty GitHub repository full_name".to_string());
    }

    let parsed = Url::parse(trimmed)
        .map_err(|err| format!("invalid GitHub api_base_url '{trimmed}': {err}"))?;
    let host_str = parsed
        .host_str()
        .ok_or_else(|| "GitHub api_base_url missing host".to_string())?;

    if host_str.eq_ignore_ascii_case("api.github.com") {
        return Ok(format!("https://github.com/{clean_repo}.git"));
    }

    let stripped = trimmed.strip_suffix("/api/v3").unwrap_or(trimmed);
    Ok(format!("{stripped}/{clean_repo}.git"))
}

/// Validates `raw_url` against `ssrf_policy` before launching `git`.
///
/// When an HTTP(S) proxy handles `raw_url` (and it is not bypassed by `NO_PROXY`), validates
/// the target URL syntax and proxy URL without performing a direct DNS lookup on the remote
/// host (which fails behind corporate/air-gapped egress proxies). Otherwise resolves DNS and
/// checks every IP against `ssrf_policy`.
pub async fn validate_git_url_ssrf(
    ssrf_policy: &SsrfPolicy,
    proxy_mode: &ProxyMode,
    raw_url: &str,
) -> Result<Url, String> {
    let url = ssrf_policy
        .parse_and_validate_url(raw_url)
        .map_err(|err| format!("URL Git bloquée par la politique SSRF : {err}"))?;

    if let Some(proxy_url) = resolve_active_proxy_for_url(&url, proxy_mode) {
        let parsed_proxy = Url::parse(&proxy_url)
            .map_err(|err| format!("URL de proxy HTTP(S) invalide : {err}"))?;
        if !matches!(parsed_proxy.scheme(), "http" | "https") || parsed_proxy.host().is_none() {
            return Err("URL de proxy HTTP(S) invalide pour le fetch Git.".to_string());
        }
        return Ok(url);
    }

    let port = url
        .port_or_known_default()
        .ok_or_else(|| "URL Git sans port connu".to_string())?;

    if let Some(Host::Domain(domain)) = url.host() {
        let lookup_target = format!("{domain}:{port}");
        let addrs = tokio::net::lookup_host(&lookup_target)
            .await
            .map_err(|err| format!("Résolution DNS impossible pour '{domain}' : {err}"))?;
        let mut saw_any = false;
        for sock in addrs {
            saw_any = true;
            ssrf_policy
                .check_ip(sock.ip(), Some(domain), Some(port))
                .map_err(|err| format!("IP cible bloquée par la politique SSRF : {err}"))?;
        }
        if !saw_any {
            return Err(format!("Résolution DNS vide pour l’hôte Git '{domain}'"));
        }
    }

    Ok(url)
}

fn resolve_active_proxy_for_url(url: &Url, proxy_mode: &ProxyMode) -> Option<String> {
    let host = url.host_str().unwrap_or_default();
    match proxy_mode {
        ProxyMode::Disabled => None,
        ProxyMode::Explicit(cfg) => {
            if is_bypassed_by_no_proxy(host, cfg.no_proxy.as_deref()) {
                return None;
            }
            match url.scheme() {
                "https" => cfg.https_proxy.clone().filter(|s| !s.trim().is_empty()),
                "http" => cfg.http_proxy.clone().filter(|s| !s.trim().is_empty()),
                _ => None,
            }
        }
        ProxyMode::Env => {
            let no_proxy = std::env::var("NO_PROXY")
                .ok()
                .or_else(|| std::env::var("no_proxy").ok());
            if is_bypassed_by_no_proxy(host, no_proxy.as_deref()) {
                return None;
            }
            let candidates: &[&str] = match url.scheme() {
                "https" => &["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"],
                "http" => &["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"],
                _ => &[],
            };
            candidates
                .iter()
                .find_map(|key| std::env::var(key).ok().filter(|v| !v.trim().is_empty()))
        }
    }
}

fn is_bypassed_by_no_proxy(host: &str, no_proxy: Option<&str>) -> bool {
    let Some(raw) = no_proxy else {
        return false;
    };
    let normalized_host = host.trim().to_ascii_lowercase();
    for entry in raw
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
    {
        if entry == "*" {
            return true;
        }
        let pattern = entry
            .split(':')
            .next()
            .unwrap_or(entry)
            .trim()
            .to_ascii_lowercase();
        let bare = pattern.trim_start_matches('.');
        if bare.is_empty() {
            continue;
        }
        if normalized_host == bare || normalized_host.ends_with(&format!(".{bare}")) {
            return true;
        }
    }
    false
}

/// Performs a hardened, ephemeral, single-ref full-history Git fetch for `(ref_kind, ref_short_name)`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub async fn fetch_repo_reference(
    pool: &PgPool,
    job_id: Uuid,
    target: &ScmGitTarget,
    ref_kind: GitRefKind,
    ref_short_name: &str,
    ssrf_policy: &SsrfPolicy,
    proxy_mode: &ProxyMode,
    work_dir: Option<&Path>,
    max_workspace_bytes: u64,
    cancel: &CancellationToken,
) -> Result<FetchedWorkspace, GitFetchError> {
    let Some(provider) = target.public_provider else {
        return fetch_repo_reference_inner(
            job_id,
            target,
            ref_kind,
            ref_short_name,
            ssrf_policy,
            proxy_mode,
            work_dir,
            max_workspace_bytes,
            cancel,
        )
        .await;
    };

    let key = public_scm_git_rate_limit_key(provider);
    let lease = acquire_public_scm_git_slot(pool, key).await?;
    let fetch_cancel = cancel.child_token();
    let renewal_cancel = CancellationToken::new();
    let lease_lost = Arc::new(AtomicBool::new(false));
    let renewal_task = spawn_public_scm_git_lease_renewal(
        pool.clone(),
        lease,
        fetch_cancel.clone(),
        renewal_cancel.clone(),
        Arc::clone(&lease_lost),
    );
    let mut result = fetch_repo_reference_inner(
        job_id,
        target,
        ref_kind,
        ref_short_name,
        ssrf_policy,
        proxy_mode,
        work_dir,
        max_workspace_bytes,
        &fetch_cancel,
    )
    .await;
    renewal_cancel.cancel();
    if let Err(error) = renewal_task.await {
        result = Err(GitFetchError::Failed(format!(
            "public Git request lease renewal task failed: {error}"
        )));
    }

    if lease_lost.load(Ordering::SeqCst) {
        result = match public_scm_lease_retry_at(pool, key).await {
            Ok(retry_at) => Err(GitFetchError::RateLimited {
                retry_at,
                reason: "public Git request lease was lost; scan will be deferred".to_string(),
            }),
            Err(error) => Err(error),
        };
    } else if let Err(GitFetchError::Failed(reason)) = &result {
        if looks_like_git_provider_rate_limit(reason) {
            result =
                match record_host_rate_limit(pool, key, 429, &RateLimitHeaders::default()).await {
                    Ok(retry_at) => Err(GitFetchError::RateLimited {
                        retry_at,
                        reason: "public Git provider rate-limited the fetch".to_string(),
                    }),
                    Err(error) => Err(GitFetchError::Failed(format!(
                    "Git provider rate limit detected but its cooldown could not be stored: {error}"
                ))),
                };
        }
    }

    let release_result = release_host_lease(pool, lease).await;
    match (result, release_result) {
        (Ok(workspace), Ok(())) => Ok(workspace),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(error)) => Err(GitFetchError::Failed(format!(
            "public Git fetch completed but its distributed lease could not be released: {error}"
        ))),
        (Err(fetch_error), Err(release_error)) => Err(GitFetchError::Failed(format!(
            "{fetch_error}; public Git lease release also failed: {release_error}"
        ))),
    }
}

fn public_scm_git_rate_limit_key(provider: PublicScmProvider) -> HostRateLimitKey {
    HostRateLimitKey {
        host: match provider {
            PublicScmProvider::GitHub => ScmRateLimitHost::GitHub,
            PublicScmProvider::GitLab => ScmRateLimitHost::GitLab,
        },
        scope: RateLimitScope::Anonymous,
        channel: RateLimitChannel::Git,
    }
}

async fn acquire_public_scm_git_slot(
    pool: &PgPool,
    key: HostRateLimitKey,
) -> Result<HostRateLimitLease, GitFetchError> {
    let lease = match try_acquire_host_lease(pool, key, 1, 120).await {
        Ok(Some(lease)) => lease,
        Ok(None) => {
            return Err(GitFetchError::RateLimited {
                retry_at: public_scm_lease_retry_at(pool, key).await?,
                reason: "another public Git fetch is currently in progress".to_string(),
            });
        }
        Err(error) => {
            return Err(GitFetchError::Failed(format!(
                "failed acquiring public Git lease: {error}"
            )));
        }
    };
    match reserve_host_request_with_reason(pool, key, PUBLIC_GIT_MIN_INTERVAL_SECS).await {
        Ok(None) => Ok(lease),
        Ok(Some(rejection)) => {
            release_host_lease(pool, lease).await.map_err(|error| {
                GitFetchError::Failed(format!(
                    "public Git request must wait until {}, but lease release failed: {error}",
                    rejection.retry_at
                ))
            })?;
            Err(GitFetchError::RateLimited {
                retry_at: rejection.retry_at,
                reason: public_scm_git_rate_limit_reason(rejection.reason).to_string(),
            })
        }
        Err(error) => {
            release_host_lease(pool, lease).await.map_err(|release_error| {
                GitFetchError::Failed(format!(
                    "failed reserving public Git request slot ({error}) and releasing lease ({release_error})"
                ))
            })?;
            Err(GitFetchError::Failed(format!(
                "failed reserving public Git request slot: {error}"
            )))
        }
    }
}

fn spawn_public_scm_git_lease_renewal(
    pool: PgPool,
    lease: HostRateLimitLease,
    fetch_cancel: CancellationToken,
    renewal_cancel: CancellationToken,
    lease_lost: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(30));
        ticker.tick().await;
        loop {
            tokio::select! {
                () = renewal_cancel.cancelled() => break,
                _ = ticker.tick() => {
                    match renew_host_lease(&pool, lease, 120).await {
                        Ok(true) => {}
                        Ok(false) => {
                            lease_lost.store(true, Ordering::SeqCst);
                            fetch_cancel.cancel();
                            break;
                        }
                        Err(error) => {
                            tracing::error!(lease_id = %lease.id, error = %error, "failed renewing public Git lease");
                            lease_lost.store(true, Ordering::SeqCst);
                            fetch_cancel.cancel();
                            break;
                        }
                    }
                }
            }
        }
    })
}

fn looks_like_git_provider_rate_limit(reason: &str) -> bool {
    let reason = reason.to_ascii_lowercase();
    [
        "http 429",
        "returned error: 429",
        "too many requests",
        "rate limit",
        "rate-limit",
    ]
    .iter()
    .any(|needle| reason.contains(needle))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn fetch_repo_reference_inner(
    job_id: Uuid,
    target: &ScmGitTarget,
    ref_kind: GitRefKind,
    ref_short_name: &str,
    ssrf_policy: &SsrfPolicy,
    proxy_mode: &ProxyMode,
    work_dir: Option<&Path>,
    max_workspace_bytes: u64,
    cancel: &CancellationToken,
) -> Result<FetchedWorkspace, GitFetchError> {
    validate_git_url_ssrf(ssrf_policy, proxy_mode, &target.clone_url)
        .await
        .map_err(GitFetchError::Failed)?;

    let mut workspace = TempWorkspace::create(work_dir, job_id).map_err(GitFetchError::Failed)?;
    let ca_file = match &target.ca_pem {
        Some(pem) if !pem.is_empty() => Some(
            workspace
                .write_ca_bundle(pem)
                .map_err(GitFetchError::Failed)?,
        ),
        _ => None,
    };

    let operation_cancel = cancel.child_token();
    let quota_monitor = WorkspaceQuotaMonitor::start(
        workspace.root().to_path_buf(),
        max_workspace_bytes,
        operation_cancel.clone(),
    );
    let result = async {
    let encoded_basic = target.auth.as_ref().map(|auth| {
        let basic_raw = Zeroizing::new(format!("{}:{}", auth.username, auth.secret.trim()));
        Zeroizing::new(BASE64.encode(basic_raw.as_bytes()))
    });
    let basic_header = encoded_basic
        .as_ref()
        .map(|b64| Zeroizing::new(format!("Authorization: Basic {}", b64.as_str())));
    let mut redact_values = Vec::new();
    if let Some(auth) = target.auth.as_ref() {
        redact_values.push(auth.secret.as_str());
    }
    if let Some(b64) = encoded_basic.as_ref() {
        redact_values.push(b64.as_str());
    }
    if let Some(header) = basic_header.as_ref() {
        redact_values.push(header.as_str());
    }

    let full_ref = ref_kind.qualify(ref_short_name);
    let local_ref = "refs/remotes/origin/ephor-target";
    let refspec = format!("+{full_ref}:{local_ref}");
    let allow_http = ssrf_policy.allows_http();

    run_hardened_git(
        workspace.repo_dir(),
        &["init", "--quiet"],
        None,
        ca_file.as_deref(),
        allow_http,
        proxy_mode,
        &redact_values,
        &operation_cancel,
    )
    .await?;

    run_hardened_git(
        workspace.repo_dir(),
        &[
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-recurse-submodules",
            &target.clone_url,
            &refspec,
        ],
        basic_header.as_ref(),
        ca_file.as_deref(),
        allow_http,
        proxy_mode,
        &redact_values,
        &operation_cancel,
    )
    .await?;

    let fetched_bytes = measure_dir_bytes(workspace.root()).map_err(GitFetchError::Failed)?;
    if fetched_bytes > max_workspace_bytes {
        return Err(GitFetchError::QuotaExceeded(format!(
            "Workspace Git dépassant le quota autorisé ({fetched_bytes} octets > {max_workspace_bytes} octets)."
        )));
    }

    run_hardened_git(
        workspace.repo_dir(),
        &["checkout", "--quiet", "--force", "--detach", local_ref],
        None,
        ca_file.as_deref(),
        allow_http,
        proxy_mode,
        &redact_values,
        &operation_cancel,
    )
    .await?;

    let workspace_bytes = measure_dir_bytes(workspace.root()).map_err(GitFetchError::Failed)?;
    if workspace_bytes > max_workspace_bytes {
        return Err(GitFetchError::QuotaExceeded(format!(
            "Workspace extrait dépassant le quota autorisé ({workspace_bytes} octets > {max_workspace_bytes} octets)."
        )));
    }

    let sha_out = run_hardened_git(
        workspace.repo_dir(),
        &["rev-parse", "HEAD"],
        None,
        ca_file.as_deref(),
        allow_http,
        proxy_mode,
        &redact_values,
        &operation_cancel,
    )
    .await?;
    let commit_sha = sha_out.trim().to_string();
    if commit_sha.len() < 7 || !commit_sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(GitFetchError::Failed(format!(
            "SHA de commit Git invalide après fetch : '{commit_sha}'"
        )));
    }

    let scan_target = resolve_confined_subpath(workspace.repo_dir(), target.subpath.as_deref())
        .map_err(GitFetchError::Failed)?;

    Ok(FetchedWorkspace {
        workspace,
        scan_target,
        commit_sha,
        workspace_bytes,
    })
    }
    .await;
    let quota_result = quota_monitor.finish().await;
    match (result, quota_result) {
        (_, Err(quota_error)) => Err(quota_error),
        (result, Ok(())) => result,
    }
}

struct WorkspaceQuotaMonitor {
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<Result<(), GitFetchError>>,
}

impl WorkspaceQuotaMonitor {
    fn start(root: PathBuf, max_workspace_bytes: u64, operation_cancel: CancellationToken) -> Self {
        let shutdown = CancellationToken::new();
        let shutdown_task = shutdown.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = shutdown_task.cancelled() => return Ok(()),
                    () = tokio::time::sleep(std::time::Duration::from_millis(100)) => {
                        let measure_root = root.clone();
                        let bytes = tokio::task::spawn_blocking(move || measure_dir_bytes(&measure_root))
                            .await
                            .map_err(|error| {
                                operation_cancel.cancel();
                                GitFetchError::Failed(format!("workspace quota monitor failed: {error}"))
                            })?
                            .map_err(|error| {
                                operation_cancel.cancel();
                                GitFetchError::Failed(error)
                            })?;
                        if bytes > max_workspace_bytes {
                            operation_cancel.cancel();
                            return Err(GitFetchError::QuotaExceeded(format!(
                                "Workspace Git dépassant le quota autorisé ({bytes} octets > {max_workspace_bytes} octets)."
                            )));
                        }
                    }
                }
            }
        });
        Self { shutdown, task }
    }

    async fn finish(self) -> Result<(), GitFetchError> {
        self.shutdown.cancel();
        self.task.await.map_err(|error| {
            GitFetchError::Failed(format!("workspace quota monitor task failed: {error}"))
        })?
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_hardened_git(
    cwd: &Path,
    args: &[&str],
    auth_header: Option<&Zeroizing<String>>,
    ca_file: Option<&Path>,
    allow_http: bool,
    proxy_mode: &ProxyMode,
    redact_values: &[&str],
    cancel: &CancellationToken,
) -> Result<String, GitFetchError> {
    if cancel.is_cancelled() {
        return Err(GitFetchError::Cancelled);
    }

    let null_path = if cfg!(windows) { "NUL" } else { "/dev/null" };

    let mut cmd = Command::new("git");
    cmd.current_dir(
        cwd.parent()
            .and_then(Path::parent)
            .unwrap_or_else(|| Path::new(".")),
    )
    .arg("-C")
    .arg(cwd)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true)
    .env("GIT_TERMINAL_PROMPT", "0")
    .env("GIT_CONFIG_NOSYSTEM", "1")
    .env("GIT_CONFIG_GLOBAL", null_path)
    .env(
        "GIT_ALLOW_PROTOCOL",
        if allow_http { "https:http" } else { "https" },
    )
    .arg("-c")
    .arg(format!("core.hooksPath={null_path}"))
    .arg("-c")
    .arg("core.fsmonitor=false")
    .arg("-c")
    .arg("core.symlinks=false")
    .arg("-c")
    .arg("protocol.allow=never")
    .arg("-c")
    .arg("protocol.https.allow=always")
    .arg("-c")
    .arg("http.followRedirects=false")
    .arg("-c")
    .arg("credential.helper=");

    if allow_http {
        cmd.arg("-c").arg("protocol.http.allow=always");
    }

    #[cfg(windows)]
    cmd.arg("-c").arg("core.longpaths=true");

    apply_proxy_env_to_git(&mut cmd, proxy_mode);

    if let Some(ca) = ca_file {
        // On Windows, Git's default Schannel backend fails on air-gapped private CAs without
        // reachable CRL/OCSP responders; select OpenSSL so `GIT_SSL_CAINFO` works identically to Linux.
        #[cfg(windows)]
        cmd.arg("-c").arg("http.sslBackend=openssl");
        cmd.env("GIT_SSL_CAINFO", ca);
    }

    if let Some(header) = auth_header {
        cmd.env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "http.extraHeader")
            .env("GIT_CONFIG_VALUE_0", header.as_str());
    } else {
        cmd.env_remove("GIT_CONFIG_COUNT")
            .env_remove("GIT_CONFIG_KEY_0")
            .env_remove("GIT_CONFIG_VALUE_0");
    }

    cmd.args(args);

    let mut child = cmd
        .spawn()
        .map_err(|err| GitFetchError::Failed(format!("Impossible de lancer `git` : {err}")))?;

    let stdout_task = child
        .stdout
        .take()
        .map(|pipe| tokio::spawn(drain_bounded(pipe, MAX_GIT_PIPE_CAPTURE_BYTES)));
    let stderr_task = child
        .stderr
        .take()
        .map(|pipe| tokio::spawn(drain_bounded(pipe, MAX_GIT_PIPE_CAPTURE_BYTES)));

    let status = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            kill_child_tree(&mut child).await;
            if let Some(t) = stdout_task {
                let _ = t.await;
            }
            if let Some(t) = stderr_task {
                let _ = t.await;
            }
            return Err(GitFetchError::Cancelled);
        }
        res = child.wait() => {
            res.map_err(|err| GitFetchError::Failed(format!("Erreur d’exécution `git` : {err}")))?
        }
    };

    let stdout_bytes = match stdout_task {
        Some(t) => t.await.unwrap_or_default(),
        None => Vec::new(),
    };
    let stderr_bytes = match stderr_task {
        Some(t) => t.await.unwrap_or_default(),
        None => Vec::new(),
    };

    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        let scrubbed = scrub_secrets(&stderr, redact_values);
        let snippet: String = scrubbed.trim().chars().take(400).collect();
        return Err(GitFetchError::Failed(format!(
            "Échec de la commande Git ({status}) : {snippet}"
        )));
    }

    Ok(String::from_utf8_lossy(&stdout_bytes).into_owned())
}

async fn drain_bounded<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    max_bytes: usize,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    while let Ok(n) = tokio::io::AsyncReadExt::read(&mut reader, &mut buf).await {
        if n == 0 {
            break;
        }
        let remaining = max_bytes.saturating_sub(out.len());
        if remaining > 0 {
            out.extend_from_slice(&buf[..n.min(remaining)]);
        }
    }
    out
}

// Put lowercase keys first so even on case-insensitive Windows `Command` env maps,
// the emitted variable names remain lowercase (`http_proxy`, `https_proxy`, `no_proxy`).
const PROXY_ENV_KEYS: [&str; 8] = [
    "https_proxy",
    "HTTPS_PROXY",
    "http_proxy",
    "HTTP_PROXY",
    "all_proxy",
    "ALL_PROXY",
    "no_proxy",
    "NO_PROXY",
];

fn apply_proxy_env_to_git(cmd: &mut Command, proxy_mode: &ProxyMode) {
    match proxy_mode {
        ProxyMode::Disabled => {
            for key in PROXY_ENV_KEYS {
                cmd.env_remove(key);
            }
        }
        ProxyMode::Explicit(cfg) => {
            // Clear inherited lowercase/uppercase proxy variables first because libcurl
            // prefers lowercase variables on Unix and ignores uppercase `HTTP_PROXY`
            // (CVE-2016-5385 / HTTPOXY mitigation).
            for key in PROXY_ENV_KEYS {
                cmd.env_remove(key);
            }
            if let Some(p) = &cfg.https_proxy {
                cmd.env("https_proxy", p);
                cmd.env("HTTPS_PROXY", p);
            }
            if let Some(p) = &cfg.http_proxy {
                cmd.env("http_proxy", p);
            }
            if let Some(np) = &cfg.no_proxy {
                cmd.env("no_proxy", np);
                cmd.env("NO_PROXY", np);
            }
        }
        ProxyMode::Env => {}
    }
}

fn scrub_secrets(input: &str, secrets: &[&str]) -> String {
    let mut out = input.to_string();
    for secret in secrets {
        let trimmed = secret.trim();
        if !trimmed.is_empty() {
            out = out.replace(trimmed, "[REDACTED]");
        }
    }
    out
}

/// Resolves an optional relative `subpath` strictly confined within `repo_root`.
pub fn resolve_confined_subpath(
    repo_root: &Path,
    subpath: Option<&str>,
) -> Result<PathBuf, String> {
    let Some(raw) = subpath.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(repo_root.to_path_buf());
    };

    let rel = Path::new(raw);
    for comp in rel.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            _ => {
                return Err(format!(
                    "Subpath monorepo invalide (traversée interdite) : '{raw}'"
                ));
            }
        }
    }

    let joined = repo_root.join(rel);
    if !joined.exists() {
        return Err(format!(
            "Le subpath monorepo '{raw}' est introuvable dans la référence clonée."
        ));
    }

    let canonical_root = fs::canonicalize(repo_root)
        .map_err(|err| format!("Impossible de résoudre la racine du dépôt : {err}"))?;
    let canonical_target = fs::canonicalize(&joined)
        .map_err(|err| format!("Impossible de résoudre le subpath '{raw}' : {err}"))?;
    if !canonical_target.starts_with(&canonical_root) {
        return Err(format!(
            "Le subpath monorepo '{raw}' pointe hors de la racine du dépôt."
        ));
    }

    // Return `joined` rather than `canonical_target` so Windows verbatim `\\?\` prefixes
    // do not break `git -C <target>` during full-history Secrets scanning.
    Ok(joined)
}

/// Recursively measures total file bytes stored under `root` (skipping symlinks and
/// tolerating ephemeral subdirectories/files removed concurrently by `git fetch`).
pub fn measure_dir_bytes(root: &Path) -> Result<u64, String> {
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound && dir != root => continue,
            Err(err) => {
                return Err(format!(
                    "failed measuring workspace '{}': {err}",
                    dir.display()
                ));
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(format!("workspace read error: {err}")),
            };
            let Some(meta) = workspace_entry_metadata(&entry.path())? else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                total = total.saturating_add(meta.len());
            }
        }
    }
    Ok(total)
}

fn workspace_entry_metadata(path: &Path) -> Result<Option<fs::Metadata>, String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("workspace metadata error: {error}")),
    }
}

fn build_combined_ca_pem(
    global_path: Option<&Path>,
    global_pems: &[Vec<u8>],
    integration_pem: Option<&str>,
) -> Result<Option<Vec<u8>>, String> {
    let mut custom = Vec::new();
    if let Some(path) = global_path {
        let bytes = fs::read(path).map_err(|err| {
            format!(
                "failed reading global CA bundle '{}': {err}",
                path.display()
            )
        })?;
        custom.extend_from_slice(&bytes);
        if !custom.ends_with(b"\n") {
            custom.push(b'\n');
        }
    }
    for pem in global_pems {
        custom.extend_from_slice(pem);
        if !custom.ends_with(b"\n") {
            custom.push(b'\n');
        }
    }
    if let Some(pem) = integration_pem.map(str::trim).filter(|s| !s.is_empty()) {
        custom.extend_from_slice(pem.as_bytes());
        if !custom.ends_with(b"\n") {
            custom.push(b'\n');
        }
    }
    if custom.is_empty() {
        return Ok(None);
    }

    // `GIT_SSL_CAINFO` replaces libcurl's default trust store, so prepend the host's native
    // root certificates before appending private/custom CAs to preserve public HTTPS hosts.
    let mut combined = load_system_ca_bundle_pem();
    if !combined.is_empty() && !combined.ends_with(b"\n") {
        combined.push(b'\n');
    }
    combined.extend_from_slice(&custom);
    Ok(Some(combined))
}

fn load_system_ca_bundle_pem() -> Vec<u8> {
    if let Ok(path) = std::env::var("SSL_CERT_FILE") {
        if let Ok(bytes) = fs::read(path.trim()) {
            if !bytes.is_empty() {
                return bytes;
            }
        }
    }

    let mut pem = Vec::new();
    let loaded = rustls_native_certs::load_native_certs();
    for cert in loaded.certs {
        pem.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
        let encoded = BASE64.encode(cert.as_ref());
        for chunk in encoded.as_bytes().chunks(64) {
            pem.extend_from_slice(chunk);
            pem.push(b'\n');
        }
        pem.extend_from_slice(b"-----END CERTIFICATE-----\n");
    }
    pem
}

#[cfg(all(test, windows))]
mod tests {
    use std::io::Write;
    use std::process::Command as StdCommand;

    use super::*;

    struct TestRepo(PathBuf);

    impl Drop for TestRepo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn git(repo: &Path, args: &[&str], stdin: Option<&[u8]>) -> String {
        let mut command = StdCommand::new("git");
        command.arg("-C").arg(repo).args(args);
        if stdin.is_some() {
            command.stdin(Stdio::piped());
        } else {
            command.stdin(Stdio::null());
        }

        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start git for test fixture");
        if let Some(stdin) = stdin {
            child
                .stdin
                .take()
                .expect("git fixture stdin")
                .write_all(stdin)
                .expect("write git fixture input");
        }
        let output = child.wait_with_output().expect("wait for git fixture");
        assert!(
            output.status.success(),
            "git fixture command failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    }

    #[tokio::test]
    async fn hardened_git_checkout_supports_windows_paths_over_max_path() {
        let root = std::env::temp_dir().join(format!("ephor-long-path-{}", Uuid::new_v4()));
        let workspace_component = format!("workspace-{}", "x".repeat(40));
        let repo = root
            .join(&workspace_component)
            .join(&workspace_component)
            .join("repo");
        fs::create_dir_all(&repo).expect("create test Git repository");
        let _repo_guard = TestRepo(root);
        assert!(repo.join("app/build/intermediates/compile_and_runtime_not_namespaced_r_class_jar/release/.gitattributes").as_os_str().len() > 260);

        git(&repo, &["init", "--quiet"], None);
        let content = b"long-path checkout regression";
        let blob = git(&repo, &["hash-object", "-w", "--stdin"], Some(content));
        let mut tree = git(
            &repo,
            &["mktree"],
            Some(format!("100644 blob {blob}\t.gitattributes\n").as_bytes()),
        );

        for component in [
            "release",
            "compile_and_runtime_not_namespaced_r_class_jar",
            "intermediates",
            "build",
            "app",
        ] {
            tree = git(
                &repo,
                &["mktree"],
                Some(format!("040000 tree {tree}\t{component}\n").as_bytes()),
            );
        }

        let commit = git(
            &repo,
            &[
                "-c",
                "user.name=Ephor Test",
                "-c",
                "user.email=ephor-test@example.invalid",
                "commit-tree",
                &tree,
                "-m",
                "long-path regression",
            ],
            None,
        );
        git(
            &repo,
            &["update-ref", "refs/remotes/origin/ephor-target", &commit],
            None,
        );

        run_hardened_git(
            &repo,
            &[
                "checkout",
                "--quiet",
                "--force",
                "refs/remotes/origin/ephor-target",
            ],
            None,
            None,
            false,
            &ProxyMode::Disabled,
            &[],
            &CancellationToken::new(),
        )
        .await
        .expect("hardened Git checkout should support paths over MAX_PATH");
    }
}

#[cfg(test)]
mod public_scm_target_tests {
    use super::{load_public_scm_metadata_etag, ScmGitTarget, WorkspaceQuotaMonitor};
    use crate::integrations::public_scm::{parse_public_repository_url, PublicScmProvider};
    use crate::test_harness::TestServer;
    use tokio_util::sync::CancellationToken;
    use uuid::Uuid;

    struct TestDirectory(std::path::PathBuf);

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn public_scm_git_target_is_anonymous() {
        let target = ScmGitTarget::anonymous_public(
            PublicScmProvider::GitHub,
            "https://github.com/octo/ephor.git".to_string(),
            None,
            None,
        );

        assert!(target.auth.is_none());
    }

    #[test]
    fn explicit_proxy_sets_lowercase_http_proxy_and_clears_inherited_vars() {
        use std::collections::HashMap;
        use std::ffi::OsStr;

        let mut cmd = super::Command::new("git");
        let cfg = crate::net::ProxyConfig {
            https_proxy: Some("http://secure-proxy.corp.local:3128".to_string()),
            http_proxy: Some("http://proxy.corp.local:3128".to_string()),
            no_proxy: Some(".internal,10.0.0.0/8".to_string()),
        };
        super::apply_proxy_env_to_git(&mut cmd, &crate::net::ProxyMode::Explicit(cfg));

        let envs: HashMap<&OsStr, Option<&OsStr>> = cmd.as_std().get_envs().collect();
        assert_eq!(
            envs.get(OsStr::new("http_proxy")),
            Some(&Some(OsStr::new("http://proxy.corp.local:3128")))
        );
        assert_eq!(
            envs.get(OsStr::new("https_proxy")),
            Some(&Some(OsStr::new("http://secure-proxy.corp.local:3128")))
        );
        assert_eq!(
            envs.get(OsStr::new("no_proxy")),
            Some(&Some(OsStr::new(".internal,10.0.0.0/8")))
        );
        assert_eq!(envs.get(OsStr::new("all_proxy")), Some(&None));
        #[cfg(unix)]
        {
            assert_eq!(envs.get(OsStr::new("HTTP_PROXY")), Some(&None));
            assert_eq!(
                envs.get(OsStr::new("HTTPS_PROXY")),
                Some(&Some(OsStr::new("http://secure-proxy.corp.local:3128")))
            );
            assert_eq!(
                envs.get(OsStr::new("NO_PROXY")),
                Some(&Some(OsStr::new(".internal,10.0.0.0/8")))
            );
            assert_eq!(envs.get(OsStr::new("ALL_PROXY")), Some(&None));
        }
    }

    #[tokio::test]
    async fn scanner_etag_is_bound_to_the_cached_public_repository_id() {
        let Some(server) = TestServer::spawn().await else {
            return;
        };
        let repository =
            parse_public_repository_url("https://github.com/octo/ephor").expect("valid URL");

        sqlx::query(
            "INSERT INTO public_repository_probe_cache (
                host, normalized_repo_path, provider, repo_full_name, status,
                external_repo_id, etag, checked_at, expires_at, stale_until
             )
             VALUES (
                'github.com', 'octo/ephor', 'github', 'octo/ephor', 'public',
                '12345', '\"repo-v1\"', now(), now() + interval '10 minutes',
                now() + interval '1 day'
             )",
        )
        .execute(server.pool())
        .await
        .expect("seed public repository metadata cache");

        let etag = load_public_scm_metadata_etag(server.pool(), &repository, "12345")
            .await
            .expect("load matching repository ETag");
        assert_eq!(etag.as_deref(), Some("\"repo-v1\""));

        let mismatched = load_public_scm_metadata_etag(server.pool(), &repository, "54321")
            .await
            .expect("ignore ETag associated with another immutable ID");
        assert!(mismatched.is_none());

        server.shutdown().await;
    }

    #[tokio::test]
    async fn missing_public_scm_settings_use_anonymous_scanner_defaults() {
        let Some(server) = crate::test_harness::TestServer::spawn().await else {
            return;
        };
        let organization_id = server.default_organization().id;

        sqlx::query("DELETE FROM organization_public_scm_settings WHERE organization_id = $1")
            .bind(organization_id)
            .execute(server.pool())
            .await
            .expect("remove public SCM settings");

        let settings = super::load_public_scm_scanner_settings(server.pool(), organization_id)
            .await
            .expect("missing public SCM settings should use anonymous access");

        assert!(settings.github_token_secret.is_none());
        assert!(settings.gitlab_token_secret.is_none());

        server.shutdown().await;
    }

    #[test]
    fn workspace_metadata_lookup_skips_entries_removed_during_measurement() {
        let directory =
            std::env::temp_dir().join(format!("ephor-workspace-measurement-{}", Uuid::new_v4()));
        std::fs::create_dir(&directory).expect("create temporary workspace");
        let _cleanup = TestDirectory(directory.clone());
        let removed = directory.join("removed-during-measurement");
        std::fs::write(&removed, b"temporary").expect("write fixture file");
        std::fs::remove_file(&removed).expect("remove fixture file");

        assert!(super::workspace_entry_metadata(&removed)
            .expect("missing entry should not fail workspace measurement")
            .is_none());
    }

    #[tokio::test]
    async fn workspace_quota_monitor_cancels_when_download_exceeds_the_limit() {
        let directory =
            std::env::temp_dir().join(format!("ephor-quota-monitor-{}", Uuid::new_v4()));
        std::fs::create_dir(&directory).expect("create temporary workspace");
        let _cleanup = TestDirectory(directory.clone());
        std::fs::write(directory.join("fetched-object"), b"too large")
            .expect("write fixture bytes");
        let operation_cancel = CancellationToken::new();
        let monitor = WorkspaceQuotaMonitor::start(directory, 1, operation_cancel.clone());

        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            operation_cancel.cancelled(),
        )
        .await
        .expect("quota monitor cancels oversized workspace");
        let error = monitor.finish().await.expect_err("workspace exceeds quota");

        assert!(matches!(error, super::GitFetchError::QuotaExceeded(_)));
        assert!(operation_cancel.is_cancelled());
    }
}
