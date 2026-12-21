//! GitHub & GHES integration (`github.com` and GitHub Enterprise Server):
//! GitHub App auth, incoming webhook verification, keyless GitHub Actions OIDC ingestion,
//! guided repository import, and asynchronous PR feedback (Check Runs + idempotent PR comments).

pub mod client;
pub mod feedback;
pub mod oidc;
pub mod webhook;

use std::path::PathBuf;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::ServerConfig;
use crate::crypto::{load_encrypted_secret, KeyRing};
use crate::error::ServerResult;
use crate::ingestion::{PostScanHook, PostScanHookFuture, ScanCompletedEvent};
use crate::integrations::github::client::{generate_app_jwt, GitHubApiClient, IatCache};
use crate::integrations::github::feedback::{
    process_github_pr_feedback_job, GITHUB_PR_FEEDBACK_MAX_ATTEMPTS, JOB_TYPE_GITHUB_PR_FEEDBACK,
};
use crate::integrations::github::oidc::JwksCache;
use crate::net::{OutboundHttpClient, OutboundHttpConfig, OutboundHttpError, SsrfPolicy};
use crate::worker::{enqueue_job, JobRegistry};

/// `encrypted_secrets.purpose` for GitHub App RSA private keys.
pub const SECRET_PURPOSE_GITHUB_PRIVATE_KEY: &str = "github_app_private_key";

/// `encrypted_secrets.purpose` for GitHub App incoming webhook secrets.
pub const SECRET_PURPOSE_GITHUB_WEBHOOK_SECRET: &str = "github_app_webhook_secret";

/// Raw database row for `github_installations`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct GitHubInstallationRow {
    /// Internal installation UUID.
    pub id: Uuid,
    /// Owning organization UUID.
    pub organization_id: Uuid,
    /// Human-readable display label.
    pub name: String,
    /// GitHub App numeric ID.
    pub app_id: i64,
    /// Optional GitHub App Client ID (preferred JWT `iss` when set).
    pub client_id: Option<String>,
    /// GitHub App installation numeric ID.
    pub installation_id: i64,
    /// GitHub REST API base URL (`https://api.github.com` or GHES `https://<host>/api/v3`).
    pub api_base_url: String,
    /// Foreign key into `encrypted_secrets` holding the RSA private key PEM.
    pub private_key_secret_id: Uuid,
    /// Optional foreign key into `encrypted_secrets` holding the webhook HMAC secret.
    pub webhook_secret_id: Option<Uuid>,
    /// Optional private CA PEM bundle for GHES TLS verification.
    pub custom_ca_pem: Option<String>,
    /// GitHub Actions OIDC issuer URL (`https://token.actions.githubusercontent.com` or GHES).
    pub oidc_issuer_url: String,
    /// Dedicated OIDC `aud` required on incoming GitHub Actions JWTs.
    pub oidc_audience: String,
    /// Optional offline pinned JWKS JSON for air-gapped OIDC verification.
    pub pinned_jwks_json: Option<Value>,
    /// Optional immutable numeric GitHub owner/org ID restricting auto-provisioning.
    pub oidc_allowed_owner_id: Option<i64>,
    /// Whether opt-in CI auto-provisioning of new `Project`s is enabled.
    pub auto_provision_enabled: bool,
    /// Default PR summary comment toggle inherited by linked projects.
    pub pr_comment_enabled_default: bool,
    /// Opt-in flag enabling server-side `ScanJob` execution on linked projects (default `false`).
    pub server_scan_enabled: bool,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

/// Shared runtime dependencies for GitHub App auth, OIDC JWKS caching, and outbound HTTP calls.
#[derive(Debug, Clone)]
pub struct GitHubRuntime {
    /// Optional AEAD keyring used to encrypt/decrypt GitHub App private keys and webhook secrets.
    pub encryption_keyring: Option<Arc<KeyRing>>,
    /// Base SSRF policy applied to all GitHub / GHES / OIDC outbound HTTP calls.
    pub ssrf_policy: SsrfPolicy,
    /// Optional global PEM CA bundle path mounted on disk.
    pub extra_ca_certs_path: Option<PathBuf>,
    /// Optional global in-memory PEM CA bundles.
    pub extra_ca_certs_pem: Vec<Vec<u8>>,
    /// In-memory Installation Access Token cache with early refresh.
    pub iat_cache: Arc<IatCache>,
    /// In-memory OIDC JWKS cache with TTL and rate-limited `kid` refresh.
    pub jwks_cache: Arc<JwksCache>,
    /// Optional canonical public base URL for `ephor Server` deep links in Check Runs & PR comments.
    pub public_base_url: Option<String>,
}

impl Default for GitHubRuntime {
    fn default() -> Self {
        Self {
            encryption_keyring: None,
            ssrf_policy: SsrfPolicy::new(),
            extra_ca_certs_path: None,
            extra_ca_certs_pem: Vec::new(),
            iat_cache: Arc::new(IatCache::new()),
            jwks_cache: Arc::new(JwksCache::new()),
            public_base_url: None,
        }
    }
}

impl GitHubRuntime {
    /// Constructs a [`GitHubRuntime`] from a validated [`ServerConfig`].
    pub fn from_server_config(config: &ServerConfig) -> ServerResult<Self> {
        Ok(Self {
            encryption_keyring: config.keyring.clone().map(Arc::new),
            ssrf_policy: config.outbound_ssrf_policy.clone(),
            extra_ca_certs_path: config.outbound_ca_cert_path.clone(),
            extra_ca_certs_pem: config.outbound_ca_certs_pem.clone(),
            iat_cache: Arc::new(IatCache::new()),
            jwks_cache: Arc::new(JwksCache::new()),
            public_base_url: config.public_base_url.clone(),
        })
    }

    /// Builds an SSRF-hardened [`OutboundHttpClient`] incorporating global and optional
    /// per-installation GHES private CA PEM certificates.
    pub fn build_http_client(
        &self,
        custom_ca_pem: Option<&str>,
    ) -> Result<OutboundHttpClient, OutboundHttpError> {
        let mut cfg = OutboundHttpConfig::with_ssrf_policy(self.ssrf_policy.clone());
        cfg.extra_ca_certs_pem.clone_from(&self.extra_ca_certs_pem);
        if let Some(ref path) = self.extra_ca_certs_path {
            cfg = cfg.with_extra_ca_certs_path(path.clone());
        }
        if let Some(pem) = custom_ca_pem.map(str::trim).filter(|s| !s.is_empty()) {
            cfg = cfg.with_extra_ca_cert_pem(pem.as_bytes().to_vec());
        }
        OutboundHttpClient::new(cfg)
    }

    /// Returns a valid Installation Access Token for `inst`, consulting [`IatCache`] first and
    /// exchanging a fresh `RS256` App JWT when needed.
    pub async fn get_installation_token(
        &self,
        pool: &PgPool,
        inst: &GitHubInstallationRow,
        api: &GitHubApiClient,
    ) -> Result<Zeroizing<String>, String> {
        if let Some(cached) = self.iat_cache.get_valid(inst.id).await {
            return Ok(cached);
        }

        let keyring = self.encryption_keyring.as_deref().ok_or_else(|| {
            "encryption keyring is not configured (set EPHOR_ENCRYPTION_KEY)".to_string()
        })?;

        let private_key_pem = load_encrypted_secret(
            pool,
            keyring,
            inst.organization_id,
            SECRET_PURPOSE_GITHUB_PRIVATE_KEY,
            inst.private_key_secret_id,
        )
        .await
        .map_err(|err| format!("failed to decrypt GitHub App private key: {err}"))?
        .ok_or_else(|| {
            "GitHub App private key secret not found in encrypted_secrets".to_string()
        })?;

        let issuer = inst
            .client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| inst.app_id.to_string(), str::to_string);

        let app_jwt = generate_app_jwt(&issuer, &private_key_pem, Utc::now())
            .map_err(|err| format!("failed to generate GitHub App RS256 JWT: {err}"))?;

        let iat = api
            .exchange_installation_token(inst.installation_id, &app_jwt)
            .await
            .map_err(|err| {
                format!("failed to exchange GitHub App Installation Access Token: {err}")
            })?;

        let token = iat.token.clone();
        self.iat_cache.insert(inst.id, iat).await;
        Ok(token)
    }
}

/// [`PostScanHook`] implementation that enqueues `github_pr_feedback` jobs for PR scans on
/// projects linked via `github_project_links`.
#[derive(Debug, Default, Clone, Copy)]
pub struct GitHubPostScanHook;

impl PostScanHook for GitHubPostScanHook {
    fn on_scan_completed(&self, pool: PgPool, event: ScanCompletedEvent) -> PostScanHookFuture {
        Box::pin(async move {
            if event.is_server_scan {
                return Ok(());
            }
            let Some(pr_number) = event.pr_number else {
                return Ok(());
            };

            let linked: Option<Uuid> = sqlx::query_scalar(
                "SELECT installation_id FROM github_project_links WHERE project_id = $1",
            )
            .bind(event.project_id)
            .fetch_optional(&pool)
            .await
            .map_err(|err| format!("failed to check github_project_links: {err}"))?;

            if linked.is_none() {
                return Ok(());
            }

            enqueue_job(
                &pool,
                JOB_TYPE_GITHUB_PR_FEEDBACK,
                json!({
                    "scan_run_id": event.scan_run_id,
                    "project_id": event.project_id,
                    "pr_number": pr_number,
                }),
                GITHUB_PR_FEEDBACK_MAX_ATTEMPTS,
            )
            .await
            .map_err(|err| format!("failed to enqueue github_pr_feedback job: {err}"))?;

            Ok(())
        })
    }
}

/// Registers the asynchronous `github_pr_feedback` background job handler in `registry`.
pub fn register_github_handlers(registry: &mut JobRegistry, runtime: GitHubRuntime) {
    registry.register(JOB_TYPE_GITHUB_PR_FEEDBACK, move |pool, job| {
        process_github_pr_feedback_job(pool, job, runtime.clone())
    });
}
