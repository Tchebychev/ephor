//! GitHub & GHES integration (`github.com` and GitHub Enterprise Server):
//! GitHub App auth, incoming webhook verification, keyless GitHub Actions OIDC ingestion,
//! guided repository import, and server-side repository scanning.

pub mod client;
pub mod oidc;
pub mod webhook;

use std::path::PathBuf;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::ServerConfig;
use crate::crypto::{load_encrypted_secret, KeyRing};
use crate::error::ServerResult;
use crate::integrations::github::client::{generate_app_jwt, GitHubApiClient, IatCache};
use crate::integrations::github::oidc::JwksCache;
use crate::net::{OutboundHttpClient, OutboundHttpConfig, OutboundHttpError, SsrfPolicy};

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
