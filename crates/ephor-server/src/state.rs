//! Shared application state passed into `axum` handlers.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;

use crate::auth::oidc::{OidcCache, DEFAULT_JWKS_MIN_REFRESH_INTERVAL};
use crate::auth::rate_limit::LoginRateLimiter;
use crate::auth::{AuthModeStatus, LocalAuthProvider};
use crate::config::{
    ServerConfig, DEFAULT_LOGIN_RATE_LIMIT_MAX_ATTEMPTS, DEFAULT_LOGIN_RATE_LIMIT_WINDOW_SECS,
    DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_INGESTION_BYTES, DEFAULT_SESSION_ABSOLUTE_TTL_SECS,
    DEFAULT_SESSION_SLIDING_TTL_SECS,
};
use crate::crypto::KeyRing;
use crate::db::Organization;
use crate::error::ServerResult;
use crate::integrations::github::GitHubRuntime;
use crate::integrations::gitlab::oidc::JwksCache;
use crate::net::{OutboundHttpClient, OutboundHttpConfig, RedirectMode};
use crate::observability::{global_metrics, MetricsRegistry};
use crate::webhooks::DEFAULT_WEBHOOK_MAX_ATTEMPTS;

/// Shared state cloned across HTTP request handlers.
#[derive(Debug, Clone)]
pub struct AppState {
    /// Live PostgreSQL connection pool.
    pub pool: PgPool,
    /// Whether the vendored Swagger UI is mounted at `/api/v1/docs`.
    pub enable_swagger_ui: bool,
    /// Maximum request body size enforced by HTTP middleware.
    pub max_body_bytes: usize,
    /// Maximum decompressed scan ingestion payload size in bytes.
    pub max_ingestion_bytes: usize,
    /// Bootstrapped default `Organization` for this instance.
    pub default_organization: Organization,
    /// Built-in local Argon2id authentication provider.
    pub local_auth: Arc<LocalAuthProvider>,
    /// Anti-bruteforce login rate limiter.
    pub login_rate_limiter: Arc<LoginRateLimiter>,
    /// Whether session cookies emit the `Secure` attribute.
    pub session_cookie_secure: bool,
    /// Sliding session expiration duration.
    pub session_sliding_ttl: Duration,
    /// Hard maximum session duration.
    pub session_absolute_ttl: Duration,
    /// Optional canonical public base URL for CSRF `Origin` checks, OIDC callbacks, and SCM/webhook deep links.
    pub public_base_url: Option<String>,
    /// Optional directory containing the built Web Console SPA assets.
    pub web_dir: Option<PathBuf>,
    /// Optional rotatable AEAD encryption keyring for SSO/LDAP/webhook integration secrets.
    pub keyring: Option<Arc<KeyRing>>,
    /// SSRF-hardened, air-gapped `rustls` outbound HTTP client for OIDC/SCM calls.
    pub outbound_http: Arc<OutboundHttpClient>,
    /// Bounded in-memory OIDC Discovery & JWKS cache with rate-limited unknown-`kid` re-fetch.
    pub oidc_cache: Arc<OidcCache>,
    /// SSRF-hardened `rustls` outbound HTTP client (`RedirectMode::None`) used for webhooks.
    pub webhook_http_client: Arc<OutboundHttpClient>,
    /// Default maximum delivery attempts for queued outbound webhooks before `dead_letter`.
    pub webhook_max_attempts: i32,
    /// Shared GitHub / GHES integration runtime (AEAD keyring, SSRF client config, IAT & JWKS caches).
    pub github: GitHubRuntime,
    /// Base SSRF-hardened outbound HTTP configuration shared across SCM and OIDC clients.
    pub outbound_http_base: OutboundHttpConfig,
    /// Shared in-memory JWKS cache for GitLab CI OIDC verification.
    pub jwks_cache: JwksCache,
    /// Shared Prometheus metrics registry rendered on the internal `/metrics` listener.
    pub metrics: Arc<MetricsRegistry>,
}

impl AppState {
    /// Constructs [`AppState`] from a [`ServerConfig`], live pool, and bootstrapped default org,
    /// returning a configuration error if outbound TLS CA bundles or GitHub runtime setup fail.
    pub fn try_from_config(
        config: &ServerConfig,
        pool: PgPool,
        default_organization: Organization,
    ) -> ServerResult<Self> {
        let http_client = Arc::new(config.build_webhook_http_client()?);
        Self::try_from_config_with_clients(
            config,
            pool,
            default_organization,
            http_client,
            Arc::new(OidcCache::new(DEFAULT_JWKS_MIN_REFRESH_INTERVAL)),
        )
    }

    /// Constructs [`AppState`] from a [`ServerConfig`], live pool, and bootstrapped default org.
    pub fn from_config(
        config: &ServerConfig,
        pool: PgPool,
        default_organization: Organization,
    ) -> Self {
        Self::try_from_config(config, pool, default_organization)
            .expect("ServerConfig outbound HTTP client must be valid")
    }

    /// Fallible constructor accepting explicitly injected [`OutboundHttpClient`] and [`OidcCache`],
    /// propagating [`GitHubRuntime::from_server_config`] errors cleanly without swallowing them.
    pub fn try_from_config_with_clients(
        config: &ServerConfig,
        pool: PgPool,
        default_organization: Organization,
        outbound_http: Arc<OutboundHttpClient>,
        oidc_cache: Arc<OidcCache>,
    ) -> ServerResult<Self> {
        let github = GitHubRuntime::from_server_config(config)?;
        Ok(Self {
            pool,
            enable_swagger_ui: config.enable_swagger_ui,
            max_body_bytes: config.max_body_bytes,
            max_ingestion_bytes: config.max_ingestion_bytes,
            default_organization,
            local_auth: Arc::new(LocalAuthProvider {
                local_auth_enabled: config.local_auth_enabled,
                break_glass_enabled: config.break_glass_enabled,
            }),
            login_rate_limiter: Arc::new(LoginRateLimiter::new(
                config.login_rate_limit_max_attempts,
                config.login_rate_limit_window,
            )),
            session_cookie_secure: config.session_cookie_secure,
            session_sliding_ttl: config.session_sliding_ttl,
            session_absolute_ttl: config.session_absolute_ttl,
            public_base_url: config.public_base_url.clone(),
            web_dir: config.web_dir.clone(),
            keyring: config.keyring.clone().map(Arc::new),
            outbound_http: Arc::clone(&outbound_http),
            oidc_cache,
            webhook_http_client: outbound_http,
            webhook_max_attempts: config.webhook_max_attempts.max(1),
            github,
            outbound_http_base: config.outbound_http_config(),
            jwks_cache: JwksCache::new(),
            metrics: global_metrics(),
        })
    }

    /// Constructs [`AppState`] with explicitly injected [`OutboundHttpClient`] and [`OidcCache`].
    pub fn from_config_with_clients(
        config: &ServerConfig,
        pool: PgPool,
        default_organization: Organization,
        outbound_http: Arc<OutboundHttpClient>,
        oidc_cache: Arc<OidcCache>,
    ) -> Self {
        Self::try_from_config_with_clients(
            config,
            pool,
            default_organization,
            outbound_http,
            oidc_cache,
        )
        .expect("ServerConfig GitHub runtime must be valid")
    }

    /// Constructs [`AppState`] with standard defaults for programmatic callers and tests.
    pub fn new(pool: PgPool, default_organization: Organization, enable_swagger_ui: bool) -> Self {
        let http_client = Arc::new(
            OutboundHttpClient::new(
                OutboundHttpConfig::default().with_redirect_mode(RedirectMode::None),
            )
            .expect("default rustls outbound HTTP client must build"),
        );
        Self {
            pool,
            enable_swagger_ui,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_ingestion_bytes: DEFAULT_MAX_INGESTION_BYTES,
            default_organization,
            local_auth: Arc::new(LocalAuthProvider {
                local_auth_enabled: true,
                break_glass_enabled: true,
            }),
            login_rate_limiter: Arc::new(LoginRateLimiter::new(
                DEFAULT_LOGIN_RATE_LIMIT_MAX_ATTEMPTS,
                Duration::from_secs(DEFAULT_LOGIN_RATE_LIMIT_WINDOW_SECS),
            )),
            session_cookie_secure: false,
            session_sliding_ttl: Duration::from_secs(DEFAULT_SESSION_SLIDING_TTL_SECS),
            session_absolute_ttl: Duration::from_secs(DEFAULT_SESSION_ABSOLUTE_TTL_SECS),
            public_base_url: None,
            web_dir: None,
            keyring: None,
            outbound_http: Arc::clone(&http_client),
            oidc_cache: Arc::new(OidcCache::new(DEFAULT_JWKS_MIN_REFRESH_INTERVAL)),
            webhook_http_client: http_client,
            webhook_max_attempts: DEFAULT_WEBHOOK_MAX_ATTEMPTS,
            github: GitHubRuntime::default(),
            outbound_http_base: OutboundHttpConfig::default(),
            jwks_cache: JwksCache::new(),
            metrics: global_metrics(),
        }
    }

    /// Replaces the outbound webhook [`OutboundHttpClient`] (used by tests with custom DNS lookups).
    #[must_use]
    pub fn with_webhook_http_client(mut self, client: OutboundHttpClient) -> Self {
        self.webhook_http_client = Arc::new(client);
        self
    }

    /// Replaces the outbound OIDC/integration [`OutboundHttpClient`].
    #[must_use]
    pub fn with_outbound_http_client(mut self, client: OutboundHttpClient) -> Self {
        self.outbound_http = Arc::new(client);
        self
    }

    /// Replaces the [`OidcCache`] (e.g. for custom JWKS refresh cooldown intervals in tests).
    #[must_use]
    pub fn with_oidc_cache(mut self, cache: OidcCache) -> Self {
        self.oidc_cache = Arc::new(cache);
        self
    }

    /// Returns static synchronous auth mode flags (prefer [`Self::resolve_auth_modes`] for live DB state).
    pub fn auth_modes(&self) -> AuthModeStatus {
        AuthModeStatus {
            local_auth_enabled: self.local_auth.local_auth_enabled,
            break_glass_enabled: self.local_auth.break_glass_enabled,
            oidc_enabled: false,
            ldap_enabled: false,
        }
    }

    /// Dynamically resolves active authentication modes including enabled DB-backed OIDC and LDAP providers.
    pub async fn resolve_auth_modes(&self) -> AuthModeStatus {
        let mut status = self.auth_modes();
        if let Ok(oidc_enabled) = crate::auth::oidc::has_enabled_oidc_provider(&self.pool).await {
            status.oidc_enabled = oidc_enabled;
        }
        if let Ok(ldap_enabled) = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM ldap_providers WHERE enabled = TRUE)",
        )
        .fetch_one(&self.pool)
        .await
        {
            status.ldap_enabled = ldap_enabled;
        }
        status
    }
}
