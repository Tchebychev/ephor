//! Runtime configuration types for `ephor-server`.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use clap::ValueEnum;

use crate::crypto::KeyRing;
use crate::error::{ServerError, ServerResult};
use crate::net::{OutboundHttpClient, OutboundHttpConfig, ProxyMode, RedirectMode, SsrfPolicy};
use crate::webhooks::DEFAULT_WEBHOOK_MAX_ATTEMPTS;

/// Operational role executed by a running `ephor-server` process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Role {
    /// Run both the HTTP API server and the background PostgreSQL worker loop (scanner disabled unless `--enable-scanner`).
    All,
    /// Run only the stateless HTTP API server.
    Api,
    /// Run only the background PostgreSQL `SKIP LOCKED` core worker loop.
    Worker,
    /// Run only the isolated opt-in server-side `Scanner` worker loop (`queue = 'scanner'`).
    Scanner,
}

impl Role {
    /// Returns `true` when this role serves HTTP traffic.
    pub fn runs_api(self) -> bool {
        matches!(self, Self::All | Self::Api)
    }

    /// Returns `true` when this role polls and executes core background jobs.
    pub fn runs_worker(self) -> bool {
        matches!(self, Self::All | Self::Worker)
    }

    /// Returns `true` when this role executes isolated server-side `ScanJob`s.
    pub fn runs_scanner(self) -> bool {
        matches!(self, Self::Scanner)
    }
}

/// Default concurrent `ScanJob` executions per `--role scanner` worker.
pub const DEFAULT_SCANNER_CONCURRENCY: usize = 2;

/// Default execution timeout per `ScanJob` in seconds (15 minutes).
pub const DEFAULT_SCANNER_TIMEOUT_SECS: u64 = 15 * 60;

/// Default maximum cloned workspace size per `ScanJob` in bytes (2 GiB).
pub const DEFAULT_SCANNER_MAX_WORKSPACE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Default lease heartbeat interval for running `ScanJob`s in seconds.
pub const DEFAULT_SCANNER_HEARTBEAT_SECS: u64 = 30;

/// Default bind address (`0.0.0.0:8080`).
pub const DEFAULT_BIND_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080);

/// Default bind address for the dedicated internal Prometheus `/metrics` listener (`0.0.0.0:9090`).
pub const DEFAULT_METRICS_BIND_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9090);

/// Default slug for the bootstrapped `Organization`.
pub const DEFAULT_BOOTSTRAP_ORG_SLUG: &str = "default";

/// Default display name for the bootstrapped `Organization`.
pub const DEFAULT_BOOTSTRAP_ORG_NAME: &str = "Default Organization";

/// Default display name for the bootstrapped `Admin` account.
pub const DEFAULT_BOOTSTRAP_ADMIN_NAME: &str = "Bootstrap Admin";

/// Default maximum connections in the PostgreSQL pool.
pub const DEFAULT_MAX_DB_CONNECTIONS: u32 = 16;

/// Default maximum request body size accepted by HTTP routes (50 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 50 * 1024 * 1024;

/// Default maximum decompressed scan ingestion payload size (50 MiB).
pub const DEFAULT_MAX_INGESTION_BYTES: usize = 50 * 1024 * 1024;

/// Default worker poll interval when the queue is empty.
pub const DEFAULT_WORKER_POLL_INTERVAL_MS: u64 = 500;

/// Default worker job lease timeout in seconds before stale `running` jobs are reclaimed.
pub const DEFAULT_WORKER_LEASE_TIMEOUT_SECS: i64 = 300;

/// Default periodic interval in seconds between `AcceptedRisk` expiration sweeps in workers.
pub const DEFAULT_TRIAGE_EXPIRATION_INTERVAL_SECS: u64 = 30;

/// Default periodic interval in seconds between PostgreSQL retention sweeps in workers (1 hour).
pub const DEFAULT_RETENTION_SWEEP_INTERVAL_SECS: u64 = 3600;

/// Default sliding session TTL in seconds (8 hours).
pub const DEFAULT_SESSION_SLIDING_TTL_SECS: u64 = 8 * 60 * 60;

/// Default hard absolute session TTL in seconds (24 hours).
pub const DEFAULT_SESSION_ABSOLUTE_TTL_SECS: u64 = 24 * 60 * 60;

/// Default maximum failed login attempts per IP/email inside the rate-limit window.
pub const DEFAULT_LOGIN_RATE_LIMIT_MAX_ATTEMPTS: u32 = 10;

/// Default anti-bruteforce login rate-limit window in seconds.
pub const DEFAULT_LOGIN_RATE_LIMIT_WINDOW_SECS: u64 = 60;

/// Validated configuration for running `ephor-server` in `serve` mode.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// Process role (`all`, `api`, or `worker`).
    pub role: Role,
    /// Socket address bound by the HTTP API server.
    pub bind: SocketAddr,
    /// Optional bind address for the dedicated internal Prometheus `/metrics` listener (`None` disables it).
    pub metrics_bind: Option<SocketAddr>,
    /// PostgreSQL connection string (`postgres://...`).
    pub database_url: String,
    /// Run embedded SQL migrations automatically on startup (dev/standalone convenience).
    pub auto_migrate: bool,
    /// Expose the vendored Swagger UI at `/api/v1/docs`.
    pub enable_swagger_ui: bool,
    /// Slug of the default `Organization` created idempotently on startup.
    pub bootstrap_org_slug: String,
    /// Display name of the default `Organization` created idempotently on startup.
    pub bootstrap_org_name: String,
    /// Optional email of the bootstrap `Admin` account created idempotently on startup.
    pub bootstrap_admin_email: Option<String>,
    /// Optional initial password of the bootstrap `Admin` account (hashed via Argon2id).
    pub bootstrap_admin_password: Option<String>,
    /// Display name of the bootstrap `Admin` account.
    pub bootstrap_admin_name: String,
    /// Whether normal local email+password logins are enabled (`true` by default).
    pub local_auth_enabled: bool,
    /// Whether designated break-glass accounts may log in when `local_auth_enabled` is `false`.
    pub break_glass_enabled: bool,
    /// Set the `Secure` attribute on session cookies (`true` for TLS production, `false` for HTTP dev).
    pub session_cookie_secure: bool,
    /// Sliding session expiration duration refreshed on activity.
    pub session_sliding_ttl: Duration,
    /// Absolute maximum session lifetime regardless of activity.
    pub session_absolute_ttl: Duration,
    /// Maximum failed local login attempts allowed per IP/email inside [`Self::login_rate_limit_window`].
    pub login_rate_limit_max_attempts: u32,
    /// Sliding window for login anti-bruteforce rate limiting.
    pub login_rate_limit_window: Duration,
    /// Optional canonical public base URL (e.g. `https://ephor.example.com`) for CSRF `Origin` checks.
    pub public_base_url: Option<String>,
    /// Optional path to the built Web Console SPA static directory (served with SPA fallback).
    pub web_dir: Option<PathBuf>,
    /// Maximum PostgreSQL pool connections.
    pub max_db_connections: u32,
    /// Maximum HTTP request body size in bytes.
    pub max_body_bytes: usize,
    /// Maximum decompressed scan ingestion payload size in bytes (anti-zip-bomb limit).
    pub max_ingestion_bytes: usize,
    /// Delay between worker polls when no job is immediately claimable.
    pub worker_poll_interval: Duration,
    /// Seconds after which a `running` job whose worker disappeared may be reclaimed.
    pub worker_lease_timeout_secs: i64,
    /// Interval between periodic PostgreSQL retention sweeps in workers.
    pub retention_sweep_interval: Duration,
    /// Optional rotatable AEAD encryption keyring (`EPHOR_ENCRYPTION_KEY` / `EPHOR_ENCRYPTION_KEYS`) for storing & signing integration secrets.
    pub keyring: Option<KeyRing>,
    /// Outbound HTTP SSRF policy applied to OIDC/JWKS, webhooks, SCM, and external integrations.
    pub outbound_ssrf_policy: SsrfPolicy,
    /// Optional path to a PEM CA bundle file trusted by outbound TLS clients.
    pub outbound_ca_cert_path: Option<PathBuf>,
    /// Additional in-memory PEM CA bundles trusted by outbound TLS clients.
    pub outbound_ca_certs_pem: Vec<Vec<u8>>,
    /// Proxy routing policy (`Env`, `Explicit`, or `Disabled`) for outbound HTTP requests.
    pub outbound_proxy: ProxyMode,
    /// Default maximum delivery attempts for queued outbound webhooks before `dead_letter`.
    pub webhook_max_attempts: i32,
    /// Opt-in flag enabling the embedded `Scanner` loop alongside `--role all` (local dev only; default `false`).
    pub enable_scanner: bool,
    /// Maximum concurrent `ScanJob` executions per `Scanner` worker (default `2`).
    pub scanner_concurrency: usize,
    /// Maximum wall-clock execution timeout per `ScanJob` (default `15 min`).
    pub scanner_timeout: Duration,
    /// Maximum disk usage allowed for an ephemeral cloned workspace in bytes (default `2 GiB`).
    pub scanner_max_workspace_bytes: u64,
    /// Optional base directory for ephemeral `Scanner` workspaces (defaults to OS temp dir).
    pub scanner_work_dir: Option<PathBuf>,
    /// Optional directory containing curated SAST rule packs for `--role scanner`.
    pub scanner_rules_dir: Option<PathBuf>,
    /// Optional cache directory containing `bin/` and `osv-db/` for `--role scanner`.
    pub scanner_cache_dir: Option<PathBuf>,
    /// Optional periodic interval for opt-in offline OSV database refresh on `--role scanner` (`None` = strictly offline).
    pub scanner_osv_sync_interval: Option<Duration>,
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("role", &self.role)
            .field("bind", &self.bind)
            .field("metrics_bind", &self.metrics_bind)
            .field("database_url", &"[REDACTED]")
            .field("auto_migrate", &self.auto_migrate)
            .field("enable_swagger_ui", &self.enable_swagger_ui)
            .field("bootstrap_org_slug", &self.bootstrap_org_slug)
            .field("bootstrap_org_name", &self.bootstrap_org_name)
            .field("bootstrap_admin_email", &self.bootstrap_admin_email)
            .field(
                "bootstrap_admin_password",
                &self.bootstrap_admin_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("bootstrap_admin_name", &self.bootstrap_admin_name)
            .field("local_auth_enabled", &self.local_auth_enabled)
            .field("break_glass_enabled", &self.break_glass_enabled)
            .field("session_cookie_secure", &self.session_cookie_secure)
            .field("session_sliding_ttl", &self.session_sliding_ttl)
            .field("session_absolute_ttl", &self.session_absolute_ttl)
            .field(
                "login_rate_limit_max_attempts",
                &self.login_rate_limit_max_attempts,
            )
            .field("login_rate_limit_window", &self.login_rate_limit_window)
            .field("public_base_url", &self.public_base_url)
            .field("web_dir", &self.web_dir)
            .field("max_db_connections", &self.max_db_connections)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_ingestion_bytes", &self.max_ingestion_bytes)
            .field("worker_poll_interval", &self.worker_poll_interval)
            .field("worker_lease_timeout_secs", &self.worker_lease_timeout_secs)
            .field("retention_sweep_interval", &self.retention_sweep_interval)
            .field("keyring", &self.keyring)
            .field("outbound_ssrf_policy", &self.outbound_ssrf_policy)
            .field("outbound_ca_cert_path", &self.outbound_ca_cert_path)
            .field(
                "outbound_ca_certs_pem_count",
                &self.outbound_ca_certs_pem.len(),
            )
            .field("outbound_proxy", &self.outbound_proxy)
            .field("webhook_max_attempts", &self.webhook_max_attempts)
            .field("enable_scanner", &self.enable_scanner)
            .field("scanner_concurrency", &self.scanner_concurrency)
            .field("scanner_timeout", &self.scanner_timeout)
            .field(
                "scanner_max_workspace_bytes",
                &self.scanner_max_workspace_bytes,
            )
            .field("scanner_work_dir", &self.scanner_work_dir)
            .field("scanner_rules_dir", &self.scanner_rules_dir)
            .field("scanner_cache_dir", &self.scanner_cache_dir)
            .field("scanner_osv_sync_interval", &self.scanner_osv_sync_interval)
            .finish()
    }
}

impl ServerConfig {
    /// Builds the base [`OutboundHttpConfig`] shared across outbound SCM, OIDC, and webhook clients.
    pub fn outbound_http_config(&self) -> OutboundHttpConfig {
        OutboundHttpConfig {
            ssrf_policy: self.outbound_ssrf_policy.clone(),
            extra_ca_certs_pem: self.outbound_ca_certs_pem.clone(),
            extra_ca_certs_path: self.outbound_ca_cert_path.clone(),
            proxy: self.outbound_proxy.clone(),
            ..OutboundHttpConfig::default()
        }
    }

    /// Constructs a [`ServerConfig`] with standard defaults for the given database URL.
    pub fn with_defaults(database_url: impl Into<String>) -> Self {
        Self {
            role: Role::All,
            bind: DEFAULT_BIND_ADDR,
            metrics_bind: None,
            database_url: database_url.into(),
            auto_migrate: false,
            enable_swagger_ui: false,
            bootstrap_org_slug: DEFAULT_BOOTSTRAP_ORG_SLUG.to_string(),
            bootstrap_org_name: DEFAULT_BOOTSTRAP_ORG_NAME.to_string(),
            bootstrap_admin_email: None,
            bootstrap_admin_password: None,
            bootstrap_admin_name: DEFAULT_BOOTSTRAP_ADMIN_NAME.to_string(),
            local_auth_enabled: true,
            break_glass_enabled: true,
            session_cookie_secure: true,
            session_sliding_ttl: Duration::from_secs(DEFAULT_SESSION_SLIDING_TTL_SECS),
            session_absolute_ttl: Duration::from_secs(DEFAULT_SESSION_ABSOLUTE_TTL_SECS),
            login_rate_limit_max_attempts: DEFAULT_LOGIN_RATE_LIMIT_MAX_ATTEMPTS,
            login_rate_limit_window: Duration::from_secs(DEFAULT_LOGIN_RATE_LIMIT_WINDOW_SECS),
            public_base_url: None,
            web_dir: None,
            max_db_connections: DEFAULT_MAX_DB_CONNECTIONS,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_ingestion_bytes: DEFAULT_MAX_INGESTION_BYTES,
            worker_poll_interval: Duration::from_millis(DEFAULT_WORKER_POLL_INTERVAL_MS),
            worker_lease_timeout_secs: DEFAULT_WORKER_LEASE_TIMEOUT_SECS,
            retention_sweep_interval: Duration::from_secs(DEFAULT_RETENTION_SWEEP_INTERVAL_SECS),
            keyring: None,
            outbound_ssrf_policy: SsrfPolicy::new(),
            outbound_ca_cert_path: None,
            outbound_ca_certs_pem: Vec::new(),
            outbound_proxy: ProxyMode::Env,
            webhook_max_attempts: DEFAULT_WEBHOOK_MAX_ATTEMPTS,
            enable_scanner: false,
            scanner_concurrency: DEFAULT_SCANNER_CONCURRENCY,
            scanner_timeout: Duration::from_secs(DEFAULT_SCANNER_TIMEOUT_SECS),
            scanner_max_workspace_bytes: DEFAULT_SCANNER_MAX_WORKSPACE_BYTES,
            scanner_work_dir: None,
            scanner_rules_dir: None,
            scanner_cache_dir: None,
            scanner_osv_sync_interval: None,
        }
    }

    /// Builds an SSRF-hardened [`OutboundHttpClient`] configured for outbound webhook delivery
    /// (`RedirectMode::None` is unconditionally enforced).
    pub fn build_webhook_http_client(&self) -> ServerResult<OutboundHttpClient> {
        let http_cfg = self
            .outbound_http_config()
            .with_redirect_mode(RedirectMode::None);
        OutboundHttpClient::new(http_cfg).map_err(|err| {
            ServerError::Config(format!("failed to build webhook HTTP client: {err}"))
        })
    }
}
