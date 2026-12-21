//! Command-line interface for `ephor-server`.

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::{ArgAction, Args, Parser, Subcommand};

pub use crate::config::Role;
use crate::config::{
    ServerConfig, DEFAULT_BIND_ADDR, DEFAULT_BOOTSTRAP_ADMIN_NAME, DEFAULT_BOOTSTRAP_ORG_NAME,
    DEFAULT_BOOTSTRAP_ORG_SLUG, DEFAULT_LOGIN_RATE_LIMIT_MAX_ATTEMPTS,
    DEFAULT_LOGIN_RATE_LIMIT_WINDOW_SECS, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_DB_CONNECTIONS,
    DEFAULT_MAX_INGESTION_BYTES, DEFAULT_RETENTION_SWEEP_INTERVAL_SECS,
    DEFAULT_SCANNER_CONCURRENCY, DEFAULT_SCANNER_MAX_WORKSPACE_BYTES, DEFAULT_SCANNER_TIMEOUT_SECS,
    DEFAULT_SESSION_ABSOLUTE_TTL_SECS, DEFAULT_SESSION_SLIDING_TTL_SECS,
    DEFAULT_WORKER_LEASE_TIMEOUT_SECS, DEFAULT_WORKER_POLL_INTERVAL_MS,
};
use crate::crypto::{KeyRing, DEFAULT_ROTATION_BATCH_SIZE};
use crate::error::{ServerError, ServerResult};
use crate::net::{ProxyMode, SsrfPolicy};
use crate::webhooks::DEFAULT_WEBHOOK_MAX_ATTEMPTS;

/// Top-level CLI parser for the `ephor-server` binary.
#[derive(Debug, Parser)]
#[command(
    name = "ephor-server",
    version,
    about = "ephor Server — self-hosted AppSec web platform and API"
)]
pub struct Cli {
    /// PostgreSQL connection string (`postgres://...`).
    #[arg(long, env = "DATABASE_URL", global = true)]
    pub database_url: Option<String>,

    /// Default `serve` options when invoked without an explicit subcommand.
    #[command(flatten)]
    pub serve: ServeArgs,

    /// Optional subcommand (`serve` or `migrate`). Defaults to `serve` when omitted.
    #[command(subcommand)]
    pub command: Option<Command>,
}

/// Supported subcommands of `ephor-server`.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Start the HTTP API server and/or background worker loop.
    Serve(ServeArgs),
    /// Run embedded PostgreSQL migrations serialized by `pg_advisory_lock` and exit.
    Migrate,
    /// Re-encrypt `encrypted_secrets` rows to the active AEAD key in zero-downtime batches.
    RotateKeys(RotateKeysArgs),
    /// Export the compile-time `OpenAPI` 3.1 JSON specification without connecting to PostgreSQL.
    Openapi(OpenapiArgs),
}

/// Flags for the `ephor-server openapi` subcommand.
#[derive(Debug, Clone, Args)]
pub struct OpenapiArgs {
    /// Optional output file path (writes to stdout when omitted).
    #[arg(long, short = 'o')]
    pub output: Option<PathBuf>,
}

/// Flags for the `ephor-server rotate-keys` subcommand.
#[derive(Clone, Args)]
pub struct RotateKeysArgs {
    /// Active encryption key (`[key_id:]<base64-32-bytes>`).
    #[arg(long, env = "EPHOR_ENCRYPTION_KEY")]
    pub encryption_key: Option<String>,

    /// Comma-separated encryption/decryption keys (`v2:<b64>,v1:<b64>`).
    #[arg(long, env = "EPHOR_ENCRYPTION_KEYS")]
    pub encryption_keys: Option<String>,

    /// Number of secret rows rotated per PostgreSQL transaction batch.
    #[arg(long, default_value_t = DEFAULT_ROTATION_BATCH_SIZE)]
    pub batch_size: i64,
}

impl fmt::Debug for RotateKeysArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotateKeysArgs")
            .field(
                "encryption_key",
                &self.encryption_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "encryption_keys",
                &self.encryption_keys.as_ref().map(|_| "[REDACTED]"),
            )
            .field("batch_size", &self.batch_size)
            .finish()
    }
}

/// Flags controlling `ephor-server` runtime serving behavior.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Args)]
pub struct ServeArgs {
    /// Operational role (`all`, `api`, or `worker`).
    #[arg(long, value_enum, env = "EPHOR_ROLE", default_value_t = Role::All)]
    pub role: Role,

    /// Address and port to listen on for HTTP API traffic.
    #[arg(long, env = "EPHOR_BIND", default_value_t = DEFAULT_BIND_ADDR)]
    pub bind: SocketAddr,

    /// Address and port for the dedicated internal Prometheus `/metrics` listener
    /// (default `0.0.0.0:9090`; pass `none` to disable).
    #[arg(long, env = "EPHOR_METRICS_BIND", default_value = "0.0.0.0:9090")]
    pub metrics_bind: String,

    /// Run embedded PostgreSQL migrations automatically on startup (dev/standalone).
    #[arg(long, env = "EPHOR_AUTO_MIGRATE", default_value_t = false)]
    pub auto_migrate: bool,

    /// Enable the vendored Swagger UI at `/api/v1/docs` (zero external network calls).
    #[arg(long, env = "EPHOR_ENABLE_SWAGGER_UI", default_value_t = false)]
    pub enable_swagger_ui: bool,

    /// Slug for the default `Organization` created idempotently on startup.
    #[arg(
        long,
        env = "EPHOR_BOOTSTRAP_ORG_SLUG",
        default_value = DEFAULT_BOOTSTRAP_ORG_SLUG
    )]
    pub bootstrap_org_slug: String,

    /// Display name for the default `Organization` created idempotently on startup.
    #[arg(
        long,
        env = "EPHOR_BOOTSTRAP_ORG_NAME",
        default_value = DEFAULT_BOOTSTRAP_ORG_NAME
    )]
    pub bootstrap_org_name: String,

    /// Optional email for the bootstrap `Admin` user created idempotently on startup.
    #[arg(long, env = "EPHOR_BOOTSTRAP_ADMIN_EMAIL")]
    pub bootstrap_admin_email: Option<String>,

    /// Optional initial password for the bootstrap `Admin` user (hashed with Argon2id).
    #[arg(long, env = "EPHOR_BOOTSTRAP_ADMIN_PASSWORD")]
    pub bootstrap_admin_password: Option<String>,

    /// Display name for the bootstrap `Admin` user.
    #[arg(
        long,
        env = "EPHOR_BOOTSTRAP_ADMIN_NAME",
        default_value = DEFAULT_BOOTSTRAP_ADMIN_NAME
    )]
    pub bootstrap_admin_name: String,

    /// Enable standard local email+password authentication (`true` or `false`).
    #[arg(
        long,
        env = "EPHOR_LOCAL_AUTH_ENABLED",
        default_value_t = true,
        action = ArgAction::Set
    )]
    pub local_auth_enabled: bool,

    /// Allow designated break-glass local accounts to sign in when `--local-auth-enabled=false`.
    #[arg(
        long,
        env = "EPHOR_BREAK_GLASS_ENABLED",
        default_value_t = true,
        action = ArgAction::Set
    )]
    pub break_glass_enabled: bool,

    /// Emit `Secure` attribute on session cookies (`true` for TLS prod, `false` for HTTP dev).
    #[arg(
        long,
        env = "EPHOR_SESSION_COOKIE_SECURE",
        default_value_t = true,
        action = ArgAction::Set
    )]
    pub session_cookie_secure: bool,

    /// Sliding session expiration duration in seconds.
    #[arg(
        long,
        env = "EPHOR_SESSION_SLIDING_TTL_SECS",
        default_value_t = DEFAULT_SESSION_SLIDING_TTL_SECS
    )]
    pub session_sliding_ttl_secs: u64,

    /// Hard absolute session lifetime in seconds.
    #[arg(
        long,
        env = "EPHOR_SESSION_ABSOLUTE_TTL_SECS",
        default_value_t = DEFAULT_SESSION_ABSOLUTE_TTL_SECS
    )]
    pub session_absolute_ttl_secs: u64,

    /// Maximum failed local login attempts per IP/email inside the rate-limit window.
    #[arg(
        long,
        env = "EPHOR_LOGIN_RATE_LIMIT_MAX_ATTEMPTS",
        default_value_t = DEFAULT_LOGIN_RATE_LIMIT_MAX_ATTEMPTS
    )]
    pub login_rate_limit_max_attempts: u32,

    /// Anti-bruteforce login rate-limit window in seconds.
    #[arg(
        long,
        env = "EPHOR_LOGIN_RATE_LIMIT_WINDOW_SECS",
        default_value_t = DEFAULT_LOGIN_RATE_LIMIT_WINDOW_SECS
    )]
    pub login_rate_limit_window_secs: u64,

    /// Optional canonical public base URL (e.g. `https://ephor.example.com`) for CSRF `Origin` checks.
    #[arg(long, env = "EPHOR_PUBLIC_BASE_URL")]
    pub public_base_url: Option<String>,

    /// Optional directory containing the built Web Console SPA assets (served with SPA fallback).
    #[arg(long, env = "EPHOR_WEB_DIR")]
    pub web_dir: Option<PathBuf>,

    /// Maximum PostgreSQL pool connections.
    #[arg(
        long,
        env = "EPHOR_MAX_DB_CONNECTIONS",
        default_value_t = DEFAULT_MAX_DB_CONNECTIONS
    )]
    pub max_db_connections: u32,

    /// Maximum decompressed scan ingestion payload size in bytes (default 50 MiB).
    #[arg(
        long,
        env = "EPHOR_MAX_INGESTION_BYTES",
        default_value_t = DEFAULT_MAX_INGESTION_BYTES
    )]
    pub max_ingestion_bytes: usize,

    /// Worker poll interval in milliseconds when no job is immediately available.
    #[arg(
        long,
        env = "EPHOR_WORKER_POLL_INTERVAL_MS",
        default_value_t = DEFAULT_WORKER_POLL_INTERVAL_MS
    )]
    pub worker_poll_interval_ms: u64,

    /// Worker job lease timeout in seconds before stale `running` jobs are reclaimed.
    #[arg(
        long,
        env = "EPHOR_WORKER_LEASE_TIMEOUT_SECS",
        default_value_t = DEFAULT_WORKER_LEASE_TIMEOUT_SECS
    )]
    pub worker_lease_timeout_secs: i64,

    /// Interval in seconds between periodic PostgreSQL retention sweeps in workers.
    #[arg(
        long,
        env = "EPHOR_RETENTION_SWEEP_INTERVAL_SECS",
        default_value_t = DEFAULT_RETENTION_SWEEP_INTERVAL_SECS
    )]
    pub retention_sweep_interval_secs: u64,

    /// Optional active AEAD encryption key (`[key_id:]<base64-32-bytes>`) for integration & SSO/LDAP secrets.
    #[arg(long, env = "EPHOR_ENCRYPTION_KEY")]
    pub encryption_key: Option<String>,

    /// Optional comma-separated AEAD encryption/decryption keys (`v2:<b64>,v1:<b64>`) for rotation.
    #[arg(long, env = "EPHOR_ENCRYPTION_KEYS")]
    pub encryption_keys: Option<String>,

    /// Admin SSRF allowlist of private CIDR blocks (e.g. `10.20.0.0/16`).
    #[arg(
        long = "outbound-allowed-cidr",
        env = "EPHOR_OUTBOUND_ALLOWED_CIDRS",
        value_delimiter = ','
    )]
    pub outbound_allowed_cidrs: Vec<String>,

    /// Admin SSRF allowlist of exact hostnames or `host:port` targets (no wildcards).
    #[arg(
        long = "outbound-allowed-host",
        env = "EPHOR_OUTBOUND_ALLOWED_HOSTS",
        value_delimiter = ','
    )]
    pub outbound_allowed_hosts: Vec<String>,

    /// Allow plaintext `http://` targets for outbound webhooks/integrations (default `false`, HTTPS-only).
    #[arg(
        long,
        env = "EPHOR_OUTBOUND_ALLOW_HTTP",
        default_value_t = false,
        action = ArgAction::Set
    )]
    pub outbound_allow_http: bool,

    /// Optional path to a PEM CA bundle file trusted by outbound TLS clients (air-gapped PKI).
    #[arg(long, env = "EPHOR_OUTBOUND_CA_CERT_PATH")]
    pub outbound_ca_cert_path: Option<PathBuf>,

    /// Maximum delivery attempts for outbound webhooks before moving to `dead_letter`.
    #[arg(
        long,
        env = "EPHOR_WEBHOOK_MAX_ATTEMPTS",
        default_value_t = DEFAULT_WEBHOOK_MAX_ATTEMPTS
    )]
    pub webhook_max_attempts: i32,

    /// Optional comma-separated private CIDRs/IPs allowlisted by the outbound SSRF guard.
    #[arg(long, env = "EPHOR_SSRF_ALLOW_CIDRS")]
    pub ssrf_allow_cidrs: Option<String>,

    /// Optional comma-separated exact hosts (`host` or `host:port`) allowlisted by the outbound SSRF guard.
    #[arg(long, env = "EPHOR_SSRF_ALLOW_HOSTS")]
    pub ssrf_allow_hosts: Option<String>,

    /// Optional filesystem path to an extra PEM CA bundle trusted for outbound TLS connections.
    #[arg(long, env = "EPHOR_EXTRA_CA_CERTS")]
    pub extra_ca_certs: Option<PathBuf>,

    /// Opt-in flag enabling the embedded `Scanner` loop under `--role all` (local dev only; default `false`).
    #[arg(
        long,
        env = "EPHOR_ENABLE_SCANNER",
        default_value_t = false,
        action = ArgAction::SetTrue
    )]
    pub enable_scanner: bool,

    /// Maximum concurrent `ScanJob` executions per `--role scanner` worker (default `2`).
    #[arg(
        long,
        env = "EPHOR_SCANNER_CONCURRENCY",
        default_value_t = DEFAULT_SCANNER_CONCURRENCY
    )]
    pub scanner_concurrency: usize,

    /// Maximum wall-clock execution timeout per `ScanJob` in seconds (default `900` = 15 minutes).
    #[arg(
        long,
        env = "EPHOR_SCANNER_TIMEOUT_SECS",
        default_value_t = DEFAULT_SCANNER_TIMEOUT_SECS
    )]
    pub scanner_timeout_secs: u64,

    /// Maximum ephemeral workspace disk budget per `ScanJob` in bytes (default `2 GiB`).
    #[arg(
        long,
        env = "EPHOR_SCANNER_MAX_WORKSPACE_BYTES",
        default_value_t = DEFAULT_SCANNER_MAX_WORKSPACE_BYTES
    )]
    pub scanner_max_workspace_bytes: u64,

    /// Optional directory where ephemeral `Scanner` workspaces are created (defaults to OS temp dir).
    #[arg(long, env = "EPHOR_SCANNER_WORK_DIR")]
    pub scanner_work_dir: Option<PathBuf>,

    /// Optional directory containing curated SAST rules for `--role scanner`.
    #[arg(long, env = "EPHOR_SCANNER_RULES_DIR")]
    pub scanner_rules_dir: Option<PathBuf>,

    /// Optional cache directory containing `bin/` and `osv-db/` for `--role scanner`.
    #[arg(long, env = "EPHOR_SCANNER_CACHE_DIR")]
    pub scanner_cache_dir: Option<PathBuf>,

    /// Optional periodic interval in seconds for opt-in OSV vulnerability database sync on `--role scanner` (omit for strictly offline mode).
    #[arg(long, env = "EPHOR_SCANNER_OSV_SYNC_INTERVAL_SECS")]
    pub scanner_osv_sync_interval_secs: Option<u64>,
}

impl fmt::Debug for ServeArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServeArgs")
            .field("role", &self.role)
            .field("bind", &self.bind)
            .field("metrics_bind", &self.metrics_bind)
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
            .field("session_sliding_ttl_secs", &self.session_sliding_ttl_secs)
            .field("session_absolute_ttl_secs", &self.session_absolute_ttl_secs)
            .field(
                "login_rate_limit_max_attempts",
                &self.login_rate_limit_max_attempts,
            )
            .field(
                "login_rate_limit_window_secs",
                &self.login_rate_limit_window_secs,
            )
            .field("public_base_url", &self.public_base_url)
            .field("web_dir", &self.web_dir)
            .field("max_db_connections", &self.max_db_connections)
            .field("max_ingestion_bytes", &self.max_ingestion_bytes)
            .field("worker_poll_interval_ms", &self.worker_poll_interval_ms)
            .field("worker_lease_timeout_secs", &self.worker_lease_timeout_secs)
            .field(
                "retention_sweep_interval_secs",
                &self.retention_sweep_interval_secs,
            )
            .field(
                "encryption_key",
                &self.encryption_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "encryption_keys",
                &self.encryption_keys.as_ref().map(|_| "[REDACTED]"),
            )
            .field("outbound_allowed_cidrs", &self.outbound_allowed_cidrs)
            .field("outbound_allowed_hosts", &self.outbound_allowed_hosts)
            .field("outbound_allow_http", &self.outbound_allow_http)
            .field("outbound_ca_cert_path", &self.outbound_ca_cert_path)
            .field("webhook_max_attempts", &self.webhook_max_attempts)
            .field("ssrf_allow_cidrs", &self.ssrf_allow_cidrs)
            .field("ssrf_allow_hosts", &self.ssrf_allow_hosts)
            .field("extra_ca_certs", &self.extra_ca_certs)
            .field("enable_scanner", &self.enable_scanner)
            .field("scanner_concurrency", &self.scanner_concurrency)
            .field("scanner_timeout_secs", &self.scanner_timeout_secs)
            .field(
                "scanner_max_workspace_bytes",
                &self.scanner_max_workspace_bytes,
            )
            .field("scanner_work_dir", &self.scanner_work_dir)
            .field("scanner_rules_dir", &self.scanner_rules_dir)
            .field("scanner_cache_dir", &self.scanner_cache_dir)
            .field(
                "scanner_osv_sync_interval_secs",
                &self.scanner_osv_sync_interval_secs,
            )
            .finish()
    }
}

/// Resolved executable action parsed from [`Cli`].
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Start the server with validated configuration.
    Serve(ServerConfig),
    /// Run embedded migrations and exit.
    Migrate {
        /// PostgreSQL connection string.
        database_url: String,
    },
    /// Rotate encrypted integration secrets to the active key and exit.
    RotateKeys {
        /// PostgreSQL connection string.
        database_url: String,
        /// Validated active + previous decryption keyring.
        keyring: KeyRing,
        /// Rows rotated per transaction batch.
        batch_size: i64,
    },
    /// Export the compile-time `OpenAPI` 3.1 JSON schema and exit.
    Openapi {
        /// Optional output path (stdout when `None`).
        output: Option<PathBuf>,
    },
}

impl Cli {
    /// Resolves parsed CLI arguments into a validated [`Action`].
    pub fn into_action(self) -> ServerResult<Action> {
        if let Some(Command::Openapi(args)) = self.command {
            let output = args.output.filter(|p| !p.as_os_str().is_empty());
            return Ok(Action::Openapi { output });
        }

        let database_url = self
            .database_url
            .map(|url| url.trim().to_string())
            .filter(|url| !url.is_empty())
            .ok_or_else(|| {
                ServerError::Config(
                    "missing PostgreSQL connection URL: pass --database-url or set DATABASE_URL"
                        .to_string(),
                )
            })?;

        match self.command {
            Some(Command::Migrate) => Ok(Action::Migrate { database_url }),
            Some(Command::RotateKeys(args)) => {
                if args.batch_size <= 0 {
                    return Err(ServerError::Config(
                        "--batch-size must be greater than zero".to_string(),
                    ));
                }
                let keyring = KeyRing::from_config(
                    args.encryption_key.as_deref(),
                    args.encryption_keys.as_deref(),
                )?;
                Ok(Action::RotateKeys {
                    database_url,
                    keyring,
                    batch_size: args.batch_size,
                })
            }
            Some(Command::Openapi(_)) => unreachable!("handled above"),
            Some(Command::Serve(args)) => {
                Ok(Action::Serve(build_serve_config(database_url, &args)?))
            }
            None => Ok(Action::Serve(build_serve_config(
                database_url,
                &self.serve,
            )?)),
        }
    }
}

#[allow(clippy::too_many_lines)]
fn build_serve_config(database_url: String, args: &ServeArgs) -> ServerResult<ServerConfig> {
    let bootstrap_org_slug = args.bootstrap_org_slug.trim().to_string();
    if bootstrap_org_slug.is_empty() {
        return Err(ServerError::Config(
            "--bootstrap-org-slug must not be empty".to_string(),
        ));
    }

    let bootstrap_org_name = args.bootstrap_org_name.trim().to_string();
    if bootstrap_org_name.is_empty() {
        return Err(ServerError::Config(
            "--bootstrap-org-name must not be empty".to_string(),
        ));
    }

    let bootstrap_admin_email = args
        .bootstrap_admin_email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let bootstrap_admin_password = args
        .bootstrap_admin_password
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if bootstrap_admin_email.is_some() != bootstrap_admin_password.is_some() {
        return Err(ServerError::Config(
            "--bootstrap-admin-email and --bootstrap-admin-password must both be set together"
                .to_string(),
        ));
    }

    if args.max_db_connections == 0 {
        return Err(ServerError::Config(
            "--max-db-connections must be greater than zero".to_string(),
        ));
    }

    if args.max_ingestion_bytes == 0 {
        return Err(ServerError::Config(
            "--max-ingestion-bytes must be greater than zero".to_string(),
        ));
    }

    if args.worker_lease_timeout_secs <= 0 {
        return Err(ServerError::Config(
            "--worker-lease-timeout-secs must be positive".to_string(),
        ));
    }

    if args.session_sliding_ttl_secs == 0 || args.session_absolute_ttl_secs == 0 {
        return Err(ServerError::Config(
            "session TTL values must be greater than zero".to_string(),
        ));
    }

    if args.session_sliding_ttl_secs > args.session_absolute_ttl_secs {
        return Err(ServerError::Config(
            "--session-sliding-ttl-secs must not exceed --session-absolute-ttl-secs".to_string(),
        ));
    }

    if args.login_rate_limit_max_attempts == 0 || args.login_rate_limit_window_secs == 0 {
        return Err(ServerError::Config(
            "login rate limit settings must be greater than zero".to_string(),
        ));
    }

    if args.webhook_max_attempts <= 0 {
        return Err(ServerError::Config(
            "--webhook-max-attempts must be greater than zero".to_string(),
        ));
    }

    let mut outbound_ssrf_policy = SsrfPolicy::new().allow_http(args.outbound_allow_http);
    for cidr in &args.outbound_allowed_cidrs {
        if !cidr.trim().is_empty() {
            outbound_ssrf_policy = outbound_ssrf_policy.allow_cidr(cidr)?;
        }
    }
    if let Some(raw_cidrs) = args.ssrf_allow_cidrs.as_deref() {
        for part in raw_cidrs
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            outbound_ssrf_policy = outbound_ssrf_policy.allow_cidr(part)?;
        }
    }
    for host in &args.outbound_allowed_hosts {
        if !host.trim().is_empty() {
            outbound_ssrf_policy = outbound_ssrf_policy.allow_host(host)?;
        }
    }
    if let Some(raw_hosts) = args.ssrf_allow_hosts.as_deref() {
        for part in raw_hosts
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            outbound_ssrf_policy = outbound_ssrf_policy.allow_host(part)?;
        }
    }

    let extra_ca_primary = args
        .extra_ca_certs
        .clone()
        .filter(|p| !p.as_os_str().is_empty());
    let legacy_ca = args
        .outbound_ca_cert_path
        .clone()
        .filter(|p| !p.as_os_str().is_empty());

    let (outbound_ca_cert_path, outbound_ca_certs_pem) = match (extra_ca_primary, legacy_ca) {
        (Some(primary), Some(secondary)) if primary != secondary => {
            let secondary_pem = std::fs::read(&secondary).map_err(|err| {
                ServerError::Config(format!(
                    "failed to read --outbound-ca-cert-path '{}': {err}",
                    secondary.display()
                ))
            })?;
            (Some(primary), vec![secondary_pem])
        }
        (Some(primary), _) => (Some(primary), Vec::new()),
        (None, Some(legacy)) => (Some(legacy), Vec::new()),
        (None, None) => (None, Vec::new()),
    };

    let public_base_url = args
        .public_base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let web_dir = args.web_dir.clone().filter(|p| !p.as_os_str().is_empty());
    let keyring = parse_optional_keyring(
        args.encryption_key.as_deref(),
        args.encryption_keys.as_deref(),
    )?;

    let metrics_bind = parse_metrics_bind(&args.metrics_bind)?;

    Ok(ServerConfig {
        role: args.role,
        bind: args.bind,
        metrics_bind,
        database_url,
        auto_migrate: args.auto_migrate,
        enable_swagger_ui: args.enable_swagger_ui,
        bootstrap_org_slug,
        bootstrap_org_name,
        bootstrap_admin_email,
        bootstrap_admin_password,
        bootstrap_admin_name: args.bootstrap_admin_name.trim().to_string(),
        local_auth_enabled: args.local_auth_enabled,
        break_glass_enabled: args.break_glass_enabled,
        session_cookie_secure: args.session_cookie_secure,
        session_sliding_ttl: Duration::from_secs(args.session_sliding_ttl_secs),
        session_absolute_ttl: Duration::from_secs(args.session_absolute_ttl_secs),
        login_rate_limit_max_attempts: args.login_rate_limit_max_attempts,
        login_rate_limit_window: Duration::from_secs(args.login_rate_limit_window_secs),
        public_base_url,
        web_dir,
        max_db_connections: args.max_db_connections,
        max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        max_ingestion_bytes: args.max_ingestion_bytes,
        worker_poll_interval: Duration::from_millis(args.worker_poll_interval_ms.max(10)),
        worker_lease_timeout_secs: args.worker_lease_timeout_secs,
        retention_sweep_interval: Duration::from_secs(args.retention_sweep_interval_secs.max(1)),
        keyring,
        outbound_ssrf_policy,
        outbound_ca_cert_path,
        outbound_ca_certs_pem,
        outbound_proxy: ProxyMode::Env,
        webhook_max_attempts: args.webhook_max_attempts,
        enable_scanner: args.enable_scanner,
        scanner_concurrency: args.scanner_concurrency.max(1),
        scanner_timeout: Duration::from_secs(args.scanner_timeout_secs.max(1)),
        scanner_max_workspace_bytes: args.scanner_max_workspace_bytes.max(1024 * 1024),
        scanner_work_dir: args
            .scanner_work_dir
            .clone()
            .filter(|p| !p.as_os_str().is_empty()),
        scanner_rules_dir: args
            .scanner_rules_dir
            .clone()
            .filter(|p| !p.as_os_str().is_empty()),
        scanner_cache_dir: args
            .scanner_cache_dir
            .clone()
            .filter(|p| !p.as_os_str().is_empty()),
        scanner_osv_sync_interval: args
            .scanner_osv_sync_interval_secs
            .filter(|&secs| secs > 0)
            .map(Duration::from_secs),
    })
}

fn parse_metrics_bind(raw: &str) -> ServerResult<Option<SocketAddr>> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("none")
        || trimmed.eq_ignore_ascii_case("off")
        || trimmed.eq_ignore_ascii_case("disabled")
    {
        return Ok(None);
    }
    trimmed.parse::<SocketAddr>().map(Some).map_err(|err| {
        ServerError::Config(format!(
            "invalid --metrics-bind '{trimmed}': expected host:port or 'none' ({err})"
        ))
    })
}

fn parse_optional_keyring(
    encryption_key: Option<&str>,
    encryption_keys: Option<&str>,
) -> ServerResult<Option<KeyRing>> {
    let has_config = encryption_key.is_some_and(|s| !s.trim().is_empty())
        || encryption_keys.is_some_and(|s| !s.trim().is_empty());
    if has_config {
        Ok(Some(KeyRing::from_config(encryption_key, encryption_keys)?))
    } else {
        Ok(None)
    }
}
