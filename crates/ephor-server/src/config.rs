//! Runtime configuration types for `ephor-server`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use clap::ValueEnum;

/// Operational role executed by a running `ephor-server` process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Role {
    /// Run both the HTTP API server and the background PostgreSQL worker loop.
    All,
    /// Run only the stateless HTTP API server.
    Api,
    /// Run only the background PostgreSQL `SKIP LOCKED` worker loop.
    Worker,
}

impl Role {
    /// Returns `true` when this role serves HTTP traffic.
    pub fn runs_api(self) -> bool {
        matches!(self, Self::All | Self::Api)
    }

    /// Returns `true` when this role polls and executes background jobs.
    pub fn runs_worker(self) -> bool {
        matches!(self, Self::All | Self::Worker)
    }
}

/// Default bind address (`0.0.0.0:8080`).
pub const DEFAULT_BIND_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080);

/// Default slug for the bootstrapped `Organization`.
pub const DEFAULT_BOOTSTRAP_ORG_SLUG: &str = "default";

/// Default display name for the bootstrapped `Organization`.
pub const DEFAULT_BOOTSTRAP_ORG_NAME: &str = "Default Organization";

/// Default maximum connections in the PostgreSQL pool.
pub const DEFAULT_MAX_DB_CONNECTIONS: u32 = 16;

/// Default maximum request body size accepted by HTTP routes (50 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 50 * 1024 * 1024;

/// Default worker poll interval when the queue is empty.
pub const DEFAULT_WORKER_POLL_INTERVAL_MS: u64 = 500;

/// Default worker job lease timeout in seconds before stale `running` jobs are reclaimed.
pub const DEFAULT_WORKER_LEASE_TIMEOUT_SECS: i64 = 300;

/// Validated configuration for running `ephor-server` in `serve` mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// Process role (`all`, `api`, or `worker`).
    pub role: Role,
    /// Socket address bound by the HTTP API server.
    pub bind: SocketAddr,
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
    /// Maximum PostgreSQL pool connections.
    pub max_db_connections: u32,
    /// Maximum HTTP request body size in bytes.
    pub max_body_bytes: usize,
    /// Delay between worker polls when no job is immediately claimable.
    pub worker_poll_interval: Duration,
    /// Seconds after which a `running` job whose worker disappeared may be reclaimed.
    pub worker_lease_timeout_secs: i64,
}

impl ServerConfig {
    /// Constructs a [`ServerConfig`] with standard defaults for the given database URL.
    pub fn with_defaults(database_url: impl Into<String>) -> Self {
        Self {
            role: Role::All,
            bind: DEFAULT_BIND_ADDR,
            database_url: database_url.into(),
            auto_migrate: false,
            enable_swagger_ui: false,
            bootstrap_org_slug: DEFAULT_BOOTSTRAP_ORG_SLUG.to_string(),
            bootstrap_org_name: DEFAULT_BOOTSTRAP_ORG_NAME.to_string(),
            max_db_connections: DEFAULT_MAX_DB_CONNECTIONS,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            worker_poll_interval: Duration::from_millis(DEFAULT_WORKER_POLL_INTERVAL_MS),
            worker_lease_timeout_secs: DEFAULT_WORKER_LEASE_TIMEOUT_SECS,
        }
    }
}
