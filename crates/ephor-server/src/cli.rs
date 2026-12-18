//! Command-line interface for `ephor-server`.

use std::net::SocketAddr;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};

pub use crate::config::Role;
use crate::config::{
    ServerConfig, DEFAULT_BIND_ADDR, DEFAULT_BOOTSTRAP_ORG_NAME, DEFAULT_BOOTSTRAP_ORG_SLUG,
    DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_DB_CONNECTIONS, DEFAULT_WORKER_LEASE_TIMEOUT_SECS,
    DEFAULT_WORKER_POLL_INTERVAL_MS,
};
use crate::error::{ServerError, ServerResult};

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
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Start the HTTP API server and/or background worker loop.
    Serve(ServeArgs),
    /// Run embedded PostgreSQL migrations serialized by `pg_advisory_lock` and exit.
    Migrate,
}

/// Flags controlling `ephor-server` runtime serving behavior.
#[derive(Debug, Clone, Args)]
pub struct ServeArgs {
    /// Operational role (`all`, `api`, or `worker`).
    #[arg(long, value_enum, env = "EPHOR_ROLE", default_value_t = Role::All)]
    pub role: Role,

    /// Address and port to listen on for HTTP API traffic.
    #[arg(long, env = "EPHOR_BIND", default_value_t = DEFAULT_BIND_ADDR)]
    pub bind: SocketAddr,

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

    /// Maximum PostgreSQL pool connections.
    #[arg(
        long,
        env = "EPHOR_MAX_DB_CONNECTIONS",
        default_value_t = DEFAULT_MAX_DB_CONNECTIONS
    )]
    pub max_db_connections: u32,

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
}

/// Resolved executable action parsed from [`Cli`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Start the server with validated configuration.
    Serve(ServerConfig),
    /// Run embedded migrations and exit.
    Migrate {
        /// PostgreSQL connection string.
        database_url: String,
    },
}

impl Cli {
    /// Resolves parsed CLI arguments into a validated [`Action`].
    pub fn into_action(self) -> ServerResult<Action> {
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

    if args.max_db_connections == 0 {
        return Err(ServerError::Config(
            "--max-db-connections must be greater than zero".to_string(),
        ));
    }

    if args.worker_lease_timeout_secs <= 0 {
        return Err(ServerError::Config(
            "--worker-lease-timeout-secs must be positive".to_string(),
        ));
    }

    Ok(ServerConfig {
        role: args.role,
        bind: args.bind,
        database_url,
        auto_migrate: args.auto_migrate,
        enable_swagger_ui: args.enable_swagger_ui,
        bootstrap_org_slug,
        bootstrap_org_name,
        max_db_connections: args.max_db_connections,
        max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        worker_poll_interval: Duration::from_millis(args.worker_poll_interval_ms.max(10)),
        worker_lease_timeout_secs: args.worker_lease_timeout_secs,
    })
}
