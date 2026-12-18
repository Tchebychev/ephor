//! Shared application state passed into `axum` handlers.

use sqlx::PgPool;

use crate::config::{ServerConfig, DEFAULT_MAX_BODY_BYTES};
use crate::db::Organization;

/// Shared state cloned across HTTP request handlers.
#[derive(Debug, Clone)]
pub struct AppState {
    /// Live PostgreSQL connection pool.
    pub pool: PgPool,
    /// Whether the vendored Swagger UI is mounted at `/api/v1/docs`.
    pub enable_swagger_ui: bool,
    /// Maximum request body size enforced by HTTP middleware.
    pub max_body_bytes: usize,
    /// Bootstrapped default `Organization` for this instance.
    pub default_organization: Organization,
}

impl AppState {
    /// Constructs [`AppState`] from a [`ServerConfig`], live pool, and bootstrapped default org.
    pub fn from_config(
        config: &ServerConfig,
        pool: PgPool,
        default_organization: Organization,
    ) -> Self {
        Self {
            pool,
            enable_swagger_ui: config.enable_swagger_ui,
            max_body_bytes: config.max_body_bytes,
            default_organization,
        }
    }

    /// Constructs [`AppState`] with standard body limits for programmatic callers and tests.
    pub fn new(pool: PgPool, default_organization: Organization, enable_swagger_ui: bool) -> Self {
        Self {
            pool,
            enable_swagger_ui,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            default_organization,
        }
    }
}
