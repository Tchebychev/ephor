//! HTTP route modules for `ephor-server`.

pub mod alerts;
pub mod audit;
pub mod auth;
pub mod dependencies;
pub mod github;
pub mod gitlab;
pub mod integration_health;
pub mod ldap;
pub mod oidc;
pub mod organizations;
pub mod projects;
pub mod public_scm;
pub mod registries;
pub mod retention;
pub mod scan_job_logs;
pub mod scan_jobs;
pub mod scan_schedules;
pub mod scans;
pub mod security_gates;
pub mod teams;
pub mod tokens;
pub mod webhooks;

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::{OpenApi, ToSchema};

use crate::db;
use crate::openapi::ApiDoc;
use crate::state::AppState;

/// Response body returned by `GET /healthz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct HealthResponse {
    /// Static liveness status (`"ok"`).
    pub status: String,
}

/// Result returned by live connectivity test endpoints (`POST .../test`) for SCM and SSO integrations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ConnectionTestResponse {
    /// Whether the upstream connection, authentication, and required permissions succeeded.
    pub ok: bool,
    /// Safe human-readable diagnostic summary (never includes secrets).
    pub message: String,
    /// Round-trip verification latency in milliseconds.
    pub latency_ms: u64,
}

/// Response body returned by `GET /readyz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ReadyResponse {
    /// Overall readiness (`"ready"` or `"not_ready"`).
    pub status: String,
    /// PostgreSQL connectivity status (`"ok"` or `"unavailable"`).
    pub database: String,
}

/// Liveness probe — confirms the HTTP server process is responsive.
#[utoipa::path(
    get,
    path = "/healthz",
    tag = "health",
    responses(
        (status = 200, description = "Server process is alive", body = HealthResponse)
    )
)]
pub async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_string(),
    })
}

/// Readiness probe — verifies live PostgreSQL connectivity (`SELECT 1`).
#[utoipa::path(
    get,
    path = "/readyz",
    tag = "health",
    responses(
        (status = 200, description = "Server and PostgreSQL are ready", body = ReadyResponse),
        (status = 503, description = "PostgreSQL is unavailable", body = ReadyResponse)
    )
)]
pub async fn readyz(State(state): State<AppState>) -> (StatusCode, Json<ReadyResponse>) {
    match db::check_database_ready(&state.pool).await {
        Ok(()) => (
            StatusCode::OK,
            Json(ReadyResponse {
                status: "ready".to_string(),
                database: "ok".to_string(),
            }),
        ),
        Err(err) => {
            tracing::warn!(error = %err, "readiness probe failed PostgreSQL check");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ReadyResponse {
                    status: "not_ready".to_string(),
                    database: "unavailable".to_string(),
                }),
            )
        }
    }
}

/// Serves the compile-time generated `OpenAPI` 3.1 specification as JSON.
pub async fn openapi_json() -> Json<utoipa::openapi::OpenApi> {
    Json(ApiDoc::openapi())
}
