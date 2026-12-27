//! Error types for `ephor-server` library and HTTP API responses.

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use utoipa::ToSchema;

/// Top-level error type returned by `ephor-server` library operations.
#[derive(Debug, Error)]
pub enum ServerError {
    /// Configuration or CLI validation error.
    #[error("configuration error: {0}")]
    Config(String),

    /// PostgreSQL driver or query error.
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    /// Embedded SQL migration error.
    #[error("migration error: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),

    /// Password hashing or cryptographic error.
    #[error("cryptographic error: {0}")]
    Crypto(String),

    /// Network bind or I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience result alias for `ephor-server`.
pub type ServerResult<T> = Result<T, ServerError>;

/// JSON error envelope returned by HTTP API endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ApiErrorBody {
    /// Machine-readable error code (e.g. `"unauthorized"`, `"forbidden"`, `"csrf_failed"`).
    pub error: String,
    /// Human-readable error message (never exposes secrets or internal SQL details).
    pub message: String,
    /// Retry delay in seconds for rate-limited requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
}

/// Structured HTTP API error converted into a JSON response.
#[derive(Debug)]
pub struct ApiError {
    /// HTTP status code.
    pub status: StatusCode,
    /// Machine-readable error code.
    pub code: &'static str,
    /// Safe human-readable message.
    pub message: String,
    /// Optional `Retry-After` delay in seconds (used on `429 Too Many Requests`).
    pub retry_after_secs: Option<u64>,
}

impl ApiError {
    /// Returns `400 Bad Request`.
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "bad_request",
            message: message.into(),
            retry_after_secs: None,
        }
    }

    /// Returns `401 Unauthorized`.
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            code: "unauthorized",
            message: message.into(),
            retry_after_secs: None,
        }
    }

    /// Returns `403 Forbidden`.
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code: "forbidden",
            message: message.into(),
            retry_after_secs: None,
        }
    }

    /// Returns `403 Forbidden` with machine-readable code `"csrf_failed"`.
    pub fn csrf_failed(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code: "csrf_failed",
            message: message.into(),
            retry_after_secs: None,
        }
    }

    /// Returns `404 Not Found`.
    pub fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code: "not_found",
            message: message.into(),
            retry_after_secs: None,
        }
    }

    /// Returns `409 Conflict`.
    pub fn conflict(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code: "conflict",
            message: message.into(),
            retry_after_secs: None,
        }
    }

    /// Returns `422 Unprocessable Entity` when an upstream integration connectivity check fails.
    pub fn connection_check_failed(message: impl Into<String>) -> Self {
        Self::unprocessable("connection_check_failed", message)
    }

    /// Returns `422 Unprocessable Entity` with a specific machine-readable error `code`.
    pub fn unprocessable(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            code,
            message: message.into(),
            retry_after_secs: None,
        }
    }

    /// Returns `413 Payload Too Large`.
    pub fn payload_too_large(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            code: "payload_too_large",
            message: message.into(),
            retry_after_secs: None,
        }
    }

    /// Returns `429 Too Many Requests` with a `Retry-After` header.
    pub fn rate_limited(retry_after_secs: u64) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "rate_limited",
            message: "too many authentication attempts; please retry later".to_string(),
            retry_after_secs: Some(retry_after_secs.max(1)),
        }
    }

    /// Returns `429 Too Many Requests` for a throttled public SCM provider request.
    pub fn provider_rate_limited(retry_after_secs: u64) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "rate_limited",
            message: "public SCM provider rate limited the request; retry later".to_string(),
            retry_after_secs: Some(retry_after_secs.max(1)),
        }
    }

    /// Returns `429 Too Many Requests` because Ephor's local provider pacing delayed a request.
    pub fn public_scm_local_pacing(retry_after_secs: u64) -> Self {
        Self::public_scm_rate_limited(
            "public_scm_local_pacing",
            "public SCM request is delayed by Ephor's local pacing policy",
            retry_after_secs,
        )
    }

    /// Returns `429 Too Many Requests` because another request holds the provider lease.
    pub fn public_scm_request_in_progress(retry_after_secs: u64) -> Self {
        Self::public_scm_rate_limited(
            "public_scm_request_in_progress",
            "another public SCM request is currently in progress",
            retry_after_secs,
        )
    }

    /// Returns `429 Too Many Requests` after a provider API rate-limit response.
    pub fn public_scm_provider_rate_limited(retry_after_secs: u64) -> Self {
        Self::public_scm_rate_limited(
            "public_scm_provider_rate_limited",
            "public SCM provider rate-limited this API request",
            retry_after_secs,
        )
    }

    /// Returns `429 Too Many Requests` after a public Git transport rate-limit response.
    pub fn public_scm_git_rate_limited(retry_after_secs: u64) -> Self {
        Self::public_scm_rate_limited(
            "public_scm_git_rate_limited",
            "public Git transport rate-limited this request",
            retry_after_secs,
        )
    }

    fn public_scm_rate_limited(
        code: &'static str,
        message: &'static str,
        retry_after_secs: u64,
    ) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            code,
            message: message.to_string(),
            retry_after_secs: Some(retry_after_secs.max(1)),
        }
    }

    /// Returns `500 Internal Server Error` without leaking internal details.
    pub fn internal(err: impl std::fmt::Display) -> Self {
        tracing::error!(error = %err, "internal server error");
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "internal_error",
            message: "internal server error".to_string(),
            retry_after_secs: None,
        }
    }

    /// Returns `502 Bad Gateway` for upstream identity/integration provider failures.
    pub fn bad_gateway(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_GATEWAY,
            code: "bad_gateway",
            message: message.into(),
            retry_after_secs: None,
        }
    }

    /// Returns `503 Service Unavailable`.
    pub fn service_unavailable(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "service_unavailable",
            message: message.into(),
            retry_after_secs: None,
        }
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(err: sqlx::Error) -> Self {
        if let sqlx::Error::Database(ref db_err) = err {
            if db_err.is_unique_violation() {
                return Self::conflict("resource already exists");
            }
            if db_err.is_foreign_key_violation() {
                return Self::bad_request("referenced resource does not exist");
            }
        }
        Self::internal(err)
    }
}

impl From<ServerError> for ApiError {
    fn from(err: ServerError) -> Self {
        match err {
            ServerError::Config(msg) => Self::bad_request(msg),
            ServerError::Database(db_err) => Self::from(db_err),
            other => Self::internal(other),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut resp = (
            self.status,
            Json(ApiErrorBody {
                error: self.code.to_string(),
                message: self.message,
                retry_after_secs: self.retry_after_secs,
            }),
        )
            .into_response();

        if let Some(secs) = self.retry_after_secs {
            if let Ok(val) = HeaderValue::from_str(&secs.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, val);
            }
        }

        resp
    }
}

/// Convenience result alias for HTTP route handlers.
pub type ApiResult<T> = Result<T, ApiError>;

#[cfg(test)]
mod tests {
    use super::ApiError;
    use axum::body::to_bytes;
    use axum::http::header::RETRY_AFTER;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;

    #[tokio::test]
    async fn public_scm_throttle_errors_have_distinct_codes_and_retry_json() {
        let cases = [
            (
                ApiError::public_scm_local_pacing(12),
                "public_scm_local_pacing",
            ),
            (
                ApiError::public_scm_request_in_progress(12),
                "public_scm_request_in_progress",
            ),
            (
                ApiError::public_scm_provider_rate_limited(12),
                "public_scm_provider_rate_limited",
            ),
            (
                ApiError::public_scm_git_rate_limited(12),
                "public_scm_git_rate_limited",
            ),
        ];

        for (error, expected_code) in cases {
            let response = error.into_response();
            assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(response.headers().get(RETRY_AFTER).unwrap(), "12");

            let body = to_bytes(response.into_body(), 1024)
                .await
                .expect("read rate-limit error body");
            let body: serde_json::Value =
                serde_json::from_slice(&body).expect("decode rate-limit error JSON");
            assert_eq!(body["error"], expected_code);
            assert_eq!(body["retry_after_secs"], 12);
        }
    }
}
