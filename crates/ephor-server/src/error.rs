//! Error types for `ephor-server`.

use thiserror::Error;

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

    /// Network bind or I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience result alias for `ephor-server`.
pub type ServerResult<T> = Result<T, ServerError>;
