//! Persisted, structured execution logs for server-side `ScanJob`s.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use utoipa::ToSchema;
use uuid::Uuid;

const MAX_LOG_MESSAGE_CHARS: usize = 2048;

/// Severity of a persisted `ScanJob` execution log entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ScanJobLogLevel {
    Info,
    Warning,
    Error,
}

impl ScanJobLogLevel {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

/// Public representation of one structured `ScanJob` execution log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ScanJobLogResponse {
    /// Per-ScanJob cursor used to resume the live stream.
    pub id: String,
    /// UTC timestamp when the entry was persisted.
    pub created_at: DateTime<Utc>,
    /// Entry severity.
    pub level: ScanJobLogLevel,
    /// One-line, sanitized progress message.
    pub message: String,
}

#[derive(Debug, sqlx::FromRow)]
struct ScanJobLogRow {
    id: i64,
    created_at: DateTime<Utc>,
    level: String,
    message: String,
}

impl TryFrom<ScanJobLogRow> for ScanJobLogResponse {
    type Error = sqlx::Error;

    fn try_from(row: ScanJobLogRow) -> Result<Self, Self::Error> {
        let level = match row.level.as_str() {
            "info" => ScanJobLogLevel::Info,
            "warning" => ScanJobLogLevel::Warning,
            "error" => ScanJobLogLevel::Error,
            _ => {
                return Err(sqlx::Error::Protocol(
                    "invalid persisted scan-job log level".to_string(),
                ));
            }
        };
        Ok(Self {
            id: row.id.to_string(),
            created_at: row.created_at,
            level,
            message: row.message,
        })
    }
}

fn sanitize_message(message: &str) -> String {
    message
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(MAX_LOG_MESSAGE_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Appends a bounded, single-line log entry inside a transaction.
pub async fn append_scan_job_log_tx(
    transaction: &mut Transaction<'_, Postgres>,
    scan_job_id: Uuid,
    level: ScanJobLogLevel,
    message: &str,
) -> Result<(), sqlx::Error> {
    let message = sanitize_message(message);
    if message.is_empty() {
        return Ok(());
    }

    sqlx::query(
        "INSERT INTO scan_job_logs (scan_job_id, level, message)
         VALUES ($1, $2, $3)",
    )
    .bind(scan_job_id)
    .bind(level.as_str())
    .bind(message)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

/// Appends a bounded, single-line log entry.
pub async fn append_scan_job_log(
    pool: &PgPool,
    scan_job_id: Uuid,
    level: ScanJobLogLevel,
    message: &str,
) -> Result<(), sqlx::Error> {
    let message = sanitize_message(message);
    if message.is_empty() {
        return Ok(());
    }

    sqlx::query(
        "INSERT INTO scan_job_logs (scan_job_id, level, message)
         VALUES ($1, $2, $3)",
    )
    .bind(scan_job_id)
    .bind(level.as_str())
    .bind(message)
    .execute(pool)
    .await?;
    Ok(())
}

/// Returns persisted entries after an SSE cursor, in insertion order.
pub async fn list_scan_job_logs_after(
    pool: &PgPool,
    scan_job_id: Uuid,
    after_id: i64,
    limit: i64,
) -> Result<Vec<ScanJobLogResponse>, sqlx::Error> {
    let rows: Vec<ScanJobLogRow> = sqlx::query_as(
        "WITH ordered_logs AS (
            SELECT row_number() OVER (ORDER BY id) AS id, created_at, level, message
            FROM scan_job_logs
            WHERE scan_job_id = $1
         )
         SELECT id, created_at, level, message
         FROM ordered_logs
         WHERE id > $2
         ORDER BY id ASC
         LIMIT $3",
    )
    .bind(scan_job_id)
    .bind(after_id)
    .bind(limit.clamp(1, 200))
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(ScanJobLogResponse::try_from).collect()
}

/// Returns the current status while keeping the log stream scoped to the owning project.
pub async fn scan_job_status(
    pool: &PgPool,
    project_id: Uuid,
    scan_job_id: Uuid,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT status FROM scan_jobs WHERE id = $1 AND project_id = $2")
        .bind(scan_job_id)
        .bind(project_id)
        .fetch_optional(pool)
        .await
}

#[cfg(test)]
mod tests {
    use super::sanitize_message;

    #[test]
    fn scan_job_log_message_is_one_line_and_bounded() {
        assert_eq!(sanitize_message("phase\r\nnext"), "phase  next");
        assert_eq!(sanitize_message(&"x".repeat(2050)).len(), 2048);
        assert_eq!(sanitize_message(" \n\t "), "");
    }
}
