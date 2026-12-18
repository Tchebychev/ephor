//! Append-only `AuditLog` persistence and query helpers.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgPool, Postgres, QueryBuilder};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::ApiResult;

/// Immutable entry recorded in the append-only `audit_logs` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, sqlx::FromRow, ToSchema)]
pub struct AuditLogEntry {
    /// Unique audit event identifier.
    pub id: Uuid,
    /// Owning organization identifier.
    pub organization_id: Uuid,
    /// Acting user identifier, if authenticated or resolved.
    pub actor_user_id: Option<Uuid>,
    /// Human-readable actor label (email, `"anonymous"`, or `"system:bootstrap"`).
    pub actor_label: String,
    /// Canonical dot-separated action name (e.g. `"auth.login.succeeded"`, `"api_token.created"`).
    pub action: String,
    /// Target resource type (e.g. `"user"`, `"organization"`, `"team"`, `"project"`, `"api_token"`).
    pub target_type: String,
    /// Target resource identifier or slug, if applicable.
    pub target_id: Option<String>,
    /// Structured non-sensitive event metadata (never contains passwords, raw tokens, or cookies).
    pub metadata: Value,
    /// Event timestamp (UTC).
    pub created_at: DateTime<Utc>,
}

/// Structured input for appending a new entry to `audit_logs`.
#[derive(Debug, Clone)]
pub struct AuditEvent<'a> {
    /// Organization scope for the audit record.
    pub organization_id: Uuid,
    /// Acting user ID when available.
    pub actor_user_id: Option<Uuid>,
    /// Non-empty actor label.
    pub actor_label: &'a str,
    /// Canonical action identifier.
    pub action: &'a str,
    /// Target resource kind.
    pub target_type: &'a str,
    /// Optional target resource ID or slug.
    pub target_id: Option<&'a str>,
    /// Structured metadata (must NEVER contain plaintext secrets).
    pub metadata: Value,
}

/// Filter parameters for querying or exporting `audit_logs`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuditLogFilter {
    /// Optional exact action filter (e.g. `"api_token.created"`).
    pub action: Option<String>,
    /// Optional target resource type filter (e.g. `"project"`).
    pub target_type: Option<String>,
    /// Optional actor user UUID filter.
    pub actor_user_id: Option<Uuid>,
    /// Optional inclusive lower timestamp bound (RFC 3339).
    pub from: Option<DateTime<Utc>>,
    /// Optional inclusive upper timestamp bound (RFC 3339).
    pub to: Option<DateTime<Utc>>,
    /// Maximum rows to return (clamped to `1..=1000`, default `100`).
    pub limit: Option<i64>,
    /// Pagination offset (default `0`).
    pub offset: Option<i64>,
}

/// Appends a single immutable audit record to PostgreSQL.
pub async fn record_event(pool: &PgPool, event: AuditEvent<'_>) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO audit_logs
            (organization_id, actor_user_id, actor_label, action, target_type, target_id, metadata)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id",
    )
    .bind(event.organization_id)
    .bind(event.actor_user_id)
    .bind(event.actor_label)
    .bind(event.action)
    .bind(event.target_type)
    .bind(event.target_id)
    .bind(event.metadata)
    .fetch_one(pool)
    .await
}

/// Appends a single immutable audit record inside an active PostgreSQL transaction.
pub async fn record_event_tx(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    event: AuditEvent<'_>,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO audit_logs
            (organization_id, actor_user_id, actor_label, action, target_type, target_id, metadata)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id",
    )
    .bind(event.organization_id)
    .bind(event.actor_user_id)
    .bind(event.actor_label)
    .bind(event.action)
    .bind(event.target_type)
    .bind(event.target_id)
    .bind(event.metadata)
    .fetch_one(&mut **tx)
    .await
}

/// Queries filtered `audit_logs` for an `Organization`, returning `(items, total_count)`.
pub async fn query_logs(
    pool: &PgPool,
    organization_id: Uuid,
    filter: &AuditLogFilter,
) -> ApiResult<(Vec<AuditLogEntry>, i64)> {
    let limit = filter.limit.unwrap_or(100).clamp(1, 1000);
    let offset = filter.offset.unwrap_or(0).max(0);

    let mut count_qb: QueryBuilder<Postgres> =
        QueryBuilder::new("SELECT COUNT(*) FROM audit_logs WHERE organization_id = ");
    count_qb.push_bind(organization_id);
    push_filters(&mut count_qb, filter);
    let total: i64 = count_qb.build_query_scalar().fetch_one(pool).await?;

    let mut rows_qb: QueryBuilder<Postgres> = QueryBuilder::new(
        "SELECT id, organization_id, actor_user_id, actor_label, action, target_type, target_id, metadata, created_at
         FROM audit_logs
         WHERE organization_id = ",
    );
    rows_qb.push_bind(organization_id);
    push_filters(&mut rows_qb, filter);
    rows_qb.push(" ORDER BY created_at DESC, id DESC LIMIT ");
    rows_qb.push_bind(limit);
    rows_qb.push(" OFFSET ");
    rows_qb.push_bind(offset);

    let items: Vec<AuditLogEntry> = rows_qb.build_query_as().fetch_all(pool).await?;
    Ok((items, total))
}

fn push_filters(qb: &mut QueryBuilder<Postgres>, filter: &AuditLogFilter) {
    if let Some(ref action) = filter.action {
        let trimmed = action.trim();
        if !trimmed.is_empty() {
            qb.push(" AND action = ");
            qb.push_bind(trimmed.to_string());
        }
    }
    if let Some(ref target_type) = filter.target_type {
        let trimmed = target_type.trim();
        if !trimmed.is_empty() {
            qb.push(" AND target_type = ");
            qb.push_bind(trimmed.to_string());
        }
    }
    if let Some(actor_id) = filter.actor_user_id {
        qb.push(" AND actor_user_id = ");
        qb.push_bind(actor_id);
    }
    if let Some(from) = filter.from {
        qb.push(" AND created_at >= ");
        qb.push_bind(from);
    }
    if let Some(to) = filter.to {
        qb.push(" AND created_at <= ");
        qb.push_bind(to);
    }
}
