//! PostgreSQL connection management, advisory-locked migrations, and bootstrap helpers.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::migrate::Migrator;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, PgConnection, PgPool};
use std::str::FromStr;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult, ServerError, ServerResult};
use crate::rbac::QualityGateSeverity;
use crate::security_gate;

/// Embedded `SQLx` migrator compiled from `crates/ephor-server/migrations/`.
pub static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// Fixed PostgreSQL session advisory lock key (`"ephor_mi"` in ASCII hex) used to
/// serialize concurrent `ephor-server migrate` executions across Kubernetes pods/Jobs.
pub const MIGRATION_ADVISORY_LOCK_KEY: i64 = 0x6570_686F_725F_6D69;

/// Persistent `Organization` entity (root administrative scope).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, sqlx::FromRow, ToSchema)]
pub struct Organization {
    /// Unique organization identifier.
    pub id: Uuid,
    /// Stable URL-safe slug (`default` for the bootstrapped organization).
    pub slug: String,
    /// Human-readable display name.
    pub name: String,
    /// Whether `Developer`-role users may record `AcceptedRisk` triage decisions (default `false`).
    pub allow_developer_accepted_risk: bool,
    /// Legacy scalar threshold retained for API compatibility; `default_security_gate_id` is authoritative.
    pub quality_gate_min_severity: String,
    /// Organization's default Security Gate.
    pub default_security_gate_id: Uuid,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

/// Validates and normalizes a URL-safe slug (`[a-z0-9][a-z0-9-]{0,63}`).
pub fn normalize_slug(raw: &str, field_name: &str) -> ApiResult<String> {
    let slug = raw.trim().to_ascii_lowercase();
    if slug.is_empty() || slug.len() > 64 {
        return Err(ApiError::bad_request(format!(
            "{field_name} must be 1..=64 lowercase alphanumeric or hyphen characters"
        )));
    }
    let bytes = slug.as_bytes();
    let valid_edges =
        bytes[0].is_ascii_alphanumeric() && bytes[bytes.len() - 1].is_ascii_alphanumeric();
    let valid_chars = bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
    if !valid_edges || !valid_chars {
        return Err(ApiError::bad_request(format!(
            "{field_name} must start and end with [a-z0-9] and contain only [a-z0-9-]"
        )));
    }
    Ok(slug)
}

/// Validates and normalizes an optional monorepo `subpath` (rejects leading `/` and `..` traversal).
pub fn normalize_subpath(raw: Option<&str>) -> ApiResult<Option<String>> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(ApiError::bad_request(
            "project subpath must be relative (must not start with '/')",
        ));
    }
    let normalized = trimmed.replace('\\', "/").trim_end_matches('/').to_string();
    if normalized.is_empty() {
        return Ok(None);
    }
    if normalized
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(ApiError::bad_request(
            "project subpath must not contain empty, '.', or '..' path segments",
        ));
    }
    Ok(Some(normalized))
}

/// Resolves an `Organization` by slug (or UUID string fallback).
pub async fn find_organization(pool: &PgPool, org_ref: &str) -> ApiResult<Organization> {
    let parsed_uuid = Uuid::parse_str(org_ref).ok();
    let org: Option<Organization> = sqlx::query_as(
        "SELECT id, slug, name, allow_developer_accepted_risk, quality_gate_min_severity,
                default_security_gate_id, created_at, updated_at
         FROM organizations
         WHERE slug = $1 OR ($2::uuid IS NOT NULL AND id = $2)",
    )
    .bind(org_ref)
    .bind(parsed_uuid)
    .fetch_optional(pool)
    .await?;

    org.ok_or_else(|| ApiError::not_found(format!("organization '{org_ref}' not found")))
}

/// Connects a PostgreSQL connection pool with the given concurrency limit.
pub async fn connect_pool(database_url: &str, max_connections: u32) -> ServerResult<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(max_connections)
        .connect(database_url)
        .await?;
    Ok(pool)
}

/// Runs embedded SQL migrations idempotently while holding a PostgreSQL session advisory lock
/// on a dedicated connection so concurrent migration runners serialize cleanly without races.
pub async fn run_migrations(pool: &PgPool) -> ServerResult<()> {
    let connect_opts = pool.connect_options();
    let mut lock_conn = PgConnection::connect_with(&*connect_opts).await?;

    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(MIGRATION_ADVISORY_LOCK_KEY)
        .execute(&mut lock_conn)
        .await?;

    let migration_result = MIGRATOR.run(pool).await;

    let unlock_result = sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(MIGRATION_ADVISORY_LOCK_KEY)
        .execute(&mut lock_conn)
        .await;
    let _ = lock_conn.close().await;

    if let Err(migrate_err) = migration_result {
        return Err(ServerError::Migration(migrate_err));
    }
    unlock_result?;
    Ok(())
}

/// Ensures the default `Organization` exists in PostgreSQL, returning the canonical record.
/// Safe to invoke concurrently from multiple starting replicas.
pub async fn bootstrap_default_organization(
    pool: &PgPool,
    slug: &str,
    name: &str,
) -> ServerResult<Organization> {
    let slug = slug.trim();
    let name = name.trim();
    if slug.is_empty() {
        return Err(ServerError::Config(
            "organization slug must not be empty".to_string(),
        ));
    }
    if name.is_empty() {
        return Err(ServerError::Config(
            "organization name must not be empty".to_string(),
        ));
    }

    sqlx::query(
        "INSERT INTO organizations (slug, name)
         VALUES ($1, $2)
         ON CONFLICT (slug) DO NOTHING",
    )
    .bind(slug)
    .bind(name)
    .execute(pool)
    .await?;

    let (organization_id, minimum_severity): (Uuid, String) = sqlx::query_as(
        "SELECT id, quality_gate_min_severity
         FROM organizations
         WHERE slug = $1",
    )
    .bind(slug)
    .fetch_one(pool)
    .await?;

    let mut tx = pool.begin().await?;
    let default_gate_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT default_security_gate_id
         FROM organizations
         WHERE id = $1
         FOR UPDATE",
    )
    .bind(organization_id)
    .fetch_one(&mut *tx)
    .await?;
    if default_gate_id.is_none() {
        let severity =
            QualityGateSeverity::from_str(&minimum_severity).map_err(ServerError::Config)?;
        let gate_id =
            security_gate::insert_default_security_gate(&mut tx, organization_id, severity).await?;
        sqlx::query(
            "UPDATE organizations
             SET default_security_gate_id = $2, updated_at = now()
             WHERE id = $1",
        )
        .bind(organization_id)
        .bind(gate_id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    let org: Organization = sqlx::query_as(
        "SELECT id, slug, name, allow_developer_accepted_risk, quality_gate_min_severity,
                default_security_gate_id, created_at, updated_at
         FROM organizations
         WHERE slug = $1",
    )
    .bind(slug)
    .fetch_one(pool)
    .await?;

    Ok(org)
}

/// Checks live PostgreSQL connectivity (`SELECT 1`).
pub async fn check_database_ready(pool: &PgPool) -> Result<(), sqlx::Error> {
    let _: i32 = sqlx::query_scalar("SELECT 1").fetch_one(pool).await?;
    Ok(())
}
