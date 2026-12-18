//! PostgreSQL connection management, advisory-locked migrations, and bootstrap helpers.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::migrate::Migrator;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, PgConnection, PgPool};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::{ServerError, ServerResult};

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
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp (UTC).
    pub updated_at: DateTime<Utc>,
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

    let org: Organization = sqlx::query_as(
        "SELECT id, slug, name, created_at, updated_at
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
