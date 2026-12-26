//! Configurable per-organization PostgreSQL retention policies and advisory-locked sweep worker.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult, ServerResult};

/// Default retention duration (days) for `scan_runs.raw_payload` on failed/dead-letter scans.
pub const DEFAULT_FAILED_PAYLOAD_RETENTION_DAYS: i32 = 7;

/// Default retention duration (days) for ephemeral/PR `scan_runs`.
pub const DEFAULT_EPHEMERAL_SCAN_RETENTION_DAYS: i32 = 90;

/// Default retention duration (days) for closed (`presence = 'fixed'`) `alerts`.
pub const DEFAULT_FIXED_ALERT_RETENTION_DAYS: i32 = 365;

/// Default retention duration (days) for `audit_logs`.
pub const DEFAULT_AUDIT_LOG_RETENTION_DAYS: i32 = 365;

/// Default retention duration (days) for revoked API token records.
pub const DEFAULT_REVOKED_API_TOKEN_RETENTION_DAYS: i32 = 90;

/// Minimum allowed configurable retention period in days.
pub const MIN_RETENTION_DAYS: i32 = 1;

/// Maximum allowed configurable retention period in days (10 years).
pub const MAX_RETENTION_DAYS: i32 = 3650;

/// Fixed PostgreSQL advisory transaction lock key (`"ephor_rt"` in ASCII hex) serializing
/// periodic retention sweeps across horizontally scaled worker pods.
pub const RETENTION_SWEEP_LOCK_KEY: i64 = 0x6570_686F_725F_7274;

/// Per-organization retention policy returned by `GET/PUT /api/v1/organizations/{org}/retention`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, sqlx::FromRow, ToSchema)]
pub struct RetentionPolicyResponse {
    /// Owning organization identifier.
    pub organization_id: Uuid,
    /// Days to retain `raw_payload` on failed/dead-letter `scan_runs` (default `7`).
    pub failed_payload_retention_days: i32,
    /// Days to retain closed/ephemeral PR `scan_runs` (default `90`).
    pub ephemeral_scan_retention_days: i32,
    /// Days to retain `alerts` with `presence = 'fixed'` after `fixed_at` (default `365`).
    pub fixed_alert_retention_days: i32,
    /// Days to retain `audit_logs` before scheduled archival purge (default `365`).
    pub audit_log_retention_days: i32,
    /// Days to retain revoked API token records after `revoked_at` (default `90`).
    pub revoked_api_token_retention_days: i32,
    /// Last policy update timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

/// Request body for `PUT /api/v1/organizations/{org}/retention`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, ToSchema)]
pub struct UpdateRetentionPolicyRequest {
    /// Optional updated retention days for failed scan payloads (`1..=3650`).
    #[serde(default)]
    pub failed_payload_retention_days: Option<i32>,
    /// Optional updated retention days for ephemeral/PR `scan_runs` (`1..=3650`).
    #[serde(default)]
    pub ephemeral_scan_retention_days: Option<i32>,
    /// Optional updated retention days for `Fixed` alerts (`1..=3650`).
    #[serde(default)]
    pub fixed_alert_retention_days: Option<i32>,
    /// Optional updated retention days for `audit_logs` (`1..=3650`).
    #[serde(default)]
    pub audit_log_retention_days: Option<i32>,
    /// Optional updated retention days for revoked API token records (`1..=3650`).
    #[serde(default)]
    pub revoked_api_token_retention_days: Option<i32>,
}

/// Counters produced by a single [`run_retention_sweep`] execution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetentionSweepReport {
    /// Number of failed `scan_runs` whose `raw_payload` was nulled.
    pub failed_payloads_purged: u64,
    /// Number of expired ephemeral/PR `scan_runs` deleted.
    pub ephemeral_scan_runs_deleted: u64,
    /// Number of completed `ScanJob` log entries deleted after organization scan retention.
    pub scan_job_logs_deleted: u64,
    /// Number of expired `Fixed` `alerts` deleted (active alerts are NEVER deleted).
    pub fixed_alerts_deleted: u64,
    /// Number of expired `audit_logs` deleted under controlled retention purge.
    pub audit_logs_deleted: u64,
    /// Number of revoked API token records deleted after their retention period.
    pub revoked_api_tokens_deleted: u64,
    /// Number of expired or revoked `sessions` deleted.
    pub expired_sessions_deleted: u64,
    /// Number of expired `oidc_jti_replay` rows deleted.
    pub expired_oidc_jtis_deleted: u64,
    /// Number of expired `oidc_auth_states` rows deleted.
    pub expired_oidc_auth_states_deleted: u64,
}

impl RetentionSweepReport {
    /// Returns the total number of purged/deleted items across all retention categories.
    pub const fn total_affected(&self) -> u64 {
        self.failed_payloads_purged
            + self.ephemeral_scan_runs_deleted
            + self.scan_job_logs_deleted
            + self.fixed_alerts_deleted
            + self.audit_logs_deleted
            + self.revoked_api_tokens_deleted
            + self.expired_sessions_deleted
            + self.expired_oidc_jtis_deleted
            + self.expired_oidc_auth_states_deleted
    }
}

#[derive(Debug, sqlx::FromRow)]
struct OrgRetentionRow {
    id: Uuid,
    failed_payload_retention_days: i32,
    ephemeral_scan_retention_days: i32,
    fixed_alert_retention_days: i32,
    audit_log_retention_days: i32,
    revoked_api_token_retention_days: i32,
}

/// Loads the configured retention policy for `organization_id`.
pub async fn get_retention_policy(
    pool: &PgPool,
    organization_id: Uuid,
) -> ApiResult<RetentionPolicyResponse> {
    let row: Option<RetentionPolicyResponse> = sqlx::query_as(
        "SELECT id AS organization_id,
                failed_payload_retention_days,
                ephemeral_scan_retention_days,
                fixed_alert_retention_days,
                audit_log_retention_days,
                revoked_api_token_retention_days,
                updated_at
         FROM organizations
         WHERE id = $1",
    )
    .bind(organization_id)
    .fetch_optional(pool)
    .await?;

    row.ok_or_else(|| ApiError::not_found(format!("organization '{organization_id}' not found")))
}

/// Validates and updates the configured retention policy for `organization_id`.
pub async fn update_retention_policy(
    pool: &PgPool,
    organization_id: Uuid,
    req: &UpdateRetentionPolicyRequest,
) -> ApiResult<RetentionPolicyResponse> {
    validate_optional_days(
        req.failed_payload_retention_days,
        "failed_payload_retention_days",
    )?;
    validate_optional_days(
        req.ephemeral_scan_retention_days,
        "ephemeral_scan_retention_days",
    )?;
    validate_optional_days(req.fixed_alert_retention_days, "fixed_alert_retention_days")?;
    validate_optional_days(req.audit_log_retention_days, "audit_log_retention_days")?;
    validate_optional_days(
        req.revoked_api_token_retention_days,
        "revoked_api_token_retention_days",
    )?;

    let updated: Option<RetentionPolicyResponse> = sqlx::query_as(
        "UPDATE organizations
         SET failed_payload_retention_days = COALESCE($2, failed_payload_retention_days),
             ephemeral_scan_retention_days = COALESCE($3, ephemeral_scan_retention_days),
             fixed_alert_retention_days = COALESCE($4, fixed_alert_retention_days),
             audit_log_retention_days = COALESCE($5, audit_log_retention_days),
             revoked_api_token_retention_days = COALESCE($6, revoked_api_token_retention_days),
             updated_at = now()
         WHERE id = $1
         RETURNING id AS organization_id,
                   failed_payload_retention_days,
                   ephemeral_scan_retention_days,
                   fixed_alert_retention_days,
                   audit_log_retention_days,
                   revoked_api_token_retention_days,
                   updated_at",
    )
    .bind(organization_id)
    .bind(req.failed_payload_retention_days)
    .bind(req.ephemeral_scan_retention_days)
    .bind(req.fixed_alert_retention_days)
    .bind(req.audit_log_retention_days)
    .bind(req.revoked_api_token_retention_days)
    .fetch_optional(pool)
    .await?;

    updated
        .ok_or_else(|| ApiError::not_found(format!("organization '{organization_id}' not found")))
}

fn validate_optional_days(value: Option<i32>, field: &str) -> ApiResult<()> {
    if let Some(days) = value {
        if !(MIN_RETENTION_DAYS..=MAX_RETENTION_DAYS).contains(&days) {
            return Err(ApiError::bad_request(format!(
                "{field} must be between {MIN_RETENTION_DAYS} and {MAX_RETENTION_DAYS} days"
            )));
        }
    }
    Ok(())
}

/// Runs a complete PostgreSQL retention sweep serialized across replicas via `pg_advisory_xact_lock`.
///
/// Safety invariants:
/// - **NEVER** deletes any active alert (`presence = 'open'`, `presence = 'suppressed_in_code'`,
///   or any alert carrying an active non-expired `triage_decision`).
/// - Purges expired `audit_logs` strictly under transaction-local
///   `set_config('ephor.audit_retention_purge', 'on', true)` (reset immediately to `'off'`),
///   leaving normal `DELETE`/`UPDATE` on `audit_logs` permanently blocked by trigger.
pub async fn run_retention_sweep(pool: &PgPool) -> ServerResult<RetentionSweepReport> {
    let mut tx = pool.begin().await?;

    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(RETENTION_SWEEP_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    let orgs: Vec<OrgRetentionRow> = sqlx::query_as(
        "SELECT id,
                failed_payload_retention_days,
                ephemeral_scan_retention_days,
                fixed_alert_retention_days,
                audit_log_retention_days,
                revoked_api_token_retention_days
         FROM organizations
         ORDER BY id ASC",
    )
    .fetch_all(&mut *tx)
    .await?;

    let mut report = RetentionSweepReport::default();

    for org in orgs {
        sweep_organization_retention(&mut tx, &org, &mut report).await?;
    }

    // 5. Purge expired OIDC JTI anti-replay rows.
    report.expired_oidc_jtis_deleted =
        sqlx::query("DELETE FROM oidc_jti_replay WHERE expires_at <= now()")
            .execute(&mut *tx)
            .await?
            .rows_affected();

    // 6. Purge expired or revoked browser sessions.
    report.expired_sessions_deleted = sqlx::query(
        "DELETE FROM sessions
         WHERE sliding_expires_at <= now()
            OR absolute_expires_at <= now()
            OR (revoked_at IS NOT NULL AND revoked_at <= now())",
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();

    // 7. Purge expired OIDC login PKCE/state rows.
    report.expired_oidc_auth_states_deleted =
        sqlx::query("DELETE FROM oidc_auth_states WHERE expires_at <= now()")
            .execute(&mut *tx)
            .await?
            .rows_affected();

    tx.commit().await?;
    Ok(report)
}

async fn sweep_organization_retention(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    org: &OrgRetentionRow,
    report: &mut RetentionSweepReport,
) -> Result<(), sqlx::Error> {
    // 1. Purge raw_payload on failed/dead-letter scan_runs past failed_payload_retention_days.
    let purged_payloads = sqlx::query(
        "UPDATE scan_runs sr
         SET raw_payload = NULL,
             raw_payload_expires_at = NULL,
             updated_at = now()
         FROM projects p
         WHERE sr.project_id = p.id
           AND p.organization_id = $1
           AND sr.status = 'failed'
           AND sr.raw_payload IS NOT NULL
           AND COALESCE(sr.completed_at, sr.updated_at, sr.created_at)
               < now() - ($2::int * INTERVAL '1 day')",
    )
    .bind(org.id)
    .bind(org.failed_payload_retention_days)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    report.failed_payloads_purged = report
        .failed_payloads_purged
        .saturating_add(purged_payloads);

    // 2. Purge completed/failed ephemeral PR or non-tracked-branch scan_runs.
    let deleted_scans = sqlx::query(
        "DELETE FROM scan_runs sr
         USING projects p
         WHERE sr.project_id = p.id
           AND p.organization_id = $1
           AND (sr.pr_number IS NOT NULL OR sr.tracked_branch_id IS NULL)
           AND sr.status IN ('completed', 'failed')
           AND sr.created_at < now() - ($2::int * INTERVAL '1 day')",
    )
    .bind(org.id)
    .bind(org.ephemeral_scan_retention_days)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    report.ephemeral_scan_runs_deleted = report
        .ephemeral_scan_runs_deleted
        .saturating_add(deleted_scans);

    report.scan_job_logs_deleted = report.scan_job_logs_deleted.saturating_add(
        delete_expired_scan_job_logs(tx, org.id, org.ephemeral_scan_retention_days).await?,
    );

    // 3. Purge ONLY confirmed `fixed` alerts past fixed_alert_retention_days.
    // Active alerts (`open`, `suppressed_in_code`, or active triage) are NEVER deleted.
    let deleted_alerts = sqlx::query(
        "DELETE FROM alerts a
         USING projects p
         WHERE a.project_id = p.id
           AND p.organization_id = $1
           AND a.presence = 'fixed'
           AND a.fixed_at IS NOT NULL
           AND a.fixed_at < now() - ($2::int * INTERVAL '1 day')
           AND NOT EXISTS (
               SELECT 1
               FROM triage_decisions td
               WHERE td.project_id = a.project_id
                 AND td.fingerprint = a.fingerprint
                 AND td.is_active = TRUE
                 AND (td.expires_at IS NULL OR td.expires_at > now())
           )",
    )
    .bind(org.id)
    .bind(org.fixed_alert_retention_days)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    report.fixed_alerts_deleted = report.fixed_alerts_deleted.saturating_add(deleted_alerts);

    // 4. Purge expired audit_logs under transaction-local retention bypass, resetting immediately.
    sqlx::query("SELECT set_config('ephor.audit_retention_purge', 'on', true)")
        .execute(&mut **tx)
        .await?;
    let deleted_audits = sqlx::query(
        "DELETE FROM audit_logs
         WHERE organization_id = $1
           AND created_at < now() - ($2::int * INTERVAL '1 day')",
    )
    .bind(org.id)
    .bind(org.audit_log_retention_days)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    sqlx::query("SELECT set_config('ephor.audit_retention_purge', 'off', true)")
        .execute(&mut **tx)
        .await?;
    report.audit_logs_deleted = report.audit_logs_deleted.saturating_add(deleted_audits);

    // 5. Purge revoked API token records without changing the separate append-only audit trail.
    let deleted_revoked_tokens = sqlx::query(
        "DELETE FROM api_tokens
         WHERE organization_id = $1
           AND revoked_at IS NOT NULL
           AND revoked_at < now() - ($2::int * INTERVAL '1 day')",
    )
    .bind(org.id)
    .bind(org.revoked_api_token_retention_days)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    report.revoked_api_tokens_deleted = report
        .revoked_api_tokens_deleted
        .saturating_add(deleted_revoked_tokens);

    Ok(())
}

async fn delete_expired_scan_job_logs(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: Uuid,
    retention_days: i32,
) -> Result<u64, sqlx::Error> {
    let deleted = sqlx::query(
        "DELETE FROM scan_job_logs l
         USING scan_jobs sj, projects p
         WHERE l.scan_job_id = sj.id
           AND sj.project_id = p.id
           AND p.organization_id = $1
           AND sj.finished_at IS NOT NULL
           AND sj.finished_at < now() - ($2::int * INTERVAL '1 day')",
    )
    .bind(organization_id)
    .bind(retention_days)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    Ok(deleted)
}
