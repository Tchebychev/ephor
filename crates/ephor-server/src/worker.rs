//! PostgreSQL `SKIP LOCKED` background job queue and worker loop.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::config::{
    DEFAULT_RETENTION_SWEEP_INTERVAL_SECS, DEFAULT_TRIAGE_EXPIRATION_INTERVAL_SECS,
    DEFAULT_WORKER_LEASE_TIMEOUT_SECS, DEFAULT_WORKER_POLL_INTERVAL_MS,
};
use crate::error::{ServerError, ServerResult};
use crate::integrations::github::oidc::purge_expired_oidc_jtis;
use crate::retention::run_retention_sweep;
use crate::scanner::schedule::tick_due_scan_schedules_at;
use crate::triage::expire_accepted_risk_decisions;

/// Maximum exponential backoff cap for retried jobs (1 hour).
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(3600);

/// Default logical queue consumed by `--role worker` (`ingest_scan`, webhooks, PR/MR feedback).
pub const JOB_QUEUE_CORE: &str = "core";

/// Dedicated logical queue consumed exclusively by `--role scanner` (`execute_scan_job`).
pub const JOB_QUEUE_SCANNER: &str = "scanner";

/// Persistent background job stored in the PostgreSQL `jobs` table.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Job {
    /// Unique job identifier.
    pub id: Uuid,
    /// Logical job type key used to dispatch into [`JobRegistry`].
    pub job_type: String,
    /// Structured JSON payload consumed by the handler.
    pub payload: Value,
    /// Queue status (`pending`, `running`, `completed`, `dead_letter`).
    pub status: String,
    /// Number of execution attempts started so far.
    pub attempts: i32,
    /// Maximum execution attempts before moving to `dead_letter`.
    pub max_attempts: i32,
    /// Earliest timestamp at which the job may be claimed.
    pub run_at: DateTime<Utc>,
    /// Timestamp when the current worker claimed the job.
    pub locked_at: Option<DateTime<Utc>>,
    /// Identifier of the worker holding the lease.
    pub locked_by: Option<String>,
    /// Last recorded error message from a failed attempt.
    pub last_error: Option<String>,
    /// Timestamp when the job completed successfully.
    pub completed_at: Option<DateTime<Utc>>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Boxed asynchronous handler future returned by registered job handlers.
pub type JobFuture = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'static>>;

type HandlerFn = Arc<dyn Fn(PgPool, Job) -> JobFuture + Send + Sync>;

/// Registry mapping `job_type` keys to asynchronous job handler callbacks.
#[derive(Default)]
pub struct JobRegistry {
    handlers: HashMap<String, HandlerFn>,
}

impl fmt::Debug for JobRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut keys: Vec<&str> = self.handlers.keys().map(String::as_str).collect();
        keys.sort_unstable();
        f.debug_struct("JobRegistry")
            .field("job_types", &keys)
            .finish()
    }
}

impl JobRegistry {
    /// Creates an empty [`JobRegistry`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an asynchronous handler for the given `job_type`.
    pub fn register<F, Fut>(&mut self, job_type: impl Into<String>, handler: F)
    where
        F: Fn(PgPool, Job) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), String>> + Send + 'static,
    {
        let wrapped: HandlerFn = Arc::new(move |pool, job| Box::pin(handler(pool, job)));
        self.handlers.insert(job_type.into(), wrapped);
    }

    /// Looks up a registered handler for `job_type`.
    fn get(&self, job_type: &str) -> Option<&HandlerFn> {
        self.handlers.get(job_type)
    }
}

/// Runtime settings controlling a [`run_worker_loop`] instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerConfig {
    /// Unique identifier recorded in `jobs.locked_by` for diagnostics.
    pub worker_id: String,
    /// Delay between polls when no job is immediately claimable.
    pub poll_interval: Duration,
    /// Lease duration in seconds after which stale `running` jobs are reclaimed.
    pub lease_timeout_secs: i64,
    /// Base delay for exponential retry backoff (`base * 2^(attempts - 1)`).
    pub base_retry_backoff: Duration,
    /// Interval between periodic `AcceptedRisk` expiration sweeps (`pg_advisory_xact_lock`).
    pub triage_expiration_interval: Duration,
    /// Interval between periodic PostgreSQL retention sweeps (`pg_advisory_xact_lock`).
    pub retention_sweep_interval: Duration,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            worker_id: format!("worker-{}", Uuid::new_v4().simple()),
            poll_interval: Duration::from_millis(DEFAULT_WORKER_POLL_INTERVAL_MS),
            lease_timeout_secs: DEFAULT_WORKER_LEASE_TIMEOUT_SECS,
            base_retry_backoff: Duration::from_secs(5),
            triage_expiration_interval: Duration::from_secs(
                DEFAULT_TRIAGE_EXPIRATION_INTERVAL_SECS,
            ),
            retention_sweep_interval: Duration::from_secs(DEFAULT_RETENTION_SWEEP_INTERVAL_SECS),
        }
    }
}

/// Enqueues a new pending job into the default `core` queue and returns its UUID.
pub async fn enqueue_job(
    pool: &PgPool,
    job_type: &str,
    payload: Value,
    max_attempts: i32,
) -> ServerResult<Uuid> {
    enqueue_job_in_queue(pool, JOB_QUEUE_CORE, job_type, payload, max_attempts).await
}

/// Enqueues a new pending job into the specified logical `queue` (`core` or `scanner`).
pub async fn enqueue_job_in_queue(
    pool: &PgPool,
    queue: &str,
    job_type: &str,
    payload: Value,
    max_attempts: i32,
) -> ServerResult<Uuid> {
    if job_type.trim().is_empty() {
        return Err(ServerError::Config(
            "job_type must not be empty".to_string(),
        ));
    }
    if max_attempts <= 0 {
        return Err(ServerError::Config(
            "max_attempts must be greater than zero".to_string(),
        ));
    }

    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO jobs (queue, job_type, payload, max_attempts)
         VALUES ($1, $2, $3, $4)
         RETURNING id",
    )
    .bind(queue)
    .bind(job_type)
    .bind(payload)
    .bind(max_attempts)
    .fetch_one(pool)
    .await?;

    Ok(id)
}

/// Enqueues a new pending job into `queue` inside an existing PostgreSQL transaction.
pub async fn enqueue_job_in_queue_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    queue: &str,
    job_type: &str,
    payload: Value,
    max_attempts: i32,
) -> ServerResult<Uuid> {
    if job_type.trim().is_empty() {
        return Err(ServerError::Config(
            "job_type must not be empty".to_string(),
        ));
    }
    if max_attempts <= 0 {
        return Err(ServerError::Config(
            "max_attempts must be greater than zero".to_string(),
        ));
    }

    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO jobs (queue, job_type, payload, max_attempts)
         VALUES ($1, $2, $3, $4)
         RETURNING id",
    )
    .bind(queue)
    .bind(job_type)
    .bind(payload)
    .bind(max_attempts)
    .fetch_one(&mut **tx)
    .await?;

    Ok(id)
}

/// Atomically claims the next eligible job from the `core` queue using `SELECT ... FOR UPDATE SKIP LOCKED`.
///
/// Reclaims stale `running` jobs whose `locked_at` is older than `lease_timeout_secs`.
pub async fn claim_next_job(
    pool: &PgPool,
    worker_id: &str,
    lease_timeout_secs: i64,
) -> ServerResult<Option<Job>> {
    claim_next_job_for_queue(pool, JOB_QUEUE_CORE, worker_id, lease_timeout_secs).await
}

/// Atomically claims the next eligible job from `queue` (`core` or `scanner`) using
/// `SELECT ... FOR UPDATE SKIP LOCKED`, reclaiming stale leases older than `lease_timeout_secs`.
pub async fn claim_next_job_for_queue(
    pool: &PgPool,
    queue: &str,
    worker_id: &str,
    lease_timeout_secs: i64,
) -> ServerResult<Option<Job>> {
    let job: Option<Job> = sqlx::query_as(
        "WITH next_job AS (
             SELECT id
             FROM jobs
             WHERE queue = $3
               AND ((status = 'pending' AND run_at <= now())
                OR (status = 'running' AND locked_at < now() - ($2::bigint * INTERVAL '1 second')))
             ORDER BY run_at ASC, created_at ASC
             FOR UPDATE SKIP LOCKED
             LIMIT 1
         )
         UPDATE jobs
         SET status = 'running',
             attempts = attempts + 1,
             locked_at = now(),
             locked_by = $1,
             updated_at = now()
         FROM next_job
         WHERE jobs.id = next_job.id
         RETURNING jobs.id,
                   jobs.job_type,
                   jobs.payload,
                   jobs.status,
                   jobs.attempts,
                   jobs.max_attempts,
                   jobs.run_at,
                   jobs.locked_at,
                   jobs.locked_by,
                   jobs.last_error,
                   jobs.completed_at,
                   jobs.created_at,
                   jobs.updated_at",
    )
    .bind(worker_id)
    .bind(lease_timeout_secs)
    .bind(queue)
    .fetch_optional(pool)
    .await?;

    Ok(job)
}

/// Extends the active lease (`locked_at = now()`) on a claimed `running` job held by `worker_id`.
pub async fn renew_job_lease(pool: &PgPool, job_id: Uuid, worker_id: &str) -> ServerResult<bool> {
    let res = sqlx::query(
        "UPDATE jobs
         SET locked_at = now(),
             updated_at = now()
         WHERE id = $1 AND status = 'running' AND locked_by = $2",
    )
    .bind(job_id)
    .bind(worker_id)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() > 0)
}

/// Marks a claimed background job as `completed`.
pub async fn complete_claimed_job(pool: &PgPool, job_id: Uuid) -> ServerResult<()> {
    mark_completed(pool, job_id).await
}

/// Releases a claimed background job back to `pending` without consuming an attempt so another
/// HA replica can immediately resume it after a graceful pod shutdown (`SIGTERM`).
pub async fn requeue_claimed_job_for_shutdown(pool: &PgPool, job_id: Uuid) -> ServerResult<()> {
    sqlx::query(
        "UPDATE jobs
         SET status = 'pending',
             attempts = GREATEST(attempts - 1, 0),
             locked_at = NULL,
             locked_by = NULL,
             run_at = now(),
             updated_at = now()
         WHERE id = $1 AND status = 'running'",
    )
    .bind(job_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Marks a claimed background job as failed with retry backoff or `dead_letter` when exhausted.
pub async fn fail_claimed_job(
    pool: &PgPool,
    job: &Job,
    base_retry_backoff: Duration,
    reason: &str,
) -> ServerResult<()> {
    if job.attempts >= job.max_attempts {
        mark_dead_letter(pool, job.id, reason).await
    } else {
        let backoff = compute_retry_backoff(base_retry_backoff, job.attempts);
        let backoff_ms = i64::try_from(backoff.as_millis()).unwrap_or(i64::MAX);
        reschedule_job(pool, job.id, reason, backoff_ms).await
    }
}

/// Polls the PostgreSQL `jobs` table via `SKIP LOCKED` and dispatches claimed jobs into
/// `registry` until `shutdown` is cancelled.
#[allow(clippy::too_many_lines)]
pub async fn run_worker_loop(
    pool: PgPool,
    registry: Arc<JobRegistry>,
    config: WorkerConfig,
    shutdown: CancellationToken,
) -> ServerResult<()> {
    tracing::info!(
        worker_id = %config.worker_id,
        poll_interval_ms = config.poll_interval.as_millis(),
        lease_timeout_secs = config.lease_timeout_secs,
        "starting PostgreSQL SKIP LOCKED worker loop"
    );

    let mut last_triage_sweep: Option<tokio::time::Instant> = None;
    let mut last_retention_sweep: Option<tokio::time::Instant> = None;

    loop {
        if shutdown.is_cancelled() {
            break;
        }

        let due_for_retention_sweep = last_retention_sweep
            .is_none_or(|prev| prev.elapsed() >= config.retention_sweep_interval);
        if due_for_retention_sweep {
            last_retention_sweep = Some(tokio::time::Instant::now());
            match run_retention_sweep(&pool).await {
                Ok(report) if report.total_affected() > 0 => {
                    tracing::info!(
                        worker_id = %config.worker_id,
                        failed_payloads_purged = report.failed_payloads_purged,
                        ephemeral_scan_runs_deleted = report.ephemeral_scan_runs_deleted,
                        scan_job_logs_deleted = report.scan_job_logs_deleted,
                        fixed_alerts_deleted = report.fixed_alerts_deleted,
                        audit_logs_deleted = report.audit_logs_deleted,
                        revoked_api_tokens_deleted = report.revoked_api_tokens_deleted,
                        expired_sessions_deleted = report.expired_sessions_deleted,
                        expired_oidc_jtis_deleted = report.expired_oidc_jtis_deleted,
                        expired_oidc_auth_states_deleted = report.expired_oidc_auth_states_deleted,
                        "completed scheduled PostgreSQL retention sweep"
                    );
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::error!(
                        worker_id = %config.worker_id,
                        error = %err,
                        "scheduled PostgreSQL retention sweep failed"
                    );
                }
            }
        }

        let due_for_triage_sweep = last_triage_sweep
            .is_none_or(|prev| prev.elapsed() >= config.triage_expiration_interval);
        if due_for_triage_sweep {
            last_triage_sweep = Some(tokio::time::Instant::now());
            match expire_accepted_risk_decisions(&pool).await {
                Ok(summary) if summary.expired_decisions > 0 => {
                    tracing::info!(
                        worker_id = %config.worker_id,
                        expired_decisions = summary.expired_decisions,
                        affected_alerts = summary.affected_alerts,
                        recalculated_scan_runs = summary.recalculated_scan_runs,
                        "expired AcceptedRisk triage decisions"
                    );
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::error!(
                        worker_id = %config.worker_id,
                        error = %err,
                        "failed to sweep expired AcceptedRisk triage decisions"
                    );
                }
            }
            if let Err(err) = purge_expired_oidc_jtis(&pool).await {
                tracing::debug!(
                    worker_id = %config.worker_id,
                    error = %err,
                    "failed to purge expired OIDC jti replay rows"
                );
            }
            match tick_due_scan_schedules_at(&pool, Utc::now()).await {
                Ok(summary) if summary.schedules_processed > 0 => {
                    tracing::info!(
                        worker_id = %config.worker_id,
                        schedules_processed = summary.schedules_processed,
                        jobs_created = summary.jobs_created,
                        "dispatched due cron ScanSchedules"
                    );
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::error!(
                        worker_id = %config.worker_id,
                        error = %err,
                        "failed evaluating due ScanSchedules"
                    );
                }
            }
        }

        match claim_next_job(&pool, &config.worker_id, config.lease_timeout_secs).await {
            Ok(Some(job)) => {
                process_claimed_job(&pool, &registry, &config, job).await?;
            }
            Ok(None) => {
                tokio::select! {
                    () = shutdown.cancelled() => break,
                    () = tokio::time::sleep(config.poll_interval) => {}
                }
            }
            Err(err) => {
                tracing::error!(
                    worker_id = %config.worker_id,
                    error = %err,
                    "failed to poll PostgreSQL jobs queue"
                );
                tokio::select! {
                    () = shutdown.cancelled() => break,
                    () = tokio::time::sleep(config.poll_interval) => {}
                }
            }
        }
    }

    tracing::info!(worker_id = %config.worker_id, "worker loop stopped cleanly");
    Ok(())
}

async fn process_claimed_job(
    pool: &PgPool,
    registry: &JobRegistry,
    config: &WorkerConfig,
    job: Job,
) -> ServerResult<()> {
    let job_id = job.id;
    let job_type = job.job_type.clone();
    let attempts = job.attempts;
    let max_attempts = job.max_attempts;

    let Some(handler) = registry.get(&job_type) else {
        let reason = format!("no handler registered for job_type `{job_type}`");
        tracing::warn!(%job_id, %job_type, "moving unregistered job to dead_letter");
        mark_dead_letter(pool, job_id, &reason).await?;
        return Ok(());
    };

    match handler(pool.clone(), job).await {
        Ok(()) => {
            mark_completed(pool, job_id).await?;
            tracing::debug!(%job_id, %job_type, attempts, "job completed");
        }
        Err(err) => {
            match job_type.as_str() {
                "deliver_webhook" => crate::observability::record_outbound_error("webhook"),
                "github_pr_feedback" => crate::observability::record_outbound_error("github"),
                "gitlab_mr_feedback" => crate::observability::record_outbound_error("gitlab"),
                _ => {}
            }
            if attempts >= max_attempts {
                tracing::warn!(
                    %job_id,
                    %job_type,
                    attempts,
                    max_attempts,
                    error = %err,
                    "job exhausted max_attempts; moving to dead_letter"
                );
                mark_dead_letter(pool, job_id, &err).await?;
            } else {
                let backoff = compute_retry_backoff(config.base_retry_backoff, attempts);
                let backoff_ms = i64::try_from(backoff.as_millis()).unwrap_or(i64::MAX);
                tracing::warn!(
                    %job_id,
                    %job_type,
                    attempts,
                    max_attempts,
                    backoff_ms,
                    error = %err,
                    "job failed; rescheduling with exponential backoff"
                );
                reschedule_job(pool, job_id, &err, backoff_ms).await?;
            }
        }
    }

    Ok(())
}

/// Computes exponential retry backoff (`base * 2^(attempts - 1)`), capped at 1 hour.
pub fn compute_retry_backoff(base: Duration, attempts: i32) -> Duration {
    let exponent = u32::try_from(attempts.saturating_sub(1))
        .unwrap_or(0)
        .min(10);
    let multiplier = 1u32 << exponent;
    base.saturating_mul(multiplier).min(MAX_RETRY_BACKOFF)
}

async fn mark_completed(pool: &PgPool, job_id: Uuid) -> ServerResult<()> {
    sqlx::query(
        "UPDATE jobs
         SET status = 'completed',
             completed_at = now(),
             locked_at = NULL,
             locked_by = NULL,
             updated_at = now()
         WHERE id = $1",
    )
    .bind(job_id)
    .execute(pool)
    .await?;
    Ok(())
}

async fn mark_dead_letter(pool: &PgPool, job_id: Uuid, error: &str) -> ServerResult<()> {
    sqlx::query(
        "UPDATE jobs
         SET status = 'dead_letter',
             last_error = $2,
             locked_at = NULL,
             locked_by = NULL,
             updated_at = now()
         WHERE id = $1",
    )
    .bind(job_id)
    .bind(error)
    .execute(pool)
    .await?;
    Ok(())
}

async fn reschedule_job(
    pool: &PgPool,
    job_id: Uuid,
    error: &str,
    backoff_ms: i64,
) -> ServerResult<()> {
    sqlx::query(
        "UPDATE jobs
         SET status = 'pending',
             last_error = $2,
             run_at = now() + ($3::bigint * INTERVAL '1 millisecond'),
             locked_at = NULL,
             locked_by = NULL,
             updated_at = now()
         WHERE id = $1",
    )
    .bind(job_id)
    .bind(error)
    .bind(backoff_ms)
    .execute(pool)
    .await?;
    Ok(())
}
