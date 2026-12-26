//! Isolated `--role scanner` PostgreSQL `SKIP LOCKED` execution loop and `ScanJob` runner.

use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Instant;

use ephor_core::dependencies::{mark_unanalyzed, DependencyGraph};
use ephor_core::exclude::ExcludeMatcher;
use ephor_core::model::Pillar;
use ephor_core::runner::{RunOptions, Runner, RunnerEvent, RunnerEventStatus};
use ephor_core::scanner::{ScanMode, ScanRequest};
use ephor_engines::sca::osv::missing_databases;
use serde_json::{json, Value};
use sqlx::PgPool;
use tokio::runtime::Handle;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::error::ServerResult;
use crate::git_refs::ensure_tracked_reference;
use crate::ingestion::redaction::{
    sanitize_finding_for_persistence, sanitize_suppressed_for_persistence,
};
use crate::ingestion::{ScanFormat, ScanRunMode, INGEST_SCAN_MAX_ATTEMPTS, JOB_TYPE_INGEST_SCAN};
use crate::net::OutboundHttpClient;
use crate::observability::record_scan_job_finished;
use crate::registries::{load_registry_access, registry_client, RegistryAccess};
use crate::scanner::git_fetch::{fetch_repo_reference, resolve_scm_git_target, GitFetchError};
use crate::scanner::logs::{self, ScanJobLogLevel};
use crate::scanner::osv_sync::{record_existing_osv_db_freshness, run_periodic_osv_sync};
use crate::scanner::safe_config::load_safe_repo_config;
use crate::scanner::{ScanJobRow, ScannerContext, JOB_TYPE_EXECUTE_SCAN_JOB};
use crate::worker::{
    claim_next_job_for_queue, complete_claimed_job, enqueue_job_in_queue_tx, fail_claimed_job,
    renew_job_lease, requeue_claimed_job_for_shutdown, Job, JOB_QUEUE_CORE, JOB_QUEUE_SCANNER,
};

/// Polls the dedicated PostgreSQL `jobs` queue (`queue = 'scanner'`) and runs up to
/// `ctx.config.concurrency` concurrent `ScanJob`s until `shutdown` is cancelled.
pub async fn run_scanner_loop(
    pool: PgPool,
    ctx: Arc<ScannerContext>,
    shutdown: CancellationToken,
) -> ServerResult<()> {
    let concurrency = ctx.config.concurrency.max(1);
    let semaphore = Arc::new(Semaphore::new(concurrency));

    tracing::info!(
        worker_id = %ctx.config.worker_id,
        concurrency,
        timeout_secs = ctx.config.job_timeout.as_secs(),
        max_workspace_bytes = ctx.config.max_workspace_bytes,
        osv_sync_enabled = ctx.config.osv_sync_interval.is_some(),
        "starting isolated PostgreSQL SKIP LOCKED scanner loop"
    );

    record_existing_osv_db_freshness(ctx.config.cache_dir.as_deref());
    let osv_sync_task = ctx.config.osv_sync_interval.map(|interval| {
        let cache_dir = ctx.config.cache_dir.clone();
        let sync_shutdown = shutdown.clone();
        tokio::spawn(run_periodic_osv_sync(cache_dir, interval, sync_shutdown))
    });

    let mut active_tasks = tokio::task::JoinSet::new();

    loop {
        while active_tasks.try_join_next().is_some() {}

        if shutdown.is_cancelled() {
            break;
        }

        let permit = tokio::select! {
            () = shutdown.cancelled() => break,
            acquired = Arc::clone(&semaphore).acquire_owned() => {
                match acquired {
                    Ok(p) => p,
                    Err(_) => break,
                }
            }
        };

        match claim_next_job_for_queue(
            &pool,
            JOB_QUEUE_SCANNER,
            &ctx.config.worker_id,
            ctx.config.lease_timeout_secs,
        )
        .await
        {
            Ok(Some(job)) => {
                let task_pool = pool.clone();
                let task_ctx = Arc::clone(&ctx);
                let task_shutdown = shutdown.clone();
                active_tasks.spawn(async move {
                    let _permit = permit;
                    handle_claimed_scanner_job(task_pool, task_ctx, job, task_shutdown).await;
                });
            }
            Ok(None) => {
                drop(permit);
                tokio::select! {
                    () = shutdown.cancelled() => break,
                    () = tokio::time::sleep(ctx.config.poll_interval) => {}
                }
            }
            Err(err) => {
                drop(permit);
                tracing::error!(
                    worker_id = %ctx.config.worker_id,
                    error = %err,
                    "failed polling scanner jobs queue"
                );
                tokio::select! {
                    () = shutdown.cancelled() => break,
                    () = tokio::time::sleep(ctx.config.poll_interval) => {}
                }
            }
        }
    }

    while active_tasks.join_next().await.is_some() {}
    if let Some(sync_handle) = osv_sync_task {
        let _ = sync_handle.await;
    }
    tracing::info!(worker_id = %ctx.config.worker_id, "scanner loop stopped cleanly");
    Ok(())
}

async fn handle_claimed_scanner_job(
    pool: PgPool,
    ctx: Arc<ScannerContext>,
    queue_job: Job,
    shutdown: CancellationToken,
) {
    if queue_job.job_type != JOB_TYPE_EXECUTE_SCAN_JOB {
        let reason = format!(
            "unexpected job_type `{}` on scanner queue",
            queue_job.job_type
        );
        let _ = fail_claimed_job(&pool, &queue_job, ctx.config.base_retry_backoff, &reason).await;
        return;
    }

    let Some(scan_job_id) = queue_job
        .payload
        .get("scan_job_id")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
    else {
        let reason = "execute_scan_job payload missing valid UUID `scan_job_id`";
        let _ = fail_claimed_job(&pool, &queue_job, ctx.config.base_retry_backoff, reason).await;
        return;
    };

    let job_cancel = shutdown.child_token();
    let user_cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let heartbeat = spawn_heartbeat_task(
        pool.clone(),
        queue_job.id,
        scan_job_id,
        ctx.config.worker_id.clone(),
        ctx.config
            .heartbeat_interval
            .max(std::time::Duration::from_millis(200)),
        job_cancel.clone(),
        Arc::clone(&user_cancelled),
    );

    let outcome = execute_scan_job(
        &pool,
        &ctx,
        scan_job_id,
        &job_cancel,
        &shutdown,
        &user_cancelled,
    )
    .await;
    job_cancel.cancel();
    let _ = heartbeat.await;

    match outcome {
        Ok(()) => {
            if let Err(err) = complete_claimed_job(&pool, queue_job.id).await {
                tracing::error!(%scan_job_id, error = %err, "failed completing scanner queue job");
            }
        }
        Err(ScanJobExecError::Transient(reason)) => {
            tracing::warn!(%scan_job_id, error = %reason, "transient error running ScanJob; scheduling retry");
            if queue_job.attempts >= queue_job.max_attempts {
                let _ = mark_scan_job_failed(&pool, scan_job_id, &reason).await;
            } else {
                append_progress_log(
                    &pool,
                    scan_job_id,
                    ScanJobLogLevel::Warning,
                    "Incident temporaire lors de l’analyse ; une nouvelle tentative sera effectuée.",
                )
                .await;
            }
            let _ =
                fail_claimed_job(&pool, &queue_job, ctx.config.base_retry_backoff, &reason).await;
        }
        Err(
            ScanJobExecError::Permanent(reason)
            | ScanJobExecError::QuotaExceeded(reason)
            | ScanJobExecError::Timeout(reason),
        ) => {
            tracing::warn!(%scan_job_id, error = %reason, "ScanJob failed permanently");
            let _ = mark_scan_job_failed(&pool, scan_job_id, &reason).await;
            let _ = complete_claimed_job(&pool, queue_job.id).await;
        }
        Err(ScanJobExecError::Cancelled) => {
            tracing::info!(%scan_job_id, "ScanJob cancelled");
            let _ = mark_scan_job_cancelled(&pool, scan_job_id).await;
            let _ = complete_claimed_job(&pool, queue_job.id).await;
        }
        Err(ScanJobExecError::PodShutdown) => {
            tracing::info!(
                %scan_job_id,
                "scanner pod shutting down; requeueing ScanJob for HA handoff"
            );
            let _ = requeue_scan_job_for_shutdown(&pool, scan_job_id).await;
            let _ = requeue_claimed_job_for_shutdown(&pool, queue_job.id).await;
        }
    }
}

fn spawn_heartbeat_task(
    pool: PgPool,
    queue_job_id: Uuid,
    scan_job_id: Uuid,
    worker_id: String,
    interval: std::time::Duration,
    cancel: CancellationToken,
    user_cancelled: Arc<std::sync::atomic::AtomicBool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.tick().await;
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                _ = ticker.tick() => {
                    let _ = renew_job_lease(&pool, queue_job_id, &worker_id).await;
                    let cancel_requested: Option<bool> = sqlx::query_scalar(
                        "SELECT cancel_requested_at IS NOT NULL OR status = 'cancelled'
                         FROM scan_jobs
                         WHERE id = $1",
                    )
                    .bind(scan_job_id)
                    .fetch_optional(&pool)
                    .await
                    .ok()
                    .flatten();
                    if cancel_requested == Some(true) {
                        user_cancelled.store(true, std::sync::atomic::Ordering::SeqCst);
                        cancel.cancel();
                        break;
                    }
                }
            }
        }
    })
}

enum ScanJobExecError {
    Permanent(String),
    QuotaExceeded(String),
    Timeout(String),
    Transient(String),
    Cancelled,
    PodShutdown,
}

#[allow(clippy::too_many_lines)]
async fn execute_scan_job(
    pool: &PgPool,
    ctx: &ScannerContext,
    scan_job_id: Uuid,
    cancel: &CancellationToken,
    shutdown: &CancellationToken,
    user_cancelled: &Arc<std::sync::atomic::AtomicBool>,
) -> Result<(), ScanJobExecError> {
    let started = Instant::now();
    let row: Option<ScanJobRow> = sqlx::query_as(
        "SELECT id, organization_id, project_id, schedule_id, trigger_kind,
                ref_kind, ref_short_name, requested_pillars, status, requested_by,
                resolved_commit_sha, scan_run_id, cancel_requested_at, error_message,
                started_at, finished_at, created_at, updated_at
         FROM scan_jobs
         WHERE id = $1",
    )
    .bind(scan_job_id)
    .fetch_optional(pool)
    .await
    .map_err(|err| {
        ScanJobExecError::Transient(format!("database error loading scan_job: {err}"))
    })?;

    let Some(scan_job) = row else {
        tracing::warn!(%scan_job_id, "scan_job row not found; skipping");
        return Ok(());
    };

    if scan_job.status == "cancelled" || scan_job.cancel_requested_at.is_some() {
        return Err(ScanJobExecError::Cancelled);
    }
    if scan_job.status == "succeeded" {
        return Ok(());
    }

    sqlx::query(
        "UPDATE scan_jobs
         SET status = 'running',
             started_at = COALESCE(started_at, now()),
             error_message = NULL,
             updated_at = now()
         WHERE id = $1 AND status IN ('queued', 'running')",
    )
    .bind(scan_job.id)
    .execute(pool)
    .await
    .map_err(|err| {
        ScanJobExecError::Transient(format!("failed marking scan_job running: {err}"))
    })?;
    append_progress_log(
        pool,
        scan_job.id,
        ScanJobLogLevel::Info,
        "Analyse serveur démarrée.",
    )
    .await;

    let timeout_cancel = cancel.child_token();
    let timed_out = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let timeout_flag = Arc::clone(&timed_out);
    let timeout_trigger = timeout_cancel.clone();
    let job_timeout = ctx.config.job_timeout;
    let timer_handle = tokio::spawn(async move {
        tokio::select! {
            () = timeout_trigger.cancelled() => {}
            () = tokio::time::sleep(job_timeout) => {
                timeout_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                timeout_trigger.cancel();
            }
        }
    });

    let pipeline_res = run_scan_pipeline(pool, ctx, &scan_job, &timeout_cancel).await;
    timeout_cancel.cancel();
    let _ = timer_handle.await;

    if timed_out.load(std::sync::atomic::Ordering::SeqCst) {
        record_scan_job_finished(
            &scan_job.trigger_kind,
            "timeout",
            started.elapsed().as_secs_f64(),
        );
        return Err(ScanJobExecError::Timeout(format!(
            "Délai maximal d’exécution dépassé ({} s).",
            ctx.config.job_timeout.as_secs()
        )));
    }

    match pipeline_res {
        Ok(scan_run_id) => {
            record_scan_job_finished(
                &scan_job.trigger_kind,
                "succeeded",
                started.elapsed().as_secs_f64(),
            );
            tracing::info!(
                %scan_job_id,
                %scan_run_id,
                elapsed_ms = started.elapsed().as_millis(),
                "server ScanJob completed and enqueued for correlation"
            );
            Ok(())
        }
        Err(ScanJobExecError::Cancelled) => {
            if shutdown.is_cancelled() && !user_cancelled.load(std::sync::atomic::Ordering::SeqCst)
            {
                return Err(ScanJobExecError::PodShutdown);
            }
            record_scan_job_finished(
                &scan_job.trigger_kind,
                "cancelled",
                started.elapsed().as_secs_f64(),
            );
            Err(ScanJobExecError::Cancelled)
        }
        Err(ScanJobExecError::QuotaExceeded(reason)) => {
            record_scan_job_finished(
                &scan_job.trigger_kind,
                "quota_exceeded",
                started.elapsed().as_secs_f64(),
            );
            Err(ScanJobExecError::QuotaExceeded(reason))
        }
        Err(ScanJobExecError::Permanent(reason)) => {
            record_scan_job_finished(
                &scan_job.trigger_kind,
                "failed",
                started.elapsed().as_secs_f64(),
            );
            Err(ScanJobExecError::Permanent(reason))
        }
        Err(err) => Err(err),
    }
}

/// Registries and HTTP client resolving the dependency graph of a `ScanJob` of
/// `organization_id`, with the reasons why resolution is partly or fully unavailable.
async fn registry_resolution(
    pool: &PgPool,
    ctx: &ScannerContext,
    organization_id: Uuid,
) -> (Option<(RegistryAccess, OutboundHttpClient)>, Vec<String>) {
    let unavailable = |reason: String| format!("registry resolution unavailable: {reason}");
    match load_registry_access(pool, ctx.keyring.as_deref(), organization_id).await {
        Ok((Some(access), mut warnings)) => match registry_client(&ctx.outbound_http_base) {
            Ok(client) => (Some((access, client)), warnings),
            Err(err) => {
                warnings.push(unavailable(err.to_string()));
                (None, warnings)
            }
        },
        Ok((None, warnings)) => (None, warnings),
        Err(err) => {
            tracing::warn!(error = %err, "failed to load the package registries");
            (
                None,
                vec![unavailable("registries cannot be loaded".to_string())],
            )
        }
    }
}

/// Dependency graphs of the cloned target, completed from the `Organization` registries.
fn collect_dependencies(
    target: &Path,
    excludes: &[String],
    database: Option<&Path>,
    registries: Option<(RegistryAccess, OutboundHttpClient)>,
    runtime: &Handle,
    cancel: Arc<AtomicBool>,
) -> (Vec<DependencyGraph>, Vec<String>) {
    let (matcher, mut warnings) = ExcludeMatcher::from_patterns(excludes);
    let collected = ephor_lockfiles::collect(target, &matcher);
    let mut graphs = collected.graphs;
    warnings.extend(collected.warnings);
    if let Some((access, client)) = registries {
        let fetcher = access.fetcher(client, runtime.clone(), cancel);
        warnings.extend(ephor_resolver::resolve(
            target,
            &mut graphs,
            &access.settings,
            &fetcher,
        ));
    }
    let missing = missing_databases(database, &graphs);
    mark_unanalyzed(&mut graphs, &collected.unread, &missing);
    (graphs, warnings)
}

#[allow(clippy::too_many_lines)]
async fn run_scan_pipeline(
    pool: &PgPool,
    ctx: &ScannerContext,
    scan_job: &ScanJobRow,
    cancel: &CancellationToken,
) -> Result<Uuid, ScanJobExecError> {
    if cancel.is_cancelled() {
        return Err(ScanJobExecError::Cancelled);
    }

    let pillars: Vec<Pillar> = scan_job
        .requested_pillars
        .iter()
        .map(|p| Pillar::from_str(p))
        .collect::<Result<Vec<_>, _>>()
        .map_err(ScanJobExecError::Permanent)?;
    if pillars.is_empty() {
        return Err(ScanJobExecError::Permanent(
            "no pillars requested for ScanJob".to_string(),
        ));
    }

    append_progress_log(
        pool,
        scan_job.id,
        ScanJobLogLevel::Info,
        "Récupération du dépôt et de la référence demandée.",
    )
    .await;
    let target = resolve_scm_git_target(pool, ctx, scan_job.organization_id, scan_job.project_id)
        .await
        .map_err(ScanJobExecError::Permanent)?;

    let fetched = fetch_repo_reference(
        scan_job.id,
        &target,
        scan_job.ref_kind,
        &scan_job.ref_short_name,
        &ctx.outbound_http_base.ssrf_policy,
        &ctx.outbound_http_base.proxy,
        ctx.config.work_dir.as_deref(),
        ctx.config.max_workspace_bytes,
        cancel,
    )
    .await
    .map_err(|err| match err {
        GitFetchError::Cancelled => ScanJobExecError::Cancelled,
        GitFetchError::QuotaExceeded(msg) => ScanJobExecError::QuotaExceeded(msg),
        GitFetchError::Failed(msg) => {
            if cancel.is_cancelled() {
                ScanJobExecError::Cancelled
            } else {
                ScanJobExecError::Permanent(msg)
            }
        }
    })?;

    append_progress_log(
        pool,
        scan_job.id,
        ScanJobLogLevel::Info,
        "Dépôt récupéré et vérifié ; préparation des moteurs.",
    )
    .await;
    if cancel.is_cancelled() {
        return Err(ScanJobExecError::Cancelled);
    }

    let _ = sqlx::query(
        "UPDATE scan_jobs SET resolved_commit_sha = $2, updated_at = now() WHERE id = $1",
    )
    .bind(scan_job.id)
    .bind(&fetched.commit_sha)
    .execute(pool)
    .await;

    if pillars.contains(&Pillar::Sca) {
        append_progress_log(
            pool,
            scan_job.id,
            ScanJobLogLevel::Info,
            "Analyse des dépendances en cours.",
        )
        .await;
    }

    let engine_provider = Arc::clone(&ctx.engine_provider);
    let commit_sha = fetched.commit_sha.clone();
    let scan_target = fetched.scan_target.clone();
    let workspace = Arc::new(fetched.workspace);
    let ws_for_blocking = Arc::clone(&workspace);
    let run_pillars = pillars.clone();
    let engine_cancel_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let engine_cancel_for_blocking = Arc::clone(&engine_cancel_flag);
    let (registries, registry_warnings) = if pillars.contains(&Pillar::Sca) {
        registry_resolution(pool, ctx, scan_job.organization_id).await
    } else {
        (None, Vec::new())
    };
    let runtime = Handle::current();
    let scan_job_id = scan_job.id;
    let (progress_sender, progress_receiver) = tokio::sync::mpsc::unbounded_channel();
    let progress_task = tokio::spawn(persist_runner_events(
        progress_receiver,
        pool.clone(),
        scan_job_id,
    ));

    let mut blocking_handle = tokio::task::spawn_blocking(move || {
        let ws_guard = ws_for_blocking;
        let repo_root = ws_guard.repo_dir().to_path_buf();
        let safe_cfg = load_safe_repo_config(&repo_root, &scan_target, &run_pillars);
        let dependencies = run_pillars.contains(&Pillar::Sca).then(|| {
            collect_dependencies(
                &scan_target,
                &safe_cfg.excludes,
                engine_provider.offline_database_dir().as_deref(),
                registries,
                &runtime,
                Arc::clone(&engine_cancel_for_blocking),
            )
        });
        let graphs = dependencies.as_ref().map_or(&[][..], |(graphs, _)| graphs);
        let scanners = engine_provider.build_scanners_with_dependencies(&run_pillars, graphs);
        let request = ScanRequest {
            target: scan_target,
            mode: ScanMode::Full,
            offline: true,
            excludes: safe_cfg.excludes,
            diff_scope: None,
        };
        let options = RunOptions {
            request,
            pillars: run_pillars,
            honor_legacy_ignores: safe_cfg.honor_legacy_ignores,
            baseline: safe_cfg.baseline,
            today_ymd: None,
        };
        let progress_scan_job_id = scan_job_id;
        let mut out = Runner.run_cancellable_with_events(
            &scanners,
            &options,
            Some(engine_cancel_for_blocking.as_ref()),
            move |event| {
                if progress_sender.send(event).is_err() {
                    tracing::warn!(
                        %progress_scan_job_id,
                        "ScanJob engine progress writer stopped before the runner completed"
                    );
                }
            },
        );
        if let Some((graphs, warnings)) = dependencies {
            out.dependency_graphs = Some(graphs);
            out.warnings.extend(warnings);
            out.warnings.extend(registry_warnings);
        }
        out.warnings.extend(safe_cfg.warnings);
        out.warnings.sort();
        out.warnings.dedup();
        out
    });

    drop(workspace);

    let mut report = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            engine_cancel_flag.store(true, std::sync::atomic::Ordering::SeqCst);
            // Always wait for cooperative engine termination so child processes exit and
            // `TempWorkspace` is purged before releasing the concurrency semaphore permit.
            let _ = blocking_handle.await;
            if let Err(error) = progress_task.await {
                tracing::error!(%scan_job_id, error = %error, "ScanJob engine progress writer task failed");
            }
            return Err(ScanJobExecError::Cancelled);
        }
        res = &mut blocking_handle => {
            match res {
                Ok(report) => report,
                Err(error) => {
                    if let Err(task_error) = progress_task.await {
                        tracing::error!(%scan_job_id, error = %task_error, "ScanJob engine progress writer task failed");
                    }
                    return Err(ScanJobExecError::Permanent(format!(
                        "scanner engine task panicked: {error}"
                    )));
                }
            }
        }
    };
    if let Err(error) = progress_task.await {
        tracing::error!(%scan_job_id, error = %error, "ScanJob engine progress writer task failed");
    }

    if cancel.is_cancelled() {
        return Err(ScanJobExecError::Cancelled);
    }

    for finding in &mut report.findings {
        sanitize_finding_for_persistence(finding);
    }
    for suppressed in &mut report.suppressed {
        sanitize_suppressed_for_persistence(suppressed);
    }

    let raw_payload = serde_json::to_vec(&report).map_err(|err| {
        ScanJobExecError::Permanent(format!("failed serializing ScanReport: {err}"))
    })?;

    let mut tx = pool.begin().await.map_err(|err| {
        ScanJobExecError::Transient(format!("failed starting scan_run transaction: {err}"))
    })?;

    let cancelled_now: bool = sqlx::query_scalar(
        "SELECT cancel_requested_at IS NOT NULL OR status = 'cancelled'
         FROM scan_jobs WHERE id = $1 FOR UPDATE",
    )
    .bind(scan_job.id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|err| ScanJobExecError::Transient(format!("failed checking cancel flag: {err}")))?;
    if cancelled_now {
        tx.rollback().await.ok();
        return Err(ScanJobExecError::Cancelled);
    }

    let tracked_branch_id = ensure_tracked_reference(
        &mut tx,
        scan_job.project_id,
        scan_job.ref_kind,
        &scan_job.ref_short_name,
    )
    .await
    .map_err(|err| {
        ScanJobExecError::Transient(format!("failed ensuring tracked_reference: {err}"))
    })?;

    let idempotency_key = format!("scan-job:{}", scan_job.id);
    let scan_run_id: Uuid = sqlx::query_scalar(
        "INSERT INTO scan_runs (
            project_id, tracked_branch_id, ref_name, commit_sha, mode, format, idempotency_key,
            status, raw_payload, scan_job_id, source
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'queued', $8, $9, 'server_scanner')
         ON CONFLICT (project_id, idempotency_key)
         DO UPDATE SET updated_at = now()
         RETURNING id",
    )
    .bind(scan_job.project_id)
    .bind(tracked_branch_id)
    .bind(&scan_job.ref_short_name)
    .bind(&commit_sha)
    .bind(ScanRunMode::Full.as_str())
    .bind(ScanFormat::EphorJson.as_str())
    .bind(&idempotency_key)
    .bind(&raw_payload)
    .bind(scan_job.id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|err| ScanJobExecError::Transient(format!("failed inserting scan_run: {err}")))?;

    enqueue_job_in_queue_tx(
        &mut tx,
        JOB_QUEUE_CORE,
        JOB_TYPE_INGEST_SCAN,
        json!({ "scan_run_id": scan_run_id }),
        INGEST_SCAN_MAX_ATTEMPTS,
    )
    .await
    .map_err(|err| ScanJobExecError::Transient(format!("failed enqueueing ingest_scan: {err}")))?;

    let completion_message = format!(
        "Analyse terminée : {} résultat(s) actif(s), {} ignoré(s).",
        report.summary.total_active, report.summary.total_suppressed
    );
    logs::append_scan_job_log_tx(
        &mut tx,
        scan_job.id,
        ScanJobLogLevel::Info,
        &completion_message,
    )
    .await
    .map_err(|err| {
        ScanJobExecError::Transient(format!("failed recording ScanJob completion log: {err}"))
    })?;

    sqlx::query(
        "UPDATE scan_jobs
         SET status = 'succeeded',
             resolved_commit_sha = $2,
             scan_run_id = $3,
             error_message = NULL,
             finished_at = now(),
             updated_at = now()
         WHERE id = $1",
    )
    .bind(scan_job.id)
    .bind(&commit_sha)
    .bind(scan_run_id)
    .execute(&mut *tx)
    .await
    .map_err(|err| {
        ScanJobExecError::Transient(format!("failed updating scan_job succeeded: {err}"))
    })?;

    tx.commit().await.map_err(|err| {
        ScanJobExecError::Transient(format!("failed committing scan_job completion: {err}"))
    })?;

    Ok(scan_run_id)
}

async fn mark_scan_job_failed(
    pool: &PgPool,
    scan_job_id: Uuid,
    reason: &str,
) -> Result<(), sqlx::Error> {
    let truncated: String = reason.chars().take(1024).collect();
    let mut tx = pool.begin().await?;
    let result = sqlx::query(
        "UPDATE scan_jobs
         SET status = 'failed',
             error_message = $2,
             finished_at = now(),
             updated_at = now()
         WHERE id = $1 AND status IN ('queued', 'running')",
    )
    .bind(scan_job_id)
    .bind(&truncated)
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() > 0 {
        logs::append_scan_job_log_tx(
            &mut tx,
            scan_job_id,
            ScanJobLogLevel::Error,
            "Analyse serveur échouée.",
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn mark_scan_job_cancelled(pool: &PgPool, scan_job_id: Uuid) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let result = sqlx::query(
        "UPDATE scan_jobs
         SET status = 'cancelled',
             cancel_requested_at = COALESCE(cancel_requested_at, now()),
             finished_at = COALESCE(finished_at, now()),
             updated_at = now()
         WHERE id = $1 AND status IN ('queued', 'running', 'cancelled')",
    )
    .bind(scan_job_id)
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() > 0 {
        logs::append_scan_job_log_tx(
            &mut tx,
            scan_job_id,
            ScanJobLogLevel::Warning,
            "Analyse serveur annulée.",
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn requeue_scan_job_for_shutdown(
    pool: &PgPool,
    scan_job_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE scan_jobs
         SET status = 'queued',
             updated_at = now()
         WHERE id = $1 AND status = 'running' AND cancel_requested_at IS NULL",
    )
    .bind(scan_job_id)
    .execute(pool)
    .await?;
    Ok(())
}

fn runner_event_log(event: RunnerEvent) -> (ScanJobLogLevel, String) {
    match event {
        RunnerEvent::ScannerStarted { engine, pillar } => (
            ScanJobLogLevel::Info,
            format!("Moteur {engine} ({pillar}) démarré."),
        ),
        RunnerEvent::ScannerFinished {
            engine,
            pillar,
            status,
            duration_ms,
            ..
        } => match status {
            RunnerEventStatus::Succeeded => (
                ScanJobLogLevel::Info,
                format!("Moteur {engine} ({pillar}) terminé en {duration_ms} ms."),
            ),
            RunnerEventStatus::Failed => (
                ScanJobLogLevel::Error,
                format!("Le moteur {engine} ({pillar}) a échoué après {duration_ms} ms."),
            ),
            RunnerEventStatus::Skipped => (
                ScanJobLogLevel::Warning,
                format!("Moteur {engine} ({pillar}) ignoré."),
            ),
        },
    }
}

async fn append_progress_log(
    pool: &PgPool,
    scan_job_id: Uuid,
    level: ScanJobLogLevel,
    message: &str,
) {
    if let Err(error) = logs::append_scan_job_log(pool, scan_job_id, level, message).await {
        tracing::warn!(%scan_job_id, error = %error, "failed to persist ScanJob progress log");
    }
}

async fn persist_runner_events(
    mut events: tokio::sync::mpsc::UnboundedReceiver<RunnerEvent>,
    pool: PgPool,
    scan_job_id: Uuid,
) {
    while let Some(event) = events.recv().await {
        let (level, message) = runner_event_log(event);
        append_progress_log(&pool, scan_job_id, level, &message).await;
    }
}

#[cfg(test)]
mod tests {
    use super::runner_event_log;
    use crate::scanner::logs::ScanJobLogLevel as PersistedLogLevel;
    use ephor_core::model::Pillar;
    use ephor_core::runner::{RunnerEvent, RunnerEventStatus};

    #[test]
    fn failed_engine_progress_log_omits_raw_error_details() {
        let (level, message) = runner_event_log(RunnerEvent::ScannerFinished {
            engine: "semgrep".to_string(),
            pillar: Pillar::Sast,
            status: RunnerEventStatus::Failed,
            findings_count: 0,
            duration_ms: 17,
        });

        assert_eq!(level, PersistedLogLevel::Error);
        assert_eq!(message, "Le moteur semgrep (sast) a échoué après 17 ms.");
    }
}
