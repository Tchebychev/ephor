//! Transactional PostgreSQL `ingest_scan` worker handler and `Alert` lifecycle correlation engine.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use ephor_core::fingerprint::{compute_fingerprint, normalize_path};
use ephor_core::model::{
    EngineOutcome, EngineStatus, Finding, Pillar, ScanReport, Severity, SuppressedFinding,
    SuppressionSource,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::ingestion::redaction::{
    sanitize_finding_for_persistence, sanitize_suppressed_for_persistence,
};
use crate::ingestion::sarif::parse_sarif_to_scan_report;
use crate::ingestion::{
    effective_bucket, EffectiveAlertBucket, PostScanHook, PresenceState, QualityGateStatus,
    ScanCompletedEvent, ScanFormat, ScanRunMode, TriageDecisionKind,
};
use crate::rbac::QualityGateSeverity;
use crate::worker::Job;

/// Canonical actor label recorded on system-generated `AlertEvent` rows during ingestion.
const INGESTION_ACTOR_LABEL: &str = "system:ingestion";

/// Days to retain `scan_runs.raw_payload` when correlation fails (for debugging/dead-letter).
const FAILED_PAYLOAD_RETENTION_DAYS: i64 = 7;

#[derive(Debug)]
enum CorrelateError {
    /// Non-retryable payload or schema validation error (`scan_runs.status = 'failed'`, no retries).
    Permanent(String),
    /// Retryable database or runtime failure (worker retries with backoff until dead-letter).
    Transient(String),
}

impl From<sqlx::Error> for CorrelateError {
    fn from(err: sqlx::Error) -> Self {
        Self::Transient(format!("database error during scan ingestion: {err}"))
    }
}

#[derive(Debug, sqlx::FromRow)]
struct ScanRunRow {
    id: Uuid,
    project_id: Uuid,
    organization_id: Uuid,
    tracked_branch_id: Option<Uuid>,
    ref_name: String,
    commit_sha: String,
    pr_number: Option<i32>,
    pr_base_branch: Option<String>,
    mode: String,
    format: String,
    status: String,
    raw_payload: Option<Vec<u8>>,
    project_default_branch: String,
    project_qg_min_severity: Option<String>,
    org_qg_min_severity: String,
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct ExistingAlertRow {
    id: Uuid,
    fingerprint: String,
    pillar: String,
    severity: String,
    presence: String,
    reopened_count: i32,
}

#[derive(Debug, Default)]
struct CorrelationCounters {
    alerts_opened: usize,
    alerts_updated: usize,
    alerts_reopened: usize,
    alerts_fixed: usize,
    alerts_suppressed: usize,
    severity_changes: usize,
    pr_new_active: usize,
    pr_new_suppressed: usize,
    blocking_alerts: usize,
}

/// Processes a single claimed `ingest_scan` [`Job`] from the PostgreSQL `SKIP LOCKED` queue.
pub async fn process_ingest_scan_job(
    pool: PgPool,
    job: Job,
    hook: Arc<dyn PostScanHook>,
) -> Result<(), String> {
    let scan_run_id = job
        .payload
        .get("scan_run_id")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(|| "ingest_scan job payload missing valid UUID `scan_run_id`".to_string())?;

    match correlate_scan_run(&pool, scan_run_id).await {
        Ok(Some(event)) => {
            if let Err(hook_err) = hook.on_scan_completed(pool.clone(), event).await {
                tracing::warn!(
                    %scan_run_id,
                    error = %hook_err,
                    "post-scan hook returned an error after scan_run completed"
                );
            }
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(CorrelateError::Permanent(reason)) => {
            tracing::warn!(%scan_run_id, error = %reason, "marking scan_run as permanently failed");
            mark_scan_run_failed(&pool, scan_run_id, &reason)
                .await
                .map_err(|err| format!("failed to persist scan_run failure state: {err}"))?;
            Ok(())
        }
        Err(CorrelateError::Transient(reason)) => {
            if job.attempts >= job.max_attempts {
                tracing::error!(
                    %scan_run_id,
                    attempts = job.attempts,
                    error = %reason,
                    "ingest_scan exhausted retries; marking scan_run as failed"
                );
                let _ = mark_scan_run_failed(&pool, scan_run_id, &reason).await;
            }
            Err(reason)
        }
    }
}

/// Loads, parses, redacts, and correlates a single `ScanRun` transactionally in PostgreSQL.
#[allow(clippy::too_many_lines)]
async fn correlate_scan_run(
    pool: &PgPool,
    scan_run_id: Uuid,
) -> Result<Option<ScanCompletedEvent>, CorrelateError> {
    let Some(scan_run) = load_scan_run(pool, scan_run_id).await? else {
        tracing::warn!(%scan_run_id, "scan_run not found; skipping ingest_scan job");
        return Ok(None);
    };

    if scan_run.status == "completed" {
        return Ok(None);
    }

    sqlx::query(
        "UPDATE scan_runs
         SET status = 'processing', updated_at = now()
         WHERE id = $1",
    )
    .bind(scan_run.id)
    .execute(pool)
    .await?;

    let mode = ScanRunMode::from_str(&scan_run.mode).map_err(CorrelateError::Permanent)?;
    let format = ScanFormat::from_str(&scan_run.format).map_err(CorrelateError::Permanent)?;
    let threshold_str = scan_run
        .project_qg_min_severity
        .as_deref()
        .unwrap_or(&scan_run.org_qg_min_severity);
    let qg_threshold =
        QualityGateSeverity::from_str(threshold_str).unwrap_or(QualityGateSeverity::High);

    let raw_bytes = scan_run.raw_payload.as_deref().ok_or_else(|| {
        CorrelateError::Permanent("scan_run has no raw_payload to process".to_string())
    })?;

    let mut report = parse_report_bytes(format, raw_bytes)?;
    normalize_and_redact_report(&mut report);

    let (active_findings, suppressed_findings) =
        deduplicate_report_findings(report.findings, report.suppressed);
    let closable_pillars = compute_closable_pillars(&report.outcomes);
    let outcomes_json = serde_json::to_value(&report.outcomes).unwrap_or_else(|_| json!([]));

    let mut tx = pool.begin().await?;
    let now = Utc::now();

    let (counters, quality_gate_status) = if let Some(pr_number) = scan_run.pr_number {
        let lock_key = scope_advisory_lock_key(scan_run.project_id, &format!("pr:{pr_number}"));
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(lock_key)
            .execute(&mut *tx)
            .await?;

        let target_branch_id = resolve_pr_target_branch_id(&mut tx, &scan_run).await?;
        correlate_pr_delta(
            &mut tx,
            &scan_run,
            pr_number,
            target_branch_id,
            mode,
            &active_findings,
            &suppressed_findings,
            &closable_pillars,
            qg_threshold,
            now,
        )
        .await?
    } else {
        let branch_id = resolve_tracked_branch_id(&mut tx, &scan_run).await?;
        let lock_key = scope_advisory_lock_key(scan_run.project_id, &format!("branch:{branch_id}"));
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(lock_key)
            .execute(&mut *tx)
            .await?;

        correlate_tracked_branch(
            &mut tx,
            &scan_run,
            branch_id,
            mode,
            &active_findings,
            &suppressed_findings,
            &closable_pillars,
            qg_threshold,
            now,
        )
        .await?
    };

    let summary_json = build_summary_json(
        &active_findings,
        &suppressed_findings,
        &report.outcomes,
        &counters,
        qg_threshold,
    );

    sqlx::query(
        "UPDATE scan_runs
         SET status = 'completed',
             quality_gate_status = $2,
             outcomes_json = $3,
             summary_json = $4,
             error_message = NULL,
             raw_payload = NULL,
             raw_payload_expires_at = NULL,
             completed_at = $5,
             updated_at = $5
         WHERE id = $1",
    )
    .bind(scan_run.id)
    .bind(quality_gate_status.as_str())
    .bind(&outcomes_json)
    .bind(&summary_json)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    crate::observability::record_scan_ingested(&scan_run.format, "completed");

    Ok(Some(ScanCompletedEvent {
        scan_run_id: scan_run.id,
        organization_id: scan_run.organization_id,
        project_id: scan_run.project_id,
        pr_number: scan_run.pr_number,
        quality_gate_status,
        alerts_opened: counters.alerts_opened,
        alerts_suppressed: counters.alerts_suppressed,
    }))
}

async fn load_scan_run(
    pool: &PgPool,
    scan_run_id: Uuid,
) -> Result<Option<ScanRunRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT sr.id,
                sr.project_id,
                p.organization_id,
                sr.tracked_branch_id,
                sr.ref_name,
                sr.commit_sha,
                sr.pr_number,
                sr.pr_base_branch,
                sr.mode,
                sr.format,
                sr.status,
                sr.raw_payload,
                p.default_branch AS project_default_branch,
                p.quality_gate_min_severity AS project_qg_min_severity,
                o.quality_gate_min_severity AS org_qg_min_severity
         FROM scan_runs sr
         JOIN projects p ON p.id = sr.project_id
         JOIN organizations o ON o.id = p.organization_id
         WHERE sr.id = $1",
    )
    .bind(scan_run_id)
    .fetch_optional(pool)
    .await
}

async fn mark_scan_run_failed(
    pool: &PgPool,
    scan_run_id: Uuid,
    reason: &str,
) -> Result<(), sqlx::Error> {
    // Keep error message bounded and safe; keep raw_payload for 7 days for failure debugging.
    let truncated: String = reason.chars().take(1024).collect();
    let format: Option<String> = sqlx::query_scalar(
        "UPDATE scan_runs
         SET status = 'failed',
             error_message = $2,
             raw_payload_expires_at = now() + ($3::bigint * INTERVAL '1 day'),
             completed_at = now(),
             updated_at = now()
         WHERE id = $1
         RETURNING format",
    )
    .bind(scan_run_id)
    .bind(&truncated)
    .bind(FAILED_PAYLOAD_RETENTION_DAYS)
    .fetch_optional(pool)
    .await?;
    crate::observability::record_scan_ingested(format.as_deref().unwrap_or("unknown"), "failed");
    Ok(())
}

fn parse_report_bytes(format: ScanFormat, raw_bytes: &[u8]) -> Result<ScanReport, CorrelateError> {
    match format {
        ScanFormat::EphorJson => {
            let report: ScanReport = serde_json::from_slice(raw_bytes).map_err(|err| {
                CorrelateError::Permanent(format!("invalid ephor ScanReport JSON: {err}"))
            })?;
            if report.schema_version != ScanReport::CURRENT_SCHEMA_VERSION {
                return Err(CorrelateError::Permanent(format!(
                    "unsupported ScanReport schema_version {} (expected {})",
                    report.schema_version,
                    ScanReport::CURRENT_SCHEMA_VERSION
                )));
            }
            Ok(report)
        }
        ScanFormat::Sarif => {
            parse_sarif_to_scan_report(raw_bytes).map_err(CorrelateError::Permanent)
        }
    }
}

fn normalize_and_redact_report(report: &mut ScanReport) {
    for finding in &mut report.findings {
        normalize_and_redact_finding(finding);
    }
    for suppressed in &mut report.suppressed {
        ensure_normalized_and_fingerprinted(&mut suppressed.finding);
        sanitize_suppressed_for_persistence(suppressed);
    }
}

fn normalize_and_redact_finding(finding: &mut Finding) {
    ensure_normalized_and_fingerprinted(finding);
    sanitize_finding_for_persistence(finding);
}

fn ensure_normalized_and_fingerprinted(finding: &mut Finding) {
    finding.location.file = normalize_path(&finding.location.file);
    if finding.fingerprint.trim().is_empty() {
        let context = finding
            .snippet
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map_or_else(
                || format!("{}:{}", finding.title, finding.location.start_line),
                str::to_string,
            );
        finding.fingerprint = compute_fingerprint(
            finding.pillar,
            &finding.rule_id,
            &finding.location.file,
            &context,
        );
    }
}

fn deduplicate_report_findings(
    findings: Vec<Finding>,
    suppressed: Vec<SuppressedFinding>,
) -> (Vec<Finding>, Vec<SuppressedFinding>) {
    let mut active_by_fp: HashMap<String, Finding> = HashMap::new();
    let mut active_order: Vec<String> = Vec::new();
    for finding in findings {
        if let Some(existing) = active_by_fp.get_mut(&finding.fingerprint) {
            if finding.severity > existing.severity {
                *existing = finding;
            }
        } else {
            active_order.push(finding.fingerprint.clone());
            active_by_fp.insert(finding.fingerprint.clone(), finding);
        }
    }
    let active: Vec<Finding> = active_order
        .into_iter()
        .filter_map(|fp| active_by_fp.remove(&fp))
        .collect();

    let active_fps: HashSet<&str> = active.iter().map(|f| f.fingerprint.as_str()).collect();
    let mut seen_supp: HashSet<String> = HashSet::new();
    let mut dedup_supp: Vec<SuppressedFinding> = Vec::new();
    for sf in suppressed {
        if active_fps.contains(sf.finding.fingerprint.as_str()) {
            continue;
        }
        if seen_supp.insert(sf.finding.fingerprint.clone()) {
            dedup_supp.push(sf);
        }
    }

    (active, dedup_supp)
}

fn compute_closable_pillars(outcomes: &[EngineOutcome]) -> BTreeSet<Pillar> {
    let mut succeeded = BTreeSet::new();
    let mut non_succeeded = BTreeSet::new();
    for outcome in outcomes {
        match outcome.status {
            EngineStatus::Succeeded => {
                succeeded.insert(outcome.pillar);
            }
            EngineStatus::Failed { .. } | EngineStatus::Skipped { .. } => {
                non_succeeded.insert(outcome.pillar);
            }
        }
    }
    succeeded.difference(&non_succeeded).copied().collect()
}

fn scope_advisory_lock_key(project_id: Uuid, scope: &str) -> i64 {
    let mut hasher = Sha256::new();
    hasher.update(project_id.as_bytes());
    hasher.update(b"|");
    hasher.update(scope.as_bytes());
    let digest = hasher.finalize();
    let bytes: [u8; 8] = digest[..8].try_into().expect("sha256 has 32 bytes");
    i64::from_be_bytes(bytes)
}

async fn resolve_tracked_branch_id(
    tx: &mut Transaction<'_, Postgres>,
    scan_run: &ScanRunRow,
) -> Result<Uuid, sqlx::Error> {
    if let Some(id) = scan_run.tracked_branch_id {
        return Ok(id);
    }
    sqlx::query(
        "INSERT INTO tracked_branches (project_id, name, is_default)
         VALUES ($1, $2, FALSE)
         ON CONFLICT (project_id, name) DO NOTHING",
    )
    .bind(scan_run.project_id)
    .bind(&scan_run.ref_name)
    .execute(&mut **tx)
    .await?;

    let id: Uuid =
        sqlx::query_scalar("SELECT id FROM tracked_branches WHERE project_id = $1 AND name = $2")
            .bind(scan_run.project_id)
            .bind(&scan_run.ref_name)
            .fetch_one(&mut **tx)
            .await?;

    sqlx::query("UPDATE scan_runs SET tracked_branch_id = $2 WHERE id = $1")
        .bind(scan_run.id)
        .bind(id)
        .execute(&mut **tx)
        .await?;

    Ok(id)
}

async fn resolve_pr_target_branch_id(
    tx: &mut Transaction<'_, Postgres>,
    scan_run: &ScanRunRow,
) -> Result<Option<Uuid>, sqlx::Error> {
    if let Some(id) = scan_run.tracked_branch_id {
        return Ok(Some(id));
    }
    let base_name = scan_run
        .pr_base_branch
        .as_deref()
        .unwrap_or(&scan_run.project_default_branch);
    let exact: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM tracked_branches WHERE project_id = $1 AND name = $2")
            .bind(scan_run.project_id)
            .bind(base_name)
            .fetch_optional(&mut **tx)
            .await?;
    if exact.is_some() {
        return Ok(exact);
    }
    sqlx::query_scalar(
        "SELECT id FROM tracked_branches WHERE project_id = $1 AND is_default = TRUE",
    )
    .bind(scan_run.project_id)
    .fetch_optional(&mut **tx)
    .await
}

#[allow(clippy::too_many_arguments)]
async fn correlate_tracked_branch(
    tx: &mut Transaction<'_, Postgres>,
    scan_run: &ScanRunRow,
    tracked_branch_id: Uuid,
    mode: ScanRunMode,
    active_findings: &[Finding],
    suppressed_findings: &[SuppressedFinding],
    closable_pillars: &BTreeSet<Pillar>,
    qg_threshold: QualityGateSeverity,
    now: DateTime<Utc>,
) -> Result<(CorrelationCounters, QualityGateStatus), CorrelateError> {
    let existing_rows: Vec<ExistingAlertRow> = sqlx::query_as(
        "SELECT id, fingerprint, pillar, severity, presence, reopened_count
         FROM alerts
         WHERE project_id = $1
           AND tracked_branch_id = $2
           AND pr_number IS NULL",
    )
    .bind(scan_run.project_id)
    .bind(tracked_branch_id)
    .fetch_all(&mut **tx)
    .await?;

    let existing_by_fp: HashMap<String, ExistingAlertRow> = existing_rows
        .into_iter()
        .map(|row| (row.fingerprint.clone(), row))
        .collect();

    let mut counters = CorrelationCounters::default();
    let mut seen_fingerprints: HashSet<&str> = HashSet::new();

    for finding in active_findings {
        seen_fingerprints.insert(finding.fingerprint.as_str());
        upsert_active_alert(
            tx,
            scan_run,
            Some(tracked_branch_id),
            None,
            finding,
            existing_by_fp.get(&finding.fingerprint),
            now,
            &mut counters,
        )
        .await?;
    }

    for suppressed in suppressed_findings {
        seen_fingerprints.insert(suppressed.finding.fingerprint.as_str());
        upsert_suppressed_alert(
            tx,
            scan_run,
            Some(tracked_branch_id),
            None,
            suppressed,
            existing_by_fp.get(&suppressed.finding.fingerprint),
            now,
            &mut counters,
        )
        .await?;
    }

    // Strict Fixed closure rule: ONLY mode == Full on a TrackedBranch, AND ONLY for pillars
    // where every engine reported EngineStatus::Succeeded.
    if mode == ScanRunMode::Full && !closable_pillars.is_empty() {
        for existing in existing_by_fp.values() {
            if existing.presence == PresenceState::Fixed.as_str() {
                continue;
            }
            if seen_fingerprints.contains(existing.fingerprint.as_str()) {
                continue;
            }
            let Ok(pillar) = Pillar::from_str(&existing.pillar) else {
                continue;
            };
            if !closable_pillars.contains(&pillar) {
                continue;
            }

            close_alert_as_fixed(tx, scan_run, existing, now).await?;
            counters.alerts_fixed += 1;
        }
    }

    let blocking = count_blocking_alerts_in_scope(
        tx,
        scan_run.project_id,
        Some(tracked_branch_id),
        None,
        qg_threshold,
    )
    .await?;
    counters.blocking_alerts = blocking;

    let qg_status = if blocking > 0 {
        QualityGateStatus::Fail
    } else {
        QualityGateStatus::Pass
    };

    Ok((counters, qg_status))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn correlate_pr_delta(
    tx: &mut Transaction<'_, Postgres>,
    scan_run: &ScanRunRow,
    pr_number: i32,
    target_branch_id: Option<Uuid>,
    mode: ScanRunMode,
    active_findings: &[Finding],
    suppressed_findings: &[SuppressedFinding],
    closable_pillars: &BTreeSet<Pillar>,
    qg_threshold: QualityGateSeverity,
    now: DateTime<Utc>,
) -> Result<(CorrelationCounters, QualityGateStatus), CorrelateError> {
    // Read-only lookup of target TrackedBranch baseline fingerprints (NEVER mutates TrackedBranch).
    let mut baseline_open_fps: HashSet<String> = HashSet::new();
    let mut baseline_suppressed_fps: HashSet<String> = HashSet::new();
    if let Some(branch_id) = target_branch_id {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT fingerprint, presence
             FROM alerts
             WHERE project_id = $1
               AND tracked_branch_id = $2
               AND pr_number IS NULL
               AND presence IN ('open', 'suppressed_in_code')",
        )
        .bind(scan_run.project_id)
        .bind(branch_id)
        .fetch_all(&mut **tx)
        .await?;
        for (fp, presence) in rows {
            if presence == PresenceState::Open.as_str() {
                baseline_open_fps.insert(fp);
            } else if presence == PresenceState::SuppressedInCode.as_str() {
                baseline_suppressed_fps.insert(fp);
            }
        }
    }

    let delta_active: Vec<&Finding> = active_findings
        .iter()
        .filter(|f| !baseline_open_fps.contains(&f.fingerprint))
        .collect();
    let delta_suppressed: Vec<&SuppressedFinding> = suppressed_findings
        .iter()
        .filter(|sf| !baseline_suppressed_fps.contains(&sf.finding.fingerprint))
        .collect();

    let existing_pr_rows: Vec<ExistingAlertRow> = sqlx::query_as(
        "SELECT id, fingerprint, pillar, severity, presence, reopened_count
         FROM alerts
         WHERE project_id = $1
           AND tracked_branch_id IS NULL
           AND pr_number = $2",
    )
    .bind(scan_run.project_id)
    .bind(pr_number)
    .fetch_all(&mut **tx)
    .await?;

    let existing_by_fp: HashMap<String, ExistingAlertRow> = existing_pr_rows
        .into_iter()
        .map(|row| (row.fingerprint.clone(), row))
        .collect();

    let mut counters = CorrelationCounters {
        pr_new_active: delta_active.len(),
        pr_new_suppressed: delta_suppressed.len(),
        ..CorrelationCounters::default()
    };
    let mut seen_pr_fps: HashSet<&str> = HashSet::new();

    for finding in delta_active {
        seen_pr_fps.insert(finding.fingerprint.as_str());
        upsert_active_alert(
            tx,
            scan_run,
            None,
            Some(pr_number),
            finding,
            existing_by_fp.get(&finding.fingerprint),
            now,
            &mut counters,
        )
        .await?;
    }

    for suppressed in delta_suppressed {
        seen_pr_fps.insert(suppressed.finding.fingerprint.as_str());
        upsert_suppressed_alert(
            tx,
            scan_run,
            None,
            Some(pr_number),
            suppressed,
            existing_by_fp.get(&suppressed.finding.fingerprint),
            now,
            &mut counters,
        )
        .await?;
    }

    // When a subsequent commit on the same PR fixes an alert previously introduced by that PR
    // (on a full or PR-diff scan where the pillar succeeded), mark the PR-scoped alert fixed.
    if matches!(mode, ScanRunMode::Full | ScanRunMode::Diff) && !closable_pillars.is_empty() {
        for existing in existing_by_fp.values() {
            if existing.presence == PresenceState::Fixed.as_str() {
                continue;
            }
            if seen_pr_fps.contains(existing.fingerprint.as_str()) {
                continue;
            }
            let Ok(pillar) = Pillar::from_str(&existing.pillar) else {
                continue;
            };
            if !closable_pillars.contains(&pillar) {
                continue;
            }
            close_alert_as_fixed(tx, scan_run, existing, now).await?;
            counters.alerts_fixed += 1;
        }
    }

    let blocking = count_blocking_alerts_in_scope(
        tx,
        scan_run.project_id,
        None,
        Some(pr_number),
        qg_threshold,
    )
    .await?;
    counters.blocking_alerts = blocking;

    let qg_status = if blocking > 0 {
        QualityGateStatus::Fail
    } else {
        QualityGateStatus::Pass
    };

    Ok((counters, qg_status))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn upsert_active_alert(
    tx: &mut Transaction<'_, Postgres>,
    scan_run: &ScanRunRow,
    tracked_branch_id: Option<Uuid>,
    pr_number: Option<i32>,
    finding: &Finding,
    existing: Option<&ExistingAlertRow>,
    now: DateTime<Utc>,
    counters: &mut CorrelationCounters,
) -> Result<(), sqlx::Error> {
    let start_line = i32::try_from(finding.location.start_line).unwrap_or(i32::MAX);
    let end_line = finding
        .location
        .end_line
        .map(|v| i32::try_from(v).unwrap_or(i32::MAX));
    let start_col = finding
        .location
        .start_column
        .map(|v| i32::try_from(v).unwrap_or(i32::MAX));
    let end_col = finding
        .location
        .end_column
        .map(|v| i32::try_from(v).unwrap_or(i32::MAX));
    let rem_summary = finding.remediation.as_ref().map(|r| r.summary.as_str());
    let fixed_version = finding
        .remediation
        .as_ref()
        .and_then(|r| r.fixed_version.as_deref());
    let reference_url = finding
        .remediation
        .as_ref()
        .and_then(|r| r.reference_url.as_deref());
    let metadata_json = serde_json::to_value(&finding.metadata).unwrap_or_else(|_| json!({}));

    if let Some(prev) = existing {
        let was_closed_or_suppressed = prev.presence != PresenceState::Open.as_str();
        let next_reopened = if was_closed_or_suppressed {
            prev.reopened_count + 1
        } else {
            prev.reopened_count
        };

        sqlx::query(
            "UPDATE alerts
             SET title = $2,
                 message = $3,
                 severity = $4,
                 file_path = $5,
                 start_line = $6,
                 end_line = $7,
                 start_column = $8,
                 end_column = $9,
                 engine = $10,
                 snippet = $11,
                 remediation_summary = $12,
                 fixed_version = $13,
                 reference_url = $14,
                 metadata_json = $15,
                 presence = 'open',
                 suppression_source = NULL,
                 suppression_reason = NULL,
                 last_seen_at = $16,
                 last_seen_commit = $17,
                 reopened_count = $18,
                 fixed_at = NULL,
                 updated_at = $16
             WHERE id = $1",
        )
        .bind(prev.id)
        .bind(&finding.title)
        .bind(&finding.message)
        .bind(finding.severity.as_str())
        .bind(&finding.location.file)
        .bind(start_line)
        .bind(end_line)
        .bind(start_col)
        .bind(end_col)
        .bind(&finding.engine)
        .bind(&finding.snippet)
        .bind(rem_summary)
        .bind(fixed_version)
        .bind(reference_url)
        .bind(&metadata_json)
        .bind(now)
        .bind(&scan_run.commit_sha)
        .bind(next_reopened)
        .execute(&mut **tx)
        .await?;

        if prev.severity != finding.severity.as_str() {
            insert_alert_event(
                tx,
                prev.id,
                Some(scan_run.id),
                "severity_changed",
                json!({
                    "from": prev.severity,
                    "to": finding.severity.as_str(),
                    "commit_sha": scan_run.commit_sha,
                }),
                now,
            )
            .await?;
            counters.severity_changes += 1;
        }

        if was_closed_or_suppressed {
            insert_alert_event(
                tx,
                prev.id,
                Some(scan_run.id),
                "reopened",
                json!({
                    "previous_presence": prev.presence,
                    "reopened_count": next_reopened,
                    "commit_sha": scan_run.commit_sha,
                }),
                now,
            )
            .await?;
            counters.alerts_reopened += 1;
        } else {
            counters.alerts_updated += 1;
        }
    } else {
        let alert_id: Uuid = sqlx::query_scalar(
            "INSERT INTO alerts (
                project_id, tracked_branch_id, pr_number, fingerprint, pillar, rule_id,
                title, message, severity, file_path, start_line, end_line, start_column,
                end_column, engine, snippet, remediation_summary, fixed_version, reference_url,
                metadata_json, presence, first_seen_at, first_seen_commit, last_seen_at,
                last_seen_commit, reopened_count, created_at, updated_at
             )
             VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8, $9, $10, $11, $12, $13,
                $14, $15, $16, $17, $18, $19,
                $20, 'open', $21, $22, $21,
                $22, 0, $21, $21
             )
             RETURNING id",
        )
        .bind(scan_run.project_id)
        .bind(tracked_branch_id)
        .bind(pr_number)
        .bind(&finding.fingerprint)
        .bind(finding.pillar.as_str())
        .bind(&finding.rule_id)
        .bind(&finding.title)
        .bind(&finding.message)
        .bind(finding.severity.as_str())
        .bind(&finding.location.file)
        .bind(start_line)
        .bind(end_line)
        .bind(start_col)
        .bind(end_col)
        .bind(&finding.engine)
        .bind(&finding.snippet)
        .bind(rem_summary)
        .bind(fixed_version)
        .bind(reference_url)
        .bind(&metadata_json)
        .bind(now)
        .bind(&scan_run.commit_sha)
        .fetch_one(&mut **tx)
        .await?;

        insert_alert_event(
            tx,
            alert_id,
            Some(scan_run.id),
            "opened",
            json!({
                "rule_id": finding.rule_id,
                "pillar": finding.pillar.as_str(),
                "severity": finding.severity.as_str(),
                "file_path": finding.location.file,
                "start_line": start_line,
                "commit_sha": scan_run.commit_sha,
            }),
            now,
        )
        .await?;
        counters.alerts_opened += 1;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn upsert_suppressed_alert(
    tx: &mut Transaction<'_, Postgres>,
    scan_run: &ScanRunRow,
    tracked_branch_id: Option<Uuid>,
    pr_number: Option<i32>,
    suppressed: &SuppressedFinding,
    existing: Option<&ExistingAlertRow>,
    now: DateTime<Utc>,
    counters: &mut CorrelationCounters,
) -> Result<(), sqlx::Error> {
    let finding = &suppressed.finding;
    let source_str = suppression_source_str(suppressed.source);
    let start_line = i32::try_from(finding.location.start_line).unwrap_or(i32::MAX);
    let end_line = finding
        .location
        .end_line
        .map(|v| i32::try_from(v).unwrap_or(i32::MAX));
    let start_col = finding
        .location
        .start_column
        .map(|v| i32::try_from(v).unwrap_or(i32::MAX));
    let end_col = finding
        .location
        .end_column
        .map(|v| i32::try_from(v).unwrap_or(i32::MAX));
    let rem_summary = finding.remediation.as_ref().map(|r| r.summary.as_str());
    let fixed_version = finding
        .remediation
        .as_ref()
        .and_then(|r| r.fixed_version.as_deref());
    let reference_url = finding
        .remediation
        .as_ref()
        .and_then(|r| r.reference_url.as_deref());
    let metadata_json = serde_json::to_value(&finding.metadata).unwrap_or_else(|_| json!({}));

    if let Some(prev) = existing {
        sqlx::query(
            "UPDATE alerts
             SET title = $2,
                 message = $3,
                 severity = $4,
                 file_path = $5,
                 start_line = $6,
                 end_line = $7,
                 start_column = $8,
                 end_column = $9,
                 engine = $10,
                 snippet = $11,
                 remediation_summary = $12,
                 fixed_version = $13,
                 reference_url = $14,
                 metadata_json = $15,
                 presence = 'suppressed_in_code',
                 suppression_source = $16,
                 suppression_reason = $17,
                 last_seen_at = $18,
                 last_seen_commit = $19,
                 fixed_at = NULL,
                 updated_at = $18
             WHERE id = $1",
        )
        .bind(prev.id)
        .bind(&finding.title)
        .bind(&finding.message)
        .bind(finding.severity.as_str())
        .bind(&finding.location.file)
        .bind(start_line)
        .bind(end_line)
        .bind(start_col)
        .bind(end_col)
        .bind(&finding.engine)
        .bind(&finding.snippet)
        .bind(rem_summary)
        .bind(fixed_version)
        .bind(reference_url)
        .bind(&metadata_json)
        .bind(source_str)
        .bind(&suppressed.reason)
        .bind(now)
        .bind(&scan_run.commit_sha)
        .execute(&mut **tx)
        .await?;

        if prev.severity != finding.severity.as_str() {
            insert_alert_event(
                tx,
                prev.id,
                Some(scan_run.id),
                "severity_changed",
                json!({
                    "from": prev.severity,
                    "to": finding.severity.as_str(),
                    "commit_sha": scan_run.commit_sha,
                }),
                now,
            )
            .await?;
            counters.severity_changes += 1;
        }

        if prev.presence == PresenceState::SuppressedInCode.as_str() {
            counters.alerts_updated += 1;
        } else {
            insert_alert_event(
                tx,
                prev.id,
                Some(scan_run.id),
                "suppressed_in_code",
                json!({
                    "previous_presence": prev.presence,
                    "source": source_str,
                    "reason": suppressed.reason,
                    "commit_sha": scan_run.commit_sha,
                }),
                now,
            )
            .await?;
            counters.alerts_suppressed += 1;
        }
    } else {
        let alert_id: Uuid = sqlx::query_scalar(
            "INSERT INTO alerts (
                project_id, tracked_branch_id, pr_number, fingerprint, pillar, rule_id,
                title, message, severity, file_path, start_line, end_line, start_column,
                end_column, engine, snippet, remediation_summary, fixed_version, reference_url,
                metadata_json, presence, suppression_source, suppression_reason, first_seen_at,
                first_seen_commit, last_seen_at, last_seen_commit, reopened_count, created_at,
                updated_at
             )
             VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8, $9, $10, $11, $12, $13,
                $14, $15, $16, $17, $18, $19,
                $20, 'suppressed_in_code', $21, $22, $23,
                $24, $23, $24, 0, $23,
                $23
             )
             RETURNING id",
        )
        .bind(scan_run.project_id)
        .bind(tracked_branch_id)
        .bind(pr_number)
        .bind(&finding.fingerprint)
        .bind(finding.pillar.as_str())
        .bind(&finding.rule_id)
        .bind(&finding.title)
        .bind(&finding.message)
        .bind(finding.severity.as_str())
        .bind(&finding.location.file)
        .bind(start_line)
        .bind(end_line)
        .bind(start_col)
        .bind(end_col)
        .bind(&finding.engine)
        .bind(&finding.snippet)
        .bind(rem_summary)
        .bind(fixed_version)
        .bind(reference_url)
        .bind(&metadata_json)
        .bind(source_str)
        .bind(&suppressed.reason)
        .bind(now)
        .bind(&scan_run.commit_sha)
        .fetch_one(&mut **tx)
        .await?;

        insert_alert_event(
            tx,
            alert_id,
            Some(scan_run.id),
            "suppressed_in_code",
            json!({
                "initial": true,
                "source": source_str,
                "reason": suppressed.reason,
                "rule_id": finding.rule_id,
                "commit_sha": scan_run.commit_sha,
            }),
            now,
        )
        .await?;
        counters.alerts_suppressed += 1;
    }

    Ok(())
}

async fn close_alert_as_fixed(
    tx: &mut Transaction<'_, Postgres>,
    scan_run: &ScanRunRow,
    existing: &ExistingAlertRow,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE alerts
         SET presence = 'fixed',
             fixed_at = $2,
             updated_at = $2
         WHERE id = $1",
    )
    .bind(existing.id)
    .bind(now)
    .execute(&mut **tx)
    .await?;

    insert_alert_event(
        tx,
        existing.id,
        Some(scan_run.id),
        "fixed",
        json!({
            "previous_presence": existing.presence,
            "pillar": existing.pillar,
            "commit_sha": scan_run.commit_sha,
        }),
        now,
    )
    .await?;

    Ok(())
}

async fn insert_alert_event(
    tx: &mut Transaction<'_, Postgres>,
    alert_id: Uuid,
    scan_run_id: Option<Uuid>,
    event_type: &str,
    details: Value,
    created_at: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO alert_events
            (alert_id, scan_run_id, actor_user_id, actor_label, event_type, details_json, created_at)
         VALUES ($1, $2, NULL, $3, $4, $5, $6)",
    )
    .bind(alert_id)
    .bind(scan_run_id)
    .bind(INGESTION_ACTOR_LABEL)
    .bind(event_type)
    .bind(details)
    .bind(created_at)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(crate) async fn count_blocking_alerts_in_scope(
    tx: &mut Transaction<'_, Postgres>,
    project_id: Uuid,
    tracked_branch_id: Option<Uuid>,
    pr_number: Option<i32>,
    threshold: QualityGateSeverity,
) -> Result<usize, sqlx::Error> {
    // Load active non-expired project triage decisions.
    let triage_rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT fingerprint, decision
         FROM triage_decisions
         WHERE project_id = $1
           AND is_active = TRUE
           AND (expires_at IS NULL OR expires_at > now())",
    )
    .bind(project_id)
    .fetch_all(&mut **tx)
    .await?;

    let mut active_triages: HashMap<String, TriageDecisionKind> = HashMap::new();
    for (fp, decision_str) in triage_rows {
        if let Ok(kind) = TriageDecisionKind::from_str(&decision_str) {
            active_triages.insert(fp, kind);
        }
    }

    let alert_rows: Vec<(String, String, String)> = if let Some(pr) = pr_number {
        sqlx::query_as(
            "SELECT fingerprint, presence, severity
             FROM alerts
             WHERE project_id = $1
               AND tracked_branch_id IS NULL
               AND pr_number = $2",
        )
        .bind(project_id)
        .bind(pr)
        .fetch_all(&mut **tx)
        .await?
    } else if let Some(branch_id) = tracked_branch_id {
        sqlx::query_as(
            "SELECT fingerprint, presence, severity
             FROM alerts
             WHERE project_id = $1
               AND tracked_branch_id = $2
               AND pr_number IS NULL",
        )
        .bind(project_id)
        .bind(branch_id)
        .fetch_all(&mut **tx)
        .await?
    } else {
        Vec::new()
    };

    let mut blocking = 0usize;
    for (fp, presence_str, severity_str) in alert_rows {
        let Ok(presence) = PresenceState::from_str(&presence_str) else {
            continue;
        };
        let Ok(severity) = Severity::from_str(&severity_str) else {
            continue;
        };
        let triage = active_triages.get(&fp).copied();
        if effective_bucket(presence, triage) == EffectiveAlertBucket::Open
            && severity_meets_threshold(severity, threshold)
        {
            blocking += 1;
        }
    }

    Ok(blocking)
}

const fn severity_meets_threshold(severity: Severity, threshold: QualityGateSeverity) -> bool {
    let sev_rank = match severity {
        Severity::Info => 1,
        Severity::Low => 2,
        Severity::Medium => 3,
        Severity::High => 4,
        Severity::Critical => 5,
    };
    sev_rank >= (threshold as u8)
}

const fn suppression_source_str(source: SuppressionSource) -> &'static str {
    match source {
        SuppressionSource::Inline => "inline",
        SuppressionSource::LegacyInline => "legacy_inline",
        SuppressionSource::Baseline => "baseline",
    }
}

fn build_summary_json(
    active: &[Finding],
    suppressed: &[SuppressedFinding],
    outcomes: &[EngineOutcome],
    counters: &CorrelationCounters,
    threshold: QualityGateSeverity,
) -> Value {
    let mut by_severity: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut by_pillar: BTreeMap<&'static str, usize> = BTreeMap::new();
    for f in active {
        *by_severity.entry(f.severity.as_str()).or_insert(0) += 1;
        *by_pillar.entry(f.pillar.as_str()).or_insert(0) += 1;
    }

    let mut engines_succeeded = 0usize;
    let mut engines_failed = 0usize;
    let mut engines_skipped = 0usize;
    for o in outcomes {
        match o.status {
            EngineStatus::Succeeded => engines_succeeded += 1,
            EngineStatus::Failed { .. } => engines_failed += 1,
            EngineStatus::Skipped { .. } => engines_skipped += 1,
        }
    }

    json!({
        "total_active": active.len(),
        "total_suppressed": suppressed.len(),
        "by_severity": by_severity,
        "by_pillar": by_pillar,
        "engines_succeeded": engines_succeeded,
        "engines_failed": engines_failed,
        "engines_skipped": engines_skipped,
        "alerts_opened": counters.alerts_opened,
        "alerts_updated": counters.alerts_updated,
        "alerts_reopened": counters.alerts_reopened,
        "alerts_fixed": counters.alerts_fixed,
        "alerts_suppressed": counters.alerts_suppressed,
        "severity_changes": counters.severity_changes,
        "pr_new_active": counters.pr_new_active,
        "pr_new_suppressed": counters.pr_new_suppressed,
        "blocking_alerts": counters.blocking_alerts,
        "quality_gate_min_severity": threshold.as_str(),
    })
}
