//! Asynchronous GitLab MR feedback (`gitlab_mr_feedback` background job & [`PostScanHook`]):
//! 1. Publishes a Commit Status (`POST /api/v4/projects/:id/statuses/:sha`) with `name: "ephor"`,
//!    `pipeline_id` when available, and automatic retry on HTTP `409 Conflict`.
//! 2. Upserts 1 idempotent MR Note (`POST .../notes` -> `PUT .../notes/:note_id` tracked via
//!    `gitlab_mr_notes`) summarizing SAST/SCA/Secrets counts, newly added `SuppressedInCode`,
//!    deep links to `ephor Server`, zero raw secrets, and strict anti-quick-actions sanitization.

use std::fmt::Write as _;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::audit::{self, AuditEvent};
use crate::crypto::{load_encrypted_secret, KeyRing};
use crate::ingestion::redaction::scrub_text_for_secrets;
use crate::ingestion::{
    effective_bucket, EffectiveAlertBucket, PostScanHook, PostScanHookFuture, PresenceState,
    QualityGateStatus, ScanCompletedEvent, ScanRunStatus, TriageDecisionKind,
};
use crate::integrations::gitlab::client::{
    build_connection_http_client, CommitStatusRequest, CommitStatusState, GitLabClient,
    GitLabClientError, DEFAULT_CONFLICT_RETRY_BASE_DELAY,
};
use crate::integrations::gitlab::models::{GitLabConnectionRow, GitLabProjectLinkRow};
use crate::integrations::gitlab::sanitize::{sanitize_gitlab_note_body, sanitize_inline_field};
use crate::integrations::gitlab::{GITLAB_MR_NOTE_MARKER, SECRET_PURPOSE_GITLAB_TOKEN};
use crate::net::OutboundHttpConfig;
use crate::worker::{enqueue_job, Job, JobRegistry};

/// Canonical PostgreSQL `jobs.job_type` key for asynchronous GitLab MR feedback delivery.
pub const JOB_TYPE_GITLAB_MR_FEEDBACK: &str = "gitlab_mr_feedback";

/// Maximum retry attempts for `gitlab_mr_feedback` background jobs.
pub const GITLAB_MR_FEEDBACK_MAX_ATTEMPTS: i32 = 5;

/// Maximum open alerts rendered in the MR summary note table to keep notes readable.
const MAX_RENDERED_OPEN_ALERTS: usize = 25;

/// Maximum newly added `SuppressedInCode` entries rendered in the MR summary note.
const MAX_RENDERED_SUPPRESSED_ALERTS: usize = 25;

/// Shared runtime dependencies for executing `gitlab_mr_feedback` background jobs.
#[derive(Debug, Clone)]
pub struct GitLabWorkerContext {
    /// Optional AEAD keyring for decrypting GitLab bot tokens.
    pub keyring: Option<Arc<KeyRing>>,
    /// Base SSRF-hardened outbound HTTP configuration (global CA, proxy, SSRF policy).
    pub outbound_http_base: OutboundHttpConfig,
    /// Optional public base URL of `ephor Server` used for deep links in Commit Status & MR Notes.
    pub public_base_url: Option<String>,
    /// Base delay for retrying HTTP `409 Conflict` Commit Status responses.
    pub conflict_retry_base_delay: Duration,
}

impl GitLabWorkerContext {
    /// Creates a [`GitLabWorkerContext`] with standard retry backoff defaults.
    pub fn new(
        keyring: Option<Arc<KeyRing>>,
        outbound_http_base: OutboundHttpConfig,
        public_base_url: Option<String>,
    ) -> Self {
        Self {
            keyring,
            outbound_http_base,
            public_base_url,
            conflict_retry_base_delay: DEFAULT_CONFLICT_RETRY_BASE_DELAY,
        }
    }
}

/// [`PostScanHook`] implementation that enqueues `gitlab_mr_feedback` jobs for completed MR scans
/// on GitLab-linked projects.
#[derive(Debug, Default, Clone, Copy)]
pub struct GitLabPostScanHook;

impl PostScanHook for GitLabPostScanHook {
    fn on_scan_completed(&self, pool: PgPool, event: ScanCompletedEvent) -> PostScanHookFuture {
        Box::pin(async move {
            if event.is_server_scan {
                return Ok(());
            }
            let Some(mr_iid) = event.pr_number else {
                return Ok(());
            };

            let is_gitlab_linked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM gitlab_project_links WHERE project_id = $1)",
            )
            .bind(event.project_id)
            .fetch_one(&pool)
            .await
            .map_err(|err| format!("failed checking gitlab_project_links: {err}"))?;

            if !is_gitlab_linked {
                return Ok(());
            }

            enqueue_job(
                &pool,
                JOB_TYPE_GITLAB_MR_FEEDBACK,
                json!({
                    "scan_run_id": event.scan_run_id,
                    "project_id": event.project_id,
                    "mr_iid": mr_iid,
                }),
                GITLAB_MR_FEEDBACK_MAX_ATTEMPTS,
            )
            .await
            .map_err(|err| format!("failed enqueuing gitlab_mr_feedback job: {err}"))?;

            Ok(())
        })
    }
}

/// Registers the `gitlab_mr_feedback` handler on `registry`.
pub fn register_gitlab_feedback_handler(registry: &mut JobRegistry, ctx: Arc<GitLabWorkerContext>) {
    registry.register(JOB_TYPE_GITLAB_MR_FEEDBACK, move |pool, job| {
        process_gitlab_mr_feedback_job(pool, job, Arc::clone(&ctx))
    });
}

#[derive(Debug, sqlx::FromRow)]
struct FeedbackScanRunRow {
    id: Uuid,
    project_id: Uuid,
    organization_id: Uuid,
    organization_slug: String,
    project_slug: String,
    project_name: String,
    ref_name: String,
    commit_sha: String,
    pr_number: Option<i32>,
    ci_run_id: Option<String>,
    status: String,
    quality_gate_status: String,
}

#[derive(Debug, sqlx::FromRow)]
struct MrAlertRow {
    pillar: String,
    rule_id: String,
    title: String,
    severity: String,
    file_path: String,
    start_line: i32,
    presence: String,
    suppression_source: Option<String>,
    suppression_reason: Option<String>,
    active_triage: Option<String>,
}

#[derive(Debug, Default)]
struct PillarCounts {
    open: usize,
    critical: usize,
    high: usize,
    medium: usize,
    low: usize,
    info: usize,
    suppressed: usize,
    triaged: usize,
}

/// Executes a single `gitlab_mr_feedback` background job: publishes Commit Status and upserts MR Note.
#[allow(clippy::too_many_lines)]
pub async fn process_gitlab_mr_feedback_job(
    pool: PgPool,
    job: Job,
    ctx: Arc<GitLabWorkerContext>,
) -> Result<(), String> {
    let scan_run_id = job
        .payload
        .get("scan_run_id")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(|| "gitlab_mr_feedback payload missing valid UUID scan_run_id".to_string())?;

    let Some(scan_run) = load_feedback_scan_run(&pool, scan_run_id)
        .await
        .map_err(|err| format!("failed loading scan_run for GitLab feedback: {err}"))?
    else {
        tracing::warn!(%scan_run_id, "scan_run not found; skipping gitlab_mr_feedback job");
        return Ok(());
    };

    let Some(mr_iid) = scan_run.pr_number else {
        tracing::debug!(%scan_run_id, "scan_run is not an MR scan; skipping gitlab_mr_feedback");
        return Ok(());
    };

    let Some(link) = load_project_link(&pool, scan_run.project_id)
        .await
        .map_err(|err| format!("failed loading gitlab_project_links: {err}"))?
    else {
        tracing::info!(
            project_id = %scan_run.project_id,
            "project is no longer linked to GitLab; skipping gitlab_mr_feedback"
        );
        return Ok(());
    };

    let Some(connection) = load_connection(&pool, link.connection_id)
        .await
        .map_err(|err| format!("failed loading gitlab_connections: {err}"))?
    else {
        tracing::warn!(
            connection_id = %link.connection_id,
            "GitLab connection deleted; skipping gitlab_mr_feedback"
        );
        return Ok(());
    };

    let Some(ref keyring) = ctx.keyring else {
        return Err("encryption keyring is not configured; cannot decrypt GitLab bot token".into());
    };

    let raw_token_bytes = load_encrypted_secret(
        &pool,
        keyring,
        connection.organization_id,
        SECRET_PURPOSE_GITLAB_TOKEN,
        connection.token_secret_id,
    )
    .await
    .map_err(|err| format!("failed decrypting GitLab bot token: {err}"))?
    .ok_or_else(|| "GitLab bot token secret row missing from encrypted_secrets".to_string())?;

    let token_str = Zeroizing::new(
        String::from_utf8(raw_token_bytes.to_vec())
            .map_err(|_| "decrypted GitLab bot token is not valid UTF-8".to_string())?,
    );

    let http =
        build_connection_http_client(&ctx.outbound_http_base, connection.extra_ca_pem.as_deref())
            .map_err(|err| format!("failed building GitLab outbound HTTP client: {err}"))?;

    let client = GitLabClient::new(connection.base_url.clone(), token_str, http)
        .map_err(|err| format!("failed initializing GitLab client: {err}"))?
        .with_conflict_retry_base_delay(ctx.conflict_retry_base_delay);

    let alerts = load_mr_alerts(&pool, scan_run.project_id, mr_iid)
        .await
        .map_err(|err| format!("failed loading MR delta alerts: {err}"))?;

    let status_enum = ScanRunStatus::from_str(&scan_run.status).unwrap_or(ScanRunStatus::Completed);
    let qg_status = QualityGateStatus::from_str(&scan_run.quality_gate_status)
        .unwrap_or(QualityGateStatus::Pass);

    let commit_state = match (status_enum, qg_status) {
        (ScanRunStatus::Failed, _) | (_, QualityGateStatus::Pending) => CommitStatusState::Canceled,
        (_, QualityGateStatus::Pass) => CommitStatusState::Success,
        (_, QualityGateStatus::Fail) => CommitStatusState::Failed,
    };

    let (sast_counts, sca_counts, secrets_counts) = summarize_pillar_counts(&alerts);
    let total_open = sast_counts.open + sca_counts.open + secrets_counts.open;
    let total_suppressed =
        sast_counts.suppressed + sca_counts.suppressed + secrets_counts.suppressed;

    let deep_link = build_mr_deep_link(
        ctx.public_base_url.as_deref(),
        &scan_run.organization_slug,
        &scan_run.project_slug,
        mr_iid,
    );

    let pipeline_id = parse_gitlab_pipeline_id(scan_run.ci_run_id.as_deref());
    let verdict_word = match commit_state {
        CommitStatusState::Success => "PASSED",
        CommitStatusState::Failed => "FAILED",
        _ => "CANCELED",
    };
    let description = format!(
        "ephor Security Gate {verdict_word} — {total_open} open (SAST: {}, SCA: {}, Secrets: {}), {total_suppressed} SuppressedInCode",
        sast_counts.open, sca_counts.open, secrets_counts.open
    );

    let status_req = CommitStatusRequest {
        state: commit_state,
        name: "ephor".to_string(),
        description: Some(description),
        target_url: deep_link.clone(),
        ref_name: Some(scan_run.ref_name.clone()),
        pipeline_id,
    };

    client
        .post_commit_status(link.gitlab_project_id, &scan_run.commit_sha, &status_req)
        .await
        .map_err(|err| format!("failed posting GitLab Commit Status: {err}"))?;

    let mr_note_enabled = link
        .mr_note_enabled
        .unwrap_or(connection.mr_note_enabled_default);

    let (note_action, note_id) = if mr_note_enabled {
        let note_body = render_mr_summary_note(
            &scan_run,
            mr_iid,
            qg_status,
            &alerts,
            &sast_counts,
            &sca_counts,
            &secrets_counts,
            deep_link.as_deref(),
        );
        upsert_mr_note(
            &pool,
            &client,
            scan_run.project_id,
            link.gitlab_project_id,
            mr_iid,
            &note_body,
        )
        .await?
    } else {
        ("disabled", None)
    };

    let target_id = scan_run.id.to_string();
    let _ = audit::record_event(
        &pool,
        AuditEvent {
            organization_id: scan_run.organization_id,
            actor_user_id: None,
            actor_label: "system:gitlab_feedback",
            action: "gitlab.mr_feedback.posted",
            target_type: "scan_run",
            target_id: Some(&target_id),
            metadata: json!({
                "project_id": scan_run.project_id,
                "gitlab_project_id": link.gitlab_project_id,
                "mr_iid": mr_iid,
                "commit_sha": scan_run.commit_sha,
                "pipeline_id": pipeline_id,
                "commit_status": commit_state.as_str(),
                "mr_note_action": note_action,
                "mr_note_id": note_id,
            }),
        },
    )
    .await;

    Ok(())
}

async fn upsert_mr_note(
    pool: &PgPool,
    client: &GitLabClient,
    project_id: Uuid,
    gitlab_project_id: i64,
    mr_iid: i32,
    note_body: &str,
) -> Result<(&'static str, Option<i64>), String> {
    let existing_note_id: Option<i64> = sqlx::query_scalar(
        "SELECT note_id
         FROM gitlab_mr_notes
         WHERE project_id = $1 AND mr_iid = $2",
    )
    .bind(project_id)
    .bind(mr_iid)
    .fetch_optional(pool)
    .await
    .map_err(|err| format!("failed querying gitlab_mr_notes: {err}"))?;

    if let Some(note_id) = existing_note_id {
        match client
            .update_mr_note(gitlab_project_id, mr_iid, note_id, note_body)
            .await
        {
            Ok(updated) => {
                sqlx::query(
                    "UPDATE gitlab_mr_notes
                     SET note_id = $3, updated_at = now()
                     WHERE project_id = $1 AND mr_iid = $2",
                )
                .bind(project_id)
                .bind(mr_iid)
                .bind(updated.id)
                .execute(pool)
                .await
                .map_err(|err| format!("failed updating gitlab_mr_notes timestamp: {err}"))?;
                return Ok(("updated", Some(updated.id)));
            }
            Err(GitLabClientError::ApiStatus { status, .. })
                if status == reqwest::StatusCode::NOT_FOUND =>
            {
                tracing::info!(
                    %project_id,
                    mr_iid,
                    old_note_id = note_id,
                    "existing GitLab MR note was deleted remotely; recreating note"
                );
            }
            Err(err) => {
                return Err(format!("failed updating GitLab MR note {note_id}: {err}"));
            }
        }
    }

    let created = client
        .create_mr_note(gitlab_project_id, mr_iid, note_body)
        .await
        .map_err(|err| format!("failed creating GitLab MR note: {err}"))?;

    sqlx::query(
        "INSERT INTO gitlab_mr_notes (project_id, mr_iid, note_id)
         VALUES ($1, $2, $3)
         ON CONFLICT (project_id, mr_iid)
         DO UPDATE SET note_id = EXCLUDED.note_id, updated_at = now()",
    )
    .bind(project_id)
    .bind(mr_iid)
    .bind(created.id)
    .execute(pool)
    .await
    .map_err(|err| format!("failed persisting gitlab_mr_notes row: {err}"))?;

    Ok(("created", Some(created.id)))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn render_mr_summary_note(
    scan_run: &FeedbackScanRunRow,
    mr_iid: i32,
    qg_status: QualityGateStatus,
    alerts: &[MrAlertRow],
    sast: &PillarCounts,
    sca: &PillarCounts,
    secrets: &PillarCounts,
    deep_link: Option<&str>,
) -> String {
    let mut md = String::with_capacity(2048);
    let short_sha: String = scan_run.commit_sha.chars().take(12).collect();
    let verdict_badge = match qg_status {
        QualityGateStatus::Pass => "PASSED",
        QualityGateStatus::Fail => "FAILED",
        QualityGateStatus::Pending => "PENDING",
    };

    let safe_project_name = sanitize_inline_field(&scan_run.project_name, 120);
    let safe_sha = sanitize_inline_field(&short_sha, 40);

    let _ = writeln!(md, "{GITLAB_MR_NOTE_MARKER}");
    let _ = writeln!(
        md,
        "### ephor Security Scan — Security Gate: **{verdict_badge}**"
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "- **Project**: `{safe_project_name}` | **MR**: `!{mr_iid}` | **Commit**: `{safe_sha}`"
    );
    if let Some(url) = deep_link {
        let safe_url = sanitize_inline_field(url, 300);
        let _ = writeln!(
            md,
            "- **ephor Server**: [Open MR Security Delta]({safe_url})"
        );
    }
    let _ = writeln!(md);

    let _ = writeln!(md, "#### Summary by Pillar");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Pillar | Open | Critical | High | Medium | Low | Info | SuppressedInCode | Triaged |"
    );
    let _ = writeln!(
        md,
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    write_pillar_row(&mut md, "SAST", sast);
    write_pillar_row(&mut md, "SCA", sca);
    write_pillar_row(&mut md, "Secrets", secrets);
    let _ = writeln!(md);

    let mut open_alerts: Vec<&MrAlertRow> = alerts
        .iter()
        .filter(|a| classify_alert(a) == EffectiveAlertBucket::Open)
        .collect();
    open_alerts.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then_with(|| a.pillar.cmp(&b.pillar))
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.start_line.cmp(&b.start_line))
    });

    if !open_alerts.is_empty() {
        let _ = writeln!(md, "#### Active Findings ({})", open_alerts.len());
        let _ = writeln!(md);
        let _ = writeln!(md, "| Severity | Pillar | Rule | Location | Title |");
        let _ = writeln!(md, "| :--- | :--- | :--- | :--- | :--- |");
        for alert in open_alerts.iter().take(MAX_RENDERED_OPEN_ALERTS) {
            let sev = sanitize_inline_field(&alert.severity.to_ascii_uppercase(), 16);
            let pillar = sanitize_inline_field(&alert.pillar.to_ascii_uppercase(), 16);
            let rule = sanitize_inline_field(&alert.rule_id, 80);
            let file = sanitize_inline_field(&alert.file_path, 160);
            let raw_title = if alert.pillar.eq_ignore_ascii_case("secrets") {
                scrub_text_for_secrets(&alert.title)
            } else {
                alert.title.clone()
            };
            let title = sanitize_inline_field(&raw_title, 180);
            let _ = writeln!(
                md,
                "| **{sev}** | {pillar} | `{rule}` | `{file}:{}` | {title} |",
                alert.start_line
            );
        }
        if open_alerts.len() > MAX_RENDERED_OPEN_ALERTS {
            let remaining = open_alerts.len() - MAX_RENDERED_OPEN_ALERTS;
            let _ = writeln!(
                md,
                "\n_...and {remaining} more active finding(s). Inspect all findings in ephor Server._"
            );
        }
        let _ = writeln!(md);
    }

    let suppressed_alerts: Vec<&MrAlertRow> = alerts
        .iter()
        .filter(|a| classify_alert(a) == EffectiveAlertBucket::Suppressed)
        .collect();

    if !suppressed_alerts.is_empty() {
        let _ = writeln!(
            md,
            "#### Newly Added `SuppressedInCode` ({})",
            suppressed_alerts.len()
        );
        let _ = writeln!(md);
        let _ = writeln!(
            md,
            "> Reviewers: please audit inline `ephor:ignore[...]` or baseline suppressions introduced in this MR."
        );
        let _ = writeln!(md);
        let _ = writeln!(md, "| Pillar | Rule | Location | Source | Reason |");
        let _ = writeln!(md, "| :--- | :--- | :--- | :--- | :--- |");
        for alert in suppressed_alerts
            .iter()
            .take(MAX_RENDERED_SUPPRESSED_ALERTS)
        {
            let pillar = sanitize_inline_field(&alert.pillar.to_ascii_uppercase(), 16);
            let rule = sanitize_inline_field(&alert.rule_id, 80);
            let file = sanitize_inline_field(&alert.file_path, 160);
            let source =
                sanitize_inline_field(alert.suppression_source.as_deref().unwrap_or("inline"), 32);
            let raw_reason = alert.suppression_reason.as_deref().unwrap_or("—");
            let safe_reason_text = if alert.pillar.eq_ignore_ascii_case("secrets") {
                scrub_text_for_secrets(raw_reason)
            } else {
                raw_reason.to_string()
            };
            let reason = sanitize_inline_field(&safe_reason_text, 160);
            let _ = writeln!(
                md,
                "| {pillar} | `{rule}` | `{file}:{}` | `{source}` | {reason} |",
                alert.start_line
            );
        }
        let _ = writeln!(md);
    }

    // Final whole-body pass guarantees ZERO lines start with '/' (anti-quick-actions).
    sanitize_gitlab_note_body(&md)
}

fn write_pillar_row(md: &mut String, label: &str, counts: &PillarCounts) {
    let _ = writeln!(
        md,
        "| **{label}** | {} | {} | {} | {} | {} | {} | {} | {} |",
        counts.open,
        counts.critical,
        counts.high,
        counts.medium,
        counts.low,
        counts.info,
        counts.suppressed,
        counts.triaged
    );
}

fn classify_alert(row: &MrAlertRow) -> EffectiveAlertBucket {
    let presence = PresenceState::from_str(&row.presence).unwrap_or(PresenceState::Open);
    let triage = row
        .active_triage
        .as_deref()
        .and_then(|s| TriageDecisionKind::from_str(s).ok());
    effective_bucket(presence, triage)
}

fn summarize_pillar_counts(alerts: &[MrAlertRow]) -> (PillarCounts, PillarCounts, PillarCounts) {
    let mut sast = PillarCounts::default();
    let mut sca = PillarCounts::default();
    let mut secrets = PillarCounts::default();

    for alert in alerts {
        let bucket = classify_alert(alert);
        let target = match alert.pillar.as_str() {
            "sast" => &mut sast,
            "sca" => &mut sca,
            "secrets" => &mut secrets,
            _ => continue,
        };
        match bucket {
            EffectiveAlertBucket::Open => {
                target.open += 1;
                match alert.severity.as_str() {
                    "critical" => target.critical += 1,
                    "high" => target.high += 1,
                    "medium" => target.medium += 1,
                    "low" => target.low += 1,
                    _ => target.info += 1,
                }
            }
            EffectiveAlertBucket::Suppressed => target.suppressed += 1,
            EffectiveAlertBucket::Triaged => target.triaged += 1,
            EffectiveAlertBucket::Fixed => {}
        }
    }

    (sast, sca, secrets)
}

const fn severity_rank(sev: &str) -> u8 {
    match sev.as_bytes() {
        b"critical" => 5,
        b"high" => 4,
        b"medium" => 3,
        b"low" => 2,
        _ => 1,
    }
}

fn parse_gitlab_pipeline_id(ci_run_id: Option<&str>) -> Option<i64> {
    let raw = ci_run_id?.trim();
    if raw.is_empty() {
        return None;
    }
    let stripped = raw
        .strip_prefix("pipeline:")
        .or_else(|| raw.strip_prefix("gitlab:"))
        .unwrap_or(raw)
        .trim();
    stripped.parse::<i64>().ok().filter(|id| *id > 0)
}

fn build_mr_deep_link(
    public_base_url: Option<&str>,
    org_slug: &str,
    project_slug: &str,
    mr_iid: i32,
) -> Option<String> {
    let base = public_base_url?.trim().trim_end_matches('/');
    if base.is_empty() {
        return None;
    }
    Some(format!(
        "{base}/?org={org_slug}&project={project_slug}&pr={mr_iid}"
    ))
}

async fn load_feedback_scan_run(
    pool: &PgPool,
    scan_run_id: Uuid,
) -> Result<Option<FeedbackScanRunRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT sr.id,
                sr.project_id,
                p.organization_id,
                o.slug AS organization_slug,
                p.slug AS project_slug,
                p.name AS project_name,
                sr.ref_name,
                sr.commit_sha,
                sr.pr_number,
                sr.ci_run_id,
                sr.status,
                sr.quality_gate_status
         FROM scan_runs sr
         JOIN projects p ON p.id = sr.project_id
         JOIN organizations o ON o.id = p.organization_id
         WHERE sr.id = $1",
    )
    .bind(scan_run_id)
    .fetch_optional(pool)
    .await
}

async fn load_project_link(
    pool: &PgPool,
    project_id: Uuid,
) -> Result<Option<GitLabProjectLinkRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT project_id, connection_id, gitlab_project_id, path_with_namespace,
                mr_note_enabled, require_protected_ref, allowed_source_project_ids_json, created_at
         FROM gitlab_project_links
         WHERE project_id = $1",
    )
    .bind(project_id)
    .fetch_optional(pool)
    .await
}

async fn load_connection(
    pool: &PgPool,
    connection_id: Uuid,
) -> Result<Option<GitLabConnectionRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, organization_id, display_name, base_url, auth_kind,
                token_secret_id, webhook_secret_id, extra_ca_pem,
                oidc_issuer_url, oidc_audience, pinned_jwks_json,
                auto_provision_enabled, allowed_namespace_ids_json,
                mr_note_enabled_default, server_scan_enabled, created_at, updated_at
         FROM gitlab_connections
         WHERE id = $1",
    )
    .bind(connection_id)
    .fetch_optional(pool)
    .await
}

async fn load_mr_alerts(
    pool: &PgPool,
    project_id: Uuid,
    mr_iid: i32,
) -> Result<Vec<MrAlertRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT a.pillar,
                a.rule_id,
                a.title,
                a.severity,
                a.file_path,
                a.start_line,
                a.presence,
                a.suppression_source,
                a.suppression_reason,
                td.decision AS active_triage
         FROM alerts a
         LEFT JOIN triage_decisions td
           ON td.project_id = a.project_id
          AND td.fingerprint = a.fingerprint
          AND td.is_active = TRUE
          AND (td.expires_at IS NULL OR td.expires_at > now())
         WHERE a.project_id = $1
           AND a.pr_number = $2
           AND a.tracked_branch_id IS NULL
         ORDER BY a.created_at ASC",
    )
    .bind(project_id)
    .bind(mr_iid)
    .fetch_all(pool)
    .await
}
