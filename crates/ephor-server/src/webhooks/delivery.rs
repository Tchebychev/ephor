//! Asynchronous PostgreSQL `SKIP LOCKED` webhook delivery engine, `PostScanHook`, and replay logic.

use std::cmp::Ordering;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::header::CONTENT_TYPE;
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::crypto::{self, KeyRing};
use crate::db::Organization;
use crate::error::{ApiError, ApiResult};
use crate::ingestion::{
    PostScanHook, PostScanHookFuture, QualityGateStatus, ScanCompletedEvent, TriageDecisionKind,
};
use crate::net::{OutboundHttpClient, OutboundHttpError};
use crate::rbac::QualityGateSeverity;
use crate::webhooks::payload::{
    build_alert_triaged_payload, build_deep_link, build_scan_event_payload,
    build_test_event_payload, AlertTriagedPayloadInput, CompactAlertSummary, PillarCounts,
    ScanWebhookPayloadInput, SeverityCounts, WebhookAlertCounts, WebhookOrgRef, WebhookProjectRef,
    WebhookScanRef,
};
use crate::webhooks::signing::{
    decode_signing_secret, generate_message_id, sign_v1, HEADER_WEBHOOK_ID,
    HEADER_WEBHOOK_SIGNATURE, HEADER_WEBHOOK_TIMESTAMP,
};
use crate::webhooks::{
    WebhookDeliveryResponse, WebhookDeliveryStatus, WebhookEventType, DEFAULT_WEBHOOK_MAX_ATTEMPTS,
    JOB_TYPE_DELIVER_WEBHOOK, MAX_WEBHOOK_PAYLOAD_BYTES, WEBHOOK_SECRET_PURPOSE,
};
use crate::worker::{compute_retry_backoff, Job, JobRegistry};

/// Maximum length persisted in `webhook_deliveries.last_error`.
const MAX_ERROR_CHARS: usize = 1024;

/// Maximum open/blocking alerts fetched as fallback context for `quality_gate.failed`.
const MAX_FALLBACK_BLOCKING_ALERTS: i64 = 100;

/// Shared runtime dependencies injected into the `deliver_webhook` worker job handler.
#[derive(Debug, Clone)]
pub struct WebhookDeliveryContext {
    /// Optional AEAD keyring for decrypting webhook `whsec_` signing secrets.
    pub keyring: Option<Arc<KeyRing>>,
    /// SSRF-hardened `rustls` outbound HTTP client configured with `RedirectMode::None`.
    pub http_client: Arc<OutboundHttpClient>,
    /// Base exponential retry backoff matching the owning [`crate::worker::WorkerConfig`].
    pub base_retry_backoff: Duration,
}

/// [`PostScanHook`] implementation that enqueues matching Standard Webhooks deliveries after each
/// completed `ScanRun` (`scan.completed`, `quality_gate.failed`, `alert.opened`, `suppression.added`).
#[derive(Debug, Clone)]
pub struct WebhookPostScanHook {
    /// Optional canonical public base URL for building console deep links.
    pub public_base_url: Option<String>,
    /// Maximum delivery attempts before moving a failed delivery to `dead_letter`.
    pub max_attempts: i32,
}

impl WebhookPostScanHook {
    /// Creates a new [`WebhookPostScanHook`].
    pub fn new(public_base_url: Option<String>, max_attempts: i32) -> Self {
        Self {
            public_base_url,
            max_attempts: max_attempts.max(1),
        }
    }
}

impl PostScanHook for WebhookPostScanHook {
    fn on_scan_completed(&self, pool: PgPool, event: ScanCompletedEvent) -> PostScanHookFuture {
        let public_base_url = self.public_base_url.clone();
        let max_attempts = self.max_attempts;
        Box::pin(async move {
            enqueue_scan_webhooks(&pool, &event, public_base_url.as_deref(), max_attempts)
                .await
                .map(|_| ())
        })
    }
}

/// Registers the `deliver_webhook` handler on `registry`.
pub fn register_webhook_handlers(registry: &mut JobRegistry, ctx: WebhookDeliveryContext) {
    let ctx = Arc::new(ctx);
    registry.register(JOB_TYPE_DELIVER_WEBHOOK, move |pool, job| {
        let ctx = Arc::clone(&ctx);
        async move { process_deliver_webhook_job(pool, job, ctx).await }
    });
}

/// Structured input for dispatching `alert.triaged` outbound webhooks after triage commits.
#[derive(Debug, Clone)]
pub struct AlertTriagedWebhookEvent {
    /// Owning organization identifier.
    pub organization_id: Uuid,
    /// Owning organization slug.
    pub organization_slug: String,
    /// Owning organization display name.
    pub organization_name: String,
    /// Owning project identifier.
    pub project_id: Uuid,
    /// Owning project slug.
    pub project_slug: String,
    /// Owning project display name.
    pub project_name: String,
    /// Primary triaged alert identifier.
    pub alert_id: Uuid,
    /// Detector rule identifier.
    pub rule_id: String,
    /// Alert title (scrubbed during payload construction).
    pub title: String,
    /// `AppSec` pillar (`sast`, `sca`, `secrets`).
    pub pillar: String,
    /// Alert severity (`critical`, `high`, `medium`, `low`, `info`).
    pub severity: String,
    /// Repository-relative file path.
    pub file_path: String,
    /// 1-based starting line number.
    pub start_line: i32,
    /// Canonical triage disposition.
    pub decision: TriageDecisionKind,
    /// Acting user label.
    pub actor_label: String,
    /// Human triage rationale.
    pub reason: String,
    /// Optional expiration timestamp (`accepted_risk`).
    pub expires_at: Option<DateTime<Utc>>,
    /// Number of alerts across branches/PRs affected by this decision.
    pub affected_alerts: usize,
}

#[derive(Debug, sqlx::FromRow)]
struct MatchingWebhookRow {
    id: Uuid,
    subscribed_events: Vec<String>,
    min_severity: Option<String>,
}

#[derive(Debug, sqlx::FromRow)]
struct ScanContextRow {
    org_id: Uuid,
    org_slug: String,
    org_name: String,
    project_id: Uuid,
    project_slug: String,
    project_name: String,
    tracked_branch_id: Option<Uuid>,
    ref_name: String,
    git_ref: Option<String>,
    commit_sha: String,
    pr_number: Option<i32>,
    mode: String,
    quality_gate_status: String,
}

#[derive(Debug, sqlx::FromRow)]
struct ScopeCountRow {
    pillar: String,
    severity: String,
    cnt: i64,
}

#[derive(Debug, sqlx::FromRow)]
struct AlertEventAlertRow {
    id: Uuid,
    rule_id: String,
    title: String,
    pillar: String,
    severity: String,
    file_path: String,
    start_line: i32,
    suppression_source: Option<String>,
}

#[derive(Debug, sqlx::FromRow)]
struct DeliveryJobRow {
    delivery_id: String,
    organization_id: Uuid,
    target_url: String,
    signing_secret_id: Uuid,
    enabled: bool,
    payload_json: Value,
    status: String,
    attempt_count: i32,
    max_attempts: i32,
}

#[derive(Debug, sqlx::FromRow)]
pub(crate) struct WebhookDeliveryDbRow {
    pub id: String,
    pub webhook_id: Uuid,
    pub event_type: String,
    pub payload_json: Value,
    pub status: String,
    pub attempt_count: i32,
    pub max_attempts: i32,
    pub last_http_status: Option<i32>,
    pub last_error: Option<String>,
    pub next_retry_at: Option<DateTime<Utc>>,
    pub delivered_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl WebhookDeliveryDbRow {
    pub(crate) fn into_response(self) -> ApiResult<WebhookDeliveryResponse> {
        let status = WebhookDeliveryStatus::from_str(&self.status).map_err(ApiError::internal)?;
        Ok(WebhookDeliveryResponse {
            id: self.id,
            webhook_id: self.webhook_id,
            event_type: self.event_type,
            payload_json: self.payload_json,
            status,
            attempt_count: self.attempt_count,
            max_attempts: self.max_attempts,
            last_http_status: self.last_http_status,
            last_error: self.last_error,
            next_retry_at: self.next_retry_at,
            delivered_at: self.delivered_at,
            created_at: self.created_at,
        })
    }
}

/// Enqueues matching outbound webhook deliveries for a completed `ScanRun`.
#[allow(clippy::too_many_lines)]
pub async fn enqueue_scan_webhooks(
    pool: &PgPool,
    event: &ScanCompletedEvent,
    public_base_url: Option<&str>,
    max_attempts: i32,
) -> Result<usize, String> {
    let webhooks: Vec<MatchingWebhookRow> = sqlx::query_as(
        "SELECT id, subscribed_events, min_severity
         FROM outbound_webhooks
         WHERE organization_id = $1
           AND enabled = TRUE
           AND (project_id IS NULL OR project_id = $2)
         ORDER BY created_at ASC, id ASC",
    )
    .bind(event.organization_id)
    .bind(event.project_id)
    .fetch_all(pool)
    .await
    .map_err(|err| format!("failed to query outbound webhooks: {err}"))?;

    if webhooks.is_empty() {
        return Ok(0);
    }

    let Some(scan_ctx): Option<ScanContextRow> = sqlx::query_as(
        "SELECT o.id AS org_id,
                o.slug AS org_slug,
                o.name AS org_name,
                p.id AS project_id,
                p.slug AS project_slug,
                p.name AS project_name,
                sr.tracked_branch_id,
                sr.ref_name,
                CASE WHEN sr.pr_number IS NULL THEN
                    (CASE tb.ref_kind WHEN 'branch' THEN 'refs/heads/' WHEN 'tag' THEN 'refs/tags/' END)
                    || tb.name END AS git_ref,
                sr.commit_sha,
                sr.pr_number,
                sr.mode,
                sr.quality_gate_status
         FROM scan_runs sr
         JOIN projects p ON p.id = sr.project_id
         JOIN organizations o ON o.id = p.organization_id
         LEFT JOIN tracked_branches tb ON tb.id = sr.tracked_branch_id
         WHERE sr.id = $1",
    )
    .bind(event.scan_run_id)
    .fetch_optional(pool)
    .await
    .map_err(|err| format!("failed to load scan context for webhooks: {err}"))?
    else {
        return Ok(0);
    };

    let scope_counts = load_scope_open_counts(
        pool,
        scan_ctx.project_id,
        scan_ctx.tracked_branch_id,
        scan_ctx.pr_number,
        event.alerts_opened as u64,
        event.alerts_suppressed as u64,
    )
    .await?;

    let opened_rows =
        load_scan_event_alerts(pool, event.scan_run_id, &["opened", "reopened"]).await?;
    let suppressed_rows =
        load_scan_event_alerts(pool, event.scan_run_id, &["suppressed_in_code"]).await?;

    let org_ref = WebhookOrgRef {
        id: scan_ctx.org_id,
        slug: scan_ctx.org_slug.clone(),
        name: scan_ctx.org_name.clone(),
    };
    let project_ref = WebhookProjectRef {
        id: scan_ctx.project_id,
        slug: scan_ctx.project_slug.clone(),
        name: scan_ctx.project_name.clone(),
    };
    let scan_deep_link = build_scan_deep_link(
        public_base_url,
        &scan_ctx.org_slug,
        &scan_ctx.project_slug,
        scan_ctx.pr_number,
        scan_ctx.git_ref.as_deref(),
    );
    let scan_ref = WebhookScanRef {
        scan_run_id: event.scan_run_id,
        ref_name: scan_ctx.ref_name,
        commit_sha: scan_ctx.commit_sha,
        pr_number: scan_ctx.pr_number,
        mode: scan_ctx.mode,
        quality_gate_status: scan_ctx.quality_gate_status,
        deep_link: scan_deep_link,
    };

    let opened_summaries = to_compact_summaries(
        &opened_rows,
        public_base_url,
        &scan_ctx.org_slug,
        &scan_ctx.project_slug,
        false,
    );
    let suppressed_summaries = to_compact_summaries(
        &suppressed_rows,
        public_base_url,
        &scan_ctx.org_slug,
        &scan_ctx.project_slug,
        true,
    );

    let qg_alerts = if event.quality_gate_status == QualityGateStatus::Fail {
        if opened_summaries.is_empty() {
            let fallback = load_scope_top_open_alerts(
                pool,
                scan_ctx.project_id,
                scan_ctx.tracked_branch_id,
                scan_ctx.pr_number,
            )
            .await?;
            to_compact_summaries(
                &fallback,
                public_base_url,
                &scan_ctx.org_slug,
                &scan_ctx.project_slug,
                false,
            )
        } else {
            opened_summaries.clone()
        }
    } else {
        Vec::new()
    };

    let now = Utc::now();
    let max_attempts = max_attempts.max(1);
    let mut enqueued = 0usize;

    for wh in &webhooks {
        let subscribed =
            |ev: WebhookEventType| wh.subscribed_events.iter().any(|s| s == ev.as_str());

        if subscribed(WebhookEventType::ScanCompleted) {
            let payload = build_scan_event_payload(ScanWebhookPayloadInput {
                event_type: WebhookEventType::ScanCompleted.as_str().to_string(),
                timestamp: now,
                organization: org_ref.clone(),
                project: project_ref.clone(),
                scan: scan_ref.clone(),
                counts: scope_counts.clone(),
                alerts: opened_summaries.clone(),
            });
            enqueue_delivery(
                pool,
                wh.id,
                WebhookEventType::ScanCompleted.as_str(),
                &payload,
                max_attempts,
            )
            .await?;
            enqueued += 1;
        }

        if event.quality_gate_status == QualityGateStatus::Fail
            && subscribed(WebhookEventType::QualityGateFailed)
        {
            let payload = build_scan_event_payload(ScanWebhookPayloadInput {
                event_type: WebhookEventType::QualityGateFailed.as_str().to_string(),
                timestamp: now,
                organization: org_ref.clone(),
                project: project_ref.clone(),
                scan: scan_ref.clone(),
                counts: scope_counts.clone(),
                alerts: qg_alerts.clone(),
            });
            enqueue_delivery(
                pool,
                wh.id,
                WebhookEventType::QualityGateFailed.as_str(),
                &payload,
                max_attempts,
            )
            .await?;
            enqueued += 1;
        }

        if subscribed(WebhookEventType::AlertOpened) && !opened_summaries.is_empty() {
            let min_sev = wh
                .min_severity
                .as_deref()
                .and_then(|s| QualityGateSeverity::from_str(s).ok());
            let filtered: Vec<CompactAlertSummary> = opened_summaries
                .iter()
                .filter(|alert| matches_min_severity(&alert.severity, min_sev))
                .cloned()
                .collect();

            if !filtered.is_empty() {
                let filtered_counts = counts_from_summaries(&filtered, filtered.len() as u64, 0);
                let payload = build_scan_event_payload(ScanWebhookPayloadInput {
                    event_type: WebhookEventType::AlertOpened.as_str().to_string(),
                    timestamp: now,
                    organization: org_ref.clone(),
                    project: project_ref.clone(),
                    scan: scan_ref.clone(),
                    counts: filtered_counts,
                    alerts: filtered,
                });
                enqueue_delivery(
                    pool,
                    wh.id,
                    WebhookEventType::AlertOpened.as_str(),
                    &payload,
                    max_attempts,
                )
                .await?;
                enqueued += 1;
            }
        }

        if subscribed(WebhookEventType::SuppressionAdded) && !suppressed_summaries.is_empty() {
            let suppression_counts =
                counts_from_summaries(&suppressed_summaries, 0, suppressed_summaries.len() as u64);
            let payload = build_scan_event_payload(ScanWebhookPayloadInput {
                event_type: WebhookEventType::SuppressionAdded.as_str().to_string(),
                timestamp: now,
                organization: org_ref.clone(),
                project: project_ref.clone(),
                scan: scan_ref.clone(),
                counts: suppression_counts,
                alerts: suppressed_summaries.clone(),
            });
            enqueue_delivery(
                pool,
                wh.id,
                WebhookEventType::SuppressionAdded.as_str(),
                &payload,
                max_attempts,
            )
            .await?;
            enqueued += 1;
        }
    }

    Ok(enqueued)
}

/// Enqueues `alert.triaged` outbound webhook deliveries after a `TriageDecision` commits.
pub async fn enqueue_alert_triaged_webhooks(
    pool: &PgPool,
    event: &AlertTriagedWebhookEvent,
    public_base_url: Option<&str>,
    max_attempts: i32,
) -> Result<usize, String> {
    let webhook_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id
         FROM outbound_webhooks
         WHERE organization_id = $1
           AND enabled = TRUE
           AND (project_id IS NULL OR project_id = $2)
           AND $3 = ANY(subscribed_events)
         ORDER BY created_at ASC, id ASC",
    )
    .bind(event.organization_id)
    .bind(event.project_id)
    .bind(WebhookEventType::AlertTriaged.as_str())
    .fetch_all(pool)
    .await
    .map_err(|err| format!("failed to query alert.triaged webhooks: {err}"))?;

    if webhook_ids.is_empty() {
        return Ok(0);
    }

    let alert_summary = CompactAlertSummary {
        id: event.alert_id,
        rule_id: event.rule_id.clone(),
        title: event.title.clone(),
        pillar: event.pillar.clone(),
        severity: event.severity.clone(),
        file: event.file_path.clone(),
        line: event.start_line,
        suppression_source: None,
        deep_link: build_alert_deep_link(
            public_base_url,
            &event.organization_slug,
            &event.project_slug,
            event.alert_id,
        ),
    };

    let payload = build_alert_triaged_payload(AlertTriagedPayloadInput {
        timestamp: Utc::now(),
        organization: WebhookOrgRef {
            id: event.organization_id,
            slug: event.organization_slug.clone(),
            name: event.organization_name.clone(),
        },
        project: WebhookProjectRef {
            id: event.project_id,
            slug: event.project_slug.clone(),
            name: event.project_name.clone(),
        },
        alert: alert_summary,
        decision: event.decision.as_str().to_string(),
        actor: event.actor_label.clone(),
        reason: event.reason.clone(),
        expires_at: event.expires_at,
        affected_alerts: event.affected_alerts,
    });

    let max_attempts = max_attempts.max(1);
    for wh_id in &webhook_ids {
        enqueue_delivery(
            pool,
            *wh_id,
            WebhookEventType::AlertTriaged.as_str(),
            &payload,
            max_attempts,
        )
        .await?;
    }

    Ok(webhook_ids.len())
}

/// Immediately sends a single signed `webhook.test` delivery and records the outcome in
/// `webhook_deliveries` (`delivered` on `2xx`, `dead_letter` on any failure).
pub async fn deliver_test_webhook(
    pool: &PgPool,
    keyring: &KeyRing,
    http_client: &OutboundHttpClient,
    org: &Organization,
    webhook_id: Uuid,
) -> ApiResult<WebhookDeliveryResponse> {
    #[derive(sqlx::FromRow)]
    struct TargetWebhookRow {
        id: Uuid,
        name: String,
        target_url: String,
        signing_secret_id: Uuid,
    }

    let webhook: TargetWebhookRow = sqlx::query_as(
        "SELECT id, name, target_url, signing_secret_id
         FROM outbound_webhooks
         WHERE id = $1 AND organization_id = $2",
    )
    .bind(webhook_id)
    .bind(org.id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| ApiError::not_found(format!("outbound webhook '{webhook_id}' not found")))?;

    let delivery_id = generate_message_id();
    let payload = build_test_event_payload(
        Utc::now(),
        &WebhookOrgRef {
            id: org.id,
            slug: org.slug.clone(),
            name: org.name.clone(),
        },
        webhook.id,
        &webhook.name,
    );

    sqlx::query(
        "INSERT INTO webhook_deliveries
            (id, webhook_id, event_type, payload_json, status, attempt_count, max_attempts)
         VALUES ($1, $2, 'webhook.test', $3, 'pending', 0, 1)",
    )
    .bind(&delivery_id)
    .bind(webhook.id)
    .bind(&payload)
    .execute(pool)
    .await?;

    let outcome = execute_http_delivery(
        pool,
        keyring,
        http_client,
        org.id,
        webhook.signing_secret_id,
        &webhook.target_url,
        &delivery_id,
        &payload,
    )
    .await;

    let row: WebhookDeliveryDbRow = match outcome {
        DeliveryAttemptOutcome::Delivered { http_status } => {
            sqlx::query_as(
                "UPDATE webhook_deliveries
                 SET status = 'delivered',
                     attempt_count = 1,
                     last_http_status = $2,
                     last_error = NULL,
                     next_retry_at = NULL,
                     last_attempt_at = now(),
                     delivered_at = now()
                 WHERE id = $1
                 RETURNING id, webhook_id, event_type, payload_json, status, attempt_count,
                           max_attempts, last_http_status, last_error, next_retry_at,
                           delivered_at, created_at",
            )
            .bind(&delivery_id)
            .bind(http_status)
            .fetch_one(pool)
            .await?
        }
        DeliveryAttemptOutcome::Failed { http_status, error } => {
            crate::observability::record_outbound_error("webhook");
            let truncated_err = truncate_error(&error);
            sqlx::query_as(
                "UPDATE webhook_deliveries
                 SET status = 'dead_letter',
                     attempt_count = 1,
                     last_http_status = $2,
                     last_error = $3,
                     next_retry_at = NULL,
                     last_attempt_at = now()
                 WHERE id = $1
                 RETURNING id, webhook_id, event_type, payload_json, status, attempt_count,
                           max_attempts, last_http_status, last_error, next_retry_at,
                           delivered_at, created_at",
            )
            .bind(&delivery_id)
            .bind(http_status)
            .bind(&truncated_err)
            .fetch_one(pool)
            .await?
        }
    };

    row.into_response()
}

/// Requeues a `dead_letter` (or `delivered`) webhook delivery for immediate replay by the
/// PostgreSQL `SKIP LOCKED` worker and records an `AuditLog` entry.
pub async fn replay_webhook_delivery(
    pool: &PgPool,
    organization_id: Uuid,
    webhook_id: Uuid,
    delivery_id: &str,
    actor_user_id: Uuid,
    actor_label: &str,
) -> ApiResult<WebhookDeliveryResponse> {
    let mut tx = pool.begin().await?;

    let enabled: Option<bool> = sqlx::query_scalar(
        "SELECT enabled
         FROM outbound_webhooks
         WHERE id = $1 AND organization_id = $2",
    )
    .bind(webhook_id)
    .bind(organization_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(is_enabled) = enabled else {
        return Err(ApiError::not_found(format!(
            "outbound webhook '{webhook_id}' not found"
        )));
    };
    if !is_enabled {
        return Err(ApiError::conflict(
            "enable the outbound webhook before replaying deliveries",
        ));
    }

    let existing: Option<(String, String)> = sqlx::query_as(
        "SELECT status, event_type
         FROM webhook_deliveries
         WHERE id = $1 AND webhook_id = $2
         FOR UPDATE",
    )
    .bind(delivery_id)
    .bind(webhook_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some((current_status, event_type)) = existing else {
        return Err(ApiError::not_found(format!(
            "webhook delivery '{delivery_id}' not found"
        )));
    };

    if current_status == WebhookDeliveryStatus::Pending.as_str() {
        return Err(ApiError::conflict(
            "webhook delivery is already pending delivery",
        ));
    }

    let updated: WebhookDeliveryDbRow = sqlx::query_as(
        "UPDATE webhook_deliveries
         SET status = 'pending',
             max_attempts = GREATEST(max_attempts, attempt_count + 1),
             next_retry_at = now(),
             last_error = NULL
         WHERE id = $1 AND webhook_id = $2
         RETURNING id, webhook_id, event_type, payload_json, status, attempt_count,
                   max_attempts, last_http_status, last_error, next_retry_at,
                   delivered_at, created_at",
    )
    .bind(delivery_id)
    .bind(webhook_id)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO jobs (job_type, payload, max_attempts)
         VALUES ($1, $2, 1)",
    )
    .bind(JOB_TYPE_DELIVER_WEBHOOK)
    .bind(json!({ "delivery_id": delivery_id }))
    .execute(&mut *tx)
    .await?;

    audit::record_event_tx(
        &mut tx,
        AuditEvent {
            organization_id,
            actor_user_id: Some(actor_user_id),
            actor_label,
            action: "webhook.delivery.replayed",
            target_type: "webhook_delivery",
            target_id: Some(delivery_id),
            metadata: json!({
                "webhook_id": webhook_id,
                "event_type": event_type,
                "previous_status": current_status,
            }),
        },
    )
    .await?;

    tx.commit().await?;
    updated.into_response()
}

/// Processes a single `deliver_webhook` worker job claimed via PostgreSQL `SKIP LOCKED`.
#[allow(clippy::too_many_lines)]
pub async fn process_deliver_webhook_job(
    pool: PgPool,
    job: Job,
    ctx: Arc<WebhookDeliveryContext>,
) -> Result<(), String> {
    let delivery_id = job
        .payload
        .get("delivery_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "deliver_webhook job payload missing `delivery_id`".to_string())?
        .to_string();

    let Some(row): Option<DeliveryJobRow> = sqlx::query_as(
        "SELECT d.id AS delivery_id,
                w.organization_id,
                w.target_url,
                w.signing_secret_id,
                w.enabled,
                d.payload_json,
                d.status,
                d.attempt_count,
                d.max_attempts
         FROM webhook_deliveries d
         JOIN outbound_webhooks w ON w.id = d.webhook_id
         WHERE d.id = $1",
    )
    .bind(&delivery_id)
    .fetch_optional(&pool)
    .await
    .map_err(|err| format!("failed to load webhook delivery '{delivery_id}': {err}"))?
    else {
        tracing::warn!(%delivery_id, "webhook delivery no longer exists; skipping job");
        return Ok(());
    };

    if row.status == WebhookDeliveryStatus::Delivered.as_str() {
        return Ok(());
    }

    if !row.enabled {
        let reason = "outbound webhook is disabled";
        sqlx::query(
            "UPDATE webhook_deliveries
             SET status = 'dead_letter',
                 last_error = $2,
                 last_attempt_at = now(),
                 next_retry_at = NULL
             WHERE id = $1",
        )
        .bind(&delivery_id)
        .bind(reason)
        .execute(&pool)
        .await
        .map_err(|err| format!("failed to dead-letter disabled webhook delivery: {err}"))?;
        return Ok(());
    }

    let Some(keyring) = ctx.keyring.as_deref() else {
        let reason = "encryption keyring (EPHOR_ENCRYPTION_KEY) is not configured";
        let _ = sqlx::query(
            "UPDATE webhook_deliveries
             SET status = 'dead_letter',
                 attempt_count = attempt_count + 1,
                 last_error = $2,
                 last_attempt_at = now(),
                 next_retry_at = NULL
             WHERE id = $1",
        )
        .bind(&delivery_id)
        .bind(reason)
        .execute(&pool)
        .await;
        return Err(reason.to_string());
    };

    let outcome = execute_http_delivery(
        &pool,
        keyring,
        &ctx.http_client,
        row.organization_id,
        row.signing_secret_id,
        &row.target_url,
        &row.delivery_id,
        &row.payload_json,
    )
    .await;

    match outcome {
        DeliveryAttemptOutcome::Delivered { http_status } => {
            sqlx::query(
                "UPDATE webhook_deliveries
                 SET status = 'delivered',
                     attempt_count = attempt_count + 1,
                     last_http_status = $2,
                     last_error = NULL,
                     next_retry_at = NULL,
                     last_attempt_at = now(),
                     delivered_at = now()
                 WHERE id = $1",
            )
            .bind(&delivery_id)
            .bind(http_status)
            .execute(&pool)
            .await
            .map_err(|err| format!("failed to record delivered webhook status: {err}"))?;
            Ok(())
        }
        DeliveryAttemptOutcome::Failed { http_status, error } => {
            let truncated = truncate_error(&error);
            let next_attempt_count = row.attempt_count + 1;
            let exhausted =
                job.attempts >= job.max_attempts || next_attempt_count >= row.max_attempts;

            if exhausted {
                sqlx::query(
                    "UPDATE webhook_deliveries
                     SET status = 'dead_letter',
                         attempt_count = attempt_count + 1,
                         last_http_status = $2,
                         last_error = $3,
                         last_attempt_at = now(),
                         next_retry_at = NULL
                     WHERE id = $1",
                )
                .bind(&delivery_id)
                .bind(http_status)
                .bind(&truncated)
                .execute(&pool)
                .await
                .map_err(|err| format!("failed to mark webhook delivery dead_letter: {err}"))?;
            } else {
                let backoff = compute_retry_backoff(ctx.base_retry_backoff, job.attempts);
                let backoff_ms = i64::try_from(backoff.as_millis()).unwrap_or(i64::MAX);
                sqlx::query(
                    "UPDATE webhook_deliveries
                     SET status = 'pending',
                         attempt_count = attempt_count + 1,
                         last_http_status = $2,
                         last_error = $3,
                         last_attempt_at = now(),
                         next_retry_at = now() + ($4::bigint * INTERVAL '1 millisecond')
                     WHERE id = $1",
                )
                .bind(&delivery_id)
                .bind(http_status)
                .bind(&truncated)
                .bind(backoff_ms)
                .execute(&pool)
                .await
                .map_err(|err| format!("failed to reschedule webhook delivery: {err}"))?;
            }

            Err(truncated)
        }
    }
}

enum DeliveryAttemptOutcome {
    Delivered {
        http_status: i32,
    },
    Failed {
        http_status: Option<i32>,
        error: String,
    },
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn execute_http_delivery(
    pool: &PgPool,
    keyring: &KeyRing,
    http_client: &OutboundHttpClient,
    organization_id: Uuid,
    signing_secret_id: Uuid,
    target_url: &str,
    delivery_id: &str,
    payload_json: &Value,
) -> DeliveryAttemptOutcome {
    let secret_plaintext = match crypto::load_encrypted_secret(
        pool,
        keyring,
        organization_id,
        WEBHOOK_SECRET_PURPOSE,
        signing_secret_id,
    )
    .await
    {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            return DeliveryAttemptOutcome::Failed {
                http_status: None,
                error: "webhook signing secret record not found".to_string(),
            };
        }
        Err(err) => {
            return DeliveryAttemptOutcome::Failed {
                http_status: None,
                error: format!("failed to decrypt webhook signing secret: {err}"),
            };
        }
    };

    let Ok(secret_str) = std::str::from_utf8(&secret_plaintext) else {
        return DeliveryAttemptOutcome::Failed {
            http_status: None,
            error: "decrypted webhook signing secret is not valid UTF-8".to_string(),
        };
    };

    let secret_bytes = match decode_signing_secret(secret_str) {
        Ok(bytes) => bytes,
        Err(err) => {
            return DeliveryAttemptOutcome::Failed {
                http_status: None,
                error: format!("invalid webhook signing secret: {err}"),
            };
        }
    };

    let body = match serde_json::to_string(payload_json) {
        Ok(s) => s,
        Err(err) => {
            return DeliveryAttemptOutcome::Failed {
                http_status: None,
                error: format!("failed to serialize webhook payload JSON: {err}"),
            };
        }
    };

    if body.len() >= MAX_WEBHOOK_PAYLOAD_BYTES {
        return DeliveryAttemptOutcome::Failed {
            http_status: None,
            error: format!(
                "webhook payload exceeds strict 20 KiB limit ({} bytes)",
                body.len()
            ),
        };
    }

    let timestamp_secs = Utc::now().timestamp();
    let signature = sign_v1(&secret_bytes, delivery_id, timestamp_secs, body.as_bytes());

    let builder = match http_client.request(reqwest::Method::POST, target_url) {
        Ok(req) => req
            .header(CONTENT_TYPE, "application/json")
            .header(HEADER_WEBHOOK_ID, delivery_id)
            .header(HEADER_WEBHOOK_TIMESTAMP, timestamp_secs.to_string())
            .header(HEADER_WEBHOOK_SIGNATURE, signature)
            .body(body),
        Err(OutboundHttpError::Ssrf(ssrf)) => {
            return DeliveryAttemptOutcome::Failed {
                http_status: None,
                error: format!("SSRF guard blocked outbound webhook target: {ssrf}"),
            };
        }
        Err(err) => {
            return DeliveryAttemptOutcome::Failed {
                http_status: None,
                error: format!("failed to prepare outbound webhook request: {err}"),
            };
        }
    };

    match http_client.execute(builder).await {
        Ok(resp) => {
            let status = resp.status();
            let code = i32::from(status.as_u16());
            if status.is_success() {
                DeliveryAttemptOutcome::Delivered { http_status: code }
            } else if status.is_redirection() {
                DeliveryAttemptOutcome::Failed {
                    http_status: Some(code),
                    error: format!(
                        "HTTP {code} redirect rejected (3xx redirects are never followed for outbound webhooks)"
                    ),
                }
            } else {
                DeliveryAttemptOutcome::Failed {
                    http_status: Some(code),
                    error: format!("webhook receiver returned HTTP {code}"),
                }
            }
        }
        Err(OutboundHttpError::Ssrf(ssrf)) => DeliveryAttemptOutcome::Failed {
            http_status: None,
            error: format!("SSRF guard blocked outbound webhook delivery: {ssrf}"),
        },
        Err(OutboundHttpError::Http(err)) => DeliveryAttemptOutcome::Failed {
            http_status: err.status().map(|s| i32::from(s.as_u16())),
            error: format!("outbound webhook HTTP delivery failed: {err}"),
        },
        Err(OutboundHttpError::Config(msg)) => DeliveryAttemptOutcome::Failed {
            http_status: None,
            error: format!("outbound webhook HTTP client error: {msg}"),
        },
    }
}

async fn enqueue_delivery(
    pool: &PgPool,
    webhook_id: Uuid,
    event_type: &str,
    payload: &Value,
    max_attempts: i32,
) -> Result<String, String> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|err| format!("failed to start webhook enqueue transaction: {err}"))?;
    let delivery_id =
        enqueue_delivery_tx(&mut tx, webhook_id, event_type, payload, max_attempts).await?;
    tx.commit()
        .await
        .map_err(|err| format!("failed to commit webhook delivery enqueue: {err}"))?;
    Ok(delivery_id)
}

async fn enqueue_delivery_tx(
    tx: &mut Transaction<'_, Postgres>,
    webhook_id: Uuid,
    event_type: &str,
    payload: &Value,
    max_attempts: i32,
) -> Result<String, String> {
    let delivery_id = generate_message_id();
    let attempts = if max_attempts > 0 {
        max_attempts
    } else {
        DEFAULT_WEBHOOK_MAX_ATTEMPTS
    };

    sqlx::query(
        "INSERT INTO webhook_deliveries
            (id, webhook_id, event_type, payload_json, status, attempt_count, max_attempts, next_retry_at)
         VALUES ($1, $2, $3, $4, 'pending', 0, $5, now())",
    )
    .bind(&delivery_id)
    .bind(webhook_id)
    .bind(event_type)
    .bind(payload)
    .bind(attempts)
    .execute(&mut **tx)
    .await
    .map_err(|err| format!("failed to insert webhook_deliveries row: {err}"))?;

    sqlx::query(
        "INSERT INTO jobs (job_type, payload, max_attempts)
         VALUES ($1, $2, $3)",
    )
    .bind(JOB_TYPE_DELIVER_WEBHOOK)
    .bind(json!({ "delivery_id": delivery_id }))
    .bind(attempts)
    .execute(&mut **tx)
    .await
    .map_err(|err| format!("failed to enqueue deliver_webhook job: {err}"))?;

    Ok(delivery_id)
}

async fn load_scope_open_counts(
    pool: &PgPool,
    project_id: Uuid,
    tracked_branch_id: Option<Uuid>,
    pr_number: Option<i32>,
    opened: u64,
    suppressed: u64,
) -> Result<WebhookAlertCounts, String> {
    let rows: Vec<ScopeCountRow> = if let Some(pr) = pr_number {
        sqlx::query_as(
            "SELECT pillar, severity, COUNT(*) AS cnt
             FROM alerts
             WHERE project_id = $1
               AND pr_number = $2
               AND tracked_branch_id IS NULL
               AND presence = 'open'
             GROUP BY pillar, severity",
        )
        .bind(project_id)
        .bind(pr)
        .fetch_all(pool)
        .await
    } else if let Some(branch_id) = tracked_branch_id {
        sqlx::query_as(
            "SELECT pillar, severity, COUNT(*) AS cnt
             FROM alerts
             WHERE project_id = $1
               AND tracked_branch_id = $2
               AND pr_number IS NULL
               AND presence = 'open'
             GROUP BY pillar, severity",
        )
        .bind(project_id)
        .bind(branch_id)
        .fetch_all(pool)
        .await
    } else {
        Ok(Vec::new())
    }
    .map_err(|err| format!("failed to aggregate webhook scope counts: {err}"))?;

    let mut counts = WebhookAlertCounts {
        total: 0,
        opened,
        suppressed,
        by_pillar: PillarCounts::default(),
        by_severity: SeverityCounts::default(),
    };

    for row in rows {
        let cnt = u64::try_from(row.cnt.max(0)).unwrap_or(0);
        counts.total += cnt;
        add_pillar_count(&mut counts.by_pillar, &row.pillar, cnt);
        add_severity_count(&mut counts.by_severity, &row.severity, cnt);
    }

    Ok(counts)
}

async fn load_scan_event_alerts(
    pool: &PgPool,
    scan_run_id: Uuid,
    event_types: &[&str],
) -> Result<Vec<AlertEventAlertRow>, String> {
    let types: Vec<String> = event_types.iter().map(|s| (*s).to_string()).collect();
    let mut rows: Vec<AlertEventAlertRow> = sqlx::query_as(
        "SELECT DISTINCT ON (a.id)
                a.id,
                a.rule_id,
                a.title,
                a.pillar,
                a.severity,
                a.file_path,
                a.start_line,
                a.suppression_source
         FROM alert_events ae
         JOIN alerts a ON a.id = ae.alert_id
         WHERE ae.scan_run_id = $1
           AND ae.event_type = ANY($2)
         ORDER BY a.id, ae.created_at DESC",
    )
    .bind(scan_run_id)
    .bind(&types)
    .fetch_all(pool)
    .await
    .map_err(|err| format!("failed to load scan event alerts for webhooks: {err}"))?;

    sort_alert_rows_by_severity_desc(&mut rows);
    Ok(rows)
}

async fn load_scope_top_open_alerts(
    pool: &PgPool,
    project_id: Uuid,
    tracked_branch_id: Option<Uuid>,
    pr_number: Option<i32>,
) -> Result<Vec<AlertEventAlertRow>, String> {
    let mut rows: Vec<AlertEventAlertRow> = if let Some(pr) = pr_number {
        sqlx::query_as(
            "SELECT id, rule_id, title, pillar, severity, file_path, start_line, suppression_source
             FROM alerts
             WHERE project_id = $1
               AND pr_number = $2
               AND tracked_branch_id IS NULL
               AND presence = 'open'
             ORDER BY created_at DESC, id DESC
             LIMIT $3",
        )
        .bind(project_id)
        .bind(pr)
        .bind(MAX_FALLBACK_BLOCKING_ALERTS)
        .fetch_all(pool)
        .await
    } else if let Some(branch_id) = tracked_branch_id {
        sqlx::query_as(
            "SELECT id, rule_id, title, pillar, severity, file_path, start_line, suppression_source
             FROM alerts
             WHERE project_id = $1
               AND tracked_branch_id = $2
               AND pr_number IS NULL
               AND presence = 'open'
             ORDER BY created_at DESC, id DESC
             LIMIT $3",
        )
        .bind(project_id)
        .bind(branch_id)
        .bind(MAX_FALLBACK_BLOCKING_ALERTS)
        .fetch_all(pool)
        .await
    } else {
        Ok(Vec::new())
    }
    .map_err(|err| format!("failed to load fallback blocking alerts for webhooks: {err}"))?;

    sort_alert_rows_by_severity_desc(&mut rows);
    Ok(rows)
}

fn to_compact_summaries(
    rows: &[AlertEventAlertRow],
    public_base_url: Option<&str>,
    org_slug: &str,
    project_slug: &str,
    include_suppression_source: bool,
) -> Vec<CompactAlertSummary> {
    rows.iter()
        .map(|row| CompactAlertSummary {
            id: row.id,
            rule_id: row.rule_id.clone(),
            title: row.title.clone(),
            pillar: row.pillar.clone(),
            severity: row.severity.clone(),
            file: row.file_path.clone(),
            line: row.start_line,
            suppression_source: if include_suppression_source {
                row.suppression_source.clone()
            } else {
                None
            },
            deep_link: build_alert_deep_link(public_base_url, org_slug, project_slug, row.id),
        })
        .collect()
}

fn build_scan_deep_link(
    public_base_url: Option<&str>,
    org_slug: &str,
    project_slug: &str,
    pr_number: Option<i32>,
    git_ref: Option<&str>,
) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query
        .append_pair("org", org_slug)
        .append_pair("project", project_slug);
    if let Some(pr) = pr_number {
        query.append_pair("pr", &pr.to_string());
    } else if let Some(git_ref) = git_ref {
        query.append_pair("ref", git_ref);
    }
    let path = format!("/?{}", query.finish());
    build_deep_link(public_base_url, &path)
}

fn build_alert_deep_link(
    public_base_url: Option<&str>,
    org_slug: &str,
    project_slug: &str,
    alert_id: Uuid,
) -> String {
    let path = format!("/?org={org_slug}&project={project_slug}&alert={alert_id}");
    build_deep_link(public_base_url, &path)
}

fn matches_min_severity(severity_raw: &str, min_severity: Option<QualityGateSeverity>) -> bool {
    let Some(min_sev) = min_severity else {
        return true;
    };
    QualityGateSeverity::from_str(severity_raw).is_ok_and(|actual| actual >= min_sev)
}

fn counts_from_summaries(
    summaries: &[CompactAlertSummary],
    opened: u64,
    suppressed: u64,
) -> WebhookAlertCounts {
    let mut counts = WebhookAlertCounts {
        total: summaries.len() as u64,
        opened,
        suppressed,
        by_pillar: PillarCounts::default(),
        by_severity: SeverityCounts::default(),
    };
    for s in summaries {
        add_pillar_count(&mut counts.by_pillar, &s.pillar, 1);
        add_severity_count(&mut counts.by_severity, &s.severity, 1);
    }
    counts
}

fn add_pillar_count(counts: &mut PillarCounts, pillar: &str, delta: u64) {
    match pillar {
        "sast" => counts.sast += delta,
        "sca" => counts.sca += delta,
        "secrets" => counts.secrets += delta,
        _ => {}
    }
}

fn add_severity_count(counts: &mut SeverityCounts, severity: &str, delta: u64) {
    match severity {
        "critical" => counts.critical += delta,
        "high" => counts.high += delta,
        "medium" => counts.medium += delta,
        "low" => counts.low += delta,
        "info" => counts.info += delta,
        _ => {}
    }
}

fn sort_alert_rows_by_severity_desc(rows: &mut [AlertEventAlertRow]) {
    rows.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.start_line.cmp(&b.start_line))
            .then_with(|| a.id.cmp(&b.id))
            .then(Ordering::Equal)
    });
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        "info" => 1,
        _ => 0,
    }
}

fn truncate_error(error: &str) -> String {
    error.chars().take(MAX_ERROR_CHARS).collect()
}
