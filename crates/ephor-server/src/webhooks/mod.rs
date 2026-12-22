//! Standard Webhooks v1.0.0 outbound delivery engine, safe payload builder, and dead-letter queue.

pub mod delivery;
pub mod payload;
pub mod signing;

pub use delivery::{
    register_webhook_handlers, AlertTriagedWebhookEvent, WebhookDeliveryContext,
    WebhookPostScanHook,
};

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::rbac::QualityGateSeverity;

/// Canonical PostgreSQL `jobs.job_type` key for asynchronous outbound webhook delivery.
pub const JOB_TYPE_DELIVER_WEBHOOK: &str = "deliver_webhook";

/// `encrypted_secrets.purpose` value for outbound webhook signing secrets (`whsec_...`).
pub const WEBHOOK_SECRET_PURPOSE: &str = "outbound_webhook_signing_secret";

/// Default maximum delivery attempts before a webhook delivery moves to `dead_letter`.
pub const DEFAULT_WEBHOOK_MAX_ATTEMPTS: i32 = 5;

/// Strict upper bound (exclusive) in bytes for serialized outbound webhook JSON payloads (< 20 KiB).
pub const MAX_WEBHOOK_PAYLOAD_BYTES: usize = 20 * 1024;

/// Subscribable outbound webhook event types in V1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
pub enum WebhookEventType {
    /// Emitted whenever a `ScanRun` completes correlation.
    #[serde(rename = "scan.completed")]
    ScanCompleted,
    /// Emitted when a `ScanRun` finishes with `quality_gate_status = fail`.
    #[serde(rename = "quality_gate.failed")]
    QualityGateFailed,
    /// Emitted when new or reopened `Alert`s are recorded (filtered by `min_severity`).
    #[serde(rename = "alert.opened")]
    AlertOpened,
    /// Emitted when an `Alert` receives a collaborative `TriageDecision`.
    #[serde(rename = "alert.triaged")]
    AlertTriaged,
    /// Emitted when a scan introduces new `SuppressedInCode` transitions (`ephor:ignore` / baseline).
    #[serde(rename = "suppression.added")]
    SuppressionAdded,
}

impl WebhookEventType {
    /// All subscribable V1 event types in canonical order.
    pub const ALL: [Self; 5] = [
        Self::ScanCompleted,
        Self::QualityGateFailed,
        Self::AlertOpened,
        Self::AlertTriaged,
        Self::SuppressionAdded,
    ];

    /// Returns the canonical wire and database event name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ScanCompleted => "scan.completed",
            Self::QualityGateFailed => "quality_gate.failed",
            Self::AlertOpened => "alert.opened",
            Self::AlertTriaged => "alert.triaged",
            Self::SuppressionAdded => "suppression.added",
        }
    }
}

impl fmt::Display for WebhookEventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WebhookEventType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "scan.completed" => Ok(Self::ScanCompleted),
            "quality_gate.failed" => Ok(Self::QualityGateFailed),
            "alert.opened" => Ok(Self::AlertOpened),
            "alert.triaged" => Ok(Self::AlertTriaged),
            "suppression.added" => Ok(Self::SuppressionAdded),
            other => Err(format!(
                "invalid webhook event type '{other}' (expected scan.completed, quality_gate.failed, alert.opened, alert.triaged, or suppression.added)"
            )),
        }
    }
}

/// Lifecycle state of an outbound webhook delivery attempt sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WebhookDeliveryStatus {
    /// Waiting for initial delivery or scheduled exponential-backoff retry.
    Pending,
    /// Receiver returned an HTTP `2xx` status code.
    Delivered,
    /// Exhausted `max_attempts` (or single-attempt test failed); available for manual replay.
    DeadLetter,
}

impl WebhookDeliveryStatus {
    /// Returns the canonical PostgreSQL status string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Delivered => "delivered",
            Self::DeadLetter => "dead_letter",
        }
    }
}

impl fmt::Display for WebhookDeliveryStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WebhookDeliveryStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pending" => Ok(Self::Pending),
            "delivered" => Ok(Self::Delivered),
            "dead_letter" => Ok(Self::DeadLetter),
            other => Err(format!(
                "invalid webhook delivery status '{other}' (expected pending, delivered, or dead_letter)"
            )),
        }
    }
}

/// Non-secret metadata for a configured outbound webhook endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct OutboundWebhookResponse {
    /// Unique webhook configuration identifier.
    pub id: Uuid,
    /// Owning organization identifier.
    pub organization_id: Uuid,
    /// Optional project scope (`None` means organization-wide).
    pub project_id: Option<Uuid>,
    /// Optional scoped project slug when `project_id` is set.
    pub project_slug: Option<String>,
    /// Human-readable display name.
    pub name: String,
    /// Destination HTTPS/HTTP endpoint URL.
    pub target_url: String,
    /// Subscribed event types.
    pub subscribed_events: Vec<WebhookEventType>,
    /// Optional minimum severity threshold applied to `alert.opened` notifications.
    pub min_severity: Option<QualityGateSeverity>,
    /// Whether automatic deliveries are active.
    pub enabled: bool,
    /// Number of currently `pending` deliveries for this webhook.
    pub pending_deliveries: i64,
    /// Number of currently `dead_letter` deliveries for this webhook.
    pub dead_letter_deliveries: i64,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

/// One-time creation response exposing `signing_secret` (`whsec_...`) ONLY at creation time.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CreatedOutboundWebhookResponse {
    /// Persisted outbound webhook metadata.
    pub webhook: OutboundWebhookResponse,
    /// Standard Webhooks v1.0.0 signing secret (`whsec_...`), shown ONCE and encrypted AEAD at rest.
    pub signing_secret: String,
}

impl fmt::Debug for CreatedOutboundWebhookResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedOutboundWebhookResponse")
            .field("webhook", &self.webhook)
            .field("signing_secret", &"[REDACTED]")
            .finish()
    }
}

/// Update response optionally exposing a newly rotated `signing_secret` (`whsec_...`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct UpdatedOutboundWebhookResponse {
    /// Updated outbound webhook metadata.
    pub webhook: OutboundWebhookResponse,
    /// Newly generated or replaced signing secret (`whsec_...`) if rotated; `None` if unchanged.
    pub signing_secret: Option<String>,
}

impl fmt::Debug for UpdatedOutboundWebhookResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdatedOutboundWebhookResponse")
            .field("webhook", &self.webhook)
            .field(
                "signing_secret",
                &self.signing_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Persisted outbound webhook delivery record and attempt status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct WebhookDeliveryResponse {
    /// Standard Webhooks `webhook-id` (`msg_<uuid>`).
    pub id: String,
    /// Owning outbound webhook identifier.
    pub webhook_id: Uuid,
    /// Event type (`scan.completed`, `quality_gate.failed`, `alert.opened`, `alert.triaged`, `suppression.added`, or `webhook.test`).
    pub event_type: String,
    /// Safe summary JSON payload (< 20 KiB, zero snippets or raw secrets).
    pub payload_json: Value,
    /// Current delivery lifecycle state (`pending`, `delivered`, or `dead_letter`).
    pub status: WebhookDeliveryStatus,
    /// Total number of delivery attempts performed so far.
    pub attempt_count: i32,
    /// Maximum attempts configured before entering `dead_letter`.
    pub max_attempts: i32,
    /// Last HTTP response status code received from the target endpoint, if any.
    pub last_http_status: Option<i32>,
    /// Last recorded delivery or SSRF error summary, if any.
    pub last_error: Option<String>,
    /// Next scheduled retry timestamp when `status == pending`.
    pub next_retry_at: Option<DateTime<Utc>>,
    /// Timestamp when the receiver acknowledged delivery with HTTP `2xx`.
    pub delivered_at: Option<DateTime<Utc>>,
    /// Delivery creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
}

/// Paginated list of deliveries for an outbound webhook with per-status counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct WebhookDeliveryListResponse {
    /// Delivery records ordered newest-first.
    pub items: Vec<WebhookDeliveryResponse>,
    /// Total deliveries matching the active status filter.
    pub total: i64,
    /// Total `pending` deliveries across this webhook.
    pub pending_count: i64,
    /// Total `delivered` deliveries across this webhook.
    pub delivered_count: i64,
    /// Total `dead_letter` deliveries across this webhook.
    pub dead_letter_count: i64,
}
