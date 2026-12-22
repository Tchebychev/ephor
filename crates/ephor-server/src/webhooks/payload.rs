//! Safe summary payload builder (< 20 KiB strictly enforced, zero code snippets or raw secrets).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::ingestion::redaction::scrub_text_for_secrets;
use crate::webhooks::MAX_WEBHOOK_PAYLOAD_BYTES;

const MAX_SHORT_FIELD_CHARS: usize = 128;
const MAX_TITLE_CHARS: usize = 180;
const MAX_PATH_CHARS: usize = 256;
const MAX_REASON_CHARS: usize = 300;
const MAX_LINK_CHARS: usize = 512;

/// Compact organization metadata included in safe webhook payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookOrgRef {
    /// Organization identifier.
    pub id: Uuid,
    /// Organization slug.
    pub slug: String,
    /// Organization display name.
    pub name: String,
}

/// Compact project metadata included in safe webhook payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookProjectRef {
    /// Project identifier.
    pub id: Uuid,
    /// Project slug.
    pub slug: String,
    /// Project display name.
    pub name: String,
}

/// Compact scan run metadata included in scan-triggered webhook payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookScanRef {
    /// Completed `ScanRun` identifier.
    pub scan_run_id: Uuid,
    /// Git branch or ref name.
    pub ref_name: String,
    /// Git commit SHA.
    pub commit_sha: String,
    /// Optional Pull Request / Merge Request number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<i32>,
    /// Execution mode (`full`, `diff`, `staged`).
    pub mode: String,
    /// Security Gate verdict (`pass`, `fail`, `pending`).
    pub quality_gate_status: String,
    /// Deep link to the `ephor Server` Console view for this scan/project.
    pub deep_link: String,
}

/// Aggregated counts by pillar and severity.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookAlertCounts {
    /// Total alerts in scope.
    pub total: u64,
    /// Newly opened/reopened alerts in this scan.
    pub opened: u64,
    /// Newly suppressed-in-code alerts in this scan.
    pub suppressed: u64,
    /// Breakdown by `AppSec` pillar (`sast`, `sca`, `secrets`).
    pub by_pillar: PillarCounts,
    /// Breakdown by severity (`critical`, `high`, `medium`, `low`, `info`).
    pub by_severity: SeverityCounts,
}

/// Alert counts broken down by pillar.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PillarCounts {
    /// SAST finding count.
    pub sast: u64,
    /// SCA finding count.
    pub sca: u64,
    /// Secret detection finding count.
    pub secrets: u64,
}

/// Alert counts broken down by severity.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityCounts {
    /// Critical findings.
    pub critical: u64,
    /// High findings.
    pub high: u64,
    /// Medium findings.
    pub medium: u64,
    /// Low findings.
    pub low: u64,
    /// Info findings.
    pub info: u64,
}

/// Compact, snippet-free, secret-free summary of a single `Alert`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactAlertSummary {
    /// Alert identifier.
    pub id: Uuid,
    /// Detector rule identifier.
    pub rule_id: String,
    /// Sanitized finding title (never contains raw secret tokens).
    pub title: String,
    /// Pillar (`sast`, `sca`, `secrets`).
    pub pillar: String,
    /// Severity (`critical`, `high`, `medium`, `low`, `info`).
    pub severity: String,
    /// Repository-relative file path.
    pub file: String,
    /// 1-based starting line number.
    pub line: i32,
    /// Optional code suppression mechanism (`inline`, `legacy_inline`, `baseline`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suppression_source: Option<String>,
    /// Deep link to the `Alert` in `ephor Server`.
    pub deep_link: String,
}

/// Input parameters for constructing a scan-scoped safe summary payload.
#[derive(Debug, Clone)]
pub struct ScanWebhookPayloadInput {
    /// Canonical event type (`scan.completed`, `quality_gate.failed`, `alert.opened`, `suppression.added`).
    pub event_type: String,
    /// Event timestamp (UTC).
    pub timestamp: DateTime<Utc>,
    /// Organization metadata.
    pub organization: WebhookOrgRef,
    /// Project metadata.
    pub project: WebhookProjectRef,
    /// Scan run metadata.
    pub scan: WebhookScanRef,
    /// Aggregated counts.
    pub counts: WebhookAlertCounts,
    /// Candidate compact alert summaries (automatically scrubbed and bounded to fit < 20 KiB).
    pub alerts: Vec<CompactAlertSummary>,
}

/// Input parameters for constructing an `alert.triaged` safe summary payload.
#[derive(Debug, Clone)]
pub struct AlertTriagedPayloadInput {
    /// Event timestamp (UTC).
    pub timestamp: DateTime<Utc>,
    /// Organization metadata.
    pub organization: WebhookOrgRef,
    /// Project metadata.
    pub project: WebhookProjectRef,
    /// Compact alert summary.
    pub alert: CompactAlertSummary,
    /// Triage disposition (`false_positive`, `accepted_risk`, `mitigated`).
    pub decision: String,
    /// Actor label (e.g. email).
    pub actor: String,
    /// Sanitized human triage rationale.
    pub reason: String,
    /// Optional expiration timestamp for `accepted_risk`.
    pub expires_at: Option<DateTime<Utc>>,
    /// Number of alerts across branches/PRs affected by this `(Project, Fingerprint)` triage decision.
    pub affected_alerts: usize,
}

/// Builds a deep link into the `ephor Server` Web Console (uses `public_base_url` if configured).
pub fn build_deep_link(public_base_url: Option<&str>, path_and_query: &str) -> String {
    let suffix = if path_and_query.starts_with('/') {
        path_and_query.to_string()
    } else {
        format!("/{path_and_query}")
    };
    match public_base_url
        .map(str::trim)
        .filter(|base| !base.is_empty())
    {
        Some(base) => format!("{}{suffix}", base.trim_end_matches('/')),
        None => suffix,
    }
}

/// Builds a bounded (< 20 KiB), snippet-free, secret-free JSON payload for scan-related events.
pub fn build_scan_event_payload(input: ScanWebhookPayloadInput) -> Value {
    let org = sanitize_org_ref(&input.organization);
    let project = sanitize_project_ref(&input.project);
    let scan = sanitize_scan_ref(&input.scan);
    let sanitized_alerts: Vec<CompactAlertSummary> = input
        .alerts
        .into_iter()
        .map(sanitize_compact_alert)
        .collect();
    let total_matching_alerts = sanitized_alerts.len();

    let render = |keep: usize, truncated: bool| -> Value {
        json!({
            "type": &input.event_type,
            "timestamp": input.timestamp,
            "data": {
                "organization": &org,
                "project": &project,
                "scan": &scan,
                "counts": &input.counts,
                "alerts": &sanitized_alerts[..keep],
                "total_matching_alerts": total_matching_alerts,
                "alerts_truncated": truncated,
            }
        })
    };

    let full = render(sanitized_alerts.len(), false);
    if serialized_len(&full) < MAX_WEBHOOK_PAYLOAD_BYTES {
        return full;
    }

    // Binary search for the maximum number of compact alert summaries that strictly fits < 20 KiB.
    let mut lo = 0usize;
    let mut hi = sanitized_alerts.len();
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        let candidate = render(mid, true);
        if serialized_len(&candidate) < MAX_WEBHOOK_PAYLOAD_BYTES {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }

    let bounded = render(lo, true);
    debug_assert!(serialized_len(&bounded) < MAX_WEBHOOK_PAYLOAD_BYTES);
    bounded
}

/// Builds a bounded (< 20 KiB), snippet-free, secret-free JSON payload for `alert.triaged`.
pub fn build_alert_triaged_payload(input: AlertTriagedPayloadInput) -> Value {
    let org = sanitize_org_ref(&input.organization);
    let project = sanitize_project_ref(&input.project);
    let alert = sanitize_compact_alert(input.alert);
    let actor = sanitize_bounded_text(&input.actor, MAX_SHORT_FIELD_CHARS);
    let reason = sanitize_bounded_text(&input.reason, MAX_REASON_CHARS);

    let payload = json!({
        "type": "alert.triaged",
        "timestamp": input.timestamp,
        "data": {
            "organization": org,
            "project": project,
            "alert": alert,
            "triage": {
                "decision": input.decision,
                "actor": actor,
                "reason": reason,
                "expires_at": input.expires_at,
                "affected_alerts": input.affected_alerts,
            }
        }
    });
    debug_assert!(serialized_len(&payload) < MAX_WEBHOOK_PAYLOAD_BYTES);
    payload
}

/// Builds a bounded (< 20 KiB) safe JSON payload for `webhook.test`.
pub fn build_test_event_payload(
    timestamp: DateTime<Utc>,
    organization: &WebhookOrgRef,
    webhook_id: Uuid,
    webhook_name: &str,
) -> Value {
    let org = sanitize_org_ref(organization);
    let safe_name = sanitize_bounded_text(webhook_name, MAX_SHORT_FIELD_CHARS);
    let payload = json!({
        "type": "webhook.test",
        "timestamp": timestamp,
        "data": {
            "organization": org,
            "webhook_id": webhook_id,
            "webhook_name": safe_name,
            "message": "Standard Webhooks v1.0.0 test delivery from ephor Server",
        }
    });
    debug_assert!(serialized_len(&payload) < MAX_WEBHOOK_PAYLOAD_BYTES);
    payload
}

fn sanitize_org_ref(org: &WebhookOrgRef) -> WebhookOrgRef {
    WebhookOrgRef {
        id: org.id,
        slug: sanitize_bounded_text(&org.slug, MAX_SHORT_FIELD_CHARS),
        name: sanitize_bounded_text(&org.name, MAX_SHORT_FIELD_CHARS),
    }
}

fn sanitize_project_ref(project: &WebhookProjectRef) -> WebhookProjectRef {
    WebhookProjectRef {
        id: project.id,
        slug: sanitize_bounded_text(&project.slug, MAX_SHORT_FIELD_CHARS),
        name: sanitize_bounded_text(&project.name, MAX_SHORT_FIELD_CHARS),
    }
}

fn sanitize_scan_ref(scan: &WebhookScanRef) -> WebhookScanRef {
    WebhookScanRef {
        scan_run_id: scan.scan_run_id,
        ref_name: sanitize_bounded_text(&scan.ref_name, MAX_SHORT_FIELD_CHARS),
        commit_sha: sanitize_bounded_text(&scan.commit_sha, MAX_SHORT_FIELD_CHARS),
        pr_number: scan.pr_number,
        mode: sanitize_bounded_text(&scan.mode, 32),
        quality_gate_status: sanitize_bounded_text(&scan.quality_gate_status, 32),
        deep_link: sanitize_bounded_text(&scan.deep_link, MAX_LINK_CHARS),
    }
}

fn sanitize_compact_alert(alert: CompactAlertSummary) -> CompactAlertSummary {
    CompactAlertSummary {
        id: alert.id,
        rule_id: sanitize_bounded_text(&alert.rule_id, MAX_SHORT_FIELD_CHARS),
        title: sanitize_bounded_text(&alert.title, MAX_TITLE_CHARS),
        pillar: sanitize_bounded_text(&alert.pillar, 32),
        severity: sanitize_bounded_text(&alert.severity, 32),
        file: sanitize_bounded_text(&alert.file, MAX_PATH_CHARS),
        line: alert.line,
        suppression_source: alert
            .suppression_source
            .map(|s| sanitize_bounded_text(&s, 32)),
        deep_link: sanitize_bounded_text(&alert.deep_link, MAX_LINK_CHARS),
    }
}

fn sanitize_bounded_text(raw: &str, max_chars: usize) -> String {
    let scrubbed = scrub_text_for_secrets(raw.trim());
    let mut chars = scrubbed.chars();
    let truncated: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() && max_chars > 3 {
        let head: String = truncated.chars().take(max_chars - 1).collect();
        format!("{head}…")
    } else {
        truncated
    }
}

fn serialized_len(value: &Value) -> usize {
    serde_json::to_string(value).map_or(usize::MAX, |s| s.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huge_alert_batch_is_strictly_bounded_under_20_kib_and_scrubs_secrets() {
        let fake_aws_key = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        let alerts: Vec<CompactAlertSummary> = (0..500)
            .map(|i| CompactAlertSummary {
                id: Uuid::new_v4(),
                rule_id: format!("secrets.aws.access-key.{i}"),
                title: format!("Hardcoded credential {fake_aws_key} detected in config #{i}"),
                pillar: "secrets".to_string(),
                severity: "critical".to_string(),
                file: format!("services/payments/module_{i}/config.rs"),
                line: i + 1,
                suppression_source: None,
                deep_link: build_deep_link(
                    Some("https://ephor.example.internal"),
                    &format!("/?org=default&project=payments&alert={i}"),
                ),
            })
            .collect();

        let payload = build_scan_event_payload(ScanWebhookPayloadInput {
            event_type: "alert.opened".to_string(),
            timestamp: Utc::now(),
            organization: WebhookOrgRef {
                id: Uuid::new_v4(),
                slug: "default".to_string(),
                name: "Default Organization".to_string(),
            },
            project: WebhookProjectRef {
                id: Uuid::new_v4(),
                slug: "payments".to_string(),
                name: "Payments API".to_string(),
            },
            scan: WebhookScanRef {
                scan_run_id: Uuid::new_v4(),
                ref_name: "main".to_string(),
                commit_sha: "abcdef1234567890".to_string(),
                pr_number: None,
                mode: "full".to_string(),
                quality_gate_status: "fail".to_string(),
                deep_link: build_deep_link(
                    Some("https://ephor.example.internal"),
                    "/?org=default&project=payments",
                ),
            },
            counts: WebhookAlertCounts {
                total: 500,
                opened: 500,
                suppressed: 0,
                by_pillar: PillarCounts {
                    sast: 0,
                    sca: 0,
                    secrets: 500,
                },
                by_severity: SeverityCounts {
                    critical: 500,
                    high: 0,
                    medium: 0,
                    low: 0,
                    info: 0,
                },
            },
            alerts,
        });

        let raw = serde_json::to_string(&payload).expect("valid JSON");
        assert!(
            raw.len() < MAX_WEBHOOK_PAYLOAD_BYTES,
            "payload must be strictly < 20 KiB, got {} bytes",
            raw.len()
        );
        assert_eq!(payload["type"], "alert.opened");
        assert_eq!(payload["data"]["alerts_truncated"], true);
        assert_eq!(payload["data"]["total_matching_alerts"], 500);
        assert!(!raw.contains(&fake_aws_key), "raw secret must never appear");
        assert!(
            !raw.contains("\"snippet\""),
            "snippet field must never exist"
        );
    }
}
