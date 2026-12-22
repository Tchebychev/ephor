//! Asynchronous `ScanReport` / `SARIF 2.1.0` ingestion domain model and job orchestration.

pub mod correlator;
pub mod redaction;
pub mod sarif;

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::worker::JobRegistry;

/// Canonical PostgreSQL `jobs.job_type` key for asynchronous scan ingestion.
pub const JOB_TYPE_INGEST_SCAN: &str = "ingest_scan";

/// Default retry limit for `ingest_scan` background jobs.
pub const INGEST_SCAN_MAX_ATTEMPTS: i32 = 5;

/// Execution mode of an ingested `ScanRun` (`full`, `diff`, `staged`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScanRunMode {
    /// Full repository analysis (eligible for per-pillar `Fixed` transitions on `TrackedBranch`).
    Full,
    /// Git diff-only scan (never closes absent `TrackedBranch` alerts).
    Diff,
    /// Git staged-only scan (never closes absent `TrackedBranch` alerts).
    Staged,
}

impl ScanRunMode {
    /// Returns the canonical lowercase PostgreSQL text representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Diff => "diff",
            Self::Staged => "staged",
        }
    }
}

impl fmt::Display for ScanRunMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ScanRunMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "full" => Ok(Self::Full),
            "diff" => Ok(Self::Diff),
            "staged" => Ok(Self::Staged),
            other => Err(format!(
                "invalid scan mode '{other}' (expected full, diff, or staged)"
            )),
        }
    }
}

/// Wire format of an ingested scan payload (`ephor_json` or `sarif`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScanFormat {
    /// Canonical `ephor CLI` native `ScanReport` JSON (`schema_version = 1`).
    EphorJson,
    /// Static Analysis Results Interchange Format (`SARIF 2.1.0`).
    Sarif,
}

impl ScanFormat {
    /// Returns the canonical lowercase PostgreSQL text representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EphorJson => "ephor_json",
            Self::Sarif => "sarif",
        }
    }
}

impl fmt::Display for ScanFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ScanFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ephor_json" | "json" | "ephor" => Ok(Self::EphorJson),
            "sarif" | "sarif_json" | "sarif+json" => Ok(Self::Sarif),
            other => Err(format!(
                "invalid scan format '{other}' (expected ephor_json or sarif)"
            )),
        }
    }
}

/// Asynchronous processing lifecycle state of a `ScanRun`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScanRunStatus {
    /// Persisted and waiting for a PostgreSQL `SKIP LOCKED` worker.
    Queued,
    /// Currently claimed and being correlated by a worker.
    Processing,
    /// Correlation finished and `raw_payload` purged.
    Completed,
    /// Correlation failed (`raw_payload` retained up to 7 days for inspection).
    Failed,
}

impl ScanRunStatus {
    /// Returns the canonical lowercase PostgreSQL text representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Processing => "processing",
            Self::Completed => "completed",
            Self::Failed => "failed",
        }
    }
}

impl FromStr for ScanRunStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "queued" => Ok(Self::Queued),
            "processing" => Ok(Self::Processing),
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            other => Err(format!("invalid scan_run status '{other}'")),
        }
    }
}

/// Server-side Security Gate verdict for a `ScanRun`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum QualityGateStatus {
    /// Not yet evaluated (scan still queued or processing).
    Pending,
    /// No blocking active findings at or above the effective severity threshold.
    Pass,
    /// One or more blocking active findings at or above the effective severity threshold.
    Fail,
}

impl QualityGateStatus {
    /// Returns the canonical lowercase PostgreSQL text representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Pass => "pass",
            Self::Fail => "fail",
        }
    }
}

impl FromStr for QualityGateStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pending" => Ok(Self::Pending),
            "pass" => Ok(Self::Pass),
            "fail" => Ok(Self::Fail),
            other => Err(format!("invalid quality_gate_status '{other}'")),
        }
    }
}

/// Persistent presence state of an `Alert` on a `TrackedBranch` or PR delta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PresenceState {
    /// Currently detected as an active `Finding`.
    Open,
    /// Suppressed in Git via `ephor:ignore[...]` or `.ephor-baseline.json` (distinct from `Fixed`).
    SuppressedInCode,
    /// Confirmed absent on a `full` scan whose pillar engine reported `EngineStatus::Succeeded`.
    Fixed,
}

impl PresenceState {
    /// Returns the canonical lowercase PostgreSQL text representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::SuppressedInCode => "suppressed_in_code",
            Self::Fixed => "fixed",
        }
    }
}

impl FromStr for PresenceState {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "open" => Ok(Self::Open),
            "suppressed_in_code" => Ok(Self::SuppressedInCode),
            "fixed" => Ok(Self::Fixed),
            other => Err(format!("invalid alert presence state '{other}'")),
        }
    }
}

/// Canonical human disposition kind for a `(Project, Fingerprint)` `TriageDecision`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TriageDecisionKind {
    /// Confirmed false positive (no expiration).
    FalsePositive,
    /// Accepted business risk (optional `expires_at` returning the `Alert` to `open` on expiry).
    AcceptedRisk,
    /// Compensating control in place or revoked secret still present in Git history.
    Mitigated,
}

impl TriageDecisionKind {
    /// Returns the canonical lowercase PostgreSQL text representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FalsePositive => "false_positive",
            Self::AcceptedRisk => "accepted_risk",
            Self::Mitigated => "mitigated",
        }
    }
}

impl FromStr for TriageDecisionKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "false_positive" => Ok(Self::FalsePositive),
            "accepted_risk" => Ok(Self::AcceptedRisk),
            "mitigated" => Ok(Self::Mitigated),
            other => Err(format!("invalid triage decision kind '{other}'")),
        }
    }
}

/// Effective classification bucket shared by the Command Center UI and Security Gate evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EffectiveAlertBucket {
    /// Active, untriaged, unsuppressed `Alert` (blocks Security Gate if severity >= threshold).
    Open,
    /// Suppressed in Git (`ephor:ignore[...]` / baseline) and not triaged in UI.
    Suppressed,
    /// Active `TriageDecision` exists for `(Project, Fingerprint)`.
    Triaged,
    /// Confirmed `Fixed`.
    Fixed,
}

/// Computes the canonical [`EffectiveAlertBucket`] from an `Alert`'s [`PresenceState`] and
/// active (non-expired) [`TriageDecisionKind`], matching the validated UI prototype contract.
pub const fn effective_bucket(
    presence: PresenceState,
    active_triage: Option<TriageDecisionKind>,
) -> EffectiveAlertBucket {
    match presence {
        PresenceState::Fixed => EffectiveAlertBucket::Fixed,
        PresenceState::Open | PresenceState::SuppressedInCode => {
            if active_triage.is_some() {
                EffectiveAlertBucket::Triaged
            } else if matches!(presence, PresenceState::SuppressedInCode) {
                EffectiveAlertBucket::Suppressed
            } else {
                EffectiveAlertBucket::Open
            }
        }
    }
}

/// Structured event emitted after a `ScanRun` finishes correlation so downstream SCM feedback
/// (`#61`/`#62`) and outbound webhooks (`#63`) can plug in cleanly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanCompletedEvent {
    /// Completed scan run identifier.
    pub scan_run_id: Uuid,
    /// Owning organization identifier.
    pub organization_id: Uuid,
    /// Owning project identifier.
    pub project_id: Uuid,
    /// Pull Request / Merge Request number when this scan was a PR/MR delta.
    pub pr_number: Option<i32>,
    /// `true` when this `ScanRun` originated from a server-side `ScanJob` (`source = 'server_scanner'`).
    pub is_server_scan: bool,
    /// Final server Security Gate verdict.
    pub quality_gate_status: QualityGateStatus,
    /// Number of newly opened alerts recorded during this scan.
    pub alerts_opened: usize,
    /// Number of newly recorded `SuppressedInCode` transitions during this scan.
    pub alerts_suppressed: usize,
}

/// Boxed future returned by [`PostScanHook`].
pub type PostScanHookFuture = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'static>>;

/// Extension hook invoked after a `ScanRun` completes correlation (extension point for `#61`/`#62`/`#63`).
pub trait PostScanHook: fmt::Debug + Send + Sync + 'static {
    /// Called after `scan_run` commits in PostgreSQL with `status = 'completed'`.
    fn on_scan_completed(&self, pool: PgPool, event: ScanCompletedEvent) -> PostScanHookFuture;
}

/// Default no-op [`PostScanHook`] used until SCM feedback and webhook dispatch hooks are mounted.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopPostScanHook;

impl PostScanHook for NoopPostScanHook {
    fn on_scan_completed(&self, _pool: PgPool, _event: ScanCompletedEvent) -> PostScanHookFuture {
        Box::pin(async { Ok(()) })
    }
}

/// Composes multiple [`PostScanHook`] implementations so independent integrations (GitHub, GitLab,
/// outbound webhooks) run after each completed `ScanRun` without colliding.
#[derive(Debug, Default, Clone)]
pub struct CompositePostScanHook {
    hooks: Vec<Arc<dyn PostScanHook>>,
}

impl CompositePostScanHook {
    /// Creates a composite hook from an ordered list of [`PostScanHook`] implementations.
    pub fn new(hooks: Vec<Arc<dyn PostScanHook>>) -> Self {
        Self { hooks }
    }
}

impl PostScanHook for CompositePostScanHook {
    fn on_scan_completed(&self, pool: PgPool, event: ScanCompletedEvent) -> PostScanHookFuture {
        let hooks = self.hooks.clone();
        Box::pin(async move {
            let mut errors = Vec::new();
            for hook in hooks {
                if let Err(err) = hook.on_scan_completed(pool.clone(), event.clone()).await {
                    errors.push(err);
                }
            }
            if errors.is_empty() {
                Ok(())
            } else {
                Err(errors.join("; "))
            }
        })
    }
}

/// Registers the built-in `ingest_scan` worker handler using [`NoopPostScanHook`].
pub fn register_ingestion_handlers(registry: &mut JobRegistry) {
    register_ingestion_handlers_with_hook(registry, Arc::new(NoopPostScanHook));
}

/// Registers the built-in `ingest_scan` worker handler with a custom [`PostScanHook`].
pub fn register_ingestion_handlers_with_hook(
    registry: &mut JobRegistry,
    hook: Arc<dyn PostScanHook>,
) {
    registry.register(JOB_TYPE_INGEST_SCAN, move |pool, job| {
        correlator::process_ingest_scan_job(pool, job, Arc::clone(&hook))
    });
}
