//! Opt-in server-side scanning (`ScanJob`, isolated `--role scanner` worker, hardened ephemeral
//! Git fetch, and unified `ScanRun` ingestion; ADR 0008).

pub mod git_fetch;
pub mod logs;
pub mod osv_sync;
pub mod runner;
pub mod safe_config;
pub mod schedule;

use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ephor_core::dependencies::DependencyGraph;
use ephor_core::model::Pillar;
use ephor_core::scanner::Scanner as CoreScanner;
use ephor_engines::sast::opengrep::OpenGrepAdapter;
use ephor_engines::sca::osv::OsvAdapter;
use ephor_engines::secrets::native::scanner::NativeSecretsScanner;
use ephor_toolchain::manifest::ToolId;
use ephor_toolchain::resolver::ToolchainResolver;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::config::{
    ServerConfig, DEFAULT_SCANNER_CONCURRENCY, DEFAULT_SCANNER_HEARTBEAT_SECS,
    DEFAULT_SCANNER_MAX_WORKSPACE_BYTES, DEFAULT_SCANNER_TIMEOUT_SECS,
};
use crate::crypto::KeyRing;
use crate::error::{ApiError, ApiResult, ServerError, ServerResult};
use crate::git_refs::{GitRefKind, GitReference};
use crate::integrations::github::GitHubRuntime;
use crate::net::OutboundHttpConfig;
use crate::worker::{enqueue_job_in_queue_tx, JOB_QUEUE_SCANNER};

/// Canonical `jobs.job_type` key consumed exclusively by `--role scanner`.
pub const JOB_TYPE_EXECUTE_SCAN_JOB: &str = "execute_scan_job";

/// Maximum PostgreSQL queue attempts for `execute_scan_job` (reclaims crashed pods).
pub const EXECUTE_SCAN_JOB_MAX_ATTEMPTS: i32 = 3;

/// Lifecycle state of a server-initiated `ScanJob`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScanJobStatus {
    /// Enqueued and waiting for an available `--role scanner` worker slot.
    Queued,
    /// Currently being fetched and analyzed by a `--role scanner` worker.
    Running,
    /// Completed and submitted as a full `ScanRun` for correlation.
    Succeeded,
    /// Execution failed (SCM error, quota exceeded, timeout, or engine error).
    Failed,
    /// Cancelled before completion by an authorized user.
    Cancelled,
}

impl ScanJobStatus {
    /// Returns the canonical lowercase PostgreSQL text representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

impl fmt::Display for ScanJobStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ScanJobStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "queued" => Ok(Self::Queued),
            "running" => Ok(Self::Running),
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            "cancelled" => Ok(Self::Cancelled),
            other => Err(format!("invalid scan_job status '{other}'")),
        }
    }
}

/// Trigger source that initiated a `ScanJob`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScanJobTrigger {
    /// Manually triggered via API or Web Console ("Lancer l’analyse").
    Manual,
    /// Triggered automatically by a periodic cron `ScanSchedule`.
    Schedule,
    /// Triggered after a private or public SCM import when an initial scan was requested.
    Import,
}

impl ScanJobTrigger {
    /// Returns the canonical lowercase PostgreSQL text representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Schedule => "schedule",
            Self::Import => "import",
        }
    }
}

impl FromStr for ScanJobTrigger {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "manual" => Ok(Self::Manual),
            "schedule" => Ok(Self::Schedule),
            "import" => Ok(Self::Import),
            other => Err(format!("invalid scan_job trigger_kind '{other}'")),
        }
    }
}

/// Raw PostgreSQL row from `scan_jobs`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ScanJobRow {
    /// Unique `ScanJob` identifier.
    pub id: Uuid,
    /// Owning organization identifier.
    pub organization_id: Uuid,
    /// Target `Project` identifier.
    pub project_id: Uuid,
    /// Optional `ScanSchedule` identifier when triggered by a schedule.
    pub schedule_id: Option<Uuid>,
    /// Trigger kind (`manual`, `schedule`, `import`).
    pub trigger_kind: String,
    /// Git reference kind (`branch` or `tag`).
    pub ref_kind: GitRefKind,
    /// Short Git reference name (without `refs/heads/` or `refs/tags/`).
    pub ref_short_name: String,
    /// Requested analysis pillars (`sast`, `sca`, `secrets`).
    pub requested_pillars: Vec<String>,
    /// Current lifecycle state (`queued`, `running`, `succeeded`, `failed`, `cancelled`).
    pub status: String,
    /// Optional user UUID that requested this job.
    pub requested_by: Option<Uuid>,
    /// Resolved 40-character Git commit SHA analyzed by the `Scanner`.
    pub resolved_commit_sha: Option<String>,
    /// Resulting `ScanRun` UUID created on success.
    pub scan_run_id: Option<Uuid>,
    /// Timestamp when cancellation was requested (if any).
    pub cancel_requested_at: Option<DateTime<Utc>>,
    /// Sanitized failure diagnostic message (never contains secrets).
    pub error_message: Option<String>,
    /// Execution start timestamp (UTC).
    pub started_at: Option<DateTime<Utc>>,
    /// Execution completion timestamp (UTC).
    pub finished_at: Option<DateTime<Utc>>,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

/// Public API representation of a `ScanJob`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ScanJobResponse {
    /// Unique `ScanJob` identifier.
    pub id: Uuid,
    /// Owning organization identifier.
    pub organization_id: Uuid,
    /// Target `Project` identifier.
    pub project_id: Uuid,
    /// Optional originating `ScanSchedule` identifier.
    pub schedule_id: Option<Uuid>,
    /// Trigger source (`manual`, `schedule`, `import`).
    pub trigger_kind: ScanJobTrigger,
    /// Target Git reference kind (`branch` or `tag`).
    pub ref_kind: GitRefKind,
    /// Target short Git reference name.
    pub ref_short_name: String,
    /// Full canonical Git reference (`refs/heads/...` or `refs/tags/...`).
    pub git_ref: String,
    /// Pillars requested by the server (`sast`, `sca`, `secrets`).
    pub requested_pillars: Vec<String>,
    /// Current lifecycle status.
    pub status: ScanJobStatus,
    /// Optional user UUID that initiated the job.
    pub requested_by: Option<Uuid>,
    /// Resolved Git commit SHA once fetched.
    pub resolved_commit_sha: Option<String>,
    /// Linked `ScanRun` identifier once submitted for correlation.
    pub scan_run_id: Option<Uuid>,
    /// Timestamp when cancellation was requested.
    pub cancel_requested_at: Option<DateTime<Utc>>,
    /// Sanitized failure explanation when `status == failed`.
    pub error_message: Option<String>,
    /// Execution start timestamp (UTC).
    pub started_at: Option<DateTime<Utc>>,
    /// Execution completion timestamp (UTC).
    pub finished_at: Option<DateTime<Utc>>,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last update timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

impl TryFrom<ScanJobRow> for ScanJobResponse {
    type Error = ApiError;

    fn try_from(row: ScanJobRow) -> Result<Self, Self::Error> {
        let trigger_kind =
            ScanJobTrigger::from_str(&row.trigger_kind).map_err(ApiError::internal)?;
        let status = ScanJobStatus::from_str(&row.status).map_err(ApiError::internal)?;
        let git_ref = row.ref_kind.qualify(&row.ref_short_name);
        Ok(Self {
            id: row.id,
            organization_id: row.organization_id,
            project_id: row.project_id,
            schedule_id: row.schedule_id,
            trigger_kind,
            ref_kind: row.ref_kind,
            ref_short_name: row.ref_short_name,
            git_ref,
            requested_pillars: row.requested_pillars,
            status,
            requested_by: row.requested_by,
            resolved_commit_sha: row.resolved_commit_sha,
            scan_run_id: row.scan_run_id,
            cancel_requested_at: row.cancel_requested_at,
            error_message: row.error_message,
            started_at: row.started_at,
            finished_at: row.finished_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

/// Runtime settings controlling a `--role scanner` worker loop.
#[derive(Debug, Clone)]
pub struct ScannerRuntimeConfig {
    /// Worker identifier recorded in `jobs.locked_by`.
    pub worker_id: String,
    /// Delay between queue polls when no scanner job is immediately claimable.
    pub poll_interval: Duration,
    /// Lease duration in seconds after which crashed scanner jobs are reclaimed.
    pub lease_timeout_secs: i64,
    /// Interval between lease heartbeats and cancellation polls while a `ScanJob` runs.
    pub heartbeat_interval: Duration,
    /// Maximum concurrent `ScanJob` executions inside this scanner worker.
    pub concurrency: usize,
    /// Hard wall-clock timeout per `ScanJob`.
    pub job_timeout: Duration,
    /// Maximum cloned workspace size in bytes.
    pub max_workspace_bytes: u64,
    /// Optional base directory for ephemeral workspaces (defaults to OS temp dir).
    pub work_dir: Option<PathBuf>,
    /// Optional rules directory for SAST (`opengrep`).
    pub rules_dir: Option<PathBuf>,
    /// Optional toolchain cache directory (`bin/` and `osv-db/`).
    pub cache_dir: Option<PathBuf>,
    /// Optional periodic OSV DB sync interval (`None` = strictly offline).
    pub osv_sync_interval: Option<Duration>,
    /// Base retry backoff when a transient queue error occurs.
    pub base_retry_backoff: Duration,
}

impl Default for ScannerRuntimeConfig {
    fn default() -> Self {
        Self {
            worker_id: format!("scanner-{}", Uuid::new_v4().simple()),
            poll_interval: Duration::from_millis(250),
            lease_timeout_secs: 300,
            heartbeat_interval: Duration::from_secs(DEFAULT_SCANNER_HEARTBEAT_SECS),
            concurrency: DEFAULT_SCANNER_CONCURRENCY,
            job_timeout: Duration::from_secs(DEFAULT_SCANNER_TIMEOUT_SECS),
            max_workspace_bytes: DEFAULT_SCANNER_MAX_WORKSPACE_BYTES,
            work_dir: None,
            rules_dir: None,
            cache_dir: None,
            osv_sync_interval: None,
            base_retry_backoff: Duration::from_secs(5),
        }
    }
}

impl ScannerRuntimeConfig {
    /// Builds a [`ScannerRuntimeConfig`] from a validated [`ServerConfig`].
    pub fn from_server_config(config: &ServerConfig) -> Self {
        Self {
            poll_interval: config.worker_poll_interval,
            lease_timeout_secs: config.worker_lease_timeout_secs,
            concurrency: config.scanner_concurrency.max(1),
            job_timeout: config.scanner_timeout,
            max_workspace_bytes: config.scanner_max_workspace_bytes,
            work_dir: config.scanner_work_dir.clone(),
            rules_dir: config.scanner_rules_dir.clone(),
            cache_dir: config.scanner_cache_dir.clone(),
            osv_sync_interval: config.scanner_osv_sync_interval,
            ..Self::default()
        }
    }
}

/// Pluggable seam constructing `ephor-core` [`CoreScanner`] engines for a `ScanJob`.
///
/// Production uses [`DefaultEngineProvider`] (`opengrep` + offline `osv-scanner` + native Rust
/// `NativeSecretsScanner`). Black-box integration tests can inject deterministic SAST/SCA engines
/// while still running the real `NativeSecretsScanner` on cloned Git history.
pub trait EngineProvider: fmt::Debug + Send + Sync + 'static {
    /// Instantiates the engines corresponding to `pillars`.
    fn build_scanners(&self, pillars: &[Pillar]) -> Vec<Box<dyn CoreScanner>>;

    /// Like [`EngineProvider::build_scanners`]; SCA engines may also match the packages of
    /// resolved `graphs`.
    fn build_scanners_with_dependencies(
        &self,
        pillars: &[Pillar],
        graphs: &[DependencyGraph],
    ) -> Vec<Box<dyn CoreScanner>> {
        let _ = graphs;
        self.build_scanners(pillars)
    }

    /// Local vulnerability database of the SCA engine, used to flag unchecked ecosystems.
    fn offline_database_dir(&self) -> Option<PathBuf> {
        None
    }
}

/// Production [`EngineProvider`] wiring `OpenGrepAdapter`, offline `OsvAdapter`, and
/// `NativeSecretsScanner` from local toolchain paths (offline-first).
#[derive(Debug, Clone)]
pub struct DefaultEngineProvider {
    cache_dir: Option<PathBuf>,
    rules_dir: Option<PathBuf>,
}

impl DefaultEngineProvider {
    /// Creates a new [`DefaultEngineProvider`] using optional explicit cache and rules directories.
    pub const fn new(cache_dir: Option<PathBuf>, rules_dir: Option<PathBuf>) -> Self {
        Self {
            cache_dir,
            rules_dir,
        }
    }

    fn resolver(&self) -> ToolchainResolver {
        match &self.cache_dir {
            Some(dir) => ToolchainResolver::new(dir.clone()),
            None => ToolchainResolver::from_env(),
        }
    }

    fn sast_rule_paths(&self) -> Vec<PathBuf> {
        let base = self
            .rules_dir
            .clone()
            .or_else(|| std::env::var_os("EPHOR_RULES_DIR").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("rules"));
        let sast_dir = base.join("sast");
        if sast_dir.exists() {
            vec![sast_dir]
        } else if base.exists() {
            vec![base]
        } else {
            Vec::new()
        }
    }
}

impl EngineProvider for DefaultEngineProvider {
    fn build_scanners(&self, pillars: &[Pillar]) -> Vec<Box<dyn CoreScanner>> {
        self.build_scanners_with_dependencies(pillars, &[])
    }

    fn offline_database_dir(&self) -> Option<PathBuf> {
        Some(self.resolver().osv_db_dir())
    }

    fn build_scanners_with_dependencies(
        &self,
        pillars: &[Pillar],
        graphs: &[DependencyGraph],
    ) -> Vec<Box<dyn CoreScanner>> {
        let resolver = self.resolver();
        let mut out: Vec<Box<dyn CoreScanner>> = Vec::with_capacity(pillars.len());
        for &pillar in pillars {
            match pillar {
                Pillar::Sast => {
                    let bin = resolver.resolve_binary_or_name(ToolId::OpenGrep);
                    out.push(Box::new(OpenGrepAdapter::new(bin, self.sast_rule_paths())));
                }
                Pillar::Sca => {
                    let bin = resolver.resolve_binary_or_name(ToolId::OsvScanner);
                    let db_dir = resolver.osv_db_dir();
                    out.push(Box::new(
                        OsvAdapter::new(bin, Some(db_dir)).with_dependency_graphs(graphs),
                    ));
                }
                Pillar::Secrets => {
                    out.push(Box::new(NativeSecretsScanner::new(None)));
                }
            }
        }
        out
    }
}

/// Shared execution dependencies passed into `--role scanner` tasks.
#[derive(Debug, Clone)]
pub struct ScannerContext {
    /// Optional AEAD keyring used to decrypt GitLab bot tokens and GitHub App private keys.
    pub keyring: Option<Arc<KeyRing>>,
    /// GitHub runtime (IAT cache + SSRF/CA config).
    pub github: GitHubRuntime,
    /// Shared outbound HTTP/SSRF/CA configuration (also applied to GitLab and Git fetch).
    pub outbound_http_base: OutboundHttpConfig,
    /// Scanner operational settings and quotas.
    pub config: ScannerRuntimeConfig,
    /// Engine provider constructing SAST, SCA, and Secrets scanners.
    pub engine_provider: Arc<dyn EngineProvider>,
}

impl ScannerContext {
    /// Constructs a production [`ScannerContext`] from a validated [`ServerConfig`].
    pub fn from_server_config(config: &ServerConfig, github: GitHubRuntime) -> Self {
        let scanner_cfg = ScannerRuntimeConfig::from_server_config(config);
        let engine_provider: Arc<dyn EngineProvider> = Arc::new(DefaultEngineProvider::new(
            scanner_cfg.cache_dir.clone(),
            scanner_cfg.rules_dir.clone(),
        ));
        Self {
            keyring: config.keyring.clone().map(Arc::new),
            github,
            outbound_http_base: config.outbound_http_config(),
            config: scanner_cfg,
            engine_provider,
        }
    }
}

/// Outcome of requesting a `ScanJob` (`created == false` indicates deduplication onto an existing active job).
#[derive(Debug, Clone)]
pub struct EnqueueScanJobOutcome {
    /// Created or existing active `ScanJobRow`.
    pub job: ScanJobRow,
    /// `true` when a brand-new `ScanJob` was inserted; `false` when deduplicated.
    pub created: bool,
}

/// Normalizes and validates requested analysis pillars (defaults to all three canonical pillars).
pub fn normalize_requested_pillars(raw: Option<&[String]>) -> ApiResult<Vec<Pillar>> {
    let Some(items) = raw else {
        return Ok(Pillar::all().to_vec());
    };
    if items.is_empty() {
        return Err(ApiError::bad_request(
            "pillars must contain at least one of: sast, sca, secrets",
        ));
    }
    let mut parsed = Vec::with_capacity(items.len());
    for item in items {
        let pillar = Pillar::from_str(item).map_err(ApiError::bad_request)?;
        if !parsed.contains(&pillar) {
            parsed.push(pillar);
        }
    }
    parsed.sort();
    Ok(parsed)
}

/// Checks whether `project_id` is linked to a GitLab connection or GitHub installation that has
/// explicitly enabled `server_scan_enabled = true`.
pub async fn check_project_server_scan_eligibility(
    pool: &PgPool,
    project_id: Uuid,
) -> ApiResult<()> {
    let gitlab_flag: Option<bool> = sqlx::query_scalar(
        "SELECT c.server_scan_enabled
         FROM gitlab_project_links l
         JOIN gitlab_connections c ON c.id = l.connection_id
         WHERE l.project_id = $1",
    )
    .bind(project_id)
    .fetch_optional(pool)
    .await?;

    if let Some(enabled) = gitlab_flag {
        if enabled {
            return Ok(());
        }
        return Err(ApiError::unprocessable(
            "server_scan_disabled",
            "L’analyse côté serveur est désactivée sur la connexion GitLab associée à ce projet. Activez-la dans Administration → GitLab.",
        ));
    }

    let github_flag: Option<bool> = sqlx::query_scalar(
        "SELECT i.server_scan_enabled
         FROM github_project_links l
         JOIN github_installations i ON i.id = l.installation_id
         WHERE l.project_id = $1",
    )
    .bind(project_id)
    .fetch_optional(pool)
    .await?;

    if let Some(enabled) = github_flag {
        if enabled {
            return Ok(());
        }
        return Err(ApiError::unprocessable(
            "server_scan_disabled",
            "L’analyse côté serveur est désactivée sur l’installation GitHub associée à ce projet. Activez-la dans Administration → GitHub.",
        ));
    }

    let public_link_status: Option<String> = sqlx::query_scalar(
        "SELECT identity_status FROM public_project_links WHERE project_id = $1",
    )
    .bind(project_id)
    .fetch_optional(pool)
    .await?;
    if let Some(identity_status) = public_link_status {
        if identity_status != "active" {
            return Err(ApiError::unprocessable(
                "public_repository_needs_confirmation",
                "public repository identity must be confirmed again before server scanning",
            ));
        }
        return Ok(());
    }

    Err(ApiError::unprocessable(
        "project_not_scm_linked",
        "Ce projet n’est lié à aucune intégration GitLab, GitHub ou dépôt public. Importez-le ou liez-le pour activer l’analyse côté serveur.",
    ))
}

/// Atomically creates a queued `ScanJob` + `jobs(queue='scanner')` entry, or returns the already
/// active (`queued` / `running`) `ScanJob` for `(project_id, ref_kind, ref_short_name)`.
#[allow(clippy::too_many_arguments)]
pub async fn create_or_deduplicate_scan_job(
    pool: &PgPool,
    organization_id: Uuid,
    project_id: Uuid,
    schedule_id: Option<Uuid>,
    trigger_kind: ScanJobTrigger,
    ref_kind: GitRefKind,
    ref_short_name: &str,
    pillars: &[Pillar],
    requested_by: Option<Uuid>,
) -> ApiResult<EnqueueScanJobOutcome> {
    let validated_ref = GitReference::new(ref_kind, ref_short_name.trim())?;
    check_project_server_scan_eligibility(pool, project_id).await?;

    let pillar_strings: Vec<String> = pillars.iter().map(|p| p.as_str().to_string()).collect();

    let mut tx = pool.begin().await?;
    let inserted: Option<ScanJobRow> = sqlx::query_as(
        "INSERT INTO scan_jobs (
            organization_id, project_id, schedule_id, trigger_kind,
            ref_kind, ref_short_name, requested_pillars, requested_by
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (project_id, ref_kind, ref_short_name)
         WHERE status IN ('queued', 'running')
         DO NOTHING
         RETURNING id, organization_id, project_id, schedule_id, trigger_kind,
                   ref_kind, ref_short_name, requested_pillars, status, requested_by,
                   resolved_commit_sha, scan_run_id, cancel_requested_at, error_message,
                   started_at, finished_at, created_at, updated_at",
    )
    .bind(organization_id)
    .bind(project_id)
    .bind(schedule_id)
    .bind(trigger_kind.as_str())
    .bind(validated_ref.kind)
    .bind(validated_ref.name)
    .bind(&pillar_strings)
    .bind(requested_by)
    .fetch_optional(&mut *tx)
    .await?;

    if let Some(job) = inserted {
        logs::append_scan_job_log_tx(
            &mut tx,
            job.id,
            logs::ScanJobLogLevel::Info,
            "Analyse serveur ajoutée à la file.",
        )
        .await?;
        enqueue_job_in_queue_tx(
            &mut tx,
            JOB_QUEUE_SCANNER,
            JOB_TYPE_EXECUTE_SCAN_JOB,
            json!({ "scan_job_id": job.id }),
            EXECUTE_SCAN_JOB_MAX_ATTEMPTS,
        )
        .await
        .map_err(|err| ApiError::internal(format!("failed to enqueue scanner job: {err}")))?;
        tx.commit().await?;
        return Ok(EnqueueScanJobOutcome { job, created: true });
    }

    tx.rollback().await?;

    let existing: Option<ScanJobRow> = sqlx::query_as(
        "SELECT id, organization_id, project_id, schedule_id, trigger_kind,
                ref_kind, ref_short_name, requested_pillars, status, requested_by,
                resolved_commit_sha, scan_run_id, cancel_requested_at, error_message,
                started_at, finished_at, created_at, updated_at
         FROM scan_jobs
         WHERE project_id = $1
           AND ref_kind = $2
           AND ref_short_name = $3
           AND status IN ('queued', 'running')
         ORDER BY created_at DESC
         LIMIT 1",
    )
    .bind(project_id)
    .bind(validated_ref.kind)
    .bind(validated_ref.name)
    .fetch_optional(pool)
    .await?;

    match existing {
        Some(job) => Ok(EnqueueScanJobOutcome {
            job,
            created: false,
        }),
        None => Err(ApiError::conflict(
            "active scan job state changed concurrently; please retry",
        )),
    }
}

/// Adds the mandatory initial public-repository scan to the import transaction.
pub async fn enqueue_public_import_scan_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: Uuid,
    project_id: Uuid,
    default_branch: &str,
    requested_by: Uuid,
) -> ApiResult<Uuid> {
    let target_ref = GitReference::new(GitRefKind::Branch, default_branch.trim())?;
    let pillars: Vec<String> = Pillar::all()
        .iter()
        .map(|pillar| pillar.as_str().to_string())
        .collect();
    let scan_job_id: Uuid = sqlx::query_scalar(
        "INSERT INTO scan_jobs (
            organization_id, project_id, trigger_kind, ref_kind, ref_short_name,
            requested_pillars, requested_by
         )
         VALUES ($1, $2, 'import', $3, $4, $5, $6)
         RETURNING id",
    )
    .bind(organization_id)
    .bind(project_id)
    .bind(target_ref.kind)
    .bind(target_ref.name)
    .bind(pillars)
    .bind(requested_by)
    .fetch_one(&mut **tx)
    .await?;

    logs::append_scan_job_log_tx(
        tx,
        scan_job_id,
        logs::ScanJobLogLevel::Info,
        "Analyse serveur ajoutée à la file.",
    )
    .await?;
    enqueue_job_in_queue_tx(
        tx,
        JOB_QUEUE_SCANNER,
        JOB_TYPE_EXECUTE_SCAN_JOB,
        json!({ "scan_job_id": scan_job_id }),
        EXECUTE_SCAN_JOB_MAX_ATTEMPTS,
    )
    .await
    .map_err(|err| ApiError::internal(format!("failed to enqueue scanner job: {err}")))?;

    Ok(scan_job_id)
}

/// Fetches a single `ScanJobRow` scoped to `project_id`.
pub async fn find_scan_job(pool: &PgPool, project_id: Uuid, job_id: Uuid) -> ApiResult<ScanJobRow> {
    let row: Option<ScanJobRow> = sqlx::query_as(
        "SELECT id, organization_id, project_id, schedule_id, trigger_kind,
                ref_kind, ref_short_name, requested_pillars, status, requested_by,
                resolved_commit_sha, scan_run_id, cancel_requested_at, error_message,
                started_at, finished_at, created_at, updated_at
         FROM scan_jobs
         WHERE id = $1 AND project_id = $2",
    )
    .bind(job_id)
    .bind(project_id)
    .fetch_optional(pool)
    .await?;

    row.ok_or_else(|| ApiError::not_found(format!("scan job '{job_id}' not found")))
}

/// Lists `ScanJobRow`s for `project_id` ordered newest-first.
pub async fn list_project_scan_jobs(
    pool: &PgPool,
    project_id: Uuid,
    limit: i64,
    offset: i64,
) -> ApiResult<Vec<ScanJobRow>> {
    let rows: Vec<ScanJobRow> = sqlx::query_as(
        "SELECT id, organization_id, project_id, schedule_id, trigger_kind,
                ref_kind, ref_short_name, requested_pillars, status, requested_by,
                resolved_commit_sha, scan_run_id, cancel_requested_at, error_message,
                started_at, finished_at, created_at, updated_at
         FROM scan_jobs
         WHERE project_id = $1
         ORDER BY created_at DESC
         LIMIT $2 OFFSET $3",
    )
    .bind(project_id)
    .bind(limit.clamp(1, 200))
    .bind(offset.max(0))
    .fetch_all(pool)
    .await?;

    Ok(rows)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct OrganizationScanJobRow {
    #[sqlx(flatten)]
    pub job: ScanJobRow,
    pub project_slug: String,
    pub project_name: String,
    pub worker_id: Option<String>,
    pub worker_heartbeat_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ScannerWorkerPoolStatus {
    /// Concurrent `ScanJob` slots currently leased by live scanner workers.
    pub active_slots: i64,
    /// Live scanner capacity not currently assigned a `ScanJob`.
    pub waiting_slots: i64,
    /// Total concurrent `ScanJob` slots across live scanner workers in the instance.
    pub total_slots: i64,
}

/// Registers or renews one scanner process and its concurrent `ScanJob` capacity.
pub async fn heartbeat_scanner_worker(
    pool: &PgPool,
    worker_id: &str,
    concurrency: usize,
    lease_timeout_secs: i64,
) -> ServerResult<()> {
    if worker_id.trim().is_empty() {
        return Err(ServerError::Config(
            "scanner worker ID must not be empty".to_string(),
        ));
    }
    let concurrency = i32::try_from(concurrency).map_err(|_| {
        ServerError::Config("scanner worker concurrency exceeds the supported range".to_string())
    })?;
    if concurrency < 1 {
        return Err(ServerError::Config(
            "scanner worker concurrency must be greater than zero".to_string(),
        ));
    }
    if lease_timeout_secs <= 0 {
        return Err(ServerError::Config(
            "scanner worker lease timeout must be greater than zero".to_string(),
        ));
    }

    sqlx::query("DELETE FROM scanner_workers WHERE lease_expires_at <= now()")
        .execute(pool)
        .await?;
    sqlx::query(
        "INSERT INTO scanner_workers (
            worker_id, concurrency, lease_timeout_secs, heartbeat_at, lease_expires_at
         )
         VALUES (
            $1, $2, $3, now(), now() + ($3 * INTERVAL '1 second')
         )
         ON CONFLICT (worker_id) DO UPDATE
         SET concurrency = EXCLUDED.concurrency,
             lease_timeout_secs = EXCLUDED.lease_timeout_secs,
             heartbeat_at = now(),
             lease_expires_at = now() + ($3 * INTERVAL '1 second')",
    )
    .bind(worker_id)
    .bind(concurrency)
    .bind(lease_timeout_secs)
    .execute(pool)
    .await?;
    Ok(())
}

/// Removes the scanner process from the live worker registry on graceful shutdown.
pub async fn unregister_scanner_worker(pool: &PgPool, worker_id: &str) -> ServerResult<()> {
    sqlx::query("DELETE FROM scanner_workers WHERE worker_id = $1")
        .bind(worker_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Returns live instance-wide scanner capacity and its active/waiting slot split.
pub async fn scanner_worker_pool_status(pool: &PgPool) -> ApiResult<ScannerWorkerPoolStatus> {
    let (total_slots, active_slots): (i64, i64) = sqlx::query_as(
        "SELECT
             COALESCE(SUM(w.concurrency), 0)::bigint AS total_slots,
             COALESCE((
                 SELECT COUNT(*)::bigint
                 FROM jobs q
                 JOIN scanner_workers active_worker
                   ON active_worker.worker_id = q.locked_by
                  AND active_worker.lease_expires_at > now()
                 JOIN scan_jobs j
                   ON j.id::text = q.payload->>'scan_job_id'
                  AND j.status = 'running'
                 WHERE q.queue = 'scanner'
                   AND q.status = 'running'
                   AND q.locked_at > now()
                       - (active_worker.lease_timeout_secs * INTERVAL '1 second')
             ), 0)::bigint AS active_slots
         FROM scanner_workers w
         WHERE w.lease_expires_at > now()",
    )
    .fetch_one(pool)
    .await?;

    if active_slots > total_slots {
        return Err(ApiError::internal(
            "active scanner slots exceed registered worker capacity",
        ));
    }

    Ok(ScannerWorkerPoolStatus {
        active_slots,
        waiting_slots: total_slots - active_slots,
        total_slots,
    })
}

/// Lists active organization `ScanJobs` while restricting rows to projects visible to the caller.
pub async fn list_organization_active_scan_jobs(
    pool: &PgPool,
    organization_id: Uuid,
    user_id: Uuid,
    limit: i64,
    offset: i64,
) -> ApiResult<(Vec<OrganizationScanJobRow>, bool)> {
    let limit = limit.clamp(1, 200);
    let page_size = usize::try_from(limit)
        .map_err(|_| ApiError::internal("invalid organization ScanJob page size"))?;
    let mut rows: Vec<OrganizationScanJobRow> = sqlx::query_as(
        "SELECT j.id, j.organization_id, j.project_id, j.schedule_id, j.trigger_kind,
                j.ref_kind, j.ref_short_name, j.requested_pillars, j.status, j.requested_by,
                j.resolved_commit_sha, j.scan_run_id, j.cancel_requested_at, j.error_message,
                j.started_at, j.finished_at, j.created_at, j.updated_at,
                p.slug AS project_slug, p.name AS project_name,
                q.locked_by AS worker_id, q.locked_at AS worker_heartbeat_at
         FROM scan_jobs j
         JOIN projects p ON p.id = j.project_id
         LEFT JOIN jobs q
           ON q.queue = 'scanner'
          AND q.status = 'running'
          AND q.payload->>'scan_job_id' = j.id::text
         WHERE j.organization_id = $1
           AND j.status IN ('queued', 'running')
           AND (
               EXISTS (
                   SELECT 1 FROM organization_members om
                   WHERE om.organization_id = p.organization_id AND om.user_id = $2
               )
               OR EXISTS (
                   SELECT 1 FROM project_members pm
                   WHERE pm.project_id = p.id AND pm.user_id = $2
               )
               OR EXISTS (
                   SELECT 1
                   FROM team_project_roles tpr
                   JOIN team_members tm ON tm.team_id = tpr.team_id
                   WHERE tpr.project_id = p.id AND tm.user_id = $2
               )
           )
         ORDER BY CASE j.status WHEN 'running' THEN 0 ELSE 1 END, j.created_at DESC
         LIMIT $3 OFFSET $4",
    )
    .bind(organization_id)
    .bind(user_id)
    .bind(limit + 1)
    .bind(offset.max(0))
    .fetch_all(pool)
    .await?;
    let has_more = rows.len() > page_size;
    rows.truncate(page_size);
    Ok((rows, has_more))
}

/// Counts scanner workers currently holding a running `ScanJob` in an organization.
pub async fn count_organization_active_scanner_workers(
    pool: &PgPool,
    organization_id: Uuid,
) -> ApiResult<i64> {
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(DISTINCT q.locked_by)
         FROM jobs q
         JOIN scan_jobs j ON j.id::text = q.payload->>'scan_job_id'
         WHERE q.queue = 'scanner'
           AND q.status = 'running'
           AND q.locked_by IS NOT NULL
           AND q.locked_at IS NOT NULL
           AND j.organization_id = $1
           AND j.status = 'running'",
    )
    .bind(organization_id)
    .fetch_one(pool)
    .await?;
    Ok(count)
}

/// Cancels a `Queued` or `Running` `ScanJob` scoped to `project_id`.
///
/// - `queued`: immediately transitions to `cancelled` and marks the matching `pending` scanner
///   queue row `completed` so no worker starts it.
/// - `running`: records `cancel_requested_at = now()` so the running scanner's heartbeat cancels
///   its execution token, kills child processes, purges the workspace, and transitions to `cancelled`.
/// - `cancelled`: idempotent `Ok`.
/// - `succeeded` / `failed`: returns `409 Conflict`.
pub async fn cancel_scan_job(
    pool: &PgPool,
    project_id: Uuid,
    job_id: Uuid,
) -> ApiResult<ScanJobRow> {
    let mut tx = pool.begin().await?;
    let existing: Option<ScanJobRow> = sqlx::query_as(
        "SELECT id, organization_id, project_id, schedule_id, trigger_kind,
                ref_kind, ref_short_name, requested_pillars, status, requested_by,
                resolved_commit_sha, scan_run_id, cancel_requested_at, error_message,
                started_at, finished_at, created_at, updated_at
         FROM scan_jobs
         WHERE id = $1 AND project_id = $2
         FOR UPDATE",
    )
    .bind(job_id)
    .bind(project_id)
    .fetch_optional(&mut *tx)
    .await?;

    let row =
        existing.ok_or_else(|| ApiError::not_found(format!("scan job '{job_id}' not found")))?;

    match row.status.as_str() {
        "queued" => {
            let updated: ScanJobRow = sqlx::query_as(
                "UPDATE scan_jobs
                 SET status = 'cancelled',
                     cancel_requested_at = COALESCE(cancel_requested_at, now()),
                     finished_at = now(),
                     updated_at = now()
                 WHERE id = $1
                 RETURNING id, organization_id, project_id, schedule_id, trigger_kind,
                           ref_kind, ref_short_name, requested_pillars, status, requested_by,
                           resolved_commit_sha, scan_run_id, cancel_requested_at, error_message,
                           started_at, finished_at, created_at, updated_at",
            )
            .bind(job_id)
            .fetch_one(&mut *tx)
            .await?;

            logs::append_scan_job_log_tx(
                &mut tx,
                job_id,
                logs::ScanJobLogLevel::Warning,
                "Analyse serveur annulée avant son démarrage.",
            )
            .await?;
            sqlx::query(
                "UPDATE jobs
                 SET status = 'completed',
                     completed_at = now(),
                     updated_at = now()
                 WHERE queue = $1
                   AND status = 'pending'
                   AND payload->>'scan_job_id' = $2",
            )
            .bind(JOB_QUEUE_SCANNER)
            .bind(job_id.to_string())
            .execute(&mut *tx)
            .await?;

            tx.commit().await?;
            Ok(updated)
        }
        "running" => {
            let updated: ScanJobRow = sqlx::query_as(
                "UPDATE scan_jobs
                 SET cancel_requested_at = COALESCE(cancel_requested_at, now()),
                     updated_at = now()
                 WHERE id = $1
                 RETURNING id, organization_id, project_id, schedule_id, trigger_kind,
                           ref_kind, ref_short_name, requested_pillars, status, requested_by,
                           resolved_commit_sha, scan_run_id, cancel_requested_at, error_message,
                           started_at, finished_at, created_at, updated_at",
            )
            .bind(job_id)
            .fetch_one(&mut *tx)
            .await?;

            logs::append_scan_job_log_tx(
                &mut tx,
                job_id,
                logs::ScanJobLogLevel::Warning,
                "Demande d’annulation transmise au scanner.",
            )
            .await?;
            tx.commit().await?;
            Ok(updated)
        }
        "cancelled" => {
            tx.rollback().await?;
            Ok(row)
        }
        other => {
            tx.rollback().await?;
            Err(ApiError::conflict(format!(
                "impossible d’annuler un ScanJob déjà terminé (statut : {other})"
            )))
        }
    }
}

/// Enqueues optional initial post-import `ScanJob`s for imported projects that are server-scan eligible.
pub async fn enqueue_post_import_scans(
    pool: &PgPool,
    organization_id: Uuid,
    targets: &[(Uuid, &str)],
    requested_by: Uuid,
) -> Vec<Uuid> {
    let pillars = Pillar::all();
    let mut scan_job_ids = Vec::with_capacity(targets.len());
    for &(project_id, default_branch) in targets {
        match create_or_deduplicate_scan_job(
            pool,
            organization_id,
            project_id,
            None,
            ScanJobTrigger::Import,
            GitRefKind::Branch,
            default_branch,
            &pillars,
            Some(requested_by),
        )
        .await
        {
            Ok(outcome) => scan_job_ids.push(outcome.job.id),
            Err(err) => {
                tracing::warn!(
                    %organization_id,
                    %project_id,
                    error = ?err,
                    "failed enqueueing optional post-import ScanJob"
                );
            }
        }
    }
    scan_job_ids
}
