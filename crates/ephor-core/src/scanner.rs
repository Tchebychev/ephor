use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

use thiserror::Error;

use crate::fingerprint::normalize_path;
use crate::model::{Finding, Pillar};

/// Scanning mode controlling full repository vs PR diff vs pre-commit staged analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanMode {
    Full,
    Diff { base_ref: String },
    Staged,
}

/// Resolved Git scope used by engines to apply pillar-specific diff semantics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiffScope {
    pub changed_files: Vec<String>,
    pub changed_lines: BTreeMap<String, Vec<(u32, u32)>>,
    pub changed_lockfiles: Vec<String>,
    pub lockfiles_changed: bool,
    pub base_ref: Option<String>,
    pub git_range: Option<String>,
    pub staged: bool,
}

impl DiffScope {
    /// Returns `true` when `[start_line, end_line.unwrap_or(start_line)]` overlaps
    /// any added or modified line range recorded for `file`.
    pub fn overlaps_changed_lines(
        &self,
        file: &str,
        start_line: u32,
        end_line: Option<u32>,
    ) -> bool {
        let normalized = normalize_path(file);
        let Some(ranges) = self.changed_lines.get(&normalized) else {
            return false;
        };
        let finding_end = end_line.unwrap_or(start_line).max(start_line);
        for &(hunk_start, hunk_end) in ranges {
            if start_line <= hunk_end && finding_end >= hunk_start {
                return true;
            }
        }
        false
    }
}

/// Input context passed to every `Scanner` implementation.
#[derive(Debug, Clone)]
pub struct ScanRequest {
    pub target: PathBuf,
    pub mode: ScanMode,
    pub diff_scope: Option<DiffScope>,
    pub excludes: Vec<String>,
    pub offline: bool,
}

/// Distinguishes V1 external CLI adapters from future native Rust engines (Strangler Fig).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineKind {
    ExternalAdapter,
    Native,
}

/// Declares what a `Scanner` supports so the runner can schedule it accurately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    pub supports_offline: bool,
    pub supports_diff: bool,
    pub supports_staged: bool,
    pub kind: EngineKind,
}

/// Errors returned by a `Scanner` adapter or native engine.
#[derive(Debug, Error)]
pub enum EngineError {
    #[error("required binary '{binary}' not found (run `ephor doctor` or `ephor setup`)")]
    MissingBinary { binary: String },
    #[error("engine execution failed: {0}")]
    ExecutionFailed(String),
    #[error("failed to parse engine output: {0}")]
    ParseFailed(String),
    #[error("engine skipped: {0}")]
    Skipped(String),
}

/// Core Strangler Fig contract implemented by all external adapters and future native engines.
pub trait Scanner: Send + Sync {
    fn name(&self) -> &str;
    fn pillar(&self) -> Pillar;
    fn capabilities(&self) -> Capabilities;
    fn scan(&self, request: &ScanRequest) -> Result<Vec<Finding>, EngineError>;

    /// Variant of [`Scanner::scan`] that observes a cooperative cancellation flag so
    /// long-running adapters and streaming scans can terminate child processes promptly.
    fn scan_cancellable(
        &self,
        request: &ScanRequest,
        _cancel: Option<&AtomicBool>,
    ) -> Result<Vec<Finding>, EngineError> {
        self.scan(request)
    }
}
