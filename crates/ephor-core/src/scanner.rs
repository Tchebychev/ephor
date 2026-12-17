use std::path::PathBuf;

use thiserror::Error;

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
    pub lockfiles_changed: bool,
    pub git_range: Option<String>,
    pub staged: bool,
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
}
