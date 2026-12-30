use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ephor_core::exclude::ExcludeMatcher;
use ephor_core::fingerprint::normalize_path;
use ephor_core::model::{Finding, Pillar};
use ephor_core::scanner::{Capabilities, EngineError, EngineKind, ScanMode, ScanRequest, Scanner};
use ignore::WalkBuilder;
use rayon::prelude::*;

use crate::secrets::native::detector::{NativeSecretsDetector, NATIVE_SECRETS_ENGINE_NAME};
use crate::secrets::native::git_stream::{CliGitHistoryBackend, GitHistoryBackend};

const MAX_SCAN_FILE_BYTES: u64 = 16 * 1024 * 1024;
const EMBEDDED_DEFAULT_RULES: &str = include_str!("../../../../../rules/secrets/gitleaks.toml");

/// Native Rust secrets `Scanner` supporting parallel working-tree scans and pluggable Git backends.
#[derive(Debug, Clone)]
pub struct NativeSecretsScanner {
    config_path: Option<PathBuf>,
    git_backend: Arc<dyn GitHistoryBackend>,
}

impl NativeSecretsScanner {
    /// Creates a native secrets scanner using an optional external TOML rule pack path and the
    /// default streaming `CliGitHistoryBackend`.
    /// When `config_path` is `None`, the built-in curated Apache 2.0 rule pack embedded in the
    /// binary is used.
    pub fn new(config_path: Option<PathBuf>) -> Self {
        Self::with_git_backend(config_path, Arc::new(CliGitHistoryBackend))
    }

    /// Creates a native secrets scanner with an explicit `GitHistoryBackend` implementation.
    pub fn with_git_backend(
        config_path: Option<PathBuf>,
        git_backend: Arc<dyn GitHistoryBackend>,
    ) -> Self {
        Self {
            config_path,
            git_backend,
        }
    }

    fn load_detector(&self) -> Result<NativeSecretsDetector, EngineError> {
        match &self.config_path {
            Some(path) => NativeSecretsDetector::from_toml_file(path)
                .map_err(|err| EngineError::ExecutionFailed(err.to_string())),
            None => NativeSecretsDetector::from_toml_str(EMBEDDED_DEFAULT_RULES)
                .map_err(|err| EngineError::ExecutionFailed(err.to_string())),
        }
    }
}

impl Scanner for NativeSecretsScanner {
    fn name(&self) -> &'static str {
        NATIVE_SECRETS_ENGINE_NAME
    }

    fn pillar(&self) -> Pillar {
        Pillar::Secrets
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            supports_offline: true,
            supports_diff: true,
            supports_staged: true,
            kind: EngineKind::Native,
        }
    }

    fn scan(&self, request: &ScanRequest) -> Result<Vec<Finding>, EngineError> {
        self.scan_cancellable(request, None)
    }

    fn scan_cancellable(
        &self,
        request: &ScanRequest,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Vec<Finding>, EngineError> {
        if cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed)) {
            return Err(EngineError::ExecutionFailed("cancelled".to_string()));
        }
        let detector = self.load_detector()?;
        let (excludes, _warnings) = ExcludeMatcher::from_patterns(&request.excludes);

        match &request.mode {
            ScanMode::Full => {
                let dir_findings =
                    scan_working_tree(&detector, &request.target, &excludes, cancel)?;
                if self.git_backend.is_git_repo(&request.target) {
                    let history_findings = self.git_backend.scan_full_history_cancellable(
                        &detector,
                        &request.target,
                        &excludes,
                        cancel,
                    )?;
                    Ok(merge_findings(dir_findings, history_findings))
                } else {
                    Ok(dir_findings)
                }
            }
            ScanMode::Staged => self.git_backend.scan_staged_cancellable(
                &detector,
                &request.target,
                &excludes,
                cancel,
            ),
            ScanMode::Diff { base_ref } => self.git_backend.scan_diff_range_cancellable(
                &detector,
                &request.target,
                base_ref,
                request.diff_scope.as_ref(),
                &excludes,
                cancel,
            ),
        }
    }
}

fn scan_working_tree(
    detector: &NativeSecretsDetector,
    target: &Path,
    excludes: &ExcludeMatcher,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<Vec<Finding>, EngineError> {
    if !target.exists() {
        return Err(EngineError::ExecutionFailed(format!(
            "scan target '{}' does not exist",
            target.display()
        )));
    }

    if target.is_file() {
        let rel = target
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        if excludes.is_excluded(&rel) || detector.pack().is_path_allowlisted(&rel) {
            return Ok(Vec::new());
        }
        return Ok(scan_single_file(detector, target, &rel));
    }

    let files = collect_candidate_files(detector, target, excludes);
    let findings: Vec<Finding> = files
        .par_iter()
        .flat_map(|(abs_path, rel_path)| {
            if cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed)) {
                return Vec::new();
            }
            scan_single_file(detector, abs_path, rel_path)
        })
        .collect();

    if cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed)) {
        return Err(EngineError::ExecutionFailed("cancelled".to_string()));
    }

    Ok(findings)
}

fn collect_candidate_files(
    detector: &NativeSecretsDetector,
    target: &Path,
    excludes: &ExcludeMatcher,
) -> Vec<(PathBuf, String)> {
    let mut builder = WalkBuilder::new(target);
    builder
        // Dotfiles (.env, .npmrc, .pypirc, .netrc) are high-value secret targets.
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .parents(true)
        .follow_links(false)
        .filter_entry(|entry| entry.file_name() != ".git");

    let mut files = Vec::new();
    for entry in builder.build().flatten() {
        let path = entry.path();
        if path == target {
            continue;
        }
        if entry.file_name() == ".git" {
            continue;
        }
        let Some(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }

        let Ok(rel_path) = path.strip_prefix(target) else {
            continue;
        };
        let rel = normalize_path(&rel_path.to_string_lossy());
        if rel.is_empty()
            || is_inside_git_dir(&rel)
            || excludes.is_excluded(&rel)
            || detector.pack().is_path_allowlisted(&rel)
        {
            continue;
        }

        files.push((path.to_path_buf(), rel));
    }

    files.sort_by(|a, b| a.1.cmp(&b.1));
    files
}

fn is_inside_git_dir(normalized_rel: &str) -> bool {
    normalized_rel == ".git"
        || normalized_rel.starts_with(".git/")
        || normalized_rel.contains("/.git/")
}

fn scan_single_file(detector: &NativeSecretsDetector, abs_path: &Path, rel: &str) -> Vec<Finding> {
    let Ok(meta) = fs::metadata(abs_path) else {
        return Vec::new();
    };
    if meta.len() == 0 || meta.len() > MAX_SCAN_FILE_BYTES {
        return Vec::new();
    }

    let Ok(bytes) = fs::read(abs_path) else {
        return Vec::new();
    };
    if bytes.contains(&0) {
        return Vec::new();
    }

    let content = String::from_utf8_lossy(&bytes);
    detector.scan_buffer(rel, &content, None)
}

fn merge_findings(dir_findings: Vec<Finding>, history_findings: Vec<Finding>) -> Vec<Finding> {
    use std::collections::hash_map::Entry;

    let mut merged = Vec::with_capacity(dir_findings.len() + history_findings.len());
    let mut index_by_fp: HashMap<String, usize> = HashMap::new();

    for finding in dir_findings {
        if let Entry::Vacant(slot) = index_by_fp.entry(finding.fingerprint.clone()) {
            slot.insert(merged.len());
            merged.push(finding);
        }
    }

    for finding in history_findings {
        match index_by_fp.entry(finding.fingerprint.clone()) {
            Entry::Occupied(slot) => {
                let idx = *slot.get();
                if let Some(commit) = finding.metadata.get("commit") {
                    let entry = merged[idx].metadata.entry("commit".to_string());
                    entry.or_insert_with(|| commit.clone());
                }
            }
            Entry::Vacant(slot) => {
                slot.insert(merged.len());
                merged.push(finding);
            }
        }
    }

    merged
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use ephor_core::scanner::DiffScope;

    use super::*;

    #[derive(Debug, Default)]
    struct StubGitBackend {
        full: AtomicUsize,
        diff: AtomicUsize,
        staged: AtomicUsize,
    }

    impl GitHistoryBackend for StubGitBackend {
        fn is_git_repo(&self, _target: &Path) -> bool {
            true
        }

        fn scan_full_history(
            &self,
            detector: &NativeSecretsDetector,
            _target: &Path,
            _excludes: &ExcludeMatcher,
        ) -> Result<Vec<Finding>, EngineError> {
            self.full.fetch_add(1, Ordering::SeqCst);
            let aws = ["AK", "IA", "M7X4Q9K2P8R3T5V6"].concat();
            Ok(detector.scan_line("hist.env", 1, &format!("K={aws}"), Some("deadbeef")))
        }

        fn scan_diff_range(
            &self,
            _detector: &NativeSecretsDetector,
            _target: &Path,
            _base_ref: &str,
            _diff_scope: Option<&DiffScope>,
            _excludes: &ExcludeMatcher,
        ) -> Result<Vec<Finding>, EngineError> {
            self.diff.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        }

        fn scan_staged(
            &self,
            _detector: &NativeSecretsDetector,
            _target: &Path,
            _excludes: &ExcludeMatcher,
        ) -> Result<Vec<Finding>, EngineError> {
            self.staged.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        }
    }

    #[test]
    fn delegates_git_modes_to_injected_git_history_backend() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("ephor-git-backend-stub-{nonce}"));
        fs::create_dir_all(&dir).expect("create temp dir");

        let stub = Arc::new(StubGitBackend::default());
        let scanner = NativeSecretsScanner::with_git_backend(None, stub.clone());

        let full = scanner
            .scan(&ScanRequest {
                target: dir.clone(),
                mode: ScanMode::Full,
                diff_scope: None,
                excludes: Vec::new(),
                offline: true,
            })
            .expect("full scan");
        assert_eq!(full.len(), 1);
        assert_eq!(stub.full.load(Ordering::SeqCst), 1);

        let _ = scanner
            .scan(&ScanRequest {
                target: dir.clone(),
                mode: ScanMode::Diff {
                    base_ref: "main".to_string(),
                },
                diff_scope: None,
                excludes: Vec::new(),
                offline: true,
            })
            .expect("diff scan");
        assert_eq!(stub.diff.load(Ordering::SeqCst), 1);

        let _ = scanner
            .scan(&ScanRequest {
                target: dir.clone(),
                mode: ScanMode::Staged,
                diff_scope: None,
                excludes: Vec::new(),
                offline: true,
            })
            .expect("staged scan");
        assert_eq!(stub.staged.load(Ordering::SeqCst), 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
