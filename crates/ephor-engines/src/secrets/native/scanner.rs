use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use ephor_core::exclude::ExcludeMatcher;
use ephor_core::fingerprint::normalize_path;
use ephor_core::model::{Finding, Pillar};
use ephor_core::scanner::{Capabilities, EngineError, EngineKind, ScanMode, ScanRequest, Scanner};
use ignore::WalkBuilder;
use rayon::prelude::*;

use crate::secrets::native::detector::{NativeSecretsDetector, NATIVE_SECRETS_ENGINE_NAME};
use crate::secrets::native::git_stream::{
    is_git_repo, scan_git_diff_range, scan_git_full_history, scan_git_staged,
};

const MAX_SCAN_FILE_BYTES: u64 = 16 * 1024 * 1024;
const EMBEDDED_DEFAULT_RULES: &str = include_str!("../../../../../rules/secrets/gitleaks.toml");

/// Native Rust secrets `Scanner` supporting parallel working-tree scans and streaming Git modes.
#[derive(Debug, Clone)]
pub struct NativeSecretsScanner {
    config_path: Option<PathBuf>,
}

impl NativeSecretsScanner {
    /// Creates a native secrets scanner using an optional external TOML rule pack path.
    /// When `None`, the built-in curated Apache 2.0 rule pack embedded in the binary is used.
    pub const fn new(config_path: Option<PathBuf>) -> Self {
        Self { config_path }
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
        let detector = self.load_detector()?;
        let (excludes, _warnings) = ExcludeMatcher::from_patterns(&request.excludes);

        match &request.mode {
            ScanMode::Full => {
                let dir_findings = scan_working_tree(&detector, &request.target, &excludes)?;
                if is_git_repo(&request.target) {
                    let history_findings =
                        scan_git_full_history(&detector, &request.target, &excludes)?;
                    Ok(merge_findings(dir_findings, history_findings))
                } else {
                    Ok(dir_findings)
                }
            }
            ScanMode::Staged => scan_git_staged(&detector, &request.target, &excludes),
            ScanMode::Diff { base_ref } => scan_git_diff_range(
                &detector,
                &request.target,
                base_ref,
                request.diff_scope.as_ref(),
                &excludes,
            ),
        }
    }
}

fn scan_working_tree(
    detector: &NativeSecretsDetector,
    target: &Path,
    excludes: &ExcludeMatcher,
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
        .flat_map(|(abs_path, rel_path)| scan_single_file(detector, abs_path, rel_path))
        .collect();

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
