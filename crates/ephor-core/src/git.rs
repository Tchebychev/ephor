use std::path::Path;
use std::process::Command;

use thiserror::Error;

use crate::fingerprint::normalize_path;
use crate::scanner::{DiffScope, ScanMode};

const SCA_FILES: &[&str] = &[
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "requirements.txt",
    "pyproject.toml",
    "poetry.lock",
    "uv.lock",
    "Pipfile.lock",
    "go.mod",
    "go.sum",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "gradle.lockfile",
    "Cargo.toml",
    "Cargo.lock",
];

#[derive(Debug, Error)]
pub enum GitError {
    #[error("failed to invoke git: {0}")]
    Io(#[from] std::io::Error),
    #[error("git command failed: {0}")]
    CommandFailed(String),
}

/// Returns `true` when `path` is a manifest or lockfile relevant to V1 SCA ecosystems.
pub fn is_sca_manifest_or_lockfile(path: &str) -> bool {
    let normalized = normalize_path(path);
    let file_name = normalized.rsplit('/').next().unwrap_or(&normalized);
    SCA_FILES.contains(&file_name)
}

/// Resolves the pillar-aware diff scope for `--diff <base_ref>` and `--staged` modes.
pub fn resolve_diff_scope(target: &Path, mode: &ScanMode) -> Result<Option<DiffScope>, GitError> {
    match mode {
        ScanMode::Full => Ok(None),
        ScanMode::Staged => {
            let files = run_git_diff_names(
                target,
                &["diff", "--cached", "--name-only", "--diff-filter=ACMR"],
            )?;
            let lockfiles_changed = files.iter().any(|f| is_sca_manifest_or_lockfile(f));
            Ok(Some(DiffScope {
                changed_files: files,
                lockfiles_changed,
                git_range: None,
                staged: true,
            }))
        }
        ScanMode::Diff { base_ref } => {
            let range = format!("{base_ref}...HEAD");
            let files = run_git_diff_names(
                target,
                &["diff", "--name-only", "--diff-filter=ACMR", &range],
            )?;
            let lockfiles_changed = files.iter().any(|f| is_sca_manifest_or_lockfile(f));
            Ok(Some(DiffScope {
                changed_files: files,
                lockfiles_changed,
                git_range: Some(format!("{base_ref}..HEAD")),
                staged: false,
            }))
        }
    }
}

fn run_git_diff_names(target: &Path, args: &[&str]) -> Result<Vec<String>, GitError> {
    let output = Command::new("git")
        .current_dir(target)
        .args(args)
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(GitError::CommandFailed(stderr));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let files = stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(normalize_path)
        .collect();
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_v1_sca_lockfiles_and_manifests() {
        assert!(is_sca_manifest_or_lockfile(
            "services/api/package-lock.json"
        ));
        assert!(is_sca_manifest_or_lockfile(r"backend\uv.lock"));
        assert!(is_sca_manifest_or_lockfile("Cargo.lock"));
        assert!(is_sca_manifest_or_lockfile("pom.xml"));
        assert!(!is_sca_manifest_or_lockfile("src/main.rs"));
    }
}
