//! Restricted, security-hardened `ephor.toml` loader for `--role scanner` (ADR 0008 / #69).
//!
//! Enforces the server-side trust boundary:
//! - Honors ONLY the safe repository-scoped subset: `scan.exclude`, `engines.sca.exclude`,
//!   repository-confined `scan.baseline` (zero `..`, zero absolute paths, zero symlinks), and
//!   `suppressions.honor_legacy_ignores` (alongside inline `ephor:ignore[...]`).
//! - Strictly ignores/rejects `[[plugins]]`, custom external rule/config paths, and `[server]`,
//!   recording warnings in the `ScanReport` without ever executing repository-supplied commands.
//! - Server-requested `pillars` always take precedence over `scan.pillars` in `ephor.toml`.

use std::fs;
use std::path::{Component, Path, PathBuf};

use ephor_core::baseline::Baseline;
use ephor_core::config::Config as CoreConfig;
use ephor_core::model::Pillar;

/// Validated safe subset extracted from a repository's optional `ephor.toml`.
#[derive(Debug, Clone)]
pub struct SafeRepoConfig {
    /// Merged exclusion glob patterns (server defaults + repository `scan.exclude`).
    pub excludes: Vec<String>,
    /// Additional exclusion glob patterns applied only to SCA manifest discovery.
    pub sca_excludes: Vec<String>,
    /// Optional validated in-repository baseline.
    pub baseline: Option<Baseline>,
    /// Whether legacy inline ignore comments (`nosemgrep`, `gitleaks:allow`) are honored.
    pub honor_legacy_ignores: bool,
    /// Non-fatal warnings recorded when unsafe/ignored directives were found in `ephor.toml`.
    pub warnings: Vec<String>,
}

/// Default exclusion globs applied to all server-side `ScanJob`s.
pub fn default_server_excludes() -> Vec<String> {
    vec![
        "**/.git/**".to_string(),
        "**/node_modules/**".to_string(),
        "**/vendor/**".to_string(),
        "**/target/**".to_string(),
        "**/dist/**".to_string(),
    ]
}

fn append_exclusion_patterns(
    destination: &mut Vec<String>,
    patterns: impl IntoIterator<Item = String>,
) {
    for pattern in patterns {
        let trimmed = pattern.trim();
        if !trimmed.is_empty() && !destination.iter().any(|existing| existing == trimmed) {
            destination.push(trimmed.to_string());
        }
    }
}

/// Loads and sanitizes the repository's optional `ephor.toml` and baseline strictly confined
/// inside `repo_root`.
pub fn load_safe_repo_config(
    repo_root: &Path,
    scan_target: &Path,
    server_pillars: &[Pillar],
) -> SafeRepoConfig {
    let mut excludes = default_server_excludes();
    let mut sca_excludes = Vec::new();
    let mut warnings = Vec::new();
    let mut honor_legacy_ignores = false;
    let mut baseline: Option<Baseline> = None;

    let mut candidate_config_dir = scan_target;
    let config_path = match find_confined_ephor_toml(repo_root, scan_target) {
        Ok(Some((dir, path))) => {
            candidate_config_dir = dir;
            Some(path)
        }
        Ok(None) => None,
        Err(warn) => {
            warnings.push(warn);
            None
        }
    };

    let mut configured_baseline_path: Option<PathBuf> = None;

    if let Some(cfg_path) = config_path {
        match CoreConfig::load_from_file(&cfg_path) {
            Ok(cfg) => {
                if !cfg.plugins.is_empty() {
                    warnings.push(format!(
                        "Ignored {} [[plugins]] directive(s) in repository ephor.toml: external plugin commands are forbidden on server-side scanners.",
                        cfg.plugins.len()
                    ));
                }

                if cfg.server.url.is_some()
                    || cfg.server.project.is_some()
                    || cfg.server.ca_cert.is_some()
                {
                    warnings.push(
                        "Ignored [server] section in repository ephor.toml during server-side scan."
                            .to_string(),
                    );
                }

                let has_custom_sast_rules = cfg
                    .engines
                    .sast
                    .rules
                    .iter()
                    .any(|r| r.trim() != "builtin:default");
                let has_custom_secrets_cfg = cfg
                    .engines
                    .secrets
                    .config
                    .as_deref()
                    .is_some_and(|c| c.trim() != "builtin:default");
                if has_custom_sast_rules || has_custom_secrets_cfg {
                    warnings.push(
                        "Ignored custom rule/config paths in repository ephor.toml: server-side scanners only execute built-in curated rule packs."
                            .to_string(),
                    );
                }

                if server_pillars.iter().any(|p| !cfg.scan.pillars.contains(p)) {
                    warnings.push(
                        "Ignored scan.pillars restriction in repository ephor.toml: server-configured pillars take precedence."
                            .to_string(),
                    );
                }

                append_exclusion_patterns(&mut excludes, cfg.scan.exclude);
                append_exclusion_patterns(&mut sca_excludes, cfg.engines.sca.exclude);
                honor_legacy_ignores = cfg.suppressions.honor_legacy_ignores;
                configured_baseline_path = cfg.scan.baseline;
            }
            Err(err) => {
                warnings.push(format!(
                    "Ignored invalid repository ephor.toml ({err}); proceeding with server defaults."
                ));
            }
        }
    }

    let baseline_rel =
        configured_baseline_path.unwrap_or_else(|| PathBuf::from(".ephor-baseline.json"));
    match resolve_confined_file(repo_root, candidate_config_dir, &baseline_rel) {
        Ok(Some(path)) => match Baseline::load(&path) {
            Ok(loaded) => baseline = Some(loaded),
            Err(err) => warnings.push(format!(
                "Ignored invalid baseline file '{}': {err}",
                baseline_rel.display()
            )),
        },
        Ok(None) => {}
        Err(reason) => warnings.push(reason),
    }

    SafeRepoConfig {
        excludes,
        sca_excludes,
        baseline,
        honor_legacy_ignores,
        warnings,
    }
}

fn find_confined_ephor_toml<'a>(
    repo_root: &'a Path,
    scan_target: &'a Path,
) -> Result<Option<(&'a Path, PathBuf)>, String> {
    let rel = Path::new("ephor.toml");
    if let Some(path) = resolve_confined_file(repo_root, scan_target, rel)? {
        return Ok(Some((scan_target, path)));
    }
    if scan_target != repo_root {
        if let Some(path) = resolve_confined_file(repo_root, repo_root, rel)? {
            return Ok(Some((repo_root, path)));
        }
    }
    Ok(None)
}

/// Validates that `relative_path` under `base_dir` has no `..`, no absolute root, no symlink
/// along its path, and resolves strictly within `repo_root`.
fn resolve_confined_file(
    repo_root: &Path,
    base_dir: &Path,
    relative_path: &Path,
) -> Result<Option<PathBuf>, String> {
    if relative_path.is_absolute() {
        return Err(format!(
            "Rejected repository path '{}': absolute paths are forbidden on server-side scanners.",
            relative_path.display()
        ));
    }

    for comp in relative_path.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            _ => {
                return Err(format!(
                    "Rejected repository path '{}': path traversal outside repository is forbidden.",
                    relative_path.display()
                ));
            }
        }
    }

    let mut cursor = base_dir.to_path_buf();
    for comp in relative_path.components() {
        if let Component::Normal(seg) = comp {
            cursor.push(seg);
            match fs::symlink_metadata(&cursor) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(format!(
                            "Rejected repository path '{}': symlinks are forbidden on server-side scanners.",
                            relative_path.display()
                        ));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err) => {
                    return Err(format!(
                        "Failed checking repository path '{}': {err}",
                        relative_path.display()
                    ));
                }
            }
        }
    }

    let Ok(meta) = fs::symlink_metadata(&cursor) else {
        return Ok(None);
    };
    if !meta.is_file() {
        return Ok(None);
    }

    let canon_root = fs::canonicalize(repo_root)
        .map_err(|err| format!("failed canonicalizing repo root: {err}"))?;
    let canon_file = fs::canonicalize(&cursor)
        .map_err(|err| format!("failed canonicalizing '{}': {err}", relative_path.display()))?;
    if !canon_file.starts_with(&canon_root) {
        return Err(format!(
            "Rejected repository path '{}': resolved outside repository root.",
            relative_path.display()
        ));
    }

    Ok(Some(cursor))
}

#[cfg(test)]
mod tests {
    use super::load_safe_repo_config;
    use std::{fs, path::PathBuf};
    use uuid::Uuid;

    struct TempRepo(PathBuf);

    impl TempRepo {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("ephor-safe-repo-config-{}", Uuid::new_v4()));
            fs::create_dir(&path).expect("create temporary repository");
            Self(path)
        }
    }

    impl Drop for TempRepo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn keeps_sca_only_repository_excludes_separate_from_global_excludes() {
        let repo = TempRepo::new();
        fs::write(
            repo.0.join("ephor.toml"),
            r#"
version = 1

[scan]
exclude = ["**/generated/**"]

[engines.sca]
exclude = ["**/tests/fixtures/**"]
"#,
        )
        .expect("write repository configuration");

        let config = load_safe_repo_config(&repo.0, &repo.0, &[]);

        assert!(config.excludes.contains(&"**/generated/**".to_string()));
        assert!(!config
            .excludes
            .contains(&"**/tests/fixtures/**".to_string()));
        assert_eq!(config.sca_excludes, ["**/tests/fixtures/**"]);
    }

    #[test]
    fn ephor_repository_excludes_test_fixtures_only_from_sca() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let repo_root = manifest_dir.ancestors().nth(2).expect("workspace root");
        let config = load_safe_repo_config(repo_root, repo_root, &[]);

        assert!(config
            .sca_excludes
            .contains(&"**/tests/fixtures/**".to_string()));
        assert!(!config
            .excludes
            .contains(&"**/tests/fixtures/**".to_string()));
    }
}
