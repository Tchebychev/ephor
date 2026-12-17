use std::path::Path;

use globset::{Glob, GlobSet, GlobSetBuilder};

use crate::fingerprint::normalize_path;

/// Compiled glob matcher for filtering excluded file paths across all scan pillars.
#[derive(Debug, Clone, Default)]
pub struct ExcludeMatcher {
    set: GlobSet,
}

impl ExcludeMatcher {
    /// Compiles glob patterns into a matcher, collecting warnings for invalid patterns
    /// rather than failing the scan.
    pub fn from_patterns(patterns: &[String]) -> (Self, Vec<String>) {
        let mut builder = GlobSetBuilder::new();
        let mut warnings = Vec::new();

        for raw in patterns {
            let pattern = raw.trim();
            if pattern.is_empty() {
                continue;
            }
            match Glob::new(pattern) {
                Ok(glob) => {
                    builder.add(glob);
                }
                Err(err) => {
                    warnings.push(format!("invalid exclude glob '{pattern}': {err}"));
                }
            }
        }

        match builder.build() {
            Ok(set) => (Self { set }, warnings),
            Err(err) => {
                warnings.push(format!("failed to compile exclude globs: {err}"));
                (Self::default(), warnings)
            }
        }
    }

    /// Returns `true` when no exclude patterns are active.
    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    /// Returns `true` when `path` matches any configured exclude glob.
    pub fn is_excluded(&self, path: &str) -> bool {
        if self.set.is_empty() {
            return false;
        }
        let normalized = normalize_path(path);
        self.set.is_match(&normalized)
    }

    /// Returns `true` when `path` matches any configured exclude glob, checking both the
    /// normalized path and the path relative to `root`.
    pub fn is_excluded_under(&self, root: &Path, path: &str) -> bool {
        if self.set.is_empty() {
            return false;
        }
        let normalized = normalize_path(path);
        if self.set.is_match(&normalized) {
            return true;
        }

        let raw_root = root.to_string_lossy();
        let normalized_root = normalize_path(&raw_root);
        let root_prefix = normalized_root.trim_end_matches('/');
        if root_prefix.is_empty() || root_prefix == "." {
            return false;
        }

        normalized
            .strip_prefix(root_prefix)
            .and_then(|rest| rest.strip_prefix('/'))
            .is_some_and(|rel| self.set.is_match(rel))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_root_and_nested_directory_globs() {
        let patterns = vec![
            "**/vendor/**".to_string(),
            "**/node_modules/**".to_string(),
            "**/dist/**".to_string(),
        ];
        let (matcher, warnings) = ExcludeMatcher::from_patterns(&patterns);
        assert_eq!(warnings, Vec::<String>::new());
        assert!(!matcher.is_empty());

        assert!(matcher.is_excluded("vendor/a.go"));
        assert!(matcher.is_excluded("./vendor/a.go"));
        assert!(matcher.is_excluded("src/vendor/a.go"));
        assert!(matcher.is_excluded("src/vendor/sub/a.go"));
        assert!(matcher.is_excluded("node_modules/lodash/index.js"));
        assert!(matcher.is_excluded("apps/web/node_modules/pkg/index.js"));
        assert!(matcher.is_excluded("dist/bundle.js"));

        assert!(!matcher.is_excluded("src/app.go"));
        assert!(!matcher.is_excluded("src/myvendor/a.go"));
    }

    #[test]
    fn normalizes_windows_backslashes_and_dot_slash() {
        let patterns = vec!["**/vendor/**".to_string(), "*.min.js".to_string()];
        let (matcher, warnings) = ExcludeMatcher::from_patterns(&patterns);
        assert_eq!(warnings, Vec::<String>::new());

        assert!(matcher.is_excluded(r"vendor\a.go"));
        assert!(matcher.is_excluded(r".\vendor\a.go"));
        assert!(matcher.is_excluded(r"src\vendor\lib\pkg.go"));
        assert!(matcher.is_excluded(r"web\assets\bundle.min.js"));
        assert!(!matcher.is_excluded(r"src\main.go"));
    }

    #[test]
    fn matches_wildcards_and_root_relative_paths() {
        let patterns = vec![
            "*.min.js".to_string(),
            "**/*.generated.go".to_string(),
            "generated/**".to_string(),
        ];
        let (matcher, warnings) = ExcludeMatcher::from_patterns(&patterns);
        assert_eq!(warnings, Vec::<String>::new());

        assert!(matcher.is_excluded("app.min.js"));
        assert!(matcher.is_excluded("web/static/app.min.js"));
        assert!(matcher.is_excluded("schema.generated.go"));
        assert!(matcher.is_excluded("api/v1/schema.generated.go"));
        assert!(!matcher.is_excluded("api/v1/schema.go"));

        let unix_root = Path::new("/workspace/repo");
        assert!(matcher.is_excluded_under(unix_root, "/workspace/repo/generated/client.go"));
        assert!(!matcher.is_excluded_under(unix_root, "/workspace/repo/src/client.go"));

        let win_root = Path::new(r"C:\workspace\repo");
        assert!(matcher.is_excluded_under(win_root, r"C:\workspace\repo\generated\client.go"));
    }

    #[test]
    fn emits_warnings_for_invalid_globs_while_keeping_valid_ones() {
        let patterns = vec![
            "**/vendor/**".to_string(),
            "[unclosed".to_string(),
            "   ".to_string(),
            "*.min.js".to_string(),
        ];
        let (matcher, warnings) = ExcludeMatcher::from_patterns(&patterns);

        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("[unclosed"));
        assert!(matcher.is_excluded("vendor/a.go"));
        assert!(matcher.is_excluded("dist/app.min.js"));
        assert!(!matcher.is_excluded("src/main.rs"));
    }

    #[test]
    fn empty_matcher_excludes_nothing() {
        let (matcher, warnings) = ExcludeMatcher::from_patterns(&[]);
        assert_eq!(warnings, Vec::<String>::new());
        assert!(matcher.is_empty());
        assert!(!matcher.is_excluded("vendor/a.go"));
        assert!(!matcher.is_excluded_under(Path::new("."), "vendor/a.go"));
    }
}
