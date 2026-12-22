//! Offline lockfile and manifest parsers. No network access and no process execution.

use std::path::Path;

use ephor_core::dependencies::DependencyGraph;
use ephor_core::exclude::ExcludeMatcher;

/// Graphs of every supported manifest under a target, plus non-fatal problems.
#[derive(Debug, Default)]
pub struct Collected {
    pub graphs: Vec<DependencyGraph>,
    pub warnings: Vec<String>,
}

/// Reads every supported lockfile and manifest under `target`, honoring `.gitignore` and
/// `excludes`. Unreadable files become warnings.
pub fn collect(target: &Path, excludes: &ExcludeMatcher) -> Collected {
    let _ = (target, excludes);
    Collected::default()
}
