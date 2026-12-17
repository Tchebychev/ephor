use std::env;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::manifest::ToolId;

/// Origin from which a local engine binary was resolved offline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BinarySource {
    Cache,
    Path,
}

impl BinarySource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cache => "cache",
            Self::Path => "PATH",
        }
    }
}

/// Resolved local engine executable along with its resolution source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBinary {
    pub path: PathBuf,
    pub source: BinarySource,
}

/// Offline-only resolver locating engine binaries and cached databases locally.
/// Never initiates network connections.
#[derive(Debug, Clone)]
pub struct ToolchainResolver {
    cache_dir: PathBuf,
}

impl ToolchainResolver {
    pub const fn new(cache_dir: PathBuf) -> Self {
        Self { cache_dir }
    }

    pub fn from_env() -> Self {
        Self::new(default_cache_dir())
    }

    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    pub fn bin_dir(&self) -> PathBuf {
        self.cache_dir.join("bin")
    }

    pub fn osv_db_dir(&self) -> PathBuf {
        self.cache_dir.join("osv-db")
    }

    /// Resolves a tool binary strictly offline along with its source (`cache` takes priority over `PATH`).
    pub fn resolve_binary_with_source(&self, tool: ToolId) -> Option<ResolvedBinary> {
        let exe = executable_name(tool.binary_name());

        let cached = self.bin_dir().join(&exe);
        if cached.is_file() {
            return Some(ResolvedBinary {
                path: cached,
                source: BinarySource::Cache,
            });
        }

        let path_var = env::var_os("PATH")?;
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join(&exe);
            if candidate.is_file() {
                return Some(ResolvedBinary {
                    path: candidate,
                    source: BinarySource::Path,
                });
            }
        }

        None
    }

    /// Resolves a tool binary strictly offline: checks `<cache_dir>/bin` first, then `PATH`.
    pub fn resolve_binary(&self, tool: ToolId) -> Option<PathBuf> {
        self.resolve_binary_with_source(tool).map(|r| r.path)
    }

    /// Resolves a binary path or returns the bare executable name so adapters emit a clean `MissingBinary`.
    pub fn resolve_binary_or_name(&self, tool: ToolId) -> PathBuf {
        self.resolve_binary(tool)
            .unwrap_or_else(|| PathBuf::from(executable_name(tool.binary_name())))
    }
}

pub fn default_cache_dir() -> PathBuf {
    if let Ok(explicit) = env::var("EPHOR_CACHE_DIR") {
        if !explicit.trim().is_empty() {
            return PathBuf::from(explicit);
        }
    }
    if let Ok(xdg) = env::var("XDG_CACHE_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("ephor");
        }
    }
    if cfg!(windows) {
        if let Ok(local_app_data) = env::var("LOCALAPPDATA") {
            return PathBuf::from(local_app_data).join("ephor");
        }
    }
    if let Ok(home) = env::var("HOME") {
        return PathBuf::from(home).join(".cache").join("ephor");
    }
    PathBuf::from(".ephor-cache")
}

pub fn executable_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_string()
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    #[test]
    fn resolves_cached_binary_strictly_offline() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = env::temp_dir().join(format!("ephor-resolver-test-{nonce}"));
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&bin_dir).expect("create temp bin dir");
        let exe_path = bin_dir.join(executable_name("gitleaks"));
        fs::write(&exe_path, b"stub").expect("write stub binary");

        let resolver = ToolchainResolver::new(dir.clone());
        let resolved = resolver
            .resolve_binary_with_source(ToolId::Gitleaks)
            .expect("must resolve cached binary");
        assert_eq!(resolved.source, BinarySource::Cache);
        assert_eq!(resolved.path, exe_path);

        let _ = fs::remove_dir_all(&dir);
    }
}
