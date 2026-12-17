use std::env;
use std::path::{Path, PathBuf};

use crate::manifest::ToolId;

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

    /// Resolves a tool binary strictly offline: checks `<cache_dir>/bin` first, then `PATH`.
    pub fn resolve_binary(&self, tool: ToolId) -> Option<PathBuf> {
        let exe = executable_name(tool.binary_name());

        let cached = self.bin_dir().join(&exe);
        if cached.is_file() {
            return Some(cached);
        }

        let path_var = env::var_os("PATH")?;
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join(&exe);
            if candidate.is_file() {
                return Some(candidate);
            }
        }

        None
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
