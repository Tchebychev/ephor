pub mod baseline;
pub mod doctor;
pub mod push;
pub mod scan;
pub mod setup;
pub mod update;

use std::env;
use std::path::{Path, PathBuf};

use ephor_engines::registry::EnginePaths;
use ephor_toolchain::manifest::ToolId;
use ephor_toolchain::resolver::ToolchainResolver;

/// Resolves built-in curated rule directory strictly offline.
pub fn locate_builtin_rules_dir(resolver: &ToolchainResolver) -> Option<PathBuf> {
    if let Ok(explicit) = env::var("EPHOR_RULES_DIR") {
        let path = PathBuf::from(explicit);
        if path.is_dir() {
            return Some(path);
        }
    }

    let local = PathBuf::from("rules");
    if local.is_dir() {
        return Some(local);
    }

    let cached = resolver.cache_dir().join("rules");
    if cached.is_dir() {
        return Some(cached);
    }

    None
}

/// Resolves local engine binaries, curated rules, and offline DB directories.
pub fn resolve_engine_paths(resolver: &ToolchainResolver) -> EnginePaths {
    let rules_dir = locate_builtin_rules_dir(resolver);
    let default_sast_rules = rules_dir
        .as_ref()
        .map(|d| d.join("sast"))
        .filter(|p| p.is_dir());
    let default_gitleaks_config = rules_dir
        .as_ref()
        .map(|d| d.join("secrets").join("gitleaks.toml"))
        .filter(|p| p.is_file());

    let osv_db_dir = resolver.osv_db_dir();
    let osv_db_opt = osv_db_dir.is_dir().then_some(osv_db_dir);

    EnginePaths {
        opengrep: resolver.resolve_binary_or_name(ToolId::OpenGrep),
        osv_scanner: resolver.resolve_binary_or_name(ToolId::OsvScanner),
        gitleaks: resolver.resolve_binary_or_name(ToolId::Gitleaks),
        osv_db_dir: osv_db_opt,
        default_sast_rules,
        default_gitleaks_config,
    }
}

pub fn resolve_config_path(target: &Path, explicit: Option<&Path>) -> PathBuf {
    explicit.map_or_else(|| target.join("ephor.toml"), Path::to_path_buf)
}
