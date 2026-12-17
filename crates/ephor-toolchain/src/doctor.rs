use std::path::Path;
use std::process::Command;

use serde::Serialize;

use crate::manifest::{current_target_triple, ToolId, ToolchainManifest};
use crate::resolver::ToolchainResolver;

/// Offline status of a single managed engine binary.
#[derive(Debug, Clone, Serialize)]
pub struct ToolStatus {
    pub tool: String,
    pub available: bool,
    pub source: Option<String>,
    pub path: Option<String>,
    pub version: Option<String>,
    pub pinned_version: Option<String>,
}

/// Complete offline diagnostic report emitted by `ephor doctor`.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub cache_dir: String,
    pub osv_db_dir: String,
    pub osv_db_present: bool,
    pub builtin_rules_dir: Option<String>,
    pub tools: Vec<ToolStatus>,
}

impl DoctorReport {
    pub fn all_tools_available(&self) -> bool {
        self.tools.iter().all(|t| t.available)
    }

    /// Returns `true` when all required engines (including built-in native secrets) and the
    /// offline OSV database are ready locally.
    pub fn is_ready(&self) -> bool {
        self.all_tools_available() && self.osv_db_present
    }
}

/// Inspects local engines, offline OSV DB, and curated rules without making any network calls.
pub fn run_doctor(resolver: &ToolchainResolver, rules_dir: Option<&Path>) -> DoctorReport {
    let manifest = ToolchainManifest::default_v1();
    let target = current_target_triple();

    let mut tools: Vec<ToolStatus> = ToolId::required()
        .into_iter()
        .map(|tool| {
            let pinned_version = manifest.find(tool, target).map(|a| a.version.clone());
            match resolver.resolve_binary_with_source(tool) {
                Some(found) => {
                    let version = probe_version(&found.path, tool);
                    ToolStatus {
                        tool: tool.display_name().to_string(),
                        available: true,
                        source: Some(found.source.as_str().to_string()),
                        path: Some(found.path.display().to_string()),
                        version,
                        pinned_version,
                    }
                }
                None => ToolStatus {
                    tool: tool.display_name().to_string(),
                    available: false,
                    source: None,
                    path: None,
                    version: None,
                    pinned_version,
                },
            }
        })
        .collect();

    tools.push(ToolStatus {
        tool: "ephor-secrets (Secrets, native)".to_string(),
        available: true,
        source: Some("builtin".to_string()),
        path: None,
        version: Some(env!("CARGO_PKG_VERSION").to_string()),
        pinned_version: None,
    });

    let osv_db_dir = resolver.osv_db_dir();
    let osv_db_present = osv_db_dir
        .read_dir()
        .is_ok_and(|mut entries| entries.next().is_some());

    DoctorReport {
        cache_dir: resolver.cache_dir().display().to_string(),
        osv_db_dir: osv_db_dir.display().to_string(),
        osv_db_present,
        builtin_rules_dir: rules_dir.map(|p| p.display().to_string()),
        tools,
    }
}

fn probe_version(path: &Path, tool: ToolId) -> Option<String> {
    let arg = match tool {
        ToolId::Gitleaks => "version",
        ToolId::OpenGrep | ToolId::OsvScanner => "--version",
    };

    let output = Command::new(path).arg(arg).output().ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !stdout.is_empty() {
        return stdout.lines().next().map(ToString::to_string);
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    stderr.lines().next().map(ToString::to_string)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::resolver::executable_name;

    #[test]
    fn reports_ready_when_cache_has_all_engines_and_osv_db() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("ephor-doctor-test-{nonce}"));
        let bin_dir = dir.join("bin");
        let db_dir = dir.join("osv-db");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&db_dir).unwrap();

        for tool in ToolId::required() {
            fs::write(bin_dir.join(executable_name(tool.binary_name())), b"stub").unwrap();
        }
        fs::write(db_dir.join("npm.zip"), b"db").unwrap();

        let report = run_doctor(&ToolchainResolver::new(dir.clone()), None);
        assert!(report.all_tools_available());
        assert!(report.osv_db_present);
        assert!(report.is_ready());
        assert_eq!(report.tools.len(), 3);
        assert!(report.tools[..2]
            .iter()
            .all(|t| t.source.as_deref() == Some("cache")));
        assert_eq!(report.tools[2].source.as_deref(), Some("builtin"));

        let _ = fs::remove_dir_all(&dir);
    }
}
