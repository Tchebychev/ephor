use std::path::Path;
use std::process::Command;

use serde::Serialize;

use crate::manifest::ToolId;
use crate::resolver::ToolchainResolver;

/// Offline status of a single managed engine binary.
#[derive(Debug, Clone, Serialize)]
pub struct ToolStatus {
    pub tool: String,
    pub available: bool,
    pub path: Option<String>,
    pub version: Option<String>,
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
}

/// Inspects local engines, offline OSV DB, and curated rules without making any network calls.
pub fn run_doctor(resolver: &ToolchainResolver, rules_dir: Option<&Path>) -> DoctorReport {
    let tools = ToolId::all()
        .into_iter()
        .map(|tool| match resolver.resolve_binary(tool) {
            Some(path) => {
                let version = probe_version(&path, tool);
                ToolStatus {
                    tool: tool.display_name().to_string(),
                    available: true,
                    path: Some(path.display().to_string()),
                    version,
                }
            }
            None => ToolStatus {
                tool: tool.display_name().to_string(),
                available: false,
                path: None,
                version: None,
            },
        })
        .collect();

    let osv_db_dir = resolver.osv_db_dir();
    let osv_db_present = osv_db_dir
        .read_dir()
        .map_or(false, |mut entries| entries.next().is_some());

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
