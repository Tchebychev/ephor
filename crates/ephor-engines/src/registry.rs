use std::path::PathBuf;

use ephor_core::config::Config;
use ephor_core::dependencies::DependencyGraph;
use ephor_core::scanner::Scanner;

use crate::plugin::sarif_cli::SarifCliPlugin;
use crate::sast::opengrep::OpenGrepAdapter;
use crate::sca::osv::OsvAdapter;
use crate::secrets::gitleaks::GitleaksAdapter;
use crate::secrets::native::NativeSecretsScanner;

/// Resolved local paths for V1 external engines, curated rules, and offline databases.
#[derive(Debug, Clone)]
pub struct EnginePaths {
    pub opengrep: PathBuf,
    pub osv_scanner: PathBuf,
    pub gitleaks: PathBuf,
    pub osv_db_dir: Option<PathBuf>,
    pub default_sast_rules: Option<PathBuf>,
    pub default_gitleaks_config: Option<PathBuf>,
}

/// Builds the active scanner set from `ephor.toml` and resolved offline toolchain paths.
pub fn build_scanners(config: &Config, paths: &EnginePaths) -> Vec<Box<dyn Scanner>> {
    build_scanners_with_dependencies(config, paths, &[])
}

/// Like [`build_scanners`]; the SCA engine also matches the packages of resolved `graphs`.
pub fn build_scanners_with_dependencies(
    config: &Config,
    paths: &EnginePaths,
    graphs: &[DependencyGraph],
) -> Vec<Box<dyn Scanner>> {
    let mut scanners: Vec<Box<dyn Scanner>> = Vec::new();

    if config.engines.sast.provider == "opengrep" {
        let mut rule_paths = Vec::new();
        for entry in &config.engines.sast.rules {
            if entry == "builtin:default" {
                if let Some(default_rules) = &paths.default_sast_rules {
                    rule_paths.push(default_rules.clone());
                }
            } else {
                rule_paths.push(PathBuf::from(entry));
            }
        }
        scanners.push(Box::new(OpenGrepAdapter::new(
            paths.opengrep.clone(),
            rule_paths,
        )));
    }

    if config.engines.sca.provider == "osv" {
        let adapter = OsvAdapter::new(paths.osv_scanner.clone(), paths.osv_db_dir.clone())
            .with_dependency_graphs(graphs);
        scanners.push(Box::new(adapter));
    }

    let secrets_cfg = match config.engines.secrets.config.as_deref() {
        Some("builtin:default") => paths.default_gitleaks_config.clone(),
        Some(custom) => Some(PathBuf::from(custom)),
        None => None,
    };
    match config.engines.secrets.provider.as_str() {
        "gitleaks" => {
            scanners.push(Box::new(GitleaksAdapter::new(
                paths.gitleaks.clone(),
                secrets_cfg,
            )));
        }
        "native" | "ephor-secrets" => {
            scanners.push(Box::new(NativeSecretsScanner::new(secrets_cfg)));
        }
        _ => {}
    }

    for plugin in &config.plugins {
        scanners.push(Box::new(SarifCliPlugin::new(
            plugin.name.clone(),
            plugin.pillar,
            plugin.command.clone(),
        )));
    }

    scanners
}
