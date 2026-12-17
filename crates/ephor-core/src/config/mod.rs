use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::model::{Pillar, Severity};

/// Errors encountered while loading or validating `ephor.toml`.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML configuration: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("unsupported config version {0} (expected 1)")]
    UnsupportedVersion(u32),
}

/// Top-level `ephor.toml` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub scan: ScanConfig,
    #[serde(default)]
    pub suppressions: SuppressionConfig,
    #[serde(default)]
    pub engines: EnginesConfig,
    #[serde(default)]
    pub plugins: Vec<PluginConfig>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: default_version(),
            scan: ScanConfig::default(),
            suppressions: SuppressionConfig::default(),
            engines: EnginesConfig::default(),
            plugins: Vec::new(),
        }
    }
}

impl Config {
    pub fn parse_toml(raw: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(raw)?;
        if cfg.version != 1 {
            return Err(ConfigError::UnsupportedVersion(cfg.version));
        }
        Ok(cfg)
    }

    pub fn load_from_file(path: &Path) -> Result<Self, ConfigError> {
        let raw = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse_toml(&raw)
    }

    pub fn load_or_default(path: &Path) -> Result<Self, ConfigError> {
        if path.exists() {
            Self::load_from_file(path)
        } else {
            Ok(Self::default())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanConfig {
    #[serde(default = "default_pillars")]
    pub pillars: Vec<Pillar>,
    #[serde(default = "default_fail_on")]
    pub fail_on: Severity,
    #[serde(default)]
    pub allow_partial: bool,
    #[serde(default)]
    pub baseline: Option<PathBuf>,
    #[serde(default = "default_excludes")]
    pub exclude: Vec<String>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            pillars: default_pillars(),
            fail_on: default_fail_on(),
            allow_partial: false,
            baseline: None,
            exclude: default_excludes(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressionConfig {
    #[serde(default)]
    pub honor_legacy_ignores: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnginesConfig {
    #[serde(default)]
    pub sast: SastEngineConfig,
    #[serde(default)]
    pub sca: ScaEngineConfig,
    #[serde(default)]
    pub secrets: SecretsEngineConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SastEngineConfig {
    #[serde(default = "default_sast_provider")]
    pub provider: String,
    #[serde(default = "default_sast_rules")]
    pub rules: Vec<String>,
}

impl Default for SastEngineConfig {
    fn default() -> Self {
        Self {
            provider: default_sast_provider(),
            rules: default_sast_rules(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScaEngineConfig {
    #[serde(default = "default_sca_provider")]
    pub provider: String,
}

impl Default for ScaEngineConfig {
    fn default() -> Self {
        Self {
            provider: default_sca_provider(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretsEngineConfig {
    #[serde(default = "default_secrets_provider")]
    pub provider: String,
    #[serde(default)]
    pub config: Option<String>,
}

impl Default for SecretsEngineConfig {
    fn default() -> Self {
        Self {
            provider: default_secrets_provider(),
            config: Some("builtin:default".to_string()),
        }
    }
}

/// Level-3 extensibility: external CLI scanner emitting SARIF 2.1.0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginConfig {
    pub name: String,
    pub pillar: Pillar,
    pub command: Vec<String>,
}

const fn default_version() -> u32 {
    1
}

fn default_pillars() -> Vec<Pillar> {
    Pillar::all().to_vec()
}

const fn default_fail_on() -> Severity {
    Severity::High
}

fn default_excludes() -> Vec<String> {
    vec![
        "**/node_modules/**".to_string(),
        "**/vendor/**".to_string(),
        "**/target/**".to_string(),
        "**/dist/**".to_string(),
        "**/.git/**".to_string(),
    ]
}

fn default_sast_provider() -> String {
    "opengrep".to_string()
}

fn default_sast_rules() -> Vec<String> {
    vec!["builtin:default".to_string()]
}

fn default_sca_provider() -> String {
    "osv".to_string()
}

fn default_secrets_provider() -> String {
    "gitleaks".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_example_config_file() {
        let raw = include_str!("../../../../ephor.example.toml");
        let cfg = Config::parse_toml(raw).expect("example config must parse");
        assert_eq!(cfg.version, 1);
        assert_eq!(cfg.scan.fail_on, Severity::High);
        assert!(!cfg.scan.allow_partial);
        assert_eq!(cfg.engines.sast.provider, "opengrep");
        assert_eq!(cfg.engines.sca.provider, "osv");
        assert_eq!(cfg.engines.secrets.provider, "gitleaks");
    }

    #[test]
    fn rejects_unknown_version() {
        let err = Config::parse_toml("version = 99").unwrap_err();
        assert!(matches!(err, ConfigError::UnsupportedVersion(99)));
    }
}
