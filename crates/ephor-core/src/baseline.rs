use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::model::Finding;

/// Errors encountered while reading or writing a baseline file.
#[derive(Debug, Error)]
pub enum BaselineError {
    #[error("failed to access baseline file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse baseline JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported baseline schema version {0} (expected 1)")]
    UnsupportedVersion(u32),
}

/// Versioned baseline storing stable fingerprints of accepted legacy findings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    pub version: u32,
    pub fingerprints: BTreeSet<String>,
}

impl Default for Baseline {
    fn default() -> Self {
        Self {
            version: 1,
            fingerprints: BTreeSet::new(),
        }
    }
}

impl Baseline {
    pub fn from_findings(findings: &[Finding]) -> Self {
        let fingerprints = findings.iter().map(|f| f.fingerprint.clone()).collect();
        Self {
            version: 1,
            fingerprints,
        }
    }

    pub fn load(path: &Path) -> Result<Self, BaselineError> {
        let raw = fs::read_to_string(path).map_err(|source| BaselineError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let parsed: Self = serde_json::from_str(&raw)?;
        if parsed.version != 1 {
            return Err(BaselineError::UnsupportedVersion(parsed.version));
        }
        Ok(parsed)
    }

    pub fn save(&self, path: &Path) -> Result<(), BaselineError> {
        let serialized = serde_json::to_string_pretty(self)?;
        fs::write(path, format!("{serialized}\n")).map_err(|source| BaselineError::Io {
            path: path.to_path_buf(),
            source,
        })
    }

    pub fn contains(&self, fingerprint: &str) -> bool {
        self.fingerprints.contains(fingerprint)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::model::{Location, Pillar, Severity};

    #[test]
    fn builds_and_queries_baseline() {
        let finding = Finding {
            pillar: Pillar::Sast,
            rule_id: "sast.js.no-eval".to_string(),
            title: "Avoid eval".to_string(),
            message: "Dangerous eval call".to_string(),
            severity: Severity::High,
            location: Location {
                file: "src/app.js".to_string(),
                start_line: 10,
                end_line: None,
                start_column: None,
                end_column: None,
            },
            fingerprint: "abc123".to_string(),
            engine: "opengrep".to_string(),
            snippet: None,
            remediation: None,
            metadata: BTreeMap::new(),
        };

        let baseline = Baseline::from_findings(&[finding]);
        assert!(baseline.contains("abc123"));
        assert!(!baseline.contains("other"));
    }
}
