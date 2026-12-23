use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::dependencies::DependencyGraph;

/// Security analysis pillar covered by ephor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Pillar {
    Sast,
    Sca,
    Secrets,
}

impl Pillar {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sast => "sast",
            Self::Sca => "sca",
            Self::Secrets => "secrets",
        }
    }

    pub const fn all() -> [Self; 3] {
        [Self::Sast, Self::Sca, Self::Secrets]
    }
}

impl fmt::Display for Pillar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Pillar {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "sast" => Ok(Self::Sast),
            "sca" => Ok(Self::Sca),
            "secrets" | "secret" => Ok(Self::Secrets),
            other => Err(format!(
                "unknown pillar: '{other}' (expected sast, sca, or secrets)"
            )),
        }
    }
}

/// Canonical finding severity ordered from lowest to highest risk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" | "note" => Ok(Self::Info),
            "low" => Ok(Self::Low),
            "medium" | "moderate" | "warning" => Ok(Self::Medium),
            "high" | "error" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            other => Err(format!(
                "unknown severity: '{other}' (expected critical, high, medium, low, or info)"
            )),
        }
    }
}

/// Source code or manifest location for a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    pub file: String,
    pub start_line: u32,
    pub end_line: Option<u32>,
    pub start_column: Option<u32>,
    pub end_column: Option<u32>,
}

/// Actionable remediation guidance attached to a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Remediation {
    pub summary: String,
    pub fixed_version: Option<String>,
    pub reference_url: Option<String>,
}

/// Canonical security finding produced by any ephor engine or plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub pillar: Pillar,
    pub rule_id: String,
    pub title: String,
    pub message: String,
    pub severity: Severity,
    pub location: Location,
    pub fingerprint: String,
    pub engine: String,
    pub snippet: Option<String>,
    pub remediation: Option<Remediation>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

/// Execution outcome status of an individual engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum EngineStatus {
    Succeeded,
    Failed { reason: String },
    Skipped { reason: String },
}

/// Telemetry and status for one engine execution in a scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineOutcome {
    pub engine: String,
    pub pillar: Pillar,
    pub status: EngineStatus,
    pub findings_count: usize,
    pub duration_ms: u64,
}

/// Mechanism that suppressed a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuppressionSource {
    Inline,
    LegacyInline,
    Baseline,
}

/// Finding retained for auditability after suppression.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressedFinding {
    pub finding: Finding,
    pub source: SuppressionSource,
    pub reason: String,
}

/// Aggregated counters for a completed scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSummary {
    pub total_active: usize,
    pub total_suppressed: usize,
    pub by_severity: BTreeMap<Severity, usize>,
    pub by_pillar: BTreeMap<Pillar, usize>,
    pub engines_succeeded: usize,
    pub engines_failed: usize,
    pub engines_skipped: usize,
}

/// Top-level normalized scan report consumed by all reporters and policy checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: u32,
    pub target: String,
    pub findings: Vec<Finding>,
    pub suppressed: Vec<SuppressedFinding>,
    pub outcomes: Vec<EngineOutcome>,
    #[serde(default)]
    pub warnings: Vec<String>,
    pub summary: ScanSummary,
    /// Graphs collected with the SCA pillar. `None` when not collected (older reports,
    /// pillar not selected); `Some` but empty when the target has no supported manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependency_graphs: Option<Vec<DependencyGraph>>,
}

impl ScanReport {
    pub const CURRENT_SCHEMA_VERSION: u32 = 1;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_ordering_is_ascending() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
        assert!(Severity::High < Severity::Critical);
    }

    #[test]
    fn pillar_and_severity_parse_case_insensitively() {
        assert_eq!("SAST".parse::<Pillar>().unwrap(), Pillar::Sast);
        assert_eq!("secrets".parse::<Pillar>().unwrap(), Pillar::Secrets);
        assert_eq!("HIGH".parse::<Severity>().unwrap(), Severity::High);
        assert_eq!("moderate".parse::<Severity>().unwrap(), Severity::Medium);
    }
}
