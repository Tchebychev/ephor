use std::collections::BTreeMap;

use ephor_core::model::{ScanReport, Severity};
use ephor_core::reporter::{ReportError, Reporter};
use serde::Serialize;

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// Unified SARIF 2.1.0 reporter compatible with GitHub Code Scanning and GitLab Security reports.
#[derive(Debug, Default)]
pub struct SarifReporter;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDocument {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRun {
    tool: SarifTool,
    results: Vec<SarifResult>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifTool {
    driver: SarifDriver,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDriver {
    name: &'static str,
    version: &'static str,
    information_uri: &'static str,
    rules: Vec<SarifRule>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRule {
    id: String,
    short_description: SarifText,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    rule_id: String,
    level: &'static str,
    message: SarifText,
    locations: Vec<SarifLocation>,
    partial_fingerprints: BTreeMap<&'static str, String>,
    properties: SarifProperties,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifText {
    text: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation {
    physical_location: SarifPhysicalLocation,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation {
    artifact_location: SarifArtifactLocation,
    region: SarifRegion,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifArtifactLocation {
    uri: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    start_line: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    end_line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_column: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    end_column: Option<u32>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifProperties {
    pillar: &'static str,
    severity: &'static str,
    engine: String,
}

impl Reporter for SarifReporter {
    fn name(&self) -> &'static str {
        "sarif"
    }

    fn render(&self, report: &ScanReport) -> Result<String, ReportError> {
        let mut unique_rules: BTreeMap<String, String> = BTreeMap::new();
        let mut results = Vec::with_capacity(report.findings.len());

        for finding in &report.findings {
            unique_rules
                .entry(finding.rule_id.clone())
                .or_insert_with(|| finding.title.clone());

            let mut partial_fingerprints = BTreeMap::new();
            partial_fingerprints.insert("ephor/v1", finding.fingerprint.clone());

            results.push(SarifResult {
                rule_id: finding.rule_id.clone(),
                level: severity_to_sarif_level(finding.severity),
                message: SarifText {
                    text: finding.message.clone(),
                },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation {
                            uri: finding.location.file.clone(),
                        },
                        region: SarifRegion {
                            start_line: finding.location.start_line.max(1),
                            end_line: finding.location.end_line,
                            start_column: finding.location.start_column,
                            end_column: finding.location.end_column,
                        },
                    },
                }],
                partial_fingerprints,
                properties: SarifProperties {
                    pillar: finding.pillar.as_str(),
                    severity: finding.severity.as_str(),
                    engine: finding.engine.clone(),
                },
            });
        }

        let rules = unique_rules
            .into_iter()
            .map(|(id, desc)| SarifRule {
                id,
                short_description: SarifText { text: desc },
            })
            .collect();

        let doc = SarifDocument {
            schema: SARIF_SCHEMA,
            version: "2.1.0",
            runs: vec![SarifRun {
                tool: SarifTool {
                    driver: SarifDriver {
                        name: "ephor",
                        version: env!("CARGO_PKG_VERSION"),
                        information_uri: "https://github.com/Tchebychev/ephor",
                        rules,
                    },
                },
                results,
            }],
        };

        serde_json::to_string_pretty(&doc)
            .map(|s| format!("{s}\n"))
            .map_err(|err| ReportError::Serialization(err.to_string()))
    }
}

const fn severity_to_sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ephor_core::model::{Finding, Location, Pillar, ScanSummary};

    #[test]
    fn renders_valid_sarif_2_1_0_json() {
        let report = ScanReport {
            schema_version: ScanReport::CURRENT_SCHEMA_VERSION,
            target: ".".to_string(),
            findings: vec![Finding {
                pillar: Pillar::Sast,
                rule_id: "sast.py.sql-injection".to_string(),
                title: "SQL injection".to_string(),
                message: "Unsanitized SQL query".to_string(),
                severity: Severity::High,
                location: Location {
                    file: "app.py".to_string(),
                    start_line: 42,
                    end_line: None,
                    start_column: None,
                    end_column: None,
                },
                fingerprint: "deadbeef".to_string(),
                engine: "opengrep".to_string(),
                snippet: None,
                remediation: None,
                metadata: BTreeMap::new(),
            }],
            suppressed: Vec::new(),
            outcomes: Vec::new(),
            warnings: Vec::new(),
            summary: ScanSummary {
                total_active: 1,
                ..ScanSummary::default()
            },
        };

        let rendered = SarifReporter.render(&report).expect("must render");
        let parsed: serde_json::Value = serde_json::from_str(&rendered).expect("valid JSON");
        assert_eq!(parsed["version"], "2.1.0");
        assert_eq!(parsed["runs"][0]["tool"]["driver"]["name"], "ephor");
        assert_eq!(parsed["runs"][0]["results"][0]["level"], "error");
        assert_eq!(
            parsed["runs"][0]["results"][0]["partialFingerprints"]["ephor/v1"],
            "deadbeef"
        );
    }
}
