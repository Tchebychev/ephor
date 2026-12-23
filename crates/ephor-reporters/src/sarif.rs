use std::collections::BTreeMap;

use ephor_core::fingerprint::normalize_path;
use ephor_core::model::{Finding, ScanReport, Severity};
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
    full_description: SarifText,
    help: SarifText,
    #[serde(skip_serializing_if = "Option::is_none")]
    help_uri: Option<String>,
    default_configuration: SarifRuleConfig,
    properties: SarifRuleProperties,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRuleConfig {
    level: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRuleProperties {
    #[serde(rename = "security-severity")]
    security_severity: &'static str,
    tags: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    rule_id: String,
    rule_index: usize,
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
        let mut rule_indices: BTreeMap<String, usize> = BTreeMap::new();
        let mut rules: Vec<SarifRule> = Vec::new();
        let mut results = Vec::with_capacity(report.findings.len());

        for finding in &report.findings {
            let rule_index = if let Some(&existing) = rule_indices.get(&finding.rule_id) {
                existing
            } else {
                let idx = rules.len();
                rule_indices.insert(finding.rule_id.clone(), idx);
                rules.push(build_rule(finding));
                idx
            };

            let mut partial_fingerprints = BTreeMap::new();
            partial_fingerprints.insert("ephor/v1", finding.fingerprint.clone());
            partial_fingerprints.insert("primaryLocationLineHash", finding.fingerprint.clone());

            let message_text = if finding.message.trim().is_empty() {
                finding.title.clone()
            } else {
                finding.message.clone()
            };

            results.push(SarifResult {
                rule_id: finding.rule_id.clone(),
                rule_index,
                level: severity_to_sarif_level(finding.severity),
                message: SarifText { text: message_text },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation {
                            uri: sanitize_sarif_uri(&finding.location.file, &report.target),
                        },
                        region: sanitize_region(finding),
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

fn build_rule(finding: &Finding) -> SarifRule {
    let short_text = if finding.title.trim().is_empty() {
        finding.rule_id.clone()
    } else {
        finding.title.clone()
    };
    let full_text = if finding.message.trim().is_empty() {
        short_text.clone()
    } else {
        finding.message.clone()
    };
    let help_text = finding.remediation.as_ref().map_or_else(
        || {
            format!(
                "Review finding '{}' reported by {}.",
                finding.rule_id, finding.engine
            )
        },
        |rem| rem.summary.clone(),
    );
    let help_uri = finding
        .remediation
        .as_ref()
        .and_then(|rem| rem.reference_url.clone())
        .filter(|u| u.starts_with("https://") || u.starts_with("http://"));

    let mut tags = vec![
        "security".to_string(),
        finding.pillar.as_str().to_string(),
        format!("engine/{}", finding.engine),
    ];
    if let Some(cwe) = finding.metadata.get("cwe") {
        tags.push(cwe.clone());
    }

    SarifRule {
        id: finding.rule_id.clone(),
        short_description: SarifText { text: short_text },
        full_description: SarifText { text: full_text },
        help: SarifText { text: help_text },
        help_uri,
        default_configuration: SarifRuleConfig {
            level: severity_to_sarif_level(finding.severity),
        },
        properties: SarifRuleProperties {
            security_severity: severity_to_security_score(finding.severity),
            tags,
        },
    }
}

/// Ensures emitted SARIF artifact URIs are always relative POSIX paths for GitHub Code Scanning.
fn sanitize_sarif_uri(raw_file: &str, target: &str) -> String {
    let normalized = normalize_path(raw_file);
    let normalized_target = normalize_path(target);
    let trimmed_target = normalized_target.trim_end_matches('/');

    let relative = if !trimmed_target.is_empty() && trimmed_target != "." {
        normalized
            .strip_prefix(trimmed_target)
            .and_then(|rest| rest.strip_prefix('/'))
            .unwrap_or(&normalized)
    } else {
        normalized.as_str()
    };

    // Strip any Windows drive letter (`C:/...`) or leading slashes so URI remains relative.
    let without_drive = if relative.len() >= 3
        && relative.as_bytes()[0].is_ascii_alphabetic()
        && relative.as_bytes()[1] == b':'
        && relative.as_bytes()[2] == b'/'
    {
        &relative[3..]
    } else {
        relative
    };

    let clean = without_drive.trim_start_matches('/');
    if clean.is_empty() {
        "unknown".to_string()
    } else {
        clean.to_string()
    }
}

fn sanitize_region(finding: &Finding) -> SarifRegion {
    let start_line = finding.location.start_line.max(1);
    let end_line = finding.location.end_line.filter(|&end| end >= start_line);
    let start_column = finding.location.start_column.filter(|&col| col >= 1);
    let end_column = finding.location.end_column.filter(|&col| {
        if col == 0 {
            return false;
        }
        let same_line = end_line.is_none_or(|end| end == start_line);
        if same_line {
            start_column.is_none_or(|sc| col >= sc)
        } else {
            true
        }
    });

    SarifRegion {
        start_line,
        end_line,
        start_column,
        end_column,
    }
}

const fn severity_to_sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

const fn severity_to_security_score(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "9.5",
        Severity::High => "7.5",
        Severity::Medium => "5.0",
        Severity::Low => "2.5",
        Severity::Info => "0.1",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ephor_core::model::{Location, Pillar, Remediation, ScanSummary};

    #[test]
    fn renders_valid_sarif_2_1_0_json() {
        let mut metadata = BTreeMap::new();
        metadata.insert("cwe".to_string(), "CWE-89".to_string());

        let report = ScanReport {
            schema_version: ScanReport::CURRENT_SCHEMA_VERSION,
            target: "/workspace/repo".to_string(),
            findings: vec![Finding {
                pillar: Pillar::Sast,
                rule_id: "sast.py.sql-injection".to_string(),
                title: "SQL injection".to_string(),
                message: "Unsanitized SQL query".to_string(),
                severity: Severity::High,
                location: Location {
                    file: "/workspace/repo/src/app.py".to_string(),
                    start_line: 42,
                    end_line: Some(42),
                    start_column: Some(5),
                    end_column: Some(30),
                },
                fingerprint: "deadbeef".to_string(),
                engine: "opengrep".to_string(),
                snippet: None,
                remediation: Some(Remediation {
                    summary: "Use parameterized SQL queries.".to_string(),
                    fixed_version: None,
                    reference_url: Some(
                        "https://cwe.mitre.org/data/definitions/89.html".to_string(),
                    ),
                }),
                metadata,
            }],
            suppressed: Vec::new(),
            outcomes: Vec::new(),
            warnings: Vec::new(),
            dependency_graphs: None,
            summary: ScanSummary {
                total_active: 1,
                ..ScanSummary::default()
            },
        };

        let rendered = SarifReporter.render(&report).expect("must render");
        let parsed: serde_json::Value = serde_json::from_str(&rendered).expect("valid JSON");
        assert_eq!(parsed["version"], "2.1.0");
        assert_eq!(parsed["runs"][0]["tool"]["driver"]["name"], "ephor");
        let first_rule = &parsed["runs"][0]["tool"]["driver"]["rules"][0];
        assert_eq!(first_rule["id"], "sast.py.sql-injection");
        assert_eq!(first_rule["properties"]["security-severity"], "7.5");
        let first_result = &parsed["runs"][0]["results"][0];
        assert_eq!(first_result["ruleIndex"], 0);
        assert_eq!(first_result["level"], "error");
        let artifact_uri =
            &first_result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"];
        assert_eq!(artifact_uri, "src/app.py");
        assert_eq!(first_result["partialFingerprints"]["ephor/v1"], "deadbeef");
    }

    #[test]
    fn sanitizes_regions_and_windows_uris_for_code_scanning() {
        assert_eq!(
            sanitize_sarif_uri(r"C:\repo\src\main.rs", r"C:\repo"),
            "src/main.rs"
        );
        assert_eq!(sanitize_sarif_uri("/abs/path/a.py", "."), "abs/path/a.py");

        let finding = Finding {
            pillar: Pillar::Sca,
            rule_id: "GHSA-test".to_string(),
            title: "Test".to_string(),
            message: "Msg".to_string(),
            severity: Severity::Critical,
            location: Location {
                file: "package-lock.json".to_string(),
                start_line: 0,
                end_line: Some(0),
                start_column: Some(0),
                end_column: Some(0),
            },
            fingerprint: "abc".to_string(),
            engine: "osv-scanner".to_string(),
            snippet: None,
            remediation: None,
            metadata: BTreeMap::new(),
        };
        let region = sanitize_region(&finding);
        assert_eq!(region.start_line, 1);
        assert_eq!(region.end_line, None);
        assert_eq!(region.start_column, None);
        assert_eq!(region.end_column, None);
    }
}
