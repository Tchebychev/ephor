use std::collections::BTreeMap;
use std::process::Command;

use ephor_core::fingerprint::{compute_fingerprint, normalize_path};
use ephor_core::model::{Finding, Location, Pillar, Severity};
use ephor_core::scanner::{Capabilities, EngineError, EngineKind, ScanRequest, Scanner};
use serde::Deserialize;

/// Level-3 extensibility adapter: runs any external CLI command emitting SARIF 2.1.0 on stdout.
#[derive(Debug, Clone)]
pub struct SarifCliPlugin {
    name: String,
    pillar: Pillar,
    command: Vec<String>,
}

impl SarifCliPlugin {
    pub const fn new(name: String, pillar: Pillar, command: Vec<String>) -> Self {
        Self {
            name,
            pillar,
            command,
        }
    }
}

impl Scanner for SarifCliPlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn pillar(&self) -> Pillar {
        self.pillar
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            supports_offline: true,
            supports_diff: false,
            supports_staged: false,
            kind: EngineKind::ExternalAdapter,
        }
    }

    fn scan(&self, request: &ScanRequest) -> Result<Vec<Finding>, EngineError> {
        let Some((program, args)) = self.command.split_first() else {
            return Err(EngineError::ExecutionFailed(format!(
                "plugin '{}' has an empty command",
                self.name
            )));
        };

        let target_str = request.target.display().to_string();
        let resolved_args: Vec<String> = args
            .iter()
            .map(|arg| arg.replace("{target}", &target_str))
            .collect();

        let output = Command::new(program)
            .args(&resolved_args)
            .output()
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    EngineError::MissingBinary {
                        binary: program.clone(),
                    }
                } else {
                    EngineError::ExecutionFailed(err.to_string())
                }
            })?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        if !output.status.success() && stdout.trim().is_empty() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(EngineError::ExecutionFailed(format!(
                "plugin '{}' failed with {}: {stderr}",
                self.name, output.status
            )));
        }

        parse_sarif_output(&stdout, &self.name, self.pillar)
    }
}

#[derive(Debug, Deserialize)]
struct SarifLog {
    #[serde(default)]
    runs: Vec<SarifRun>,
}

#[derive(Debug, Deserialize)]
struct SarifRun {
    #[serde(default)]
    results: Vec<SarifResult>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    #[serde(default)]
    rule_id: Option<String>,
    #[serde(default)]
    level: Option<String>,
    message: SarifMessage,
    #[serde(default)]
    locations: Vec<SarifLocation>,
}

#[derive(Debug, Deserialize)]
struct SarifMessage {
    #[serde(default)]
    text: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation {
    physical_location: Option<SarifPhysicalLocation>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation {
    artifact_location: Option<SarifArtifactLocation>,
    region: Option<SarifRegion>,
}

#[derive(Debug, Deserialize)]
struct SarifArtifactLocation {
    uri: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    start_line: Option<u32>,
    end_line: Option<u32>,
    start_column: Option<u32>,
    end_column: Option<u32>,
}

pub fn parse_sarif_output(
    raw: &str,
    engine_name: &str,
    pillar: Pillar,
) -> Result<Vec<Finding>, EngineError> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }

    let log: SarifLog =
        serde_json::from_str(raw).map_err(|err| EngineError::ParseFailed(err.to_string()))?;

    let mut findings = Vec::new();
    for run in log.runs {
        for res in run.results {
            let rule_id = res
                .rule_id
                .unwrap_or_else(|| format!("{engine_name}.unknown"));
            let severity = match res.level.as_deref() {
                Some("error") => Severity::High,
                Some("warning") => Severity::Medium,
                Some("note") => Severity::Low,
                _ => Severity::Info,
            };

            let physical = res
                .locations
                .into_iter()
                .find_map(|loc| loc.physical_location);
            let file = physical
                .as_ref()
                .and_then(|p| p.artifact_location.as_ref())
                .map_or_else(|| "unknown".to_string(), |a| normalize_path(&a.uri));
            let region = physical.and_then(|p| p.region);
            let start_line = region.as_ref().and_then(|r| r.start_line).unwrap_or(1);

            let fingerprint = compute_fingerprint(pillar, &rule_id, &file, &res.message.text);

            findings.push(Finding {
                pillar,
                rule_id: rule_id.clone(),
                title: rule_id,
                message: res.message.text,
                severity,
                location: Location {
                    file,
                    start_line,
                    end_line: region.as_ref().and_then(|r| r.end_line),
                    start_column: region.as_ref().and_then(|r| r.start_column),
                    end_column: region.and_then(|r| r.end_column),
                },
                fingerprint,
                engine: engine_name.to_string(),
                snippet: None,
                remediation: None,
                metadata: BTreeMap::new(),
            });
        }
    }

    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_external_sarif_results() {
        let sarif = r#"{
          "version": "2.1.0",
          "runs": [{
            "results": [{
              "ruleId": "CKV_DOCKER_2",
              "level": "error",
              "message": { "text": "Ensure HEALTHCHECK instructions have been added" },
              "locations": [{
                "physicalLocation": {
                  "artifactLocation": { "uri": "Dockerfile" },
                  "region": { "startLine": 1 }
                }
              }]
            }]
          }]
        }"#;

        let findings = parse_sarif_output(sarif, "checkov", Pillar::Sast).expect("must parse");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "CKV_DOCKER_2");
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].location.file, "Dockerfile");
    }
}
