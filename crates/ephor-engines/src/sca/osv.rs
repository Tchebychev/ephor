use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use ephor_core::fingerprint::{compute_fingerprint, normalize_path};
use ephor_core::model::{Finding, Location, Pillar, Remediation, Severity};
use ephor_core::scanner::{Capabilities, EngineError, EngineKind, ScanMode, ScanRequest, Scanner};
use serde::Deserialize;

/// V1 SCA adapter backed by `OSV-Scanner` (Apache 2.0, offline DB mode).
#[derive(Debug, Clone)]
pub struct OsvAdapter {
    binary: PathBuf,
    offline_db_dir: Option<PathBuf>,
}

impl OsvAdapter {
    pub const fn new(binary: PathBuf, offline_db_dir: Option<PathBuf>) -> Self {
        Self {
            binary,
            offline_db_dir,
        }
    }
}

impl Scanner for OsvAdapter {
    fn name(&self) -> &'static str {
        "osv-scanner"
    }

    fn pillar(&self) -> Pillar {
        Pillar::Sca
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            supports_offline: true,
            supports_diff: true,
            supports_staged: true,
            kind: EngineKind::ExternalAdapter,
        }
    }

    fn scan(&self, request: &ScanRequest) -> Result<Vec<Finding>, EngineError> {
        if matches!(request.mode, ScanMode::Diff { .. } | ScanMode::Staged)
            && !request
                .diff_scope
                .as_ref()
                .is_some_and(|scope| scope.lockfiles_changed)
        {
            return Err(EngineError::Skipped(
                "no dependency manifests or lockfiles changed in diff scope".to_string(),
            ));
        }

        let mut cmd = Command::new(&self.binary);
        cmd.arg("scan")
            .arg("source")
            .arg("--format")
            .arg("json")
            .arg("--recursive");

        if request.offline {
            cmd.arg("--offline");
        }

        if let Some(db_dir) = &self.offline_db_dir {
            cmd.env("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY", db_dir);
        }

        cmd.arg(&request.target);

        let output = cmd.output().map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                EngineError::MissingBinary {
                    binary: self.binary.display().to_string(),
                }
            } else {
                EngineError::ExecutionFailed(err.to_string())
            }
        })?;

        let code = output.status.code().unwrap_or(2);
        let stdout = String::from_utf8_lossy(&output.stdout);
        // OSV-Scanner returns 0 (clean) or 1 (vulnerabilities found); >= 127 or >= 2 signals errors.
        if code != 0 && code != 1 {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(EngineError::ExecutionFailed(format!(
                "osv-scanner exited with code {code}: {stderr}"
            )));
        }

        parse_osv_json(&stdout)
    }
}

#[derive(Debug, Deserialize)]
struct OsvOutput {
    #[serde(default)]
    results: Vec<OsvResult>,
}

#[derive(Debug, Deserialize)]
struct OsvResult {
    source: OsvSource,
    #[serde(default)]
    packages: Vec<OsvPackageGroup>,
}

#[derive(Debug, Deserialize)]
struct OsvSource {
    path: String,
}

#[derive(Debug, Deserialize)]
struct OsvPackageGroup {
    package: OsvPackage,
    #[serde(default)]
    vulnerabilities: Vec<OsvVulnerability>,
}

#[derive(Debug, Deserialize)]
struct OsvPackage {
    name: String,
    version: String,
    ecosystem: String,
}

#[derive(Debug, Deserialize)]
struct OsvVulnerability {
    id: String,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    database_specific: Option<OsvDatabaseSpecific>,
    #[serde(default)]
    affected: Vec<OsvAffected>,
}

#[derive(Debug, Deserialize)]
struct OsvDatabaseSpecific {
    severity: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OsvAffected {
    #[serde(default)]
    ranges: Vec<OsvRange>,
}

#[derive(Debug, Deserialize)]
struct OsvRange {
    #[serde(default)]
    events: Vec<OsvEvent>,
}

#[derive(Debug, Deserialize)]
struct OsvEvent {
    fixed: Option<String>,
}

pub fn parse_osv_json(raw: &str) -> Result<Vec<Finding>, EngineError> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }

    let parsed: OsvOutput =
        serde_json::from_str(raw).map_err(|err| EngineError::ParseFailed(err.to_string()))?;

    let mut findings = Vec::new();
    for result in parsed.results {
        let file = normalize_path(&result.source.path);
        for group in result.packages {
            let pkg = &group.package;
            for vuln in group.vulnerabilities {
                let severity = vuln
                    .database_specific
                    .as_ref()
                    .and_then(|d| d.severity.as_deref())
                    .map_or(Severity::High, map_osv_severity);

                let fixed_version = extract_fixed_version(&vuln.affected);
                let title = format!("{} in {}@{}", vuln.id, pkg.name, pkg.version);
                let message = vuln.summary.clone().unwrap_or_else(|| {
                    format!(
                        "Vulnerable dependency {} {} ({})",
                        pkg.name, pkg.version, pkg.ecosystem
                    )
                });
                let context = format!("{}:{}@{}", pkg.ecosystem, pkg.name, pkg.version);
                let fingerprint = compute_fingerprint(Pillar::Sca, &vuln.id, &file, &context);

                let mut metadata = BTreeMap::new();
                metadata.insert("package".to_string(), pkg.name.clone());
                metadata.insert("version".to_string(), pkg.version.clone());
                metadata.insert("ecosystem".to_string(), pkg.ecosystem.clone());

                let remediation_summary = fixed_version.as_ref().map_or_else(
                    || format!("Review advisory {} for {}", vuln.id, pkg.name),
                    |fixed| format!("Upgrade {} to version {fixed} or later", pkg.name),
                );

                findings.push(Finding {
                    pillar: Pillar::Sca,
                    rule_id: vuln.id.clone(),
                    title,
                    message,
                    severity,
                    location: Location {
                        file: file.clone(),
                        start_line: 1,
                        end_line: None,
                        start_column: None,
                        end_column: None,
                    },
                    fingerprint,
                    engine: "osv-scanner".to_string(),
                    snippet: Some(context),
                    remediation: Some(Remediation {
                        summary: remediation_summary,
                        fixed_version,
                        reference_url: Some(format!("https://osv.dev/vulnerability/{}", vuln.id)),
                    }),
                    metadata,
                });
            }
        }
    }

    Ok(findings)
}

fn extract_fixed_version(affected: &[OsvAffected]) -> Option<String> {
    affected
        .iter()
        .flat_map(|a| a.ranges.iter())
        .flat_map(|r| r.events.iter())
        .find_map(|e| e.fixed.clone())
}

fn map_osv_severity(raw: &str) -> Severity {
    match raw.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => Severity::Critical,
        "HIGH" => Severity::High,
        "MODERATE" | "MEDIUM" => Severity::Medium,
        "LOW" => Severity::Low,
        _ => Severity::Info,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_osv_scanner_json_output() {
        let raw = r#"{
          "results": [
            {
              "source": { "path": "package-lock.json" },
              "packages": [
                {
                  "package": { "name": "lodash", "version": "4.17.15", "ecosystem": "npm" },
                  "vulnerabilities": [
                    {
                      "id": "GHSA-p6mc-m468-83gw",
                      "summary": "Prototype Pollution in lodash",
                      "database_specific": { "severity": "HIGH" },
                      "affected": [
                        { "ranges": [{ "events": [{ "fixed": "4.17.20" }] }] }
                      ]
                    }
                  ]
                }
              ]
            }
          ]
        }"#;

        let findings = parse_osv_json(raw).expect("must parse");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].pillar, Pillar::Sca);
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(
            findings[0]
                .remediation
                .as_ref()
                .and_then(|r| r.fixed_version.as_deref()),
            Some("4.17.20")
        );
    }
}
