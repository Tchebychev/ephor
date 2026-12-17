use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use ephor_core::fingerprint::{compute_fingerprint, normalize_path};
use ephor_core::model::{Finding, Location, Pillar, Remediation, Severity};
use ephor_core::scanner::{Capabilities, EngineError, EngineKind, ScanMode, ScanRequest, Scanner};
use serde::Deserialize;

/// V1 Secrets adapter backed by `Gitleaks` (MIT, 100% offline).
/// Raw secrets are always redacted before leaving this adapter.
#[derive(Debug, Clone)]
pub struct GitleaksAdapter {
    binary: PathBuf,
    config_path: Option<PathBuf>,
}

impl GitleaksAdapter {
    pub const fn new(binary: PathBuf, config_path: Option<PathBuf>) -> Self {
        Self {
            binary,
            config_path,
        }
    }
}

impl Scanner for GitleaksAdapter {
    fn name(&self) -> &'static str {
        "gitleaks"
    }

    fn pillar(&self) -> Pillar {
        Pillar::Secrets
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
        let mut cmd = Command::new(&self.binary);
        match &request.mode {
            ScanMode::Full => {
                cmd.arg("dir").arg(&request.target);
            }
            ScanMode::Staged => {
                cmd.arg("git").arg(&request.target).arg("--staged");
            }
            ScanMode::Diff { base_ref } => {
                let range = request
                    .diff_scope
                    .as_ref()
                    .and_then(|s| s.git_range.clone())
                    .unwrap_or_else(|| format!("{base_ref}..HEAD"));
                cmd.arg("git")
                    .arg(&request.target)
                    .arg("--log-opts")
                    .arg(range);
            }
        }

        cmd.arg("--report-format")
            .arg("json")
            .arg("--report-path")
            .arg("-")
            .arg("--no-banner")
            .arg("--exit-code")
            .arg("0");

        if let Some(cfg) = &self.config_path {
            cmd.arg("--config").arg(cfg);
        }

        let output = cmd.output().map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                EngineError::MissingBinary {
                    binary: self.binary.display().to_string(),
                }
            } else {
                EngineError::ExecutionFailed(err.to_string())
            }
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(EngineError::ExecutionFailed(format!(
                "gitleaks exited with {}: {stderr}",
                output.status
            )));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_gitleaks_json(&stdout)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct GitleaksItem {
    #[serde(rename = "RuleID")]
    rule_id: String,
    #[serde(default)]
    description: String,
    file: String,
    start_line: u32,
    #[serde(default)]
    end_line: Option<u32>,
    #[serde(default)]
    start_column: Option<u32>,
    #[serde(default)]
    end_column: Option<u32>,
    #[serde(default)]
    secret: String,
    #[serde(default)]
    commit: String,
}

pub fn parse_gitleaks_json(raw: &str) -> Result<Vec<Finding>, EngineError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }

    let items: Vec<GitleaksItem> =
        serde_json::from_str(trimmed).map_err(|err| EngineError::ParseFailed(err.to_string()))?;

    let mut findings = Vec::with_capacity(items.len());
    for item in items {
        let file = normalize_path(&item.file);
        // Hash raw secret into the stable fingerprint so identical leaks deduplicate,
        // while keeping the plaintext secret completely out of emitted Finding fields.
        let fingerprint = compute_fingerprint(Pillar::Secrets, &item.rule_id, &file, &item.secret);
        let redacted = redact_secret(&item.secret);

        let mut metadata = BTreeMap::new();
        if !item.commit.is_empty() {
            metadata.insert("commit".to_string(), item.commit);
        }

        let title = if item.description.is_empty() {
            format!("Hardcoded secret ({})", item.rule_id)
        } else {
            item.description.clone()
        };

        findings.push(Finding {
            pillar: Pillar::Secrets,
            rule_id: item.rule_id,
            title,
            message: format!("Potential secret detected (redacted: {redacted})"),
            severity: Severity::Critical,
            location: Location {
                file,
                start_line: item.start_line,
                end_line: item.end_line,
                start_column: item.start_column,
                end_column: item.end_column,
            },
            fingerprint,
            engine: "gitleaks".to_string(),
            snippet: Some(redacted),
            remediation: Some(Remediation {
                summary: "Revoke and rotate the exposed credential, then remove it from source control history.".to_string(),
                fixed_version: None,
                reference_url: None,
            }),
            metadata,
        });
    }

    Ok(findings)
}

/// Redacts a secret value to avoid leaking credentials into terminal logs, JSON, or SARIF.
pub fn redact_secret(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 8 {
        return "[REDACTED]".to_string();
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 2..].iter().collect();
    format!("{prefix}***REDACTED***{suffix}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_redacts_secrets() {
        let secret = "AKIAIOSFODNN7EXAMPLE9999";
        let raw = format!(
            r#"[{{"RuleID":"aws-access-key","Description":"AWS Access Key","File":"config/prod.env","StartLine":4,"Secret":"{secret}","Commit":"deadbeef"}}]"#
        );

        let findings = parse_gitleaks_json(&raw).expect("must parse");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Critical);
        assert!(!findings[0].message.contains(secret));
        assert!(findings[0]
            .snippet
            .as_deref()
            .is_some_and(|s| !s.contains(secret) && s.contains("REDACTED")));
    }
}
