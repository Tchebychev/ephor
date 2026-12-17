use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use ephor_core::fingerprint::{compute_fingerprint, normalize_path};
use ephor_core::model::{Finding, Location, Pillar, Severity};
use ephor_core::scanner::{Capabilities, EngineError, EngineKind, ScanMode, ScanRequest, Scanner};
use serde::Deserialize;

/// V1 SAST adapter backed by `OpenGrep` (LGPL-2.1, offline-capable).
#[derive(Debug, Clone)]
pub struct OpenGrepAdapter {
    binary: PathBuf,
    rule_paths: Vec<PathBuf>,
}

impl OpenGrepAdapter {
    pub const fn new(binary: PathBuf, rule_paths: Vec<PathBuf>) -> Self {
        Self { binary, rule_paths }
    }
}

impl Scanner for OpenGrepAdapter {
    fn name(&self) -> &'static str {
        "opengrep"
    }

    fn pillar(&self) -> Pillar {
        Pillar::Sast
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
        cmd.arg("scan")
            .arg("--json")
            .arg("--metrics=off")
            .arg("--quiet");

        for rule in &self.rule_paths {
            cmd.arg("--config").arg(rule);
        }

        for pattern in &request.excludes {
            cmd.arg("--exclude").arg(pattern);
        }

        match &request.mode {
            ScanMode::Full => {
                cmd.arg(&request.target);
            }
            ScanMode::Diff { .. } | ScanMode::Staged => {
                let changed: Vec<PathBuf> = request
                    .diff_scope
                    .as_ref()
                    .map(|scope| {
                        scope
                            .changed_files
                            .iter()
                            .map(|f| request.target.join(f))
                            .filter(|p| p.is_file())
                            .collect()
                    })
                    .unwrap_or_default();

                if changed.is_empty() {
                    return Err(EngineError::Skipped(
                        "no modified source files in diff scope".to_string(),
                    ));
                }

                for file in changed {
                    cmd.arg(file);
                }
            }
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

        // OpenGrep returns 0 when clean and 1 when findings exist (depending on flags);
        // non-empty JSON stdout is parsed directly, otherwise stderr explains the error.
        let stdout = String::from_utf8_lossy(&output.stdout);
        if !output.status.success() && stdout.trim().is_empty() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(EngineError::ExecutionFailed(format!(
                "opengrep exited with {}: {stderr}",
                output.status
            )));
        }

        parse_opengrep_json(&stdout)
    }
}

#[derive(Debug, Deserialize)]
struct OpenGrepOutput {
    #[serde(default)]
    results: Vec<OpenGrepResult>,
}

#[derive(Debug, Deserialize)]
struct OpenGrepResult {
    check_id: String,
    path: String,
    start: OpenGrepPos,
    end: Option<OpenGrepPos>,
    extra: OpenGrepExtra,
}

#[derive(Debug, Deserialize)]
struct OpenGrepPos {
    line: u32,
    col: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct OpenGrepExtra {
    message: String,
    severity: String,
    #[serde(default)]
    lines: Option<String>,
}

pub fn parse_opengrep_json(raw: &str) -> Result<Vec<Finding>, EngineError> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }

    let parsed: OpenGrepOutput =
        serde_json::from_str(raw).map_err(|err| EngineError::ParseFailed(err.to_string()))?;

    let mut findings = Vec::with_capacity(parsed.results.len());
    for item in parsed.results {
        let severity = map_severity(&item.extra.severity);
        let file = normalize_path(&item.path);
        let snippet = item.extra.lines.filter(|s| s.trim() != "requires login");
        let context = snippet.as_deref().unwrap_or(&item.extra.message);
        let fingerprint = compute_fingerprint(Pillar::Sast, &item.check_id, &file, context);

        findings.push(Finding {
            pillar: Pillar::Sast,
            rule_id: item.check_id.clone(),
            title: item.check_id,
            message: item.extra.message,
            severity,
            location: Location {
                file,
                start_line: item.start.line,
                end_line: item.end.as_ref().map(|e| e.line),
                start_column: item.start.col,
                end_column: item.end.and_then(|e| e.col),
            },
            fingerprint,
            engine: "opengrep".to_string(),
            snippet,
            remediation: None,
            metadata: BTreeMap::new(),
        });
    }

    Ok(findings)
}

fn map_severity(raw: &str) -> Severity {
    match raw.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => Severity::Critical,
        "ERROR" | "HIGH" => Severity::High,
        "WARNING" | "MEDIUM" => Severity::Medium,
        "LOW" => Severity::Low,
        _ => Severity::Info,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_opengrep_json_output() {
        let raw = r#"{
          "results": [
            {
              "check_id": "sast.js.no-eval",
              "path": "src/app.js",
              "start": { "line": 12, "col": 5 },
              "end": { "line": 12, "col": 22 },
              "extra": {
                "message": "Avoid eval() on untrusted input.",
                "severity": "ERROR",
                "lines": "eval(userInput);"
              }
            }
          ]
        }"#;

        let findings = parse_opengrep_json(raw).expect("must parse");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].pillar, Pillar::Sast);
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].location.file, "src/app.js");
        assert_eq!(findings[0].location.start_line, 12);
    }
}
