use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Output};

use ephor_core::fingerprint::{compute_fingerprint, normalize_path};
use ephor_core::model::{Finding, Location, Pillar, Remediation, Severity};
use ephor_core::scanner::{
    Capabilities, DiffScope, EngineError, EngineKind, ScanMode, ScanRequest, Scanner,
};
use serde::Deserialize;
use serde_json::Value;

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
            .arg("--quiet")
            .arg("--no-rewrite-rule-ids");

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

        let findings = handle_command_output(&output, Some(&request.target))?;
        match (&request.mode, &request.diff_scope) {
            (ScanMode::Diff { .. } | ScanMode::Staged, Some(diff_scope)) => {
                Ok(filter_findings_by_diff_scope(findings, diff_scope))
            }
            _ => Ok(findings),
        }
    }
}

/// Filters SAST findings to retain only those overlapping changed hunks in `diff_scope`.
pub fn filter_findings_by_diff_scope(
    findings: Vec<Finding>,
    diff_scope: &DiffScope,
) -> Vec<Finding> {
    findings
        .into_iter()
        .filter(|finding| {
            diff_scope.overlaps_changed_lines(
                &finding.location.file,
                finding.location.start_line,
                finding.location.end_line,
            )
        })
        .collect()
}

fn handle_command_output(
    output: &Output,
    target: Option<&Path>,
) -> Result<Vec<Finding>, EngineError> {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let status = output.status;

    if status.success() {
        return parse_opengrep_json_with_target(&stdout, target);
    }

    // OpenGrep exits 0 on normal scans, 1 when findings fail an --error gate, and >= 2 on
    // CLI/config/rule errors. Fail closed on empty, unparseable, or fatal non-zero exits.
    if stdout.trim().is_empty() {
        let msg = format_exit_error(status, stderr.trim());
        return Err(EngineError::ExecutionFailed(msg));
    }

    let parsed = parse_opengrep_json_with_target(&stdout, target);
    if status.code() == Some(1) {
        return parsed.map_err(|err| wrap_exit_error(status, err));
    }

    if let Err(err) = parsed {
        return Err(wrap_exit_error(status, err));
    }

    let msg = format_exit_error(status, stderr.trim());
    Err(EngineError::ExecutionFailed(msg))
}

fn format_exit_error(status: ExitStatus, stderr: &str) -> String {
    if stderr.is_empty() {
        format!("opengrep exited with {status}")
    } else {
        format!("opengrep exited with {status}: {stderr}")
    }
}

fn wrap_exit_error(status: ExitStatus, err: EngineError) -> EngineError {
    match err {
        EngineError::ExecutionFailed(msg) => EngineError::ExecutionFailed(msg),
        other => {
            let msg = format!("opengrep exited with {status} ({other})");
            EngineError::ExecutionFailed(msg)
        }
    }
}

#[derive(Debug, Deserialize)]
struct OpenGrepOutput {
    #[serde(default)]
    results: Vec<OpenGrepResult>,
    #[serde(default)]
    errors: Vec<OpenGrepError>,
}

#[derive(Debug, Deserialize)]
struct OpenGrepError {
    #[serde(default)]
    code: Option<i32>,
    #[serde(default)]
    level: Option<String>,
    #[serde(default, rename = "type")]
    error_type: Option<Value>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    long_msg: Option<String>,
    #[serde(default)]
    short_msg: Option<String>,
    #[serde(default)]
    path: Option<String>,
}

impl OpenGrepError {
    fn is_fatal(&self) -> bool {
        if let Some(level) = self.level.as_deref() {
            let normalized = level.trim().to_ascii_lowercase();
            return matches!(normalized.as_str(), "error" | "fatal");
        }

        self.code.is_some_and(|code| code != 0)
    }

    fn describe(&self) -> String {
        let body = self
            .message
            .as_deref()
            .or(self.long_msg.as_deref())
            .or(self.short_msg.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| self.fallback_type_description(), str::to_string);

        let path = self.path.as_deref().map(str::trim);
        match path {
            Some(p) if !p.is_empty() && !body.contains(p) => format!("{p}: {body}"),
            _ => body,
        }
    }

    fn fallback_type_description(&self) -> String {
        if let Some(value) = &self.error_type {
            if let Some(text) = value.as_str() {
                return text.to_string();
            }
            let first = value.as_array().and_then(|arr| arr.first());
            if let Some(text) = first.and_then(Value::as_str) {
                return text.to_string();
            }
        }

        match self.code {
            Some(code) => format!("error code {code}"),
            None => "fatal error".to_string(),
        }
    }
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
    #[serde(default)]
    fix: Option<String>,
    #[serde(default)]
    metadata: Value,
}

pub fn parse_opengrep_json(raw: &str) -> Result<Vec<Finding>, EngineError> {
    parse_opengrep_json_with_target(raw, None)
}

fn parse_opengrep_json_with_target(
    raw: &str,
    target: Option<&Path>,
) -> Result<Vec<Finding>, EngineError> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }

    let parsed: OpenGrepOutput =
        serde_json::from_str(raw).map_err(|err| EngineError::ParseFailed(err.to_string()))?;

    let fatal_errors = collect_fatal_errors(&parsed.errors);
    if !fatal_errors.is_empty() {
        let detail = fatal_errors.join("; ");
        let msg = format!("opengrep reported fatal error(s): {detail}");
        return Err(EngineError::ExecutionFailed(msg));
    }

    let mut findings = Vec::with_capacity(parsed.results.len());
    for item in parsed.results {
        let severity = map_severity(&item.extra.severity);
        let file = relativize_file_path(&item.path, target);
        let metadata = extract_metadata(&item.extra.metadata);
        let remediation = extract_remediation(&item.extra);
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
            remediation,
            metadata,
        });
    }

    Ok(findings)
}

fn relativize_file_path(raw_file: &str, target: Option<&Path>) -> String {
    let normalized_file = normalize_path(raw_file);
    let Some(target_path) = target else {
        return normalized_file;
    };

    if let Some(rel) = strip_normalized_prefix(&normalized_file, target_path) {
        return rel;
    }

    if let Some(rel) = canonical_relative_path(raw_file, target_path) {
        return rel;
    }

    normalized_file
}

fn strip_normalized_prefix(normalized_file: &str, target_path: &Path) -> Option<String> {
    let raw_target = target_path.to_string_lossy();
    let normalized_target = normalize_path(&raw_target);
    let trimmed_target = normalized_target.trim_end_matches('/');
    if trimmed_target.is_empty() || trimmed_target == "." {
        return None;
    }

    let prefix = format!("{trimmed_target}/");
    let stripped = normalized_file.strip_prefix(&prefix);
    if let Some(rel) = stripped.filter(|rel| !rel.is_empty()) {
        return Some(rel.to_string());
    }

    if cfg!(windows) {
        let matched = normalized_file
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(&prefix));
        if matched {
            let rest = &normalized_file[prefix.len()..];
            if !rest.is_empty() {
                return Some(rest.to_string());
            }
        }
    }

    None
}

fn canonical_relative_path(raw_file: &str, target_path: &Path) -> Option<String> {
    let canon_target = fs::canonicalize(target_path).ok()?;
    let canon_file = fs::canonicalize(raw_file).ok()?;
    let rel = canon_file.strip_prefix(&canon_target).ok()?;
    let rel_str = normalize_path(&rel.to_string_lossy());
    (!rel_str.is_empty()).then_some(rel_str)
}

fn collect_fatal_errors(errors: &[OpenGrepError]) -> Vec<String> {
    errors
        .iter()
        .filter(|err| err.is_fatal())
        .map(OpenGrepError::describe)
        .collect()
}

fn extract_metadata(raw: &Value) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(obj) = raw.as_object() else {
        return out;
    };

    for (key, value) in obj {
        if let Some(rendered) = render_metadata_value(value) {
            out.insert(key.clone(), rendered);
        }
    }

    out
}

fn render_scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        }
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

fn render_metadata_value(value: &Value) -> Option<String> {
    match value {
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().filter_map(render_scalar).collect();
            (!parts.is_empty()).then(|| parts.join(", "))
        }
        other => render_scalar(other),
    }
}

fn is_http_url(url: &str) -> bool {
    url.starts_with("https://") || url.starts_with("http://")
}

fn extract_reference_url(raw: &Value) -> Option<String> {
    let obj = raw.as_object()?;
    if let Some(refs) = obj.get("references").and_then(Value::as_array) {
        let first_url = refs
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .find(|url| is_http_url(url));
        if let Some(url) = first_url {
            return Some(url.to_string());
        }
    }

    obj.get("source")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|url| is_http_url(url))
        .map(str::to_string)
}

fn extract_remediation(extra: &OpenGrepExtra) -> Option<Remediation> {
    let fix = extra.fix.as_deref().map(str::trim)?;
    if fix.is_empty() {
        return None;
    }

    Some(Remediation {
        summary: fix.to_string(),
        fixed_version: None,
        reference_url: extract_reference_url(&extra.metadata),
    })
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

    fn meta_val<'a>(finding: &'a Finding, key: &str) -> Option<&'a str> {
        finding.metadata.get(key).map(String::as_str)
    }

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
        assert!(findings[0].remediation.is_none());
        assert_eq!(findings[0].metadata, BTreeMap::new());
    }

    #[test]
    fn extracts_metadata_and_remediation_from_opengrep_json() {
        let raw = r#"{
          "results": [
            {
              "check_id": "sast.js.xss-innerhtml",
              "path": "web/view.js",
              "start": { "line": 7, "col": 3 },
              "end": { "line": 7, "col": 28 },
              "extra": {
                "message": "Avoid assigning dynamic content to innerHTML.",
                "severity": "ERROR",
                "lines": "el.innerHTML = comment;",
                "fix": "el.textContent = comment;",
                "metadata": {
                  "cwe": "CWE-79",
                  "confidence": "HIGH",
                  "category": "security",
                  "owasp": ["A03:2021", "A07:2017"],
                  "references": ["https://cwe.mitre.org/data/definitions/79.html"]
                }
              }
            },
            {
              "check_id": "sast.java.weak-hash-md5",
              "path": "src/Hash.java",
              "start": { "line": 5, "col": 9 },
              "extra": {
                "message": "MD5 is weak.",
                "severity": "WARNING",
                "fix": "   ",
                "metadata": {
                  "cwe": "CWE-328"
                }
              }
            }
          ]
        }"#;

        let findings = parse_opengrep_json(raw).expect("must parse");
        assert_eq!(findings.len(), 2);

        let xss = &findings[0];
        assert_eq!(meta_val(xss, "cwe"), Some("CWE-79"));
        assert_eq!(meta_val(xss, "confidence"), Some("HIGH"));
        assert_eq!(meta_val(xss, "category"), Some("security"));
        assert_eq!(meta_val(xss, "owasp"), Some("A03:2021, A07:2017"));

        let remediation = xss.remediation.as_ref().expect("remediation must exist");
        assert_eq!(remediation.summary, "el.textContent = comment;");
        assert!(remediation.fixed_version.is_none());
        let expected_url = "https://cwe.mitre.org/data/definitions/79.html";
        let actual_url = remediation.reference_url.as_deref();
        assert_eq!(actual_url, Some(expected_url));

        let hash = &findings[1];
        assert!(hash.remediation.is_none());
        assert_eq!(meta_val(hash, "cwe"), Some("CWE-328"));
    }

    #[test]
    fn maps_all_opengrep_severities() {
        assert_eq!(map_severity("CRITICAL"), Severity::Critical);
        assert_eq!(map_severity("ERROR"), Severity::High);
        assert_eq!(map_severity("high"), Severity::High);
        assert_eq!(map_severity("WARNING"), Severity::Medium);
        assert_eq!(map_severity(" medium "), Severity::Medium);
        assert_eq!(map_severity("LOW"), Severity::Low);
        assert_eq!(map_severity("INFO"), Severity::Info);
        assert_eq!(map_severity("EXPERIMENT"), Severity::Info);
    }

    #[test]
    fn fails_closed_on_fatal_errors_and_tolerates_warnings() {
        let fatal = r#"{
          "results": [],
          "errors": [
            {
              "code": 2,
              "level": "error",
              "type": "Rule parse error",
              "message": "Invalid pattern in rule sast.py.broken",
              "path": "rules/sast/python/broken.yaml"
            }
          ]
        }"#;

        let err = parse_opengrep_json(fatal).expect_err("fatal error must fail closed");
        assert!(matches!(err, EngineError::ExecutionFailed(_)));
        assert!(err.to_string().contains("Invalid pattern"));

        let coded_without_level = r#"{
          "results": [],
          "errors": [
            {
              "code": 7,
              "type": ["PatternParseError", ["rules", "0"]]
            }
          ]
        }"#;

        let coded_res = parse_opengrep_json(coded_without_level);
        let err = coded_res.expect_err("coded error without level must fail");
        assert!(matches!(err, EngineError::ExecutionFailed(_)));
        assert!(err.to_string().contains("PatternParseError"));

        let warn_only = r#"{
          "results": [
            {
              "check_id": "sast.py.sql-injection",
              "path": "app.py",
              "start": { "line": 3, "col": 5 },
              "extra": {
                "message": "SQL injection",
                "severity": "ERROR",
                "lines": "cursor.execute(f\"SELECT {x}\")"
              }
            }
          ],
          "errors": [
            {
              "code": 3,
              "level": "warn",
              "type": "Syntax error",
              "message": "Syntax error in broken.py",
              "path": "broken.py"
            }
          ]
        }"#;

        let findings = parse_opengrep_json(warn_only).expect("warning must not abort scan");
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn rejects_invalid_json_and_missing_binary() {
        let err = parse_opengrep_json("not valid json").expect_err("must fail");
        assert!(matches!(err, EngineError::ParseFailed(_)));

        let binary = PathBuf::from("nonexistent-opengrep-binary-for-test");
        let adapter = OpenGrepAdapter::new(binary, Vec::new());
        let request = ScanRequest {
            target: PathBuf::from("."),
            mode: ScanMode::Full,
            diff_scope: None,
            excludes: Vec::new(),
            offline: true,
        };
        let err = adapter
            .scan(&request)
            .expect_err("missing binary must fail");
        assert!(matches!(err, EngineError::MissingBinary { .. }));
    }

    #[test]
    fn filters_findings_by_diff_scope_and_drops_untouched_legacy_lines() {
        let raw = r#"{
          "results": [
            {
              "check_id": "sast.js.no-eval",
              "path": "/workspace/repo/src/app.js",
              "start": { "line": 2, "col": 10 },
              "end": { "line": 2, "col": 21 },
              "extra": {
                "message": "Legacy eval on untouched line.",
                "severity": "ERROR",
                "lines": "eval(legacyExpr);"
              }
            },
            {
              "check_id": "sast.js.xss-innerhtml",
              "path": "/workspace/repo/src/app.js",
              "start": { "line": 17, "col": 3 },
              "end": { "line": 18, "col": 24 },
              "extra": {
                "message": "New XSS overlapping changed hunk.",
                "severity": "ERROR",
                "lines": "el.innerHTML = html;"
              }
            },
            {
              "check_id": "sast.js.no-eval",
              "path": "/workspace/repo/src/untouched.js",
              "start": { "line": 18, "col": 3 },
              "end": { "line": 18, "col": 16 },
              "extra": {
                "message": "Unmodified file finding.",
                "severity": "ERROR",
                "lines": "eval(other);"
              }
            }
          ]
        }"#;

        let target = Path::new("/workspace/repo");
        let parsed = parse_opengrep_json_with_target(raw, Some(target)).expect("must parse");
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].location.file, "src/app.js");
        assert_eq!(parsed[1].location.file, "src/app.js");
        assert_eq!(parsed[2].location.file, "src/untouched.js");

        let mut changed_lines = BTreeMap::new();
        changed_lines.insert("src/app.js".to_string(), vec![(18, 20)]);
        let scope = DiffScope {
            changed_files: vec!["src/app.js".to_string()],
            changed_lines,
            ..DiffScope::default()
        };

        let filtered = filter_findings_by_diff_scope(parsed, &scope);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].rule_id, "sast.js.xss-innerhtml");
        assert_eq!(filtered[0].location.file, "src/app.js");
        assert_eq!(filtered[0].location.start_line, 17);
    }

    #[test]
    fn relativizes_windows_and_posix_paths_against_target() {
        let win_root = Path::new(r"C:\dev\repo");
        let win_rel = relativize_file_path(r"C:\dev\repo\src\app.js", Some(win_root));
        assert_eq!(win_rel, "src/app.js");

        let posix_root = Path::new("/srv/repo");
        let posix_rel = relativize_file_path("/srv/repo/web/view.js", Some(posix_root));
        assert_eq!(posix_rel, "web/view.js");
    }
}
