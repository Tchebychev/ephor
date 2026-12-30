use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::process::Command;

use ephor_core::fingerprint::{compute_fingerprint, normalize_path};
use ephor_core::model::{Finding, Location, Pillar, Remediation, Severity};
use ephor_core::scanner::{Capabilities, EngineError, EngineKind, ScanRequest, Scanner};
use serde::Deserialize;
use serde_json::Value;

const SUPPORTED_SARIF_VERSION: &str = "2.1.0";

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

    fn parse_plugin_output(
        &self,
        target: &Path,
        succeeded: bool,
        status_label: &str,
        stdout: &str,
        stderr: &str,
    ) -> Result<Vec<Finding>, EngineError> {
        if stdout.trim().is_empty() {
            if succeeded {
                return Ok(Vec::new());
            }
            let msg = format_exit_error(&self.name, status_label, stderr, None);
            return Err(EngineError::ExecutionFailed(msg));
        }

        let res = parse_sarif_output_with_target(stdout, &self.name, self.pillar, Some(target));
        match res {
            Ok(findings) => Ok(findings),
            Err(parse_err) if !succeeded => {
                let msg = format_exit_error(&self.name, status_label, stderr, Some(&parse_err));
                Err(EngineError::ExecutionFailed(msg))
            }
            Err(parse_err) => Err(parse_err),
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
        self.scan_cancellable(request, None)
    }

    fn scan_cancellable(
        &self,
        request: &ScanRequest,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Vec<Finding>, EngineError> {
        let first = self
            .command
            .split_first()
            .filter(|(prog, _)| !prog.trim().is_empty());
        let Some((program, args)) = first else {
            let msg = format!("plugin '{}' has an empty command", self.name);
            return Err(EngineError::ExecutionFailed(msg));
        };

        let resolved_args = resolve_command_args(args, &request.target);

        // Execute directly via OS argv with no shell so `{target}` cannot trigger injection.
        let mut cmd = Command::new(program);
        cmd.args(&resolved_args);
        let output = crate::process::run_cancellable_output(&mut cmd, Path::new(program), cancel)?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let status_label = output.status.to_string();
        self.parse_plugin_output(
            &request.target,
            output.status.success(),
            &status_label,
            &stdout,
            &stderr,
        )
    }
}

fn resolve_command_args(args: &[String], target: &Path) -> Vec<String> {
    let target_str = target.to_string_lossy();
    args.iter()
        .map(|arg| arg.replace("{target}", &target_str))
        .collect()
}

fn format_exit_error(
    plugin_name: &str,
    status_label: &str,
    stderr: &str,
    parse_err: Option<&EngineError>,
) -> String {
    let base = format!("plugin '{plugin_name}' failed with {status_label}");
    let trimmed = stderr.trim();
    match (trimmed.is_empty(), parse_err) {
        (true, None) => base,
        (false, None) => format!("{base}: {trimmed}"),
        (true, Some(err)) => format!("{base} ({err})"),
        (false, Some(err)) => format!("{base}: {trimmed} ({err})"),
    }
}

#[derive(Debug, Deserialize)]
struct SarifLog {
    version: String,
    runs: Vec<SarifRun>,
}

#[derive(Debug, Deserialize)]
struct SarifRun {
    #[serde(default)]
    tool: Option<SarifTool>,
    #[serde(default)]
    results: Vec<SarifResult>,
}

#[derive(Debug, Deserialize)]
struct SarifTool {
    #[serde(default)]
    driver: Option<SarifDriver>,
}

#[derive(Debug, Deserialize)]
struct SarifDriver {
    #[serde(default)]
    rules: Vec<SarifRule>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SarifRule {
    #[serde(default)]
    id: String,
    #[serde(default)]
    short_description: Option<SarifMessage>,
    #[serde(default)]
    full_description: Option<SarifMessage>,
    #[serde(default)]
    help: Option<SarifMessage>,
    #[serde(default)]
    help_uri: Option<String>,
    #[serde(default)]
    default_configuration: Option<SarifReportingConfiguration>,
    #[serde(default)]
    properties: Option<SarifProperties>,
}

#[derive(Debug, Deserialize)]
struct SarifReportingConfiguration {
    #[serde(default)]
    level: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SarifProperties {
    #[serde(default, rename = "security-severity")]
    security_severity: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    #[serde(default)]
    rule_id: Option<String>,
    #[serde(default)]
    rule_index: Option<usize>,
    #[serde(default)]
    level: Option<String>,
    #[serde(default)]
    message: SarifMessage,
    #[serde(default)]
    locations: Vec<SarifLocation>,
    #[serde(default)]
    properties: Option<SarifProperties>,
}

#[derive(Debug, Default, Deserialize)]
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
    #[serde(default)]
    uri: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    start_line: Option<u32>,
    end_line: Option<u32>,
    start_column: Option<u32>,
    end_column: Option<u32>,
    #[serde(default)]
    snippet: Option<SarifSnippet>,
}

#[derive(Debug, Deserialize)]
struct SarifSnippet {
    #[serde(default)]
    text: Option<String>,
}

#[derive(Debug, Clone, Copy)]
struct ParseContext<'a> {
    engine_name: &'a str,
    pillar: Pillar,
    target: Option<&'a Path>,
}

pub fn parse_sarif_output(
    raw: &str,
    engine_name: &str,
    pillar: Pillar,
) -> Result<Vec<Finding>, EngineError> {
    parse_sarif_output_with_target(raw, engine_name, pillar, None)
}

pub fn parse_sarif_output_with_target(
    raw: &str,
    engine_name: &str,
    pillar: Pillar,
    target: Option<&Path>,
) -> Result<Vec<Finding>, EngineError> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }

    let log: SarifLog =
        serde_json::from_str(raw).map_err(|err| EngineError::ParseFailed(err.to_string()))?;

    if log.version != SUPPORTED_SARIF_VERSION {
        let msg = format!(
            "unsupported SARIF version '{}' (expected '{SUPPORTED_SARIF_VERSION}')",
            log.version
        );
        return Err(EngineError::ParseFailed(msg));
    }

    let ctx = ParseContext {
        engine_name,
        pillar,
        target,
    };

    let mut findings = Vec::new();
    for SarifRun { tool, results } in log.runs {
        let driver_rules: &[SarifRule] = tool
            .as_ref()
            .and_then(|t| t.driver.as_ref())
            .map_or(&[], |driver| driver.rules.as_slice());
        let rule_lookup: HashMap<&str, &SarifRule> = driver_rules
            .iter()
            .filter(|rule| !rule.id.is_empty())
            .map(|rule| (rule.id.as_str(), rule))
            .collect();

        for result in results {
            let finding = build_finding_from_result(result, driver_rules, &rule_lookup, ctx);
            findings.push(finding);
        }
    }

    Ok(findings)
}

fn build_finding_from_result(
    result: SarifResult,
    driver_rules: &[SarifRule],
    rule_lookup: &HashMap<&str, &SarifRule>,
    ctx: ParseContext<'_>,
) -> Finding {
    let matched_rule = result
        .rule_id
        .as_deref()
        .and_then(|id| rule_lookup.get(id).copied())
        .or_else(|| result.rule_index.and_then(|idx| driver_rules.get(idx)));

    let engine = ctx.engine_name;
    let rule_fallback = matched_rule.and_then(|r| trimmed_non_empty(&r.id));
    let rule_id = result
        .rule_id
        .as_deref()
        .and_then(trimmed_non_empty)
        .or(rule_fallback)
        .map_or_else(|| format!("{engine}.unknown"), str::to_string);

    let title = matched_rule
        .and_then(rule_title)
        .map_or_else(|| rule_id.clone(), str::to_string);

    let message = non_empty_text(Some(&result.message))
        .or_else(|| matched_rule.and_then(rule_description))
        .map_or_else(|| title.clone(), str::to_string);

    let severity = resolve_severity(&result, matched_rule);
    let remediation = extract_remediation(matched_rule, &rule_id);

    let physical = result
        .locations
        .into_iter()
        .find_map(|loc| loc.physical_location);
    let file = physical
        .as_ref()
        .and_then(|p| p.artifact_location.as_ref())
        .map_or_else(
            || "unknown".to_string(),
            |artifact| normalize_sarif_uri(&artifact.uri, ctx.target),
        );
    let region = physical.and_then(|p| p.region);
    let start_line = region
        .as_ref()
        .and_then(|r| r.start_line)
        .filter(|&line| line > 0)
        .unwrap_or(1);
    let snippet = region
        .as_ref()
        .and_then(|r| r.snippet.as_ref())
        .and_then(|s| s.text.as_deref())
        .and_then(trimmed_non_empty)
        .map(str::to_string);

    let context = snippet.as_deref().unwrap_or(&message);
    let fingerprint = compute_fingerprint(ctx.pillar, &rule_id, &file, context);

    Finding {
        pillar: ctx.pillar,
        rule_id,
        title,
        message,
        severity,
        location: Location {
            file,
            start_line,
            end_line: region.as_ref().and_then(|r| r.end_line),
            start_column: region.as_ref().and_then(|r| r.start_column),
            end_column: region.and_then(|r| r.end_column),
        },
        fingerprint,
        engine: ctx.engine_name.to_string(),
        snippet,
        remediation,
        metadata: BTreeMap::new(),
    }
}

fn trimmed_non_empty(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

fn non_empty_text(msg: Option<&SarifMessage>) -> Option<&str> {
    msg.and_then(|m| trimmed_non_empty(&m.text))
}

fn rule_title(rule: &SarifRule) -> Option<&str> {
    non_empty_text(rule.short_description.as_ref())
        .or_else(|| non_empty_text(rule.full_description.as_ref()))
}

fn rule_description(rule: &SarifRule) -> Option<&str> {
    non_empty_text(rule.full_description.as_ref())
        .or_else(|| non_empty_text(rule.short_description.as_ref()))
}

fn resolve_severity(result: &SarifResult, rule: Option<&SarifRule>) -> Severity {
    let result_score = result
        .properties
        .as_ref()
        .and_then(|props| props.security_severity.as_ref())
        .and_then(parse_security_severity);
    let rule_score = rule
        .and_then(|r| r.properties.as_ref())
        .and_then(|props| props.security_severity.as_ref())
        .and_then(parse_security_severity);

    if let Some(score) = result_score.or(rule_score) {
        return severity_from_cvss(score);
    }

    let level = result.level.as_deref().or_else(|| {
        rule.and_then(|r| r.default_configuration.as_ref())
            .and_then(|cfg| cfg.level.as_deref())
    });

    severity_from_level(level)
}

fn parse_security_severity(value: &Value) -> Option<f64> {
    let score = match value {
        Value::Number(num) => num.as_f64()?,
        Value::String(text) => text.trim().parse::<f64>().ok()?,
        _ => return None,
    };
    (score.is_finite() && score >= 0.0).then_some(score)
}

fn severity_from_cvss(score: f64) -> Severity {
    if score >= 9.0 {
        Severity::Critical
    } else if score >= 7.0 {
        Severity::High
    } else if score >= 4.0 {
        Severity::Medium
    } else if score > 0.0 {
        Severity::Low
    } else {
        Severity::Info
    }
}

fn severity_from_level(level: Option<&str>) -> Severity {
    let Some(raw) = level else {
        return Severity::Info;
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "error" => Severity::High,
        "warning" => Severity::Medium,
        "note" => Severity::Low,
        _ => Severity::Info,
    }
}

fn extract_remediation(rule: Option<&SarifRule>, rule_id: &str) -> Option<Remediation> {
    let rule = rule?;
    let reference_url = rule
        .help_uri
        .as_deref()
        .and_then(trimmed_non_empty)
        .map(str::to_string);
    let help_text = non_empty_text(rule.help.as_ref());

    if reference_url.is_none() && help_text.is_none() {
        return None;
    }

    let summary = help_text
        .or_else(|| rule_description(rule))
        .map_or_else(|| format!("See docs for '{rule_id}'"), str::to_string);

    Some(Remediation {
        summary,
        fixed_version: None,
        reference_url,
    })
}

fn normalize_sarif_uri(raw_uri: &str, target: Option<&Path>) -> String {
    let trimmed = raw_uri.trim();
    if trimmed.is_empty() {
        return "unknown".to_string();
    }

    let (had_file_scheme, without_scheme) = strip_file_scheme(trimmed);
    let decoded = percent_decode(without_scheme);
    let mut normalized = normalize_path(&decoded);

    // RFC 8089 Windows file URIs look like `file:///C:/path`, leaving `/C:/path`.
    let drive_path = had_file_scheme
        .then(|| normalized.strip_prefix('/'))
        .flatten()
        .filter(|rest| is_windows_drive_path(rest))
        .map(str::to_string);
    if let Some(path) = drive_path {
        normalized = path;
    }

    let clean = strip_verbatim_prefix(&normalized);
    relativize_to_target(clean, target)
}

fn strip_file_scheme(uri: &str) -> (bool, &str) {
    let has_scheme = uri
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("file://"));
    if !has_scheme {
        return (false, uri);
    }

    let after_scheme = &uri[7..];
    let without_host = after_scheme
        .get(..10)
        .filter(|prefix| prefix.eq_ignore_ascii_case("localhost/"))
        .map_or(after_scheme, |_| &after_scheme[9..]);
    (true, without_host)
}

fn percent_decode(input: &str) -> String {
    if !input.contains('%') {
        return input.to_string();
    }

    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if let Some(decoded) = decode_percent_byte(bytes, idx) {
            out.push(decoded);
            idx += 3;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }

    String::from_utf8(out).unwrap_or_else(|_| input.replace("%20", " "))
}

fn decode_percent_byte(bytes: &[u8], idx: usize) -> Option<u8> {
    if *bytes.get(idx)? != b'%' {
        return None;
    }
    let hi = decode_hex_nibble(*bytes.get(idx + 1)?)?;
    let lo = decode_hex_nibble(*bytes.get(idx + 2)?)?;
    Some((hi << 4) | lo)
}

const fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn is_windows_drive_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn strip_verbatim_prefix(normalized: &str) -> &str {
    normalized
        .strip_prefix("//?/")
        .filter(|rest| is_windows_drive_path(rest))
        .unwrap_or(normalized)
}

fn relativize_to_target(file: &str, target: Option<&Path>) -> String {
    let Some(target_path) = target else {
        return file.to_string();
    };

    if let Some(rel) = strip_target_path(file, target_path) {
        return normalize_path(rel);
    }

    target_path
        .canonicalize()
        .ok()
        .and_then(|abs| strip_target_path(file, &abs).map(normalize_path))
        .unwrap_or_else(|| file.to_string())
}

fn strip_target_path<'a>(normalized_file: &'a str, target_path: &Path) -> Option<&'a str> {
    let raw_target = target_path.to_string_lossy();
    let normalized_target = normalize_path(&raw_target);
    let unprefixed = strip_verbatim_prefix(&normalized_target);
    let clean_target = unprefixed.trim_end_matches('/');
    if clean_target.is_empty() || clean_target == "." {
        return None;
    }

    if let Some(rel) = normalized_file
        .strip_prefix(clean_target)
        .and_then(|rest| rest.strip_prefix('/'))
        .filter(|rest| !rest.is_empty())
    {
        return Some(rel);
    }

    let same_drive = is_windows_drive_path(normalized_file)
        && is_windows_drive_path(clean_target)
        && normalized_file.as_bytes()[0].eq_ignore_ascii_case(&clean_target.as_bytes()[0]);
    if same_drive {
        return normalized_file[1..]
            .strip_prefix(&clean_target[1..])
            .and_then(|rest| rest.strip_prefix('/'))
            .filter(|rest| !rest.is_empty());
    }

    None
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use ephor_core::scanner::ScanMode;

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
        assert_eq!(findings[0].title, "CKV_DOCKER_2");
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].location.file, "Dockerfile");
        assert!(findings[0].snippet.is_none());
        assert!(findings[0].remediation.is_none());
    }

    const ENRICHED_SARIF: &str = r#"{
      "version": "2.1.0",
      "runs": [{
        "tool": {
          "driver": {
            "name": "codeql",
            "rules": [
              {
                "id": "py/sql-injection",
                "shortDescription": { "text": "SQL query built from user input" },
                "fullDescription": { "text": "Use parameterized queries to prevent SQLi." },
                "helpUri": "https://cwe.mitre.org/data/definitions/89.html",
                "properties": { "security-severity": "9.8" }
              },
              {
                "id": "py/weak-hash",
                "fullDescription": { "text": "Avoid MD5 for password hashing." },
                "helpUri": "https://cwe.mitre.org/data/definitions/328.html",
                "properties": { "security-severity": 5.3 }
              },
              {
                "id": "py/info-leak",
                "shortDescription": { "text": "Debug logging enabled" },
                "properties": { "security-severity": "2.5" }
              },
              {
                "id": "py/level-fallback",
                "shortDescription": { "text": "Fallback to SARIF level" }
              }
            ]
          }
        },
        "results": [
          {
            "ruleId": "py/sql-injection",
            "level": "warning",
            "message": { "text": "Unsanitized SQL at line 12" },
            "locations": [{
              "physicalLocation": {
                "artifactLocation": { "uri": "src/db.py" },
                "region": {
                  "startLine": 12,
                  "snippet": { "text": "cursor.execute(f\"SELECT {uid}\")" }
                }
              }
            }]
          },
          {
            "ruleId": "py/weak-hash",
            "level": "error",
            "message": { "text": "MD5 used" },
            "locations": [{
              "physicalLocation": {
                "artifactLocation": { "uri": "src/auth.py" },
                "region": { "startLine": 8 }
              }
            }]
          },
          {
            "ruleIndex": 2,
            "level": "error",
            "message": { "text": "Verbose debug output" },
            "locations": [{
              "physicalLocation": {
                "artifactLocation": { "uri": "src/log.py" },
                "region": { "startLine": 4 }
              }
            }]
          },
          {
            "ruleId": "py/level-fallback",
            "level": "note",
            "message": { "text": "Informational note" },
            "locations": [{
              "physicalLocation": {
                "artifactLocation": { "uri": "src/misc.py" },
                "region": { "startLine": 2 }
              }
            }]
          }
        ]
      }]
    }"#;

    #[test]
    fn enriches_findings_from_driver_rules_cvss_help_uri_and_snippet() {
        let findings = parse_sarif_output(ENRICHED_SARIF, "codeql", Pillar::Sast).expect("parse");
        assert_eq!(findings.len(), 4);

        let sqli = &findings[0];
        assert_eq!(sqli.title, "SQL query built from user input");
        assert_eq!(sqli.severity, Severity::Critical);
        let expected_snippet = "cursor.execute(f\"SELECT {uid}\")";
        assert_eq!(sqli.snippet.as_deref(), Some(expected_snippet));
        let rem = sqli.remediation.as_ref().expect("remediation must exist");
        let expected_summary = "Use parameterized queries to prevent SQLi.";
        assert_eq!(rem.summary, expected_summary);
        let expected_url = "https://cwe.mitre.org/data/definitions/89.html";
        assert_eq!(rem.reference_url.as_deref(), Some(expected_url));

        let weak_hash = &findings[1];
        assert_eq!(weak_hash.title, "Avoid MD5 for password hashing.");
        assert_eq!(weak_hash.severity, Severity::Medium);
        let hash_rem = weak_hash.remediation.as_ref().expect("remediation");
        let hash_url = "https://cwe.mitre.org/data/definitions/328.html";
        assert_eq!(hash_rem.reference_url.as_deref(), Some(hash_url));

        let info_leak = &findings[2];
        assert_eq!(info_leak.rule_id, "py/info-leak");
        assert_eq!(info_leak.severity, Severity::Low);
        assert!(info_leak.remediation.is_none());

        let fallback = &findings[3];
        assert_eq!(fallback.severity, Severity::Low);
    }

    #[test]
    fn snippet_fingerprint_survives_line_shifts() {
        let orig = parse_sarif_output(ENRICHED_SARIF, "codeql", Pillar::Sast).expect("parse");
        let shifted = r#"{
          "version": "2.1.0",
          "runs": [{
            "results": [{
              "ruleId": "py/sql-injection",
              "level": "error",
              "message": { "text": "Unsanitized SQL at line 99" },
              "locations": [{
                "physicalLocation": {
                  "artifactLocation": { "uri": "src/db.py" },
                  "region": {
                    "startLine": 99,
                    "snippet": { "text": "  cursor.execute(f\"SELECT {uid}\")  " }
                  }
                }
              }]
            }]
          }]
        }"#;
        let moved = parse_sarif_output(shifted, "codeql", Pillar::Sast).expect("parse");
        assert_eq!(moved[0].fingerprint, orig[0].fingerprint);
    }

    #[test]
    fn maps_cvss_boundaries_and_level_fallbacks() {
        assert_eq!(severity_from_cvss(9.0), Severity::Critical);
        assert_eq!(severity_from_cvss(8.9), Severity::High);
        assert_eq!(severity_from_cvss(7.0), Severity::High);
        assert_eq!(severity_from_cvss(6.9), Severity::Medium);
        assert_eq!(severity_from_cvss(4.0), Severity::Medium);
        assert_eq!(severity_from_cvss(0.1), Severity::Low);
        assert_eq!(severity_from_cvss(0.0), Severity::Info);

        assert_eq!(severity_from_level(Some("error")), Severity::High);
        assert_eq!(severity_from_level(Some("warning")), Severity::Medium);
        assert_eq!(severity_from_level(Some("note")), Severity::Low);
        assert_eq!(severity_from_level(Some("none")), Severity::Info);
        assert_eq!(severity_from_level(None), Severity::Info);
    }

    #[test]
    fn normalizes_file_uris_percent_encoding_and_relativizes_paths() {
        let unix_target = Path::new("/workspace/my repo");
        let unix_uri = "file:///workspace/my%20repo/src/my%20app.py";
        let unix_rel = normalize_sarif_uri(unix_uri, Some(unix_target));
        assert_eq!(unix_rel, "src/my app.py");

        let localhost_uri = "file://localhost/workspace/my%20repo/generated/out.py";
        let localhost_rel = normalize_sarif_uri(localhost_uri, Some(unix_target));
        assert_eq!(localhost_rel, "generated/out.py");

        let win_target = Path::new(r"C:\Users\dev\my repo");
        let win_uri = "file:///C:/Users/dev/my%20repo/src/app.py";
        let win_rel = normalize_sarif_uri(win_uri, Some(win_target));
        assert_eq!(win_rel, "src/app.py");

        let win_lower = "file:///c:/Users/dev/my%20repo/src/app.py";
        let win_lower_rel = normalize_sarif_uri(win_lower, Some(win_target));
        assert_eq!(win_lower_rel, "src/app.py");

        let win_slash = r"file://C:\Users\dev\my repo\src\app.py";
        let win_slash_rel = normalize_sarif_uri(win_slash, Some(win_target));
        assert_eq!(win_slash_rel, "src/app.py");

        let rel_win = normalize_sarif_uri(r".\src\sub\app.py", None);
        assert_eq!(rel_win, "src/sub/app.py");

        let rel_file = normalize_sarif_uri("file://src/my%20file.py", None);
        assert_eq!(rel_file, "src/my file.py");
    }

    #[test]
    fn rejects_unsupported_version_non_sarif_json_and_malformed_payloads() {
        let wrong_version = r#"{"version": "2.0.0", "runs": []}"#;
        let err = parse_sarif_output(wrong_version, "plug", Pillar::Sast).unwrap_err();
        assert!(matches!(err, EngineError::ParseFailed(_)));
        assert!(err.to_string().contains("2.0.0"));

        for invalid in [
            r#"{"foo": "bar"}"#,
            r#"{"error": "boom"}"#,
            r#"{"version": "2.1.0"}"#,
            r#"{"runs": []}"#,
            "{}",
            "not valid json",
        ] {
            let err = parse_sarif_output(invalid, "plug", Pillar::Sast).unwrap_err();
            assert!(
                matches!(err, EngineError::ParseFailed(_)),
                "expected ParseFailed for payload: {invalid}"
            );
        }
    }

    #[test]
    fn rejects_empty_commands_and_missing_binaries() {
        let request = ScanRequest {
            target: PathBuf::from("."),
            mode: ScanMode::Full,
            diff_scope: None,
            excludes: Vec::new(),
            offline: true,
        };

        let empty = SarifCliPlugin::new("empty".to_string(), Pillar::Sast, Vec::new());
        let empty_err = empty.scan(&request).unwrap_err();
        assert!(matches!(empty_err, EngineError::ExecutionFailed(_)));

        let blank_cmd = vec!["   ".to_string(), "{target}".to_string()];
        let blank = SarifCliPlugin::new("blank".to_string(), Pillar::Sast, blank_cmd);
        let blank_err = blank.scan(&request).unwrap_err();
        assert!(matches!(blank_err, EngineError::ExecutionFailed(_)));

        let missing_cmd = vec!["nonexistent-sarif-plugin-xyz".to_string()];
        let missing = SarifCliPlugin::new("missing".to_string(), Pillar::Sast, missing_cmd);
        let missing_err = missing.scan(&request).unwrap_err();
        assert!(matches!(missing_err, EngineError::MissingBinary { .. }));

        let cancel = std::sync::atomic::AtomicBool::new(true);
        let cancelled_err = missing
            .scan_cancellable(&request, Some(&cancel))
            .unwrap_err();
        assert!(matches!(cancelled_err, EngineError::ExecutionFailed(msg) if msg == "cancelled"));
    }

    #[test]
    fn resolves_target_with_spaces_and_shell_metacharacters_verbatim() {
        let raw_target = "/tmp/ephor plugin (safe;echo pwned & $(id) `uname`)";
        let target = Path::new(raw_target);
        let args = vec![
            "--format".to_string(),
            "sarif".to_string(),
            "{target}".to_string(),
            "--root={target}".to_string(),
        ];

        let resolved = resolve_command_args(&args, target);
        assert_eq!(resolved.len(), 4);
        assert_eq!(resolved[0], "--format");
        assert_eq!(resolved[1], "sarif");
        assert_eq!(resolved[2], raw_target);
        assert_eq!(resolved[3], format!("--root={raw_target}"));
    }

    #[test]
    fn handles_nonzero_exit_statuses_fail_closed_with_stderr_context() {
        let plugin = SarifCliPlugin::new("custom".to_string(), Pillar::Sast, Vec::new());
        let target = Path::new(".");
        let err_json = r#"{"error": "boom"}"#;

        let empty_fail = plugin
            .parse_plugin_output(target, false, "exit status: 2", "", "fatal crash")
            .unwrap_err();
        assert!(matches!(empty_fail, EngineError::ExecutionFailed(_)));
        assert!(empty_fail.to_string().contains("fatal crash"));

        let invalid_fail = plugin
            .parse_plugin_output(target, false, "exit status: 2", err_json, "aborted")
            .unwrap_err();
        assert!(matches!(invalid_fail, EngineError::ExecutionFailed(_)));
        assert!(invalid_fail.to_string().contains("aborted"));

        let valid_sarif = r#"{
          "version": "2.1.0",
          "runs": [{
            "results": [{
              "ruleId": "R1",
              "level": "error",
              "message": { "text": "issue" },
              "locations": [{
                "physicalLocation": {
                  "artifactLocation": { "uri": "app.py" },
                  "region": { "startLine": 3 }
                }
              }]
            }]
          }]
        }"#;
        let nonzero_with_sarif = plugin
            .parse_plugin_output(target, false, "exit status: 1", valid_sarif, "")
            .expect("valid SARIF on non-zero exit must parse");
        assert_eq!(nonzero_with_sarif.len(), 1);

        let zero_invalid = plugin
            .parse_plugin_output(target, true, "exit status: 0", err_json, "")
            .unwrap_err();
        assert!(matches!(zero_invalid, EngineError::ParseFailed(_)));

        let zero_empty = plugin
            .parse_plugin_output(target, true, "exit status: 0", "   ", "")
            .expect("empty stdout on success is clean");
        assert_eq!(zero_empty, Vec::new());
    }
}
