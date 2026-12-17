use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use ephor_core::fingerprint::{compute_fingerprint, normalize_path};
use ephor_core::model::{Finding, Location, Pillar, Remediation, Severity};
use ephor_core::scanner::{Capabilities, EngineError, EngineKind, ScanMode, ScanRequest, Scanner};
use serde::Deserialize;

const OFFLINE_DB_MISSING_MSG: &str =
    "offline OSV vulnerability database is missing or empty — run `ephor update` to sync";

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

        if request.offline && !has_offline_db(self.offline_db_dir.as_deref()) {
            let reason = OFFLINE_DB_MISSING_MSG.to_string();
            return Err(EngineError::ExecutionFailed(reason));
        }

        let mut cmd = Command::new(&self.binary);
        cmd.arg("scan")
            .arg("source")
            .arg("--format")
            .arg("json")
            .arg("--recursive");

        if request.offline {
            // In OSV-Scanner v2.8+, `--offline` enables local DB matching, disables transitive
            // network resolution (`--no-resolve`), and disables all network-backed plugins.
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
        if code == 128 {
            // OSV-Scanner exits 128 when no supported lockfiles or packages are found.
            return Ok(Vec::new());
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        // OSV-Scanner exits 0 (clean) or 1 (vulnerabilities found); other codes signal errors.
        if code != 0 && code != 1 {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let reason = format_osv_error(code, &stderr, request.offline);
            return Err(EngineError::ExecutionFailed(reason));
        }

        parse_osv_json(&stdout)
    }
}

fn has_offline_db(dir: Option<&Path>) -> bool {
    let Some(path) = dir else {
        return false;
    };
    fs::read_dir(path).is_ok_and(|mut entries| entries.next().is_some())
}

fn format_osv_error(code: i32, stderr: &str, offline: bool) -> String {
    let detail = if stderr.is_empty() {
        "no error output on stderr"
    } else {
        stderr
    };
    let lower = stderr.to_ascii_lowercase();
    let needs_db_hint = offline
        || lower.contains("offline")
        || lower.contains("database")
        || lower.contains("all.zip");

    let base = format!("osv-scanner exited with code {code}: {detail}");
    if needs_db_hint {
        let hint = "run `ephor update` to refresh the offline OSV vulnerability database";
        format!("{base} ({hint})")
    } else {
        base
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
    #[serde(default)]
    groups: Vec<OsvGroupInfo>,
}

#[derive(Debug, Deserialize)]
struct OsvPackage {
    name: String,
    version: String,
    ecosystem: String,
}

#[derive(Debug, Deserialize)]
struct OsvGroupInfo {
    #[serde(default)]
    ids: Vec<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    max_severity: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OsvVulnerability {
    id: String,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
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
    package: Option<OsvAffectedPackage>,
    #[serde(default)]
    ranges: Vec<OsvRange>,
}

#[derive(Debug, Deserialize)]
struct OsvAffectedPackage {
    name: Option<String>,
    ecosystem: Option<String>,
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
        for pkg_group in result.packages {
            for vuln in &pkg_group.vulnerabilities {
                findings.push(build_finding(&file, &pkg_group, vuln));
            }
        }
    }

    Ok(findings)
}

fn build_finding(file: &str, group: &OsvPackageGroup, vuln: &OsvVulnerability) -> Finding {
    let pkg = &group.package;
    let severity = resolve_severity(vuln, &group.groups);
    let fixed_version = extract_fixed_version(&vuln.affected, pkg);
    let title = format!("{} in {}@{}", vuln.id, pkg.name, pkg.version);
    let message = vuln.summary.clone().unwrap_or_else(|| {
        format!(
            "Vulnerable dependency {} {} ({})",
            pkg.name, pkg.version, pkg.ecosystem
        )
    });
    let context = format!("{}:{}@{}", pkg.ecosystem, pkg.name, pkg.version);
    let fingerprint = compute_fingerprint(Pillar::Sca, &vuln.id, file, &context);

    let mut metadata = BTreeMap::new();
    metadata.insert("package".to_string(), pkg.name.clone());
    metadata.insert("version".to_string(), pkg.version.clone());
    metadata.insert("ecosystem".to_string(), pkg.ecosystem.clone());

    let aliases = collect_aliases(vuln, &group.groups);
    if !aliases.is_empty() {
        metadata.insert("aliases".to_string(), aliases.join(","));
    }
    if let Some(cve) = extract_cve(&vuln.id, &aliases) {
        metadata.insert("cve".to_string(), cve);
    }

    let remediation_summary = fixed_version.as_ref().map_or_else(
        || format!("Review advisory {} for {}", vuln.id, pkg.name),
        |fixed| format!("Upgrade {} to version {fixed} or later", pkg.name),
    );

    Finding {
        pillar: Pillar::Sca,
        rule_id: vuln.id.clone(),
        title,
        message,
        severity,
        location: Location {
            file: file.to_string(),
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
    }
}

fn resolve_severity(vuln: &OsvVulnerability, groups: &[OsvGroupInfo]) -> Severity {
    let db_sev = vuln
        .database_specific
        .as_ref()
        .and_then(|d| d.severity.as_deref())
        .and_then(map_osv_severity);
    if let Some(sev) = db_sev {
        return sev;
    }

    for group in groups {
        if !group.ids.iter().any(|id| id == &vuln.id) {
            continue;
        }
        if let Some(sev) = group.max_severity.as_deref().and_then(map_cvss_score) {
            return sev;
        }
    }

    Severity::High
}

fn collect_aliases(vuln: &OsvVulnerability, groups: &[OsvGroupInfo]) -> Vec<String> {
    let mut aliases = BTreeSet::new();
    for alias in &vuln.aliases {
        let trimmed = alias.trim();
        if !trimmed.is_empty() && trimmed != vuln.id {
            aliases.insert(trimmed.to_string());
        }
    }
    for group in groups {
        if !group.ids.iter().any(|id| id == &vuln.id) {
            continue;
        }
        for alias in &group.aliases {
            let trimmed = alias.trim();
            if !trimmed.is_empty() && trimmed != vuln.id {
                aliases.insert(trimmed.to_string());
            }
        }
    }
    aliases.into_iter().collect()
}

fn extract_cve(vuln_id: &str, aliases: &[String]) -> Option<String> {
    if let Some(cve) = aliases.iter().find(|alias| alias.starts_with("CVE-")) {
        return Some(cve.clone());
    }
    if vuln_id.starts_with("CVE-") {
        return Some(vuln_id.to_string());
    }
    None
}

fn first_fixed_event(affected: &OsvAffected) -> Option<String> {
    for range in &affected.ranges {
        for event in &range.events {
            let Some(fixed) = event.fixed.as_deref() else {
                continue;
            };
            let trimmed = fixed.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn matches_package_name(entry: &OsvAffected, pkg: &OsvPackage) -> bool {
    let Some(affected_pkg) = &entry.package else {
        return false;
    };
    affected_pkg
        .name
        .as_deref()
        .is_some_and(|name| name.eq_ignore_ascii_case(&pkg.name))
}

fn matches_package_and_ecosystem(entry: &OsvAffected, pkg: &OsvPackage) -> bool {
    let Some(affected_pkg) = &entry.package else {
        return false;
    };
    let name_matches = affected_pkg
        .name
        .as_deref()
        .is_some_and(|name| name.eq_ignore_ascii_case(&pkg.name));
    let eco_matches = affected_pkg
        .ecosystem
        .as_deref()
        .is_some_and(|eco| eco.eq_ignore_ascii_case(&pkg.ecosystem));
    name_matches && eco_matches
}

fn extract_fixed_version(affected: &[OsvAffected], pkg: &OsvPackage) -> Option<String> {
    for entry in affected {
        if !matches_package_and_ecosystem(entry, pkg) {
            continue;
        }
        if let Some(fixed) = first_fixed_event(entry) {
            return Some(fixed);
        }
    }
    for entry in affected {
        if !matches_package_name(entry, pkg) {
            continue;
        }
        if let Some(fixed) = first_fixed_event(entry) {
            return Some(fixed);
        }
    }
    affected
        .iter()
        .filter(|entry| entry.package.is_none())
        .find_map(first_fixed_event)
}

fn map_osv_severity(raw: &str) -> Option<Severity> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => Some(Severity::Critical),
        "HIGH" => Some(Severity::High),
        "MODERATE" | "MEDIUM" => Some(Severity::Medium),
        "LOW" => Some(Severity::Low),
        "INFO" | "INFORMATIONAL" => Some(Severity::Info),
        _ => None,
    }
}

fn map_cvss_score(raw: &str) -> Option<Severity> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(named) = map_osv_severity(trimmed) {
        return Some(named);
    }
    let score: f64 = trimmed.parse().ok()?;
    if !score.is_finite() {
        return None;
    }
    if score >= 9.0 {
        Some(Severity::Critical)
    } else if score >= 7.0 {
        Some(Severity::High)
    } else if score >= 4.0 {
        Some(Severity::Medium)
    } else if score > 0.0 {
        Some(Severity::Low)
    } else {
        Some(Severity::Info)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    const ALL_FIVE_ECOSYSTEMS_JSON: &str = r#"{
      "results": [
        {
          "source": { "path": "npm/package-lock.json" },
          "packages": [
            {
              "package": { "name": "lodash", "version": "4.17.15", "ecosystem": "npm" },
              "vulnerabilities": [
                {
                  "id": "GHSA-p6mc-m468-83gw",
                  "aliases": ["CVE-2020-8203"],
                  "summary": "Prototype Pollution in lodash",
                  "database_specific": { "severity": "HIGH" },
                  "affected": [
                    {
                      "package": { "name": "lodash", "ecosystem": "npm" },
                      "ranges": [{ "events": [{ "introduced": "3.7.0" }, { "fixed": "4.17.19" }] }]
                    }
                  ]
                }
              ]
            }
          ]
        },
        {
          "source": { "path": "pypi/requirements.txt" },
          "packages": [
            {
              "package": { "name": "urllib3", "version": "1.25.8", "ecosystem": "PyPI" },
              "vulnerabilities": [
                {
                  "id": "GHSA-q2q7-5pp4-w6pg",
                  "aliases": ["CVE-2021-33503", "PYSEC-2021-108"],
                  "summary": "ReDoS in urllib3",
                  "database_specific": { "severity": "HIGH" },
                  "affected": [
                    {
                      "package": { "name": "urllib3", "ecosystem": "PyPI" },
                      "ranges": [{ "events": [{ "fixed": "1.26.5" }] }]
                    }
                  ]
                }
              ]
            }
          ]
        },
        {
          "source": { "path": "go/go.mod" },
          "packages": [
            {
              "package": { "name": "golang.org/x/text", "version": "0.3.7", "ecosystem": "Go" },
              "groups": [
                {
                  "ids": ["GO-2022-1059"],
                  "aliases": ["CVE-2022-32149", "GHSA-69ch-w2m2-3vjp", "GO-2022-1059"],
                  "max_severity": "7.5"
                }
              ],
              "vulnerabilities": [
                {
                  "id": "GO-2022-1059",
                  "aliases": ["CVE-2022-32149"],
                  "summary": "DoS via Accept-Language header",
                  "affected": [
                    {
                      "package": { "name": "golang.org/x/text", "ecosystem": "Go" },
                      "ranges": [{ "events": [{ "fixed": "0.3.8" }] }]
                    }
                  ]
                }
              ]
            }
          ]
        },
        {
          "source": { "path": "maven/pom.xml" },
          "packages": [
            {
              "package": {
                "name": "org.apache.logging.log4j:log4j-core",
                "version": "2.14.1",
                "ecosystem": "Maven"
              },
              "vulnerabilities": [
                {
                  "id": "GHSA-jfh8-c2jp-5v3q",
                  "aliases": ["CVE-2021-44228"],
                  "summary": "Remote code injection in Log4j",
                  "database_specific": { "severity": "CRITICAL" },
                  "affected": [
                    {
                      "package": {
                        "name": "org.apache.logging.log4j:log4j-core",
                        "ecosystem": "Maven"
                      },
                      "ranges": [{ "events": [{ "fixed": "2.15.0" }] }]
                    }
                  ]
                }
              ]
            }
          ]
        },
        {
          "source": { "path": "cargo/Cargo.lock" },
          "packages": [
            {
              "package": { "name": "regex", "version": "1.5.4", "ecosystem": "crates.io" },
              "groups": [
                {
                  "ids": ["RUSTSEC-2022-0013"],
                  "aliases": ["CVE-2022-24713", "GHSA-m5pq-gvj9-9vr8", "RUSTSEC-2022-0013"],
                  "max_severity": "7.5"
                }
              ],
              "vulnerabilities": [
                {
                  "id": "RUSTSEC-2022-0013",
                  "aliases": ["CVE-2022-24713"],
                  "summary": "ReDoS in regex crate",
                  "affected": [
                    {
                      "package": { "name": "regex", "ecosystem": "crates.io" },
                      "ranges": [{ "events": [{ "fixed": "1.5.5" }] }]
                    }
                  ]
                }
              ]
            }
          ]
        }
      ]
    }"#;

    const MULTI_AFFECTED_JSON: &str = r#"{
      "results": [
        {
          "source": { "path": "package-lock.json" },
          "packages": [
            {
              "package": { "name": "lodash-es", "version": "4.17.15", "ecosystem": "npm" },
              "vulnerabilities": [
                {
                  "id": "GHSA-p6mc-m468-83gw",
                  "affected": [
                    {
                      "package": { "name": "lodash", "ecosystem": "npm" },
                      "ranges": [{ "events": [{ "fixed": "4.17.19" }] }]
                    },
                    {
                      "package": { "name": "lodash-es", "ecosystem": "RubyGems" },
                      "ranges": [{ "events": [{ "fixed": "9.9.9" }] }]
                    },
                    {
                      "package": { "name": "lodash-es", "ecosystem": "npm" },
                      "ranges": [{ "events": [{ "fixed": "4.17.20" }] }]
                    }
                  ]
                },
                {
                  "id": "GHSA-no-fix",
                  "affected": [
                    {
                      "package": { "name": "lodash-es", "ecosystem": "npm" },
                      "ranges": [{ "events": [{ "introduced": "0" }] }]
                    }
                  ]
                }
              ]
            }
          ]
        }
      ]
    }"#;

    struct ExpectedFinding<'a> {
        ecosystem: &'a str,
        package: &'a str,
        fixed_version: &'a str,
        severity: Severity,
        cve: &'a str,
    }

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
                      "aliases": ["CVE-2020-8203"],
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
        let fixed = findings[0]
            .remediation
            .as_ref()
            .and_then(|r| r.fixed_version.as_deref());
        assert_eq!(fixed, Some("4.17.20"));
        let cve = findings[0].metadata.get("cve").map(String::as_str);
        let aliases = findings[0].metadata.get("aliases").map(String::as_str);
        assert_eq!(cve, Some("CVE-2020-8203"));
        assert_eq!(aliases, Some("CVE-2020-8203"));
    }

    #[test]
    fn parses_all_five_v1_ecosystems_with_metadata_and_fixed_versions() {
        let findings = parse_osv_json(ALL_FIVE_ECOSYSTEMS_JSON).expect("must parse all 5");
        assert_eq!(findings.len(), 5);

        let expected = [
            ExpectedFinding {
                ecosystem: "npm",
                package: "lodash",
                fixed_version: "4.17.19",
                severity: Severity::High,
                cve: "CVE-2020-8203",
            },
            ExpectedFinding {
                ecosystem: "PyPI",
                package: "urllib3",
                fixed_version: "1.26.5",
                severity: Severity::High,
                cve: "CVE-2021-33503",
            },
            ExpectedFinding {
                ecosystem: "Go",
                package: "golang.org/x/text",
                fixed_version: "0.3.8",
                severity: Severity::High,
                cve: "CVE-2022-32149",
            },
            ExpectedFinding {
                ecosystem: "Maven",
                package: "org.apache.logging.log4j:log4j-core",
                fixed_version: "2.15.0",
                severity: Severity::Critical,
                cve: "CVE-2021-44228",
            },
            ExpectedFinding {
                ecosystem: "crates.io",
                package: "regex",
                fixed_version: "1.5.5",
                severity: Severity::High,
                cve: "CVE-2022-24713",
            },
        ];

        for (finding, exp) in findings.iter().zip(expected) {
            assert_eq!(finding.pillar, Pillar::Sca);
            assert_eq!(finding.severity, exp.severity);
            assert_eq!(finding.fingerprint.len(), 64);
            let actual_eco = finding.metadata.get("ecosystem").map(String::as_str);
            let actual_pkg = finding.metadata.get("package").map(String::as_str);
            let actual_cve = finding.metadata.get("cve").map(String::as_str);
            let actual_fixed = finding
                .remediation
                .as_ref()
                .and_then(|r| r.fixed_version.as_deref());
            assert_eq!(actual_eco, Some(exp.ecosystem));
            assert_eq!(actual_pkg, Some(exp.package));
            assert_eq!(actual_cve, Some(exp.cve));
            assert_eq!(actual_fixed, Some(exp.fixed_version));
        }

        let second_pass = parse_osv_json(ALL_FIVE_ECOSYSTEMS_JSON).expect("deterministic");
        for (first, second) in findings.iter().zip(second_pass.iter()) {
            assert_eq!(first.fingerprint, second.fingerprint);
        }
    }

    #[test]
    fn falls_back_to_group_max_severity_cvss_thresholds() {
        let raw = r#"{
          "results": [
            {
              "source": { "path": "Cargo.lock" },
              "packages": [
                {
                  "package": { "name": "demo", "version": "1.0.0", "ecosystem": "crates.io" },
                  "groups": [
                    { "ids": ["V-CRIT"], "max_severity": "9.8" },
                    { "ids": ["V-HIGH"], "max_severity": "7.0" },
                    { "ids": ["V-MED"], "max_severity": "4.0" },
                    { "ids": ["V-LOW"], "max_severity": "3.1" },
                    { "ids": ["V-INFO"], "max_severity": "0.0" },
                    { "ids": ["V-EMPTY"], "max_severity": "" }
                  ],
                  "vulnerabilities": [
                    { "id": "V-CRIT" },
                    { "id": "V-HIGH" },
                    { "id": "V-MED" },
                    { "id": "V-LOW" },
                    { "id": "V-INFO" },
                    { "id": "V-EMPTY" }
                  ]
                }
              ]
            }
          ]
        }"#;

        let findings = parse_osv_json(raw).expect("must parse");
        let severities: Vec<Severity> = findings.iter().map(|f| f.severity).collect();
        let expected = vec![
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
            Severity::High,
        ];
        assert_eq!(severities, expected);
    }

    #[test]
    fn matches_affected_package_and_ecosystem_and_handles_missing_fix() {
        let findings = parse_osv_json(MULTI_AFFECTED_JSON).expect("must parse");
        assert_eq!(findings.len(), 2);

        let matched_fixed = findings[0]
            .remediation
            .as_ref()
            .and_then(|r| r.fixed_version.as_deref());
        assert_eq!(matched_fixed, Some("4.17.20"));

        let missing_fix = findings[1].remediation.as_ref().expect("remediation");
        assert_eq!(missing_fix.fixed_version, None);
        assert!(missing_fix.summary.contains("Review advisory GHSA-no-fix"));
    }

    #[test]
    fn fails_closed_with_update_hint_when_offline_db_missing_or_empty() {
        let request = ScanRequest {
            target: PathBuf::from("."),
            mode: ScanMode::Full,
            diff_scope: None,
            excludes: Vec::new(),
            offline: true,
        };

        let missing_adapter = OsvAdapter::new(PathBuf::from("osv-scanner"), None);
        let err = missing_adapter.scan(&request).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, EngineError::ExecutionFailed(_)));
        assert!(msg.contains("ephor update"));

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let empty_dir = std::env::temp_dir().join(format!("ephor-osv-empty-db-{nonce}"));
        fs::create_dir_all(&empty_dir).expect("create empty db dir");

        let bin = PathBuf::from("osv-scanner");
        let empty_adapter = OsvAdapter::new(bin, Some(empty_dir.clone()));
        let err = empty_adapter.scan(&request).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, EngineError::ExecutionFailed(_)));
        assert!(msg.contains("ephor update"));

        let _ = fs::remove_dir_all(&empty_dir);
    }

    #[test]
    fn formats_osv_runtime_errors_with_ephor_update_hint_in_offline_mode() {
        let msg = format_osv_error(
            127,
            "no offline version of the OSV database is available",
            true,
        );
        assert!(msg.contains("code 127"));
        assert!(msg.contains("ephor update"));

        let online_msg = format_osv_error(129, "upstream api timeout", false);
        assert!(online_msg.contains("code 129"));
        assert!(!online_msg.contains("ephor update"));
    }

    #[test]
    fn ignores_fixed_version_from_unrelated_affected_package() {
        let raw = r#"{
          "results": [
            {
              "source": { "path": "package-lock.json" },
              "packages": [
                {
                  "package": { "name": "target-pkg", "version": "1.0.0", "ecosystem": "npm" },
                  "vulnerabilities": [
                    {
                      "id": "GHSA-unrelated-pkg",
                      "affected": [
                        {
                          "package": { "name": "other-pkg", "ecosystem": "npm" },
                          "ranges": [{ "events": [{ "fixed": "9.9.9" }] }]
                        }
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
        let fixed = findings[0]
            .remediation
            .as_ref()
            .and_then(|r| r.fixed_version.as_deref());
        assert_eq!(fixed, None);
    }
}
