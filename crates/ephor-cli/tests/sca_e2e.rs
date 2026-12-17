use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use ephor_core::model::{Finding, Pillar, Severity};
use ephor_core::policy::{evaluate_exit_code, ExitCode};
use ephor_core::runner::{RunOptions, Runner};
use ephor_core::scanner::{Capabilities, EngineError, EngineKind, ScanMode, ScanRequest, Scanner};
use ephor_engines::sca::osv::parse_osv_json;
use ephor_reporters::{create_reporter, OutputFormat};
use serde_json::Value;

const FIVE_ECOSYSTEMS_OSV_JSON: &str = r#"{
  "results": [
    {
      "source": { "path": "tests/fixtures/sca/npm/package-lock.json" },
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
      "source": { "path": "tests/fixtures/sca/pypi/requirements.txt" },
      "packages": [
        {
          "package": { "name": "urllib3", "version": "1.25.8", "ecosystem": "PyPI" },
          "vulnerabilities": [
            {
              "id": "GHSA-q2q7-5pp4-w6pg",
              "aliases": ["CVE-2021-33503", "PYSEC-2021-108"],
              "summary": "Catastrophic backtracking in urllib3 URL parser",
              "database_specific": { "severity": "HIGH" },
              "affected": [
                {
                  "package": { "name": "urllib3", "ecosystem": "PyPI" },
                  "ranges": [{ "events": [{ "introduced": "1.25.4" }, { "fixed": "1.26.5" }] }]
                }
              ]
            }
          ]
        }
      ]
    },
    {
      "source": { "path": "tests/fixtures/sca/go/go.mod" },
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
              "aliases": ["CVE-2022-32149", "GHSA-69ch-w2m2-3vjp"],
              "summary": "Denial of service via crafted Accept-Language header",
              "affected": [
                {
                  "package": { "name": "golang.org/x/text", "ecosystem": "Go" },
                  "ranges": [{ "events": [{ "introduced": "0" }, { "fixed": "0.3.8" }] }]
                }
              ]
            }
          ]
        }
      ]
    },
    {
      "source": { "path": "tests/fixtures/sca/maven/pom.xml" },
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
                  "ranges": [{ "events": [{ "introduced": "2.0-beta9" }, { "fixed": "2.15.0" }] }]
                }
              ]
            }
          ]
        }
      ]
    },
    {
      "source": { "path": "tests/fixtures/sca/cargo/Cargo.lock" },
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
              "aliases": ["CVE-2022-24713", "GHSA-m5pq-gvj9-9vr8"],
              "summary": "Regular expression denial of service in regex crate",
              "affected": [
                {
                  "package": { "name": "regex", "ecosystem": "crates.io" },
                  "ranges": [{ "events": [{ "introduced": "0.0.0-0" }, { "fixed": "1.5.5" }] }]
                }
              ]
            }
          ]
        }
      ]
    }
  ]
}"#;

#[derive(Debug)]
struct FixtureOsvScanner;

impl Scanner for FixtureOsvScanner {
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

    fn scan(&self, _request: &ScanRequest) -> Result<Vec<Finding>, EngineError> {
        parse_osv_json(FIVE_ECOSYSTEMS_OSV_JSON)
    }
}

fn sca_fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root must exist")
        .join("tests")
        .join("fixtures")
        .join("sca")
}

fn temp_cache_dir(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!("ephor-sca-{label}-{nonce}"))
}

fn run_real_offline_scan(bin: &str, target: &Path, format: &str) -> Output {
    Command::new(bin)
        .arg("scan")
        .arg(target)
        .args(["--only", "sca", "--offline", "--format", format])
        .env("HTTP_PROXY", "http://127.0.0.1:9")
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("NO_PROXY", "")
        .output()
        .expect("run ephor scan --only sca --offline")
}

fn extract_fingerprints(parsed: &Value) -> BTreeSet<String> {
    let findings = parsed["findings"].as_array().expect("findings array");
    findings
        .iter()
        .filter_map(|item| item["fingerprint"].as_str().map(ToString::to_string))
        .collect()
}

fn assert_json_five_ecosystems(parsed: &Value) -> BTreeSet<String> {
    assert_eq!(parsed["summary"]["total_active"], 5);
    assert_eq!(parsed["summary"]["engines_succeeded"], 1);
    assert_eq!(parsed["summary"]["engines_failed"], 0);

    let findings = parsed["findings"].as_array().expect("findings array");
    assert_eq!(findings.len(), 5);

    let mut ecosystems = BTreeSet::new();
    let mut fingerprints = BTreeSet::new();

    for finding in findings {
        assert_eq!(finding["pillar"], "sca");
        assert_eq!(finding["engine"], "osv-scanner");

        let rule_id = finding["rule_id"].as_str().expect("rule_id");
        assert_ne!(rule_id, "");

        let fp = finding["fingerprint"].as_str().expect("fingerprint");
        assert_eq!(fp.len(), 64);
        fingerprints.insert(fp.to_string());

        let eco = finding["metadata"]["ecosystem"]
            .as_str()
            .expect("ecosystem metadata");
        let pkg = finding["metadata"]["package"]
            .as_str()
            .expect("package metadata");
        let ver = finding["metadata"]["version"]
            .as_str()
            .expect("version metadata");
        let cve = finding["metadata"]["cve"].as_str().expect("cve metadata");
        let fixed = finding["remediation"]["fixed_version"]
            .as_str()
            .expect("fixed version");

        assert_ne!(pkg, "");
        assert_ne!(ver, "");
        assert!(cve.starts_with("CVE-"));
        assert_ne!(fixed, "");
        ecosystems.insert(eco.to_string());
    }

    for expected in ["npm", "PyPI", "Go", "Maven", "crates.io"] {
        assert!(ecosystems.contains(expected), "missing {expected}");
    }

    fingerprints
}

fn assert_sarif_matches_fingerprints(sarif: &Value, expected_fps: &BTreeSet<String>) {
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "ephor");

    let results = sarif["runs"][0]["results"]
        .as_array()
        .expect("sarif results array");
    assert_eq!(results.len(), expected_fps.len());

    let mut sarif_fps = BTreeSet::new();
    for result in results {
        assert_eq!(result["properties"]["pillar"], "sca");
        assert_eq!(result["properties"]["engine"], "osv-scanner");
        assert_eq!(result["level"], "error");
        let fp = result["partialFingerprints"]["ephor/v1"]
            .as_str()
            .expect("sarif fingerprint");
        sarif_fps.insert(fp.to_string());
    }

    assert_eq!(sarif_fps, *expected_fps);
}

struct VulnerableCase {
    subdir: &'static str,
    package: &'static str,
    ecosystem: &'static str,
}

fn assert_vulnerable_fixture(bin: &str, fixtures_root: &Path, case: &VulnerableCase) {
    let subdir = case.subdir;
    let pkg_name = case.package;
    let eco_name = case.ecosystem;
    let target = fixtures_root.join(subdir);
    let first = run_real_offline_scan(bin, &target, "json");
    let stdout = String::from_utf8_lossy(&first.stdout);
    let stderr = String::from_utf8_lossy(&first.stderr);
    assert_eq!(
        first.status.code(),
        Some(1),
        "expected exit 1 for {subdir}; stdout={stdout}; stderr={stderr}"
    );

    let parsed: Value = serde_json::from_str(&stdout).expect("valid JSON output");
    assert_eq!(parsed["summary"]["engines_succeeded"], 1);
    assert_eq!(parsed["summary"]["engines_failed"], 0);

    let findings = parsed["findings"].as_array().expect("findings array");
    assert_ne!(
        findings.as_slice(),
        &[] as &[Value],
        "no findings for {subdir}"
    );

    let matched = findings.iter().any(|item| {
        let pkg = item["metadata"]["package"].as_str();
        let eco = item["metadata"]["ecosystem"].as_str();
        let rule = item["rule_id"].as_str().unwrap_or_default();
        let fp = item["fingerprint"].as_str().unwrap_or_default();
        let fixed = item["remediation"]["fixed_version"]
            .as_str()
            .unwrap_or_default();
        item["pillar"] == "sca"
            && item["engine"] == "osv-scanner"
            && pkg == Some(pkg_name)
            && eco == Some(eco_name)
            && !rule.is_empty()
            && fp.len() == 64
            && !fixed.is_empty()
    });
    assert!(matched, "missing {pkg_name} in {subdir}");

    let second = run_real_offline_scan(bin, &target, "json");
    assert_eq!(second.status.code(), Some(1));
    let second_stdout = String::from_utf8_lossy(&second.stdout);
    let second_parsed: Value = serde_json::from_str(&second_stdout).expect("valid second JSON");
    let first_fps = extract_fingerprints(&parsed);
    let second_fps = extract_fingerprints(&second_parsed);
    assert_eq!(first_fps, second_fps);
}

#[test]
fn sca_scan_fails_closed_when_offline_db_is_missing() {
    let empty_cache = temp_cache_dir("missing-db");
    fs::create_dir_all(&empty_cache).expect("create empty cache");
    let target = sca_fixtures_dir().join("npm");

    let bin = env!("CARGO_BIN_EXE_ephor");
    let output = Command::new(bin)
        .arg("scan")
        .arg(&target)
        .args(["--only", "sca", "--format", "json"])
        .env("EPHOR_CACHE_DIR", &empty_cache)
        .env("PATH", "")
        .output()
        .expect("run ephor scan");

    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: Value = serde_json::from_str(&stdout).expect("valid JSON report");
    assert_eq!(parsed["summary"]["engines_failed"], 1);
    assert_eq!(parsed["outcomes"][0]["engine"], "osv-scanner");
    assert_eq!(parsed["outcomes"][0]["status"]["state"], "failed");
    let reason = parsed["outcomes"][0]["status"]["reason"]
        .as_str()
        .expect("failure reason string");
    assert!(reason.contains("ephor update"), "got: {reason}");

    let terminal = Command::new(bin)
        .arg("scan")
        .arg(&target)
        .args(["--only", "sca"])
        .env("EPHOR_CACHE_DIR", &empty_cache)
        .env("PATH", "")
        .output()
        .expect("run ephor terminal scan");
    assert_eq!(terminal.status.code(), Some(2));
    let out = String::from_utf8_lossy(&terminal.stdout);
    assert!(out.contains("ephor update"), "got: {out}");

    let _ = fs::remove_dir_all(&empty_cache);
}

#[test]
fn sca_scan_with_allow_partial_exits_zero_when_offline_db_missing() {
    let empty_cache = temp_cache_dir("allow-partial");
    fs::create_dir_all(&empty_cache).expect("create empty cache");
    let target = sca_fixtures_dir().join("npm");

    let bin = env!("CARGO_BIN_EXE_ephor");
    let output = Command::new(bin)
        .arg("scan")
        .arg(&target)
        .args(["--only", "sca", "--allow-partial"])
        .args(["--format", "json"])
        .env("EPHOR_CACHE_DIR", &empty_cache)
        .env("PATH", "")
        .output()
        .expect("run ephor scan --allow-partial");

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: Value = serde_json::from_str(&stdout).expect("valid JSON report");
    assert_eq!(parsed["summary"]["engines_failed"], 1);
    assert_eq!(parsed["summary"]["total_active"], 0);

    let _ = fs::remove_dir_all(&empty_cache);
}

#[test]
fn sca_pipeline_emits_canonical_json_and_sarif_for_all_five_ecosystems() {
    let fixtures = sca_fixtures_dir();
    for rel in [
        "npm/package-lock.json",
        "pypi/requirements.txt",
        "go/go.mod",
        "maven/pom.xml",
        "cargo/Cargo.lock",
        "clean/package-lock.json",
    ] {
        let path = fixtures.join(rel);
        assert!(path.is_file(), "missing fixture: {rel}");
    }

    let scanners: Vec<Box<dyn Scanner>> = vec![Box::new(FixtureOsvScanner)];
    let options = RunOptions {
        request: ScanRequest {
            target: fixtures,
            mode: ScanMode::Full,
            diff_scope: None,
            excludes: Vec::new(),
            offline: true,
        },
        pillars: vec![Pillar::Sca],
        honor_legacy_ignores: false,
        baseline: None,
        today_ymd: Some("2026-12-17".to_string()),
    };

    let report = Runner.run(&scanners, &options);
    let exit = evaluate_exit_code(&report, Severity::High, false);
    assert_eq!(exit, ExitCode::FindingsDetected);

    let json_raw = create_reporter(OutputFormat::Json)
        .render(&report)
        .expect("render JSON");
    let json_val: Value = serde_json::from_str(&json_raw).expect("parse JSON");
    let first_fps = assert_json_five_ecosystems(&json_val);

    let sarif_raw = create_reporter(OutputFormat::Sarif)
        .render(&report)
        .expect("render SARIF");
    let sarif_val: Value = serde_json::from_str(&sarif_raw).expect("parse SARIF");
    assert_sarif_matches_fingerprints(&sarif_val, &first_fps);

    let second_report = Runner.run(&scanners, &options);
    let second_json = create_reporter(OutputFormat::Json)
        .render(&second_report)
        .expect("render second JSON");
    let second_val: Value = serde_json::from_str(&second_json).expect("parse second JSON");
    assert_eq!(first_fps, extract_fingerprints(&second_val));
}

#[test]
fn real_osv_scanner_offline_e2e_across_all_five_ecosystems() {
    if std::env::var("EPHOR_RUN_REAL_ENGINES").is_err() {
        return;
    }

    let bin = env!("CARGO_BIN_EXE_ephor");
    let fixtures = sca_fixtures_dir();

    let cases = [
        VulnerableCase {
            subdir: "npm",
            package: "lodash",
            ecosystem: "npm",
        },
        VulnerableCase {
            subdir: "pypi",
            package: "urllib3",
            ecosystem: "PyPI",
        },
        VulnerableCase {
            subdir: "go",
            package: "golang.org/x/text",
            ecosystem: "Go",
        },
        VulnerableCase {
            subdir: "maven",
            package: "org.apache.logging.log4j:log4j-core",
            ecosystem: "Maven",
        },
        VulnerableCase {
            subdir: "cargo",
            package: "regex",
            ecosystem: "crates.io",
        },
    ];

    for case in &cases {
        assert_vulnerable_fixture(bin, &fixtures, case);
    }

    let clean_dir = fixtures.join("clean");
    let clean_out = run_real_offline_scan(bin, &clean_dir, "json");
    let stdout = String::from_utf8_lossy(&clean_out.stdout);
    let stderr = String::from_utf8_lossy(&clean_out.stderr);
    assert_eq!(
        clean_out.status.code(),
        Some(0),
        "expected clean exit 0; stdout={stdout}; stderr={stderr}"
    );
    let clean_json: Value = serde_json::from_str(&stdout).expect("valid clean JSON");
    assert_eq!(clean_json["summary"]["engines_succeeded"], 1);
    assert_eq!(clean_json["summary"]["engines_failed"], 0);
    assert_eq!(clean_json["summary"]["total_active"], 0);

    let sarif_out = run_real_offline_scan(bin, &fixtures.join("npm"), "sarif");
    assert_eq!(sarif_out.status.code(), Some(1));
    let sarif_text = String::from_utf8_lossy(&sarif_out.stdout);
    let sarif: Value = serde_json::from_str(&sarif_text).expect("valid SARIF JSON");
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "ephor");
    let sarif_results = sarif["runs"][0]["results"]
        .as_array()
        .expect("sarif results");
    assert_ne!(sarif_results.as_slice(), &[] as &[Value]);
}
