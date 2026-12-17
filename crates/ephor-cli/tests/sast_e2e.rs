use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ephor_core::model::{Finding, Pillar, Severity};
use ephor_core::policy::{evaluate_exit_code, ExitCode};
use ephor_core::reporter::Reporter;
use ephor_core::runner::{RunOptions, Runner};
use ephor_core::scanner::{Capabilities, EngineError, EngineKind, ScanMode, ScanRequest, Scanner};
use ephor_engines::sast::opengrep::parse_opengrep_json;
use ephor_reporters::json::JsonReporter;
use ephor_reporters::sarif::SarifReporter;
use ephor_reporters::terminal::TerminalReporter;
use serde_json::Value;

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

const SAMPLE_MULTI_LANG_JSON: &str = r#"{
  "results": [
    {
      "check_id": "sast.js.xss-innerhtml",
      "path": "tests/fixtures/sast/vulnerable/app.js",
      "start": { "line": 13, "col": 3 },
      "end": { "line": 13, "col": 29 },
      "extra": {
        "message": "Assigning dynamic content to innerHTML can cause DOM XSS.",
        "severity": "ERROR",
        "lines": "el.innerHTML = userComment;",
        "fix": "el.textContent = userComment;",
        "metadata": {
          "cwe": "CWE-79",
          "confidence": "HIGH",
          "category": "security"
        }
      }
    },
    {
      "check_id": "sast.py.sql-injection",
      "path": "tests/fixtures/sast/vulnerable/app.py",
      "start": { "line": 8, "col": 5 },
      "end": { "line": 8, "col": 62 },
      "extra": {
        "message": "Avoid building SQL queries via string formatting.",
        "severity": "ERROR",
        "lines": "cursor.execute(f\"SELECT * FROM users WHERE id = {user_id}\")",
        "metadata": {
          "cwe": "CWE-89",
          "confidence": "HIGH",
          "category": "security"
        }
      }
    },
    {
      "check_id": "sast.go.insecure-tls",
      "path": "tests/fixtures/sast/vulnerable/app.go",
      "start": { "line": 13, "col": 9 },
      "end": { "line": 13, "col": 45 },
      "extra": {
        "message": "TLS certificate verification is disabled.",
        "severity": "ERROR",
        "lines": "return &tls.Config{InsecureSkipVerify: true}",
        "metadata": {
          "cwe": "CWE-295",
          "confidence": "HIGH",
          "category": "security"
        }
      }
    },
    {
      "check_id": "sast.java.weak-hash-md5",
      "path": "tests/fixtures/sast/vulnerable/App.java",
      "start": { "line": 11, "col": 16 },
      "end": { "line": 11, "col": 47 },
      "extra": {
        "message": "MD5 is cryptographically broken.",
        "severity": "WARNING",
        "lines": "return MessageDigest.getInstance(\"MD5\").digest(data);",
        "metadata": {
          "cwe": "CWE-328",
          "confidence": "HIGH",
          "category": "security"
        }
      }
    }
  ],
  "errors": []
}"#;

#[derive(Debug)]
struct StaticSastScanner {
    findings: Vec<Finding>,
}

impl StaticSastScanner {
    const fn new(findings: Vec<Finding>) -> Self {
        Self { findings }
    }
}

impl Scanner for StaticSastScanner {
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

    fn scan(&self, _request: &ScanRequest) -> Result<Vec<Finding>, EngineError> {
        Ok(self.findings.clone())
    }
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("ephor-cli crate sits two levels below workspace root")
        .to_path_buf()
}

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("{prefix}-{pid}-{nonce}-{seq}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn run_ephor_from_root(args: &[&str]) -> Output {
    let bin = env!("CARGO_BIN_EXE_ephor");
    Command::new(bin)
        .current_dir(workspace_root())
        .args(args)
        .output()
        .expect("execute ephor binary")
}

fn make_sast_run_options(target: PathBuf) -> RunOptions {
    RunOptions {
        request: ScanRequest {
            target,
            mode: ScanMode::Full,
            diff_scope: None,
            excludes: Vec::new(),
            offline: true,
        },
        pillars: vec![Pillar::Sast],
        honor_legacy_ignores: false,
        baseline: None,
        today_ymd: Some("2026-12-17".to_string()),
    }
}

#[test]
fn sast_scan_fails_closed_when_opengrep_missing() {
    let empty_cache = unique_temp_dir("ephor-sast-missing");
    let bin = env!("CARGO_BIN_EXE_ephor");
    let output = Command::new(bin)
        .current_dir(workspace_root())
        .args(["scan", "tests/fixtures/sast/clean", "--only", "sast"])
        .env("EPHOR_CACHE_DIR", &empty_cache)
        .env("PATH", "")
        .output()
        .expect("run ephor scan");

    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("ENGINE ERROR"));
    assert!(stdout.contains("opengrep"));
    assert!(stdout.contains("not found"));

    let _ = fs::remove_dir_all(&empty_cache);
}

#[test]
fn sast_scan_allow_partial_exits_zero_when_opengrep_missing() {
    let empty_cache = unique_temp_dir("ephor-sast-partial");
    let bin = env!("CARGO_BIN_EXE_ephor");
    let output = Command::new(bin)
        .current_dir(workspace_root())
        .args([
            "scan",
            "tests/fixtures/sast/clean",
            "--only",
            "sast",
            "--allow-partial",
            "--format",
            "json",
        ])
        .env("EPHOR_CACHE_DIR", &empty_cache)
        .env("PATH", "")
        .output()
        .expect("run ephor scan --allow-partial");

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(parsed["summary"]["engines_failed"], 1);
    assert_eq!(parsed["outcomes"][0]["engine"], "opengrep");
    assert_eq!(parsed["outcomes"][0]["status"]["state"], "failed");

    let _ = fs::remove_dir_all(&empty_cache);
}

#[test]
fn sast_pipeline_renders_terminal_json_sarif_and_exit_codes() {
    let findings = parse_opengrep_json(SAMPLE_MULTI_LANG_JSON).expect("parse sample JSON");
    assert_eq!(findings.len(), 4);

    let scanners: Vec<Box<dyn Scanner>> = vec![Box::new(StaticSastScanner::new(findings))];
    let opts = make_sast_run_options(workspace_root());
    let report = Runner.run(&scanners, &opts);

    assert_eq!(report.findings.len(), 4);
    assert_eq!(report.summary.total_active, 4);
    assert_eq!(report.summary.engines_succeeded, 1);
    assert_eq!(report.summary.engines_failed, 0);

    let terminal = TerminalReporter.render(&report).expect("render terminal");
    assert!(terminal.contains("sast.js.xss-innerhtml"));
    assert!(terminal.contains("sast.py.sql-injection"));
    assert!(terminal.contains("sast.go.insecure-tls"));
    assert!(terminal.contains("sast.java.weak-hash-md5"));
    assert!(terminal.contains("Remediation: el.textContent = userComment;"));

    let json_raw = JsonReporter.render(&report).expect("render json");
    let json_doc: Value = serde_json::from_str(&json_raw).expect("valid JSON");
    assert_eq!(json_doc["schema_version"], 1);
    assert_eq!(json_doc["summary"]["total_active"], 4);
    let first_cwe = json_doc["findings"][0]["metadata"]["cwe"].as_str();
    assert!(first_cwe.is_some());

    let sarif_raw = SarifReporter.render(&report).expect("render sarif");
    let sarif_doc: Value = serde_json::from_str(&sarif_raw).expect("valid SARIF JSON");
    assert_eq!(sarif_doc["version"], "2.1.0");
    assert_eq!(sarif_doc["runs"][0]["tool"]["driver"]["name"], "ephor");
    let results_val = &sarif_doc["runs"][0]["results"];
    let results = results_val.as_array().expect("sarif results array");
    assert_eq!(results.len(), 4);
    for result in results {
        assert_eq!(result["properties"]["pillar"], "sast");
        assert_eq!(result["properties"]["engine"], "opengrep");
        let fp = result["partialFingerprints"]["ephor/v1"].as_str();
        assert!(fp.is_some_and(|v| !v.is_empty()));
    }

    let high_exit = evaluate_exit_code(&report, Severity::High, false);
    assert_eq!(high_exit, ExitCode::FindingsDetected);
    let critical_exit = evaluate_exit_code(&report, Severity::Critical, false);
    assert_eq!(critical_exit, ExitCode::Clean);

    let empty_json = r#"{"results": [], "errors": []}"#;
    let empty = parse_opengrep_json(empty_json).expect("parse clean JSON");
    let clean: Vec<Box<dyn Scanner>> = vec![Box::new(StaticSastScanner::new(empty))];
    let clean_report = Runner.run(&clean, &opts);
    let clean_exit = evaluate_exit_code(&clean_report, Severity::Info, false);
    assert_eq!(clean_exit, ExitCode::Clean);
}

fn extract_uri(result: &Value) -> Option<&str> {
    let loc = &result["locations"][0]["physicalLocation"];
    loc["artifactLocation"]["uri"].as_str()
}

fn extract_rule_id(result: &Value) -> Option<&str> {
    result["ruleId"].as_str()
}

fn assert_sarif_covers_all_languages(sarif: &Value) {
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "ephor");

    let results_val = &sarif["runs"][0]["results"];
    let results = results_val.as_array().expect("sarif results array");
    assert_ne!(
        results.as_slice(),
        &[] as &[Value],
        "expected SAST findings in SARIF"
    );

    let uris: Vec<&str> = results.iter().filter_map(extract_uri).collect();
    let rule_ids: Vec<&str> = results.iter().filter_map(extract_rule_id).collect();

    for expected_file in ["app.js", "app.py", "app.go", "App.java"] {
        assert!(
            uris.iter().any(|u| u.ends_with(expected_file)),
            "missing finding for {expected_file}; got URIs: {uris:?}"
        );
    }

    for expected_rule in [
        "sast.js.no-eval",
        "sast.py.sql-injection",
        "sast.go.insecure-tls",
        "sast.java.sql-injection",
    ] {
        assert!(
            rule_ids.contains(&expected_rule),
            "missing rule {expected_rule}; got rules: {rule_ids:?}"
        );
    }
}

#[test]
fn real_opengrep_scans_vulnerable_and_clean_fixtures() {
    if std::env::var("EPHOR_RUN_REAL_ENGINES").is_err() {
        return;
    }

    let sarif_out = run_ephor_from_root(&[
        "scan",
        "tests/fixtures/sast/vulnerable",
        "--only",
        "sast",
        "--format",
        "sarif",
    ]);
    let sarif_stdout = String::from_utf8_lossy(&sarif_out.stdout);
    let sarif_stderr = String::from_utf8_lossy(&sarif_out.stderr);
    assert_eq!(
        sarif_out.status.code(),
        Some(1),
        "expected exit 1 on vulnerable fixtures\nstdout:\n{sarif_stdout}\nstderr:\n{sarif_stderr}"
    );
    let sarif: Value = serde_json::from_str(&sarif_stdout).expect("valid SARIF JSON");
    assert_sarif_covers_all_languages(&sarif);

    let json_out = run_ephor_from_root(&[
        "scan",
        "tests/fixtures/sast/vulnerable",
        "--only",
        "sast",
        "--format",
        "json",
    ]);
    assert_eq!(json_out.status.code(), Some(1));
    let json_stdout = String::from_utf8_lossy(&json_out.stdout);
    let json_doc: Value = serde_json::from_str(&json_stdout).expect("valid JSON");
    assert_eq!(json_doc["summary"]["engines_succeeded"], 1);
    assert_eq!(json_doc["summary"]["engines_failed"], 0);
    assert!(json_doc["findings"][0]["metadata"]["cwe"].is_string());

    let term_out = run_ephor_from_root(&[
        "scan",
        "tests/fixtures/sast/vulnerable",
        "--only",
        "sast",
        "--format",
        "terminal",
    ]);
    assert_eq!(term_out.status.code(), Some(1));
    let term_stdout = String::from_utf8_lossy(&term_out.stdout);
    assert!(term_stdout.contains("Summary:"));
    assert!(term_stdout.contains("opengrep"));

    let below_threshold = run_ephor_from_root(&[
        "scan",
        "tests/fixtures/sast/vulnerable",
        "--only",
        "sast",
        "--fail-on",
        "critical",
        "--format",
        "json",
    ]);
    assert_eq!(below_threshold.status.code(), Some(0));

    let clean_out = run_ephor_from_root(&[
        "scan",
        "tests/fixtures/sast/clean",
        "--only",
        "sast",
        "--format",
        "json",
    ]);
    let clean_stdout = String::from_utf8_lossy(&clean_out.stdout);
    let clean_stderr = String::from_utf8_lossy(&clean_out.stderr);
    assert_eq!(
        clean_out.status.code(),
        Some(0),
        "expected exit 0 on clean fixtures\nstdout:\n{clean_stdout}\nstderr:\n{clean_stderr}"
    );
    let clean_doc: Value = serde_json::from_str(&clean_stdout).expect("valid clean JSON");
    assert_eq!(clean_doc["summary"]["total_active"], 0);
    assert_eq!(clean_doc["summary"]["engines_succeeded"], 1);
    assert_eq!(clean_doc["summary"]["engines_failed"], 0);
}
