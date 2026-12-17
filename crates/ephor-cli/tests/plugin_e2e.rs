use std::collections::BTreeMap;
use std::fmt::Write;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ephor_core::model::{Finding, Location, Pillar, Severity};
use ephor_core::runner::{RunOptions, Runner};
use ephor_core::scanner::{Capabilities, EngineError, EngineKind, ScanMode, ScanRequest, Scanner};
use ephor_engines::plugin::sarif_cli::SarifCliPlugin;
use serde_json::Value;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
struct TempRepo(PathBuf);

impl TempRepo {
    fn new(label: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!("{label}-{pid}-{seq}-{nonce}"));
        fs::create_dir_all(&path).expect("create temp repo dir");

        run_git(&path, &["init"]);
        run_git(&path, &["config", "user.name", "Ephor Plugin Test"]);
        run_git(&path, &["config", "user.email", "plugin@ephor.local"]);
        run_git(&path, &["config", "commit.gpgsign", "false"]);
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write_file(&self, rel_path: &str, content: &str) -> PathBuf {
        let full = self.0.join(rel_path);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&full, content).expect("write repo file");
        full
    }

    fn commit_file(&self, rel_path: &str, content: &str) {
        self.write_file(rel_path, content);
        run_git(&self.0, &["add", rel_path]);
        run_git(&self.0, &["commit", "-m", "update fixture"]);
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_git(repo: &Path, args: &[&str]) {
    let output = Command::new("git")
        .current_dir(repo)
        .args(args)
        .output()
        .expect("invoke git");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let ok = output.status.success();
    assert!(ok, "git {args:?} failed: {stderr}");
}

fn file_uri_for(path: &Path) -> String {
    let forward = path
        .to_string_lossy()
        .replace('\\', "/")
        .replace(' ', "%20");
    if forward.starts_with('/') {
        format!("file://{forward}")
    } else {
        format!("file:///{forward}")
    }
}

fn run_ephor_scan(target: &Path, extra_args: &[&str]) -> Output {
    let bin = env!("CARGO_BIN_EXE_ephor");
    Command::new(bin)
        .arg("scan")
        .arg(target)
        .args(extra_args)
        .output()
        .expect("execute ephor scan")
}

fn parse_stdout_json(output: &Output) -> Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!("expected valid JSON ({err})\nstdout:\n{stdout}\nstderr:\n{stderr}")
    })
}

#[derive(Debug)]
struct PluginSpec<'a> {
    name: &'a str,
    pillar: &'a str,
    command: &'a [&'a str],
}

fn build_plugin_toml(excludes: &[&str], plugins: &[PluginSpec<'_>]) -> String {
    let mut doc = String::from(
        "version = 1\n\
         [scan]\n\
         pillars = [\"sast\", \"sca\", \"secrets\"]\n",
    );
    if !excludes.is_empty() {
        let quoted: Vec<String> = excludes.iter().map(|p| format!("\"{p}\"")).collect();
        let _ = writeln!(doc, "exclude = [{}]", quoted.join(", "));
    }
    doc.push_str(
        "[engines.sast]\n\
         provider = \"none\"\n\
         [engines.sca]\n\
         provider = \"none\"\n\
         [engines.secrets]\n\
         provider = \"none\"\n",
    );
    for spec in plugins {
        let quoted: Vec<String> = spec.command.iter().map(|a| format!("\"{a}\"")).collect();
        let joined = quoted.join(", ");
        let _ = writeln!(doc, "[[plugins]]");
        let _ = writeln!(doc, "name = \"{}\"", spec.name);
        let _ = writeln!(doc, "pillar = \"{}\"", spec.pillar);
        let _ = writeln!(doc, "command = [{joined}]");
    }
    doc
}

fn build_parallel_alpha_sarif() -> String {
    serde_json::json!({
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "alpha-sast",
                    "rules": [
                        {
                            "id": "plugin.shared.sqli",
                            "shortDescription": { "text": "SQL injection via plugin" },
                            "fullDescription": { "text": "Parameterize SQL queries." },
                            "helpUri": "https://cwe.mitre.org/data/definitions/89.html",
                            "properties": { "security-severity": "9.8" }
                        },
                        {
                            "id": "plugin.alpha.only",
                            "shortDescription": { "text": "Alpha SAST finding" }
                        }
                    ]
                }
            },
            "results": [
                {
                    "ruleId": "plugin.shared.sqli",
                    "level": "error",
                    "message": { "text": "Interpolated SQL query detected" },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "src/db.py" },
                            "region": {
                                "startLine": 10,
                                "snippet": { "text": "cursor.execute(f\"SELECT {uid}\")" }
                            }
                        }
                    }]
                },
                {
                    "ruleId": "plugin.alpha.only",
                    "level": "warning",
                    "message": { "text": "Alpha warning" },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "src/alpha.py" },
                            "region": { "startLine": 4 }
                        }
                    }]
                }
            ]
        }]
    })
    .to_string()
}

fn build_parallel_beta_sarif(abs_db_uri: &str) -> String {
    serde_json::json!({
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": { "name": "beta-sast" } },
            "results": [
                {
                    "ruleId": "plugin.shared.sqli",
                    "level": "warning",
                    "message": { "text": "Duplicate SQLi reported with lower severity" },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": abs_db_uri },
                            "region": {
                                "startLine": 10,
                                "snippet": { "text": "cursor.execute(f\"SELECT {uid}\")" }
                            }
                        }
                    }]
                },
                {
                    "ruleId": "plugin.beta.only",
                    "level": "error",
                    "message": { "text": "Beta high finding" },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "src/beta.py" },
                            "region": { "startLine": 7 }
                        }
                    }]
                }
            ]
        }]
    })
    .to_string()
}

fn build_single_finding_sarif(rule_id: &str, file: &str, line: u32) -> String {
    serde_json::json!({
        "version": "2.1.0",
        "runs": [{
            "results": [{
                "ruleId": rule_id,
                "level": "error",
                "message": { "text": format!("Finding for {rule_id}") },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": file },
                        "region": { "startLine": line }
                    }
                }]
            }]
        }]
    })
    .to_string()
}

#[test]
fn plugins_run_in_parallel_with_safe_target_substitution_and_deduplication() {
    // Directory name includes spaces and shell metacharacters valid on Linux/macOS/Windows.
    let repo = TempRepo::new("ephor plugin (safe;test&ok)");
    let abs_db_uri = file_uri_for(&repo.path().join("src").join("db.py"));

    let alpha_sarif = build_parallel_alpha_sarif();
    let beta_sarif = build_parallel_beta_sarif(&abs_db_uri);
    let sca_sarif = build_single_finding_sarif("plugin.sca.cve", "Cargo.lock", 1);
    repo.commit_file("alpha.sarif.json", &alpha_sarif);
    repo.commit_file("beta.sarif.json", &beta_sarif);
    repo.commit_file("sca.sarif.json", &sca_sarif);

    let alpha_cmd = ["git", "-C", "{target}", "show", "HEAD:alpha.sarif.json"];
    let beta_cmd = ["git", "-C", "{target}", "show", "HEAD:beta.sarif.json"];
    let sca_cmd = ["git", "-C", "{target}", "show", "HEAD:sca.sarif.json"];
    let plugins = [
        PluginSpec {
            name: "alpha-sast",
            pillar: "sast",
            command: &alpha_cmd,
        },
        PluginSpec {
            name: "beta-sast",
            pillar: "sast",
            command: &beta_cmd,
        },
        PluginSpec {
            name: "gamma-sca",
            pillar: "sca",
            command: &sca_cmd,
        },
    ];
    let config_toml = build_plugin_toml(&[], &plugins);
    repo.write_file("ephor.toml", &config_toml);

    let output = run_ephor_scan(repo.path(), &["--format", "json"]);
    assert_eq!(output.status.code(), Some(1));

    let doc = parse_stdout_json(&output);
    assert_eq!(doc["summary"]["engines_succeeded"], 3);
    assert_eq!(doc["summary"]["engines_failed"], 0);
    assert_eq!(doc["summary"]["total_active"], 4);

    let findings = doc["findings"].as_array().expect("findings array");
    assert_eq!(findings.len(), 4);

    let sqli = findings
        .iter()
        .find(|f| f["rule_id"] == "plugin.shared.sqli")
        .expect("deduplicated sqli finding");
    assert_eq!(sqli["severity"], "critical");
    assert_eq!(sqli["title"], "SQL injection via plugin");
    assert_eq!(sqli["location"]["file"], "src/db.py");
    assert_eq!(
        sqli["remediation"]["reference_url"],
        "https://cwe.mitre.org/data/definitions/89.html"
    );
    assert_eq!(sqli["snippet"], "cursor.execute(f\"SELECT {uid}\")");

    let sca_only = run_ephor_scan(repo.path(), &["--only", "sca", "--format", "json"]);
    assert_eq!(sca_only.status.code(), Some(1));
    let sca_doc = parse_stdout_json(&sca_only);
    assert_eq!(sca_doc["summary"]["engines_succeeded"], 1);
    assert_eq!(sca_doc["summary"]["total_active"], 1);
    assert_eq!(sca_doc["outcomes"][0]["engine"], "gamma-sca");
}

fn build_governance_sarif(excluded_uri: &str, expired_line: u32) -> String {
    serde_json::json!({
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "mock-gov-plugin",
                    "rules": [{
                        "id": "custom.sqli",
                        "shortDescription": { "text": "Custom SQL Injection" },
                        "fullDescription": { "text": "Use bind parameters instead of f-strings." },
                        "helpUri": "https://example.invalid/rules/custom-sqli",
                        "properties": { "security-severity": "8.2" }
                    }]
                }
            },
            "results": [
                {
                    "ruleId": "custom.sqli",
                    "level": "error",
                    "message": { "text": "Excluded generated SQL query" },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": excluded_uri },
                            "region": {
                                "startLine": 10,
                                "snippet": { "text": "cursor.execute(f\"GEN {uid}\")" }
                            }
                        }
                    }]
                },
                {
                    "ruleId": "custom.sqli",
                    "level": "error",
                    "message": { "text": "Waived SQL query" },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "src/app.py" },
                            "region": {
                                "startLine": 3,
                                "snippet": { "text": "cursor.execute(f\"SAFE {uid}\")" }
                            }
                        }
                    }]
                },
                {
                    "ruleId": "custom.sqli",
                    "level": "error",
                    "message": { "text": "Expired waiver SQL query" },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "src/app.py" },
                            "region": {
                                "startLine": expired_line,
                                "snippet": { "text": "cursor.execute(f\"LEGACY {uid}\")" }
                            }
                        }
                    }]
                }
            ]
        }]
    })
    .to_string()
}

fn assert_governance_sarif_output(repo: &Path) {
    let sarif_out = run_ephor_scan(repo, &["--format", "sarif"]);
    assert_eq!(sarif_out.status.code(), Some(1));
    let sarif = parse_stdout_json(&sarif_out);
    assert_eq!(sarif["version"], "2.1.0");
    let driver = &sarif["runs"][0]["tool"]["driver"];
    assert_eq!(driver["name"], "ephor");
    assert_eq!(
        driver["rules"][0]["shortDescription"]["text"],
        "Custom SQL Injection"
    );

    let results = sarif["runs"][0]["results"]
        .as_array()
        .expect("sarif results");
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["ruleId"], "custom.sqli");
    assert_eq!(results[0]["properties"]["engine"], "mock-gov-plugin");
    assert_eq!(results[0]["properties"]["pillar"], "sast");
    let fp = results[0]["partialFingerprints"]["ephor/v1"].as_str();
    assert_eq!(fp.map(str::len), Some(64));
}

#[test]
fn plugin_findings_inherit_excludes_waivers_baselines_and_sarif_output() {
    let repo = TempRepo::new("ephor-plugin-gov");
    let app_source = concat!(
        "def handler(cursor, uid):\n",
        "    # ephor:ignore[custom.sqli] reason=\"Audited safe\" expires=\"2099-01-01\"\n",
        "    cursor.execute(f\"SAFE {uid}\")\n",
        "    # ephor:ignore[custom.sqli] reason=\"Old waiver\" expires=\"2020-01-01\"\n",
        "    cursor.execute(f\"LEGACY {uid}\")\n",
    );
    repo.write_file("src/app.py", app_source);

    let excluded_uri = file_uri_for(&repo.path().join("generated").join("client.py"));
    let gov_sarif = build_governance_sarif(&excluded_uri, 5);
    repo.commit_file("report.sarif.json", &gov_sarif);

    let gov_cmd = ["git", "-C", "{target}", "show", "HEAD:report.sarif.json"];
    let gov_plugins = [PluginSpec {
        name: "mock-gov-plugin",
        pillar: "sast",
        command: &gov_cmd,
    }];
    let config_toml = build_plugin_toml(&["**/generated/**"], &gov_plugins);
    repo.write_file("ephor.toml", &config_toml);

    let json_out = run_ephor_scan(repo.path(), &["--format", "json"]);
    assert_eq!(json_out.status.code(), Some(1));
    let doc = parse_stdout_json(&json_out);
    assert_eq!(doc["summary"]["engines_succeeded"], 1);
    assert_eq!(doc["summary"]["total_active"], 1);
    assert_eq!(doc["summary"]["total_suppressed"], 1);
    assert_eq!(doc["findings"][0]["location"]["file"], "src/app.py");
    assert_eq!(doc["findings"][0]["location"]["start_line"], 5);
    assert_eq!(doc["suppressed"][0]["source"], "inline");
    assert_eq!(doc["suppressed"][0]["reason"], "Audited safe");
    assert_eq!(doc["warnings"].as_array().map(Vec::len), Some(1));

    let term_out = run_ephor_scan(repo.path(), &["--format", "terminal"]);
    assert_eq!(term_out.status.code(), Some(1));
    let term_stdout = String::from_utf8_lossy(&term_out.stdout);
    assert!(term_stdout.contains("[WARNING]"));
    assert!(term_stdout.contains("2020-01-01"));

    assert_governance_sarif_output(repo.path());

    let baseline_path = repo.path().join(".ephor-baseline.json");
    let bin = env!("CARGO_BIN_EXE_ephor");
    let update = Command::new(bin)
        .args(["baseline", "update"])
        .arg(repo.path())
        .arg("--output")
        .arg(&baseline_path)
        .output()
        .expect("run ephor baseline update");
    assert_eq!(update.status.code(), Some(0));
    assert!(baseline_path.is_file());

    let base_cow = baseline_path.to_string_lossy();
    let base_str = base_cow.as_ref();
    let base_args = ["--baseline", base_str, "--format", "json"];
    let baselined = run_ephor_scan(repo.path(), &base_args);
    assert_eq!(baselined.status.code(), Some(0));
    let baselined_doc = parse_stdout_json(&baselined);
    assert_eq!(baselined_doc["summary"]["total_active"], 0);
    assert_eq!(baselined_doc["summary"]["total_suppressed"], 2);

    // Line-shift resilience: move finding from line 5 to line 42 while keeping snippet intact.
    let shifted_sarif = build_governance_sarif(&excluded_uri, 42);
    repo.commit_file("report.sarif.json", &shifted_sarif);
    let shifted = run_ephor_scan(repo.path(), &base_args);
    assert_eq!(shifted.status.code(), Some(0));
    let shifted_doc = parse_stdout_json(&shifted);
    assert_eq!(shifted_doc["summary"]["total_active"], 0);
}

fn assert_fail_closed_and_allow_partial(
    repo: &Path,
    config_path: &Path,
    expected_partial_code: i32,
) {
    let cfg_cow = config_path.to_string_lossy();
    let cfg = cfg_cow.as_ref();
    let strict_args = ["--config", cfg, "--format", "json"];
    let strict = run_ephor_scan(repo, &strict_args);
    assert_eq!(strict.status.code(), Some(2));
    let strict_doc = parse_stdout_json(&strict);
    assert_eq!(strict_doc["summary"]["engines_failed"], 1);

    let partial_args = ["--config", cfg, "--allow-partial", "--format", "json"];
    let partial = run_ephor_scan(repo, &partial_args);
    assert_eq!(partial.status.code(), Some(expected_partial_code));
    let partial_doc = parse_stdout_json(&partial);
    assert_eq!(partial_doc["summary"]["engines_failed"], 1);
}

#[test]
fn plugin_failures_fail_closed_with_exit_two_and_respect_allow_partial() {
    let repo = TempRepo::new("ephor-plugin-fail");
    repo.commit_file("broken.json", "{not valid json");
    repo.commit_file("not-sarif.json", r#"{"error": "scanner crashed"}"#);
    let wrong_ver = r#"{"version": "1.0.0", "runs": []}"#;
    repo.commit_file("bad-ver.json", wrong_ver);
    let healthy = build_single_finding_sarif("healthy.rule", "src/main.rs", 12);
    repo.commit_file("healthy.sarif.json", &healthy);

    let missing_cmd = ["nonexistent-ephor-plugin-binary-xyz", "{target}"];
    let nonzero_cmd = ["git", "-C", "{target}", "show", "HEAD:missing.sarif.json"];
    let broken_cmd = ["git", "-C", "{target}", "show", "HEAD:broken.json"];
    let non_sarif_cmd = ["git", "-C", "{target}", "show", "HEAD:not-sarif.json"];
    let bad_ver_cmd = ["git", "-C", "{target}", "show", "HEAD:bad-ver.json"];
    let healthy_cmd = ["git", "-C", "{target}", "show", "HEAD:healthy.sarif.json"];

    let cases: [(&str, PluginSpec<'_>); 5] = [
        (
            "missing.toml",
            PluginSpec {
                name: "missing-bin",
                pillar: "sast",
                command: &missing_cmd,
            },
        ),
        (
            "nonzero.toml",
            PluginSpec {
                name: "nonzero-exit",
                pillar: "sast",
                command: &nonzero_cmd,
            },
        ),
        (
            "broken.toml",
            PluginSpec {
                name: "broken-json",
                pillar: "sast",
                command: &broken_cmd,
            },
        ),
        (
            "non-sarif.toml",
            PluginSpec {
                name: "non-sarif",
                pillar: "sast",
                command: &non_sarif_cmd,
            },
        ),
        (
            "wrong-ver.toml",
            PluginSpec {
                name: "wrong-version",
                pillar: "sast",
                command: &bad_ver_cmd,
            },
        ),
    ];

    for (file_name, spec) in cases {
        let toml = build_plugin_toml(&[], &[spec]);
        let cfg = repo.write_file(file_name, &toml);
        assert_fail_closed_and_allow_partial(repo.path(), &cfg, 0);
    }

    let mixed_plugins = [
        PluginSpec {
            name: "healthy-plugin",
            pillar: "sast",
            command: &healthy_cmd,
        },
        PluginSpec {
            name: "broken-plugin",
            pillar: "sca",
            command: &missing_cmd,
        },
    ];
    let mixed_toml = build_plugin_toml(&[], &mixed_plugins);
    let mixed_cfg = repo.write_file("mixed.toml", &mixed_toml);
    assert_fail_closed_and_allow_partial(repo.path(), &mixed_cfg, 1);
}

#[derive(Debug)]
struct MockBuiltinScanner {
    findings: Vec<Finding>,
}

impl Scanner for MockBuiltinScanner {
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

#[test]
fn plugin_runs_in_parallel_alongside_builtin_scanner_in_runner() {
    let repo = TempRepo::new("ephor-plugin-runner");
    let plugin_sarif = build_single_finding_sarif("plugin.custom.rule", "src/plugin.py", 9);
    repo.commit_file("report.sarif.json", &plugin_sarif);

    let builtin_finding = Finding {
        pillar: Pillar::Sast,
        rule_id: "sast.py.sql-injection".to_string(),
        title: "SQL injection".to_string(),
        message: "Built-in finding".to_string(),
        severity: Severity::High,
        location: Location {
            file: "src/app.py".to_string(),
            start_line: 3,
            end_line: None,
            start_column: None,
            end_column: None,
        },
        fingerprint: "builtin-fp-1".to_string(),
        engine: "opengrep".to_string(),
        snippet: None,
        remediation: None,
        metadata: BTreeMap::new(),
    };

    let plugin = SarifCliPlugin::new(
        "external-sarif".to_string(),
        Pillar::Sast,
        vec![
            "git".to_string(),
            "-C".to_string(),
            "{target}".to_string(),
            "show".to_string(),
            "HEAD:report.sarif.json".to_string(),
        ],
    );

    let scanners: Vec<Box<dyn Scanner>> = vec![
        Box::new(MockBuiltinScanner {
            findings: vec![builtin_finding],
        }),
        Box::new(plugin),
    ];

    let report = Runner.run(
        &scanners,
        &RunOptions {
            request: ScanRequest {
                target: repo.path().to_path_buf(),
                mode: ScanMode::Full,
                diff_scope: None,
                excludes: Vec::new(),
                offline: true,
            },
            pillars: vec![Pillar::Sast],
            honor_legacy_ignores: false,
            baseline: None,
            today_ymd: Some("2026-12-17".to_string()),
        },
    );

    assert_eq!(report.summary.engines_succeeded, 2);
    assert_eq!(report.summary.engines_failed, 0);
    let findings = &report.findings;
    assert_eq!(findings.len(), 2);
    let engines: Vec<&str> = findings.iter().map(|f| f.engine.as_str()).collect();
    assert!(engines.contains(&"opengrep"));
    assert!(engines.contains(&"external-sarif"));
}
