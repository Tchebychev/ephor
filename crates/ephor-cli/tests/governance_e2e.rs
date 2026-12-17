use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ephor_core::baseline::Baseline;
use ephor_core::config::Config;
use ephor_core::fingerprint::compute_fingerprint;
use ephor_core::model::{Finding, Location, Pillar, Severity, SuppressionSource};
use ephor_core::policy::{evaluate_exit_code, ExitCode};
use ephor_core::reporter::Reporter;
use ephor_core::runner::{RunOptions, Runner};
use ephor_core::scanner::{Capabilities, EngineError, EngineKind, ScanMode, ScanRequest, Scanner};
use ephor_reporters::json::JsonReporter;
use ephor_reporters::terminal::TerminalReporter;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("ephor-gov-{label}-{pid}-{seq}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct StaticScanner {
    name: &'static str,
    pillar: Pillar,
    findings: Vec<Finding>,
}

impl Scanner for StaticScanner {
    fn name(&self) -> &str {
        self.name
    }

    fn pillar(&self) -> Pillar {
        self.pillar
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

struct LineReadingSastScanner {
    rel_file: String,
    rule_id: String,
}

impl Scanner for LineReadingSastScanner {
    fn name(&self) -> &'static str {
        "line-reading-sast"
    }

    fn pillar(&self) -> Pillar {
        Pillar::Sast
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            supports_offline: true,
            supports_diff: true,
            supports_staged: true,
            kind: EngineKind::Native,
        }
    }

    fn scan(&self, request: &ScanRequest) -> Result<Vec<Finding>, EngineError> {
        let content = fs::read_to_string(request.target.join(&self.rel_file))
            .map_err(|err| EngineError::ExecutionFailed(err.to_string()))?;

        let mut findings = Vec::new();
        for (idx, line) in content.lines().enumerate() {
            if !line.contains("cursor.execute(f\"") {
                continue;
            }
            let start_line = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            let fingerprint =
                compute_fingerprint(Pillar::Sast, &self.rule_id, &self.rel_file, line);
            findings.push(Finding {
                pillar: Pillar::Sast,
                rule_id: self.rule_id.clone(),
                title: "SQL injection".to_string(),
                message: "Unsanitized interpolated SQL query".to_string(),
                severity: Severity::High,
                location: Location {
                    file: self.rel_file.clone(),
                    start_line,
                    end_line: Some(start_line),
                    start_column: None,
                    end_column: None,
                },
                fingerprint,
                engine: self.name().to_string(),
                snippet: Some(line.trim().to_string()),
                remediation: None,
                metadata: BTreeMap::new(),
            });
        }

        Ok(findings)
    }
}

fn run_options(
    target: PathBuf,
    pillars: Vec<Pillar>,
    excludes: Vec<String>,
    honor_legacy_ignores: bool,
    baseline: Option<Baseline>,
) -> RunOptions {
    RunOptions {
        request: ScanRequest {
            target,
            mode: ScanMode::Full,
            diff_scope: None,
            excludes,
            offline: true,
        },
        pillars,
        honor_legacy_ignores,
        baseline,
        today_ymd: Some("2026-12-17".to_string()),
    }
}

fn static_scanner(
    name: &'static str,
    pillar: Pillar,
    mut findings: Vec<Finding>,
) -> Box<dyn Scanner> {
    for finding in &mut findings {
        finding.engine = name.to_string();
    }
    Box::new(StaticScanner {
        name,
        pillar,
        findings,
    })
}

fn make_finding(
    pillar: Pillar,
    rule_id: &str,
    file: &str,
    start_line: u32,
    fingerprint: &str,
) -> Finding {
    Finding {
        pillar,
        rule_id: rule_id.to_string(),
        title: rule_id.to_string(),
        message: format!("finding for {rule_id}"),
        severity: Severity::High,
        location: Location {
            file: file.to_string(),
            start_line,
            end_line: Some(start_line),
            start_column: None,
            end_column: None,
        },
        fingerprint: fingerprint.to_string(),
        engine: "test".to_string(),
        snippet: None,
        remediation: None,
        metadata: BTreeMap::new(),
    }
}

#[test]
fn global_excludes_filter_all_pillars_and_external_plugins() {
    let dir = temp_dir("excludes");
    let config_toml = r#"
version = 1

[scan]
exclude = [
    "**/vendor/**",
    "*.min.js",
    "generated/**",
    "[invalid-glob",
]
"#;
    let config = Config::parse_toml(config_toml).expect("parse config");
    let abs_gen = dir.join("generated").join("client.go");
    let abs_gen_str = abs_gen.to_string_lossy().to_string();

    let scanners = vec![
        static_scanner(
            "opengrep",
            Pillar::Sast,
            vec![
                make_finding(Pillar::Sast, "r.go", "vendor/lib.go", 10, "sast-ex"),
                make_finding(Pillar::Sast, "r.go", "src/server.go", 12, "sast-ok"),
            ],
        ),
        static_scanner(
            "osv-scanner",
            Pillar::Sca,
            vec![
                make_finding(Pillar::Sca, "GHSA-1", "a/vendor/go.mod", 1, "sca-ex"),
                make_finding(Pillar::Sca, "GHSA-2", "go.mod", 1, "sca-ok"),
            ],
        ),
        static_scanner(
            "gitleaks",
            Pillar::Secrets,
            vec![
                make_finding(
                    Pillar::Secrets,
                    "aws-key",
                    r"web\assets\bundle.min.js",
                    3,
                    "sec-ex",
                ),
                make_finding(Pillar::Secrets, "aws-key", "config/prod.env", 4, "sec-ok"),
            ],
        ),
        static_scanner(
            "custom-sarif-plugin",
            Pillar::Sast,
            vec![
                make_finding(Pillar::Sast, "p.rule", &abs_gen_str, 7, "plug-ex"),
                make_finding(Pillar::Sast, "p.rule", "src/handler.go", 9, "plug-ok"),
            ],
        ),
    ];

    let opts = run_options(
        dir.clone(),
        Pillar::all().to_vec(),
        config.scan.exclude,
        false,
        None,
    );
    let report = Runner.run(&scanners, &opts);

    let active_fps: Vec<&str> = report
        .findings
        .iter()
        .map(|f| f.fingerprint.as_str())
        .collect();
    assert_eq!(active_fps.len(), 4);
    assert!(active_fps.contains(&"sast-ok"));
    assert!(active_fps.contains(&"sca-ok"));
    assert!(active_fps.contains(&"sec-ok"));
    assert!(active_fps.contains(&"plug-ok"));
    assert_eq!(report.suppressed, Vec::new());
    assert_eq!(report.warnings.len(), 1);
    assert!(report.warnings[0].contains("[invalid-glob"));

    let rendered = TerminalReporter.render(&report).expect("render terminal");
    assert!(rendered.contains("  [WARNING] "));
    assert!(rendered.contains("[invalid-glob"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn inline_waivers_suppress_valid_and_warn_on_expired() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let fixture = "tests/fixtures/suppressions/example.py";
    assert!(repo_root.join(fixture).is_file());

    let scanners = vec![static_scanner(
        "opengrep",
        Pillar::Sast,
        vec![
            make_finding(
                Pillar::Sast,
                "sast.py.sql-injection",
                fixture,
                5,
                "fp-fixture-valid",
            ),
            make_finding(
                Pillar::Sast,
                "sast.py.sql-injection",
                fixture,
                10,
                "fp-fixture-expired",
            ),
        ],
    )];

    let opts = run_options(repo_root, vec![Pillar::Sast], Vec::new(), false, None);
    let report = Runner.run(&scanners, &opts);

    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].fingerprint, "fp-fixture-expired");
    assert_eq!(report.suppressed.len(), 1);
    let suppressed = &report.suppressed[0];
    assert_eq!(suppressed.finding.fingerprint, "fp-fixture-valid");
    assert_eq!(suppressed.source, SuppressionSource::Inline);
    assert_eq!(suppressed.reason, "Reviewed fixture example");
    assert_eq!(report.summary.total_active, 1);
    assert_eq!(report.summary.total_suppressed, 1);
    assert_eq!(
        evaluate_exit_code(&report, Severity::High, false),
        ExitCode::FindingsDetected
    );

    assert_eq!(report.warnings.len(), 1);
    assert!(report.warnings[0].contains("sast.py.sql-injection"));
    assert!(report.warnings[0].contains("2020-01-01"));

    let terminal = TerminalReporter.render(&report).expect("render terminal");
    assert!(terminal.contains("  [WARNING] "));
    assert!(terminal.contains("2020-01-01"));
    assert!(terminal.contains("1 active, 1 suppressed"));

    let json_text = JsonReporter.render(&report).expect("render json");
    let parsed: serde_json::Value = serde_json::from_str(&json_text).expect("valid json");
    assert_eq!(parsed["findings"].as_array().map(Vec::len), Some(1));
    assert_eq!(parsed["suppressed"].as_array().map(Vec::len), Some(1));
    assert_eq!(parsed["warnings"].as_array().map(Vec::len), Some(1));
    assert!(parsed["warnings"][0]
        .as_str()
        .is_some_and(|w| w.contains("2020-01-01")));
}

#[test]
fn inline_waivers_on_temp_file_cover_same_line_and_expiry() {
    let dir = temp_dir("temp-waivers");
    let source = concat!(
        "eval(x)  # ephor:ignore[sast.js.no-eval] reason=\"Safe\" expires=\"2099-01-01\"\n",
        "eval(y)  # ephor:ignore[sast.js.no-eval] reason=\"Old\" expires=\"2021-03-15\"\n",
    );
    fs::write(dir.join("app.js"), source).expect("write temp source");

    let scanners = vec![static_scanner(
        "opengrep",
        Pillar::Sast,
        vec![
            make_finding(Pillar::Sast, "sast.js.no-eval", "app.js", 1, "fp-ok"),
            make_finding(Pillar::Sast, "sast.js.no-eval", "app.js", 2, "fp-exp"),
        ],
    )];

    let opts = run_options(dir.clone(), vec![Pillar::Sast], Vec::new(), false, None);
    let report = Runner.run(&scanners, &opts);

    assert_eq!(report.suppressed.len(), 1);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].fingerprint, "fp-exp");
    assert_eq!(report.warnings.len(), 1);
    assert!(report.warnings[0].contains("2021-03-15"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn honor_legacy_ignores_toggles_nosemgrep_and_gitleaks_allow() {
    let dir = temp_dir("legacy");
    let source = concat!(
        "# nosemgrep: sast.py.sql-injection\n",
        "cursor.execute(q1)\n",
        "# nosemgrep\n",
        "cursor.execute(q2)\n",
        "api_key = \"demo\"  # gitleaks:allow\n",
        "# nosemgrep: unrelated.rule\n",
        "cursor.execute(q3)\n",
    );
    fs::write(dir.join("app.py"), source).expect("write source");

    let scanners = vec![
        static_scanner(
            "opengrep",
            Pillar::Sast,
            vec![
                make_finding(
                    Pillar::Sast,
                    "sast.py.sql-injection",
                    "app.py",
                    2,
                    "fp-nosemgrep-rule",
                ),
                make_finding(Pillar::Sast, "sast.py.any", "app.py", 4, "fp-wild"),
                make_finding(
                    Pillar::Sast,
                    "sast.py.sql-injection",
                    "app.py",
                    7,
                    "fp-nosemgrep-miss",
                ),
            ],
        ),
        static_scanner(
            "gitleaks",
            Pillar::Secrets,
            vec![make_finding(
                Pillar::Secrets,
                "generic-api-key",
                "app.py",
                5,
                "fp-gitleaks-allow",
            )],
        ),
    ];

    let strict_toml = "version = 1\n[suppressions]\nhonor_legacy_ignores = false";
    let strict_cfg = Config::parse_toml(strict_toml).expect("parse strict config");
    let strict_opts = run_options(
        dir.clone(),
        vec![Pillar::Sast, Pillar::Secrets],
        Vec::new(),
        strict_cfg.suppressions.honor_legacy_ignores,
        None,
    );
    let strict_report = Runner.run(&scanners, &strict_opts);
    assert_eq!(strict_report.findings.len(), 4);
    assert_eq!(strict_report.suppressed, Vec::new());

    let legacy_toml = "version = 1\n[suppressions]\nhonor_legacy_ignores = true";
    let legacy_cfg = Config::parse_toml(legacy_toml).expect("parse legacy config");
    let legacy_opts = run_options(
        dir.clone(),
        vec![Pillar::Sast, Pillar::Secrets],
        Vec::new(),
        legacy_cfg.suppressions.honor_legacy_ignores,
        None,
    );
    let legacy_report = Runner.run(&scanners, &legacy_opts);
    assert_eq!(legacy_report.findings.len(), 1);
    let remaining = &legacy_report.findings[0];
    assert_eq!(remaining.fingerprint, "fp-nosemgrep-miss");
    assert_eq!(legacy_report.suppressed.len(), 3);
    assert!(legacy_report
        .suppressed
        .iter()
        .all(|s| s.source == SuppressionSource::LegacyInline));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn baseline_survives_line_shifts_and_catches_new_findings() {
    let dir = temp_dir("baseline");
    let src_dir = dir.join("src");
    fs::create_dir_all(&src_dir).expect("create src dir");
    let source_path = src_dir.join("app.py");
    let baseline_path = dir.join(".ephor-baseline.json");

    let initial_source = concat!(
        "def find_user(cursor, uid):\n",
        "    # legacy code\n",
        "    cursor.execute(f\"SELECT * FROM users WHERE id = {uid}\")\n",
    );
    fs::write(&source_path, initial_source).expect("write initial source");

    let scanners: Vec<Box<dyn Scanner>> = vec![Box::new(LineReadingSastScanner {
        rel_file: "src/app.py".to_string(),
        rule_id: "sast.py.sql-injection".to_string(),
    })];

    let initial_opts = run_options(dir.clone(), vec![Pillar::Sast], Vec::new(), false, None);
    let initial_report = Runner.run(&scanners, &initial_opts);
    assert_eq!(initial_report.findings.len(), 1);
    assert_eq!(initial_report.findings[0].location.start_line, 3);
    assert_eq!(
        evaluate_exit_code(&initial_report, Severity::High, false),
        ExitCode::FindingsDetected
    );

    let saved = Baseline::from_findings(&initial_report.findings);
    saved.save(&baseline_path).expect("save baseline");

    let shifted_source = format!("{}{initial_source}", "\n".repeat(15));
    fs::write(&source_path, &shifted_source).expect("write shifted source");

    let loaded = Baseline::load(&baseline_path).expect("load baseline");
    let shifted_opts = run_options(
        dir.clone(),
        vec![Pillar::Sast],
        Vec::new(),
        false,
        Some(loaded.clone()),
    );
    let shifted_report = Runner.run(&scanners, &shifted_opts);
    assert_eq!(shifted_report.findings, Vec::new());
    assert_eq!(shifted_report.suppressed.len(), 1);
    let suppressed = &shifted_report.suppressed[0];
    assert_eq!(suppressed.source, SuppressionSource::Baseline);
    assert_eq!(suppressed.finding.location.start_line, 18);
    assert_eq!(
        evaluate_exit_code(&shifted_report, Severity::High, false),
        ExitCode::Clean
    );

    let new_fn = concat!(
        "\ndef drop_session(cursor, tok):\n",
        "    cursor.execute(f\"DELETE FROM sessions WHERE token = {tok}\")\n",
    );
    fs::write(&source_path, format!("{shifted_source}{new_fn}")).expect("write regression");

    let regression_opts = run_options(
        dir.clone(),
        vec![Pillar::Sast],
        Vec::new(),
        false,
        Some(loaded),
    );
    let regression_report = Runner.run(&scanners, &regression_opts);
    assert_eq!(regression_report.suppressed.len(), 1);
    assert_eq!(regression_report.findings.len(), 1);
    assert_eq!(
        evaluate_exit_code(&regression_report, Severity::High, false),
        ExitCode::FindingsDetected
    );

    let _ = fs::remove_dir_all(&dir);
}

fn mock_sarif_payload(entries: &[(&str, &str, u32)]) -> String {
    let results: Vec<serde_json::Value> = entries
        .iter()
        .map(|(rule_id, message, line)| {
            serde_json::json!({
                "ruleId": rule_id,
                "level": "error",
                "message": { "text": message },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": "src/app.py" },
                        "region": { "startLine": line }
                    }
                }]
            })
        })
        .collect();
    serde_json::json!({ "version": "2.1.0", "runs": [{ "results": results }] }).to_string()
}

#[test]
fn cli_baseline_update_and_scan_workflow_survives_line_shifts() {
    let dir = temp_dir("cli-baseline");
    fs::create_dir_all(&dir).expect("create temp dir");
    let sarif_path = dir.join("plugin.sarif.json");
    let baseline_path = dir.join(".ephor-baseline.json");
    let config_path = dir.join("ephor.toml");

    let initial = mock_sarif_payload(&[("sast.py.sql-injection", "Unsanitized SQL query", 3)]);
    fs::write(&sarif_path, initial).expect("write initial sarif");

    let sarif_native = sarif_path.to_string_lossy();
    let plugin_cmd = if cfg!(windows) {
        format!(r#"["cmd", "/C", "type", '{sarif_native}']"#)
    } else {
        format!(r#"["cat", '{sarif_native}']"#)
    };
    let ephor_toml = format!(
        "version = 1\n\
         [scan]\n\
         pillars = [\"sast\"]\n\
         [engines.sast]\n\
         provider = \"none\"\n\
         [[plugins]]\n\
         name = \"mock-sast\"\n\
         pillar = \"sast\"\n\
         command = {plugin_cmd}\n"
    );
    fs::write(&config_path, ephor_toml).expect("write ephor.toml");

    let bin = env!("CARGO_BIN_EXE_ephor");
    let update_out = std::process::Command::new(bin)
        .args(["baseline", "update"])
        .arg(&dir)
        .arg("--output")
        .arg(&baseline_path)
        .arg("--config")
        .arg(&config_path)
        .output()
        .expect("run ephor baseline update");
    assert_eq!(update_out.status.code(), Some(0));
    assert!(baseline_path.is_file());

    let shifted = mock_sarif_payload(&[("sast.py.sql-injection", "Unsanitized SQL query", 18)]);
    fs::write(&sarif_path, shifted).expect("write shifted sarif");

    let shifted_scan = std::process::Command::new(bin)
        .arg("scan")
        .arg(&dir)
        .arg("--baseline")
        .arg(&baseline_path)
        .arg("--config")
        .arg(&config_path)
        .output()
        .expect("run ephor scan with baseline");
    assert_eq!(shifted_scan.status.code(), Some(0));

    let regression = mock_sarif_payload(&[
        ("sast.py.sql-injection", "Unsanitized SQL query", 18),
        ("sast.py.command-injection", "Unsanitized shell command", 30),
    ]);
    fs::write(&sarif_path, regression).expect("write regression sarif");

    let new_scan = std::process::Command::new(bin)
        .arg("scan")
        .arg(&dir)
        .arg("--baseline")
        .arg(&baseline_path)
        .arg("--config")
        .arg(&config_path)
        .output()
        .expect("run ephor scan with new finding");
    assert_eq!(new_scan.status.code(), Some(1));

    let _ = fs::remove_dir_all(&dir);
}
