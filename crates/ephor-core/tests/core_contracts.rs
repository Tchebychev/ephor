use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use ephor_core::baseline::{Baseline, BaselineError};
use ephor_core::config::{Config, ConfigError};
use ephor_core::exclude::ExcludeMatcher;
use ephor_core::fingerprint::{compute_fingerprint, normalize_path};
use ephor_core::model::{
    EngineStatus, Finding, Location, Pillar, ScanReport, ScanSummary, Severity, SuppressionSource,
};
use ephor_core::policy::{evaluate_exit_code, ExitCode};
use ephor_core::runner::{RunOptions, Runner, RunnerEvent, RunnerEventStatus};
use ephor_core::scanner::{Capabilities, EngineError, EngineKind, ScanMode, ScanRequest, Scanner};
use ephor_core::suppression::{
    check_finding_suppression, parse_line_suppression, SuppressionCheck,
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!("{prefix}-{pid}-{seq}-{nonce}"));
        fs::create_dir(&path).expect("create unique temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn finding(
    pillar: Pillar,
    rule_id: &str,
    severity: Severity,
    file: &str,
    start_line: u32,
    fingerprint: &str,
) -> Finding {
    Finding {
        pillar,
        rule_id: rule_id.to_string(),
        title: format!("Title {rule_id}"),
        message: format!("Message {rule_id}"),
        severity,
        location: Location {
            file: file.to_string(),
            start_line,
            end_line: Some(start_line),
            start_column: None,
            end_column: None,
        },
        fingerprint: fingerprint.to_string(),
        engine: "test-engine".to_string(),
        snippet: None,
        remediation: None,
        metadata: BTreeMap::new(),
    }
}

#[derive(Debug)]
struct ScriptedScanner {
    name: &'static str,
    pillar: Pillar,
    result: Result<Vec<Finding>, String>,
    respects_cancel: bool,
}

impl Scanner for ScriptedScanner {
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
            kind: EngineKind::Native,
        }
    }

    fn scan(&self, _request: &ScanRequest) -> Result<Vec<Finding>, EngineError> {
        match &self.result {
            Ok(findings) => Ok(findings.clone()),
            Err(reason) => Err(EngineError::ExecutionFailed(reason.clone())),
        }
    }

    fn scan_cancellable(
        &self,
        request: &ScanRequest,
        cancel: Option<&AtomicBool>,
    ) -> Result<Vec<Finding>, EngineError> {
        if self.respects_cancel && cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err(EngineError::ExecutionFailed(
                "cancelled by caller".to_string(),
            ));
        }
        self.scan(request)
    }
}

#[test]
fn baseline_save_load_roundtrip_and_error_variants() {
    let dir = TempDirGuard::new("ephor-core-baseline");

    let missing = Baseline::load(&dir.path().join("does-not-exist.json"));
    assert!(matches!(missing, Err(BaselineError::Io { .. })));

    let invalid_json_path = dir.path().join("bad.json");
    fs::write(&invalid_json_path, "{not valid json").expect("write malformed json");
    assert!(matches!(
        Baseline::load(&invalid_json_path),
        Err(BaselineError::Json(_))
    ));

    for bad_version in [0_u32, 2, 99] {
        let ver_path = dir.path().join(format!("v{bad_version}.json"));
        fs::write(
            &ver_path,
            format!(r#"{{"version":{bad_version},"fingerprints":[]}}"#),
        )
        .expect("write unsupported baseline");
        assert!(matches!(
            Baseline::load(&ver_path),
            Err(BaselineError::UnsupportedVersion(v)) if v == bad_version
        ));
    }

    let dup_a = finding(Pillar::Sast, "r1", Severity::High, "a.py", 1, "fp-b");
    let dup_b = finding(Pillar::Sast, "r1", Severity::High, "a.py", 2, "fp-a");
    let dup_c = finding(Pillar::Sast, "r1", Severity::High, "a.py", 3, "fp-b");
    let baseline = Baseline::from_findings(&[dup_a, dup_b, dup_c]);
    assert_eq!(baseline.version, 1);
    assert_eq!(baseline.fingerprints.len(), 2);

    let saved_path = dir.path().join("baseline.json");
    baseline.save(&saved_path).expect("save baseline");
    let loaded = Baseline::load(&saved_path).expect("load baseline");
    assert_eq!(loaded, baseline);
    assert!(loaded.contains("fp-a"));
    assert!(loaded.contains("fp-b"));
    assert!(!loaded.contains("fp-c"));
}

#[test]
fn fingerprint_normalizes_paths_and_separates_pillars_deterministically() {
    assert_eq!(normalize_path(r".\src\auth\login.rs"), "src/auth/login.rs");
    assert_eq!(normalize_path("./src/auth/login.rs"), "src/auth/login.rs");
    assert_eq!(normalize_path(r"src\auth\login.rs"), "src/auth/login.rs");

    let unix = compute_fingerprint(Pillar::Sast, "  rule.id  ", "src/a.py", "x = 1 + 2");
    let windows = compute_fingerprint(Pillar::Sast, "rule.id", r".\src\a.py", "x   = \t 1\n  + 2");
    assert_eq!(unix, windows);
    assert_eq!(unix.len(), 64);
    assert!(unix
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));

    let sast_fp = compute_fingerprint(Pillar::Sast, "shared.rule", "a.txt", "line");
    let sca_fp = compute_fingerprint(Pillar::Sca, "shared.rule", "a.txt", "line");
    let sec_fp = compute_fingerprint(Pillar::Secrets, "shared.rule", "a.txt", "line");
    assert_ne!(sast_fp, sca_fp);
    assert_ne!(sast_fp, sec_fp);
    assert_ne!(sca_fp, sec_fp);
}

#[test]
fn policy_exit_code_covers_all_severity_boundaries_and_partial_failure_combinations() {
    let make_report = |severities: &[Severity], failed: usize, skipped: usize| ScanReport {
        schema_version: ScanReport::CURRENT_SCHEMA_VERSION,
        target: ".".to_string(),
        findings: severities
            .iter()
            .enumerate()
            .map(|(i, &sev)| {
                finding(
                    Pillar::Sast,
                    &format!("r-{i}"),
                    sev,
                    "a.rs",
                    1,
                    &format!("fp-{i}"),
                )
            })
            .collect(),
        suppressed: Vec::new(),
        outcomes: Vec::new(),
        warnings: Vec::new(),
        dependency_graphs: None,
        summary: ScanSummary {
            total_active: severities.len(),
            engines_failed: failed,
            engines_skipped: skipped,
            ..ScanSummary::default()
        },
    };

    let ordered = [
        Severity::Info,
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ];
    for (sev_idx, &sev) in ordered.iter().enumerate() {
        let report = make_report(&[sev], 0, 0);
        for (thr_idx, &threshold) in ordered.iter().enumerate() {
            let expected = if sev_idx >= thr_idx {
                ExitCode::FindingsDetected
            } else {
                ExitCode::Clean
            };
            assert_eq!(
                evaluate_exit_code(&report, threshold, false),
                expected,
                "severity={sev:?}, threshold={threshold:?}"
            );
        }
    }

    // Fail-closed takes precedence over findings when allow_partial=false.
    let failed_with_finding = make_report(&[Severity::Critical], 1, 0);
    assert_eq!(
        evaluate_exit_code(&failed_with_finding, Severity::High, false),
        ExitCode::Error
    );
    // With allow_partial=true, blocking findings MUST still trigger ExitCode::FindingsDetected.
    assert_eq!(
        evaluate_exit_code(&failed_with_finding, Severity::High, true),
        ExitCode::FindingsDetected
    );
    // With allow_partial=true and only sub-threshold findings, exit Clean.
    let failed_with_low = make_report(&[Severity::Low], 1, 0);
    assert_eq!(
        evaluate_exit_code(&failed_with_low, Severity::High, true),
        ExitCode::Clean
    );
    // Skipped engines without failure do not trigger ExitCode::Error.
    let skipped_only = make_report(&[], 0, 2);
    assert_eq!(
        evaluate_exit_code(&skipped_only, Severity::Info, false),
        ExitCode::Clean
    );
}

#[test]
fn parse_line_suppression_handles_malformed_wildcards_and_expiry_boundaries() {
    assert_eq!(parse_line_suppression("# ephor:ignore[]", false), None);
    assert_eq!(parse_line_suppression("# ephor:ignore[   ]", false), None);
    assert_eq!(
        parse_line_suppression("# ephor:ignore[unclosed", false),
        None
    );

    let wildcard = parse_line_suppression(
        r#"// ephor:ignore[*] reason="reviewed" expires="2026-12-30""#,
        false,
    )
    .expect("valid wildcard directive");
    assert!(wildcard.matches_rule("any.rule.id"));
    assert!(
        !wildcard.is_expired("2026-12-30"),
        "waiver expiring today must remain active until tomorrow"
    );
    assert!(wildcard.is_expired("2026-12-31"));

    let malformed_date =
        parse_line_suppression(r#"# ephor:ignore[r.1] expires="2020/01/01""#, false)
            .expect("directive with non-YMD date");
    assert!(
        !malformed_date.is_expired("2026-12-30"),
        "non-YYYY-MM-DD expires values are not treated as valid ISO dates"
    );
}

#[test]
fn check_finding_suppression_requires_comment_only_preceding_lines_and_handles_missing_files() {
    let dir = TempDirGuard::new("ephor-core-suppression");
    let source = concat!(
        "const a = eval(x); // ephor:ignore[sast.js.no-eval] reason=\"only line 1\"\n",
        "const b = eval(y);\n",
        "// ephor:ignore[sast.js.no-eval] reason=\"applies to line 4\" expires=\"2026-12-30\"\n",
        "const c = eval(z);\n",
        "-- ephor:ignore[sast.sql.raw] reason=\"SQL comment\" expires=\"2026-12-29\"\n",
        "SELECT * FROM users;\n",
    );
    fs::write(dir.path().join("app.js"), source).expect("write source");

    let f1 = finding(
        Pillar::Sast,
        "sast.js.no-eval",
        Severity::High,
        "app.js",
        1,
        "f1",
    );
    assert_eq!(
        check_finding_suppression(dir.path(), &f1, false, "2026-12-30"),
        SuppressionCheck::Suppressed {
            source: SuppressionSource::Inline,
            reason: "only line 1".to_string(),
        }
    );

    // Line 2 MUST NOT inherit line 1's trailing inline comment because line 1 is NOT comment-only!
    let f2 = finding(
        Pillar::Sast,
        "sast.js.no-eval",
        Severity::High,
        "app.js",
        2,
        "f2",
    );
    assert_eq!(
        check_finding_suppression(dir.path(), &f2, false, "2026-12-30"),
        SuppressionCheck::None
    );

    // Line 4 inherits comment-only line 3; expires == today is still active.
    let f4 = finding(
        Pillar::Sast,
        "sast.js.no-eval",
        Severity::High,
        "app.js",
        4,
        "f4",
    );
    assert_eq!(
        check_finding_suppression(dir.path(), &f4, false, "2026-12-30"),
        SuppressionCheck::Suppressed {
            source: SuppressionSource::Inline,
            reason: "applies to line 4".to_string(),
        }
    );

    // Line 6 inherits `--` comment-only line 5, which expired yesterday.
    let f6 = finding(
        Pillar::Sast,
        "sast.sql.raw",
        Severity::High,
        "app.js",
        6,
        "f6",
    );
    assert_eq!(
        check_finding_suppression(dir.path(), &f6, false, "2026-12-30"),
        SuppressionCheck::Expired {
            rule_id: "sast.sql.raw".to_string(),
            expires: "2026-12-29".to_string(),
            file: "app.js".to_string(),
            line: 5,
        }
    );

    // start_line == 0 and missing file safely return None without panicking.
    let f0 = finding(
        Pillar::Sast,
        "sast.js.no-eval",
        Severity::High,
        "app.js",
        0,
        "f0",
    );
    assert_eq!(
        check_finding_suppression(dir.path(), &f0, false, "2026-12-30"),
        SuppressionCheck::None
    );
    let missing = finding(
        Pillar::Sast,
        "sast.js.no-eval",
        Severity::High,
        "missing.js",
        1,
        "fm",
    );
    assert_eq!(
        check_finding_suppression(dir.path(), &missing, false, "2026-12-30"),
        SuppressionCheck::None
    );
}

fn scripted_scanner(
    name: &'static str,
    pillar: Pillar,
    result: Result<Vec<Finding>, String>,
    respects_cancel: bool,
) -> Box<dyn Scanner> {
    Box::new(ScriptedScanner {
        name,
        pillar,
        result,
        respects_cancel,
    })
}

fn run_options(target: &Path, pillars: Vec<Pillar>) -> RunOptions {
    RunOptions {
        request: ScanRequest {
            target: target.to_path_buf(),
            mode: ScanMode::Full,
            diff_scope: None,
            excludes: Vec::new(),
            offline: true,
        },
        pillars,
        honor_legacy_ignores: false,
        baseline: None,
        today_ymd: Some("2026-12-30".to_string()),
    }
}

#[test]
fn runner_deduplicates_keeping_highest_severity_isolates_engine_failures_and_redacts_events() {
    let dir = TempDirGuard::new("ephor-core-runner");
    let low_dup = finding(
        Pillar::Sast,
        "dup.rule",
        Severity::Low,
        "src/b.py",
        10,
        "fp-dup",
    );
    let med = finding(
        Pillar::Sast,
        "z.rule",
        Severity::Medium,
        "src/z.py",
        5,
        "fp-med",
    );
    let crit_dup = finding(
        Pillar::Sast,
        "dup.rule",
        Severity::Critical,
        "src/b.py",
        10,
        "fp-dup",
    );
    let unrequested = finding(
        Pillar::Secrets,
        "sec.rule",
        Severity::Critical,
        "prod.env",
        1,
        "fp-sec",
    );

    let scanners: Vec<Box<dyn Scanner>> = vec![
        scripted_scanner("sast-low", Pillar::Sast, Ok(vec![low_dup, med]), false),
        scripted_scanner("sast-high", Pillar::Sast, Ok(vec![crit_dup]), false),
        scripted_scanner(
            "sca-failing",
            Pillar::Sca,
            Err("INTERNAL_SENSITIVE_STDERR_MARKER".to_string()),
            false,
        ),
        scripted_scanner(
            "secrets-unrequested",
            Pillar::Secrets,
            Ok(vec![unrequested]),
            false,
        ),
    ];

    let options = run_options(dir.path(), vec![Pillar::Sast, Pillar::Sca]);
    let events: Mutex<Vec<RunnerEvent>> = Mutex::new(Vec::new());
    let report = Runner.run_cancellable_with_events(&scanners, &options, None, |event| {
        events.lock().expect("lock events").push(event);
    });

    assert_eq!(report.findings.len(), 2);
    assert_eq!(report.findings[0].fingerprint, "fp-dup");
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert_eq!(report.findings[1].fingerprint, "fp-med");
    assert_eq!(report.findings[1].severity, Severity::Medium);
    assert_eq!(report.summary.engines_succeeded, 2);
    assert_eq!(report.summary.engines_failed, 1);

    let captured = events.into_inner().expect("events");
    let started = captured
        .iter()
        .filter(|e| matches!(e, RunnerEvent::ScannerStarted { .. }))
        .count();
    let finished = captured
        .iter()
        .filter(|e| matches!(e, RunnerEvent::ScannerFinished { .. }))
        .count();
    assert_eq!((started, finished), (3, 3));
    assert!(captured.iter().any(|e| matches!(
        e,
        RunnerEvent::ScannerFinished {
            engine,
            status: RunnerEventStatus::Failed,
            ..
        } if engine == "sca-failing"
    )));
    assert!(
        !format!("{captured:?}").contains("INTERNAL_SENSITIVE_STDERR_MARKER"),
        "RunnerEvent must never leak raw engine error text"
    );
}

#[test]
fn runner_propagates_cancellation_flag_to_cancellable_scanners() {
    let dir = TempDirGuard::new("ephor-core-cancel");
    let options = run_options(dir.path(), vec![Pillar::Sast]);

    let cancel = AtomicBool::new(true);
    let cancellable: Vec<Box<dyn Scanner>> = vec![scripted_scanner(
        "cancel-sast",
        Pillar::Sast,
        Ok(vec![finding(
            Pillar::Sast,
            "r",
            Severity::High,
            "a.py",
            1,
            "fp-c",
        )]),
        true,
    )];
    let cancelled_report = Runner.run_cancellable(&cancellable, &options, Some(&cancel));
    assert_eq!(cancelled_report.findings, Vec::new());
    assert_eq!(cancelled_report.summary.engines_failed, 1);
    assert!(matches!(
        &cancelled_report.outcomes[0].status,
        EngineStatus::Failed { reason } if reason.contains("cancelled")
    ));
}

#[test]
fn config_and_exclude_matcher_validate_errors_and_relative_paths() {
    let dir = TempDirGuard::new("ephor-core-config");

    let missing_default = Config::load_or_default(&dir.path().join("absent.toml"))
        .expect("missing config falls back to default");
    assert_eq!(missing_default, Config::default());

    assert!(matches!(
        Config::load_from_file(&dir.path().join("absent.toml")),
        Err(ConfigError::Io { .. })
    ));
    assert!(matches!(
        Config::parse_toml("version = 2\n"),
        Err(ConfigError::UnsupportedVersion(2))
    ));
    assert!(matches!(
        Config::parse_toml("not valid = [toml"),
        Err(ConfigError::Parse(_))
    ));

    let (matcher, warnings) = ExcludeMatcher::from_patterns(&[
        "   ".to_string(),
        "generated/**".to_string(),
        "[unclosed".to_string(),
    ]);
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("[unclosed"));
    assert!(!matcher.is_empty());
    assert!(matcher.is_excluded(r".\generated\schema.rs"));
    let root = Path::new("/workspace/repo");
    assert!(matcher.is_excluded_under(root, "/workspace/repo/generated/schema.rs"));
    assert!(!matcher.is_excluded_under(root, "/workspace/repo/src/main.rs"));
}
