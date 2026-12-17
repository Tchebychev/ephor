use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ephor_core::model::{Finding, Pillar, Severity};
use ephor_core::policy::{evaluate_exit_code, ExitCode};
use ephor_core::reporter::Reporter;
use ephor_core::runner::{RunOptions, Runner};
use ephor_core::scanner::{Capabilities, EngineError, EngineKind, ScanMode, ScanRequest, Scanner};
use ephor_engines::secrets::gitleaks::parse_gitleaks_json;
use ephor_reporters::json::JsonReporter;
use ephor_reporters::sarif::SarifReporter;
use ephor_reporters::terminal::TerminalReporter;
use serde_json::Value;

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
        let dir_name = format!("{prefix}-{pid}-{seq}-{nonce}");
        let path = std::env::temp_dir().join(dir_name);
        fs::create_dir_all(&path).expect("create temp dir");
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

#[derive(Debug)]
struct StaticSecretsScanner {
    findings: Vec<Finding>,
}

impl Scanner for StaticSecretsScanner {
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

    fn scan(&self, _request: &ScanRequest) -> Result<Vec<Finding>, EngineError> {
        Ok(self.findings.clone())
    }
}

fn synth_aws_key(tail: &str) -> String {
    let prefix = "AK";
    let head = "IA";
    format!("{prefix}{head}{tail}")
}

fn synth_github_pat(body: &str) -> String {
    let prefix = "gh";
    let kind = "p_";
    format!("{prefix}{kind}{body}")
}

fn synth_gitlab_placeholder() -> String {
    let prefix = "gl";
    let kind = "pat-";
    let marker = "EXAMPLE_KEY_";
    let suffix = "1234567890abcd";
    format!("{prefix}{kind}{marker}{suffix}")
}

fn synth_pem_header() -> String {
    let lead = "-----BE";
    let mid = "GIN RSA PRIVATE ";
    let tail = "KEY-----";
    format!("{lead}{mid}{tail}")
}

fn workspace_rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("rules")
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

fn init_temp_git_repo(prefix: &str) -> TempDirGuard {
    let repo = TempDirGuard::new(prefix);
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["config", "user.name", "Ephor Test"]);
    run_git(repo.path(), &["config", "user.email", "test@ephor.local"]);
    run_git(repo.path(), &["config", "commit.gpgsign", "false"]);
    repo
}

fn run_ephor_secrets_scan(target: &Path, format: &str) -> std::process::Output {
    let bin = env!("CARGO_BIN_EXE_ephor");
    let rules_dir = workspace_rules_dir();
    Command::new(bin)
        .arg("scan")
        .arg(target)
        .args(["--only", "secrets", "--offline", "--format", format])
        .env("EPHOR_RULES_DIR", rules_dir)
        .output()
        .expect("run ephor scan")
}

fn build_redaction_fixture_json(aws_token: &str, gh_token: &str, pem_header: &str) -> String {
    serde_json::json!([
        {
            "RuleID": "secrets.aws.access-key-id",
            "Description": "AWS Access Key ID",
            "File": "config/prod.env",
            "StartLine": 3,
            "Secret": aws_token
        },
        {
            "RuleID": "secrets.aws.access-key-id",
            "Description": "AWS Access Key ID",
            "File": "./config/prod.env",
            "StartLine": 3,
            "Secret": aws_token,
            "Commit": "1111111"
        },
        {
            "RuleID": "secrets.github.pat",
            "Description": "GitHub Personal Access Token",
            "File": "scripts/deploy.sh",
            "StartLine": 9,
            "Secret": gh_token
        },
        {
            "RuleID": "secrets.generic.private-key",
            "Description": "PEM Private Key Header",
            "File": "certs/server.key",
            "StartLine": 1,
            "Secret": pem_header
        }
    ])
    .to_string()
}

#[test]
fn default_secrets_scan_runs_native_zero_setup_without_external_binaries() {
    let empty_cache = TempDirGuard::new("ephor-secrets-native-zero-cache");
    let target = TempDirGuard::new("ephor-secrets-native-zero-target");
    let aws_token = synth_aws_key("Z9Y8X7W6V5U4T3S2");
    fs::write(
        target.path().join("prod.env"),
        format!("AWS_ACCESS_KEY_ID={aws_token}\n"),
    )
    .expect("write secret fixture");

    let bin = env!("CARGO_BIN_EXE_ephor");
    let output = Command::new(bin)
        .arg("scan")
        .arg(target.path())
        .args(["--only", "secrets", "--format", "json"])
        .env("EPHOR_CACHE_DIR", empty_cache.path())
        .env("PATH", "")
        .output()
        .expect("run default native ephor scan");

    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains(&aws_token));
    let parsed: Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(parsed["summary"]["engines_succeeded"], 1);
    assert_eq!(parsed["summary"]["engines_failed"], 0);
    assert_eq!(parsed["outcomes"][0]["engine"], "ephor-secrets");
    assert_eq!(
        parsed["findings"][0]["rule_id"],
        "secrets.aws.access-key-id"
    );
}

#[test]
fn default_native_secrets_honors_pre_cutover_gitleaks_baseline_and_inline_waivers() {
    let target = TempDirGuard::new("ephor-secrets-cutover-continuity");
    let aws_token = synth_aws_key("P1Q2R3S4T5U6V7W8");
    let gh_token = synth_github_pat("B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9");

    // Simulate a pre-cutover `.ephor-baseline.json` produced by `parse_gitleaks_json`.
    let pre_cutover_json = serde_json::json!([{
        "RuleID": "secrets.aws.access-key-id",
        "Description": "AWS Access Key ID",
        "File": "app.env",
        "StartLine": 1,
        "Secret": aws_token
    }])
    .to_string();
    let gitleaks_findings = parse_gitleaks_json(&pre_cutover_json).expect("parse legacy JSON");
    let baseline = ephor_core::baseline::Baseline::from_findings(&gitleaks_findings);
    let baseline_path = target.path().join(".ephor-baseline.json");
    baseline.save(&baseline_path).expect("save baseline");

    let env_body = format!(
        "AWS_ACCESS_KEY_ID={aws_token}\n\
         GITHUB_TOKEN={gh_token} # ephor:ignore[secrets.github.pat] reason=\"verified test fixture\" expires=\"2099-01-01\"\n"
    );
    fs::write(target.path().join("app.env"), env_body).expect("write env fixture");

    let bin = env!("CARGO_BIN_EXE_ephor");
    let output = Command::new(bin)
        .arg("scan")
        .arg(target.path())
        .args([
            "--only",
            "secrets",
            "--offline",
            "--format",
            "json",
            "--baseline",
            baseline_path.to_str().expect("utf8 baseline"),
        ])
        .output()
        .expect("run default native scan with legacy baseline and waiver");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "expected legacy baseline + inline waiver to suppress all findings:\nstdout={stdout}\nstderr={stderr}"
    );
    let parsed: Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(parsed["outcomes"][0]["engine"], "ephor-secrets");
    assert_eq!(parsed["summary"]["total_active"], 0);
}

#[test]
fn secrets_scan_fails_closed_when_gitleaks_missing() {
    let empty_cache = TempDirGuard::new("ephor-secrets-empty-cache");
    let target = TempDirGuard::new("ephor-secrets-target");

    let bin = env!("CARGO_BIN_EXE_ephor");
    let output = Command::new(bin)
        .arg("scan")
        .arg(target.path())
        .args([
            "--only",
            "secrets",
            "--secrets-engine",
            "gitleaks",
            "--format",
            "json",
        ])
        .env("EPHOR_CACHE_DIR", empty_cache.path())
        .env("PATH", "")
        .output()
        .expect("run ephor scan");

    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(parsed["summary"]["engines_failed"], 1);
    assert_eq!(parsed["outcomes"][0]["engine"], "gitleaks");
    assert_eq!(parsed["outcomes"][0]["pillar"], "secrets");
    assert_eq!(parsed["outcomes"][0]["status"]["state"], "failed");
}

#[test]
fn secrets_scan_exits_zero_with_allow_partial_when_gitleaks_missing() {
    let empty_cache = TempDirGuard::new("ephor-secrets-partial-cache");
    let target = TempDirGuard::new("ephor-secrets-partial-target");

    let bin = env!("CARGO_BIN_EXE_ephor");
    let output = Command::new(bin)
        .arg("scan")
        .arg(target.path())
        .args([
            "--only",
            "secrets",
            "--secrets-engine",
            "gitleaks",
            "--format",
            "json",
        ])
        .arg("--allow-partial")
        .env("EPHOR_CACHE_DIR", empty_cache.path())
        .env("PATH", "")
        .output()
        .expect("run ephor scan");

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(parsed["summary"]["engines_failed"], 1);
    assert_eq!(parsed["summary"]["total_active"], 0);
}

#[test]
fn redaction_and_deduplication_hold_across_terminal_json_and_sarif() {
    let aws_token = synth_aws_key("W9X8Y7Z6A5B4C3D2");
    let gh_token = synth_github_pat("Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6J7k8");
    let pem_header = synth_pem_header();

    let raw_gitleaks = build_redaction_fixture_json(&aws_token, &gh_token, &pem_header);
    let parsed_findings = parse_gitleaks_json(&raw_gitleaks).expect("parse gitleaks JSON");
    let scanner = StaticSecretsScanner {
        findings: parsed_findings,
    };
    let scanners: Vec<Box<dyn Scanner>> = vec![Box::new(scanner)];

    let target = TempDirGuard::new("ephor-secrets-redaction");
    let report = Runner.run(
        &scanners,
        &RunOptions {
            request: ScanRequest {
                target: target.path().to_path_buf(),
                mode: ScanMode::Full,
                diff_scope: None,
                excludes: Vec::new(),
                offline: true,
            },
            pillars: vec![Pillar::Secrets],
            honor_legacy_ignores: false,
            baseline: None,
            today_ymd: Some("2026-12-17".to_string()),
        },
    );

    assert_eq!(report.findings.len(), 3);
    let aws_count = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "secrets.aws.access-key-id")
        .count();
    assert_eq!(aws_count, 1);

    for finding in &report.findings {
        assert_eq!(finding.pillar, Pillar::Secrets);
        assert_eq!(finding.severity, Severity::Critical);
        let remediation = finding.remediation.as_ref().expect("remediation");
        let summary = remediation.summary.to_ascii_lowercase();
        assert!(summary.contains("rotate"));
    }

    let exit_high = evaluate_exit_code(&report, Severity::High, false);
    let exit_crit = evaluate_exit_code(&report, Severity::Critical, false);
    assert_eq!(exit_high, ExitCode::FindingsDetected);
    assert_eq!(exit_crit, ExitCode::FindingsDetected);

    let terminal = TerminalReporter.render(&report).expect("render terminal");
    let json = JsonReporter.render(&report).expect("render json");
    let sarif = SarifReporter.render(&report).expect("render sarif");

    for raw_secret in [&aws_token, &gh_token, &pem_header] {
        assert!(!terminal.contains(raw_secret));
        assert!(!json.contains(raw_secret));
        assert!(!sarif.contains(raw_secret));
    }

    let json_doc: Value = serde_json::from_str(&json).expect("valid canonical JSON");
    assert_eq!(json_doc["findings"].as_array().map(Vec::len), Some(3));

    let sarif_doc: Value = serde_json::from_str(&sarif).expect("valid SARIF JSON");
    assert_eq!(sarif_doc["version"], "2.1.0");
    let sarif_results = sarif_doc["runs"][0]["results"].as_array();
    assert_eq!(sarif_results.map(Vec::len), Some(3));
}

#[test]
fn default_native_secrets_e2e_detects_working_tree_and_git_history_offline() {
    let repo = init_temp_git_repo("ephor-secrets-real-e2e");
    let history_secret = synth_aws_key("Q7W8E9R0T1Y2U3I4");
    let working_secret = synth_github_pat("A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
    let lockfile_noise = synth_aws_key("M1N2B3V4C5X6Z7L8");
    let placeholder_noise = synth_gitlab_placeholder();

    let legacy_dir = repo.path().join("legacy");
    fs::create_dir_all(&legacy_dir).expect("create legacy dir");
    let legacy_file = legacy_dir.join("credentials.env");
    let legacy_body = format!("AWS_ACCESS_KEY_ID={history_secret}\n");
    fs::write(&legacy_file, legacy_body).expect("write historical secret");
    run_git(repo.path(), &["add", "legacy/credentials.env"]);
    run_git(repo.path(), &["commit", "-m", "add legacy credentials"]);

    run_git(repo.path(), &["rm", "legacy/credentials.env"]);
    let readme_path = repo.path().join("README.md");
    fs::write(&readme_path, "# Demo repo\n").expect("write README");
    let lockfile_path = repo.path().join("package-lock.json");
    let lockfile_body = format!("{{\"integrity\":\"{lockfile_noise}\"}}\n");
    fs::write(&lockfile_path, lockfile_body).expect("write lockfile");
    let docs_dir = repo.path().join("docs");
    fs::create_dir_all(&docs_dir).expect("create docs dir");
    let example_path = docs_dir.join("example.env");
    let example_body = format!("GITLAB_TOKEN={placeholder_noise}\n");
    fs::write(&example_path, example_body).expect("write placeholder");
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "rotate and clean"]);

    let local_dir = repo.path().join("local");
    fs::create_dir_all(&local_dir).expect("create local dir");
    let untracked_file = local_dir.join("untracked.env");
    let untracked_body = format!("GITHUB_TOKEN={working_secret}\n");
    fs::write(&untracked_file, untracked_body).expect("write untracked secret");

    verify_real_scan_outputs(repo.path(), &history_secret, &working_secret);
    verify_clean_repo_exits_zero();
}

fn verify_real_scan_outputs(repo: &Path, history_secret: &str, working_secret: &str) {
    let secrets = [history_secret, working_secret];

    let term_out = run_ephor_secrets_scan(repo, "terminal");
    assert_eq!(term_out.status.code(), Some(1));
    let term_stdout = String::from_utf8_lossy(&term_out.stdout);
    let term_stderr = String::from_utf8_lossy(&term_out.stderr);
    assert!(term_stdout.contains("secrets.aws.access-key-id"));
    assert!(term_stdout.contains("secrets.github.pat"));
    assert!(term_stdout.contains("CRITICAL"));
    assert!(term_stdout.to_ascii_lowercase().contains("rotate"));
    for raw in secrets {
        assert!(!term_stdout.contains(raw));
        assert!(!term_stderr.contains(raw));
    }

    let json_out = run_ephor_secrets_scan(repo, "json");
    assert_eq!(json_out.status.code(), Some(1));
    let json_stdout = String::from_utf8_lossy(&json_out.stdout);
    let json_stderr = String::from_utf8_lossy(&json_out.stderr);
    for raw in secrets {
        assert!(!json_stdout.contains(raw));
        assert!(!json_stderr.contains(raw));
    }

    let parsed: Value = serde_json::from_str(&json_stdout).expect("valid JSON report");
    assert_eq!(parsed["summary"]["engines_succeeded"], 1);
    assert_eq!(parsed["summary"]["engines_failed"], 0);
    let findings = parsed["findings"].as_array().expect("findings array");
    assert_eq!(findings.len(), 2);

    let has_history = findings.iter().any(|f| {
        let commit = f["metadata"]["commit"].as_str();
        let has_commit = commit.is_some_and(|c| !c.is_empty());
        f["rule_id"] == "secrets.aws.access-key-id"
            && f["location"]["file"] == "legacy/credentials.env"
            && f["severity"] == "critical"
            && has_commit
    });
    let has_working = findings.iter().any(|f| {
        f["rule_id"] == "secrets.github.pat"
            && f["location"]["file"] == "local/untracked.env"
            && f["severity"] == "critical"
    });
    assert!(has_history, "expected deleted historical AWS secret");
    assert!(has_working, "expected untracked working-tree GitHub PAT");

    let sarif_out = run_ephor_secrets_scan(repo, "sarif");
    assert_eq!(sarif_out.status.code(), Some(1));
    let sarif_stdout = String::from_utf8_lossy(&sarif_out.stdout);
    let sarif_stderr = String::from_utf8_lossy(&sarif_out.stderr);
    for raw in secrets {
        assert!(!sarif_stdout.contains(raw));
        assert!(!sarif_stderr.contains(raw));
    }
    let sarif: Value = serde_json::from_str(&sarif_stdout).expect("valid SARIF report");
    assert_eq!(sarif["version"], "2.1.0");
    let results = sarif["runs"][0]["results"].as_array().expect("results");
    assert_eq!(results.len(), 2);
}

fn verify_clean_repo_exits_zero() {
    let clean = init_temp_git_repo("ephor-secrets-clean-e2e");
    let src_dir = clean.path().join("src");
    fs::create_dir_all(&src_dir).expect("create src dir");
    let main_file = src_dir.join("main.rs");
    fs::write(&main_file, "fn main() {}\n").expect("write benign source");
    run_git(clean.path(), &["add", "src/main.rs"]);
    run_git(clean.path(), &["commit", "-m", "add benign source"]);

    let output = run_ephor_secrets_scan(clean.path(), "json");
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: Value = serde_json::from_str(&stdout).expect("valid JSON report");
    assert_eq!(parsed["summary"]["total_active"], 0);
    assert_eq!(parsed["summary"]["engines_succeeded"], 1);
    assert_eq!(parsed["summary"]["engines_failed"], 0);
}
