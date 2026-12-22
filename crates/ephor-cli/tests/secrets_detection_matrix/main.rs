mod cases_cloud;
mod cases_crypto_contexts;
mod cases_ext_cloud_vcs;
mod cases_ext_obs_saas_crypto;
mod cases_ext_payments_ai_comms;
mod cases_false_positives;
mod cases_messaging_saas;
mod cases_payments_ai;
mod cases_vcs_cicd;
mod native_parity;
mod native_scanner_e2e;
mod native_validators_decoders;
mod toml_contract;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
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

use toml_contract::{assert_curated_gitleaks_toml_contract, REQUIRED_RULE_IDS};

static MATRIX_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub(crate) struct TempDirGuard(PathBuf);

impl TempDirGuard {
    pub(crate) fn new(prefix: &str) -> Self {
        let seq = MATRIX_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir_name = format!("{prefix}-{pid}-{seq}-{nonce}");
        let path = std::env::temp_dir().join(dir_name);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug)]
pub(crate) struct StaticSecretsScanner {
    pub(crate) findings: Vec<Finding>,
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

#[derive(Debug, Clone)]
pub struct MatrixCase {
    pub file: &'static str,
    pub rule_id: &'static str,
    pub raw_secret: String,
    pub extra_leak_probe: Option<String>,
    pub file_line: String,
}

impl MatrixCase {
    pub fn new(
        file: &'static str,
        rule_id: &'static str,
        raw_secret: &str,
        file_line: String,
    ) -> Self {
        Self {
            file,
            rule_id,
            raw_secret: raw_secret.to_string(),
            extra_leak_probe: None,
            file_line,
        }
    }

    #[must_use]
    pub fn with_extra_probe(mut self, probe: &str) -> Self {
        self.extra_leak_probe = Some(probe.to_string());
        self
    }
}

pub fn join(parts: &[&str]) -> String {
    parts.concat()
}

pub(crate) fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

pub(crate) fn workspace_rules_dir() -> PathBuf {
    workspace_root().join("rules")
}

pub fn write_relative_file(root: &Path, rel: &str, content: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&full, content).expect("write fixture file");
}

pub(crate) fn copy_source_tree(source: &Path, destination: &Path) {
    fs::create_dir_all(destination).expect("create isolated source directory");
    for entry in fs::read_dir(source).expect("read source directory") {
        let entry = entry.expect("read source entry");
        let source_path = entry.path();
        let destination_path = destination.join(entry.file_name());
        let file_type = entry.file_type().expect("inspect source entry");
        if file_type.is_dir() {
            copy_source_tree(&source_path, &destination_path);
        } else if file_type.is_file() {
            fs::copy(&source_path, &destination_path).expect("copy source file");
        }
    }
}

pub(crate) fn run_git(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(repo)
        .args(args)
        .output()
        .expect("invoke git");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "git {args:?} failed: {stderr}");
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

pub(crate) fn init_temp_git_repo(prefix: &str) -> TempDirGuard {
    let repo = TempDirGuard::new(prefix);
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["config", "user.name", "Ephor Matrix"]);
    run_git(repo.path(), &["config", "user.email", "matrix@ephor.local"]);
    run_git(repo.path(), &["config", "commit.gpgsign", "false"]);
    repo
}

pub(crate) fn run_ephor_secrets_scan(target: &Path, format: &str, extra_args: &[&str]) -> Output {
    let bin = env!("CARGO_BIN_EXE_ephor");
    let rules_dir = workspace_rules_dir();
    Command::new(bin)
        .arg("scan")
        .arg(target)
        .args([
            "--only",
            "secrets",
            "--offline",
            "--secrets-engine",
            "gitleaks",
            "--format",
            format,
        ])
        .args(extra_args)
        .env("EPHOR_RULES_DIR", &rules_dir)
        .output()
        .expect("execute ephor scan --only secrets --secrets-engine gitleaks")
}

pub(crate) fn build_full_matrix_cases() -> Vec<MatrixCase> {
    let mut cases = Vec::new();
    cases.extend(cases_cloud::cloud_cases());
    cases.extend(cases_vcs_cicd::vcs_cicd_cases());
    cases.extend(cases_payments_ai::payments_and_ai_cases());
    cases.extend(cases_messaging_saas::messaging_and_saas_cases());
    cases.extend(cases_crypto_contexts::crypto_and_context_cases());
    cases.extend(cases_ext_cloud_vcs::ext_cloud_and_vcs_cases());
    cases.extend(cases_ext_payments_ai_comms::ext_payments_ai_comms_cases());
    cases.extend(cases_ext_obs_saas_crypto::ext_obs_saas_crypto_cases());
    cases
}

pub(crate) fn write_matrix_repo(repo_root: &Path, cases: &[MatrixCase]) {
    let mut grouped: BTreeMap<&'static str, Vec<&str>> = BTreeMap::new();
    for case in cases {
        grouped
            .entry(case.file)
            .or_default()
            .push(case.file_line.as_str());
    }

    for (rel, lines) in grouped {
        let content = format_file_wrapper(rel, &lines);
        write_relative_file(repo_root, rel, &content);
    }
}

pub(crate) fn format_file_wrapper(rel: &str, lines: &[&str]) -> String {
    let body = lines.join("\n");
    let path = Path::new(rel);
    if path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|name| name == "docker-compose.yml")
    {
        return format!("services:\n  app:\n    environment:\n{body}\n");
    }
    if path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|name| name == "k8s-secret.yaml")
    {
        return format!("apiVersion: v1\nkind: Secret\nstringData:\n{body}\n");
    }
    if path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|name| name == "azure.yaml" || name == "pipeline.yaml")
    {
        return format!("env:\n{body}\n");
    }

    match path
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("json") => format!("{{\n{body}\n}}\n"),
        Some("tf") => format!("locals {{\n{body}\n}}\n"),
        Some("go") => format!("package payments\n\n{body}\n"),
        Some("java") => format!("public final class BraintreeConfig {{\n{body}\n}}\n"),
        Some("cs") => format!("public static class Providers {{\n{body}\n}}\n"),
        Some("php") => format!("<?php\n{body}\n"),
        Some("xml") => format!("<configuration>\n  {body}\n</configuration>\n"),
        _ => format!("{body}\n"),
    }
}

pub(crate) fn assert_no_plaintext_leaked(output: &str, cases: &[MatrixCase], format_name: &str) {
    for case in cases {
        assert!(
            !output.contains(&case.raw_secret),
            "SECURITY REGRESSION: raw secret for {} leaked in {format_name} output",
            case.rule_id
        );
        if let Some(probe) = &case.extra_leak_probe {
            assert!(
                !output.contains(probe),
                "SECURITY REGRESSION: password probe for {} leaked in {format_name} output",
                case.rule_id
            );
        }
    }
}

pub(crate) fn assert_valid_sha256_hex(fp: &str) {
    assert_eq!(fp.len(), 64, "fingerprint must be 64 hex chars, got '{fp}'");
    assert!(
        fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "fingerprint must be lowercase hex, got '{fp}'"
    );
}

#[test]
fn curated_gitleaks_toml_declares_all_curated_rules_and_allowlist() {
    let toml_path = workspace_rules_dir().join("secrets").join("gitleaks.toml");
    assert_curated_gitleaks_toml_contract(&toml_path);
}

#[test]
fn offline_pipeline_redacts_deduplicates_and_serializes_all_curated_rule_families() {
    let cases = build_full_matrix_cases();
    assert!(
        cases.len() >= 250,
        "matrix must contain at least 250 planted variants, got {}",
        cases.len()
    );

    let covered_rules: BTreeSet<&str> = cases.iter().map(|c| c.rule_id).collect();
    let required_rules: BTreeSet<&str> = REQUIRED_RULE_IDS.iter().copied().collect();
    assert_eq!(
        covered_rules, required_rules,
        "matrix cases must cover all 155 curated secret rules 1-to-1"
    );

    let mut raw_items = Vec::new();
    for (idx, case) in cases.iter().enumerate() {
        let line = idx + 1;
        let item = serde_json::json!({
            "RuleID": case.rule_id,
            "Description": format!("Synthetic finding for {}", case.rule_id),
            "File": case.file,
            "StartLine": line,
            "EndLine": line,
            "StartColumn": 1,
            "EndColumn": 20,
            "Secret": case.raw_secret,
            "Commit": "1111111111111111111111111111111111111111"
        });
        raw_items.push(item.clone());
        raw_items.push(item); // intentional duplicate to prove dedup
    }

    let raw_json = serde_json::to_string(&raw_items).expect("serialize synthetic gitleaks JSON");
    let parsed = parse_gitleaks_json(&raw_json).expect("parse synthetic gitleaks JSON");
    assert_eq!(parsed.len(), cases.len() * 2);

    let scanners: Vec<Box<dyn Scanner>> = vec![Box::new(StaticSecretsScanner { findings: parsed })];
    let target = TempDirGuard::new("ephor-secrets-matrix-offline");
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
    assert_eq!(report.findings.len(), cases.len());
    assert_eq!(
        evaluate_exit_code(&report, Severity::High, false),
        ExitCode::FindingsDetected
    );

    for finding in &report.findings {
        assert_eq!(finding.pillar, Pillar::Secrets);
        assert_eq!(finding.severity, Severity::Critical);
        assert_valid_sha256_hex(&finding.fingerprint);
        let snippet = finding.snippet.as_deref().expect("redacted snippet");
        assert!(snippet.contains("REDACTED"));
    }

    let json_out = JsonReporter.render(&report).expect("render JSON");
    let sarif_out = SarifReporter.render(&report).expect("render SARIF");
    let term_out = TerminalReporter.render(&report).expect("render terminal");
    assert_no_plaintext_leaked(&json_out, &cases, "JSON");
    assert_no_plaintext_leaked(&sarif_out, &cases, "SARIF");
    assert_no_plaintext_leaked(&term_out, &cases, "terminal");
}

#[test]
fn real_gitleaks_detects_all_curated_rules_and_variants_with_zero_leaks() {
    if std::env::var("EPHOR_RUN_REAL_ENGINES").as_deref() != Ok("1") {
        return;
    }

    let cases = build_full_matrix_cases();
    let repo = init_temp_git_repo("ephor-secrets-matrix-155");
    write_matrix_repo(repo.path(), &cases);

    let json_out = run_ephor_secrets_scan(repo.path(), "json", &[]);
    assert_eq!(
        json_out.status.code(),
        Some(1),
        "expected exit code 1; stderr={}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let json_stdout = String::from_utf8_lossy(&json_out.stdout);
    let json_stderr = String::from_utf8_lossy(&json_out.stderr);
    assert_no_plaintext_leaked(&json_stdout, &cases, "real-JSON-stdout");
    assert_no_plaintext_leaked(&json_stderr, &cases, "real-JSON-stderr");

    let parsed: Value = serde_json::from_str(&json_stdout).expect("parse ephor JSON");
    let findings = parsed["findings"].as_array().expect("findings array");
    let mut actual_pairs: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut detected_rules: BTreeSet<String> = BTreeSet::new();

    for finding in findings {
        assert_eq!(finding["pillar"], "secrets");
        assert_eq!(finding["severity"], "critical");
        assert_eq!(finding["engine"], "gitleaks");
        let fp = finding["fingerprint"].as_str().expect("fingerprint");
        assert_valid_sha256_hex(fp);
        let snippet = finding["snippet"].as_str().expect("snippet");
        assert!(snippet.contains("REDACTED"));

        let file = finding["location"]["file"]
            .as_str()
            .expect("location.file")
            .to_string();
        let rule_id = finding["rule_id"].as_str().expect("rule_id").to_string();
        detected_rules.insert(rule_id.clone());
        *actual_pairs.entry((file, rule_id)).or_insert(0) += 1;
    }

    let mut expected_pairs: BTreeMap<(String, String), usize> = BTreeMap::new();
    for case in &cases {
        let key = (case.file.to_string(), case.rule_id.to_string());
        *expected_pairs.entry(key).or_insert(0) += 1;
    }

    assert_eq!(
        actual_pairs, expected_pairs,
        "detected (file, rule_id) counts drifted from planted 155-rule matrix"
    );

    let required_rules: BTreeSet<String> =
        REQUIRED_RULE_IDS.iter().map(|s| (*s).to_string()).collect();
    assert_eq!(
        detected_rules, required_rules,
        "all 155 curated secret rules must fire on real Gitleaks"
    );

    let sarif_out = run_ephor_secrets_scan(repo.path(), "sarif", &[]);
    assert_eq!(sarif_out.status.code(), Some(1));
    let sarif_stdout = String::from_utf8_lossy(&sarif_out.stdout);
    assert_no_plaintext_leaked(&sarif_stdout, &cases, "real-SARIF");

    let term_out = run_ephor_secrets_scan(repo.path(), "terminal", &[]);
    assert_eq!(term_out.status.code(), Some(1));
    let term_stdout = String::from_utf8_lossy(&term_out.stdout);
    assert_no_plaintext_leaked(&term_stdout, &cases, "real-terminal");
}

#[test]
fn real_gitleaks_suppresses_allowlists_stopwords_and_near_misses() {
    if std::env::var("EPHOR_RUN_REAL_ENGINES").as_deref() != Ok("1") {
        return;
    }

    let repo = init_temp_git_repo("ephor-secrets-matrix-fp");
    cases_false_positives::populate_false_positive_corpus(repo.path());
    run_git(repo.path(), &["add", "."]);
    run_git(
        repo.path(),
        &["commit", "-m", "add allowlists stopwords and near misses"],
    );

    let output = run_ephor_secrets_scan(repo.path(), "json", &[]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "false-positive corpus triggered unexpected findings:\nstdout={stdout}\nstderr={stderr}"
    );
    let parsed: Value = serde_json::from_str(&stdout).expect("parse JSON");
    let findings = parsed["findings"].as_array().expect("findings array");
    assert_eq!(
        findings.len(),
        0,
        "expected 0 false positives, got: {findings:?}"
    );
}

#[test]
fn real_gitleaks_multi_leak_same_line_and_file_produce_distinct_fingerprints() {
    if std::env::var("EPHOR_RUN_REAL_ENGINES").as_deref() != Ok("1") {
        return;
    }

    let repo = TempDirGuard::new("ephor-secrets-matrix-multileak");
    let aws1 = join(&["AK", "IA", "M7X4Q9K2P8R3T5V6"]);
    let ghp1 = join(&["gh", "p_", "9a8B7c6D5e4F3g2H1i0J9k8L7m6N5o0HdpIZ"]);
    let groq1 = join(&[
        "gsk",
        "_",
        "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT4uV7wX0yZ",
    ]);
    let npm1 = join(&["npm", "_", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9n"]);

    let mut content = String::new();
    let _ = writeln!(content, "PAIR=\"{aws1} {ghp1}\"");
    let _ = writeln!(content, "GROQ={groq1}");
    let _ = writeln!(content, "NPM={npm1}");
    write_relative_file(repo.path(), "app/multi.env", &content);

    let output = run_ephor_secrets_scan(repo.path(), "json", &[]);
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    for raw in [&aws1, &ghp1, &groq1, &npm1] {
        assert!(!stdout.contains(raw));
    }

    let parsed: Value = serde_json::from_str(&stdout).expect("parse JSON");
    let findings = parsed["findings"].as_array().expect("findings array");
    assert_eq!(findings.len(), 4, "expected 4 leaks across 3 lines");
    let fps: BTreeSet<&str> = findings
        .iter()
        .map(|f| f["fingerprint"].as_str().expect("fingerprint"))
        .collect();
    assert_eq!(fps.len(), 4, "all 4 leaks must have distinct fingerprints");
}

#[test]
fn real_gitleaks_multi_commit_history_rename_delete_and_staged_mode() {
    if std::env::var("EPHOR_RUN_REAL_ENGINES").as_deref() != Ok("1") {
        return;
    }

    let repo = init_temp_git_repo("ephor-secrets-matrix-history");
    let initial_aws = join(&["AK", "IA", "M7X4Q9K2P8R3T5V6"]);
    let rotated_npm = join(&["npm", "_", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9n"]);
    let staged_stripe = join(&["sk_", "live_", "51K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR"]);

    write_relative_file(
        repo.path(),
        "deploy/old.env",
        &format!("AWS_ACCESS_KEY_ID={initial_aws}\n"),
    );
    run_git(repo.path(), &["add", "deploy/old.env"]);
    run_git(repo.path(), &["commit", "-m", "commit 1: add aws"]);
    let sha1 = run_git(repo.path(), &["rev-parse", "HEAD"]);

    run_git(repo.path(), &["mv", "deploy/old.env", "deploy/rotated.env"]);
    write_relative_file(
        repo.path(),
        "deploy/rotated.env",
        &format!("NPM_TOKEN={rotated_npm}\n"),
    );
    run_git(repo.path(), &["add", "deploy/rotated.env"]);
    run_git(
        repo.path(),
        &["commit", "-m", "commit 2: rename and rotate"],
    );
    let sha2 = run_git(repo.path(), &["rev-parse", "HEAD"]);

    run_git(repo.path(), &["rm", "deploy/rotated.env"]);
    run_git(repo.path(), &["commit", "-m", "commit 3: delete secrets"]);

    for fmt in ["json", "sarif", "terminal"] {
        let out = run_ephor_secrets_scan(repo.path(), fmt, &[]);
        assert_eq!(out.status.code(), Some(1));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!stdout.contains(&initial_aws));
        assert!(!stdout.contains(&rotated_npm));
    }

    let hist_out = run_ephor_secrets_scan(repo.path(), "json", &[]);
    let hist_json: Value = serde_json::from_slice(&hist_out.stdout).expect("parse history JSON");
    let hist_findings = hist_json["findings"].as_array().expect("findings");
    let commits: BTreeSet<&str> = hist_findings
        .iter()
        .filter_map(|f| f["metadata"]["commit"].as_str())
        .collect();
    assert!(commits.contains(sha1.as_str()), "missing deleted commit 1");
    assert!(commits.contains(sha2.as_str()), "missing deleted commit 2");

    write_relative_file(
        repo.path(),
        "deploy/staged.env",
        &format!("STRIPE_SECRET_KEY={staged_stripe}\n"),
    );
    run_git(repo.path(), &["add", "deploy/staged.env"]);

    let staged_out = run_ephor_secrets_scan(repo.path(), "json", &["--staged"]);
    assert_eq!(staged_out.status.code(), Some(1));
    let staged_stdout = String::from_utf8_lossy(&staged_out.stdout);
    assert!(!staged_stdout.contains(&staged_stripe));
    let staged_json: Value = serde_json::from_str(&staged_stdout).expect("parse staged JSON");
    let staged_findings = staged_json["findings"].as_array().expect("staged findings");
    assert_eq!(staged_findings.len(), 1);
    assert_eq!(staged_findings[0]["rule_id"], "secrets.stripe.secret-key");
}

#[test]
fn real_gitleaks_self_scans_workspace_crates_with_zero_false_positives() {
    if std::env::var("EPHOR_RUN_REAL_ENGINES").as_deref() != Ok("1") {
        return;
    }

    let source_snapshot = TempDirGuard::new("ephor-gitleaks-source-self-scan");
    let isolated_crates_dir = source_snapshot.path().join("crates");
    copy_source_tree(&workspace_root().join("crates"), &isolated_crates_dir);
    let output = run_ephor_secrets_scan(&isolated_crates_dir, "json", &[]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "self-scan of crates/ found false positives or raw secret literals:\nstdout={stdout}\nstderr={stderr}"
    );
}
