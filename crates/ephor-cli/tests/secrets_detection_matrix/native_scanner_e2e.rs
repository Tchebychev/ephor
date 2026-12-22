use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::{Command, Output};

use ephor_engines::secrets::native::NATIVE_SECRETS_ENGINE_NAME;
use serde_json::Value;

use crate::cases_false_positives::populate_false_positive_corpus;
use crate::toml_contract::REQUIRED_RULE_IDS;
use crate::{
    assert_no_plaintext_leaked, assert_valid_sha256_hex, build_full_matrix_cases, copy_source_tree,
    init_temp_git_repo, join, run_ephor_secrets_scan, run_git, workspace_root, workspace_rules_dir,
    write_matrix_repo, write_relative_file, TempDirGuard,
};

fn run_native_cli_scan(target: &Path, format: &str, extra_args: &[&str]) -> Output {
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
            "native",
            "--format",
            format,
        ])
        .args(extra_args)
        .env("EPHOR_RULES_DIR", &rules_dir)
        .output()
        .expect("execute ephor scan --secrets-engine native")
}

#[test]
fn native_cli_detects_all_curated_rules_and_variants_without_gitleaks() {
    let cases = build_full_matrix_cases();
    let repo = init_temp_git_repo("ephor-native-cli-155");
    write_matrix_repo(repo.path(), &cases);

    // Run without --secrets-engine and with empty cache to prove native Rust is the default.
    let empty_cache = TempDirGuard::new("ephor-native-empty-cache");
    let bin = env!("CARGO_BIN_EXE_ephor");
    let rules_dir = workspace_rules_dir();
    let json_out = Command::new(bin)
        .arg("scan")
        .arg(repo.path())
        .args(["--only", "secrets", "--offline", "--format", "json"])
        .env("EPHOR_RULES_DIR", &rules_dir)
        .env("EPHOR_CACHE_DIR", empty_cache.path())
        .output()
        .expect("execute default native scan");

    assert_eq!(
        json_out.status.code(),
        Some(1),
        "expected exit code 1; stderr={}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let json_stdout = String::from_utf8_lossy(&json_out.stdout);
    let json_stderr = String::from_utf8_lossy(&json_out.stderr);
    assert_no_plaintext_leaked(&json_stdout, &cases, "native-cli-JSON");
    assert_no_plaintext_leaked(&json_stderr, &cases, "native-cli-stderr");

    let parsed: Value = serde_json::from_str(&json_stdout).expect("parse JSON");
    let findings = parsed["findings"].as_array().expect("findings array");
    let mut actual_pairs: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut detected_rules: BTreeSet<String> = BTreeSet::new();

    for finding in findings {
        assert_eq!(finding["pillar"], "secrets");
        assert_eq!(finding["severity"], "critical");
        assert_eq!(finding["engine"], NATIVE_SECRETS_ENGINE_NAME);
        assert_valid_sha256_hex(finding["fingerprint"].as_str().expect("fingerprint"));
        let snippet = finding["snippet"].as_str().expect("snippet");
        assert!(snippet.contains("REDACTED"));

        let file = finding["location"]["file"]
            .as_str()
            .expect("file")
            .to_string();
        let rule_id = finding["rule_id"].as_str().expect("rule_id").to_string();
        detected_rules.insert(rule_id.clone());
        *actual_pairs.entry((file, rule_id)).or_insert(0) += 1;
    }

    let mut expected_pairs: BTreeMap<(String, String), usize> = BTreeMap::new();
    for case in &cases {
        *expected_pairs
            .entry((case.file.to_string(), case.rule_id.to_string()))
            .or_insert(0) += 1;
    }
    assert_eq!(actual_pairs, expected_pairs);

    let required: BTreeSet<String> = REQUIRED_RULE_IDS.iter().map(|s| (*s).to_string()).collect();
    assert_eq!(detected_rules, required);

    for fmt in ["sarif", "terminal"] {
        let out = run_native_cli_scan(repo.path(), fmt, &[]);
        assert_eq!(out.status.code(), Some(1));
        assert_no_plaintext_leaked(&String::from_utf8_lossy(&out.stdout), &cases, fmt);
    }
}

#[test]
fn native_cli_respects_gitignore_excludes_allowlists_and_binary_skip() {
    let repo = init_temp_git_repo("ephor-native-cli-fp");
    populate_false_positive_corpus(repo.path());

    let ignored_aws = join(&["AK", "IA", "M7X4Q9K2P8R3T5V6"]);
    write_relative_file(repo.path(), ".gitignore", "ignored_dir/\n");
    write_relative_file(
        repo.path(),
        "ignored_dir/local.env",
        &format!("AWS_ACCESS_KEY_ID={ignored_aws}\n"),
    );
    write_relative_file(
        repo.path(),
        "generated/auto.env",
        &format!("AWS_ACCESS_KEY_ID={ignored_aws}\n"),
    );
    write_relative_file(
        repo.path(),
        "ephor.toml",
        "version = 1\n[scan]\nexclude = [\"generated/**\"]\n[engines.secrets]\nprovider = \"native\"\nconfig = \"builtin:default\"\n",
    );
    std::fs::write(
        repo.path().join("blob.dat"),
        format!("BIN\0AWS_ACCESS_KEY_ID={ignored_aws}\n"),
    )
    .expect("write binary file");

    run_git(repo.path(), &["add", "."]);
    run_git(
        repo.path(),
        &["commit", "-m", "add fp and ignored fixtures"],
    );

    // Run without --secrets-engine flag to verify `ephor.toml` provider = "native" selection too!
    let bin = env!("CARGO_BIN_EXE_ephor");
    let rules_dir = workspace_rules_dir();
    let out = Command::new(bin)
        .arg("scan")
        .arg(repo.path())
        .args(["--only", "secrets", "--offline", "--format", "json"])
        .env("EPHOR_RULES_DIR", &rules_dir)
        .output()
        .expect("execute ephor via ephor.toml provider = native");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "native FP/exclude scan failed:\nstdout={stdout}\nstderr={stderr}"
    );
    let doc: Value = serde_json::from_str(&stdout).expect("parse JSON");
    assert_eq!(doc["outcomes"][0]["engine"], NATIVE_SECRETS_ENGINE_NAME);
    assert_eq!(doc["findings"].as_array().expect("findings").len(), 0);
}

#[test]
fn native_cli_scans_full_history_pr_diff_and_staged_modes() {
    let repo = init_temp_git_repo("ephor-native-cli-git-modes");
    let base_aws = join(&["AK", "IA", "M7X4Q9K2P8R3T5V6"]);
    let pr_npm = join(&["npm", "_", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9n"]);
    let staged_stripe = join(&["sk_", "live_", "51K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR"]);
    let unstaged_groq = join(&[
        "gsk",
        "_",
        "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT4uV7wX0yZ",
    ]);

    write_relative_file(
        repo.path(),
        "base/old.env",
        &format!("AWS_ACCESS_KEY_ID={base_aws}\n"),
    );
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "base commit"]);
    let base_sha = run_git(repo.path(), &["rev-parse", "HEAD"]);

    // PR commit 1 introduces npm secret, PR commit 2 deletes it.
    write_relative_file(
        repo.path(),
        "deploy/pr.env",
        &format!("NPM_TOKEN={pr_npm}\n"),
    );
    run_git(repo.path(), &["add", "deploy/pr.env"]);
    run_git(repo.path(), &["commit", "-m", "pr commit 1: add npm token"]);
    let pr_sha = run_git(repo.path(), &["rev-parse", "HEAD"]);

    run_git(repo.path(), &["rm", "deploy/pr.env"]);
    run_git(repo.path(), &["commit", "-m", "pr commit 2: delete npm"]);

    // Full mode catches BOTH base_sha and deleted pr_sha secrets.
    let full_out = run_native_cli_scan(repo.path(), "json", &[]);
    assert_eq!(full_out.status.code(), Some(1));
    let full_stdout = String::from_utf8_lossy(&full_out.stdout);
    assert!(!full_stdout.contains(&base_aws));
    assert!(!full_stdout.contains(&pr_npm));
    let full_doc: Value = serde_json::from_str(&full_stdout).expect("parse full JSON");
    let full_commits: BTreeSet<&str> = full_doc["findings"]
        .as_array()
        .expect("full findings")
        .iter()
        .filter_map(|f| f["metadata"]["commit"].as_str())
        .collect();
    assert!(full_commits.contains(base_sha.as_str()));
    assert!(full_commits.contains(pr_sha.as_str()));

    // Diff mode relative to base_sha catches ONLY the intermediate PR secret, not base_sha.
    let diff_out = run_native_cli_scan(repo.path(), "json", &["--diff", &base_sha]);
    assert_eq!(diff_out.status.code(), Some(1));
    let diff_doc: Value = serde_json::from_slice(&diff_out.stdout).expect("parse diff JSON");
    let diff_findings = diff_doc["findings"].as_array().expect("diff findings");
    assert_eq!(diff_findings.len(), 1);
    assert_eq!(diff_findings[0]["rule_id"], "secrets.npm.access-token");
    assert_eq!(diff_findings[0]["metadata"]["commit"], pr_sha);

    // Staged mode catches ONLY the staged Stripe secret, ignoring unstaged Groq secret.
    write_relative_file(
        repo.path(),
        "deploy/staged.env",
        &format!("STRIPE_SECRET_KEY={staged_stripe}\n"),
    );
    run_git(repo.path(), &["add", "deploy/staged.env"]);
    write_relative_file(
        repo.path(),
        "deploy/unstaged.env",
        &format!("GROQ_API_KEY={unstaged_groq}\n"),
    );

    let staged_out = run_native_cli_scan(repo.path(), "json", &["--staged"]);
    assert_eq!(staged_out.status.code(), Some(1));
    let staged_stdout = String::from_utf8_lossy(&staged_out.stdout);
    assert!(!staged_stdout.contains(&staged_stripe));
    let staged_doc: Value = serde_json::from_str(&staged_stdout).expect("parse staged JSON");
    let staged_findings = staged_doc["findings"].as_array().expect("staged findings");
    assert_eq!(staged_findings.len(), 1);
    assert_eq!(staged_findings[0]["rule_id"], "secrets.stripe.secret-key");
}

#[test]
fn native_cli_baseline_and_self_scan_of_crates_succeed() {
    let repo = TempDirGuard::new("ephor-native-cli-baseline");
    let aws_key = join(&["AK", "IA", "M7X4Q9K2P8R3T5V6"]);
    write_relative_file(
        repo.path(),
        "ephor.toml",
        "version = 1\n[scan]\npillars = [\"secrets\"]\n",
    );
    write_relative_file(
        repo.path(),
        "app.env",
        &format!("AWS_ACCESS_KEY_ID={aws_key}\n"),
    );
    let baseline_path = repo.path().join(".ephor-baseline.json");

    let bin = env!("CARGO_BIN_EXE_ephor");
    let rules_dir = workspace_rules_dir();
    let update = Command::new(bin)
        .args([
            "baseline",
            "update",
            repo.path().to_str().expect("utf8 path"),
            "-o",
            baseline_path.to_str().expect("utf8 baseline"),
            "--secrets-engine",
            "native",
        ])
        .env("EPHOR_RULES_DIR", &rules_dir)
        .output()
        .expect("baseline update");
    assert!(
        update.status.success(),
        "baseline update failed: {}",
        String::from_utf8_lossy(&update.stderr)
    );

    let after = run_native_cli_scan(
        repo.path(),
        "json",
        &["--baseline", baseline_path.to_str().expect("utf8 baseline")],
    );
    assert_eq!(after.status.code(), Some(0));

    // Keep this source-only check outside the parent Git repository; history scanning is covered separately.
    let source_snapshot = TempDirGuard::new("ephor-cli-source-self-scan");
    let isolated_crates_dir = source_snapshot.path().join("crates");
    copy_source_tree(&workspace_root().join("crates"), &isolated_crates_dir);
    let self_scan = run_native_cli_scan(&isolated_crates_dir, "json", &[]);
    let self_stdout = String::from_utf8_lossy(&self_scan.stdout);
    let self_stderr = String::from_utf8_lossy(&self_scan.stderr);
    assert_eq!(
        self_scan.status.code(),
        Some(0),
        "native CLI self-scan of crates/ failed:\nstdout={self_stdout}\nstderr={self_stderr}"
    );
}

#[test]
fn native_cli_matches_real_gitleaks_cli_across_working_tree_and_git_history() {
    if std::env::var("EPHOR_RUN_REAL_ENGINES").as_deref() != Ok("1") {
        return;
    }

    let repo = init_temp_git_repo("ephor-native-vs-gitleaks-cli");
    let hist_aws = join(&["AK", "IA", "M7X4Q9K2P8R3T5V6"]);
    let live_gh = join(&["gh", "p_", "9a8B7c6D5e4F3g2H1i0J9k8L7m6N5o0HdpIZ"]);

    write_relative_file(
        repo.path(),
        "legacy.env",
        &format!("AWS_ACCESS_KEY_ID={hist_aws}\n"),
    );
    run_git(repo.path(), &["add", "legacy.env"]);
    run_git(repo.path(), &["commit", "-m", "add legacy key"]);
    run_git(repo.path(), &["rm", "legacy.env"]);
    run_git(repo.path(), &["commit", "-m", "delete legacy key"]);

    write_relative_file(
        repo.path(),
        "runtime.env",
        &format!("GITHUB_TOKEN={live_gh}\n"),
    );

    let gitleaks_out = run_ephor_secrets_scan(repo.path(), "json", &[]);
    let native_out = run_native_cli_scan(repo.path(), "json", &[]);
    assert_eq!(gitleaks_out.status.code(), Some(1));
    assert_eq!(native_out.status.code(), Some(1));

    let gitleaks_doc: Value = serde_json::from_slice(&gitleaks_out.stdout).expect("gitleaks JSON");
    let native_doc: Value = serde_json::from_slice(&native_out.stdout).expect("native JSON");

    let extract_fps = |doc: &Value| -> BTreeSet<(String, String, String)> {
        doc["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .map(|f| {
                (
                    f["location"]["file"].as_str().expect("file").to_string(),
                    f["rule_id"].as_str().expect("rule").to_string(),
                    f["fingerprint"].as_str().expect("fp").to_string(),
                )
            })
            .collect()
    };

    assert_eq!(
        extract_fps(&native_doc),
        extract_fps(&gitleaks_doc),
        "native CLI and Gitleaks CLI must match 1-to-1 on working tree + deleted Git history"
    );
}
