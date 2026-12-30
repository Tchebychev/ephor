#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// RAII temporary directory guard guaranteed to generate unique names across threads/processes
/// (even on platforms with coarse `SystemTime` granularity) and clean up automatically on drop.
#[derive(Debug)]
pub struct TempDirGuard(PathBuf);

impl TempDirGuard {
    pub fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!("{prefix}-{pid}-{seq}-{nonce}"));
        fs::create_dir(&path).expect("create unique temp dir");
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Returns the Cargo workspace root directory (two levels above `crates/ephor-cli`).
pub fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("ephor-cli crate sits two levels below workspace root")
        .to_path_buf()
}

/// Returns `<workspace_root>/rules`.
pub fn workspace_rules_dir() -> PathBuf {
    workspace_root().join("rules")
}

/// Returns `true` only when `EPHOR_RUN_REAL_ENGINES` is explicitly enabled (`1`, `true`, or `yes`).
pub fn real_engines_enabled() -> bool {
    std::env::var("EPHOR_RUN_REAL_ENGINES").is_ok_and(|val| {
        matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    })
}

/// Runs `git` inside `repo`, asserting exit status 0 and returning trimmed stdout.
pub fn run_git(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(repo)
        .args(args)
        .output()
        .expect("invoke git");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "git {args:?} failed: {stderr}");
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// Creates a fresh temporary Git repository with deterministic `main` branch and LF line endings.
pub fn init_git_repo(prefix: &str) -> TempDirGuard {
    let repo = TempDirGuard::new(prefix);
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["symbolic-ref", "HEAD", "refs/heads/main"]);
    run_git(repo.path(), &["config", "user.name", "Ephor Test"]);
    run_git(repo.path(), &["config", "user.email", "test@ephor.local"]);
    run_git(repo.path(), &["config", "commit.gpgsign", "false"]);
    run_git(repo.path(), &["config", "core.autocrlf", "false"]);
    repo
}

/// Dynamically assembles a synthetic AWS-shaped Access Key ID without literal credentials in source.
pub fn synth_aws_key(tail: &str) -> String {
    let prefix = "AK";
    let head = "IA";
    format!("{prefix}{head}{tail}")
}

/// Dynamically assembles a synthetic GitHub PAT without literal credentials in source.
pub fn synth_github_pat(body: &str) -> String {
    let prefix = "gh";
    let kind = "p_";
    format!("{prefix}{kind}{body}")
}

/// Parses UTF-8 JSON from command stdout, printing both stdout and stderr on failure.
pub fn parse_stdout_json(output: &Output) -> Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!("expected valid JSON ({err})\nstdout:\n{stdout}\nstderr:\n{stderr}")
    })
}
