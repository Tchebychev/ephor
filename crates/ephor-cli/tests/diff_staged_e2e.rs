use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ephor_core::git::{read_file_at_ref, resolve_diff_scope};
use ephor_core::scanner::ScanMode;
use ephor_engines::sast::opengrep::{filter_findings_by_diff_scope, parse_opengrep_json};
use ephor_engines::sca::osv::{filter_new_sca_findings, parse_osv_json};
use serde_json::Value;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

const BASE_APP_JS: &str = concat!(
    "// Legacy module with an untouched finding on line 2\n",
    "function legacyEval(expr) { return eval(expr); }\n",
    "\n",
    "function helperOne(x) {\n",
    "  return x + 1;\n",
    "}\n",
    "\n",
    "function helperTwo(x) {\n",
    "  return x + 2;\n",
    "}\n",
    "\n",
    "function helperThree(x) {\n",
    "  return x + 3;\n",
    "}\n",
    "\n",
    "function renderSafe(el, txt) {\n",
    "  el.textContent = txt;\n",
    "}\n",
    "\n",
    "module.exports = { legacyEval, helperOne, helperTwo, helperThree, renderSafe };\n",
);

const PR_APP_JS: &str = concat!(
    "// Legacy module with an untouched finding on line 2\n",
    "function legacyEval(expr) { return eval(expr); }\n",
    "\n",
    "function helperOne(x) {\n",
    "  return x + 1;\n",
    "}\n",
    "\n",
    "function helperTwo(x) {\n",
    "  return x + 2;\n",
    "}\n",
    "\n",
    "function helperThree(x) {\n",
    "  return x + 3;\n",
    "}\n",
    "\n",
    "function renderSafe(el, txt) {\n",
    "  const html = txt;\n",
    "  el.innerHTML = html;\n",
    "}\n",
    "\n",
    "module.exports = { legacyEval, helperOne, helperTwo, helperThree, renderSafe };\n",
);

const BASE_PACKAGE_LOCK: &str = r#"{
  "name": "ephor-diff-sca-fixture",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "ephor-diff-sca-fixture",
      "version": "1.0.0",
      "dependencies": {
        "lodash": "4.17.15"
      }
    },
    "node_modules/lodash": {
      "version": "4.17.15",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"
    }
  }
}
"#;

const PR_PACKAGE_LOCK: &str = r#"{
  "name": "ephor-diff-sca-fixture",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "ephor-diff-sca-fixture",
      "version": "1.0.0",
      "dependencies": {
        "lodash": "4.17.15",
        "minimist": "1.2.5"
      }
    },
    "node_modules/lodash": {
      "version": "4.17.15",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"
    },
    "node_modules/minimist": {
      "version": "1.2.5",
      "resolved": "https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz"
    }
  }
}
"#;

const SYNTH_SAST_JSON: &str = r#"{
  "results": [
    {
      "check_id": "sast.js.no-eval",
      "path": "src/app.js",
      "start": { "line": 2, "col": 29 },
      "end": { "line": 2, "col": 39 },
      "extra": {
        "message": "Avoid eval() on untrusted input.",
        "severity": "ERROR",
        "lines": "function legacyEval(expr) { return eval(expr); }"
      }
    },
    {
      "check_id": "sast.js.no-eval",
      "path": "src/app.js",
      "start": { "line": 15, "col": 3 },
      "end": { "line": 15, "col": 18 },
      "extra": {
        "message": "Avoid eval() on untrusted input.",
        "severity": "ERROR",
        "lines": "  return eval(v);"
      }
    }
  ]
}"#;

const SYNTH_BASE_OSV_JSON: &str = r#"{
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
              "database_specific": { "severity": "HIGH" }
            }
          ]
        }
      ]
    }
  ]
}"#;

const SYNTH_PR_OSV_JSON: &str = r#"{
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
              "database_specific": { "severity": "HIGH" }
            }
          ]
        },
        {
          "package": { "name": "minimist", "version": "1.2.5", "ecosystem": "npm" },
          "vulnerabilities": [
            {
              "id": "GHSA-xvch-5gv4-984h",
              "aliases": ["CVE-2021-44906"],
              "summary": "Prototype Pollution in minimist",
              "database_specific": { "severity": "CRITICAL" }
            }
          ]
        }
      ]
    }
  ]
}"#;

#[derive(Debug)]
struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let name = format!("{prefix}-{pid}-{seq}-{nonce}");
        let path = std::env::temp_dir().join(name);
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

fn run_git(repo: &Path, args: &[&str]) {
    let output = Command::new("git")
        .current_dir(repo)
        .args(args)
        .output()
        .expect("invoke git");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "git {args:?} failed: {stderr}");
}

fn init_temp_git_repo(prefix: &str) -> TempDirGuard {
    let repo = TempDirGuard::new(prefix);
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["symbolic-ref", "HEAD", "refs/heads/main"]);
    run_git(repo.path(), &["config", "user.name", "Ephor Test"]);
    run_git(repo.path(), &["config", "user.email", "test@ephor.local"]);
    run_git(repo.path(), &["config", "commit.gpgsign", "false"]);
    run_git(repo.path(), &["config", "core.autocrlf", "false"]);
    repo
}

fn write_repo_file(repo: &Path, rel_path: &str, content: &str) {
    let full = repo.join(rel_path);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(full, content).expect("write repo file");
}

fn workspace_rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("rules")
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

fn run_ephor_scan(target: &Path, extra_args: &[&str]) -> Output {
    let bin = env!("CARGO_BIN_EXE_ephor");
    let rules_dir = workspace_rules_dir();
    Command::new(bin)
        .arg("scan")
        .arg(target)
        .args(extra_args)
        .args(["--offline", "--format", "json"])
        .env("EPHOR_RULES_DIR", rules_dir)
        .output()
        .expect("execute ephor scan")
}

fn seed_base_commit(repo: &Path) {
    write_repo_file(repo, "src/app.js", BASE_APP_JS);
    write_repo_file(repo, "package-lock.json", BASE_PACKAGE_LOCK);
    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-m", "chore: initial main commit"]);
}

#[test]
fn resolve_diff_scope_tracks_hunks_lockfiles_and_range_across_multi_commit_branch() {
    let repo = init_temp_git_repo("ephor-diff-scope");
    seed_base_commit(repo.path());

    run_git(repo.path(), &["checkout", "-b", "feat/pr-branch"]);
    write_repo_file(repo.path(), "src/app.js", PR_APP_JS);
    write_repo_file(repo.path(), "package-lock.json", PR_PACKAGE_LOCK);
    write_repo_file(repo.path(), "deploy/temp.env", "TEMP=1\n");
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "feat: add changes"]);

    run_git(repo.path(), &["rm", "deploy/temp.env"]);
    run_git(repo.path(), &["commit", "-m", "chore: remove temp env"]);

    let mode = ScanMode::Diff {
        base_ref: "main".to_string(),
    };
    let scope = resolve_diff_scope(repo.path(), &mode)
        .expect("resolve diff scope")
        .expect("diff mode yields Some");

    assert!(!scope.staged);
    assert_eq!(scope.base_ref.as_deref(), Some("main"));
    assert_eq!(scope.git_range.as_deref(), Some("main..HEAD"));
    assert!(scope.lockfiles_changed);
    assert_eq!(
        scope.changed_lockfiles,
        vec!["package-lock.json".to_string()]
    );
    assert!(scope.changed_files.contains(&"src/app.js".to_string()));
    assert!(!scope.changed_files.contains(&"deploy/temp.env".to_string()));

    assert!(!scope.overlaps_changed_lines("src/app.js", 2, Some(2)));
    assert!(scope.overlaps_changed_lines("src/app.js", 18, Some(18)));

    let base_lock = read_file_at_ref(repo.path(), "main", "package-lock.json")
        .expect("read base lockfile")
        .expect("lockfile existed on main");
    let base_text = String::from_utf8(base_lock).expect("utf-8 lockfile");
    assert!(base_text.contains("lodash"));
    assert!(!base_text.contains("minimist"));

    let missing = read_file_at_ref(repo.path(), "main", "does-not-exist.lock")
        .expect("missing file at ref must not error");
    assert_eq!(missing, None);
}

#[test]
fn resolve_diff_scope_staged_handles_unborn_head_and_ignores_unstaged_files() {
    let repo = init_temp_git_repo("ephor-staged-scope");
    write_repo_file(repo.path(), "src/app.js", BASE_APP_JS);
    write_repo_file(repo.path(), "src/unstaged.js", "eval(ignored);\n");
    run_git(repo.path(), &["add", "src/app.js"]);

    let unborn = resolve_diff_scope(repo.path(), &ScanMode::Staged)
        .expect("resolve unborn staged scope")
        .expect("staged yields Some");
    assert!(unborn.staged);
    assert_eq!(unborn.base_ref, None);
    assert_eq!(unborn.git_range, None);
    assert!(!unborn.lockfiles_changed);
    assert_eq!(unborn.changed_files, vec!["src/app.js".to_string()]);
    assert!(unborn.overlaps_changed_lines("src/app.js", 2, Some(2)));
    assert!(!unborn.overlaps_changed_lines("src/unstaged.js", 1, Some(1)));

    run_git(repo.path(), &["commit", "-m", "chore: initial commit"]);

    write_repo_file(repo.path(), "src/app.js", PR_APP_JS);
    write_repo_file(repo.path(), "package-lock.json", PR_PACKAGE_LOCK);
    run_git(repo.path(), &["add", "src/app.js"]);

    let staged = resolve_diff_scope(repo.path(), &ScanMode::Staged)
        .expect("resolve staged scope")
        .expect("staged yields Some");
    assert!(staged.staged);
    assert_eq!(staged.base_ref.as_deref(), Some("HEAD"));
    assert!(!staged.lockfiles_changed);
    assert_eq!(staged.changed_lockfiles, Vec::<String>::new());
    assert_eq!(staged.changed_files, vec!["src/app.js".to_string()]);
    assert!(!staged.overlaps_changed_lines("src/app.js", 2, Some(2)));
    assert!(staged.overlaps_changed_lines("src/app.js", 18, Some(18)));
}

#[test]
fn sast_hunk_filtering_and_sca_delta_filtering_align_with_git_diff_scope() {
    let repo = init_temp_git_repo("ephor-offline-filters");
    seed_base_commit(repo.path());

    run_git(repo.path(), &["checkout", "-b", "feat/hunk-and-delta"]);
    let line_15_change = concat!(
        "// Legacy module with an untouched finding on line 2\n",
        "function legacyEval(expr) { return eval(expr); }\n",
        "\n",
        "function helperOne(x) {\n",
        "  return x + 1;\n",
        "}\n",
        "\n",
        "function helperTwo(x) {\n",
        "  return x + 2;\n",
        "}\n",
        "\n",
        "function helperThree(x) {\n",
        "  return x + 3;\n",
        "}\n",
        "function addedEval(v) { return eval(v); }\n",
        "function renderSafe(el, txt) {\n",
        "  el.textContent = txt;\n",
        "}\n",
        "\n",
        "module.exports = { legacyEval, helperOne, helperTwo, helperThree, renderSafe };\n",
    );
    write_repo_file(repo.path(), "src/app.js", line_15_change);
    write_repo_file(repo.path(), "package-lock.json", PR_PACKAGE_LOCK);
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "feat: line 15 and minimist"]);

    let mode = ScanMode::Diff {
        base_ref: "main".to_string(),
    };
    let scope = resolve_diff_scope(repo.path(), &mode)
        .expect("resolve diff scope")
        .expect("diff scope");

    let all_sast = parse_opengrep_json(SYNTH_SAST_JSON).expect("parse SAST");
    let filtered_sast = filter_findings_by_diff_scope(all_sast, &scope);
    assert_eq!(filtered_sast.len(), 1);
    assert_eq!(filtered_sast[0].location.start_line, 15);

    let base_sca = parse_osv_json(SYNTH_BASE_OSV_JSON).expect("parse base SCA");
    let pr_sca = parse_osv_json(SYNTH_PR_OSV_JSON).expect("parse PR SCA");
    let new_sca = filter_new_sca_findings(pr_sca, &base_sca);
    assert_eq!(new_sca.len(), 1);
    assert_eq!(new_sca[0].rule_id, "GHSA-xvch-5gv4-984h");
    let pkg = new_sca[0].metadata.get("package").map(String::as_str);
    assert_eq!(pkg, Some("minimist"));
}

fn find_outcome<'a>(doc: &'a Value, engine: &str) -> &'a Value {
    let outcomes = doc["outcomes"].as_array().expect("outcomes array");
    outcomes
        .iter()
        .find(|item| item["engine"] == engine)
        .expect("expected engine outcome")
}

fn findings_by_pillar<'a>(doc: &'a Value, pillar: &str) -> Vec<&'a Value> {
    let findings = doc["findings"].as_array().expect("findings array");
    let mut matched = Vec::new();
    for finding in findings {
        if finding["pillar"] == pillar {
            matched.push(finding);
        }
    }
    matched
}

fn has_package(findings: &[&Value], package: &str) -> bool {
    for finding in findings {
        if finding["metadata"]["package"] == package {
            return true;
        }
    }
    false
}

fn assert_diff_all_pillars_report(doc: &Value, deleted_secret: &str, stdout: &str, stderr: &str) {
    assert!(!stdout.contains(deleted_secret));
    assert!(!stderr.contains(deleted_secret));
    assert_eq!(doc["summary"]["engines_failed"], 0);
    assert_eq!(doc["summary"]["engines_succeeded"], 3);
    assert_eq!(doc["summary"]["engines_skipped"], 0);

    let sast = findings_by_pillar(doc, "sast");
    assert_eq!(
        sast.len(),
        1,
        "expected only new line-18 SAST finding: {sast:?}"
    );
    assert_eq!(sast[0]["rule_id"], "sast.js.xss-innerhtml");
    assert_eq!(sast[0]["location"]["start_line"], 18);

    let secrets = findings_by_pillar(doc, "secrets");
    assert_ne!(secrets.as_slice(), &[] as &[&Value]);
    let caught_deleted = secrets.iter().any(|f| {
        let commit = f["metadata"]["commit"].as_str();
        let has_commit = commit.is_some_and(|c| !c.is_empty());
        f["rule_id"] == "secrets.aws.access-key-id"
            && f["location"]["file"] == "deploy/temp.env"
            && has_commit
    });
    assert!(
        caught_deleted,
        "expected deleted commit secret: {secrets:?}"
    );

    let sca = findings_by_pillar(doc, "sca");
    assert_ne!(sca.as_slice(), &[] as &[&Value]);
    assert!(has_package(&sca, "minimist"));
    assert!(!has_package(&sca, "lodash"));
}

#[test]
fn real_engines_diff_mode_enforces_pillar_semantics_end_to_end() {
    if std::env::var("EPHOR_RUN_REAL_ENGINES").is_err() {
        return;
    }

    let repo = init_temp_git_repo("ephor-real-diff-e2e");
    seed_base_commit(repo.path());

    let deleted_secret = synth_aws_key("P9Q8R7S6T5U4V3W2");
    run_git(repo.path(), &["checkout", "-b", "feat/all-pillars"]);
    write_repo_file(repo.path(), "src/app.js", PR_APP_JS);
    write_repo_file(repo.path(), "package-lock.json", PR_PACKAGE_LOCK);
    let secret_body = format!("AWS_ACCESS_KEY_ID={deleted_secret}\n");
    write_repo_file(repo.path(), "deploy/temp.env", &secret_body);
    run_git(repo.path(), &["add", "."]);
    run_git(
        repo.path(),
        &["commit", "-m", "feat: add code, dep, and secret"],
    );

    run_git(repo.path(), &["rm", "deploy/temp.env"]);
    run_git(repo.path(), &["commit", "-m", "chore: delete secret file"]);

    let diff_out = run_ephor_scan(repo.path(), &["--diff", "main"]);
    let stdout = String::from_utf8_lossy(&diff_out.stdout);
    let stderr = String::from_utf8_lossy(&diff_out.stderr);
    assert_eq!(
        diff_out.status.code(),
        Some(1),
        "expected exit 1 for --diff main\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let doc: Value = serde_json::from_str(&stdout).expect("valid diff JSON");
    assert_diff_all_pillars_report(&doc, &deleted_secret, &stdout, &stderr);

    run_git(repo.path(), &["checkout", "main"]);
    run_git(repo.path(), &["checkout", "-b", "feat/code-only"]);
    write_repo_file(repo.path(), "src/app.js", PR_APP_JS);
    run_git(repo.path(), &["add", "src/app.js"]);
    run_git(
        repo.path(),
        &["commit", "-m", "feat: code change without lockfile"],
    );

    let code_only_out = run_ephor_scan(repo.path(), &["--diff", "main"]);
    let code_stdout = String::from_utf8_lossy(&code_only_out.stdout);
    let code_stderr = String::from_utf8_lossy(&code_only_out.stderr);
    assert_eq!(
        code_only_out.status.code(),
        Some(1),
        "expected exit 1 on code-only branch\nstdout:\n{code_stdout}\nstderr:\n{code_stderr}"
    );
    let code_doc: Value = serde_json::from_str(&code_stdout).expect("valid code-only JSON");
    assert_eq!(code_doc["summary"]["engines_failed"], 0);
    assert_eq!(code_doc["summary"]["engines_skipped"], 1);
    let osv_outcome = find_outcome(&code_doc, "osv-scanner");
    assert_eq!(osv_outcome["status"]["state"], "skipped");
    let code_sca = findings_by_pillar(&code_doc, "sca");
    assert_eq!(code_sca, Vec::<&Value>::new());
    let code_sast = findings_by_pillar(&code_doc, "sast");
    assert_eq!(code_sast.len(), 1);
    assert_eq!(code_sast[0]["rule_id"], "sast.js.xss-innerhtml");
}

#[test]
fn real_engines_staged_mode_catches_staged_only_and_ignores_unstaged() {
    if std::env::var("EPHOR_RUN_REAL_ENGINES").is_err() {
        return;
    }

    let repo = init_temp_git_repo("ephor-real-staged-e2e");
    seed_base_commit(repo.path());

    let staged_secret = synth_github_pat("B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9");
    let unstaged_secret = synth_aws_key("K1L2M3N4P5Q6R7S8");

    write_repo_file(repo.path(), "src/app.js", PR_APP_JS);
    let staged_env = format!("GITHUB_TOKEN={staged_secret}\n");
    write_repo_file(repo.path(), "config/staged.env", &staged_env);
    run_git(repo.path(), &["add", "src/app.js", "config/staged.env"]);

    write_repo_file(repo.path(), "src/unstaged.js", "eval(unstagedInput);\n");
    let unstaged_env = format!("AWS_ACCESS_KEY_ID={unstaged_secret}\n");
    write_repo_file(repo.path(), "config/unstaged.env", &unstaged_env);

    let staged_out = run_ephor_scan(repo.path(), &["--staged"]);
    let stdout = String::from_utf8_lossy(&staged_out.stdout);
    let stderr = String::from_utf8_lossy(&staged_out.stderr);
    assert_eq!(
        staged_out.status.code(),
        Some(1),
        "expected exit 1 for --staged\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    for raw in [&staged_secret, &unstaged_secret] {
        assert!(!stdout.contains(raw));
        assert!(!stderr.contains(raw));
    }

    let doc: Value = serde_json::from_str(&stdout).expect("valid staged JSON");
    assert_eq!(doc["summary"]["engines_failed"], 0);
    assert_eq!(doc["summary"]["engines_skipped"], 1);
    let osv_outcome = find_outcome(&doc, "osv-scanner");
    assert_eq!(osv_outcome["status"]["state"], "skipped");

    let sast = findings_by_pillar(&doc, "sast");
    assert_eq!(sast.len(), 1, "expected only staged SAST finding: {sast:?}");
    assert_eq!(sast[0]["rule_id"], "sast.js.xss-innerhtml");
    assert_eq!(sast[0]["location"]["file"], "src/app.js");
    assert_eq!(sast[0]["location"]["start_line"], 18);

    let secrets = findings_by_pillar(&doc, "secrets");
    assert_eq!(secrets.len(), 1, "expected only staged secret: {secrets:?}");
    assert_eq!(secrets[0]["rule_id"], "secrets.github.pat");
    assert_eq!(secrets[0]["location"]["file"], "config/staged.env");

    write_repo_file(repo.path(), "package-lock.json", PR_PACKAGE_LOCK);
    run_git(repo.path(), &["add", "package-lock.json"]);

    let sca_out = run_ephor_scan(repo.path(), &["--staged", "--only", "sca"]);
    let sca_stdout = String::from_utf8_lossy(&sca_out.stdout);
    let sca_stderr = String::from_utf8_lossy(&sca_out.stderr);
    assert_eq!(
        sca_out.status.code(),
        Some(1),
        "expected exit 1 for staged SCA\nstdout:\n{sca_stdout}\nstderr:\n{sca_stderr}"
    );
    let sca_doc: Value = serde_json::from_str(&sca_stdout).expect("valid staged SCA JSON");
    assert_eq!(sca_doc["summary"]["engines_failed"], 0);
    let sca_findings = findings_by_pillar(&sca_doc, "sca");
    assert_ne!(sca_findings.as_slice(), &[] as &[&Value]);
    assert!(has_package(&sca_findings, "minimist"));
    assert!(!has_package(&sca_findings, "lodash"));
}
