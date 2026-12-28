use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

struct Project(PathBuf);

impl Project {
    /// `app` → `direct` → {`private-lib` → `shared`, `shared`}; the private registry URL
    /// carries a token that must never be printed.
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("ephor-deps-{label}-{nonce}"));
        fs::create_dir_all(dir.join("cache")).expect("create project");
        fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\ndirect = \"1\"\n",
        )
        .expect("write Cargo.toml");
        let private = concat!("registry+https://build:", "s3cr3t@crates.acme.corp/index");
        let public = "registry+https://github.com/rust-lang/crates.io-index";
        fs::write(
            dir.join("Cargo.lock"),
            format!(
                r#"version = 3

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["direct"]

[[package]]
name = "direct"
version = "1.0.0"
source = "{public}"
dependencies = ["private-lib", "shared"]

[[package]]
name = "private-lib"
version = "2.0.0"
source = "{private}"
dependencies = ["shared"]

[[package]]
name = "shared"
version = "1.2.3"
source = "{public}"
"#
            ),
        )
        .expect("write Cargo.lock");
        Self(dir)
    }

    /// Runs `ephor` without any engine or vulnerability database.
    fn ephor(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ephor"))
            .args(args)
            .arg(&self.0)
            .env("EPHOR_CACHE_DIR", self.0.join("cache"))
            .env("PATH", "")
            .output()
            .expect("run ephor")
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn stdout(output: &Output) -> String {
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(!text.contains("s3cr3t"), "registry token leaked: {text}");
    text
}

#[test]
fn deps_prints_the_tree_and_every_path_to_a_package() {
    let project = Project::new("tree");

    let tree = project.ephor(&["deps"]);
    assert_eq!(tree.status.code(), Some(0));
    let text = stdout(&tree);
    let lines: Vec<&str> = text.lines().skip(1).collect();
    // Without a database, nothing was analyzed.
    assert_eq!(
        lines,
        [
            "app@0.1.0 (workspace)",
            "└── direct@1.0.0 [not analyzed]",
            "    ├── private-lib@2.0.0 (private: crates.acme.corp) [not analyzed]",
            "    │   └── shared@1.2.3 [not analyzed]",
            "    └── shared@1.2.3 [not analyzed]",
        ],
        "{text}"
    );
    assert!(String::from_utf8_lossy(&tree.stderr).contains("vulnerabilities were not checked"));

    let shallow = stdout(&project.ephor(&["deps", "--depth", "1"]));
    assert!(shallow.contains("direct@1.0.0"), "{shallow}");
    assert!(!shallow.contains("shared"), "{shallow}");

    let why = stdout(&project.ephor(&["deps", "--why", "shared@1.2.3"]));
    let lines: Vec<&str> = why.lines().skip(1).collect();
    assert_eq!(
        lines,
        [
            "shared@1.2.3 [not analyzed]",
            "├── direct@1.0.0 (direct) [not analyzed]",
            "│   └── app@0.1.0 (workspace)",
            "└── private-lib@2.0.0 (private: crates.acme.corp) [not analyzed]",
            "    └── direct@1.0.0 (direct) [not analyzed] (*)",
        ],
        "{why}"
    );

    let unknown = project.ephor(&["deps", "--why", "absent"]);
    assert_eq!(unknown.status.code(), Some(2));
}

#[test]
fn deps_emits_json_and_requires_the_database_for_vulnerable_only() {
    let project = Project::new("json");

    let json = project.ephor(&["deps", "--format", "json"]);
    assert_eq!(json.status.code(), Some(0));
    let document: Value = serde_json::from_str(&stdout(&json)).expect("JSON output");
    assert_eq!(document["graphs"][0]["manifest"], "Cargo.lock");
    assert_eq!(document["graphs"][0]["completeness"], "complete");
    assert_eq!(
        document["graphs"][0]["packages"].as_array().map(Vec::len),
        Some(4)
    );
    assert_eq!(document["vulnerability_scan"]["status"], "unavailable");

    let vulnerable = project.ephor(&["deps", "--vulnerable"]);
    assert_eq!(vulnerable.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&vulnerable.stderr).contains("ephor update"));
}

#[test]
fn deps_applies_sca_only_exclusions_to_manifest_discovery() {
    let project = Project::new("sca-excludes");
    let fixture_dir = project.0.join("tests/fixtures");
    fs::create_dir_all(&fixture_dir).expect("create fixture directory");
    let lockfile = fs::read(project.0.join("Cargo.lock")).expect("read root Cargo.lock");
    fs::write(fixture_dir.join("Cargo.lock"), lockfile).expect("write fixture Cargo.lock");
    fs::write(
        project.0.join("ephor.toml"),
        r#"
version = 1

[engines.sca]
exclude = ["**/tests/fixtures/**"]
"#,
    )
    .expect("write SCA exclusion configuration");

    let output = project.ephor(&["deps", "--format", "json"]);
    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
    let document: Value = serde_json::from_str(&stdout(&output)).expect("dependency JSON");
    let graphs = document["graphs"].as_array().expect("dependency graphs");

    assert_eq!(graphs.len(), 1);
    assert_eq!(graphs[0]["manifest"], "Cargo.lock");
}

#[test]
fn deps_vulnerable_keeps_only_the_paths_to_vulnerable_packages() {
    if std::env::var_os("EPHOR_RUN_REAL_ENGINES").is_none() {
        return;
    }
    let project = Project::new("vulnerable");
    let registry = "registry+https://github.com/rust-lang/crates.io-index";
    let package = |name: &str, version: &str, dependency: &str| {
        format!(
            "[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = \"{registry}\"\n\
             dependencies = [{dependency}]\n\n"
        )
    };
    let lockfile = format!(
        "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\
         dependencies = [\"ephor-clean-fixture\", \"ephor-wrapper-fixture\"]\n\n{}{}{}",
        package("ephor-clean-fixture", "1.0.0", ""),
        package("ephor-wrapper-fixture", "1.0.0", "\"regex\""),
        package("regex", "1.5.4", ""),
    );
    fs::write(project.0.join("Cargo.lock"), lockfile).expect("write Cargo.lock");

    let output = Command::new(env!("CARGO_BIN_EXE_ephor"))
        .args(["deps", "--vulnerable"])
        .arg(&project.0)
        .output()
        .expect("run ephor");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    let text = stdout(&output);
    let lines: Vec<&str> = text.lines().skip(1).collect();
    assert_eq!(
        lines[..2],
        ["app@0.1.0 (workspace)", "└── ephor-wrapper-fixture@1.0.0"],
        "{text}"
    );
    assert!(
        lines[2].starts_with("    └── regex@1.5.4 VULNERABLE: "),
        "{text}"
    );
    assert_eq!(lines.len(), 3, "{text}");
}

#[test]
fn scan_reports_carry_the_dependency_graphs() {
    let project = Project::new("scan");

    let scan = project.ephor(&[
        "scan",
        "--only",
        "sca",
        "--allow-partial",
        "--format",
        "json",
    ]);
    assert_eq!(scan.status.code(), Some(0));
    let report: Value = serde_json::from_str(&stdout(&scan)).expect("JSON report");
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["dependency_graphs"][0]["ecosystem"], "crates.io");

    let secrets = project.ephor(&["scan", "--only", "secrets", "--format", "json"]);
    let report: Value = serde_json::from_str(&stdout(&secrets)).expect("JSON report");
    assert!(report.get("dependency_graphs").is_none());
}
