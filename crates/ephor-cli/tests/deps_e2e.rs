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
    assert_eq!(
        lines,
        [
            "app@0.1.0 (workspace)",
            "└── direct@1.0.0",
            "    ├── private-lib@2.0.0 (private: crates.acme.corp)",
            "    │   └── shared@1.2.3",
            "    └── shared@1.2.3",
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
            "shared@1.2.3",
            "├── direct@1.0.0 (direct)",
            "│   └── app@0.1.0 (workspace)",
            "└── private-lib@2.0.0 (private: crates.acme.corp)",
            "    └── direct@1.0.0 (direct) (*)",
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
