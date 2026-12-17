use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use ephor_core::model::{Finding, Pillar, Severity};
use ephor_engines::sca::osv::parse_osv_json;
use serde_json::Value;

const MATRIX_OSV_SAMPLE_JSON: &str = r#"{
  "results": [
    {
      "source": { "path": "tests/fixtures/sca/matrix/vulnerable/npm-multi/package-lock.json" },
      "packages": [
        {
          "package": { "name": "lodash", "version": "4.17.15", "ecosystem": "npm" },
          "vulnerabilities": [
            {
              "id": "GHSA-p6mc-m468-83gw",
              "aliases": ["CVE-2020-8203"],
              "summary": "Prototype Pollution in lodash",
              "database_specific": { "severity": "HIGH" },
              "affected": [
                {
                  "package": { "name": "lodash", "ecosystem": "npm" },
                  "ranges": [{ "events": [{ "introduced": "3.7.0" }, { "fixed": "4.17.19" }] }]
                }
              ]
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
              "database_specific": { "severity": "CRITICAL" },
              "affected": [
                {
                  "package": { "name": "minimist", "ecosystem": "npm" },
                  "ranges": [{ "events": [{ "introduced": "1.0.0" }, { "fixed": "1.2.6" }] }]
                }
              ]
            }
          ]
        }
      ]
    },
    {
      "source": { "path": "tests/fixtures/sca/matrix/vulnerable/yarn/yarn.lock" },
      "packages": [
        {
          "package": { "name": "lodash", "version": "4.17.15", "ecosystem": "npm" },
          "vulnerabilities": [
            {
              "id": "GHSA-p6mc-m468-83gw",
              "aliases": ["CVE-2020-8203"],
              "summary": "Prototype Pollution in lodash",
              "database_specific": { "severity": "HIGH" },
              "affected": [
                {
                  "package": { "name": "lodash", "ecosystem": "npm" },
                  "ranges": [{ "events": [{ "introduced": "3.7.0" }, { "fixed": "4.17.19" }] }]
                }
              ]
            }
          ]
        }
      ]
    },
    {
      "source": { "path": "tests/fixtures/sca/matrix/vulnerable/pnpm/pnpm-lock.yaml" },
      "packages": [
        {
          "package": { "name": "lodash", "version": "4.17.15", "ecosystem": "npm" },
          "vulnerabilities": [
            {
              "id": "GHSA-p6mc-m468-83gw",
              "aliases": ["CVE-2020-8203"],
              "summary": "Prototype Pollution in lodash",
              "database_specific": { "severity": "HIGH" },
              "affected": [
                {
                  "package": { "name": "lodash", "ecosystem": "npm" },
                  "ranges": [{ "events": [{ "introduced": "3.7.0" }, { "fixed": "4.17.19" }] }]
                }
              ]
            }
          ]
        }
      ]
    },
    {
      "source": { "path": "tests/fixtures/sca/matrix/vulnerable/pypi-req/requirements.txt" },
      "packages": [
        {
          "package": { "name": "urllib3", "version": "1.25.8", "ecosystem": "PyPI" },
          "vulnerabilities": [
            {
              "id": "GHSA-q2q7-5pp4-w6pg",
              "aliases": ["CVE-2021-33503", "PYSEC-2021-108"],
              "summary": "Catastrophic backtracking in urllib3 URL parser",
              "database_specific": { "severity": "HIGH" },
              "affected": [
                {
                  "package": { "name": "urllib3", "ecosystem": "PyPI" },
                  "ranges": [{ "events": [{ "introduced": "1.25.4" }, { "fixed": "1.26.5" }] }]
                }
              ]
            }
          ]
        },
        {
          "package": { "name": "PyYAML", "version": "5.3.1", "ecosystem": "PyPI" },
          "vulnerabilities": [
            {
              "id": "GHSA-8q59-q68h-6hv4",
              "aliases": ["CVE-2020-14343", "PYSEC-2021-142"],
              "summary": "Arbitrary code execution in PyYAML full_load",
              "database_specific": { "severity": "CRITICAL" },
              "affected": [
                {
                  "package": { "name": "pyyaml", "ecosystem": "PyPI" },
                  "ranges": [{ "events": [{ "introduced": "0" }, { "fixed": "5.4" }] }]
                }
              ]
            }
          ]
        }
      ]
    },
    {
      "source": { "path": "tests/fixtures/sca/matrix/vulnerable/pypi-poetry/poetry.lock" },
      "packages": [
        {
          "package": { "name": "urllib3", "version": "1.25.8", "ecosystem": "PyPI" },
          "groups": [
            {
              "ids": ["PYSEC-2021-108"],
              "aliases": ["CVE-2021-33503", "GHSA-q2q7-5pp4-w6pg", "PYSEC-2021-108"],
              "max_severity": "7.5"
            }
          ],
          "vulnerabilities": [
            {
              "id": "PYSEC-2021-108",
              "aliases": ["CVE-2021-33503", "GHSA-q2q7-5pp4-w6pg"],
              "summary": "Catastrophic backtracking in urllib3 URL parser",
              "affected": [
                {
                  "package": { "name": "urllib3", "ecosystem": "PyPI" },
                  "ranges": [{ "events": [{ "introduced": "1.25.4" }, { "fixed": "1.26.5" }] }]
                }
              ]
            }
          ]
        }
      ]
    },
    {
      "source": { "path": "tests/fixtures/sca/matrix/vulnerable/go/go.mod" },
      "packages": [
        {
          "package": { "name": "golang.org/x/text", "version": "0.3.7", "ecosystem": "Go" },
          "groups": [
            {
              "ids": ["GO-2022-1059"],
              "aliases": ["CVE-2022-32149", "GHSA-69ch-w2m2-3vjp", "GO-2022-1059"],
              "max_severity": "7.5"
            }
          ],
          "vulnerabilities": [
            {
              "id": "GO-2022-1059",
              "aliases": ["CVE-2022-32149", "GHSA-69ch-w2m2-3vjp"],
              "summary": "Denial of service via crafted Accept-Language header",
              "affected": [
                {
                  "package": { "name": "golang.org/x/text", "ecosystem": "Go" },
                  "ranges": [{ "events": [{ "introduced": "0" }, { "fixed": "0.3.8" }] }]
                }
              ]
            }
          ]
        }
      ]
    },
    {
      "source": { "path": "tests/fixtures/sca/matrix/vulnerable/maven/pom.xml" },
      "packages": [
        {
          "package": {
            "name": "org.apache.logging.log4j:log4j-core",
            "version": "2.14.1",
            "ecosystem": "Maven"
          },
          "vulnerabilities": [
            {
              "id": "GHSA-jfh8-c2jp-5v3q",
              "aliases": ["CVE-2021-44228"],
              "summary": "Remote code injection in Log4j",
              "database_specific": { "severity": "CRITICAL" },
              "affected": [
                {
                  "package": {
                    "name": "org.apache.logging.log4j:log4j-core",
                    "ecosystem": "Maven"
                  },
                  "ranges": [{ "events": [{ "introduced": "2.0-beta9" }, { "fixed": "2.15.0" }] }]
                }
              ]
            }
          ]
        }
      ]
    },
    {
      "source": { "path": "tests/fixtures/sca/matrix/vulnerable/gradle/gradle.lockfile" },
      "packages": [
        {
          "package": {
            "name": "org.apache.logging.log4j:log4j-core",
            "version": "2.14.1",
            "ecosystem": "Maven"
          },
          "vulnerabilities": [
            {
              "id": "GHSA-jfh8-c2jp-5v3q",
              "aliases": ["CVE-2021-44228"],
              "summary": "Remote code injection in Log4j",
              "database_specific": { "severity": "CRITICAL" },
              "affected": [
                {
                  "package": {
                    "name": "org.apache.logging.log4j:log4j-core",
                    "ecosystem": "Maven"
                  },
                  "ranges": [{ "events": [{ "introduced": "2.0-beta9" }, { "fixed": "2.15.0" }] }]
                }
              ]
            }
          ]
        }
      ]
    },
    {
      "source": { "path": "tests/fixtures/sca/matrix/vulnerable/cargo/Cargo.lock" },
      "packages": [
        {
          "package": { "name": "regex", "version": "1.5.4", "ecosystem": "crates.io" },
          "groups": [
            {
              "ids": ["RUSTSEC-2022-0013"],
              "aliases": ["CVE-2022-24713", "GHSA-m5pq-gvj9-9vr8", "RUSTSEC-2022-0013"],
              "max_severity": "7.5"
            }
          ],
          "vulnerabilities": [
            {
              "id": "RUSTSEC-2022-0013",
              "aliases": ["CVE-2022-24713", "GHSA-m5pq-gvj9-9vr8"],
              "summary": "Regular expression denial of service in regex crate",
              "affected": [
                {
                  "package": { "name": "regex", "ecosystem": "crates.io" },
                  "ranges": [{ "events": [{ "introduced": "0.0.0-0" }, { "fixed": "1.5.5" }] }]
                }
              ]
            }
          ]
        }
      ]
    }
  ]
}"#;

#[derive(Debug)]
struct ExpectedCve {
    package: &'static str,
    ecosystem: &'static str,
    cve: &'static str,
    min_severity: Severity,
}

#[derive(Debug)]
struct LockfileMatrixCase {
    subdir: &'static str,
    expected: &'static [ExpectedCve],
}

#[derive(Debug)]
struct ParsedExpectation {
    file: &'static str,
    package: &'static str,
    ecosystem: &'static str,
    cve: &'static str,
    fixed_version: &'static str,
    severity: Severity,
}

const NPM_MULTI_EXPECTED: &[ExpectedCve] = &[
    ExpectedCve {
        package: "lodash",
        ecosystem: "npm",
        cve: "CVE-2020-8203",
        min_severity: Severity::High,
    },
    ExpectedCve {
        package: "minimist",
        ecosystem: "npm",
        cve: "CVE-2021-44906",
        min_severity: Severity::Critical,
    },
];

const LODASH_ONLY_EXPECTED: &[ExpectedCve] = &[ExpectedCve {
    package: "lodash",
    ecosystem: "npm",
    cve: "CVE-2020-8203",
    min_severity: Severity::High,
}];

const PYPI_REQ_EXPECTED: &[ExpectedCve] = &[
    ExpectedCve {
        package: "urllib3",
        ecosystem: "PyPI",
        cve: "CVE-2021-33503",
        min_severity: Severity::High,
    },
    ExpectedCve {
        package: "PyYAML",
        ecosystem: "PyPI",
        cve: "CVE-2020-14343",
        min_severity: Severity::Critical,
    },
];

const PYPI_POETRY_EXPECTED: &[ExpectedCve] = &[ExpectedCve {
    package: "urllib3",
    ecosystem: "PyPI",
    cve: "CVE-2021-33503",
    min_severity: Severity::High,
}];

const GO_MOD_EXPECTED: &[ExpectedCve] = &[ExpectedCve {
    package: "golang.org/x/text",
    ecosystem: "Go",
    cve: "CVE-2022-32149",
    min_severity: Severity::High,
}];

const LOG4J_EXPECTED: &[ExpectedCve] = &[ExpectedCve {
    package: "org.apache.logging.log4j:log4j-core",
    ecosystem: "Maven",
    cve: "CVE-2021-44228",
    min_severity: Severity::Critical,
}];

const CARGO_LOCK_EXPECTED: &[ExpectedCve] = &[ExpectedCve {
    package: "regex",
    ecosystem: "crates.io",
    cve: "CVE-2022-24713",
    min_severity: Severity::High,
}];

const REAL_MATRIX_CASES: &[LockfileMatrixCase] = &[
    LockfileMatrixCase {
        subdir: "npm-multi",
        expected: NPM_MULTI_EXPECTED,
    },
    LockfileMatrixCase {
        subdir: "yarn",
        expected: LODASH_ONLY_EXPECTED,
    },
    LockfileMatrixCase {
        subdir: "pnpm",
        expected: LODASH_ONLY_EXPECTED,
    },
    LockfileMatrixCase {
        subdir: "pypi-req",
        expected: PYPI_REQ_EXPECTED,
    },
    LockfileMatrixCase {
        subdir: "pypi-poetry",
        expected: PYPI_POETRY_EXPECTED,
    },
    LockfileMatrixCase {
        subdir: "go",
        expected: GO_MOD_EXPECTED,
    },
    LockfileMatrixCase {
        subdir: "maven",
        expected: LOG4J_EXPECTED,
    },
    LockfileMatrixCase {
        subdir: "gradle",
        expected: LOG4J_EXPECTED,
    },
    LockfileMatrixCase {
        subdir: "cargo",
        expected: CARGO_LOCK_EXPECTED,
    },
];

const PARSED_MATRIX_EXPECTATIONS: &[ParsedExpectation] = &[
    ParsedExpectation {
        file: "tests/fixtures/sca/matrix/vulnerable/npm-multi/package-lock.json",
        package: "lodash",
        ecosystem: "npm",
        cve: "CVE-2020-8203",
        fixed_version: "4.17.19",
        severity: Severity::High,
    },
    ParsedExpectation {
        file: "tests/fixtures/sca/matrix/vulnerable/npm-multi/package-lock.json",
        package: "minimist",
        ecosystem: "npm",
        cve: "CVE-2021-44906",
        fixed_version: "1.2.6",
        severity: Severity::Critical,
    },
    ParsedExpectation {
        file: "tests/fixtures/sca/matrix/vulnerable/yarn/yarn.lock",
        package: "lodash",
        ecosystem: "npm",
        cve: "CVE-2020-8203",
        fixed_version: "4.17.19",
        severity: Severity::High,
    },
    ParsedExpectation {
        file: "tests/fixtures/sca/matrix/vulnerable/pnpm/pnpm-lock.yaml",
        package: "lodash",
        ecosystem: "npm",
        cve: "CVE-2020-8203",
        fixed_version: "4.17.19",
        severity: Severity::High,
    },
    ParsedExpectation {
        file: "tests/fixtures/sca/matrix/vulnerable/pypi-req/requirements.txt",
        package: "urllib3",
        ecosystem: "PyPI",
        cve: "CVE-2021-33503",
        fixed_version: "1.26.5",
        severity: Severity::High,
    },
    ParsedExpectation {
        file: "tests/fixtures/sca/matrix/vulnerable/pypi-req/requirements.txt",
        package: "PyYAML",
        ecosystem: "PyPI",
        cve: "CVE-2020-14343",
        fixed_version: "5.4",
        severity: Severity::Critical,
    },
    ParsedExpectation {
        file: "tests/fixtures/sca/matrix/vulnerable/pypi-poetry/poetry.lock",
        package: "urllib3",
        ecosystem: "PyPI",
        cve: "CVE-2021-33503",
        fixed_version: "1.26.5",
        severity: Severity::High,
    },
    ParsedExpectation {
        file: "tests/fixtures/sca/matrix/vulnerable/go/go.mod",
        package: "golang.org/x/text",
        ecosystem: "Go",
        cve: "CVE-2022-32149",
        fixed_version: "0.3.8",
        severity: Severity::High,
    },
    ParsedExpectation {
        file: "tests/fixtures/sca/matrix/vulnerable/maven/pom.xml",
        package: "org.apache.logging.log4j:log4j-core",
        ecosystem: "Maven",
        cve: "CVE-2021-44228",
        fixed_version: "2.15.0",
        severity: Severity::Critical,
    },
    ParsedExpectation {
        file: "tests/fixtures/sca/matrix/vulnerable/gradle/gradle.lockfile",
        package: "org.apache.logging.log4j:log4j-core",
        ecosystem: "Maven",
        cve: "CVE-2021-44228",
        fixed_version: "2.15.0",
        severity: Severity::Critical,
    },
    ParsedExpectation {
        file: "tests/fixtures/sca/matrix/vulnerable/cargo/Cargo.lock",
        package: "regex",
        ecosystem: "crates.io",
        cve: "CVE-2022-24713",
        fixed_version: "1.5.5",
        severity: Severity::High,
    },
];

fn matrix_fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root must exist")
        .join("tests")
        .join("fixtures")
        .join("sca")
        .join("matrix")
}

fn read_fixture(path: &Path) -> String {
    let disp = path.display();
    assert!(path.is_file(), "missing fixture: {disp}");
    fs::read_to_string(path).expect("fixture must be valid UTF-8")
}

fn assert_contains(content: &str, needle: &str) {
    assert!(content.contains(needle), "missing {needle}");
}

fn is_hex_64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn assert_package_lock_valid(path: &Path, lodash_ver: &str, minimist_ver: &str) {
    let raw = read_fixture(path);
    let doc: Value = serde_json::from_str(&raw).expect("valid package-lock.json");
    assert_eq!(doc["lockfileVersion"], 3);
    let packages = doc["packages"].as_object().expect("packages object");
    let lodash = packages.get("node_modules/lodash").expect("lodash entry");
    assert_eq!(lodash["version"].as_str(), Some(lodash_ver));
    let nested_key = "node_modules/ephor-cli-wrapper/node_modules/minimist";
    let minimist = packages.get(nested_key).expect("nested minimist");
    assert_eq!(minimist["version"].as_str(), Some(minimist_ver));
}

fn assert_yarn_lock_valid(path: &Path, lodash_ver: &str) {
    let raw = read_fixture(path);
    let resolved = "  resolved \"https://registry.yarnpkg.com/lodash/";
    assert_contains(&raw, "# yarn lockfile v1");
    assert_contains(&raw, &format!("lodash@^{lodash_ver}:"));
    assert_contains(&raw, &format!("  version \"{lodash_ver}\""));
    assert_contains(&raw, resolved);
}

fn assert_pnpm_lock_valid(path: &Path, lodash_ver: &str) {
    let raw = read_fixture(path);
    assert!(!raw.starts_with("---"), "single YAML doc");
    assert_contains(&raw, "lockfileVersion: '9.0'");
    assert!(raw.lines().any(|line| line.trim() == "packages:"));
    assert_contains(&raw, &format!("  lodash@{lodash_ver}:"));
    assert_contains(&raw, "resolution:");
}

fn assert_requirements_valid(path: &Path, urllib3_ver: &str, pyyaml_ver: &str) {
    let raw = read_fixture(path);
    let lines: Vec<&str> = raw.lines().map(str::trim).collect();
    let urllib3_pin = format!("urllib3=={urllib3_ver}");
    let pyyaml_pin = format!("PyYAML=={pyyaml_ver}");
    assert!(lines.contains(&urllib3_pin.as_str()), "missing urllib3");
    assert!(lines.contains(&pyyaml_pin.as_str()), "missing PyYAML");
}

fn assert_poetry_lock_valid(path: &Path, urllib3_ver: &str) {
    let raw = read_fixture(path);
    assert_contains(&raw, "[[package]]");
    assert_contains(&raw, "name = \"urllib3\"");
    assert_contains(&raw, &format!("version = \"{urllib3_ver}\""));
    assert_contains(&raw, "[metadata]");
    assert_contains(&raw, "lock-version = \"2.0\"");
}

fn assert_go_mod_valid(path: &Path, xtext_ver: &str) {
    let raw = read_fixture(path);
    let req_line = format!("require golang.org/x/text v{xtext_ver}");
    assert_contains(&raw, "module example.com/");
    assert!(raw.lines().any(|line| line.starts_with("go ")));
    assert_contains(&raw, &req_line);
}

fn assert_pom_xml_valid(path: &Path, log4j_ver: &str) {
    let raw = read_fixture(path);
    let group_tag = "<groupId>org.apache.logging.log4j</groupId>";
    let ver_tag = format!("<version>{log4j_ver}</version>");
    assert_contains(&raw, "<project ");
    assert_contains(&raw, "</project>");
    assert_contains(&raw, "<modelVersion>4.0.0</modelVersion>");
    assert_contains(&raw, group_tag);
    assert_contains(&raw, "<artifactId>log4j-core</artifactId>");
    assert_contains(&raw, &ver_tag);
}

fn assert_gradle_lock_valid(path: &Path, log4j_ver: &str) {
    let raw = read_fixture(path);
    let expected = format!("org.apache.logging.log4j:log4j-core:{log4j_ver}=compileClasspath");
    assert!(raw.lines().any(|line| line.trim() == expected));
    assert!(raw.lines().any(|line| line.trim() == "empty="));
}

fn assert_cargo_lock_valid(path: &Path, regex_ver: &str) {
    let raw = read_fixture(path);
    assert_contains(&raw, "version = 3");
    assert_contains(&raw, "[[package]]");
    assert_contains(&raw, "name = \"regex\"");
    assert_contains(&raw, &format!("version = \"{regex_ver}\""));
    let crates_src = "source = \"registry+https://github.com/rust-lang/crates.io-index\"";
    assert_contains(&raw, crates_src);
    let has_checksum = raw.lines().any(|line| {
        line.trim()
            .strip_prefix("checksum = \"")
            .and_then(|rest| rest.strip_suffix('"'))
            .is_some_and(is_hex_64)
    });
    assert!(has_checksum, "missing 64-hex checksum");
}

fn matches_parsed(finding: &Finding, exp: &ParsedExpectation) -> bool {
    let pkg = finding.metadata.get("package").map(String::as_str);
    let eco = finding.metadata.get("ecosystem").map(String::as_str);
    let cve = finding.metadata.get("cve").map(String::as_str);
    let aliases_ok = finding
        .metadata
        .get("aliases")
        .is_some_and(|raw| raw.split(',').any(|item| item.trim() == exp.cve));
    let fixed = finding
        .remediation
        .as_ref()
        .and_then(|r| r.fixed_version.as_deref());

    finding.pillar == Pillar::Sca
        && finding.engine == "osv-scanner"
        && finding.location.file == exp.file
        && finding.severity == exp.severity
        && is_hex_64(&finding.fingerprint)
        && pkg == Some(exp.package)
        && eco == Some(exp.ecosystem)
        && cve == Some(exp.cve)
        && aliases_ok
        && fixed == Some(exp.fixed_version)
}

fn run_real_offline_scan(bin: &str, target: &Path) -> Output {
    Command::new(bin)
        .arg("scan")
        .arg(target)
        .args(["--only", "sca", "--offline", "--format", "json"])
        .env("HTTP_PROXY", "http://127.0.0.1:9")
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("NO_PROXY", "")
        .output()
        .expect("run ephor scan --only sca --offline")
}

fn extract_fingerprints(parsed: &Value) -> BTreeSet<String> {
    let findings = parsed["findings"].as_array().expect("findings array");
    findings
        .iter()
        .filter_map(|item| item["fingerprint"].as_str().map(ToString::to_string))
        .collect()
}

fn finding_has_cve(item: &Value, expected_cve: &str) -> bool {
    let rule_matches = item["rule_id"].as_str() == Some(expected_cve);
    let meta = &item["metadata"];
    let cve_matches = meta["cve"].as_str() == Some(expected_cve);
    let alias_matches = meta["aliases"]
        .as_str()
        .is_some_and(|raw| raw.split(',').any(|alias| alias.trim() == expected_cve));
    rule_matches || cve_matches || alias_matches
}

fn finding_matches_expected_cve(item: &Value, expected: &ExpectedCve) -> bool {
    if item["pillar"] != "sca" || item["engine"] != "osv-scanner" {
        return false;
    }

    let meta = &item["metadata"];
    let has_package = meta["package"]
        .as_str()
        .is_some_and(|pkg| pkg.eq_ignore_ascii_case(expected.package));
    let has_ecosystem = meta["ecosystem"].as_str() == Some(expected.ecosystem);
    let has_cve = finding_has_cve(item, expected.cve);

    let rem = &item["remediation"];
    let has_fixed_version = rem["fixed_version"]
        .as_str()
        .is_some_and(|ver| !ver.trim().is_empty());

    let meets_severity = item["severity"]
        .as_str()
        .and_then(|raw| raw.parse::<Severity>().ok())
        .is_some_and(|sev| sev >= expected.min_severity);

    let has_valid_fingerprint = item["fingerprint"].as_str().is_some_and(is_hex_64);

    has_package
        && has_ecosystem
        && has_cve
        && has_fixed_version
        && meets_severity
        && has_valid_fingerprint
}

fn findings_contain_cve(findings: &[Value], expected: &ExpectedCve) -> bool {
    for item in findings {
        if finding_matches_expected_cve(item, expected) {
            return true;
        }
    }
    false
}

fn assert_real_vulnerable_case(bin: &str, vuln_root: &Path, case: &LockfileMatrixCase) {
    let subdir = case.subdir;
    let target = vuln_root.join(subdir);

    let first = run_real_offline_scan(bin, &target);
    let stdout = String::from_utf8_lossy(&first.stdout);
    let stderr = String::from_utf8_lossy(&first.stderr);
    assert_eq!(
        first.status.code(),
        Some(1),
        "expected exit 1 for {subdir}; stdout={stdout}; stderr={stderr}"
    );

    let parsed: Value = serde_json::from_str(&stdout).expect("valid JSON output");
    assert_eq!(parsed["summary"]["engines_succeeded"], 1);
    assert_eq!(parsed["summary"]["engines_failed"], 0);

    let findings = parsed["findings"].as_array().expect("findings array");
    assert_ne!(
        findings.as_slice(),
        &[] as &[Value],
        "expected findings for {subdir}"
    );

    for exp in case.expected {
        let matched = findings_contain_cve(findings, exp);
        let cve = exp.cve;
        let pkg = exp.package;
        assert!(
            matched,
            "missing expected {cve} for {pkg} in {subdir}; actual findings={stdout}"
        );
    }

    let second = run_real_offline_scan(bin, &target);
    assert_eq!(second.status.code(), Some(1));
    let second_stdout = String::from_utf8_lossy(&second.stdout);
    let second_parsed: Value = serde_json::from_str(&second_stdout).expect("valid second JSON");
    let first_fps = extract_fingerprints(&parsed);
    let second_fps = extract_fingerprints(&second_parsed);
    assert_eq!(first_fps, second_fps);
}

#[test]
fn matrix_vulnerable_lockfile_fixtures_exist_and_are_valid() {
    let vuln = matrix_fixtures_dir().join("vulnerable");
    let npm = vuln.join("npm-multi").join("package-lock.json");
    let yarn = vuln.join("yarn").join("yarn.lock");
    let pnpm = vuln.join("pnpm").join("pnpm-lock.yaml");
    let req = vuln.join("pypi-req").join("requirements.txt");
    let poetry = vuln.join("pypi-poetry").join("poetry.lock");
    let gomod = vuln.join("go").join("go.mod");
    let pom = vuln.join("maven").join("pom.xml");
    let gradle = vuln.join("gradle").join("gradle.lockfile");
    let cargo = vuln.join("cargo").join("Cargo.lock");

    assert_package_lock_valid(&npm, "4.17.15", "1.2.5");
    assert_yarn_lock_valid(&yarn, "4.17.15");
    assert_pnpm_lock_valid(&pnpm, "4.17.15");
    assert_requirements_valid(&req, "1.25.8", "5.3.1");
    assert_poetry_lock_valid(&poetry, "1.25.8");
    assert_go_mod_valid(&gomod, "0.3.7");
    assert_pom_xml_valid(&pom, "2.14.1");
    assert_gradle_lock_valid(&gradle, "2.14.1");
    assert_cargo_lock_valid(&cargo, "1.5.4");
}

#[test]
fn matrix_patched_lockfile_fixtures_exist_and_are_valid() {
    let patched = matrix_fixtures_dir().join("patched");
    let npm = patched.join("npm").join("package-lock.json");
    let yarn = patched.join("yarn").join("yarn.lock");
    let pnpm = patched.join("pnpm").join("pnpm-lock.yaml");
    let req = patched.join("pypi").join("requirements.txt");
    let poetry = patched.join("pypi-poetry").join("poetry.lock");
    let gomod = patched.join("go").join("go.mod");
    let pom = patched.join("maven").join("pom.xml");
    let gradle = patched.join("gradle").join("gradle.lockfile");
    let cargo = patched.join("cargo").join("Cargo.lock");

    assert_package_lock_valid(&npm, "4.18.1", "1.2.8");
    assert_yarn_lock_valid(&yarn, "4.18.1");
    assert_pnpm_lock_valid(&pnpm, "4.18.1");
    assert_requirements_valid(&req, "2.8.1", "6.0.5");
    assert_poetry_lock_valid(&poetry, "2.8.1");
    assert_go_mod_valid(&gomod, "0.45.0");
    assert_pom_xml_valid(&pom, "2.26.1");
    assert_gradle_lock_valid(&gradle, "2.26.1");
    assert_cargo_lock_valid(&cargo, "1.13.2");
}

#[test]
fn parse_osv_json_preserves_cve_aliases_remediation_and_determinism_across_matrix() {
    let first = parse_osv_json(MATRIX_OSV_SAMPLE_JSON).expect("parse matrix OSV JSON");
    assert_eq!(first.len(), PARSED_MATRIX_EXPECTATIONS.len());

    let mut ecosystems = BTreeSet::new();
    let mut fingerprints = BTreeSet::new();

    for exp in PARSED_MATRIX_EXPECTATIONS {
        let matched = first.iter().any(|item| matches_parsed(item, exp));
        let cve = exp.cve;
        let file = exp.file;
        assert!(matched, "missing {cve} for {file}");
        ecosystems.insert(exp.ecosystem);
    }

    for finding in &first {
        fingerprints.insert(finding.fingerprint.clone());
    }

    assert_eq!(ecosystems.len(), 5);
    assert_eq!(fingerprints.len(), PARSED_MATRIX_EXPECTATIONS.len());

    let second = parse_osv_json(MATRIX_OSV_SAMPLE_JSON).expect("second deterministic parse");
    let first_fps: Vec<&str> = first.iter().map(|f| f.fingerprint.as_str()).collect();
    let second_fps: Vec<&str> = second.iter().map(|f| f.fingerprint.as_str()).collect();
    assert_eq!(first_fps, second_fps);

    let clean = parse_osv_json(r#"{"results": []}"#).expect("parse empty results");
    assert_eq!(clean, Vec::<Finding>::new());
}

#[test]
fn real_osv_scanner_offline_detects_all_known_cves_across_multi_lockfile_matrix() {
    if std::env::var("EPHOR_RUN_REAL_ENGINES").is_err() {
        return;
    }

    let bin = env!("CARGO_BIN_EXE_ephor");
    let vuln_root = matrix_fixtures_dir().join("vulnerable");

    for case in REAL_MATRIX_CASES {
        assert_real_vulnerable_case(bin, &vuln_root, case);
    }
}

#[test]
fn real_osv_scanner_offline_reports_zero_findings_for_patched_matrix() {
    if std::env::var("EPHOR_RUN_REAL_ENGINES").is_err() {
        return;
    }

    let bin = env!("CARGO_BIN_EXE_ephor");
    let patched_root = matrix_fixtures_dir().join("patched");
    let output = run_real_offline_scan(bin, &patched_root);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "expected exit 0 for patched matrix; stdout={stdout}; stderr={stderr}"
    );

    let parsed: Value = serde_json::from_str(&stdout).expect("valid patched JSON output");
    assert_eq!(parsed["summary"]["engines_succeeded"], 1);
    assert_eq!(parsed["summary"]["engines_failed"], 0);
    assert_eq!(parsed["summary"]["total_active"], 0);

    let findings = parsed["findings"].as_array().expect("findings array");
    assert_eq!(
        findings.as_slice(),
        &[] as &[Value],
        "expected zero findings for patched matrix; stdout={stdout}"
    );
}
