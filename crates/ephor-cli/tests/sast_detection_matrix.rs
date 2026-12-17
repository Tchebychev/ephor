use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

const VULNERABLE_MATRIX_REL: &str = "tests/fixtures/sast/matrix/vulnerable";
const CLEAN_MATRIX_REL: &str = "tests/fixtures/sast/matrix/clean";

const VULNERABLE_FIXTURE_FILES: [&str; 5] = [
    "js/vuln.js",
    "ts/vuln.ts",
    "python/vuln.py",
    "go/vuln.go",
    "java/Vuln.java",
];

const CLEAN_FIXTURE_FILES: [&str; 5] = [
    "js/safe.js",
    "ts/safe.ts",
    "python/safe.py",
    "go/safe.go",
    "java/Safe.java",
];

#[derive(Debug)]
struct RuleExpectation {
    rule_id: &'static str,
    cwe: &'static str,
    severity: &'static str,
    yaml_severity: &'static str,
    vulnerable_files: &'static [&'static str],
}

const CURATED_SAST_MATRIX: [RuleExpectation; 20] = [
    RuleExpectation {
        rule_id: "sast.js.command-injection",
        cwe: "CWE-78",
        severity: "high",
        yaml_severity: "ERROR",
        vulnerable_files: &["js/vuln.js", "ts/vuln.ts"],
    },
    RuleExpectation {
        rule_id: "sast.js.no-eval",
        cwe: "CWE-95",
        severity: "high",
        yaml_severity: "ERROR",
        vulnerable_files: &["js/vuln.js", "ts/vuln.ts"],
    },
    RuleExpectation {
        rule_id: "sast.js.ssrf-fetch",
        cwe: "CWE-918",
        severity: "high",
        yaml_severity: "ERROR",
        vulnerable_files: &["js/vuln.js", "ts/vuln.ts"],
    },
    RuleExpectation {
        rule_id: "sast.js.weak-crypto",
        cwe: "CWE-328",
        severity: "medium",
        yaml_severity: "WARNING",
        vulnerable_files: &["js/vuln.js", "ts/vuln.ts"],
    },
    RuleExpectation {
        rule_id: "sast.js.xss-innerhtml",
        cwe: "CWE-79",
        severity: "high",
        yaml_severity: "ERROR",
        vulnerable_files: &["js/vuln.js", "ts/vuln.ts"],
    },
    RuleExpectation {
        rule_id: "sast.py.command-injection",
        cwe: "CWE-78",
        severity: "high",
        yaml_severity: "ERROR",
        vulnerable_files: &["python/vuln.py"],
    },
    RuleExpectation {
        rule_id: "sast.py.sql-injection",
        cwe: "CWE-89",
        severity: "high",
        yaml_severity: "ERROR",
        vulnerable_files: &["python/vuln.py"],
    },
    RuleExpectation {
        rule_id: "sast.py.ssrf-requests",
        cwe: "CWE-918",
        severity: "high",
        yaml_severity: "ERROR",
        vulnerable_files: &["python/vuln.py"],
    },
    RuleExpectation {
        rule_id: "sast.py.unsafe-deserialization",
        cwe: "CWE-502",
        severity: "high",
        yaml_severity: "ERROR",
        vulnerable_files: &["python/vuln.py"],
    },
    RuleExpectation {
        rule_id: "sast.py.weak-hash",
        cwe: "CWE-328",
        severity: "medium",
        yaml_severity: "WARNING",
        vulnerable_files: &["python/vuln.py"],
    },
    RuleExpectation {
        rule_id: "sast.go.command-injection",
        cwe: "CWE-78",
        severity: "high",
        yaml_severity: "ERROR",
        vulnerable_files: &["go/vuln.go"],
    },
    RuleExpectation {
        rule_id: "sast.go.insecure-tls",
        cwe: "CWE-295",
        severity: "high",
        yaml_severity: "ERROR",
        vulnerable_files: &["go/vuln.go"],
    },
    RuleExpectation {
        rule_id: "sast.go.sql-injection",
        cwe: "CWE-89",
        severity: "high",
        yaml_severity: "ERROR",
        vulnerable_files: &["go/vuln.go"],
    },
    RuleExpectation {
        rule_id: "sast.go.ssrf-http",
        cwe: "CWE-918",
        severity: "high",
        yaml_severity: "ERROR",
        vulnerable_files: &["go/vuln.go"],
    },
    RuleExpectation {
        rule_id: "sast.go.weak-hash",
        cwe: "CWE-328",
        severity: "medium",
        yaml_severity: "WARNING",
        vulnerable_files: &["go/vuln.go"],
    },
    RuleExpectation {
        rule_id: "sast.java.command-injection",
        cwe: "CWE-78",
        severity: "high",
        yaml_severity: "ERROR",
        vulnerable_files: &["java/Vuln.java"],
    },
    RuleExpectation {
        rule_id: "sast.java.sql-injection",
        cwe: "CWE-89",
        severity: "high",
        yaml_severity: "ERROR",
        vulnerable_files: &["java/Vuln.java"],
    },
    RuleExpectation {
        rule_id: "sast.java.ssrf-url",
        cwe: "CWE-918",
        severity: "high",
        yaml_severity: "ERROR",
        vulnerable_files: &["java/Vuln.java"],
    },
    RuleExpectation {
        rule_id: "sast.java.unsafe-deserialization",
        cwe: "CWE-502",
        severity: "high",
        yaml_severity: "ERROR",
        vulnerable_files: &["java/Vuln.java"],
    },
    RuleExpectation {
        rule_id: "sast.java.weak-hash-md5",
        cwe: "CWE-328",
        severity: "medium",
        yaml_severity: "WARNING",
        vulnerable_files: &["java/Vuln.java"],
    },
];

#[derive(Debug, PartialEq, Eq)]
struct ParsedYamlRule {
    rule_id: String,
    severity: Option<String>,
    cwe: Option<String>,
    confidence: Option<String>,
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("ephor-cli crate sits two levels below workspace root")
        .to_path_buf()
}

fn is_yaml_file(path: &Path) -> bool {
    let Some(ext) = path.extension() else {
        return false;
    };
    ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml")
}

fn collect_yaml_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).expect("read SAST rules directory");
    for entry in entries {
        let path = entry.expect("read directory entry").path();
        if path.is_dir() {
            collect_yaml_files(&path, out);
        } else if is_yaml_file(&path) {
            out.push(path);
        }
    }
}

fn find_sibling_test_files(yaml_path: &Path) -> Vec<PathBuf> {
    let Some(parent) = yaml_path.parent() else {
        return Vec::new();
    };
    let Some(stem) = yaml_path.file_stem() else {
        return Vec::new();
    };

    let mut siblings = Vec::new();
    let entries = fs::read_dir(parent).expect("read rule pack directory");
    for entry in entries {
        let candidate = entry.expect("read sibling entry").path();
        if !candidate.is_file() || is_yaml_file(&candidate) {
            continue;
        }
        if candidate.file_stem() == Some(stem) {
            siblings.push(candidate);
        }
    }
    siblings.sort();
    siblings
}

fn strip_yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    let unquoted = trimmed.trim_matches('"').trim_matches('\'');
    unquoted.trim().to_string()
}

fn parse_yaml_rules(raw: &str) -> Vec<ParsedYamlRule> {
    let mut rules = Vec::new();
    let mut current: Option<ParsedYamlRule> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(value) = trimmed.strip_prefix("- id:") {
            if let Some(finished) = current.take() {
                rules.push(finished);
            }
            current = Some(ParsedYamlRule {
                rule_id: strip_yaml_scalar(value),
                severity: None,
                cwe: None,
                confidence: None,
            });
            continue;
        }

        let Some(rule) = current.as_mut() else {
            continue;
        };

        if let Some(value) = trimmed.strip_prefix("severity:") {
            rule.severity = Some(strip_yaml_scalar(value));
        } else if let Some(value) = trimmed.strip_prefix("cwe:") {
            rule.cwe = Some(strip_yaml_scalar(value));
        } else if let Some(value) = trimmed.strip_prefix("confidence:") {
            rule.confidence = Some(strip_yaml_scalar(value));
        }
    }

    if let Some(finished) = current {
        rules.push(finished);
    }

    rules
}

fn validate_yaml_rule_contract(rule: &ParsedYamlRule, yaml_path: &Path, test_source: &str) {
    let path_str = yaml_path.display();
    let rule_id = rule.rule_id.as_str();
    assert_ne!(rule_id, "", "empty rule id in {path_str}");

    let cwe = rule.cwe.as_deref().unwrap_or("");
    assert!(
        cwe.starts_with("CWE-"),
        "rule '{rule_id}' in {path_str} must declare metadata.cwe (got '{cwe}')"
    );

    let confidence = rule.confidence.as_deref().unwrap_or("");
    assert_ne!(
        confidence,
        "",
        "rule '{rule_id}' in {path_str} must declare metadata.confidence"
    );

    let ruleid_marker = format!("ruleid: {rule_id}");
    assert!(
        test_source.contains(&ruleid_marker),
        "sibling test for '{rule_id}' ({path_str}) must contain '{ruleid_marker}'"
    );

    let ok_marker = format!("ok: {rule_id}");
    assert!(
        test_source.contains(&ok_marker),
        "sibling test for '{rule_id}' ({path_str}) must contain '{ok_marker}'"
    );
}

fn assert_expected_curated_rules_present(discovered: &BTreeMap<String, ParsedYamlRule>) {
    let expected_count = CURATED_SAST_MATRIX.len();
    assert!(
        discovered.len() >= expected_count,
        "expected at least {expected_count} curated SAST rules, found {}",
        discovered.len()
    );

    for expected in &CURATED_SAST_MATRIX {
        let rule_id = expected.rule_id;
        let Some(actual) = discovered.get(rule_id) else {
            panic!("curated SAST rule '{rule_id}' is missing from rules/sast/");
        };
        assert_eq!(
            actual.cwe.as_deref(),
            Some(expected.cwe),
            "CWE mismatch in YAML for '{rule_id}'"
        );
        assert_eq!(
            actual.severity.as_deref(),
            Some(expected.yaml_severity),
            "severity mismatch in YAML for '{rule_id}'"
        );
    }
}

fn run_ephor_sast_scan(target_rel: &str, format: &str) -> Output {
    let bin = env!("CARGO_BIN_EXE_ephor");
    Command::new(bin)
        .current_dir(workspace_root())
        .args([
            "scan",
            target_rel,
            "--only",
            "sast",
            "--offline",
            "--format",
            format,
        ])
        .output()
        .expect("execute ephor binary")
}

fn is_valid_sha256_hex(fingerprint: &str) -> bool {
    let is_lower_hex = |b: u8| b.is_ascii_hexdigit() && !b.is_ascii_uppercase();
    fingerprint.len() == 64 && fingerprint.bytes().all(is_lower_hex)
}

fn extract_ordered_fingerprints(doc: &Value) -> Vec<String> {
    let findings = doc["findings"].as_array().expect("findings");
    let mut fingerprints = Vec::with_capacity(findings.len());
    for finding in findings {
        let fp = finding["fingerprint"].as_str().expect("fingerprint");
        fingerprints.push(fp.to_string());
    }
    fingerprints
}

fn findings_for_cell<'a>(findings: &'a [Value], rule_id: &str, file: &str) -> Vec<&'a Value> {
    let mut matched = Vec::new();
    for item in findings {
        let matches_rule = item["rule_id"].as_str() == Some(rule_id);
        let matches_file = item["location"]["file"].as_str() == Some(file);
        if matches_rule && matches_file {
            matched.push(item);
        }
    }
    matched
}

fn assert_json_finding_invariants(findings: &[Value]) {
    for finding in findings {
        assert_eq!(finding["pillar"], "sast");
        assert_eq!(finding["engine"], "opengrep");

        let loc = &finding["location"];
        let file = loc["file"].as_str().expect("finding file");
        assert_ne!(file, "", "finding location.file must be non-empty");

        let line = loc["start_line"].as_u64().expect("start_line");
        assert!(line >= 1, "start_line must be >= 1 for {file}");

        let fp = finding["fingerprint"].as_str().expect("fingerprint");
        assert!(
            is_valid_sha256_hex(fp),
            "invalid 64-hex SHA-256 fingerprint '{fp}' in {file}"
        );
    }
}

fn assert_json_covers_all_20_rules_and_languages(findings: &[Value]) {
    let mut detected_rules = BTreeSet::new();
    for finding in findings {
        let rule_id = finding["rule_id"].as_str().expect("rule_id");
        detected_rules.insert(rule_id);
    }

    for expected in &CURATED_SAST_MATRIX {
        let rule_id = expected.rule_id;
        assert!(
            detected_rules.contains(rule_id),
            "missing curated rule '{rule_id}'; detected: {detected_rules:?}"
        );

        for &expected_file in expected.vulnerable_files {
            let matched = findings_for_cell(findings, rule_id, expected_file);
            assert_ne!(
                matched.as_slice(),
                &[] as &[&Value],
                "expected rule '{rule_id}' to fire on '{expected_file}'"
            );

            for item in matched {
                assert_eq!(
                    item["severity"],
                    expected.severity,
                    "severity mismatch for '{rule_id}' in '{expected_file}'"
                );
                assert_eq!(
                    item["metadata"]["cwe"],
                    expected.cwe,
                    "CWE mismatch for '{rule_id}' in '{expected_file}'"
                );
            }
        }
    }

    let py_sqli_rule = "sast.py.sql-injection";
    let py_sqli = findings_for_cell(findings, py_sqli_rule, "python/vuln.py");
    let py_sqli_count = py_sqli.len();
    assert!(
        py_sqli_count >= 3,
        "expected >= 3 Python SQLi variants (f-string, %, .format), got {py_sqli_count}"
    );
}

fn assert_sarif_covers_matrix_and_fingerprints(sarif: &Value, expected_fps: &[String]) {
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "ephor");

    let results_val = &sarif["runs"][0]["results"];
    let results = results_val.as_array().expect("sarif results");
    assert_eq!(results.len(), expected_fps.len());

    let mut reported_rules = BTreeSet::new();
    let mut reported_uris = BTreeSet::new();
    let mut reported_fps = BTreeSet::new();

    for result in results {
        assert_eq!(result["properties"]["pillar"], "sast");
        assert_eq!(result["properties"]["engine"], "opengrep");

        let rule_id = result["ruleId"].as_str().expect("sarif ruleId");
        reported_rules.insert(rule_id);

        let loc = &result["locations"][0]["physicalLocation"];
        let artifact = &loc["artifactLocation"];
        let uri = artifact["uri"].as_str().expect("sarif uri");
        reported_uris.insert(uri);

        let fp = result["partialFingerprints"]["ephor/v1"]
            .as_str()
            .expect("sarif ephor/v1 fingerprint");
        assert!(
            is_valid_sha256_hex(fp),
            "invalid 64-hex SARIF fingerprint '{fp}' for {rule_id}"
        );
        reported_fps.insert(fp.to_string());
    }

    for expected in &CURATED_SAST_MATRIX {
        let rule_id = expected.rule_id;
        assert!(
            reported_rules.contains(rule_id),
            "missing rule '{rule_id}' in SARIF results"
        );
    }

    for expected_file in VULNERABLE_FIXTURE_FILES {
        assert!(
            reported_uris.contains(expected_file),
            "missing file '{expected_file}' in SARIF URIs: {reported_uris:?}"
        );
    }

    let expected_fp_set: BTreeSet<String> = expected_fps.iter().cloned().collect();
    assert_eq!(reported_fps, expected_fp_set);
}

#[test]
fn curated_sast_rule_pack_covers_all_20_rules_with_metadata_and_tp_fp_tests() {
    let rules_root = workspace_root().join("rules").join("sast");
    assert!(rules_root.is_dir(), "missing rules/sast directory");

    let mut yaml_files = Vec::new();
    collect_yaml_files(&rules_root, &mut yaml_files);
    yaml_files.sort();
    assert_ne!(
        yaml_files.as_slice(),
        &[] as &[PathBuf],
        "expected curated SAST YAML rule files under rules/sast/"
    );

    let mut discovered: BTreeMap<String, ParsedYamlRule> = BTreeMap::new();
    for yaml_path in &yaml_files {
        let display_path = yaml_path.display();
        let raw = fs::read_to_string(yaml_path).expect("read SAST YAML rule");
        let parsed_rules = parse_yaml_rules(&raw);
        assert_ne!(
            parsed_rules.as_slice(),
            &[] as &[ParsedYamlRule],
            "YAML file {display_path} declared no rules"
        );

        let siblings = find_sibling_test_files(yaml_path);
        assert_ne!(
            siblings.as_slice(),
            &[] as &[PathBuf],
            "missing sibling test file for rule {display_path}"
        );

        let mut combined_tests = String::new();
        for sibling in &siblings {
            let content = fs::read_to_string(sibling).expect("read sibling test file");
            combined_tests.push_str(&content);
            combined_tests.push('\n');
        }

        for rule in parsed_rules {
            validate_yaml_rule_contract(&rule, yaml_path, &combined_tests);
            let rule_id = rule.rule_id.clone();
            let previous = discovered.insert(rule_id.clone(), rule);
            assert!(
                previous.is_none(),
                "duplicate SAST rule id '{rule_id}' in {display_path}"
            );
        }
    }

    assert_expected_curated_rules_present(&discovered);
}

#[test]
fn sast_matrix_fixtures_cover_all_five_languages_for_vulnerable_and_clean_corpora() {
    let root = workspace_root();
    let vuln_root = root.join(VULNERABLE_MATRIX_REL);
    let clean_root = root.join(CLEAN_MATRIX_REL);

    for rel in VULNERABLE_FIXTURE_FILES {
        let path = vuln_root.join(rel);
        assert!(path.is_file(), "missing vulnerable fixture {rel}");
        let content = fs::read_to_string(&path).expect("read vulnerable fixture");
        assert_ne!(content.trim(), "", "empty vulnerable fixture {rel}");
    }

    for rel in CLEAN_FIXTURE_FILES {
        let path = clean_root.join(rel);
        assert!(path.is_file(), "missing clean fixture {rel}");
        let content = fs::read_to_string(&path).expect("read clean fixture");
        assert_ne!(content.trim(), "", "empty clean fixture {rel}");
    }
}

#[test]
fn real_opengrep_detects_all_20_curated_rules_across_js_ts_python_go_and_java() {
    if std::env::var("EPHOR_RUN_REAL_ENGINES").is_err() {
        return;
    }

    let first_run = run_ephor_sast_scan(VULNERABLE_MATRIX_REL, "json");
    let first_stdout = String::from_utf8_lossy(&first_run.stdout);
    let first_stderr = String::from_utf8_lossy(&first_run.stderr);
    assert_eq!(
        first_run.status.code(),
        Some(1),
        "expected exit 1 on vulnerable matrix\nstdout:\n{first_stdout}\nstderr:\n{first_stderr}"
    );

    let first_doc: Value = serde_json::from_str(&first_stdout).expect("valid JSON report");
    assert_eq!(first_doc["schema_version"], 1);
    assert_eq!(first_doc["summary"]["engines_succeeded"], 1);
    assert_eq!(first_doc["summary"]["engines_failed"], 0);

    let findings = first_doc["findings"].as_array().expect("findings");
    assert_ne!(
        findings.as_slice(),
        &[] as &[Value],
        "expected active SAST findings on vulnerable matrix"
    );
    assert_eq!(first_doc["summary"]["total_active"], findings.len());

    assert_json_finding_invariants(findings);
    assert_json_covers_all_20_rules_and_languages(findings);

    let first_fps = extract_ordered_fingerprints(&first_doc);

    let second_run = run_ephor_sast_scan(VULNERABLE_MATRIX_REL, "json");
    assert_eq!(second_run.status.code(), Some(1));
    let second_stdout = String::from_utf8_lossy(&second_run.stdout);
    let second_doc: Value = serde_json::from_str(&second_stdout).expect("valid second JSON");
    let second_fps = extract_ordered_fingerprints(&second_doc);
    assert_eq!(first_fps, second_fps);

    let sarif_run = run_ephor_sast_scan(VULNERABLE_MATRIX_REL, "sarif");
    let sarif_stdout = String::from_utf8_lossy(&sarif_run.stdout);
    let sarif_stderr = String::from_utf8_lossy(&sarif_run.stderr);
    assert_eq!(
        sarif_run.status.code(),
        Some(1),
        "expected exit 1 for SARIF matrix\nstdout:\n{sarif_stdout}\nstderr:\n{sarif_stderr}"
    );
    let sarif_doc: Value = serde_json::from_str(&sarif_stdout).expect("valid SARIF JSON");
    assert_sarif_covers_matrix_and_fingerprints(&sarif_doc, &first_fps);
}

#[test]
fn real_opengrep_reports_zero_false_positives_on_clean_five_language_corpus() {
    if std::env::var("EPHOR_RUN_REAL_ENGINES").is_err() {
        return;
    }

    let json_run = run_ephor_sast_scan(CLEAN_MATRIX_REL, "json");
    let json_stdout = String::from_utf8_lossy(&json_run.stdout);
    let json_stderr = String::from_utf8_lossy(&json_run.stderr);
    assert_eq!(
        json_run.status.code(),
        Some(0),
        "expected exit 0 on clean matrix\nstdout:\n{json_stdout}\nstderr:\n{json_stderr}"
    );

    let json_doc: Value = serde_json::from_str(&json_stdout).expect("valid clean JSON");
    assert_eq!(json_doc["schema_version"], 1);
    assert_eq!(json_doc["summary"]["engines_succeeded"], 1);
    assert_eq!(json_doc["summary"]["engines_failed"], 0);
    assert_eq!(json_doc["summary"]["total_active"], 0);

    let findings = json_doc["findings"].as_array().expect("findings");
    assert_eq!(
        findings.as_slice(),
        &[] as &[Value],
        "expected zero false positives on clean corpus, got: {findings:?}"
    );

    let sarif_run = run_ephor_sast_scan(CLEAN_MATRIX_REL, "sarif");
    let sarif_stdout = String::from_utf8_lossy(&sarif_run.stdout);
    let sarif_stderr = String::from_utf8_lossy(&sarif_run.stderr);
    assert_eq!(
        sarif_run.status.code(),
        Some(0),
        "expected exit 0 for clean SARIF\nstdout:\n{sarif_stdout}\nstderr:\n{sarif_stderr}"
    );
    let sarif_doc: Value = serde_json::from_str(&sarif_stdout).expect("valid clean SARIF");
    assert_eq!(sarif_doc["version"], "2.1.0");
    let results_val = &sarif_doc["runs"][0]["results"];
    let results = results_val.as_array().expect("sarif results");
    assert_eq!(
        results.as_slice(),
        &[] as &[Value],
        "expected zero SARIF results on clean corpus, got: {results:?}"
    );
}
