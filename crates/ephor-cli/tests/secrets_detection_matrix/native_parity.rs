use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use ephor_core::model::{Pillar, Severity};
use ephor_core::reporter::Reporter;
use ephor_core::runner::{RunOptions, Runner};
use ephor_core::scanner::{ScanMode, ScanRequest, Scanner};
use ephor_engines::secrets::gitleaks::parse_gitleaks_json;
use ephor_engines::secrets::native::{NativeSecretsDetector, NATIVE_SECRETS_ENGINE_NAME};
use ephor_reporters::json::JsonReporter;
use ephor_reporters::sarif::SarifReporter;
use ephor_reporters::terminal::TerminalReporter;

use crate::cases_false_positives::populate_false_positive_corpus;
use crate::toml_contract::REQUIRED_RULE_IDS;
use crate::{
    assert_no_plaintext_leaked, assert_valid_sha256_hex, build_full_matrix_cases,
    format_file_wrapper, init_temp_git_repo, join, run_ephor_secrets_scan, workspace_root,
    workspace_rules_dir, write_matrix_repo, MatrixCase, StaticSecretsScanner, TempDirGuard,
};

fn load_native_detector() -> NativeSecretsDetector {
    let toml_path = workspace_rules_dir().join("secrets").join("gitleaks.toml");
    NativeSecretsDetector::from_toml_file(&toml_path).expect("compile curated gitleaks.toml")
}

fn group_matrix_files(cases: &[MatrixCase]) -> BTreeMap<&'static str, String> {
    let mut lines_by_file: BTreeMap<&'static str, Vec<&str>> = BTreeMap::new();
    for case in cases {
        lines_by_file
            .entry(case.file)
            .or_default()
            .push(case.file_line.as_str());
    }
    lines_by_file
        .into_iter()
        .map(|(rel, lines)| (rel, format_file_wrapper(rel, &lines)))
        .collect()
}

fn collect_relative_files(root: &Path, dir: &Path, out: &mut Vec<(String, String)>) {
    let entries = fs::read_dir(dir).expect("read directory");
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_relative_files(root, &path, out);
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .expect("strip root")
                .to_string_lossy()
                .replace('\\', "/");
            if let Ok(content) = fs::read_to_string(&path) {
                out.push((rel, content));
            }
        }
    }
}

#[test]
fn native_detector_detects_all_curated_rules_and_variants_with_zero_leaks() {
    let detector = load_native_detector();
    assert_eq!(detector.pack().rule_count(), REQUIRED_RULE_IDS.len());

    let cases = build_full_matrix_cases();
    let files = group_matrix_files(&cases);

    let mut all_findings = Vec::new();
    let mut actual_pairs: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut detected_rules: BTreeSet<String> = BTreeSet::new();

    for (rel, content) in &files {
        for finding in detector.scan_buffer(rel, content, None) {
            assert_eq!(finding.pillar, Pillar::Secrets);
            assert_eq!(finding.severity, Severity::Critical);
            assert_eq!(finding.engine, NATIVE_SECRETS_ENGINE_NAME);
            assert_valid_sha256_hex(&finding.fingerprint);
            let snippet = finding.snippet.as_deref().expect("redacted snippet");
            assert!(snippet.contains("REDACTED"));

            detected_rules.insert(finding.rule_id.clone());
            *actual_pairs
                .entry((finding.location.file.clone(), finding.rule_id.clone()))
                .or_insert(0) += 1;
            all_findings.push(finding);
        }
    }

    let mut expected_pairs: BTreeMap<(String, String), usize> = BTreeMap::new();
    for case in &cases {
        *expected_pairs
            .entry((case.file.to_string(), case.rule_id.to_string()))
            .or_insert(0) += 1;
    }
    assert_eq!(
        actual_pairs, expected_pairs,
        "native detector (file, rule_id) counts drifted from 155-rule matrix"
    );

    let required_rules: BTreeSet<String> =
        REQUIRED_RULE_IDS.iter().map(|s| (*s).to_string()).collect();
    assert_eq!(
        detected_rules, required_rules,
        "native detector must trigger all 155 curated secret rules"
    );

    let scanners: Vec<Box<dyn Scanner>> = vec![Box::new(StaticSecretsScanner {
        findings: all_findings,
    })];
    let target = TempDirGuard::new("ephor-native-secrets-report");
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

    let json_out = JsonReporter.render(&report).expect("render JSON");
    let sarif_out = SarifReporter.render(&report).expect("render SARIF");
    let term_out = TerminalReporter.render(&report).expect("render terminal");
    assert_no_plaintext_leaked(&json_out, &cases, "native-JSON");
    assert_no_plaintext_leaked(&sarif_out, &cases, "native-SARIF");
    assert_no_plaintext_leaked(&term_out, &cases, "native-terminal");
}

#[test]
fn native_detector_matches_gitleaks_sha256_fingerprints_across_all_curated_rules() {
    let detector = load_native_detector();
    let cases = build_full_matrix_cases();
    let files = group_matrix_files(&cases);

    let mut native_fps: BTreeSet<String> = BTreeSet::new();
    for (rel, content) in &files {
        for finding in detector.scan_buffer(rel, content, None) {
            native_fps.insert(finding.fingerprint);
        }
    }

    let gitleaks_items: Vec<serde_json::Value> = cases
        .iter()
        .enumerate()
        .map(|(idx, case)| {
            // `secrets.generic.database-url` matches up to `@host[:port]` (excluding `/db`).
            let captured = if case.rule_id == "secrets.generic.database-url" {
                if let Some(at_pos) = case.raw_secret.find('@') {
                    let host_part = &case.raw_secret[at_pos..];
                    host_part
                        .find('/')
                        .map_or(case.raw_secret.as_str(), |slash| {
                            &case.raw_secret[..at_pos + slash]
                        })
                } else {
                    case.raw_secret.as_str()
                }
            } else {
                case.raw_secret.as_str()
            };
            serde_json::json!({
                "RuleID": case.rule_id,
                "Description": "Synthetic parity item",
                "File": case.file,
                "StartLine": idx + 1,
                "Secret": captured,
            })
        })
        .collect();
    let raw_json = serde_json::to_string(&gitleaks_items).expect("serialize items");
    let gitleaks_fps: BTreeSet<String> = parse_gitleaks_json(&raw_json)
        .expect("parse gitleaks JSON")
        .into_iter()
        .map(|f| f.fingerprint)
        .collect();

    assert_eq!(
        native_fps, gitleaks_fps,
        "native detector SHA-256 fingerprints must match Gitleaks 1-to-1 for baseline continuity"
    );
}

#[test]
fn native_detector_matches_real_gitleaks_binary_fingerprints_1_to_1() {
    if std::env::var("EPHOR_RUN_REAL_ENGINES").as_deref() != Ok("1") {
        return;
    }

    let detector = load_native_detector();
    let cases = build_full_matrix_cases();
    let files = group_matrix_files(&cases);

    let mut native_fps: BTreeSet<String> = BTreeSet::new();
    for (rel, content) in &files {
        for finding in detector.scan_buffer(rel, content, None) {
            native_fps.insert(finding.fingerprint);
        }
    }

    let repo = init_temp_git_repo("ephor-native-vs-gitleaks-parity");
    write_matrix_repo(repo.path(), &cases);
    let out = run_ephor_secrets_scan(repo.path(), "json", &[]);
    assert_eq!(out.status.code(), Some(1));

    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).expect("parse real JSON");
    let real_gitleaks_fps: BTreeSet<String> = doc["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .map(|f| f["fingerprint"].as_str().expect("fingerprint").to_string())
        .collect();

    assert_eq!(
        native_fps, real_gitleaks_fps,
        "native Rust detector fingerprints drifted from real Gitleaks 8.30.1 binary"
    );
}

#[test]
fn native_detector_suppresses_all_allowlists_stopwords_and_near_misses() {
    let detector = load_native_detector();
    let dir = TempDirGuard::new("ephor-native-secrets-fp");
    populate_false_positive_corpus(dir.path());

    let mut files = Vec::new();
    collect_relative_files(dir.path(), dir.path(), &mut files);
    assert_ne!(files.len(), 0, "FP corpus must contain files");

    let mut unexpected = Vec::new();
    for (rel, content) in files {
        unexpected.extend(detector.scan_buffer(&rel, &content, None));
    }
    assert_eq!(
        unexpected.len(),
        0,
        "native detector produced false positives: {unexpected:?}"
    );
}

#[test]
fn native_detector_handles_same_line_multi_leaks_and_scan_line() {
    let detector = load_native_detector();
    let aws_first = join(&["AK", "IA", "M7X4Q9K2P8R3T5V6"]);
    let aws_second = join(&["AK", "IA", "W9N2B4C6D8F1G3H5"]);
    let gh_tok = join(&["gh", "p_", "9a8B7c6D5e4F3g2H1i0J9k8L7m6N5o0HdpIZ"]);

    let mut buf = String::new();
    let _ = writeln!(buf, "PAIR=\"{aws_first} {gh_tok}\"");
    let _ = writeln!(buf, "KEYS=\"{aws_first} {aws_second}\"");

    let buf_findings = detector.scan_buffer("app/multi.env", &buf, None);
    assert_eq!(buf_findings.len(), 4);
    let distinct_fps: BTreeSet<&str> = buf_findings
        .iter()
        .map(|f| f.fingerprint.as_str())
        .collect();
    assert_eq!(
        distinct_fps.len(),
        3,
        "two distinct AWS keys + one GitHub PAT = 3 unique fingerprints"
    );

    let single_line = format!("PAIR=\"{aws_first} {gh_tok}\"");
    let line_findings = detector.scan_line("app/multi.env", 7, &single_line, Some("abc1234"));
    assert_eq!(line_findings.len(), 2);
    for finding in &line_findings {
        assert_eq!(finding.location.start_line, 7);
        assert_eq!(
            finding.metadata.get("commit").map(String::as_str),
            Some("abc1234")
        );
        assert!(!finding.message.contains(&aws_first));
        assert!(!finding.message.contains(&gh_tok));
    }
}

#[test]
fn native_detector_self_scans_workspace_crates_with_zero_false_positives() {
    let detector = load_native_detector();
    let crates_dir = workspace_root().join("crates");

    let mut files = Vec::new();
    collect_relative_files(&crates_dir, &crates_dir, &mut files);
    assert_ne!(files.len(), 0, "crates/ must contain Rust source files");

    let mut unexpected = Vec::new();
    for (rel, content) in files {
        if Path::new(&rel)
            .extension()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
        {
            unexpected.extend(detector.scan_buffer(&rel, &content, None));
        }
    }
    assert_eq!(
        unexpected.len(),
        0,
        "native self-scan of crates/ found false positives or raw literals: {unexpected:?}"
    );
}
