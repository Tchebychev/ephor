use std::collections::BTreeMap;

use ephor_core::model::{
    EngineOutcome, EngineStatus, Finding, Location, Pillar, Remediation, ScanReport, ScanSummary,
    Severity, SuppressedFinding, SuppressionSource,
};
use ephor_core::reporter::Reporter;
use ephor_reporters::json::JsonReporter;
use ephor_reporters::sarif::SarifReporter;
use ephor_reporters::terminal::TerminalReporter;
use ephor_reporters::{create_reporter, OutputFormat};
use serde_json::Value;

fn make_finding(
    pillar: Pillar,
    rule_id: &str,
    severity: Severity,
    file: &str,
    start_line: u32,
    fingerprint: &str,
) -> Finding {
    Finding {
        pillar,
        rule_id: rule_id.to_string(),
        title: format!("Title for {rule_id}"),
        message: format!("Message for {rule_id}"),
        severity,
        location: Location {
            file: file.to_string(),
            start_line,
            end_line: Some(start_line),
            start_column: Some(1),
            end_column: Some(10),
        },
        fingerprint: fingerprint.to_string(),
        engine: "test-engine".to_string(),
        snippet: Some("safe snippet".to_string()),
        remediation: None,
        metadata: BTreeMap::new(),
    }
}

fn empty_report(target: &str) -> ScanReport {
    ScanReport {
        schema_version: ScanReport::CURRENT_SCHEMA_VERSION,
        target: target.to_string(),
        findings: Vec::new(),
        suppressed: Vec::new(),
        outcomes: Vec::new(),
        warnings: Vec::new(),
        dependency_graphs: None,
        summary: ScanSummary::default(),
    }
}

#[test]
fn reporter_factory_wires_all_output_formats() {
    assert_eq!(create_reporter(OutputFormat::Terminal).name(), "terminal");
    assert_eq!(create_reporter(OutputFormat::Json).name(), "json");
    assert_eq!(create_reporter(OutputFormat::Sarif).name(), "sarif");
}

#[test]
fn sarif_empty_report_satisfies_2_1_0_envelope_contract() {
    let rendered = SarifReporter
        .render(&empty_report("."))
        .expect("render empty SARIF");
    let doc: Value = serde_json::from_str(&rendered).expect("valid JSON");

    assert_eq!(
        doc["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    assert_eq!(doc["version"], "2.1.0");
    assert_eq!(doc["runs"].as_array().map(Vec::len), Some(1));
    assert_eq!(doc["runs"][0]["tool"]["driver"]["name"], "ephor");
    assert_eq!(
        doc["runs"][0]["tool"]["driver"]["rules"],
        serde_json::json!([])
    );
    assert_eq!(doc["runs"][0]["results"], serde_json::json!([]));
}

#[test]
fn sarif_maps_all_severities_and_deduplicates_shared_rules() {
    let severities = [
        (Severity::Critical, "error", "9.5"),
        (Severity::High, "error", "7.5"),
        (Severity::Medium, "warning", "5.0"),
        (Severity::Low, "note", "2.5"),
        (Severity::Info, "note", "0.1"),
    ];

    let mut findings = Vec::new();
    for (idx, (sev, _, _)) in severities.iter().enumerate() {
        let mut f = make_finding(
            Pillar::Sast,
            &format!("rule.sev.{idx}"),
            *sev,
            r"C:\repo\src\app.rs",
            u32::try_from(idx + 1).expect("small index"),
            &format!("fp-sev-{idx}"),
        );
        f.metadata
            .insert("cwe".to_string(), format!("CWE-{}", 100 + idx));
        findings.push(f);
    }

    // Duplicate rule_id must reuse the existing rule index rather than duplicating the rule entry.
    findings.push(make_finding(
        Pillar::Sast,
        "rule.sev.0",
        Severity::Critical,
        "src/other.rs",
        20,
        "fp-dup",
    ));

    let mut report = empty_report(r"C:\repo");
    report.summary.total_active = findings.len();
    report.findings = findings;

    let rendered = SarifReporter.render(&report).expect("render SARIF");
    let doc: Value = serde_json::from_str(&rendered).expect("parse SARIF");
    let rules = doc["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .expect("rules array");
    let results = doc["runs"][0]["results"].as_array().expect("results array");

    assert_eq!(rules.len(), 5);
    assert_eq!(results.len(), 6);

    for (idx, (_, expected_level, expected_score)) in severities.iter().enumerate() {
        assert_eq!(rules[idx]["defaultConfiguration"]["level"], *expected_level);
        assert_eq!(
            rules[idx]["properties"]["security-severity"],
            *expected_score
        );
        let tags = rules[idx]["properties"]["tags"].as_array().expect("tags");
        assert!(tags.iter().any(|t| t == &format!("CWE-{}", 100 + idx)));
        assert_eq!(results[idx]["ruleIndex"], idx);
        assert_eq!(results[idx]["level"], *expected_level);
        assert_eq!(
            results[idx]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/app.rs"
        );
        assert_eq!(
            results[idx]["partialFingerprints"]["ephor/v1"],
            format!("fp-sev-{idx}")
        );
        assert_eq!(
            results[idx]["partialFingerprints"]["primaryLocationLineHash"],
            format!("fp-sev-{idx}")
        );
    }

    assert_eq!(results[5]["ruleId"], "rule.sev.0");
    assert_eq!(results[5]["ruleIndex"], 0);
}

#[test]
fn sarif_sanitizes_uris_regions_empty_text_and_help_uri_schemes() {
    // Unsafe helpUri (`javascript:`) stripped; empty file falls back to "unknown";
    // multi-line region with end_column < start_column preserves end_column.
    let mut unsafe_uri = make_finding(
        Pillar::Sca,
        "rule.unsafe.uri",
        Severity::Medium,
        "",
        0,
        "fp-1",
    );
    unsafe_uri.title = String::new();
    unsafe_uri.message = String::new();
    unsafe_uri.location.end_line = Some(5);
    unsafe_uri.location.start_column = Some(20);
    unsafe_uri.location.end_column = Some(4);
    unsafe_uri.remediation = Some(Remediation {
        summary: "Upgrade dependency".to_string(),
        fixed_version: Some("2.0.0".to_string()),
        reference_url: Some("javascript:alert(1)".to_string()),
    });

    // Safe https helpUri preserved; leading slash stripped; same-line inverted end_column omitted.
    let mut same_line = make_finding(
        Pillar::Secrets,
        "rule.same.line",
        Severity::High,
        "/leading/slash/file.env",
        8,
        "fp-2",
    );
    same_line.location.end_line = Some(8);
    same_line.location.start_column = Some(15);
    same_line.location.end_column = Some(5);
    same_line.remediation = Some(Remediation {
        summary: "Rotate credential".to_string(),
        fixed_version: None,
        reference_url: Some("https://docs.example.test/rotate".to_string()),
    });

    let mut report = empty_report(r"C:\repo");
    report.findings = vec![unsafe_uri, same_line];
    report.summary.total_active = 2;

    let rendered = SarifReporter.render(&report).expect("render SARIF");
    let doc: Value = serde_json::from_str(&rendered).expect("parse SARIF");
    let rules = doc["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .expect("rules array");
    let results = doc["runs"][0]["results"].as_array().expect("results array");

    assert!(rules[0].get("helpUri").is_none());
    assert_eq!(rules[0]["shortDescription"]["text"], "rule.unsafe.uri");
    assert_eq!(
        results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "unknown"
    );
    let multi_region = &results[0]["locations"][0]["physicalLocation"]["region"];
    assert_eq!(multi_region["startLine"], 1);
    assert_eq!(multi_region["endLine"], 5);
    assert_eq!(multi_region["startColumn"], 20);
    assert_eq!(multi_region["endColumn"], 4);

    assert_eq!(rules[1]["helpUri"], "https://docs.example.test/rotate");
    assert_eq!(
        results[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "leading/slash/file.env"
    );
    let same_line_region = &results[1]["locations"][0]["physicalLocation"]["region"];
    assert_eq!(same_line_region["startLine"], 8);
    assert_eq!(same_line_region["startColumn"], 15);
    assert!(same_line_region.get("endColumn").is_none());
}

#[test]
fn json_reporter_roundtrips_scan_report_and_terminal_renders_all_outcome_states() {
    let active = make_finding(
        Pillar::Sast,
        "sast.py.sqli",
        Severity::High,
        "src/db.py",
        42,
        "abcdef0123456789",
    );
    let suppressed = SuppressedFinding {
        finding: make_finding(
            Pillar::Sca,
            "GHSA-0001",
            Severity::Medium,
            "Cargo.lock",
            12,
            "1111111111111111",
        ),
        source: SuppressionSource::Baseline,
        reason: "accepted legacy".to_string(),
    };

    let report = ScanReport {
        schema_version: ScanReport::CURRENT_SCHEMA_VERSION,
        target: "repo".to_string(),
        findings: vec![active],
        suppressed: vec![suppressed],
        outcomes: vec![
            EngineOutcome {
                engine: "opengrep".to_string(),
                pillar: Pillar::Sast,
                status: EngineStatus::Succeeded,
                findings_count: 1,
                duration_ms: 12,
            },
            EngineOutcome {
                engine: "osv-scanner".to_string(),
                pillar: Pillar::Sca,
                status: EngineStatus::Skipped {
                    reason: "no lockfile changes".to_string(),
                },
                findings_count: 0,
                duration_ms: 1,
            },
            EngineOutcome {
                engine: "plugin-x".to_string(),
                pillar: Pillar::Secrets,
                status: EngineStatus::Failed {
                    reason: "binary missing".to_string(),
                },
                findings_count: 0,
                duration_ms: 2,
            },
        ],
        warnings: vec!["expired waiver warning".to_string()],
        dependency_graphs: None,
        summary: ScanSummary {
            total_active: 1,
            total_suppressed: 1,
            by_severity: BTreeMap::from([(Severity::High, 1)]),
            by_pillar: BTreeMap::from([(Pillar::Sast, 1)]),
            engines_succeeded: 1,
            engines_skipped: 1,
            engines_failed: 1,
        },
    };

    let json = JsonReporter.render(&report).expect("render JSON");
    let decoded: ScanReport = serde_json::from_str(&json).expect("round-trip ScanReport");
    assert_eq!(decoded, report);

    let terminal = TerminalReporter.render(&report).expect("render terminal");
    assert!(terminal.contains("[HIGH] (SAST) sast.py.sqli — src/db.py:42"));
    assert!(terminal.contains("Fingerprint: abcdef012345"));
    assert!(terminal.contains("1 active, 1 suppressed"));
    assert!(terminal.contains("1 succeeded, 1 skipped, 1 failed"));
    assert!(terminal.contains("[ENGINE SKIPPED] osv-scanner (sca): no lockfile changes"));
    assert!(terminal.contains("[ENGINE ERROR] plugin-x (secrets): binary missing"));
    assert!(terminal.contains("[WARNING] expired waiver warning"));
}
