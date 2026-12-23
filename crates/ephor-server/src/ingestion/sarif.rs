//! `SARIF 2.1.0` parser converting third-party and `ephor` SARIF documents into normalized
//! [`ephor_core::model::ScanReport`] instances with deterministic SHA-256 fingerprints.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::str::FromStr;

use ephor_core::fingerprint::{compute_fingerprint, normalize_path};
use ephor_core::model::{
    EngineOutcome, EngineStatus, Finding, Location, Pillar, Remediation, ScanReport, ScanSummary,
    Severity, SuppressedFinding, SuppressionSource,
};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SarifDocument {
    version: Option<String>,
    runs: Option<Vec<SarifRun>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SarifRun {
    tool: Option<SarifTool>,
    #[serde(default)]
    results: Vec<SarifResult>,
    #[serde(default)]
    invocations: Vec<SarifInvocation>,
    #[serde(default)]
    properties: Option<BTreeMap<String, Value>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SarifTool {
    driver: Option<SarifDriver>,
    #[serde(default)]
    extensions: Vec<SarifDriver>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SarifDriver {
    name: Option<String>,
    #[serde(default)]
    rules: Vec<SarifRule>,
    #[serde(default)]
    properties: Option<BTreeMap<String, Value>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SarifRule {
    id: String,
    name: Option<String>,
    short_description: Option<SarifMessage>,
    full_description: Option<SarifMessage>,
    help: Option<SarifMessage>,
    help_uri: Option<String>,
    default_configuration: Option<SarifRuleConfig>,
    #[serde(default)]
    properties: Option<BTreeMap<String, Value>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SarifRuleConfig {
    level: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SarifMessage {
    text: Option<String>,
    markdown: Option<String>,
}

impl SarifMessage {
    fn best_text(&self) -> Option<&str> {
        self.text
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.markdown
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    rule_id: Option<String>,
    rule_index: Option<usize>,
    level: Option<String>,
    message: Option<SarifMessage>,
    #[serde(default)]
    locations: Vec<SarifLocation>,
    #[serde(default)]
    partial_fingerprints: BTreeMap<String, String>,
    #[serde(default)]
    fingerprints: BTreeMap<String, String>,
    #[serde(default)]
    suppressions: Vec<SarifSuppression>,
    #[serde(default)]
    properties: Option<BTreeMap<String, Value>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation {
    physical_location: Option<SarifPhysicalLocation>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation {
    artifact_location: Option<SarifArtifactLocation>,
    region: Option<SarifRegion>,
    context_region: Option<SarifRegion>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SarifArtifactLocation {
    uri: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    start_line: Option<u32>,
    end_line: Option<u32>,
    start_column: Option<u32>,
    end_column: Option<u32>,
    snippet: Option<SarifArtifactContent>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SarifArtifactContent {
    text: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SarifSuppression {
    kind: Option<String>,
    status: Option<String>,
    justification: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SarifInvocation {
    execution_successful: Option<bool>,
}

/// Parses a `SARIF 2.1.0` JSON byte slice into a normalized [`ScanReport`].
///
/// Computes deterministic SHA-256 fingerprints via `ephor_core::fingerprint::compute_fingerprint`
/// whenever `partialFingerprints["ephor/v1"]` is absent.
#[allow(clippy::too_many_lines)]
pub fn parse_sarif_to_scan_report(raw_bytes: &[u8]) -> Result<ScanReport, String> {
    let doc: SarifDocument =
        serde_json::from_slice(raw_bytes).map_err(|err| format!("invalid SARIF JSON: {err}"))?;

    let version = doc
        .version
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| "SARIF document missing 'version' field".to_string())?;
    if !version.starts_with("2.1.") {
        return Err(format!(
            "unsupported SARIF version '{version}' (expected 2.1.0)"
        ));
    }

    let runs = doc
        .runs
        .ok_or_else(|| "SARIF document missing 'runs' array".to_string())?;

    let mut findings = Vec::new();
    let mut suppressed = Vec::new();
    let mut outcomes = Vec::new();

    for run in runs {
        let driver = run.tool.as_ref().and_then(|t| t.driver.as_ref());
        let driver_name = driver
            .and_then(|d| d.name.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("sarif")
            .to_string();

        let mut rules_by_id: HashMap<String, SarifRule> = HashMap::new();
        let mut driver_rules: Vec<SarifRule> = Vec::new();
        if let Some(d) = driver {
            driver_rules.clone_from(&d.rules);
            for rule in &d.rules {
                rules_by_id.insert(rule.id.clone(), rule.clone());
            }
        }
        if let Some(tool) = &run.tool {
            for ext in &tool.extensions {
                for rule in &ext.rules {
                    rules_by_id
                        .entry(rule.id.clone())
                        .or_insert_with(|| rule.clone());
                }
            }
        }

        let invocation_failed = run
            .invocations
            .iter()
            .any(|inv| inv.execution_successful == Some(false));

        let mut counts_by_engine_pillar: BTreeMap<(String, Pillar), usize> = BTreeMap::new();

        for result in &run.results {
            let rule = lookup_rule(result, &driver_rules, &rules_by_id);
            let rule_id = result
                .rule_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| rule.map(|r| r.id.as_str()))
                .unwrap_or("sarif.unknown")
                .to_string();

            let engine = prop_str(result.properties.as_ref(), "engine")
                .map_or_else(|| driver_name.clone(), str::to_string);

            let pillar = resolve_pillar(result, rule, &driver_name, &rule_id);
            let severity = resolve_severity(result, rule);
            let (location, snippet) = extract_location_and_snippet(result);

            let title = rule
                .and_then(|r| {
                    r.short_description
                        .as_ref()
                        .and_then(SarifMessage::best_text)
                        .or_else(|| r.name.as_deref().map(str::trim).filter(|s| !s.is_empty()))
                })
                .unwrap_or(&rule_id)
                .to_string();

            let message = result
                .message
                .as_ref()
                .and_then(SarifMessage::best_text)
                .or_else(|| {
                    rule.and_then(|r| {
                        r.full_description
                            .as_ref()
                            .and_then(SarifMessage::best_text)
                    })
                })
                .unwrap_or(&title)
                .to_string();

            let remediation = build_remediation(result, rule);
            let metadata = build_metadata(result, rule);

            let fingerprint = resolve_fingerprint(
                result,
                pillar,
                &rule_id,
                &location,
                snippet.as_deref(),
                &title,
            );

            let finding = Finding {
                pillar,
                rule_id,
                title,
                message,
                severity,
                location,
                fingerprint,
                engine: engine.clone(),
                snippet,
                remediation,
                metadata,
            };

            if let Some((source, reason)) = extract_active_suppression(result) {
                suppressed.push(SuppressedFinding {
                    finding,
                    source,
                    reason,
                });
                counts_by_engine_pillar.entry((engine, pillar)).or_insert(0);
            } else {
                *counts_by_engine_pillar.entry((engine, pillar)).or_insert(0) += 1;
                findings.push(finding);
            }
        }

        // Synthesize outcomes for empty runs (e.g. clean SARIF scan) from run/driver properties or driver name.
        if counts_by_engine_pillar.is_empty() {
            let inferred_pillars = infer_empty_run_pillars(&run, driver, &driver_name);
            for pillar in inferred_pillars {
                counts_by_engine_pillar.insert((driver_name.clone(), pillar), 0);
            }
        }

        for ((engine, pillar), count) in counts_by_engine_pillar {
            let status = if invocation_failed {
                EngineStatus::Failed {
                    reason: "SARIF invocation reported executionSuccessful=false".to_string(),
                }
            } else {
                EngineStatus::Succeeded
            };
            outcomes.push(EngineOutcome {
                engine,
                pillar,
                status,
                findings_count: count,
                duration_ms: 0,
            });
        }
    }

    let summary = build_scan_summary(&findings, &suppressed, &outcomes);

    Ok(ScanReport {
        schema_version: ScanReport::CURRENT_SCHEMA_VERSION,
        target: ".".to_string(),
        findings,
        suppressed,
        outcomes,
        warnings: Vec::new(),
        dependency_graphs: None,
        summary,
    })
}

/// Resolves the [`Pillar`] of a raw JSON SARIF `result` (and optional matching `rule`) using the
/// exact same precedence as [`parse_sarif_to_scan_report`].
pub(crate) fn resolve_pillar_from_json(
    result: &Value,
    rule: Option<&Value>,
    driver_name: &str,
    rule_id: &str,
) -> Pillar {
    if let Some(p) = result
        .pointer("/properties/pillar")
        .and_then(Value::as_str)
        .and_then(|s| Pillar::from_str(s).ok())
    {
        return p;
    }
    if let Some(p) = rule
        .and_then(|r| r.pointer("/properties/pillar"))
        .and_then(Value::as_str)
        .and_then(|s| Pillar::from_str(s).ok())
    {
        return p;
    }

    for tags in [
        result.pointer("/properties/tags").and_then(Value::as_array),
        rule.and_then(|r| r.pointer("/properties/tags"))
            .and_then(Value::as_array),
    ]
    .into_iter()
    .flatten()
    {
        for tag in tags.iter().filter_map(Value::as_str) {
            let lower = tag.trim().to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "secrets" | "secret" | "credential" | "credentials" | "cwe-798"
            ) {
                return Pillar::Secrets;
            }
            if matches!(
                lower.as_str(),
                "sca" | "dependency" | "dependencies" | "cve" | "ghsa"
            ) {
                return Pillar::Sca;
            }
            if lower == "sast" {
                return Pillar::Sast;
            }
        }
    }

    infer_pillar_from_names(driver_name, rule_id)
}

fn lookup_rule<'a>(
    result: &SarifResult,
    driver_rules: &'a [SarifRule],
    rules_by_id: &'a HashMap<String, SarifRule>,
) -> Option<&'a SarifRule> {
    if let Some(id) = result
        .rule_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(rule) = rules_by_id.get(id) {
            return Some(rule);
        }
    }
    result.rule_index.and_then(|idx| driver_rules.get(idx))
}

fn resolve_pillar(
    result: &SarifResult,
    rule: Option<&SarifRule>,
    driver_name: &str,
    rule_id: &str,
) -> Pillar {
    if let Some(p) =
        prop_str(result.properties.as_ref(), "pillar").and_then(|s| Pillar::from_str(s).ok())
    {
        return p;
    }
    if let Some(p) = rule
        .and_then(|r| prop_str(r.properties.as_ref(), "pillar"))
        .and_then(|s| Pillar::from_str(s).ok())
    {
        return p;
    }

    for props in [
        result.properties.as_ref(),
        rule.and_then(|r| r.properties.as_ref()),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(tags) = props.get("tags").and_then(Value::as_array) {
            for tag in tags.iter().filter_map(Value::as_str) {
                let lower = tag.trim().to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "secrets" | "secret" | "credential" | "credentials" | "cwe-798"
                ) {
                    return Pillar::Secrets;
                }
                if matches!(
                    lower.as_str(),
                    "sca" | "dependency" | "dependencies" | "cve" | "ghsa"
                ) {
                    return Pillar::Sca;
                }
                if lower == "sast" {
                    return Pillar::Sast;
                }
            }
        }
    }

    infer_pillar_from_names(driver_name, rule_id)
}

pub(crate) fn infer_pillar_from_names(driver_name: &str, rule_id: &str) -> Pillar {
    let lower_driver = driver_name.to_ascii_lowercase();
    let lower_rule = rule_id.to_ascii_lowercase();

    if lower_driver.contains("gitleaks")
        || lower_driver.contains("trufflehog")
        || lower_driver.contains("detect-secrets")
        || lower_driver.contains("secret")
        || lower_rule.starts_with("secrets.")
        || lower_rule.contains("secret")
        || lower_rule.contains("private-key")
        || lower_rule.contains("api-key")
        || lower_rule.contains("access-token")
        || lower_rule.contains("access-key")
    {
        return Pillar::Secrets;
    }

    if lower_driver.contains("osv")
        || lower_driver.contains("trivy")
        || lower_driver.contains("grype")
        || lower_driver.contains("dependabot")
        || lower_driver.contains("cargo-audit")
        || lower_driver.contains("npm-audit")
        || lower_rule.starts_with("cve-")
        || lower_rule.starts_with("ghsa-")
        || lower_rule.starts_with("rustsec-")
        || lower_rule.starts_with("pysec-")
    {
        return Pillar::Sca;
    }

    Pillar::Sast
}

fn resolve_severity(result: &SarifResult, rule: Option<&SarifRule>) -> Severity {
    if let Some(sev) =
        prop_str(result.properties.as_ref(), "severity").and_then(|s| Severity::from_str(s).ok())
    {
        return sev;
    }

    if let Some(score) = extract_security_severity_score(result.properties.as_ref())
        .or_else(|| extract_security_severity_score(rule.and_then(|r| r.properties.as_ref())))
    {
        return score_to_severity(score);
    }

    let level = result.level.as_deref().or_else(|| {
        rule.and_then(|r| r.default_configuration.as_ref())
            .and_then(|cfg| cfg.level.as_deref())
    });

    match level.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        Some("error") => Severity::High,
        Some("note") => Severity::Low,
        Some("none") => Severity::Info,
        // `"warning"` and unspecified SARIF levels map to `Medium`.
        _ => Severity::Medium,
    }
}

fn extract_security_severity_score(props: Option<&BTreeMap<String, Value>>) -> Option<f64> {
    let val = props?.get("security-severity")?;
    match val {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

fn score_to_severity(score: f64) -> Severity {
    if score >= 9.0 {
        Severity::Critical
    } else if score >= 7.0 {
        Severity::High
    } else if score >= 4.0 {
        Severity::Medium
    } else if score >= 1.0 {
        Severity::Low
    } else {
        Severity::Info
    }
}

fn extract_location_and_snippet(result: &SarifResult) -> (Location, Option<String>) {
    let phys = result
        .locations
        .first()
        .and_then(|loc| loc.physical_location.as_ref());

    let raw_uri = phys
        .and_then(|p| p.artifact_location.as_ref())
        .and_then(|a| a.uri.as_deref())
        .unwrap_or("unknown");
    let file = clean_sarif_uri(raw_uri);

    let region = phys.and_then(|p| p.region.as_ref());
    let start_line = region.and_then(|r| r.start_line).unwrap_or(1);
    let end_line = region.and_then(|r| r.end_line);
    let start_column = region.and_then(|r| r.start_column);
    let end_column = region.and_then(|r| r.end_column);

    let snippet = region
        .and_then(|r| r.snippet.as_ref())
        .and_then(|s| s.text.as_deref())
        .or_else(|| {
            phys.and_then(|p| p.context_region.as_ref())
                .and_then(|r| r.snippet.as_ref())
                .and_then(|s| s.text.as_deref())
        })
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    (
        Location {
            file,
            start_line,
            end_line,
            start_column,
            end_column,
        },
        snippet,
    )
}

pub(crate) fn clean_sarif_uri(raw: &str) -> String {
    let stripped = raw
        .trim()
        .strip_prefix("file://")
        .unwrap_or_else(|| raw.trim());
    let normalized = normalize_path(stripped);
    let clean = normalized.trim_start_matches('/');
    if clean.is_empty() {
        "unknown".to_string()
    } else {
        clean.to_string()
    }
}

fn build_remediation(result: &SarifResult, rule: Option<&SarifRule>) -> Option<Remediation> {
    let summary = rule
        .and_then(|r| r.help.as_ref())
        .and_then(SarifMessage::best_text)
        .or_else(|| prop_str(result.properties.as_ref(), "remediation"))
        .map(str::to_string);
    let fixed_version = prop_str(result.properties.as_ref(), "fixed_version")
        .or_else(|| prop_str(result.properties.as_ref(), "fixedVersion"))
        .map(str::to_string);
    let reference_url = rule
        .and_then(|r| r.help_uri.as_deref())
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(str::to_string);

    if summary.is_none() && fixed_version.is_none() && reference_url.is_none() {
        return None;
    }

    Some(Remediation {
        summary: summary.unwrap_or_else(|| "Review and remediate this finding.".to_string()),
        fixed_version,
        reference_url,
    })
}

fn build_metadata(result: &SarifResult, rule: Option<&SarifRule>) -> BTreeMap<String, String> {
    let mut meta = BTreeMap::new();

    if let Some(tags) = rule
        .and_then(|r| r.properties.as_ref())
        .and_then(|p| p.get("tags"))
        .and_then(Value::as_array)
    {
        for tag in tags.iter().filter_map(Value::as_str) {
            let trimmed = tag.trim();
            let upper = trimmed.to_ascii_uppercase();
            if upper.starts_with("CWE-") {
                meta.entry("cwe".to_string())
                    .or_insert_with(|| upper.clone());
            } else if upper.starts_with("CVE-") {
                meta.entry("cve".to_string())
                    .or_insert_with(|| upper.clone());
            }
        }
    }

    if let Some(props) = &result.properties {
        for (k, v) in props {
            if matches!(k.as_str(), "pillar" | "severity" | "engine") {
                continue;
            }
            match v {
                Value::String(s) if !s.trim().is_empty() => {
                    meta.insert(k.clone(), s.clone());
                }
                Value::Number(n) => {
                    meta.insert(k.clone(), n.to_string());
                }
                Value::Bool(b) => {
                    meta.insert(k.clone(), b.to_string());
                }
                _ => {}
            }
        }
    }

    meta
}

fn resolve_fingerprint(
    result: &SarifResult,
    pillar: Pillar,
    rule_id: &str,
    location: &Location,
    snippet: Option<&str>,
    title: &str,
) -> String {
    if let Some(fp) = result
        .partial_fingerprints
        .get("ephor/v1")
        .or_else(|| result.fingerprints.get("ephor/v1"))
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return fp.to_string();
    }

    let context = snippet
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(
            || format!("{title}:{}", location.start_line),
            str::to_string,
        );
    compute_fingerprint(pillar, rule_id, &location.file, &context)
}

fn extract_active_suppression(result: &SarifResult) -> Option<(SuppressionSource, String)> {
    for sup in &result.suppressions {
        let rejected = sup
            .status
            .as_deref()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("rejected"));
        if rejected {
            continue;
        }
        let source = match sup.kind.as_deref().map(str::trim) {
            Some(k) if k.eq_ignore_ascii_case("inSource") => SuppressionSource::Inline,
            _ => SuppressionSource::Baseline,
        };
        let reason = sup
            .justification
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("suppressed in SARIF")
            .to_string();
        return Some((source, reason));
    }
    None
}

fn infer_empty_run_pillars(
    run: &SarifRun,
    driver: Option<&SarifDriver>,
    driver_name: &str,
) -> BTreeSet<Pillar> {
    let mut pillars = BTreeSet::new();

    for props in [
        run.properties.as_ref(),
        driver.and_then(|d| d.properties.as_ref()),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(arr) = props.get("pillars").and_then(Value::as_array) {
            for p in arr.iter().filter_map(Value::as_str) {
                if let Ok(parsed) = Pillar::from_str(p) {
                    pillars.insert(parsed);
                }
            }
        }
    }

    if pillars.is_empty() {
        if let Some(d) = driver {
            for rule in &d.rules {
                if let Some(p) = prop_str(rule.properties.as_ref(), "pillar")
                    .and_then(|s| Pillar::from_str(s).ok())
                {
                    pillars.insert(p);
                }
            }
        }
    }

    if pillars.is_empty() {
        pillars.insert(infer_pillar_from_names(driver_name, ""));
    }

    pillars
}

fn prop_str<'a>(props: Option<&'a BTreeMap<String, Value>>, key: &str) -> Option<&'a str> {
    props
        .and_then(|m| m.get(key))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn build_scan_summary(
    findings: &[Finding],
    suppressed: &[SuppressedFinding],
    outcomes: &[EngineOutcome],
) -> ScanSummary {
    let mut by_severity = BTreeMap::new();
    let mut by_pillar = BTreeMap::new();
    for f in findings {
        *by_severity.entry(f.severity).or_insert(0) += 1;
        *by_pillar.entry(f.pillar).or_insert(0) += 1;
    }

    let mut engines_succeeded = 0usize;
    let mut engines_failed = 0usize;
    let mut engines_skipped = 0usize;
    for o in outcomes {
        match o.status {
            EngineStatus::Succeeded => engines_succeeded += 1,
            EngineStatus::Failed { .. } => engines_failed += 1,
            EngineStatus::Skipped { .. } => engines_skipped += 1,
        }
    }

    ScanSummary {
        total_active: findings.len(),
        total_suppressed: suppressed.len(),
        by_severity,
        by_pillar,
        engines_succeeded,
        engines_failed,
        engines_skipped,
    }
}
