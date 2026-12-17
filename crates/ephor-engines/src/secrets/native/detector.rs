use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use ephor_core::fingerprint::{compute_fingerprint, normalize_path};
use ephor_core::model::{Finding, Location, Pillar, Remediation, Severity};

use crate::secrets::native::rules::{CompiledRule, CompiledRulePack, RuleCompileError};
use crate::secrets::redaction::{redact_secret, scrub_secret, REMEDIATION_SUMMARY};

/// Canonical engine identifier emitted by the native Rust secrets detector.
pub const NATIVE_SECRETS_ENGINE_NAME: &str = "ephor-secrets";

/// Synchronous single-buffer secret detector backed by `aho-corasick` + linear-time `regex`.
///
/// Raw secret strings are hashed into canonical SHA-256 fingerprints and immediately redacted in
/// memory so plaintext credentials never appear in emitted `Finding` values.
#[derive(Debug)]
pub struct NativeSecretsDetector {
    pack: CompiledRulePack,
}

impl NativeSecretsDetector {
    /// Creates a detector from an already-compiled rule pack.
    pub const fn new(pack: CompiledRulePack) -> Self {
        Self { pack }
    }

    /// Parses and compiles a TOML rule pack from a string.
    pub fn from_toml_str(raw: &str) -> Result<Self, RuleCompileError> {
        Ok(Self::new(CompiledRulePack::from_toml_str(raw)?))
    }

    /// Reads and compiles a TOML rule pack from disk.
    pub fn from_toml_file(path: &Path) -> Result<Self, RuleCompileError> {
        Ok(Self::new(CompiledRulePack::from_toml_file(path)?))
    }

    /// Exposes the compiled rule pack metadata and allowlist helpers.
    pub const fn pack(&self) -> &CompiledRulePack {
        &self.pack
    }

    /// Scans a full UTF-8 text buffer for secrets, respecting path allowlists, binary NUL checks,
    /// keyword pre-filtering, entropy thresholds, stopwords, and rule-level allowlists.
    pub fn scan_buffer(
        &self,
        file_path: &str,
        content: &str,
        commit: Option<&str>,
    ) -> Vec<Finding> {
        let normalized_file = normalize_path(file_path);
        if self.pack.is_path_allowlisted(&normalized_file)
            || content.is_empty()
            || content.as_bytes().contains(&0)
        {
            return Vec::new();
        }

        // Fast buffer-level pre-filter: most clean files hit zero candidate rules and exit here.
        let buffer_candidates = self.collect_candidate_rules(content);
        if buffer_candidates.is_empty() {
            return Vec::new();
        }

        let mut findings = Vec::new();
        let mut line_candidates = Vec::new();

        for (zero_idx, raw_line) in content.split('\n').enumerate() {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            if line.is_empty() {
                continue;
            }

            self.collect_candidate_rules_into(line, &mut line_candidates);
            if line_candidates.is_empty() {
                continue;
            }

            let line_number = u32::try_from(zero_idx.saturating_add(1)).unwrap_or(u32::MAX);
            for &rule_idx in &line_candidates {
                let rule = &self.pack.rules[rule_idx];
                self.scan_line_with_rule(
                    rule,
                    &normalized_file,
                    line_number,
                    line,
                    commit,
                    &mut findings,
                );
            }
        }

        findings
    }

    /// Scans a single source line (1-based `line_number`) — designed for streaming Git diffs.
    pub fn scan_line(
        &self,
        file_path: &str,
        line_number: u32,
        raw_line: &str,
        commit: Option<&str>,
    ) -> Vec<Finding> {
        let normalized_file = normalize_path(file_path);
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if self.pack.is_path_allowlisted(&normalized_file)
            || line.is_empty()
            || line.as_bytes().contains(&0)
        {
            return Vec::new();
        }

        let candidates = self.collect_candidate_rules(line);
        if candidates.is_empty() {
            return Vec::new();
        }

        let mut findings = Vec::new();
        for rule_idx in candidates {
            let rule = &self.pack.rules[rule_idx];
            self.scan_line_with_rule(
                rule,
                &normalized_file,
                line_number,
                line,
                commit,
                &mut findings,
            );
        }
        findings
    }

    fn collect_candidate_rules(&self, haystack: &str) -> Vec<usize> {
        let mut out = Vec::new();
        self.collect_candidate_rules_into(haystack, &mut out);
        out
    }

    fn collect_candidate_rules_into(&self, haystack: &str, out: &mut Vec<usize>) {
        out.clear();
        out.extend_from_slice(&self.pack.always_run_rules);

        if let Some(automaton) = &self.pack.keyword_automaton {
            // Overlapping search guarantees shorter keywords inside longer ones (e.g. "pat" inside
            // "glpat-" or "pat-na1-") never suppress a competing rule.
            for mat in automaton.find_overlapping_iter(haystack) {
                let rule_indices = &self.pack.keyword_to_rules[mat.pattern().as_usize()];
                out.extend_from_slice(rule_indices);
            }
        }

        out.sort_unstable();
        out.dedup();
    }

    fn scan_line_with_rule(
        &self,
        rule: &CompiledRule,
        normalized_file: &str,
        line_number: u32,
        line: &str,
        commit: Option<&str>,
        out: &mut Vec<Finding>,
    ) {
        for captures in rule.regex.captures_iter(line) {
            let Some(full_match) = captures.get(0) else {
                continue;
            };
            let Some(secret_match) = captures.get(rule.secret_group) else {
                continue;
            };

            let secret = secret_match.as_str();
            if secret.is_empty() {
                continue;
            }

            if let Some(min_entropy) = rule.entropy {
                if shannon_entropy(secret) < min_entropy {
                    continue;
                }
            }

            if self.is_suppressed(rule, normalized_file, full_match.as_str(), line, secret) {
                continue;
            }

            let start_col = byte_offset_to_1based_char_col(line, secret_match.start());
            let end_col = byte_offset_to_1based_char_col(line, secret_match.end())
                .saturating_sub(1)
                .max(start_col);

            out.push(build_finding(
                rule,
                normalized_file,
                line_number,
                start_col,
                end_col,
                secret,
                commit,
            ));
        }
    }

    fn is_suppressed(
        &self,
        rule: &CompiledRule,
        normalized_file: &str,
        full_match: &str,
        line: &str,
        secret: &str,
    ) -> bool {
        if self
            .pack
            .global_allowlists
            .iter()
            .any(|al| al.matches_finding(normalized_file, full_match, line, secret))
        {
            return true;
        }
        rule.allowlists
            .iter()
            .any(|al| al.matches_finding(normalized_file, full_match, line, secret))
    }
}

fn build_finding(
    rule: &CompiledRule,
    normalized_file: &str,
    line_number: u32,
    start_column: u32,
    end_column: u32,
    secret: &str,
    commit: Option<&str>,
) -> Finding {
    // Match the exact SHA-256 fingerprint input used by GitleaksAdapter so existing
    // .ephor-baseline.json files remain valid across the Strangler Fig cutover.
    let fingerprint = compute_fingerprint(Pillar::Secrets, &rule.id, normalized_file, secret);
    let redacted = redact_secret(secret);

    let mut metadata = BTreeMap::new();
    if let Some(sha) = commit.filter(|sha| !sha.is_empty()) {
        let safe_commit = scrub_secret(sha, secret, &redacted);
        metadata.insert("commit".to_string(), safe_commit);
    }

    let raw_title = if rule.description.is_empty() {
        format!("Hardcoded secret ({})", rule.id)
    } else {
        rule.description.clone()
    };
    let title = scrub_secret(&raw_title, secret, &redacted);
    let raw_message = format!("Potential secret detected (redacted: {redacted})");
    let message = scrub_secret(&raw_message, secret, &redacted);

    Finding {
        pillar: Pillar::Secrets,
        rule_id: rule.id.clone(),
        title,
        message,
        severity: Severity::Critical,
        location: Location {
            file: normalized_file.to_string(),
            start_line: line_number,
            end_line: Some(line_number),
            start_column: Some(start_column),
            end_column: Some(end_column),
        },
        fingerprint,
        engine: NATIVE_SECRETS_ENGINE_NAME.to_string(),
        snippet: Some(redacted),
        remediation: Some(Remediation {
            summary: REMEDIATION_SUMMARY.to_string(),
            fixed_version: None,
            reference_url: None,
        }),
        metadata,
    }
}

fn byte_offset_to_1based_char_col(line: &str, byte_offset: usize) -> u32 {
    let char_count = line
        .get(..byte_offset)
        .map_or(0, |prefix| prefix.chars().count());
    u32::try_from(char_count.saturating_add(1)).unwrap_or(u32::MAX)
}

/// Computes base-2 Shannon entropy across Unicode scalar values in `input`.
pub fn shannon_entropy(input: &str) -> f64 {
    let mut ascii_counts = [0_u32; 128];
    let mut non_ascii_counts: HashMap<char, u32> = HashMap::new();
    let mut total: u32 = 0;

    for ch in input.chars() {
        total = total.saturating_add(1);
        if (ch as u32) < 128 {
            let slot = ch as usize;
            ascii_counts[slot] = ascii_counts[slot].saturating_add(1);
        } else {
            let entry = non_ascii_counts.entry(ch).or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }

    if total == 0 {
        return 0.0;
    }

    let len = f64::from(total);
    let mut entropy = 0.0;

    for count in ascii_counts {
        if count > 0 {
            let prob = f64::from(count) / len;
            entropy -= prob * prob.log2();
        }
    }
    for count in non_ascii_counts.into_values() {
        if count > 0 {
            let prob = f64::from(count) / len;
            entropy -= prob * prob.log2();
        }
    }

    entropy
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::gitleaks::parse_gitleaks_json;

    #[test]
    fn rejects_malformed_rule_packs_with_clear_errors() {
        assert!(matches!(
            CompiledRulePack::from_toml_str("[[rules]\ninvalid"),
            Err(RuleCompileError::TomlParse(_))
        ));

        let empty_id = "[[rules]]\nid = \"  \"\nregex = \"abc\"\n";
        assert!(matches!(
            CompiledRulePack::from_toml_str(empty_id),
            Err(RuleCompileError::EmptyRuleId)
        ));

        let dup_id = concat!(
            "[[rules]]\nid = \"secrets.test.a\"\nregex = \"abc\"\n\n",
            "[[rules]]\nid = \"secrets.test.a\"\nregex = \"def\"\n",
        );
        assert!(matches!(
            CompiledRulePack::from_toml_str(dup_id),
            Err(RuleCompileError::DuplicateRuleId(ref id)) if id == "secrets.test.a"
        ));

        let bad_regex = "[[rules]]\nid = \"secrets.test.re\"\nregex = \"([unclosed\"\n";
        assert!(matches!(
            CompiledRulePack::from_toml_str(bad_regex),
            Err(RuleCompileError::InvalidRegex { ref rule_id, .. })
                if rule_id == "secrets.test.re"
        ));

        let bad_group =
            "[[rules]]\nid = \"secrets.test.grp\"\nregex = \"(abc)\"\nsecretGroup = 2\n";
        assert!(matches!(
            CompiledRulePack::from_toml_str(bad_group),
            Err(RuleCompileError::InvalidSecretGroup {
                ref rule_id,
                group: 2,
                max_group: 1
            }) if rule_id == "secrets.test.grp"
        ));

        let bad_entropy =
            "[[rules]]\nid = \"secrets.test.ent\"\nregex = \"(abc)\"\nentropy = -1.0\n";
        assert!(matches!(
            CompiledRulePack::from_toml_str(bad_entropy),
            Err(RuleCompileError::InvalidEntropy { ref rule_id, .. })
                if rule_id == "secrets.test.ent"
        ));
    }

    #[test]
    fn enforces_regex_targets_always_run_rules_crlf_and_binary_skip() {
        let pack = r#"
[[rules]]
id = "secrets.test.line-target"
description = "Line Target Rule"
regex = '(TOK_[A-Za-z0-9]{12})'
secretGroup = 1
keywords = []

[[rules.allowlists]]
regexTarget = "line"
regexes = ['(?i)skip-this-line']

[[rules.allowlists]]
regexTarget = "secret"
regexes = ['^TOK_000000000000$']
"#;
        let detector = NativeSecretsDetector::from_toml_str(pack).expect("compile pack");
        let real_tok = ["TOK_", "K8mN2pQ5rT9v"].concat();
        let blocked_line = format!("skip-this-line {real_tok}\r\n");
        let blocked_secret = "VAL=TOK_000000000000\r\n";
        let allowed_hit = format!("PROD_VAL={real_tok}\r\n");
        let buf = format!("{blocked_line}{blocked_secret}{allowed_hit}");

        let findings = detector.scan_buffer(r".\src\app.env", &buf, Some("deadbeef"));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].location.file, "src/app.env");
        assert_eq!(findings[0].location.start_line, 3);
        assert_eq!(findings[0].location.start_column, Some(10));
        assert_eq!(findings[0].location.end_column, Some(25));
        assert_eq!(findings[0].engine, NATIVE_SECRETS_ENGINE_NAME);
        assert_eq!(
            findings[0].metadata.get("commit").map(String::as_str),
            Some("deadbeef")
        );
        assert!(!findings[0].message.contains(&real_tok));

        // Binary buffers containing NUL bytes must be skipped.
        let binary_buf = format!("{allowed_hit}\0binary");
        assert_eq!(
            detector.scan_buffer("src/bin.dat", &binary_buf, None).len(),
            0
        );
    }

    #[test]
    fn matches_gitleaks_sha256_fingerprints_for_baseline_continuity() {
        let pack = r#"
[[rules]]
id = "secrets.aws.access-key-id"
description = "AWS Access Key ID"
regex = '\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b'
secretGroup = 1
keywords = ["akia", "asia", "abia", "acca"]
"#;
        let detector = NativeSecretsDetector::from_toml_str(pack).expect("compile pack");
        let aws_key = ["AK", "IA", "M7X4Q9K2P8R3T5V6"].concat();
        let line = format!("AWS_ACCESS_KEY_ID={aws_key}");

        let native_findings = detector.scan_buffer("deploy/prod.env", &line, None);
        assert_eq!(native_findings.len(), 1);

        let gitleaks_json = serde_json::json!([{
            "RuleID": "secrets.aws.access-key-id",
            "Description": "AWS Access Key ID",
            "File": "./deploy/prod.env",
            "StartLine": 1,
            "Secret": aws_key
        }])
        .to_string();
        let gitleaks_findings = parse_gitleaks_json(&gitleaks_json).expect("parse gitleaks");
        assert_eq!(gitleaks_findings.len(), 1);

        assert_eq!(
            native_findings[0].fingerprint,
            gitleaks_findings[0].fingerprint
        );
    }

    #[test]
    fn computes_expected_shannon_entropy() {
        assert!(shannon_entropy("").abs() < f64::EPSILON);
        assert!(shannon_entropy("aaaaaaaaaaaaaaaa").abs() < f64::EPSILON);
        assert!(shannon_entropy("K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5") > 4.5);
    }
}
