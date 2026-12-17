use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use ephor_core::fingerprint::{compute_fingerprint, normalize_path};
use ephor_core::model::{Finding, Location, Pillar, Remediation, Severity};

use crate::secrets::native::decoders::{
    extract_base64_decoded_segments, has_percent_escape, percent_decode_ascii, DecoderKind,
};
use crate::secrets::native::rules::{CompiledRule, CompiledRulePack, RuleCompileError};
use crate::secrets::native::validators::validate_secret;
use crate::secrets::redaction::{redact_secret, scrub_secret, REMEDIATION_SUMMARY};

/// Canonical engine identifier emitted by the native Rust secrets detector.
pub const NATIVE_SECRETS_ENGINE_NAME: &str = "ephor-secrets";

struct LineContext<'a> {
    normalized_file: &'a str,
    line_number: u32,
    line: &'a str,
    remaining_buffer: Option<&'a str>,
    commit: Option<&'a str>,
    decoded_from: Option<DecoderKind>,
    encoded_source: Option<&'a str>,
}

struct RecordedMatch {
    rule_id: String,
    raw_secret: String,
    percent_decoded_secret: String,
}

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

        // Fast buffer-level pre-filter when no controlled decoders are enabled.
        if !self.pack.has_decoders() && self.collect_candidate_rules(content).is_empty() {
            return Vec::new();
        }

        let mut findings = Vec::new();
        let mut line_candidates = Vec::new();
        let mut line_start_byte = 0_usize;

        for (zero_idx, raw_line) in content.split('\n').enumerate() {
            let next_start = line_start_byte
                .saturating_add(raw_line.len())
                .saturating_add(1);
            let remaining = content.get(next_start..).unwrap_or("");
            line_start_byte = next_start;

            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            if line.is_empty() {
                continue;
            }

            let line_number = u32::try_from(zero_idx.saturating_add(1)).unwrap_or(u32::MAX);
            self.scan_single_line_full(
                &normalized_file,
                line_number,
                line,
                Some(remaining),
                commit,
                &mut line_candidates,
                &mut findings,
            );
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

        let mut line_candidates = Vec::new();
        let mut findings = Vec::new();
        self.scan_single_line_full(
            &normalized_file,
            line_number,
            line,
            None,
            commit,
            &mut line_candidates,
            &mut findings,
        );
        findings
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_single_line_full(
        &self,
        normalized_file: &str,
        line_number: u32,
        line: &str,
        remaining_buffer: Option<&str>,
        commit: Option<&str>,
        line_candidates: &mut Vec<usize>,
        findings: &mut Vec<Finding>,
    ) {
        let mut recorded: Vec<RecordedMatch> = Vec::new();

        // Pass 1: raw line matching.
        self.collect_candidate_rules_into(line, line_candidates);
        let raw_ctx = LineContext {
            normalized_file,
            line_number,
            line,
            remaining_buffer,
            commit,
            decoded_from: None,
            encoded_source: None,
        };
        for &rule_idx in line_candidates.iter() {
            let rule = &self.pack.rules[rule_idx];
            self.scan_line_with_rule(rule, &raw_ctx, &mut recorded, findings);
        }

        // Pass 2: controlled percent-decoding (deduplicated against raw matches on this line).
        if self.pack.any_percent_decoder && has_percent_escape(line) {
            let decoded_line = percent_decode_ascii(line);
            if decoded_line != line {
                self.collect_candidate_rules_into(&decoded_line, line_candidates);
                let pct_ctx = LineContext {
                    normalized_file,
                    line_number,
                    line: &decoded_line,
                    remaining_buffer,
                    commit,
                    decoded_from: Some(DecoderKind::Percent),
                    encoded_source: Some(line),
                };
                for &rule_idx in line_candidates.iter() {
                    let rule = &self.pack.rules[rule_idx];
                    if rule.decoders.contains(&DecoderKind::Percent) {
                        self.scan_line_with_rule(rule, &pct_ctx, &mut recorded, findings);
                    }
                }
            }
        }

        // Pass 3: controlled Base64 decoding on standalone segments not already matched raw.
        if self.pack.any_base64_decoder {
            for (raw_b64, decoded_text) in extract_base64_decoded_segments(line) {
                let already_covered = recorded
                    .iter()
                    .any(|m| m.raw_secret.contains(&raw_b64) || raw_b64.contains(&m.raw_secret));
                if already_covered {
                    continue;
                }
                for decoded_subline in decoded_text.split('\n') {
                    let subline = decoded_subline
                        .strip_suffix('\r')
                        .unwrap_or(decoded_subline);
                    if subline.is_empty() {
                        continue;
                    }
                    self.collect_candidate_rules_into(subline, line_candidates);
                    let b64_ctx = LineContext {
                        normalized_file,
                        line_number,
                        line: subline,
                        remaining_buffer: Some(&decoded_text),
                        commit,
                        decoded_from: Some(DecoderKind::Base64),
                        encoded_source: Some(&raw_b64),
                    };
                    for &rule_idx in line_candidates.iter() {
                        let rule = &self.pack.rules[rule_idx];
                        if rule.decoders.contains(&DecoderKind::Base64) {
                            self.scan_line_with_rule(rule, &b64_ctx, &mut recorded, findings);
                        }
                    }
                }
            }
        }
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
        ctx: &LineContext<'_>,
        recorded: &mut Vec<RecordedMatch>,
        out: &mut Vec<Finding>,
    ) {
        for captures in rule.regex.captures_iter(ctx.line) {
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

            if let Some(validator) = rule.validator {
                if !validate_secret(validator, secret, ctx.line, ctx.remaining_buffer) {
                    continue;
                }
            }

            if self.is_suppressed(
                rule,
                ctx.normalized_file,
                full_match.as_str(),
                ctx.line,
                secret,
            ) {
                continue;
            }

            let pct_decoded = percent_decode_ascii(secret);
            if ctx.decoded_from.is_some()
                && recorded.iter().any(|prev| {
                    prev.rule_id == rule.id
                        && (prev.percent_decoded_secret.contains(&pct_decoded)
                            || pct_decoded.contains(&prev.percent_decoded_secret))
                })
            {
                continue;
            }

            let start_col = byte_offset_to_1based_char_col(ctx.line, secret_match.start());
            let end_col = byte_offset_to_1based_char_col(ctx.line, secret_match.end())
                .saturating_sub(1)
                .max(start_col);

            recorded.push(RecordedMatch {
                rule_id: rule.id.clone(),
                raw_secret: secret.to_string(),
                percent_decoded_secret: pct_decoded,
            });

            out.push(build_finding(rule, ctx, start_col, end_col, secret));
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
    ctx: &LineContext<'_>,
    start_column: u32,
    end_column: u32,
    secret: &str,
) -> Finding {
    // Match the exact SHA-256 fingerprint input used by GitleaksAdapter so existing
    // .ephor-baseline.json files remain valid across the Strangler Fig cutover.
    let fingerprint = compute_fingerprint(Pillar::Secrets, &rule.id, ctx.normalized_file, secret);
    let redacted = redact_secret(secret);

    let mut metadata = BTreeMap::new();
    if let Some(sha) = ctx.commit.filter(|sha| !sha.is_empty()) {
        let mut safe_commit = scrub_secret(sha, secret, &redacted);
        if let Some(encoded) = ctx.encoded_source {
            safe_commit = scrub_secret(&safe_commit, encoded, &redacted);
        }
        metadata.insert("commit".to_string(), safe_commit);
    }
    if let Some(decoder) = ctx.decoded_from {
        metadata.insert("decoded_from".to_string(), decoder.as_str().to_string());
    }

    let raw_title = if rule.description.is_empty() {
        format!("Hardcoded secret ({})", rule.id)
    } else {
        rule.description.clone()
    };
    let mut title = scrub_secret(&raw_title, secret, &redacted);
    let raw_message = format!("Potential secret detected (redacted: {redacted})");
    let mut message = scrub_secret(&raw_message, secret, &redacted);
    if let Some(encoded) = ctx.encoded_source {
        title = scrub_secret(&title, encoded, &redacted);
        message = scrub_secret(&message, encoded, &redacted);
    }

    Finding {
        pillar: Pillar::Secrets,
        rule_id: rule.id.clone(),
        title,
        message,
        severity: Severity::Critical,
        location: Location {
            file: ctx.normalized_file.to_string(),
            start_line: ctx.line_number,
            end_line: Some(ctx.line_number),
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
