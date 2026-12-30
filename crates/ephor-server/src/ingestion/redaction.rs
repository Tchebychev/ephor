//! Server-side defense-in-depth redaction for `Pillar::Secrets` findings and snippet size capping.

use std::collections::HashMap;
use std::sync::LazyLock;

use ephor_core::fingerprint::{compute_fingerprint, normalize_path};
use ephor_core::model::{Finding, Pillar, SuppressedFinding};
use ephor_engines::secrets::redaction::{redact_secret, scrub_secret, REDACTED_MARKER};
use regex::Regex;
use serde_json::{Map, Value};

use crate::ingestion::sarif::{clean_sarif_uri, resolve_pillar_from_json};
use crate::ingestion::ScanFormat;

/// Maximum snippet byte length persisted on an `Alert` (guarantees full source files are never stored).
const MAX_SNIPPET_BYTES: usize = 4096;

/// Maximum snippet line count persisted on an `Alert`.
const MAX_SNIPPET_LINES: usize = 15;

/// Metadata keys frequently emitted by third-party SARIF secret scanners carrying raw secret values.
const SENSITIVE_METADATA_KEYS: &[&str] = &[
    "secret",
    "raw_secret",
    "raw",
    "match",
    "matched",
    "matched_text",
    "token",
    "credential",
    "password",
    "passwd",
    "private_key",
    "api_key",
    "apikey",
    "access_key",
    "secret_key",
    "line",
    "value",
];

static PEM_BLOCK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)-----\s*BEGIN[A-Z0-9 _-]*PRIVATE KEY\s*-----[\s\S]*?(?:-----\s*END[A-Z0-9 _-]*PRIVATE KEY\s*-----|$)")
        .expect("valid PEM regex")
});

static PUTTY_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)PuTTY-User-Key-File-\d+:[^\r\n]*").expect("valid PuTTY regex")
});

static CREDENTIAL_URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:[a-z][a-z0-9+.-]*://[^\s'<>]+:[^\s@'<>]+@[^\s'<>]+|jdbc:[^\s'<>]*(?:password|pwd)=[^\s&;'<>]+|https?://[^\s'<>]*[?&](?:sig|x-amz-signature|token|key|api_key|access_token)=[^\s&'<>]+)")
        .expect("valid credential URL regex")
});

static ODBC_CRED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:pwd|password)\s*=\s*[^;\r\n'\x22]+").expect("valid ODBC cred regex")
});

static KNOWN_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?:",
        r"(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}",
        r"|gh[pousr]_[A-Za-z0-9_]{20,}",
        r"|github_pat_[A-Za-z0-9_]{20,}",
        r"|glpat-[A-Za-z0-9_\-]{16,}",
        r"|glptt-[A-Za-z0-9_\-]{16,}",
        r"|xox[baprs]-[A-Za-z0-9\-]{10,}",
        r"|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}",
        r"|sk-ant-[A-Za-z0-9_\-]{16,}",
        r"|sk-[A-Za-z0-9_\-]{20,}",
        r"|AIza[0-9A-Za-z_\-]{30,}",
        r"|SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}",
        r"|eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
        r"|npm_[A-Za-z0-9]{20,}",
        r"|pypi-[A-Za-z0-9_\-]{20,}",
        r"|hvs\.[A-Za-z0-9_\-]{16,}",
        r"|dckr_pat_[A-Za-z0-9_\-]{16,}",
        r"|hf_[A-Za-z0-9]{20,}",
        r"|ephor_(?:org|proj|user)_[A-Za-z0-9_\-]{16,}",
        r")"
    ))
    .expect("valid known token regex")
});

static ASSIGNMENT_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)((?:secret|token|password|passwd|pwd|api[_-]?key|access[_-]?key|private[_-]?key|auth|bearer|credential|key)[A-Za-z0-9_.-]*\s*[:=]\s*['"]?)([^'"\s,;}{]+)(['"]?)"#)
        .expect("valid assignment regex")
});

static HIGH_ENTROPY_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[A-Za-z0-9+/=_\-]{24,}").expect("valid high-entropy candidate regex")
});

/// Sanitizes any [`Finding`] before persistence:
/// - Caps snippet length & line count so full source files are never persisted.
/// - For [`Pillar::Secrets`], applies strict defense-in-depth redaction across `snippet`,
///   `message`, `title`, `remediation`, and `metadata` using `ephor_engines::secrets::redaction`.
pub fn sanitize_finding_for_persistence(finding: &mut Finding) {
    if let Some(ref mut snippet) = finding.snippet {
        *snippet = cap_snippet(snippet);
    }

    if finding.pillar != Pillar::Secrets {
        return;
    }

    // 1. Harvest any raw secret values from sensitive metadata keys and redact metadata in place.
    let mut raw_candidates: Vec<String> = Vec::new();
    for (key, value) in &mut finding.metadata {
        if key.eq_ignore_ascii_case("commit") && is_full_git_commit_sha(value) {
            continue;
        }
        let lower_key = key.to_ascii_lowercase();
        let is_sensitive_key = SENSITIVE_METADATA_KEYS
            .iter()
            .any(|k| lower_key == *k || lower_key.contains(k));

        if is_sensitive_key {
            if !is_already_redacted(value) && !value.trim().is_empty() {
                raw_candidates.push(value.clone());
                *value = redact_secret(value);
            }
        } else {
            *value = scrub_text_for_secrets(value);
        }
    }

    // 2. Scrub any harvested raw candidates out of every text field.
    for raw in &raw_candidates {
        let replacement = redact_secret(raw);
        if let Some(ref mut snippet) = finding.snippet {
            *snippet = scrub_secret(snippet, raw, &replacement);
        }
        finding.message = scrub_secret(&finding.message, raw, &replacement);
        finding.title = scrub_secret(&finding.title, raw, &replacement);
        if let Some(ref mut rem) = finding.remediation {
            rem.summary = scrub_secret(&rem.summary, raw, &replacement);
        }
        for val in finding.metadata.values_mut() {
            *val = scrub_secret(val, raw, &replacement);
        }
    }

    // 3. Apply comprehensive defense-in-depth pattern scrubbing across all text fields.
    finding.title = scrub_text_for_secrets(&finding.title);
    finding.message = scrub_text_for_secrets(&finding.message);
    if let Some(ref mut rem) = finding.remediation {
        rem.summary = scrub_text_for_secrets(&rem.summary);
        if let Some(ref url) = rem.reference_url {
            if CREDENTIAL_URL_RE.is_match(url) {
                rem.reference_url = None;
            }
        }
    }

    // 4. For `Pillar::Secrets`, `snippet` receives the strictest guarantee:
    //    no unredacted secret snippet is EVER allowed to survive as plaintext.
    if let Some(ref mut snippet) = finding.snippet {
        *snippet = redact_secret_snippet(snippet);
    }
}

/// Sanitizes a [`SuppressedFinding`] before persistence (including `reason` for `Pillar::Secrets`).
pub fn sanitize_suppressed_for_persistence(suppressed: &mut SuppressedFinding) {
    sanitize_finding_for_persistence(&mut suppressed.finding);
    if suppressed.finding.pillar == Pillar::Secrets {
        suppressed.reason = scrub_text_for_secrets(&suppressed.reason);
    }
}

/// Checks whether a string is already cleanly redacted by `ephor-engines` (`[REDACTED]` or `***REDACTED***`).
pub fn is_already_redacted(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed == REDACTED_MARKER {
        return true;
    }
    if let Some((prefix, suffix)) = trimmed.split_once("***REDACTED***") {
        return prefix.chars().count() <= 4 && suffix.is_empty();
    }
    false
}

/// Redacts a `Pillar::Secrets` snippet so zero raw secret characters can survive.
fn redact_secret_snippet(raw_snippet: &str) -> String {
    let trimmed = raw_snippet.trim();
    if trimmed.is_empty() || is_already_redacted(trimmed) {
        return trimmed.to_string();
    }

    // Whole-snippet triggers (PEM, PuTTY, credentialed URLs, JDBC/ODBC, SAS) -> `[REDACTED]`.
    if PEM_BLOCK_RE.is_match(trimmed)
        || PUTTY_KEY_RE.is_match(trimmed)
        || CREDENTIAL_URL_RE.is_match(trimmed)
        || ODBC_CRED_RE.is_match(trimmed)
    {
        return REDACTED_MARKER.to_string();
    }

    // Single-token snippet (no whitespace and no `=`/`:` separator) -> direct `redact_secret`.
    if !trimmed.chars().any(char::is_whitespace) && !trimmed.contains('=') && !trimmed.contains(':')
    {
        return redact_secret(trimmed);
    }

    let scrubbed = scrub_text_for_secrets(trimmed);
    // Defense-in-depth guarantee: if a `Pillar::Secrets` snippet did not match any structured
    // pattern (e.g. an opaque custom secret line) and has no redaction marker, replace it fully.
    if scrubbed.contains(REDACTED_MARKER) || scrubbed.contains("***REDACTED***") {
        scrubbed
    } else {
        REDACTED_MARKER.to_string()
    }
}

/// Scrubs PEM blocks, credential URLs, known secret prefixes, key=value secret assignments,
/// and high-entropy secret-like tokens from arbitrary text on `Pillar::Secrets` findings.
pub fn scrub_text_for_secrets(text: &str) -> String {
    if text.trim().is_empty() || is_already_redacted(text) {
        return text.to_string();
    }

    let s = PEM_BLOCK_RE.replace_all(text, REDACTED_MARKER);
    let s = PUTTY_KEY_RE.replace_all(&s, REDACTED_MARKER);
    let s = CREDENTIAL_URL_RE.replace_all(&s, REDACTED_MARKER);
    let s = ODBC_CRED_RE.replace_all(&s, "password=[REDACTED]");
    let s = KNOWN_TOKEN_RE.replace_all(&s, |caps: &regex::Captures<'_>| {
        let matched = &caps[0];
        if matched.contains("REDACTED") {
            matched.to_string()
        } else {
            redact_secret(matched)
        }
    });
    let s = ASSIGNMENT_SECRET_RE.replace_all(&s, |caps: &regex::Captures<'_>| {
        let prefix = &caps[1];
        let val = &caps[2];
        let suffix = &caps[3];
        if is_already_redacted(val) || val.contains("REDACTED") {
            caps[0].to_string()
        } else {
            format!("{prefix}{REDACTED_MARKER}{suffix}")
        }
    });
    let s = HIGH_ENTROPY_TOKEN_RE.replace_all(&s, |caps: &regex::Captures<'_>| {
        let token = &caps[0];
        if token.contains("REDACTED") || !looks_like_high_entropy_secret(token) {
            token.to_string()
        } else {
            REDACTED_MARKER.to_string()
        }
    });
    s.into_owned()
}

fn looks_like_high_entropy_secret(token: &str) -> bool {
    // Avoid scrubbing clean lowercase snake/kebab prose identifiers or pure hex SHA-256 paths,
    // while catching mixed-class random credentials/keys/base64 blobs.
    if token.len() < 24 {
        return false;
    }
    let has_upper = token.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = token.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = token.bytes().any(|b| b.is_ascii_digit());
    let has_symbol = token
        .bytes()
        .any(|b| matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'));

    let classes = usize::from(has_upper)
        + usize::from(has_lower)
        + usize::from(has_digit)
        + usize::from(has_symbol);
    if classes < 3 {
        // Also catch pure hex secrets >= 32 chars that aren't obviously words.
        let all_hex = token.bytes().all(|b| b.is_ascii_hexdigit());
        return all_hex && token.len() >= 32 && has_digit && (has_upper || has_lower);
    }

    shannon_entropy(token) >= 3.5
}

#[allow(clippy::cast_precision_loss)]
fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in s.as_bytes() {
        counts[usize::from(b)] += 1;
    }
    let len = s.len() as f64;
    let mut entropy = 0.0;
    for count in counts {
        if count > 0 {
            let p = f64::from(count) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn cap_snippet(raw: &str) -> String {
    let mut out = String::new();
    for (idx, line) in raw.lines().enumerate() {
        if idx >= MAX_SNIPPET_LINES {
            break;
        }
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(line);
        if out.len() >= MAX_SNIPPET_BYTES {
            break;
        }
    }

    if out.len() > MAX_SNIPPET_BYTES {
        let mut end = MAX_SNIPPET_BYTES;
        while end > 0 && !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
    }
    out
}

/// Synchronously scrubs unredacted secret values out of a raw JSON scan payload BEFORE persisting
/// `scan_runs.raw_payload` in PostgreSQL so plaintext credentials never exist on disk, in WAL, or
/// during the 7-day failed-payload retention window.
///
/// Preserves deterministic `ephor/v1` fingerprints for `Pillar::Secrets` findings/SARIF results
/// computed from their original pre-redaction snippets so downstream alert correlation is unchanged.
pub fn scrub_raw_payload_for_storage(format: ScanFormat, report: &mut Value) -> Vec<u8> {
    match format {
        ScanFormat::EphorJson => scrub_ephor_json_value(report),
        ScanFormat::Sarif => scrub_sarif_json_value(report),
    }
    // Final defense-in-depth pass across all string leaves (including malformed payloads) so
    // recognizable credentials (PEM keys, credential URLs, cloud/SCM tokens) never persist raw.
    scrub_known_secrets_in_json_value(report);
    serde_json::to_vec(report).unwrap_or_default()
}

fn is_sensitive_key(key: &str) -> bool {
    let lower_key = key.to_ascii_lowercase();
    SENSITIVE_METADATA_KEYS
        .iter()
        .any(|k| lower_key == *k || lower_key.contains(k))
}

fn scrub_ephor_json_value(report: &mut Value) {
    let Some(obj) = report.as_object_mut() else {
        return;
    };

    if let Some(findings) = obj.get_mut("findings").and_then(Value::as_array_mut) {
        for item in findings {
            let is_secret = item
                .get("pillar")
                .and_then(Value::as_str)
                .is_some_and(|p| p.trim().eq_ignore_ascii_case("secrets"));
            if !is_secret {
                continue;
            }
            if let Ok(mut finding) = serde_json::from_value::<Finding>(item.clone()) {
                ensure_finding_fingerprint(&mut finding);
                sanitize_finding_for_persistence(&mut finding);
                if let Ok(sanitized) = serde_json::to_value(&finding) {
                    *item = sanitized;
                    continue;
                }
            }
            scrub_all_strings_in_secret_value(item);
        }
    }

    if let Some(suppressed) = obj.get_mut("suppressed").and_then(Value::as_array_mut) {
        for item in suppressed {
            let is_secret = item
                .pointer("/finding/pillar")
                .and_then(Value::as_str)
                .is_some_and(|p| p.trim().eq_ignore_ascii_case("secrets"));
            if !is_secret {
                continue;
            }
            if let Ok(mut sup) = serde_json::from_value::<SuppressedFinding>(item.clone()) {
                ensure_finding_fingerprint(&mut sup.finding);
                sanitize_suppressed_for_persistence(&mut sup);
                if let Ok(sanitized) = serde_json::to_value(&sup) {
                    *item = sanitized;
                    continue;
                }
            }
            scrub_all_strings_in_secret_value(item);
        }
    }
}

fn ensure_finding_fingerprint(finding: &mut Finding) {
    finding.location.file = normalize_path(&finding.location.file);
    if finding.fingerprint.trim().is_empty() {
        let context = finding
            .snippet
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map_or_else(
                || format!("{}:{}", finding.title, finding.location.start_line),
                str::to_string,
            );
        finding.fingerprint = compute_fingerprint(
            finding.pillar,
            &finding.rule_id,
            &finding.location.file,
            &context,
        );
    }
}

#[allow(clippy::too_many_lines)]
fn scrub_sarif_json_value(report: &mut Value) {
    let Some(runs) = report.get_mut("runs").and_then(Value::as_array_mut) else {
        return;
    };

    for run in runs {
        let Some(run_obj) = run.as_object_mut() else {
            continue;
        };

        let driver_name = run_obj
            .get("tool")
            .and_then(|t| t.pointer("/driver/name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("sarif")
            .to_string();

        // Snapshot rules for pillar + title lookup before mutating `results` or `tool`.
        let mut driver_rules: Vec<Value> = Vec::new();
        let mut rules_by_id: HashMap<String, Value> = HashMap::new();
        if let Some(tool) = run_obj.get("tool") {
            if let Some(rules) = tool.pointer("/driver/rules").and_then(Value::as_array) {
                for rule in rules {
                    driver_rules.push(rule.clone());
                    if let Some(id) = rule.get("id").and_then(Value::as_str) {
                        rules_by_id.insert(id.to_string(), rule.clone());
                    }
                }
            }
            if let Some(exts) = tool.get("extensions").and_then(Value::as_array) {
                for ext in exts {
                    if let Some(rules) = ext.get("rules").and_then(Value::as_array) {
                        for rule in rules {
                            if let Some(id) = rule.get("id").and_then(Value::as_str) {
                                rules_by_id
                                    .entry(id.to_string())
                                    .or_insert_with(|| rule.clone());
                            }
                        }
                    }
                }
            }
        }

        if let Some(results) = run_obj.get_mut("results").and_then(Value::as_array_mut) {
            for result in results {
                let rule_id_opt = result
                    .get("ruleId")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let rule_index = result
                    .get("ruleIndex")
                    .and_then(Value::as_u64)
                    .and_then(|n| usize::try_from(n).ok());

                let matched_rule = rule_id_opt
                    .as_deref()
                    .and_then(|id| rules_by_id.get(id))
                    .or_else(|| rule_index.and_then(|idx| driver_rules.get(idx)));

                let rule_id = rule_id_opt
                    .or_else(|| {
                        matched_rule
                            .and_then(|r| r.get("id"))
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    })
                    .unwrap_or_else(|| "sarif.unknown".to_string());

                let pillar = resolve_pillar_from_json(result, matched_rule, &driver_name, &rule_id);
                if pillar != Pillar::Secrets {
                    continue;
                }

                // 1. Preserve deterministic ephor/v1 fingerprint BEFORE redacting snippets.
                preserve_sarif_secret_fingerprint(result, matched_rule, &rule_id);

                // 2. Harvest & redact raw secret candidates from `properties`.
                let mut raw_candidates = Vec::new();
                if let Some(props) = result.get_mut("properties") {
                    harvest_and_scrub_secret_properties(props, &mut raw_candidates);
                }

                // 3. Scrub `message` and `suppressions` using harvested candidates + full scrubber.
                if let Some(msg) = result.get_mut("message") {
                    scrub_sarif_message(msg, &raw_candidates);
                }
                if let Some(sups) = result.get_mut("suppressions").and_then(Value::as_array_mut) {
                    for sup in sups {
                        if let Some(Value::String(just)) = sup.get_mut("justification") {
                            let mut cleaned = just.clone();
                            for raw in &raw_candidates {
                                cleaned = scrub_secret(&cleaned, raw, &redact_secret(raw));
                            }
                            *just = scrub_text_for_secrets(&cleaned);
                        }
                    }
                }

                // 4. Scrub every snippet under `locations` with the strictest `redact_secret_snippet`.
                if let Some(locs) = result.get_mut("locations").and_then(Value::as_array_mut) {
                    for loc in locs {
                        if let Some(phys) = loc.get_mut("physicalLocation") {
                            for region_key in ["region", "contextRegion"] {
                                if let Some(snippet_obj) = phys
                                    .get_mut(region_key)
                                    .and_then(|r| r.get_mut("snippet"))
                                    .and_then(Value::as_object_mut)
                                {
                                    for field in ["text", "binary"] {
                                        if let Some(Value::String(s)) = snippet_obj.get_mut(field) {
                                            let mut cleaned = s.clone();
                                            for raw in &raw_candidates {
                                                cleaned = scrub_secret(
                                                    &cleaned,
                                                    raw,
                                                    &redact_secret(raw),
                                                );
                                            }
                                            *s = redact_secret_snippet(&cleaned);
                                        }
                                    }
                                    if let Some(rendered) = snippet_obj.get_mut("rendered") {
                                        scrub_sarif_message(rendered, &raw_candidates);
                                    }
                                }
                            }
                        }
                    }
                }

                // 5. Re-scrub any harvested raw candidates across remaining `properties` strings.
                if let Some(props) = result.get_mut("properties") {
                    scrub_candidates_in_value(props, &raw_candidates);
                }
            }
        }

        // Scrub rule descriptions/help text for Secrets drivers/rules.
        if let Some(tool) = run_obj.get_mut("tool") {
            let dummy = Value::Null;
            if let Some(rules) = tool
                .pointer_mut("/driver/rules")
                .and_then(Value::as_array_mut)
            {
                for rule in rules {
                    let rid = rule.get("id").and_then(Value::as_str).unwrap_or("");
                    if resolve_pillar_from_json(&dummy, Some(rule), &driver_name, rid)
                        == Pillar::Secrets
                    {
                        scrub_sarif_rule_texts(rule);
                    }
                }
            }
            if let Some(exts) = tool.get_mut("extensions").and_then(Value::as_array_mut) {
                for ext in exts {
                    if let Some(rules) = ext.get_mut("rules").and_then(Value::as_array_mut) {
                        for rule in rules {
                            let rid = rule.get("id").and_then(Value::as_str).unwrap_or("");
                            if resolve_pillar_from_json(&dummy, Some(rule), &driver_name, rid)
                                == Pillar::Secrets
                            {
                                scrub_sarif_rule_texts(rule);
                            }
                        }
                    }
                }
            }
        }
    }
}

fn preserve_sarif_secret_fingerprint(result: &mut Value, rule: Option<&Value>, rule_id: &str) {
    let has_existing = result
        .pointer("/partialFingerprints/ephor~1v1")
        .or_else(|| result.pointer("/fingerprints/ephor~1v1"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    if has_existing {
        return;
    }

    let phys = result
        .get("locations")
        .and_then(Value::as_array)
        .and_then(|locs| locs.first())
        .and_then(|loc| loc.get("physicalLocation"));

    let raw_uri = phys
        .and_then(|p| p.pointer("/artifactLocation/uri"))
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let file = clean_sarif_uri(raw_uri);

    let start_line = phys
        .and_then(|p| p.pointer("/region/startLine"))
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(1);

    let snippet = phys
        .and_then(|p| p.pointer("/region/snippet/text"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            phys.and_then(|p| p.pointer("/contextRegion/snippet/text"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        });

    let title = rule
        .and_then(|r| {
            sarif_msg_best_text(r.get("shortDescription")).or_else(|| {
                r.get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
        })
        .unwrap_or(rule_id);

    let context = snippet
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| format!("{title}:{start_line}"), str::to_string);
    let fp = compute_fingerprint(Pillar::Secrets, rule_id, &file, &context);

    if let Some(obj) = result.as_object_mut() {
        let partial = obj
            .entry("partialFingerprints")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(map) = partial.as_object_mut() {
            map.insert("ephor/v1".to_string(), Value::String(fp));
        }
    }
}

fn sarif_msg_best_text(msg: Option<&Value>) -> Option<&str> {
    let m = msg?;
    m.get("text")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            m.get("markdown")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
}

fn harvest_and_scrub_secret_properties(val: &mut Value, raw_candidates: &mut Vec<String>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_key(k) {
                    if let Value::String(s) = v {
                        if !is_already_redacted(s) && !s.trim().is_empty() {
                            raw_candidates.push(s.clone());
                            *s = redact_secret(s);
                        }
                    } else {
                        harvest_and_scrub_secret_properties(v, raw_candidates);
                    }
                } else {
                    harvest_and_scrub_secret_properties(v, raw_candidates);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                harvest_and_scrub_secret_properties(item, raw_candidates);
            }
        }
        Value::String(s) => {
            *s = scrub_text_for_secrets(s);
        }
        _ => {}
    }
}

fn scrub_candidates_in_value(val: &mut Value, raw_candidates: &[String]) {
    if raw_candidates.is_empty() {
        return;
    }
    match val {
        Value::Object(map) => {
            for v in map.values_mut() {
                scrub_candidates_in_value(v, raw_candidates);
            }
        }
        Value::Array(items) => {
            for item in items {
                scrub_candidates_in_value(item, raw_candidates);
            }
        }
        Value::String(s) => {
            for raw in raw_candidates {
                *s = scrub_secret(s, raw, &redact_secret(raw));
            }
        }
        _ => {}
    }
}

fn scrub_sarif_message(msg: &mut Value, raw_candidates: &[String]) {
    let Some(obj) = msg.as_object_mut() else {
        return;
    };
    for field in ["text", "markdown"] {
        if let Some(Value::String(s)) = obj.get_mut(field) {
            let mut cleaned = s.clone();
            for raw in raw_candidates {
                cleaned = scrub_secret(&cleaned, raw, &redact_secret(raw));
            }
            *s = scrub_text_for_secrets(&cleaned);
        }
    }
}

fn scrub_sarif_rule_texts(rule: &mut Value) {
    let Some(obj) = rule.as_object_mut() else {
        return;
    };
    for field in ["shortDescription", "fullDescription", "help"] {
        if let Some(msg) = obj.get_mut(field) {
            scrub_sarif_message(msg, &[]);
        }
    }
    if let Some(Value::String(uri)) = obj.get_mut("helpUri") {
        if CREDENTIAL_URL_RE.is_match(uri) {
            *uri = REDACTED_MARKER.to_string();
        }
    }
}

fn scrub_all_strings_in_secret_value(val: &mut Value) {
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if k == "fingerprint" || k == "pillar" || k == "severity" || k == "rule_id" {
                    continue;
                }
                if k.eq_ignore_ascii_case("commit")
                    && matches!(v, Value::String(commit) if is_full_git_commit_sha(commit))
                {
                    continue;
                }
                if k == "snippet" {
                    if let Value::String(s) = v {
                        *s = redact_secret_snippet(s);
                        continue;
                    }
                }
                if is_sensitive_key(k) {
                    if let Value::String(s) = v {
                        if !is_already_redacted(s) && !s.trim().is_empty() {
                            *s = redact_secret(s);
                            continue;
                        }
                    }
                }
                scrub_all_strings_in_secret_value(v);
            }
        }
        Value::Array(items) => {
            for item in items {
                scrub_all_strings_in_secret_value(item);
            }
        }
        Value::String(s) => {
            *s = scrub_text_for_secrets(s);
        }
        _ => {}
    }
}

/// Full Git object IDs identify public source revisions, not credential values.
fn is_full_git_commit_sha(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn scrub_known_secrets_in_json_value(val: &mut Value) {
    match val {
        Value::Object(map) => {
            for v in map.values_mut() {
                scrub_known_secrets_in_json_value(v);
            }
        }
        Value::Array(items) => {
            for item in items {
                scrub_known_secrets_in_json_value(item);
            }
        }
        Value::String(s) if !s.trim().is_empty() && !is_already_redacted(s) => {
            let scrubbed = scrub_known_secret_patterns(s);
            if scrubbed != *s {
                *s = scrubbed;
            }
        }
        _ => {}
    }
}

fn scrub_known_secret_patterns(text: &str) -> String {
    let s = PEM_BLOCK_RE.replace_all(text, REDACTED_MARKER);
    let s = PUTTY_KEY_RE.replace_all(&s, REDACTED_MARKER);
    let s = CREDENTIAL_URL_RE.replace_all(&s, REDACTED_MARKER);
    let s = ODBC_CRED_RE.replace_all(&s, "password=[REDACTED]");
    let s = KNOWN_TOKEN_RE.replace_all(&s, |caps: &regex::Captures<'_>| {
        let matched = &caps[0];
        if matched.contains("REDACTED") {
            matched.to_string()
        } else {
            redact_secret(matched)
        }
    });
    s.into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret_finding_with_commit(commit: &str) -> Value {
        serde_json::json!({
            "pillar": "secrets",
            "rule_id": "secrets.private-key",
            "title": "Private key",
            "message": "Potential secret detected",
            "severity": "critical",
            "location": {
                "file": "gitlab-ci/certs/domain.key",
                "start_line": 1,
                "end_line": null,
                "start_column": null,
                "end_column": null
            },
            "fingerprint": "",
            "engine": "ephor-secrets",
            "snippet": null,
            "remediation": null,
            "metadata": { "commit": commit }
        })
    }

    #[test]
    fn raw_payload_scrubbing_preserves_full_git_commit_shas_but_redacts_tokens() {
        for commit in [
            "a4a2680d5913be629267179d3d3e7c6cced809b6",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ] {
            let mut payload = serde_json::json!({
                "findings": [secret_finding_with_commit(commit)],
                "suppressed": []
            });

            scrub_raw_payload_for_storage(ScanFormat::EphorJson, &mut payload);

            assert_eq!(
                payload
                    .pointer("/findings/0/metadata/commit")
                    .and_then(Value::as_str),
                Some(commit)
            );
        }

        let token = ["glpat-", "abcdefghijkl", "mnopqrstuv"].concat();
        let mut payload = serde_json::json!({
            "findings": [secret_finding_with_commit(&token)],
            "suppressed": []
        });

        scrub_raw_payload_for_storage(ScanFormat::EphorJson, &mut payload);

        let sanitized_commit = payload
            .pointer("/findings/0/metadata/commit")
            .and_then(Value::as_str)
            .expect("commit metadata string");
        assert_ne!(sanitized_commit, token);
        assert!(sanitized_commit.contains("REDACTED"));
    }

    #[test]
    fn scrubs_personal_ephor_user_api_tokens_in_secret_text() {
        let user_token = ["ephor_", "user_", "AbCdEfGhIjKlMnOpQrStUvWx"].concat();
        let scrubbed = scrub_text_for_secrets(&format!("leaked token {user_token} in config"));
        assert!(!scrubbed.contains(&user_token));
        assert!(scrubbed.contains("REDACTED"));
    }
}
