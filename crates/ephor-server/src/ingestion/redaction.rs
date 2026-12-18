//! Server-side defense-in-depth redaction for `Pillar::Secrets` findings and snippet size capping.

use std::sync::LazyLock;

use ephor_core::model::{Finding, Pillar, SuppressedFinding};
use ephor_engines::secrets::redaction::{redact_secret, scrub_secret, REDACTED_MARKER};
use regex::Regex;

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
        r"|ephor_(?:org|proj)_[A-Za-z0-9_\-]{16,}",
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
