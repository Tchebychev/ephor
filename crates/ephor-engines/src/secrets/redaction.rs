pub const REDACTED_MARKER: &str = "[REDACTED]";
pub const REMEDIATION_SUMMARY: &str =
    "Revoke and rotate the exposed credential, then purge it from source control history.";

/// Redacts a secret value so raw credentials never appear in terminal, JSON, or SARIF reports.
///
/// Short tokens (12 characters or fewer), PEM or `PuTTY` key headers, URLs (credentialed or
/// webhook), and Azure SAS tokens are replaced entirely with `[REDACTED]`. Longer tokens expose
/// at most 2-4 prefix characters and no suffix.
pub fn redact_secret(secret: &str) -> String {
    let trimmed = secret.trim();
    let upper = trimmed.to_ascii_uppercase();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 12
        || upper.starts_with("-----BEGIN")
        || upper.contains("PRIVATE KEY")
        || upper.contains("PUTTY-USER-KEY-FILE")
        || trimmed.contains("://")
        || (upper.contains("SV=20") && upper.contains("&SIG="))
    {
        return REDACTED_MARKER.to_string();
    }

    let prefix_len = if chars.len() <= 16 { 2 } else { 4 };
    let prefix: String = chars[..prefix_len].iter().collect();
    format!("{prefix}***REDACTED***")
}

/// Replaces any occurrence of the raw or trimmed secret inside auxiliary metadata/messages.
pub fn scrub_secret(text: &str, raw_secret: &str, replacement: &str) -> String {
    let trimmed = raw_secret.trim();
    if trimmed.is_empty() {
        return text.to_string();
    }
    text.replace(raw_secret, replacement)
        .replace(trimmed, replacement)
}
