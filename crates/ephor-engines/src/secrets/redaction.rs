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
        || upper.starts_with("JDBC:")
        || (upper.contains("SV=20") && upper.contains("&SIG="))
        || ((upper.contains("SERVER=") || upper.contains("DATA SOURCE="))
            && (upper.contains("PWD=") || upper.contains("PASSWORD=")))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_s3_presigned_urls_jdbc_and_odbc_connection_strings_completely() {
        let s3 = [
            "https://bucket.s3.amazonaws.com/key?",
            "X-Amz-Signature=9a8b7c6d5e4f3021",
        ]
        .concat();
        assert_eq!(redact_secret(&s3), REDACTED_MARKER);

        let jdbc = [
            "jdbc:postgresql://pg.internal/prod?",
            "password=SuperSecret9",
        ]
        .concat();
        assert_eq!(redact_secret(&jdbc), REDACTED_MARKER);

        let odbc_server = ["Server=sql.internal;Database=app;", "Pwd=SuperSecret9"].concat();
        assert_eq!(redact_secret(&odbc_server), REDACTED_MARKER);

        let odbc_ds = ["Data Source=sql.internal;", "Password=SuperSecret9"].concat();
        assert_eq!(redact_secret(&odbc_ds), REDACTED_MARKER);
    }
}
