use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::model::{Finding, SuppressionSource};

/// Parsed inline suppression directive found in source code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineSuppression {
    pub rule_id: String,
    pub reason: Option<String>,
    pub expires: Option<String>,
    pub legacy: bool,
}

impl InlineSuppression {
    pub fn matches_rule(&self, target_rule_id: &str) -> bool {
        self.rule_id == "*" || self.rule_id == target_rule_id
    }

    pub fn is_expired(&self, today_ymd: &str) -> bool {
        self.expires
            .as_deref()
            .is_some_and(|exp| is_valid_ymd(exp) && exp < today_ymd)
    }
}

/// Parses an `ephor:ignore[rule-id] reason="..." expires="YYYY-MM-DD"` directive from a source line.
pub fn parse_line_suppression(line: &str, honor_legacy: bool) -> Option<InlineSuppression> {
    if let Some(pos) = line.find("ephor:ignore[") {
        let rest = &line[pos + "ephor:ignore[".len()..];
        let close = rest.find(']')?;
        let rule_id = rest[..close].trim();
        if rule_id.is_empty() {
            return None;
        }
        let attrs = &rest[close + 1..];
        return Some(InlineSuppression {
            rule_id: rule_id.to_string(),
            reason: extract_quoted_attr(attrs, "reason"),
            expires: extract_quoted_attr(attrs, "expires"),
            legacy: false,
        });
    }

    if honor_legacy {
        if let Some(pos) = line.find("nosemgrep") {
            let after = line[pos + "nosemgrep".len()..].trim();
            let rule_id = after
                .strip_prefix(':')
                .and_then(|s| s.split_whitespace().next())
                .filter(|s| !s.is_empty())
                .unwrap_or("*");
            return Some(InlineSuppression {
                rule_id: rule_id.to_string(),
                reason: Some("legacy nosemgrep directive".to_string()),
                expires: None,
                legacy: true,
            });
        }

        if line.contains("gitleaks:allow") {
            return Some(InlineSuppression {
                rule_id: "*".to_string(),
                reason: Some("legacy gitleaks:allow directive".to_string()),
                expires: None,
                legacy: true,
            });
        }
    }

    None
}

/// Checks whether a finding is suppressed by an inline comment on its start line or preceding line.
pub fn check_finding_suppression(
    root: &Path,
    finding: &Finding,
    honor_legacy: bool,
    today_ymd: &str,
) -> Option<(SuppressionSource, String)> {
    if finding.location.start_line == 0 {
        return None;
    }

    let candidate_path = {
        let p = Path::new(&finding.location.file);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            root.join(p)
        }
    };

    let content = fs::read_to_string(candidate_path).ok()?;
    let lines: Vec<&str> = content.lines().collect();
    let idx = usize::try_from(finding.location.start_line.saturating_sub(1)).ok()?;

    let mut indices_to_check = Vec::with_capacity(2);
    if idx < lines.len() {
        indices_to_check.push(idx);
    }
    if idx > 0 && idx - 1 < lines.len() {
        indices_to_check.push(idx - 1);
    }

    for line_idx in indices_to_check {
        if let Some(directive) = parse_line_suppression(lines[line_idx], honor_legacy) {
            if directive.matches_rule(&finding.rule_id) && !directive.is_expired(today_ymd) {
                let source = if directive.legacy {
                    SuppressionSource::LegacyInline
                } else {
                    SuppressionSource::Inline
                };
                let reason = directive
                    .reason
                    .unwrap_or_else(|| "inline suppression".to_string());
                return Some((source, reason));
            }
        }
    }

    None
}

/// Returns today's UTC date formatted as `YYYY-MM-DD` without external date dependencies.
pub fn current_utc_date_ymd() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Converts days since 1970-01-01 to proleptic Gregorian `(year, month, day)`.
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (
        year,
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

fn extract_quoted_attr(text: &str, key: &str) -> Option<String> {
    let needle = format!("{key}=\"");
    let start = text.find(&needle)? + needle.len();
    let rest = &text[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn is_valid_ymd(date: &str) -> bool {
    let bytes = date.as_bytes();
    bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[..4].iter().all(u8::is_ascii_digit)
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[8..10].iter().all(u8::is_ascii_digit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ephor_ignore_with_reason_and_expiry() {
        let line =
            r#"# ephor:ignore[sast.py.sql-injection] reason="Static query" expires="2027-06-01""#;
        let parsed = parse_line_suppression(line, false).expect("must parse");
        assert_eq!(parsed.rule_id, "sast.py.sql-injection");
        assert_eq!(parsed.reason.as_deref(), Some("Static query"));
        assert_eq!(parsed.expires.as_deref(), Some("2027-06-01"));
        assert!(!parsed.legacy);
        assert!(!parsed.is_expired("2026-12-17"));
        assert!(parsed.is_expired("2027-06-02"));
    }

    #[test]
    fn respects_honor_legacy_flag() {
        let line = "const key = 'demo'; // gitleaks:allow";
        assert!(parse_line_suppression(line, false).is_none());
        let parsed = parse_line_suppression(line, true).expect("legacy must parse");
        assert!(parsed.legacy);
        assert!(parsed.matches_rule("any-rule"));
    }

    #[test]
    fn civil_date_conversion_matches_known_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_804), (2026, 12, 17));
    }
}
