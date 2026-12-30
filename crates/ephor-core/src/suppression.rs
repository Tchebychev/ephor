use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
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

/// Result of inspecting inline suppression directives for a finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuppressionCheck {
    /// Finding matched an active inline suppression directive.
    Suppressed {
        source: SuppressionSource,
        reason: String,
    },
    /// Finding matched an `ephor:ignore[...]` directive whose expiration date has passed.
    Expired {
        rule_id: String,
        expires: String,
        file: String,
        line: u32,
    },
    /// No matching inline suppression directive was found.
    None,
}

/// Per-scan file cache avoiding repeated disk reads when multiple findings share a source file.
#[derive(Debug, Default)]
pub(crate) struct SuppressionFileCache {
    files: HashMap<PathBuf, Option<String>>,
}

impl SuppressionFileCache {
    pub(crate) fn check(
        &mut self,
        root: &Path,
        finding: &Finding,
        honor_legacy: bool,
        today_ymd: &str,
    ) -> SuppressionCheck {
        if finding.location.start_line == 0 {
            return SuppressionCheck::None;
        }
        let candidate_path = resolve_candidate_path(root, &finding.location.file);
        let content = self
            .files
            .entry(candidate_path)
            .or_insert_with_key(|path| fs::read_to_string(path).ok());
        let Some(content) = content.as_deref() else {
            return SuppressionCheck::None;
        };
        check_finding_suppression_in_content(content, finding, honor_legacy, today_ymd)
    }
}

/// Checks whether a finding is suppressed by an inline comment on its start line or preceding line.
pub fn check_finding_suppression(
    root: &Path,
    finding: &Finding,
    honor_legacy: bool,
    today_ymd: &str,
) -> SuppressionCheck {
    if finding.location.start_line == 0 {
        return SuppressionCheck::None;
    }

    let candidate_path = resolve_candidate_path(root, &finding.location.file);
    let Ok(content) = fs::read_to_string(candidate_path) else {
        return SuppressionCheck::None;
    };
    check_finding_suppression_in_content(&content, finding, honor_legacy, today_ymd)
}

fn resolve_candidate_path(root: &Path, file: &str) -> PathBuf {
    let path = Path::new(file);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    }
}

fn check_finding_suppression_in_content(
    content: &str,
    finding: &Finding,
    honor_legacy: bool,
    today_ymd: &str,
) -> SuppressionCheck {
    let lines: Vec<&str> = content.lines().collect();
    let Ok(idx) = usize::try_from(finding.location.start_line.saturating_sub(1)) else {
        return SuppressionCheck::None;
    };

    let mut indices_to_check = Vec::with_capacity(2);
    if idx < lines.len() {
        indices_to_check.push(idx);
    }
    if idx > 0 && idx - 1 < lines.len() && is_comment_only_line(lines[idx - 1]) {
        indices_to_check.push(idx - 1);
    }

    for line_idx in indices_to_check {
        let Some(directive) = parse_line_suppression(lines[line_idx], honor_legacy) else {
            continue;
        };
        if !directive.matches_rule(&finding.rule_id) {
            continue;
        }
        if directive.is_expired(today_ymd) {
            let line = u32::try_from(line_idx + 1).unwrap_or(finding.location.start_line);
            return SuppressionCheck::Expired {
                rule_id: finding.rule_id.clone(),
                expires: directive.expires.unwrap_or_default(),
                file: finding.location.file.clone(),
                line,
            };
        }

        let source = if directive.legacy {
            SuppressionSource::LegacyInline
        } else {
            SuppressionSource::Inline
        };
        let reason = directive
            .reason
            .unwrap_or_else(|| "inline suppression".to_string());
        return SuppressionCheck::Suppressed { source, reason };
    }

    SuppressionCheck::None
}

fn is_comment_only_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.starts_with('#')
        || trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with("--")
        || trimmed.starts_with("<!--")
        || trimmed.starts_with(';')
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
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::model::{Location, Pillar, Severity};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("ephor-suppression-{label}-{pid}-{seq}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn make_finding(rule_id: &str, file: &str, start_line: u32) -> Finding {
        Finding {
            pillar: Pillar::Sast,
            rule_id: rule_id.to_string(),
            title: rule_id.to_string(),
            message: "test finding".to_string(),
            severity: Severity::High,
            location: Location {
                file: file.to_string(),
                start_line,
                end_line: None,
                start_column: None,
                end_column: None,
            },
            fingerprint: format!("fp-{rule_id}-{start_line}"),
            engine: "test".to_string(),
            snippet: None,
            remediation: None,
            metadata: BTreeMap::new(),
        }
    }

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
    fn parses_legacy_nosemgrep_wildcard_and_specific_rule() {
        assert!(parse_line_suppression("# nosemgrep", false).is_none());
        assert!(parse_line_suppression("# nosemgrep: sast.py.sql-injection", false).is_none());

        let wildcard = parse_line_suppression("# nosemgrep", true).expect("wildcard nosemgrep");
        assert!(wildcard.legacy);
        assert_eq!(wildcard.rule_id, "*");
        assert!(wildcard.matches_rule("any.rule"));

        let specific = parse_line_suppression("# nosemgrep: sast.py.sql-injection", true)
            .expect("rule-specific nosemgrep");
        assert!(specific.legacy);
        assert_eq!(specific.rule_id, "sast.py.sql-injection");
        assert!(specific.matches_rule("sast.py.sql-injection"));
        assert!(!specific.matches_rule("other.rule"));

        let compact = parse_line_suppression("// nosemgrep:sast.js.no-eval", true)
            .expect("compact nosemgrep directive");
        assert_eq!(compact.rule_id, "sast.js.no-eval");
    }

    #[test]
    fn check_finding_suppression_handles_active_expired_and_mismatched_waivers() {
        let dir = temp_dir("waivers");
        let source = concat!(
            "# ephor:ignore[sast.py.sql-injection] reason=\"Reviewed\" expires=\"2027-06-01\"\n",
            "cursor.execute(query)\n",
            "eval(user_input)  # ephor:ignore[sast.js.no-eval] reason=\"Static\"\n",
            "# ephor:ignore[sast.py.sql-injection] reason=\"Old\" expires=\"2020-01-01\"\n",
            "cursor.execute(expired_query)\n",
            "# ephor:ignore[unrelated.rule] reason=\"Wrong rule\" expires=\"2027-06-01\"\n",
            "cursor.execute(unmatched_query)\n",
        );
        fs::write(dir.join("app.py"), source).expect("write fixture");

        let preceding = make_finding("sast.py.sql-injection", "app.py", 2);
        assert_eq!(
            check_finding_suppression(&dir, &preceding, false, "2026-12-17"),
            SuppressionCheck::Suppressed {
                source: SuppressionSource::Inline,
                reason: "Reviewed".to_string(),
            }
        );

        let same_line = make_finding("sast.js.no-eval", "app.py", 3);
        assert_eq!(
            check_finding_suppression(&dir, &same_line, false, "2026-12-17"),
            SuppressionCheck::Suppressed {
                source: SuppressionSource::Inline,
                reason: "Static".to_string(),
            }
        );

        let expired = make_finding("sast.py.sql-injection", "app.py", 5);
        assert_eq!(
            check_finding_suppression(&dir, &expired, false, "2026-12-17"),
            SuppressionCheck::Expired {
                rule_id: "sast.py.sql-injection".to_string(),
                expires: "2020-01-01".to_string(),
                file: "app.py".to_string(),
                line: 4,
            }
        );

        let wrong_rule = make_finding("sast.py.sql-injection", "app.py", 7);
        assert_eq!(
            check_finding_suppression(&dir, &wrong_rule, false, "2026-12-17"),
            SuppressionCheck::None
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_finding_suppression_toggles_legacy_ignores() {
        let dir = temp_dir("legacy");
        let source = concat!(
            "# nosemgrep: sast.py.sql-injection\n",
            "cursor.execute(q1)\n",
            "# nosemgrep\n",
            "cursor.execute(q2)\n",
            "token = \"demo\"  # gitleaks:allow\n",
            "# nosemgrep: other.rule\n",
            "cursor.execute(q3)\n",
        );
        fs::write(dir.join("legacy.py"), source).expect("write fixture");

        let specific = make_finding("sast.py.sql-injection", "legacy.py", 2);
        let wildcard = make_finding("sast.py.any-rule", "legacy.py", 4);
        let secret = make_finding("generic-api-key", "legacy.py", 5);
        let mismatched = make_finding("sast.py.sql-injection", "legacy.py", 7);

        for candidate in [&specific, &wildcard, &secret, &mismatched] {
            assert_eq!(
                check_finding_suppression(&dir, candidate, false, "2026-12-17"),
                SuppressionCheck::None
            );
        }

        assert!(matches!(
            check_finding_suppression(&dir, &specific, true, "2026-12-17"),
            SuppressionCheck::Suppressed {
                source: SuppressionSource::LegacyInline,
                ..
            }
        ));
        assert!(matches!(
            check_finding_suppression(&dir, &wildcard, true, "2026-12-17"),
            SuppressionCheck::Suppressed {
                source: SuppressionSource::LegacyInline,
                ..
            }
        ));
        assert!(matches!(
            check_finding_suppression(&dir, &secret, true, "2026-12-17"),
            SuppressionCheck::Suppressed {
                source: SuppressionSource::LegacyInline,
                ..
            }
        ));
        assert_eq!(
            check_finding_suppression(&dir, &mismatched, true, "2026-12-17"),
            SuppressionCheck::None
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn civil_date_conversion_matches_known_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_804), (2026, 12, 17));
    }
}
