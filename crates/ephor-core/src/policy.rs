use crate::model::{ScanReport, Severity};

/// Strict CI exit code contract for `ephor scan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitCode {
    /// Scan completed and no active finding meets or exceeds `--fail-on`.
    Clean = 0,
    /// Scan completed and at least one active finding meets or exceeds `--fail-on`.
    FindingsDetected = 1,
    /// Configuration/runtime error or failed engine (fail-closed by default).
    Error = 2,
}

impl ExitCode {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Evaluates the final exit code according to fail-closed policy and severity threshold.
pub fn evaluate_exit_code(report: &ScanReport, fail_on: Severity, allow_partial: bool) -> ExitCode {
    if report.summary.engines_failed > 0 && !allow_partial {
        return ExitCode::Error;
    }

    let has_blocking = report.findings.iter().any(|f| f.severity >= fail_on);
    if has_blocking {
        ExitCode::FindingsDetected
    } else {
        ExitCode::Clean
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::model::{Finding, Location, Pillar, ScanSummary};

    fn sample_report(severities: &[Severity], failed_engines: usize) -> ScanReport {
        let findings = severities
            .iter()
            .enumerate()
            .map(|(i, &severity)| Finding {
                pillar: Pillar::Sast,
                rule_id: format!("rule-{i}"),
                title: "t".to_string(),
                message: "m".to_string(),
                severity,
                location: Location {
                    file: "a.py".to_string(),
                    start_line: 1,
                    end_line: None,
                    start_column: None,
                    end_column: None,
                },
                fingerprint: format!("fp-{i}"),
                engine: "opengrep".to_string(),
                snippet: None,
                remediation: None,
                metadata: BTreeMap::new(),
            })
            .collect();

        ScanReport {
            schema_version: ScanReport::CURRENT_SCHEMA_VERSION,
            target: ".".to_string(),
            findings,
            suppressed: Vec::new(),
            outcomes: Vec::new(),
            warnings: Vec::new(),
            dependency_graphs: None,
            summary: ScanSummary {
                total_active: severities.len(),
                engines_failed: failed_engines,
                ..ScanSummary::default()
            },
        }
    }

    #[test]
    fn fail_closed_takes_precedence_unless_allow_partial() {
        let report = sample_report(&[], 1);
        assert_eq!(
            evaluate_exit_code(&report, Severity::High, false),
            ExitCode::Error
        );
        assert_eq!(
            evaluate_exit_code(&report, Severity::High, true),
            ExitCode::Clean
        );
    }

    #[test]
    fn respects_severity_threshold() {
        let report = sample_report(&[Severity::Medium], 0);
        assert_eq!(
            evaluate_exit_code(&report, Severity::High, false),
            ExitCode::Clean
        );
        assert_eq!(
            evaluate_exit_code(&report, Severity::Medium, false),
            ExitCode::FindingsDetected
        );
    }
}
