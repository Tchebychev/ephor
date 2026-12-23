use std::fmt::Write;

use ephor_core::model::{EngineStatus, ScanReport};
use ephor_core::reporter::{ReportError, Reporter};

/// Human-readable terminal reporter ordered by severity.
#[derive(Debug, Default)]
pub struct TerminalReporter;

impl Reporter for TerminalReporter {
    fn name(&self) -> &'static str {
        "terminal"
    }

    fn render(&self, report: &ScanReport) -> Result<String, ReportError> {
        let mut out = String::new();
        let _ = writeln!(out, "ephor scan report — target: {}", report.target);
        let _ = writeln!(out, "{}", "=".repeat(64));

        if report.findings.is_empty() {
            let _ = writeln!(out, "No active findings detected.");
        } else {
            for finding in &report.findings {
                let _ = writeln!(
                    out,
                    "[{}] ({}) {} — {}:{}",
                    finding.severity.as_str().to_uppercase(),
                    finding.pillar.as_str().to_uppercase(),
                    finding.rule_id,
                    finding.location.file,
                    finding.location.start_line
                );
                let _ = writeln!(out, "  {}", finding.message);
                if let Some(remediation) = &finding.remediation {
                    let _ = writeln!(out, "  Remediation: {}", remediation.summary);
                }
                let short_fp = finding
                    .fingerprint
                    .get(..12)
                    .unwrap_or(&finding.fingerprint);
                let _ = writeln!(
                    out,
                    "  Engine: {} | Fingerprint: {short_fp}",
                    finding.engine
                );
                let _ = writeln!(out);
            }
        }

        let _ = writeln!(out, "{}", "-".repeat(64));
        let _ = writeln!(
            out,
            "Summary: {} active, {} suppressed | Engines: {} succeeded, {} skipped, {} failed",
            report.summary.total_active,
            report.summary.total_suppressed,
            report.summary.engines_succeeded,
            report.summary.engines_skipped,
            report.summary.engines_failed
        );

        for outcome in &report.outcomes {
            match &outcome.status {
                EngineStatus::Failed { reason } => {
                    let _ = writeln!(
                        out,
                        "  [ENGINE ERROR] {} ({}): {reason}",
                        outcome.engine, outcome.pillar
                    );
                }
                EngineStatus::Skipped { reason } => {
                    let _ = writeln!(
                        out,
                        "  [ENGINE SKIPPED] {} ({}): {reason}",
                        outcome.engine, outcome.pillar
                    );
                }
                EngineStatus::Succeeded => {}
            }
        }

        for warning in &report.warnings {
            let _ = writeln!(out, "  [WARNING] {warning}");
        }

        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ephor_core::model::ScanSummary;

    #[test]
    fn renders_warnings_in_summary_footer() {
        let expired = "expired inline waiver for 'sast.sql' at app.py:9 (expired on 2020-01-01)";
        let glob_msg = "invalid exclude glob '[unclosed': unclosed character class";
        let report = ScanReport {
            schema_version: ScanReport::CURRENT_SCHEMA_VERSION,
            target: ".".to_string(),
            findings: Vec::new(),
            suppressed: Vec::new(),
            outcomes: Vec::new(),
            warnings: vec![expired.to_string(), glob_msg.to_string()],
            dependency_graphs: None,
            summary: ScanSummary::default(),
        };

        let rendered = TerminalReporter.render(&report).expect("must render");
        assert!(rendered.contains(&format!("  [WARNING] {expired}")));
        assert!(rendered.contains(&format!("  [WARNING] {glob_msg}")));
    }

    #[test]
    fn omits_warning_lines_when_report_has_no_warnings() {
        let report = ScanReport {
            schema_version: ScanReport::CURRENT_SCHEMA_VERSION,
            target: ".".to_string(),
            findings: Vec::new(),
            suppressed: Vec::new(),
            outcomes: Vec::new(),
            warnings: Vec::new(),
            dependency_graphs: None,
            summary: ScanSummary::default(),
        };

        let rendered = TerminalReporter.render(&report).expect("must render");
        assert!(!rendered.contains("[WARNING]"));
    }
}
