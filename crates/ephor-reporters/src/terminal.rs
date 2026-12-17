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

        Ok(out)
    }
}
