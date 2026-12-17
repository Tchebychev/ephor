use ephor_core::model::ScanReport;
use ephor_core::reporter::{ReportError, Reporter};

/// Canonical versioned JSON reporter.
#[derive(Debug, Default)]
pub struct JsonReporter;

impl Reporter for JsonReporter {
    fn name(&self) -> &'static str {
        "json"
    }

    fn render(&self, report: &ScanReport) -> Result<String, ReportError> {
        serde_json::to_string_pretty(report)
            .map(|s| format!("{s}\n"))
            .map_err(|err| ReportError::Serialization(err.to_string()))
    }
}
