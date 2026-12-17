use thiserror::Error;

use crate::model::ScanReport;

/// Errors emitted while formatting a `ScanReport`.
#[derive(Debug, Error)]
pub enum ReportError {
    #[error("failed to serialize report: {0}")]
    Serialization(String),
}

/// Output formatter contract implemented by terminal, JSON, and SARIF reporters.
pub trait Reporter: Send + Sync {
    fn name(&self) -> &'static str;
    fn render(&self, report: &ScanReport) -> Result<String, ReportError>;
}
