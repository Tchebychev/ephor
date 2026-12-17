pub mod json;
pub mod sarif;
pub mod terminal;

use ephor_core::reporter::Reporter;

use crate::json::JsonReporter;
use crate::sarif::SarifReporter;
use crate::terminal::TerminalReporter;

/// Supported output formats for `ephor scan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Terminal,
    Json,
    Sarif,
}

pub fn create_reporter(format: OutputFormat) -> Box<dyn Reporter> {
    match format {
        OutputFormat::Terminal => Box::new(TerminalReporter),
        OutputFormat::Json => Box::new(JsonReporter),
        OutputFormat::Sarif => Box::new(SarifReporter),
    }
}
