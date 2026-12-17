use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use ephor_core::model::{Pillar, Severity};
use ephor_reporters::OutputFormat;
use ephor_toolchain::manifest::ToolId;

#[derive(Debug, Parser)]
#[command(
    name = "ephor",
    version,
    about = "Offline-first unified SAST, SCA, and Secret scanner"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Scan a repository or diff across SAST, SCA, and Secrets (offline by default).
    Scan(ScanArgs),
    /// Opt-in: download SHA-256 verified engine binaries and offline vulnerability databases.
    Setup(SetupArgs),
    /// Opt-in: refresh local offline vulnerability databases and rule packs.
    Update(UpdateArgs),
    /// Manage versioned finding baselines based on stable fingerprints.
    Baseline(BaselineArgs),
    /// Inspect local engines, versions, offline DBs, and rules (100% offline).
    Doctor(DoctorArgs),
}

#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct ScanArgs {
    /// Target directory to scan.
    #[arg(default_value = ".")]
    pub target: PathBuf,

    /// Restrict scan to specific pillars (comma-separated: sast,sca,secrets).
    #[arg(long, value_delimiter = ',')]
    pub only: Option<Vec<PillarArg>>,

    /// Scan PR diff relative to a Git base reference (e.g., origin/main).
    #[arg(long, conflicts_with = "staged")]
    pub diff: Option<String>,

    /// Scan only staged Git changes (pre-commit mode).
    #[arg(long)]
    pub staged: bool,

    /// Output format.
    #[arg(long, value_enum, default_value_t = FormatArg::Terminal)]
    pub format: FormatArg,

    /// Optional file path to write the rendered report instead of stdout.
    #[arg(long, short = 'o')]
    pub output: Option<PathBuf>,

    /// Minimum severity threshold that triggers exit code 1.
    #[arg(long, value_enum)]
    pub fail_on: Option<SeverityArg>,

    /// Path to a baseline JSON file of accepted fingerprints.
    #[arg(long)]
    pub baseline: Option<PathBuf>,

    /// Explicit path to `ephor.toml`.
    #[arg(long, short = 'c')]
    pub config: Option<PathBuf>,

    /// Allow partial scan results when an engine fails (disables fail-closed exit code 2).
    #[arg(long)]
    pub allow_partial: bool,

    /// Explicitly enforce offline mode (default behavior).
    #[arg(long, conflicts_with = "online")]
    pub offline: bool,

    /// Opt-in: allow engines to query online APIs when supported.
    #[arg(long)]
    pub online: bool,

    /// Override the secrets scanning engine (`gitleaks` or `native`).
    #[arg(long, value_enum)]
    pub secrets_engine: Option<SecretsEngineArg>,
}

#[derive(Debug, Args)]
pub struct SetupArgs {
    /// Install only a specific tool instead of all V1 engines.
    #[arg(long, value_enum)]
    pub tool: Option<ToolArg>,

    /// Re-download and reinstall pinned binaries even if already present locally.
    #[arg(long)]
    pub force: bool,

    /// Skip downloading the offline OSV vulnerability database.
    #[arg(long)]
    pub skip_db: bool,
}

#[derive(Debug, Args)]
pub struct UpdateArgs {
    /// Only refresh the offline OSV vulnerability database.
    #[arg(long)]
    pub db_only: bool,

    /// Optional target directory whose ecosystems should be synced (defaults to all 5 V1 ecosystems).
    #[arg(long)]
    pub target: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ToolArg {
    Opengrep,
    OsvScanner,
    Gitleaks,
}

impl From<ToolArg> for ToolId {
    fn from(value: ToolArg) -> Self {
        match value {
            ToolArg::Opengrep => Self::OpenGrep,
            ToolArg::OsvScanner => Self::OsvScanner,
            ToolArg::Gitleaks => Self::Gitleaks,
        }
    }
}

#[derive(Debug, Args)]
pub struct BaselineArgs {
    #[command(subcommand)]
    pub action: BaselineAction,
}

#[derive(Debug, Subcommand)]
pub enum BaselineAction {
    /// Run an offline scan and record active finding fingerprints in the baseline file.
    Update {
        #[arg(default_value = ".")]
        target: PathBuf,
        #[arg(long, short = 'o', default_value = ".ephor-baseline.json")]
        output: PathBuf,
        #[arg(long, short = 'c')]
        config: Option<PathBuf>,
        /// Override the secrets scanning engine (`gitleaks` or `native`).
        #[arg(long, value_enum)]
        secrets_engine: Option<SecretsEngineArg>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SecretsEngineArg {
    Gitleaks,
    Native,
}

impl SecretsEngineArg {
    pub const fn as_provider(self) -> &'static str {
        match self {
            Self::Gitleaks => "gitleaks",
            Self::Native => "native",
        }
    }
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Emit diagnostics as JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum PillarArg {
    Sast,
    Sca,
    Secrets,
}

impl From<PillarArg> for Pillar {
    fn from(value: PillarArg) -> Self {
        match value {
            PillarArg::Sast => Self::Sast,
            PillarArg::Sca => Self::Sca,
            PillarArg::Secrets => Self::Secrets,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SeverityArg {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl From<SeverityArg> for Severity {
    fn from(value: SeverityArg) -> Self {
        match value {
            SeverityArg::Info => Self::Info,
            SeverityArg::Low => Self::Low,
            SeverityArg::Medium => Self::Medium,
            SeverityArg::High => Self::High,
            SeverityArg::Critical => Self::Critical,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum FormatArg {
    Terminal,
    Json,
    Sarif,
}

impl From<FormatArg> for OutputFormat {
    fn from(value: FormatArg) -> Self {
        match value {
            FormatArg::Terminal => Self::Terminal,
            FormatArg::Json => Self::Json,
            FormatArg::Sarif => Self::Sarif,
        }
    }
}
