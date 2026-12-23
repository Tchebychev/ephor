use std::fmt;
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
    /// Opt-in: upload an existing native ephor JSON or SARIF 2.1.0 report to ephor-server.
    Push(PushArgs),
    /// Opt-in: download SHA-256 verified engine binaries and offline vulnerability databases.
    Setup(SetupArgs),
    /// Opt-in: refresh local offline vulnerability databases and rule packs.
    Update(UpdateArgs),
    /// Manage versioned finding baselines based on stable fingerprints.
    Baseline(BaselineArgs),
    /// Inspect local engines, versions, offline DBs, and rules (100% offline).
    Doctor(DoctorArgs),
    /// Show the dependency tree of a project with its vulnerable packages (offline by default).
    Deps(DepsArgs),
}

#[derive(Debug, Args)]
pub struct DepsArgs {
    /// Project directory.
    #[arg(default_value = ".")]
    pub target: PathBuf,

    /// Output format.
    #[arg(long, value_enum, default_value_t = DepsFormatArg::Tree)]
    pub format: DepsFormatArg,

    /// Maximum depth of the tree (1 shows the direct dependencies only).
    #[arg(long, value_name = "N")]
    pub depth: Option<usize>,

    /// Show every path leading to PACKAGE (`name` or `name@version`).
    #[arg(long, value_name = "PACKAGE")]
    pub why: Option<String>,

    /// Show only the branches leading to vulnerable packages (requires the OSV database).
    #[arg(long)]
    pub vulnerable: bool,

    /// Opt-in: read the missing Maven, Gradle and Go links from the configured registries.
    #[arg(long)]
    pub online: bool,

    /// Maven profiles to activate, as `mvn -P` (comma-separated or repeated).
    #[arg(
        long = "maven-profile",
        value_name = "ID",
        value_delimiter = ',',
        requires = "online"
    )]
    pub maven_profiles: Vec<String>,

    /// Explicit path to `ephor.toml`.
    #[arg(long, short = 'c')]
    pub config: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum DepsFormatArg {
    Tree,
    Json,
}

/// Shared opt-in `ephor-server` connection and Git/CI context flags.
#[derive(Default, Args)]
pub struct ServerUploadArgs {
    /// Base URL of ephor-server (overrides `EPHOR_SERVER_URL` and `ephor.toml` `[server].url`).
    #[arg(long, value_name = "URL")]
    pub server: Option<String>,

    /// Target project in `<org>/<slug>` format (overrides `EPHOR_PROJECT` and `ephor.toml` `[server].project`).
    #[arg(long, value_name = "ORG/SLUG")]
    pub project: Option<String>,

    /// API token or bearer JWT (overrides `EPHOR_API_TOKEN` and CI OIDC auto-detection).
    #[arg(long, value_name = "TOKEN")]
    pub token: Option<String>,

    /// Custom PEM CA bundle for TLS verification (overrides `EPHOR_CA_CERT` and `ephor.toml` `[server].ca_cert`).
    #[arg(long, value_name = "PEM_PATH")]
    pub ca_cert: Option<PathBuf>,

    /// Git commit SHA override (auto-detected from Git or CI environment if omitted).
    #[arg(long, value_name = "SHA")]
    pub commit: Option<String>,

    /// Git ref override (use `refs/tags/...` for a tag; otherwise detected from Git or CI).
    #[arg(long = "ref", value_name = "REF")]
    pub git_ref: Option<String>,

    /// Pull Request / Merge Request number for PR-delta evaluation.
    #[arg(long, value_name = "N")]
    pub pr_number: Option<u32>,

    /// Target base branch for PR/MR delta comparison.
    #[arg(long, value_name = "REF")]
    pub pr_base_branch: Option<String>,

    /// Explicit idempotency key override (deterministic key computed automatically if omitted).
    #[arg(long, value_name = "KEY")]
    pub idempotency_key: Option<String>,
}

impl fmt::Debug for ServerUploadArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerUploadArgs")
            .field("server", &self.server)
            .field("project", &self.project)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("ca_cert", &self.ca_cert)
            .field("commit", &self.commit)
            .field("git_ref", &self.git_ref)
            .field("pr_number", &self.pr_number)
            .field("pr_base_branch", &self.pr_base_branch)
            .field("idempotency_key", &self.idempotency_key)
            .finish()
    }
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

    /// Opt-in: allow engines to query online APIs when supported, and resolve missing Maven,
    /// Gradle and Go dependency links from the configured registries.
    #[arg(long)]
    pub online: bool,

    /// Override the secrets scanning engine (`gitleaks` or `native`).
    #[arg(long, value_enum)]
    pub secrets_engine: Option<SecretsEngineArg>,

    /// Opt-in: upload the canonical JSON `ScanReport` to ephor-server after scanning.
    #[arg(long)]
    pub upload: bool,

    /// Log a warning and preserve the local scan exit code if uploading fails (disables fail-closed exit code 2).
    #[arg(long)]
    pub allow_upload_failure: bool,

    #[command(flatten)]
    pub server: ServerUploadArgs,
}

#[derive(Debug, Args)]
pub struct PushArgs {
    /// Path to a native ephor JSON `ScanReport` or SARIF 2.1.0 report file.
    pub file: PathBuf,

    /// Report format (`json` or `sarif`; auto-detected from file contents if omitted).
    #[arg(long, value_enum)]
    pub format: Option<PushFormatArg>,

    /// Scan execution mode associated with this report (`full`, `diff`, or `staged`).
    #[arg(long, value_enum, default_value_t = PushModeArg::Full)]
    pub mode: PushModeArg,

    /// Explicit path to `ephor.toml`.
    #[arg(long, short = 'c')]
    pub config: Option<PathBuf>,

    #[command(flatten)]
    pub server: ServerUploadArgs,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum PushFormatArg {
    Json,
    Sarif,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum PushModeArg {
    Full,
    Diff,
    Staged,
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

    /// Optional target directory whose ecosystems should be synced (defaults to all supported
    /// ecosystems).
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
