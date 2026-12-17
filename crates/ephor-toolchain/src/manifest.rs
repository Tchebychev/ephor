use serde::{Deserialize, Serialize};

/// External OSS engine managed by `ephor-toolchain` in V1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ToolId {
    OpenGrep,
    OsvScanner,
    Gitleaks,
}

impl ToolId {
    pub const fn all() -> [Self; 3] {
        [Self::OpenGrep, Self::OsvScanner, Self::Gitleaks]
    }

    pub const fn binary_name(self) -> &'static str {
        match self {
            Self::OpenGrep => "opengrep",
            Self::OsvScanner => "osv-scanner",
            Self::Gitleaks => "gitleaks",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::OpenGrep => "OpenGrep (SAST)",
            Self::OsvScanner => "OSV-Scanner (SCA)",
            Self::Gitleaks => "Gitleaks (Secrets)",
        }
    }
}

/// Pinned release artifact verified by SHA-256 during opt-in `ephor setup`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedArtifact {
    pub tool: ToolId,
    pub version: String,
    pub target_triple: String,
    pub url: String,
    pub sha256: String,
}

/// Manifest of pinned external binaries per OS/architecture.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainManifest {
    pub schema_version: u32,
    pub artifacts: Vec<PinnedArtifact>,
}

impl ToolchainManifest {
    /// Returns the baseline manifest skeleton. Populate exact release URLs and SHA-256 digests
    /// before tagging a public release (installer refuses artifacts without valid 64-hex SHA-256).
    pub fn default_v1() -> Self {
        Self {
            schema_version: 1,
            artifacts: Vec::new(),
        }
    }

    pub fn find(&self, tool: ToolId, target_triple: &str) -> Option<&PinnedArtifact> {
        self.artifacts
            .iter()
            .find(|a| a.tool == tool && a.target_triple == target_triple)
    }
}

/// Returns the canonical Rust target triple for the current host platform.
pub const fn current_target_triple() -> &'static str {
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "x86_64-unknown-linux-gnu"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        "aarch64-unknown-linux-gnu"
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        "x86_64-apple-darwin"
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "aarch64-apple-darwin"
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        "x86_64-pc-windows-msvc"
    } else if cfg!(all(target_os = "windows", target_arch = "aarch64")) {
        "aarch64-pc-windows-msvc"
    } else {
        "unknown"
    }
}
