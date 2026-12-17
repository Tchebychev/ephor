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
    /// External binaries required for default full-pillar scans (Secrets is built-in native Rust).
    pub const fn required() -> [Self; 2] {
        [Self::OpenGrep, Self::OsvScanner]
    }

    /// All managed external binaries, including optional legacy adapters (`Gitleaks`).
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

/// Packaging format of a pinned upstream release artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArchiveFormat {
    RawBinary,
    TarGz,
    Zip,
}

/// Pinned release artifact verified by SHA-256 during opt-in `ephor setup`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedArtifact {
    pub tool: ToolId,
    pub version: String,
    pub target_triple: String,
    pub url: String,
    pub sha256: String,
    pub format: ArchiveFormat,
    /// Expected flat executable filename inside an archive (for `TarGz` / `Zip`).
    pub binary_entry: Option<String>,
    /// Explicit allowlist of sibling runtime files (e.g., Windows DLLs) to extract alongside the binary.
    #[serde(default)]
    pub companion_files: Vec<String>,
}

/// Manifest of pinned external binaries per OS/architecture.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainManifest {
    pub schema_version: u32,
    pub artifacts: Vec<PinnedArtifact>,
}

const OPENGREP_VERSION: &str = "2.2.0";
const OPENGREP_BASE: &str = "https://github.com/opengrep/opengrep/releases/download/v2.2.0";
const OSV_VERSION: &str = "2.8.0";
const OSV_BASE: &str = "https://github.com/google/osv-scanner/releases/download/v2.8.0";
const GITLEAKS_VERSION: &str = "8.30.1";
const GITLEAKS_BASE: &str = "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1";

impl ToolchainManifest {
    /// Returns the official V1 manifest with SHA-256 verified upstream releases:
    /// - `OpenGrep` 2.2.0
    /// - `OSV-Scanner` 2.8.0
    /// - `Gitleaks` 8.30.1
    pub fn default_v1() -> Self {
        let mut artifacts = opengrep_artifacts();
        artifacts.extend(osv_artifacts());
        artifacts.extend(gitleaks_artifacts());
        Self {
            schema_version: 1,
            artifacts,
        }
    }

    pub fn find(&self, tool: ToolId, target_triple: &str) -> Option<&PinnedArtifact> {
        self.artifacts
            .iter()
            .find(|a| a.tool == tool && a.target_triple == target_triple)
    }
}

fn raw_artifact(
    tool: ToolId,
    version: &str,
    target_triple: &str,
    url: String,
    sha256: &str,
) -> PinnedArtifact {
    PinnedArtifact {
        tool,
        version: version.to_string(),
        target_triple: target_triple.to_string(),
        url,
        sha256: sha256.to_string(),
        format: ArchiveFormat::RawBinary,
        binary_entry: None,
        companion_files: Vec::new(),
    }
}

fn archive_artifact(
    tool: ToolId,
    version: &str,
    target_triple: &str,
    url: String,
    sha256: &str,
    format: ArchiveFormat,
    binary_entry: &str,
) -> PinnedArtifact {
    PinnedArtifact {
        tool,
        version: version.to_string(),
        target_triple: target_triple.to_string(),
        url,
        sha256: sha256.to_string(),
        format,
        binary_entry: Some(binary_entry.to_string()),
        companion_files: Vec::new(),
    }
}

fn opengrep_artifacts() -> Vec<PinnedArtifact> {
    let mut win_x64 = archive_artifact(
        ToolId::OpenGrep,
        OPENGREP_VERSION,
        "x86_64-pc-windows-msvc",
        format!("{OPENGREP_BASE}/opengrep_windows_x86.zip"),
        "2e48572b683226f2ee4aa76dfc00e58118499e133a595c8bd2dd86c7aeac940c",
        ArchiveFormat::Zip,
        "opengrep.exe",
    );
    win_x64.companion_files = [
        "libgcc_s_seh-1.dll",
        "libgmp-10.dll",
        "libpcre2-8-0.dll",
        "libstdc++-6.dll",
        "libwinpthread-1.dll",
        "libzstd-1.dll",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();

    vec![
        raw_artifact(
            ToolId::OpenGrep,
            OPENGREP_VERSION,
            "x86_64-unknown-linux-gnu",
            format!("{OPENGREP_BASE}/opengrep_linux_x86"),
            "c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74",
        ),
        raw_artifact(
            ToolId::OpenGrep,
            OPENGREP_VERSION,
            "aarch64-unknown-linux-gnu",
            format!("{OPENGREP_BASE}/opengrep_linux_aarch64"),
            "135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca",
        ),
        raw_artifact(
            ToolId::OpenGrep,
            OPENGREP_VERSION,
            "x86_64-apple-darwin",
            format!("{OPENGREP_BASE}/opengrep_osx_x86"),
            "764387bef0eab6ce0ce211c4e7c515530a772c1bd08c28e6863963bbe77035fc",
        ),
        raw_artifact(
            ToolId::OpenGrep,
            OPENGREP_VERSION,
            "aarch64-apple-darwin",
            format!("{OPENGREP_BASE}/opengrep_osx_arm64"),
            "d7883ca87e3f6370cf3c86719ac478c688bbc91a6a959b52ed513b4e55f26618",
        ),
        win_x64,
    ]
}

fn osv_artifacts() -> Vec<PinnedArtifact> {
    vec![
        raw_artifact(
            ToolId::OsvScanner,
            OSV_VERSION,
            "x86_64-unknown-linux-gnu",
            format!("{OSV_BASE}/osv-scanner_linux_amd64"),
            "8ef2f8645e489d8801cfa658c6e7baca2a51e8972170a09e80bedd4ccb768494",
        ),
        raw_artifact(
            ToolId::OsvScanner,
            OSV_VERSION,
            "aarch64-unknown-linux-gnu",
            format!("{OSV_BASE}/osv-scanner_linux_arm64"),
            "ec0fa80a543d7d932b9dbc2e8dab5ccf683a10ca236dde51070509bb04a43f63",
        ),
        raw_artifact(
            ToolId::OsvScanner,
            OSV_VERSION,
            "x86_64-apple-darwin",
            format!("{OSV_BASE}/osv-scanner_darwin_amd64"),
            "50661472be93586c427e9bcb285663570e1498f1fa6524e3de539cf6fe23b784",
        ),
        raw_artifact(
            ToolId::OsvScanner,
            OSV_VERSION,
            "aarch64-apple-darwin",
            format!("{OSV_BASE}/osv-scanner_darwin_arm64"),
            "43dae2cfd45e3ccddeef50218a098a89b35e6f72aad500b94095cea58fad3ee8",
        ),
        raw_artifact(
            ToolId::OsvScanner,
            OSV_VERSION,
            "x86_64-pc-windows-msvc",
            format!("{OSV_BASE}/osv-scanner_windows_amd64.exe"),
            "ab2fb619a98d3288f99d275e4076054abf70d0acdc79b27a88c083533d2aed47",
        ),
        raw_artifact(
            ToolId::OsvScanner,
            OSV_VERSION,
            "aarch64-pc-windows-msvc",
            format!("{OSV_BASE}/osv-scanner_windows_arm64.exe"),
            "ad51a823ef7550f29cd6d7d31167ee4943e1f97d8acfdcc6864334381aa4fd1e",
        ),
    ]
}

fn gitleaks_artifacts() -> Vec<PinnedArtifact> {
    vec![
        archive_artifact(
            ToolId::Gitleaks,
            GITLEAKS_VERSION,
            "x86_64-unknown-linux-gnu",
            format!("{GITLEAKS_BASE}/gitleaks_8.30.1_linux_x64.tar.gz"),
            "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
            ArchiveFormat::TarGz,
            "gitleaks",
        ),
        archive_artifact(
            ToolId::Gitleaks,
            GITLEAKS_VERSION,
            "aarch64-unknown-linux-gnu",
            format!("{GITLEAKS_BASE}/gitleaks_8.30.1_linux_arm64.tar.gz"),
            "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
            ArchiveFormat::TarGz,
            "gitleaks",
        ),
        archive_artifact(
            ToolId::Gitleaks,
            GITLEAKS_VERSION,
            "x86_64-apple-darwin",
            format!("{GITLEAKS_BASE}/gitleaks_8.30.1_darwin_x64.tar.gz"),
            "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709",
            ArchiveFormat::TarGz,
            "gitleaks",
        ),
        archive_artifact(
            ToolId::Gitleaks,
            GITLEAKS_VERSION,
            "aarch64-apple-darwin",
            format!("{GITLEAKS_BASE}/gitleaks_8.30.1_darwin_arm64.tar.gz"),
            "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5",
            ArchiveFormat::TarGz,
            "gitleaks",
        ),
        archive_artifact(
            ToolId::Gitleaks,
            GITLEAKS_VERSION,
            "x86_64-pc-windows-msvc",
            format!("{GITLEAKS_BASE}/gitleaks_8.30.1_windows_x64.zip"),
            "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e",
            ArchiveFormat::Zip,
            "gitleaks.exe",
        ),
        archive_artifact(
            ToolId::Gitleaks,
            GITLEAKS_VERSION,
            "aarch64-pc-windows-msvc",
            format!("{GITLEAKS_BASE}/gitleaks_8.30.1_windows_arm64.zip"),
            "b95f5e4f5c425cedca7ee203d9afd29597e692c4924a12ed42f970537c72cc0f",
            ArchiveFormat::Zip,
            "gitleaks.exe",
        ),
    ]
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_manifest_pins_valid_sha256_for_all_primary_targets() {
        let manifest = ToolchainManifest::default_v1();
        assert_eq!(manifest.artifacts.len(), 17);

        for artifact in &manifest.artifacts {
            assert!(artifact.url.starts_with("https://"));
            assert_eq!(artifact.sha256.len(), 64);
            assert!(artifact.sha256.bytes().all(|b| b.is_ascii_hexdigit()));
            if artifact.format != ArchiveFormat::RawBinary {
                assert!(artifact.binary_entry.is_some());
            }
        }

        for target in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "x86_64-apple-darwin",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
        ] {
            for tool in ToolId::all() {
                assert!(
                    manifest.find(tool, target).is_some(),
                    "missing {tool:?} for {target}"
                );
            }
        }
    }
}
