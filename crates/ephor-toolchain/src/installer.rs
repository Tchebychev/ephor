use std::fmt::Write;
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::process::Command;

use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::manifest::{current_target_triple, PinnedArtifact, ToolId, ToolchainManifest};
use crate::resolver::{executable_name, ToolchainResolver};

/// Errors emitted during explicit opt-in `setup` / `update` operations.
#[derive(Debug, Error)]
pub enum InstallError {
    #[error("no pinned artifact defined for {tool:?} on target '{target}'")]
    ArtifactNotFound { tool: ToolId, target: String },
    #[error("refusing unverified download for {tool:?}: invalid SHA-256 digest in manifest")]
    InvalidManifestChecksum { tool: ToolId },
    #[error("network request failed: {0}")]
    Network(String),
    #[error("checksum mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("offline database sync failed: {0}")]
    DbSyncFailed(String),
}

/// Opt-in network installer verifying every downloaded binary against pinned SHA-256 digests.
#[derive(Debug, Clone)]
pub struct ToolchainInstaller {
    resolver: ToolchainResolver,
    manifest: ToolchainManifest,
}

impl ToolchainInstaller {
    pub const fn new(resolver: ToolchainResolver, manifest: ToolchainManifest) -> Self {
        Self { resolver, manifest }
    }

    pub fn install_tool(&self, tool: ToolId) -> Result<PathBuf, InstallError> {
        let target = current_target_triple();
        let artifact =
            self.manifest
                .find(tool, target)
                .ok_or_else(|| InstallError::ArtifactNotFound {
                    tool,
                    target: target.to_string(),
                })?;

        self.download_and_verify(artifact)
    }

    pub fn download_and_verify(&self, artifact: &PinnedArtifact) -> Result<PathBuf, InstallError> {
        if !is_valid_sha256_hex(&artifact.sha256) {
            return Err(InstallError::InvalidManifestChecksum {
                tool: artifact.tool,
            });
        }

        let response = ureq::get(&artifact.url)
            .call()
            .map_err(|err| InstallError::Network(err.to_string()))?;

        let mut reader = response.into_reader();
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes)?;

        verify_sha256(&bytes, &artifact.sha256)?;

        let bin_dir = self.resolver.bin_dir();
        fs::create_dir_all(&bin_dir)?;

        let final_path = bin_dir.join(executable_name(artifact.tool.binary_name()));
        let tmp_path = bin_dir.join(format!("{}.tmp", artifact.tool.binary_name()));
        fs::write(&tmp_path, &bytes)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755))?;
        }

        fs::rename(&tmp_path, &final_path)?;
        Ok(final_path)
    }

    /// Explicitly refreshes the local offline OSV vulnerability database (network opt-in).
    pub fn update_offline_osv_db(&self) -> Result<(), InstallError> {
        let osv_bin = self.resolver.resolve_binary_or_name(ToolId::OsvScanner);
        let db_dir = self.resolver.osv_db_dir();
        fs::create_dir_all(&db_dir)?;

        let output = Command::new(&osv_bin)
            .args([
                "scan",
                "source",
                "--offline-vulnerabilities",
                "--download-offline-databases",
                ".",
            ])
            .env("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY", &db_dir)
            .output()?;

        let code = output.status.code().unwrap_or(2);
        if code != 0 && code != 1 {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(InstallError::DbSyncFailed(format!(
                "osv-scanner exited with code {code}: {stderr}"
            )));
        }

        Ok(())
    }
}

pub fn verify_sha256(bytes: &[u8], expected_hex: &str) -> Result<String, InstallError> {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let actual = hex_encode(&hasher.finalize());
    let expected = expected_hex.trim().to_ascii_lowercase();

    if actual != expected {
        return Err(InstallError::ChecksumMismatch { expected, actual });
    }
    Ok(actual)
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_matching_and_rejects_mismatched_sha256() {
        let expected = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
        assert!(verify_sha256(b"hello world", expected).is_ok());

        let err = verify_sha256(b"tampered", expected).unwrap_err();
        assert!(matches!(err, InstallError::ChecksumMismatch { .. }));
    }
}
