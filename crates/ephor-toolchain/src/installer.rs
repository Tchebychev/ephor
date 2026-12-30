use std::fmt::Write;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use tar::Archive;
use thiserror::Error;
use zip::ZipArchive;

use crate::manifest::{
    current_target_triple, ArchiveFormat, PinnedArtifact, ToolId, ToolchainManifest,
};
use crate::resolver::{executable_name, ToolchainResolver};

const DOWNLOAD_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const DOWNLOAD_REQUEST_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;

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
    #[error("archive extraction failed: {0}")]
    Archive(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("offline database sync failed: {0}")]
    DbSyncFailed(String),
}

/// Opt-in network installer verifying every downloaded artifact against pinned SHA-256 digests
/// before extraction or installation.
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

        let agent = ureq::AgentBuilder::new()
            .timeout_connect(DOWNLOAD_CONNECT_TIMEOUT)
            .timeout(DOWNLOAD_REQUEST_TIMEOUT)
            .build();
        let response = agent
            .get(&artifact.url)
            .call()
            .map_err(|err| InstallError::Network(err.to_string()))?;

        let mut reader = response.into_reader().take(MAX_ARTIFACT_BYTES + 1);
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_ARTIFACT_BYTES {
            return Err(InstallError::Network(format!(
                "downloaded artifact exceeds maximum allowed size of {} MiB",
                MAX_ARTIFACT_BYTES / (1024 * 1024)
            )));
        }

        self.verify_and_install_bytes(artifact, &bytes)
    }

    /// Verifies `bytes` against the pinned SHA-256 digest before decompressing or writing any file,
    /// then extracts only explicitly allowlisted files atomically into `<cache_dir>/bin`.
    pub fn verify_and_install_bytes(
        &self,
        artifact: &PinnedArtifact,
        bytes: &[u8],
    ) -> Result<PathBuf, InstallError> {
        if !is_valid_sha256_hex(&artifact.sha256) {
            return Err(InstallError::InvalidManifestChecksum {
                tool: artifact.tool,
            });
        }

        verify_sha256(bytes, &artifact.sha256)?;

        let bin_dir = self.resolver.bin_dir();
        fs::create_dir_all(&bin_dir)?;

        match artifact.format {
            ArchiveFormat::RawBinary => {
                let target_name = executable_name(artifact.tool.binary_name());
                atomic_write_file(&bin_dir, &target_name, bytes, true)
            }
            ArchiveFormat::TarGz => extract_tar_gz(&bin_dir, artifact, bytes),
            ArchiveFormat::Zip => extract_zip(&bin_dir, artifact, bytes),
        }
    }

    /// Explicitly refreshes the local offline OSV vulnerability database (network opt-in).
    /// When `target` is `None`, seeds minimal manifests for all supported ecosystems so offline
    /// databases are populated even when run outside a multi-ecosystem project.
    pub fn update_offline_osv_db(&self, target: Option<&Path>) -> Result<(), InstallError> {
        let db_dir = self.resolver.osv_db_dir();
        self.update_offline_osv_db_into(&db_dir, target)
    }

    /// Variant of [`ToolchainInstaller::update_offline_osv_db`] that resolves `osv-scanner` from
    /// this installer's real cache directory while writing the downloaded offline databases into
    /// an explicit `db_dir` (e.g. a staging directory on a writable PVC mount).
    pub fn update_offline_osv_db_into(
        &self,
        db_dir: &Path,
        target: Option<&Path>,
    ) -> Result<(), InstallError> {
        let osv_bin = self.resolver.resolve_binary_or_name(ToolId::OsvScanner);
        fs::create_dir_all(db_dir)?;

        let seed_guard = if target.is_none() {
            Some(TempSeedDir::create_supported_ecosystems()?)
        } else {
            None
        };

        let scan_target = target.map_or_else(
            || {
                seed_guard
                    .as_ref()
                    .map_or_else(|| PathBuf::from("."), |g| g.path.clone())
            },
            Path::to_path_buf,
        );

        let output = Command::new(&osv_bin)
            .args([
                "scan",
                "source",
                "--recursive",
                "--offline-vulnerabilities",
                "--download-offline-databases",
            ])
            .arg(&scan_target)
            .env("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY", db_dir)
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

fn extract_tar_gz(
    bin_dir: &Path,
    artifact: &PinnedArtifact,
    bytes: &[u8],
) -> Result<PathBuf, InstallError> {
    let expected_entry = artifact.binary_entry.as_deref().ok_or_else(|| {
        InstallError::Archive(format!(
            "missing binary_entry for tar.gz artifact {:?}",
            artifact.tool
        ))
    })?;
    let target_exe = executable_name(artifact.tool.binary_name());

    let decoder = GzDecoder::new(bytes);
    let mut archive = Archive::new(decoder);
    let entries = archive
        .entries()
        .map_err(|err| InstallError::Archive(err.to_string()))?;

    let mut extracted: Vec<(String, Vec<u8>, bool)> = Vec::new();
    let mut found_binary = false;

    for entry_res in entries {
        let mut entry = entry_res.map_err(|err| InstallError::Archive(err.to_string()))?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let flat_name = {
            let raw_path = entry
                .path()
                .map_err(|err| InstallError::Archive(err.to_string()))?;
            safe_flat_entry_name(&raw_path)
        };
        let Some(flat_name) = flat_name else {
            continue;
        };

        if flat_name == expected_entry {
            let mut content = Vec::new();
            entry.read_to_end(&mut content)?;
            extracted.push((target_exe.clone(), content, true));
            found_binary = true;
        } else if artifact.companion_files.contains(&flat_name) {
            let mut content = Vec::new();
            entry.read_to_end(&mut content)?;
            extracted.push((flat_name, content, false));
        }
    }

    if !found_binary {
        return Err(InstallError::Archive(format!(
            "expected binary '{expected_entry}' not found in tar.gz archive"
        )));
    }

    commit_extracted_files(bin_dir, &target_exe, &extracted)
}

fn extract_zip(
    bin_dir: &Path,
    artifact: &PinnedArtifact,
    bytes: &[u8],
) -> Result<PathBuf, InstallError> {
    let expected_entry = artifact.binary_entry.as_deref().ok_or_else(|| {
        InstallError::Archive(format!(
            "missing binary_entry for zip artifact {:?}",
            artifact.tool
        ))
    })?;
    let target_exe = executable_name(artifact.tool.binary_name());

    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|err| InstallError::Archive(err.to_string()))?;

    let mut extracted: Vec<(String, Vec<u8>, bool)> = Vec::new();
    let mut found_binary = false;

    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .map_err(|err| InstallError::Archive(err.to_string()))?;
        if !entry.is_file() {
            continue;
        }
        // `enclosed_name` rejects any path traversal (`..`, absolute paths).
        let Some(enclosed) = entry.enclosed_name() else {
            continue;
        };
        let Some(flat_name) = safe_flat_entry_name(&enclosed) else {
            continue;
        };

        if flat_name == expected_entry {
            let mut content = Vec::new();
            entry.read_to_end(&mut content)?;
            extracted.push((target_exe.clone(), content, true));
            found_binary = true;
        } else if artifact.companion_files.contains(&flat_name) {
            let mut content = Vec::new();
            entry.read_to_end(&mut content)?;
            extracted.push((flat_name, content, false));
        }
    }

    if !found_binary {
        return Err(InstallError::Archive(format!(
            "expected binary '{expected_entry}' not found in zip archive"
        )));
    }

    commit_extracted_files(bin_dir, &target_exe, &extracted)
}

fn commit_extracted_files(
    bin_dir: &Path,
    target_exe: &str,
    extracted: &[(String, Vec<u8>, bool)],
) -> Result<PathBuf, InstallError> {
    let mut binary_path = None;
    for (filename, content, is_exec) in extracted {
        let path = atomic_write_file(bin_dir, filename, content, *is_exec)?;
        if filename == target_exe {
            binary_path = Some(path);
        }
    }
    binary_path.ok_or_else(|| {
        InstallError::Archive(format!("failed to commit target binary '{target_exe}'"))
    })
}

/// Accepts only a single flat filename (optionally prefixed with `./`) to eliminate Zip/Tar Slip.
fn safe_flat_entry_name(path: &Path) -> Option<String> {
    let mut name: Option<String> = None;
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => {
                if name.is_some() {
                    return None;
                }
                name = Some(part.to_str()?.to_string());
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    name
}

fn atomic_write_file(
    dir: &Path,
    filename: &str,
    bytes: &[u8],
    executable: bool,
) -> Result<PathBuf, InstallError> {
    let final_path = dir.join(filename);
    let tmp_path = dir.join(format!("{filename}.{}.tmp", std::process::id()));
    let write_res = (|| -> Result<(), std::io::Error> {
        fs::write(&tmp_path, bytes)?;

        #[cfg(unix)]
        if executable {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755))?;
        }

        #[cfg(not(unix))]
        let _ = executable;

        #[cfg(windows)]
        if final_path.exists() {
            fs::remove_file(&final_path)?;
        }

        fs::rename(&tmp_path, &final_path)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(final_path)
}

const SEED_PACKAGE_LOCK: &str = concat!(
    r#"{"name":"ephor-seed","lockfileVersion":3,"packages":{"#,
    r#""":{"name":"ephor-seed","version":"1.0.0"},"#,
    r#""node_modules/lodash":{"version":"4.17.21"}}}"#
);
const SEED_POM_XML: &str = concat!(
    "<project><modelVersion>4.0.0</modelVersion>",
    "<groupId>dev.ephor</groupId><artifactId>seed</artifactId><version>0.0.1</version>",
    "<dependencies><dependency><groupId>org.apache.logging.log4j</groupId>",
    "<artifactId>log4j-core</artifactId><version>2.23.1</version></dependency>",
    "</dependencies></project>"
);
const SEED_CARGO_LOCK: &str = concat!(
    "version = 3\n\n",
    "[[package]]\nname = \"ephor-seed\"\nversion = \"0.1.0\"\n",
    "dependencies = [\"regex\"]\n\n",
    "[[package]]\nname = \"regex\"\nversion = \"1.10.4\"\n",
    "source = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
);
const SEED_COMPOSER_LOCK: &str =
    r#"{"packages":[{"name":"monolog/monolog","version":"3.6.0"}],"packages-dev":[]}"#;
const SEED_NUGET_LOCK: &str = concat!(
    r#"{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":"#,
    r#"{"type":"Direct","requested":"[13.0.3, )","resolved":"13.0.3"}}}}"#
);

#[derive(Debug)]
struct TempSeedDir {
    path: PathBuf,
}

impl TempSeedDir {
    fn create_supported_ecosystems() -> Result<Self, std::io::Error> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!("ephor-osv-seed-{nonce}"));
        for sub in ["npm", "pypi", "go", "maven", "cargo", "composer", "nuget"] {
            fs::create_dir_all(path.join(sub))?;
        }

        fs::write(
            path.join("npm").join("package-lock.json"),
            SEED_PACKAGE_LOCK,
        )?;
        fs::write(
            path.join("pypi").join("requirements.txt"),
            "urllib3==2.2.0\n",
        )?;
        fs::write(
            path.join("go").join("go.mod"),
            "module example.com/ephor-seed\n\ngo 1.22\n\nrequire golang.org/x/text v0.14.0\n",
        )?;
        fs::write(path.join("maven").join("pom.xml"), SEED_POM_XML)?;
        fs::write(path.join("cargo").join("Cargo.lock"), SEED_CARGO_LOCK)?;
        fs::write(
            path.join("composer").join("composer.lock"),
            SEED_COMPOSER_LOCK,
        )?;
        fs::write(
            path.join("nuget").join("packages.lock.json"),
            SEED_NUGET_LOCK,
        )?;

        Ok(Self { path })
    }
}

impl Drop for TempSeedDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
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
    use std::io::Write as IoWrite;

    use flate2::write::GzEncoder;
    use flate2::Compression;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    use super::*;

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        hex_encode(&hasher.finalize())
    }

    fn temp_cache_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        std::env::temp_dir().join(format!("ephor-installer-{label}-{nonce}"))
    }

    #[test]
    fn verifies_matching_and_rejects_mismatched_sha256() {
        let expected = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
        assert!(verify_sha256(b"hello world", expected).is_ok());

        let err = verify_sha256(b"tampered", expected).unwrap_err();
        assert!(matches!(err, InstallError::ChecksumMismatch { .. }));
    }

    #[test]
    fn refuses_tampered_bytes_without_writing_to_cache() {
        let dir = temp_cache_dir("tampered");
        let installer = ToolchainInstaller::new(
            ToolchainResolver::new(dir.clone()),
            ToolchainManifest::default_v1(),
        );
        let artifact = PinnedArtifact {
            tool: ToolId::OsvScanner,
            version: "2.8.0".to_string(),
            target_triple: "test".to_string(),
            url: "https://example.invalid/bin".to_string(),
            sha256: sha256_hex(b"expected-binary"),
            format: ArchiveFormat::RawBinary,
            binary_entry: None,
            companion_files: Vec::new(),
        };

        let err = installer
            .verify_and_install_bytes(&artifact, b"tampered-binary")
            .unwrap_err();
        assert!(matches!(err, InstallError::ChecksumMismatch { .. }));
        assert!(!dir.join("bin").exists());
    }

    #[test]
    fn refuses_invalid_manifest_checksum_before_network() {
        let dir = temp_cache_dir("invalid-sum");
        let installer =
            ToolchainInstaller::new(ToolchainResolver::new(dir), ToolchainManifest::default_v1());
        let artifact = PinnedArtifact {
            tool: ToolId::OpenGrep,
            version: "2.2.0".to_string(),
            target_triple: "test".to_string(),
            url: "https://127.0.0.1:1/never-called".to_string(),
            sha256: "not-a-valid-sha256".to_string(),
            format: ArchiveFormat::RawBinary,
            binary_entry: None,
            companion_files: Vec::new(),
        };

        let err = installer.download_and_verify(&artifact).unwrap_err();
        assert!(matches!(err, InstallError::InvalidManifestChecksum { .. }));
    }

    #[test]
    fn extracts_tar_gz_allowlisted_binary_and_skips_unlisted_files() {
        let dir = temp_cache_dir("targz");
        let installer = ToolchainInstaller::new(
            ToolchainResolver::new(dir.clone()),
            ToolchainManifest::default_v1(),
        );

        let encoder = GzEncoder::new(Vec::new(), Compression::fast());
        let mut builder = tar::Builder::new(encoder);

        for (name, content) in [
            ("README.md", b"docs".as_slice()),
            ("./gitleaks", b"fake-gitleaks-bin".as_slice()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(u64::try_from(content.len()).unwrap());
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, name, content).unwrap();
        }
        let gz_bytes = builder.into_inner().unwrap().finish().unwrap();

        let artifact = PinnedArtifact {
            tool: ToolId::Gitleaks,
            version: "8.30.1".to_string(),
            target_triple: "test".to_string(),
            url: "https://example.invalid/gitleaks.tar.gz".to_string(),
            sha256: sha256_hex(&gz_bytes),
            format: ArchiveFormat::TarGz,
            binary_entry: Some("gitleaks".to_string()),
            companion_files: Vec::new(),
        };

        let output_path = installer
            .verify_and_install_bytes(&artifact, &gz_bytes)
            .expect("must extract tar.gz");
        assert_eq!(fs::read(&output_path).unwrap(), b"fake-gitleaks-bin");
        assert!(!dir.join("bin").join("README.md").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extracts_zip_binary_and_companion_dlls_while_ignoring_traversal() {
        let dir = temp_cache_dir("zip");
        let installer = ToolchainInstaller::new(
            ToolchainResolver::new(dir.clone()),
            ToolchainManifest::default_v1(),
        );

        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default();
            writer.start_file("opengrep.exe", opts).unwrap();
            writer.write_all(b"fake-opengrep-exe").unwrap();
            writer.start_file("libzstd-1.dll", opts).unwrap();
            writer.write_all(b"fake-dll").unwrap();
            writer.start_file("../evil.exe", opts).unwrap();
            writer.write_all(b"pwned").unwrap();
            writer.finish().unwrap();
        }
        let zip_bytes = cursor.into_inner();

        let artifact = PinnedArtifact {
            tool: ToolId::OpenGrep,
            version: "2.2.0".to_string(),
            target_triple: "test".to_string(),
            url: "https://example.invalid/opengrep.zip".to_string(),
            sha256: sha256_hex(&zip_bytes),
            format: ArchiveFormat::Zip,
            binary_entry: Some("opengrep.exe".to_string()),
            companion_files: vec!["libzstd-1.dll".to_string()],
        };

        let output_path = installer
            .verify_and_install_bytes(&artifact, &zip_bytes)
            .expect("must extract zip");
        assert_eq!(fs::read(&output_path).unwrap(), b"fake-opengrep-exe");
        assert_eq!(
            fs::read(dir.join("bin").join("libzstd-1.dll")).unwrap(),
            b"fake-dll"
        );
        assert!(!dir.join("evil.exe").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn installs_raw_binary_and_errors_when_archive_missing_expected_binary() {
        let dir = temp_cache_dir("raw-and-missing");
        let installer = ToolchainInstaller::new(
            ToolchainResolver::new(dir.clone()),
            ToolchainManifest::default_v1(),
        );

        let payload = b"raw-osv-scanner-binary";
        let raw_artifact = PinnedArtifact {
            tool: ToolId::OsvScanner,
            version: "2.8.0".to_string(),
            target_triple: "test".to_string(),
            url: "https://example.invalid/osv-scanner".to_string(),
            sha256: sha256_hex(payload),
            format: ArchiveFormat::RawBinary,
            binary_entry: None,
            companion_files: Vec::new(),
        };
        let path = installer
            .verify_and_install_bytes(&raw_artifact, payload)
            .expect("raw binary must install");
        assert_eq!(fs::read(&path).unwrap(), payload);

        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            writer
                .start_file("README.md", SimpleFileOptions::default())
                .unwrap();
            writer.write_all(b"no binary here").unwrap();
            writer.finish().unwrap();
        }
        let zip_bytes = cursor.into_inner();
        let bad_zip = PinnedArtifact {
            tool: ToolId::Gitleaks,
            version: "8.30.1".to_string(),
            target_triple: "test".to_string(),
            url: "https://example.invalid/empty.zip".to_string(),
            sha256: sha256_hex(&zip_bytes),
            format: ArchiveFormat::Zip,
            binary_entry: Some("gitleaks.exe".to_string()),
            companion_files: Vec::new(),
        };
        let err = installer
            .verify_and_install_bytes(&bad_zip, &zip_bytes)
            .unwrap_err();
        assert!(matches!(err, InstallError::Archive(_)));

        let _ = fs::remove_dir_all(&dir);
    }
}
