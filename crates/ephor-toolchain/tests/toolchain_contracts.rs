use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ephor_toolchain::doctor::run_doctor;
use ephor_toolchain::installer::{InstallError, ToolchainInstaller};
use ephor_toolchain::manifest::{ArchiveFormat, PinnedArtifact, ToolId, ToolchainManifest};
use ephor_toolchain::resolver::{executable_name, BinarySource, ToolchainResolver};
use flate2::write::GzEncoder;
use flate2::Compression;
use sha2::{Digest, Sha256};
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!("{prefix}-{pid}-{seq}-{nonce}"));
        fs::create_dir(&path).expect("create unique temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let cursor = Cursor::new(Vec::new());
    let mut writer = ZipWriter::new(cursor);
    let options = SimpleFileOptions::default();
    for (name, data) in entries {
        writer.start_file(*name, options).expect("start zip entry");
        writer.write_all(data).expect("write zip data");
    }
    writer.finish().expect("finish zip").into_inner()
}

/// Builds a gzipped POSIX/USTAR tar stream directly from raw 512-byte headers so traversal
/// entries like `../escaped.txt` (which `tar::Builder` rejects at build time) can be tested.
fn build_raw_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar_bytes = Vec::new();
    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        assert!(name_bytes.len() <= 100, "test entry name exceeds 100 bytes");
        let mut header = [0_u8; 512];
        header[..name_bytes.len()].copy_from_slice(name_bytes);
        header[100..108].copy_from_slice(b"0000755\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size_octal = format!("{:011o}\0", data.len());
        header[124..136].copy_from_slice(size_octal.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].fill(b' ');
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        let checksum_field = format!("{checksum:06o}\0 ");
        header[148..156].copy_from_slice(checksum_field.as_bytes());

        tar_bytes.extend_from_slice(&header);
        tar_bytes.extend_from_slice(data);
        let remainder = data.len() % 512;
        if remainder != 0 {
            tar_bytes.resize(tar_bytes.len() + (512 - remainder), 0);
        }
    }
    tar_bytes.resize(tar_bytes.len() + 1024, 0);

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&tar_bytes).expect("compress raw tar");
    encoder.finish().expect("finish gzip")
}

#[test]
fn default_v1_manifest_pins_unique_https_artifacts_with_valid_sha256_and_flat_entries() {
    let manifest = ToolchainManifest::default_v1();
    assert_eq!(manifest.schema_version, 1);

    let supported_targets = [
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "x86_64-apple-darwin",
        "aarch64-apple-darwin",
        "x86_64-pc-windows-msvc",
    ];
    for tool in ToolId::all() {
        for target in supported_targets {
            assert!(
                manifest.find(tool, target).is_some(),
                "missing manifest artifact for ({tool:?}, {target})"
            );
        }
    }

    let mut seen_pairs: HashSet<(ToolId, &str)> = HashSet::new();
    for artifact in &manifest.artifacts {
        assert!(
            seen_pairs.insert((artifact.tool, artifact.target_triple.as_str())),
            "duplicate artifact for ({:?}, {})",
            artifact.tool,
            artifact.target_triple
        );
        assert!(
            artifact.url.starts_with("https://github.com/"),
            "artifact URL must be pinned HTTPS GitHub release: {}",
            artifact.url
        );
        assert_eq!(
            artifact.sha256.len(),
            64,
            "sha256 must be 64 hex chars for {:?}",
            artifact.tool
        );
        assert!(
            artifact
                .sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "sha256 must be lowercase hex: {}",
            artifact.sha256
        );
        match artifact.format {
            ArchiveFormat::RawBinary => {
                assert!(artifact.binary_entry.is_none());
            }
            ArchiveFormat::TarGz | ArchiveFormat::Zip => {
                let entry = artifact
                    .binary_entry
                    .as_deref()
                    .expect("archive artifact must declare binary_entry");
                assert!(
                    !entry.is_empty()
                        && !entry.contains("..")
                        && !entry.contains('/')
                        && !entry.contains('\\'),
                    "binary_entry must be a flat filename, got '{entry}'"
                );
            }
        }
        for companion in &artifact.companion_files {
            assert!(
                !companion.is_empty()
                    && !companion.contains("..")
                    && !companion.contains('/')
                    && !companion.contains('\\'),
                "companion_file must be a flat filename, got '{companion}'"
            );
        }
    }
}

#[test]
fn installer_rejects_invalid_manifest_checksum_and_tampered_payload_before_writing() {
    let cache = TempDirGuard::new("ephor-toolchain-sha");
    let resolver = ToolchainResolver::new(cache.path().to_path_buf());
    let installer = ToolchainInstaller::new(resolver.clone(), ToolchainManifest::default_v1());

    let bad_manifest_artifact = PinnedArtifact {
        tool: ToolId::OsvScanner,
        version: "2.8.0".to_string(),
        target_triple: "test".to_string(),
        url: "https://example.invalid/osv".to_string(),
        sha256: "not-a-sha256".to_string(),
        format: ArchiveFormat::RawBinary,
        binary_entry: None,
        companion_files: Vec::new(),
    };
    assert!(matches!(
        installer.verify_and_install_bytes(&bad_manifest_artifact, b"payload"),
        Err(InstallError::InvalidManifestChecksum {
            tool: ToolId::OsvScanner
        })
    ));

    let mismatched_artifact = PinnedArtifact {
        sha256: "0".repeat(64),
        ..bad_manifest_artifact
    };
    assert!(matches!(
        installer.verify_and_install_bytes(&mismatched_artifact, b"tampered"),
        Err(InstallError::ChecksumMismatch { .. })
    ));

    // Must not have created any executable in cache bin directory.
    assert!(!resolver
        .bin_dir()
        .join(executable_name("osv-scanner"))
        .exists());
}

#[test]
fn zip_extraction_ignores_traversal_and_unlisted_files_while_installing_allowlisted_companions() {
    let cache = TempDirGuard::new("ephor-toolchain-zip");
    let resolver = ToolchainResolver::new(cache.path().to_path_buf());
    let installer = ToolchainInstaller::new(resolver.clone(), ToolchainManifest::default_v1());

    let zip_bytes = build_zip(&[
        ("../escaped.txt", b"evil"),
        ("nested/opengrep.exe", b"nested-not-flat"),
        ("unlisted.dll", b"should-be-ignored"),
        ("opengrep.exe", b"real-binary"),
        ("libzstd-1.dll", b"companion-dll"),
    ]);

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

    let binary_path = installer
        .verify_and_install_bytes(&artifact, &zip_bytes)
        .expect("install valid zip");
    assert_eq!(fs::read(&binary_path).expect("read binary"), b"real-binary");
    assert_eq!(
        fs::read(resolver.bin_dir().join("libzstd-1.dll")).expect("read companion"),
        b"companion-dll"
    );
    assert!(!resolver.bin_dir().join("unlisted.dll").exists());
    assert!(!cache.path().join("escaped.txt").exists());
}

#[test]
fn tar_gz_extraction_rejects_archives_missing_flat_binary_and_neutralizes_traversal_entries() {
    let cache = TempDirGuard::new("ephor-toolchain-tar");
    let resolver = ToolchainResolver::new(cache.path().to_path_buf());
    let installer = ToolchainInstaller::new(resolver.clone(), ToolchainManifest::default_v1());

    // Archive containing only nested path -> flat binary is missing -> Archive error.
    let nested_only = build_raw_tar_gz(&[("subdir/gitleaks", b"nested")]);
    let missing_artifact = PinnedArtifact {
        tool: ToolId::Gitleaks,
        version: "8.30.1".to_string(),
        target_triple: "test".to_string(),
        url: "https://example.invalid/gitleaks.tar.gz".to_string(),
        sha256: sha256_hex(&nested_only),
        format: ArchiveFormat::TarGz,
        binary_entry: Some("gitleaks".to_string()),
        companion_files: Vec::new(),
    };
    assert!(matches!(
        installer.verify_and_install_bytes(&missing_artifact, &nested_only),
        Err(InstallError::Archive(_))
    ));

    // Archive with a raw `../escaped.txt` traversal entry alongside valid flat binary and unlisted
    // file: traversal and unlisted entries must never be extracted, while `gitleaks` installs.
    let tar_with_traversal = build_raw_tar_gz(&[
        ("../escaped.txt", b"evil"),
        ("gitleaks", b"gitleaks-bin"),
        ("README.md", b"ignored-readme"),
    ]);
    let valid_artifact = PinnedArtifact {
        sha256: sha256_hex(&tar_with_traversal),
        ..missing_artifact
    };
    let binary_path = installer
        .verify_and_install_bytes(&valid_artifact, &tar_with_traversal)
        .expect("install valid tar.gz while ignoring traversal entry");
    assert_eq!(
        fs::read(&binary_path).expect("read binary"),
        b"gitleaks-bin"
    );
    assert!(!resolver.bin_dir().join("README.md").exists());
    assert!(!cache.path().join("escaped.txt").exists());
    assert!(!resolver.bin_dir().join("escaped.txt").exists());

    // Re-installing over an existing binary replaces it atomically (including on Windows).
    let updated_raw = b"gitleaks-bin-v2";
    let raw_artifact = PinnedArtifact {
        tool: ToolId::Gitleaks,
        version: "8.30.2".to_string(),
        target_triple: "test".to_string(),
        url: "https://example.invalid/gitleaks".to_string(),
        sha256: sha256_hex(updated_raw),
        format: ArchiveFormat::RawBinary,
        binary_entry: None,
        companion_files: Vec::new(),
    };
    let replaced = installer
        .verify_and_install_bytes(&raw_artifact, updated_raw)
        .expect("atomically overwrite existing binary");
    assert_eq!(replaced, binary_path);
    assert_eq!(
        fs::read(&replaced).expect("read replaced binary"),
        updated_raw
    );

    // Unsupported manifest returns ArtifactNotFound cleanly before any network call.
    let empty_installer = ToolchainInstaller::new(resolver, ToolchainManifest::default());
    assert!(matches!(
        empty_installer.install_tool(ToolId::OpenGrep),
        Err(InstallError::ArtifactNotFound {
            tool: ToolId::OpenGrep,
            ..
        })
    ));
}

#[test]
fn resolver_prefers_cache_and_doctor_reflects_readiness_offline() {
    let cache = TempDirGuard::new("ephor-toolchain-doctor");
    let resolver = ToolchainResolver::new(cache.path().to_path_buf());

    // Empty cache: OSV DB is not present, so doctor reports not ready.
    let initial = run_doctor(&resolver, None);
    assert!(!initial.osv_db_present);
    assert!(!initial.is_ready());
    let native = initial
        .tools
        .iter()
        .find(|t| t.source.as_deref() == Some("builtin"))
        .expect("native secrets tool always listed");
    assert!(native.available);

    // Populate cached required binaries and an offline OSV DB file.
    fs::create_dir_all(resolver.bin_dir()).expect("create bin dir");
    fs::create_dir_all(resolver.osv_db_dir()).expect("create osv-db dir");
    for tool in ToolId::required() {
        let exe = resolver.bin_dir().join(executable_name(tool.binary_name()));
        fs::write(&exe, b"stub").expect("write stub binary");
        let found = resolver
            .resolve_binary_with_source(tool)
            .expect("resolve cached binary");
        assert_eq!(found.source, BinarySource::Cache);
        assert_eq!(found.path, exe);
    }
    fs::write(resolver.osv_db_dir().join("crates.io.zip"), b"offline-db").expect("write db");

    let ready = run_doctor(&resolver, Some(cache.path()));
    assert!(ready.osv_db_present);
    assert!(ready.all_tools_available());
    assert!(ready.is_ready());
    assert_eq!(
        ready.builtin_rules_dir.as_deref(),
        Some(cache.path().to_string_lossy().as_ref())
    );
}
