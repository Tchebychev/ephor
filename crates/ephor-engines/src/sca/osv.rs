use std::cmp::Ordering as VersionOrdering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ephor_core::dependencies::{DependencyGraph, Ecosystem, REGISTRY_RESOLUTION_KEY};
use ephor_core::fingerprint::{compute_fingerprint, normalize_path};
use ephor_core::git::read_file_at_ref;
use ephor_core::model::{Finding, Location, Pillar, Remediation, Severity};
use ephor_core::scanner::{
    Capabilities, DiffScope, EngineError, EngineKind, ScanMode, ScanRequest, Scanner,
};
use semver::Version;
use serde::Deserialize;

use crate::sca::sbom;

const OFFLINE_DB_MISSING_MSG: &str =
    "offline OSV vulnerability database is missing or empty — run `ephor update` to sync";

static BASE_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
struct TempBaseDir(PathBuf);

impl TempBaseDir {
    fn new() -> Result<Self, EngineError> {
        let seq = BASE_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let name = format!("ephor-osv-base-{pid}-{seq}-{nonce}");
        let path = std::env::temp_dir().join(name);
        fs::create_dir_all(&path).map_err(|err| {
            let msg = format!("failed to create temporary base lockfile directory: {err}");
            EngineError::ExecutionFailed(msg)
        })?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempBaseDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// V1 SCA adapter backed by `OSV-Scanner` (Apache 2.0, offline DB mode).
#[derive(Debug, Clone)]
pub struct OsvAdapter {
    binary: PathBuf,
    offline_db_dir: Option<PathBuf>,
    /// Dependency graphs resolved from registries, whose packages are also matched through a
    /// `CycloneDX` document.
    resolved: Vec<DependencyGraph>,
}

impl OsvAdapter {
    pub const fn new(binary: PathBuf, offline_db_dir: Option<PathBuf>) -> Self {
        Self {
            binary,
            offline_db_dir,
            resolved: Vec::new(),
        }
    }

    /// Also matches the Maven and Go packages whose links were resolved from registries: the
    /// lockfile readers of OSV-Scanner do not see the transitive ones.
    #[must_use]
    pub fn with_dependency_graphs(mut self, graphs: &[DependencyGraph]) -> Self {
        self.resolved = graphs
            .iter()
            .filter(|graph| graph.is_resolved())
            .cloned()
            .collect();
        self
    }

    /// Vulnerabilities of every package of `graphs`, from the local database only: package
    /// names are never sent to the OSV API.
    pub fn match_packages(&self, graphs: &[DependencyGraph]) -> Result<Vec<Finding>, EngineError> {
        if !has_offline_db(self.offline_db_dir.as_deref()) {
            let reason = OFFLINE_DB_MISSING_MSG.to_string();
            return Err(EngineError::ExecutionFailed(reason));
        }
        self.match_graphs(graphs, true, None)
    }

    fn command(&self, offline: bool) -> Command {
        let mut cmd = Command::new(&self.binary);
        cmd.arg("scan").arg("source").arg("--format").arg("json");

        if offline {
            // In OSV-Scanner v2.8+, `--offline` enables local DB matching, disables transitive
            // network resolution (`--no-resolve`), and disables all network-backed plugins.
            cmd.arg("--offline");
        }

        if let Some(db_dir) = &self.offline_db_dir {
            cmd.env("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY", db_dir);
        }
        cmd
    }

    /// JSON output of `cmd`, or `None` when it found no package to scan.
    fn execute(
        &self,
        cmd: &mut Command,
        offline: bool,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Option<String>, EngineError> {
        let output = crate::process::run_cancellable_output(cmd, &self.binary, cancel)?;

        let code = output.status.code().unwrap_or(2);
        if code == 128 {
            // OSV-Scanner exits 128 when no supported lockfiles or packages are found.
            return Ok(None);
        }

        // OSV-Scanner exits 0 (clean) or 1 (vulnerabilities found); other codes signal errors.
        if code != 0 && code != 1 {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let reason = format_osv_error(code, &stderr, offline);
            return Err(EngineError::ExecutionFailed(reason));
        }

        Ok(Some(String::from_utf8_lossy(&output.stdout).into_owned()))
    }

    fn run_osv_scan(
        &self,
        scan_root: &Path,
        offline: bool,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Vec<Finding>, EngineError> {
        let mut cmd = self.command(offline);
        cmd.arg("--recursive").arg(scan_root);
        match self.execute(&mut cmd, offline, cancel)? {
            Some(stdout) => parse_osv_json_with_target(&stdout, Some(scan_root)),
            None => Ok(Vec::new()),
        }
    }

    fn match_graphs(
        &self,
        graphs: &[DependencyGraph],
        offline: bool,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Vec<Finding>, EngineError> {
        let documents: Vec<(&str, String)> = graphs
            .iter()
            .filter_map(|graph| Some((graph.manifest.as_str(), sbom::cyclonedx(graph)?)))
            .collect();
        if documents.is_empty() {
            return Ok(Vec::new());
        }

        let dir = TempBaseDir::new()?;
        let mut cmd = self.command(offline);
        for (index, (_, document)) in documents.iter().enumerate() {
            let path = dir.path().join(format!("graph-{index}.cdx.json"));
            fs::write(&path, document).map_err(|err| {
                EngineError::ExecutionFailed(format!("failed to write the package list: {err}"))
            })?;
            cmd.arg("-L").arg(path);
        }
        let Some(stdout) = self.execute(&mut cmd, offline, cancel)? else {
            return Ok(Vec::new());
        };

        let manifests: Vec<&str> = documents.iter().map(|(manifest, _)| *manifest).collect();
        parse_sbom_results(&stdout, &manifests)
    }

    fn filter_diff_findings(
        &self,
        target: &Path,
        offline: bool,
        scope: &DiffScope,
        current: Vec<Finding>,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Vec<Finding>, EngineError> {
        let scoped = retain_changed_lockfiles(current, &scope.changed_lockfiles);
        if scoped.is_empty() {
            return Ok(Vec::new());
        }

        let Some(base_ref) = scope.base_ref.as_deref() else {
            return Ok(scoped);
        };
        if scope.changed_lockfiles.is_empty() {
            return Ok(scoped);
        }

        let base_dir = TempBaseDir::new()?;
        let extracted =
            extract_base_lockfiles(target, base_ref, &scope.changed_lockfiles, base_dir.path())?;
        if extracted == 0 {
            return Ok(scoped);
        }

        let base_findings = self.run_osv_scan(base_dir.path(), offline, cancel)?;
        Ok(filter_new_sca_findings(scoped, &base_findings))
    }
}

impl Scanner for OsvAdapter {
    fn name(&self) -> &'static str {
        "osv-scanner"
    }

    fn pillar(&self) -> Pillar {
        Pillar::Sca
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            supports_offline: true,
            supports_diff: true,
            supports_staged: true,
            kind: EngineKind::ExternalAdapter,
        }
    }

    fn scan(&self, request: &ScanRequest) -> Result<Vec<Finding>, EngineError> {
        self.scan_cancellable(request, None)
    }

    fn scan_cancellable(
        &self,
        request: &ScanRequest,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Vec<Finding>, EngineError> {
        let diff_scope = if matches!(request.mode, ScanMode::Diff { .. } | ScanMode::Staged) {
            let scope = request.diff_scope.as_ref();
            let changed = scope.is_some_and(|s| s.lockfiles_changed);
            if !changed {
                return Err(EngineError::Skipped(
                    "no dependency manifests or lockfiles changed in diff scope".to_string(),
                ));
            }
            scope
        } else {
            None
        };

        if request.offline && !has_offline_db(self.offline_db_dir.as_deref()) {
            let reason = OFFLINE_DB_MISSING_MSG.to_string();
            return Err(EngineError::ExecutionFailed(reason));
        }

        let current_findings = self.run_osv_scan(&request.target, request.offline, cancel)?;
        let Some(scope) = diff_scope else {
            let mut findings = current_findings;
            let known: BTreeSet<String> = findings.iter().map(|f| f.fingerprint.clone()).collect();
            findings.extend(
                self.match_graphs(&self.resolved, request.offline, cancel)?
                    .into_iter()
                    .filter(|finding| !known.contains(&finding.fingerprint))
                    .map(|mut finding| {
                        finding
                            .metadata
                            .insert(REGISTRY_RESOLUTION_KEY.to_string(), "true".to_string());
                        finding
                    }),
            );
            return Ok(findings);
        };

        self.filter_diff_findings(
            &request.target,
            request.offline,
            scope,
            current_findings,
            cancel,
        )
    }
}

/// Retains only SCA findings whose `(file, rule_id, package, ecosystem)` tuple was not already
/// present in `base`.
pub fn filter_new_sca_findings(current: Vec<Finding>, base: &[Finding]) -> Vec<Finding> {
    let existing: BTreeSet<(String, String, String, String)> =
        base.iter().map(sca_delta_key).collect();
    current
        .into_iter()
        .filter(|finding| !existing.contains(&sca_delta_key(finding)))
        .collect()
}

fn sca_delta_key(finding: &Finding) -> (String, String, String, String) {
    let file = normalize_path(&finding.location.file);
    let package = finding
        .metadata
        .get("package")
        .cloned()
        .unwrap_or_else(|| finding.fingerprint.clone());
    let eco = finding.metadata.get("ecosystem");
    let ecosystem = eco.cloned().unwrap_or_default();
    (file, finding.rule_id.clone(), package, ecosystem)
}

fn retain_changed_lockfiles(findings: Vec<Finding>, changed_lockfiles: &[String]) -> Vec<Finding> {
    if changed_lockfiles.is_empty() {
        return findings;
    }
    let changed: BTreeSet<String> = changed_lockfiles
        .iter()
        .map(|path| normalize_path(path))
        .collect();
    findings
        .into_iter()
        .filter(|finding| changed.contains(&normalize_path(&finding.location.file)))
        .collect()
}

fn extract_base_lockfiles(
    target: &Path,
    base_ref: &str,
    changed_lockfiles: &[String],
    dest_root: &Path,
) -> Result<usize, EngineError> {
    let mut extracted = 0;
    for rel_path in changed_lockfiles {
        let normalized = normalize_path(rel_path);
        if !is_safe_relative_path(&normalized) {
            continue;
        }
        let content = read_file_at_ref(target, base_ref, &normalized).map_err(|err| {
            let msg = format!("failed to read '{normalized}' at base ref '{base_ref}': {err}");
            EngineError::ExecutionFailed(msg)
        })?;
        let Some(bytes) = content else {
            continue;
        };
        let dest_path = dest_root.join(&normalized);
        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                let msg = format!("failed to prepare base lockfile directory: {err}");
                EngineError::ExecutionFailed(msg)
            })?;
        }
        fs::write(&dest_path, bytes).map_err(|err| {
            let msg = format!("failed to write base lockfile '{normalized}': {err}");
            EngineError::ExecutionFailed(msg)
        })?;
        extracted += 1;
    }
    Ok(extracted)
}

fn is_safe_relative_path(path: &str) -> bool {
    let candidate = Path::new(path);
    if candidate.as_os_str().is_empty() {
        return false;
    }
    candidate
        .components()
        .all(|comp| matches!(comp, Component::Normal(_)))
}

fn has_offline_db(dir: Option<&Path>) -> bool {
    let Some(path) = dir else {
        return false;
    };
    fs::read_dir(path).is_ok_and(|mut entries| entries.next().is_some())
}

/// Ecosystems of `graphs` without a local database: OSV-Scanner silently skips their packages
/// when other ecosystems have one. All of them when `db_dir` holds no database; none when the
/// database directory is unknown (`None`) or has an unknown layout.
pub fn missing_databases(db_dir: Option<&Path>, graphs: &[DependencyGraph]) -> BTreeSet<Ecosystem> {
    let Some(dir) = db_dir else {
        return BTreeSet::new();
    };
    let ecosystems = graphs.iter().map(|graph| graph.ecosystem);
    if !has_offline_db(Some(dir)) {
        return ecosystems.collect();
    }
    let root = dir.join("osv-scalibr");
    if !root.is_dir() {
        return BTreeSet::new();
    }
    ecosystems
        .filter(|ecosystem| !root.join(ecosystem.osv_name()).join("all.zip").is_file())
        .collect()
}

fn format_osv_error(code: i32, stderr: &str, offline: bool) -> String {
    let detail = if stderr.is_empty() {
        "no error output on stderr"
    } else {
        stderr
    };
    let lower = stderr.to_ascii_lowercase();
    let needs_db_hint = offline
        || lower.contains("offline")
        || lower.contains("database")
        || lower.contains("all.zip");

    let base = format!("osv-scanner exited with code {code}: {detail}");
    if needs_db_hint {
        let hint = "run `ephor update` to refresh the offline OSV vulnerability database";
        format!("{base} ({hint})")
    } else {
        base
    }
}

#[derive(Debug, Deserialize)]
struct OsvOutput {
    #[serde(default)]
    results: Vec<OsvResult>,
}

#[derive(Debug, Deserialize)]
struct OsvResult {
    source: OsvSource,
    #[serde(default)]
    packages: Vec<OsvPackageGroup>,
}

#[derive(Debug, Deserialize)]
struct OsvSource {
    path: String,
}

#[derive(Debug, Deserialize)]
struct OsvPackageGroup {
    package: OsvPackage,
    #[serde(default)]
    vulnerabilities: Vec<OsvVulnerability>,
    #[serde(default)]
    groups: Vec<OsvGroupInfo>,
}

#[derive(Debug, Deserialize)]
struct OsvPackage {
    name: String,
    version: String,
    ecosystem: String,
}

#[derive(Debug, Deserialize)]
struct OsvGroupInfo {
    #[serde(default)]
    ids: Vec<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    max_severity: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OsvVulnerability {
    id: String,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    database_specific: Option<OsvDatabaseSpecific>,
    #[serde(default)]
    affected: Vec<OsvAffected>,
}

#[derive(Debug, Deserialize)]
struct OsvDatabaseSpecific {
    severity: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OsvAffected {
    #[serde(default)]
    package: Option<OsvAffectedPackage>,
    #[serde(default)]
    ranges: Vec<OsvRange>,
}

#[derive(Debug, Deserialize)]
struct OsvAffectedPackage {
    name: Option<String>,
    ecosystem: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OsvRange {
    #[serde(default, rename = "type")]
    range_type: Option<String>,
    #[serde(default)]
    events: Vec<OsvEvent>,
}

#[derive(Debug, Deserialize)]
struct OsvEvent {
    introduced: Option<String>,
    fixed: Option<String>,
    last_affected: Option<String>,
    limit: Option<String>,
}

pub fn parse_osv_json(raw: &str) -> Result<Vec<Finding>, EngineError> {
    parse_osv_json_with_target(raw, None)
}

fn parse_osv_json_with_target(
    raw: &str,
    target: Option<&Path>,
) -> Result<Vec<Finding>, EngineError> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }

    let parsed: OsvOutput =
        serde_json::from_str(raw).map_err(|err| EngineError::ParseFailed(err.to_string()))?;

    let mut findings = Vec::new();
    for result in parsed.results {
        let file = relativize_file_path(&result.source.path, target);
        for pkg_group in result.packages {
            for vuln in &pkg_group.vulnerabilities {
                findings.push(build_finding(&file, &pkg_group, vuln));
            }
        }
    }

    Ok(findings)
}

/// Findings of the `CycloneDX` documents `graph-<index>.cdx.json`, attributed to
/// `manifests[index]`.
fn parse_sbom_results(raw: &str, manifests: &[&str]) -> Result<Vec<Finding>, EngineError> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    let parsed: OsvOutput =
        serde_json::from_str(raw).map_err(|err| EngineError::ParseFailed(err.to_string()))?;

    let mut findings = Vec::new();
    for result in parsed.results {
        let manifest = Path::new(&result.source.path)
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("graph-")?.strip_suffix(".cdx.json"))
            .and_then(|index| index.parse::<usize>().ok())
            .and_then(|index| manifests.get(index));
        let Some(manifest) = manifest else {
            return Err(EngineError::ParseFailed(format!(
                "unexpected package list '{}'",
                result.source.path
            )));
        };
        for pkg_group in &result.packages {
            for vuln in &pkg_group.vulnerabilities {
                findings.push(build_finding(manifest, pkg_group, vuln));
            }
        }
    }
    Ok(findings)
}

fn relativize_file_path(raw_file: &str, target: Option<&Path>) -> String {
    let normalized_file = normalize_path(raw_file);
    let Some(target_path) = target else {
        return normalized_file;
    };

    if let Some(rel) = strip_normalized_prefix(&normalized_file, target_path) {
        return rel;
    }

    if let Some(rel) = canonical_relative_path(raw_file, target_path) {
        return rel;
    }

    normalized_file
}

fn strip_normalized_prefix(normalized_file: &str, target_path: &Path) -> Option<String> {
    let raw_target = target_path.to_string_lossy();
    let normalized_target = normalize_path(&raw_target);
    let trimmed_target = normalized_target.trim_end_matches('/');
    if trimmed_target.is_empty() || trimmed_target == "." {
        return None;
    }

    let prefix = format!("{trimmed_target}/");
    let stripped = normalized_file.strip_prefix(&prefix);
    if let Some(rel) = stripped.filter(|rel| !rel.is_empty()) {
        return Some(rel.to_string());
    }

    if cfg!(windows) {
        let matched = normalized_file
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(&prefix));
        if matched {
            let rest = &normalized_file[prefix.len()..];
            if !rest.is_empty() {
                return Some(rest.to_string());
            }
        }
    }

    None
}

fn canonical_relative_path(raw_file: &str, target_path: &Path) -> Option<String> {
    let canon_target = fs::canonicalize(target_path).ok()?;
    let canon_file = fs::canonicalize(raw_file).ok()?;
    let rel = canon_file.strip_prefix(&canon_target).ok()?;
    let rel_str = normalize_path(&rel.to_string_lossy());
    (!rel_str.is_empty()).then_some(rel_str)
}

fn build_finding(file: &str, group: &OsvPackageGroup, vuln: &OsvVulnerability) -> Finding {
    let pkg = &group.package;
    let severity = resolve_severity(vuln, &group.groups);
    let fixed_version = extract_fixed_version(&vuln.affected, pkg);
    let title = format!("{} in {}@{}", vuln.id, pkg.name, pkg.version);
    let message = vuln.summary.clone().unwrap_or_else(|| {
        format!(
            "Vulnerable dependency {} {} ({})",
            pkg.name, pkg.version, pkg.ecosystem
        )
    });
    let context = format!("{}:{}@{}", pkg.ecosystem, pkg.name, pkg.version);
    let fingerprint = compute_fingerprint(Pillar::Sca, &vuln.id, file, &context);

    let mut metadata = BTreeMap::new();
    metadata.insert("package".to_string(), pkg.name.clone());
    metadata.insert("version".to_string(), pkg.version.clone());
    metadata.insert("ecosystem".to_string(), pkg.ecosystem.clone());

    let aliases = collect_aliases(vuln, &group.groups);
    if !aliases.is_empty() {
        metadata.insert("aliases".to_string(), aliases.join(","));
    }
    if let Some(cve) = extract_cve(&vuln.id, &aliases) {
        metadata.insert("cve".to_string(), cve);
    }

    let remediation_summary = fixed_version.as_ref().map_or_else(
        || format!("Review advisory {} for {}", vuln.id, pkg.name),
        |fixed| format!("Upgrade {} to version {fixed} or later", pkg.name),
    );

    Finding {
        pillar: Pillar::Sca,
        rule_id: vuln.id.clone(),
        title,
        message,
        severity,
        location: Location {
            file: file.to_string(),
            start_line: 1,
            end_line: None,
            start_column: None,
            end_column: None,
        },
        fingerprint,
        engine: "osv-scanner".to_string(),
        snippet: Some(context),
        remediation: Some(Remediation {
            summary: remediation_summary,
            fixed_version,
            reference_url: Some(format!("https://osv.dev/vulnerability/{}", vuln.id)),
        }),
        metadata,
    }
}

fn resolve_severity(vuln: &OsvVulnerability, groups: &[OsvGroupInfo]) -> Severity {
    let db_sev = vuln
        .database_specific
        .as_ref()
        .and_then(|d| d.severity.as_deref())
        .and_then(map_osv_severity);
    if let Some(sev) = db_sev {
        return sev;
    }

    for group in groups {
        if !group.ids.iter().any(|id| id == &vuln.id) {
            continue;
        }
        if let Some(sev) = group.max_severity.as_deref().and_then(map_cvss_score) {
            return sev;
        }
    }

    Severity::High
}

fn collect_aliases(vuln: &OsvVulnerability, groups: &[OsvGroupInfo]) -> Vec<String> {
    let mut aliases = BTreeSet::new();
    for alias in &vuln.aliases {
        let trimmed = alias.trim();
        if !trimmed.is_empty() && trimmed != vuln.id {
            aliases.insert(trimmed.to_string());
        }
    }
    for group in groups {
        if !group.ids.iter().any(|id| id == &vuln.id) {
            continue;
        }
        for alias in &group.aliases {
            let trimmed = alias.trim();
            if !trimmed.is_empty() && trimmed != vuln.id {
                aliases.insert(trimmed.to_string());
            }
        }
    }
    aliases.into_iter().collect()
}

fn extract_cve(vuln_id: &str, aliases: &[String]) -> Option<String> {
    if let Some(cve) = aliases.iter().find(|alias| alias.starts_with("CVE-")) {
        return Some(cve.clone());
    }
    if vuln_id.starts_with("CVE-") {
        return Some(vuln_id.to_string());
    }
    None
}

fn first_fixed_event(affected: &OsvAffected) -> Option<String> {
    for range in &affected.ranges {
        for event in &range.events {
            let Some(fixed) = event.fixed.as_deref() else {
                continue;
            };
            let trimmed = fixed.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn has_semver_ranges(affected: &[&OsvAffected]) -> bool {
    affected
        .iter()
        .flat_map(|entry| &entry.ranges)
        .any(|range| range.range_type.as_deref() == Some("SEMVER"))
}

fn fixed_version_for_semver_range(range: &OsvRange, installed_version: &Version) -> Option<String> {
    let mut introduced_at: Option<Option<Version>> = None;

    for event in &range.events {
        if let Some(introduced) = event.introduced.as_deref() {
            let introduced = introduced.trim();
            introduced_at = Some(if introduced == "0" {
                None
            } else {
                Some(Version::parse(introduced).ok()?)
            });
            continue;
        }

        if let Some(fixed) = event.fixed.as_deref() {
            let Some(lower_bound) = introduced_at.take() else {
                continue;
            };
            let fixed = fixed.trim();
            let fixed_version = Version::parse(fixed).ok()?;
            let starts_before_installed = lower_bound.as_ref().is_none_or(|lower| {
                installed_version.cmp_precedence(lower) != VersionOrdering::Less
            });
            let ends_after_installed =
                installed_version.cmp_precedence(&fixed_version) == VersionOrdering::Less;

            if starts_before_installed && ends_after_installed {
                return Some(fixed.to_string());
            }
            continue;
        }

        if event.last_affected.is_some() || event.limit.is_some() {
            introduced_at = None;
        }
    }

    None
}

fn fixed_version_from_entries(entries: &[&OsvAffected], pkg: &OsvPackage) -> Option<String> {
    if has_semver_ranges(entries) {
        if entries.iter().any(|entry| {
            entry
                .ranges
                .iter()
                .any(|range| range.range_type.as_deref() != Some("SEMVER"))
        }) {
            return None;
        }

        let installed_version = Version::parse(&pkg.version).ok()?;
        let fixed_versions: Vec<String> = entries
            .iter()
            .flat_map(|entry| &entry.ranges)
            .filter_map(|range| fixed_version_for_semver_range(range, &installed_version))
            .collect();

        return match fixed_versions.as_slice() {
            [fixed_version] => Some(fixed_version.clone()),
            _ => None,
        };
    }

    entries.iter().find_map(|entry| first_fixed_event(entry))
}

fn matches_package_name(entry: &OsvAffected, pkg: &OsvPackage) -> bool {
    let Some(affected_pkg) = &entry.package else {
        return false;
    };
    affected_pkg
        .name
        .as_deref()
        .is_some_and(|name| name.eq_ignore_ascii_case(&pkg.name))
}

fn matches_package_and_ecosystem(entry: &OsvAffected, pkg: &OsvPackage) -> bool {
    let Some(affected_pkg) = &entry.package else {
        return false;
    };
    let name_matches = affected_pkg
        .name
        .as_deref()
        .is_some_and(|name| name.eq_ignore_ascii_case(&pkg.name));
    let eco_matches = affected_pkg
        .ecosystem
        .as_deref()
        .is_some_and(|eco| eco.eq_ignore_ascii_case(&pkg.ecosystem));
    name_matches && eco_matches
}

fn extract_fixed_version(affected: &[OsvAffected], pkg: &OsvPackage) -> Option<String> {
    let package_and_ecosystem_matches: Vec<_> = affected
        .iter()
        .filter(|entry| matches_package_and_ecosystem(entry, pkg))
        .collect();
    if !package_and_ecosystem_matches.is_empty() {
        let fixed = fixed_version_from_entries(&package_and_ecosystem_matches, pkg);
        if fixed.is_some() || has_semver_ranges(&package_and_ecosystem_matches) {
            return fixed;
        }
    }

    let package_name_matches: Vec<_> = affected
        .iter()
        .filter(|entry| matches_package_name(entry, pkg))
        .collect();
    if !package_name_matches.is_empty() {
        let fixed = fixed_version_from_entries(&package_name_matches, pkg);
        if fixed.is_some() || has_semver_ranges(&package_name_matches) {
            return fixed;
        }
    }

    let unspecified_package_matches: Vec<_> = affected
        .iter()
        .filter(|entry| entry.package.is_none())
        .collect();
    fixed_version_from_entries(&unspecified_package_matches, pkg)
}

fn map_osv_severity(raw: &str) -> Option<Severity> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => Some(Severity::Critical),
        "HIGH" => Some(Severity::High),
        "MODERATE" | "MEDIUM" => Some(Severity::Medium),
        "LOW" => Some(Severity::Low),
        "INFO" | "INFORMATIONAL" => Some(Severity::Info),
        _ => None,
    }
}

fn map_cvss_score(raw: &str) -> Option<Severity> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(named) = map_osv_severity(trimmed) {
        return Some(named);
    }
    let score: f64 = trimmed.parse().ok()?;
    if !score.is_finite() {
        return None;
    }
    if score >= 9.0 {
        Some(Severity::Critical)
    } else if score >= 7.0 {
        Some(Severity::High)
    } else if score >= 4.0 {
        Some(Severity::Medium)
    } else if score > 0.0 {
        Some(Severity::Low)
    } else {
        Some(Severity::Info)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_FIVE_ECOSYSTEMS_JSON: &str = r#"{
      "results": [
        {
          "source": { "path": "npm/package-lock.json" },
          "packages": [
            {
              "package": { "name": "lodash", "version": "4.17.15", "ecosystem": "npm" },
              "vulnerabilities": [
                {
                  "id": "GHSA-p6mc-m468-83gw",
                  "aliases": ["CVE-2020-8203"],
                  "summary": "Prototype Pollution in lodash",
                  "database_specific": { "severity": "HIGH" },
                  "affected": [
                    {
                      "package": { "name": "lodash", "ecosystem": "npm" },
                      "ranges": [{ "events": [{ "introduced": "3.7.0" }, { "fixed": "4.17.19" }] }]
                    }
                  ]
                }
              ]
            }
          ]
        },
        {
          "source": { "path": "pypi/requirements.txt" },
          "packages": [
            {
              "package": { "name": "urllib3", "version": "1.25.8", "ecosystem": "PyPI" },
              "vulnerabilities": [
                {
                  "id": "GHSA-q2q7-5pp4-w6pg",
                  "aliases": ["CVE-2021-33503", "PYSEC-2021-108"],
                  "summary": "ReDoS in urllib3",
                  "database_specific": { "severity": "HIGH" },
                  "affected": [
                    {
                      "package": { "name": "urllib3", "ecosystem": "PyPI" },
                      "ranges": [{ "events": [{ "fixed": "1.26.5" }] }]
                    }
                  ]
                }
              ]
            }
          ]
        },
        {
          "source": { "path": "go/go.mod" },
          "packages": [
            {
              "package": { "name": "golang.org/x/text", "version": "0.3.7", "ecosystem": "Go" },
              "groups": [
                {
                  "ids": ["GO-2022-1059"],
                  "aliases": ["CVE-2022-32149", "GHSA-69ch-w2m2-3vjp", "GO-2022-1059"],
                  "max_severity": "7.5"
                }
              ],
              "vulnerabilities": [
                {
                  "id": "GO-2022-1059",
                  "aliases": ["CVE-2022-32149"],
                  "summary": "DoS via Accept-Language header",
                  "affected": [
                    {
                      "package": { "name": "golang.org/x/text", "ecosystem": "Go" },
                      "ranges": [{ "events": [{ "fixed": "0.3.8" }] }]
                    }
                  ]
                }
              ]
            }
          ]
        },
        {
          "source": { "path": "maven/pom.xml" },
          "packages": [
            {
              "package": {
                "name": "org.apache.logging.log4j:log4j-core",
                "version": "2.14.1",
                "ecosystem": "Maven"
              },
              "vulnerabilities": [
                {
                  "id": "GHSA-jfh8-c2jp-5v3q",
                  "aliases": ["CVE-2021-44228"],
                  "summary": "Remote code injection in Log4j",
                  "database_specific": { "severity": "CRITICAL" },
                  "affected": [
                    {
                      "package": {
                        "name": "org.apache.logging.log4j:log4j-core",
                        "ecosystem": "Maven"
                      },
                      "ranges": [{ "events": [{ "fixed": "2.15.0" }] }]
                    }
                  ]
                }
              ]
            }
          ]
        },
        {
          "source": { "path": "cargo/Cargo.lock" },
          "packages": [
            {
              "package": { "name": "regex", "version": "1.5.4", "ecosystem": "crates.io" },
              "groups": [
                {
                  "ids": ["RUSTSEC-2022-0013"],
                  "aliases": ["CVE-2022-24713", "GHSA-m5pq-gvj9-9vr8", "RUSTSEC-2022-0013"],
                  "max_severity": "7.5"
                }
              ],
              "vulnerabilities": [
                {
                  "id": "RUSTSEC-2022-0013",
                  "aliases": ["CVE-2022-24713"],
                  "summary": "ReDoS in regex crate",
                  "affected": [
                    {
                      "package": { "name": "regex", "ecosystem": "crates.io" },
                      "ranges": [{ "events": [{ "fixed": "1.5.5" }] }]
                    }
                  ]
                }
              ]
            }
          ]
        }
      ]
    }"#;

    const MULTI_AFFECTED_JSON: &str = r#"{
      "results": [
        {
          "source": { "path": "package-lock.json" },
          "packages": [
            {
              "package": { "name": "lodash-es", "version": "4.17.15", "ecosystem": "npm" },
              "vulnerabilities": [
                {
                  "id": "GHSA-p6mc-m468-83gw",
                  "affected": [
                    {
                      "package": { "name": "lodash", "ecosystem": "npm" },
                      "ranges": [{ "events": [{ "fixed": "4.17.19" }] }]
                    },
                    {
                      "package": { "name": "lodash-es", "ecosystem": "RubyGems" },
                      "ranges": [{ "events": [{ "fixed": "9.9.9" }] }]
                    },
                    {
                      "package": { "name": "lodash-es", "ecosystem": "npm" },
                      "ranges": [{ "events": [{ "fixed": "4.17.20" }] }]
                    }
                  ]
                },
                {
                  "id": "GHSA-no-fix",
                  "affected": [
                    {
                      "package": { "name": "lodash-es", "ecosystem": "npm" },
                      "ranges": [{ "events": [{ "introduced": "0" }] }]
                    }
                  ]
                }
              ]
            }
          ]
        }
      ]
    }"#;

    struct ExpectedFinding<'a> {
        ecosystem: &'a str,
        package: &'a str,
        fixed_version: &'a str,
        severity: Severity,
        cve: &'a str,
    }

    #[test]
    fn parses_osv_scanner_json_output() {
        let raw = r#"{
          "results": [
            {
              "source": { "path": "package-lock.json" },
              "packages": [
                {
                  "package": { "name": "lodash", "version": "4.17.15", "ecosystem": "npm" },
                  "vulnerabilities": [
                    {
                      "id": "GHSA-p6mc-m468-83gw",
                      "aliases": ["CVE-2020-8203"],
                      "summary": "Prototype Pollution in lodash",
                      "database_specific": { "severity": "HIGH" },
                      "affected": [
                        { "ranges": [{ "events": [{ "fixed": "4.17.20" }] }] }
                      ]
                    }
                  ]
                }
              ]
            }
          ]
        }"#;

        let findings = parse_osv_json(raw).expect("must parse");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].pillar, Pillar::Sca);
        assert_eq!(findings[0].severity, Severity::High);
        let fixed = findings[0]
            .remediation
            .as_ref()
            .and_then(|r| r.fixed_version.as_deref());
        assert_eq!(fixed, Some("4.17.20"));
        let cve = findings[0].metadata.get("cve").map(String::as_str);
        let aliases = findings[0].metadata.get("aliases").map(String::as_str);
        assert_eq!(cve, Some("CVE-2020-8203"));
        assert_eq!(aliases, Some("CVE-2020-8203"));
    }

    #[test]
    fn parses_all_five_v1_ecosystems_with_metadata_and_fixed_versions() {
        let findings = parse_osv_json(ALL_FIVE_ECOSYSTEMS_JSON).expect("must parse all 5");
        assert_eq!(findings.len(), 5);

        let expected = [
            ExpectedFinding {
                ecosystem: "npm",
                package: "lodash",
                fixed_version: "4.17.19",
                severity: Severity::High,
                cve: "CVE-2020-8203",
            },
            ExpectedFinding {
                ecosystem: "PyPI",
                package: "urllib3",
                fixed_version: "1.26.5",
                severity: Severity::High,
                cve: "CVE-2021-33503",
            },
            ExpectedFinding {
                ecosystem: "Go",
                package: "golang.org/x/text",
                fixed_version: "0.3.8",
                severity: Severity::High,
                cve: "CVE-2022-32149",
            },
            ExpectedFinding {
                ecosystem: "Maven",
                package: "org.apache.logging.log4j:log4j-core",
                fixed_version: "2.15.0",
                severity: Severity::Critical,
                cve: "CVE-2021-44228",
            },
            ExpectedFinding {
                ecosystem: "crates.io",
                package: "regex",
                fixed_version: "1.5.5",
                severity: Severity::High,
                cve: "CVE-2022-24713",
            },
        ];

        for (finding, exp) in findings.iter().zip(expected) {
            assert_eq!(finding.pillar, Pillar::Sca);
            assert_eq!(finding.severity, exp.severity);
            assert_eq!(finding.fingerprint.len(), 64);
            let actual_eco = finding.metadata.get("ecosystem").map(String::as_str);
            let actual_pkg = finding.metadata.get("package").map(String::as_str);
            let actual_cve = finding.metadata.get("cve").map(String::as_str);
            let actual_fixed = finding
                .remediation
                .as_ref()
                .and_then(|r| r.fixed_version.as_deref());
            assert_eq!(actual_eco, Some(exp.ecosystem));
            assert_eq!(actual_pkg, Some(exp.package));
            assert_eq!(actual_cve, Some(exp.cve));
            assert_eq!(actual_fixed, Some(exp.fixed_version));
        }

        let second_pass = parse_osv_json(ALL_FIVE_ECOSYSTEMS_JSON).expect("deterministic");
        for (first, second) in findings.iter().zip(second_pass.iter()) {
            assert_eq!(first.fingerprint, second.fingerprint);
        }
    }

    #[test]
    fn falls_back_to_group_max_severity_cvss_thresholds() {
        let raw = r#"{
          "results": [
            {
              "source": { "path": "Cargo.lock" },
              "packages": [
                {
                  "package": { "name": "demo", "version": "1.0.0", "ecosystem": "crates.io" },
                  "groups": [
                    { "ids": ["V-CRIT"], "max_severity": "9.8" },
                    { "ids": ["V-HIGH"], "max_severity": "7.0" },
                    { "ids": ["V-MED"], "max_severity": "4.0" },
                    { "ids": ["V-LOW"], "max_severity": "3.1" },
                    { "ids": ["V-INFO"], "max_severity": "0.0" },
                    { "ids": ["V-EMPTY"], "max_severity": "" }
                  ],
                  "vulnerabilities": [
                    { "id": "V-CRIT" },
                    { "id": "V-HIGH" },
                    { "id": "V-MED" },
                    { "id": "V-LOW" },
                    { "id": "V-INFO" },
                    { "id": "V-EMPTY" }
                  ]
                }
              ]
            }
          ]
        }"#;

        let findings = parse_osv_json(raw).expect("must parse");
        let severities: Vec<Severity> = findings.iter().map(|f| f.severity).collect();
        let expected = vec![
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
            Severity::High,
        ];
        assert_eq!(severities, expected);
    }

    #[test]
    fn matches_affected_package_and_ecosystem_and_handles_missing_fix() {
        let findings = parse_osv_json(MULTI_AFFECTED_JSON).expect("must parse");
        assert_eq!(findings.len(), 2);

        let matched_fixed = findings[0]
            .remediation
            .as_ref()
            .and_then(|r| r.fixed_version.as_deref());
        assert_eq!(matched_fixed, Some("4.17.20"));

        let missing_fix = findings[1].remediation.as_ref().expect("remediation");
        assert_eq!(missing_fix.fixed_version, None);
        assert!(missing_fix.summary.contains("Review advisory GHSA-no-fix"));
    }

    #[test]
    fn selects_fixed_version_for_the_installed_semver_range() {
        let raw = r#"{
          "results": [
            {
              "source": { "path": "package-lock.json" },
              "packages": [
                {
                  "package": { "name": "axios", "version": "0.32.0", "ecosystem": "npm" },
                  "vulnerabilities": [{
                    "id": "GHSA-pmv8-rq9r-6j72",
                    "affected": [
                      {
                        "package": { "name": "axios", "ecosystem": "npm" },
                        "ranges": [{
                          "type": "SEMVER",
                          "events": [{ "introduced": "0.28.0" }, { "fixed": "0.33.0" }]
                        }]
                      },
                      {
                        "package": { "name": "axios", "ecosystem": "npm" },
                        "ranges": [{
                          "type": "SEMVER",
                          "events": [{ "introduced": "1.0.0" }, { "fixed": "1.18.0" }]
                        }]
                      }
                    ]
                  }]
                },
                {
                  "package": { "name": "axios", "version": "1.5.0", "ecosystem": "npm" },
                  "vulnerabilities": [{
                    "id": "GHSA-pmv8-rq9r-6j72",
                    "affected": [
                      {
                        "package": { "name": "axios", "ecosystem": "npm" },
                        "ranges": [{
                          "type": "SEMVER",
                          "events": [{ "introduced": "0.28.0" }, { "fixed": "0.33.0" }]
                        }]
                      },
                      {
                        "package": { "name": "axios", "ecosystem": "npm" },
                        "ranges": [{
                          "type": "SEMVER",
                          "events": [{ "introduced": "1.0.0" }, { "fixed": "1.18.0" }]
                        }]
                      }
                    ]
                  }]
                }
              ]
            }
          ]
        }"#;

        let findings = parse_osv_json(raw).expect("must parse");
        let fixed_versions: Vec<_> = findings
            .iter()
            .map(|finding| {
                (
                    finding.metadata.get("version").map(String::as_str),
                    finding
                        .remediation
                        .as_ref()
                        .and_then(|remediation| remediation.fixed_version.as_deref()),
                )
            })
            .collect();
        assert_eq!(
            fixed_versions,
            [
                (Some("0.32.0"), Some("0.33.0")),
                (Some("1.5.0"), Some("1.18.0"))
            ]
        );
    }

    #[test]
    fn fails_closed_with_update_hint_when_offline_db_missing_or_empty() {
        let request = ScanRequest {
            target: PathBuf::from("."),
            mode: ScanMode::Full,
            diff_scope: None,
            excludes: Vec::new(),
            offline: true,
        };

        let missing_adapter = OsvAdapter::new(PathBuf::from("osv-scanner"), None);
        let err = missing_adapter.scan(&request).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, EngineError::ExecutionFailed(_)));
        assert!(msg.contains("ephor update"));

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let empty_dir = std::env::temp_dir().join(format!("ephor-osv-empty-db-{nonce}"));
        fs::create_dir_all(&empty_dir).expect("create empty db dir");

        let bin = PathBuf::from("osv-scanner");
        let empty_adapter = OsvAdapter::new(bin, Some(empty_dir.clone()));
        let err = empty_adapter.scan(&request).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, EngineError::ExecutionFailed(_)));
        assert!(msg.contains("ephor update"));

        let _ = fs::remove_dir_all(&empty_dir);
    }

    #[test]
    fn formats_osv_runtime_errors_with_ephor_update_hint_in_offline_mode() {
        let msg = format_osv_error(
            127,
            "no offline version of the OSV database is available",
            true,
        );
        assert!(msg.contains("code 127"));
        assert!(msg.contains("ephor update"));

        let online_msg = format_osv_error(129, "upstream api timeout", false);
        assert!(online_msg.contains("code 129"));
        assert!(!online_msg.contains("ephor update"));
    }

    #[test]
    fn ignores_fixed_version_from_unrelated_affected_package() {
        let raw = r#"{
          "results": [
            {
              "source": { "path": "package-lock.json" },
              "packages": [
                {
                  "package": { "name": "target-pkg", "version": "1.0.0", "ecosystem": "npm" },
                  "vulnerabilities": [
                    {
                      "id": "GHSA-unrelated-pkg",
                      "affected": [
                        {
                          "package": { "name": "other-pkg", "ecosystem": "npm" },
                          "ranges": [{ "events": [{ "fixed": "9.9.9" }] }]
                        }
                      ]
                    }
                  ]
                }
              ]
            }
          ]
        }"#;

        let findings = parse_osv_json(raw).expect("must parse");
        assert_eq!(findings.len(), 1);
        let fixed = findings[0]
            .remediation
            .as_ref()
            .and_then(|r| r.fixed_version.as_deref());
        assert_eq!(fixed, None);
    }

    const BASE_DELTA_JSON: &str = r#"{
      "results": [
        {
          "source": { "path": "package-lock.json" },
          "packages": [
            {
              "package": { "name": "lodash", "version": "4.17.15", "ecosystem": "npm" },
              "vulnerabilities": [
                {
                  "id": "GHSA-p6mc-m468-83gw",
                  "aliases": ["CVE-2020-8203"],
                  "summary": "Prototype Pollution in lodash",
                  "database_specific": { "severity": "HIGH" }
                }
              ]
            }
          ]
        }
      ]
    }"#;

    const CURRENT_DELTA_JSON: &str = r#"{
      "results": [
        {
          "source": { "path": "package-lock.json" },
          "packages": [
            {
              "package": { "name": "lodash", "version": "4.17.15", "ecosystem": "npm" },
              "vulnerabilities": [
                {
                  "id": "GHSA-p6mc-m468-83gw",
                  "aliases": ["CVE-2020-8203"],
                  "summary": "Prototype Pollution in lodash",
                  "database_specific": { "severity": "HIGH" }
                }
              ]
            },
            {
              "package": { "name": "minimist", "version": "1.2.5", "ecosystem": "npm" },
              "vulnerabilities": [
                {
                  "id": "GHSA-xvch-5gv4-984h",
                  "aliases": ["CVE-2021-44906"],
                  "summary": "Prototype Pollution in minimist",
                  "database_specific": { "severity": "CRITICAL" }
                }
              ]
            }
          ]
        },
        {
          "source": { "path": "services/new/package-lock.json" },
          "packages": [
            {
              "package": { "name": "lodash", "version": "4.17.15", "ecosystem": "npm" },
              "vulnerabilities": [
                {
                  "id": "GHSA-p6mc-m468-83gw",
                  "aliases": ["CVE-2020-8203"],
                  "summary": "Prototype Pollution in lodash",
                  "database_specific": { "severity": "HIGH" }
                }
              ]
            }
          ]
        }
      ]
    }"#;

    #[test]
    fn filter_new_sca_findings_excludes_preexisting_and_retains_newly_introduced() {
        let base = parse_osv_json(BASE_DELTA_JSON).expect("parse base");
        let current = parse_osv_json(CURRENT_DELTA_JSON).expect("parse current");
        assert_eq!(base.len(), 1);
        assert_eq!(current.len(), 3);

        let delta = filter_new_sca_findings(current, &base);
        assert_eq!(delta.len(), 2);

        let has_minimist = delta.iter().any(|f| {
            f.rule_id == "GHSA-xvch-5gv4-984h"
                && f.location.file == "package-lock.json"
                && f.metadata.get("package").map(String::as_str) == Some("minimist")
        });
        let has_new_service_lodash = delta.iter().any(|f| {
            f.rule_id == "GHSA-p6mc-m468-83gw"
                && f.location.file == "services/new/package-lock.json"
        });
        assert!(has_minimist);
        assert!(has_new_service_lodash);
    }

    #[test]
    fn retain_changed_lockfiles_ignores_untouched_monorepo_manifests() {
        let findings = parse_osv_json(ALL_FIVE_ECOSYSTEMS_JSON).expect("parse");
        let changed = vec!["npm/package-lock.json".to_string()];
        let kept = retain_changed_lockfiles(findings, &changed);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].location.file, "npm/package-lock.json");
    }

    #[test]
    fn skips_cleanly_in_diff_and_staged_modes_when_no_lockfiles_changed() {
        let adapter = OsvAdapter::new(PathBuf::from("osv-scanner"), None);
        let scope = DiffScope {
            changed_files: vec!["src/app.js".to_string()],
            lockfiles_changed: false,
            base_ref: Some("main".to_string()),
            git_range: Some("main..HEAD".to_string()),
            ..DiffScope::default()
        };

        let diff_req = ScanRequest {
            target: PathBuf::from("."),
            mode: ScanMode::Diff {
                base_ref: "main".to_string(),
            },
            diff_scope: Some(scope.clone()),
            excludes: Vec::new(),
            offline: true,
        };
        let diff_err = adapter.scan(&diff_req).unwrap_err();
        assert!(matches!(diff_err, EngineError::Skipped(_)));

        let staged_req = ScanRequest {
            target: PathBuf::from("."),
            mode: ScanMode::Staged,
            diff_scope: Some(DiffScope {
                staged: true,
                ..scope
            }),
            excludes: Vec::new(),
            offline: true,
        };
        let staged_err = adapter.scan(&staged_req).unwrap_err();
        assert!(matches!(staged_err, EngineError::Skipped(_)));
    }
}
