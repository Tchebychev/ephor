use std::collections::BTreeSet;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use ephor_core::config::ServerConfig;
use ephor_core::scanner::ScanMode;
use flate2::write::GzEncoder;
use flate2::Compression;
use rustls::RootCertStore;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

use crate::args::ServerUploadArgs;

/// Wire format of an uploaded scan report matching `ephor-server` ingestion contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadFormat {
    EphorJson,
    Sarif,
}

impl UploadFormat {
    pub const fn as_query_str(self) -> &'static str {
        match self {
            Self::EphorJson => "ephor_json",
            Self::Sarif => "sarif",
        }
    }

    pub const fn content_type(self) -> &'static str {
        match self {
            Self::EphorJson => "application/json",
            Self::Sarif => "application/sarif+json",
        }
    }
}

/// Execution mode header value (`X-Ephor-Mode`) matching `ephor-server` `ScanRunMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadMode {
    Full,
    Diff,
    Staged,
}

impl UploadMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Diff => "diff",
            Self::Staged => "staged",
        }
    }
}

impl From<&ScanMode> for UploadMode {
    fn from(mode: &ScanMode) -> Self {
        match mode {
            ScanMode::Full => Self::Full,
            ScanMode::Diff { .. } => Self::Diff,
            ScanMode::Staged => Self::Staged,
        }
    }
}

/// Errors returned while preparing or executing a report upload to `ephor-server`.
#[derive(Debug, Error)]
pub enum UploadError {
    #[error(
        "missing server URL: pass `--server <URL>`, set `EPHOR_SERVER_URL`, or configure `[server].url` in `ephor.toml`"
    )]
    MissingServerUrl,
    #[error("invalid server URL '{0}': expected an http:// or https:// URL with a host")]
    InvalidServerUrl(String),
    #[error(
        "missing project: pass `--project <org/slug>`, set `EPHOR_PROJECT`, or configure `[server].project` in `ephor.toml`"
    )]
    MissingProject,
    #[error("invalid project '{0}': expected `<org>/<project>`")]
    InvalidProject(String),
    #[error(
        "could not detect Git commit SHA: run inside a Git repository, set `GITHUB_SHA`/`CI_COMMIT_SHA`, or pass `--commit <SHA>`"
    )]
    MissingCommitSha,
    #[error("invalid PR/MR number: {0}")]
    InvalidPrNumber(String),
    #[error(
        "missing authentication token: pass `--token <TOKEN>`, set `EPHOR_API_TOKEN`, or run in GitHub Actions / GitLab CI with OIDC configured"
    )]
    MissingAuth,
    #[error("failed to acquire CI OIDC token: {0}")]
    Oidc(String),
    #[error("failed to load custom CA certificate bundle: {0}")]
    CaCert(String),
    #[error("invalid report payload: {0}")]
    InvalidReport(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("HTTP {status} from {url}: {detail}")]
    HttpStatus {
        status: u16,
        url: String,
        detail: String,
    },
    #[error("network request failed: {0}")]
    Network(String),
    #[error("unexpected response from ephor-server: {0}")]
    InvalidResponse(String),
}

/// Resolved server connection target (`CLI flags > env vars > ephor.toml`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedServerSettings {
    pub server_url: Url,
    pub org: String,
    pub project: String,
    pub ca_cert: Option<PathBuf>,
}

/// Resolved Git and CI metadata transmitted via `X-Ephor-*` and `Idempotency-Key` headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitCiContext {
    pub commit_sha: String,
    pub ref_name: Option<String>,
    pub pr_number: Option<u32>,
    pub pr_base_branch: Option<String>,
    pub ci_run_id: Option<String>,
    pub idempotency_key: String,
}

/// Successful ingestion response metadata returned by `ephor-server`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadOutcome {
    pub scan_run_id: String,
    pub status: String,
    pub idempotent_replay: bool,
    pub scan_url: String,
    pub org: String,
    pub project: String,
}

impl UploadOutcome {
    pub fn format_summary(&self) -> String {
        let replay = if self.idempotent_replay {
            " (idempotent replay)"
        } else {
            ""
        };
        format!(
            "Uploaded scan report to {}/{}: scan_run_id={} status={}{} url={}",
            self.org, self.project, self.scan_run_id, self.status, replay, self.scan_url
        )
    }
}

#[derive(Debug, Deserialize)]
struct AcceptedScanResponse {
    scan_run_id: String,
    status: String,
    #[serde(default)]
    idempotent_replay: bool,
}

#[derive(Debug, Deserialize)]
struct GithubOidcResponse {
    value: String,
}

#[derive(Debug, Deserialize)]
struct ServerErrorEnvelope {
    error: Option<ServerErrorMessage>,
}

#[derive(Debug, Deserialize)]
struct ServerErrorMessage {
    message: Option<String>,
}

/// Resolves settings, Git/CI context, auth/OIDC, TLS CA, compresses payload with gzip, and uploads
/// to `POST {server}/api/v1/projects/{org}/{project}/scans`.
#[allow(clippy::too_many_arguments)]
pub fn upload_report_bytes(
    raw_json_bytes: &[u8],
    explicit_format: Option<UploadFormat>,
    mode: UploadMode,
    diff_base_ref: Option<&str>,
    cli: &ServerUploadArgs,
    server_cfg: &ServerConfig,
    config_dir: Option<&Path>,
    git_dirs: &[&Path],
) -> Result<UploadOutcome, UploadError> {
    let env_lookup = |name: &str| env::var(name).ok();
    let (format, parsed_report) = detect_report_format(raw_json_bytes, explicit_format)?;
    let settings = resolve_server_settings(cli, server_cfg, config_dir, &env_lookup)?;
    let ctx = resolve_git_ci_context(
        cli,
        &settings,
        mode,
        format,
        diff_base_ref,
        &parsed_report,
        git_dirs,
        &env_lookup,
    )?;

    let agent = build_http_agent(settings.ca_cert.as_deref())?;
    let token = resolve_auth_token(
        &agent,
        cli.token.as_deref(),
        &settings.server_url,
        &env_lookup,
    )?;

    post_gzipped_report(
        &agent,
        &settings,
        &token,
        &ctx,
        mode,
        format,
        raw_json_bytes,
    )
}

/// Detects whether `raw_json_bytes` is a native `ephor` JSON `ScanReport` or `SARIF 2.1.0`.
pub fn detect_report_format(
    raw_json_bytes: &[u8],
    explicit: Option<UploadFormat>,
) -> Result<(UploadFormat, Value), UploadError> {
    let parsed: Value = serde_json::from_slice(raw_json_bytes)
        .map_err(|err| UploadError::InvalidReport(format!("invalid JSON: {err}")))?;
    let Some(obj) = parsed.as_object() else {
        return Err(UploadError::InvalidReport(
            "expected a JSON object at top level".to_string(),
        ));
    };

    if let Some(fmt) = explicit {
        return Ok((fmt, parsed));
    }

    let looks_like_sarif = obj.get("runs").is_some_and(Value::is_array)
        && !obj.contains_key("schema_version")
        && (obj
            .get("version")
            .and_then(Value::as_str)
            .is_some_and(|v| v.starts_with("2.1."))
            || obj
                .get("$schema")
                .and_then(Value::as_str)
                .is_some_and(|s| s.to_ascii_lowercase().contains("sarif")));
    if looks_like_sarif {
        return Ok((UploadFormat::Sarif, parsed));
    }

    let looks_like_ephor = obj.contains_key("schema_version")
        && (obj.get("outcomes").is_some_and(Value::is_array)
            || obj.get("findings").is_some_and(Value::is_array));
    if looks_like_ephor {
        return Ok((UploadFormat::EphorJson, parsed));
    }

    Err(UploadError::InvalidReport(
        "could not auto-detect report format (expected native ephor JSON ScanReport or SARIF 2.1.0); pass `--format json` or `--format sarif`"
            .to_string(),
    ))
}

/// Resolves server URL, `<org>/<project>`, and optional CA cert with precedence:
/// `CLI flags > env vars > ephor.toml [server]`.
pub fn resolve_server_settings(
    cli: &ServerUploadArgs,
    server_cfg: &ServerConfig,
    config_dir: Option<&Path>,
    env_fn: &impl Fn(&str) -> Option<String>,
) -> Result<ResolvedServerSettings, UploadError> {
    let raw_url = non_empty_str(cli.server.as_deref())
        .or_else(|| non_empty_owned(env_fn("EPHOR_SERVER_URL")))
        .or_else(|| non_empty_str(server_cfg.url.as_deref()))
        .ok_or(UploadError::MissingServerUrl)?;

    let server_url = parse_server_url(&raw_url)?;

    let raw_project = non_empty_str(cli.project.as_deref())
        .or_else(|| non_empty_owned(env_fn("EPHOR_PROJECT")))
        .or_else(|| non_empty_str(server_cfg.project.as_deref()))
        .ok_or(UploadError::MissingProject)?;

    let (org, project) = parse_project_ref(&raw_project)?;

    let ca_cert = if let Some(path) = cli.ca_cert.clone() {
        Some(path)
    } else if let Some(env_path) = non_empty_owned(env_fn("EPHOR_CA_CERT")) {
        Some(PathBuf::from(env_path))
    } else {
        server_cfg.ca_cert.as_ref().map(|cfg_path| {
            if cfg_path.is_absolute() {
                cfg_path.clone()
            } else if let Some(dir) = config_dir.filter(|d| !d.as_os_str().is_empty()) {
                dir.join(cfg_path)
            } else {
                cfg_path.clone()
            }
        })
    };

    Ok(ResolvedServerSettings {
        server_url,
        org,
        project,
        ca_cert,
    })
}

fn parse_server_url(raw: &str) -> Result<Url, UploadError> {
    let parsed =
        Url::parse(raw.trim()).map_err(|_| UploadError::InvalidServerUrl(raw.to_string()))?;
    let scheme_ok = matches!(parsed.scheme(), "http" | "https");
    if !scheme_ok || parsed.host_str().is_none() {
        return Err(UploadError::InvalidServerUrl(raw.to_string()));
    }
    Ok(parsed)
}

fn parse_project_ref(raw: &str) -> Result<(String, String), UploadError> {
    let trimmed = raw.trim();
    let mut parts = trimmed.split('/');
    let org = parts.next().map_or("", str::trim);
    let project = parts.next().map_or("", str::trim);
    let extra = parts.next();

    let valid_segment = |s: &str| !s.is_empty() && s != "." && s != ".." && !s.contains('\\');
    if extra.is_some() || !valid_segment(org) || !valid_segment(project) {
        return Err(UploadError::InvalidProject(raw.to_string()));
    }
    Ok((org.to_string(), project.to_string()))
}

#[allow(clippy::too_many_arguments)]
fn resolve_git_ci_context(
    cli: &ServerUploadArgs,
    settings: &ResolvedServerSettings,
    mode: UploadMode,
    format: UploadFormat,
    diff_base_ref: Option<&str>,
    parsed_report: &Value,
    git_dirs: &[&Path],
    env_fn: &impl Fn(&str) -> Option<String>,
) -> Result<GitCiContext, UploadError> {
    let commit_sha = non_empty_str(cli.commit.as_deref())
        .or_else(|| git_first_output(git_dirs, &["rev-parse", "HEAD"]))
        .or_else(|| non_empty_owned(env_fn("GITHUB_SHA")))
        .or_else(|| non_empty_owned(env_fn("CI_COMMIT_SHA")))
        .ok_or(UploadError::MissingCommitSha)?;

    let pr_number = resolve_pr_number(cli.pr_number, env_fn)?;

    let pr_base_branch = non_empty_str(cli.pr_base_branch.as_deref())
        .or_else(|| {
            if pr_number.is_some() {
                non_empty_owned(env_fn("GITHUB_BASE_REF"))
                    .or_else(|| non_empty_owned(env_fn("CI_MERGE_REQUEST_TARGET_BRANCH_NAME")))
                    .or_else(|| {
                        diff_base_ref
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(|base| base.strip_prefix("origin/").unwrap_or(base).to_string())
                    })
            } else {
                None
            }
        })
        .map(|s| normalize_branch_ref(&s));

    let ref_name = non_empty_str(cli.git_ref.as_deref())
        .or_else(|| non_empty_owned(env_fn("GITHUB_HEAD_REF")))
        .or_else(|| {
            non_empty_owned(env_fn("GITHUB_REF"))
                .filter(|name| name.starts_with("refs/tags/") || name.starts_with("refs/heads/"))
        })
        .or_else(|| {
            (env_fn("GITHUB_REF_TYPE").as_deref() == Some("tag"))
                .then(|| non_empty_owned(env_fn("GITHUB_REF_NAME")))
                .flatten()
                .map(|name| format!("refs/tags/{name}"))
        })
        .or_else(|| non_empty_owned(env_fn("GITHUB_REF_NAME")))
        .or_else(|| non_empty_owned(env_fn("GITHUB_REF")))
        .or_else(|| non_empty_owned(env_fn("CI_MERGE_REQUEST_SOURCE_BRANCH_NAME")))
        .or_else(|| {
            non_empty_owned(env_fn("CI_COMMIT_TAG")).map(|name| format!("refs/tags/{name}"))
        })
        .or_else(|| non_empty_owned(env_fn("CI_COMMIT_REF_NAME")))
        .or_else(|| non_empty_owned(env_fn("CI_COMMIT_BRANCH")))
        .or_else(|| git_first_output(git_dirs, &["symbolic-ref", "HEAD"]))
        .or_else(|| {
            git_first_output(git_dirs, &["rev-parse", "--abbrev-ref", "HEAD"])
                .filter(|branch| branch != "HEAD")
        })
        .map(|s| normalize_upload_ref(&s))
        .filter(|s| !s.is_empty());

    let ci_run_id = non_empty_owned(env_fn("GITHUB_RUN_ID"))
        .or_else(|| non_empty_owned(env_fn("CI_PIPELINE_ID")))
        .or_else(|| non_empty_owned(env_fn("CI_JOB_ID")));

    let idempotency_key = non_empty_str(cli.idempotency_key.as_deref()).unwrap_or_else(|| {
        compute_deterministic_idempotency_key(
            &settings.org,
            &settings.project,
            &commit_sha,
            ref_name.as_deref(),
            pr_number,
            mode,
            format,
            ci_run_id.as_deref(),
            parsed_report,
        )
    });

    Ok(GitCiContext {
        commit_sha,
        ref_name,
        pr_number,
        pr_base_branch,
        ci_run_id,
        idempotency_key,
    })
}

fn resolve_pr_number(
    explicit: Option<u32>,
    env_fn: &impl Fn(&str) -> Option<String>,
) -> Result<Option<u32>, UploadError> {
    if let Some(n) = explicit {
        if n == 0 {
            return Err(UploadError::InvalidPrNumber(
                "--pr-number must be a positive integer".to_string(),
            ));
        }
        return Ok(Some(n));
    }

    if let Some(gh_ref) = non_empty_owned(env_fn("GITHUB_REF")) {
        if let Some(n) = parse_github_pr_ref(&gh_ref) {
            return Ok(Some(n));
        }
    }

    if let Some(mr_iid) = non_empty_owned(env_fn("CI_MERGE_REQUEST_IID")) {
        let parsed = mr_iid
            .parse::<u32>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| {
                UploadError::InvalidPrNumber(format!(
                    "CI_MERGE_REQUEST_IID='{mr_iid}' is not a positive integer"
                ))
            })?;
        return Ok(Some(parsed));
    }

    Ok(None)
}

fn parse_github_pr_ref(gh_ref: &str) -> Option<u32> {
    let rest = gh_ref.trim().strip_prefix("refs/pull/")?;
    let num_part = rest.split('/').next()?;
    num_part.parse::<u32>().ok().filter(|n| *n > 0)
}

fn normalize_branch_ref(raw: &str) -> String {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix("refs/heads/")
        .unwrap_or(trimmed)
        .to_string()
}

fn normalize_upload_ref(raw: &str) -> String {
    let normalized = normalize_branch_ref(raw);
    if raw.trim().starts_with("refs/heads/") && normalized.starts_with("refs/") {
        raw.trim().to_owned()
    } else {
        normalized
    }
}

fn git_first_output(dirs: &[&Path], args: &[&str]) -> Option<String> {
    for dir in dirs {
        if !dir.is_dir() {
            continue;
        }
        let Ok(output) = Command::new("git")
            .current_dir(dir)
            .env("LC_ALL", "C")
            .args(args)
            .output()
        else {
            continue;
        };
        if output.status.success() {
            let val = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !val.is_empty() {
                return Some(val);
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn compute_deterministic_idempotency_key(
    org: &str,
    project: &str,
    commit_sha: &str,
    ref_name: Option<&str>,
    pr_number: Option<u32>,
    mode: UploadMode,
    format: UploadFormat,
    ci_run_id: Option<&str>,
    report: &Value,
) -> String {
    let pillars_csv = extract_report_pillars_csv(format, report);
    let ref_str = ref_name.unwrap_or("");
    let pr_str = pr_number.map_or_else(String::new, |n| n.to_string());
    let ci_str = ci_run_id.unwrap_or("");
    let composite = format!(
        "ephor-cli-v1|{org}|{project}|{commit_sha}|{ref_str}|{pr_str}|{}|{}|{pillars_csv}|{ci_str}",
        mode.as_str(),
        format.as_query_str()
    );
    format!("cli-{}", sha256_hex(composite.as_bytes()))
}

fn extract_report_pillars_csv(format: UploadFormat, report: &Value) -> String {
    let mut pillars = BTreeSet::new();
    match format {
        UploadFormat::EphorJson => {
            if let Some(outcomes) = report.get("outcomes").and_then(Value::as_array) {
                for outcome in outcomes {
                    if let Some(p) = outcome.get("pillar").and_then(Value::as_str) {
                        pillars.insert(p.trim().to_ascii_lowercase());
                    }
                }
            }
            if pillars.is_empty() {
                if let Some(findings) = report.get("findings").and_then(Value::as_array) {
                    for finding in findings {
                        if let Some(p) = finding.get("pillar").and_then(Value::as_str) {
                            pillars.insert(p.trim().to_ascii_lowercase());
                        }
                    }
                }
            }
        }
        UploadFormat::Sarif => {
            if let Some(runs) = report.get("runs").and_then(Value::as_array) {
                for run in runs {
                    if let Some(name) = run
                        .pointer("/tool/driver/name")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        pillars.insert(format!("tool:{}", name.to_ascii_lowercase()));
                    }
                }
            }
        }
    }
    pillars.into_iter().collect::<Vec<_>>().join(",")
}

/// Returns the `ring` crypto provider matching `ureq 2.12` (zero OpenSSL / zero `CMake` build deps).
#[allow(deprecated)]
fn ring_crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Builds a pure-Rust `ureq::Agent` backed by `rustls` (`ring`) with `webpki-roots` plus any
/// additional PEM CA certificates from `ca_cert_path`.
pub fn build_http_agent(ca_cert_path: Option<&Path>) -> Result<ureq::Agent, UploadError> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if let Some(path) = ca_cert_path {
        let pem_bytes = fs::read(path).map_err(|err| {
            UploadError::CaCert(format!("cannot read '{}': {err}", path.display()))
        })?;
        let mut added = 0usize;
        for cert_res in CertificateDer::pem_slice_iter(&pem_bytes) {
            let cert = cert_res.map_err(|err| {
                UploadError::CaCert(format!("invalid PEM in '{}': {err}", path.display()))
            })?;
            root_store.add(cert).map_err(|err| {
                UploadError::CaCert(format!(
                    "invalid X.509 certificate in '{}': {err}",
                    path.display()
                ))
            })?;
            added += 1;
        }
        if added == 0 {
            return Err(UploadError::CaCert(format!(
                "no PEM certificates found in '{}'",
                path.display()
            )));
        }
    }

    let tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|err| UploadError::CaCert(format!("failed to initialize TLS versions: {err}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();

    Ok(ureq::AgentBuilder::new()
        .tls_config(Arc::new(tls_config))
        .timeout_connect(Duration::from_secs(15))
        .timeout(Duration::from_secs(60))
        .build())
}

/// Resolves authentication token with precedence:
/// `--token` > `EPHOR_API_TOKEN` > GitHub Actions OIDC > GitLab CI OIDC (`EPHOR_OIDC_TOKEN` / `CI_JOB_JWT_V2`).
pub fn resolve_auth_token(
    agent: &ureq::Agent,
    explicit_token: Option<&str>,
    server_url: &Url,
    env_fn: &impl Fn(&str) -> Option<String>,
) -> Result<String, UploadError> {
    if let Some(tok) = non_empty_str(explicit_token) {
        return Ok(tok);
    }
    if let Some(tok) = non_empty_owned(env_fn("EPHOR_API_TOKEN")) {
        return Ok(tok);
    }

    if let (Some(req_url), Some(req_token)) = (
        non_empty_owned(env_fn("ACTIONS_ID_TOKEN_REQUEST_URL")),
        non_empty_owned(env_fn("ACTIONS_ID_TOKEN_REQUEST_TOKEN")),
    ) {
        let audience = non_empty_owned(env_fn("EPHOR_OIDC_AUDIENCE"))
            .unwrap_or_else(|| server_url.origin().ascii_serialization());
        return fetch_github_actions_oidc_token(agent, &req_url, &req_token, &audience);
    }

    if let Some(tok) = non_empty_owned(env_fn("EPHOR_OIDC_TOKEN")) {
        return Ok(tok);
    }
    if let Some(tok) = non_empty_owned(env_fn("CI_JOB_JWT_V2")) {
        return Ok(tok);
    }

    Err(UploadError::MissingAuth)
}

fn fetch_github_actions_oidc_token(
    agent: &ureq::Agent,
    request_url: &str,
    request_token: &str,
    audience: &str,
) -> Result<String, UploadError> {
    let mut url = Url::parse(request_url)
        .map_err(|err| UploadError::Oidc(format!("invalid ACTIONS_ID_TOKEN_REQUEST_URL: {err}")))?;
    url.query_pairs_mut().append_pair("audience", audience);

    let resp = agent
        .get(url.as_str())
        .set("Authorization", &format!("Bearer {request_token}"))
        .set("Accept", "application/json")
        .call()
        .map_err(|err| match err {
            ureq::Error::Status(code, response) => {
                let detail = extract_error_detail(response);
                UploadError::Oidc(format!(
                    "GitHub Actions OIDC endpoint returned HTTP {code}: {detail}"
                ))
            }
            ureq::Error::Transport(transport) => {
                UploadError::Oidc(format!("GitHub Actions OIDC request failed: {transport}"))
            }
        })?;

    let body = resp
        .into_string()
        .map_err(|err| UploadError::Oidc(format!("failed to read OIDC response body: {err}")))?;
    let parsed: GithubOidcResponse = serde_json::from_str(&body)
        .map_err(|err| UploadError::Oidc(format!("invalid OIDC JSON response: {err}")))?;
    let jwt = parsed.value.trim();
    if jwt.is_empty() {
        return Err(UploadError::Oidc(
            "OIDC endpoint returned an empty token value".to_string(),
        ));
    }
    Ok(jwt.to_string())
}

fn post_gzipped_report(
    agent: &ureq::Agent,
    settings: &ResolvedServerSettings,
    token: &str,
    ctx: &GitCiContext,
    mode: UploadMode,
    format: UploadFormat,
    raw_json_bytes: &[u8],
) -> Result<UploadOutcome, UploadError> {
    let gzipped = gzip_compress(raw_json_bytes)?;

    let mut endpoint = settings.server_url.clone();
    {
        let mut segments = endpoint.path_segments_mut().map_err(|()| {
            UploadError::InvalidServerUrl(settings.server_url.as_str().to_string())
        })?;
        segments.pop_if_empty();
        segments.extend([
            "api",
            "v1",
            "projects",
            &settings.org,
            &settings.project,
            "scans",
        ]);
    }
    endpoint
        .query_pairs_mut()
        .append_pair("format", format.as_query_str());

    let mut req = agent
        .post(endpoint.as_str())
        .set("Authorization", &format!("Bearer {token}"))
        .set("Content-Type", format.content_type())
        .set("Content-Encoding", "gzip")
        .set("Accept", "application/json")
        .set("X-Ephor-Commit-Sha", &ctx.commit_sha)
        .set("X-Ephor-Mode", mode.as_str())
        .set("Idempotency-Key", &ctx.idempotency_key);

    if let Some(ref_name) = &ctx.ref_name {
        req = req.set("X-Ephor-Ref", ref_name);
    }
    if let Some(pr_number) = ctx.pr_number {
        req = req.set("X-Ephor-Pr-Number", &pr_number.to_string());
    }
    if let Some(base_branch) = &ctx.pr_base_branch {
        req = req.set("X-Ephor-Pr-Base-Branch", base_branch);
    }
    if let Some(ci_run_id) = &ctx.ci_run_id {
        req = req.set("X-Ephor-Ci-Run-Id", ci_run_id);
    }

    let response = req.send_bytes(&gzipped).map_err(|err| match err {
        ureq::Error::Status(status, resp) => {
            let detail = extract_error_detail(resp);
            UploadError::HttpStatus {
                status,
                url: endpoint.to_string(),
                detail,
            }
        }
        ureq::Error::Transport(transport) => UploadError::Network(transport.to_string()),
    })?;

    let body = response
        .into_string()
        .map_err(|err| UploadError::InvalidResponse(format!("failed to read response: {err}")))?;
    let accepted: AcceptedScanResponse = serde_json::from_str(&body)
        .map_err(|err| UploadError::InvalidResponse(format!("invalid JSON response: {err}")))?;

    let mut scan_url = settings.server_url.clone();
    {
        let mut segments = scan_url.path_segments_mut().map_err(|()| {
            UploadError::InvalidServerUrl(settings.server_url.as_str().to_string())
        })?;
        segments.pop_if_empty();
        segments.extend(["api", "v1", "scans", &accepted.scan_run_id]);
    }

    Ok(UploadOutcome {
        scan_run_id: accepted.scan_run_id,
        status: accepted.status,
        idempotent_replay: accepted.idempotent_replay,
        scan_url: scan_url.to_string(),
        org: settings.org.clone(),
        project: settings.project.clone(),
    })
}

fn gzip_compress(bytes: &[u8]) -> Result<Vec<u8>, UploadError> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes)?;
    Ok(encoder.finish()?)
}

fn extract_error_detail(response: ureq::Response) -> String {
    let status_text = response.status_text().to_string();
    let Ok(body) = response.into_string() else {
        return status_text;
    };
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return status_text;
    }
    if let Ok(env) = serde_json::from_str::<ServerErrorEnvelope>(trimmed) {
        if let Some(msg) = env.error.and_then(|e| e.message) {
            if !msg.trim().is_empty() {
                return truncate_detail(msg.trim());
            }
        }
    }
    truncate_detail(trimmed)
}

fn truncate_detail(s: &str) -> String {
    const MAX_CHARS: usize = 300;
    if s.chars().count() <= MAX_CHARS {
        s.to_string()
    } else {
        let prefix: String = s.chars().take(MAX_CHARS).collect();
        format!("{prefix}...")
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn non_empty_str(opt: Option<&str>) -> Option<String> {
    opt.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn non_empty_owned(opt: Option<String>) -> Option<String> {
    opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn detects_native_ephor_json_and_sarif_and_rejects_ambiguous_json() {
        let native = json!({
            "schema_version": 1,
            "target": ".",
            "findings": [],
            "outcomes": [{ "pillar": "secrets" }]
        })
        .to_string();
        let (fmt, _) = detect_report_format(native.as_bytes(), None).expect("detect native");
        assert_eq!(fmt, UploadFormat::EphorJson);

        let sarif = json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{ "tool": { "driver": { "name": "ephor" } }, "results": [] }]
        })
        .to_string();
        let (fmt, _) = detect_report_format(sarif.as_bytes(), None).expect("detect sarif");
        assert_eq!(fmt, UploadFormat::Sarif);

        let unknown = json!({ "hello": "world" }).to_string();
        let err = detect_report_format(unknown.as_bytes(), None).unwrap_err();
        assert!(matches!(err, UploadError::InvalidReport(_)));
    }

    #[test]
    fn validates_org_project_ref_and_github_pr_ref() {
        assert_eq!(
            parse_project_ref("acme/payments").expect("valid"),
            ("acme".to_string(), "payments".to_string())
        );
        assert!(parse_project_ref("no-slash").is_err());
        assert!(parse_project_ref("a/b/c").is_err());
        assert!(parse_project_ref("../escape").is_err());
        assert!(parse_project_ref("/missing-org").is_err());

        assert_eq!(parse_github_pr_ref("refs/pull/42/merge"), Some(42));
        assert_eq!(parse_github_pr_ref("refs/pull/108/head"), Some(108));
        assert_eq!(parse_github_pr_ref("refs/heads/main"), None);
        assert_eq!(parse_github_pr_ref("refs/pull/0/merge"), None);
    }

    #[test]
    fn deterministic_idempotency_key_ignores_volatile_duration_but_distinguishes_format_and_pillars(
    ) {
        let r1 = json!({
            "schema_version": 1,
            "outcomes": [{ "pillar": "secrets", "duration_ms": 12 }]
        });
        let r2 = json!({
            "schema_version": 1,
            "outcomes": [{ "pillar": "secrets", "duration_ms": 999 }]
        });
        let k1 = compute_deterministic_idempotency_key(
            "default",
            "app",
            "abc123",
            Some("main"),
            None,
            UploadMode::Full,
            UploadFormat::EphorJson,
            Some("run-1"),
            &r1,
        );
        let k2 = compute_deterministic_idempotency_key(
            "default",
            "app",
            "abc123",
            Some("main"),
            None,
            UploadMode::Full,
            UploadFormat::EphorJson,
            Some("run-1"),
            &r2,
        );
        assert_eq!(k1, k2);

        let k_sarif = compute_deterministic_idempotency_key(
            "default",
            "app",
            "abc123",
            Some("main"),
            None,
            UploadMode::Full,
            UploadFormat::Sarif,
            Some("run-1"),
            &json!({ "version": "2.1.0", "runs": [{ "tool": { "driver": { "name": "ephor" } } }] }),
        );
        assert_ne!(k1, k_sarif);
    }

    #[test]
    fn ci_reference_keeps_tags_distinct_from_homonymous_branches() {
        let settings = ResolvedServerSettings {
            server_url: Url::parse("https://ephor.example.com").unwrap(),
            org: "acme".into(),
            project: "web".into(),
            ca_cert: None,
        };
        let report = json!({ "schema_version": 1, "outcomes": [] });
        let resolve = |git_ref: Option<&str>, vars: &[(&str, &str)]| {
            resolve_git_ci_context(
                &ServerUploadArgs {
                    commit: Some("deadbeef".into()),
                    git_ref: git_ref.map(str::to_owned),
                    ..ServerUploadArgs::default()
                },
                &settings,
                UploadMode::Full,
                UploadFormat::EphorJson,
                None,
                &report,
                &[],
                &|key| {
                    vars.iter()
                        .find(|(k, _)| *k == key)
                        .map(|(_, v)| (*v).to_owned())
                },
            )
            .unwrap()
        };
        let branch = resolve(
            None,
            &[
                ("GITHUB_REF", "refs/heads/release"),
                ("GITHUB_REF_NAME", "release"),
            ],
        );
        assert_eq!(branch.ref_name.as_deref(), Some("release"));
        let nested = "refs/heads/refs/tags/release";
        let nested_branch = resolve(
            None,
            &[
                ("GITHUB_REF", nested),
                ("GITHUB_REF_NAME", "refs/tags/release"),
            ],
        );
        assert_eq!(nested_branch.ref_name.as_deref(), Some(nested));
        for tag in [
            resolve(
                None,
                &[
                    ("GITHUB_REF", "refs/tags/release"),
                    ("GITHUB_REF_NAME", "release"),
                ],
            ),
            resolve(
                None,
                &[("GITHUB_REF_TYPE", "tag"), ("GITHUB_REF_NAME", "release")],
            ),
            resolve(
                None,
                &[
                    ("CI_COMMIT_TAG", "release"),
                    ("CI_COMMIT_REF_NAME", "release"),
                ],
            ),
            resolve(Some("refs/tags/release"), &[]),
        ] {
            assert_eq!(tag.ref_name.as_deref(), Some("refs/tags/release"));
            assert_ne!(tag.idempotency_key, branch.idempotency_key);
            assert_ne!(tag.idempotency_key, nested_branch.idempotency_key);
        }
    }

    #[test]
    fn gitlab_ci_run_id_prefers_pipeline_id_over_job_id_and_non_pr_ignores_base_ref() {
        let settings = ResolvedServerSettings {
            server_url: Url::parse("https://ephor.example.com").expect("url"),
            org: "acme".to_string(),
            project: "web".to_string(),
            ca_cert: None,
        };
        let cli = ServerUploadArgs::default();
        let report = json!({ "schema_version": 1, "outcomes": [] });

        // Both CI_PIPELINE_ID and CI_JOB_ID present -> CI_PIPELINE_ID MUST win.
        let ctx = resolve_git_ci_context(
            &cli,
            &settings,
            UploadMode::Full,
            UploadFormat::EphorJson,
            None,
            &report,
            &[],
            &|k| match k {
                "CI_COMMIT_SHA" => Some("deadbeef".to_string()),
                "CI_COMMIT_REF_NAME" => Some("feat/gitlab".to_string()),
                "CI_PIPELINE_ID" => Some("88888".to_string()),
                "CI_JOB_ID" => Some("55555".to_string()),
                "CI_MERGE_REQUEST_TARGET_BRANCH_NAME" => Some("main".to_string()),
                _ => None,
            },
        )
        .expect("resolve gitlab ctx");
        assert_eq!(ctx.ci_run_id.as_deref(), Some("88888"));
        assert_eq!(
            ctx.pr_base_branch, None,
            "non-PR context must not inherit CI target branch as pr_base_branch"
        );

        // Fallback to CI_JOB_ID when CI_PIPELINE_ID is absent.
        let ctx_job = resolve_git_ci_context(
            &cli,
            &settings,
            UploadMode::Full,
            UploadFormat::EphorJson,
            None,
            &report,
            &[],
            &|k| match k {
                "CI_COMMIT_SHA" => Some("deadbeef".to_string()),
                "CI_COMMIT_REF_NAME" => Some("main".to_string()),
                "CI_JOB_ID" => Some("66666".to_string()),
                _ => None,
            },
        )
        .expect("resolve fallback job ctx");
        assert_eq!(ctx_job.ci_run_id.as_deref(), Some("66666"));
    }

    #[test]
    fn server_upload_args_debug_redacts_token() {
        let secret_token = ["ephor_proj_", "NEVER_LOG_CLI_TOKEN_", "99887766"].concat();
        let args = ServerUploadArgs {
            server: Some("https://ephor.example.com".to_string()),
            project: Some("acme/web".to_string()),
            token: Some(secret_token.clone()),
            ..ServerUploadArgs::default()
        };
        let rendered = format!("{args:?}");
        assert!(
            !rendered.contains(&secret_token),
            "ServerUploadArgs Debug MUST NOT leak raw token: {rendered}"
        );
        assert!(
            rendered.contains("[REDACTED]"),
            "ServerUploadArgs Debug must show [REDACTED]: {rendered}"
        );
    }
}
