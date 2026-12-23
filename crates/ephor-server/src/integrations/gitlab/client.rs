//! SSRF-hardened GitLab REST API v4 bot client (`PrAT`, `GrAT`, and Free `Service Accounts`).

use std::fmt;
use std::time::Duration;

use base64::Engine as _;
use chrono::{DateTime, Utc};
use reqwest::header::{HeaderValue, ACCEPT, CONTENT_TYPE};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::git_refs::{GitRefKind, GitReference};
use crate::integrations::gitlab::models::GitLabAuthKind;
use crate::integrations::gitlab::DEFAULT_GITLAB_BASE_URL;
use crate::net::{OutboundHttpClient, OutboundHttpConfig, OutboundHttpError};

/// Maximum number of retries after HTTP `409 Conflict` (or `429`) when posting a Commit Status.
pub const COMMIT_STATUS_MAX_CONFLICT_RETRIES: usize = 4;

const GITLAB_REFERENCE_PAGE_SIZE: u32 = 100;
const MAX_GITLAB_REFERENCE_PAGES: u32 = 50;

/// Default base backoff delay before retrying a `409 Conflict` Commit Status update.
pub const DEFAULT_CONFLICT_RETRY_BASE_DELAY: Duration = Duration::from_millis(100);

/// Maximum character length allowed by GitLab Commit Statuses API for `description`, `target_url`, `ref`.
const GITLAB_STATUS_FIELD_MAX_CHARS: usize = 255;

/// Errors returned by [`GitLabClient`].
#[derive(Debug, Error)]
pub enum GitLabClientError {
    /// Outbound HTTP, TLS CA, or SSRF policy failure.
    #[error("GitLab outbound HTTP error: {0}")]
    Http(#[from] OutboundHttpError),

    /// GitLab returned a non-success HTTP status code.
    #[error("GitLab API error (HTTP {status}): {message}")]
    ApiStatus {
        /// HTTP status code returned by GitLab.
        status: StatusCode,
        /// Bounded, sanitized error body snippet.
        message: String,
    },

    /// GitLab returned an unexpected JSON body.
    #[error("failed to parse GitLab API response: {0}")]
    Decode(String),

    /// Invalid client input (e.g. non-ASCII token header or malformed URL).
    #[error("invalid GitLab client parameter: {0}")]
    InvalidInput(String),
}

/// Normalizes a GitLab instance base URL (strips trailing `/` and optional `/api/v4` suffix).
pub fn normalize_gitlab_base_url(raw: Option<&str>) -> String {
    let candidate = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_GITLAB_BASE_URL);
    let trimmed = candidate.trim_end_matches('/');
    trimmed
        .strip_suffix("/api/v4")
        .unwrap_or(trimmed)
        .trim_end_matches('/')
        .to_string()
}

/// Builds an SSRF-hardened [`OutboundHttpClient`] merging optional per-connection private PEM CA.
pub fn build_connection_http_client(
    base_config: &OutboundHttpConfig,
    extra_ca_pem: Option<&str>,
) -> Result<OutboundHttpClient, OutboundHttpError> {
    let mut cfg = base_config.clone();
    if let Some(pem) = extra_ca_pem.map(str::trim).filter(|s| !s.is_empty()) {
        cfg.extra_ca_certs_pem.push(pem.as_bytes().to_vec());
    }
    OutboundHttpClient::new(cfg)
}

/// Subset of fields returned by GitLab `GET /api/v4/projects` and `GET /api/v4/projects/:id`.
#[derive(Debug, Clone, Deserialize)]
pub struct GitLabRemoteProject {
    /// Immutable numeric GitLab project ID.
    pub id: i64,
    /// Human-readable project name.
    pub name: String,
    /// Project path slug in GitLab.
    pub path: String,
    /// Full path including group/subgroups (`group/sub/project`).
    pub path_with_namespace: String,
    /// Default branch name (`None` on empty repositories).
    #[serde(default)]
    pub default_branch: Option<String>,
    /// Web URL of the project.
    #[serde(default)]
    pub web_url: Option<String>,
    /// Visibility (`private`, `internal`, `public`).
    #[serde(default)]
    pub visibility: Option<String>,
    /// Optional owning namespace metadata.
    #[serde(default)]
    pub namespace: Option<GitLabRemoteNamespace>,
}

/// GitLab branch or tag returned for a repository's remote reference inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitLabRemoteReference {
    /// Short branch or tag name.
    pub name: String,
    /// Branch or tag.
    pub kind: GitRefKind,
    /// Head commit time for branches; tags do not expose branch activity.
    pub last_activity_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
struct GitLabRepositoryBranch {
    name: String,
    #[serde(default)]
    commit: Option<GitLabBranchCommit>,
}

#[derive(Debug, Deserialize)]
struct GitLabBranchCommit {
    #[serde(default)]
    committed_date: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
struct GitLabRepositoryTag {
    name: String,
}

/// Namespace metadata embedded inside a GitLab project response.
#[derive(Debug, Clone, Deserialize)]
pub struct GitLabRemoteNamespace {
    /// Immutable numeric GitLab namespace ID.
    pub id: i64,
}

/// Allowed states for GitLab Commit Statuses (`POST /api/v4/projects/:id/statuses/:sha`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CommitStatusState {
    /// Scan / pipeline passed.
    Success,
    /// Scan / Security Gate failed.
    Failed,
    /// Scan could not complete cleanly / canceled.
    Canceled,
    /// Pending evaluation.
    Pending,
    /// Running evaluation.
    Running,
}

impl CommitStatusState {
    /// Returns the canonical GitLab API state string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failed => "failed",
            Self::Canceled => "canceled",
            Self::Pending => "pending",
            Self::Running => "running",
        }
    }
}

/// Request payload for `POST /api/v4/projects/:id/statuses/:sha`.
#[derive(Debug, Clone, Serialize)]
pub struct CommitStatusRequest {
    /// Commit status state (`success`, `failed`, `canceled`, ...).
    pub state: CommitStatusState,
    /// Status check context name (always `"ephor"`).
    pub name: String,
    /// Concise status description (truncated to <= 255 characters per GitLab API).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional deep link to `ephor Server` (truncated / omitted if > 255 characters).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_url: Option<String>,
    /// Optional Git ref name (<= 255 characters).
    #[serde(rename = "ref", skip_serializing_if = "Option::is_none")]
    pub ref_name: Option<String>,
    /// Optional GitLab `pipeline_id` ensuring the status attaches to the exact MR pipeline.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pipeline_id: Option<i64>,
}

/// Response returned by GitLab Commit Statuses API.
#[derive(Debug, Clone, Deserialize)]
pub struct CommitStatusResponse {
    /// Commit status ID assigned by GitLab.
    pub id: i64,
    /// Recorded state.
    pub status: String,
    /// Optional attached `pipeline_id`.
    #[serde(default)]
    pub pipeline_id: Option<i64>,
}

/// Response returned by GitLab MR Notes API (`POST` / `PUT /merge_requests/:iid/notes`).
#[derive(Debug, Clone, Deserialize)]
pub struct GitLabNote {
    /// Numeric note identifier persisted in `gitlab_mr_notes` for idempotent updates.
    pub id: i64,
    /// Rendered note body returned by GitLab.
    #[serde(default)]
    pub body: String,
}

#[derive(Debug, Serialize)]
struct NoteBodyPayload<'a> {
    body: &'a str,
}

#[derive(Debug, Deserialize)]
struct GitLabSelfTokenInfo {
    #[serde(default)]
    active: Option<bool>,
    #[serde(default)]
    revoked: Option<bool>,
    #[serde(default)]
    scopes: Vec<String>,
}

/// Authenticated GitLab REST API v4 client backed by [`OutboundHttpClient`].
#[derive(Clone)]
pub struct GitLabClient {
    base_url: String,
    access_token: Zeroizing<String>,
    http: OutboundHttpClient,
    conflict_retry_base_delay: Duration,
}

impl fmt::Debug for GitLabClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitLabClient")
            .field("base_url", &self.base_url)
            .field("access_token", &"[REDACTED]")
            .field("http", &self.http)
            .field("conflict_retry_base_delay", &self.conflict_retry_base_delay)
            .finish()
    }
}

impl GitLabClient {
    /// Creates a new [`GitLabClient`] using a decrypted bot `PRIVATE-TOKEN` and an SSRF-hardened HTTP client.
    pub fn new(
        base_url: impl Into<String>,
        access_token: Zeroizing<String>,
        http: OutboundHttpClient,
    ) -> Result<Self, GitLabClientError> {
        let base = normalize_gitlab_base_url(Some(&base_url.into()));
        http.validate_url(&base)?;
        if access_token.trim().is_empty() {
            return Err(GitLabClientError::InvalidInput(
                "GitLab access token must not be empty".to_string(),
            ));
        }
        // Validate header syntax early without ever exposing token content in error messages.
        HeaderValue::from_str(access_token.trim()).map_err(|_| {
            GitLabClientError::InvalidInput(
                "GitLab access token contains invalid HTTP header characters".to_string(),
            )
        })?;
        Ok(Self {
            base_url: base,
            access_token,
            http,
            conflict_retry_base_delay: DEFAULT_CONFLICT_RETRY_BASE_DELAY,
        })
    }

    /// Overrides the base backoff delay used when retrying HTTP `409 Conflict` Commit Status responses.
    #[must_use]
    pub fn with_conflict_retry_base_delay(mut self, delay: Duration) -> Self {
        self.conflict_retry_base_delay = delay;
        self
    }

    /// Verifies live connectivity, bot token authentication, required `api` scope (when exposed
    /// by GitLab's `/api/v4/personal_access_tokens/self` endpoint), and project listing access.
    pub async fn verify_connection(&self) -> Result<String, String> {
        self.verify_connection_with_options(GitLabAuthKind::ServiceAccount, false)
            .await
    }

    /// Verifies live connectivity, bot token authentication, required scopes (`api`, plus
    /// `read_repository` for `group_token`/`project_token` when `require_server_scan` is enabled),
    /// and project listing access.
    pub async fn verify_connection_with_options(
        &self,
        auth_kind: GitLabAuthKind,
        require_server_scan: bool,
    ) -> Result<String, String> {
        let token_self_url = format!("{}/api/v4/personal_access_tokens/self", self.base_url);
        let token_resp = self
            .send_authenticated(Method::GET, &token_self_url, None)
            .await
            .map_err(|err| format!("Connexion à GitLab impossible : {err}"))?;

        let mut scope_confirmed = false;
        let mut read_repo_confirmed = false;
        let requires_read_repo_scope = require_server_scan
            && matches!(
                auth_kind,
                GitLabAuthKind::GroupToken | GitLabAuthKind::ProjectToken
            );

        match token_resp.status() {
            s if s.is_success() => {
                if let Ok(info) = token_resp.json::<GitLabSelfTokenInfo>().await {
                    if info.revoked == Some(true) || info.active == Some(false) {
                        return Err("Le jeton GitLab est inactif ou révoqué.".to_string());
                    }
                    if !info.scopes.is_empty() {
                        if !info.scopes.iter().any(|sc| sc == "api") {
                            let found = info.scopes.join(", ");
                            return Err(format!(
                                "Scope GitLab « api » manquant sur ce jeton (scopes détectés : {found}). Le scope « api » est requis pour publier les Commit Statuses et les notes de Merge Request."
                            ));
                        }
                        scope_confirmed = true;
                        if requires_read_repo_scope {
                            let has_read_repo = info
                                .scopes
                                .iter()
                                .any(|sc| sc == "read_repository" || sc == "write_repository");
                            if !has_read_repo {
                                let found = info.scopes.join(", ");
                                return Err(format!(
                                    "Scope GitLab « read_repository » manquant sur ce jeton (scopes détectés : {found}). Le scope « read_repository » est requis en plus de « api » pour l’analyse côté serveur sur un Group/Project Access Token."
                                ));
                            }
                            read_repo_confirmed = true;
                        }
                    }
                }
            }
            StatusCode::UNAUTHORIZED => {
                return Err(
                    "Authentification GitLab refusée (HTTP 401) : vérifiez le jeton du bot."
                        .to_string(),
                );
            }
            StatusCode::FORBIDDEN => {
                return Err(
                    "Accès refusé par GitLab (HTTP 403) : vérifiez les permissions du jeton."
                        .to_string(),
                );
            }
            StatusCode::NOT_FOUND => {
                // Older GitLab instances (< 16.0) do not expose /personal_access_tokens/self;
                // fall back to probing /api/v4/projects below.
            }
            other => {
                let err = extract_api_error(token_resp).await;
                return Err(format!(
                    "Erreur API GitLab (HTTP {}) : {err}",
                    other.as_u16()
                ));
            }
        }

        let projects = self
            .list_projects(None, 1, 1)
            .await
            .map_err(|err| format!("Échec de l’accès aux projets GitLab : {err}"))?;

        if !scope_confirmed && require_server_scan {
            if let Some(first_project) = projects.first() {
                read_repo_confirmed = self
                    .probe_git_over_http_read_repository(&first_project.path_with_namespace)
                    .await?;
            }
        }

        if scope_confirmed || read_repo_confirmed {
            let scopes_label = if scope_confirmed && read_repo_confirmed {
                "scopes « api » et « read_repository » confirmés"
            } else if read_repo_confirmed {
                "accès API et lecture Git « read_repository » confirmés par sonde"
            } else {
                "scope « api » confirmé"
            };
            if projects.is_empty() {
                Ok(format!(
                    "Connexion GitLab vérifiée ({scopes_label} ; aucun projet membre trouvé pour ce bot)."
                ))
            } else {
                Ok(format!(
                    "Connexion GitLab vérifiée ({scopes_label} ; accès aux projets confirmé)."
                ))
            }
        } else {
            Ok("Connexion GitLab et accès aux projets vérifiés.".to_string())
        }
    }

    async fn probe_git_over_http_read_repository(
        &self,
        path_with_namespace: &str,
    ) -> Result<bool, String> {
        let clean_path = path_with_namespace.trim_matches('/');
        if clean_path.is_empty() {
            return Ok(false);
        }
        let probe_url = format!(
            "{}/{clean_path}.git/info/refs?service=git-upload-pack",
            self.base_url
        );
        let raw_basic = format!("oauth2:{}", self.access_token.trim());
        let encoded = base64::engine::general_purpose::STANDARD.encode(raw_basic.as_bytes());
        let probe_req = self
            .http
            .request(Method::GET, &probe_url)
            .map_err(|err| format!("URL sonde Git GitLab bloquée : {err}"))?
            .header(reqwest::header::AUTHORIZATION, format!("Basic {encoded}"))
            .build()
            .map_err(|err| format!("Requête sonde Git GitLab invalide : {err}"))?;
        let probe_resp = self
            .http
            .send(probe_req)
            .await
            .map_err(|err| format!("Sonde Git-over-HTTP GitLab impossible : {err}"))?;
        match probe_resp.status() {
            StatusCode::OK => Ok(true),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(
                "Sonde Git-over-HTTP refusée par GitLab : le scope « read_repository » est requis pour l’analyse côté serveur."
                    .to_string(),
            ),
            other => Err(format!(
                "Sonde Git-over-HTTP GitLab en échec (HTTP {}) : vérifiez le scope « read_repository ».",
                other.as_u16()
            )),
        }
    }

    /// Lists GitLab projects accessible to the bot token (`GET /api/v4/projects`).
    pub async fn list_projects(
        &self,
        search: Option<&str>,
        page: u32,
        per_page: u32,
    ) -> Result<Vec<GitLabRemoteProject>, GitLabClientError> {
        let page = page.max(1);
        let per_page = per_page.clamp(1, 100);
        let endpoint = format!("{}/api/v4/projects", self.base_url);
        let mut url = url::Url::parse(&endpoint).map_err(|err| {
            GitLabClientError::InvalidInput(format!("invalid projects URL: {err}"))
        })?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("membership", "true");
            pairs.append_pair("simple", "true");
            pairs.append_pair("order_by", "last_activity_at");
            pairs.append_pair("per_page", &per_page.to_string());
            pairs.append_pair("page", &page.to_string());
            if let Some(q) = search.map(str::trim).filter(|s| !s.is_empty()) {
                pairs.append_pair("search", q);
            }
        }

        let resp = self
            .send_authenticated(Method::GET, url.as_str(), None)
            .await?;
        parse_json_response(resp).await
    }

    /// Fetches authoritative metadata for a single GitLab project (`GET /api/v4/projects/:id`).
    pub async fn get_project(
        &self,
        gitlab_project_id: i64,
    ) -> Result<GitLabRemoteProject, GitLabClientError> {
        let url = format!("{}/api/v4/projects/{gitlab_project_id}", self.base_url);
        let resp = self.send_authenticated(Method::GET, &url, None).await?;
        parse_json_response(resp).await
    }

    /// Lists repository branches and tags, including each branch head commit's activity time.
    pub async fn list_project_references(
        &self,
        gitlab_project_id: i64,
    ) -> Result<Vec<GitLabRemoteReference>, GitLabClientError> {
        let mut references = Vec::new();

        for page in 1..=MAX_GITLAB_REFERENCE_PAGES + 1 {
            let url = format!(
                "{}/api/v4/projects/{gitlab_project_id}/repository/branches?per_page={GITLAB_REFERENCE_PAGE_SIZE}&page={page}",
                self.base_url
            );
            let response = self.send_authenticated(Method::GET, &url, None).await?;
            let branches: Vec<GitLabRepositoryBranch> = parse_json_response(response).await?;
            if page > MAX_GITLAB_REFERENCE_PAGES {
                if branches.is_empty() {
                    break;
                }
                return Err(GitLabClientError::Decode(
                    "GitLab branch listing exceeded the maximum page count".to_string(),
                ));
            }

            let batch_len = branches.len();
            for branch in branches {
                GitReference::new(GitRefKind::Branch, &branch.name).map_err(|_| {
                    GitLabClientError::Decode(
                        "GitLab returned an invalid branch reference".to_string(),
                    )
                })?;
                references.push(GitLabRemoteReference {
                    name: branch.name,
                    kind: GitRefKind::Branch,
                    last_activity_at: branch.commit.and_then(|commit| commit.committed_date),
                });
            }
            if batch_len < GITLAB_REFERENCE_PAGE_SIZE as usize {
                break;
            }
        }

        for page in 1..=MAX_GITLAB_REFERENCE_PAGES + 1 {
            let url = format!(
                "{}/api/v4/projects/{gitlab_project_id}/repository/tags?per_page={GITLAB_REFERENCE_PAGE_SIZE}&page={page}",
                self.base_url
            );
            let response = self.send_authenticated(Method::GET, &url, None).await?;
            let tags: Vec<GitLabRepositoryTag> = parse_json_response(response).await?;
            if page > MAX_GITLAB_REFERENCE_PAGES {
                if tags.is_empty() {
                    break;
                }
                return Err(GitLabClientError::Decode(
                    "GitLab tag listing exceeded the maximum page count".to_string(),
                ));
            }

            let batch_len = tags.len();
            for tag in tags {
                GitReference::new(GitRefKind::Tag, &tag.name).map_err(|_| {
                    GitLabClientError::Decode(
                        "GitLab returned an invalid tag reference".to_string(),
                    )
                })?;
                references.push(GitLabRemoteReference {
                    name: tag.name,
                    kind: GitRefKind::Tag,
                    last_activity_at: None,
                });
            }
            if batch_len < GITLAB_REFERENCE_PAGE_SIZE as usize {
                break;
            }
        }

        Ok(references)
    }

    /// Publishes a GitLab Commit Status (`POST /api/v4/projects/:id/statuses/:sha`) with automatic
    /// exponential retry on HTTP `409 Conflict` (concurrent status transition race) and `429`.
    pub async fn post_commit_status(
        &self,
        gitlab_project_id: i64,
        sha: &str,
        req: &CommitStatusRequest,
    ) -> Result<CommitStatusResponse, GitLabClientError> {
        let sha_trimmed = sha.trim();
        if sha_trimmed.is_empty()
            || !sha_trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(GitLabClientError::InvalidInput(
                "commit SHA contains invalid characters".to_string(),
            ));
        }

        let sanitized_req = CommitStatusRequest {
            state: req.state,
            name: truncate_gitlab_field(&req.name, GITLAB_STATUS_FIELD_MAX_CHARS),
            description: req
                .description
                .as_deref()
                .map(|d| truncate_gitlab_field(d, GITLAB_STATUS_FIELD_MAX_CHARS)),
            target_url: req
                .target_url
                .as_deref()
                .filter(|u| u.chars().count() <= GITLAB_STATUS_FIELD_MAX_CHARS)
                .map(str::to_string),
            ref_name: req
                .ref_name
                .as_deref()
                .map(|r| truncate_gitlab_field(r, GITLAB_STATUS_FIELD_MAX_CHARS)),
            pipeline_id: req.pipeline_id,
        };

        let body_bytes = serde_json::to_vec(&sanitized_req)
            .map_err(|err| GitLabClientError::InvalidInput(err.to_string()))?;
        let url = format!(
            "{}/api/v4/projects/{gitlab_project_id}/statuses/{sha_trimmed}",
            self.base_url
        );

        let mut attempt = 0usize;
        loop {
            let resp = self
                .send_authenticated(Method::POST, &url, Some(body_bytes.clone()))
                .await?;
            let status = resp.status();

            if status.is_success() {
                return parse_json_response(resp).await;
            }

            let is_retryable =
                status == StatusCode::CONFLICT || status == StatusCode::TOO_MANY_REQUESTS;
            if is_retryable && attempt < COMMIT_STATUS_MAX_CONFLICT_RETRIES {
                let retry_after = resp
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .map(Duration::from_secs);
                let exponent = u32::try_from(attempt).unwrap_or(4).min(6);
                let backoff = retry_after.unwrap_or_else(|| {
                    self.conflict_retry_base_delay
                        .saturating_mul(1u32 << exponent)
                });
                attempt += 1;
                tracing::info!(
                    gitlab_project_id,
                    sha = sha_trimmed,
                    status = status.as_u16(),
                    attempt,
                    backoff_ms = backoff.as_millis(),
                    "retrying GitLab Commit Status update after retryable status"
                );
                tokio::time::sleep(backoff).await;
                continue;
            }

            return Err(extract_api_error(resp).await);
        }
    }

    /// Creates a new Merge Request note (`POST /api/v4/projects/:id/merge_requests/:iid/notes`).
    pub async fn create_mr_note(
        &self,
        gitlab_project_id: i64,
        mr_iid: i32,
        body: &str,
    ) -> Result<GitLabNote, GitLabClientError> {
        let url = format!(
            "{}/api/v4/projects/{gitlab_project_id}/merge_requests/{mr_iid}/notes",
            self.base_url
        );
        let payload = serde_json::to_vec(&NoteBodyPayload { body })
            .map_err(|err| GitLabClientError::InvalidInput(err.to_string()))?;
        let resp = self
            .send_authenticated(Method::POST, &url, Some(payload))
            .await?;
        parse_json_response(resp).await
    }

    /// Updates an existing Merge Request note (`PUT /api/v4/projects/:id/merge_requests/:iid/notes/:note_id`).
    pub async fn update_mr_note(
        &self,
        gitlab_project_id: i64,
        mr_iid: i32,
        note_id: i64,
        body: &str,
    ) -> Result<GitLabNote, GitLabClientError> {
        let url = format!(
            "{}/api/v4/projects/{gitlab_project_id}/merge_requests/{mr_iid}/notes/{note_id}",
            self.base_url
        );
        let payload = serde_json::to_vec(&NoteBodyPayload { body })
            .map_err(|err| GitLabClientError::InvalidInput(err.to_string()))?;
        let resp = self
            .send_authenticated(Method::PUT, &url, Some(payload))
            .await?;
        parse_json_response(resp).await
    }

    async fn send_authenticated(
        &self,
        method: Method,
        url: &str,
        json_body: Option<Vec<u8>>,
    ) -> Result<reqwest::Response, GitLabClientError> {
        let token_header = HeaderValue::from_str(self.access_token.trim()).map_err(|_| {
            GitLabClientError::InvalidInput(
                "GitLab access token contains invalid HTTP header characters".to_string(),
            )
        })?;

        let mut builder = self
            .http
            .request(method, url)?
            .header("PRIVATE-TOKEN", token_header)
            .header(ACCEPT, "application/json");

        if let Some(body) = json_body {
            builder = builder.header(CONTENT_TYPE, "application/json").body(body);
        }

        let resp = self.http.execute(builder).await?;
        Ok(resp)
    }
}

async fn parse_json_response<T: for<'de> Deserialize<'de>>(
    resp: reqwest::Response,
) -> Result<T, GitLabClientError> {
    if !resp.status().is_success() {
        return Err(extract_api_error(resp).await);
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|err| GitLabClientError::Decode(err.to_string()))?;
    serde_json::from_slice(&bytes).map_err(|err| GitLabClientError::Decode(err.to_string()))
}

async fn extract_api_error(resp: reqwest::Response) -> GitLabClientError {
    let status = resp.status();
    let snippet = resp
        .text()
        .await
        .unwrap_or_default()
        .chars()
        .take(512)
        .collect::<String>();
    GitLabClientError::ApiStatus {
        status,
        message: if snippet.trim().is_empty() {
            status
                .canonical_reason()
                .unwrap_or("unknown error")
                .to_string()
        } else {
            snippet
        },
    }
}

fn truncate_gitlab_field(input: &str, max_chars: usize) -> String {
    let mut iter = input.chars();
    let collected: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_some() && max_chars > 3 {
        let prefix: String = collected.chars().take(max_chars - 3).collect();
        format!("{prefix}...")
    } else {
        collected
    }
}
