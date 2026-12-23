//! GitHub App RS256 JWT generation, Installation Access Token caching, and REST API client
//! routed exclusively through [`OutboundHttpClient`] (SSRF-hardened + custom CA PEM).

use std::collections::HashMap;
use std::fmt;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use reqwest::header::{ACCEPT, AUTHORIZATION, RETRY_AFTER};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::RwLock;
use url::Url;
use utoipa::ToSchema;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::git_refs::{GitRefKind, GitReference};
use crate::net::{OutboundHttpClient, OutboundHttpError};

/// Canonical REST API base URL for `github.com`.
pub const DEFAULT_GITHUB_API_BASE_URL: &str = "https://api.github.com";

/// Canonical Actions OIDC issuer URL for `github.com`.
pub const DEFAULT_GITHUB_OIDC_ISSUER_URL: &str = "https://token.actions.githubusercontent.com";

/// GitHub REST API version header sent on all requests (`github.com` and GHES).
pub const GITHUB_API_VERSION: &str = "2022-11-28";

/// Hard GitHub Check Runs API limit of annotations accepted per `POST`/`PATCH` call.
pub const GITHUB_MAX_ANNOTATIONS_PER_REQUEST: usize = 50;

/// Default maximum inline Check Run annotations published per PR scan.
pub const DEFAULT_MAX_PR_ANNOTATIONS: usize = 100;

/// Seconds backdated on App JWT `iat` per GitHub recommendation to absorb clock drift.
pub const APP_JWT_IAT_BACKDATE_SECS: i64 = 60;

/// App JWT expiration window in seconds (9 minutes, safely below GitHub's 10-minute max).
pub const APP_JWT_EXP_SECS: i64 = 540;

/// Early refresh margin before cached Installation Access Token expiration (2 minutes).
pub const IAT_EARLY_REFRESH_SECS: i64 = 120;

/// Safety cap on repository pagination pages (`50 * 100 = 5,000` repositories).
const MAX_REPO_LIST_PAGES: usize = 50;

/// Errors produced by GitHub App authentication or REST API requests.
#[derive(Debug, Error)]
pub enum GitHubClientError {
    /// Supplied RSA private key PEM is invalid or unsupported.
    #[error("invalid GitHub App RSA private key PEM: {0}")]
    InvalidPrivateKey(String),

    /// Signing the RS256 App JWT failed.
    #[error("failed to sign GitHub App RS256 JWT: {0}")]
    JwtSign(String),

    /// Underlying SSRF-hardened outbound HTTP call failed.
    #[error(transparent)]
    Http(#[from] OutboundHttpError),

    /// GitHub API returned a non-2xx HTTP status code.
    #[error("GitHub API returned HTTP {status}: {message}")]
    ApiStatus {
        /// HTTP status code returned by GitHub / GHES.
        status: u16,
        /// Safe, truncated error message.
        message: String,
        /// Optional `Retry-After` hint in seconds when rate-limited.
        retry_after_secs: Option<u64>,
    },

    /// GitHub API returned an unexpected or malformed JSON body.
    #[error("invalid GitHub API response: {0}")]
    InvalidResponse(String),
}

impl GitHubClientError {
    /// Returns `true` when the GitHub API returned `401 Unauthorized` (e.g. expired IAT).
    pub const fn is_unauthorized(&self) -> bool {
        matches!(self, Self::ApiStatus { status: 401, .. })
    }

    /// Returns `true` when the GitHub API returned `404 Not Found`.
    pub const fn is_not_found(&self) -> bool {
        matches!(self, Self::ApiStatus { status: 404, .. })
    }
}

#[derive(Debug, Serialize)]
struct AppJwtClaims {
    iat: i64,
    exp: i64,
    iss: String,
}

/// Validates that `pem_bytes` is a parseable PKCS#1 or PKCS#8 RSA private key PEM.
pub fn validate_rsa_private_key_pem(pem_bytes: &[u8]) -> Result<(), GitHubClientError> {
    EncodingKey::from_rsa_pem(pem_bytes)
        .map(|_| ())
        .map_err(|err| GitHubClientError::InvalidPrivateKey(err.to_string()))
}

/// Generates a short-lived `RS256` GitHub App JWT (`iat = now - 60s`, `exp = now + 9min`).
///
/// `issuer` should be the GitHub App's `client_id` (preferred by GitHub) or numeric `app_id`.
pub fn generate_app_jwt(
    issuer: &str,
    private_key_pem: &[u8],
    now: DateTime<Utc>,
) -> Result<String, GitHubClientError> {
    let issuer = issuer.trim();
    if issuer.is_empty() {
        return Err(GitHubClientError::JwtSign(
            "GitHub App JWT issuer must not be empty".to_string(),
        ));
    }

    let encoding_key = EncodingKey::from_rsa_pem(private_key_pem)
        .map_err(|err| GitHubClientError::InvalidPrivateKey(err.to_string()))?;

    let claims = AppJwtClaims {
        iat: now.timestamp() - APP_JWT_IAT_BACKDATE_SECS,
        exp: now.timestamp() + APP_JWT_EXP_SECS,
        iss: issuer.to_string(),
    };

    jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &encoding_key)
        .map_err(|err| GitHubClientError::JwtSign(err.to_string()))
}

/// Exchanged GitHub App Installation Access Token (supports arbitrary-length tokens such as
/// stateless `ghs_APPID_JWT` tokens — never assumes a fixed 40-character length).
#[derive(Clone)]
pub struct InstallationAccessToken {
    /// Raw installation token zeroized on drop.
    pub token: Zeroizing<String>,
    /// Token expiration timestamp (UTC).
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for InstallationAccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallationAccessToken")
            .field("token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// In-memory cache of Installation Access Tokens keyed by `github_installations.id` with early refresh.
#[derive(Default)]
pub struct IatCache {
    entries: RwLock<HashMap<Uuid, InstallationAccessToken>>,
}

impl fmt::Debug for IatCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IatCache").finish_non_exhaustive()
    }
}

impl IatCache {
    /// Creates an empty [`IatCache`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a cached token if it remains valid beyond the early-refresh margin.
    pub async fn get_valid(&self, installation_uuid: Uuid) -> Option<Zeroizing<String>> {
        let guard = self.entries.read().await;
        let entry = guard.get(&installation_uuid)?;
        let refresh_cutoff = Utc::now() + ChronoDuration::seconds(IAT_EARLY_REFRESH_SECS);
        if entry.expires_at > refresh_cutoff {
            Some(entry.token.clone())
        } else {
            None
        }
    }

    /// Inserts or replaces a cached Installation Access Token.
    pub async fn insert(&self, installation_uuid: Uuid, token: InstallationAccessToken) {
        let mut guard = self.entries.write().await;
        guard.insert(installation_uuid, token);
    }

    /// Evicts any cached token for `installation_uuid` (e.g. after key rotation or 401).
    pub async fn invalidate(&self, installation_uuid: Uuid) {
        let mut guard = self.entries.write().await;
        guard.remove(&installation_uuid);
    }
}

/// GitHub repository owner metadata returned by `/installation/repositories`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct GitHubRepoOwner {
    /// Immutable numeric GitHub owner/organization ID.
    pub id: i64,
    /// Owner login (`octocat` or organization slug).
    pub login: String,
}

/// GitHub repository metadata returned by `GET /installation/repositories`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct GitHubRepository {
    /// Immutable numeric GitHub `repository_id`.
    pub id: i64,
    /// Short repository name.
    pub name: String,
    /// Full repository name (`owner/repo`).
    pub full_name: String,
    /// Repository owner metadata.
    pub owner: GitHubRepoOwner,
    /// Default Git branch name (e.g. `main`).
    #[serde(default = "default_branch_name")]
    pub default_branch: String,
    /// Whether the repository is private.
    #[serde(default)]
    pub private: bool,
    /// Browser URL to the repository on GitHub / GHES.
    #[serde(default)]
    pub html_url: Option<String>,
}

/// GitHub branch or tag returned for a repository's remote reference inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubRemoteReference {
    /// Short branch or tag name.
    pub name: String,
    /// Branch or tag.
    pub kind: GitRefKind,
    /// Head commit time for branches; tags do not expose branch activity.
    pub last_activity_at: Option<DateTime<Utc>>,
}

fn default_branch_name() -> String {
    "main".to_string()
}

/// Single inline annotation attached to a GitHub Check Run (`max 50` per API call).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckRunAnnotation {
    /// Repository-relative file path.
    pub path: String,
    /// 1-based start line.
    pub start_line: i32,
    /// 1-based end line (`>= start_line`).
    pub end_line: i32,
    /// Optional 1-based start column (ONLY valid when `start_line == end_line`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_column: Option<i32>,
    /// Optional 1-based end column (ONLY valid when `start_line == end_line`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_column: Option<i32>,
    /// Annotation level (`notice`, `warning`, or `failure`).
    pub annotation_level: String,
    /// Human-readable message (scrubbed, max 64 KB).
    pub message: String,
    /// Optional concise title (scrubbed, max 255 chars).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

/// Check Run `output` object carrying summary markdown and up to 50 annotations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckRunOutput {
    /// Concise output heading.
    pub title: String,
    /// Markdown summary (max 65,535 chars).
    pub summary: String,
    /// Optional extended markdown details (max 65,535 chars).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Batch of up to 50 inline annotations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub annotations: Vec<CheckRunAnnotation>,
}

/// Request payload for `POST /repos/{owner}/{repo}/check-runs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CreateCheckRunRequest {
    /// Check Run display name (e.g. `"ephor Security"`).
    pub name: String,
    /// Commit SHA on which the Check Run is published.
    pub head_sha: String,
    /// Execution status (`"completed"`).
    pub status: String,
    /// Security Gate conclusion (`"success"`, `"failure"`, or `"neutral"`).
    pub conclusion: String,
    /// Optional deep link to `ephor Server` UI.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details_url: Option<String>,
    /// External identifier linking back to the `ScanRun` UUID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    /// Output summary and first batch (<= 50) of inline annotations.
    pub output: CheckRunOutput,
}

/// Request payload for `PATCH /repos/{owner}/{repo}/check-runs/{check_run_id}` (annotation pagination).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpdateCheckRunRequest {
    /// Output carrying the next batch (<= 50) of inline annotations to append.
    pub output: CheckRunOutput,
}

/// Minimal response returned by GitHub Check Run creation/update.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CheckRunResponse {
    /// Numeric GitHub Check Run ID.
    pub id: i64,
    /// Optional browser URL to the Check Run.
    #[serde(default)]
    pub html_url: Option<String>,
}

/// Minimal response returned by GitHub Issue/PR Comment endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GitHubIssueComment {
    /// Numeric GitHub comment ID.
    pub id: i64,
    /// Markdown comment body.
    #[serde(default)]
    pub body: Option<String>,
    /// Optional browser URL to the comment.
    #[serde(default)]
    pub html_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AccessTokenApiResponse {
    token: String,
    #[serde(default)]
    expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    permissions: Option<HashMap<String, String>>,
}

#[derive(Debug, Deserialize)]
struct InstallationReposPage {
    #[serde(default)]
    total_count: Option<usize>,
    #[serde(default)]
    repositories: Vec<GitHubRepository>,
}

#[derive(Debug, Serialize)]
struct GitHubRefsQuery<'a> {
    query: &'static str,
    variables: GitHubRefsVariables<'a>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct GitHubRefsVariables<'a> {
    owner: &'a str,
    name: &'a str,
    ref_prefix: &'a str,
    first: usize,
    after: Option<&'a str>,
}

#[derive(Debug, Deserialize)]
struct GitHubRefsQueryResponse {
    data: Option<GitHubRefsQueryData>,
    #[serde(default)]
    errors: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct GitHubRefsQueryData {
    repository: Option<GitHubRefsRepository>,
}

#[derive(Debug, Deserialize)]
struct GitHubRefsRepository {
    refs: GitHubRefsPage,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GitHubRefsPage {
    nodes: Vec<GitHubRefNode>,
    page_info: GitHubPageInfo,
}

#[derive(Debug, Deserialize)]
struct GitHubRefNode {
    name: String,
    #[serde(default)]
    target: Option<GitHubRefTarget>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GitHubRefTarget {
    #[serde(default)]
    committed_date: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GitHubPageInfo {
    has_next_page: bool,
    end_cursor: Option<String>,
}

#[derive(Debug, Serialize)]
struct IssueCommentPayload<'a> {
    body: &'a str,
}

const GITHUB_REFS_PER_PAGE: usize = 100;
const GITHUB_REFS_QUERY: &str = r"
query($owner: String!, $name: String!, $refPrefix: String!, $first: Int!, $after: String) {
  repository(owner: $owner, name: $name) {
    refs(
      refPrefix: $refPrefix,
      first: $first,
      after: $after,
      orderBy: { field: ALPHABETICAL, direction: ASC }
    ) {
      nodes {
        name
        target {
          ... on Commit {
            committedDate
          }
        }
      }
      pageInfo {
        endCursor
        hasNextPage
      }
    }
  }
}";

/// REST and GraphQL API client for `github.com`, GHE.com, and GHES backed by [`OutboundHttpClient`].
#[derive(Debug, Clone)]
pub struct GitHubApiClient {
    api_base_url: String,
    http: OutboundHttpClient,
}

impl GitHubApiClient {
    /// Constructs a [`GitHubApiClient`] targeting `api_base_url` via an SSRF-hardened [`OutboundHttpClient`].
    pub fn new(api_base_url: &str, http: OutboundHttpClient) -> Self {
        Self {
            api_base_url: api_base_url.trim().trim_end_matches('/').to_string(),
            http,
        }
    }

    /// Verifies live connectivity, RS256 App JWT exchange, required GitHub App permissions
    /// (`checks:write`, `pull_requests:write`), and repository listing access.
    pub async fn verify_installation(
        &self,
        issuer: &str,
        installation_id: i64,
        private_key_pem: &[u8],
    ) -> Result<String, String> {
        self.verify_installation_with_options(issuer, installation_id, private_key_pem, false)
            .await
    }

    /// Verifies live connectivity, RS256 App JWT exchange, required GitHub App permissions
    /// (`checks:write`, `pull_requests:write`, plus `contents:read` when `require_server_scan`
    /// is enabled), and repository listing access.
    pub async fn verify_installation_with_options(
        &self,
        issuer: &str,
        installation_id: i64,
        private_key_pem: &[u8],
        require_server_scan: bool,
    ) -> Result<String, String> {
        let app_jwt = generate_app_jwt(issuer, private_key_pem, Utc::now())
            .map_err(|err| format!("Impossible de signer le JWT GitHub App : {err}"))?;

        let url = format!(
            "{}/app/installations/{installation_id}/access_tokens",
            self.api_base_url
        );
        let builder = self
            .http
            .request(Method::POST, &url)
            .map_err(|err| format!("URL API GitHub bloquée : {err}"))?
            .header(ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .header(AUTHORIZATION, format!("Bearer {app_jwt}"));

        let parsed: AccessTokenApiResponse = self.send_json(builder).await.map_err(|err| match err {
            GitHubClientError::ApiStatus { status: 401, .. } => {
                "Authentification GitHub App refusée (HTTP 401) : vérifiez App ID / Client ID et la clé privée RSA.".to_string()
            }
            GitHubClientError::ApiStatus { status: 404, .. } => {
                format!("Installation GitHub #{installation_id} introuvable (HTTP 404) : vérifiez Installation ID et l’URL de l’API.")
            }
            other => format!("Échec de l’échange de jeton GitHub App : {other}"),
        })?;

        let token = parsed.token.trim();
        if token.is_empty() {
            return Err("Réponse GitHub invalide : jeton d’installation vide.".to_string());
        }

        let mut contents_read_confirmed = false;
        if let Some(perms) = parsed.permissions.as_ref() {
            let has_checks = perms
                .get("checks")
                .is_some_and(|v| v.eq_ignore_ascii_case("write"));
            let has_prs = perms
                .get("pull_requests")
                .is_some_and(|v| v.eq_ignore_ascii_case("write"));
            let has_contents = perms
                .get("contents")
                .is_some_and(|v| v.eq_ignore_ascii_case("read") || v.eq_ignore_ascii_case("write"));

            let mut missing = Vec::new();
            if !has_checks {
                missing.push("checks:write");
            }
            if !has_prs {
                missing.push("pull_requests:write");
            }
            if require_server_scan {
                if has_contents {
                    contents_read_confirmed = true;
                } else {
                    missing.push("contents:read");
                }
            }
            if !missing.is_empty() {
                return Err(format!(
                    "Permissions GitHub App insuffisantes : {} requis.",
                    missing.join(", ")
                ));
            }
        } else if require_server_scan {
            return Err(
                "Permissions GitHub App non retournées : la permission « contents:read » est requise pour l’analyse côté serveur."
                    .to_string(),
            );
        }

        let probe_url = format!(
            "{}/installation/repositories?per_page=1&page=1",
            self.api_base_url
        );
        let probe_req = self
            .http
            .request(Method::GET, &probe_url)
            .map_err(|err| format!("URL API GitHub bloquée : {err}"))?
            .header(ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .header(AUTHORIZATION, format!("Bearer {token}"));

        let page: InstallationReposPage = self
            .send_json(probe_req)
            .await
            .map_err(|err| format!("Échec de l’accès aux dépôts GitHub : {err}"))?;

        let count = page.total_count.unwrap_or(page.repositories.len());
        if contents_read_confirmed {
            Ok(format!(
                "Connexion GitHub App vérifiée (contents:read confirmé ; {count} dépôt(s) accessible(s))."
            ))
        } else {
            Ok(format!(
                "Connexion GitHub App vérifiée ({count} dépôt(s) accessible(s))."
            ))
        }
    }

    /// Exchanges a short-lived `RS256` App JWT for an Installation Access Token.
    pub async fn exchange_installation_token(
        &self,
        installation_id: i64,
        app_jwt: &str,
    ) -> Result<InstallationAccessToken, GitHubClientError> {
        let url = format!(
            "{}/app/installations/{installation_id}/access_tokens",
            self.api_base_url
        );
        let builder = self
            .http
            .request(Method::POST, &url)?
            .header(ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .header(AUTHORIZATION, format!("Bearer {app_jwt}"));

        let parsed: AccessTokenApiResponse = self.send_json(builder).await?;
        let token = parsed.token.trim().to_string();
        if token.is_empty() {
            return Err(GitHubClientError::InvalidResponse(
                "GitHub access_tokens response contained an empty token".to_string(),
            ));
        }

        let expires_at = parsed
            .expires_at
            .unwrap_or_else(|| Utc::now() + ChronoDuration::hours(1));

        Ok(InstallationAccessToken {
            token: Zeroizing::new(token),
            expires_at,
        })
    }

    /// Lists all repositories accessible to the installation (`GET /installation/repositories`).
    pub async fn list_installation_repositories(
        &self,
        iat: &str,
    ) -> Result<Vec<GitHubRepository>, GitHubClientError> {
        let mut all = Vec::new();
        for page in 1..=MAX_REPO_LIST_PAGES {
            let url = format!(
                "{}/installation/repositories?per_page=100&page={page}",
                self.api_base_url
            );
            let builder = self
                .http
                .request(Method::GET, &url)?
                .header(ACCEPT, "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .header(AUTHORIZATION, format!("Bearer {iat}"));

            let batch: InstallationReposPage = self.send_json(builder).await?;
            let batch_len = batch.repositories.len();
            all.extend(batch.repositories);

            if batch_len < 100 {
                break;
            }
            if let Some(total) = batch.total_count {
                if all.len() >= total {
                    break;
                }
            }
        }
        Ok(all)
    }

    /// Lists repository branches and tags, including each branch head commit's activity time.
    pub async fn list_repository_references(
        &self,
        iat: &str,
        owner: &str,
        repository: &str,
    ) -> Result<Vec<GitHubRemoteReference>, GitHubClientError> {
        let endpoint = self.graphql_endpoint()?;
        let mut references = self
            .list_references_by_prefix(
                &endpoint,
                iat,
                owner,
                repository,
                "refs/heads/",
                GitRefKind::Branch,
            )
            .await?;
        references.extend(
            self.list_references_by_prefix(
                &endpoint,
                iat,
                owner,
                repository,
                "refs/tags/",
                GitRefKind::Tag,
            )
            .await?,
        );
        Ok(references)
    }

    async fn list_references_by_prefix(
        &self,
        endpoint: &str,
        iat: &str,
        owner: &str,
        repository: &str,
        ref_prefix: &str,
        kind: GitRefKind,
    ) -> Result<Vec<GitHubRemoteReference>, GitHubClientError> {
        let mut references = Vec::new();
        let mut after = None;

        for _ in 0..MAX_REPO_LIST_PAGES {
            let request = GitHubRefsQuery {
                query: GITHUB_REFS_QUERY,
                variables: GitHubRefsVariables {
                    owner,
                    name: repository,
                    ref_prefix,
                    first: GITHUB_REFS_PER_PAGE,
                    after: after.as_deref(),
                },
            };
            let builder = self
                .http
                .request(Method::POST, endpoint)?
                .header(ACCEPT, "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .header(AUTHORIZATION, format!("Bearer {iat}"))
                .json(&request);
            let response: GitHubRefsQueryResponse = self.send_json(builder).await?;
            if !response.errors.is_empty() {
                return Err(GitHubClientError::InvalidResponse(
                    "GitHub GraphQL reference query returned errors".to_string(),
                ));
            }

            let page = response
                .data
                .and_then(|data| data.repository)
                .map(|repository| repository.refs)
                .ok_or_else(|| {
                    GitHubClientError::InvalidResponse(
                        "GitHub GraphQL response omitted repository references".to_string(),
                    )
                })?;
            let has_next_page = page.page_info.has_next_page;
            let end_cursor = page.page_info.end_cursor;

            for node in page.nodes {
                GitReference::new(kind, &node.name).map_err(|_| {
                    GitHubClientError::InvalidResponse(
                        "GitHub returned an invalid repository reference".to_string(),
                    )
                })?;
                references.push(GitHubRemoteReference {
                    name: node.name,
                    kind,
                    last_activity_at: if kind == GitRefKind::Branch {
                        node.target.and_then(|target| target.committed_date)
                    } else {
                        None
                    },
                });
            }

            if !has_next_page {
                return Ok(references);
            }
            after = Some(end_cursor.ok_or_else(|| {
                GitHubClientError::InvalidResponse(
                    "GitHub GraphQL pagination omitted its cursor".to_string(),
                )
            })?);
        }

        Err(GitHubClientError::InvalidResponse(
            "GitHub reference listing exceeded the maximum page count".to_string(),
        ))
    }

    fn graphql_endpoint(&self) -> Result<String, GitHubClientError> {
        let mut endpoint = Url::parse(&self.api_base_url).map_err(|err| {
            GitHubClientError::InvalidResponse(format!("invalid GitHub API base URL: {err}"))
        })?;
        let path = endpoint.path().trim_end_matches('/');
        let graphql_path = path.strip_suffix("/api/v3").map_or_else(
            || format!("{path}/graphql"),
            |prefix| format!("{prefix}/api/graphql"),
        );
        endpoint.set_path(&graphql_path);
        endpoint.set_query(None);
        endpoint.set_fragment(None);
        Ok(endpoint.to_string())
    }

    /// Creates a new GitHub Check Run (`POST /repos/{owner}/{repo}/check-runs`).
    pub async fn create_check_run(
        &self,
        iat: &str,
        owner: &str,
        repo: &str,
        payload: &CreateCheckRunRequest,
    ) -> Result<CheckRunResponse, GitHubClientError> {
        let url = format!("{}/repos/{owner}/{repo}/check-runs", self.api_base_url);
        let builder = self
            .http
            .request(Method::POST, &url)?
            .header(ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .header(AUTHORIZATION, format!("Bearer {iat}"))
            .json(payload);

        self.send_json(builder).await
    }

    /// Updates an existing GitHub Check Run (`PATCH /repos/{owner}/{repo}/check-runs/{id}`),
    /// appending an additional batch of up to 50 inline annotations.
    pub async fn update_check_run(
        &self,
        iat: &str,
        owner: &str,
        repo: &str,
        check_run_id: i64,
        payload: &UpdateCheckRunRequest,
    ) -> Result<CheckRunResponse, GitHubClientError> {
        let url = format!(
            "{}/repos/{owner}/{repo}/check-runs/{check_run_id}",
            self.api_base_url
        );
        let builder = self
            .http
            .request(Method::PATCH, &url)?
            .header(ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .header(AUTHORIZATION, format!("Bearer {iat}"))
            .json(payload);

        self.send_json(builder).await
    }

    /// Lists comments on a PR (`GET /repos/{owner}/{repo}/issues/{pr_number}/comments`).
    pub async fn list_issue_comments(
        &self,
        iat: &str,
        owner: &str,
        repo: &str,
        pr_number: i32,
    ) -> Result<Vec<GitHubIssueComment>, GitHubClientError> {
        let url = format!(
            "{}/repos/{owner}/{repo}/issues/{pr_number}/comments?per_page=100",
            self.api_base_url
        );
        let builder = self
            .http
            .request(Method::GET, &url)?
            .header(ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .header(AUTHORIZATION, format!("Bearer {iat}"));

        self.send_json(builder).await
    }

    /// Creates a new PR summary comment (`POST /repos/{owner}/{repo}/issues/{pr_number}/comments`).
    pub async fn create_issue_comment(
        &self,
        iat: &str,
        owner: &str,
        repo: &str,
        pr_number: i32,
        body: &str,
    ) -> Result<GitHubIssueComment, GitHubClientError> {
        let url = format!(
            "{}/repos/{owner}/{repo}/issues/{pr_number}/comments",
            self.api_base_url
        );
        let builder = self
            .http
            .request(Method::POST, &url)?
            .header(ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .header(AUTHORIZATION, format!("Bearer {iat}"))
            .json(&IssueCommentPayload { body });

        self.send_json(builder).await
    }

    /// Updates an existing PR comment idempotently (`PATCH /repos/{owner}/{repo}/issues/comments/{id}`).
    pub async fn update_issue_comment(
        &self,
        iat: &str,
        owner: &str,
        repo: &str,
        comment_id: i64,
        body: &str,
    ) -> Result<GitHubIssueComment, GitHubClientError> {
        let url = format!(
            "{}/repos/{owner}/{repo}/issues/comments/{comment_id}",
            self.api_base_url
        );
        let builder = self
            .http
            .request(Method::PATCH, &url)?
            .header(ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .header(AUTHORIZATION, format!("Bearer {iat}"))
            .json(&IssueCommentPayload { body });

        self.send_json(builder).await
    }

    async fn send_json<T: serde::de::DeserializeOwned>(
        &self,
        builder: reqwest::RequestBuilder,
    ) -> Result<T, GitHubClientError> {
        let response = self.http.execute(builder).await?;
        let status = response.status();
        let retry_after_secs = parse_retry_after(&response);

        if !status.is_success() {
            let body_text = response.text().await.unwrap_or_default();
            let message = extract_safe_api_error_message(status, &body_text);
            return Err(GitHubClientError::ApiStatus {
                status: status.as_u16(),
                message,
                retry_after_secs,
            });
        }

        response
            .json::<T>()
            .await
            .map_err(|err| GitHubClientError::InvalidResponse(err.to_string()))
    }
}

fn parse_retry_after(response: &reqwest::Response) -> Option<u64> {
    if let Some(secs) = response
        .headers()
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        return Some(secs);
    }

    let remaining = response
        .headers()
        .get("x-ratelimit-remaining")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());

    if remaining == Some(0) {
        if let Some(reset_epoch) = response
            .headers()
            .get("x-ratelimit-reset")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<i64>().ok())
        {
            let diff = reset_epoch.saturating_sub(Utc::now().timestamp());
            if diff > 0 {
                return u64::try_from(diff).ok();
            }
        }
    }
    None
}

fn extract_safe_api_error_message(status: StatusCode, raw_body: &str) -> String {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_body) {
        if let Some(msg) = val.get("message").and_then(serde_json::Value::as_str) {
            let truncated: String = msg.chars().take(256).collect();
            if !truncated.trim().is_empty() {
                return truncated;
            }
        }
    }
    status
        .canonical_reason()
        .unwrap_or("unexpected status")
        .to_string()
}

/// Splits a `"owner/repo"` full name into `(owner, repo)`.
pub fn split_repo_full_name(full_name: &str) -> Option<(&str, &str)> {
    let trimmed = full_name.trim().trim_matches('/');
    let (owner, repo) = trimmed.split_once('/')?;
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return None;
    }
    Some((owner, repo))
}
