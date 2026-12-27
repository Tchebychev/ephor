//! Public-cloud repository identity and URL normalization.

use chrono::Utc;
use reqwest::header::{ACCEPT, AUTHORIZATION, ETAG, IF_NONE_MATCH, LAST_MODIFIED};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;
use utoipa::ToSchema;

use crate::git_refs::{GitRefKind, GitReference};
use crate::integrations::git_smart_http::{
    GitSmartHttpClient, GitSmartHttpError, GitSmartHttpInventory, GitSmartHttpProtocol,
};
use crate::integrations::github::client::GITHUB_API_VERSION;
use crate::integrations::rate_limit::{
    is_rate_limited_response, parse_rate_limit_headers, RateLimitHeaders,
};
use crate::integrations::RemoteGitReference;
use crate::net::OutboundHttpClient;

const MAX_SCM_API_RESPONSE_BYTES: usize = 1024 * 1024;
const GITHUB_API_BASE_URL: &str = "https://api.github.com";
const GITLAB_API_BASE_URL: &str = "https://gitlab.com/api/v4";
pub const SECRET_PURPOSE_PUBLIC_SCM_GITHUB_TOKEN: &str = "public_scm_github_token";
pub const SECRET_PURPOSE_PUBLIC_SCM_GITLAB_TOKEN: &str = "public_scm_gitlab_token";
/// Default per-organization concurrency limit for public repository `ScanJob`s; zero is unlimited.
pub const DEFAULT_MAX_ACTIVE_SCAN_JOBS: i16 = 0;

/// Supported public SCM providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub enum PublicScmProvider {
    /// GitHub.com.
    #[serde(rename = "github")]
    GitHub,
    /// GitLab.com.
    #[serde(rename = "gitlab")]
    GitLab,
}

/// Canonical repository URL accepted by the public SCM import flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicRepositoryUrl {
    /// Public SCM provider.
    pub provider: PublicScmProvider,
    /// Canonical provider host.
    pub host: &'static str,
    /// Repository path without a trailing `.git` suffix.
    pub repo_full_name: String,
    /// Canonical HTTPS clone URL.
    pub clone_url: String,
    /// Canonical browser URL.
    pub web_url: String,
}

/// Input validation failure for a public repository URL.
#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum PublicRepositoryUrlError {
    /// URL syntax, scheme, host, userinfo, query, fragment, or path is unsupported.
    #[error("use a public github.com or gitlab.com repository URL")]
    InvalidUrl,
}

/// Provider API outcome when reading public repository metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicScmApiError {
    /// Provider rate limit or secondary abuse throttle.
    RateLimited {
        /// HTTP status code or 200 for a GraphQL-style rate-limit error.
        status: u16,
        /// Provider-specified minimum delay.
        retry_after_secs: Option<u64>,
        /// Parsed quota headers for shared cooldown state.
        rate_limit: RateLimitHeaders,
    },
    /// The configured credential is missing, invalid, or revoked.
    InvalidCredentials,
    /// The public project could not be found.
    NotFound,
    /// The repository is private or anonymous Git access is disabled.
    NotPublic,
    /// The token lacks a read permission required by the metadata API.
    PermissionDenied,
    /// The provider redirected the request; canonical host/path is required.
    Redirect,
    /// The API returned an invalid shape, ID, or repository path.
    InvalidResponse,
    /// Network, TLS, timeout, or provider 5xx failure.
    Transient,
}

impl std::fmt::Display for PublicScmApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RateLimited { .. } => f.write_str("public SCM provider rate-limited the request"),
            Self::InvalidCredentials => f.write_str("public SCM token is invalid or revoked"),
            Self::NotFound => f.write_str("public repository was not found"),
            Self::NotPublic => f.write_str("repository is not publicly accessible"),
            Self::PermissionDenied => {
                f.write_str("public SCM token lacks the required read permission")
            }
            Self::Redirect => f.write_str("public SCM API redirected the canonical URL"),
            Self::InvalidResponse => {
                f.write_str("public SCM API returned invalid repository metadata")
            }
            Self::Transient => f.write_str("public SCM API is temporarily unavailable"),
        }
    }
}

impl std::error::Error for PublicScmApiError {}

/// Provider metadata required to bind a public `Project` to an immutable repository identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicRepositoryMetadata {
    /// Provider returned repository ID, stored as text for cross-provider compatibility.
    pub external_repo_id: String,
    /// Canonical repository path returned by the provider.
    pub repo_full_name: String,
    /// Default branch, absent for an empty repository.
    pub default_branch: Option<String>,
    /// Canonical browser URL derived from the validated input URL.
    pub web_url: String,
    /// Provider quota headers.
    pub rate_limit: RateLimitHeaders,
    /// `ETag` returned by the metadata endpoint, if any.
    pub etag: Option<String>,
    /// Last-Modified validator returned by the metadata endpoint, if any.
    pub last_modified: Option<String>,
}

#[derive(Debug, Clone)]
pub enum PublicScmApiJsonResponse<T> {
    /// Fresh provider metadata.
    Fresh(T),
    /// The caller can reuse its cached metadata.
    NotModified {
        /// Current provider quota headers.
        rate_limit: RateLimitHeaders,
        /// Current `ETag`, if returned.
        etag: Option<String>,
        /// Current Last-Modified, if returned.
        last_modified: Option<String>,
    },
}

/// Authenticated provider identity used as the shared PAT quota scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicScmTokenIdentity {
    /// Stable numeric ID assigned by GitHub or GitLab.
    pub provider_user_id: i64,
    /// Provider quota headers from the identity request.
    pub rate_limit: RateLimitHeaders,
}

/// Public GitHub/GitLab metadata client. API base URLs are fixed to the two supported cloud hosts.
#[derive(Debug, Clone)]
pub struct PublicScmApiClient {
    http: OutboundHttpClient,
    github_api_base: String,
    gitlab_api_base: String,
}

impl PublicScmApiClient {
    /// Creates a client for GitHub.com and GitLab.com using the supplied SSRF-pinned HTTP client.
    pub fn new(http: OutboundHttpClient) -> Self {
        Self {
            http,
            github_api_base: GITHUB_API_BASE_URL.to_string(),
            gitlab_api_base: GITLAB_API_BASE_URL.to_string(),
        }
    }

    /// Creates a client with local API endpoints for the `test-support` integration suite.
    #[cfg(feature = "test-support")]
    pub fn with_test_api_bases(
        http: OutboundHttpClient,
        github_api_base: impl Into<String>,
        gitlab_api_base: impl Into<String>,
    ) -> Self {
        Self {
            http,
            github_api_base: github_api_base.into(),
            gitlab_api_base: gitlab_api_base.into(),
        }
    }

    fn build_api_request(
        &self,
        url: &Url,
        provider: PublicScmProvider,
        token: Option<&str>,
        etag: Option<&str>,
    ) -> Result<reqwest::RequestBuilder, PublicScmApiError> {
        if token.is_some_and(|token| token.trim().is_empty()) {
            return Err(PublicScmApiError::InvalidCredentials);
        }
        let mut request = self
            .http
            .request(reqwest::Method::GET, url.as_str())
            .map_err(|_| PublicScmApiError::InvalidResponse)?
            .header(ACCEPT, "application/json");
        match provider {
            PublicScmProvider::GitHub => {
                request = request.header("X-GitHub-Api-Version", GITHUB_API_VERSION);
                if let Some(token) = token {
                    let header = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
                        .map_err(|_| PublicScmApiError::InvalidCredentials)?;
                    request = request.header(AUTHORIZATION, header);
                }
            }
            PublicScmProvider::GitLab => {
                if let Some(token) = token {
                    let header = reqwest::header::HeaderValue::from_str(token)
                        .map_err(|_| PublicScmApiError::InvalidCredentials)?;
                    request = request.header("PRIVATE-TOKEN", header);
                }
            }
        }
        if token.is_some() {
            if let Some(etag) = etag {
                let header = reqwest::header::HeaderValue::from_str(etag)
                    .map_err(|_| PublicScmApiError::InvalidResponse)?;
                request = request.header(IF_NONE_MATCH, header);
            }
        }
        Ok(request)
    }

    async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        url: &Url,
        provider: PublicScmProvider,
        token: Option<&str>,
        etag: Option<&str>,
    ) -> Result<PublicScmApiJsonResponse<ProviderApiData<T>>, PublicScmApiError> {
        let request = self.build_api_request(url, provider, token, etag)?;
        let mut response = self
            .http
            .execute(request)
            .await
            .map_err(|_| PublicScmApiError::Transient)?;
        let status = response.status();
        let rate_limit = parse_rate_limit_headers(response.headers(), Utc::now());
        let response_etag = header_text(response.headers(), &ETAG);
        let last_modified = header_text(response.headers(), &LAST_MODIFIED);

        if status == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(PublicScmApiJsonResponse::NotModified {
                rate_limit,
                etag: response_etag,
                last_modified,
            });
        }
        if status.is_redirection() {
            return Err(PublicScmApiError::Redirect);
        }
        if status.is_server_error() {
            return Err(PublicScmApiError::Transient);
        }
        if is_rate_limited_response(status.as_u16(), response.headers(), "", Utc::now()) {
            return Err(PublicScmApiError::RateLimited {
                status: status.as_u16(),
                retry_after_secs: rate_limit.retry_after_secs,
                rate_limit,
            });
        }
        if status == reqwest::StatusCode::UNAUTHORIZED {
            return Err(if token.is_some() {
                PublicScmApiError::InvalidCredentials
            } else {
                PublicScmApiError::NotPublic
            });
        }
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(PublicScmApiError::NotFound);
        }

        let body = read_limited_response(&mut response).await?;
        let error_message = safe_api_error_message(&body);
        if is_rate_limited_response(
            status.as_u16(),
            response.headers(),
            &error_message,
            Utc::now(),
        ) {
            return Err(PublicScmApiError::RateLimited {
                status: status.as_u16(),
                retry_after_secs: rate_limit.retry_after_secs,
                rate_limit,
            });
        }
        if status == reqwest::StatusCode::FORBIDDEN {
            return Err(PublicScmApiError::PermissionDenied);
        }
        if !status.is_success() {
            return Err(PublicScmApiError::InvalidResponse);
        }

        let value =
            serde_json::from_slice(&body).map_err(|_| PublicScmApiError::InvalidResponse)?;
        Ok(PublicScmApiJsonResponse::Fresh(ProviderApiData {
            value,
            rate_limit,
            etag: response_etag,
            last_modified,
        }))
    }

    fn repository_api_url(
        &self,
        repository: &PublicRepositoryUrl,
    ) -> Result<Url, PublicScmApiError> {
        let base = match repository.provider {
            PublicScmProvider::GitHub => &self.github_api_base,
            PublicScmProvider::GitLab => &self.gitlab_api_base,
        };
        let mut url = Url::parse(base).map_err(|_| PublicScmApiError::InvalidResponse)?;
        let mut path = url
            .path_segments_mut()
            .map_err(|()| PublicScmApiError::InvalidResponse)?;
        path.pop_if_empty();
        match repository.provider {
            PublicScmProvider::GitHub => {
                let (owner, name) = repository
                    .repo_full_name
                    .split_once('/')
                    .ok_or(PublicScmApiError::InvalidResponse)?;
                path.push("repos").push(owner).push(name);
            }
            PublicScmProvider::GitLab => {
                path.push("projects").push(&repository.repo_full_name);
            }
        }
        drop(path);
        Ok(url)
    }

    fn user_api_url(&self, provider: PublicScmProvider) -> Result<Url, PublicScmApiError> {
        let base = match provider {
            PublicScmProvider::GitHub => &self.github_api_base,
            PublicScmProvider::GitLab => &self.gitlab_api_base,
        };
        let mut url = Url::parse(base).map_err(|_| PublicScmApiError::InvalidResponse)?;
        url.path_segments_mut()
            .map_err(|()| PublicScmApiError::InvalidResponse)?
            .pop_if_empty()
            .push("user");
        Ok(url)
    }
}

#[derive(Debug)]
struct ProviderApiData<T> {
    value: T,
    rate_limit: RateLimitHeaders,
    etag: Option<String>,
    last_modified: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ProviderUserResponse {
    id: i64,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ProviderRepositoryResponse {
    GitHub(GitHubRepositoryMetadata),
    GitLab(GitLabRepositoryMetadata),
}

#[derive(Debug, Deserialize)]
struct GitHubRepositoryMetadata {
    id: i64,
    full_name: String,
    private: bool,
    #[serde(default)]
    default_branch: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GitLabRepositoryMetadata {
    id: i64,
    path_with_namespace: String,
    visibility: String,
    #[serde(default)]
    default_branch: Option<String>,
    #[serde(default)]
    repository_access_level: Option<String>,
}

impl PublicScmApiClient {
    /// Parses the authenticated provider user ID and quota headers for a PAT.
    pub async fn get_token_identity(
        &self,
        provider: PublicScmProvider,
        token: &str,
    ) -> Result<PublicScmTokenIdentity, PublicScmApiError> {
        if token.trim().is_empty() {
            return Err(PublicScmApiError::InvalidCredentials);
        }
        let url = self.user_api_url(provider)?;
        let response = self
            .get_json::<ProviderUserResponse>(&url, provider, Some(token), None)
            .await?;
        let user = match response {
            PublicScmApiJsonResponse::Fresh(user) => user,
            PublicScmApiJsonResponse::NotModified { .. } => {
                return Err(PublicScmApiError::InvalidResponse);
            }
        };
        if user.value.id <= 0 {
            return Err(PublicScmApiError::InvalidResponse);
        }
        Ok(PublicScmTokenIdentity {
            provider_user_id: user.value.id,
            rate_limit: user.rate_limit,
        })
    }

    /// Reads public repository ID, visibility, default branch, and quota headers.
    pub async fn get_repository_metadata(
        &self,
        repository: &PublicRepositoryUrl,
        token: Option<&str>,
        etag: Option<&str>,
    ) -> Result<PublicScmApiJsonResponse<PublicRepositoryMetadata>, PublicScmApiError> {
        let url = self.repository_api_url(repository)?;
        let response = self
            .get_json::<ProviderRepositoryResponse>(&url, repository.provider, token, etag)
            .await?;
        let project = match response {
            PublicScmApiJsonResponse::Fresh(project) => project,
            PublicScmApiJsonResponse::NotModified {
                rate_limit,
                etag,
                last_modified,
            } => {
                return Ok(PublicScmApiJsonResponse::NotModified {
                    rate_limit,
                    etag,
                    last_modified,
                });
            }
        };

        let ProviderApiData {
            value: project,
            rate_limit,
            etag,
            last_modified,
        } = project;
        match project {
            ProviderRepositoryResponse::GitHub(project) => {
                if project.private {
                    return Err(PublicScmApiError::NotPublic);
                }
                if project.id <= 0
                    || !project
                        .full_name
                        .eq_ignore_ascii_case(&repository.repo_full_name)
                {
                    return Err(PublicScmApiError::InvalidResponse);
                }
                validate_default_branch(project.default_branch.as_deref())?;
                Ok(PublicScmApiJsonResponse::Fresh(PublicRepositoryMetadata {
                    external_repo_id: project.id.to_string(),
                    repo_full_name: project.full_name,
                    default_branch: project.default_branch,
                    web_url: repository.web_url.clone(),
                    rate_limit,
                    etag,
                    last_modified,
                }))
            }
            ProviderRepositoryResponse::GitLab(project) => {
                if !project.visibility.eq_ignore_ascii_case("public")
                    || project
                        .repository_access_level
                        .as_deref()
                        .is_some_and(|level| {
                            level.eq_ignore_ascii_case("private")
                                || level.eq_ignore_ascii_case("disabled")
                        })
                {
                    return Err(PublicScmApiError::NotPublic);
                }
                if project.id <= 0
                    || !project
                        .path_with_namespace
                        .eq_ignore_ascii_case(&repository.repo_full_name)
                {
                    return Err(PublicScmApiError::InvalidResponse);
                }
                validate_default_branch(project.default_branch.as_deref())?;
                Ok(PublicScmApiJsonResponse::Fresh(PublicRepositoryMetadata {
                    external_repo_id: project.id.to_string(),
                    repo_full_name: project.path_with_namespace,
                    default_branch: project.default_branch,
                    web_url: repository.web_url.clone(),
                    rate_limit,
                    etag,
                    last_modified,
                }))
            }
        }
    }
}

/// Errors while proving that a provider URL identifies a publicly accessible repository.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum PublicScmProbeError {
    /// Provider metadata API failure.
    #[error(transparent)]
    Api(#[from] PublicScmApiError),
    /// Anonymous Git Smart HTTP failure.
    #[error(transparent)]
    Git(#[from] GitSmartHttpError),
}

/// Public repository identity and its anonymously discovered branches/tags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicRepositoryProbe {
    /// Validated canonical URL.
    pub provider: PublicScmProvider,
    /// Canonical provider host.
    pub host: &'static str,
    /// Canonical browser URL.
    pub web_url: String,
    /// Canonical anonymous Git clone URL.
    pub clone_url: String,
    /// Canonical repository path.
    pub repo_full_name: String,
    /// Immutable provider repository ID and provider metadata.
    pub external_repo_id: String,
    /// Branches and tags reachable over anonymous Git Smart HTTP.
    pub references: Vec<RemoteGitReference>,
    /// Git protocol used to discover references.
    pub git_protocol: GitSmartHttpProtocol,
    /// Default branch when confirmed by provider metadata or the Git `HEAD` symref.
    pub default_branch: Option<String>,
    /// Provider quota headers from the metadata check.
    pub rate_limit: RateLimitHeaders,
    /// `ETag` from the provider metadata endpoint, if available.
    pub etag: Option<String>,
    /// Last-Modified validator from the provider metadata endpoint, if available.
    pub last_modified: Option<String>,
}

/// Verifies anonymous Git access first, then resolves immutable provider identity and metadata.
pub async fn probe_public_repository(
    api: &PublicScmApiClient,
    git: &GitSmartHttpClient,
    repository: &PublicRepositoryUrl,
    token: Option<&str>,
) -> Result<PublicRepositoryProbe, PublicScmProbeError> {
    let inventory = git.list_references(&repository.clone_url).await?;
    let metadata = match api.get_repository_metadata(repository, token, None).await? {
        PublicScmApiJsonResponse::Fresh(metadata) => metadata,
        PublicScmApiJsonResponse::NotModified { .. } => {
            return Err(PublicScmApiError::InvalidResponse.into());
        }
    };
    Ok(assemble_public_repository_probe(
        repository, inventory, metadata,
    ))
}

/// Combines independently rate-limited Git references and provider metadata into one probe result.
pub fn assemble_public_repository_probe(
    repository: &PublicRepositoryUrl,
    inventory: GitSmartHttpInventory,
    metadata: PublicRepositoryMetadata,
) -> PublicRepositoryProbe {
    let branch_exists = |name: &str| {
        inventory
            .references
            .iter()
            .any(|reference| reference.kind == GitRefKind::Branch && reference.name == name)
    };
    let default_branch = metadata
        .default_branch
        .as_deref()
        .filter(|name| branch_exists(name))
        .map(str::to_string)
        .or_else(|| {
            inventory
                .default_branch
                .as_deref()
                .filter(|name| branch_exists(name))
                .map(str::to_string)
        });

    PublicRepositoryProbe {
        provider: repository.provider,
        host: repository.host,
        web_url: repository.web_url.clone(),
        clone_url: repository.clone_url.clone(),
        repo_full_name: metadata.repo_full_name,
        external_repo_id: metadata.external_repo_id,
        references: inventory.references,
        git_protocol: inventory.protocol,
        default_branch,
        rate_limit: metadata.rate_limit,
        etag: metadata.etag,
        last_modified: metadata.last_modified,
    }
}

fn validate_default_branch(branch: Option<&str>) -> Result<(), PublicScmApiError> {
    let Some(branch) = branch else {
        return Ok(());
    };
    GitReference::new(GitRefKind::Branch, branch)
        .map(|_| ())
        .map_err(|_| PublicScmApiError::InvalidResponse)
}

async fn read_limited_response(
    response: &mut reqwest::Response,
) -> Result<Vec<u8>, PublicScmApiError> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_SCM_API_RESPONSE_BYTES as u64)
    {
        return Err(PublicScmApiError::InvalidResponse);
    }

    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| PublicScmApiError::Transient)?
    {
        if body.len().saturating_add(chunk.len()) > MAX_SCM_API_RESPONSE_BYTES {
            return Err(PublicScmApiError::InvalidResponse);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn safe_api_error_message(body: &[u8]) -> String {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return String::new();
    };
    value
        .get("message")
        .and_then(serde_json::Value::as_str)
        .map(|message| message.chars().take(256).collect())
        .unwrap_or_default()
}

fn header_text(
    headers: &reqwest::header::HeaderMap,
    name: &reqwest::header::HeaderName,
) -> Option<String> {
    let value = headers.get(name)?.to_str().ok()?.trim();
    if value.is_empty() || value.len() > 4096 || value.chars().any(char::is_control) {
        return None;
    }
    Some(value.to_string())
}

/// Parses and canonicalizes a public GitHub.com or GitLab.com repository URL.
pub fn parse_public_repository_url(
    raw: &str,
) -> Result<PublicRepositoryUrl, PublicRepositoryUrlError> {
    let raw = raw.trim();
    if raw.is_empty()
        || raw.len() > 2048
        || raw.contains('\\')
        || contains_encoded_path_separator_or_dot(raw)
        || has_raw_dot_segment(raw)
    {
        return Err(PublicRepositoryUrlError::InvalidUrl);
    }

    let url = Url::parse(raw).map_err(|_| PublicRepositoryUrlError::InvalidUrl)?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.port().is_some_and(|port| port != 443)
    {
        return Err(PublicRepositoryUrlError::InvalidUrl);
    }

    let host = url
        .host_str()
        .ok_or(PublicRepositoryUrlError::InvalidUrl)?
        .to_ascii_lowercase();
    let (provider, canonical_host) = match host.as_str() {
        "github.com" => (PublicScmProvider::GitHub, "github.com"),
        "gitlab.com" => (PublicScmProvider::GitLab, "gitlab.com"),
        _ => return Err(PublicRepositoryUrlError::InvalidUrl),
    };

    let segments: Vec<&str> = url
        .path_segments()
        .ok_or(PublicRepositoryUrlError::InvalidUrl)?
        .filter(|segment| !segment.is_empty())
        .collect();
    if segments.len() < 2
        || segments.iter().any(|segment| {
            segment.contains('%')
                || *segment == "."
                || *segment == ".."
                || !segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        })
    {
        return Err(PublicRepositoryUrlError::InvalidUrl);
    }

    if provider == PublicScmProvider::GitHub && segments.len() != 2 {
        return Err(PublicRepositoryUrlError::InvalidUrl);
    }
    if provider == PublicScmProvider::GitLab && segments.contains(&"-") {
        return Err(PublicRepositoryUrlError::InvalidUrl);
    }

    let mut repo_segments = segments;
    let last = repo_segments
        .last_mut()
        .ok_or(PublicRepositoryUrlError::InvalidUrl)?;
    if let Some(name) = last.strip_suffix(".git") {
        if name.is_empty() {
            return Err(PublicRepositoryUrlError::InvalidUrl);
        }
        *last = name;
    }
    let repo_full_name = repo_segments.join("/");
    let web_url = format!("https://{canonical_host}/{repo_full_name}");
    let clone_url = format!("{web_url}.git");

    Ok(PublicRepositoryUrl {
        provider,
        host: canonical_host,
        repo_full_name,
        clone_url,
        web_url,
    })
}

fn contains_encoded_path_separator_or_dot(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c")
}

fn has_raw_dot_segment(raw: &str) -> bool {
    let Some((_, authority_and_path)) = raw.split_once("://") else {
        return false;
    };
    let Some(path_start) = authority_and_path.find('/') else {
        return false;
    };
    authority_and_path[path_start + 1..]
        .split(['?', '#'])
        .next()
        .unwrap_or_default()
        .split('/')
        .any(|segment| matches!(segment, "." | ".."))
}
