//! Public-cloud repository identity and URL normalization.

use thiserror::Error;
use url::Url;

/// Supported public SCM providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicScmProvider {
    /// GitHub.com.
    GitHub,
    /// GitLab.com.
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
    if provider == PublicScmProvider::GitLab && segments.iter().any(|segment| *segment == "-") {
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
