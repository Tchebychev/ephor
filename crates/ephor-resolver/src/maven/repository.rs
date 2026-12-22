//! Repositories: settings mirrors and servers, POM declarations and lookups.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use ephor_core::dependencies::url_host;
use url::Url;

use crate::documents::{Document, Documents, Warnings, MAX_DOCUMENT_BYTES};
use crate::local::{self, within};
use crate::{Credential, MavenSettings};

#[derive(Debug, Clone)]
pub(crate) struct Repo {
    pub id: String,
    /// Without credentials or trailing slash.
    pub url: String,
    pub credential: Option<Credential>,
    pub releases: bool,
    pub snapshots: bool,
}

pub(crate) type Repos = Arc<Vec<Arc<Repo>>>;

#[derive(Debug)]
struct Mirror {
    id: String,
    url: String,
    pattern: String,
    credential: Option<Credential>,
}

/// Who declared a repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Declaration {
    /// The user's settings.
    Settings,
    /// A project POM: server credentials apply, as with `mvn`.
    Project,
    /// A POM downloaded from a repository: untrusted.
    Dependency,
}

#[derive(Debug, Default)]
pub(crate) struct RepoConfig {
    /// Searched before POM repositories.
    first: Vec<Arc<Repo>>,
    /// The super POM's `central`: searched after POM repositories, which may replace it.
    central: Vec<Arc<Repo>>,
    mirrors: Vec<Mirror>,
    servers: BTreeMap<String, Credential>,
    pub properties: BTreeMap<String, String>,
}

impl RepoConfig {
    pub fn new(settings: &MavenSettings, warnings: &Warnings) -> Self {
        let mut config = Self::default();
        let mut configured = Vec::new();
        for repository in &settings.repositories {
            if let Some(name) = repository.property_name() {
                config
                    .properties
                    .insert(name.to_string(), repository.url.clone());
            } else if let Some((pattern, id)) = repository.mirror_parts() {
                config.mirrors.push(Mirror {
                    id: id.to_string(),
                    url: repository.url.clone(),
                    pattern: pattern.to_string(),
                    credential: repository.credential.clone(),
                });
            } else if repository.url.is_empty() {
                if let Some(credential) = &repository.credential {
                    config
                        .servers
                        .insert(repository.id.clone(), credential.clone());
                }
            } else {
                configured.push(repository);
            }
        }
        for repository in configured {
            let is_central = repository.id == "central"
                && url_host(&repository.url).is_some_and(|host| {
                    ephor_core::dependencies::Ecosystem::Maven
                        .public_hosts()
                        .contains(&host.as_str())
                });
            let Some(repo) = config.repo(
                &repository.id,
                &repository.url,
                repository.credential.clone(),
                // Central does not serve snapshots.
                (true, !is_central),
                Declaration::Settings,
                None,
                warnings,
            ) else {
                continue;
            };
            let list = if is_central {
                &mut config.central
            } else {
                &mut config.first
            };
            if !list.iter().any(|other| other.id == repo.id) {
                list.push(repo);
            }
        }
        config
    }

    /// Applies mirrors, credentials and Maven's HTTP blocker to a repository. `None` when it
    /// must not be queried.
    #[allow(clippy::too_many_arguments)]
    pub fn repo(
        &self,
        id: &str,
        url: &str,
        credential: Option<Credential>,
        (releases, snapshots): (bool, bool),
        declaration: Declaration,
        boundary: Option<&Path>,
        warnings: &Warnings,
    ) -> Option<Arc<Repo>> {
        // Repositories of downloaded POMs are skipped silently: they are common and harmless.
        let warn = |message: String| {
            if declaration != Declaration::Dependency {
                warnings.push(message);
            }
        };
        let trimmed = url.trim();
        if trimmed.contains("${") {
            warn(format!(
                "repository `{id}` ignored: its URL has an unresolved property"
            ));
            return None;
        }
        let Ok(mut parsed) = Url::parse(trimmed) else {
            warn(format!("repository `{id}` ignored: invalid URL"));
            return None;
        };
        let embedded = embedded_credential(&mut parsed);
        if let Some(mirror) = self.mirror_for(id, &parsed) {
            let Ok(mut mirror_url) = Url::parse(mirror.url.trim()) else {
                warnings.push(format!("mirror `{}` ignored: invalid URL", mirror.id));
                return None;
            };
            if !matches!(mirror_url.scheme(), "http" | "https" | "file") {
                return None;
            }
            let embedded = embedded_credential(&mut mirror_url);
            return Some(Arc::new(Repo {
                id: mirror.id.clone(),
                url: normalize(&mirror_url),
                credential: mirror
                    .credential
                    .clone()
                    .or(embedded)
                    .or_else(|| self.servers.get(&mirror.id).cloned()),
                releases,
                snapshots,
            }));
        }
        let host = url_host(parsed.as_str()).unwrap_or_default();
        match parsed.scheme() {
            "https" => {}
            "http" => {
                let local = matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
                if declaration == Declaration::Dependency
                    || (declaration == Declaration::Project && !local)
                {
                    warn(format!(
                        "repository `{id}` ({host}) uses plain HTTP and is blocked, as by Maven"
                    ));
                    return None;
                }
            }
            "file" => {
                let path = parsed.to_file_path().ok()?;
                if declaration != Declaration::Settings
                    && !boundary.is_some_and(|boundary| within(&path, boundary))
                {
                    warn(format!(
                        "repository `{id}` ignored: local directory outside the project"
                    ));
                    return None;
                }
            }
            _ => {
                warn(format!("repository `{id}` ignored: unsupported protocol"));
                return None;
            }
        }
        let mut credential = credential.or(embedded);
        if credential.is_none() {
            credential = self.configured_credential(id, &parsed, declaration, &host, warnings);
        }
        Some(Arc::new(Repo {
            id: id.to_string(),
            url: normalize(&parsed),
            credential,
            releases,
            snapshots,
        }))
    }

    pub fn is_configured(&self, repo: &Arc<Repo>) -> bool {
        self.first
            .iter()
            .chain(&self.central)
            .any(|configured| Arc::ptr_eq(configured, repo))
    }

    fn configured_credential(
        &self,
        id: &str,
        url: &Url,
        declaration: Declaration,
        host: &str,
        warnings: &Warnings,
    ) -> Option<Credential> {
        // A configured repository with this id on the same host shares its credential.
        let same_origin = self.first.iter().chain(&self.central).find(|repo| {
            repo.id == id && Url::parse(&repo.url).is_ok_and(|other| other.origin() == url.origin())
        });
        if let Some(repo) = same_origin {
            return repo.credential.clone();
        }
        let server = self.servers.get(id)?;
        match declaration {
            Declaration::Settings => Some(server.clone()),
            Declaration::Project if url.scheme() == "https" => {
                warnings.push(format!(
                    "using the settings.xml credentials of server `{id}` for {host}, declared \
                     in a project POM"
                ));
                Some(server.clone())
            }
            _ => None,
        }
    }

    fn mirror_for(&self, id: &str, url: &Url) -> Option<&Mirror> {
        self.mirrors
            .iter()
            .find(|mirror| mirror.pattern == id)
            .or_else(|| {
                self.mirrors
                    .iter()
                    .find(|mirror| mirror_matches(&mirror.pattern, id, url))
            })
    }

    /// Repositories for reading the models of a project: settings, then `central`.
    pub fn base(&self) -> Repos {
        aggregate(&Arc::new(self.first.clone()), self.central.iter().cloned())
    }

    /// Repositories of a project's dependencies: settings, POM declarations, then `central`.
    pub fn project(&self, declared: impl IntoIterator<Item = Arc<Repo>>) -> Repos {
        let repos = aggregate(&Arc::new(self.first.clone()), declared);
        aggregate(&repos, self.central.iter().cloned())
    }
}

/// Appends the repositories whose id is not listed yet, as Maven does.
pub(crate) fn aggregate(base: &Repos, added: impl IntoIterator<Item = Arc<Repo>>) -> Repos {
    let mut repos = Vec::clone(base);
    for repo in added {
        if !repos.iter().any(|other| other.id == repo.id) {
            repos.push(repo);
        }
    }
    Arc::new(repos)
}

/// Cache key of a repository list.
pub(crate) fn key(repos: &Repos) -> String {
    let mut key = String::new();
    for repo in repos.iter() {
        key.push_str(&repo.id);
        key.push(' ');
        key.push_str(&repo.url);
        key.push('\n');
    }
    key
}

/// Maven's `DefaultMirrorSelector` pattern matching.
fn mirror_matches(pattern: &str, id: &str, url: &Url) -> bool {
    if pattern == "*" || pattern == id {
        return true;
    }
    let external = url.scheme() != "file"
        && !matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    let mut matched = false;
    for part in pattern.split(',').map(str::trim) {
        match part.strip_prefix('!') {
            Some(excluded) if !excluded.is_empty() => {
                if excluded == id {
                    return false;
                }
            }
            _ if part == id => return true,
            _ => {
                matched |= part == "*"
                    || (part == "external:*" && external)
                    || (part == "external:http:*"
                        && external
                        && matches!(url.scheme(), "http" | "dav" | "dav:http"));
            }
        }
    }
    matched
}

fn embedded_credential(url: &mut Url) -> Option<Credential> {
    if url.username().is_empty() && url.password().is_none() {
        return None;
    }
    let decode = |value: &str| percent_decode(value);
    let credential = Credential {
        username: decode(url.username()),
        password: url.password().map(decode).unwrap_or_default(),
    };
    url.set_username("").ok();
    url.set_password(None).ok();
    Some(credential)
}

pub(crate) fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = bytes
            .get(i + 1..i + 3)
            .filter(|_| bytes[i] == b'%')
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        if let Some(byte) = hex {
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn normalize(url: &Url) -> String {
    let mut text = url.to_string();
    while text.ends_with('/') {
        text.pop();
    }
    text
}

pub(crate) enum Lookup {
    Found(Arc<[u8]>, Arc<Repo>),
    Missing,
    Failed(String),
}

/// Reads `path` from one repository.
pub(crate) fn read(documents: &Documents<'_>, repo: &Repo, path: &str) -> Document {
    let url = format!("{}/{path}", repo.url);
    if !repo.url.starts_with("file:") {
        return documents.get(&url, repo.credential.as_ref());
    }
    Url::parse(&url)
        .ok()
        .and_then(|u| u.to_file_path().ok())
        .map_or_else(
            || Document::Failed("invalid file URL".to_string()),
            |file| local::read(&file, MAX_DOCUMENT_BYTES),
        )
}

/// Reads `path` from the first repository that has it, honoring release/snapshot policies.
pub(crate) fn fetch(
    documents: &Documents<'_>,
    repos: &Repos,
    path: &str,
    snapshot: bool,
) -> Lookup {
    let mut errors = Vec::new();
    for repo in repos.iter() {
        if (snapshot && !repo.snapshots) || (!snapshot && !repo.releases) {
            continue;
        }
        match read(documents, repo, path) {
            Document::Found(bytes) => return Lookup::Found(bytes, Arc::clone(repo)),
            Document::Missing => {}
            Document::Failed(error) => errors.push(format!("repository `{}`: {error}", repo.id)),
        }
    }
    if errors.is_empty() {
        Lookup::Missing
    } else {
        Lookup::Failed(errors.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mirror_patterns_follow_maven() {
        let external = Url::parse("https://repo.example.com/m2").expect("url");
        let local = Url::parse("http://localhost:8081/m2").expect("url");
        for (pattern, id, url, expected) in [
            ("*", "central", &external, true),
            ("central", "central", &external, true),
            ("central", "jboss", &external, false),
            ("*,!jboss", "jboss", &external, false),
            ("*,!jboss", "central", &external, true),
            ("external:*", "central", &external, true),
            ("external:*", "central", &local, false),
            ("external:http:*", "central", &external, false),
            ("a,b", "b", &external, true),
        ] {
            assert_eq!(mirror_matches(pattern, id, url), expected, "{pattern} {id}");
        }
    }
}
