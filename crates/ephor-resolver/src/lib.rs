//! Opt-in registry resolution of dependency links. Never runs build tools.
//!
//! Every network access goes through [`Fetcher`], so callers decide the transport and its
//! SSRF policy.

use std::fmt;
use std::path::Path;

use ephor_core::dependencies::{DependencyGraph, Ecosystem};

mod config;
mod documents;
mod go;
mod gradle;
mod http;
mod local;
mod maven;

pub use config::settings_from_environment;
pub use http::HttpFetcher;

use documents::{Documents, Warnings};

/// Registry credentials. The password is never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct Credential {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Transport failure. Messages must never contain credentials or full URLs with secrets.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct FetchError(pub String);

/// Blocking HTTP(S) or in-memory document source.
pub trait Fetcher: Send + Sync {
    /// Returns `Ok(None)` when the document does not exist (HTTP 404 or 410).
    fn get(
        &self,
        url: &str,
        credential: Option<&Credential>,
    ) -> Result<Option<Vec<u8>>, FetchError>;
}

#[derive(Clone, PartialEq, Eq)]
pub struct MavenRepository {
    pub id: String,
    pub url: String,
    pub credential: Option<Credential>,
}

// Repository ids cannot contain `|`, so these prefixes cannot collide with real ids.
const MIRROR_PREFIX: &str = "|mirror|";
const PROPERTY_PREFIX: &str = "|property|";

impl MavenRepository {
    /// A `settings.xml` `<server>`: credentials for repositories declared with this id by the
    /// project's own POMs. It is never queried itself.
    pub fn server(id: impl Into<String>, credential: Credential) -> Self {
        Self {
            id: id.into(),
            url: String::new(),
            credential: Some(credential),
        }
    }

    /// A `settings.xml` `<mirror>` replacing every repository matched by `mirror_of`.
    pub fn mirror(
        id: &str,
        url: impl Into<String>,
        mirror_of: &str,
        credential: Option<Credential>,
    ) -> Self {
        Self {
            id: format!("{MIRROR_PREFIX}{mirror_of}|{id}"),
            url: url.into(),
            credential,
        }
    }

    /// A property of an active `settings.xml` profile, used to interpolate project POMs.
    pub fn property(name: &str, value: impl Into<String>) -> Self {
        Self {
            id: format!("{PROPERTY_PREFIX}{name}"),
            url: value.into(),
            credential: None,
        }
    }

    fn mirror_parts(&self) -> Option<(&str, &str)> {
        self.id.strip_prefix(MIRROR_PREFIX)?.rsplit_once('|')
    }

    fn property_name(&self) -> Option<&str> {
        self.id.strip_prefix(PROPERTY_PREFIX)
    }
}

impl fmt::Debug for MavenRepository {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let url = if self.property_name().is_some() {
            "<property value>".to_string()
        } else {
            redact_userinfo(&self.url)
        };
        f.debug_struct("MavenRepository")
            .field("id", &self.id)
            .field("url", &url)
            .field("credential", &self.credential)
            .finish()
    }
}

/// `url` without any embedded `user:password@`.
fn redact_userinfo(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    format!("{scheme}://{host}{path}")
}

/// Maven resolution inputs, also used for Gradle edges. Repositories are searched in order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MavenSettings {
    pub repositories: Vec<MavenRepository>,
    /// Explicitly activated profile identifiers, as `mvn -P`.
    pub profiles: Vec<String>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct GoProxy {
    pub url: String,
    pub credential: Option<Credential>,
    /// `true` for a `|` separator in `GOPROXY`: try the next proxy after any error.
    pub fallback_on_any_error: bool,
}

impl fmt::Debug for GoProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoProxy")
            .field("url", &redact_userinfo(&self.url))
            .field("credential", &self.credential)
            .field("fallback_on_any_error", &self.fallback_on_any_error)
            .finish()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GoSettings {
    pub proxies: Vec<GoProxy>,
    /// `GONOPROXY` patterns: modules never requested from a proxy.
    pub no_proxy: Vec<String>,
}

/// Registries to query. An ecosystem set to `None` is not resolved.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolverSettings {
    pub maven: Option<MavenSettings>,
    pub go: Option<GoSettings>,
}

// Deep BOM and dependency chains recurse; do not depend on the caller's stack size.
const RESOLVER_STACK: usize = 32 * 1024 * 1024;

/// Upgrades the flat Maven, Gradle and Go graphs of `target` with links read from the
/// configured registries. Returns non-fatal warnings; unresolved packages carry a `problem`.
pub fn resolve(
    target: &Path,
    graphs: &mut [DependencyGraph],
    settings: &ResolverSettings,
    fetcher: &dyn Fetcher,
) -> Vec<String> {
    let warnings = Warnings::new(settings);
    std::thread::scope(|scope| {
        let worker = std::thread::Builder::new()
            .stack_size(RESOLVER_STACK)
            .spawn_scoped(scope, || {
                resolve_graphs(target, graphs, settings, fetcher, &warnings);
            });
        match worker {
            Ok(handle) => {
                if handle.join().is_err() {
                    warnings.push("registry resolution failed unexpectedly".to_string());
                }
            }
            Err(error) => warnings.push(format!("registry resolution could not start: {error}")),
        }
    });
    warnings.take()
}

fn resolve_graphs(
    target: &Path,
    graphs: &mut [DependencyGraph],
    settings: &ResolverSettings,
    fetcher: &dyn Fetcher,
    warnings: &Warnings,
) {
    let documents = Documents::new(fetcher);
    let is_gradle = |graph: &DependencyGraph| {
        graph.ecosystem == Ecosystem::Maven && graph.manifest.ends_with(".lockfile")
    };
    if let Some(maven) = &settings.maven {
        let pom_manifests: Vec<String> = graphs
            .iter()
            .filter(|graph| graph.ecosystem == Ecosystem::Maven && !is_gradle(graph))
            .map(|graph| graph.manifest.clone())
            .collect();
        let context = maven::Context::new(target, maven, &pom_manifests, &documents, warnings);
        for graph in graphs.iter_mut() {
            if graph.ecosystem != Ecosystem::Maven {
                continue;
            }
            let resolved = if is_gradle(graph) {
                gradle::resolve(&context, graph)
            } else {
                maven::resolve(&context, graph)
            };
            match resolved {
                Ok(resolved) => *graph = resolved,
                Err(reason) => warnings.push(format!(
                    "{}: dependency links not resolved: {reason}",
                    graph.manifest
                )),
            }
        }
    }
    if let Some(go) = &settings.go {
        for graph in graphs.iter_mut() {
            if graph.ecosystem != Ecosystem::Go {
                continue;
            }
            match go::resolve(target, graph, go, &documents, warnings) {
                Ok(resolved) => *graph = resolved,
                Err(reason) => warnings.push(format!(
                    "{}: dependency links not resolved: {reason}",
                    graph.manifest
                )),
            }
        }
    }
}
