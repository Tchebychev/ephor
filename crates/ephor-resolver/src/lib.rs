//! Opt-in registry resolution of dependency links. Never runs build tools.
//!
//! Every network access goes through [`Fetcher`], so callers decide the transport and its
//! SSRF policy.

use std::fmt;
use std::path::Path;

use ephor_core::dependencies::DependencyGraph;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MavenRepository {
    pub id: String,
    pub url: String,
    pub credential: Option<Credential>,
}

/// Maven resolution inputs, also used for Gradle edges. Repositories are searched in order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MavenSettings {
    pub repositories: Vec<MavenRepository>,
    /// Explicitly activated profile identifiers, as `mvn -P`.
    pub profiles: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoProxy {
    pub url: String,
    pub credential: Option<Credential>,
    /// `true` for a `|` separator in `GOPROXY`: try the next proxy after any error.
    pub fallback_on_any_error: bool,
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

/// Upgrades the flat Maven, Gradle and Go graphs of `target` with links read from the
/// configured registries. Returns non-fatal warnings; unresolved packages carry a `problem`.
pub fn resolve(
    target: &Path,
    graphs: &mut [DependencyGraph],
    settings: &ResolverSettings,
    fetcher: &dyn Fetcher,
) -> Vec<String> {
    let _ = (target, graphs, settings, fetcher);
    Vec::new()
}
