//! Helpers shared by the npm, Yarn and pnpm lockfiles.

pub(crate) mod package_lock;
pub(crate) mod pnpm;
pub(crate) mod yarn;

use std::collections::BTreeMap;
use std::path::Path;

use ephor_core::dependencies::{
    registry_origin, url_host, DependencyScope, Ecosystem, PackageOrigin,
};
use serde::Deserialize;

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct PackageJson {
    pub(crate) name: Option<String>,
    pub(crate) version: Option<String>,
    pub(crate) dependencies: BTreeMap<String, String>,
    pub(crate) dev_dependencies: BTreeMap<String, String>,
    pub(crate) optional_dependencies: BTreeMap<String, String>,
    pub(crate) peer_dependencies: BTreeMap<String, String>,
    pub(crate) resolutions: BTreeMap<String, String>,
    pub(crate) workspaces: Option<Workspaces>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum Workspaces {
    Patterns(Vec<String>),
    Detailed {
        #[serde(default)]
        packages: Vec<String>,
    },
}

impl Workspaces {
    pub(crate) fn patterns(&self) -> &[String] {
        match self {
            Self::Patterns(patterns) | Self::Detailed { packages: patterns } => patterns,
        }
    }
}

impl PackageJson {
    /// Declared dependencies as `(name, range, scope)`.
    pub(crate) fn declared(&self) -> impl Iterator<Item = (&str, &str, DependencyScope)> {
        [
            (&self.dependencies, DependencyScope::Compile),
            (&self.dev_dependencies, DependencyScope::Development),
            (&self.optional_dependencies, DependencyScope::Optional),
            (&self.peer_dependencies, DependencyScope::Peer),
        ]
        .into_iter()
        .flat_map(move |(table, scope)| {
            table
                .iter()
                // npm lists optional dependencies in `dependencies` too.
                .filter(move |(name, _)| {
                    scope != DependencyScope::Compile
                        || !self.optional_dependencies.contains_key(*name)
                })
                .map(move |(name, range)| (name.as_str(), range.as_str(), scope))
        })
    }
}

/// Origin of a package from the URL or specifier it was resolved from.
pub(crate) fn resolved_origin(resolved: &str) -> (PackageOrigin, Option<String>) {
    let scheme = resolved.split_once(':').map_or("", |(scheme, _)| scheme);
    let hosted = |host: &str| (PackageOrigin::Git, Some(host.to_owned()));
    let without_fragment = resolved.split('#').next().unwrap_or(resolved);
    let repository_url = Path::new(without_fragment)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("git"));
    match scheme {
        "github" => hosted("github.com"),
        "gitlab" => hosted("gitlab.com"),
        "bitbucket" => hosted("bitbucket.org"),
        "git" | "git+ssh" | "git+https" | "git+http" | "ssh" => {
            (PackageOrigin::Git, url_host(resolved))
        }
        _ if resolved.starts_with("git@") || resolved.contains("#commit=") || repository_url => {
            (PackageOrigin::Git, url_host(resolved))
        }
        "http" | "https" => match url_host(resolved) {
            Some(host) if host == "codeload.github.com" => (PackageOrigin::Git, Some(host)),
            _ => registry_origin(Ecosystem::Npm, resolved),
        },
        _ => (PackageOrigin::Path, None),
    }
}

/// Registries configured next to a lockfile that does not record where packages came from.
#[derive(Debug, Default)]
pub(crate) struct Registries {
    default: Option<String>,
    scopes: BTreeMap<String, String>,
}

impl Registries {
    pub(crate) fn from_npmrc(text: &str) -> Self {
        let mut registries = Self::default();
        for line in text.lines().map(str::trim) {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let value = value.trim().trim_matches(['"', '\'']).to_owned();
            if key == "registry" {
                registries.default = Some(value);
            } else if let Some(scope) = key.strip_suffix(":registry") {
                if scope.starts_with('@') {
                    registries.scopes.insert(scope.to_owned(), value);
                }
            }
        }
        registries
    }

    pub(crate) fn from_yarnrc(text: &str) -> crate::files::Result<Self> {
        #[derive(Default, Deserialize)]
        #[serde(rename_all = "camelCase", default)]
        struct Scope {
            npm_registry_server: Option<String>,
        }
        #[derive(Default, Deserialize)]
        #[serde(rename_all = "camelCase", default)]
        struct Settings {
            npm_registry_server: Option<String>,
            npm_scopes: BTreeMap<String, Scope>,
        }
        let settings: Option<Settings> =
            serde_norway::from_str(text).map_err(|error| crate::files::ParseError::yaml(&error))?;
        let settings = settings.unwrap_or_default();
        Ok(Self {
            default: settings.npm_registry_server,
            scopes: settings
                .npm_scopes
                .into_iter()
                .filter_map(|(scope, value)| {
                    let scope = format!("@{}", scope.trim_start_matches('@'));
                    Some((scope, value.npm_registry_server?))
                })
                .collect(),
        })
    }

    /// Origin of a registry package: the configured registry, else unknown, as these lockfiles
    /// do not record where it came from.
    pub(crate) fn origin(&self, name: &str) -> (PackageOrigin, Option<String>) {
        let scoped = name
            .split_once('/')
            .and_then(|(scope, _)| self.scopes.get(scope));
        match scoped.or(self.default.as_ref()) {
            Some(url) => registry_origin(Ecosystem::Npm, url),
            None => (PackageOrigin::Unknown, None),
        }
    }
}
