//! `composer.lock`, with direct requirements read from `composer.json`.

use std::collections::HashMap;

use ephor_core::dependencies::{
    registry_origin, url_host, DependencyPackage, DependencyScope, Ecosystem, PackageOrigin,
};
use serde::Deserialize;
use serde_json::Value;

use crate::files::{self, ParseError, Result, MAX_PACKAGES};
use crate::model::Draft;
use crate::Manifest;

#[derive(Debug, Deserialize)]
struct Lock {
    packages: Vec<Package>,
    #[serde(default, rename = "packages-dev")]
    packages_dev: Vec<Package>,
}

#[derive(Debug, Deserialize)]
struct Package {
    name: String,
    version: String,
    #[serde(default)]
    require: Value,
    #[serde(default)]
    replace: Value,
    #[serde(default)]
    provide: Value,
    #[serde(rename = "notification-url")]
    notification_url: Option<String>,
    source: Option<Location>,
    dist: Option<Location>,
}

#[derive(Debug, Deserialize)]
struct Location {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    url: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ProjectJson {
    name: Option<String>,
    version: Option<String>,
    require: Value,
    #[serde(rename = "require-dev")]
    require_dev: Value,
}

/// Names of a link map; PHP writes empty ones as `[]`. Platform packages (`php`, `ext-*`,
/// `lib-*`, `composer-runtime-api`…) are not installed, and are the only names without `/`.
fn linked(links: &Value) -> impl Iterator<Item = String> + '_ {
    links
        .as_object()
        .into_iter()
        .flat_map(serde_json::Map::keys)
        .filter(|name| name.contains('/'))
        .map(|name| name.to_ascii_lowercase())
}

fn origin(package: &Package) -> (PackageOrigin, Option<String>) {
    if let Some(url) = &package.notification_url {
        return registry_origin(Ecosystem::Packagist, url);
    }
    let locations = [&package.source, &package.dist];
    if locations
        .iter()
        .copied()
        .flatten()
        .any(|l| l.kind == "path")
    {
        (PackageOrigin::Path, None)
    } else if let Some(source) = &package.source {
        (PackageOrigin::Git, url_host(&source.url))
    } else if let Some(dist) = &package.dist {
        registry_origin(Ecosystem::Packagist, &dist.url)
    } else {
        (PackageOrigin::Unknown, None)
    }
}

/// Locked packages by name, and by the virtual names they replace or provide.
#[derive(Debug, Default)]
struct Providers {
    packages: HashMap<String, usize>,
    virtual_packages: HashMap<String, Vec<usize>>,
}

impl Providers {
    fn resolve(&self, name: &str) -> &[usize] {
        match self.packages.get(name) {
            Some(index) => std::slice::from_ref(index),
            None => self
                .virtual_packages
                .get(name)
                .map(Vec::as_slice)
                .unwrap_or_default(),
        }
    }
}

pub(crate) fn parse(manifest: &mut Manifest<'_>) -> Result<Draft> {
    let lock: Lock = files::json(&manifest.read()?)?;
    if lock.packages.len() + lock.packages_dev.len() > MAX_PACKAGES {
        return Err(ParseError::TooManyPackages);
    }
    let locked: Vec<(&Package, DependencyScope)> = lock
        .packages
        .iter()
        .map(|p| (p, DependencyScope::Compile))
        .chain(
            lock.packages_dev
                .iter()
                .map(|p| (p, DependencyScope::Development)),
        )
        .collect();

    let mut draft = Draft::new(Ecosystem::Packagist);
    let mut providers = Providers::default();
    for &(package, scope) in &locked {
        let (origin, host) = origin(package);
        let index = draft.add(
            DependencyPackage::new(&package.name, &package.version)
                .with_origin(origin, host)
                .with_scope(scope),
        );
        providers
            .packages
            .insert(package.name.to_ascii_lowercase(), index);
        for name in linked(&package.replace).chain(linked(&package.provide)) {
            providers
                .virtual_packages
                .entry(name)
                .or_default()
                .push(index);
        }
    }
    // Packages were added first, in lock order.
    for (position, (package, _)) in locked.iter().enumerate() {
        for name in linked(&package.require) {
            for &child in providers.resolve(&name) {
                draft.link(position, child, DependencyScope::Compile);
            }
        }
    }

    let project = manifest.companion("composer.json", files::json::<ProjectJson>);
    let name = project
        .as_ref()
        .and_then(|p| p.name.clone())
        .unwrap_or_else(|| manifest.directory_name());
    let version = project.as_ref().and_then(|p| p.version.clone());
    let root = draft.add_root(
        DependencyPackage::new(name, version.unwrap_or_default())
            .with_origin(PackageOrigin::Workspace, None),
    );
    let Some(project) = project else {
        draft.infer_direct(root);
        return Ok(draft);
    };
    for (requirements, scope) in [
        (&project.require, DependencyScope::Compile),
        (&project.require_dev, DependencyScope::Development),
    ] {
        for name in linked(requirements) {
            for &child in providers.resolve(&name) {
                draft.link(root, child, scope);
            }
        }
    }
    Ok(draft)
}
