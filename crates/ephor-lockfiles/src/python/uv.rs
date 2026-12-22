//! `uv.lock`: workspace members, extras and dependency groups are all recorded.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use ephor_core::dependencies::{
    registry_origin, url_host, DependencyPackage, DependencyScope, Ecosystem, PackageOrigin,
};
use serde::Deserialize;
use toml::{Table, Value};

use super::normalize;
use crate::files::{self, ParseError, Result, MAX_PACKAGES};
use crate::model::Draft;
use crate::Manifest;

#[derive(Debug, Deserialize)]
struct Lock {
    version: u32,
    #[serde(default)]
    manifest: LockManifest,
    #[serde(default)]
    package: Vec<Package>,
}

#[derive(Debug, Default, Deserialize)]
struct LockManifest {
    #[serde(default)]
    members: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Package {
    name: String,
    #[serde(default)]
    version: String,
    source: Table,
    #[serde(default)]
    dependencies: Vec<Requirement>,
    #[serde(default)]
    optional_dependencies: BTreeMap<String, Vec<Requirement>>,
    #[serde(default)]
    dev_dependencies: BTreeMap<String, Vec<Requirement>>,
}

/// A locked dependency; version and source only appear when several packages share the name.
#[derive(Debug, Deserialize)]
struct Requirement {
    name: String,
    version: Option<String>,
    source: Option<Table>,
}

/// Members declared by the lock, else the project at the root.
fn is_member(package: &Package, members: &BTreeSet<String>) -> bool {
    let local = |key: &str| package.source.get(key).and_then(Value::as_str);
    members.contains(&normalize(&package.name))
        || local("editable").or_else(|| local("virtual")) == Some(".")
}

fn origin(source: &Table) -> (PackageOrigin, Option<String>) {
    let text = |key: &str| source.get(key).and_then(Value::as_str);
    if let Some(url) = text("registry") {
        if url.contains("://") {
            registry_origin(Ecosystem::PyPi, url)
        } else {
            (PackageOrigin::Path, None)
        }
    } else if let Some(url) = text("git") {
        (PackageOrigin::Git, url_host(url))
    } else if let Some(url) = text("url") {
        registry_origin(Ecosystem::PyPi, url)
    } else {
        (PackageOrigin::Path, None)
    }
}

pub(crate) fn parse(manifest: &mut Manifest<'_>) -> Result<Draft> {
    let lock: Lock = files::toml(&manifest.read()?)?;
    if lock.version != 1 {
        return Err(ParseError::UnsupportedVersion(lock.version.to_string()));
    }
    if lock.package.len() > MAX_PACKAGES {
        return Err(ParseError::TooManyPackages);
    }
    let members: BTreeSet<String> = lock.manifest.members.iter().map(|m| normalize(m)).collect();

    let mut draft = Draft::new(Ecosystem::PyPi);
    let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
    let mut roots = Vec::new();
    for package in &lock.package {
        let name = normalize(&package.name);
        let member = is_member(package, &members);
        let (origin, host) = if member {
            (PackageOrigin::Workspace, None)
        } else {
            origin(&package.source)
        };
        let index =
            draft.add(DependencyPackage::new(&name, &package.version).with_origin(origin, host));
        if member {
            let at_root = package
                .source
                .values()
                .any(|path| path.as_str() == Some("."));
            roots.push((!at_root, name.clone(), index));
        }
        by_name.entry(name).or_default().push(index);
    }

    for (position, package) in lock.package.iter().enumerate() {
        let member = is_member(package, &members);
        let extra_scope = if member {
            DependencyScope::Optional
        } else {
            DependencyScope::Compile
        };
        let required = package
            .dependencies
            .iter()
            .map(|r| (r, DependencyScope::Compile));
        let extras = package
            .optional_dependencies
            .values()
            .flatten()
            .map(|r| (r, extra_scope));
        let groups = package.dev_dependencies.iter().flat_map(|(group, list)| {
            let scope = match group.as_str() {
                "test" | "tests" => DependencyScope::Test,
                _ => DependencyScope::Development,
            };
            list.iter().map(move |r| (r, scope))
        });
        for (requirement, scope) in required.chain(extras).chain(groups) {
            let candidates = by_name
                .get(&normalize(&requirement.name))
                .map(Vec::as_slice)
                .unwrap_or_default();
            let matching = candidates.iter().copied().filter(|&i| {
                let candidate = &lock.package[i];
                requirement
                    .version
                    .as_ref()
                    .is_none_or(|v| *v == candidate.version)
                    && requirement
                        .source
                        .as_ref()
                        .is_none_or(|s| *s == candidate.source)
            });
            let mut found = false;
            for child in matching {
                draft.link(position, child, scope);
                found = true;
            }
            if !found {
                draft.missing(position, &normalize(&requirement.name));
            }
        }
    }

    roots.sort();
    if roots.is_empty() {
        let name = normalize(&manifest.directory_name());
        let root = draft
            .add_root(DependencyPackage::new(name, "").with_origin(PackageOrigin::Workspace, None));
        draft.infer_direct(root);
    }
    for (_, _, index) in roots {
        draft.mark_root(index);
    }
    Ok(draft)
}
