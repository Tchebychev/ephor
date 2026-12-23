//! `package-lock.json` and `npm-shrinkwrap.json`: lockfile versions 2 and 3 are resolved by
//! `chaste-npm`, version 1 (npm 6 and older) here.

use std::collections::{BTreeMap, HashMap};

use chaste_types::{Chastefile, DependencyKind, PackageID, PackageName};
use ephor_core::dependencies::{DependencyPackage, DependencyScope, Ecosystem, PackageOrigin};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::Deserialize;

use super::{resolved_origin, PackageJson, Workspaces};
use crate::files::{self, ParseError, Result, MAX_PACKAGES};
use crate::model::Draft;
use crate::Manifest;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Lock {
    name: Option<String>,
    version: Option<String>,
    lockfile_version: Option<u64>,
    #[serde(default)]
    packages: BTreeMap<String, Entry>,
    #[serde(default)]
    dependencies: BTreeMap<String, LegacyDependency>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Entry {
    resolved: Option<String>,
    link: bool,
    workspaces: Option<Workspaces>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct LegacyDependency {
    version: String,
    resolved: Option<String>,
    dev: bool,
    optional: bool,
    requires: BTreeMap<String, String>,
    dependencies: BTreeMap<String, LegacyDependency>,
}

pub(crate) fn parse(manifest: &mut Manifest<'_>) -> Result<Draft> {
    let lock: Lock = files::json(&manifest.read()?)?;
    match lock.lockfile_version {
        Some(2 | 3) => modern(manifest, &lock),
        Some(1) | None if lock.packages.is_empty() => legacy(manifest, &lock),
        Some(version) => Err(ParseError::UnsupportedVersion(version.to_string())),
        None => Err(ParseError::Invalid("package-lock.json")),
    }
}

fn modern(manifest: &Manifest<'_>, lock: &Lock) -> Result<Draft> {
    if lock.packages.len() > MAX_PACKAGES {
        return Err(ParseError::TooManyPackages);
    }
    // chaste reads the directory itself, preferring npm-shrinkwrap.json like discovery does.
    let chastefile = chaste_npm::parse(manifest.directory()).map_err(|error| match error {
        // Only echo the name when it really is a package name.
        chaste_npm::Error::DependencyNotFound(name) if PackageName::new(name.clone()).is_ok() => {
            ParseError::MissingDependency(name)
        }
        _ => ParseError::Invalid("npm lockfile"),
    })?;
    let workspaces = workspace_matcher(lock.packages.get(""));

    let mut packages: Vec<(Vec<&str>, PackageID)> = chastefile
        .packages_with_ids()
        .into_iter()
        .map(|(id, _)| (installation_paths(&chastefile, id), id))
        .collect();
    packages.sort_by(|a, b| a.0.cmp(&b.0));

    let mut draft = Draft::new(Ecosystem::Npm);
    let mut indices = HashMap::new();
    let mut members = Vec::new();
    for (paths, id) in &packages {
        let package = chastefile.package(*id);
        let name = package.name().map_or_else(
            || implied_name(paths.first().copied().unwrap_or_default()),
            ToString::to_string,
        );
        let version = package
            .version()
            .map(ToString::to_string)
            .unwrap_or_default();
        let is_root = *id == chastefile.root_package_id();
        // Directories outside `node_modules`: workspace members and local `file:` packages.
        let directory = paths.iter().find(|path| !is_installed(path));
        let is_member = !is_root && directory.is_some_and(|d| workspaces.is_match(d));
        let (origin, host) = if is_root || is_member {
            (PackageOrigin::Workspace, None)
        } else if directory.is_some() {
            (PackageOrigin::Path, None)
        } else {
            installed_origin(lock, paths)
        };
        let index = draft.add(DependencyPackage::new(name, version).with_origin(origin, host));
        indices.insert(*id, index);
        if is_root {
            draft.mark_root(index);
        } else if is_member {
            members.push(index);
        }
    }
    for member in members {
        draft.mark_root(member);
    }
    for (_, id) in &packages {
        for dependency in chastefile.package_dependencies(*id) {
            let scope = match dependency.kind {
                DependencyKind::DevDependency => DependencyScope::Development,
                DependencyKind::PeerDependency => DependencyScope::Peer,
                DependencyKind::OptionalDependency | DependencyKind::OptionalPeerDependency => {
                    DependencyScope::Optional
                }
                _ => DependencyScope::Compile,
            };
            draft.link(indices[id], indices[&dependency.on], scope);
        }
    }
    Ok(draft)
}

fn installation_paths(chastefile: &Chastefile, id: PackageID) -> Vec<&str> {
    let mut paths: Vec<&str> = chastefile
        .package_installations(id)
        .into_iter()
        .map(|installation| installation.path().as_ref())
        .collect();
    paths.sort_unstable();
    paths
}

fn is_installed(path: &str) -> bool {
    path.starts_with("node_modules/") || path.contains("/node_modules/")
}

fn implied_name(path: &str) -> String {
    let name = path.rsplit("node_modules/").next().unwrap_or(path);
    name.to_owned()
}

fn installed_origin(lock: &Lock, paths: &[&str]) -> (PackageOrigin, Option<String>) {
    let entries = || paths.iter().filter_map(|path| lock.packages.get(*path));
    if let Some(resolved) = entries().find_map(|entry| entry.resolved.as_deref()) {
        resolved_origin(resolved)
    } else if entries().any(|entry| entry.link) {
        (PackageOrigin::Path, None)
    } else {
        (PackageOrigin::Unknown, None)
    }
}

fn workspace_matcher(root: Option<&Entry>) -> GlobSet {
    let mut builder = GlobSetBuilder::new();
    let patterns = root
        .and_then(|entry| entry.workspaces.as_ref())
        .map_or(&[][..], Workspaces::patterns);
    for pattern in patterns {
        let pattern = pattern.trim_start_matches("./").trim_end_matches('/');
        if let Ok(glob) = GlobBuilder::new(pattern).literal_separator(true).build() {
            builder.add(glob);
        }
    }
    builder.build().unwrap_or_else(|_| GlobSet::empty())
}

/// A version 1 entry and the path of names leading to it through nested `dependencies`.
struct Node<'a> {
    path: Vec<&'a str>,
    entry: &'a LegacyDependency,
}

fn flatten<'a>(
    dependencies: &'a BTreeMap<String, LegacyDependency>,
    parent: &[&'a str],
    nodes: &mut Vec<Node<'a>>,
) {
    for (name, entry) in dependencies {
        let mut path = parent.to_vec();
        path.push(name);
        flatten(&entry.dependencies, &path, nodes);
        nodes.push(Node { path, entry });
    }
}

/// Node resolution: the nested `dependencies` of the requiring package, then its ancestors'.
fn resolve(index: &HashMap<&[&str], usize>, from: &[&str], name: &str) -> Option<usize> {
    (0..=from.len()).rev().find_map(|depth| {
        let mut candidate = from[..depth].to_vec();
        candidate.push(name);
        index.get(candidate.as_slice()).copied()
    })
}

fn legacy_package(name: &str, entry: &LegacyDependency) -> DependencyPackage {
    let (name, version) = match entry.version.strip_prefix("npm:") {
        Some(alias) => alias.rsplit_once('@').unwrap_or((alias, "")),
        None => (name, entry.version.as_str()),
    };
    // Git, tarball and `file:` dependencies record their specifier instead of a version.
    let specifier = version.contains(':').then_some(version);
    let (origin, host) = entry
        .resolved
        .as_deref()
        .or(specifier)
        .map_or((PackageOrigin::Unknown, None), resolved_origin);
    let version = if specifier.is_some() { "" } else { version };
    let scope = if entry.dev {
        DependencyScope::Development
    } else if entry.optional {
        DependencyScope::Optional
    } else {
        DependencyScope::Compile
    };
    DependencyPackage::new(name, version)
        .with_origin(origin, host)
        .with_scope(scope)
}

fn legacy(manifest: &mut Manifest<'_>, lock: &Lock) -> Result<Draft> {
    let mut nodes = Vec::new();
    flatten(&lock.dependencies, &[], &mut nodes);
    if nodes.len() > MAX_PACKAGES {
        return Err(ParseError::TooManyPackages);
    }
    let mut draft = Draft::new(Ecosystem::Npm);
    let name = lock
        .name
        .clone()
        .unwrap_or_else(|| manifest.directory_name());
    let root = draft.add_root(
        DependencyPackage::new(name, lock.version.clone().unwrap_or_default())
            .with_origin(PackageOrigin::Workspace, None),
    );
    let mut index = HashMap::new();
    let mut positions = Vec::with_capacity(nodes.len());
    for node in &nodes {
        let name = node.path.last().copied().unwrap_or_default();
        let position = draft.add(legacy_package(name, node.entry));
        index.insert(node.path.as_slice(), position);
        positions.push(position);
    }
    for (node, &position) in nodes.iter().zip(&positions) {
        for required in node.entry.requires.keys() {
            match resolve(&index, &node.path, required) {
                Some(child) => draft.link(position, child, DependencyScope::Compile),
                None => draft.missing(position, required),
            }
        }
    }
    match manifest.companion("package.json", files::json::<PackageJson>) {
        Some(project) => {
            for (name, _, scope) in project.declared() {
                if let Some(child) = resolve(&index, &[], name) {
                    draft.link(root, child, scope);
                }
            }
        }
        None => draft.infer_direct(root),
    }
    Ok(draft)
}
