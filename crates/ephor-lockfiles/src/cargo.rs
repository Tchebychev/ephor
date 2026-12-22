//! `Cargo.lock`, with workspace members and dev/build scopes read from the `Cargo.toml` files.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use cargo_lock::{Dependency, Lockfile, Package};
use ephor_core::dependencies::{
    registry_origin, url_host, DependencyPackage, DependencyScope, Ecosystem, PackageOrigin,
};
use semver::VersionReq;
use toml::{Table, Value};

use crate::files::{self, ParseError, Result, MAX_PACKAGES};
use crate::model::Draft;
use crate::Manifest;

const SECTIONS: [(&str, DependencyScope); 5] = [
    ("dependencies", DependencyScope::Compile),
    ("dev-dependencies", DependencyScope::Development),
    ("dev_dependencies", DependencyScope::Development),
    ("build-dependencies", DependencyScope::Build),
    ("build_dependencies", DependencyScope::Build),
];

/// A dependency declared by a workspace member.
#[derive(Debug)]
struct Declared {
    name: String,
    requirement: Option<VersionReq>,
    scope: DependencyScope,
}

#[derive(Debug)]
struct Member {
    name: String,
    declared: Vec<Declared>,
}

pub(crate) fn parse(manifest: &mut Manifest<'_>) -> Result<Draft> {
    let lockfile: Lockfile = manifest
        .read()?
        .parse()
        .map_err(|_| ParseError::Invalid("Cargo.lock"))?;
    let mut locked: Vec<&Package> = lockfile.packages.iter().collect();
    if let Some(root) = &lockfile.root {
        if !locked
            .iter()
            .any(|p| p.name == root.name && p.version == root.version)
        {
            locked.push(root);
        }
    }
    if locked.len() > MAX_PACKAGES {
        return Err(ParseError::TooManyPackages);
    }

    let members = manifest
        .companion("Cargo.toml", files::toml::<Table>)
        .map(|root| workspace_members(manifest, &root))
        .unwrap_or_default();
    let member_of: Vec<Option<usize>> = locked
        .iter()
        .map(|package| {
            let local = package.source.is_none();
            members
                .iter()
                .position(|member| local && member.name == package.name.as_str())
        })
        .collect();

    let mut index: HashMap<(&str, String), Vec<usize>> = HashMap::new();
    for (position, package) in locked.iter().enumerate() {
        index
            .entry((package.name.as_str(), package.version.to_string()))
            .or_default()
            .push(position);
    }
    let resolve = |dependency: &Dependency| {
        let candidates = index.get(&(dependency.name.as_str(), dependency.version.to_string()))?;
        candidates
            .iter()
            .copied()
            .find(|&i| locked[i].source == dependency.source)
            .or_else(|| candidates.first().copied())
    };

    let mut roots: Vec<usize> = (0..locked.len())
        .filter(|&i| member_of[i].is_some())
        .collect();
    roots.sort_by_key(|&i| member_of[i]);
    if roots.is_empty() {
        roots = unreferenced_local_packages(&locked, &resolve);
    }
    let is_root: BTreeSet<usize> = roots.iter().copied().collect();

    let mut draft = Draft::new(Ecosystem::CratesIo);
    for (position, package) in locked.iter().enumerate() {
        let (origin, host) = origin(package, is_root.contains(&position));
        draft.add(
            DependencyPackage::new(package.name.as_str(), package.version.to_string())
                .with_origin(origin, host),
        );
    }
    for root in roots {
        draft.mark_root(root);
    }
    for (position, package) in locked.iter().enumerate() {
        let member = member_of[position].map(|i| &members[i]);
        for dependency in &package.dependencies {
            if let Some(child) = resolve(dependency) {
                let scope = member.map_or(DependencyScope::Compile, |m| scope(m, dependency));
                draft.link(position, child, scope);
            }
        }
        if let Some(child) = package.replace.as_ref().and_then(&resolve) {
            draft.link(position, child, DependencyScope::Compile);
        }
    }
    Ok(draft)
}

/// The project's own packages when `Cargo.toml` does not say: local ones nothing depends on.
fn unreferenced_local_packages(
    locked: &[&Package],
    resolve: &impl Fn(&Dependency) -> Option<usize>,
) -> Vec<usize> {
    let referenced: BTreeSet<usize> = locked
        .iter()
        .flat_map(|package| &package.dependencies)
        .filter_map(resolve)
        .collect();
    let local = || (0..locked.len()).filter(|&i| locked[i].source.is_none());
    let unreferenced: Vec<usize> = local().filter(|i| !referenced.contains(i)).collect();
    if unreferenced.is_empty() {
        local().collect()
    } else {
        unreferenced
    }
}

fn origin(package: &Package, is_project: bool) -> (PackageOrigin, Option<String>) {
    match &package.source {
        None if is_project => (PackageOrigin::Workspace, None),
        Some(source) if source.is_default_registry() => {
            (PackageOrigin::Public, Some("index.crates.io".to_owned()))
        }
        Some(source) if source.is_git() => (PackageOrigin::Git, url_host(source.url().as_str())),
        Some(source) if source.is_remote_registry() => {
            registry_origin(Ecosystem::CratesIo, source.url().as_str())
        }
        // Path dependencies, and local or directory registries.
        _ => (PackageOrigin::Path, None),
    }
}

/// The widest scope among the member's declarations matching a locked dependency.
fn scope(member: &Member, dependency: &Dependency) -> DependencyScope {
    let named = || {
        member
            .declared
            .iter()
            .filter(|d| d.name == dependency.name.as_str())
    };
    let matching = named()
        .filter(|d| {
            d.requirement
                .as_ref()
                .is_none_or(|r| r.matches(&dependency.version))
        })
        .map(|d| d.scope)
        .min();
    matching
        .or_else(|| named().map(|d| d.scope).min())
        .unwrap_or_default()
}

/// The root package, the `[workspace]` members and the path dependencies Cargo adds to them,
/// root package first then by directory.
fn workspace_members(manifest: &mut Manifest<'_>, root: &Table) -> Vec<Member> {
    let workspace = root.get("workspace").and_then(Value::as_table);
    let inherited = workspace
        .and_then(|w| w.get("dependencies"))
        .and_then(Value::as_table);
    let strings = |key: &str| -> Vec<String> {
        workspace
            .and_then(|w| w.get(key))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect()
    };
    let listed = strings("members");
    let excluded: Vec<String> = strings("exclude")
        .iter()
        .filter_map(|path| files::join_relative("", path))
        .collect();
    let within = |directory: &str, parent: &str| {
        directory
            .strip_prefix(parent)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    let is_excluded = |directory: &str| {
        excluded.iter().any(|path| within(directory, path))
            && !listed
                .iter()
                .filter_map(|path| files::join_relative("", path))
                .any(|path| within(directory, &path))
    };

    let mut queue: BTreeSet<String> = listed
        .iter()
        .flat_map(|pattern| files::expand_directories(manifest.directory(), pattern))
        .filter(|directory| !is_excluded(directory))
        .collect();
    if root.contains_key("package") {
        queue.insert(String::new());
    }
    let mut visited = BTreeSet::new();
    let mut members = BTreeMap::new();
    while let Some(directory) = queue.pop_first() {
        if !visited.insert(directory.clone()) || visited.len() > MAX_PACKAGES {
            continue;
        }
        let table = if directory.is_empty() {
            root.clone()
        } else {
            let path = files::join_path(&directory, "Cargo.toml");
            match manifest.companion(&path, files::toml::<Table>) {
                Some(table) => table,
                None => continue,
            }
        };
        let Some(name) = table
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        let (declared, paths) = declarations(&table, inherited);
        for (path, from_workspace) in paths {
            let base = if from_workspace { "" } else { &directory };
            if let Some(found) = files::join_relative(base, &path) {
                if !is_excluded(&found) {
                    queue.insert(found);
                }
            }
        }
        members.insert(
            directory,
            Member {
                name: name.to_owned(),
                declared,
            },
        );
    }
    members.into_values().collect()
}

/// Declared dependencies of a `Cargo.toml`, and the `path` ones with whether the path is
/// relative to the workspace root.
fn declarations(table: &Table, inherited: Option<&Table>) -> (Vec<Declared>, Vec<(String, bool)>) {
    let targets = table
        .get("target")
        .and_then(Value::as_table)
        .into_iter()
        .flat_map(Table::values)
        .filter_map(Value::as_table);
    let mut declared = Vec::new();
    let mut paths = Vec::new();
    for target in std::iter::once(table).chain(targets) {
        for (section, scope) in SECTIONS {
            let Some(dependencies) = target.get(section).and_then(Value::as_table) else {
                continue;
            };
            for (key, value) in dependencies {
                let from_workspace = value.get("workspace").and_then(Value::as_bool) == Some(true);
                let spec = if from_workspace {
                    inherited.and_then(|i| i.get(key))
                } else {
                    Some(value)
                };
                let field = |name: &str| spec.and_then(|s| s.get(name)).and_then(Value::as_str);
                let requirement = spec
                    .and_then(Value::as_str)
                    .or_else(|| field("version"))
                    .and_then(|r| VersionReq::parse(r).ok());
                if let Some(path) = field("path") {
                    paths.push((path.to_owned(), from_workspace));
                }
                declared.push(Declared {
                    name: field("package").unwrap_or(key).to_owned(),
                    requirement,
                    scope,
                });
            }
        }
    }
    (declared, paths)
}
