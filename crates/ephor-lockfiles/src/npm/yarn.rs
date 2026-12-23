//! `yarn.lock`, classic (v1) and Berry, linked over `yarn-lock-parser`.
//!
//! `chaste-yarn` is not used: it rejects the object form of `workspaces`, takes packages
//! installed under `node_modules` for workspace members and drops registry URLs.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use ephor_core::dependencies::{DependencyPackage, DependencyScope, Ecosystem, PackageOrigin};
use globset::Glob;
use yarn_lock_parser::{DepMeta, Entry, Lockfile};

use super::{resolved_origin, PackageJson, Registries, Workspaces};
use crate::files::{self, ParseError, Result, MAX_PACKAGES};
use crate::model::Draft;
use crate::Manifest;

/// Lock entries by descriptor (`name@range`).
struct Index<'a> {
    ranges: HashMap<&'a str, HashMap<&'a str, usize>>,
    /// Entries a name alone may stand for: not patched variants.
    names: HashMap<&'a str, BTreeSet<usize>>,
    /// `resolutions` overrides of `package.json`.
    overrides: HashMap<String, Vec<String>>,
}

impl<'a> Index<'a> {
    fn new(lockfile: &'a Lockfile<'a>, project: Option<&PackageJson>) -> Self {
        let mut ranges: HashMap<&str, HashMap<&str, usize>> = HashMap::new();
        let mut names: HashMap<&str, BTreeSet<usize>> = HashMap::new();
        for (position, entry) in lockfile.entries.iter().enumerate() {
            for &(name, range) in &entry.descriptors {
                ranges
                    .entry(name)
                    .or_default()
                    .insert(without_locator(range), position);
                if !entry.resolved.contains("@patch:") {
                    names.entry(name).or_default().insert(position);
                }
            }
        }
        let mut overrides: HashMap<String, Vec<String>> = HashMap::new();
        for (selector, range) in project.into_iter().flat_map(|p| &p.resolutions) {
            overrides
                .entry(selected_name(selector))
                .or_default()
                .push(range.clone());
        }
        Self {
            ranges,
            names,
            overrides,
        }
    }

    /// The entry listing this exact descriptor.
    fn exact(&self, name: &str, range: &str) -> Option<usize> {
        let ranges = self.ranges.get(name)?;
        let range = without_locator(range);
        ranges
            .get(range)
            .or_else(|| ranges.get(format!("npm:{range}").as_str()))
            .or_else(|| ranges.get(range.strip_prefix("npm:")?))
            .copied()
    }

    fn find(&self, name: &str, range: &str) -> Option<usize> {
        self.exact(name, range)
            .or_else(|| {
                let overridden = self.overrides.get(name)?;
                overridden.iter().find_map(|range| self.exact(name, range))
            })
            .or_else(|| {
                let candidates = self.names.get(name)?;
                (candidates.len() == 1).then(|| candidates.first().copied())?
            })
    }
}

/// Berry appends `::locator=…` or `::version=…` parameters to some ranges.
fn without_locator(range: &str) -> &str {
    range.split_once("::").map_or(range, |(range, _)| range)
}

/// `@scope/name` out of a `resolutions` selector such as `parent/@scope/name@^1`.
fn selected_name(selector: &str) -> String {
    let segments: Vec<&str> = selector.split('/').collect();
    let start = match segments.len() {
        length if length >= 2 && segments[length - 2].starts_with('@') => length - 2,
        length => length.saturating_sub(1),
    };
    split_locator(&segments[start..].join("/")).0.to_owned()
}

/// `name@reference`, where the name may start with `@`.
fn split_locator(locator: &str) -> (&str, &str) {
    match locator.get(1..).and_then(|rest| rest.find('@')) {
        Some(at) => (&locator[..=at], &locator[at + 2..]),
        None => (locator, ""),
    }
}

/// The `workspace:` path of a Berry workspace entry.
fn workspace_path<'a>(entry: &Entry<'a>) -> Option<&'a str> {
    split_locator(entry.resolved).1.strip_prefix("workspace:")
}

fn package_name<'a>(entry: &Entry<'a>, berry: bool) -> &'a str {
    if berry && !entry.resolved.is_empty() {
        return split_locator(entry.resolved).0;
    }
    // `alias@npm:real-name@range`
    entry
        .descriptors
        .iter()
        .filter_map(|(_, range)| range.strip_prefix("npm:")?.rsplit_once('@'))
        .map(|(name, _)| name)
        .find(|name| !name.is_empty())
        .unwrap_or(entry.name)
}

fn origin(
    entry: &Entry<'_>,
    name: &str,
    berry: bool,
    registries: &Registries,
) -> (PackageOrigin, Option<String>) {
    if berry {
        let reference = split_locator(entry.resolved).1;
        match reference
            .split_once(':')
            .map_or("", |(protocol, _)| protocol)
        {
            "workspace" => (PackageOrigin::Workspace, None),
            "npm" | "patch" => registries.origin(name),
            "portal" | "link" | "file" | "exec" => (PackageOrigin::Path, None),
            _ => resolved_origin(reference),
        }
    } else if !entry.resolved.is_empty() {
        resolved_origin(entry.resolved)
    } else if entry.descriptors.iter().any(|(_, range)| {
        ["file:", "link:", "portal:"]
            .iter()
            .any(|p| range.starts_with(p))
    }) {
        (PackageOrigin::Path, None)
    } else {
        (PackageOrigin::Unknown, None)
    }
}

fn package(entry: &Entry<'_>, berry: bool, registries: &Registries) -> DependencyPackage {
    let name = package_name(entry, berry);
    let (origin, host) = origin(entry, name, berry, registries);
    let version = match entry.version {
        "0.0.0-use.local" => "",
        version => version,
    };
    DependencyPackage::new(name, version).with_origin(origin, host)
}

fn is_optional(metadata: &[(&str, DepMeta)], name: &str) -> bool {
    metadata
        .iter()
        .any(|(key, meta)| key.trim_matches('"') == name && meta.optional == Some(true))
}

struct Linker<'a> {
    draft: Draft,
    index: Index<'a>,
    project: Option<PackageJson>,
    /// Classic workspace members by name.
    members: HashMap<String, usize>,
}

impl Linker<'_> {
    /// Links a locked dependency of `parent`, remembering when it cannot be found.
    fn require(&mut self, parent: usize, name: &str, range: &str, scope: DependencyScope) {
        let child = self
            .index
            .find(name, range)
            .or_else(|| self.members.get(name).copied());
        match child {
            Some(child) => self.draft.link(parent, child, scope),
            None => self.draft.missing(parent, name),
        }
    }

    /// Peer dependencies are not locked on their own: link them only when unambiguous.
    fn peers(&mut self, parent: usize, entry: &Entry<'_>) {
        for &(name, range) in &entry.peer_dependencies {
            let child = self.index.find(name, range).or_else(|| {
                let project = self.project.as_ref()?;
                let (_, declared, _) = project.declared().find(|(n, _, _)| *n == name)?;
                self.index.find(name, declared)
            });
            if let Some(child) = child {
                let scope = if is_optional(&entry.peer_dependencies_meta, name) {
                    DependencyScope::Optional
                } else {
                    DependencyScope::Peer
                };
                self.draft.link(parent, child, scope);
            }
        }
    }

    fn lock_entry(&mut self, position: usize, entry: &Entry<'_>) {
        for &(name, range) in &entry.dependencies {
            let scope = if is_optional(&entry.dependencies_meta, name) {
                DependencyScope::Optional
            } else {
                DependencyScope::Compile
            };
            self.require(position, name, range, scope);
        }
        for &(name, range) in &entry.optional_dependencies {
            self.require(position, name, range, DependencyScope::Optional);
        }
        self.peers(position, entry);
    }

    /// Dependencies of a classic project, declared in its `package.json`.
    fn declared(&mut self, parent: usize, package_json: &PackageJson) {
        for (name, range, scope) in package_json.declared() {
            let child = self
                .index
                .exact(name, range)
                .or_else(|| self.members.get(name).copied())
                .or_else(|| self.index.find(name, range));
            if let Some(child) = child {
                self.draft.link(parent, child, scope);
            } else if range.starts_with("link:") {
                // Linked directories are not recorded in `yarn.lock`.
                let linked =
                    DependencyPackage::new(name, "").with_origin(PackageOrigin::Path, None);
                let child = self.draft.add(linked);
                self.draft.link(parent, child, scope);
            } else if scope != DependencyScope::Peer {
                self.draft.missing(parent, name);
            }
        }
    }

    /// Dependencies of a Berry workspace; `scopes` tells the development ones apart.
    fn workspace(
        &mut self,
        position: usize,
        entry: &Entry<'_>,
        scopes: &BTreeMap<String, DependencyScope>,
    ) {
        for &(name, range) in &entry.dependencies {
            let mut scope = scopes.get(name).copied().unwrap_or_default();
            if scope == DependencyScope::Compile && is_optional(&entry.dependencies_meta, name) {
                scope = DependencyScope::Optional;
            }
            self.require(position, name, range, scope);
        }
        self.peers(position, entry);
    }
}

fn declared_scopes(package_json: &PackageJson) -> BTreeMap<String, DependencyScope> {
    let mut scopes = BTreeMap::new();
    for (name, _, scope) in package_json.declared() {
        let current = scopes.entry(name.to_owned()).or_insert(scope);
        *current = scope.min(*current);
    }
    scopes
}

fn project_package(package_json: Option<&PackageJson>, fallback: &str) -> DependencyPackage {
    let name = package_json
        .and_then(|p| p.name.as_deref())
        .unwrap_or(fallback);
    let version = package_json
        .and_then(|p| p.version.as_deref())
        .unwrap_or_default();
    DependencyPackage::new(name, version).with_origin(PackageOrigin::Workspace, None)
}

/// Classic workspace members, which `yarn.lock` does not list.
fn classic_members(
    manifest: &mut Manifest<'_>,
    project: Option<&PackageJson>,
) -> Vec<(String, PackageJson)> {
    let patterns = project
        .and_then(|p| p.workspaces.as_ref())
        .map_or(&[][..], Workspaces::patterns);
    let excluded: Vec<_> = patterns
        .iter()
        .filter_map(|p| Glob::new(p.strip_prefix('!')?).ok())
        .map(|glob| glob.compile_matcher())
        .collect();
    let directories: BTreeSet<String> = patterns
        .iter()
        .filter(|p| !p.starts_with('!'))
        .flat_map(|p| files::expand_directories(manifest.directory(), p))
        .filter(|d| !d.is_empty() && !excluded.iter().any(|glob| glob.is_match(d)))
        .collect();
    directories
        .into_iter()
        .filter_map(|directory| {
            let path = files::join_path(&directory, "package.json");
            let package_json = manifest.companion(&path, files::json::<PackageJson>)?;
            Some((directory, package_json))
        })
        .collect()
}

pub(crate) fn parse(manifest: &mut Manifest<'_>) -> Result<Draft> {
    let text = manifest.read()?;
    let lockfile =
        yarn_lock_parser::parse_str(&text).map_err(|_| ParseError::Invalid("yarn.lock"))?;
    if lockfile.entries.len() > MAX_PACKAGES {
        return Err(ParseError::TooManyPackages);
    }
    let berry = lockfile.version > 1;
    let registries = if berry {
        manifest
            .companion(".yarnrc.yml", Registries::from_yarnrc)
            .unwrap_or_default()
    } else {
        Registries::default()
    };
    let project = manifest.companion("package.json", files::json::<PackageJson>);

    let mut draft = Draft::new(Ecosystem::Npm);
    for entry in &lockfile.entries {
        draft.add(package(entry, berry, &registries));
    }
    let mut linker = Linker {
        draft,
        index: Index::new(&lockfile, project.as_ref()),
        project,
        members: HashMap::new(),
    };
    if berry {
        link_berry(manifest, &lockfile, &mut linker);
    } else {
        link_classic(manifest, &lockfile, &mut linker);
    }
    Ok(linker.draft)
}

fn link_classic(manifest: &mut Manifest<'_>, lockfile: &Lockfile<'_>, linker: &mut Linker<'_>) {
    let members = classic_members(manifest, linker.project.as_ref());
    let fallback = manifest.directory_name();
    let root = linker
        .draft
        .add_root(project_package(linker.project.as_ref(), &fallback));
    let mut member_nodes = Vec::new();
    for (directory, package_json) in &members {
        let node = linker
            .draft
            .add_root(project_package(Some(package_json), directory));
        if let Some(name) = &package_json.name {
            linker.members.insert(name.clone(), node);
        }
        member_nodes.push(node);
    }
    for (position, entry) in lockfile.entries.iter().enumerate() {
        linker.lock_entry(position, entry);
    }
    let Some(project) = linker.project.take() else {
        linker.draft.infer_direct(root);
        return;
    };
    linker.declared(root, &project);
    for (node, (_, package_json)) in member_nodes.into_iter().zip(&members) {
        linker.declared(node, package_json);
    }
}

fn link_berry(manifest: &mut Manifest<'_>, lockfile: &Lockfile<'_>, linker: &mut Linker<'_>) {
    let mut workspaces: Vec<(&str, usize)> = lockfile
        .entries
        .iter()
        .enumerate()
        .filter_map(|(position, entry)| Some((workspace_path(entry)?, position)))
        .collect();
    workspaces.sort_by_key(|&(path, _)| (path != ".", path));
    for &(path, position) in &workspaces {
        let loaded;
        let package_json = if path == "." {
            linker.project.as_ref()
        } else {
            let file = files::join_path(path, "package.json");
            loaded = manifest.companion(&file, files::json::<PackageJson>);
            loaded.as_ref()
        };
        let version = package_json.and_then(|p| p.version.clone());
        let scopes = package_json.map(declared_scopes).unwrap_or_default();
        linker.draft.packages[position].version = version.unwrap_or_default();
        linker.draft.mark_root(position);
        linker.workspace(position, &lockfile.entries[position], &scopes);
    }
    for (position, entry) in lockfile.entries.iter().enumerate() {
        if workspace_path(entry).is_none() {
            linker.lock_entry(position, entry);
        }
    }
    if !workspaces.iter().any(|&(path, _)| path == ".") {
        let name = manifest.directory_name();
        let root = linker
            .draft
            .add_root(project_package(linker.project.as_ref(), &name));
        linker.draft.infer_direct(root);
    }
}
