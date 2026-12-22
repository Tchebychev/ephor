//! `pnpm-lock.yaml` versions 5, 6 and 9, including the two-document form written by pnpm 10+.
//!
//! `chaste-pnpm` is not used: it drops `link:` dependencies between workspace packages and
//! rejects two-document lockfiles, lockfiles without `settings` and versions before 9.

use std::collections::{BTreeMap, HashMap};

use ephor_core::dependencies::{
    url_host, DependencyPackage, DependencyScope, Ecosystem, PackageOrigin,
};
use serde::Deserialize;
use serde_norway::Value;

use super::{resolved_origin, PackageJson, Registries};
use crate::files::{self, ParseError, Result, MAX_PACKAGES};
use crate::model::Draft;
use crate::Manifest;

type References = BTreeMap<String, Reference>;

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Lock {
    lockfile_version: Option<Value>,
    importers: BTreeMap<String, Importer>,
    // Before version 9, a single project is described at the top level.
    dependencies: References,
    dev_dependencies: References,
    optional_dependencies: References,
    packages: BTreeMap<String, Package>,
    snapshots: BTreeMap<String, Snapshot>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Importer {
    dependencies: References,
    dev_dependencies: References,
    optional_dependencies: References,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Reference {
    Version(String),
    Specified { version: String },
}

impl Reference {
    fn version(&self) -> &str {
        match self {
            Self::Version(version) | Self::Specified { version } => version,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Package {
    name: Option<String>,
    version: Option<String>,
    resolution: Resolution,
    dependencies: BTreeMap<String, String>,
    optional_dependencies: BTreeMap<String, String>,
    /// Only the names matter.
    peer_dependencies: BTreeMap<String, Value>,
    dev: bool,
    optional: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Resolution {
    tarball: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    repo: Option<String>,
    directory: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Snapshot {
    dependencies: BTreeMap<String, String>,
    optional_dependencies: BTreeMap<String, String>,
}

/// The project's lockfile is the last document; pnpm may write its own tooling before it.
fn last_document(text: &str) -> Result<Lock> {
    let mut lock = None;
    for document in serde_norway::Deserializer::from_str(text) {
        let parsed =
            Option::<Lock>::deserialize(document).map_err(|error| ParseError::yaml(&error))?;
        lock = parsed.or(lock);
    }
    lock.ok_or(ParseError::Invalid("pnpm-lock.yaml"))
}

fn major_version(version: Option<&Value>) -> Result<u32> {
    let text = match version {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(number)) => number.to_string(),
        _ => return Err(ParseError::Invalid("pnpm-lock.yaml")),
    };
    match text.split('.').next().and_then(|major| major.parse().ok()) {
        Some(major @ 5..=9) => Ok(major),
        _ => Err(ParseError::UnsupportedVersion(
            text.chars()
                .filter(|c| c.is_ascii_digit() || *c == '.')
                .take(8)
                .collect(),
        )),
    }
}

/// Name and version of a `packages` key: `name@ref` (`/name@ref` in 6) or `/name/version_peers`.
fn split_key(key: &str, major: u32) -> (&str, &str) {
    let key = key.strip_prefix('/').unwrap_or(key);
    let (separator, from) = if major >= 6 {
        ('@', 1)
    } else if key.starts_with('@') {
        ('/', key.find('/').map_or(key.len(), |slash| slash + 1))
    } else {
        ('/', 0)
    };
    let key = if major >= 6 {
        key.split_once('(').map_or(key, |(key, _)| key)
    } else {
        key
    };
    match key.get(from..).and_then(|rest| rest.find(separator)) {
        Some(at) => {
            let (name, reference) = (&key[..from + at], &key[from + at + 1..]);
            let reference = if major >= 6 {
                reference
            } else {
                reference.split('_').next().unwrap_or(reference)
            };
            (name, reference)
        }
        None => (key, ""),
    }
}

fn origin(
    reference: &str,
    name: &str,
    resolution: &Resolution,
    registries: &Registries,
) -> (PackageOrigin, Option<String>) {
    if resolution.directory.is_some() || resolution.kind.as_deref() == Some("directory") {
        (PackageOrigin::Path, None)
    } else if let Some(repo) = &resolution.repo {
        (PackageOrigin::Git, url_host(repo))
    } else if let Some(tarball) = &resolution.tarball {
        resolved_origin(tarball)
    } else if reference.contains(':') {
        resolved_origin(reference)
    } else {
        registries.origin(name)
    }
}

fn package(key: &str, major: u32, lock: &Lock, registries: &Registries) -> DependencyPackage {
    // Version 9 snapshot keys carry a peer suffix that `packages` keys do not.
    let entry_key = if major >= 9 {
        key.split_once('(').map_or(key, |(key, _)| key)
    } else {
        key
    };
    let empty = Package::default();
    let entry = lock.packages.get(entry_key).unwrap_or(&empty);
    let (key_name, reference) = split_key(key, major);
    let name = entry.name.as_deref().unwrap_or(key_name);
    let version = entry
        .version
        .as_deref()
        .unwrap_or(if reference.contains([':', '/']) {
            ""
        } else {
            reference
        });
    let (origin, host) = origin(reference, name, &entry.resolution, registries);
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

struct Linker<'a> {
    draft: Draft,
    packages: HashMap<&'a str, usize>,
    importers: HashMap<&'a str, usize>,
}

impl Linker<'_> {
    /// Follows a dependency reference of the project or package in `directory`.
    fn link(
        &mut self,
        parent: usize,
        directory: &str,
        name: &str,
        reference: &str,
        scope: DependencyScope,
    ) {
        let child = if let Some(path) = reference.strip_prefix("link:") {
            let importer = files::join_relative(directory, path).and_then(|target| {
                let key = if target.is_empty() { "." } else { &target };
                self.importers.get(key).copied()
            });
            Some(importer.unwrap_or_else(|| {
                let external = DependencyPackage::new(name, "");
                self.draft
                    .add(external.with_origin(PackageOrigin::Path, None))
            }))
        } else {
            [
                format!("{name}@{reference}"),
                format!("/{name}@{reference}"),
                format!("/{name}/{reference}"),
                reference.to_owned(),
            ]
            .iter()
            .find_map(|key| self.packages.get(key.as_str()).copied())
        };
        match child {
            Some(child) => self.draft.link(parent, child, scope),
            None => self.draft.missing(parent, name),
        }
    }
}

fn importer_package(manifest: &mut Manifest<'_>, directory: &str) -> DependencyPackage {
    let (file, fallback) = match directory {
        "." => ("package.json".to_owned(), manifest.directory_name()),
        _ => (
            files::join_path(directory, "package.json"),
            directory.rsplit('/').next().unwrap_or(directory).to_owned(),
        ),
    };
    let package_json = manifest.companion(&file, files::json::<PackageJson>);
    let package_json = package_json.unwrap_or_default();
    DependencyPackage::new(
        package_json.name.unwrap_or(fallback),
        package_json.version.unwrap_or_default(),
    )
    .with_origin(PackageOrigin::Workspace, None)
}

type Sections<'a> = [(&'a References, DependencyScope); 3];

fn sections<'a>(
    dependencies: &'a References,
    dev: &'a References,
    optional: &'a References,
) -> Sections<'a> {
    [
        (dependencies, DependencyScope::Compile),
        (dev, DependencyScope::Development),
        (optional, DependencyScope::Optional),
    ]
}

pub(crate) fn parse(manifest: &mut Manifest<'_>) -> Result<Draft> {
    let lock = last_document(&manifest.read()?)?;
    let major = major_version(lock.lockfile_version.as_ref())?;
    let keys: Vec<&String> = if major >= 9 && !lock.snapshots.is_empty() {
        lock.snapshots.keys().collect()
    } else {
        lock.packages.keys().collect()
    };
    if keys.len() > MAX_PACKAGES {
        return Err(ParseError::TooManyPackages);
    }
    let registries = manifest
        .companion(".npmrc", |text| Ok(Registries::from_npmrc(text)))
        .unwrap_or_default();

    let mut importers: Vec<(&str, Sections<'_>)> = lock
        .importers
        .iter()
        .map(|(directory, i)| {
            let sections = sections(
                &i.dependencies,
                &i.dev_dependencies,
                &i.optional_dependencies,
            );
            (directory.as_str(), sections)
        })
        .collect();
    if importers.is_empty() {
        let top_level = sections(
            &lock.dependencies,
            &lock.dev_dependencies,
            &lock.optional_dependencies,
        );
        importers.push((".", top_level));
    }
    importers.sort_by_key(|&(directory, _)| (directory != ".", directory));

    let mut linker = Linker {
        draft: Draft::new(Ecosystem::Npm),
        packages: HashMap::new(),
        importers: HashMap::new(),
    };
    for &(directory, _) in &importers {
        let node = linker.draft.add_root(importer_package(manifest, directory));
        linker.importers.insert(directory, node);
    }
    for &key in &keys {
        let node = linker.draft.add(package(key, major, &lock, &registries));
        linker.packages.insert(key, node);
    }
    for &(directory, sections) in &importers {
        let parent = linker.importers[directory];
        let directory = if directory == "." { "" } else { directory };
        for (references, scope) in sections {
            for (name, reference) in references {
                linker.link(parent, directory, name, reference.version(), scope);
            }
        }
    }
    for &key in &keys {
        let parent = linker.packages[key.as_str()];
        let entry_key = key.split_once('(').map_or(key.as_str(), |(key, _)| key);
        let entry = lock.packages.get(if major >= 9 { entry_key } else { key });
        let (dependencies, optional) = match (lock.snapshots.get(key), entry) {
            (Some(snapshot), _) => (&snapshot.dependencies, &snapshot.optional_dependencies),
            (None, Some(entry)) => (&entry.dependencies, &entry.optional_dependencies),
            (None, None) => continue,
        };
        for (name, reference) in dependencies {
            let peer = entry.is_some_and(|e| e.peer_dependencies.contains_key(name));
            let scope = if peer {
                DependencyScope::Peer
            } else {
                DependencyScope::Compile
            };
            linker.link(parent, "", name, reference, scope);
        }
        for (name, reference) in optional {
            linker.link(parent, "", name, reference, DependencyScope::Optional);
        }
    }
    Ok(linker.draft)
}
