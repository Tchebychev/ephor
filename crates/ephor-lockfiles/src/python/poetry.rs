//! `poetry.lock`, with direct dependencies and groups read from `pyproject.toml`.

use std::collections::{BTreeSet, HashMap};

use ephor_core::dependencies::{
    registry_origin, url_host, DependencyPackage, DependencyScope, Ecosystem, PackageOrigin,
};
use serde::Deserialize;
use toml::{Table, Value};

use super::{normalize, requirement_name};
use crate::files::{self, ParseError, Result, MAX_PACKAGES};
use crate::model::Draft;
use crate::Manifest;

#[derive(Debug, Deserialize)]
struct Lock {
    #[serde(default)]
    package: Vec<Package>,
}

#[derive(Debug, Deserialize)]
struct Package {
    name: String,
    version: String,
    /// Poetry before 1.5.
    category: Option<String>,
    /// Lock file format 2.1.
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    dependencies: Table,
    source: Option<Source>,
}

#[derive(Debug, Deserialize)]
struct Source {
    #[serde(rename = "type")]
    kind: String,
    url: Option<String>,
}

/// What `pyproject.toml` says about the project itself.
#[derive(Debug, Default)]
struct Project {
    name: Option<String>,
    version: Option<String>,
    direct: Vec<(String, DependencyScope)>,
    /// Whether any dependency table exists, even empty.
    declares: bool,
}

fn group_scope(group: &str) -> DependencyScope {
    match group {
        "main" => DependencyScope::Compile,
        "test" | "tests" => DependencyScope::Test,
        _ => DependencyScope::Development,
    }
}

fn origin(source: Option<&Source>) -> (PackageOrigin, Option<String>) {
    let Some(source) = source else {
        return (PackageOrigin::Public, None);
    };
    let url = source.url.as_deref().unwrap_or_default();
    match source.kind.as_str() {
        "git" => (PackageOrigin::Git, url_host(url)),
        "file" | "directory" => (PackageOrigin::Path, None),
        _ => registry_origin(Ecosystem::PyPi, url),
    }
}

/// Scope from the lock alone, for when `pyproject.toml` is missing.
fn locked_scope(package: &Package) -> DependencyScope {
    if package.groups.iter().any(|g| g == "main") {
        return DependencyScope::Compile;
    }
    let groups = package.groups.iter().map(|g| group_scope(g)).min();
    groups.unwrap_or(match package.category.as_deref() {
        Some("dev") => DependencyScope::Development,
        _ => DependencyScope::Compile,
    })
}

/// Whether every variant of a locked dependency is optional (installed with an extra).
fn is_optional(spec: &Value) -> bool {
    match spec {
        Value::Array(variants) => variants.iter().all(is_optional),
        spec => spec.get("optional").and_then(Value::as_bool) == Some(true),
    }
}

fn requirements(value: Option<&Value>) -> impl Iterator<Item = String> + '_ {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|requirement| requirement_name(requirement.as_str()?))
}

fn read_project(pyproject: &Table) -> Project {
    let project = pyproject.get("project").and_then(Value::as_table);
    let poetry = pyproject
        .get("tool")
        .and_then(|tool| tool.get("poetry"))
        .and_then(Value::as_table);
    let text = |key: &str| {
        project
            .and_then(|p| p.get(key))
            .or_else(|| poetry.and_then(|p| p.get(key)))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let mut direct = Vec::new();
    let mut declares = false;

    if let Some(project) = project {
        declares |= project.contains_key("dependencies");
        for name in requirements(project.get("dependencies")) {
            direct.push((name, DependencyScope::Compile));
        }
        let extras = project
            .get("optional-dependencies")
            .and_then(Value::as_table);
        for (_, requirements_of_extra) in extras.into_iter().flatten() {
            declares = true;
            for name in requirements(Some(requirements_of_extra)) {
                direct.push((name, DependencyScope::Optional));
            }
        }
    }
    let groups = pyproject.get("dependency-groups").and_then(Value::as_table);
    for (group, entries) in groups.into_iter().flatten() {
        declares = true;
        for name in requirements(Some(entries)) {
            direct.push((name, group_scope(group)));
        }
    }
    if let Some(poetry) = poetry {
        // With `[project]`, `tool.poetry.dependencies` only adds details to its requirements.
        let described: BTreeSet<String> = direct.iter().map(|(name, _)| name.clone()).collect();
        let main = poetry.get("dependencies").map(|d| ("main", d, true));
        let legacy_dev = poetry.get("dev-dependencies").map(|d| ("dev", d, false));
        let grouped = poetry
            .get("group")
            .and_then(Value::as_table)
            .into_iter()
            .flatten()
            .filter_map(|(name, group)| Some((name.as_str(), group.get("dependencies")?, false)));
        for (group, table, is_main) in main.into_iter().chain(legacy_dev).chain(grouped) {
            declares = true;
            for (name, spec) in table.as_table().into_iter().flatten() {
                let name = normalize(name);
                if name == "python" || (is_main && described.contains(&name)) {
                    continue;
                }
                let scope = match group_scope(group) {
                    DependencyScope::Compile if is_optional(spec) => DependencyScope::Optional,
                    scope => scope,
                };
                direct.push((name, scope));
            }
        }
    }
    Project {
        name: text("name"),
        version: text("version"),
        direct,
        declares,
    }
}

pub(crate) fn parse(manifest: &mut Manifest<'_>) -> Result<Draft> {
    let lock: Lock = files::toml(&manifest.read()?)?;
    if lock.package.len() > MAX_PACKAGES {
        return Err(ParseError::TooManyPackages);
    }
    let project = manifest
        .companion("pyproject.toml", files::toml::<Table>)
        .map(|table| read_project(&table));

    let mut draft = Draft::new(Ecosystem::PyPi);
    let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
    for package in &lock.package {
        let name = normalize(&package.name);
        let (origin, host) = origin(package.source.as_ref());
        let index = draft.add(
            DependencyPackage::new(&name, &package.version)
                .with_origin(origin, host)
                .with_scope(locked_scope(package)),
        );
        by_name.entry(name).or_default().push(index);
    }
    let targets = |name: &str| by_name.get(name).map(Vec::as_slice).unwrap_or_default();
    // Packages were added first, in lock order.
    for (position, package) in lock.package.iter().enumerate() {
        for (name, spec) in &package.dependencies {
            let scope = if is_optional(spec) {
                DependencyScope::Optional
            } else {
                DependencyScope::Compile
            };
            for &child in targets(&normalize(name)) {
                draft.link(position, child, scope);
            }
        }
    }

    let name = project
        .as_ref()
        .and_then(|p| p.name.as_deref())
        .map_or_else(|| normalize(&manifest.directory_name()), normalize);
    let version = project.as_ref().and_then(|p| p.version.clone());
    let root = draft.add_root(
        DependencyPackage::new(name, version.unwrap_or_default())
            .with_origin(PackageOrigin::Workspace, None),
    );
    match project.filter(|p| p.declares) {
        Some(project) => {
            for (name, scope) in project.direct {
                for &child in targets(&name) {
                    draft.link(root, child, scope);
                }
            }
        }
        None => draft.infer_direct(root),
    }
    Ok(draft)
}
