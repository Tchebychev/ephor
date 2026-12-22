//! `NuGet` `packages.lock.json`, target frameworks merged.

use std::collections::{BTreeMap, HashMap, HashSet};

use ephor_core::dependencies::{DependencyPackage, DependencyScope, Ecosystem, PackageOrigin};
use serde::Deserialize;

use crate::files::{self, ParseError, Result, MAX_PACKAGES};
use crate::model::Draft;
use crate::Manifest;

#[derive(Debug, Deserialize)]
struct Lock {
    dependencies: BTreeMap<String, BTreeMap<String, Entry>>,
}

#[derive(Debug, Deserialize)]
struct Entry {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    resolved: String,
    #[serde(default)]
    dependencies: BTreeMap<String, String>,
}

pub(crate) fn parse(manifest: &mut Manifest<'_>) -> Result<Draft> {
    let lock: Lock = files::json(&manifest.read()?)?;
    if lock.dependencies.values().map(BTreeMap::len).sum::<usize>() > MAX_PACKAGES {
        return Err(ParseError::TooManyPackages);
    }
    let mut draft = Draft::new(Ecosystem::NuGet);
    let root = draft.add_root(
        DependencyPackage::new(manifest.directory_name(), "")
            .with_origin(PackageOrigin::Workspace, None),
    );
    // NuGet ids are case-insensitive.
    let mut indices: HashMap<(String, &str), usize> = HashMap::new();
    for framework in lock.dependencies.values() {
        let mut names = HashMap::with_capacity(framework.len());
        let mut required = HashSet::new();
        for (name, entry) in framework {
            let lower = name.to_ascii_lowercase();
            let index = *indices
                .entry((lower.clone(), &entry.resolved))
                .or_insert_with(|| {
                    let origin = if entry.kind == "Project" {
                        PackageOrigin::Workspace
                    } else {
                        PackageOrigin::Unknown
                    };
                    draft.add(
                        DependencyPackage::new(name, &entry.resolved).with_origin(origin, None),
                    )
                });
            names.insert(lower, index);
        }
        for (name, entry) in framework {
            let parent = names[&name.to_ascii_lowercase()];
            for dependency in entry.dependencies.keys() {
                let dependency = dependency.to_ascii_lowercase();
                match names.get(&dependency) {
                    Some(&child) => draft.link(parent, child, DependencyScope::Compile),
                    None => draft.missing(parent, &dependency),
                }
                required.insert(dependency);
            }
        }
        // Referenced projects are direct unless another entry brings them in.
        for (name, entry) in framework {
            let lower = name.to_ascii_lowercase();
            if entry.kind == "Direct" || (entry.kind == "Project" && !required.contains(&lower)) {
                draft.link(root, names[&lower], DependencyScope::Compile);
            }
        }
    }
    Ok(draft)
}
