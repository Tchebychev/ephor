//! `gradle.lockfile`: a flat list of resolved modules with the configurations using them.

use ephor_core::dependencies::{DependencyPackage, DependencyScope, Ecosystem, PackageOrigin};

use crate::files::{ParseError, Result, MAX_PACKAGES};
use crate::model::Draft;
use crate::Manifest;

/// `rootProject.name = "…"` of a settings script, when written literally.
fn root_project_name(settings: &str) -> Option<String> {
    settings.lines().find_map(|line| {
        let value = line
            .trim()
            .strip_prefix("rootProject.name")?
            .trim_start()
            .strip_prefix('=')?
            .trim();
        let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''))?;
        let name = value[1..].split(quote).next()?;
        (!name.is_empty() && !name.contains('$')).then(|| name.to_owned())
    })
}

pub(crate) fn parse(manifest: &mut Manifest<'_>) -> Result<Draft> {
    let text = manifest.read()?;
    let name = ["settings.gradle", "settings.gradle.kts"]
        .into_iter()
        .find_map(|file| {
            manifest
                .companion(file, |s| Ok(root_project_name(s)))
                .flatten()
        })
        .unwrap_or_else(|| manifest.directory_name());

    let mut draft = Draft::new(Ecosystem::Maven);
    draft.flat();
    draft.add_root(DependencyPackage::new(name, "").with_origin(PackageOrigin::Workspace, None));
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let invalid = ParseError::Syntax {
            format: "gradle.lockfile",
            line: number + 1,
        };
        let Some((module, configurations)) = line.split_once('=') else {
            return Err(invalid);
        };
        if module == "empty" {
            continue;
        }
        let [group, artifact, version] = module.split(':').collect::<Vec<_>>()[..] else {
            return Err(invalid);
        };
        let configurations = configurations.split(',').filter(|c| !c.is_empty());
        let scope = DependencyScope::of_gradle_configurations(configurations);
        draft.add(DependencyPackage::new(format!("{group}:{artifact}"), version).with_scope(scope));
        if draft.packages.len() > MAX_PACKAGES {
            return Err(ParseError::TooManyPackages);
        }
    }
    Ok(draft)
}
