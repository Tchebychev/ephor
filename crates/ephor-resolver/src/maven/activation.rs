//! Adapts POM profile activations to what can be known without running Java, and reports
//! the ones that depend on this machine.

use std::path::{Component, Path};

use rv_maven_model::{ActivationContext, Dependency, Pom, Profile};

use super::host::{self, Host};
use crate::documents::Warnings;
use crate::local;

pub(crate) fn prepare(
    pom: &mut Pom,
    context: &ActivationContext,
    host: &Host,
    boundary: &Path,
    label: &str,
    warnings: &Warnings,
) {
    if pom.profiles.iter().all(|p| p.activation.is_none()) {
        return;
    }
    let referencing: Vec<String> = pom
        .dependencies
        .iter()
        .chain(
            pom.dependency_management
                .iter()
                .flat_map(|m| &m.dependencies),
        )
        .flat_map(texts)
        .filter(|text| text.contains("${"))
        .collect();
    for profile in &mut pom.profiles {
        let affects = affects_resolution(profile, &referencing);
        let id = profile.id.clone();
        let Some(activation) = &mut profile.activation else {
            continue;
        };
        if affects && (activation.jdk.is_some() || activation.os.is_some()) {
            warnings.group(
                format!(
                    "profiles activated by the JDK or OS were evaluated for {}",
                    host.describe()
                ),
                format!("`{id}` of {label}"),
            );
        }
        if let Some(property) = &mut activation.property {
            let raw = property.name.clone().unwrap_or_default();
            let (negation, name) = raw
                .strip_prefix('!')
                .map_or(("", raw.as_str()), |name| ("!", name));
            let presence = property.value.as_deref().is_none_or(str::is_empty);
            let readable = name.is_empty()
                || name.contains("${")
                || host::knows_property(context, name)
                || (presence && host::always_present(name));
            if !readable {
                property.name = Some(format!("{negation}ephor.unknown.{name}"));
                if affects {
                    warnings.group(
                        "profiles testing system properties unknown without running Java \
                         treated them as unset"
                            .to_string(),
                        format!("`{name}` in `{id}` of {label}"),
                    );
                }
            }
        }
        if let Some(file) = &mut activation.file {
            let inside = [&file.exists, &file.missing]
                .into_iter()
                .flatten()
                .filter(|path| !path.is_empty())
                .all(|path| {
                    context
                        .base_dir
                        .as_deref()
                        .is_some_and(|base| in_project(path, base, boundary))
                });
            if !inside {
                // An empty condition never holds; `activeByDefault` still applies.
                file.exists = None;
                file.missing = None;
                if affects {
                    warnings.group(
                        "`<file>` conditions testing paths outside the project were ignored"
                            .to_string(),
                        format!("`{id}` of {label}"),
                    );
                }
            }
        }
    }
}

/// Whether a `<file>` condition path stays in the analyzed project: testing any other path
/// would probe the machine running the analysis.
fn in_project(path: &str, base_dir: &Path, boundary: &Path) -> bool {
    let (directory, rest) = [
        ("${basedir}", base_dir),
        ("${project.basedir}", base_dir),
        ("${project.rootDirectory}", boundary),
        ("${maven.multiModuleProjectDirectory}", boundary),
    ]
    .into_iter()
    .find_map(|(prefix, directory)| {
        let rest = path.strip_prefix(prefix)?;
        Some((directory, rest.trim_start_matches(['/', '\\'])))
    })
    .unwrap_or((base_dir, path));
    let mut leading = true;
    for component in Path::new(rest).components() {
        match component {
            Component::Prefix(_) | Component::RootDir => return false,
            // `..` after a directory may resolve through a link.
            Component::ParentDir if !leading => return false,
            Component::Normal(_) => leading = false,
            _ => {}
        }
    }
    if rest.contains("${") {
        return false;
    }
    let path = local::lexical(&directory.join(rest));
    // Links are followed from the deepest existing directory.
    path.ancestors()
        .find(|ancestor| ancestor.symlink_metadata().is_ok())
        .is_some_and(|ancestor| local::within(ancestor, boundary))
}

fn texts(dependency: &Dependency) -> impl Iterator<Item = String> + '_ {
    [
        Some(&dependency.group_id),
        Some(&dependency.artifact_id),
        dependency.version.as_ref(),
        dependency.type_.as_ref(),
        dependency.classifier.as_ref(),
        dependency.scope.as_ref(),
    ]
    .into_iter()
    .flatten()
    .cloned()
}

/// Whether activating `profile` can change the dependency graph.
fn affects_resolution(profile: &Profile, referencing: &[String]) -> bool {
    !profile.dependencies.is_empty()
        || profile
            .dependency_management
            .as_ref()
            .is_some_and(|m| !m.dependencies.is_empty())
        || !profile.repositories.is_empty()
        || profile.properties.iter().any(|(key, _)| {
            let reference = format!("${{{key}}}");
            referencing.iter().any(|text| text.contains(&reference))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_conditions_only_test_the_analyzed_project() {
        let project = Path::new(env!("CARGO_MANIFEST_DIR"))
            .canonicalize()
            .expect("crate directory");
        let module = host::plain(&project.join("tests"));
        for (path, inside) in [
            ("marker.txt", true),
            ("${basedir}/marker.txt", true),
            ("../Cargo.toml", true),
            ("../../outside", false),
            ("dir/../../outside", false),
            ("${user.home}/.m2/settings.xml", false),
            ("/etc/passwd", false),
        ] {
            assert_eq!(in_project(path, &module, &project), inside, "{path}");
        }
    }
}
