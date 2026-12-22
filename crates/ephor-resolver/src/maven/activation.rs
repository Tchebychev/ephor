//! Adapts POM profile activations to what can be known without running Java, and reports
//! the ones that depend on this machine.

use rv_maven_model::{ActivationContext, Dependency, Pom, Profile};

use super::host::{self, Host};
use crate::documents::Warnings;

pub(crate) fn prepare(
    pom: &mut Pom,
    context: &ActivationContext,
    host: &Host,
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
        if let (Some(file), Some(home)) = (&mut activation.file, &host.user_home) {
            let home = home.to_string_lossy();
            for path in [&mut file.exists, &mut file.missing].into_iter().flatten() {
                *path = path.replace("${user.home}", &home);
            }
        }
    }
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
