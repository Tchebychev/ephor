//! Direct dependencies of a `pom.xml`, offline: parents and imported BOMs are not read.

use std::collections::HashMap;

use ephor_core::dependencies::{DependencyPackage, DependencyScope, Ecosystem, PackageOrigin};
use rv_maven_model::{decode_pom, Dependency, Pom};

use crate::files::{ParseError, Result, MAX_PACKAGES};
use crate::model::Draft;
use crate::Manifest;

const UNRESOLVED: &str = "version managed by a parent or BOM: resolve online";

/// Expands `${…}` expressions from the POM's own properties and coordinates.
struct Interpolator<'a> {
    pom: &'a Pom,
}

impl Interpolator<'_> {
    fn property(&self, name: &str) -> Option<&str> {
        let parent = self.pom.parent.as_ref();
        let builtin = name
            .strip_prefix("project.")
            .or_else(|| name.strip_prefix("pom."))
            .unwrap_or(name);
        let value = match builtin {
            "groupId" => self
                .pom
                .group_id
                .as_deref()
                .or_else(|| Some(parent?.group_id.as_str())),
            "artifactId" => self.pom.artifact_id.as_deref(),
            "version" => self
                .pom
                .version
                .as_deref()
                .or_else(|| Some(parent?.version.as_str())),
            "parent.groupId" => parent.map(|p| p.group_id.as_str()),
            "parent.artifactId" => parent.map(|p| p.artifact_id.as_str()),
            "parent.version" => parent.map(|p| p.version.as_str()),
            _ => None,
        };
        value.or_else(|| self.pom.properties.get(name).map(String::as_str))
    }

    /// `None` when an expression cannot be resolved.
    fn expand(&self, text: &str) -> Option<String> {
        let mut expanded = text.to_owned();
        // Bounded so that self-referencing properties cannot loop or grow without end.
        for _ in 0..32 {
            let Some(start) = expanded.find("${") else {
                return Some(expanded);
            };
            let end = start + expanded[start..].find('}')?;
            let value = self.property(&expanded[start + 2..end])?.to_owned();
            expanded.replace_range(start..=end, &value);
            if expanded.len() > 4096 {
                break;
            }
        }
        None
    }

    fn expand_or_keep(&self, text: &str) -> String {
        self.expand(text).unwrap_or_else(|| text.to_owned())
    }

    /// A version offline tools can use: ranges and meta versions need the repository. URLs,
    /// which may carry credentials, are not versions.
    fn version(&self, declared: &str) -> Option<String> {
        self.expand(declared).filter(|v| {
            !v.is_empty()
                && !v.starts_with(['[', '('])
                && !v.contains("://")
                && v != "LATEST"
                && v != "RELEASE"
        })
    }

    /// `groupId`, `artifactId`, `type` and classifier: what dependency management matches.
    fn key(&self, dependency: &Dependency) -> (String, String, String, String) {
        (
            self.expand_or_keep(&dependency.group_id),
            self.expand_or_keep(&dependency.artifact_id),
            self.expand_or_keep(dependency.type_.as_deref().unwrap_or("jar")),
            self.expand_or_keep(dependency.classifier.as_deref().unwrap_or_default()),
        )
    }
}

pub(crate) fn parse(manifest: &mut Manifest<'_>) -> Result<Draft> {
    let invalid = |_| ParseError::Invalid("POM XML");
    let bytes = manifest.files.read_bytes(manifest.path)?;
    let text = decode_pom(&bytes).map_err(invalid)?;
    let pom = Pom::parse(&text).map_err(invalid)?;
    if pom.dependencies.len() > MAX_PACKAGES {
        return Err(ParseError::TooManyPackages);
    }
    let model = Interpolator { pom: &pom };

    let mut draft = Draft::new(Ecosystem::Maven);
    draft.flat();
    let artifact = pom
        .artifact_id
        .as_deref()
        .ok_or(ParseError::Invalid("POM XML"))?;
    let group = pom
        .group_id
        .as_deref()
        .or_else(|| Some(pom.parent.as_ref()?.group_id.as_str()))
        .unwrap_or_default();
    let version = pom
        .version
        .as_deref()
        .or_else(|| Some(pom.parent.as_ref()?.version.as_str()))
        .and_then(|v| model.version(v));
    let name = format!(
        "{}:{}",
        model.expand_or_keep(group),
        model.expand_or_keep(artifact)
    );
    let root = draft.add_root(
        DependencyPackage::new(name, version.unwrap_or_default())
            .with_origin(PackageOrigin::Workspace, None),
    );

    let managed: HashMap<_, &Dependency> = pom
        .dependency_management
        .iter()
        .flat_map(|management| &management.dependencies)
        .filter(|d| d.scope.as_deref() != Some("import"))
        .map(|d| (model.key(d), d))
        .collect();
    // Maven keeps the last of duplicate declarations.
    let mut declared: Vec<(_, &Dependency)> = Vec::new();
    let mut positions = HashMap::new();
    for dependency in &pom.dependencies {
        let key = model.key(dependency);
        if let Some(&position) = positions.get(&key) {
            declared[position] = (key, dependency);
        } else {
            positions.insert(key.clone(), declared.len());
            declared.push((key, dependency));
        }
    }

    for (key, dependency) in declared {
        let management = managed.get(&key);
        let version = dependency
            .version
            .as_deref()
            .or_else(|| management?.version.as_deref())
            .and_then(|v| model.version(v));
        let scope = dependency
            .scope
            .as_deref()
            .or_else(|| management?.scope.as_deref())
            .map(|s| model.expand_or_keep(s));
        let optional = dependency
            .optional
            .as_deref()
            .is_some_and(|o| model.expand_or_keep(o) == "true");
        let scope = match scope.as_deref() {
            Some("test") => DependencyScope::Test,
            Some("provided") => DependencyScope::Provided,
            Some("system") => DependencyScope::System,
            Some("import") => continue,
            _ if optional => DependencyScope::Optional,
            Some("runtime") => DependencyScope::Runtime,
            _ => DependencyScope::Compile,
        };
        let origin = if scope == DependencyScope::System {
            PackageOrigin::Path
        } else {
            PackageOrigin::Unknown
        };
        let (group, artifact, type_, _) = key;
        let mut package = DependencyPackage::new(
            format!("{group}:{artifact}"),
            version.clone().unwrap_or_default(),
        )
        .with_origin(origin, None);
        package.classifier = dependency
            .effective_classifier()
            .map(|c| model.expand_or_keep(c));
        package.package_type = Some(type_).filter(|t| t != "jar");
        package.problem = version.is_none().then(|| UNRESOLVED.to_owned());
        let index = draft.add(package);
        draft.link(root, index, scope);
    }
    Ok(draft)
}
