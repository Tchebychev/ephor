//! Artifact coordinates as maven-resolver sees them.

use std::collections::BTreeSet;
use std::sync::Arc;

use rv_maven_model::Dependency;

/// The identity Maven mediates on: versions of the same key conflict.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct ConflictKey {
    pub group_id: String,
    pub artifact_id: String,
    pub extension: String,
    pub classifier: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[allow(clippy::struct_field_names)] // `artifact_id` is Maven's name.
pub(crate) struct Artifact {
    pub group_id: String,
    pub artifact_id: String,
    pub version: String,
    pub extension: String,
    pub classifier: String,
    /// Declared type (`jar`, `pom`, `test-jar`…), which `dependency:tree` shows.
    pub type_: String,
    /// war, ear, rar and par bundle their dependencies, which are not followed.
    pub includes_dependencies: bool,
    /// A `system` artifact has a local file and no POM.
    pub system_path: bool,
}

impl Artifact {
    pub fn key(&self) -> ConflictKey {
        ConflictKey {
            group_id: self.group_id.clone(),
            artifact_id: self.artifact_id.clone(),
            extension: self.extension.clone(),
            classifier: self.classifier.clone(),
        }
    }

    /// `1.0-SNAPSHOT` for a timestamped snapshot, else the version.
    pub fn base_version(&self) -> String {
        rv_maven_types::snapshot_base_version(&self.version).unwrap_or_else(|| self.version.clone())
    }

    pub fn name(&self) -> String {
        format!("{}:{}", self.group_id, self.artifact_id)
    }
}

impl std::fmt::Display for Artifact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}:{}", self.group_id, self.artifact_id, self.version)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Dep {
    pub artifact: Artifact,
    pub scope: String,
    pub optional: Option<bool>,
    pub exclusions: Arc<BTreeSet<(String, String)>>,
}

impl Dep {
    pub fn is_optional(&self) -> bool {
        self.optional == Some(true)
    }

    /// Converts a model declaration. Direct declarations default to `compile`; managed ones
    /// keep an empty scope so that they do not override anything.
    pub fn from_model(dependency: &Dependency, default_scope: &str) -> Self {
        let type_ = dependency
            .type_
            .as_deref()
            .filter(|t| !t.is_empty())
            .unwrap_or("jar");
        let handler = ArtifactType::of(type_);
        let classifier = match dependency.classifier.as_deref() {
            Some(classifier) if !classifier.is_empty() => classifier,
            _ => handler.classifier,
        };
        let scope = dependency
            .scope
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(default_scope);
        Self {
            artifact: Artifact {
                group_id: dependency.group_id.clone(),
                artifact_id: dependency.artifact_id.clone(),
                version: dependency.version.clone().unwrap_or_default(),
                extension: handler.extension(type_).to_string(),
                classifier: classifier.to_string(),
                type_: type_.to_string(),
                includes_dependencies: handler.includes_dependencies,
                system_path: dependency
                    .system_path
                    .as_deref()
                    .is_some_and(|path| !path.is_empty()),
            },
            scope: scope.to_string(),
            optional: dependency
                .optional
                .as_deref()
                .map(|optional| optional.eq_ignore_ascii_case("true")),
            exclusions: Arc::new(
                dependency
                    .exclusions
                    .iter()
                    .map(|e| (e.group_id.clone(), e.artifact_id.clone()))
                    .collect(),
            ),
        }
    }
}

/// Maven 3.9's core artifact handlers (`MavenRepositorySystemUtils`).
pub(crate) struct ArtifactType {
    extension: Option<&'static str>,
    pub classifier: &'static str,
    pub includes_dependencies: bool,
}

impl ArtifactType {
    pub fn of(type_: &str) -> Self {
        let (extension, classifier, includes_dependencies) = match type_ {
            "maven-plugin" | "jar" | "ejb" => (Some("jar"), "", false),
            "ejb-client" => (Some("jar"), "client", false),
            "test-jar" => (Some("jar"), "tests", false),
            "javadoc" => (Some("jar"), "javadoc", false),
            "java-source" => (Some("jar"), "sources", false),
            "war" => (Some("war"), "", true),
            "ear" => (Some("ear"), "", true),
            "rar" => (Some("rar"), "", true),
            "par" => (Some("par"), "", true),
            _ => (None, "", false),
        };
        Self {
            extension,
            classifier,
            includes_dependencies,
        }
    }

    pub fn extension<'a>(&self, type_: &'a str) -> &'a str {
        self.extension.unwrap_or(type_)
    }
}
