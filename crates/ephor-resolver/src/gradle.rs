//! Links between the modules of a `gradle.lockfile`, from Gradle module metadata or POMs.
//! Versions come from the lockfile; no build script is read or run.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::Path;
use std::sync::Arc;

use ephor_core::dependencies::{
    DependencyGraph, DependencyGraphBuilder, DependencyPackage, DependencyScope, Ecosystem,
    GraphCompleteness, PackageOrigin,
};
use serde::Deserialize;

use crate::documents::{Document, MAX_DOCUMENT_BYTES};
use crate::local;
use crate::maven::{self, repository, Repos};

const MAX_MODULES: usize = 10_000;
const GOOGLE_MAVEN: &str = "https://dl.google.com/dl/android/maven2/";
const MARKER: &str = "published-with-gradle-metadata";

#[derive(Debug, Clone, PartialEq, Eq)]
struct Locked {
    group: String,
    artifact: String,
    version: String,
    configurations: BTreeSet<String>,
}

fn parse_lockfile(text: &str) -> Vec<Locked> {
    let mut locked = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((coordinates, configurations)) = line.split_once('=') else {
            continue;
        };
        let parts: Vec<&str> = coordinates.split(':').collect();
        let [group, artifact, version] = parts.as_slice() else {
            continue;
        };
        locked.push(Locked {
            group: (*group).to_string(),
            artifact: (*artifact).to_string(),
            version: (*version).to_string(),
            configurations: configurations
                .split(',')
                .map(|c| c.trim().to_string())
                .filter(|c| !c.is_empty())
                .collect(),
        });
    }
    locked
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Usage {
    Api,
    Runtime,
}

fn usage(configuration: &str) -> Usage {
    if configuration
        .to_ascii_lowercase()
        .ends_with("compileclasspath")
    {
        Usage::Api
    } else {
        Usage::Runtime
    }
}

/// Where a configuration puts a module, when the offline parser did not tell.
fn scope(configurations: &BTreeSet<String>) -> DependencyScope {
    let is_test = |c: &str| c.starts_with("test") || c.contains("Test");
    let main: Vec<&String> = configurations
        .iter()
        .filter(|c| c.ends_with("lasspath") && !is_test(c))
        .collect();
    let compile = main.iter().any(|c| usage(c) == Usage::Api);
    let runtime = main.iter().any(|c| usage(c) == Usage::Runtime);
    match (compile, runtime) {
        (true, true) => DependencyScope::Compile,
        (false, true) => DependencyScope::Runtime,
        (true, false) => DependencyScope::Provided,
        _ if configurations.iter().any(|c| is_test(c)) => DependencyScope::Test,
        _ => DependencyScope::Build,
    }
}

/// A dependency a module's metadata declares.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Declared {
    group: String,
    artifact: String,
    excludes: Arc<BTreeSet<(String, String)>>,
}

#[derive(Debug, Default)]
struct Metadata {
    api: Vec<Declared>,
    runtime: Vec<Declared>,
    origin: PackageOrigin,
    registry_host: Option<String>,
    problem: Option<String>,
}

#[derive(Deserialize)]
struct GradleModule {
    #[serde(default)]
    variants: Vec<Variant>,
}

#[derive(Deserialize)]
struct Variant {
    #[serde(default)]
    attributes: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    dependencies: Vec<ModuleDependency>,
    #[serde(default, rename = "available-at")]
    available_at: Option<AvailableAt>,
    #[serde(default)]
    capabilities: Vec<Capability>,
}

#[derive(Deserialize)]
struct ModuleDependency {
    group: String,
    module: String,
    #[serde(default)]
    excludes: Vec<Exclude>,
}

#[derive(Deserialize)]
struct Exclude {
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    module: Option<String>,
}

#[derive(Deserialize)]
struct AvailableAt {
    group: String,
    module: String,
}

#[derive(Deserialize)]
struct Capability {
    group: String,
    name: String,
}

impl Variant {
    fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .get(name)
            .and_then(serde_json::Value::as_str)
    }

    /// How well the variant fits a JVM or Android classpath; `None` when it does not.
    fn score(&self, usage: Usage, android: bool, locked: &Locked) -> Option<u32> {
        let usages: &[&str] = match usage {
            Usage::Api => &["java-api", "kotlin-api"],
            Usage::Runtime => &["java-runtime", "kotlin-runtime"],
        };
        if !self
            .attribute("org.gradle.usage")
            .is_some_and(|value| usages.contains(&value))
            || self.attribute("org.gradle.category") == Some("documentation")
        {
            return None;
        }
        // Feature variants such as test fixtures have other capabilities.
        if !self.capabilities.is_empty()
            && !self
                .capabilities
                .iter()
                .any(|c| c.group == locked.group && c.name == locked.artifact)
        {
            return None;
        }
        let platform = self.attribute("org.jetbrains.kotlin.platform.type");
        if platform.is_some_and(|p| !matches!(p, "jvm" | "androidJvm")) {
            return None;
        }
        let environment = self.attribute("org.gradle.jvm.environment");
        let wanted = if android { "android" } else { "standard-jvm" };
        let mut score = match environment {
            Some(environment) if environment == wanted => 8,
            None => 4,
            Some(_) => 0,
        };
        if platform == Some(if android { "androidJvm" } else { "jvm" }) {
            score += 2;
        }
        if self.attribute("org.gradle.dependency.bundling") != Some("shadowed") {
            score += 1;
        }
        Some(score)
    }
}

fn declared_from_variant(variant: &Variant) -> Vec<Declared> {
    let mut declared: Vec<Declared> = variant
        .dependencies
        .iter()
        .map(|dependency| Declared {
            group: dependency.group.clone(),
            artifact: dependency.module.clone(),
            excludes: Arc::new(
                dependency
                    .excludes
                    .iter()
                    .map(|e| {
                        (
                            e.group.clone().unwrap_or_else(|| "*".to_string()),
                            e.module.clone().unwrap_or_else(|| "*".to_string()),
                        )
                    })
                    .collect(),
            ),
        })
        .collect();
    // A Kotlin multiplatform module points at its platform module.
    if let Some(target) = &variant.available_at {
        declared.push(Declared {
            group: target.group.clone(),
            artifact: target.module.clone(),
            excludes: Arc::default(),
        });
    }
    declared
}

struct Reader<'c, 'a> {
    context: &'c maven::Context<'a>,
    repositories: Repos,
    android: bool,
}

impl Reader<'_, '_> {
    fn metadata(&self, locked: &Locked) -> Metadata {
        let pom = self.context.dependency_pom(
            &locked.group,
            &locked.artifact,
            &locked.version,
            &self.repositories,
            None,
        );
        let mut metadata = Metadata {
            origin: pom.provenance.origin,
            registry_host: pom.provenance.registry_host.clone(),
            ..Metadata::default()
        };
        let marked = pom
            .bytes
            .as_ref()
            .is_some_and(|bytes| contains(bytes, MARKER.as_bytes()));
        match self.module_file(locked) {
            Ok(Some((module, origin, host))) => {
                if pom.bytes.is_none() {
                    metadata.origin = origin;
                    metadata.registry_host = host;
                }
                for (usage, target) in [
                    (Usage::Api, &mut metadata.api),
                    (Usage::Runtime, &mut metadata.runtime),
                ] {
                    let best = module
                        .variants
                        .iter()
                        .filter_map(|v| Some((v.score(usage, self.android, locked)?, v)))
                        .max_by_key(|(score, _)| *score);
                    if let Some((_, variant)) = best {
                        *target = declared_from_variant(variant);
                    }
                }
                return metadata;
            }
            Ok(None) if marked => {
                self.context.warnings.group(
                    "Gradle module metadata announced but missing; POM used instead".to_string(),
                    format!("{}:{}:{}", locked.group, locked.artifact, locked.version),
                );
            }
            Ok(None) => {}
            Err(problem) => {
                if marked {
                    metadata.problem = Some(problem);
                    return metadata;
                }
            }
        }
        let Some(effective) = &pom.effective else {
            metadata.problem.clone_from(&pom.provenance.problem);
            return metadata;
        };
        if let Some(relocation) = &effective.relocation {
            let relocated = Declared {
                group: relocation
                    .group_id
                    .clone()
                    .unwrap_or_else(|| locked.group.clone()),
                artifact: relocation
                    .artifact_id
                    .clone()
                    .unwrap_or_else(|| locked.artifact.clone()),
                excludes: Arc::default(),
            };
            metadata.api.push(relocated.clone());
            metadata.runtime.push(relocated);
            return metadata;
        }
        for dependency in &effective.dependencies {
            if dependency.is_optional() {
                continue;
            }
            let declared = Declared {
                group: dependency.artifact.group_id.clone(),
                artifact: dependency.artifact.artifact_id.clone(),
                excludes: Arc::clone(&dependency.exclusions),
            };
            match dependency.scope.as_str() {
                "compile" => {
                    metadata.api.push(declared.clone());
                    metadata.runtime.push(declared);
                }
                "runtime" => metadata.runtime.push(declared),
                _ => {}
            }
        }
        metadata
    }

    #[allow(clippy::type_complexity)]
    fn module_file(
        &self,
        locked: &Locked,
    ) -> Result<Option<(GradleModule, PackageOrigin, Option<String>)>, String> {
        match maven::fetch_file(
            self.context,
            &self.repositories,
            &locked.group,
            &locked.artifact,
            &locked.version,
            "module",
        )? {
            Some((bytes, origin, host)) => serde_json::from_slice(&bytes)
                .map(|module| Some((module, origin, host)))
                .map_err(|_| "invalid Gradle module metadata".to_string()),
            None => Ok(None),
        }
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn excluded(excludes: &BTreeSet<(String, String)>, dependency: &Declared) -> bool {
    let matches = |pattern: &str, value: &str| pattern == "*" || pattern == value;
    excludes.iter().any(|(group, artifact)| {
        matches(group, &dependency.group) && matches(artifact, &dependency.artifact)
    })
}

/// Edges of one configuration. A module's exclusions are those every path to it applies.
fn configuration_edges(
    present: &HashMap<(&str, &str), usize>,
    declared: &dyn Fn(usize) -> Vec<Declared>,
) -> BTreeSet<(usize, usize)> {
    let children: BTreeMap<usize, Vec<(usize, Declared)>> = present
        .values()
        .map(|&module| {
            let children = declared(module)
                .into_iter()
                .filter_map(|d| {
                    let child = *present.get(&(d.group.as_str(), d.artifact.as_str()))?;
                    (child != module).then_some((child, d))
                })
                .collect();
            (module, children)
        })
        .collect();
    let parented: BTreeSet<usize> = children.values().flatten().map(|(c, _)| *c).collect();
    let mut exclusions: BTreeMap<usize, BTreeSet<(String, String)>> = BTreeMap::new();
    let mut queue = VecDeque::new();
    let tops = children.keys().filter(|m| !parented.contains(m));
    // Modules only reachable through cycles start on their own too.
    for &start in tops.chain(children.keys()) {
        if exclusions.contains_key(&start) {
            continue;
        }
        exclusions.insert(start, BTreeSet::new());
        queue.push_back(start);
        while let Some(module) = queue.pop_front() {
            let inherited = exclusions[&module].clone();
            for (child, dependency) in &children[&module] {
                if excluded(&inherited, dependency) {
                    continue;
                }
                let mut through = inherited.clone();
                through.extend(dependency.excludes.iter().cloned());
                let updated = match exclusions.get(child) {
                    None => through,
                    Some(current) => current.intersection(&through).cloned().collect(),
                };
                if exclusions.get(child) != Some(&updated) {
                    exclusions.insert(*child, updated);
                    queue.push_back(*child);
                }
            }
        }
    }
    children
        .iter()
        .flat_map(|(&module, list)| {
            let inherited = &exclusions[&module];
            list.iter()
                .filter(|(_, dependency)| !excluded(inherited, dependency))
                .map(move |(child, _)| (module, *child))
        })
        .collect()
}

/// `rootProject.name`, else the directory name.
fn project_name(directory: &Path, boundary: &Path) -> String {
    for file in ["settings.gradle", "settings.gradle.kts"] {
        if let Document::Found(bytes) =
            local::read_within(&directory.join(file), boundary, MAX_DOCUMENT_BYTES)
        {
            let text = String::from_utf8_lossy(&bytes);
            let name = text.lines().find_map(|line| {
                let value = line.trim().strip_prefix("rootProject.name")?.trim_start();
                let value = value.strip_prefix('=')?.trim();
                let quote = value.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
                value[1..].split(quote).next().map(str::to_string)
            });
            if let Some(name) = name.filter(|n| !n.is_empty()) {
                return name;
            }
        }
    }
    directory
        .canonicalize()
        .ok()
        .and_then(|path| path.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "project".to_string())
}

/// Android builds download from Google's repository, which the lockfile does not name.
fn uses_google(directory: &Path, boundary: &Path) -> bool {
    directory
        .ancestors()
        .take_while(|dir| dir.starts_with(boundary))
        .flat_map(|dir| {
            [
                "settings.gradle",
                "settings.gradle.kts",
                "build.gradle",
                "build.gradle.kts",
            ]
            .map(|file| dir.join(file))
        })
        .any(|path| {
            matches!(local::read_within(&path, boundary, MAX_DOCUMENT_BYTES),
                Document::Found(bytes) if contains(&bytes, b"google()"))
        })
}

/// Rebuilds the graph of one `gradle.lockfile`.
pub(crate) fn resolve(
    context: &maven::Context<'_>,
    graph: &DependencyGraph,
) -> Result<DependencyGraph, String> {
    let path = context.target.join(&graph.manifest);
    let text = match local::read(&path, MAX_DOCUMENT_BYTES) {
        Document::Found(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Document::Missing => return Err("lockfile not found".to_string()),
        Document::Failed(error) => return Err(error),
    };
    let locked = parse_lockfile(&text);
    if locked.len() > MAX_MODULES {
        return Err("too many modules".to_string());
    }
    let directory = path
        .parent()
        .unwrap_or(&context.target)
        .canonicalize()
        .map_err(|e| e.kind().to_string())?;
    let android = locked
        .iter()
        .flat_map(|l| &l.configurations)
        .any(|c| (c.starts_with("debug") || c.starts_with("release")) && c.ends_with("Classpath"));
    let reader = Reader {
        context,
        repositories: repositories(context, &directory),
        android,
    };
    let metadata: Vec<Metadata> = locked.iter().map(|l| reader.metadata(l)).collect();
    let edges = edges(&locked, &metadata);

    let mut builder = DependencyGraphBuilder::new(&graph.manifest, Ecosystem::Maven);
    let root = builder.add_package(
        DependencyPackage::new(project_name(&directory, &context.workspace.boundary), "")
            .with_origin(PackageOrigin::Workspace, None),
    );
    builder.add_root(root);
    let packages: Vec<usize> = locked
        .iter()
        .zip(&metadata)
        .map(|(locked, metadata)| {
            let name = format!("{}:{}", locked.group, locked.artifact);
            let offline = graph
                .packages
                .iter()
                .find(|p| p.name == name && p.version == locked.version)
                .map(|p| p.scope);
            let mut package = DependencyPackage::new(name, &locked.version)
                .with_origin(metadata.origin, metadata.registry_host.clone())
                .with_scope(offline.unwrap_or_else(|| scope(&locked.configurations)));
            package.problem.clone_from(&metadata.problem);
            if package.problem.is_some() {
                builder.degrade(GraphCompleteness::Partial);
            }
            builder.add_package(package)
        })
        .collect();
    for module in without_parent(locked.len(), &edges) {
        builder.add_edge(root, packages[module]);
    }
    for (parent, child) in edges {
        builder.add_edge(packages[parent], packages[child]);
    }
    Ok(builder.finish())
}

/// The settings repositories, plus Google's when the build scripts use it.
fn repositories(context: &maven::Context<'_>, directory: &Path) -> Repos {
    let base = context.config.base();
    if !uses_google(directory, &context.workspace.boundary) {
        return base;
    }
    let google = context.config.repo(
        "google",
        GOOGLE_MAVEN,
        None,
        (true, false),
        repository::Declaration::Settings,
        None,
        context.warnings,
    );
    repository::aggregate(&base, google)
}

/// The links of every configuration.
fn edges(locked: &[Locked], metadata: &[Metadata]) -> BTreeSet<(usize, usize)> {
    let configurations: BTreeSet<&String> = locked.iter().flat_map(|l| &l.configurations).collect();
    let mut edges = BTreeSet::new();
    for configuration in configurations {
        let present: HashMap<(&str, &str), usize> = locked
            .iter()
            .enumerate()
            .filter(|(_, l)| l.configurations.contains(configuration))
            .map(|(index, l)| ((l.group.as_str(), l.artifact.as_str()), index))
            .collect();
        let usage = usage(configuration);
        edges.extend(configuration_edges(&present, &|module| {
            let metadata = &metadata[module];
            if usage == Usage::Api {
                metadata.api.clone()
            } else {
                metadata.runtime.clone()
            }
        }));
    }
    edges
}

/// The modules to link from the project: those nothing requires, and enough of a cycle
/// nothing else reaches.
fn without_parent(count: usize, edges: &BTreeSet<(usize, usize)>) -> Vec<usize> {
    let parented: BTreeSet<usize> = edges.iter().map(|&(_, child)| child).collect();
    let mut linked = Vec::new();
    let mut reached = BTreeSet::new();
    let mut queue = VecDeque::new();
    for module in (0..count).filter(|m| !parented.contains(m)).chain(0..count) {
        if !reached.insert(module) {
            continue;
        }
        linked.push(module);
        queue.push_back(module);
        while let Some(module) = queue.pop_front() {
            for &(_, child) in edges.range((module, 0)..=(module, usize::MAX)) {
                if reached.insert(child) {
                    queue.push_back(child);
                }
            }
        }
    }
    linked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lockfile_lines_give_modules_and_configurations() {
        let locked = parse_lockfile(
            "# comment\ng:a:1.0=compileClasspath,runtimeClasspath\nempty=annotationProcessor\n",
        );
        assert_eq!(locked.len(), 1);
        assert_eq!(locked[0].configurations.len(), 2);
        assert_eq!(scope(&locked[0].configurations), DependencyScope::Compile);
        let test_only = BTreeSet::from(["testRuntimeClasspath".to_string()]);
        assert_eq!(scope(&test_only), DependencyScope::Test);
    }

    #[test]
    fn exclusions_apply_along_every_path() {
        // 0 -> 1 (excluding g:c) -> 2; 3 -> 1 without exclusions.
        let declared = |module: usize| -> Vec<Declared> {
            let on = |artifact: &str, excludes: &[&str]| Declared {
                group: "g".to_string(),
                artifact: artifact.to_string(),
                excludes: Arc::new(
                    excludes
                        .iter()
                        .map(|e| ("g".to_string(), (*e).to_string()))
                        .collect(),
                ),
            };
            match module {
                0 => vec![on("b", &["c"])],
                1 => vec![on("c", &[])],
                3 => vec![on("b", &[])],
                _ => Vec::new(),
            }
        };
        let mut present = HashMap::from([(("g", "a"), 0), (("g", "b"), 1), (("g", "c"), 2)]);
        assert_eq!(
            configuration_edges(&present, &declared),
            BTreeSet::from([(0, 1)])
        );
        present.insert(("g", "d"), 3);
        assert_eq!(
            configuration_edges(&present, &declared),
            BTreeSet::from([(0, 1), (1, 2), (3, 1)])
        );
    }
}
