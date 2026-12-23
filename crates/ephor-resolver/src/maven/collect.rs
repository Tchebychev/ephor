//! Depth-first dependency collection, following maven-resolver 1.9 (`DfDependencyCollector`,
//! the Maven 3.9 selectors and `ClassicDependencyManager`).

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use ephor_core::dependencies::PackageOrigin;
use rv_maven_types::{Version, VersionRange, VersionReq};

use super::artifact::{Artifact, ConflictKey, Dep};
use super::repository::{self, Repo, Repos};
use super::versions;

const MAX_NODES: usize = 100_000;
const MAX_DEPTH: usize = 128;

/// What reading one artifact's POM gives the collector.
#[derive(Debug, Clone)]
pub(crate) struct Descriptor {
    /// The artifact after relocations.
    pub artifact: Artifact,
    /// The coordinates relocated from.
    pub relocations: Vec<ConflictKey>,
    pub dependencies: Arc<Vec<Dep>>,
    pub managed: Arc<Vec<Dep>>,
    pub repositories: Vec<Arc<Repo>>,
    pub provenance: Provenance,
}

/// Where a package comes from, and what could not be determined about it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Provenance {
    pub origin: PackageOrigin,
    pub registry_host: Option<String>,
    pub problem: Option<String>,
}

pub(crate) trait Descriptors {
    /// The versions a declaration designates; more than one for a range.
    fn versions(&self, artifact: &Artifact, repos: &Repos) -> Result<Vec<String>, String>;
    fn descriptor(&self, artifact: &Artifact, repos: &Repos) -> Descriptor;
}

#[derive(Debug)]
pub(crate) struct Node {
    /// `None` for the project itself.
    pub dependency: Option<Dep>,
    pub artifact: Artifact,
    /// Index into [`Tree::lists`]; identical subtrees share one list, as in maven-resolver.
    pub children: usize,
    pub relocations: Vec<ConflictKey>,
    pub managed_scope: bool,
    pub managed_optional: bool,
    pub ranges: Option<Vec<VersionRange>>,
    pub version: Version,
    pub provenance: Provenance,
}

#[derive(Debug)]
pub(crate) struct Tree {
    pub nodes: Vec<Node>,
    pub lists: Vec<Vec<usize>>,
    pub root: usize,
    /// Collection stopped at a safety limit.
    pub truncated: bool,
}

/// The `AndDependencySelector` of a Maven session.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Selector {
    /// `ScopeDependencySelector`: `test` and `provided` are not followed transitively.
    transitive: bool,
    /// `OptionalDependencySelector`: optional ones are kept for the first two levels.
    depth: u8,
    exclusions: Arc<BTreeSet<(String, String)>>,
}

impl Selector {
    fn selects(&self, dependency: &Dep) -> bool {
        if self.transitive && matches!(dependency.scope.as_str(), "test" | "provided") {
            return false;
        }
        if self.depth >= 2 && dependency.is_optional() {
            return false;
        }
        let matches = |pattern: &str, value: &str| pattern == "*" || pattern == value;
        !self.exclusions.iter().any(|(group_id, artifact_id)| {
            matches(artifact_id, &dependency.artifact.artifact_id)
                && matches(group_id, &dependency.artifact.group_id)
        })
    }

    fn derive(&self, dependency: Option<&Dep>) -> Self {
        let mut exclusions = Arc::clone(&self.exclusions);
        if let Some(dependency) = dependency {
            if !dependency.exclusions.is_subset(&exclusions) {
                let mut merged = BTreeSet::clone(&exclusions);
                merged.extend(dependency.exclusions.iter().cloned());
                exclusions = Arc::new(merged);
            }
        }
        Self {
            transitive: self.transitive || dependency.is_some(),
            depth: (self.depth + 1).min(2),
            exclusions,
        }
    }
}

#[derive(Debug, Default)]
struct Management {
    versions: HashMap<ConflictKey, String>,
    scopes: HashMap<ConflictKey, String>,
    optionals: HashMap<ConflictKey, bool>,
    exclusions: HashMap<ConflictKey, BTreeSet<(String, String)>>,
}

/// `ClassicDependencyManager`: only the project's `dependencyManagement` applies, to
/// transitive dependencies; its exclusions apply to direct ones too.
#[derive(Debug, Clone)]
struct Manager {
    depth: u8,
    managed: Arc<Management>,
}

struct Managed {
    dependency: Dep,
    scope: bool,
    optional: bool,
}

impl Manager {
    fn derive(&self, managed: &[Dep]) -> Self {
        match self.depth {
            0 => {
                let mut management = Management::default();
                for entry in managed {
                    let key = entry.artifact.key();
                    if !entry.artifact.version.is_empty() {
                        management
                            .versions
                            .entry(key.clone())
                            .or_insert_with(|| entry.artifact.version.clone());
                    }
                    if !entry.scope.is_empty() {
                        management
                            .scopes
                            .entry(key.clone())
                            .or_insert_with(|| entry.scope.clone());
                    }
                    if let Some(optional) = entry.optional {
                        management.optionals.entry(key.clone()).or_insert(optional);
                    }
                    if !entry.exclusions.is_empty() {
                        management
                            .exclusions
                            .entry(key)
                            .or_default()
                            .extend(entry.exclusions.iter().cloned());
                    }
                }
                Self {
                    depth: 1,
                    managed: Arc::new(management),
                }
            }
            depth => Self {
                depth: (depth + 1).min(2),
                managed: Arc::clone(&self.managed),
            },
        }
    }

    fn manage(&self, mut dependency: Dep, disable_version: bool) -> Managed {
        let key = dependency.artifact.key();
        let mut scope = false;
        let mut optional = false;
        if self.depth >= 2 {
            if let Some(version) = self.managed.versions.get(&key) {
                if !disable_version {
                    dependency.artifact.version.clone_from(version);
                }
            }
            if let Some(managed) = self.managed.scopes.get(&key) {
                dependency.scope.clone_from(managed);
                if managed != "system" {
                    dependency.artifact.system_path = false;
                }
                scope = true;
            }
            if let Some(&managed) = self.managed.optionals.get(&key) {
                dependency.optional = Some(managed);
                optional = true;
            }
        }
        if let Some(exclusions) = self.managed.exclusions.get(&key) {
            let mut merged = BTreeSet::clone(&dependency.exclusions);
            merged.extend(exclusions.iter().cloned());
            dependency.exclusions = Arc::new(merged);
        }
        Managed {
            dependency,
            scope,
            optional,
        }
    }
}

#[derive(Debug, Hash, PartialEq, Eq)]
struct PoolKey {
    artifact: Artifact,
    repositories: String,
    selector: Selector,
    depth: u8,
}

struct Collector<'d> {
    descriptors: &'d dyn Descriptors,
    tree: Tree,
    pool: HashMap<PoolKey, usize>,
    stack: Vec<usize>,
}

#[derive(Clone)]
struct Scope {
    repositories: Repos,
    selector: Selector,
    manager: Manager,
}

/// Collects the graph of a project's direct dependencies and `dependencyManagement`.
pub(crate) fn collect(
    descriptors: &dyn Descriptors,
    root: Artifact,
    provenance: Provenance,
    repositories: Repos,
    dependencies: &[Dep],
    managed: &[Dep],
) -> Tree {
    let version = Version::unresolved(&root.version);
    let tree = Tree {
        nodes: vec![Node {
            dependency: None,
            artifact: root,
            children: 0,
            relocations: Vec::new(),
            managed_scope: false,
            managed_optional: false,
            ranges: None,
            version,
            provenance,
        }],
        lists: vec![Vec::new()],
        root: 0,
        truncated: false,
    };
    let mut collector = Collector {
        descriptors,
        tree,
        pool: HashMap::new(),
        stack: vec![0],
    };
    let session = Selector {
        transitive: false,
        depth: 0,
        exclusions: Arc::default(),
    };
    let scope = Scope {
        repositories,
        selector: session.derive(None),
        manager: Manager {
            depth: 0,
            managed: Arc::default(),
        }
        .derive(managed),
    };
    for dependency in dependencies {
        collector.process(dependency.clone(), &scope, &[], false);
    }
    collector.tree
}

impl Collector<'_> {
    fn process(
        &mut self,
        dependency: Dep,
        scope: &Scope,
        relocations: &[ConflictKey],
        disable_version_management: bool,
    ) {
        if !scope.selector.selects(&dependency) {
            return;
        }
        if self.tree.nodes.len() >= MAX_NODES || self.stack.len() > MAX_DEPTH {
            self.tree.truncated = true;
            return;
        }
        let managed = scope.manager.manage(dependency, disable_version_management);
        let dependency = &managed.dependency;
        let no_descriptor = dependency.artifact.system_path;
        let spec = dependency.artifact.version.clone();
        let found = if no_descriptor {
            Ok(vec![spec.clone()])
        } else {
            self.descriptors
                .versions(&dependency.artifact, &scope.repositories)
        };
        let versions = match found {
            Ok(versions) => versions,
            Err(problem) => {
                let provenance = Provenance {
                    problem: Some(problem),
                    ..Provenance::default()
                };
                let list = self.new_list();
                self.add_child(&managed, dependency.clone(), &spec, None, list, relocations)
                    .provenance = provenance;
                return;
            }
        };
        let ranges = ranges(&spec);
        for version in versions {
            let mut declared = dependency.clone();
            declared.artifact.version.clone_from(&version);
            let descriptor = if no_descriptor {
                system_descriptor(declared.artifact.clone())
            } else {
                self.descriptors
                    .descriptor(&declared.artifact, &scope.repositories)
            };
            let original = std::mem::replace(&mut declared.artifact, descriptor.artifact.clone());
            // A back edge to an ancestor of the same artifact ends the recursion.
            let cycle = self.stack.iter().rev().copied().find(|&ancestor| {
                self.tree.nodes[ancestor].artifact.key() == declared.artifact.key()
            });
            if let Some(ancestor) = cycle {
                if self.tree.nodes[ancestor].dependency.is_some() {
                    let list = self.tree.nodes[ancestor].children;
                    self.add_child(
                        &managed,
                        declared,
                        &version,
                        ranges.clone(),
                        list,
                        relocations,
                    )
                    .provenance = descriptor.provenance;
                    continue;
                }
            }
            if !descriptor.relocations.is_empty() {
                let same_artifact = original.group_id == declared.artifact.group_id
                    && original.artifact_id == declared.artifact.artifact_id;
                self.process(declared, scope, &descriptor.relocations, same_artifact);
                return;
            }
            let list = self.new_list();
            self.add_child(
                &managed,
                declared.clone(),
                &version,
                ranges.clone(),
                list,
                relocations,
            )
            .provenance = descriptor.provenance.clone();
            let traverse = !no_descriptor && !declared.artifact.includes_dependencies;
            if traverse && !descriptor.dependencies.is_empty() {
                self.recurse(self.tree.nodes.len() - 1, &declared, scope, &descriptor);
            }
        }
    }

    /// Collects the dependencies of `child`, sharing the list of an identical subtree.
    fn recurse(&mut self, child: usize, declared: &Dep, scope: &Scope, descriptor: &Descriptor) {
        let repositories =
            repository::aggregate(&scope.repositories, descriptor.repositories.iter().cloned());
        let inner = Scope {
            selector: scope.selector.derive(Some(declared)),
            manager: scope.manager.derive(&descriptor.managed),
            repositories,
        };
        let key = PoolKey {
            artifact: declared.artifact.clone(),
            repositories: repository::key(&inner.repositories),
            selector: inner.selector.clone(),
            depth: inner.manager.depth,
        };
        if let Some(&shared) = self.pool.get(&key) {
            self.tree.nodes[child].children = shared;
            return;
        }
        self.pool.insert(key, self.tree.nodes[child].children);
        self.stack.push(child);
        for dependency in descriptor.dependencies.iter() {
            self.process(dependency.clone(), &inner, &[], false);
        }
        self.stack.pop();
    }

    fn new_list(&mut self) -> usize {
        self.tree.lists.push(Vec::new());
        self.tree.lists.len() - 1
    }

    /// Appends a node to the children of the current parent.
    fn add_child(
        &mut self,
        managed: &Managed,
        dependency: Dep,
        version: &str,
        ranges: Option<Vec<VersionRange>>,
        children: usize,
        relocations: &[ConflictKey],
    ) -> &mut Node {
        let index = self.tree.nodes.len();
        let parent = self.stack.last().copied().unwrap_or(self.tree.root);
        let list = self.tree.nodes[parent].children;
        self.tree.lists[list].push(index);
        self.tree.nodes.push(Node {
            artifact: dependency.artifact.clone(),
            version: Version::unresolved(version),
            dependency: Some(dependency),
            children,
            relocations: relocations.to_vec(),
            managed_scope: managed.scope,
            managed_optional: managed.optional,
            ranges,
            provenance: Provenance::default(),
        });
        &mut self.tree.nodes[index]
    }
}

/// The ranges of a version constraint; `None` for a soft version.
fn ranges(spec: &str) -> Option<Vec<VersionRange>> {
    if !versions::is_range(spec) {
        return None;
    }
    match VersionReq::parse(spec) {
        Ok(VersionReq::Ranges(ranges)) => Some(ranges),
        Ok(VersionReq::Exact(version)) => VersionRange::parse(&format!("[{version}]"))
            .ok()
            .map(|range| vec![range]),
        _ => None,
    }
}

fn system_descriptor(artifact: Artifact) -> Descriptor {
    Descriptor {
        artifact,
        relocations: Vec::new(),
        dependencies: Arc::default(),
        managed: Arc::default(),
        repositories: Vec::new(),
        provenance: Provenance {
            origin: PackageOrigin::Path,
            ..Provenance::default()
        },
    }
}
