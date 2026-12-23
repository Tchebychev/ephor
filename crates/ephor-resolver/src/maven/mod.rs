//! Maven resolution reproducing `mvn dependency:tree` from POMs only.

mod activation;
mod artifact;
mod collect;
mod conflict;
#[cfg(test)]
mod effective_tests;
mod host;
mod model;
pub(crate) mod repository;
mod versions;
mod workspace;

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ephor_core::dependencies::{
    registry_origin, DependencyGraph, DependencyGraphBuilder, DependencyPackage, DependencyScope,
    Ecosystem, GraphCompleteness, PackageOrigin,
};
use rv_maven_model::{ModelPolicy, Provenance as PomProvenance};

pub(crate) use artifact::{Artifact, ArtifactType};
use collect::{Descriptor, Descriptors, Provenance, Tree};
use host::{Host, Selection};
use model::{Effective, Request};
pub(crate) use repository::Repos;
use repository::{Declaration, Lookup, RepoConfig};
use workspace::Workspace;

use crate::documents::{lock, Documents, Warnings};
use crate::MavenSettings;

const MAX_RELOCATIONS: usize = 10;

/// Everything shared by the Maven and Gradle graphs of one resolution.
pub(crate) struct Context<'a> {
    pub target: PathBuf,
    pub documents: &'a Documents<'a>,
    pub warnings: &'a Warnings,
    pub config: RepoConfig,
    host: Host,
    pub workspace: Workspace,
    selection: Selection,
    modules: Mutex<HashMap<usize, Result<Arc<Effective>, String>>>,
    poms: Mutex<HashMap<PomKey, Arc<PomInfo>>>,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct PomKey {
    group_id: String,
    artifact_id: String,
    version: String,
    repositories: String,
}

/// A dependency's effective POM, or why it is unknown.
pub(crate) struct PomInfo {
    pub effective: Option<Arc<Effective>>,
    pub provenance: Provenance,
    /// The raw POM, when it was read.
    pub bytes: Option<Arc<[u8]>>,
}

impl<'a> Context<'a> {
    pub fn new(
        target: &Path,
        settings: &MavenSettings,
        manifests: &[String],
        documents: &'a Documents<'a>,
        warnings: &'a Warnings,
    ) -> Self {
        let workspace = Workspace::load(target, manifests, warnings);
        let mut host = Host::detect();
        host.os_maven_plugin = workspace.uses_os_maven_plugin;
        let mut selection = Selection::default();
        for profile in &settings.profiles {
            selection.add_profiles(profile);
        }
        Self {
            target: target.to_path_buf(),
            documents,
            warnings,
            config: RepoConfig::new(settings, warnings),
            host,
            workspace,
            selection,
            modules: Mutex::default(),
            poms: Mutex::default(),
        }
    }

    /// `-P` profiles and the `.mvn/maven.config` options of a module.
    fn selection_for(&self, directory: &Path) -> Selection {
        let mut selection = self.selection.clone();
        if let Some(text) = self.workspace.maven_config(directory) {
            selection.read_maven_config(&text);
        }
        selection
    }

    /// The effective model of a project module.
    fn module_model(&self, index: usize) -> Result<Arc<Effective>, String> {
        if let Some(model) = lock(&self.modules).get(&index) {
            return model.clone();
        }
        // Guards against modules that import each other.
        lock(&self.modules).insert(index, Err("cyclic reference between modules".to_string()));
        let module = &self.workspace.modules[index];
        let directory = module.path.parent().unwrap_or(&self.workspace.boundary);
        let selection = self.selection_for(directory);
        let activation =
            host::project_context(&self.host, directory, &selection, &self.config.properties);
        let mut pom = module.pom.clone();
        pom.set_provenance(PomProvenance::RootProject {
            path: module.path.clone(),
        });
        let built = model::build(
            self,
            Request {
                pom,
                activation: &activation,
                policy: ModelPolicy::PROJECT,
                declaration: Declaration::Project,
                repositories: self.config.base(),
                directory: Some(directory.to_path_buf()),
                module: Some(index),
            },
        )
        .map(Arc::new);
        lock(&self.modules).insert(index, built.clone());
        built
    }

    /// The effective POM of `group_id:artifact_id:version` read from `repos`.
    pub fn dependency_pom(
        &self,
        group_id: &str,
        artifact_id: &str,
        version: &str,
        repos: &Repos,
        module: Option<usize>,
    ) -> Arc<PomInfo> {
        let key = PomKey {
            group_id: group_id.to_string(),
            artifact_id: artifact_id.to_string(),
            version: version.to_string(),
            repositories: repository::key(repos),
        };
        if let Some(info) = lock(&self.poms).get(&key) {
            return Arc::clone(info);
        }
        let info =
            Arc::new(self.read_dependency_pom(group_id, artifact_id, version, repos, module));
        lock(&self.poms).insert(key, Arc::clone(&info));
        info
    }

    fn read_dependency_pom(
        &self,
        group_id: &str,
        artifact_id: &str,
        version: &str,
        repos: &Repos,
        module: Option<usize>,
    ) -> PomInfo {
        let unknown = |problem: String| PomInfo {
            effective: None,
            provenance: Provenance {
                problem: Some(self.warnings.scrub(problem)),
                ..Provenance::default()
            },
            bytes: None,
        };
        if let Err(problem) = versions::check_coordinates(&[group_id, artifact_id, version]) {
            return unknown(problem);
        }
        let (bytes, repo) =
            match versions::fetch_pom(self.documents, repos, group_id, artifact_id, version) {
                Lookup::Found(bytes, repo) => (bytes, repo),
                Lookup::Missing => return unknown("POM not found in any repository".to_string()),
                Lookup::Failed(error) => {
                    return unknown(format!("POM could not be fetched: {error}"))
                }
            };
        let (origin, registry_host) = registry_origin(Ecosystem::Maven, &repo.url);
        let mut provenance = Provenance {
            origin,
            registry_host,
            problem: None,
        };
        let activation = host::dependency_context(&self.host, &self.selection);
        let effective = model::parse_remote(&bytes).and_then(|mut pom| {
            pom.set_provenance(PomProvenance::Dependency);
            model::build(
                self,
                Request {
                    pom,
                    activation: &activation,
                    policy: ModelPolicy::DEPENDENCY,
                    declaration: Declaration::Dependency,
                    repositories: Arc::clone(repos),
                    directory: None,
                    module,
                },
            )
        });
        let effective = match effective {
            Ok(effective) => Some(Arc::new(effective)),
            Err(error) => {
                provenance.problem = Some(format!("invalid POM: {error}"));
                None
            }
        };
        PomInfo {
            effective,
            provenance,
            bytes: Some(bytes),
        }
    }

    /// The project module providing `group_id:artifact_id:version`, preferably from the
    /// reactor of `from`.
    fn project_module(
        &self,
        group_id: &str,
        artifact_id: &str,
        version: &str,
        from: usize,
        same_reactor: bool,
    ) -> Option<usize> {
        self.workspace
            .candidates(group_id, artifact_id, None, Some(from))
            .into_iter()
            .filter(|&index| self.workspace.same_reactor(index, from) == same_reactor)
            .find(|&index| {
                self.module_model(index).is_ok_and(|model| {
                    model.group_id == group_id
                        && model.artifact_id == artifact_id
                        && model.version == version
                })
            })
    }
}

/// Reads the descriptors of one module's dependency collection.
struct ModuleDescriptors<'c, 'a> {
    context: &'c Context<'a>,
    module: usize,
}

impl ModuleDescriptors<'_, '_> {
    fn workspace_descriptor(&self, artifact: &Artifact, index: usize) -> Option<Descriptor> {
        let model = self.context.module_model(index).ok()?;
        Some(Descriptor {
            artifact: artifact.clone(),
            relocations: Vec::new(),
            dependencies: Arc::new(model.dependencies.clone()),
            managed: Arc::new(model.managed.clone()),
            repositories: model.repositories.clone(),
            provenance: Provenance {
                origin: PackageOrigin::Workspace,
                ..Provenance::default()
            },
        })
    }
}

impl Descriptors for ModuleDescriptors<'_, '_> {
    fn versions(&self, artifact: &Artifact, repos: &Repos) -> Result<Vec<String>, String> {
        let spec = artifact.version.trim();
        if spec.is_empty() {
            return Err("no version declared".to_string());
        }
        versions::check_coordinates(&[&artifact.group_id, &artifact.artifact_id])?;
        let reactor: Vec<String> = if versions::is_range(spec) {
            self.context
                .workspace
                .candidates(
                    &artifact.group_id,
                    &artifact.artifact_id,
                    None,
                    Some(self.module),
                )
                .into_iter()
                .filter(|&index| self.context.workspace.same_reactor(index, self.module))
                .filter_map(|index| self.context.module_model(index).ok())
                .map(|model| model.version.clone())
                .collect()
        } else {
            Vec::new()
        };
        versions::expand(
            self.context.documents,
            repos,
            &artifact.group_id,
            &artifact.artifact_id,
            spec,
            &reactor,
        )
    }

    fn descriptor(&self, artifact: &Artifact, repos: &Repos) -> Descriptor {
        let mut artifact = artifact.clone();
        let mut relocations = Vec::new();
        let mut seen = HashSet::new();
        let problem = loop {
            let mut version = artifact.version.clone();
            if version == "RELEASE" || version == "LATEST" {
                match versions::meta_version(
                    self.context.documents,
                    repos,
                    &artifact.group_id,
                    &artifact.artifact_id,
                    &version,
                ) {
                    Ok(found) => version = found,
                    Err(problem) => break problem,
                }
                artifact.version.clone_from(&version);
            }
            let base = artifact.base_version();
            if !seen.insert((
                artifact.group_id.clone(),
                artifact.artifact_id.clone(),
                base.clone(),
            )) || seen.len() > MAX_RELOCATIONS
            {
                break "relocations form a cycle".to_string();
            }
            let (group_id, artifact_id) = (&artifact.group_id, &artifact.artifact_id);
            if let Some(index) =
                self.context
                    .project_module(group_id, artifact_id, &base, self.module, true)
            {
                if let Some(mut descriptor) = self.workspace_descriptor(&artifact, index) {
                    descriptor.relocations = relocations;
                    return descriptor;
                }
            }
            let info = self.context.dependency_pom(
                group_id,
                artifact_id,
                &version,
                repos,
                Some(self.module),
            );
            let Some(effective) = &info.effective else {
                // Artifacts of other local projects are only reachable once installed.
                if info.bytes.is_none() {
                    if let Some(mut descriptor) = self
                        .context
                        .project_module(group_id, artifact_id, &base, self.module, false)
                        .and_then(|index| self.workspace_descriptor(&artifact, index))
                    {
                        descriptor.relocations = relocations;
                        return descriptor;
                    }
                }
                return Descriptor {
                    artifact,
                    relocations,
                    dependencies: Arc::default(),
                    managed: Arc::default(),
                    repositories: Vec::new(),
                    provenance: info.provenance.clone(),
                };
            };
            if let Some(relocation) = &effective.relocation {
                relocations.push(artifact.key());
                if let Some(group_id) = &relocation.group_id {
                    artifact.group_id.clone_from(group_id);
                }
                if let Some(artifact_id) = &relocation.artifact_id {
                    artifact.artifact_id.clone_from(artifact_id);
                }
                if let Some(version) = &relocation.version {
                    artifact.version.clone_from(version);
                }
                continue;
            }
            return Descriptor {
                artifact,
                relocations,
                dependencies: Arc::new(effective.dependencies.clone()),
                managed: Arc::new(effective.managed.clone()),
                repositories: effective.repositories.clone(),
                provenance: info.provenance.clone(),
            };
        };
        Descriptor {
            artifact,
            relocations,
            dependencies: Arc::default(),
            managed: Arc::default(),
            repositories: Vec::new(),
            provenance: Provenance {
                problem: Some(self.context.warnings.scrub(problem)),
                ..Provenance::default()
            },
        }
    }
}

/// A file of a release or snapshot with the origin of the repository that has it.
#[allow(clippy::type_complexity)]
pub(crate) fn fetch_file(
    context: &Context<'_>,
    repos: &Repos,
    group_id: &str,
    artifact_id: &str,
    version: &str,
    extension: &str,
) -> Result<Option<(Arc<[u8]>, PackageOrigin, Option<String>)>, String> {
    versions::check_coordinates(&[group_id, artifact_id, version])?;
    match versions::fetch_file(
        context.documents,
        repos,
        group_id,
        artifact_id,
        version,
        extension,
    ) {
        Lookup::Found(bytes, repo) => {
            let (origin, host) = registry_origin(Ecosystem::Maven, &repo.url);
            Ok(Some((bytes, origin, host)))
        }
        Lookup::Missing => Ok(None),
        Lookup::Failed(error) => Err(context.warnings.scrub(error)),
    }
}

/// Rebuilds the graph of one `pom.xml`.
pub(crate) fn resolve(
    context: &Context<'_>,
    graph: &DependencyGraph,
) -> Result<DependencyGraph, String> {
    let path = context
        .target
        .join(&graph.manifest)
        .canonicalize()
        .map_err(|e| e.kind().to_string())?;
    let module = context
        .workspace
        .module_at(&path)
        .ok_or_else(|| "the POM could not be read".to_string())?;
    let model = context.module_model(module)?;
    let handler = ArtifactType::of(&model.packaging);
    let root = Artifact {
        group_id: model.group_id.clone(),
        artifact_id: model.artifact_id.clone(),
        version: model.version.clone(),
        extension: handler.extension(&model.packaging).to_string(),
        classifier: handler.classifier.to_string(),
        type_: model.packaging.clone(),
        includes_dependencies: handler.includes_dependencies,
        system_path: false,
    };
    let descriptors = ModuleDescriptors { context, module };
    let repositories = context.config.project(model.repositories.iter().cloned());
    let workspace = Provenance {
        origin: PackageOrigin::Workspace,
        ..Provenance::default()
    };
    let mut tree = collect::collect(
        &descriptors,
        root,
        workspace,
        repositories,
        &model.dependencies,
        &model.managed,
    );
    conflict::resolve(&mut tree)?;
    if tree.truncated {
        context.warnings.push(format!(
            "{}: dependency graph truncated at its size limit",
            graph.manifest
        ));
    }
    Ok(build_graph(&graph.manifest, &tree))
}

fn build_graph(manifest: &str, tree: &Tree) -> DependencyGraph {
    let mut builder = DependencyGraphBuilder::new(manifest, Ecosystem::Maven);
    if tree.truncated {
        builder.degrade(GraphCompleteness::Partial);
    }
    let mut packages = vec![None; tree.nodes.len()];
    let add = |builder: &mut DependencyGraphBuilder, index: usize| {
        let node = &tree.nodes[index];
        let mut package =
            DependencyPackage::new(node.artifact.name(), node.artifact.base_version())
                .with_origin(
                    node.provenance.origin,
                    node.provenance.registry_host.clone(),
                )
                .with_scope(
                    node.dependency
                        .as_ref()
                        .map_or(DependencyScope::Compile, |d| scope(&d.scope)),
                );
        package.classifier = Some(node.artifact.classifier.clone())
            .filter(|c| !c.is_empty() && node.dependency.is_some());
        package.package_type =
            Some(node.artifact.type_.clone()).filter(|t| !t.is_empty() && t != "jar");
        package.problem.clone_from(&node.provenance.problem);
        if package.problem.is_some() {
            builder.degrade(GraphCompleteness::Partial);
        }
        builder.add_package(package)
    };
    let root = add(&mut builder, tree.root);
    builder.add_root(root);
    packages[tree.root] = Some(root);
    let mut queue = VecDeque::from([tree.root]);
    while let Some(index) = queue.pop_front() {
        let parent = packages[index].unwrap_or(root);
        for &child in &tree.lists[tree.nodes[index].children] {
            let package = if let Some(package) = packages[child] {
                package
            } else {
                let package = add(&mut builder, child);
                packages[child] = Some(package);
                queue.push_back(child);
                package
            };
            builder.add_edge(parent, package);
        }
    }
    builder.finish()
}

pub(crate) fn scope(scope: &str) -> DependencyScope {
    match scope {
        "runtime" => DependencyScope::Runtime,
        "provided" => DependencyScope::Provided,
        "system" => DependencyScope::System,
        "test" => DependencyScope::Test,
        _ => DependencyScope::Compile,
    }
}
