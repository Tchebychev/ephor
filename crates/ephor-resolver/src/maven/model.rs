//! Effective models through `rv-maven-model`, reading parents and BOMs from the reactor and
//! the repositories.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rv_maven_model::{
    ActivationContext, ImportCoord, ModelPolicy, ModelSource, Parent, ParentLookup, Pom, PomError,
    Project, Provenance, Relocation, Repository,
};

use super::artifact::Dep;
use super::repository::{self, Declaration, Lookup, Repo, Repos};
use super::{activation, versions, workspace, Context};
use crate::documents::lock;

#[derive(Debug, thiserror::Error)]
pub(crate) enum ModelError {
    #[error("{0}")]
    Lookup(String),
    #[error(transparent)]
    Pom(#[from] PomError),
}

/// The parts of an effective model resolution needs.
#[derive(Debug)]
pub(crate) struct Effective {
    pub group_id: String,
    pub artifact_id: String,
    pub version: String,
    pub packaging: String,
    pub dependencies: Vec<Dep>,
    pub managed: Vec<Dep>,
    /// Repositories the model declares.
    pub repositories: Vec<Arc<Repo>>,
    pub relocation: Option<Relocation>,
}

pub(crate) struct Request<'r> {
    pub pom: Pom,
    pub activation: &'r ActivationContext,
    pub policy: ModelPolicy,
    pub declaration: Declaration,
    /// Where parents and imports are read from.
    pub repositories: Repos,
    /// The directory of a local POM, for `<relativePath>`.
    pub directory: Option<PathBuf>,
    /// The reactor module being built or depended on.
    pub module: Option<usize>,
}

pub(crate) fn build(context: &Context<'_>, request: Request<'_>) -> Result<Effective, String> {
    let mut pom = request.pom;
    let label = label(&pom);
    activation::prepare(
        &mut pom,
        request.activation,
        &context.host,
        &context.workspace.boundary,
        &label,
        context.warnings,
    );
    let source = Source {
        context,
        activation: request.activation,
        declaration: request.declaration,
        repositories: Mutex::new(vec![request.repositories]),
        directory: Mutex::new(request.directory),
        module: request.module,
    };
    let built = catch_unwind(AssertUnwindSafe(|| {
        rv_maven_model::ready(Project::build(
            pom,
            &source,
            request.policy,
            request.activation,
        ))
    }));
    let project = match built {
        Ok(Ok(project)) => project,
        Ok(Err(error)) => return Err(context.warnings.scrub(error.to_string())),
        Err(_) => return Err("the POM could not be processed".to_string()),
    };
    let repositories = project
        .repositories
        .iter()
        .filter_map(|repository| source.repository(repository))
        .collect();
    Ok(Effective {
        dependencies: project
            .dependencies
            .iter()
            .map(|dependency| Dep::from_model(dependency, "compile"))
            .collect(),
        managed: project
            .dependency_management
            .dependencies
            .iter()
            .map(|dependency| Dep::from_model(dependency, ""))
            .collect(),
        group_id: project.group_id,
        artifact_id: project.artifact_id,
        version: project.version,
        packaging: project.packaging,
        repositories,
        relocation: project.relocation,
    })
}

fn label(pom: &Pom) -> String {
    let parent = pom.parent.as_ref();
    format!(
        "{}:{}:{}",
        pom.group_id
            .as_deref()
            .or(parent.map(|p| p.group_id.as_str()))
            .unwrap_or("?"),
        pom.artifact_id.as_deref().unwrap_or("?"),
        pom.version
            .as_deref()
            .or(parent.map(|p| p.version.as_str()))
            .unwrap_or("?"),
    )
}

/// Parses a POM downloaded from a repository.
pub(crate) fn parse_remote(bytes: &[u8]) -> Result<Pom, String> {
    let text = rv_maven_model::decode_pom(bytes).map_err(|e| e.to_string())?;
    Pom::parse(&text).map_err(|e| e.to_string())
}

struct Source<'s, 'c> {
    context: &'s Context<'c>,
    activation: &'s ActivationContext,
    declaration: Declaration,
    /// One list per nested BOM import, as Maven copies its model resolver.
    repositories: Mutex<Vec<Repos>>,
    directory: Mutex<Option<PathBuf>>,
    module: Option<usize>,
}

impl Source<'_, '_> {
    fn current(&self) -> Repos {
        lock(&self.repositories).last().cloned().unwrap_or_default()
    }

    fn repository(&self, repository: &Repository) -> Option<Arc<Repo>> {
        self.context.config.repo(
            repository.id.as_deref().unwrap_or_default(),
            &repository.url,
            None,
            (repository.releases_enabled, repository.snapshots_enabled),
            self.declaration,
            Some(&self.context.workspace.boundary),
            self.context.warnings,
        )
    }

    fn add_repositories(&self, repositories: &[Repository], replace: bool) {
        let added: Vec<Arc<Repo>> = repositories
            .iter()
            .filter_map(|repository| self.repository(repository))
            .collect();
        let mut stack = lock(&self.repositories);
        let Some(current) = stack.last_mut() else {
            return;
        };
        let mut list = Vec::clone(current);
        if replace {
            list.retain(|repo| {
                self.context.config.is_configured(repo)
                    || !added.iter().any(|new| new.id == repo.id)
            });
        }
        *current = repository::aggregate(&Arc::new(list), added);
    }

    fn prepared(&self, mut pom: Pom, provenance: Provenance) -> Pom {
        let label = label(&pom);
        activation::prepare(
            &mut pom,
            self.activation,
            &self.context.host,
            &self.context.workspace.boundary,
            &label,
            self.context.warnings,
        );
        pom.set_provenance(provenance);
        pom
    }

    fn find_parent(
        &self,
        parent: &mut Parent,
        lookup: ParentLookup,
    ) -> Result<Option<Pom>, ModelError> {
        if lookup == ParentLookup::Project {
            let directory = lock(&self.directory).take();
            if let Some((pom, parent_directory)) =
                directory.and_then(|directory| self.local_parent(&directory, parent))
            {
                *lock(&self.directory) = Some(parent_directory);
                return Ok(Some(pom));
            }
        } else if let Some(pom) =
            self.reactor_pom(&parent.group_id, &parent.artifact_id, &parent.version)
        {
            return Ok(Some(pom));
        }
        let coordinates = format!(
            "{}:{}:{}",
            parent.group_id, parent.artifact_id, parent.version
        );
        let repos = self.current();
        let resolved = versions::check_coordinates(&[&parent.group_id, &parent.artifact_id])
            .and_then(|()| {
                if versions::is_range(&parent.version) {
                    let found = versions::expand(
                        self.context.documents,
                        &repos,
                        &parent.group_id,
                        &parent.artifact_id,
                        &parent.version,
                        &[],
                    )?;
                    Ok(found.last().cloned().unwrap_or_default())
                } else {
                    Ok(parent.version.clone())
                }
            })
            .and_then(|version| versions::check_coordinates(&[&version]).map(|()| version));
        let version = resolved.map_err(|e| ModelError::Lookup(format!("{coordinates}: {e}")))?;
        let provenance = if self.declaration == Declaration::Project {
            Provenance::RemoteParentOfRoot
        } else {
            Provenance::Dependency
        };
        let found = versions::fetch_pom(
            self.context.documents,
            &repos,
            &parent.group_id,
            &parent.artifact_id,
            &version,
        );
        match found {
            Lookup::Found(bytes, _) => {
                let pom = parse_remote(&bytes)
                    .map_err(|e| ModelError::Lookup(format!("{coordinates}: {e}")))?;
                parent.version = version;
                Ok(Some(self.prepared(pom, provenance)))
            }
            outcome => {
                if let Some(pom) =
                    self.reactor_pom(&parent.group_id, &parent.artifact_id, &parent.version)
                {
                    self.context.warnings.push(format!(
                        "parent {coordinates} read from the project: it is in no repository"
                    ));
                    return Ok(Some(pom));
                }
                match outcome {
                    Lookup::Failed(error) => {
                        Err(ModelError::Lookup(format!("parent {coordinates}: {error}")))
                    }
                    _ => Ok(None),
                }
            }
        }
    }

    /// The parent `<relativePath>` points at, when its coordinates match.
    fn local_parent(&self, directory: &Path, parent: &Parent) -> Option<(Pom, PathBuf)> {
        let relative = parent.relative_path.as_deref().unwrap_or("../pom.xml");
        if relative.trim().is_empty() {
            return None;
        }
        let mut path = directory.join(relative.trim().replace('\\', "/"));
        if path.is_dir() {
            path = path.join("pom.xml");
        }
        let path = path.canonicalize().ok()?;
        if !crate::local::within(&path, &self.context.workspace.boundary) {
            self.context.warnings.push(format!(
                "parent POM {relative} is outside the project and was not read"
            ));
            return None;
        }
        let pom = match self.context.workspace.module_at(&path) {
            Some(index) => self.context.workspace.modules[index].pom.clone(),
            None => workspace::read_pom(&path).ok()?.0,
        };
        let inherited = pom.parent.as_ref();
        let group_id = pom.group_id.as_ref().or(inherited.map(|p| &p.group_id))?;
        if *group_id != parent.group_id || pom.artifact_id.as_ref() != Some(&parent.artifact_id) {
            return None;
        }
        let version = pom.version.as_ref().or(inherited.map(|p| &p.version))?;
        let matches = if versions::is_range(&parent.version) {
            rv_maven_model::local_parent_in_range(version, &parent.version)
        } else {
            *version == parent.version
        };
        if !matches {
            return None;
        }
        let provenance = Provenance::ReactorModule { path: path.clone() };
        let directory = path.parent()?.to_path_buf();
        Some((self.prepared(pom, provenance), directory))
    }

    fn reactor_pom(&self, group_id: &str, artifact_id: &str, version: &str) -> Option<Pom> {
        let workspace = &self.context.workspace;
        let index = *workspace
            .candidates(group_id, artifact_id, Some(version), self.module)
            .first()?;
        let module = &workspace.modules[index];
        let provenance = Provenance::ReactorModule {
            path: module.path.clone(),
        };
        Some(self.prepared(module.pom.clone(), provenance))
    }

    fn find_import(&self, bom: ImportCoord<'_>) -> Result<Option<Pom>, ModelError> {
        if let Some(pom) = self.reactor_pom(bom.group_id, bom.artifact_id, bom.version) {
            return Ok(Some(pom));
        }
        let coordinates = format!("{}:{}:{}", bom.group_id, bom.artifact_id, bom.version);
        versions::check_coordinates(&[bom.group_id, bom.artifact_id])
            .map_err(|e| ModelError::Lookup(format!("{coordinates}: {e}")))?;
        let repos = self.current();
        let version = if versions::is_range(bom.version) {
            versions::expand(
                self.context.documents,
                &repos,
                bom.group_id,
                bom.artifact_id,
                bom.version,
                &[],
            )
            .map_err(|e| ModelError::Lookup(format!("{coordinates}: {e}")))?
            .pop()
            .unwrap_or_default()
        } else {
            bom.version.to_string()
        };
        versions::check_coordinates(&[&version])
            .map_err(|e| ModelError::Lookup(format!("{coordinates}: {e}")))?;
        match versions::fetch_pom(
            self.context.documents,
            &repos,
            bom.group_id,
            bom.artifact_id,
            &version,
        ) {
            Lookup::Found(bytes, _) => {
                let pom = parse_remote(&bytes)
                    .map_err(|e| ModelError::Lookup(format!("{coordinates}: {e}")))?;
                Ok(Some(self.prepared(pom, Provenance::BomImport)))
            }
            Lookup::Missing => Ok(None),
            Lookup::Failed(error) => Err(ModelError::Lookup(format!(
                "imported BOM {coordinates}: {error}"
            ))),
        }
    }
}

impl ModelSource for Source<'_, '_> {
    type Error = ModelError;

    fn parent(
        &self,
        parent: &mut Parent,
        lookup: ParentLookup,
    ) -> impl std::future::Future<Output = Result<Option<Pom>, ModelError>> + Send {
        std::future::ready(self.find_parent(parent, lookup))
    }

    fn import(
        &self,
        bom: ImportCoord<'_>,
    ) -> impl std::future::Future<Output = Result<Option<Pom>, ModelError>> + Send {
        std::future::ready(self.find_import(bom))
    }

    fn observe_repositories(&self, repositories: &[Repository]) {
        self.add_repositories(repositories, false);
    }

    fn observe_effective_repositories(
        &self,
        repositories: &[Repository],
    ) -> Result<(), ModelError> {
        self.add_repositories(repositories, true);
        Ok(())
    }

    fn enter_import(&self) {
        let current = self.current();
        lock(&self.repositories).push(current);
    }

    fn leave_import(&self) {
        let mut stack = lock(&self.repositories);
        if stack.len() > 1 {
            stack.pop();
        }
    }
}
