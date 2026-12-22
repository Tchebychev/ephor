//! The project POMs of the target, which Maven resolves from disk like a reactor.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use rv_maven_model::Pom;

use crate::documents::{Document, Warnings};
use crate::local::{self, within};

const MAX_MODULES: usize = 2_000;
const MAX_LOCAL_POM_BYTES: usize = 10 * 1024 * 1024;

#[derive(Debug)]
pub(crate) struct Module {
    pub path: PathBuf,
    pub pom: Pom,
    group_id: String,
    version: String,
}

#[derive(Debug, Default)]
pub(crate) struct Workspace {
    /// Local files outside this directory are never read.
    pub boundary: PathBuf,
    pub modules: Vec<Module>,
    by_path: HashMap<PathBuf, usize>,
    by_artifact: HashMap<String, Vec<usize>>,
    /// Aggregator tree of each module (union-find).
    tree: Vec<usize>,
    pub uses_os_maven_plugin: bool,
}

impl Workspace {
    pub fn load(target: &Path, manifests: &[String], warnings: &Warnings) -> Self {
        let boundary = local::boundary(target);
        let mut workspace = Self {
            boundary,
            ..Self::default()
        };
        let mut queue: VecDeque<(PathBuf, Option<usize>)> = manifests
            .iter()
            .filter_map(|manifest| target.join(manifest).canonicalize().ok())
            .map(|path| (path, None))
            .collect();
        let mut failed = HashSet::new();
        while let Some((path, aggregator)) = queue.pop_front() {
            if let Some(&index) = workspace.by_path.get(&path) {
                if let Some(aggregator) = aggregator {
                    workspace.union(index, aggregator);
                }
                continue;
            }
            if workspace.modules.len() >= MAX_MODULES || failed.contains(&path) {
                continue;
            }
            let module = match workspace.read(&path) {
                Ok(module) => module,
                Err(reason) => {
                    failed.insert(path.clone());
                    warnings.push(format!("{}: {reason}", workspace.relative(&path)));
                    continue;
                }
            };
            let index = workspace.modules.len();
            let directory = path.parent().map(Path::to_path_buf).unwrap_or_default();
            workspace.scan_local_parents(&directory, &module.pom);
            // Loading the local parent finds the reactor when only modules are listed.
            if let Some(parent) = workspace.local_parent_path(&directory, &module.pom) {
                queue.push_back((parent, None));
            }
            let modules = module.pom.modules.iter().chain(
                module
                    .pom
                    .profiles
                    .iter()
                    .flat_map(|profile| &profile.modules),
            );
            for name in modules {
                let mut child = directory.join(name.trim());
                if child.is_dir() {
                    child = child.join("pom.xml");
                }
                if let Ok(child) = child.canonicalize() {
                    if within(&child, &workspace.boundary) {
                        queue.push_back((child, Some(index)));
                    }
                }
            }
            workspace
                .by_artifact
                .entry(module.pom.artifact_id.clone().unwrap_or_default())
                .or_default()
                .push(index);
            workspace.by_path.insert(path, index);
            workspace.modules.push(module);
            workspace.tree.push(index);
            if let Some(aggregator) = aggregator {
                workspace.union(index, aggregator);
            }
        }
        workspace
    }

    fn read(&mut self, path: &Path) -> Result<Module, String> {
        let pom = self.read_pom(path)?;
        let parent = pom.parent.as_ref();
        let group_id = pom
            .group_id
            .clone()
            .or_else(|| parent.map(|p| p.group_id.clone()))
            .unwrap_or_default();
        let version = pom
            .version
            .clone()
            .or_else(|| parent.map(|p| p.version.clone()))
            .unwrap_or_default();
        Ok(Module {
            path: path.to_path_buf(),
            pom,
            group_id,
            version,
        })
    }

    /// Parses a local POM, noting build extensions that change model interpolation.
    fn read_pom(&mut self, path: &Path) -> Result<Pom, String> {
        let (pom, text) = read_pom(path)?;
        self.uses_os_maven_plugin |= text.contains("<artifactId>os-maven-plugin</artifactId>");
        Ok(pom)
    }

    /// The `<relativePath>` parent POM of `pom`, inside the boundary.
    fn local_parent_path(&self, directory: &Path, pom: &Pom) -> Option<PathBuf> {
        let parent = pom.parent.as_ref()?;
        let relative = parent.relative_path.as_deref().unwrap_or("../pom.xml");
        if relative.trim().is_empty() {
            return None;
        }
        let mut path = directory.join(relative.trim().replace('\\', "/"));
        if path.is_dir() {
            path = path.join("pom.xml");
        }
        path.canonicalize()
            .ok()
            .filter(|path| within(path, &self.boundary))
    }

    /// Local parents can declare the extension too.
    fn scan_local_parents(&mut self, directory: &Path, pom: &Pom) {
        let mut directory = directory.to_path_buf();
        let mut pom = pom.clone();
        for _ in 0..16 {
            if self.uses_os_maven_plugin {
                return;
            }
            let Some(path) = self.local_parent_path(&directory, &pom) else {
                return;
            };
            let Ok(parent) = self.read_pom(&path) else {
                return;
            };
            pom = parent;
            directory = path.parent().map(Path::to_path_buf).unwrap_or_default();
        }
    }

    pub fn module_at(&self, path: &Path) -> Option<usize> {
        self.by_path.get(path).copied()
    }

    /// Modules with these coordinates, those of the aggregator tree of `from` first. A version
    /// that still holds a property matches any.
    pub fn candidates(
        &self,
        group_id: &str,
        artifact_id: &str,
        version: Option<&str>,
        from: Option<usize>,
    ) -> Vec<usize> {
        let mut found: Vec<usize> = self
            .by_artifact
            .get(artifact_id)
            .into_iter()
            .flatten()
            .copied()
            .filter(|&index| {
                let module = &self.modules[index];
                (module.group_id == group_id || module.group_id.contains("${"))
                    && version.is_none_or(|version| {
                        module.version == version || module.version.contains("${")
                    })
            })
            .collect();
        if let Some(from) = from {
            let tree = self.root(from);
            found.sort_by_key(|&index| self.root(index) != tree);
        }
        found
    }

    /// Whether two modules are built together.
    pub fn same_reactor(&self, a: usize, b: usize) -> bool {
        self.root(a) == self.root(b)
    }

    fn root(&self, mut index: usize) -> usize {
        while self.tree[index] != index {
            index = self.tree[index];
        }
        index
    }

    fn union(&mut self, a: usize, b: usize) {
        let (a, b) = (self.root(a), self.root(b));
        if a != b {
            self.tree[a] = b;
        }
    }

    pub fn relative(&self, path: &Path) -> String {
        path.strip_prefix(&self.boundary)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/")
    }

    /// The `.mvn/maven.config` that `mvn` reads when run in `directory`.
    pub fn maven_config(&self, directory: &Path) -> Option<String> {
        let found = directory
            .ancestors()
            .take_while(|dir| dir.starts_with(&self.boundary))
            .find(|dir| dir.join(".mvn").is_dir())?;
        let path = found.join(".mvn").join("maven.config");
        match local::read_within(&path, &self.boundary, MAX_LOCAL_POM_BYTES) {
            Document::Found(bytes) => Some(String::from_utf8_lossy(&bytes).into_owned()),
            _ => None,
        }
    }
}

pub(crate) fn read_pom(path: &Path) -> Result<(Pom, String), String> {
    let bytes = match local::read(path, MAX_LOCAL_POM_BYTES) {
        Document::Found(bytes) => bytes,
        Document::Missing => return Err("POM not found".to_string()),
        Document::Failed(error) => return Err(error),
    };
    let text = rv_maven_model::decode_pom(&bytes).map_err(|e| e.to_string())?;
    let pom = Pom::parse(&text).map_err(|e| format!("invalid POM: {e}"))?;
    Ok((pom, text.into_owned()))
}
