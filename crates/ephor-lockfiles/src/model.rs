//! Intermediate graph filled by the parsers: it computes scopes and feeds the canonical builder.

use std::collections::{BTreeMap, VecDeque};

use ephor_core::dependencies::{
    DependencyGraph, DependencyGraphBuilder, DependencyPackage, DependencyScope, Ecosystem,
    GraphCompleteness,
};

use crate::files::{ParseError, Result, MAX_PACKAGES};

/// What makes two packages the same node, as in [`DependencyGraphBuilder`].
fn identity(package: &DependencyPackage) -> impl Ord + '_ {
    (
        &package.name,
        &package.version,
        &package.classifier,
        package.origin,
        &package.registry_host,
    )
}

#[derive(Debug)]
pub(crate) struct Draft {
    ecosystem: Ecosystem,
    completeness: GraphCompleteness,
    pub(crate) packages: Vec<DependencyPackage>,
    links: Vec<(usize, usize, DependencyScope)>,
    roots: Vec<usize>,
}

impl Draft {
    pub(crate) fn new(ecosystem: Ecosystem) -> Self {
        Self {
            ecosystem,
            completeness: GraphCompleteness::Complete,
            packages: Vec::new(),
            links: Vec::new(),
            roots: Vec::new(),
        }
    }

    /// Adds a package. Its scope is only kept when no root reaches it.
    pub(crate) fn add(&mut self, package: DependencyPackage) -> usize {
        self.packages.push(package);
        self.packages.len() - 1
    }

    pub(crate) fn add_root(&mut self, package: DependencyPackage) -> usize {
        let index = self.add(package);
        self.roots.push(index);
        index
    }

    pub(crate) fn mark_root(&mut self, index: usize) {
        self.roots.push(index);
    }

    /// Links `parent` to `child`; `scope` is what this link alone allows for the child.
    pub(crate) fn link(&mut self, parent: usize, child: usize, scope: DependencyScope) {
        if parent != child {
            self.links.push((parent, child, scope));
        }
    }

    pub(crate) fn flat(&mut self) {
        self.completeness = GraphCompleteness::Flat;
    }

    /// A dependency of `parent` that the lockfile does not provide.
    pub(crate) fn missing(&mut self, parent: usize, name: &str) {
        self.completeness = self.completeness.max(GraphCompleteness::Partial);
        self.packages[parent].problem =
            Some(format!("dependency {name} is missing from the lockfile"));
    }

    fn adjacency(&self) -> Vec<Vec<(usize, DependencyScope)>> {
        let mut children = vec![Vec::new(); self.packages.len()];
        for &(parent, child, scope) in &self.links {
            children[parent].push((child, scope));
        }
        children
    }

    /// Without the manifest declaring direct dependencies, links the project to the packages
    /// nobody depends on (and to one package of each remaining cycle).
    pub(crate) fn infer_direct(&mut self, root: usize) {
        self.completeness = self.completeness.max(GraphCompleteness::Partial);
        let children = self.adjacency();
        let mut has_parent = vec![false; self.packages.len()];
        for &(parent, child, _) in &self.links {
            has_parent[child] |= parent != root;
        }
        let mut order: Vec<usize> = (0..self.packages.len()).filter(|&i| i != root).collect();
        order.sort_by_key(|&i| (has_parent[i], self.packages[i].label()));

        let mut reached = vec![false; self.packages.len()];
        reached[root] = true;
        for index in order {
            if reached[index] {
                continue;
            }
            self.link(root, index, self.packages[index].scope);
            reached[index] = true;
            let mut queue = vec![index];
            while let Some(node) = queue.pop() {
                for &(child, _) in &children[node] {
                    if !reached[child] {
                        reached[child] = true;
                        queue.push(child);
                    }
                }
            }
        }
    }

    /// Merges identical packages, then gives each one the widest scope any root path allows.
    fn merge(&mut self) {
        let mut is_root = vec![false; self.packages.len()];
        for &root in &self.roots {
            is_root[root] = true;
        }
        let mut others: Vec<usize> = (0..self.packages.len()).filter(|&i| !is_root[i]).collect();
        others.sort_by(|&a, &b| identity(&self.packages[a]).cmp(&identity(&self.packages[b])));
        // Roots keep the order the parser declared them in.
        let ordered = self.roots.iter().copied().chain(others);

        let mut merged: Vec<DependencyPackage> = Vec::with_capacity(self.packages.len());
        let mut positions = BTreeMap::new();
        let mut remap = vec![0; self.packages.len()];
        for index in ordered {
            let package = &self.packages[index];
            let target = *positions.entry(identity(package)).or_insert(merged.len());
            remap[index] = target;
            if target == merged.len() {
                merged.push(package.clone());
            } else {
                let existing = &mut merged[target];
                existing.scope = existing.scope.min(package.scope);
                if existing.problem.is_none() {
                    existing.problem.clone_from(&package.problem);
                }
            }
        }
        drop(positions);
        self.packages = merged;
        for link in &mut self.links {
            (link.0, link.1) = (remap[link.0], remap[link.1]);
        }
        self.links.retain(|&(parent, child, _)| parent != child);
        for root in &mut self.roots {
            *root = remap[*root];
        }
    }

    fn assign_scopes(&mut self) {
        let children = self.adjacency();
        let mut scopes: Vec<Option<DependencyScope>> = vec![None; self.packages.len()];
        let mut queue = VecDeque::new();
        for &root in &self.roots {
            scopes[root] = Some(DependencyScope::Compile);
            queue.push_back(root);
        }
        while let Some(node) = queue.pop_front() {
            let Some(parent_scope) = scopes[node] else {
                continue;
            };
            for &(child, link_scope) in &children[node] {
                let candidate = parent_scope.max(link_scope);
                if scopes[child].is_none_or(|current| candidate < current) {
                    scopes[child] = Some(candidate);
                    queue.push_back(child);
                }
            }
        }
        for (package, scope) in self.packages.iter_mut().zip(scopes) {
            package.scope = scope.unwrap_or(package.scope);
        }
    }

    pub(crate) fn finish(mut self, manifest: &str) -> Result<DependencyGraph> {
        self.merge();
        if self.packages.len() > MAX_PACKAGES {
            return Err(ParseError::TooManyPackages);
        }
        self.assign_scopes();
        let mut builder = DependencyGraphBuilder::new(manifest, self.ecosystem);
        builder.degrade(self.completeness);
        for package in self.packages {
            builder.add_package(package);
        }
        for root in self.roots {
            builder.add_root(root);
        }
        for (parent, child, _) in self.links {
            builder.add_edge(parent, child);
        }
        Ok(builder.finish())
    }
}
