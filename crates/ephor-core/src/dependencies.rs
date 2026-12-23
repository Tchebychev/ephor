//! Canonical dependency graph shared by lockfile parsers, registry resolvers, reporters and
//! **ephor Server**.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

/// `Finding` metadata key of vulnerabilities only visible through registry resolution.
pub const REGISTRY_RESOLUTION_KEY: &str = "registry_resolution";

/// Package ecosystem, serialized with the OSV ecosystem names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Ecosystem {
    #[serde(rename = "npm")]
    Npm,
    #[serde(rename = "crates.io")]
    CratesIo,
    #[serde(rename = "PyPI")]
    PyPi,
    #[serde(rename = "Packagist")]
    Packagist,
    #[serde(rename = "NuGet")]
    NuGet,
    #[serde(rename = "Maven")]
    Maven,
    #[serde(rename = "Go")]
    Go,
}

impl Ecosystem {
    pub const fn osv_name(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::CratesIo => "crates.io",
            Self::PyPi => "PyPI",
            Self::Packagist => "Packagist",
            Self::NuGet => "NuGet",
            Self::Maven => "Maven",
            Self::Go => "Go",
        }
    }

    pub fn from_osv_name(name: &str) -> Option<Self> {
        [
            Self::Npm,
            Self::CratesIo,
            Self::PyPi,
            Self::Packagist,
            Self::NuGet,
            Self::Maven,
            Self::Go,
        ]
        .into_iter()
        .find(|ecosystem| ecosystem.osv_name() == name)
    }

    /// Hosts of the public registry of this ecosystem.
    pub const fn public_hosts(self) -> &'static [&'static str] {
        match self {
            Self::Npm => &[
                "registry.npmjs.org",
                "registry.npmjs.com",
                "registry.yarnpkg.com",
            ],
            Self::CratesIo => &["index.crates.io", "static.crates.io", "crates.io"],
            Self::PyPi => &["pypi.org", "files.pythonhosted.org"],
            Self::Packagist => &["packagist.org", "repo.packagist.org"],
            Self::NuGet => &["api.nuget.org", "www.nuget.org"],
            Self::Maven => &[
                "repo.maven.apache.org",
                "repo1.maven.org",
                "central.sonatype.com",
            ],
            Self::Go => &["proxy.golang.org"],
        }
    }

    /// Package name as the vulnerability database compares it.
    pub fn normalized_name(self, name: &str) -> String {
        match self {
            // PEP 503: case-insensitive, runs of `-`, `_` and `.` are equivalent.
            Self::PyPi => name
                .split(['-', '_', '.'])
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join("-")
                .to_ascii_lowercase(),
            Self::NuGet | Self::Packagist => name.to_ascii_lowercase(),
            _ => name.to_string(),
        }
    }

    /// Version as the vulnerability database compares it.
    pub fn normalized_version(self, version: &str) -> &str {
        match self {
            Self::Go | Self::Packagist => version.strip_prefix('v').unwrap_or(version),
            _ => version,
        }
    }
}

/// How much of the real graph is known.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphCompleteness {
    /// Every package and every parent/child link is known.
    #[default]
    Complete,
    /// Links are known but some packages or subtrees could not be determined.
    Partial,
    /// The manifest only lists packages: parent/child links are unknown.
    Flat,
}

/// Where a package comes from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageOrigin {
    Public,
    PrivateRegistry,
    Git,
    Path,
    Workspace,
    #[default]
    Unknown,
}

/// Why a package is part of the build. Ordered from the most to the least included.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyScope {
    #[default]
    Compile,
    Runtime,
    Provided,
    System,
    Optional,
    Peer,
    Build,
    Development,
    Test,
}

impl DependencyScope {
    // `serde(skip_serializing_if)` requires a `&Self` argument.
    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn is_default(&self) -> bool {
        *self == Self::Compile
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compile => "compile",
            Self::Runtime => "runtime",
            Self::Provided => "provided",
            Self::System => "system",
            Self::Optional => "optional",
            Self::Peer => "peer",
            Self::Build => "build",
            Self::Development => "dev",
            Self::Test => "test",
        }
    }

    /// Scope of a module locked for Gradle `configurations`: only compile classpaths is
    /// `provided`, only runtime classpaths is `runtime`.
    pub fn of_gradle_configurations<'a>(configurations: impl IntoIterator<Item = &'a str>) -> Self {
        let (mut compile, mut runtime, mut test) = (false, false, false);
        for configuration in configurations {
            if configuration.starts_with("test") || configuration.contains("Test") {
                test = true;
            } else if configuration.ends_with("lasspath") {
                if configuration
                    .to_ascii_lowercase()
                    .ends_with("compileclasspath")
                {
                    compile = true;
                } else {
                    runtime = true;
                }
            }
        }
        match (compile, runtime) {
            (true, true) => Self::Compile,
            (false, true) => Self::Runtime,
            (true, false) => Self::Provided,
            (false, false) if test => Self::Test,
            (false, false) => Self::Build,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyPackage {
    /// Ecosystem name (`@scope/name` for npm, `group:artifact` for Maven, module path for Go).
    pub name: String,
    /// Resolved version, empty when unknown.
    pub version: String,
    /// Maven classifier, when any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classifier: Option<String>,
    /// Maven artifact type when it is not `jar`, as `mvn dependency:tree` shows it.
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub package_type: Option<String>,
    #[serde(default, skip_serializing_if = "DependencyScope::is_default")]
    pub scope: DependencyScope,
    #[serde(default)]
    pub origin: PackageOrigin,
    /// Host (and port) of the registry or repository. Never a full URL or credentials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_host: Option<String>,
    /// Why this package or its subtree could not be fully determined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// `true` when the package was never checked against the vulnerability database.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unanalyzed: bool,
}

impl DependencyPackage {
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            version: version.into(),
            classifier: None,
            package_type: None,
            scope: DependencyScope::Compile,
            origin: PackageOrigin::Unknown,
            registry_host: None,
            problem: None,
            unanalyzed: false,
        }
    }

    #[must_use]
    pub fn with_origin(mut self, origin: PackageOrigin, registry_host: Option<String>) -> Self {
        self.origin = origin;
        self.registry_host = registry_host;
        self
    }

    #[must_use]
    pub fn with_scope(mut self, scope: DependencyScope) -> Self {
        self.scope = scope;
        self
    }

    /// `name@version`, or `name` when the version is unknown.
    pub fn label(&self) -> String {
        if self.version.is_empty() {
            self.name.clone()
        } else {
            format!("{}@{}", self.name, self.version)
        }
    }
}

/// Dependency graph of one manifest. Edges go from parent to child and may form cycles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyGraph {
    /// Manifest or lockfile path, relative to the scan target, with `/` separators.
    pub manifest: String,
    pub ecosystem: Ecosystem,
    #[serde(default)]
    pub completeness: GraphCompleteness,
    pub packages: Vec<DependencyPackage>,
    /// Indices of the project nodes (root project and workspace members) the tree starts from.
    pub roots: Vec<usize>,
    /// Directed parent to child links between `packages` indices.
    pub edges: Vec<(usize, usize)>,
}

impl DependencyGraph {
    /// Children of every package, indexed like `packages`, sorted by label.
    pub fn children(&self) -> Vec<Vec<usize>> {
        self.adjacency(false)
    }

    /// Parents of every package, indexed like `packages`, sorted by label.
    pub fn parents(&self) -> Vec<Vec<usize>> {
        self.adjacency(true)
    }

    fn adjacency(&self, reverse: bool) -> Vec<Vec<usize>> {
        let mut adjacency = vec![Vec::new(); self.packages.len()];
        for &(parent, child) in &self.edges {
            let (from, to) = if reverse {
                (child, parent)
            } else {
                (parent, child)
            };
            if from < self.packages.len() && to < self.packages.len() {
                adjacency[from].push(to);
            }
        }
        for targets in &mut adjacency {
            self.sort_by_label(targets);
            targets.dedup();
        }
        adjacency
    }

    fn sort_by_label(&self, indices: &mut [usize]) {
        indices.sort_by(|&a, &b| {
            let (left, right) = (&self.packages[a], &self.packages[b]);
            left.name
                .cmp(&right.name)
                .then_with(|| left.version.cmp(&right.version))
                .then_with(|| a.cmp(&b))
        });
    }

    /// Packages declared directly by the project: children of the roots that are not roots.
    pub fn direct_dependencies(&self) -> Vec<usize> {
        let roots: BTreeSet<usize> = self.roots.iter().copied().collect();
        let children = self.children();
        let mut direct: Vec<usize> = self
            .roots
            .iter()
            .filter_map(|&root| children.get(root))
            .flatten()
            .copied()
            .filter(|index| !roots.contains(index))
            .collect();
        self.sort_by_label(&mut direct);
        direct.dedup();
        direct
    }

    /// Packages called `name` (at `version` when given), compared like the vulnerability
    /// database does.
    pub fn find_packages(&self, name: &str, version: Option<&str>) -> Vec<usize> {
        let ecosystem = self.ecosystem;
        let name = ecosystem.normalized_name(name);
        let version = version.map(|version| ecosystem.normalized_version(version));
        self.packages
            .iter()
            .enumerate()
            .filter(|(_, package)| {
                ecosystem.normalized_name(&package.name) == name
                    && version.is_none_or(|version| {
                        ecosystem.normalized_version(&package.version) == version
                    })
            })
            .map(|(index, _)| index)
            .collect()
    }

    /// Subgraph of `targets` and every package leading to them, with the new index of each kept
    /// package.
    pub fn ancestors_of(&self, targets: &[usize]) -> (Self, BTreeMap<usize, usize>) {
        let parents = self.parents();
        let mut kept = BTreeSet::new();
        let mut queue: VecDeque<usize> = targets
            .iter()
            .copied()
            .filter(|&target| target < self.packages.len())
            .collect();
        while let Some(node) = queue.pop_front() {
            if kept.insert(node) {
                queue.extend(parents[node].iter().copied());
            }
        }

        let indices: BTreeMap<usize, usize> = kept
            .iter()
            .enumerate()
            .map(|(new, &old)| (old, new))
            .collect();
        let remap = |old: &usize| indices.get(old).copied();
        let subgraph = Self {
            manifest: self.manifest.clone(),
            ecosystem: self.ecosystem,
            completeness: self.completeness,
            packages: kept.iter().map(|&old| self.packages[old].clone()).collect(),
            roots: self.roots.iter().filter_map(remap).collect(),
            edges: self
                .edges
                .iter()
                .filter_map(|(parent, child)| Some((remap(parent)?, remap(child)?)))
                .collect(),
        };
        (subgraph, indices)
    }

    /// Whether this graph can tell that package `name` is gone or changed: every package is
    /// known, or `name` is still listed.
    pub fn can_observe(&self, name: &str) -> bool {
        self.completeness == GraphCompleteness::Complete
            || !self.find_packages(name, None).is_empty()
    }

    /// Maven and Go graphs completed from registries: their transitive packages are not in the
    /// manifest the SCA engine reads.
    pub fn is_resolved(&self) -> bool {
        self.completeness != GraphCompleteness::Flat
            && matches!(self.ecosystem, Ecosystem::Maven | Ecosystem::Go)
    }

    /// One shortest path from each direct dependency that reaches `target`, root side first.
    pub fn paths_from_direct(&self, target: usize) -> Vec<Vec<usize>> {
        if target >= self.packages.len() {
            return Vec::new();
        }
        let parents = self.parents();
        let mut next_towards_target: Vec<Option<usize>> = vec![None; self.packages.len()];
        let mut seen = vec![false; self.packages.len()];
        seen[target] = true;
        let mut queue = VecDeque::from([target]);
        while let Some(node) = queue.pop_front() {
            for &parent in &parents[node] {
                if !seen[parent] {
                    seen[parent] = true;
                    next_towards_target[parent] = Some(node);
                    queue.push_back(parent);
                }
            }
        }

        self.direct_dependencies()
            .into_iter()
            .filter(|&direct| seen[direct])
            .map(|direct| {
                let mut path = vec![direct];
                let mut node = direct;
                while let Some(next) = next_towards_target[node] {
                    path.push(next);
                    node = next;
                }
                path
            })
            .collect()
    }
}

type PackageKey = (
    String,
    String,
    Option<String>,
    Option<String>,
    PackageOrigin,
    Option<String>,
);

/// Builds a [`DependencyGraph`], merging identical packages and links.
#[derive(Debug)]
pub struct DependencyGraphBuilder {
    manifest: String,
    ecosystem: Ecosystem,
    completeness: GraphCompleteness,
    packages: Vec<DependencyPackage>,
    index: BTreeMap<PackageKey, usize>,
    roots: Vec<usize>,
    edges: BTreeSet<(usize, usize)>,
}

impl DependencyGraphBuilder {
    pub fn new(manifest: impl Into<String>, ecosystem: Ecosystem) -> Self {
        Self {
            manifest: manifest.into(),
            ecosystem,
            completeness: GraphCompleteness::Complete,
            packages: Vec::new(),
            index: BTreeMap::new(),
            roots: Vec::new(),
            edges: BTreeSet::new(),
        }
    }

    /// Lowers the completeness of the graph; it never raises it back.
    pub fn degrade(&mut self, completeness: GraphCompleteness) {
        self.completeness = self.completeness.max(completeness);
    }

    /// Adds `package`, or returns the index of the identical one, keeping the widest scope.
    pub fn add_package(&mut self, package: DependencyPackage) -> usize {
        let key = (
            package.name.clone(),
            package.version.clone(),
            package.classifier.clone(),
            package.package_type.clone(),
            package.origin,
            package.registry_host.clone(),
        );
        if let Some(&existing) = self.index.get(&key) {
            let current = &mut self.packages[existing];
            current.scope = current.scope.min(package.scope);
            if current.problem.is_none() {
                current.problem = package.problem;
            }
            return existing;
        }
        let index = self.packages.len();
        self.packages.push(package);
        self.index.insert(key, index);
        index
    }

    pub fn add_root(&mut self, index: usize) {
        if !self.roots.contains(&index) {
            self.roots.push(index);
        }
    }

    pub fn add_edge(&mut self, parent: usize, child: usize) {
        if parent != child {
            self.edges.insert((parent, child));
        }
    }

    pub fn package_mut(&mut self, index: usize) -> Option<&mut DependencyPackage> {
        self.packages.get_mut(index)
    }

    pub fn finish(self) -> DependencyGraph {
        DependencyGraph {
            manifest: self.manifest,
            ecosystem: self.ecosystem,
            completeness: self.completeness,
            packages: self.packages,
            roots: self.roots,
            edges: self.edges.into_iter().collect(),
        }
    }
}

/// The graph of `manifest` for the OSV `ecosystem`, and the indices of `name@version` in it.
pub fn locate_packages(
    graphs: &[DependencyGraph],
    manifest: &str,
    ecosystem: &str,
    name: &str,
    version: &str,
) -> Option<(usize, Vec<usize>)> {
    let index = graphs
        .iter()
        .position(|graph| graph.manifest == manifest && graph.ecosystem.osv_name() == ecosystem)?;
    Some((index, graphs[index].find_packages(name, Some(version))))
}

/// Flags the third-party packages that cannot be checked for vulnerabilities: their version is
/// unknown, the SCA engine does not read their manifest (listed in `unread`, as when
/// `.gitignore` lists it), or it has no database for their ecosystem.
pub fn mark_unanalyzed(
    graphs: &mut [DependencyGraph],
    unread: &BTreeSet<String>,
    without_database: &BTreeSet<Ecosystem>,
) {
    for graph in graphs {
        let skipped = without_database.contains(&graph.ecosystem)
            || (unread.contains(&graph.manifest) && !graph.is_resolved());
        let roots: BTreeSet<usize> = graph.roots.iter().copied().collect();
        for (index, package) in graph.packages.iter_mut().enumerate() {
            let local = matches!(
                package.origin,
                PackageOrigin::Workspace | PackageOrigin::Path
            );
            if (skipped || package.version.is_empty()) && !local && !roots.contains(&index) {
                package.unanalyzed = true;
            }
        }
    }
}

/// Host (with port) of a registry or source URL, without scheme, credentials, path or query.
///
/// Lockfiles may embed tokens in URLs: callers must keep only this value.
pub fn url_host(raw: &str) -> Option<String> {
    let mut rest = raw.trim();
    for prefix in ["git+", "registry+", "sparse+"] {
        rest = rest.strip_prefix(prefix).unwrap_or(rest);
    }

    let authority = if let Some((scheme, after)) = rest.split_once("://") {
        if scheme.eq_ignore_ascii_case("file") {
            return None;
        }
        let (authority, tail) = after.split_at(after.find(['/', '?', '#']).unwrap_or(after.len()));
        // An unencoded `?` or `#` in a password would cut the authority before its `@`.
        if tail.starts_with(['?', '#']) && tail.contains('@') {
            return None;
        }
        authority
    } else {
        // scp-like Git syntax: `[user@]host:path`
        let (authority, path) = rest.split_once(':')?;
        if authority.contains('/')
            || path.starts_with("//")
            || authority.len() < 2
            || path
                .split('/')
                .next()
                .is_some_and(|part| part.contains('@'))
        {
            return None;
        }
        authority
    };

    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = host.to_ascii_lowercase();
    is_host_and_port(&host).then_some(host)
}

/// `name[:port]` or `[IPv6][:port]`, with a numeric port: anything else may be a credential.
fn is_host_and_port(authority: &str) -> bool {
    let (name, port, ipv6) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((address, port)) = rest.split_once(']') else {
            return false;
        };
        (address, port, true)
    } else {
        let (name, port) = authority.split_at(authority.find(':').unwrap_or(authority.len()));
        (name, port, false)
    };
    let valid_name = !name.is_empty()
        && name.chars().all(|c| {
            if ipv6 {
                c.is_ascii_hexdigit() || matches!(c, ':' | '.')
            } else {
                c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')
            }
        });
    let valid_port = port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|digits| !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()));
    valid_name && valid_port
}

/// Classifies a registry URL as the public registry of `ecosystem` or a private one.
pub fn registry_origin(ecosystem: Ecosystem, url: &str) -> (PackageOrigin, Option<String>) {
    match url_host(url) {
        Some(host) if ecosystem.public_hosts().contains(&host.as_str()) => {
            (PackageOrigin::Public, Some(host))
        }
        Some(host) => (PackageOrigin::PrivateRegistry, Some(host)),
        None => (PackageOrigin::Unknown, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph_with_diamond_and_cycle() -> DependencyGraph {
        let mut builder = DependencyGraphBuilder::new("Cargo.lock", Ecosystem::CratesIo);
        let root = builder.add_package(DependencyPackage::new("app", "1.0.0"));
        let a = builder.add_package(DependencyPackage::new("a", "1.0.0"));
        let b = builder.add_package(DependencyPackage::new("b", "1.0.0"));
        let c = builder.add_package(DependencyPackage::new("c", "1.0.0"));
        let d = builder.add_package(DependencyPackage::new("d", "1.0.0"));
        builder.add_root(root);
        for (parent, child) in [(root, a), (root, b), (a, c), (b, c), (c, d), (d, c)] {
            builder.add_edge(parent, child);
        }
        builder.finish()
    }

    #[test]
    fn url_host_keeps_only_the_host_and_never_credentials() {
        for (url, expected) in [
            (
                concat!("https://user:", "s3cr3t-token@nexus.corp:8081/repo/x?t=1"),
                Some("nexus.corp:8081"),
            ),
            (
                "registry+https://github.com/rust-lang/crates.io-index",
                Some("github.com"),
            ),
            (
                "git+ssh://git@git.corp.local/team/lib.git#abc",
                Some("git.corp.local"),
            ),
            ("git@GitHub.com:org/repo.git", Some("github.com")),
            ("file:///opt/packages", None),
            ("../local/path", None),
            ("C:\\packages", None),
            ("", None),
            ("https://[2001:DB8::1]:8443/x", Some("[2001:db8::1]:8443")),
            // Malformed credentials must never be taken for a host.
            (concat!("https://user:", "pa#ss@nexus.corp/repo"), None),
            (concat!("https://user:", "token-without-host"), None),
            (concat!("user:", "pw@git.corp:org/repo"), None),
        ] {
            assert_eq!(url_host(url).as_deref(), expected, "url: {url}");
        }
    }

    #[test]
    fn gradle_configurations_give_the_scope() {
        for (configurations, expected) in [
            (
                vec!["compileClasspath", "runtimeClasspath"],
                DependencyScope::Compile,
            ),
            (vec!["releaseRuntimeClasspath"], DependencyScope::Runtime),
            (
                vec!["annotationProcessor", "compileClasspath"],
                DependencyScope::Provided,
            ),
            (
                vec!["integrationTestRuntimeClasspath"],
                DependencyScope::Test,
            ),
            (vec!["annotationProcessor"], DependencyScope::Build),
        ] {
            let scope = DependencyScope::of_gradle_configurations(configurations.clone());
            assert_eq!(scope, expected, "{configurations:?}");
        }
    }

    #[test]
    fn registry_origin_separates_public_and_private_hosts() {
        let (origin, host) =
            registry_origin(Ecosystem::Npm, "https://registry.npmjs.org/a/-/a.tgz");
        assert_eq!(
            (origin, host.as_deref()),
            (PackageOrigin::Public, Some("registry.npmjs.org"))
        );
        let (origin, _) = registry_origin(Ecosystem::Npm, "https://npm.corp.local/a/-/a.tgz");
        assert_eq!(origin, PackageOrigin::PrivateRegistry);
    }

    #[test]
    fn builder_merges_identical_packages_and_keeps_the_widest_scope() {
        let mut builder = DependencyGraphBuilder::new("package-lock.json", Ecosystem::Npm);
        let dev = builder
            .add_package(DependencyPackage::new("x", "1").with_scope(DependencyScope::Development));
        let prod = builder.add_package(DependencyPackage::new("x", "1"));
        let other = builder.add_package(DependencyPackage::new("x", "2"));
        assert_eq!(dev, prod);
        assert_ne!(dev, other);
        assert_eq!(
            builder.finish().packages[dev].scope,
            DependencyScope::Compile
        );
    }

    #[test]
    fn lookups_follow_the_name_rules_of_the_ecosystem_and_keep_ancestors() {
        let mut builder = DependencyGraphBuilder::new("poetry.lock", Ecosystem::PyPi);
        let root = builder.add_package(DependencyPackage::new("app", "1"));
        let web = builder.add_package(DependencyPackage::new("web", "1"));
        let target = builder.add_package(DependencyPackage::new("Typing_Extensions", "4.0"));
        let other = builder.add_package(DependencyPackage::new("other", ""));
        builder.add_root(root);
        for (parent, child) in [(root, web), (web, target), (root, other)] {
            builder.add_edge(parent, child);
        }
        let mut graphs = vec![builder.finish()];
        mark_unanalyzed(&mut graphs, &BTreeSet::new(), &BTreeSet::new());
        let graph = &graphs[0];

        assert_eq!(
            graph.find_packages("typing-extensions", Some("4.0")),
            vec![target]
        );
        assert_eq!(
            graph.find_packages("typing.extensions", Some("5.0")),
            Vec::<usize>::new()
        );
        assert!(graph.packages[other].unanalyzed);

        let (subgraph, indices) = graph.ancestors_of(&[target]);
        assert_eq!(subgraph.packages.len(), 3);
        assert!(!indices.contains_key(&other));
        assert_eq!(subgraph.roots, vec![indices[&root]]);
        assert_eq!(subgraph.edges, vec![(0, 1), (1, 2)]);
    }

    #[test]
    fn direct_dependencies_and_shortest_paths_handle_diamonds_and_cycles() {
        let graph = graph_with_diamond_and_cycle();
        assert_eq!(graph.direct_dependencies(), vec![1, 2]);
        assert_eq!(
            graph.paths_from_direct(4),
            vec![vec![1, 3, 4], vec![2, 3, 4]]
        );
        assert_eq!(graph.paths_from_direct(2), vec![vec![2]]);
        assert_eq!(graph.paths_from_direct(99), Vec::<Vec<usize>>::new());
    }

    #[test]
    fn serialization_omits_defaults_and_round_trips() {
        let graph = graph_with_diamond_and_cycle();
        let json = serde_json::to_value(&graph).expect("serialize");
        assert_eq!(json["ecosystem"], "crates.io");
        assert_eq!(json["completeness"], "complete");
        assert_eq!(json["packages"][0].as_object().expect("object").len(), 3);
        let back: DependencyGraph = serde_json::from_value(json).expect("deserialize");
        assert_eq!(back, graph);
    }
}
