//! Gradle links against a real `gradle dependencyReport`. `fixtures/gradle` holds the lockfile
//! and report Gradle 9.9 produced for `project/build.gradle` with the `repo` file repository.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{fixtures, flat, DirectoryFetcher};
use ephor_core::dependencies::{
    DependencyGraph, DependencyPackage, DependencyScope, Ecosystem, GraphCompleteness,
    PackageOrigin,
};
use ephor_resolver::{resolve, FetchError, MavenRepository, MavenSettings, ResolverSettings};

const REPOSITORY: &str = "https://repo.ephor.test/gradle";

type Edges = BTreeSet<(String, String)>;

fn settings() -> ResolverSettings {
    ResolverSettings {
        maven: Some(MavenSettings {
            repositories: vec![MavenRepository {
                id: "fixtures".to_string(),
                url: REPOSITORY.to_string(),
                credential: None,
            }],
            ..MavenSettings::default()
        }),
        go: None,
    }
}

fn resolve_lockfile(
    fetcher: &DirectoryFetcher,
    input: DependencyGraph,
) -> (DependencyGraph, Vec<String>) {
    let mut graphs = vec![input];
    let warnings = resolve(
        &fixtures("gradle/project"),
        &mut graphs,
        &settings(),
        fetcher,
    );
    (graphs.remove(0), warnings)
}

fn fetcher() -> DirectoryFetcher {
    DirectoryFetcher::new(REPOSITORY, fixtures("gradle/repo"))
}

/// The links of the classpaths in the report, and the modules directly under the project.
fn report() -> (Edges, BTreeSet<String>) {
    let text = std::fs::read_to_string(fixtures("gradle/gradle-dependencies.txt")).expect("report");
    let classpaths = [
        "compileClasspath",
        "runtimeClasspath",
        "testCompileClasspath",
        "testRuntimeClasspath",
    ];
    let mut edges = Edges::new();
    let mut top = BTreeSet::new();
    let mut inside = false;
    let mut stack: Vec<String> = Vec::new();
    for line in text.lines() {
        if let Some((name, _)) = line.split_once(" - ") {
            inside = classpaths.contains(&name);
            continue;
        }
        let Some(position) = line.find("--- ") else {
            inside &= !line.is_empty();
            continue;
        };
        if !inside || line.ends_with("(c)") {
            continue;
        }
        let depth = (position - 1) / 5;
        let entry = line[position + 4..].trim_end_matches(" (*)");
        let (coordinates, resolved) = entry.split_once(" -> ").unwrap_or((entry, ""));
        let mut parts = coordinates.split(':');
        let (group, artifact) = (
            parts.next().expect("group"),
            parts.next().expect("artifact"),
        );
        let version = if resolved.is_empty() {
            parts.next().expect("version")
        } else {
            resolved
        };
        let module = format!("{group}:{artifact}:{version}");
        stack.truncate(depth);
        match stack.last() {
            Some(parent) => {
                edges.insert((parent.clone(), module.clone()));
            }
            None => {
                top.insert(module.clone());
            }
        }
        stack.push(module);
    }
    (edges, top)
}

fn label(graph: &DependencyGraph, index: usize) -> String {
    let package = &graph.packages[index];
    format!("{}:{}", package.name, package.version)
}

#[test]
fn links_match_the_gradle_report() {
    let mut input = flat("gradle.lockfile", Ecosystem::Maven);
    input.packages.push(
        DependencyPackage::new("ephor-fixture", "").with_origin(PackageOrigin::Workspace, None),
    );
    input.roots.push(0);
    let (graph, warnings) = resolve_lockfile(&fetcher(), input);
    assert_eq!(
        graph.completeness,
        GraphCompleteness::Complete,
        "{warnings:?}"
    );
    let root = graph.roots[0];
    assert_eq!(graph.packages[root].name, "ephor-fixture");
    let (expected, top) = report();
    let modules: Edges = graph
        .edges
        .iter()
        .filter(|(parent, _)| *parent != root)
        .map(|&(a, b)| (label(&graph, a), label(&graph, b)))
        .collect();
    assert_eq!(modules, expected, "{warnings:?}");
    // The project links the modules no other module requires.
    let required: BTreeSet<&String> = expected.iter().map(|(_, child)| child).collect();
    let linked: BTreeSet<String> = graph.children()[root]
        .iter()
        .map(|&index| label(&graph, index))
        .collect();
    let unparented: BTreeSet<String> = top
        .iter()
        .filter(|module| !required.contains(module))
        .cloned()
        .collect();
    assert_eq!(linked, unparented);

    let lockfile =
        std::fs::read_to_string(fixtures("gradle/project/gradle.lockfile")).expect("lockfile");
    let locked: BTreeSet<&str> = lockfile
        .lines()
        .filter(|line| !line.starts_with('#') && !line.starts_with("empty="))
        .filter_map(|line| line.split_once('=').map(|(coordinates, _)| coordinates))
        .collect();
    let packages: BTreeSet<String> = (0..graph.packages.len())
        .filter(|&index| index != root)
        .map(|index| label(&graph, index))
        .collect();
    assert_eq!(
        packages.iter().map(String::as_str).collect::<BTreeSet<_>>(),
        locked
    );

    let scopes: BTreeMap<&str, DependencyScope> = graph
        .packages
        .iter()
        .map(|p| (p.name.as_str(), p.scope))
        .collect();
    assert_eq!(
        scopes["test.ephor.gradle:compile-only"],
        DependencyScope::Provided
    );
    assert_eq!(
        scopes["test.ephor.gradle:runtime-only"],
        DependencyScope::Runtime
    );
    assert_eq!(scopes["test.ephor.gradle:test-lib"], DependencyScope::Test);
    assert_eq!(scopes["test.ephor.gradle:gm-lib"], DependencyScope::Compile);
}

#[test]
fn metadata_failures_are_marked_and_offline_scopes_kept() {
    let fetcher = fetcher()
        .with(
            "https://repo.ephor.test/gradle/test/ephor/gradle/pom-lib/1.0/pom-lib-1.0.pom",
            Err(FetchError("HTTP 403 from repo.ephor.test".to_string())),
        )
        .with(
            "https://repo.ephor.test/gradle/test/ephor/gradle/gm-lib/1.0/gm-lib-1.0.module",
            Ok(Some(b"not json".to_vec())),
        );
    let mut input = flat("gradle.lockfile", Ecosystem::Maven);
    input.packages.push(
        DependencyPackage::new("test.ephor.gradle:gm-lib", "1.0")
            .with_scope(DependencyScope::Development),
    );
    let (graph, _) = resolve_lockfile(&fetcher, input);
    assert_eq!(graph.completeness, GraphCompleteness::Partial);
    let package = |name: &str| {
        graph
            .packages
            .iter()
            .find(|p| p.name == name)
            .unwrap_or_else(|| panic!("{name}"))
    };
    let refused = package("test.ephor.gradle:pom-lib");
    assert!(refused
        .problem
        .as_deref()
        .is_some_and(|p| p.contains("403")));
    assert_eq!(refused.origin, PackageOrigin::Unknown);
    let broken = package("test.ephor.gradle:gm-lib");
    assert!(broken
        .problem
        .as_deref()
        .is_some_and(|p| p.contains("invalid Gradle module metadata")));
    assert_eq!(broken.scope, DependencyScope::Development);
}
