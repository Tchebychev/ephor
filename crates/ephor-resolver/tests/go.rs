//! Go graphs against `go mod graph`. `fixtures/go/go-mod-graph.txt` was produced by Go 1.27
//! with `GOPROXY` pointing at `fixtures/go/proxy`.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{fixtures, flat, serve, serve_directory, status, DirectoryFetcher};
use ephor_core::dependencies::{
    DependencyGraph, DependencyPackage, Ecosystem, GraphCompleteness, PackageOrigin,
};
use ephor_resolver::{
    resolve, Credential, FetchError, Fetcher, GoProxy, GoSettings, HttpFetcher, ResolverSettings,
};

const PROXY: &str = "https://goproxy.example.test";

type Edges = BTreeSet<(String, String)>;

fn proxy(url: &str, fallback_on_any_error: bool) -> GoProxy {
    GoProxy {
        url: url.to_string(),
        credential: None,
        fallback_on_any_error,
    }
}

fn settings(proxies: Vec<GoProxy>, no_proxy: &[&str]) -> ResolverSettings {
    ResolverSettings {
        maven: None,
        go: Some(GoSettings {
            proxies,
            no_proxy: no_proxy.iter().map(ToString::to_string).collect(),
        }),
    }
}

fn resolve_project(
    settings: &ResolverSettings,
    fetcher: &dyn Fetcher,
    input: DependencyGraph,
) -> (DependencyGraph, Vec<String>) {
    let mut graphs = vec![input];
    let warnings = resolve(&fixtures("go/project"), &mut graphs, settings, fetcher);
    (graphs.remove(0), warnings)
}

fn label(graph: &DependencyGraph, index: usize) -> String {
    let package = &graph.packages[index];
    format!("{}@{}", package.name, package.version)
}

fn edges(graph: &DependencyGraph) -> Edges {
    graph
        .edges
        .iter()
        .map(|&(a, b)| (label(graph, a), label(graph, b)))
        .collect()
}

/// `go mod graph` restricted to the selected versions, with replacements applied and the main
/// module linked to its direct requirements and to the indirect ones no other module requires.
fn expected_edges() -> Edges {
    let text = std::fs::read_to_string(fixtures("go/go-mod-graph.txt")).expect("golden");
    let lines: Vec<(&str, &str)> = text
        .lines()
        .filter_map(|line| line.split_once(' '))
        .filter(|(a, b)| !a.starts_with("go@") && !b.starts_with("go@"))
        .collect();
    let main = "example.test/app";
    let selected: BTreeMap<&str, &str> = lines
        .iter()
        .filter(|(from, _)| *from == main)
        .filter_map(|(_, to)| to.split_once('@'))
        .collect();
    let name = |module: &str| {
        let version = selected[module].trim_start_matches('v');
        match module {
            "example.test/f" => "example.test/fork@1.0.1".to_string(),
            _ => format!("{module}@{version}"),
        }
    };
    let mut edges = Edges::new();
    let mut required = BTreeSet::new();
    for (from, to) in &lines {
        if *from == main {
            continue;
        }
        let (from, version) = from.split_once('@').expect("versioned");
        let (to, _) = to.split_once('@').expect("versioned");
        if selected.get(from) == Some(&version) {
            edges.insert((name(from), name(to)));
            required.insert(to.to_string());
        }
    }
    let direct = [
        "corp.example/private",
        "example.test/a",
        "example.test/b",
        "example.test/e",
        "example.test/f",
    ];
    for module in selected.keys() {
        if direct.contains(module) || !required.contains(*module) {
            edges.insert((format!("{main}@"), name(module)));
        }
    }
    edges
}

#[test]
fn links_match_go_mod_graph() {
    let fetcher = DirectoryFetcher::new(PROXY, fixtures("go/proxy"));
    let (graph, warnings) = resolve_project(
        &settings(vec![proxy(PROXY, false)], &[]),
        &fetcher,
        flat("go.mod", Ecosystem::Go),
    );
    assert_eq!(edges(&graph), expected_edges(), "{warnings:?}");
    assert_eq!(graph.completeness, GraphCompleteness::Complete);
    assert_eq!(graph.roots, [0]);
    assert_eq!(graph.packages[0].origin, PackageOrigin::Workspace);
    for package in &graph.packages[1..] {
        let expected = if package.name == "example.test/e" {
            PackageOrigin::Path
        } else {
            PackageOrigin::PrivateRegistry
        };
        assert_eq!(package.origin, expected, "{package:?}");
        assert_eq!(package.problem, None, "{package:?}");
    }
    assert!(fetcher
        .requested()
        .iter()
        .any(|url| url == "https://goproxy.example.test/example.test/!upper/!case/@v/v1.0.0.mod"));
}

#[test]
fn versions_keep_the_v_of_the_input_graph() {
    let mut input = flat("go.mod", Ecosystem::Go);
    input
        .packages
        .push(DependencyPackage::new("example.test/a", "v1.0.0"));
    let fetcher = DirectoryFetcher::new(PROXY, fixtures("go/proxy"));
    let (graph, _) = resolve_project(&settings(vec![proxy(PROXY, false)], &[]), &fetcher, input);
    assert!(graph
        .packages
        .iter()
        .any(|p| p.name == "example.test/a" && p.version == "v1.0.0"));
}

#[test]
fn gonoproxy_modules_are_reported_and_never_requested() {
    let fetcher = DirectoryFetcher::new(PROXY, fixtures("go/proxy"));
    let (graph, _) = resolve_project(
        &settings(vec![proxy(PROXY, false)], &["corp.example"]),
        &fetcher,
        flat("go.mod", Ecosystem::Go),
    );
    let private = graph
        .packages
        .iter()
        .find(|p| p.name == "corp.example/private")
        .expect("listed");
    assert!(private
        .problem
        .as_deref()
        .is_some_and(|p| p.contains("GONOPROXY")));
    assert_eq!(private.origin, PackageOrigin::Git);
    assert_eq!(graph.completeness, GraphCompleteness::Partial);
    assert!(fetcher
        .requested()
        .iter()
        .all(|url| !url.contains("private")));
}

#[test]
fn separators_decide_when_the_next_proxy_is_tried() {
    let broken = "https://broken.example.test";
    let failing = || {
        DirectoryFetcher::new(PROXY, fixtures("go/proxy")).with(
            "https://broken.example.test/example.test/a/@v/v1.0.0.mod",
            Err(FetchError("HTTP 500 from broken.example.test".to_string())),
        )
    };
    let problem = |fallback: bool| {
        let (graph, _) = resolve_project(
            &settings(vec![proxy(broken, fallback), proxy(PROXY, false)], &[]),
            &failing(),
            flat("go.mod", Ecosystem::Go),
        );
        graph
            .packages
            .iter()
            .find(|p| p.name == "example.test/a")
            .and_then(|p| p.problem.clone())
    };
    // `|` moves on after any error, `,` only when the module is missing.
    assert_eq!(problem(true), None);
    assert!(problem(false).is_some_and(|p| p.contains("HTTP 500")));
}

#[test]
fn an_authenticated_private_proxy_gives_the_full_graph() {
    // base64("go-user:s3cret-go")
    let (url, requests) =
        serve_directory("/", fixtures("go/proxy"), "Basic Z28tdXNlcjpzM2NyZXQtZ28=");
    let mut private = proxy(&url, false);
    private.credential = Some(Credential {
        username: "go-user".to_string(),
        password: "s3cret-go".to_string(),
    });
    let settings = settings(vec![private], &[]);
    let (graph, warnings) = resolve_project(
        &settings,
        &HttpFetcher::new(),
        flat("go.mod", Ecosystem::Go),
    );
    assert_eq!(edges(&graph), expected_edges(), "{warnings:?}");
    assert!(!requests.lock().expect("requests").is_empty());
    assert!(!format!("{graph:?}{warnings:?}{settings:?}").contains("s3cret-go"));
}

#[test]
fn an_unreachable_proxy_leaves_problems_not_omissions() {
    let (url, _) = serve(|_, _| status(503));
    let (graph, _) = resolve_project(
        &settings(vec![proxy(&url, false)], &[]),
        &HttpFetcher::new(),
        flat("go.mod", Ecosystem::Go),
    );
    assert_eq!(graph.completeness, GraphCompleteness::Partial);
    assert_eq!(graph.packages.len(), 10);
    assert!(graph
        .packages
        .iter()
        .filter(|p| p.origin == PackageOrigin::Unknown)
        .all(|p| p.problem.is_some()));
    // The direct ones, plus Upper/Case, c and g, which nothing reachable requires.
    assert_eq!(graph.direct_dependencies().len(), 8);
}

#[test]
fn without_a_proxy_the_flat_graph_is_kept() {
    let input = flat("go.mod", Ecosystem::Go);
    let fetcher = DirectoryFetcher::new(PROXY, fixtures("go/proxy"));
    let (graph, warnings) = resolve_project(&settings(Vec::new(), &[]), &fetcher, input.clone());
    assert_eq!(graph, input);
    assert!(warnings[0].contains("GOPROXY"), "{warnings:?}");
    assert_eq!(fetcher.requested(), Vec::<String>::new());
}
