use std::fs;
use std::path::{Path, PathBuf};

use ephor_core::dependencies::{DependencyGraph, DependencyPackage};
use ephor_core::exclude::ExcludeMatcher;
use ephor_lockfiles::{collect, Collected};

pub fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

pub fn collect_all(target: &Path) -> Collected {
    collect(target, &ExcludeMatcher::default())
}

/// The only graph of a fixture directory, which must parse without warnings.
pub fn graph(target: &Path) -> DependencyGraph {
    let mut collected = collect_all(target);
    assert_eq!(collected.warnings, Vec::<String>::new());
    assert_eq!(
        collected.graphs.len(),
        1,
        "one graph in {}",
        target.display()
    );
    collected.graphs.remove(0)
}

/// A fresh directory under the Cargo target directory.
pub fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create scratch directory");
    dir
}

pub fn write(dir: &Path, file: &str, contents: &str) {
    let path = dir.join(file);
    fs::create_dir_all(path.parent().expect("parent")).expect("create directory");
    fs::write(path, contents).expect("write file");
}

pub fn copy_fixture(name: &str, files: &[&str], scratch_name: &str) -> PathBuf {
    let dir = scratch(scratch_name);
    for file in files {
        let contents = fs::read_to_string(fixture(name).join(file)).expect("read fixture");
        write(&dir, file, &contents);
    }
    dir
}

fn label(package: &DependencyPackage) -> String {
    match &package.classifier {
        Some(classifier) => format!("{}:{classifier}", package.label()),
        None => package.label(),
    }
}

/// `name@version scope origin host` lines, sorted.
pub fn packages(graph: &DependencyGraph) -> Vec<String> {
    let mut lines: Vec<String> = graph
        .packages
        .iter()
        .map(|package| {
            let origin = serde_json::to_value(package.origin).expect("origin");
            format!(
                "{} {} {} {}",
                label(package),
                package.scope.as_str(),
                origin.as_str().expect("origin name"),
                package.registry_host.as_deref().unwrap_or("-"),
            )
        })
        .collect();
    lines.sort();
    lines
}

/// `parent > child` lines, sorted.
pub fn edges(graph: &DependencyGraph) -> Vec<String> {
    let mut lines: Vec<String> = graph
        .edges
        .iter()
        .map(|&(parent, child)| {
            format!(
                "{} > {}",
                label(&graph.packages[parent]),
                label(&graph.packages[child])
            )
        })
        .collect();
    lines.sort();
    lines
}

pub fn roots(graph: &DependencyGraph) -> Vec<String> {
    graph
        .roots
        .iter()
        .map(|&root| label(&graph.packages[root]))
        .collect()
}

/// Expected lines, sorted like the rendering helpers.
pub fn lines(expected: &[&str]) -> Vec<String> {
    let mut lines: Vec<String> = expected.iter().map(ToString::to_string).collect();
    lines.sort();
    lines
}
