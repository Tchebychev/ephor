//! Parity with `mvn dependency:tree` on the fixtures. The `dependency-tree.tgf` files were
//! produced by Maven 3.9 (`dependency:tree -DoutputType=tgf`, `-Pextra` for `profiles`).
//! `EPHOR_RUN_MAVEN_PARITY=1` regenerates them with `mvn` from `MAVEN_HOME` or `PATH` and
//! compares both; it never runs on anything but these fixtures.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::{assert_same_shape, fixtures, flat, tgf, DirectoryFetcher};
use ephor_core::dependencies::{DependencyGraph, Ecosystem, GraphCompleteness, PackageOrigin};
use ephor_resolver::{resolve, MavenRepository, MavenSettings, ResolverSettings};

const REPOSITORY: &str = "https://repo.ephor.test/maven2";

const PROJECTS: [(&str, &[&str], &[&str]); 8] = [
    ("scopes", &[""], &[]),
    ("mediation", &[""], &[]),
    ("management", &[""], &[]),
    ("profiles", &[""], &["extra"]),
    ("reactor", &["", "api", "bom", "core", "web"], &[]),
    ("tricky", &[""], &[]),
    // Model building: duplicates, legacy aliases, parent ranges, file/property activation.
    ("models", &[""], &[]),
    // CI-friendly `${revision}`, set by `.mvn/maven.config`.
    ("cifriendly", &["", "a", "b"], &[]),
];

fn settings(profiles: &[&str]) -> ResolverSettings {
    ResolverSettings {
        maven: Some(MavenSettings {
            repositories: vec![
                MavenRepository {
                    id: "ephor-fixtures".to_string(),
                    url: REPOSITORY.to_string(),
                    credential: None,
                },
                MavenRepository::property("ephor.settings.version", "1.0"),
            ],
            profiles: profiles.iter().map(ToString::to_string).collect(),
        }),
        go: None,
    }
}

fn fetcher() -> DirectoryFetcher {
    DirectoryFetcher::new(REPOSITORY, fixtures("maven/repo"))
}

fn manifest(module: &str) -> String {
    if module.is_empty() {
        "pom.xml".to_string()
    } else {
        format!("{module}/pom.xml")
    }
}

fn resolve_project(
    name: &str,
    modules: &[&str],
    profiles: &[&str],
) -> (Vec<DependencyGraph>, Vec<String>) {
    let mut graphs: Vec<DependencyGraph> = modules
        .iter()
        .map(|module| flat(&manifest(module), Ecosystem::Maven))
        .collect();
    let warnings = resolve(
        &fixtures("maven/projects").join(name),
        &mut graphs,
        &settings(profiles),
        &fetcher(),
    );
    (graphs, warnings)
}

fn reference(directory: &Path, module: &str) -> (common::Nodes, common::Edges) {
    let path = directory.join(module).join("dependency-tree.tgf");
    tgf(&std::fs::read_to_string(&path).expect("reference tree"))
}

#[test]
fn graphs_match_mvn_dependency_tree() {
    for (name, modules, profiles) in PROJECTS {
        let (graphs, warnings) = resolve_project(name, modules, profiles);
        for (module, graph) in modules.iter().zip(&graphs) {
            let expected = reference(&fixtures("maven/projects").join(name), module);
            assert_same_shape(graph, &expected, &format!("{name}/{module} {warnings:?}"));
            assert_eq!(graph.roots, [0], "{name}/{module}");
        }
    }
}

#[test]
fn unavailable_and_invalid_artifacts_stay_visible_with_their_problem() {
    let (graphs, _) = resolve_project("scopes", &[""], &[]);
    let graph = &graphs[0];
    assert_eq!(graph.completeness, GraphCompleteness::Partial);
    let package = |name: &str| {
        graph
            .packages
            .iter()
            .find(|p| p.name == name)
            .unwrap_or_else(|| panic!("{name}"))
    };
    let missing = package("test.ephor:missing");
    assert!(missing
        .problem
        .as_deref()
        .is_some_and(|p| p.contains("not found")));
    assert_eq!(missing.origin, PackageOrigin::Unknown);
    let invalid = package("test.ephor:invalid-lib");
    assert!(invalid
        .problem
        .as_deref()
        .is_some_and(|p| p.contains("invalid POM")));
    let fine = package("test.ephor:matrix-compile");
    assert_eq!(fine.problem, None);
    assert_eq!(fine.origin, PackageOrigin::PrivateRegistry);
    assert_eq!(fine.registry_host.as_deref(), Some("repo.ephor.test"));
    assert_eq!(package("test.ephor:tool").origin, PackageOrigin::Path);
}

#[test]
fn reactor_modules_are_workspace_packages_resolved_locally() {
    let fetcher = fetcher();
    let mut graphs = vec![flat("web/pom.xml", Ecosystem::Maven)];
    resolve(
        &fixtures("maven/projects/reactor"),
        &mut graphs,
        &settings(&[]),
        &fetcher,
    );
    let graph = &graphs[0];
    assert_eq!(graph.completeness, GraphCompleteness::Complete);
    for package in &graph.packages {
        let local = package.name.starts_with("test.ephor.reactor:");
        assert_eq!(
            package.origin == PackageOrigin::Workspace,
            local,
            "{package:?}"
        );
    }
    assert!(fetcher
        .requested()
        .iter()
        .all(|url| !url.contains("/reactor/")));
}

#[test]
fn mvn_parity_on_fixtures() {
    if std::env::var_os("EPHOR_RUN_MAVEN_PARITY").is_none() {
        return;
    }
    let mvn = maven();
    let work = Path::new(env!("CARGO_TARGET_TMPDIR")).join("maven-parity");
    if work.exists() {
        std::fs::remove_dir_all(&work).expect("clean work directory");
    }
    let repository = url::Url::from_directory_path(fixtures("maven/repo")).expect("file URL");
    copy(&fixtures("maven/projects"), &work.join("projects"));
    let settings_file = work.join("settings.xml");
    let settings_xml = format!(
        "<settings><profiles><profile><id>ephor-fixtures</id>\
         <properties><ephor.settings.version>1.0</ephor.settings.version></properties>\
         <repositories><repository><id>ephor-fixtures</id><url>{repository}</url>\
         <releases><enabled>true</enabled></releases>\
         <snapshots><enabled>true</enabled></snapshots></repository></repositories>\
         </profile></profiles>\
         <activeProfiles><activeProfile>ephor-fixtures</activeProfile></activeProfiles></settings>"
    );
    std::fs::write(&settings_file, settings_xml).expect("settings.xml");
    let local = std::env::var_os("EPHOR_MAVEN_REPO_LOCAL")
        .map_or_else(|| work.join("m2repo"), PathBuf::from);
    let cached = local.join("test/ephor");
    if cached.exists() {
        std::fs::remove_dir_all(&cached).expect("clean cached fixtures");
    }
    for (name, modules, profiles) in PROJECTS {
        let project = work.join("projects").join(name);
        let mut command = Command::new(&mvn);
        command
            .current_dir(&project)
            .args(["-B", "-ntp", "-s"])
            .arg(&settings_file)
            .arg(format!("-Dmaven.repo.local={}", local.display()))
            .arg("org.apache.maven.plugins:maven-dependency-plugin:3.7.0:tree")
            .args(["-DoutputType=tgf", "-DoutputFile=parity-tree.tgf"]);
        if !profiles.is_empty() {
            command.arg(format!("-P{}", profiles.join(",")));
        }
        let output = command.output().expect("run mvn");
        assert!(
            output.status.success(),
            "mvn failed for {name}:\n{}",
            String::from_utf8_lossy(&output.stdout)
        );
        let (graphs, _) = resolve_project(name, modules, profiles);
        for (module, graph) in modules.iter().zip(&graphs) {
            let fresh = tgf(
                &std::fs::read_to_string(project.join(module).join("parity-tree.tgf"))
                    .expect("mvn output"),
            );
            assert_eq!(
                fresh,
                reference(&project, module),
                "{name}/{module} reference"
            );
            assert_same_shape(graph, &fresh, &format!("{name}/{module}"));
        }
    }
}

fn maven() -> PathBuf {
    let name = if cfg!(windows) { "mvn.cmd" } else { "mvn" };
    if let Some(home) = std::env::var_os("MAVEN_HOME") {
        return PathBuf::from(home).join("bin").join(name);
    }
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|dir| dir.join(name))
        .find(|path| path.is_file())
        .expect("mvn in MAVEN_HOME or PATH")
}

fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("create directory");
    for entry in std::fs::read_dir(from).expect("read directory") {
        let entry = entry.expect("directory entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            copy(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).expect("copy file");
        }
    }
}
