use std::fmt::Write;
use std::fs;

use ephor_core::exclude::ExcludeMatcher;
use ephor_lockfiles::collect;

use crate::support::{collect_all, fixture, graph, scratch, write};

const GO_MOD: &str = "module example.com/app\n\ngo 1.22\n\nrequire golang.org/x/text v0.14.0\n";

fn manifests(target: &std::path::Path, excludes: &[&str]) -> Vec<String> {
    let patterns: Vec<String> = excludes.iter().map(ToString::to_string).collect();
    let (matcher, _) = ExcludeMatcher::from_patterns(&patterns);
    let collected = collect(target, &matcher);
    assert_eq!(collected.warnings, Vec::<String>::new());
    collected.graphs.into_iter().map(|g| g.manifest).collect()
}

#[test]
fn every_fixture_parses_without_warnings_in_a_stable_order() {
    let first = collect_all(&fixture(""));
    assert_eq!(first.warnings, Vec::<String>::new());
    let order: Vec<&str> = first.graphs.iter().map(|g| g.manifest.as_str()).collect();
    let mut sorted = order.clone();
    sorted.sort_unstable();
    assert_eq!(order, sorted);
    assert_eq!(order.len(), 17);
    assert_eq!(collect_all(&fixture("")).graphs, first.graphs);
}

#[test]
fn credentials_and_urls_never_reach_the_graphs() {
    let collected = collect_all(&fixture(""));
    let json = serde_json::to_string(&collected.graphs).expect("serialize");
    for secret in [
        "not-a-real",
        "://",
        "build:",
        "oauth2",
        "_authToken",
        "?token",
    ] {
        assert!(!json.contains(secret), "{secret} leaked");
    }
    assert!(json.contains("npm.acme.corp"));
    assert!(json.contains("cargo.acme.corp"));
}

#[test]
fn walk_skips_dependency_directories_and_honours_ignores_and_excludes() {
    let dir = scratch("walk");
    fs::create_dir_all(dir.join(".git")).expect("git directory");
    write(&dir, ".gitignore", "generated/\nCargo.lock\n");
    write(&dir, "app/go.mod", GO_MOD);
    write(&dir, ".github/actions/x/go.mod", GO_MOD);
    for skipped in ["node_modules/a", "vendor", "target/debug", "generated"] {
        write(&dir, &format!("{skipped}/go.mod"), GO_MOD);
    }
    write(&dir, "excluded/go.mod", GO_MOD);
    // Lockfiles listed in .gitignore next to their project are still read.
    write(
        &dir,
        "lib/Cargo.lock",
        "version = 3\n\n[[package]]\nname = \"lib\"\nversion = \"0.1.0\"\n",
    );

    assert_eq!(
        manifests(&dir, &["excluded/**"]),
        [".github/actions/x/go.mod", "app/go.mod", "lib/Cargo.lock"]
    );
    let unread: Vec<String> = collect_all(&dir).unread.into_iter().collect();
    assert_eq!(unread, ["lib/Cargo.lock"]);
}

#[test]
fn nuget_lockfiles_with_another_name_are_unread() {
    let dir = scratch("nuget-names");
    let lockfile = "{\"version\": 1, \"dependencies\": {}}";
    write(&dir, "a/packages.lock.json", lockfile);
    write(&dir, "b/packages.web.lock.json", lockfile);
    let collected = collect_all(&dir);
    assert_eq!(collected.graphs.len(), 2);
    assert_eq!(
        collected.unread.into_iter().collect::<Vec<_>>(),
        ["b/packages.web.lock.json"]
    );
}

#[test]
fn a_single_file_can_be_the_target() {
    let graph = graph(&fixture("cargo").join("Cargo.lock"));
    assert_eq!(graph.manifest, "Cargo.lock");
    // The adjacent Cargo.toml files are still used.
    assert_eq!(graph.roots.len(), 3);
    assert_eq!(
        collect_all(&fixture("maven").join("pom.xml")).graphs.len(),
        1
    );
    assert_eq!(
        collect_all(&fixture("npm-v1").join("package.json")).graphs,
        []
    );
}

#[test]
fn invalid_files_become_warnings_without_their_contents() {
    let dir = scratch("invalid");
    let secret = concat!("https://user:", "not-a-real-token@registry.acme.corp/");
    let files = [
        ("a/package-lock.json", format!("{{\"token\": \"{secret}\"")),
        (
            "b/Cargo.lock",
            format!("[[package]]\nsource = \"{secret}\"\n"),
        ),
        ("c/composer.lock", "[1, 2]".to_string()),
        ("d/uv.lock", format!("version = \"{secret}")),
        ("e/poetry.lock", "package = 3".to_string()),
        ("f/packages.lock.json", "{}".to_string()),
        ("g/pnpm-lock.yaml", format!("\tlockfileVersion: '{secret}")),
        ("h/yarn.lock", secret.to_string()),
        ("i/go.mod", "require (\n".to_string()),
        ("j/gradle.lockfile", secret.to_string()),
        ("k/pnpm-lock.yaml", "lockfileVersion: 3.0\n".to_string()),
        (
            "l/package-lock.json",
            "{\"lockfileVersion\": 4, \"packages\": {}}".to_string(),
        ),
    ];
    for (file, contents) in &files {
        write(&dir, file, contents);
    }
    write(&dir, "z/go.mod", GO_MOD);

    let collected = collect_all(&dir);
    let manifests: Vec<&str> = collected
        .graphs
        .iter()
        .map(|g| g.manifest.as_str())
        .collect();
    assert_eq!(manifests, ["z/go.mod"]);
    assert_eq!(
        collected.warnings.len(),
        files.len(),
        "{:#?}",
        collected.warnings
    );
    for ((file, _), warning) in files.iter().zip(&collected.warnings) {
        assert!(warning.starts_with(&format!("{file}: ")), "{warning}");
        assert!(!warning.contains("not-a-real"), "{warning}");
        assert!(!warning.contains("://"), "{warning}");
    }
}

#[test]
fn oversized_files_and_huge_lockfiles_are_skipped() {
    let dir = scratch("limits");
    fs::create_dir_all(dir.join("big")).expect("directory");
    fs::File::create(dir.join("big/package-lock.json"))
        .and_then(|file| file.set_len(51 * 1024 * 1024))
        .expect("sparse file");
    let many = (0..100_001).fold(String::new(), |mut lines, i| {
        let _ = writeln!(lines, "g:a{i}:1.0=compileClasspath");
        lines
    });
    write(&dir, "many/gradle.lockfile", &many);

    let collected = collect_all(&dir);
    assert_eq!(collected.graphs, []);
    assert_eq!(
        collected.warnings,
        [
            "big/package-lock.json: file is larger than 50 MiB".to_string(),
            "many/gradle.lockfile: more than 100000 packages".to_string(),
        ]
    );
    fs::remove_dir_all(&dir).expect("remove large files");
}

#[test]
fn relative_targets_yield_relative_manifests() {
    // Tests run from the crate directory.
    let manifests = manifests(std::path::Path::new("."), &[]);
    assert!(manifests.contains(&"tests/fixtures/pnpm/pnpm-lock.yaml".to_string()));
    assert!(manifests.iter().all(|m| m.starts_with("tests/fixtures/")));
}

#[test]
fn byte_order_marks_are_ignored() {
    let dir = scratch("bom");
    write(&dir, "go.mod", &format!("\u{feff}{GO_MOD}"));
    write(&dir, "composer.lock", "\u{feff}{\"packages\": []}");
    assert_eq!(manifests(&dir, &[]), ["composer.lock", "go.mod"]);
}

#[test]
fn a_missing_target_is_a_warning() {
    let collected = collect_all(&scratch("missing").join("nothing"));
    assert_eq!(collected.graphs, []);
    assert_eq!(collected.warnings.len(), 1);
}
