use ephor_core::dependencies::{Ecosystem, GraphCompleteness};

use crate::support::{
    collect_all, copy_fixture, edges, fixture, graph, lines, packages, roots, write,
};

#[test]
fn package_lock_v3_with_workspaces_file_and_private_dependencies() {
    let graph = graph(&fixture("npm"));
    assert_eq!(graph.manifest, "package-lock.json");
    assert_eq!(graph.ecosystem, Ecosystem::Npm);
    assert_eq!(graph.completeness, GraphCompleteness::Complete);
    assert_eq!(
        roots(&graph),
        ["shop@1.0.0", "@shop/api@0.1.0", "@shop/web@0.2.0"]
    );
    assert_eq!(
        packages(&graph),
        lines(&[
            "@acme/billing-client@2.1.0 compile private_registry npm.acme.corp",
            "@acme/money@1.0.2 compile private_registry npm.acme.corp",
            "@shop/api@0.1.0 compile workspace -",
            "@shop/web@0.2.0 compile workspace -",
            "debug@3.2.7 compile public registry.npmjs.org",
            "debug@4.3.4 compile public registry.npmjs.org",
            "diff@5.0.0 dev public registry.npmjs.org",
            "fsevents@2.3.3 optional public registry.npmjs.org",
            "js-tokens@4.0.0 compile public registry.npmjs.org",
            "left-pad@1.3.0 compile git github.com",
            "loose-envify@1.4.0 compile public registry.npmjs.org",
            "mocha@10.2.0 dev public registry.npmjs.org",
            "ms@2.1.2 compile public registry.npmjs.org",
            "ms@2.1.3 dev public registry.npmjs.org",
            "react@18.2.0 compile public registry.npmjs.org",
            "shared-utils@0.0.1 compile path -",
            "shop@1.0.0 compile workspace -",
            "string-width@4.2.3 compile public registry.npmjs.org",
        ])
    );
    assert_eq!(
        edges(&graph),
        lines(&[
            "@acme/billing-client@2.1.0 > @acme/money@1.0.2",
            "@acme/billing-client@2.1.0 > debug@4.3.4",
            "@acme/money@1.0.2 > @acme/billing-client@2.1.0",
            "@shop/api@0.1.0 > debug@4.3.4",
            "@shop/api@0.1.0 > ms@2.1.3",
            "@shop/web@0.2.0 > @shop/api@0.1.0",
            "@shop/web@0.2.0 > debug@3.2.7",
            "@shop/web@0.2.0 > react@18.2.0",
            "@shop/web@0.2.0 > string-width@4.2.3",
            "debug@3.2.7 > ms@2.1.2",
            "debug@4.3.4 > ms@2.1.2",
            "loose-envify@1.4.0 > js-tokens@4.0.0",
            "mocha@10.2.0 > debug@4.3.4",
            "mocha@10.2.0 > diff@5.0.0",
            "react@18.2.0 > loose-envify@1.4.0",
            "shared-utils@0.0.1 > ms@2.1.2",
            "shop@1.0.0 > @acme/billing-client@2.1.0",
            "shop@1.0.0 > debug@4.3.4",
            "shop@1.0.0 > fsevents@2.3.3",
            "shop@1.0.0 > left-pad@1.3.0",
            "shop@1.0.0 > mocha@10.2.0",
            "shop@1.0.0 > shared-utils@0.0.1",
        ])
    );
}

#[test]
fn legacy_lockfile_v1_takes_direct_dependencies_from_package_json() {
    let graph = graph(&fixture("npm-v1"));
    assert_eq!(graph.completeness, GraphCompleteness::Complete);
    assert_eq!(roots(&graph), ["legacy-app@1.0.0"]);
    assert_eq!(
        packages(&graph),
        lines(&[
            "acme-logger@1.2.0 compile private_registry npm.acme.corp",
            "body-parser@1.19.0 compile public registry.npmjs.org",
            "debug@2.6.9 compile public registry.npmjs.org",
            "debug@3.1.0 dev public registry.npmjs.org",
            "express@4.17.1 compile public registry.npmjs.org",
            "left-pad compile git github.com",
            "legacy-app@1.0.0 compile workspace -",
            "mocha@5.2.0 dev public registry.npmjs.org",
            "ms@2.0.0 compile public registry.npmjs.org",
            "ms@2.1.3 compile public registry.npmjs.org",
        ])
    );
    assert_eq!(
        edges(&graph),
        lines(&[
            "acme-logger@1.2.0 > debug@2.6.9",
            "body-parser@1.19.0 > debug@2.6.9",
            "debug@2.6.9 > ms@2.0.0",
            "debug@3.1.0 > ms@2.0.0",
            "express@4.17.1 > body-parser@1.19.0",
            "express@4.17.1 > debug@2.6.9",
            "legacy-app@1.0.0 > acme-logger@1.2.0",
            "legacy-app@1.0.0 > express@4.17.1",
            "legacy-app@1.0.0 > left-pad",
            "legacy-app@1.0.0 > mocha@5.2.0",
            "legacy-app@1.0.0 > ms@2.1.3",
            "mocha@5.2.0 > debug@3.1.0",
        ])
    );
}

#[test]
fn shrinkwrap_wins_over_package_lock() {
    for target in [
        fixture("npm-shrinkwrap"),
        fixture("npm-shrinkwrap").join("package-lock.json"),
    ] {
        let graph = graph(&target);
        assert_eq!(graph.manifest, "npm-shrinkwrap.json");
        assert_eq!(
            edges(&graph),
            ["published-cli@2.0.0 > lodash@4.17.21".to_string()]
        );
    }
}

#[test]
fn missing_dependency_is_a_warning_naming_the_package() {
    let dir = copy_fixture("npm-shrinkwrap", &["package-lock.json"], "npm-missing");
    let broken = std::fs::read_to_string(dir.join("package-lock.json"))
        .expect("read")
        .replace("node_modules/lodash", "node_modules/other");
    write(&dir, "package-lock.json", &broken);
    let collected = collect_all(&dir);
    assert_eq!(collected.graphs, []);
    assert_eq!(
        collected.warnings,
        ["package-lock.json: dependency lodash is missing from the lockfile".to_string()]
    );
}
