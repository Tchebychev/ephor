use ephor_core::dependencies::GraphCompleteness;

use crate::support::{copy_fixture, edges, fixture, graph, lines, packages, roots, scratch, write};

const CLASSIC_FILES: &[&str] = &[
    "package.json",
    "yarn.lock",
    "packages/api/package.json",
    "packages/web/package.json",
];

#[test]
fn classic_lockfile_with_object_workspaces_and_private_registry() {
    let graph = graph(&fixture("yarn-classic"));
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
            "debug@3.2.7 compile public registry.yarnpkg.com",
            "debug@4.3.4 compile public registry.yarnpkg.com",
            "diff@5.0.0 dev public registry.yarnpkg.com",
            "fsevents@2.3.3 optional public registry.yarnpkg.com",
            "js-tokens@4.0.0 compile public registry.yarnpkg.com",
            "left-pad@1.3.0 compile git github.com",
            "loose-envify@1.4.0 compile public registry.yarnpkg.com",
            "mocha@10.2.0 dev public registry.yarnpkg.com",
            "ms@2.1.2 compile public registry.yarnpkg.com",
            "ms@2.1.3 dev public registry.yarnpkg.com",
            "react@18.2.0 compile public registry.yarnpkg.com",
            "shared-utils@0.0.1 compile path -",
            "shop@1.0.0 compile workspace -",
            "string-width@4.2.3 compile public registry.yarnpkg.com",
        ])
    );
    assert_eq!(edges(&graph), classic_edges());
}

fn classic_edges() -> Vec<String> {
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
        "shop@1.0.0 > fsevents@2.3.3",
        "shop@1.0.0 > left-pad@1.3.0",
        "shop@1.0.0 > mocha@10.2.0",
        "shop@1.0.0 > shared-utils@0.0.1",
    ])
}

#[test]
fn installed_node_modules_and_line_endings_do_not_change_the_graph() {
    let dir = copy_fixture("yarn-classic", CLASSIC_FILES, "yarn-installed");
    write(
        &dir,
        "packages/web/node_modules/debug/package.json",
        r#"{"name": "debug", "version": "3.2.7"}"#,
    );
    let lock = std::fs::read_to_string(dir.join("yarn.lock")).expect("read");
    let lf = lock.replace("\r\n", "\n");
    write(&dir, "yarn.lock", &lf);
    assert_eq!(edges(&graph(&dir)), classic_edges());
    write(&dir, "yarn.lock", &lf.replace('\n', "\r\n"));
    assert_eq!(edges(&graph(&dir)), classic_edges());
}

#[test]
fn berry_lockfile_with_workspaces_patches_and_portals() {
    let graph = graph(&fixture("yarn-berry"));
    assert_eq!(graph.completeness, GraphCompleteness::Complete);
    assert_eq!(roots(&graph), ["shop@1.0.0", "@shop/web@0.2.0"]);
    assert_eq!(
        packages(&graph),
        lines(&[
            "@acme/billing-client@2.1.0 compile private_registry npm.acme.corp",
            "@acme/money@1.0.2 compile private_registry npm.acme.corp",
            "@shop/web@0.2.0 compile workspace -",
            "debug@3.2.7 compile unknown -",
            "debug@4.3.4 compile unknown -",
            "diff@5.0.0 dev unknown -",
            "fsevents@2.3.3 dev unknown -",
            "js-tokens@4.0.0 compile unknown -",
            "left-pad@1.3.0 compile git github.com",
            "loose-envify@1.4.0 compile unknown -",
            "mocha@10.2.0 dev unknown -",
            "ms@2.1.2 compile unknown -",
            "react@18.2.0 compile unknown -",
            "shared-utils compile path -",
            "shop@1.0.0 compile workspace -",
            "string-width@4.2.3 compile unknown -",
        ])
    );
    assert_eq!(
        edges(&graph),
        lines(&[
            "@acme/billing-client@2.1.0 > @acme/money@1.0.2",
            "@acme/billing-client@2.1.0 > debug@4.3.4",
            "@acme/money@1.0.2 > @acme/billing-client@2.1.0",
            "@shop/web@0.2.0 > debug@3.2.7",
            "@shop/web@0.2.0 > react@18.2.0",
            "debug@3.2.7 > ms@2.1.2",
            "debug@4.3.4 > ms@2.1.2",
            "loose-envify@1.4.0 > js-tokens@4.0.0",
            "mocha@10.2.0 > debug@4.3.4",
            "mocha@10.2.0 > diff@5.0.0",
            "mocha@10.2.0 > fsevents@2.3.3",
            "react@18.2.0 > loose-envify@1.4.0",
            "shared-utils > ms@2.1.2",
            "shop@1.0.0 > @acme/billing-client@2.1.0",
            "shop@1.0.0 > @shop/web@0.2.0",
            "shop@1.0.0 > left-pad@1.3.0",
            "shop@1.0.0 > mocha@10.2.0",
            "shop@1.0.0 > shared-utils",
            "shop@1.0.0 > string-width@4.2.3",
        ])
    );
}

#[test]
fn without_package_json_direct_dependencies_are_inferred() {
    let dir = scratch("yarn-no-manifest");
    write(
        &dir,
        "yarn.lock",
        "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n\
         # yarn lockfile v1\n\n\n\
         a@^1.0.0:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/a/-/a-1.0.0.tgz\"\n  dependencies:\n    b \"^1.0.0\"\n\n\
         b@^1.0.0:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/b/-/b-1.0.0.tgz\"\n",
    );
    let graph = graph(&dir);
    assert_eq!(graph.completeness, GraphCompleteness::Partial);
    assert_eq!(roots(&graph), ["yarn-no-manifest"]);
    assert_eq!(
        edges(&graph),
        lines(&["a@1.0.0 > b@1.0.0", "yarn-no-manifest > a@1.0.0"])
    );
}
