use ephor_core::dependencies::GraphCompleteness;

use crate::support::{edges, fixture, graph, lines, packages, roots};

#[test]
fn v9_workspace_links_peers_git_and_private_registry() {
    let graph = graph(&fixture("pnpm"));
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
            "debug@3.2.7 compile unknown -",
            "debug@4.3.4 compile unknown -",
            "diff@5.0.0 dev unknown -",
            "external-lib dev path -",
            "fsevents@2.3.3 optional unknown -",
            "js-tokens@4.0.0 compile unknown -",
            "left-pad@1.3.0 compile git codeload.github.com",
            "loose-envify@1.4.0 compile unknown -",
            "mocha@10.2.0 dev unknown -",
            "ms@2.1.2 compile unknown -",
            "react-dom@18.2.0 compile unknown -",
            "react@18.2.0 compile unknown -",
            "scheduler@0.23.0 compile unknown -",
            "shared-utils@0.0.1 compile path -",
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
            "@shop/api@0.1.0 > debug@3.2.7",
            "@shop/web@0.2.0 > @shop/api@0.1.0",
            "@shop/web@0.2.0 > external-lib",
            "@shop/web@0.2.0 > react-dom@18.2.0",
            "@shop/web@0.2.0 > react@18.2.0",
            "debug@3.2.7 > ms@2.1.2",
            "debug@4.3.4 > ms@2.1.2",
            "loose-envify@1.4.0 > js-tokens@4.0.0",
            "mocha@10.2.0 > debug@4.3.4",
            "mocha@10.2.0 > diff@5.0.0",
            "react-dom@18.2.0 > loose-envify@1.4.0",
            "react-dom@18.2.0 > react@18.2.0",
            "react-dom@18.2.0 > scheduler@0.23.0",
            "react@18.2.0 > loose-envify@1.4.0",
            "scheduler@0.23.0 > loose-envify@1.4.0",
            "shared-utils@0.0.1 > ms@2.1.2",
            "shop@1.0.0 > @acme/billing-client@2.1.0",
            "shop@1.0.0 > debug@4.3.4",
            "shop@1.0.0 > fsevents@2.3.3",
            "shop@1.0.0 > left-pad@1.3.0",
            "shop@1.0.0 > mocha@10.2.0",
            "shop@1.0.0 > shared-utils@0.0.1",
            "shop@1.0.0 > string-width@4.2.3",
        ])
    );
}

#[test]
fn v6_single_project_lockfile() {
    let graph = graph(&fixture("pnpm-v6"));
    assert_eq!(roots(&graph), ["pnpm-v6"]);
    assert_eq!(
        packages(&graph),
        lines(&[
            "debug@4.3.4 compile unknown -",
            "js-tokens@4.0.0 dev unknown -",
            "left-pad@1.3.0 compile git codeload.github.com",
            "loose-envify@1.4.0 dev unknown -",
            "ms@2.1.2 compile unknown -",
            "pnpm-v6 compile workspace -",
            "react-dom@18.2.0 dev unknown -",
            "react@18.2.0 dev unknown -",
            "scheduler@0.23.0 dev unknown -",
        ])
    );
    assert_eq!(
        edges(&graph),
        lines(&[
            "debug@4.3.4 > ms@2.1.2",
            "loose-envify@1.4.0 > js-tokens@4.0.0",
            "pnpm-v6 > debug@4.3.4",
            "pnpm-v6 > left-pad@1.3.0",
            "pnpm-v6 > react-dom@18.2.0",
            "pnpm-v6 > react@18.2.0",
            "react-dom@18.2.0 > loose-envify@1.4.0",
            "react-dom@18.2.0 > react@18.2.0",
            "react-dom@18.2.0 > scheduler@0.23.0",
            "react@18.2.0 > loose-envify@1.4.0",
            "scheduler@0.23.0 > loose-envify@1.4.0",
        ])
    );
}

#[test]
fn two_document_lockfile_reads_the_project_document() {
    let graph = graph(&fixture("pnpm-env"));
    assert_eq!(
        edges(&graph),
        lines(&["debug@4.3.4 > ms@2.1.2", "pnpm-env > debug@4.3.4"])
    );
    assert_eq!(graph.packages.len(), 3);
}
