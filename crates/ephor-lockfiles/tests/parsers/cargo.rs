use ephor_core::dependencies::{Ecosystem, GraphCompleteness};

use crate::support::{edges, fixture, graph, lines, packages, roots};

#[test]
fn workspace_graph_has_members_scopes_origins_and_a_dev_cycle() {
    let graph = graph(&fixture("cargo"));
    assert_eq!(graph.manifest, "Cargo.lock");
    assert_eq!(graph.ecosystem, Ecosystem::CratesIo);
    assert_eq!(graph.completeness, GraphCompleteness::Complete);
    assert_eq!(
        roots(&graph),
        ["shop-app@0.1.0", "shop-core@0.1.0", "xtask@0.1.0"]
    );
    assert_eq!(
        packages(&graph),
        lines(&[
            "acme-billing@2.1.0 compile private_registry cargo.acme.corp",
            "acme-money@1.0.0 compile private_registry cargo.acme.corp",
            "cc@1.0.98 build public index.crates.io",
            "diff@0.1.13 dev public index.crates.io",
            "itoa@1.0.11 compile public index.crates.io",
            "leftpad@1.0.0 compile git github.com",
            "libc@0.2.155 dev public index.crates.io",
            "local-patch@0.2.0 compile path -",
            "nix@0.27.1 dev public index.crates.io",
            "pretty_assertions@1.4.0 dev public index.crates.io",
            "proc-macro2@1.0.80 compile public index.crates.io",
            "rand@0.7.3 dev public index.crates.io",
            "rand@0.8.5 compile public index.crates.io",
            "rand_core@0.5.1 dev public index.crates.io",
            "rand_core@0.6.4 compile public index.crates.io",
            "serde@1.0.200 compile public index.crates.io",
            "serde_derive@1.0.200 compile public index.crates.io",
            "serde_json@1.0.117 dev public index.crates.io",
            "shared-lib@0.3.0 compile path -",
            "shop-app@0.1.0 compile workspace -",
            "shop-core@0.1.0 compile workspace -",
            "unicode-ident@1.0.12 compile public index.crates.io",
            "windows-sys@0.52.0 compile public index.crates.io",
            "windows-targets@0.52.5 compile public index.crates.io",
            "xtask@0.1.0 compile workspace -",
            "yansi@0.5.1 dev public index.crates.io",
        ])
    );
    assert_eq!(
        edges(&graph),
        lines(&[
            "acme-billing@2.1.0 > acme-money@1.0.0",
            "acme-billing@2.1.0 > serde@1.0.200",
            "acme-money@1.0.0 > serde@1.0.200",
            "nix@0.27.1 > libc@0.2.155",
            "pretty_assertions@1.4.0 > diff@0.1.13",
            "pretty_assertions@1.4.0 > yansi@0.5.1",
            "proc-macro2@1.0.80 > unicode-ident@1.0.12",
            "rand@0.7.3 > rand_core@0.5.1",
            "rand@0.8.5 > rand_core@0.6.4",
            "serde@1.0.200 > serde_derive@1.0.200",
            "serde_derive@1.0.200 > proc-macro2@1.0.80",
            "serde_json@1.0.117 > itoa@1.0.11",
            "serde_json@1.0.117 > serde@1.0.200",
            "shop-app@0.1.0 > acme-billing@2.1.0",
            "shop-app@0.1.0 > cc@1.0.98",
            "shop-app@0.1.0 > leftpad@1.0.0",
            "shop-app@0.1.0 > local-patch@0.2.0",
            "shop-app@0.1.0 > nix@0.27.1",
            "shop-app@0.1.0 > pretty_assertions@1.4.0",
            "shop-app@0.1.0 > rand@0.7.3",
            "shop-app@0.1.0 > serde@1.0.200",
            "shop-app@0.1.0 > shared-lib@0.3.0",
            "shop-app@0.1.0 > shop-core@0.1.0",
            "shop-app@0.1.0 > windows-sys@0.52.0",
            "shop-core@0.1.0 > rand@0.8.5",
            "shop-core@0.1.0 > serde@1.0.200",
            "shop-core@0.1.0 > serde_json@1.0.117",
            "shop-core@0.1.0 > shop-app@0.1.0",
            "shop-core@0.1.0 > xtask@0.1.0",
            "windows-sys@0.52.0 > windows-targets@0.52.5",
            "xtask@0.1.0 > itoa@1.0.11",
        ])
    );
}

#[test]
fn without_cargo_toml_the_packages_nobody_depends_on_are_the_project() {
    let graph = graph(&fixture("cargo-no-manifest"));
    assert_eq!(roots(&graph), ["app@0.1.0"]);
    assert_eq!(
        packages(&graph),
        lines(&[
            "app@0.1.0 compile workspace -",
            "helper@0.1.0 compile path -",
            "memchr@2.7.2 compile public index.crates.io",
            "regex@1.10.4 compile public index.crates.io",
        ])
    );
    assert_eq!(
        edges(&graph),
        lines(&[
            "app@0.1.0 > helper@0.1.0",
            "app@0.1.0 > regex@1.10.4",
            "regex@1.10.4 > memchr@2.7.2",
        ])
    );
}
