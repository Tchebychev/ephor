use ephor_core::dependencies::{Ecosystem, GraphCompleteness};

use crate::support::{copy_fixture, edges, fixture, graph, lines, packages, roots};

#[test]
fn poetry_groups_extras_and_private_sources() {
    let graph = graph(&fixture("poetry"));
    assert_eq!(graph.manifest, "poetry.lock");
    assert_eq!(graph.ecosystem, Ecosystem::PyPi);
    assert_eq!(graph.completeness, GraphCompleteness::Complete);
    assert_eq!(roots(&graph), ["billing-service@1.2.0"]);
    assert_eq!(
        packages(&graph),
        lines(&[
            "acme-auth@1.4.0 compile private_registry pypi.acme.corp",
            "acme-core@2.0.0 compile private_registry pypi.acme.corp",
            "billing-service@1.2.0 compile workspace -",
            "black@24.1.0 dev public -",
            "certifi@2024.2.2 compile public -",
            "charset-normalizer@3.3.2 compile public -",
            "click@8.1.7 dev public -",
            "colorama@0.4.6 dev public -",
            "idna@3.6 compile public -",
            "iniconfig@2.0.0 test public -",
            "left-pad@1.0.0 compile git github.com",
            "packaging@23.2 dev public -",
            "platformdirs@4.2.0 dev public -",
            "pysocks@1.7.1 optional public -",
            "pytest@8.0.0 test public -",
            "requests@2.31.0 compile public -",
            "shared-lib@0.1.0 compile path -",
            "typing-extensions@4.9.0 compile public -",
            "urllib3@2.2.1 compile public -",
        ])
    );
    assert_eq!(
        edges(&graph),
        lines(&[
            "acme-auth@1.4.0 > acme-core@2.0.0",
            "acme-auth@1.4.0 > requests@2.31.0",
            "acme-core@2.0.0 > acme-auth@1.4.0",
            "billing-service@1.2.0 > acme-auth@1.4.0",
            "billing-service@1.2.0 > black@24.1.0",
            "billing-service@1.2.0 > left-pad@1.0.0",
            "billing-service@1.2.0 > pysocks@1.7.1",
            "billing-service@1.2.0 > pytest@8.0.0",
            "billing-service@1.2.0 > requests@2.31.0",
            "billing-service@1.2.0 > shared-lib@0.1.0",
            "black@24.1.0 > click@8.1.7",
            "black@24.1.0 > packaging@23.2",
            "black@24.1.0 > platformdirs@4.2.0",
            "click@8.1.7 > colorama@0.4.6",
            "pytest@8.0.0 > colorama@0.4.6",
            "pytest@8.0.0 > iniconfig@2.0.0",
            "pytest@8.0.0 > packaging@23.2",
            "requests@2.31.0 > certifi@2024.2.2",
            "requests@2.31.0 > charset-normalizer@3.3.2",
            "requests@2.31.0 > idna@3.6",
            "requests@2.31.0 > pysocks@1.7.1",
            "requests@2.31.0 > urllib3@2.2.1",
            "shared-lib@0.1.0 > typing-extensions@4.9.0",
        ])
    );
}

#[test]
fn poetry_without_pyproject_infers_direct_dependencies() {
    let dir = copy_fixture("poetry", &["poetry.lock"], "poetry-no-manifest");
    let graph = graph(&dir);
    assert_eq!(graph.completeness, GraphCompleteness::Partial);
    assert_eq!(roots(&graph), ["poetry-no-manifest"]);
    let edges = edges(&graph);
    for direct in [
        "black@24.1.0",
        "left-pad@1.0.0",
        "pytest@8.0.0",
        "shared-lib@0.1.0",
        // Only reachable through the acme-auth <-> acme-core cycle.
        "acme-auth@1.4.0",
    ] {
        let expected = format!("poetry-no-manifest > {direct}");
        assert!(edges.contains(&expected), "{expected}");
    }
    assert!(!edges.contains(&"poetry-no-manifest > idna@3.6".to_string()));
}

#[test]
fn uv_workspace_members_extras_groups_and_marker_versions() {
    let graph = graph(&fixture("uv"));
    assert_eq!(graph.completeness, GraphCompleteness::Complete);
    assert_eq!(roots(&graph), ["billing@0.1.0", "billing-core@0.2.0"]);
    assert_eq!(
        packages(&graph),
        lines(&[
            "acme-auth@1.4.0 compile private_registry pypi.acme.corp",
            "acme-core@2.0.0 compile private_registry pypi.acme.corp",
            "billing-core@0.2.0 compile workspace -",
            "billing@0.1.0 compile workspace -",
            "certifi@2024.2.2 compile public pypi.org",
            "click@8.1.7 optional public pypi.org",
            "colorama@0.4.6 optional public pypi.org",
            "h2@4.1.0 compile public pypi.org",
            "hpack@4.0.0 compile public pypi.org",
            "httpx@0.27.0 compile public pypi.org",
            "hyperframe@6.0.1 compile public pypi.org",
            "idna@3.6 compile public pypi.org",
            "iniconfig@2.0.0 dev public pypi.org",
            "left-pad@1.0.0 compile git github.com",
            "numpy@1.26.4 compile public pypi.org",
            "numpy@2.1.0 compile public pypi.org",
            "pytest@8.0.0 dev public pypi.org",
            "shared-lib@0.1.0 compile path -",
        ])
    );
    assert_eq!(
        edges(&graph),
        lines(&[
            "acme-auth@1.4.0 > acme-core@2.0.0",
            "acme-core@2.0.0 > acme-auth@1.4.0",
            "billing-core@0.2.0 > httpx@0.27.0",
            "billing-core@0.2.0 > numpy@1.26.4",
            "billing-core@0.2.0 > numpy@2.1.0",
            "billing@0.1.0 > acme-auth@1.4.0",
            "billing@0.1.0 > billing-core@0.2.0",
            "billing@0.1.0 > click@8.1.7",
            "billing@0.1.0 > httpx@0.27.0",
            "billing@0.1.0 > left-pad@1.0.0",
            "billing@0.1.0 > pytest@8.0.0",
            "billing@0.1.0 > shared-lib@0.1.0",
            "click@8.1.7 > colorama@0.4.6",
            "h2@4.1.0 > hpack@4.0.0",
            "h2@4.1.0 > hyperframe@6.0.1",
            "httpx@0.27.0 > certifi@2024.2.2",
            "httpx@0.27.0 > h2@4.1.0",
            "httpx@0.27.0 > idna@3.6",
            "pytest@8.0.0 > colorama@0.4.6",
            "pytest@8.0.0 > iniconfig@2.0.0",
        ])
    );
}
