//! `CycloneDX` documents listing dependency graph packages, so that OSV-Scanner also checks those
//! it does not read from the lockfiles itself (registry resolution, ignored lockfiles).

use std::fmt::Write;

use ephor_core::dependencies::{DependencyGraph, Ecosystem, PackageOrigin};
use serde_json::{json, Value};

/// Third-party packages of `graph`, or `None` when there is none to match.
pub(crate) fn cyclonedx(graph: &DependencyGraph) -> Option<String> {
    let components: Vec<Value> = graph
        .packages
        .iter()
        .enumerate()
        .filter(|(index, package)| {
            !graph.roots.contains(index)
                && !package.version.is_empty()
                && !matches!(
                    package.origin,
                    PackageOrigin::Workspace | PackageOrigin::Path
                )
        })
        .map(|(_, package)| {
            let version = graph.ecosystem.normalized_version(&package.version);
            let path = purl_path(graph.ecosystem, &package.name);
            json!({
                "type": "library",
                "name": package.name,
                "version": version,
                "purl": format!("pkg:{path}@{}", encode(version)),
            })
        })
        .collect();

    (!components.is_empty()).then(|| {
        json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": components,
        })
        .to_string()
    })
}

/// `type/namespace/name` of a package URL.
fn purl_path(ecosystem: Ecosystem, name: &str) -> String {
    let segments = |separator: char| {
        name.split(separator)
            .map(encode)
            .collect::<Vec<_>>()
            .join("/")
    };
    match ecosystem {
        Ecosystem::Maven => format!("maven/{}", segments(':')),
        Ecosystem::Go => format!("golang/{}", segments('/')),
        Ecosystem::Npm => format!("npm/{}", segments('/')),
        Ecosystem::CratesIo => format!("cargo/{}", encode(name)),
        Ecosystem::PyPi => format!("pypi/{}", encode(&ecosystem.normalized_name(name))),
        Ecosystem::Packagist => format!("composer/{}", segments('/')),
        Ecosystem::NuGet => format!("nuget/{}", encode(name)),
    }
}

/// Percent-encodes a package URL segment.
fn encode(segment: &str) -> String {
    segment.bytes().fold(String::new(), |mut encoded, byte| {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
        encoded
    })
}

#[cfg(test)]
mod tests {
    use ephor_core::dependencies::{DependencyGraphBuilder, DependencyPackage};

    use super::*;

    #[test]
    fn lists_third_party_packages_with_encoded_purls() {
        let mut builder = DependencyGraphBuilder::new("go.mod", Ecosystem::Go);
        let root = builder.add_package(DependencyPackage::new("example.com/app", ""));
        let dep = builder.add_package(DependencyPackage::new(
            "github.com/docker/docker",
            "v20.10.0+incompatible",
        ));
        let local = builder.add_package(
            DependencyPackage::new("example.com/lib", "v0.0.0")
                .with_origin(PackageOrigin::Path, None),
        );
        builder.add_root(root);
        builder.add_edge(root, dep);
        builder.add_edge(root, local);

        let document: Value =
            serde_json::from_str(&cyclonedx(&builder.finish()).expect("components")).expect("json");
        assert_eq!(document["components"].as_array().map(Vec::len), Some(1));
        assert_eq!(
            document["components"][0]["purl"],
            "pkg:golang/github.com/docker/docker@20.10.0%2Bincompatible"
        );
        assert_eq!(
            purl_path(Ecosystem::Npm, "@babel/traverse"),
            "npm/%40babel/traverse"
        );
        assert_eq!(
            purl_path(Ecosystem::Maven, "org.acme:lib"),
            "maven/org.acme/lib"
        );
    }
}
