//! `CycloneDX` documents listing the packages found by registry resolution, which OSV-Scanner
//! cannot read from the lockfiles itself.

use std::fmt::Write;

use ephor_core::dependencies::{DependencyGraph, Ecosystem, PackageOrigin};
use serde_json::{json, Value};

/// Third-party Maven or Go packages of `graph`, or `None` when there is none to match.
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
        .filter_map(|(_, package)| {
            let version = graph.ecosystem.normalized_version(&package.version);
            let path = match graph.ecosystem {
                Ecosystem::Maven => {
                    let (group, artifact) = package.name.split_once(':')?;
                    format!("maven/{}/{}", encode(group), encode(artifact))
                }
                Ecosystem::Go => {
                    let segments: Vec<String> = package.name.split('/').map(encode).collect();
                    format!("golang/{}", segments.join("/"))
                }
                _ => return None,
            };
            Some(json!({
                "type": "library",
                "name": package.name,
                "version": version,
                "purl": format!("pkg:{path}@{}", encode(version)),
            }))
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
    }
}
