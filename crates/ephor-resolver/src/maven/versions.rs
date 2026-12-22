//! Coordinates, repository paths and version resolution through `maven-metadata.xml`.

use rv_maven_types::{layout, Version, VersionReq};

use super::repository::{self, Lookup, Repos};
use crate::documents::{Document, Documents};

/// More versions in one range than this are not all collected.
const MAX_RANGE_VERSIONS: usize = 200;

/// Rejects coordinates that could escape the repository layout.
pub(crate) fn check_coordinates(parts: &[&str]) -> Result<(), String> {
    for part in parts {
        let valid = !part.is_empty()
            && part.len() <= 256
            && !part.starts_with('.')
            && !part.ends_with('.')
            && !part.contains("..")
            && part
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | '+' | '~'));
        if !valid {
            return Err(format!("invalid coordinates `{}`", part.escape_debug()));
        }
    }
    Ok(())
}

#[derive(Debug, Default)]
struct Metadata {
    latest: String,
    release: String,
    versions: Vec<String>,
    last_updated: String,
    snapshot: Option<(String, u32)>,
    snapshot_versions: Vec<SnapshotVersion>,
}

#[derive(Debug)]
struct SnapshotVersion {
    classifier: String,
    extension: String,
    value: String,
    updated: String,
}

fn parse(bytes: &[u8]) -> Result<Metadata, String> {
    let text = rv_maven_model::decode_pom(bytes).map_err(|e| e.to_string())?;
    let document = roxmltree::Document::parse(&text).map_err(|e| e.to_string())?;
    let root = document.root_element();
    let child = |node: roxmltree::Node<'_, '_>, name: &str| {
        node.children()
            .find(|c| c.is_element() && c.tag_name().name() == name)
            .and_then(|c| c.text())
            .map(|t| t.trim().to_string())
            .unwrap_or_default()
    };
    let mut metadata = Metadata::default();
    let Some(versioning) = root
        .children()
        .find(|c| c.is_element() && c.tag_name().name() == "versioning")
    else {
        return Ok(metadata);
    };
    metadata.latest = child(versioning, "latest");
    metadata.release = child(versioning, "release");
    metadata.last_updated = child(versioning, "lastUpdated");
    for node in versioning.children().filter(roxmltree::Node::is_element) {
        match node.tag_name().name() {
            "versions" => metadata.versions.extend(
                node.children()
                    .filter(|c| c.is_element() && c.tag_name().name() == "version")
                    .filter_map(|c| c.text())
                    .map(|t| t.trim().to_string()),
            ),
            "snapshot" => {
                let timestamp = child(node, "timestamp");
                let build = child(node, "buildNumber").parse().unwrap_or(0);
                if !timestamp.is_empty() && build > 0 {
                    metadata.snapshot = Some((timestamp, build));
                }
            }
            "snapshotVersions" => {
                for entry in node.children().filter(roxmltree::Node::is_element) {
                    metadata.snapshot_versions.push(SnapshotVersion {
                        classifier: child(entry, "classifier"),
                        extension: child(entry, "extension"),
                        value: child(entry, "value"),
                        updated: child(entry, "updated"),
                    });
                }
            }
            _ => {}
        }
    }
    Ok(metadata)
}

/// The metadata of every repository that has it.
fn read_all(
    documents: &Documents<'_>,
    repos: &Repos,
    path: &str,
    accepts: impl Fn(&repository::Repo) -> bool,
) -> (Vec<(Metadata, bool, bool)>, Vec<String>) {
    let mut found = Vec::new();
    let mut errors = Vec::new();
    for repo in repos.iter().filter(|repo| accepts(repo)) {
        match repository::read(documents, repo, path) {
            Document::Found(bytes) => match parse(&bytes) {
                Ok(metadata) => found.push((metadata, repo.releases, repo.snapshots)),
                Err(error) => errors.push(format!("repository `{}`: {error}", repo.id)),
            },
            Document::Missing => {}
            Document::Failed(error) => errors.push(format!("repository `{}`: {error}", repo.id)),
        }
    }
    (found, errors)
}

/// The file version of a `-SNAPSHOT` POM, such as `1.0-20260101.120000-3`.
pub(crate) fn snapshot_file_version(
    documents: &Documents<'_>,
    repos: &Repos,
    group_id: &str,
    artifact_id: &str,
    version: &str,
) -> String {
    let path = layout::metadata_path(group_id, artifact_id, Some(version));
    let (found, _) = read_all(documents, repos, &path, |repo| repo.snapshots);
    let mut best: Option<(String, String)> = None;
    let mut fallback: Option<(String, String)> = None;
    let newer = |slot: &mut Option<(String, String)>, updated: &str, value: &str| {
        if slot
            .as_ref()
            .is_none_or(|(time, _)| updated > time.as_str())
        {
            *slot = Some((updated.to_string(), value.to_string()));
        }
    };
    for (metadata, _, _) in &found {
        for entry in &metadata.snapshot_versions {
            if entry.classifier.is_empty() && entry.extension == "pom" && !entry.value.is_empty() {
                newer(&mut best, &entry.updated, &entry.value);
            }
        }
        if metadata.snapshot_versions.is_empty() {
            if let Some((timestamp, build)) = &metadata.snapshot {
                let base = version.strip_suffix("SNAPSHOT").unwrap_or(version);
                let value = format!("{base}{timestamp}-{build}");
                newer(&mut fallback, &metadata.last_updated, &value);
            }
        }
    }
    best.or(fallback)
        .map(|(_, value)| value)
        // The value comes from a repository and becomes part of a path.
        .filter(|value| check_coordinates(&[value]).is_ok())
        .unwrap_or_else(|| version.to_string())
}

/// The version `RELEASE` or `LATEST` stands for.
pub(crate) fn meta_version(
    documents: &Documents<'_>,
    repos: &Repos,
    group_id: &str,
    artifact_id: &str,
    keyword: &str,
) -> Result<String, String> {
    let path = layout::metadata_path(group_id, artifact_id, None);
    let (found, errors) = read_all(documents, repos, &path, |_| true);
    let pick = |value: fn(&Metadata) -> &str| {
        found
            .iter()
            .filter(|(m, _, _)| !value(m).is_empty())
            .max_by(|a, b| a.0.last_updated.cmp(&b.0.last_updated))
            .map(|(m, _, _)| value(m).to_string())
    };
    let latest = if keyword == "LATEST" {
        pick(|m| &m.latest)
    } else {
        None
    };
    latest
        .or_else(|| pick(|m| &m.release))
        .ok_or_else(|| describe(&format!("no {keyword} version found"), &errors))
}

/// The versions `spec` designates, ascending as Maven collects them: a soft version or an
/// exact range is itself; a range lists the matching versions of every repository.
pub(crate) fn expand(
    documents: &Documents<'_>,
    repos: &Repos,
    group_id: &str,
    artifact_id: &str,
    spec: &str,
    reactor_versions: &[String],
) -> Result<Vec<String>, String> {
    if !is_range(spec) {
        return Ok(vec![spec.to_string()]);
    }
    let request = VersionReq::parse(spec).map_err(|_| format!("invalid version range `{spec}`"))?;
    let ranges = match &request {
        VersionReq::Ranges(ranges) => ranges,
        VersionReq::Exact(version) | VersionReq::Soft(version) => {
            return Ok(vec![version.to_string()]);
        }
    };
    let path = layout::metadata_path(group_id, artifact_id, None);
    let (found, errors) = read_all(documents, repos, &path, |_| true);
    let mut versions: Vec<Version> = Vec::new();
    let mut add = |text: &str| {
        if let Ok(version) = Version::parse(text) {
            if ranges.iter().any(|range| range.matches(&version))
                && !versions.iter().any(|v| v.as_str() == version.as_str())
            {
                versions.push(version);
            }
        }
    };
    for version in reactor_versions {
        add(version);
    }
    for (metadata, releases, snapshots) in &found {
        for version in &metadata.versions {
            let snapshot = rv_maven_types::is_listed_snapshot_version(version);
            if (snapshot && *snapshots) || (!snapshot && *releases) {
                add(version);
            }
        }
    }
    if versions.is_empty() {
        return Err(describe(&format!("no version in range {spec}"), &errors));
    }
    Version::sort_by_key(&mut versions, |v| v);
    if versions.len() > MAX_RANGE_VERSIONS {
        versions.drain(..versions.len() - MAX_RANGE_VERSIONS);
    }
    Ok(versions.iter().map(|v| v.as_str().to_string()).collect())
}

pub(crate) fn is_range(spec: &str) -> bool {
    spec.starts_with('[') || spec.starts_with('(')
}

fn describe(message: &str, errors: &[String]) -> String {
    if errors.is_empty() {
        message.to_string()
    } else {
        format!("{message} ({})", errors.join("; "))
    }
}

/// The POM of a release, or of the newest build of a `-SNAPSHOT`.
pub(crate) fn fetch_pom(
    documents: &Documents<'_>,
    repos: &Repos,
    group_id: &str,
    artifact_id: &str,
    version: &str,
) -> Lookup {
    fetch_file(documents, repos, group_id, artifact_id, version, "pom")
}

/// The file with `extension` of a release or of a snapshot build.
pub(crate) fn fetch_file(
    documents: &Documents<'_>,
    repos: &Repos,
    group_id: &str,
    artifact_id: &str,
    version: &str,
    extension: &str,
) -> Lookup {
    let base =
        rv_maven_types::snapshot_base_version(version).unwrap_or_else(|| version.to_string());
    let snapshot = rv_maven_types::is_snapshot_version(version);
    let file = if version.ends_with("SNAPSHOT") {
        snapshot_file_version(documents, repos, group_id, artifact_id, version)
    } else {
        version.to_string()
    };
    let path =
        layout::artifact_path_from_parts(group_id, artifact_id, &base, &file, extension, None);
    repository::fetch(documents, repos, &path, snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coordinates_cannot_escape_the_layout() {
        assert!(check_coordinates(&["org.example", "a-b_c", "1.0+build"]).is_ok());
        for bad in ["..", "a/b", "a\\b", "${x}", "", "a?b", ".hidden"] {
            assert!(check_coordinates(&[bad]).is_err(), "{bad}");
        }
    }
}
