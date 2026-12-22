//! Finds the supported lockfiles and manifests of a target.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ephor_core::exclude::ExcludeMatcher;
use ephor_core::fingerprint::normalize_path;
use ignore::WalkBuilder;

use crate::files::SKIPPED_DIRECTORIES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    Cargo,
    PackageLock,
    Shrinkwrap,
    Yarn,
    Pnpm,
    Poetry,
    Uv,
    Composer,
    NuGet,
    Pom,
    Gradle,
    GoMod,
}

/// Lockfiles read even when `.gitignore` lists them: projects often ignore their own lockfile.
const LOCKFILES: [&str; 10] = [
    "Cargo.lock",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "uv.lock",
    "composer.lock",
    "packages.lock.json",
    "gradle.lockfile",
];

impl Format {
    fn of(file_name: &str) -> Option<Self> {
        Some(match file_name {
            "Cargo.lock" => Self::Cargo,
            "package-lock.json" => Self::PackageLock,
            "npm-shrinkwrap.json" => Self::Shrinkwrap,
            "yarn.lock" => Self::Yarn,
            "pnpm-lock.yaml" => Self::Pnpm,
            "poetry.lock" => Self::Poetry,
            "uv.lock" => Self::Uv,
            "composer.lock" => Self::Composer,
            "pom.xml" => Self::Pom,
            "gradle.lockfile" => Self::Gradle,
            "go.mod" => Self::GoMod,
            // NuGet names the lockfile `packages.<project>.lock.json` when projects share a folder.
            name if name.starts_with("packages.") && name.ends_with(".lock.json") => Self::NuGet,
            _ => return None,
        })
    }
}

#[derive(Debug)]
pub(crate) struct Found {
    pub(crate) format: Format,
    pub(crate) path: PathBuf,
    /// Path relative to the target, with `/` separators.
    pub(crate) relative: String,
    /// Read although `.gitignore` lists it.
    pub(crate) ignored: bool,
}

/// Supported files of `target` sorted by relative path. `npm-shrinkwrap.json` hides the
/// `package-lock.json` next to it.
pub(crate) fn discover(
    target: &Path,
    excludes: &ExcludeMatcher,
    warnings: &mut Vec<String>,
) -> Vec<Found> {
    let mut found = BTreeMap::new();
    let mut listed = None;
    if target.is_file() {
        let name = target.file_name().and_then(|name| name.to_str());
        if let Some((name, format)) = name.and_then(|n| Some((n, Format::of(n)?))) {
            let shrinkwrap = target.with_file_name("npm-shrinkwrap.json");
            if format == Format::PackageLock && shrinkwrap.is_file() {
                found.insert(
                    "npm-shrinkwrap.json".to_owned(),
                    (Format::Shrinkwrap, shrinkwrap),
                );
            } else {
                found.insert(name.to_owned(), (format, target.to_path_buf()));
            }
        }
    } else if target.is_dir() {
        listed = Some(walk(target, &mut found, warnings));
    } else {
        warnings.push(".: cannot read the scan target".to_owned());
    }

    let hidden: Vec<String> = found
        .keys()
        .filter_map(|relative| relative.strip_suffix("npm-shrinkwrap.json"))
        .map(|directory| format!("{directory}package-lock.json"))
        .collect();
    for relative in hidden {
        found.remove(&relative);
    }

    found
        .into_iter()
        .filter(|(relative, _)| !excludes.is_excluded(relative))
        .map(|(relative, (format, path))| Found {
            format,
            path,
            ignored: listed
                .as_ref()
                .is_some_and(|listed: &BTreeSet<String>| !listed.contains(&relative)),
            relative,
        })
        .collect()
}

/// Fills `found` and returns the supported files that `.gitignore` does not list.
fn walk(
    target: &Path,
    found: &mut BTreeMap<String, (Format, PathBuf)>,
    warnings: &mut Vec<String>,
) -> BTreeSet<String> {
    let mut listed = BTreeSet::new();
    let relative = |path: &Path| {
        let relative = path.strip_prefix(target).unwrap_or(path);
        normalize_path(&relative.to_string_lossy())
    };
    let mut builder = WalkBuilder::new(target);
    builder
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .parents(true)
        .follow_links(false)
        .filter_entry(|entry| {
            entry.depth() == 0
                || !entry.file_type().is_some_and(|kind| kind.is_dir())
                || !SKIPPED_DIRECTORIES
                    .iter()
                    .any(|name| entry.file_name() == *name)
        });

    for entry in builder.build() {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                let path = error_path(&error).map_or_else(|| ".".to_owned(), relative);
                warnings.push(format!("{path}: cannot be read"));
                continue;
            }
        };
        if entry.file_type().is_some_and(|kind| kind.is_dir()) {
            for name in LOCKFILES {
                let path = entry.path().join(name);
                if path.symlink_metadata().is_ok_and(|m| !m.is_dir()) {
                    if let Some(format) = Format::of(name) {
                        found.insert(relative(&path), (format, path));
                    }
                }
            }
        } else if let Some(format) = entry.file_name().to_str().and_then(Format::of) {
            listed.insert(relative(entry.path()));
            found.insert(relative(entry.path()), (format, entry.into_path()));
        }
    }
    listed
}

fn error_path(error: &ignore::Error) -> Option<&Path> {
    match error {
        ignore::Error::WithPath { path, .. } => Some(path),
        ignore::Error::WithDepth { err, .. } | ignore::Error::WithLineNumber { err, .. } => {
            error_path(err)
        }
        ignore::Error::Loop { child, .. } => Some(child),
        _ => None,
    }
}
