//! Offline lockfile and manifest parsers. No network access and no process execution.
//!
//! Lockfiles may embed credentials in URLs: only registry hosts are ever kept, and warnings
//! never quote file contents.

mod cargo;
mod composer;
mod discovery;
mod files;
mod gomod;
mod gradle;
mod maven;
mod model;
mod npm;
mod nuget;
mod python;

use std::collections::BTreeSet;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

use ephor_core::dependencies::DependencyGraph;
use ephor_core::exclude::ExcludeMatcher;

use crate::discovery::{discover, Format, Found};
use crate::files::{ParseError, Result, Sandbox};

/// Graphs of every supported manifest under a target, plus non-fatal problems.
#[derive(Debug, Default)]
pub struct Collected {
    pub graphs: Vec<DependencyGraph>,
    pub warnings: Vec<String>,
    /// Manifests the SCA engine does not read: `.gitignore` lists them, or it does not know
    /// their name.
    pub unread: BTreeSet<String>,
}

/// Reads every supported lockfile and manifest under `target`, honoring `.gitignore` and
/// `excludes`. Unreadable files become warnings.
pub fn collect(target: &Path, excludes: &ExcludeMatcher) -> Collected {
    let mut collected = Collected::default();
    let found = discover(target, excludes, &mut collected.warnings);
    if found.is_empty() {
        return collected;
    }
    let root = if target.is_dir() {
        target
    } else {
        parent_directory(target)
    };
    let sandbox = match Sandbox::new(root) {
        Ok(sandbox) => sandbox,
        Err(error) => {
            collected.warnings.push(format!(".: {error}"));
            return collected;
        }
    };
    for file in found {
        let mut manifest = Manifest {
            path: &file.path,
            relative: &file.relative,
            files: &sandbox,
            warnings: &mut collected.warnings,
        };
        // A parser panicking on hostile input must not take the whole scan down.
        match catch_unwind(AssertUnwindSafe(|| parse(&file, &mut manifest))) {
            Ok(Ok(graph)) => {
                // Only the default NuGet lockfile name is known to the SCA engine.
                if file.ignored
                    || (file.format == Format::NuGet
                        && !file.relative.ends_with("packages.lock.json"))
                {
                    collected.unread.insert(graph.manifest.clone());
                }
                collected.graphs.push(graph);
            }
            Ok(Err(error)) => collected
                .warnings
                .push(format!("{}: {error}", file.relative)),
            Err(_) => collected
                .warnings
                .push(format!("{}: unexpected parser failure", file.relative)),
        }
    }
    collected
}

fn parse(file: &Found, manifest: &mut Manifest<'_>) -> Result<DependencyGraph> {
    let draft = match file.format {
        Format::Cargo => cargo::parse(manifest),
        Format::PackageLock | Format::Shrinkwrap => npm::package_lock::parse(manifest),
        Format::Yarn => npm::yarn::parse(manifest),
        Format::Pnpm => npm::pnpm::parse(manifest),
        Format::Poetry => python::poetry::parse(manifest),
        Format::Uv => python::uv::parse(manifest),
        Format::Composer => composer::parse(manifest),
        Format::NuGet => nuget::parse(manifest),
        Format::Pom => maven::parse(manifest),
        Format::Gradle => gradle::parse(manifest),
        Format::GoMod => gomod::parse(manifest),
    }?;
    draft.finish(manifest.relative)
}

fn parent_directory(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// One lockfile being parsed, with access to the files around it.
struct Manifest<'a> {
    path: &'a Path,
    relative: &'a str,
    files: &'a Sandbox,
    warnings: &'a mut Vec<String>,
}

impl Manifest<'_> {
    fn directory(&self) -> &Path {
        parent_directory(self.path)
    }

    fn read(&self) -> Result<String> {
        self.files.read(self.path)
    }

    /// Reads a file next to the lockfile, such as `package.json`. A missing file is `None`;
    /// one that cannot be parsed is also reported as a warning.
    fn companion<T>(&mut self, name: &str, parse: impl FnOnce(&str) -> Result<T>) -> Option<T> {
        let path = self.directory().join(name);
        if path.symlink_metadata().is_err() {
            return None;
        }
        match self.files.read(&path).and_then(|text| parse(&text)) {
            Ok(value) => Some(value),
            Err(error) => {
                self.warn_companion(name, &error);
                None
            }
        }
    }

    fn warn_companion(&mut self, name: &str, error: &ParseError) {
        let directory = self
            .relative
            .rsplit_once('/')
            .map_or("", |(directory, _)| directory);
        let relative = files::join_path(directory, name);
        self.warnings.push(format!("{relative}: {error}"));
    }

    /// Name of the directory holding the lockfile, used when the project has no other name.
    fn directory_name(&self) -> String {
        std::fs::canonicalize(self.directory())
            .ok()
            .and_then(|path| Some(path.file_name()?.to_string_lossy().into_owned()))
            .unwrap_or_else(|| "project".to_owned())
    }
}
