//! Bounded access to the files of the target, and errors that never echo file contents.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use globset::Glob;

pub(crate) const MAX_FILE_BYTES: u64 = 50 * 1024 * 1024;
pub(crate) const MAX_PACKAGES: usize = 100_000;
pub(crate) const SKIPPED_DIRECTORIES: [&str; 4] = [".git", "node_modules", "vendor", "target"];

#[derive(Debug, thiserror::Error)]
pub(crate) enum ParseError {
    #[error("cannot read file: {0}")]
    Io(io::ErrorKind),
    #[error("file is larger than {} MiB", MAX_FILE_BYTES / (1024 * 1024))]
    TooLarge,
    #[error("symbolic links and files outside the target are not read")]
    Outside,
    #[error("more than {MAX_PACKAGES} packages")]
    TooManyPackages,
    #[error("invalid {0}")]
    Invalid(&'static str),
    #[error("invalid {format} at line {line}")]
    Syntax { format: &'static str, line: usize },
    #[error("unsupported lockfile version {0}")]
    UnsupportedVersion(String),
    #[error("dependency {0} is missing from the lockfile")]
    MissingDependency(String),
}

pub(crate) type Result<T> = std::result::Result<T, ParseError>;

impl ParseError {
    pub(crate) fn json(error: &serde_json::Error) -> Self {
        Self::Syntax {
            format: "JSON",
            line: error.line(),
        }
    }

    pub(crate) fn toml(error: &toml::de::Error, text: &str) -> Self {
        let start = error.span().map_or(0, |span| span.start);
        let line = text.bytes().take(start).filter(|&b| b == b'\n').count() + 1;
        Self::Syntax {
            format: "TOML",
            line,
        }
    }

    pub(crate) fn yaml(error: &serde_norway::Error) -> Self {
        error
            .location()
            .map_or(Self::Invalid("YAML"), |location| Self::Syntax {
                format: "YAML",
                line: location.line(),
            })
    }

    fn io(error: &io::Error) -> Self {
        Self::Io(error.kind())
    }
}

pub(crate) fn json<T: serde::de::DeserializeOwned>(text: &str) -> Result<T> {
    serde_json::from_str(text).map_err(|error| ParseError::json(&error))
}

pub(crate) fn toml<T: serde::de::DeserializeOwned>(text: &str) -> Result<T> {
    toml::from_str(text).map_err(|error| ParseError::toml(&error, text))
}

/// Reads regular files located under one directory, never through a symbolic link.
#[derive(Debug)]
pub(crate) struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    pub(crate) fn new(root: &Path) -> Result<Self> {
        let root = fs::canonicalize(root).map_err(|error| ParseError::io(&error))?;
        Ok(Self { root })
    }

    pub(crate) fn read_bytes(&self, path: &Path) -> Result<Vec<u8>> {
        let metadata = fs::symlink_metadata(path).map_err(|error| ParseError::io(&error))?;
        if metadata.file_type().is_symlink() {
            return Err(ParseError::Outside);
        }
        if metadata.len() > MAX_FILE_BYTES {
            return Err(ParseError::TooLarge);
        }
        let canonical = fs::canonicalize(path).map_err(|error| ParseError::io(&error))?;
        if !canonical.starts_with(&self.root) {
            return Err(ParseError::Outside);
        }
        let mut bytes = Vec::new();
        fs::File::open(canonical)
            .and_then(|file| file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes))
            .map_err(|error| ParseError::io(&error))?;
        if bytes.len() as u64 > MAX_FILE_BYTES {
            return Err(ParseError::TooLarge);
        }
        Ok(bytes)
    }

    /// The UTF-8 contents of a file, without byte order mark.
    pub(crate) fn read(&self, path: &Path) -> Result<String> {
        let text = String::from_utf8(self.read_bytes(path)?)
            .map_err(|_| ParseError::Invalid("UTF-8 text"))?;
        Ok(match text.strip_prefix('\u{feff}') {
            Some(stripped) => stripped.to_owned(),
            None => text,
        })
    }
}

/// `relative` applied to the `/`-separated directory `base`, or `None` when it leaves the root.
pub(crate) fn join_relative(base: &str, relative: &str) -> Option<String> {
    if relative.starts_with(['/', '\\']) || relative.contains(':') {
        return None;
    }
    let mut segments: Vec<&str> = base.split('/').filter(|s| !s.is_empty()).collect();
    for segment in relative.split(['/', '\\']) {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop()?;
            }
            _ => segments.push(segment),
        }
    }
    Some(segments.join("/"))
}

/// Directories under `root` matching a workspace pattern such as `crates/*` or `packages/**`.
pub(crate) fn expand_directories(root: &Path, pattern: &str) -> BTreeSet<String> {
    let Some(pattern) = join_relative("", pattern) else {
        return BTreeSet::new();
    };
    let mut current = BTreeSet::from([String::new()]);
    for segment in pattern.split('/').filter(|s| !s.is_empty()) {
        let mut next = BTreeSet::new();
        for directory in current {
            if segment == "**" {
                let mut queue = vec![directory];
                while let Some(found) = queue.pop() {
                    queue.extend(subdirectories(root, &found));
                    next.insert(found);
                    if next.len() > MAX_PACKAGES {
                        return next;
                    }
                }
            } else if segment.contains(['*', '?', '[', '{']) {
                let Ok(glob) = Glob::new(segment) else {
                    continue;
                };
                let matcher = glob.compile_matcher();
                next.extend(
                    subdirectories(root, &directory)
                        .into_iter()
                        .filter(|child| {
                            matcher.is_match(child.rsplit('/').next().unwrap_or_default())
                        }),
                );
            } else {
                let child = join_path(&directory, segment);
                if root.join(&child).is_dir() {
                    next.insert(child);
                }
            }
        }
        current = next;
    }
    current
}

pub(crate) fn join_path(directory: &str, name: &str) -> String {
    if directory.is_empty() {
        name.to_owned()
    } else {
        format!("{directory}/{name}")
    }
}

fn subdirectories(root: &Path, directory: &str) -> Vec<String> {
    let Ok(entries) = fs::read_dir(root.join(directory)) else {
        return Vec::new();
    };
    entries
        .filter_map(std::result::Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| !SKIPPED_DIRECTORIES.contains(&name.as_str()))
        .map(|name| join_path(directory, &name))
        .collect()
}
