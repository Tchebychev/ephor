//! Reading project files, never outside the repository that holds the target.

use std::path::{Component, Path, PathBuf};

use crate::documents::Document;

/// The repository root containing `target`, else `target` itself.
pub(crate) fn boundary(target: &Path) -> PathBuf {
    let target = target
        .canonicalize()
        .unwrap_or_else(|_| target.to_path_buf());
    let target = if target.is_file() {
        target.parent().map(Path::to_path_buf).unwrap_or_default()
    } else {
        target
    };
    target
        .ancestors()
        .find(|dir| dir.join(".git").exists())
        .unwrap_or(&target)
        .to_path_buf()
}

/// Whether `path`, once canonical, stays inside `boundary`.
pub(crate) fn within(path: &Path, boundary: &Path) -> bool {
    let resolved = path.canonicalize().unwrap_or_else(|_| lexical(path));
    resolved.starts_with(boundary)
}

/// `path` without `.` and `..` components, for paths that may not exist.
pub(crate) fn lexical(path: &Path) -> PathBuf {
    let mut normal = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normal.pop();
            }
            other => normal.push(other),
        }
    }
    normal
}

/// [`read`] for files of the analyzed project: never through a link leaving `boundary`.
pub(crate) fn read_within(path: &Path, boundary: &Path, max_bytes: usize) -> Document {
    match path.canonicalize() {
        Ok(resolved) if !resolved.starts_with(boundary) => {
            Document::Failed("outside the project".to_string())
        }
        _ => read(path, max_bytes),
    }
}

pub(crate) fn read(path: &Path, max_bytes: usize) -> Document {
    let failed = |error: std::io::Error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            Document::Missing
        } else {
            Document::Failed(error.kind().to_string())
        }
    };
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.len() > max_bytes as u64 => {
            Document::Failed("file too large".to_string())
        }
        Ok(_) => std::fs::read(path).map_or_else(failed, |bytes| Document::Found(bytes.into())),
        Err(error) => failed(error),
    }
}
