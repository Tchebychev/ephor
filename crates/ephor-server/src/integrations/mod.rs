//! External SCM and platform integrations for `ephor-server` (`GitHub`, `GitLab`, etc.).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::git_refs::GitRefKind;

pub mod git_smart_http;
pub mod github;
pub mod gitlab;
pub mod public_scm;
pub mod rate_limit;

/// A branch or tag returned by a connected SCM provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RemoteGitReference {
    /// Short branch or tag name.
    pub name: String,
    /// Branch or tag.
    pub kind: GitRefKind,
    /// Head commit time for branches; tags do not expose branch activity.
    pub last_activity_at: Option<DateTime<Utc>>,
}

/// Validates a canonical SCM repository path (`owner/repo` or `group/.../project`) without
/// leading/trailing slashes, traversal segments, schemes, whitespace, or URL delimiters.
pub(crate) fn is_valid_scm_repo_path(
    raw: &str,
    max_len: usize,
    exact_segments: Option<usize>,
) -> bool {
    if raw.is_empty()
        || raw.len() > max_len
        || raw.starts_with('/')
        || raw.ends_with('/')
        || raw.contains("://")
    {
        return false;
    }

    let mut count = 0usize;
    for segment in raw.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.contains("..")
            || segment.bytes().any(|b| {
                b.is_ascii_control()
                    || b.is_ascii_whitespace()
                    || matches!(b, b'\\' | b'?' | b'#' | b'@')
            })
        {
            return false;
        }
        count += 1;
    }

    match exact_segments {
        Some(expected) => count == expected,
        None => count >= 2,
    }
}
