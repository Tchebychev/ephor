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
