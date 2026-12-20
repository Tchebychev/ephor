//! Identity and storage of scanned Git branches and tags.

use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};

/// Kind of a tracked Git reference. Pull requests have a separate scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum GitRefKind {
    /// A reference under `refs/heads/`.
    Branch,
    /// A reference under `refs/tags/`.
    Tag,
}

impl GitRefKind {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Branch => "branch",
            Self::Tag => "tag",
        }
    }

    const fn prefix(self) -> &'static str {
        match self {
            Self::Branch => "refs/heads/",
            Self::Tag => "refs/tags/",
        }
    }

    pub(crate) fn qualify(self, name: &str) -> String {
        format!("{}{name}", self.prefix())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct GitReference<'a> {
    pub kind: GitRefKind,
    pub name: &'a str,
}

impl<'a> GitReference<'a> {
    #[allow(clippy::case_sensitive_file_extension_comparisons)] // Git's .lock suffix check is case-sensitive.
    pub(crate) fn new(kind: GitRefKind, name: &'a str) -> ApiResult<Self> {
        if name.is_empty()
            || name.len() > 255
            || name.ends_with('.')
            || name.contains("..")
            || name.contains("@{")
            || name
                .bytes()
                .any(|b| b.is_ascii_control() || b" ~^:?*[\\".contains(&b))
            || name
                .split('/')
                .any(|part| part.is_empty() || part.starts_with('.') || part.ends_with(".lock"))
        {
            return Err(ApiError::bad_request("invalid Git reference name"));
        }
        Ok(Self { kind, name })
    }

    pub(crate) fn parse_qualified(raw: &'a str) -> ApiResult<Self> {
        for kind in [GitRefKind::Branch, GitRefKind::Tag] {
            if let Some(name) = raw.strip_prefix(kind.prefix()) {
                return Self::new(kind, name);
            }
        }
        Err(ApiError::bad_request(
            "expected a Git reference starting with 'refs/heads/' or 'refs/tags/'",
        ))
    }

    pub(crate) fn parse_upload(raw: &'a str, short_kind: GitRefKind) -> ApiResult<Self> {
        let raw = raw.trim();
        if raw.starts_with("refs/") {
            Self::parse_qualified(raw)
        } else {
            Self::new(short_kind, raw)
        }
    }
}

pub(crate) async fn ensure_tracked_reference(
    tx: &mut Transaction<'_, Postgres>,
    project_id: Uuid,
    kind: GitRefKind,
    name: &str,
) -> Result<Uuid, sqlx::Error> {
    const SELECT_ID: &str =
        "SELECT id FROM tracked_branches WHERE project_id = $1 AND ref_kind = $2 AND name = $3";
    if let Some(id) = sqlx::query_scalar(SELECT_ID)
        .bind(project_id)
        .bind(kind.as_str())
        .bind(name)
        .fetch_optional(&mut **tx)
        .await?
    {
        return Ok(id);
    }
    sqlx::query(
        "INSERT INTO tracked_branches (project_id, ref_kind, name)
         VALUES ($1, $2, $3)
         ON CONFLICT (project_id, ref_kind, name) DO NOTHING",
    )
    .bind(project_id)
    .bind(kind.as_str())
    .bind(name)
    .execute(&mut **tx)
    .await?;

    sqlx::query_scalar(SELECT_ID)
        .bind(project_id)
        .bind(kind.as_str())
        .bind(name)
        .fetch_one(&mut **tx)
        .await
}

pub(crate) async fn find_tracked_branch_or_default(
    tx: &mut Transaction<'_, Postgres>,
    project_id: Uuid,
    branch_name: &str,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT id FROM tracked_branches
         WHERE project_id = $1 AND ref_kind = 'branch' AND (name = $2 OR is_default)
         ORDER BY (name = $2) DESC
         LIMIT 1",
    )
    .bind(project_id)
    .bind(branch_name)
    .fetch_optional(&mut **tx)
    .await
}
