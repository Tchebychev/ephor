//! Canonical 4-role RBAC authorization model (`Admin`, `SecurityLead`, `Developer`, `Viewer`).

use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::db::Organization;
use crate::error::{ApiError, ApiResult};

/// Canonical 4-role RBAC hierarchy ordered from least to most privileged.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum RbacRole {
    /// Read-only access within assigned `Organization` or `Project` scope.
    Viewer = 1,
    /// Project-level developer access (read, comments, `FalsePositive`/`Mitigated` triage).
    Developer = 2,
    /// `AppSec` governance (`AcceptedRisk` triage and project API tokens). Security Gate policy is Admin-only.
    SecurityLead = 3,
    /// Full `Organization` administration (teams, projects, org tokens, audit logs, settings).
    Admin = 4,
}

impl RbacRole {
    /// Returns the canonical lowercase PostgreSQL text representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Developer => "developer",
            Self::SecurityLead => "security_lead",
            Self::Admin => "admin",
        }
    }

    /// Returns `true` when `self` satisfies at least `minimum` privilege level.
    pub const fn satisfies(self, minimum: Self) -> bool {
        (self as u8) >= (minimum as u8)
    }
}

impl fmt::Display for RbacRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RbacRole {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "viewer" => Ok(Self::Viewer),
            "developer" => Ok(Self::Developer),
            "security_lead" | "securitylead" => Ok(Self::SecurityLead),
            "admin" => Ok(Self::Admin),
            other => Err(format!(
                "invalid role '{other}' (expected admin, security_lead, developer, or viewer)"
            )),
        }
    }
}

/// Severity threshold used for Security Gates (`info`, `low`, `medium`, `high`, `critical`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum QualityGateSeverity {
    /// Informational findings and above.
    Info = 1,
    /// Low severity and above.
    Low = 2,
    /// Medium severity and above.
    Medium = 3,
    /// High severity and above (default).
    High = 4,
    /// Critical severity only.
    Critical = 5,
}

impl QualityGateSeverity {
    /// Returns the canonical lowercase PostgreSQL representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for QualityGateSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for QualityGateSeverity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" => Ok(Self::Info),
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            other => Err(format!(
                "invalid Security Gate severity '{other}' (expected info, low, medium, high, or critical)"
            )),
        }
    }
}

/// Organization-level role grant exposed in `/api/v1/auth/me`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct OrganizationRoleGrant {
    /// Organization identifier.
    pub organization_id: Uuid,
    /// Organization slug.
    pub organization_slug: String,
    /// Granted `Organization`-level RBAC role.
    pub role: RbacRole,
}

/// Effective project-level role grant exposed in `/api/v1/auth/me`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ProjectRoleGrant {
    /// Project identifier.
    pub project_id: Uuid,
    /// Owning organization slug.
    pub organization_slug: String,
    /// Project slug.
    pub project_slug: String,
    /// Highest effective role from direct `project_members` and N:N `team_project_roles`.
    pub role: RbacRole,
}

/// Returns whether a user with `effective_role` on a project may record an `AcceptedRisk`
/// `TriageDecision` under `organization`'s governance policy.
pub const fn can_triage_accepted_risk(
    organization: &Organization,
    effective_role: RbacRole,
) -> bool {
    match effective_role {
        RbacRole::Admin | RbacRole::SecurityLead => true,
        RbacRole::Developer => organization.allow_developer_accepted_risk,
        RbacRole::Viewer => false,
    }
}

/// Resolves a user's direct `Organization`-level role, if any.
pub async fn effective_org_role(
    pool: &PgPool,
    user_id: Uuid,
    organization_id: Uuid,
) -> ApiResult<Option<RbacRole>> {
    let raw: Option<String> = sqlx::query_scalar(
        "SELECT role
         FROM organization_members
         WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(organization_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?;

    raw.map(|r| RbacRole::from_str(&r).map_err(ApiError::internal))
        .transpose()
}

/// Returns `true` when `user_id` is an `Admin` of at least one `Organization`.
pub async fn is_any_org_admin(pool: &PgPool, user_id: Uuid) -> ApiResult<bool> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM organization_members
            WHERE user_id = $1 AND role = 'admin'
        )",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await?;
    Ok(exists)
}

/// Returns `true` when `user_id` holds at least `min_role` on `organization_id` OR on any
/// `Project` belonging to `organization_id` (via direct `project_members` or `team_project_roles`).
pub async fn require_any_org_or_project_role(
    pool: &PgPool,
    user_id: Uuid,
    organization_id: Uuid,
    min_role: RbacRole,
) -> ApiResult<()> {
    if require_org_role(pool, user_id, organization_id, min_role)
        .await
        .is_ok()
    {
        return Ok(());
    }

    let roles: Vec<String> = sqlx::query_scalar(
        "SELECT pm.role
         FROM project_members pm
         JOIN projects p ON p.id = pm.project_id
         WHERE p.organization_id = $1 AND pm.user_id = $2
         UNION ALL
         SELECT tpr.role
         FROM team_project_roles tpr
         JOIN team_members tm ON tm.team_id = tpr.team_id
         JOIN projects p ON p.id = tpr.project_id
         WHERE p.organization_id = $1 AND tm.user_id = $2",
    )
    .bind(organization_id)
    .bind(user_id)
    .fetch_all(pool)
    .await?;

    let allowed = roles
        .iter()
        .filter_map(|raw| RbacRole::from_str(raw).ok())
        .any(|role| role.satisfies(min_role));

    if !allowed {
        return Err(ApiError::forbidden(format!(
            "requires '{}' role or higher",
            min_role.as_str()
        )));
    }
    Ok(())
}

/// Returns `true` when `user_id` has any membership in `organization_id`
/// (direct org membership, direct project membership, or team membership).
pub async fn has_any_access_to_org(
    pool: &PgPool,
    user_id: Uuid,
    organization_id: Uuid,
) -> ApiResult<bool> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM organization_members
            WHERE organization_id = $1 AND user_id = $2
        ) OR EXISTS (
            SELECT 1 FROM team_members tm
            JOIN teams t ON t.id = tm.team_id
            WHERE t.organization_id = $1 AND tm.user_id = $2
        ) OR EXISTS (
            SELECT 1 FROM project_members pm
            JOIN projects p ON p.id = pm.project_id
            WHERE p.organization_id = $1 AND pm.user_id = $2
        )",
    )
    .bind(organization_id)
    .bind(user_id)
    .fetch_one(pool)
    .await?;
    Ok(exists)
}

/// Resolves a user's highest effective role on a specific `Project`, combining:
/// 1. `organization_members` role on the owning organization,
/// 2. direct `project_members` role on the project, and
/// 3. N:N `team_project_roles` grants via `team_members`.
pub async fn effective_project_role(
    pool: &PgPool,
    user_id: Uuid,
    organization_id: Uuid,
    project_id: Uuid,
) -> ApiResult<Option<RbacRole>> {
    let roles: Vec<String> = sqlx::query_scalar(
        "SELECT role FROM organization_members
         WHERE organization_id = $1 AND user_id = $2
         UNION ALL
         SELECT role FROM project_members
         WHERE project_id = $3 AND user_id = $2
         UNION ALL
         SELECT tpr.role
         FROM team_project_roles tpr
         JOIN team_members tm ON tm.team_id = tpr.team_id
         WHERE tpr.project_id = $3 AND tm.user_id = $2",
    )
    .bind(organization_id)
    .bind(user_id)
    .bind(project_id)
    .fetch_all(pool)
    .await?;

    let mut highest: Option<RbacRole> = None;
    for raw in roles {
        let parsed = RbacRole::from_str(&raw).map_err(ApiError::internal)?;
        highest = Some(highest.map_or(parsed, |cur| cur.max(parsed)));
    }
    Ok(highest)
}

/// Requires `user_id` to hold at least `minimum` role at `Organization` scope.
pub async fn require_org_role(
    pool: &PgPool,
    user_id: Uuid,
    organization_id: Uuid,
    minimum: RbacRole,
) -> ApiResult<RbacRole> {
    let role = effective_org_role(pool, user_id, organization_id).await?;
    match role {
        Some(r) if r.satisfies(minimum) => Ok(r),
        _ => Err(ApiError::forbidden(format!(
            "requires organization role '{minimum}' or higher"
        ))),
    }
}

/// Requires `user_id` to hold at least `minimum` effective role on `project_id`.
pub async fn require_project_role(
    pool: &PgPool,
    user_id: Uuid,
    organization_id: Uuid,
    project_id: Uuid,
    minimum: RbacRole,
) -> ApiResult<RbacRole> {
    let role = effective_project_role(pool, user_id, organization_id, project_id).await?;
    match role {
        Some(r) if r.satisfies(minimum) => Ok(r),
        _ => Err(ApiError::forbidden(format!(
            "requires project role '{minimum}' or higher"
        ))),
    }
}

/// Lists all `Organization`-level role grants for `user_id`.
pub async fn list_user_org_roles(
    pool: &PgPool,
    user_id: Uuid,
) -> ApiResult<Vec<OrganizationRoleGrant>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        organization_id: Uuid,
        organization_slug: String,
        role: String,
    }

    let rows: Vec<Row> = sqlx::query_as(
        "SELECT o.id AS organization_id, o.slug AS organization_slug, om.role
         FROM organization_members om
         JOIN organizations o ON o.id = om.organization_id
         WHERE om.user_id = $1
         ORDER BY o.slug ASC",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;

    let mut grants = Vec::with_capacity(rows.len());
    for row in rows {
        grants.push(OrganizationRoleGrant {
            organization_id: row.organization_id,
            organization_slug: row.organization_slug,
            role: RbacRole::from_str(&row.role).map_err(ApiError::internal)?,
        });
    }
    Ok(grants)
}

/// Lists all direct and team-derived `Project`-level role grants for `user_id`
/// (deduplicated by highest effective role per project).
pub async fn list_user_project_roles(
    pool: &PgPool,
    user_id: Uuid,
) -> ApiResult<Vec<ProjectRoleGrant>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        project_id: Uuid,
        organization_slug: String,
        project_slug: String,
        role: String,
    }

    let rows: Vec<Row> = sqlx::query_as(
        "SELECT p.id AS project_id, o.slug AS organization_slug, p.slug AS project_slug, pm.role
         FROM project_members pm
         JOIN projects p ON p.id = pm.project_id
         JOIN organizations o ON o.id = p.organization_id
         WHERE pm.user_id = $1
         UNION ALL
         SELECT p.id AS project_id, o.slug AS organization_slug, p.slug AS project_slug, tpr.role
         FROM team_members tm
         JOIN team_project_roles tpr ON tpr.team_id = tm.team_id
         JOIN projects p ON p.id = tpr.project_id
         JOIN organizations o ON o.id = p.organization_id
         WHERE tm.user_id = $1",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;

    let mut by_project: HashMap<Uuid, ProjectRoleGrant> = HashMap::new();
    for row in rows {
        let parsed = RbacRole::from_str(&row.role).map_err(ApiError::internal)?;
        by_project
            .entry(row.project_id)
            .and_modify(|existing| existing.role = existing.role.max(parsed))
            .or_insert(ProjectRoleGrant {
                project_id: row.project_id,
                organization_slug: row.organization_slug,
                project_slug: row.project_slug,
                role: parsed,
            });
    }

    let mut grants: Vec<ProjectRoleGrant> = by_project.into_values().collect();
    grants.sort_by(|a, b| {
        a.organization_slug
            .cmp(&b.organization_slug)
            .then_with(|| a.project_slug.cmp(&b.project_slug))
    });
    Ok(grants)
}
