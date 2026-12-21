//! Read-only API for persisted integration health and outbound webhook delivery health.

use axum::extract::{Path, State};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::db;
use crate::error::{ApiError, ApiErrorBody, ApiResult};
use crate::integration_health::{derive_webhook_health_status, effective_active_health_status};
use crate::middleware::SessionUser;
use crate::rbac::{effective_org_role, RbacRole};
use crate::state::AppState;

/// Provider name used by the integration-health API and bounded Prometheus labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum IntegrationHealthProvider {
    /// GitHub App or GitHub Enterprise Server connection.
    Github,
    /// GitLab.com or self-managed GitLab connection.
    Gitlab,
    /// `OpenID` Connect identity provider.
    Oidc,
    /// LDAP or Active Directory provider.
    Ldap,
    /// Outbound webhook endpoint.
    Webhook,
}

impl IntegrationHealthProvider {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Gitlab => "gitlab",
            Self::Oidc => "oidc",
            Self::Ldap => "ldap",
            Self::Webhook => "webhook",
        }
    }

    fn parse(value: &str) -> ApiResult<Self> {
        match value {
            "github" => Ok(Self::Github),
            "gitlab" => Ok(Self::Gitlab),
            "oidc" => Ok(Self::Oidc),
            "ldap" => Ok(Self::Ldap),
            "webhook" => Ok(Self::Webhook),
            _ => Err(ApiError::internal("unknown integration health provider")),
        }
    }
}

/// Persisted or delivery-derived health status for a configured integration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IntegrationHealthStatus {
    /// No successful periodic check or delivery result is available yet.
    Unknown,
    /// The latest check or delivery result succeeded.
    Healthy,
    /// One consecutive check or delivery failed.
    Degraded,
    /// At least two consecutive checks or deliveries failed.
    Failing,
    /// The latest check or delivery is older than its freshness window.
    Stale,
}

impl IntegrationHealthStatus {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Failing => "failing",
            Self::Stale => "stale",
        }
    }

    pub(crate) fn parse(value: &str) -> ApiResult<Self> {
        match value {
            "unknown" => Ok(Self::Unknown),
            "healthy" => Ok(Self::Healthy),
            "degraded" => Ok(Self::Degraded),
            "failing" => Ok(Self::Failing),
            "stale" => Ok(Self::Stale),
            _ => Err(ApiError::internal("unknown integration health status")),
        }
    }
}

/// Non-secret per-connection health summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct IntegrationHealthResponse {
    /// Integration provider.
    pub provider: IntegrationHealthProvider,
    /// Identifier of the configured connection or webhook.
    pub integration_id: Uuid,
    /// Human-readable connection name.
    pub name: String,
    /// Current health status.
    pub status: IntegrationHealthStatus,
    /// Timestamp of the latest active check or webhook delivery attempt.
    pub last_checked_at: Option<DateTime<Utc>>,
    /// Timestamp of the latest successful active check or webhook delivery.
    pub last_success_at: Option<DateTime<Utc>>,
    /// Number of consecutive failed checks or dead-letter deliveries.
    pub consecutive_failures: i32,
}

#[derive(Debug, sqlx::FromRow)]
struct IntegrationHealthRow {
    provider: String,
    integration_id: Uuid,
    name: String,
    status: String,
    last_checked_at: Option<DateTime<Utc>>,
    last_success_at: Option<DateTime<Utc>>,
    consecutive_failures: i32,
}

#[derive(Debug, sqlx::FromRow)]
struct WebhookHealthRow {
    integration_id: Uuid,
    name: String,
    last_attempt_at: Option<DateTime<Utc>>,
    last_success_at: Option<DateTime<Utc>>,
    latest_status: Option<String>,
    previous_status: Option<String>,
}

/// Lists health summaries for connections the caller is allowed to view.
///
/// Organization `Admin`s see all providers; `SecurityLead`s see GitHub and GitLab only.
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/integrations/health",
    tag = "integrations",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    responses(
        (status = 200, description = "Non-secret health status for visible integrations", body = [IntegrationHealthResponse]),
        (status = 403, description = "Requires Organization SecurityLead or Admin role", body = ApiErrorBody),
        (status = 404, description = "Organization not found", body = ApiErrorBody),
    )
)]
pub async fn list_integration_health(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
) -> ApiResult<Json<Vec<IntegrationHealthResponse>>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    let role = effective_org_role(&state.pool, session.user.id, org.id).await?;
    let Some(role @ (RbacRole::Admin | RbacRole::SecurityLead)) = role else {
        return Err(ApiError::forbidden(
            "listing integration health requires the SecurityLead or Admin role",
        ));
    };
    let include_admin_only = role == RbacRole::Admin;
    let now = Utc::now();
    let mut health =
        load_active_integration_health(&state.pool, org.id, include_admin_only, now).await?;
    if include_admin_only {
        health.extend(load_webhook_health(&state.pool, org.id, now).await?);
    }

    health.sort_by(|left, right| {
        left.provider
            .as_str()
            .cmp(right.provider.as_str())
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.integration_id.cmp(&right.integration_id))
    });

    Ok(Json(health))
}

async fn load_active_integration_health(
    pool: &sqlx::PgPool,
    organization_id: Uuid,
    include_admin_only: bool,
    now: DateTime<Utc>,
) -> ApiResult<Vec<IntegrationHealthResponse>> {
    let rows: Vec<IntegrationHealthRow> = sqlx::query_as(
        "WITH configured AS (
             SELECT 'github'::text AS provider, id AS integration_id,
                    organization_id, name, updated_at
             FROM github_installations
             UNION ALL
             SELECT 'gitlab'::text, id, organization_id, display_name, updated_at
             FROM gitlab_connections
             UNION ALL
             SELECT 'oidc'::text, id, organization_id, display_name, updated_at
             FROM oidc_providers
             WHERE enabled = TRUE
             UNION ALL
             SELECT 'ldap'::text, id, organization_id, display_name, updated_at
             FROM ldap_providers
             WHERE enabled = TRUE
         )
         SELECT c.provider,
                c.integration_id,
                c.name,
                COALESCE(h.status, 'unknown') AS status,
                h.last_checked_at,
                h.last_success_at,
                COALESCE(h.consecutive_failures, 0) AS consecutive_failures
         FROM configured c
         LEFT JOIN integration_health_checks h
           ON h.provider = c.provider
          AND h.integration_id = c.integration_id
          AND h.source_updated_at = c.updated_at
         WHERE c.organization_id = $1
           AND ($2::boolean OR c.provider IN ('github', 'gitlab'))
         ORDER BY c.provider ASC, c.name ASC, c.integration_id ASC",
    )
    .bind(organization_id)
    .bind(include_admin_only)
    .fetch_all(pool)
    .await?;

    rows.into_iter()
        .map(|row| {
            let provider = IntegrationHealthProvider::parse(&row.provider)?;
            let status = effective_active_health_status(
                IntegrationHealthStatus::parse(&row.status)?,
                row.last_checked_at,
                now,
            );

            Ok(IntegrationHealthResponse {
                provider,
                integration_id: row.integration_id,
                name: row.name,
                status,
                last_checked_at: row.last_checked_at,
                last_success_at: row.last_success_at,
                consecutive_failures: row.consecutive_failures,
            })
        })
        .collect()
}

async fn load_webhook_health(
    pool: &sqlx::PgPool,
    organization_id: Uuid,
    now: DateTime<Utc>,
) -> ApiResult<Vec<IntegrationHealthResponse>> {
    // Legacy rows use their delivery record time until a real attempt has populated this field.
    let rows: Vec<WebhookHealthRow> = sqlx::query_as(
        "SELECT w.id AS integration_id,
                w.name,
                activity.last_attempt_at,
                activity.last_success_at,
                latest.status AS latest_status,
                previous.status AS previous_status
         FROM outbound_webhooks w
         LEFT JOIN LATERAL (
             SELECT GREATEST(
                        MAX(last_attempt_at),
                        MAX(COALESCE(delivered_at, created_at)) FILTER (
                            WHERE last_attempt_at IS NULL
                              AND (attempt_count > 0 OR status = 'dead_letter')
                        )
                    ) AS last_attempt_at,
                    MAX(delivered_at) AS last_success_at
             FROM webhook_deliveries
             WHERE webhook_id = w.id
         ) activity ON TRUE
         LEFT JOIN LATERAL (
             SELECT status
             FROM webhook_deliveries
             WHERE webhook_id = w.id AND status IN ('delivered', 'dead_letter')
             ORDER BY created_at DESC, id DESC
             LIMIT 1
         ) latest ON TRUE
         LEFT JOIN LATERAL (
             SELECT status
             FROM webhook_deliveries
             WHERE webhook_id = w.id AND status IN ('delivered', 'dead_letter')
             ORDER BY created_at DESC, id DESC
             LIMIT 1 OFFSET 1
         ) previous ON TRUE
         WHERE w.organization_id = $1 AND w.enabled = TRUE
         ORDER BY w.name ASC, w.id ASC",
    )
    .bind(organization_id)
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|row| {
            let (status, consecutive_failures) = derive_webhook_health_status(
                row.last_attempt_at,
                row.latest_status.as_deref(),
                row.previous_status.as_deref(),
                now,
            );

            IntegrationHealthResponse {
                provider: IntegrationHealthProvider::Webhook,
                integration_id: row.integration_id,
                name: row.name,
                status,
                last_checked_at: row.last_attempt_at,
                last_success_at: row.last_success_at,
                consecutive_failures,
            }
        })
        .collect())
}
