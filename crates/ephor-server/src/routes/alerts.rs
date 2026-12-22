//! `Alert` read/search/filtering, detail, collaborative triage, reopen, and comments routes.

use std::str::FromStr;

use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::auth::session::AuthenticatedSession;
use crate::auth::token::{
    verify_bearer_token, ApiTokenPermission, ApiTokenScope, AuthenticatedApiToken,
};
use crate::db;
use crate::error::{ApiError, ApiErrorBody, ApiResult};
use crate::ingestion::TriageDecisionKind;
use crate::middleware::SessionUser;
use crate::rbac::QualityGateSeverity;
use crate::state::AppState;
use crate::triage::{
    self, AlertBucketFilter, AlertCaller, AlertDetailResponse, AlertEventResponse,
    AlertListResponse, AlertPillar, AlertQueryOptions, TriageActor, TriageAlertInput,
    DEFAULT_ALERT_PAGE_LIMIT,
};

/// Authenticated caller for read-only alert endpoints (browser session or scoped Bearer API token).
#[derive(Debug, Clone)]
pub enum AlertReadPrincipal {
    ApiToken(AuthenticatedApiToken),
    Session(AuthenticatedSession),
}

impl AlertReadPrincipal {
    fn into_org_caller(self, organization_id: Uuid) -> ApiResult<AlertCaller> {
        match self {
            Self::Session(session) => Ok(AlertCaller::User(session.user.id)),
            Self::ApiToken(token) => {
                if token.organization_id != organization_id {
                    return Err(ApiError::forbidden(
                        "API token is not authorized for this organization",
                    ));
                }
                if !token.has_permission(ApiTokenPermission::AlertsRead) {
                    return Err(ApiError::forbidden(
                        "API token lacks required permission 'alerts:read'",
                    ));
                }
                match token.scope {
                    ApiTokenScope::Organization => Ok(AlertCaller::OrganizationToken),
                    ApiTokenScope::Project => {
                        let pid = token.project_id.ok_or_else(|| {
                            ApiError::unauthorized("project API token is missing project binding")
                        })?;
                        Ok(AlertCaller::ProjectToken(pid))
                    }
                    ApiTokenScope::User => {
                        let uid = token.owner_user_id.ok_or_else(|| {
                            ApiError::unauthorized("personal API token is missing owner binding")
                        })?;
                        Ok(AlertCaller::User(uid))
                    }
                }
            }
        }
    }
}

impl FromRequestParts<AppState> for AlertReadPrincipal {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(auth_val) = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        {
            let raw_token = auth_val
                .strip_prefix("Bearer ")
                .or_else(|| auth_val.strip_prefix("bearer "))
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .ok_or_else(|| ApiError::unauthorized("invalid Authorization header scheme"))?;
            let verified = verify_bearer_token(&state.pool, raw_token).await?;
            return Ok(Self::ApiToken(verified));
        }

        if let Some(session) = parts.extensions.get::<AuthenticatedSession>().cloned() {
            return Ok(Self::Session(session));
        }

        Err(ApiError::unauthorized("authentication required"))
    }
}

/// Query parameters for `GET /api/v1/organizations/{org}/alerts`.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
pub struct OrgAlertsQuery {
    /// Optional project slug or UUID filter.
    #[serde(default)]
    pub project: Option<String>,
    /// Optional `TrackedBranch` name filter (mutually exclusive with `pr_number`).
    #[serde(default)]
    pub branch: Option<String>,
    /// Full `refs/heads/...` or `refs/tags/...` reference, mutually exclusive with `branch` and `pr_number`.
    #[serde(default, rename = "ref")]
    pub git_ref: Option<String>,
    /// Optional Pull Request / Merge Request number filter (isolated PR-delta alerts).
    #[serde(default)]
    pub pr_number: Option<i32>,
    /// Optional pillar filter (`sast`, `sca`, or `secrets`).
    #[serde(default)]
    pub pillar: Option<String>,
    /// Optional severity filter (`critical`, `high`, `medium`, `low`, or `info`).
    #[serde(default)]
    pub severity: Option<String>,
    /// Optional effective bucket filter (`open`, `suppressed`, `triaged`, `fixed`, or `all`).
    #[serde(default)]
    pub bucket: Option<String>,
    /// Optional case-insensitive substring search across rule ID, title, message, file path, and metadata (CVE/CWE).
    #[serde(default)]
    pub q: Option<String>,
    /// Page size (`1..=200`, default `50`).
    #[serde(default)]
    pub limit: Option<i64>,
    /// Pagination offset (default `0`).
    #[serde(default)]
    pub offset: Option<i64>,
}

/// Query parameters for `GET /api/v1/projects/{org}/{project}/alerts`.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
pub struct ProjectAlertsQuery {
    /// Optional `TrackedBranch` name filter (mutually exclusive with `pr_number`).
    #[serde(default)]
    pub branch: Option<String>,
    /// Full `refs/heads/...` or `refs/tags/...` reference, mutually exclusive with `branch` and `pr_number`.
    #[serde(default, rename = "ref")]
    pub git_ref: Option<String>,
    /// Optional Pull Request / Merge Request number filter (isolated PR-delta alerts).
    #[serde(default)]
    pub pr_number: Option<i32>,
    /// Optional pillar filter (`sast`, `sca`, or `secrets`).
    #[serde(default)]
    pub pillar: Option<String>,
    /// Optional severity filter (`critical`, `high`, `medium`, `low`, or `info`).
    #[serde(default)]
    pub severity: Option<String>,
    /// Optional effective bucket filter (`open`, `suppressed`, `triaged`, `fixed`, or `all`).
    #[serde(default)]
    pub bucket: Option<String>,
    /// Optional case-insensitive substring search across rule ID, title, message, file path, and metadata (CVE/CWE).
    #[serde(default)]
    pub q: Option<String>,
    /// Page size (`1..=200`, default `50`).
    #[serde(default)]
    pub limit: Option<i64>,
    /// Pagination offset (default `0`).
    #[serde(default)]
    pub offset: Option<i64>,
}

/// Lists and filters RBAC-scoped `Alert`s across an `Organization` with per-bucket counts
/// and live Security Gate status.
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/alerts",
    tag = "alerts",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        OrgAlertsQuery
    ),
    responses(
        (status = 200, description = "Filtered paginated alerts with bucket counts and Security Gate status", body = AlertListResponse),
        (status = 400, description = "Invalid filter parameter", body = ApiErrorBody),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Not authorized for organization or project", body = ApiErrorBody),
        (status = 404, description = "Organization or project not found", body = ApiErrorBody),
    )
)]
pub async fn list_org_alerts(
    State(state): State<AppState>,
    principal: AlertReadPrincipal,
    Path(org_ref): Path<String>,
    Query(query): Query<OrgAlertsQuery>,
) -> ApiResult<Json<AlertListResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    let caller = principal.into_org_caller(org.id)?;
    let options = build_query_options(
        query.project.as_deref(),
        query.branch,
        query.git_ref,
        query.pr_number,
        query.pillar.as_deref(),
        query.severity.as_deref(),
        query.bucket.as_deref(),
        query.q,
        query.limit,
        query.offset,
    )?;

    let response = triage::query_alerts_for_caller(&state.pool, org, caller, options).await?;
    Ok(Json(response))
}

/// Lists and filters `Alert`s for a specific `Project` (supports `TrackedBranch` or PR-delta views).
#[utoipa::path(
    get,
    path = "/api/v1/projects/{org}/{project}/alerts",
    tag = "alerts",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("project" = String, Path, description = "Project slug or UUID"),
        ProjectAlertsQuery
    ),
    responses(
        (status = 200, description = "Filtered paginated project alerts with bucket counts and Security Gate status", body = AlertListResponse),
        (status = 400, description = "Invalid filter parameter", body = ApiErrorBody),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Not authorized for project", body = ApiErrorBody),
        (status = 404, description = "Organization or project not found", body = ApiErrorBody),
    )
)]
pub async fn list_project_alerts(
    State(state): State<AppState>,
    principal: AlertReadPrincipal,
    Path((org_ref, project_ref)): Path<(String, String)>,
    Query(query): Query<ProjectAlertsQuery>,
) -> ApiResult<Json<AlertListResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    let caller = principal.into_org_caller(org.id)?;
    let options = build_query_options(
        Some(&project_ref),
        query.branch,
        query.git_ref,
        query.pr_number,
        query.pillar.as_deref(),
        query.severity.as_deref(),
        query.bucket.as_deref(),
        query.q,
        query.limit,
        query.offset,
    )?;

    let response = triage::query_alerts_for_caller(&state.pool, org, caller, options).await?;
    Ok(Json(response))
}

/// Request body for `POST /api/v1/alerts/{id}/triage`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct TriageAlertRequest {
    /// Canonical triage disposition (`false_positive`, `accepted_risk`, or `mitigated`).
    pub decision: TriageDecisionKind,
    /// Mandatory non-empty human rationale justifying the triage decision.
    pub reason: String,
    /// Optional future expiration timestamp (UTC), supported only for `accepted_risk`.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Optional request body for `POST /api/v1/alerts/{id}/reopen`.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
pub struct ReopenAlertRequest {
    /// Optional human rationale for deactivating the active `TriageDecision`.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Request body for `POST /api/v1/alerts/{id}/comments`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateAlertCommentRequest {
    /// Non-empty collaborative comment text appended to the `AlertEvent` timeline.
    pub body: String,
}

/// Retrieves full `Alert` detail including redacted snippet, remediation, active `TriageDecision`,
/// Git suppression info, and ordered append-only `AlertEvent` timeline.
#[utoipa::path(
    get,
    path = "/api/v1/alerts/{id}",
    tag = "alerts",
    params(("id" = Uuid, Path, description = "Alert UUID")),
    responses(
        (status = 200, description = "Full alert detail with AlertEvent timeline", body = AlertDetailResponse),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Not authorized to view this alert's project", body = ApiErrorBody),
        (status = 404, description = "Alert not found", body = ApiErrorBody),
    )
)]
pub async fn get_alert(
    State(state): State<AppState>,
    principal: AlertReadPrincipal,
    Path(alert_id): Path<Uuid>,
) -> ApiResult<Json<AlertDetailResponse>> {
    let detail = match principal {
        AlertReadPrincipal::Session(session) => {
            triage::get_alert_detail(&state.pool, alert_id, session.user.id).await?
        }
        AlertReadPrincipal::ApiToken(token) => {
            triage::get_alert_detail_for_token(&state.pool, alert_id, &token).await?
        }
    };
    Ok(Json(detail))
}

/// Records a collaborative `(Project, Fingerprint)` `TriageDecision` (`false_positive`,
/// `accepted_risk`, or `mitigated`), propagating across branches and PRs and recalculating
/// affected Security Gates.
#[utoipa::path(
    post,
    path = "/api/v1/alerts/{id}/triage",
    tag = "alerts",
    params(("id" = Uuid, Path, description = "Alert UUID")),
    request_body = TriageAlertRequest,
    responses(
        (status = 200, description = "Alert triaged and propagated across (Project, Fingerprint)", body = AlertDetailResponse),
        (status = 400, description = "Invalid reason or expires_at", body = ApiErrorBody),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Insufficient RBAC permissions or CSRF failure", body = ApiErrorBody),
        (status = 404, description = "Alert not found", body = ApiErrorBody),
    )
)]
pub async fn triage_alert(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(alert_id): Path<Uuid>,
    Json(payload): Json<TriageAlertRequest>,
) -> ApiResult<Json<AlertDetailResponse>> {
    let detail = triage::triage_alert_with_webhook_options(
        &state.pool,
        alert_id,
        TriageActor {
            user_id: session.user.id,
            actor_label: &session.user.email,
        },
        TriageAlertInput {
            decision: payload.decision,
            reason: payload.reason,
            expires_at: payload.expires_at,
        },
        state.public_base_url.as_deref(),
        state.webhook_max_attempts,
    )
    .await?;
    Ok(Json(detail))
}

/// Deactivates the active `(Project, Fingerprint)` `TriageDecision`, returning untriaged alerts
/// to their underlying presence bucket and recalculating affected Security Gates.
#[utoipa::path(
    post,
    path = "/api/v1/alerts/{id}/reopen",
    tag = "alerts",
    params(("id" = Uuid, Path, description = "Alert UUID")),
    request_body(content = Option<ReopenAlertRequest>, description = "Optional reopen reason"),
    responses(
        (status = 200, description = "Active triage decision deactivated", body = AlertDetailResponse),
        (status = 400, description = "Invalid reopen reason", body = ApiErrorBody),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Requires Developer role or higher, or CSRF failure", body = ApiErrorBody),
        (status = 404, description = "Alert not found", body = ApiErrorBody),
        (status = 409, description = "No active triage decision exists for this alert", body = ApiErrorBody),
    )
)]
pub async fn reopen_alert(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(alert_id): Path<Uuid>,
    body: Option<Json<ReopenAlertRequest>>,
) -> ApiResult<Json<AlertDetailResponse>> {
    let reason = body.and_then(|Json(req)| req.reason);
    let detail = triage::reopen_alert(
        &state.pool,
        alert_id,
        TriageActor {
            user_id: session.user.id,
            actor_label: &session.user.email,
        },
        reason,
    )
    .await?;
    Ok(Json(detail))
}

/// Appends a collaborative human comment to an `Alert`'s append-only `AlertEvent` timeline
/// (`>= Developer` role required).
#[utoipa::path(
    post,
    path = "/api/v1/alerts/{id}/comments",
    tag = "alerts",
    params(("id" = Uuid, Path, description = "Alert UUID")),
    request_body = CreateAlertCommentRequest,
    responses(
        (status = 201, description = "Comment appended to AlertEvent timeline", body = AlertEventResponse),
        (status = 400, description = "Comment body must not be empty", body = ApiErrorBody),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Requires Developer role or higher, or CSRF failure", body = ApiErrorBody),
        (status = 404, description = "Alert not found", body = ApiErrorBody),
    )
)]
pub async fn create_alert_comment(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(alert_id): Path<Uuid>,
    Json(payload): Json<CreateAlertCommentRequest>,
) -> ApiResult<(StatusCode, Json<AlertEventResponse>)> {
    let event = triage::add_alert_comment(
        &state.pool,
        alert_id,
        TriageActor {
            user_id: session.user.id,
            actor_label: &session.user.email,
        },
        &payload.body,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(event)))
}

#[allow(clippy::too_many_arguments)]
fn build_query_options(
    project: Option<&str>,
    branch: Option<String>,
    git_ref: Option<String>,
    pr_number: Option<i32>,
    pillar_raw: Option<&str>,
    severity_raw: Option<&str>,
    bucket_raw: Option<&str>,
    q: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
) -> ApiResult<AlertQueryOptions> {
    let pillar = pillar_raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| AlertPillar::from_str(s).map_err(ApiError::bad_request))
        .transpose()?;

    let severity = severity_raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| QualityGateSeverity::from_str(s).map_err(ApiError::bad_request))
        .transpose()?;

    let bucket = match bucket_raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => AlertBucketFilter::from_str(raw).map_err(ApiError::bad_request)?,
        None => AlertBucketFilter::All,
    };

    Ok(AlertQueryOptions {
        project: project
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        branch,
        git_ref,
        pr_number,
        pillar,
        severity,
        bucket,
        q,
        limit: limit.unwrap_or(DEFAULT_ALERT_PAGE_LIMIT),
        offset: offset.unwrap_or(0),
    })
}
