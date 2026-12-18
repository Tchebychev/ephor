//! `AuditLog` query and JSON export endpoints (`Admin` only).

use axum::extract::{Path, Query, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::audit::{self, AuditLogEntry, AuditLogFilter};
use crate::db;
use crate::error::{ApiError, ApiErrorBody, ApiResult};
use crate::middleware::SessionUser;
use crate::rbac::{require_org_role, RbacRole};
use crate::state::AppState;

/// Paginated response returned by `GET /api/v1/organizations/{org}/audit-logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AuditLogPageResponse {
    /// Matching immutable audit log entries ordered newest-first.
    pub items: Vec<AuditLogEntry>,
    /// Total number of matching audit log entries across all pages.
    pub total: i64,
}

/// Queries filtered append-only `AuditLog` entries for an `Organization` (`Admin` only).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/audit-logs",
    tag = "audit",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("action" = Option<String>, Query, description = "Exact action filter (e.g. api_token.created)"),
        ("target_type" = Option<String>, Query, description = "Target type filter (e.g. project, api_token)"),
        ("actor_user_id" = Option<uuid::Uuid>, Query, description = "Actor user UUID filter"),
        ("from" = Option<chrono::DateTime<chrono::Utc>>, Query, description = "Inclusive RFC 3339 lower bound"),
        ("to" = Option<chrono::DateTime<chrono::Utc>>, Query, description = "Inclusive RFC 3339 upper bound"),
        ("limit" = Option<i64>, Query, description = "Page size (1..=1000, default 100)"),
        ("offset" = Option<i64>, Query, description = "Pagination offset (default 0)"),
    ),
    responses(
        (status = 200, description = "Filtered audit log page", body = AuditLogPageResponse),
        (status = 403, description = "Requires organization Admin role", body = ApiErrorBody),
    )
)]
pub async fn list_audit_logs(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Query(filter): Query<AuditLogFilter>,
) -> ApiResult<Json<AuditLogPageResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let (items, total) = audit::query_logs(&state.pool, org.id, &filter).await?;
    Ok(Json(AuditLogPageResponse { items, total }))
}

/// Exports filtered `AuditLog` entries as a downloadable JSON array (`Admin` only).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/audit-logs/export",
    tag = "audit",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("action" = Option<String>, Query, description = "Exact action filter"),
        ("target_type" = Option<String>, Query, description = "Target type filter"),
        ("actor_user_id" = Option<uuid::Uuid>, Query, description = "Actor user UUID filter"),
        ("from" = Option<chrono::DateTime<chrono::Utc>>, Query, description = "Inclusive RFC 3339 lower bound"),
        ("to" = Option<chrono::DateTime<chrono::Utc>>, Query, description = "Inclusive RFC 3339 upper bound"),
    ),
    responses(
        (status = 200, description = "JSON audit log attachment", body = [AuditLogEntry]),
        (status = 403, description = "Requires organization Admin role", body = ApiErrorBody),
    )
)]
pub async fn export_audit_logs(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Query(mut filter): Query<AuditLogFilter>,
) -> ApiResult<impl IntoResponse> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    if filter.limit.is_none() {
        filter.limit = Some(1000);
    }
    let (items, _total) = audit::query_logs(&state.pool, org.id, &filter).await?;
    let body = serde_json::to_vec(&items).map_err(ApiError::internal)?;

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let disposition = format!(
        "attachment; filename=\"ephor-audit-logs-{}.json\"",
        org.slug
    );
    headers.insert(
        CONTENT_DISPOSITION,
        HeaderValue::from_str(&disposition).map_err(ApiError::internal)?,
    );

    Ok((StatusCode::OK, headers, body))
}
