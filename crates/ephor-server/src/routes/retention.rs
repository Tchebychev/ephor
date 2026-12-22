//! Organization retention policy HTTP endpoints (`GET/PUT /api/v1/organizations/{org}/retention`).

use axum::extract::{Path, State};
use axum::Json;
use serde_json::json;

use crate::audit::{self, AuditEvent};
use crate::db;
use crate::error::{ApiErrorBody, ApiResult};
use crate::middleware::SessionUser;
use crate::rbac::{require_org_role, RbacRole};
use crate::retention::{
    get_retention_policy as fetch_policy, update_retention_policy as save_policy,
    RetentionPolicyResponse, UpdateRetentionPolicyRequest,
};
use crate::state::AppState;

/// Retrieves the configured PostgreSQL retention policy for an `Organization` (`Admin` only).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/retention",
    tag = "organizations",
    params(
        ("org" = String, Path, description = "Organization slug or UUID")
    ),
    responses(
        (status = 200, description = "Current organization retention policy", body = RetentionPolicyResponse),
        (status = 401, description = "Not authenticated", body = ApiErrorBody),
        (status = 403, description = "Requires Admin role", body = ApiErrorBody),
        (status = 404, description = "Organization not found", body = ApiErrorBody),
    )
)]
pub async fn get_retention_policy(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
) -> ApiResult<Json<RetentionPolicyResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;
    let policy = fetch_policy(&state.pool, org.id).await?;
    Ok(Json(policy))
}

/// Updates the configured PostgreSQL retention policy for an `Organization` (`Admin` only, audited).
#[utoipa::path(
    put,
    path = "/api/v1/organizations/{org}/retention",
    tag = "organizations",
    params(
        ("org" = String, Path, description = "Organization slug or UUID")
    ),
    request_body = UpdateRetentionPolicyRequest,
    responses(
        (status = 200, description = "Updated organization retention policy", body = RetentionPolicyResponse),
        (status = 400, description = "Invalid retention days (must be 1..=3650)", body = ApiErrorBody),
        (status = 401, description = "Not authenticated", body = ApiErrorBody),
        (status = 403, description = "Requires Admin role", body = ApiErrorBody),
        (status = 404, description = "Organization not found", body = ApiErrorBody),
    )
)]
pub async fn update_retention_policy(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Json(payload): Json<UpdateRetentionPolicyRequest>,
) -> ApiResult<Json<RetentionPolicyResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let updated = save_policy(&state.pool, org.id, &payload).await?;

    let target_id = org.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "organization.retention_policy.updated",
            target_type: "organization",
            target_id: Some(&target_id),
            metadata: json!({
                "failed_payload_retention_days": updated.failed_payload_retention_days,
                "ephemeral_scan_retention_days": updated.ephemeral_scan_retention_days,
                "fixed_alert_retention_days": updated.fixed_alert_retention_days,
                "audit_log_retention_days": updated.audit_log_retention_days,
                "revoked_api_token_retention_days": updated.revoked_api_token_retention_days,
            }),
        },
    )
    .await;

    Ok(Json(updated))
}
