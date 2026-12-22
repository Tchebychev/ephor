//! Organization-scoped Security Gate management endpoints.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;
use sqlx::types::Json as SqlJson;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::db;
use crate::error::{ApiError, ApiErrorBody, ApiResult};
use crate::middleware::SessionUser;
use crate::rbac::{require_org_role, RbacRole};
use crate::security_gate::{
    normalize_security_gate_name, validate_security_gate_conditions,
    validate_security_gate_expression, SecurityGateCondition, SecurityGateConditionLogic,
    SecurityGateExpression, SecurityGateResponse,
};
use crate::state::AppState;

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateSecurityGateRequest {
    /// Human-readable name unique within the organization.
    pub name: String,
    /// Legacy flat condition list. Use `expression` for mixed AND/OR groups.
    #[serde(default)]
    pub conditions: Option<Vec<SecurityGateCondition>>,
    /// Legacy operator for `conditions`; defaults to `or`.
    #[serde(default)]
    pub condition_logic: Option<SecurityGateConditionLogic>,
    /// Nested Boolean expression; condition leaves are predicates for violations.
    #[serde(default)]
    pub expression: Option<SecurityGateExpression>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateSecurityGateRequest {
    /// Replacement human-readable name.
    pub name: String,
    /// Replacement legacy flat condition list. Use `expression` for mixed AND/OR groups.
    #[serde(default)]
    pub conditions: Option<Vec<SecurityGateCondition>>,
    /// Updated legacy operator; omitted preserves the Gate's current root operator.
    #[serde(default)]
    pub condition_logic: Option<SecurityGateConditionLogic>,
    /// Replacement nested Boolean expression; condition leaves are predicates for violations.
    #[serde(default)]
    pub expression: Option<SecurityGateExpression>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetDefaultSecurityGateRequest {
    /// Security Gate that becomes the organization's default.
    pub gate_id: Uuid,
}

#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct SetDefaultSecurityGateResponse {
    /// ID of the organization's new default Security Gate.
    pub default_security_gate_id: Uuid,
}

#[derive(Debug, sqlx::FromRow)]
struct SecurityGateRow {
    id: Uuid,
    organization_id: Uuid,
    name: String,
    expression: SqlJson<SecurityGateExpression>,
    is_default: bool,
    project_assignments: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<SecurityGateRow> for SecurityGateResponse {
    fn from(row: SecurityGateRow) -> Self {
        let expression = row.expression.0;
        let (conditions, condition_logic) = expression.legacy_projection();
        Self {
            id: row.id,
            organization_id: row.organization_id,
            name: row.name,
            conditions,
            condition_logic,
            expression,
            is_default: row.is_default,
            project_assignments: row.project_assignments,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

async fn get_security_gate(
    pool: &sqlx::PgPool,
    organization_id: Uuid,
    gate_id: Uuid,
) -> ApiResult<SecurityGateResponse> {
    let row: Option<SecurityGateRow> = sqlx::query_as(
        "SELECT sg.id, sg.organization_id, sg.name, sg.expression,
                o.default_security_gate_id = sg.id AS is_default,
                (SELECT COUNT(*) FROM projects p WHERE p.security_gate_id = sg.id) AS project_assignments,
                sg.created_at, sg.updated_at
         FROM security_gates sg
         JOIN organizations o ON o.id = sg.organization_id
         WHERE sg.organization_id = $1 AND sg.id = $2",
    )
    .bind(organization_id)
    .bind(gate_id)
    .fetch_optional(pool)
    .await?;

    row.map(Into::into)
        .ok_or_else(|| ApiError::not_found("Security Gate not found in this organization"))
}

/// Lists Security Gates visible to an organization `SecurityLead` or `Admin`.
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/security-gates",
    tag = "security-gates",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    responses(
        (status = 200, description = "Organization Security Gates", body = [SecurityGateResponse]),
        (status = 403, description = "Requires organization SecurityLead role", body = ApiErrorBody),
    )
)]
pub async fn list_security_gates(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
) -> ApiResult<Json<Vec<SecurityGateResponse>>> {
    let organization = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(
        &state.pool,
        session.user.id,
        organization.id,
        RbacRole::SecurityLead,
    )
    .await?;

    let rows: Vec<SecurityGateRow> = sqlx::query_as(
        "SELECT sg.id, sg.organization_id, sg.name, sg.expression,
                o.default_security_gate_id = sg.id AS is_default,
                (SELECT COUNT(*) FROM projects p WHERE p.security_gate_id = sg.id) AS project_assignments,
                sg.created_at, sg.updated_at
         FROM security_gates sg
         JOIN organizations o ON o.id = sg.organization_id
         WHERE sg.organization_id = $1
         ORDER BY is_default DESC, lower(sg.name) ASC",
    )
    .bind(organization.id)
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(rows.into_iter().map(Into::into).collect()))
}

/// Creates a named Security Gate (`Admin` only).
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/security-gates",
    tag = "security-gates",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    request_body = CreateSecurityGateRequest,
    responses(
        (status = 201, description = "Security Gate created", body = SecurityGateResponse),
        (status = 400, description = "Invalid name or conditions", body = ApiErrorBody),
        (status = 403, description = "Requires organization Admin role", body = ApiErrorBody),
        (status = 409, description = "A Security Gate with this name already exists", body = ApiErrorBody),
    )
)]
pub async fn create_security_gate(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Json(payload): Json<CreateSecurityGateRequest>,
) -> ApiResult<(StatusCode, Json<SecurityGateResponse>)> {
    let organization = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(
        &state.pool,
        session.user.id,
        organization.id,
        RbacRole::Admin,
    )
    .await?;

    let name = normalize_security_gate_name(&payload.name)?;
    let expression = match (payload.expression, payload.conditions) {
        (Some(expression), None) => {
            if payload.condition_logic.is_some() {
                return Err(ApiError::bad_request(
                    "Provide either expression or legacy conditions, not both",
                ));
            }
            validate_security_gate_expression(&expression)?;
            expression
        }
        (None, Some(conditions)) => {
            validate_security_gate_conditions(&conditions)?;
            SecurityGateExpression::from_flat(
                payload.condition_logic.unwrap_or_default(),
                &conditions,
            )
        }
        (Some(_), Some(_)) => {
            return Err(ApiError::bad_request(
                "Provide either expression or legacy conditions, not both",
            ));
        }
        (None, None) => {
            return Err(ApiError::bad_request(
                "Security Gate requires an expression or legacy conditions",
            ));
        }
    };
    let (conditions, condition_logic) = expression.legacy_projection();
    let gate_id: Uuid = sqlx::query_scalar(
        "INSERT INTO security_gates
            (organization_id, name, conditions, condition_logic, expression)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id",
    )
    .bind(organization.id)
    .bind(&name)
    .bind(SqlJson(conditions.clone()))
    .bind(condition_logic)
    .bind(SqlJson(expression.clone()))
    .fetch_one(&state.pool)
    .await?;

    let target_id = gate_id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: organization.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "security_gate.created",
            target_type: "security_gate",
            target_id: Some(&target_id),
            metadata: json!({
                "name": name,
                "conditions": conditions,
                "condition_logic": condition_logic.as_str(),
                "expression": expression,
            }),
        },
    )
    .await;

    let response = get_security_gate(&state.pool, organization.id, gate_id).await?;
    Ok((StatusCode::CREATED, Json(response)))
}

fn resolve_updated_expression(
    current_expression: &SecurityGateExpression,
    expression: Option<SecurityGateExpression>,
    conditions: Option<Vec<SecurityGateCondition>>,
    condition_logic: Option<SecurityGateConditionLogic>,
) -> ApiResult<SecurityGateExpression> {
    match (expression, conditions) {
        (Some(expression), None) => {
            if condition_logic.is_some() {
                return Err(ApiError::bad_request(
                    "Provide either expression or legacy conditions, not both",
                ));
            }
            validate_security_gate_expression(&expression)?;
            Ok(expression)
        }
        (None, Some(conditions)) => {
            if !current_expression.is_flat() {
                return Err(ApiError::conflict(
                    "Nested Security Gates must be updated with the expression field",
                ));
            }
            validate_security_gate_conditions(&conditions)?;
            Ok(SecurityGateExpression::from_flat(
                condition_logic.unwrap_or(current_expression.operator),
                &conditions,
            ))
        }
        (Some(_), Some(_)) => Err(ApiError::bad_request(
            "Provide either expression or legacy conditions, not both",
        )),
        (None, None) => Err(ApiError::bad_request(
            "Security Gate update requires an expression or legacy conditions",
        )),
    }
}

/// Replaces a Security Gate's name and conditions (`Admin` only).
#[utoipa::path(
    put,
    path = "/api/v1/organizations/{org}/security-gates/{gate_id}",
    tag = "security-gates",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("gate_id" = Uuid, Path, description = "Security Gate ID"),
    ),
    request_body = UpdateSecurityGateRequest,
    responses(
        (status = 200, description = "Security Gate updated", body = SecurityGateResponse),
        (status = 400, description = "Invalid name or conditions", body = ApiErrorBody),
        (status = 403, description = "Requires organization Admin role", body = ApiErrorBody),
        (status = 404, description = "Security Gate not found", body = ApiErrorBody),
        (status = 409, description = "Name conflict or a nested Gate was updated without its expression", body = ApiErrorBody),
    )
)]
pub async fn update_security_gate(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, gate_id)): Path<(String, Uuid)>,
    Json(payload): Json<UpdateSecurityGateRequest>,
) -> ApiResult<Json<SecurityGateResponse>> {
    let organization = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(
        &state.pool,
        session.user.id,
        organization.id,
        RbacRole::Admin,
    )
    .await?;

    let name = normalize_security_gate_name(&payload.name)?;
    let existing: Option<SqlJson<SecurityGateExpression>> = sqlx::query_scalar(
        "SELECT expression
         FROM security_gates
         WHERE organization_id = $1 AND id = $2",
    )
    .bind(organization.id)
    .bind(gate_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some(existing) = existing else {
        return Err(ApiError::not_found(
            "Security Gate not found in this organization",
        ));
    };
    let current_expression = existing.0;
    let expression = resolve_updated_expression(
        &current_expression,
        payload.expression,
        payload.conditions,
        payload.condition_logic,
    )?;
    let (conditions, condition_logic) = expression.legacy_projection();
    let updated = sqlx::query(
        "UPDATE security_gates
         SET name = $3,
             conditions = $4,
             condition_logic = $5,
             expression = $6,
             updated_at = now()
         WHERE organization_id = $1 AND id = $2",
    )
    .bind(organization.id)
    .bind(gate_id)
    .bind(&name)
    .bind(SqlJson(conditions.clone()))
    .bind(condition_logic)
    .bind(SqlJson(expression.clone()))
    .execute(&state.pool)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(ApiError::not_found(
            "Security Gate not found in this organization",
        ));
    }

    let gate = get_security_gate(&state.pool, organization.id, gate_id).await?;
    let target_id = gate_id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: organization.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "security_gate.updated",
            target_type: "security_gate",
            target_id: Some(&target_id),
            metadata: json!({
                "name": name,
                "conditions": conditions,
                "condition_logic": condition_logic.as_str(),
                "expression": expression,
            }),
        },
    )
    .await;

    Ok(Json(gate))
}

/// Deletes an unused Security Gate (`Admin` only).
#[utoipa::path(
    delete,
    path = "/api/v1/organizations/{org}/security-gates/{gate_id}",
    tag = "security-gates",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("gate_id" = Uuid, Path, description = "Security Gate ID"),
    ),
    responses(
        (status = 204, description = "Security Gate deleted"),
        (status = 403, description = "Requires organization Admin role", body = ApiErrorBody),
        (status = 404, description = "Security Gate not found", body = ApiErrorBody),
        (status = 409, description = "Security Gate is assigned as a default or project override", body = ApiErrorBody),
    )
)]
pub async fn delete_security_gate(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, gate_id)): Path<(String, Uuid)>,
) -> ApiResult<StatusCode> {
    let organization = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(
        &state.pool,
        session.user.id,
        organization.id,
        RbacRole::Admin,
    )
    .await?;

    let mut tx = state.pool.begin().await?;
    let gate: Option<(String, bool)> = sqlx::query_as(
        "SELECT sg.name, o.default_security_gate_id = sg.id
         FROM security_gates sg
         JOIN organizations o ON o.id = sg.organization_id
         WHERE sg.organization_id = $1 AND sg.id = $2
         FOR UPDATE OF sg",
    )
    .bind(organization.id)
    .bind(gate_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((gate_name, is_default)) = gate else {
        return Err(ApiError::not_found(
            "Security Gate not found in this organization",
        ));
    };

    let project_assignments: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM projects WHERE security_gate_id = $1")
            .bind(gate_id)
            .fetch_one(&mut *tx)
            .await?;
    if is_default || project_assignments > 0 {
        return Err(ApiError::conflict(
            "Security Gate is assigned as an organization default or project override; reassign it before deleting",
        ));
    }

    match sqlx::query(
        "DELETE FROM security_gates
         WHERE organization_id = $1 AND id = $2",
    )
    .bind(organization.id)
    .bind(gate_id)
    .execute(&mut *tx)
    .await
    {
        Ok(_) => {}
        Err(sqlx::Error::Database(error)) if error.is_foreign_key_violation() => {
            return Err(ApiError::conflict(
                "Security Gate became assigned before it could be deleted",
            ));
        }
        Err(error) => return Err(ApiError::from(error)),
    }
    tx.commit().await?;

    let target_id = gate_id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: organization.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "security_gate.deleted",
            target_type: "security_gate",
            target_id: Some(&target_id),
            metadata: json!({ "name": gate_name }),
        },
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

/// Changes the organization's default Security Gate (`Admin` only).
#[utoipa::path(
    put,
    path = "/api/v1/organizations/{org}/security-gates/default",
    tag = "security-gates",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    request_body = SetDefaultSecurityGateRequest,
    responses(
        (status = 200, description = "Default Security Gate updated", body = SetDefaultSecurityGateResponse),
        (status = 403, description = "Requires organization Admin role", body = ApiErrorBody),
        (status = 404, description = "Security Gate not found", body = ApiErrorBody),
    )
)]
pub async fn set_default_security_gate(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Json(payload): Json<SetDefaultSecurityGateRequest>,
) -> ApiResult<Json<SetDefaultSecurityGateResponse>> {
    let organization = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(
        &state.pool,
        session.user.id,
        organization.id,
        RbacRole::Admin,
    )
    .await?;

    let updated: Option<Uuid> = sqlx::query_scalar(
        "UPDATE organizations o
         SET default_security_gate_id = sg.id, updated_at = now()
         FROM security_gates sg
         WHERE o.id = $1 AND sg.organization_id = o.id AND sg.id = $2
         RETURNING o.default_security_gate_id",
    )
    .bind(organization.id)
    .bind(payload.gate_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some(default_security_gate_id) = updated else {
        return Err(ApiError::not_found(
            "Security Gate not found in this organization",
        ));
    };

    let target_id = organization.id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: organization.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "organization.security_gate_default_updated",
            target_type: "organization",
            target_id: Some(&target_id),
            metadata: json!({
                "previous_security_gate_id": organization.default_security_gate_id,
                "default_security_gate_id": default_security_gate_id,
            }),
        },
    )
    .await;

    Ok(Json(SetDefaultSecurityGateResponse {
        default_security_gate_id,
    }))
}
