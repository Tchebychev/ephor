//! Admin HTTP routes for Standard Webhooks v1.0.0 configuration, testing, deliveries, and DLQ replay.

use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;
use sqlx::{PgPool, Postgres, QueryBuilder};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::crypto::{self, KeyRing};
use crate::db;
use crate::error::{ApiError, ApiErrorBody, ApiResult};
use crate::middleware::SessionUser;
use crate::rbac::{require_org_role, QualityGateSeverity, RbacRole};
use crate::state::AppState;
use crate::webhooks::delivery::{self, WebhookDeliveryDbRow};
use crate::webhooks::signing::{decode_signing_secret, generate_signing_secret};
use crate::webhooks::{
    CreatedOutboundWebhookResponse, OutboundWebhookResponse, UpdatedOutboundWebhookResponse,
    WebhookDeliveryListResponse, WebhookDeliveryResponse, WebhookDeliveryStatus, WebhookEventType,
    WEBHOOK_SECRET_PURPOSE,
};

const MAX_WEBHOOK_NAME_LEN: usize = 120;
const MAX_TARGET_URL_LEN: usize = 2048;
const DEFAULT_DELIVERIES_LIMIT: i64 = 50;
const MAX_DELIVERIES_LIMIT: i64 = 200;

/// Query parameters for `GET /api/v1/organizations/{org}/webhooks`.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
pub struct ListWebhooksQuery {
    /// Optional project slug or UUID filter.
    #[serde(default)]
    pub project: Option<String>,
}

/// Request body for `POST /api/v1/organizations/{org}/webhooks`.
#[derive(Clone, Deserialize, ToSchema)]
pub struct CreateOutboundWebhookRequest {
    /// Human-readable webhook display name.
    pub name: String,
    /// Destination HTTPS (or allowlisted HTTP) URL validated against the server's SSRF guard.
    pub target_url: String,
    /// Optional project slug or UUID to restrict delivery scope (`None` = organization-wide).
    #[serde(default)]
    pub project_slug: Option<String>,
    /// Subscribed V1 event types (at least one required).
    pub subscribed_events: Vec<WebhookEventType>,
    /// Optional minimum severity filter applied to `alert.opened` notifications.
    #[serde(default)]
    pub min_severity: Option<QualityGateSeverity>,
    /// Optional custom Standard Webhooks signing secret (`whsec_<base64>`); auto-generated when omitted.
    #[serde(default)]
    pub signing_secret: Option<String>,
    /// Whether the webhook starts enabled (defaults to `true`).
    #[serde(default)]
    pub enabled: Option<bool>,
}

impl fmt::Debug for CreateOutboundWebhookRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateOutboundWebhookRequest")
            .field("name", &self.name)
            .field("target_url", &self.target_url)
            .field("project_slug", &self.project_slug)
            .field("subscribed_events", &self.subscribed_events)
            .field("min_severity", &self.min_severity)
            .field(
                "signing_secret",
                &self.signing_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// Request body for `PUT /api/v1/organizations/{org}/webhooks/{id}`.
#[derive(Clone, Deserialize, ToSchema)]
pub struct UpdateOutboundWebhookRequest {
    /// Human-readable webhook display name.
    pub name: String,
    /// Destination URL re-validated against the server's SSRF guard.
    pub target_url: String,
    /// Optional project slug or UUID (`None` = organization-wide).
    #[serde(default)]
    pub project_slug: Option<String>,
    /// Subscribed V1 event types (at least one required).
    pub subscribed_events: Vec<WebhookEventType>,
    /// Optional minimum severity filter applied to `alert.opened` notifications.
    #[serde(default)]
    pub min_severity: Option<QualityGateSeverity>,
    /// Whether automatic delivery is active.
    pub enabled: bool,
    /// Optional replacement Standard Webhooks signing secret (`whsec_<base64>`).
    #[serde(default)]
    pub signing_secret: Option<String>,
    /// Set to `true` to auto-generate and rotate to a fresh `whsec_` signing secret.
    #[serde(default)]
    pub rotate_secret: Option<bool>,
}

impl fmt::Debug for UpdateOutboundWebhookRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateOutboundWebhookRequest")
            .field("name", &self.name)
            .field("target_url", &self.target_url)
            .field("project_slug", &self.project_slug)
            .field("subscribed_events", &self.subscribed_events)
            .field("min_severity", &self.min_severity)
            .field("enabled", &self.enabled)
            .field(
                "signing_secret",
                &self.signing_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("rotate_secret", &self.rotate_secret)
            .finish()
    }
}

/// Query parameters for `GET /api/v1/organizations/{org}/webhooks/{id}/deliveries`.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
pub struct ListWebhookDeliveriesQuery {
    /// Optional delivery status filter (`pending`, `delivered`, or `dead_letter`).
    #[serde(default)]
    pub status: Option<String>,
    /// Page size (`1..=200`, default `50`).
    #[serde(default)]
    pub limit: Option<i64>,
    /// Pagination offset (default `0`).
    #[serde(default)]
    pub offset: Option<i64>,
}

#[derive(Debug, sqlx::FromRow)]
struct DeliveryStatusCountsRow {
    pending: i64,
    delivered: i64,
    dead_letter: i64,
}

#[derive(Debug, sqlx::FromRow)]
struct OutboundWebhookRow {
    id: Uuid,
    organization_id: Uuid,
    project_id: Option<Uuid>,
    project_slug: Option<String>,
    name: String,
    target_url: String,
    subscribed_events: Vec<String>,
    min_severity: Option<String>,
    enabled: bool,
    pending_deliveries: i64,
    dead_letter_deliveries: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl OutboundWebhookRow {
    fn into_response(self) -> ApiResult<OutboundWebhookResponse> {
        let mut events = Vec::with_capacity(self.subscribed_events.len());
        for raw in self.subscribed_events {
            events.push(WebhookEventType::from_str(&raw).map_err(ApiError::internal)?);
        }
        let min_severity = self
            .min_severity
            .as_deref()
            .map(|s| QualityGateSeverity::from_str(s).map_err(ApiError::internal))
            .transpose()?;

        Ok(OutboundWebhookResponse {
            id: self.id,
            organization_id: self.organization_id,
            project_id: self.project_id,
            project_slug: self.project_slug,
            name: self.name,
            target_url: self.target_url,
            subscribed_events: events,
            min_severity,
            enabled: self.enabled,
            pending_deliveries: self.pending_deliveries,
            dead_letter_deliveries: self.dead_letter_deliveries,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

/// Lists configured outbound webhooks for an `Organization` (`Admin` only).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/webhooks",
    tag = "webhooks",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ListWebhooksQuery
    ),
    responses(
        (status = 200, description = "Configured outbound webhooks with delivery counters", body = [OutboundWebhookResponse]),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Requires organization Admin role", body = ApiErrorBody),
        (status = 404, description = "Organization or project not found", body = ApiErrorBody),
    )
)]
pub async fn list_webhooks(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Query(query): Query<ListWebhooksQuery>,
) -> ApiResult<Json<Vec<OutboundWebhookResponse>>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let project_filter = match query
        .project
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(project_ref) => Some(resolve_org_project(&state.pool, org.id, project_ref).await?),
        None => None,
    };

    let rows: Vec<OutboundWebhookRow> = if let Some((project_id, _)) = project_filter {
        sqlx::query_as(
            "SELECT w.id,
                    w.organization_id,
                    w.project_id,
                    p.slug AS project_slug,
                    w.name,
                    w.target_url,
                    w.subscribed_events,
                    w.min_severity,
                    w.enabled,
                    COALESCE(d.pending_count, 0) AS pending_deliveries,
                    COALESCE(d.dead_letter_count, 0) AS dead_letter_deliveries,
                    w.created_at,
                    w.updated_at
             FROM outbound_webhooks w
             LEFT JOIN projects p ON p.id = w.project_id
             LEFT JOIN (
                 SELECT webhook_id,
                        COUNT(*) FILTER (WHERE status = 'pending') AS pending_count,
                        COUNT(*) FILTER (WHERE status = 'dead_letter') AS dead_letter_count
                 FROM webhook_deliveries
                 GROUP BY webhook_id
             ) d ON d.webhook_id = w.id
             WHERE w.organization_id = $1 AND w.project_id = $2
             ORDER BY w.created_at DESC, w.id DESC",
        )
        .bind(org.id)
        .bind(project_id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as(
            "SELECT w.id,
                    w.organization_id,
                    w.project_id,
                    p.slug AS project_slug,
                    w.name,
                    w.target_url,
                    w.subscribed_events,
                    w.min_severity,
                    w.enabled,
                    COALESCE(d.pending_count, 0) AS pending_deliveries,
                    COALESCE(d.dead_letter_count, 0) AS dead_letter_deliveries,
                    w.created_at,
                    w.updated_at
             FROM outbound_webhooks w
             LEFT JOIN projects p ON p.id = w.project_id
             LEFT JOIN (
                 SELECT webhook_id,
                        COUNT(*) FILTER (WHERE status = 'pending') AS pending_count,
                        COUNT(*) FILTER (WHERE status = 'dead_letter') AS dead_letter_count
                 FROM webhook_deliveries
                 GROUP BY webhook_id
             ) d ON d.webhook_id = w.id
             WHERE w.organization_id = $1
             ORDER BY w.created_at DESC, w.id DESC",
        )
        .bind(org.id)
        .fetch_all(&state.pool)
        .await?
    };

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row.into_response()?);
    }
    Ok(Json(out))
}

/// Retrieves a single outbound webhook by ID (`Admin` only).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/webhooks/{id}",
    tag = "webhooks",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "Outbound webhook UUID"),
    ),
    responses(
        (status = 200, description = "Outbound webhook metadata", body = OutboundWebhookResponse),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Requires organization Admin role", body = ApiErrorBody),
        (status = 404, description = "Organization or webhook not found", body = ApiErrorBody),
    )
)]
pub async fn get_webhook(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, webhook_id)): Path<(String, Uuid)>,
) -> ApiResult<Json<OutboundWebhookResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;
    let webhook = fetch_webhook_response(&state.pool, org.id, webhook_id).await?;
    Ok(Json(webhook))
}

/// Creates a new Standard Webhooks v1.0.0 outbound webhook (`Admin` only), encrypting its
/// `whsec_` signing secret with rotatable AEAD (`AES-256-GCM`) and returning it once.
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/webhooks",
    tag = "webhooks",
    params(("org" = String, Path, description = "Organization slug or UUID")),
    request_body = CreateOutboundWebhookRequest,
    responses(
        (status = 201, description = "Outbound webhook created (signing_secret shown once)", body = CreatedOutboundWebhookResponse),
        (status = 400, description = "Invalid webhook fields or target URL blocked by SSRF guard", body = ApiErrorBody),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Requires organization Admin role or CSRF failure", body = ApiErrorBody),
        (status = 404, description = "Organization or project not found", body = ApiErrorBody),
        (status = 503, description = "AEAD encryption keyring is not configured", body = ApiErrorBody),
    )
)]
#[allow(clippy::too_many_lines)]
pub async fn create_webhook(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path(org_ref): Path<String>,
    Json(payload): Json<CreateOutboundWebhookRequest>,
) -> ApiResult<(StatusCode, Json<CreatedOutboundWebhookResponse>)> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let keyring = require_keyring(&state)?;
    let name = validate_name(&payload.name)?;
    let target_url = validate_target_url(&state, &payload.target_url)?;
    let events = normalize_events(&payload.subscribed_events)?;
    let project_id = match payload
        .project_slug
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(project_ref) => Some(
            resolve_org_project(&state.pool, org.id, project_ref)
                .await?
                .0,
        ),
        None => None,
    };
    let enabled = payload.enabled.unwrap_or(true);

    let raw_secret = match payload
        .signing_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(custom) => {
            decode_signing_secret(custom).map_err(|err| ApiError::bad_request(err.to_string()))?;
            custom.to_string()
        }
        None => generate_signing_secret().to_string(),
    };

    let signing_secret_id = crypto::store_encrypted_secret(
        &state.pool,
        keyring,
        org.id,
        WEBHOOK_SECRET_PURPOSE,
        raw_secret.as_bytes(),
    )
    .await?;

    let event_strings: Vec<String> = events.iter().map(|e| e.as_str().to_string()).collect();
    let min_severity_str = payload.min_severity.map(|s| s.as_str().to_string());

    let insert_result: Result<Uuid, sqlx::Error> = async {
        let mut tx = state.pool.begin().await?;
        let webhook_id: Uuid = sqlx::query_scalar(
            "INSERT INTO outbound_webhooks
                (organization_id, project_id, name, target_url, signing_secret_id,
                 subscribed_events, min_severity, enabled)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             RETURNING id",
        )
        .bind(org.id)
        .bind(project_id)
        .bind(&name)
        .bind(&target_url)
        .bind(signing_secret_id)
        .bind(&event_strings)
        .bind(&min_severity_str)
        .bind(enabled)
        .fetch_one(&mut *tx)
        .await?;

        let target_id = webhook_id.to_string();
        audit::record_event_tx(
            &mut tx,
            AuditEvent {
                organization_id: org.id,
                actor_user_id: Some(session.user.id),
                actor_label: &session.user.email,
                action: "webhook.created",
                target_type: "outbound_webhook",
                target_id: Some(&target_id),
                metadata: json!({
                    "name": name,
                    "target_url": target_url,
                    "project_id": project_id,
                    "subscribed_events": event_strings,
                    "min_severity": min_severity_str,
                    "enabled": enabled,
                }),
            },
        )
        .await?;

        tx.commit().await?;
        Ok(webhook_id)
    }
    .await;

    let webhook_id = match insert_result {
        Ok(id) => id,
        Err(err) => {
            let _ = crypto::delete_encrypted_secret(
                &state.pool,
                org.id,
                WEBHOOK_SECRET_PURPOSE,
                signing_secret_id,
            )
            .await;
            return Err(ApiError::from(err));
        }
    };

    let webhook = fetch_webhook_response(&state.pool, org.id, webhook_id).await?;
    Ok((
        StatusCode::CREATED,
        Json(CreatedOutboundWebhookResponse {
            webhook,
            signing_secret: raw_secret,
        }),
    ))
}

/// Updates an existing outbound webhook configuration (`Admin` only), with optional secret rotation.
#[utoipa::path(
    put,
    path = "/api/v1/organizations/{org}/webhooks/{id}",
    tag = "webhooks",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "Outbound webhook UUID"),
    ),
    request_body = UpdateOutboundWebhookRequest,
    responses(
        (status = 200, description = "Outbound webhook updated", body = UpdatedOutboundWebhookResponse),
        (status = 400, description = "Invalid webhook fields or target URL blocked by SSRF guard", body = ApiErrorBody),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Requires organization Admin role or CSRF failure", body = ApiErrorBody),
        (status = 404, description = "Organization, project, or webhook not found", body = ApiErrorBody),
        (status = 503, description = "AEAD encryption keyring is not configured for secret rotation", body = ApiErrorBody),
    )
)]
#[allow(clippy::too_many_lines)]
pub async fn update_webhook(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, webhook_id)): Path<(String, Uuid)>,
    Json(payload): Json<UpdateOutboundWebhookRequest>,
) -> ApiResult<Json<UpdatedOutboundWebhookResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let existing_secret_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT signing_secret_id
         FROM outbound_webhooks
         WHERE id = $1 AND organization_id = $2",
    )
    .bind(webhook_id)
    .bind(org.id)
    .fetch_optional(&state.pool)
    .await?;

    let Some(signing_secret_id) = existing_secret_id else {
        return Err(ApiError::not_found(format!(
            "outbound webhook '{webhook_id}' not found"
        )));
    };

    let name = validate_name(&payload.name)?;
    let target_url = validate_target_url(&state, &payload.target_url)?;
    let events = normalize_events(&payload.subscribed_events)?;
    let project_id = match payload
        .project_slug
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(project_ref) => Some(
            resolve_org_project(&state.pool, org.id, project_ref)
                .await?
                .0,
        ),
        None => None,
    };

    let rotated_secret = match payload
        .signing_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(custom) => {
            decode_signing_secret(custom).map_err(|err| ApiError::bad_request(err.to_string()))?;
            let keyring = require_keyring(&state)?;
            crypto::update_encrypted_secret(
                &state.pool,
                keyring,
                org.id,
                WEBHOOK_SECRET_PURPOSE,
                signing_secret_id,
                custom.as_bytes(),
            )
            .await?;
            Some(custom.to_string())
        }
        None if payload.rotate_secret.unwrap_or(false) => {
            let keyring = require_keyring(&state)?;
            let generated = generate_signing_secret().to_string();
            crypto::update_encrypted_secret(
                &state.pool,
                keyring,
                org.id,
                WEBHOOK_SECRET_PURPOSE,
                signing_secret_id,
                generated.as_bytes(),
            )
            .await?;
            Some(generated)
        }
        None => None,
    };

    let event_strings: Vec<String> = events.iter().map(|e| e.as_str().to_string()).collect();
    let min_severity_str = payload.min_severity.map(|s| s.as_str().to_string());

    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "UPDATE outbound_webhooks
         SET project_id = $3,
             name = $4,
             target_url = $5,
             subscribed_events = $6,
             min_severity = $7,
             enabled = $8,
             updated_at = now()
         WHERE id = $1 AND organization_id = $2",
    )
    .bind(webhook_id)
    .bind(org.id)
    .bind(project_id)
    .bind(&name)
    .bind(&target_url)
    .bind(&event_strings)
    .bind(&min_severity_str)
    .bind(payload.enabled)
    .execute(&mut *tx)
    .await?;

    let target_id = webhook_id.to_string();
    audit::record_event_tx(
        &mut tx,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "webhook.updated",
            target_type: "outbound_webhook",
            target_id: Some(&target_id),
            metadata: json!({
                "name": name,
                "target_url": target_url,
                "project_id": project_id,
                "subscribed_events": event_strings,
                "min_severity": min_severity_str,
                "enabled": payload.enabled,
                "secret_rotated": rotated_secret.is_some(),
            }),
        },
    )
    .await?;

    tx.commit().await?;

    let webhook = fetch_webhook_response(&state.pool, org.id, webhook_id).await?;
    Ok(Json(UpdatedOutboundWebhookResponse {
        webhook,
        signing_secret: rotated_secret,
    }))
}

/// Deletes an outbound webhook, its delivery history, and its encrypted signing secret (`Admin` only).
#[utoipa::path(
    delete,
    path = "/api/v1/organizations/{org}/webhooks/{id}",
    tag = "webhooks",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "Outbound webhook UUID"),
    ),
    responses(
        (status = 204, description = "Outbound webhook deleted"),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Requires organization Admin role or CSRF failure", body = ApiErrorBody),
        (status = 404, description = "Organization or webhook not found", body = ApiErrorBody),
    )
)]
pub async fn delete_webhook(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, webhook_id)): Path<(String, Uuid)>,
) -> ApiResult<StatusCode> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let mut tx = state.pool.begin().await?;
    let deleted: Option<(Uuid, String, String)> = sqlx::query_as(
        "DELETE FROM outbound_webhooks
         WHERE id = $1 AND organization_id = $2
         RETURNING signing_secret_id, name, target_url",
    )
    .bind(webhook_id)
    .bind(org.id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some((signing_secret_id, name, target_url)) = deleted else {
        return Err(ApiError::not_found(format!(
            "outbound webhook '{webhook_id}' not found"
        )));
    };

    sqlx::query(
        "DELETE FROM encrypted_secrets
         WHERE id = $1 AND organization_id = $2 AND purpose = $3",
    )
    .bind(signing_secret_id)
    .bind(org.id)
    .bind(WEBHOOK_SECRET_PURPOSE)
    .execute(&mut *tx)
    .await?;

    let target_id = webhook_id.to_string();
    audit::record_event_tx(
        &mut tx,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "webhook.deleted",
            target_type: "outbound_webhook",
            target_id: Some(&target_id),
            metadata: json!({
                "name": name,
                "target_url": target_url,
            }),
        },
    )
    .await?;

    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Immediately dispatches a signed Standard Webhooks v1.0.0 `webhook.test` delivery (`Admin` only).
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/webhooks/{id}/test",
    tag = "webhooks",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "Outbound webhook UUID"),
    ),
    responses(
        (status = 200, description = "Test delivery attempted and recorded", body = WebhookDeliveryResponse),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Requires organization Admin role or CSRF failure", body = ApiErrorBody),
        (status = 404, description = "Organization or webhook not found", body = ApiErrorBody),
        (status = 503, description = "AEAD encryption keyring is not configured", body = ApiErrorBody),
    )
)]
pub async fn test_webhook(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, webhook_id)): Path<(String, Uuid)>,
) -> ApiResult<Json<WebhookDeliveryResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;
    let keyring = require_keyring(&state)?;

    let delivery = delivery::deliver_test_webhook(
        &state.pool,
        keyring,
        &state.webhook_http_client,
        &org,
        webhook_id,
    )
    .await?;

    let target_id = webhook_id.to_string();
    audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "webhook.tested",
            target_type: "outbound_webhook",
            target_id: Some(&target_id),
            metadata: json!({
                "delivery_id": delivery.id,
                "status": delivery.status.as_str(),
                "last_http_status": delivery.last_http_status,
            }),
        },
    )
    .await?;

    Ok(Json(delivery))
}

/// Lists delivery history and dead-letter entries for an outbound webhook (`Admin` only).
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/webhooks/{id}/deliveries",
    tag = "webhooks",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "Outbound webhook UUID"),
        ListWebhookDeliveriesQuery
    ),
    responses(
        (status = 200, description = "Paginated delivery history and status counters", body = WebhookDeliveryListResponse),
        (status = 400, description = "Invalid delivery status filter", body = ApiErrorBody),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Requires organization Admin role", body = ApiErrorBody),
        (status = 404, description = "Organization or webhook not found", body = ApiErrorBody),
    )
)]
pub async fn list_webhook_deliveries(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, webhook_id)): Path<(String, Uuid)>,
    Query(query): Query<ListWebhookDeliveriesQuery>,
) -> ApiResult<Json<WebhookDeliveryListResponse>> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM outbound_webhooks
            WHERE id = $1 AND organization_id = $2
        )",
    )
    .bind(webhook_id)
    .bind(org.id)
    .fetch_one(&state.pool)
    .await?;
    if !exists {
        return Err(ApiError::not_found(format!(
            "outbound webhook '{webhook_id}' not found"
        )));
    }

    let status_filter = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| WebhookDeliveryStatus::from_str(s).map_err(ApiError::bad_request))
        .transpose()?;

    let limit = query
        .limit
        .unwrap_or(DEFAULT_DELIVERIES_LIMIT)
        .clamp(1, MAX_DELIVERIES_LIMIT);
    let offset = query.offset.unwrap_or(0).max(0);

    let counts: DeliveryStatusCountsRow = sqlx::query_as(
        "SELECT
            COUNT(*) FILTER (WHERE status = 'pending') AS pending,
            COUNT(*) FILTER (WHERE status = 'delivered') AS delivered,
            COUNT(*) FILTER (WHERE status = 'dead_letter') AS dead_letter
         FROM webhook_deliveries
         WHERE webhook_id = $1",
    )
    .bind(webhook_id)
    .fetch_one(&state.pool)
    .await?;

    let total = match status_filter {
        Some(WebhookDeliveryStatus::Pending) => counts.pending,
        Some(WebhookDeliveryStatus::Delivered) => counts.delivered,
        Some(WebhookDeliveryStatus::DeadLetter) => counts.dead_letter,
        None => counts.pending + counts.delivered + counts.dead_letter,
    };

    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
        "SELECT id, webhook_id, event_type, payload_json, status, attempt_count, max_attempts,
                last_http_status, last_error, next_retry_at, delivered_at, created_at
         FROM webhook_deliveries
         WHERE webhook_id = ",
    );
    qb.push_bind(webhook_id);
    if let Some(st) = status_filter {
        qb.push(" AND status = ");
        qb.push_bind(st.as_str());
    }
    qb.push(" ORDER BY created_at DESC, id DESC LIMIT ");
    qb.push_bind(limit);
    qb.push(" OFFSET ");
    qb.push_bind(offset);

    let rows: Vec<WebhookDeliveryDbRow> = qb.build_query_as().fetch_all(&state.pool).await?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        items.push(row.into_response()?);
    }

    Ok(Json(WebhookDeliveryListResponse {
        items,
        total,
        pending_count: counts.pending,
        delivered_count: counts.delivered,
        dead_letter_count: counts.dead_letter,
    }))
}

/// Manually replays a `dead_letter` (or completed) webhook delivery via the PostgreSQL worker
/// (`Admin` only, recorded in `AuditLog`).
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org}/webhooks/{id}/deliveries/{delivery_id}/replay",
    tag = "webhooks",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("id" = Uuid, Path, description = "Outbound webhook UUID"),
        ("delivery_id" = String, Path, description = "Webhook delivery ID (msg_...)"),
    ),
    responses(
        (status = 202, description = "Delivery re-queued for asynchronous worker replay", body = WebhookDeliveryResponse),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Requires organization Admin role or CSRF failure", body = ApiErrorBody),
        (status = 404, description = "Organization, webhook, or delivery not found", body = ApiErrorBody),
        (status = 409, description = "Webhook is disabled or delivery is already pending", body = ApiErrorBody),
    )
)]
pub async fn replay_webhook_delivery(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, webhook_id, delivery_id)): Path<(String, Uuid, String)>,
) -> ApiResult<(StatusCode, Json<WebhookDeliveryResponse>)> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    require_org_role(&state.pool, session.user.id, org.id, RbacRole::Admin).await?;

    let delivery = delivery::replay_webhook_delivery(
        &state.pool,
        org.id,
        webhook_id,
        &delivery_id,
        session.user.id,
        &session.user.email,
    )
    .await?;

    Ok((StatusCode::ACCEPTED, Json(delivery)))
}

async fn fetch_webhook_response(
    pool: &PgPool,
    organization_id: Uuid,
    webhook_id: Uuid,
) -> ApiResult<OutboundWebhookResponse> {
    let row: Option<OutboundWebhookRow> = sqlx::query_as(
        "SELECT w.id,
                w.organization_id,
                w.project_id,
                p.slug AS project_slug,
                w.name,
                w.target_url,
                w.subscribed_events,
                w.min_severity,
                w.enabled,
                COALESCE(d.pending_count, 0) AS pending_deliveries,
                COALESCE(d.dead_letter_count, 0) AS dead_letter_deliveries,
                w.created_at,
                w.updated_at
         FROM outbound_webhooks w
         LEFT JOIN projects p ON p.id = w.project_id
         LEFT JOIN (
             SELECT webhook_id,
                    COUNT(*) FILTER (WHERE status = 'pending') AS pending_count,
                    COUNT(*) FILTER (WHERE status = 'dead_letter') AS dead_letter_count
             FROM webhook_deliveries
             GROUP BY webhook_id
         ) d ON d.webhook_id = w.id
         WHERE w.id = $1 AND w.organization_id = $2",
    )
    .bind(webhook_id)
    .bind(organization_id)
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        return Err(ApiError::not_found(format!(
            "outbound webhook '{webhook_id}' not found"
        )));
    };
    row.into_response()
}

async fn resolve_org_project(
    pool: &PgPool,
    organization_id: Uuid,
    project_ref: &str,
) -> ApiResult<(Uuid, String)> {
    let parsed_uuid = Uuid::parse_str(project_ref).ok();
    let row: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT id, slug
         FROM projects
         WHERE organization_id = $1
           AND (slug = $2 OR ($3::uuid IS NOT NULL AND id = $3))",
    )
    .bind(organization_id)
    .bind(project_ref)
    .bind(parsed_uuid)
    .fetch_optional(pool)
    .await?;

    row.ok_or_else(|| ApiError::not_found(format!("project '{project_ref}' not found")))
}

fn require_keyring(state: &AppState) -> ApiResult<&KeyRing> {
    state.keyring.as_deref().ok_or_else(|| {
        ApiError::service_unavailable(
            "EPHOR_ENCRYPTION_KEY (or EPHOR_ENCRYPTION_KEYS) must be configured to manage or sign outbound webhooks",
        )
    })
}

fn validate_name(raw: &str) -> ApiResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_WEBHOOK_NAME_LEN {
        return Err(ApiError::bad_request(format!(
            "webhook name must be 1..={MAX_WEBHOOK_NAME_LEN} characters"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_target_url(state: &AppState, raw: &str) -> ApiResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_TARGET_URL_LEN {
        return Err(ApiError::bad_request(format!(
            "target_url must be 1..={MAX_TARGET_URL_LEN} characters"
        )));
    }
    let validated = state
        .webhook_http_client
        .validate_url(trimmed)
        .map_err(|err| ApiError::bad_request(err.to_string()))?;
    Ok(validated.to_string())
}

fn normalize_events(events: &[WebhookEventType]) -> ApiResult<Vec<WebhookEventType>> {
    if events.is_empty() {
        return Err(ApiError::bad_request(
            "subscribed_events must include at least one event type",
        ));
    }
    let mut seen = HashSet::new();
    let mut deduped = Vec::with_capacity(events.len());
    for ev in events {
        if seen.insert(*ev) {
            deduped.push(*ev);
        }
    }
    Ok(deduped)
}
