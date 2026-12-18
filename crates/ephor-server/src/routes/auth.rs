//! Authentication HTTP endpoints (`/api/v1/auth/modes`, `/login`, `/logout`, `/me`).

use std::fmt;
use std::net::SocketAddr;

use axum::extract::{ConnectInfo, State};
use axum::http::header::SET_COOKIE;
use axum::http::{Extensions, HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;

use crate::audit::{self, AuditEvent};
use crate::auth::session::{
    build_clear_session_cookie_header, build_session_cookie_header, create_session, revoke_session,
};
use crate::auth::{
    normalize_email, AuthCredentials, AuthError, AuthMethod, AuthModeStatus, AuthProvider,
    UserSummary,
};
use crate::error::{ApiError, ApiErrorBody, ApiResult};
use crate::middleware::SessionUser;
use crate::rbac::{
    list_user_org_roles, list_user_project_roles, OrganizationRoleGrant, ProjectRoleGrant,
};
use crate::state::AppState;

/// Request payload for `POST /api/v1/auth/login`.
#[derive(Clone, Deserialize, ToSchema)]
pub struct LoginRequest {
    /// User email address.
    pub email: String,
    /// Plaintext password verified against the stored `Argon2id` hash.
    pub password: String,
}

impl fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRequest")
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Authenticated session context returned by `POST /api/v1/auth/login` and `GET /api/v1/auth/me`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AuthMeResponse {
    /// Authenticated user profile.
    pub user: UserSummary,
    /// Authentication method that created this session (`local`, `oidc`, `ldap`).
    pub auth_method: AuthMethod,
    /// Session-bound CSRF token required in `X-CSRF-Token` on mutating requests.
    pub csrf_token: String,
    /// Active authentication modes configured on this server.
    pub auth_modes: AuthModeStatus,
    /// User's `Organization`-level RBAC role assignments.
    pub organization_roles: Vec<OrganizationRoleGrant>,
    /// User's direct and `Team`-derived `Project`-level RBAC role assignments.
    pub project_roles: Vec<ProjectRoleGrant>,
}

/// Public endpoint returning enabled authentication modes (`local`, `break_glass`, `oidc`, `ldap`).
#[utoipa::path(
    get,
    path = "/api/v1/auth/modes",
    tag = "auth",
    responses(
        (status = 200, description = "Enabled authentication modes", body = AuthModeStatus)
    )
)]
pub async fn auth_modes(State(state): State<AppState>) -> ApiResult<Json<AuthModeStatus>> {
    Ok(Json(state.resolve_auth_modes().await?))
}

/// Authenticates a local user with email + `Argon2id` password and issues an opaque PostgreSQL session cookie.
#[utoipa::path(
    post,
    path = "/api/v1/auth/login",
    tag = "auth",
    request_body = LoginRequest,
    responses(
        (status = 200, description = "Authenticated; sets opaque HttpOnly session cookie", body = AuthMeResponse),
        (status = 401, description = "Invalid credentials or inactive account", body = ApiErrorBody),
        (status = 403, description = "Local authentication disabled", body = ApiErrorBody),
        (status = 429, description = "Too many failed login attempts", body = ApiErrorBody),
    )
)]
pub async fn login(
    State(state): State<AppState>,
    extensions: Extensions,
    headers: HeaderMap,
    Json(payload): Json<LoginRequest>,
) -> ApiResult<impl IntoResponse> {
    let connect_info = extensions.get::<ConnectInfo<SocketAddr>>().copied();
    let client_ip = resolve_client_ip(connect_info, &headers);
    let normalized_email = normalize_email(&payload.email);

    if let Err(retry_after) = state
        .login_rate_limiter
        .check_allowed(&client_ip, &normalized_email)
    {
        record_failed_login(&state, &normalized_email, &client_ip, "rate_limited").await;
        return Err(ApiError::rate_limited(retry_after));
    }

    let user = authenticate_local_user(&state, payload, &normalized_email, &client_ip).await?;

    let created = create_session(
        &state.pool,
        user.clone(),
        AuthMethod::Local,
        state.session_sliding_ttl,
        state.session_absolute_ttl,
    )
    .await?;

    let organization_roles = list_user_org_roles(&state.pool, user.id).await?;
    let project_roles = list_user_project_roles(&state.pool, user.id).await?;
    let audit_org_id = organization_roles
        .first()
        .map_or(state.default_organization.id, |r| r.organization_id);

    let session_id_str = created.session.session_id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: audit_org_id,
            actor_user_id: Some(user.id),
            actor_label: &user.email,
            action: "auth.login.succeeded",
            target_type: "session",
            target_id: Some(&session_id_str),
            metadata: json!({
                "auth_method": "local",
                "client_ip": client_ip,
                "is_break_glass": user.is_break_glass,
            }),
        },
    )
    .await;

    let cookie_header = build_session_cookie_header(
        &created.raw_cookie_token,
        state.session_absolute_ttl,
        state.session_cookie_secure,
    );
    let mut response_headers = HeaderMap::new();
    response_headers.insert(
        SET_COOKIE,
        HeaderValue::from_str(&cookie_header).map_err(ApiError::internal)?,
    );

    let body = AuthMeResponse {
        user,
        auth_method: created.session.auth_method,
        csrf_token: created.session.csrf_token,
        auth_modes: state.resolve_auth_modes().await?,
        organization_roles,
        project_roles,
    };

    Ok((StatusCode::OK, response_headers, Json(body)))
}

async fn authenticate_local_user(
    state: &AppState,
    payload: LoginRequest,
    normalized_email: &str,
    client_ip: &str,
) -> ApiResult<UserSummary> {
    match state
        .local_auth
        .authenticate(
            &state.pool,
            AuthCredentials::LocalPassword {
                email: payload.email,
                password: payload.password,
            },
        )
        .await
    {
        Ok(user) => {
            state.login_rate_limiter.record_success(normalized_email);
            Ok(user)
        }
        Err(AuthError::MethodDisabled(reason)) => {
            record_failed_login(state, normalized_email, client_ip, "local_auth_disabled").await;
            Err(ApiError::forbidden(reason))
        }
        Err(AuthError::InvalidCredentials | AuthError::InactiveUser) => {
            state
                .login_rate_limiter
                .record_failure(client_ip, normalized_email);
            record_failed_login(state, normalized_email, client_ip, "invalid_credentials").await;
            Err(ApiError::unauthorized("invalid email or password"))
        }
        Err(AuthError::IdentityConflict(msg)) => Err(ApiError::conflict(msg)),
        Err(AuthError::Internal(err)) => Err(ApiError::internal(err)),
    }
}

async fn record_failed_login(
    state: &AppState,
    normalized_email: &str,
    client_ip: &str,
    reason: &str,
) {
    let actor_label = if normalized_email.is_empty() {
        "anonymous"
    } else {
        normalized_email
    };
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: state.default_organization.id,
            actor_user_id: None,
            actor_label,
            action: "auth.login.failed",
            target_type: "session",
            target_id: None,
            metadata: json!({
                "reason": reason,
                "client_ip": client_ip,
                "email": normalized_email,
            }),
        },
    )
    .await;
}

/// Immediately revokes the active PostgreSQL session across all API replicas and clears the cookie.
#[utoipa::path(
    post,
    path = "/api/v1/auth/logout",
    tag = "auth",
    responses(
        (status = 204, description = "Session revoked and cookie cleared"),
        (status = 401, description = "Not authenticated", body = ApiErrorBody),
        (status = 403, description = "CSRF verification failed", body = ApiErrorBody),
    )
)]
pub async fn logout(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
) -> ApiResult<impl IntoResponse> {
    revoke_session(&state.pool, session.session_id).await?;

    let organization_roles = list_user_org_roles(&state.pool, session.user.id).await?;
    let audit_org_id = organization_roles
        .first()
        .map_or(state.default_organization.id, |r| r.organization_id);

    let session_id_str = session.session_id.to_string();
    let _ = audit::record_event(
        &state.pool,
        AuditEvent {
            organization_id: audit_org_id,
            actor_user_id: Some(session.user.id),
            actor_label: &session.user.email,
            action: "auth.logout",
            target_type: "session",
            target_id: Some(&session_id_str),
            metadata: json!({
                "auth_method": session.auth_method.as_str(),
            }),
        },
    )
    .await;

    let clear_cookie = build_clear_session_cookie_header(state.session_cookie_secure);
    let mut response_headers = HeaderMap::new();
    response_headers.insert(
        SET_COOKIE,
        HeaderValue::from_str(&clear_cookie).map_err(ApiError::internal)?,
    );

    Ok((StatusCode::NO_CONTENT, response_headers))
}

/// Returns the authenticated user profile, effective RBAC roles, CSRF token, and active auth modes.
#[utoipa::path(
    get,
    path = "/api/v1/auth/me",
    tag = "auth",
    responses(
        (status = 200, description = "Authenticated session context", body = AuthMeResponse),
        (status = 401, description = "Not authenticated or session revoked", body = ApiErrorBody),
    )
)]
pub async fn me(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
) -> ApiResult<Json<AuthMeResponse>> {
    let organization_roles = list_user_org_roles(&state.pool, session.user.id).await?;
    let project_roles = list_user_project_roles(&state.pool, session.user.id).await?;

    Ok(Json(AuthMeResponse {
        user: session.user,
        auth_method: session.auth_method,
        csrf_token: session.csrf_token,
        auth_modes: state.resolve_auth_modes().await?,
        organization_roles,
        project_roles,
    }))
}

fn resolve_client_ip(connect_info: Option<ConnectInfo<SocketAddr>>, headers: &HeaderMap) -> String {
    if let Some(ConnectInfo(addr)) = connect_info {
        return addr.ip().to_string();
    }
    if let Some(xff) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return xff.to_string();
    }
    "unknown".to_string()
}
