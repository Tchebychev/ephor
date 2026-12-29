//! `axum` HTTP router and middleware composition.

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::from_fn_with_state;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::Router;
use tower::ServiceExt;
use tower_http::compression::CompressionLayer;
use tower_http::cors::CorsLayer;
use tower_http::decompression::RequestDecompressionLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::services::{ServeDir, ServeFile};
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

use crate::error::ApiError;
use crate::middleware::{security_headers_middleware, session_and_csrf_middleware};
use crate::observability::request_observability_middleware;
use crate::openapi::ApiDoc;
use crate::routes;
use crate::state::AppState;

/// Builds the complete `ephor-server` HTTP [`Router`] with probes, authentication, RBAC CRUD,
/// `OpenAPI` 3.1, optional vendored Swagger UI, optional embedded SPA static asset serving,
/// security headers, CSRF guard, and `tower-http`.
pub fn build_router(state: AppState) -> Router {
    let enable_swagger_ui = state.enable_swagger_ui;
    let max_body_bytes = state.max_body_bytes.max(state.max_ingestion_bytes);

    let mut router = Router::new()
        .route("/healthz", get(routes::healthz))
        .route("/readyz", get(routes::readyz))
        .merge(api_v1_router());

    if enable_swagger_ui {
        router = router
            .merge(SwaggerUi::new("/api/v1/docs").url("/api/v1/openapi.json", ApiDoc::openapi()));
    } else {
        router = router.route("/api/v1/openapi.json", get(routes::openapi_json));
    }

    router
        .fallback(spa_or_api_fallback)
        .layer(from_fn_with_state(
            state.clone(),
            session_and_csrf_middleware,
        ))
        .layer(from_fn_with_state(
            state.clone(),
            security_headers_middleware,
        ))
        .layer(from_fn_with_state(
            state.clone(),
            request_observability_middleware,
        ))
        .with_state(state)
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .layer(RequestBodyLimitLayer::new(max_body_bytes))
        .layer(RequestDecompressionLayer::new())
        .layer(CompressionLayer::new())
        .layer(CorsLayer::new())
}

async fn spa_or_api_fallback(State(state): State<AppState>, req: Request) -> Response {
    let path = req.uri().path();
    if path == "/api" || path.starts_with("/api/") {
        return ApiError::not_found("API endpoint not found").into_response();
    }

    if path == "/healthz" || path == "/readyz" {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }

    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return StatusCode::NOT_FOUND.into_response();
    }

    let Some(web_dir) = state.web_dir.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let service = ServeDir::new(web_dir).fallback(ServeFile::new(web_dir.join("index.html")));
    match service.oneshot(req).await {
        Ok(resp) => resp.into_response(),
        Err(infallible) => match infallible {},
    }
}

fn api_v1_router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/auth/modes", get(routes::auth::auth_modes))
        .route("/api/v1/auth/login", post(routes::auth::login))
        .route("/api/v1/auth/logout", post(routes::auth::logout))
        .route("/api/v1/auth/me", get(routes::auth::me))
        .merge(oidc_router())
        .merge(ldap_router())
        .route(
            "/api/v1/organizations",
            get(routes::organizations::list_organizations)
                .post(routes::organizations::create_organization),
        )
        .route(
            "/api/v1/organizations/{org}",
            get(routes::organizations::get_organization)
                .patch(routes::organizations::update_organization),
        )
        .route(
            "/api/v1/organizations/{org}/retention",
            get(routes::retention::get_retention_policy)
                .put(routes::retention::update_retention_policy),
        )
        .merge(security_gates_router())
        .route(
            "/api/v1/organizations/{org}/users",
            post(routes::organizations::create_local_user),
        )
        .route(
            "/api/v1/organizations/{org}/members",
            get(routes::organizations::list_org_members),
        )
        .route(
            "/api/v1/organizations/{org}/members/{user_id}",
            put(routes::organizations::upsert_org_member)
                .delete(routes::organizations::remove_org_member),
        )
        .route(
            "/api/v1/organizations/{org}/teams",
            get(routes::teams::list_teams).post(routes::teams::create_team),
        )
        .route(
            "/api/v1/organizations/{org}/teams/{team}",
            get(routes::teams::get_team)
                .patch(routes::teams::update_team)
                .delete(routes::teams::delete_team),
        )
        .route(
            "/api/v1/organizations/{org}/teams/{team}/members/{user_id}",
            put(routes::teams::add_team_member).delete(routes::teams::remove_team_member),
        )
        .route(
            "/api/v1/organizations/{org}/teams/{team}/projects/{project}",
            put(routes::teams::upsert_team_project_role)
                .delete(routes::teams::remove_team_project_role),
        )
        .route(
            "/api/v1/organizations/{org}/projects",
            get(routes::projects::list_projects).post(routes::projects::create_project),
        )
        .route(
            "/api/v1/organizations/{org}/projects/bulk-delete",
            post(routes::projects::bulk_delete_projects),
        )
        .route(
            "/api/v1/organizations/{org}/projects/{project}",
            get(routes::projects::get_project)
                .patch(routes::projects::update_project)
                .delete(routes::projects::delete_project),
        )
        .merge(project_references_router())
        .merge(scan_jobs_router())
        .merge(tokens_router())
        .route(
            "/api/v1/organizations/{org}/projects/{project}/members/{user_id}",
            put(routes::projects::upsert_project_member)
                .delete(routes::projects::remove_project_member),
        )
        .merge(integration_health_router())
        .route(
            "/api/v1/organizations/{org}/audit-logs",
            get(routes::audit::list_audit_logs),
        )
        .route(
            "/api/v1/organizations/{org}/audit-logs/export",
            get(routes::audit::export_audit_logs),
        )
        .route(
            "/api/v1/projects/{org}/{project}/scans",
            post(routes::scans::ingest_scan),
        )
        .route("/api/v1/scans/{id}", get(routes::scans::get_scan_run))
        .merge(dependencies_router())
        .merge(github_router())
        .merge(alerts_router())
        .merge(webhooks_router())
        .merge(gitlab_router())
        .merge(public_scm_router())
}

fn project_references_router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/organizations/{org}/projects/{project}/refs",
            get(routes::projects::list_scanned_references),
        )
        .route(
            "/api/v1/organizations/{org}/projects/{project}/refs/inventory",
            get(routes::projects::list_project_reference_inventory),
        )
}

fn dependencies_router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/organizations/{org}/projects/{project}/dependencies",
            get(routes::dependencies::get_project_dependencies),
        )
        .route(
            "/api/v1/organizations/{org}/registries",
            get(routes::registries::list_registries).post(routes::registries::create_registry),
        )
        .route(
            "/api/v1/organizations/{org}/registries/{id}",
            put(routes::registries::update_registry).delete(routes::registries::delete_registry),
        )
        .route(
            "/api/v1/organizations/{org}/registries/{id}/test",
            post(routes::registries::test_registry),
        )
}

fn security_gates_router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/organizations/{org}/security-gates",
            get(routes::security_gates::list_security_gates)
                .post(routes::security_gates::create_security_gate),
        )
        .route(
            "/api/v1/organizations/{org}/security-gates/default",
            put(routes::security_gates::set_default_security_gate),
        )
        .route(
            "/api/v1/organizations/{org}/security-gates/{gate_id}",
            put(routes::security_gates::update_security_gate)
                .delete(routes::security_gates::delete_security_gate),
        )
}

fn scan_jobs_router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/organizations/{org}/scan-jobs",
            get(routes::scan_jobs::list_organization_scan_jobs),
        )
        .route(
            "/api/v1/organizations/{org}/projects/{project}/scan-jobs",
            get(routes::scan_jobs::list_scan_jobs).post(routes::scan_jobs::create_scan_job),
        )
        .route(
            "/api/v1/organizations/{org}/projects/{project}/scan-jobs/{job_id}",
            get(routes::scan_jobs::get_scan_job),
        )
        .route(
            "/api/v1/organizations/{org}/projects/{project}/scan-jobs/{job_id}/logs",
            get(routes::scan_job_logs::stream_scan_job_logs),
        )
        .route(
            "/api/v1/organizations/{org}/projects/{project}/scan-jobs/{job_id}/cancel",
            post(routes::scan_jobs::cancel_scan_job),
        )
        .route(
            "/api/v1/organizations/{org}/projects/{project}/scan-schedules",
            get(routes::scan_schedules::list_scan_schedules)
                .post(routes::scan_schedules::create_scan_schedule),
        )
        .route(
            "/api/v1/organizations/{org}/projects/{project}/scan-schedules/{schedule_id}",
            put(routes::scan_schedules::update_scan_schedule)
                .delete(routes::scan_schedules::delete_scan_schedule),
        )
        .route(
            "/api/v1/organizations/{org}/scan-schedules",
            get(routes::scan_schedules::list_organization_scan_schedules)
                .post(routes::scan_schedules::create_organization_scan_schedule),
        )
        .route(
            "/api/v1/organizations/{org}/scan-schedules/{schedule_id}",
            put(routes::scan_schedules::update_organization_scan_schedule)
                .delete(routes::scan_schedules::delete_organization_scan_schedule),
        )
        .route(
            "/api/v1/organizations/{org}/scan-schedules/preview",
            post(routes::scan_schedules::preview_scan_schedule),
        )
}

fn webhooks_router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/organizations/{org}/webhooks",
            get(routes::webhooks::list_webhooks).post(routes::webhooks::create_webhook),
        )
        .route(
            "/api/v1/organizations/{org}/webhooks/{id}",
            get(routes::webhooks::get_webhook)
                .put(routes::webhooks::update_webhook)
                .delete(routes::webhooks::delete_webhook),
        )
        .route(
            "/api/v1/organizations/{org}/webhooks/{id}/test",
            post(routes::webhooks::test_webhook),
        )
        .route(
            "/api/v1/organizations/{org}/webhooks/{id}/deliveries",
            get(routes::webhooks::list_webhook_deliveries),
        )
        .route(
            "/api/v1/organizations/{org}/webhooks/{id}/deliveries/{delivery_id}/replay",
            post(routes::webhooks::replay_webhook_delivery),
        )
}

fn integration_health_router() -> Router<AppState> {
    Router::new().route(
        "/api/v1/organizations/{org}/integrations/health",
        get(routes::integration_health::list_integration_health),
    )
}

fn tokens_router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/organizations/{org}/tokens",
            get(routes::tokens::list_api_tokens).post(routes::tokens::create_api_token),
        )
        .route(
            "/api/v1/organizations/{org}/tokens/{token_id}",
            delete(routes::tokens::revoke_api_token),
        )
        .route("/api/v1/tokens/self", get(routes::tokens::token_self))
}

fn github_router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/organizations/{org}/integrations/github",
            get(routes::github::list_github_installations)
                .post(routes::github::create_github_installation),
        )
        .route(
            "/api/v1/organizations/{org}/integrations/github/{id}",
            get(routes::github::get_github_installation)
                .put(routes::github::update_github_installation)
                .delete(routes::github::delete_github_installation),
        )
        .route(
            "/api/v1/organizations/{org}/integrations/github/{id}/test",
            post(routes::github::test_github_installation),
        )
        .route(
            "/api/v1/organizations/{org}/integrations/github/{id}/repositories",
            get(routes::github::list_github_installation_repositories),
        )
        .route(
            "/api/v1/organizations/{org}/integrations/github/{id}/import",
            post(routes::github::import_github_repositories),
        )
        .route(
            "/api/v1/organizations/{org}/integrations/github/{id}/links",
            get(routes::github::list_github_installation_links),
        )
        .route(
            "/api/v1/organizations/{org}/projects/{project}/integrations/github",
            put(routes::github::update_github_project_link),
        )
        .route(
            "/api/v1/webhooks/github/{installation_uuid}",
            post(routes::github::receive_github_webhook),
        )
}

fn gitlab_router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/organizations/{org}/integrations/gitlab",
            get(routes::gitlab::list_gitlab_connections)
                .post(routes::gitlab::create_gitlab_connection),
        )
        .route(
            "/api/v1/organizations/{org}/integrations/gitlab/{id}",
            put(routes::gitlab::update_gitlab_connection)
                .delete(routes::gitlab::delete_gitlab_connection),
        )
        .route(
            "/api/v1/organizations/{org}/integrations/gitlab/{id}/test",
            post(routes::gitlab::test_gitlab_connection),
        )
        .route(
            "/api/v1/organizations/{org}/integrations/gitlab/{id}/projects",
            get(routes::gitlab::browse_gitlab_projects),
        )
        .route(
            "/api/v1/organizations/{org}/integrations/gitlab/{id}/links",
            get(routes::gitlab::list_gitlab_project_links),
        )
        .route(
            "/api/v1/organizations/{org}/integrations/gitlab/{id}/import",
            post(routes::gitlab::import_gitlab_projects),
        )
        .route(
            "/api/v1/webhooks/gitlab/{connection_id}",
            post(routes::gitlab::receive_gitlab_webhook),
        )
}

fn public_scm_router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/organizations/{org}/integrations/public-scm",
            get(routes::public_scm::get_public_scm_settings)
                .patch(routes::public_scm::patch_public_scm_settings),
        )
        .route(
            "/api/v1/organizations/{org}/integrations/public-scm/probe",
            post(routes::public_scm::probe_public_repository),
        )
        .route(
            "/api/v1/organizations/{org}/integrations/public-scm/import",
            post(routes::public_scm::import_public_repository),
        )
}

fn oidc_router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/auth/providers",
            get(routes::oidc::list_public_auth_providers),
        )
        .route(
            "/api/v1/auth/oidc/{slug}/login",
            get(routes::oidc::oidc_login),
        )
        .route(
            "/api/v1/auth/oidc/{slug}/callback",
            get(routes::oidc::oidc_callback),
        )
        .route(
            "/api/v1/organizations/{org}/auth/oidc",
            get(routes::oidc::list_oidc_providers).post(routes::oidc::create_oidc_provider),
        )
        .route(
            "/api/v1/organizations/{org}/auth/oidc/{provider}",
            get(routes::oidc::get_oidc_provider)
                .put(routes::oidc::update_oidc_provider)
                .delete(routes::oidc::delete_oidc_provider),
        )
        .route(
            "/api/v1/organizations/{org}/auth/oidc/{provider}/test",
            post(routes::oidc::test_oidc_provider),
        )
}

fn ldap_router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/auth/ldap/providers",
            get(routes::ldap::list_public_ldap_providers),
        )
        .route(
            "/api/v1/auth/ldap/{slug}/login",
            post(routes::ldap::ldap_login),
        )
        .route(
            "/api/v1/organizations/{org}/auth/ldap",
            get(routes::ldap::list_ldap_providers).post(routes::ldap::create_ldap_provider),
        )
        .route(
            "/api/v1/organizations/{org}/auth/ldap/{id}",
            get(routes::ldap::get_ldap_provider)
                .put(routes::ldap::update_ldap_provider)
                .delete(routes::ldap::delete_ldap_provider),
        )
        .route(
            "/api/v1/organizations/{org}/auth/ldap/{id}/test",
            post(routes::ldap::test_ldap_provider),
        )
}

fn alerts_router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/organizations/{org}/alerts",
            get(routes::alerts::list_org_alerts),
        )
        .route(
            "/api/v1/projects/{org}/{project}/alerts",
            get(routes::alerts::list_project_alerts),
        )
        .route("/api/v1/alerts/{id}", get(routes::alerts::get_alert))
        .route(
            "/api/v1/alerts/{id}/triage",
            post(routes::alerts::triage_alert),
        )
        .route(
            "/api/v1/alerts/{id}/reopen",
            post(routes::alerts::reopen_alert),
        )
        .route(
            "/api/v1/alerts/{id}/comments",
            post(routes::alerts::create_alert_comment),
        )
}
