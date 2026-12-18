//! `axum` HTTP router and middleware composition.

use axum::extract::DefaultBodyLimit;
use axum::routing::get;
use axum::Router;
use tower_http::compression::CompressionLayer;
use tower_http::cors::CorsLayer;
use tower_http::decompression::RequestDecompressionLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

use crate::openapi::ApiDoc;
use crate::routes;
use crate::state::AppState;

/// Builds the complete `ephor-server` HTTP [`Router`] with probes, `OpenAPI` 3.1,
/// optional vendored Swagger UI, and standard `tower-http` middleware.
pub fn build_router(state: AppState) -> Router {
    let enable_swagger_ui = state.enable_swagger_ui;
    let max_body_bytes = state.max_body_bytes;

    let mut router = Router::new()
        .route("/healthz", get(routes::healthz))
        .route("/readyz", get(routes::readyz));

    if enable_swagger_ui {
        router = router
            .merge(SwaggerUi::new("/api/v1/docs").url("/api/v1/openapi.json", ApiDoc::openapi()));
    } else {
        router = router.route("/api/v1/openapi.json", get(routes::openapi_json));
    }

    router
        .with_state(state)
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .layer(RequestBodyLimitLayer::new(max_body_bytes))
        .layer(RequestDecompressionLayer::new())
        .layer(CompressionLayer::new())
        .layer(CorsLayer::new())
        .layer(TraceLayer::new_for_http())
}
