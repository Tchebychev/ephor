//! `OpenAPI` 3.1 specification generated at compile time via `utoipa`.

use utoipa::OpenApi;

/// Root `OpenAPI` 3.1 document for `ephor Server`.
#[derive(Debug, OpenApi)]
#[openapi(
    info(
        title = "ephor Server API",
        version = env!("CARGO_PKG_VERSION"),
        description = "Self-hosted AppSec web platform and HTTP API unifying SAST, SCA, and Secret scanning.",
        license(name = "Apache-2.0"),
    ),
    paths(
        crate::routes::healthz,
        crate::routes::readyz,
    ),
    components(schemas(
        crate::routes::HealthResponse,
        crate::routes::ReadyResponse,
        crate::db::Organization,
    )),
    tags(
        (name = "health", description = "Liveness and readiness probes")
    )
)]
pub struct ApiDoc;
