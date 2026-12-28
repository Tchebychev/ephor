use ephor_server::openapi::ApiDoc;
use ephor_server::test_harness::{TestServer, TestServerOptions};
use reqwest::StatusCode;
use serde_json::Value;
use utoipa::OpenApi;

#[test]
fn public_scm_routes_are_present_in_the_openapi_document() {
    let document = serde_json::to_value(ApiDoc::openapi()).expect("serialize OpenAPI document");

    assert!(document
        .pointer("/paths/~1api~1v1~1organizations~1{org}~1integrations~1public-scm/get")
        .is_some());
    assert!(document
        .pointer("/paths/~1api~1v1~1organizations~1{org}~1integrations~1public-scm/patch")
        .is_some());
    assert!(document
        .pointer("/paths/~1api~1v1~1organizations~1{org}~1integrations~1public-scm~1probe/post")
        .is_some());
    assert!(document
        .pointer("/paths/~1api~1v1~1organizations~1{org}~1integrations~1public-scm~1import/post")
        .is_some());
    assert!(document
        .pointer("/components/schemas/PublicScmSettingsResponse/properties/enabled")
        .is_none());
    assert!(document
        .pointer("/components/schemas/UpdatePublicScmSettingsRequest/properties/enabled")
        .is_none());
}

#[tokio::test]
async fn healthz_returns_200_ok_json() {
    let Some(server) = TestServer::spawn().await else {
        return;
    };

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{}/healthz", server.base_url()))
        .send()
        .await
        .expect("GET /healthz should succeed");

    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.expect("response must be valid JSON");
    assert_eq!(body, serde_json::json!({ "status": "ok" }));

    server.shutdown().await;
}

#[tokio::test]
async fn readyz_returns_200_when_db_live_and_503_when_db_unavailable() {
    let Some(server) = TestServer::spawn().await else {
        return;
    };

    let client = reqwest::Client::new();
    let live = client
        .get(format!("{}/readyz", server.base_url()))
        .send()
        .await
        .expect("GET /readyz should succeed");

    assert_eq!(live.status(), StatusCode::OK);
    let live_body: Value = live.json().await.expect("readyz response must be JSON");
    assert_eq!(
        live_body,
        serde_json::json!({ "status": "ready", "database": "ok" })
    );

    // Simulate PostgreSQL pool becoming unavailable.
    server.pool().close().await;

    let down = client
        .get(format!("{}/readyz", server.base_url()))
        .send()
        .await
        .expect("GET /readyz should still respond when DB is closed");

    assert_eq!(down.status(), StatusCode::SERVICE_UNAVAILABLE);
    let down_body: Value = down.json().await.expect("readyz 503 response must be JSON");
    assert_eq!(
        down_body,
        serde_json::json!({ "status": "not_ready", "database": "unavailable" })
    );

    server.shutdown().await;
}

#[tokio::test]
async fn openapi_json_serves_valid_openapi_3_1_document_and_docs_disabled_by_default() {
    let Some(server) = TestServer::spawn().await else {
        return;
    };

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{}/api/v1/openapi.json", server.base_url()))
        .send()
        .await
        .expect("GET /api/v1/openapi.json should succeed");

    assert_eq!(resp.status(), StatusCode::OK);
    let doc: Value = resp
        .json()
        .await
        .expect("OpenAPI document must be valid JSON");

    let openapi_version = doc
        .get("openapi")
        .and_then(Value::as_str)
        .expect("OpenAPI document must include `openapi` version field");
    assert!(
        openapi_version.starts_with("3.1."),
        "expected OpenAPI 3.1.x, got {openapi_version}"
    );

    assert_eq!(
        doc.pointer("/info/title").and_then(Value::as_str),
        Some("ephor Server API")
    );
    assert!(
        doc.pointer("/paths/~1healthz/get").is_some(),
        "OpenAPI spec must document GET /healthz"
    );
    assert!(
        doc.pointer("/paths/~1readyz/get").is_some(),
        "OpenAPI spec must document GET /readyz"
    );
    assert!(doc
        .pointer("/paths/~1api~1v1~1organizations~1{org}~1integrations~1public-scm/get")
        .is_some());
    assert!(doc
        .pointer("/paths/~1api~1v1~1organizations~1{org}~1integrations~1public-scm/patch")
        .is_some());
    assert!(doc
        .pointer("/paths/~1api~1v1~1organizations~1{org}~1integrations~1public-scm~1probe/post")
        .is_some());

    // Swagger UI must be disabled by default.
    let docs_resp = client
        .get(format!("{}/api/v1/docs", server.base_url()))
        .send()
        .await
        .expect("GET /api/v1/docs should return an HTTP response");
    assert_eq!(docs_resp.status(), StatusCode::NOT_FOUND);

    server.shutdown().await;
}

#[tokio::test]
async fn swagger_ui_is_vendored_and_enabled_when_configured() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        enable_swagger_ui: true,
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{}/api/v1/docs/", server.base_url()))
        .send()
        .await
        .expect("GET /api/v1/docs/ should succeed when enabled");

    assert_eq!(resp.status(), StatusCode::OK);
    let html = resp
        .text()
        .await
        .expect("Swagger UI response should be UTF-8 HTML");
    assert!(
        html.contains("swagger-ui"),
        "Swagger UI HTML should reference swagger-ui assets"
    );
    assert!(
        !html.contains("unpkg.com")
            && !html.contains("cdn.jsdelivr.net")
            && !html.contains("cdnjs.cloudflare.com"),
        "vendored Swagger UI must not reference external CDNs"
    );

    // `/api/v1/openapi.json` must also remain available when Swagger UI is enabled.
    let spec_resp = client
        .get(format!("{}/api/v1/openapi.json", server.base_url()))
        .send()
        .await
        .expect("GET /api/v1/openapi.json should succeed with Swagger UI enabled");
    assert_eq!(spec_resp.status(), StatusCode::OK);
    let doc: Value = spec_resp.json().await.expect("OpenAPI JSON should parse");
    assert!(doc
        .get("openapi")
        .and_then(Value::as_str)
        .is_some_and(|v| v.starts_with("3.1.")));

    server.shutdown().await;
}
