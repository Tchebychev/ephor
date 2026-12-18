use std::fs;
use std::path::PathBuf;

use ephor_server::test_harness::{TestServer, TestServerOptions};
use reqwest::StatusCode;
use serde_json::Value;
use uuid::Uuid;

struct TempSpaDir(PathBuf);

impl TempSpaDir {
    fn create() -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("spa-fixture-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(dir.join("assets")).expect("create fixture assets dir");
        fs::write(
            dir.join("index.html"),
            "<!doctype html><html><head><title>ephor SPA</title></head><body><div id=\"root\"></div></body></html>",
        )
        .expect("write fixture index.html");
        fs::write(
            dir.join("assets/app.js"),
            "console.log('ephor-command-center');",
        )
        .expect("write fixture app.js");
        fs::write(
            dir.join("assets/app.css"),
            "body { background: #0b0f17; color: #e2e8f0; }",
        )
        .expect("write fixture app.css");
        Self(dir)
    }

    fn path(&self) -> PathBuf {
        self.0.clone()
    }
}

impl Drop for TempSpaDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn assert_spa_csp(resp: &reqwest::Response) {
    let csp = resp
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .expect("Content-Security-Policy header must be set on SPA responses");

    for required in [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self' 'unsafe-inline'",
        "font-src 'self' data:",
        "img-src 'self' data:",
        "connect-src 'self'",
        "frame-ancestors 'none'",
    ] {
        assert!(
            csp.contains(required),
            "CSP must contain `{required}`, got: {csp}"
        );
    }
    assert!(
        !csp.contains("http://") && !csp.contains("https://"),
        "CSP must contain zero external CDN hosts, got: {csp}"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn serves_spa_assets_and_falls_back_to_index_while_api_unknown_returns_404_json() {
    let fixture = TempSpaDir::create();
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        web_dir: Some(fixture.path()),
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let client = reqwest::Client::new();

    // 1. Root serves index.html with strict zero-CDN CSP.
    let root = client
        .get(format!("{}/", server.base_url()))
        .send()
        .await
        .expect("GET / should succeed");
    assert_eq!(root.status(), StatusCode::OK);
    assert_spa_csp(&root);
    let root_ct = root
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(
        root_ct.contains("text/html"),
        "expected text/html for /, got {root_ct}"
    );
    let root_body = root.text().await.expect("read / body");
    assert!(root_body.contains("<title>ephor SPA</title>"));

    // 2. Static JS and CSS assets are served with exact contents and CSP.
    let js = client
        .get(format!("{}/assets/app.js", server.base_url()))
        .send()
        .await
        .expect("GET /assets/app.js should succeed");
    assert_eq!(js.status(), StatusCode::OK);
    assert_spa_csp(&js);
    let js_ct = js
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(
        js_ct.contains("javascript"),
        "expected javascript content-type, got {js_ct}"
    );
    assert_eq!(
        js.text().await.expect("read js body"),
        "console.log('ephor-command-center');"
    );

    let css = client
        .get(format!("{}/assets/app.css", server.base_url()))
        .send()
        .await
        .expect("GET /assets/app.css should succeed");
    assert_eq!(css.status(), StatusCode::OK);
    assert_spa_csp(&css);
    let css_ct = css
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(
        css_ct.contains("text/css"),
        "expected text/css content-type, got {css_ct}"
    );

    // 3. Client-side SPA routes fall back to index.html on GET.
    for spa_route in [
        "/admin/tokens",
        "/projects/payments-api/alerts/123",
        "/login",
    ] {
        let resp = client
            .get(format!("{}{spa_route}", server.base_url()))
            .send()
            .await
            .expect("GET SPA fallback route should succeed");
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "SPA route {spa_route} should fall back to index.html"
        );
        assert_spa_csp(&resp);
        let body = resp.text().await.expect("read fallback HTML");
        assert!(body.contains("<title>ephor SPA</title>"));
    }

    // 4. Unknown /api/* paths MUST return clean 404 JSON (never index.html!).
    for api_path in ["/api/v1/unknown", "/api/v1/does/not/exist", "/api"] {
        let resp = client
            .get(format!("{}{api_path}", server.base_url()))
            .send()
            .await
            .expect("GET unknown API route should respond");
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "unknown API route {api_path} must return 404"
        );
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        assert!(
            ct.contains("application/json"),
            "unknown API route {api_path} must return JSON, got {ct}"
        );
        let json: Value = resp.json().await.expect("404 body must be JSON");
        assert_eq!(json["error"], "not_found");
    }

    // 5. Non-GET requests to non-API paths do NOT return index.html.
    let post_spa = client
        .post(format!("{}/admin/tokens", server.base_url()))
        .send()
        .await
        .expect("POST /admin/tokens should respond");
    assert_eq!(post_spa.status(), StatusCode::NOT_FOUND);

    // 6. Health probes and OpenAPI JSON keep working alongside SPA serving.
    let health = client
        .get(format!("{}/healthz", server.base_url()))
        .send()
        .await
        .expect("GET /healthz should succeed");
    assert_eq!(health.status(), StatusCode::OK);
    let ready = client
        .get(format!("{}/readyz", server.base_url()))
        .send()
        .await
        .expect("GET /readyz should succeed");
    assert_eq!(ready.status(), StatusCode::OK);
    let spec = client
        .get(format!("{}/api/v1/openapi.json", server.base_url()))
        .send()
        .await
        .expect("GET /api/v1/openapi.json should succeed");
    assert_eq!(spec.status(), StatusCode::OK);

    server.shutdown().await;
}

#[tokio::test]
async fn unknown_api_route_returns_404_json_even_without_web_dir() {
    let Some(server) = TestServer::spawn().await else {
        return;
    };

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{}/api/v1/nonexistent", server.base_url()))
        .send()
        .await
        .expect("GET unknown API route should respond");
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let json: Value = resp.json().await.expect("404 body must be JSON");
    assert_eq!(json["error"], "not_found");

    server.shutdown().await;
}
