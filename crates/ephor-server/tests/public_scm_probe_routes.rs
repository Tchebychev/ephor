use axum::http::StatusCode;
use ephor_server::test_harness::{TestServer, TestServerOptions};
use reqwest::header::{COOKIE, ORIGIN, SET_COOKIE};
use reqwest::Client;
use serde_json::{json, Value};

const ADMIN_EMAIL: &str = "public-probe-admin@ephor.local";
const ADMIN_PASSWORD: &str = "Public-Probe-Admin-86!";

#[tokio::test]
async fn probe_returns_fresh_shared_cache_without_provider_requests() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASSWORD.to_string()),
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };
    let client = Client::new();
    let organization_id = server.default_organization().id;
    let settings_url = format!(
        "{}/api/v1/organizations/{organization_id}/integrations/public-scm",
        server.base_url()
    );
    let login = client
        .post(format!("{}/api/v1/auth/login", server.base_url()))
        .json(&json!({
            "email": ADMIN_EMAIL,
            "password": ADMIN_PASSWORD
        }))
        .send()
        .await
        .expect("admin login request");
    assert_eq!(login.status(), StatusCode::OK);
    let cookie = login
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("ephor_session="))
        .expect("session cookie")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_string();
    let login_body: Value = login.json().await.expect("login JSON");
    let csrf_token = login_body["csrf_token"]
        .as_str()
        .expect("CSRF token")
        .to_string();

    sqlx::query(
        "INSERT INTO organization_public_scm_settings (organization_id, enabled)
         VALUES ($1, TRUE)",
    )
    .bind(organization_id)
    .execute(server.pool())
    .await
    .expect("enable public repository imports for the test organization");
    sqlx::query(
        "INSERT INTO public_repository_probe_cache (
            host, normalized_repo_path, provider, repo_full_name, status,
            external_repo_id, default_branch, clone_url, web_url,
            checked_at, expires_at, references_json, source_mode, stale_until
         )
         VALUES (
            'github.com', 'octo/ephor', 'github', 'octo/ephor', 'public',
            '12345', 'main', 'https://github.com/octo/ephor.git',
            'https://github.com/octo/ephor', now(), now() + interval '10 minutes',
            '[{\"name\":\"main\",\"kind\":\"branch\",\"last_activity_at\":null}]',
            'git_smart_http_v2', now() + interval '1 day'
         )",
    )
    .execute(server.pool())
    .await
    .expect("seed fresh shared public repository probe cache");

    let probe = client
        .post(format!("{settings_url}/probe"))
        .header(COOKIE, &cookie)
        .header(ORIGIN, server.base_url())
        .header("X-CSRF-Token", csrf_token)
        .json(&json!({"url": "https://github.com/octo/ephor"}))
        .send()
        .await
        .expect("public repository probe");
    assert_eq!(probe.status(), StatusCode::OK);
    let body: Value = probe.json().await.expect("public probe JSON");
    assert_eq!(body["external_repo_id"], "12345");
    assert_eq!(body["provider"], "github");
    assert_eq!(body["repo_full_name"], "octo/ephor");
    assert_eq!(body["is_cached"], true);
    assert_eq!(body["is_stale"], false);
    assert_eq!(body["references"][0]["name"], "main");

    let outbound_requests: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM outbound_host_rate_limits
         WHERE host = 'github.com' AND channel IN ('api', 'git')",
    )
    .fetch_one(server.pool())
    .await
    .expect("read provider request state");
    assert_eq!(outbound_requests, 0);

    server.shutdown().await;
}
