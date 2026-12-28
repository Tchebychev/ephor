use axum::http::StatusCode;
use ephor_server::test_harness::{TestServer, TestServerOptions};
use reqwest::header::{COOKIE, ORIGIN, SET_COOKIE};
use reqwest::Client;
use serde_json::{json, Value};

const ADMIN_EMAIL: &str = "public-probe-admin@ephor.local";
const ADMIN_PASSWORD: &str = "Public-Probe-Admin-86!";

async fn login_admin(client: &Client, base_url: &str) -> (String, String) {
    let login = client
        .post(format!("{base_url}/api/v1/auth/login"))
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
    (cookie, csrf_token)
}

async fn seed_fresh_probe_cache(pool: &sqlx::PgPool) {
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
    .execute(pool)
    .await
    .expect("seed fresh shared public repository probe cache");
}

async fn seed_anonymous_provider_pacing(pool: &sqlx::PgPool) {
    sqlx::query(
        "INSERT INTO outbound_host_rate_limits (
            host, auth_scope, channel, next_request_at,
            rate_limit_remaining, rate_limit_limit, rate_limit_reset_at,
            consecutive_hits, last_status
         )
         VALUES
            ('github.com', 'anonymous', 'api', now() + interval '1 minute',
             59, 60, now() + interval '1 hour', 0, 200),
            ('github.com', 'anonymous', 'git', now() + interval '1 minute',
             NULL, NULL, NULL, 0, NULL)",
    )
    .execute(pool)
    .await
    .expect("seed active anonymous request pacing");
}

#[tokio::test]
async fn public_probe_checks_api_budget_before_git_inventory_budget() {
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
    let (cookie, csrf_token) = login_admin(&client, server.base_url()).await;

    sqlx::query(
        "INSERT INTO outbound_host_rate_limits (
            host, auth_scope, channel, next_request_at,
            rate_limit_remaining, rate_limit_limit, rate_limit_reset_at,
            consecutive_hits, last_status
         )
         VALUES
            ('github.com', 'anonymous', 'api', now() + interval '60 seconds',
             59, 60, now() + interval '1 hour', 0, 200),
            ('github.com', 'anonymous', 'git', now() + interval '300 seconds',
             NULL, NULL, NULL, 0, NULL)",
    )
    .execute(server.pool())
    .await
    .expect("seed distinct API and Git pacing deadlines");

    let response = client
        .post(format!("{settings_url}/probe"))
        .header(COOKIE, cookie)
        .header(ORIGIN, server.base_url())
        .header("X-CSRF-Token", csrf_token)
        .json(&json!({
            "url": "https://github.com/torvalds/linux",
            "force_refresh": true
        }))
        .send()
        .await
        .expect("public repository probe");

    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let body: Value = response.json().await.expect("public probe error JSON");
    assert_eq!(body["error"], "public_scm_local_pacing");
    let retry_after_secs = body["retry_after_secs"].as_u64().expect("JSON retry delay");
    assert!(
        (45..=80).contains(&retry_after_secs),
        "the API's 60-second slot should fail before Git's 300-second slot, got {retry_after_secs}s"
    );

    server.shutdown().await;
}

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
    let (cookie, csrf_token) = login_admin(&client, server.base_url()).await;

    seed_fresh_probe_cache(server.pool()).await;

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

#[tokio::test]
async fn import_reuses_fresh_probe_cache_and_queues_initial_scan_during_anonymous_cooldown() {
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
    let organization_url = format!(
        "{}/api/v1/organizations/{organization_id}",
        server.base_url()
    );
    let (cookie, csrf_token) = login_admin(&client, server.base_url()).await;

    let existing_project = client
        .post(format!("{organization_url}/projects"))
        .header(COOKIE, &cookie)
        .header(ORIGIN, server.base_url())
        .header("X-CSRF-Token", &csrf_token)
        .json(&json!({ "slug": "ephor", "name": "Existing project" }))
        .send()
        .await
        .expect("create project occupying the repository-derived slug");
    assert_eq!(existing_project.status(), StatusCode::CREATED);

    seed_fresh_probe_cache(server.pool()).await;
    seed_anonymous_provider_pacing(server.pool()).await;

    let import = client
        .post(format!("{organization_url}/integrations/public-scm/import"))
        .header(COOKIE, &cookie)
        .header(ORIGIN, server.base_url())
        .header("X-CSRF-Token", csrf_token)
        .json(&json!({ "url": "https://github.com/octo/ephor" }))
        .send()
        .await
        .expect("import public repository");

    assert_eq!(import.status(), StatusCode::CREATED);
    let body: Value = import.json().await.expect("public import JSON");
    assert_eq!(body["project"]["server_scan_eligible"], true);
    assert_eq!(body["project"]["name"], "ephor");
    assert_eq!(body["project"]["slug"], "ephor-2");
    assert!(body["project"]["subpath"].is_null());
    assert_eq!(body["scan_job_ids"].as_array().map(Vec::len), Some(1));
    let scan_job_id = uuid::Uuid::parse_str(
        body["scan_job_ids"][0]
            .as_str()
            .expect("initial ScanJob UUID"),
    )
    .expect("valid initial ScanJob UUID");
    let trigger_kind: String =
        sqlx::query_scalar("SELECT trigger_kind FROM scan_jobs WHERE id = $1")
            .bind(scan_job_id)
            .fetch_one(server.pool())
            .await
            .expect("read initial public ScanJob");
    assert_eq!(trigger_kind, "import");

    server.shutdown().await;
}
