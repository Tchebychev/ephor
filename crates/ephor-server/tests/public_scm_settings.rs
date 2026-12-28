use axum::http::StatusCode;
use ephor_server::test_harness::{TestServer, TestServerOptions};
use reqwest::header::{COOKIE, ORIGIN, SET_COOKIE};
use reqwest::Client;
use serde_json::{json, Value};

const ADMIN_EMAIL: &str = "public-scm-admin@ephor.local";
const ADMIN_PASSWORD: &str = "Public-Scm-Admin-86!";

struct AdminSession {
    cookie: String,
    csrf_token: String,
}

async fn login(client: &Client, base_url: &str) -> AdminSession {
    let response = client
        .post(format!("{base_url}/api/v1/auth/login"))
        .json(&json!({
            "email": ADMIN_EMAIL,
            "password": ADMIN_PASSWORD
        }))
        .send()
        .await
        .expect("admin login request");
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = response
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
    let body: Value = response.json().await.expect("login response JSON");
    AdminSession {
        cookie,
        csrf_token: body["csrf_token"].as_str().expect("CSRF token").to_string(),
    }
}

async fn seed_github_token_and_quota_states(pool: &sqlx::PgPool, organization_id: uuid::Uuid) {
    let secret_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO encrypted_secrets (
            id, organization_id, purpose, key_id, nonce, ciphertext
         )
         VALUES ($1, $2, 'public_scm_github_token', 'test-key', $3, $4)",
    )
    .bind(secret_id)
    .bind(organization_id)
    .bind(vec![0_u8; 12])
    .bind(vec![0_u8; 16])
    .execute(pool)
    .await
    .expect("seed opaque GitHub token reference");
    sqlx::query(
        "INSERT INTO organization_public_scm_settings (
            organization_id, github_token_secret_id, github_token_owner_id
         )
         VALUES ($1, $2, 42)",
    )
    .bind(organization_id)
    .bind(secret_id)
    .execute(pool)
    .await
    .expect("configure GitHub quota owner");

    for (host, auth_scope, channel, remaining, limit) in [
        (
            "github.com",
            "user:42",
            "api",
            Some(120_i64),
            Some(5000_i64),
        ),
        ("github.com", "user:99", "api", Some(1_i64), Some(5000_i64)),
        ("github.com", "anonymous", "api", Some(25_i64), Some(60_i64)),
        ("github.com", "anonymous", "git", None, None),
        ("gitlab.com", "anonymous", "api", Some(52_i64), Some(60_i64)),
        ("gitlab.com", "anonymous", "git", None, None),
    ] {
        sqlx::query(
            "INSERT INTO outbound_host_rate_limits (
                host, auth_scope, channel, rate_limit_remaining, rate_limit_limit,
                rate_limit_reset_at, next_request_at, last_status
             )
             VALUES (
                $1, $2, $3, $4, $5,
                CASE WHEN $3 = 'api' THEN now() + interval '1 hour' ELSE NULL END,
                now() + interval '5 seconds', 200
             )",
        )
        .bind(host)
        .bind(auth_scope)
        .bind(channel)
        .bind(remaining)
        .bind(limit)
        .execute(pool)
        .await
        .expect("seed provider quota state");
    }
}

#[tokio::test]
async fn public_scm_settings_are_always_available_and_patchable_by_admin() {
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
    let org_id = server.default_organization().id;
    let url = format!(
        "{}/api/v1/organizations/{org_id}/integrations/public-scm",
        server.base_url()
    );

    let anonymous = client
        .get(&url)
        .send()
        .await
        .expect("anonymous settings GET");
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    let session = login(&client, server.base_url()).await;
    let initial: Value = client
        .get(&url)
        .header(COOKIE, &session.cookie)
        .send()
        .await
        .expect("settings GET")
        .json()
        .await
        .expect("settings JSON");
    assert!(initial.get("enabled").is_none());
    assert_eq!(initial["has_github_token"], false);
    assert_eq!(initial["has_gitlab_token"], false);
    assert_eq!(initial["inventory_cache_ttl_secs"], 600);
    assert_eq!(initial["max_active_scan_jobs"], 0);
    assert_eq!(initial["rate_limits"].as_array().map(Vec::len), Some(4));

    let disabled = client
        .patch(&url)
        .header(COOKIE, &session.cookie)
        .header(ORIGIN, server.base_url())
        .header("X-CSRF-Token", &session.csrf_token)
        .json(&json!({"enabled": false}))
        .send()
        .await
        .expect("attempt to disable public repositories");
    assert_eq!(disabled.status(), StatusCode::BAD_REQUEST);

    let updated = client
        .patch(&url)
        .header(COOKIE, &session.cookie)
        .header(ORIGIN, server.base_url())
        .header("X-CSRF-Token", &session.csrf_token)
        .json(&json!({
            "inventory_cache_ttl_secs": 3600,
            "max_active_scan_jobs": 2
        }))
        .send()
        .await
        .expect("settings PATCH");
    assert_eq!(updated.status(), StatusCode::OK);
    let updated: Value = updated.json().await.expect("updated settings JSON");
    assert!(updated.get("enabled").is_none());
    assert_eq!(updated["inventory_cache_ttl_secs"], 3600);
    assert_eq!(updated["max_active_scan_jobs"], 2);

    let unlimited = client
        .patch(&url)
        .header(COOKIE, &session.cookie)
        .header(ORIGIN, server.base_url())
        .header("X-CSRF-Token", &session.csrf_token)
        .json(&json!({"max_active_scan_jobs": 0}))
        .send()
        .await
        .expect("set unlimited public ScanJobs");
    assert_eq!(unlimited.status(), StatusCode::OK);
    let unlimited: Value = unlimited.json().await.expect("unlimited settings JSON");
    assert_eq!(unlimited["max_active_scan_jobs"], 0);

    server.shutdown().await;
}

#[tokio::test]
async fn public_scm_settings_expose_only_the_organization_active_quota_scopes() {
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
    let session = login(&client, server.base_url()).await;
    seed_github_token_and_quota_states(server.pool(), organization_id).await;

    let response: Value = client
        .get(&settings_url)
        .header(COOKIE, session.cookie)
        .send()
        .await
        .expect("settings quota GET")
        .json()
        .await
        .expect("settings quota JSON");
    assert_eq!(response["has_github_token"], true);
    let quotas = response["rate_limits"]
        .as_array()
        .expect("quota status array");
    assert_eq!(quotas.len(), 4);

    let github_api = quotas
        .iter()
        .find(|quota| quota["provider"] == "github" && quota["channel"] == "api")
        .expect("GitHub API quota");
    assert_eq!(github_api["is_authenticated"], true);
    assert_eq!(github_api["remaining"], 120);
    assert_eq!(github_api["limit"], 5000);
    assert!(github_api.get("auth_scope").is_none());
    assert!(github_api.get("provider_user_id").is_none());

    assert!(
        quotas.iter().all(|quota| quota["remaining"] != 1),
        "quota state for an unrelated provider account must not be exposed"
    );
    assert_eq!(
        quotas
            .iter()
            .filter(|quota| quota["provider"] == "github" && quota["channel"] == "api")
            .count(),
        1,
        "only the configured GitHub account API bucket should be returned"
    );

    server.shutdown().await;
}
