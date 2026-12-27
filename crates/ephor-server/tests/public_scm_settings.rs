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
    assert_eq!(initial["max_active_scan_jobs"], 1);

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

    server.shutdown().await;
}
