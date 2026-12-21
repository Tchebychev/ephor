use reqwest::header::COOKIE;
use reqwest::StatusCode;
use serde_json::Value;

use ephor_server::test_harness::{TestServer, TestServerOptions};

const ADMIN_EMAIL: &str = "admin@integration-health.test";
const ADMIN_PASSWORD: &str = "Admin-Integration-Health-2026!";
const DEVELOPER_EMAIL: &str = "developer@integration-health.test";
const DEVELOPER_PASSWORD: &str = "Developer-Integration-Health-2026!";

async fn login(
    client: &reqwest::Client,
    base_url: &str,
    email: &str,
    password: &str,
) -> (String, String) {
    let response = client
        .post(format!("{base_url}/api/v1/auth/login"))
        .json(&serde_json::json!({ "email": email, "password": password }))
        .send()
        .await
        .expect("login request");
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = response
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .expect("session cookie")
        .to_str()
        .expect("cookie string")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_string();
    let body: Value = response.json().await.expect("login JSON");
    let csrf = body["csrf_token"].as_str().expect("csrf token").to_string();
    (cookie, csrf)
}

async fn create_user(
    client: &reqwest::Client,
    base_url: &str,
    admin_cookie: &str,
    admin_csrf: &str,
    user: Value,
) {
    let response = client
        .post(format!("{base_url}/api/v1/organizations/default/users"))
        .header(COOKIE, admin_cookie)
        .header("origin", base_url)
        .header("x-csrf-token", admin_csrf)
        .json(&user)
        .send()
        .await
        .expect("create user");
    assert_eq!(response.status(), StatusCode::CREATED);
}

async fn get_integration_health(
    client: &reqwest::Client,
    base_url: &str,
    cookie: &str,
) -> reqwest::Response {
    client
        .get(format!(
            "{base_url}/api/v1/organizations/default/integrations/health"
        ))
        .header(COOKIE, cookie)
        .send()
        .await
        .expect("GET integration health")
}

async fn seed_oidc_health_providers(
    pool: &sqlx::PgPool,
    organization_id: uuid::Uuid,
) -> uuid::Uuid {
    let enabled_provider_id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO oidc_providers (organization_id, slug, display_name, issuer_url, client_id)
         VALUES ($1, 'health-enabled', 'Enabled SSO', 'https://idp.example.test', 'ephor-client')
         RETURNING id",
    )
    .bind(organization_id)
    .fetch_one(pool)
    .await
    .expect("seed enabled OIDC provider");

    sqlx::query(
        "INSERT INTO oidc_providers (
            organization_id, slug, display_name, issuer_url, client_id, enabled
         ) VALUES ($1, 'health-disabled', 'Disabled SSO', 'https://disabled.example.test', 'ephor-client', FALSE)",
    )
    .bind(organization_id)
    .execute(pool)
    .await
    .expect("seed disabled OIDC provider");

    enabled_provider_id
}

#[tokio::test]
async fn integration_health_api_shows_enabled_connection_state_only_to_authorized_users() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASSWORD.to_string()),
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let pool = server.pool();
    let enabled_provider_id =
        seed_oidc_health_providers(pool, server.default_organization().id).await;
    let client = reqwest::Client::new();
    let (admin_cookie, admin_csrf) =
        login(&client, server.base_url(), ADMIN_EMAIL, ADMIN_PASSWORD).await;

    let response = get_integration_health(&client, server.base_url(), &admin_cookie).await;
    assert_eq!(response.status(), StatusCode::OK);

    let health: Vec<Value> = response.json().await.expect("integration health JSON");
    assert_eq!(health.len(), 1);
    assert_eq!(health[0]["provider"], "oidc");
    assert_eq!(health[0]["integration_id"], enabled_provider_id.to_string());
    assert_eq!(health[0]["name"], "Enabled SSO");
    assert_eq!(health[0]["status"], "unknown");
    assert!(health[0]["last_checked_at"].is_null());
    assert!(health[0]["last_success_at"].is_null());
    let serialized = serde_json::to_string(&health).expect("serialize health response");
    assert!(!serialized.contains("issuer_url"));
    assert!(!serialized.contains("client_id"));

    create_user(
        &client,
        server.base_url(),
        &admin_cookie,
        &admin_csrf,
        serde_json::json!({
            "email": DEVELOPER_EMAIL,
            "display_name": "Health Viewer",
            "password": DEVELOPER_PASSWORD,
            "role": "developer"
        }),
    )
    .await;

    let (developer_cookie, _) = login(
        &client,
        server.base_url(),
        DEVELOPER_EMAIL,
        DEVELOPER_PASSWORD,
    )
    .await;
    let forbidden = get_integration_health(&client, server.base_url(), &developer_cookie).await;
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    create_user(
        &client,
        server.base_url(),
        &admin_cookie,
        &admin_csrf,
        serde_json::json!({
            "email": "security-lead@integration-health.test",
            "display_name": "Health Security Lead",
            "password": "Security-Lead-Integration-Health-2026!",
            "role": "security_lead"
        }),
    )
    .await;

    let (security_lead_cookie, _) = login(
        &client,
        server.base_url(),
        "security-lead@integration-health.test",
        "Security-Lead-Integration-Health-2026!",
    )
    .await;
    let visible_to_security_lead =
        get_integration_health(&client, server.base_url(), &security_lead_cookie).await;
    assert_eq!(visible_to_security_lead.status(), StatusCode::OK);
    let security_lead_health: Vec<Value> = visible_to_security_lead
        .json()
        .await
        .expect("SecurityLead health JSON");
    assert_eq!(security_lead_health, Vec::<Value>::new());

    server.shutdown().await;
}

#[tokio::test]
async fn webhook_health_uses_real_delivery_history_without_synthetic_probes() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASSWORD.to_string()),
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let pool = server.pool();
    let org_id = server.default_organization().id;
    let unknown_id = seed_webhook(pool, org_id, "Unknown webhook", &[]).await;
    let healthy_id = seed_webhook(
        pool,
        org_id,
        "Healthy webhook",
        &[("delivered", 1, Some(1))],
    )
    .await;
    let degraded_id = seed_webhook(
        pool,
        org_id,
        "Degraded webhook",
        &[("dead_letter", 1, Some(1))],
    )
    .await;
    let failing_id = seed_webhook(
        pool,
        org_id,
        "Failing webhook",
        &[("dead_letter", 2, Some(2)), ("dead_letter", 1, Some(1))],
    )
    .await;
    let stale_id = seed_webhook(pool, org_id, "Stale webhook", &[("delivered", 8, Some(8))]).await;
    let pending_id = seed_webhook(pool, org_id, "Pending webhook", &[("pending", 8, None)]).await;

    let client = reqwest::Client::new();
    let (admin_cookie, _) = login(&client, server.base_url(), ADMIN_EMAIL, ADMIN_PASSWORD).await;
    let response = client
        .get(format!(
            "{}/api/v1/organizations/default/integrations/health",
            server.base_url()
        ))
        .header(COOKIE, admin_cookie)
        .send()
        .await
        .expect("GET webhook health");
    assert_eq!(response.status(), StatusCode::OK);

    let health: Vec<Value> = response.json().await.expect("webhook health JSON");
    let webhook_status = |id: uuid::Uuid| {
        health
            .iter()
            .find(|row| row["integration_id"] == id.to_string())
            .expect("webhook health row")
            .clone()
    };
    assert_eq!(webhook_status(unknown_id)["status"], "unknown");
    assert_eq!(webhook_status(healthy_id)["status"], "healthy");
    assert_eq!(webhook_status(degraded_id)["status"], "degraded");
    assert_eq!(webhook_status(failing_id)["status"], "failing");
    assert_eq!(webhook_status(stale_id)["status"], "stale");
    assert_eq!(webhook_status(pending_id)["status"], "unknown");

    let delivery_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM webhook_deliveries WHERE webhook_id = ANY($1)")
            .bind(vec![
                unknown_id,
                healthy_id,
                degraded_id,
                failing_id,
                stale_id,
                pending_id,
            ])
            .fetch_one(pool)
            .await
            .expect("count webhook deliveries");
    assert_eq!(delivery_count, 6);

    server.shutdown().await;
}

#[tokio::test]
async fn prometheus_health_metrics_are_provider_aggregated_and_do_not_expose_connection_ids() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        enable_metrics_listener: true,
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let pool = server.pool();
    let org_id = server.default_organization().id;
    let healthy_provider_id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO oidc_providers (
            organization_id, slug, display_name, issuer_url, client_id
         ) VALUES ($1, 'metrics-healthy', 'Health Metrics Healthy', 'https://healthy.idp.test', 'client')
         RETURNING id",
    )
    .bind(org_id)
    .fetch_one(pool)
    .await
    .expect("seed healthy OIDC provider");
    let failing_provider_id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO oidc_providers (
            organization_id, slug, display_name, issuer_url, client_id
         ) VALUES ($1, 'metrics-failing', 'Health Metrics Failing', 'https://failing.idp.test', 'client')
         RETURNING id",
    )
    .bind(org_id)
    .fetch_one(pool)
    .await
    .expect("seed failing OIDC provider");

    sqlx::query(
        "INSERT INTO integration_health_checks (
            provider, integration_id, organization_id, status, consecutive_failures,
            last_checked_at, last_success_at, next_check_at, source_updated_at
         )
         SELECT 'oidc', id, organization_id,
                CASE WHEN slug = 'metrics-healthy' THEN 'healthy' ELSE 'failing' END,
                CASE WHEN slug = 'metrics-healthy' THEN 0 ELSE 2 END,
                now() - INTERVAL '1 minute',
                now() - CASE WHEN slug = 'metrics-healthy'
                             THEN INTERVAL '5 minutes'
                             ELSE INTERVAL '20 minutes'
                        END,
                now() + INTERVAL '5 minutes',
                updated_at
         FROM oidc_providers
         WHERE id = ANY($1)",
    )
    .bind(vec![healthy_provider_id, failing_provider_id])
    .execute(pool)
    .await
    .expect("seed integration health state");

    let metrics_url = server.metrics_base_url().expect("metrics listener URL");
    let response = reqwest::Client::new()
        .get(format!("{metrics_url}/metrics"))
        .send()
        .await
        .expect("GET internal metrics");
    assert_eq!(response.status(), StatusCode::OK);
    let metrics = response.text().await.expect("metrics text");
    assert!(metrics.contains("ephor_integration_up{provider=\"oidc\"} 0"));
    assert!(
        metrics.contains("ephor_integration_connections{provider=\"oidc\",status=\"healthy\"} 1")
    );
    assert!(
        metrics.contains("ephor_integration_connections{provider=\"oidc\",status=\"failing\"} 1")
    );
    assert!(
        metrics.contains("ephor_integration_last_success_timestamp_seconds{provider=\"oidc\"} ")
    );
    assert!(!metrics.contains(&healthy_provider_id.to_string()));
    assert!(!metrics.contains(&failing_provider_id.to_string()));
    assert!(!metrics.contains("healthy.idp.test"));
    assert!(!metrics.contains("failing.idp.test"));

    server.shutdown().await;
}

async fn seed_webhook(
    pool: &sqlx::PgPool,
    organization_id: uuid::Uuid,
    name: &str,
    deliveries: &[(&str, i32, Option<i32>)],
) -> uuid::Uuid {
    let secret_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO encrypted_secrets (id, organization_id, purpose, key_id, nonce, ciphertext)
         VALUES ($1, $2, 'outbound_webhook_signing_secret', 'test-key',
                 decode(repeat('01', 12), 'hex'), decode(repeat('02', 16), 'hex'))",
    )
    .bind(secret_id)
    .bind(organization_id)
    .execute(pool)
    .await
    .expect("seed encrypted webhook secret");

    let webhook_id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO outbound_webhooks (
            organization_id, name, target_url, signing_secret_id, subscribed_events
         ) VALUES ($1, $2, 'https://receiver.example.test/webhook', $3, ARRAY['scan.completed'])
         RETURNING id",
    )
    .bind(organization_id)
    .bind(name)
    .bind(secret_id)
    .fetch_one(pool)
    .await
    .expect("seed outbound webhook");

    for (index, (status, days_ago, last_attempt_days_ago)) in deliveries.iter().enumerate() {
        let delivery_id = format!("msg_{}_{}", webhook_id.simple(), index);
        sqlx::query(
            "INSERT INTO webhook_deliveries (
                id, webhook_id, event_type, payload_json, status, attempt_count, max_attempts,
                last_attempt_at, delivered_at, created_at
             ) VALUES (
                $1, $2, 'scan.completed', '{}'::jsonb, $3,
                CASE WHEN $5::int IS NULL THEN 0 ELSE 1 END, 5,
                CASE WHEN $5::int IS NOT NULL
                     THEN now() - ($5::int * INTERVAL '1 day')
                     ELSE NULL
                END,
                CASE WHEN $3 = 'delivered' AND $5::int IS NOT NULL
                     THEN now() - ($5::int * INTERVAL '1 day')
                     ELSE NULL
                END,
                now() - ($4::int * INTERVAL '1 day')
             )",
        )
        .bind(delivery_id)
        .bind(webhook_id)
        .bind(status)
        .bind(days_ago)
        .bind(last_attempt_days_ago)
        .execute(pool)
        .await
        .expect("seed webhook delivery");
    }

    webhook_id
}
