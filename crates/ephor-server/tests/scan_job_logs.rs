use axum::http::{header::COOKIE, StatusCode};
use ephor_server::scanner::logs::{append_scan_job_log, ScanJobLogLevel};
use ephor_server::test_harness::{TestServer, TestServerOptions};
use reqwest::Client;
use sqlx::query_scalar;
use std::time::Duration;
use uuid::Uuid;

const ADMIN_EMAIL: &str = "admin@scan-job-logs.test";

async fn login(client: &Client, base_url: &str, password: &str) -> String {
    let response = client
        .post(format!("{base_url}/api/v1/auth/login"))
        .json(&serde_json::json!({ "email": ADMIN_EMAIL, "password": password }))
        .send()
        .await
        .expect("login request");
    assert_eq!(response.status(), StatusCode::OK);
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .find_map(|value| value.to_str().ok())
        .expect("session cookie")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_string()
}

struct ScanJobLogFixture {
    server: TestServer,
    client: Client,
    url: String,
    cookie: String,
    job_id: Uuid,
}

async fn scan_job_log_fixture() -> Option<ScanJobLogFixture> {
    let password = ["Logs", "E2E", "Admin", "2026!"].join("-");
    let server = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(password.clone()),
        run_worker: false,
        run_scanner: false,
        ..TestServerOptions::default()
    })
    .await?;

    let organization_id = server.default_organization().id;
    let project_id: Uuid = query_scalar(
        "INSERT INTO projects (organization_id, slug, name, default_branch)
         VALUES ($1, 'scan-log-app', 'Scan Log App', 'main')
         RETURNING id",
    )
    .bind(organization_id)
    .fetch_one(server.pool())
    .await
    .expect("seed project");
    let other_project_id: Uuid = query_scalar(
        "INSERT INTO projects (organization_id, slug, name, default_branch)
         VALUES ($1, 'other-project', 'Other Project', 'main')
         RETURNING id",
    )
    .bind(organization_id)
    .fetch_one(server.pool())
    .await
    .expect("seed unrelated project");
    let other_job_id: Uuid = query_scalar(
        "INSERT INTO scan_jobs (
            organization_id, project_id, trigger_kind, ref_kind, ref_short_name,
            requested_pillars, status
         )
         VALUES ($1, $2, 'manual', 'branch', 'main', ARRAY['sast'], 'queued')
         RETURNING id",
    )
    .bind(organization_id)
    .bind(other_project_id)
    .fetch_one(server.pool())
    .await
    .expect("seed unrelated ScanJob");
    append_scan_job_log(
        server.pool(),
        other_job_id,
        ScanJobLogLevel::Info,
        "Log d’un autre projet.",
    )
    .await
    .expect("seed unrelated ScanJob log");

    let job_id: Uuid = query_scalar(
        "INSERT INTO scan_jobs (
            organization_id, project_id, trigger_kind, ref_kind, ref_short_name,
            requested_pillars, status
         )
         VALUES ($1, $2, 'manual', 'branch', 'main', ARRAY['sast'], 'queued')
         RETURNING id",
    )
    .bind(organization_id)
    .bind(project_id)
    .fetch_one(server.pool())
    .await
    .expect("seed queued ScanJob");
    append_scan_job_log(
        server.pool(),
        job_id,
        ScanJobLogLevel::Info,
        "Analyse serveur ajoutée à la file.",
    )
    .await
    .expect("seed first ScanJob log");

    let client = Client::new();
    let url = format!(
        "{}/api/v1/organizations/default/projects/scan-log-app/scan-jobs/{job_id}/logs",
        server.base_url()
    );
    let cookie = login(&client, server.base_url(), &password).await;

    Some(ScanJobLogFixture {
        server,
        client,
        url,
        cookie,
        job_id,
    })
}

#[tokio::test]
async fn scan_job_log_stream_delivers_live_and_replayed_events() {
    let Some(fixture) = scan_job_log_fixture().await else {
        return;
    };
    let ScanJobLogFixture {
        server,
        client,
        url,
        cookie,
        job_id,
    } = fixture;

    let mut logs = client
        .get(&url)
        .header(COOKIE, cookie.clone())
        .send()
        .await
        .expect("scan job log stream");
    assert_eq!(logs.status(), StatusCode::OK);
    assert!(
        logs.headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("text/event-stream")),
        "the log route must return an SSE stream"
    );
    let first_event = read_sse_until(&mut logs, "Analyse serveur ajoutée à la file.").await;
    assert!(first_event.contains("event: log"));
    assert!(first_event.contains("id: 1"));

    append_scan_job_log(
        server.pool(),
        job_id,
        ScanJobLogLevel::Info,
        "Moteur SAST démarré.",
    )
    .await
    .expect("append live ScanJob log");
    let live_event = read_sse_until(&mut logs, "Moteur SAST démarré.").await;
    assert!(live_event.contains("event: log"));
    assert!(live_event.contains("id: 2"));

    sqlx::query(
        "UPDATE scan_jobs SET status = 'succeeded', finished_at = now(), updated_at = now()
         WHERE id = $1",
    )
    .bind(job_id)
    .execute(server.pool())
    .await
    .expect("finish ScanJob");
    let completion_event = read_sse_until(&mut logs, "event: complete").await;
    assert!(completion_event.contains("succeeded"));
    drop(logs);

    let replayed = client
        .get(&url)
        .header(COOKIE, cookie.clone())
        .send()
        .await
        .expect("replay completed ScanJob logs");
    assert_eq!(replayed.status(), StatusCode::OK);
    let replayed_body = tokio::time::timeout(Duration::from_secs(3), replayed.text())
        .await
        .expect("completed SSE stream must close")
        .expect("read completed SSE stream");
    assert!(replayed_body.contains("Analyse serveur ajoutée à la file."));
    assert!(replayed_body.contains("Moteur SAST démarré."));
    assert!(!replayed_body.contains("Log d’un autre projet."));
    assert!(replayed_body.contains("event: complete"));

    let resumed = client
        .get(&url)
        .header(COOKIE, cookie)
        .header("Last-Event-ID", "1")
        .send()
        .await
        .expect("resume SSE stream from cursor");
    assert_eq!(resumed.status(), StatusCode::OK);
    let resumed_body = tokio::time::timeout(Duration::from_secs(3), resumed.text())
        .await
        .expect("resumed SSE stream must close")
        .expect("read resumed SSE stream");
    assert!(!resumed_body.contains("Analyse serveur ajoutée à la file."));
    assert!(resumed_body.contains("Moteur SAST démarré."));

    server.shutdown().await;
}

#[tokio::test]
async fn scan_job_log_stream_checks_auth_project_scope_and_cursor() {
    let Some(fixture) = scan_job_log_fixture().await else {
        return;
    };
    let ScanJobLogFixture {
        server,
        client,
        url,
        cookie,
        job_id,
    } = fixture;

    let unauthenticated = client
        .get(&url)
        .send()
        .await
        .expect("unauthenticated logs request");
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let invalid_cursor = client
        .get(&url)
        .header(COOKIE, cookie.clone())
        .header("Last-Event-ID", "not-an-integer")
        .send()
        .await
        .expect("invalid cursor request");
    assert_eq!(invalid_cursor.status(), StatusCode::BAD_REQUEST);

    let wrong_project = client
        .get(format!(
            "{}/api/v1/organizations/default/projects/other-project/scan-jobs/{job_id}/logs",
            server.base_url()
        ))
        .header(COOKIE, cookie)
        .send()
        .await
        .expect("wrong-project logs request");
    assert_eq!(wrong_project.status(), StatusCode::NOT_FOUND);

    server.shutdown().await;
}

async fn read_sse_until(response: &mut reqwest::Response, expected: &str) -> String {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut body = String::new();
    while !body.contains(expected) {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let chunk = tokio::time::timeout(remaining, response.chunk())
            .await
            .expect("SSE event arrived before deadline")
            .expect("SSE response chunk");
        let Some(chunk) = chunk else {
            panic!("SSE stream closed before receiving {expected}");
        };
        body.push_str(&String::from_utf8_lossy(&chunk));
    }
    body
}
