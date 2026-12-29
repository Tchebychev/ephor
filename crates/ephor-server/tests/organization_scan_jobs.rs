use std::time::{Duration, Instant};

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use ephor_server::auth::bootstrap_admin_user;
use ephor_server::test_harness::{TestServer, TestServerOptions};
use reqwest::header::{COOKIE, SET_COOKIE};
use reqwest::Client;
use serde_json::{json, Value};
use uuid::Uuid;

const ADMIN_EMAIL: &str = "org-scan-jobs-admin@ephor.local";
const ADMIN_PASSWORD: &str = "Org-Scan-Jobs-Admin-86!";

struct Authed {
    cookie: String,
}

struct ProjectRoleFixture<'a> {
    email: &'a str,
    password: &'a str,
    display_name: &'a str,
    role: &'a str,
}

async fn login(client: &Client, base_url: &str, email: &str, password: &str) -> Authed {
    let response = client
        .post(format!("{base_url}/api/v1/auth/login"))
        .json(&json!({ "email": email, "password": password }))
        .send()
        .await
        .expect("login request");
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
    Authed { cookie }
}

async fn insert_queued_job(pool: &sqlx::PgPool, organization_id: Uuid, project_id: Uuid) {
    sqlx::query(
        "INSERT INTO scan_jobs (
            organization_id, project_id, trigger_kind, ref_kind, ref_short_name,
            requested_pillars, status
         )
         VALUES ($1, $2, 'manual', 'branch', 'main', ARRAY['sca'], 'queued')",
    )
    .bind(organization_id)
    .bind(project_id)
    .execute(pool)
    .await
    .expect("insert queued ScanJob");
}

async fn insert_leased_scanner_job(
    pool: &sqlx::PgPool,
    organization_id: Uuid,
    project_id: Uuid,
    worker_id: &str,
) -> Uuid {
    let scan_job_id: Uuid = sqlx::query_scalar(
        "INSERT INTO scan_jobs (
            organization_id, project_id, trigger_kind, ref_kind, ref_short_name,
            requested_pillars, status
         )
         VALUES (
            $1, $2, 'manual', 'branch', 'lease-before-running', ARRAY['sast'], 'queued'
         )
         RETURNING id",
    )
    .bind(organization_id)
    .bind(project_id)
    .fetch_one(pool)
    .await
    .expect("insert queued ScanJob");
    sqlx::query(
        "INSERT INTO jobs (
            queue, job_type, payload, status, attempts, max_attempts, locked_at, locked_by
         )
         VALUES (
            'scanner', 'execute_scan_job', $1, 'running', 1, 3, now(), $2
         )",
    )
    .bind(json!({ "scan_job_id": scan_job_id }))
    .bind(worker_id)
    .execute(pool)
    .await
    .expect("insert scanner queue lease before ScanJob starts");
    scan_job_id
}

async fn insert_scanner_worker(
    pool: &sqlx::PgPool,
    worker_id: &str,
    concurrency: i32,
    online: bool,
) {
    sqlx::query(
        "INSERT INTO scanner_workers (
            worker_id, concurrency, lease_timeout_secs, heartbeat_at, lease_expires_at
         )
         VALUES (
            $1,
            $2,
            300,
            CASE WHEN $3 THEN now() ELSE now() - INTERVAL '10 minutes' END,
            CASE WHEN $3 THEN now() + INTERVAL '5 minutes' ELSE now() - INTERVAL '5 minutes' END
         )",
    )
    .bind(worker_id)
    .bind(concurrency)
    .bind(online)
    .execute(pool)
    .await
    .expect("insert scanner worker heartbeat");
}

async fn create_project_scoped_user(
    server: &TestServer,
    client: &Client,
    organization_id: Uuid,
    project_id: Uuid,
    fixture: ProjectRoleFixture<'_>,
) -> Authed {
    let user = bootstrap_admin_user(
        server.pool(),
        organization_id,
        fixture.email,
        fixture.password,
        fixture.display_name,
        false,
    )
    .await
    .expect("create project-scoped account");
    sqlx::query("DELETE FROM organization_members WHERE user_id = $1 AND organization_id = $2")
        .bind(user.id)
        .bind(organization_id)
        .execute(server.pool())
        .await
        .expect("remove organization-level role");
    sqlx::query(
        "INSERT INTO project_members (project_id, user_id, role)
         VALUES ($1, $2, $3)",
    )
    .bind(project_id)
    .bind(user.id)
    .bind(fixture.role)
    .execute(server.pool())
    .await
    .expect("grant project role");
    login(client, server.base_url(), fixture.email, fixture.password).await
}

async fn assert_project_security_lead_cannot_list_organization_scan_jobs(
    server: &TestServer,
    client: &Client,
    organization_id: Uuid,
    project_id: Uuid,
) {
    let session = create_project_scoped_user(
        server,
        client,
        organization_id,
        project_id,
        ProjectRoleFixture {
            email: "project-scan-lead@ephor.local",
            password: "Project-Scan-Lead-86!",
            display_name: "Project Scan Lead",
            role: "security_lead",
        },
    )
    .await;
    let response = client
        .get(format!(
            "{}/api/v1/organizations/default/scan-jobs",
            server.base_url()
        ))
        .header(COOKIE, &session.cookie)
        .send()
        .await
        .expect("list organization ScanJobs as project SecurityLead");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn organization_scan_jobs_require_admin_and_report_scanner_capacity() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASSWORD.to_string()),
        run_worker: false,
        run_scanner: false,
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };
    let client = Client::new();
    let base_url = server.base_url();
    let organization_id = server.default_organization().id;
    let admin = login(&client, base_url, ADMIN_EMAIL, ADMIN_PASSWORD).await;

    let visible_project_id: Uuid = sqlx::query_scalar(
        "INSERT INTO projects (organization_id, slug, name)
         VALUES ($1, 'visible-project', 'Visible project')
         RETURNING id",
    )
    .bind(organization_id)
    .fetch_one(server.pool())
    .await
    .expect("insert project visible to project-level SecurityLead");
    let hidden_project_id: Uuid = sqlx::query_scalar(
        "INSERT INTO projects (organization_id, slug, name)
         VALUES ($1, 'hidden-project', 'Hidden project')
         RETURNING id",
    )
    .bind(organization_id)
    .fetch_one(server.pool())
    .await
    .expect("insert project outside project-level SecurityLead scope");
    insert_queued_job(server.pool(), organization_id, visible_project_id).await;
    insert_queued_job(server.pool(), organization_id, hidden_project_id).await;
    let leased_scan_job_id = insert_leased_scanner_job(
        server.pool(),
        organization_id,
        visible_project_id,
        "scanner-worker-test",
    )
    .await;
    insert_scanner_worker(server.pool(), "scanner-worker-test", 2, true).await;
    insert_scanner_worker(server.pool(), "scanner-worker-idle", 1, true).await;
    insert_scanner_worker(server.pool(), "scanner-worker-expired", 10, false).await;

    let url = format!("{base_url}/api/v1/organizations/default/scan-jobs");
    let admin_page = client
        .get(format!("{url}?limit=1&offset=0"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("list organization ScanJobs as Admin");
    assert_eq!(admin_page.status(), StatusCode::OK);
    let admin_body: Value = admin_page.json().await.expect("Admin ScanJobs JSON");
    assert_eq!(admin_body["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(admin_body["has_more"], true);
    assert!(admin_body.get("active_worker_count").is_none());
    assert_eq!(admin_body["scanner_worker_pool"]["active_slots"], 1);
    assert_eq!(admin_body["scanner_worker_pool"]["waiting_slots"], 2);
    assert_eq!(admin_body["scanner_worker_pool"]["total_slots"], 3);
    assert_eq!(
        admin_body["items"][0]["job"]["id"],
        leased_scan_job_id.to_string()
    );
    assert_eq!(admin_body["items"][0]["job"]["status"], "queued");
    assert!(admin_body["items"][0].get("worker_id").is_none());
    assert!(admin_body["items"][0].get("worker_heartbeat_at").is_none());

    assert_project_security_lead_cannot_list_organization_scan_jobs(
        &server,
        &client,
        organization_id,
        visible_project_id,
    )
    .await;

    let project_viewer_session = create_project_scoped_user(
        &server,
        &client,
        organization_id,
        visible_project_id,
        ProjectRoleFixture {
            email: "project-scan-viewer@ephor.local",
            password: "Project-Scan-Viewer-86!",
            display_name: "Project Scan Viewer",
            role: "viewer",
        },
    )
    .await;
    let denied = client
        .get(format!("{url}?limit=10&offset=0"))
        .header(COOKIE, &project_viewer_session.cookie)
        .send()
        .await
        .expect("list organization ScanJobs as Viewer");
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    server.shutdown().await;
}

#[tokio::test]
async fn idle_scanner_registers_and_renews_its_worker_heartbeat() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        run_scanner: true,
        scanner_concurrency: Some(2),
        scanner_heartbeat_interval: Some(Duration::from_millis(50)),
        scanner_lease_timeout_secs: Some(2),
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let deadline = Instant::now() + Duration::from_secs(2);
    let (worker_id, concurrency, initial_heartbeat): (String, i32, DateTime<Utc>) = loop {
        let worker = sqlx::query_as(
            "SELECT worker_id, concurrency, heartbeat_at
             FROM scanner_workers
             WHERE lease_expires_at > now()",
        )
        .fetch_optional(server.pool())
        .await
        .expect("query registered scanner worker");
        if let Some(worker) = worker {
            break worker;
        }
        assert!(Instant::now() < deadline, "scanner worker did not register");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

    assert_eq!(concurrency, 2);

    let renewed_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let heartbeat: DateTime<Utc> =
            sqlx::query_scalar("SELECT heartbeat_at FROM scanner_workers WHERE worker_id = $1")
                .bind(&worker_id)
                .fetch_one(server.pool())
                .await
                .expect("query scanner worker heartbeat");
        if heartbeat > initial_heartbeat {
            break;
        }
        assert!(
            Instant::now() < renewed_deadline,
            "scanner worker heartbeat was not renewed"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    server.shutdown().await;
}
