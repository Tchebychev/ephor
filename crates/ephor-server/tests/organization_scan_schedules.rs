use axum::http::StatusCode;
use chrono::{Duration as ChronoDuration, Utc};
use ephor_server::auth::bootstrap_admin_user;
use ephor_server::scanner::schedule::tick_due_scan_schedules_at;
use ephor_server::test_harness::{TestServer, TestServerOptions};
use reqwest::header::{COOKIE, ORIGIN, SET_COOKIE};
use reqwest::Client;
use serde_json::{json, Value};
use uuid::Uuid;

const ADMIN_EMAIL: &str = "org-scan-schedules-admin@ephor.local";
const ADMIN_PASSWORD: &str = "Org-Scan-Schedules-Admin-86!";
const LEAD_EMAIL: &str = "project-scan-scheduler@ephor.local";
const LEAD_PASSWORD: &str = "Project-Scan-Scheduler-86!";

struct Authed {
    cookie: String,
    csrf: String,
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
    let body: Value = response.json().await.expect("login JSON");
    Authed {
        cookie,
        csrf: body["csrf_token"].as_str().expect("CSRF token").to_string(),
    }
}

async fn insert_project(pool: &sqlx::PgPool, organization_id: Uuid, slug: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO projects (organization_id, slug, name)
         VALUES ($1, $2, $2)
         RETURNING id",
    )
    .bind(organization_id)
    .bind(slug)
    .fetch_one(pool)
    .await
    .expect("insert schedule target project")
}

async fn create_project_lead(
    server: &TestServer,
    client: &Client,
    organization_id: Uuid,
    project_id: Uuid,
) -> Authed {
    let user = bootstrap_admin_user(
        server.pool(),
        organization_id,
        LEAD_EMAIL,
        LEAD_PASSWORD,
        "Project Scan Scheduler",
        false,
    )
    .await
    .expect("create project-level SecurityLead account");
    sqlx::query("DELETE FROM organization_members WHERE user_id = $1 AND organization_id = $2")
        .bind(user.id)
        .bind(organization_id)
        .execute(server.pool())
        .await
        .expect("remove organization-level role");
    sqlx::query(
        "INSERT INTO project_members (project_id, user_id, role)
         VALUES ($1, $2, 'security_lead')",
    )
    .bind(project_id)
    .bind(user.id)
    .execute(server.pool())
    .await
    .expect("grant project-level SecurityLead");
    login(client, server.base_url(), LEAD_EMAIL, LEAD_PASSWORD).await
}

fn schedule_payload(all_projects: bool, project_ids: &[Uuid]) -> Value {
    json!({
        "all_projects": all_projects,
        "project_ids": project_ids,
        "cron_expr": "0 2 * * *",
        "timezone": "UTC",
        "ref_kind": "branch",
        "ref_name": null,
        "pillars": ["sca"],
        "enabled": true
    })
}

fn test_server_options() -> TestServerOptions {
    TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASSWORD.to_string()),
        run_worker: false,
        run_scanner: false,
        ..TestServerOptions::default()
    }
}

async fn assert_schedule_configuration(pool: &sqlx::PgPool, schedule_id: Uuid, project_id: Uuid) {
    let child_settings: (String, bool) = sqlx::query_as(
        "SELECT cron_expr, enabled FROM scan_schedules
         WHERE organization_schedule_id = $1 AND project_id = $2",
    )
    .bind(schedule_id)
    .bind(project_id)
    .fetch_one(pool)
    .await
    .expect("read updated per-project schedule");
    assert_eq!(child_settings, ("0 3 * * *".to_string(), false));
}

async fn assert_no_schedule_children(pool: &sqlx::PgPool, schedule_id: Uuid) {
    let remaining_children: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM scan_schedules WHERE organization_schedule_id = $1",
    )
    .bind(schedule_id)
    .fetch_one(pool)
    .await
    .expect("count deleted project schedule rows");
    assert_eq!(remaining_children, 0);
}

async fn assert_selected_schedule_excludes_later_projects(
    pool: &sqlx::PgPool,
    organization_id: Uuid,
    schedule_id: Uuid,
    selected_project_id: Uuid,
) {
    insert_project(pool, organization_id, "later-project").await;
    let tick = tick_due_scan_schedules_at(pool, Utc::now())
        .await
        .expect("reconcile organization-wide schedules");
    assert_eq!(tick.schedules_processed, 0);
    let scheduled_projects: Vec<Uuid> = sqlx::query_scalar(
        "SELECT project_id
         FROM scan_schedules
         WHERE organization_schedule_id = $1
         ORDER BY project_id",
    )
    .bind(schedule_id)
    .fetch_all(pool)
    .await
    .expect("list selected organization schedule targets");
    assert_eq!(scheduled_projects, vec![selected_project_id]);
}

#[tokio::test]
async fn project_security_lead_manages_only_selected_organization_schedule_scope() {
    let Some(server) = TestServer::spawn_with_options(test_server_options()).await else {
        return;
    };
    let client = Client::new();
    let base_url = server.base_url();
    let organization_id = server.default_organization().id;
    let managed_project_id =
        insert_project(server.pool(), organization_id, "managed-project").await;
    let hidden_project_id = insert_project(server.pool(), organization_id, "hidden-project").await;
    let lead = create_project_lead(&server, &client, organization_id, managed_project_id).await;
    let schedules_url = format!("{base_url}/api/v1/organizations/default/scan-schedules");

    let selected = client
        .post(&schedules_url)
        .header(COOKIE, &lead.cookie)
        .header(ORIGIN, base_url)
        .header("X-CSRF-Token", &lead.csrf)
        .json(&schedule_payload(false, &[managed_project_id]))
        .send()
        .await
        .expect("create selected-project organization schedule");
    assert_eq!(selected.status(), StatusCode::CREATED);
    let body: Value = selected.json().await.expect("selected schedule JSON");
    assert_eq!(body["project_ids"], json!([managed_project_id]));
    let schedule_id = body["id"].as_str().expect("schedule ID");
    let schedule_id = Uuid::parse_str(schedule_id).expect("valid schedule ID");

    let mut update = schedule_payload(false, &[managed_project_id]);
    update["cron_expr"] = json!("0 3 * * *");
    update["enabled"] = json!(false);
    let response = client
        .put(format!("{schedules_url}/{schedule_id}"))
        .header(COOKIE, &lead.cookie)
        .header(ORIGIN, base_url)
        .header("X-CSRF-Token", &lead.csrf)
        .json(&update)
        .send()
        .await
        .expect("update organization cron schedule");
    assert_eq!(response.status(), StatusCode::OK);
    assert_schedule_configuration(server.pool(), schedule_id, managed_project_id).await;

    assert_selected_schedule_excludes_later_projects(
        server.pool(),
        organization_id,
        schedule_id,
        managed_project_id,
    )
    .await;

    let forbidden = client
        .post(&schedules_url)
        .header(COOKIE, &lead.cookie)
        .header(ORIGIN, base_url)
        .header("X-CSRF-Token", &lead.csrf)
        .json(&schedule_payload(false, &[hidden_project_id]))
        .send()
        .await
        .expect("reject schedule for an inaccessible project");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    let visible: Value = client
        .get(&schedules_url)
        .header(COOKIE, &lead.cookie)
        .send()
        .await
        .expect("list schedules as project SecurityLead")
        .json()
        .await
        .expect("schedule list JSON");
    assert_eq!(visible.as_array().map(Vec::len), Some(1));
    assert_eq!(visible[0]["id"], schedule_id.to_string());

    let project_schedule_list: Vec<Value> = client
        .get(format!(
            "{base_url}/api/v1/organizations/default/projects/managed-project/scan-schedules"
        ))
        .header(COOKIE, &lead.cookie)
        .send()
        .await
        .expect("list project-only schedules")
        .json()
        .await
        .expect("project schedule list JSON");
    assert!(
        project_schedule_list.is_empty(),
        "organization schedules are not exposed as independently managed project schedules"
    );

    let deleted = client
        .delete(format!("{schedules_url}/{schedule_id}"))
        .header(COOKIE, &lead.cookie)
        .header(ORIGIN, base_url)
        .header("X-CSRF-Token", &lead.csrf)
        .send()
        .await
        .expect("delete organization cron schedule");
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    assert_no_schedule_children(server.pool(), schedule_id).await;

    server.shutdown().await;
}

#[tokio::test]
async fn organization_admin_can_schedule_all_current_and_future_projects() {
    let Some(server) = TestServer::spawn_with_options(test_server_options()).await else {
        return;
    };
    let client = Client::new();
    let base_url = server.base_url();
    let organization_id = server.default_organization().id;
    let first_project = insert_project(server.pool(), organization_id, "first-project").await;
    let second_project = insert_project(server.pool(), organization_id, "second-project").await;
    let admin = login(&client, base_url, ADMIN_EMAIL, ADMIN_PASSWORD).await;
    let response = client
        .post(format!(
            "{base_url}/api/v1/organizations/default/scan-schedules"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base_url)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&schedule_payload(true, &[]))
        .send()
        .await
        .expect("create organization-wide schedule as Admin");

    assert_eq!(response.status(), StatusCode::CREATED);
    let body: Value = response.json().await.expect("all-projects schedule JSON");
    assert_eq!(body["all_projects"], true);
    let schedule_id =
        Uuid::parse_str(body["id"].as_str().expect("schedule ID")).expect("valid schedule ID");
    let project_ids = body["project_ids"].as_array().expect("project IDs");
    assert_eq!(project_ids.len(), 2);
    assert!(project_ids.contains(&json!(first_project)));
    assert!(project_ids.contains(&json!(second_project)));

    let later_project = insert_project(server.pool(), organization_id, "later-project").await;
    let now = Utc::now();
    sqlx::query(
        "UPDATE scan_schedules
         SET next_run_at = $2
         WHERE organization_schedule_id = $1",
    )
    .bind(schedule_id)
    .bind(now + ChronoDuration::days(1))
    .execute(server.pool())
    .await
    .expect("defer current schedule occurrences");
    let tick = tick_due_scan_schedules_at(server.pool(), now)
        .await
        .expect("reconcile newly added organization project");
    assert_eq!(tick.schedules_processed, 0);
    assert_eq!(tick.jobs_created, 0);
    let scheduled_projects: Vec<Uuid> = sqlx::query_scalar(
        "SELECT project_id
         FROM scan_schedules
         WHERE organization_schedule_id = $1
         ORDER BY project_id",
    )
    .bind(schedule_id)
    .fetch_all(server.pool())
    .await
    .expect("list organization schedule project rows");
    assert_eq!(scheduled_projects.len(), 3);
    assert!(scheduled_projects.contains(&later_project));
    let later_settings: (String, bool) = sqlx::query_as(
        "SELECT cron_expr, enabled FROM scan_schedules
         WHERE organization_schedule_id = $1 AND project_id = $2",
    )
    .bind(schedule_id)
    .bind(later_project)
    .fetch_one(server.pool())
    .await
    .expect("read new project's organization schedule");
    assert_eq!(later_settings, ("0 2 * * *".to_string(), true));

    server.shutdown().await;
}
