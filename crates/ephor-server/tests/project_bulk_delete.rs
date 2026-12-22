use reqwest::header::{COOKIE, ORIGIN, SET_COOKIE};
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use uuid::Uuid;

use ephor_server::test_harness::{TestServer, TestServerOptions};

const ADMIN_EMAIL: &str = "admin@bulk-delete.test";
const ADMIN_PASSWORD: &str = "Bulk-Delete-Admin-2026!";
const LEAD_EMAIL: &str = "lead@bulk-delete.test";
const LEAD_PASSWORD: &str = "Bulk-Delete-Lead-2026!";

struct Session {
    cookie: String,
    csrf: String,
}

async fn start_server() -> Option<TestServer> {
    TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASSWORD.to_string()),
        ..TestServerOptions::default()
    })
    .await
}

async fn login(client: &Client, base_url: &str, email: &str, password: &str) -> Session {
    let response = client
        .post(format!("{base_url}/api/v1/auth/login"))
        .json(&json!({ "email": email, "password": password }))
        .send()
        .await
        .expect("login request");
    assert_eq!(response.status(), StatusCode::OK);

    let cookie = response
        .headers()
        .get(SET_COOKIE)
        .expect("session cookie")
        .to_str()
        .expect("cookie string")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_string();
    let body: Value = response.json().await.expect("login JSON");
    Session {
        cookie,
        csrf: body["csrf_token"].as_str().expect("CSRF token").to_string(),
    }
}

async fn create_project(
    client: &Client,
    base_url: &str,
    session: &Session,
    org_slug: &str,
    slug: &str,
) -> Uuid {
    let response = client
        .post(format!(
            "{base_url}/api/v1/organizations/{org_slug}/projects"
        ))
        .header(COOKIE, &session.cookie)
        .header(ORIGIN, base_url)
        .header("X-CSRF-Token", &session.csrf)
        .json(&json!({ "slug": slug, "name": slug }))
        .send()
        .await
        .expect("create project");
    assert_eq!(response.status(), StatusCode::CREATED);
    let project: Value = response.json().await.expect("project JSON");
    Uuid::parse_str(project["id"].as_str().expect("project id")).expect("UUID project id")
}

async fn request_bulk_delete(
    client: &Client,
    base_url: &str,
    session: &Session,
    org_slug: &str,
    project_ids: &[Uuid],
) -> reqwest::Response {
    client
        .post(format!(
            "{base_url}/api/v1/organizations/{org_slug}/projects/bulk-delete"
        ))
        .header(COOKIE, &session.cookie)
        .header(ORIGIN, base_url)
        .header("X-CSRF-Token", &session.csrf)
        .json(&json!({ "project_ids": project_ids }))
        .send()
        .await
        .expect("bulk delete request")
}

async fn list_projects(
    client: &Client,
    base_url: &str,
    session: &Session,
    org: &str,
) -> Vec<Value> {
    client
        .get(format!("{base_url}/api/v1/organizations/{org}/projects"))
        .header(COOKIE, &session.cookie)
        .send()
        .await
        .expect("list projects")
        .json()
        .await
        .expect("project list JSON")
}

#[tokio::test]
async fn bulk_project_delete_is_admin_only_and_rejects_invalid_batches_atomically() {
    let Some(server) = start_server().await else {
        return;
    };
    let client = Client::new();
    let base_url = server.base_url();
    let admin = login(&client, base_url, ADMIN_EMAIL, ADMIN_PASSWORD).await;

    let other_org = client
        .post(format!("{base_url}/api/v1/organizations"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base_url)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "slug": "second-org", "name": "Second Org" }))
        .send()
        .await
        .expect("create second organization");
    assert_eq!(other_org.status(), StatusCode::CREATED);

    let project_id = create_project(&client, base_url, &admin, "default", "bulk-one").await;
    let foreign_project_id =
        create_project(&client, base_url, &admin, "second-org", "foreign-project").await;

    let lead_created = client
        .post(format!("{base_url}/api/v1/organizations/default/users"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base_url)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "email": LEAD_EMAIL,
            "display_name": "Security Lead",
            "password": LEAD_PASSWORD,
            "role": "security_lead"
        }))
        .send()
        .await
        .expect("create security lead");
    assert_eq!(lead_created.status(), StatusCode::CREATED);
    let lead = login(&client, base_url, LEAD_EMAIL, LEAD_PASSWORD).await;

    let forbidden = request_bulk_delete(&client, base_url, &lead, "default", &[project_id]).await;
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    let invalid_batches = [Vec::new(), vec![project_id, project_id]];
    for ids in invalid_batches {
        let invalid = request_bulk_delete(&client, base_url, &admin, "default", &ids).await;
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    }

    let too_many_ids: Vec<Uuid> = (0..1001).map(|_| Uuid::new_v4()).collect();
    let oversized = request_bulk_delete(&client, base_url, &admin, "default", &too_many_ids).await;
    assert_eq!(oversized.status(), StatusCode::BAD_REQUEST);

    let partially_valid = request_bulk_delete(
        &client,
        base_url,
        &admin,
        "default",
        &[project_id, foreign_project_id],
    )
    .await;
    assert_eq!(partially_valid.status(), StatusCode::NOT_FOUND);

    let default_projects = list_projects(&client, base_url, &admin, "default").await;
    assert_eq!(default_projects.len(), 1);
    assert_eq!(default_projects[0]["id"], project_id.to_string());

    let foreign_projects = list_projects(&client, base_url, &admin, "second-org").await;
    assert_eq!(foreign_projects.len(), 1);
    assert_eq!(foreign_projects[0]["id"], foreign_project_id.to_string());

    server.shutdown().await;
}

#[tokio::test]
async fn bulk_project_delete_removes_selected_projects_and_audits_each_one() {
    let Some(server) = start_server().await else {
        return;
    };
    let client = Client::new();
    let base_url = server.base_url();
    let admin = login(&client, base_url, ADMIN_EMAIL, ADMIN_PASSWORD).await;
    let project_ids = [
        create_project(&client, base_url, &admin, "default", "bulk-one").await,
        create_project(&client, base_url, &admin, "default", "bulk-two").await,
        create_project(&client, base_url, &admin, "default", "bulk-keep").await,
    ];

    let deleted = request_bulk_delete(
        &client,
        base_url,
        &admin,
        "default",
        &[project_ids[0], project_ids[1]],
    )
    .await;
    assert_eq!(deleted.status(), StatusCode::OK);
    let deleted: Value = deleted.json().await.expect("bulk delete JSON");
    assert_eq!(deleted["deleted_count"], 2);

    let projects = list_projects(&client, base_url, &admin, "default").await;
    assert_eq!(projects.len(), 1);
    assert_eq!(projects[0]["id"], project_ids[2].to_string());

    let audit_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs
         WHERE organization_id = $1 AND action = 'project.deleted' AND target_type = 'project'",
    )
    .bind(server.default_organization().id)
    .fetch_one(server.pool())
    .await
    .expect("count project deletion audit events");
    assert_eq!(audit_count, 2);

    server.shutdown().await;
}
