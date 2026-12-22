use reqwest::header::{COOKIE, ORIGIN};
use reqwest::{Client, StatusCode};
use serde_json::{json, Map, Value};

use ephor_server::test_harness::{TestServer, TestServerOptions};

const ADMIN_EMAIL: &str = "admin@project-tags.test";
const ADMIN_PASSWORD: &str = "Project-Tags-Admin-2026!";

struct Session {
    cookie: String,
    csrf: String,
}

async fn login(client: &Client, base_url: &str) -> Session {
    let response = client
        .post(format!("{base_url}/api/v1/auth/login"))
        .json(&json!({ "email": ADMIN_EMAIL, "password": ADMIN_PASSWORD }))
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

    Session { cookie, csrf }
}

#[tokio::test]
async fn project_tags_are_returned_listed_updated_and_cleared() {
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
    let base_url = server.base_url();
    let session = login(&client, base_url).await;
    let project_url = format!("{base_url}/api/v1/organizations/default/projects");
    let initial_tags = json!({
        "team": "application-security",
        "data-classification": "internal"
    });

    let created = client
        .post(&project_url)
        .header(COOKIE, &session.cookie)
        .header(ORIGIN, base_url)
        .header("X-CSRF-Token", &session.csrf)
        .json(&json!({
            "slug": "tagged-project",
            "name": "Tagged Project",
            "tags": initial_tags
        }))
        .send()
        .await
        .expect("create project with tags");
    assert_eq!(created.status(), StatusCode::CREATED);
    let created: Value = created.json().await.expect("created project JSON");
    assert_eq!(created["tags"], initial_tags);

    let listed: Vec<Value> = client
        .get(&project_url)
        .header(COOKIE, &session.cookie)
        .send()
        .await
        .expect("list projects")
        .json()
        .await
        .expect("project list JSON");
    assert_eq!(listed[0]["tags"], initial_tags);

    let updated_tags = json!({
        "team": "platform-security",
        "environment": "production"
    });
    let project_url = format!("{project_url}/tagged-project");
    let updated = client
        .patch(&project_url)
        .header(COOKIE, &session.cookie)
        .header(ORIGIN, base_url)
        .header("X-CSRF-Token", &session.csrf)
        .json(&json!({ "tags": updated_tags }))
        .send()
        .await
        .expect("replace project tags");
    assert_eq!(updated.status(), StatusCode::OK);
    let updated: Value = updated.json().await.expect("updated project JSON");
    assert_eq!(updated["tags"], updated_tags);

    let unchanged = client
        .patch(&project_url)
        .header(COOKIE, &session.cookie)
        .header(ORIGIN, base_url)
        .header("X-CSRF-Token", &session.csrf)
        .json(&json!({ "name": "Renamed Project" }))
        .send()
        .await
        .expect("update project without changing tags");
    assert_eq!(unchanged.status(), StatusCode::OK);
    let unchanged: Value = unchanged.json().await.expect("project JSON");
    assert_eq!(unchanged["tags"], updated_tags);

    let cleared = client
        .patch(&project_url)
        .header(COOKIE, &session.cookie)
        .header(ORIGIN, base_url)
        .header("X-CSRF-Token", &session.csrf)
        .json(&json!({ "tags": {} }))
        .send()
        .await
        .expect("clear project tags");
    assert_eq!(cleared.status(), StatusCode::OK);
    let cleared: Value = cleared.json().await.expect("project JSON");
    assert_eq!(cleared["tags"], json!({}));

    server.shutdown().await;
}

#[tokio::test]
async fn project_tag_limits_are_validated_before_creating_a_project() {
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
    let base_url = server.base_url();
    let session = login(&client, base_url).await;
    let project_url = format!("{base_url}/api/v1/organizations/default/projects");
    let mut too_many_tags = Map::new();
    for index in 0..51 {
        too_many_tags.insert(format!("key-{index}"), json!("value"));
    }
    let mut too_long_key = Map::new();
    too_long_key.insert("k".repeat(65), json!("value"));

    let invalid_tags = [
        json!({ "": "value" }),
        json!({ "key": "" }),
        Value::Object(too_long_key),
        json!({ "key": "v".repeat(257) }),
        Value::Object(too_many_tags),
    ];

    for (index, tags) in invalid_tags.into_iter().enumerate() {
        let response = client
            .post(&project_url)
            .header(COOKIE, &session.cookie)
            .header(ORIGIN, base_url)
            .header("X-CSRF-Token", &session.csrf)
            .json(&json!({
                "slug": format!("invalid-tags-{index}"),
                "name": "Invalid Tags",
                "tags": tags
            }))
            .send()
            .await
            .expect("create project with invalid tags");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    server.shutdown().await;
}
