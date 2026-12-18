use std::time::Duration;

use axum::middleware::from_fn_with_state;
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use ephor_server::auth::token::{verify_bearer_token, BearerApiToken};
use ephor_server::config::ServerConfig;
use ephor_server::middleware::session_and_csrf_middleware;
use ephor_server::state::AppState;
use ephor_server::test_harness::{TestServer, TestServerOptions};
use reqwest::header::{AUTHORIZATION, CONTENT_DISPOSITION, COOKIE, ORIGIN, SET_COOKIE};
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use uuid::Uuid;

const ADMIN_EMAIL: &str = "admin@ephor.local";
const ADMIN_PASS: &str = "Admin-Pass-Audit-42!";

struct AuthedSession {
    cookie: String,
    csrf: String,
}

async fn login_as(client: &Client, base_url: &str, email: &str, password: &str) -> AuthedSession {
    let resp = client
        .post(format!("{base_url}/api/v1/auth/login"))
        .json(&json!({ "email": email, "password": password }))
        .send()
        .await
        .expect("login request");
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = resp
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("ephor_session="))
        .expect("Set-Cookie")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_string();
    let body: Value = resp.json().await.expect("login json");
    let csrf = body["csrf_token"].as_str().expect("csrf").to_string();
    AuthedSession { cookie, csrf }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_tokens_one_time_display_sha256_storage_scope_rbac_expiry_revocation_and_csrf_exemption(
) {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;

    // Create SecurityLead, Developer, Viewer users.
    for (email, name, pass, role) in [
        (
            "sec@ephor.local",
            "Sec Lead",
            "SecLead-Tok-42!",
            "security_lead",
        ),
        ("dev@ephor.local", "Developer", "Dev-Tok-42!", "developer"),
        ("view@ephor.local", "Viewer", "Viewer-Tok-42!", "viewer"),
    ] {
        let resp = client
            .post(format!("{base}/api/v1/organizations/default/users"))
            .header(COOKIE, &admin.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &admin.csrf)
            .json(&json!({
                "email": email,
                "display_name": name,
                "password": pass,
                "role": role,
            }))
            .send()
            .await
            .expect("create user");
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    let sec = login_as(&client, base, "sec@ephor.local", "SecLead-Tok-42!").await;
    let dev = login_as(&client, base, "dev@ephor.local", "Dev-Tok-42!").await;
    let viewer = login_as(&client, base, "view@ephor.local", "Viewer-Tok-42!").await;

    // Create two projects.
    let p1: Value = client
        .post(format!("{base}/api/v1/organizations/default/projects"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "slug": "repo-alpha", "name": "Repo Alpha" }))
        .send()
        .await
        .expect("create repo-alpha")
        .json()
        .await
        .expect("p1 json");
    let p1_id: Uuid = p1["id"].as_str().expect("p1 id").parse().expect("uuid");

    let p2: Value = client
        .post(format!("{base}/api/v1/organizations/default/projects"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "slug": "repo-beta", "name": "Repo Beta" }))
        .send()
        .await
        .expect("create repo-beta")
        .json()
        .await
        .expect("p2 json");
    let p2_id: Uuid = p2["id"].as_str().expect("p2 id").parse().expect("uuid");

    // SecurityLead CANNOT create an org-scoped token (Admin only).
    let sec_org_tok = client
        .post(format!("{base}/api/v1/organizations/default/tokens"))
        .header(COOKIE, &sec.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &sec.csrf)
        .json(&json!({ "name": "sec-org-token" }))
        .send()
        .await
        .expect("sec create org token");
    assert_eq!(sec_org_tok.status(), StatusCode::FORBIDDEN);

    // Developer & Viewer CANNOT create project tokens or list tokens.
    for actor in [&dev, &viewer] {
        let create_resp = client
            .post(format!("{base}/api/v1/organizations/default/tokens"))
            .header(COOKIE, &actor.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &actor.csrf)
            .json(&json!({ "name": "nope", "project_slug": "repo-alpha" }))
            .send()
            .await
            .expect("dev/viewer create token");
        assert_eq!(create_resp.status(), StatusCode::FORBIDDEN);

        let list_resp = client
            .get(format!("{base}/api/v1/organizations/default/tokens"))
            .header(COOKIE, &actor.cookie)
            .send()
            .await
            .expect("dev/viewer list tokens");
        assert_eq!(list_resp.status(), StatusCode::FORBIDDEN);
    }

    // Admin creates an org-scoped token (`ephor_org_...`).
    let org_tok_resp = client
        .post(format!("{base}/api/v1/organizations/default/tokens"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "name": "ci-org-runner" }))
        .send()
        .await
        .expect("admin create org token");
    assert_eq!(org_tok_resp.status(), StatusCode::CREATED);
    let org_tok_body: Value = org_tok_resp.json().await.expect("org token json");
    let raw_org_token = org_tok_body["raw_token"]
        .as_str()
        .expect("raw_token returned once")
        .to_string();
    let org_token_id = org_tok_body["token"]["id"]
        .as_str()
        .expect("id")
        .to_string();
    let org_prefix = org_tok_body["token"]["token_prefix"]
        .as_str()
        .expect("prefix");
    assert!(raw_org_token.starts_with("ephor_org_"));
    assert_eq!(org_prefix.len(), 8);
    assert_eq!(org_tok_body["token"]["scope"], "organization");

    // SecurityLead creates a project-scoped token (`ephor_proj_...`) on repo-alpha.
    let proj_tok_resp = client
        .post(format!("{base}/api/v1/organizations/default/tokens"))
        .header(COOKIE, &sec.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &sec.csrf)
        .json(&json!({
            "name": "ci-repo-alpha",
            "project_slug": "repo-alpha"
        }))
        .send()
        .await
        .expect("sec create project token");
    assert_eq!(proj_tok_resp.status(), StatusCode::CREATED);
    let proj_tok_body: Value = proj_tok_resp.json().await.expect("proj token json");
    let raw_proj_token = proj_tok_body["raw_token"]
        .as_str()
        .expect("raw_token")
        .to_string();
    let proj_prefix = proj_tok_body["token"]["token_prefix"]
        .as_str()
        .expect("prefix");
    assert!(raw_proj_token.starts_with("ephor_proj_"));
    assert_eq!(proj_prefix.len(), 8);
    assert_eq!(proj_tok_body["token"]["scope"], "project");

    // PostgreSQL stores ONLY 8-char prefix + 64-char SHA-256 hash — NEVER raw secret!
    let hashes: Vec<String> = sqlx::query_scalar("SELECT token_hash FROM api_tokens")
        .fetch_all(server.pool())
        .await
        .expect("select hashes");
    assert_eq!(hashes.len(), 2);
    for h in &hashes {
        assert_eq!(h.len(), 64);
        assert_ne!(h, &raw_org_token);
        assert_ne!(h, &raw_proj_token);
    }

    // Listing tokens NEVER exposes raw_token or token_hash.
    let list_body: Value = client
        .get(format!("{base}/api/v1/organizations/default/tokens"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("list tokens")
        .json()
        .await
        .expect("json");
    let serialized_list = serde_json::to_string(&list_body).expect("serialize");
    assert!(!serialized_list.contains(&raw_org_token));
    assert!(!serialized_list.contains(&raw_proj_token));
    assert!(!serialized_list.contains("token_hash"));

    // Verify Bearer tokens via HTTP `/api/v1/tokens/self` AND reusable `verify_bearer_token` helper.
    let self_org = client
        .get(format!("{base}/api/v1/tokens/self"))
        .header(AUTHORIZATION, format!("Bearer {raw_org_token}"))
        .send()
        .await
        .expect("GET /tokens/self org");
    assert_eq!(self_org.status(), StatusCode::OK);
    let self_org_json: Value = self_org.json().await.expect("self org json");
    assert_eq!(self_org_json["scope"], "organization");
    assert!(
        !self_org_json["last_used_at"].is_null(),
        "last_used_at must update on Bearer auth"
    );

    let verified_org = verify_bearer_token(server.pool(), &raw_org_token)
        .await
        .expect("verify org token");
    assert!(verified_org.authorizes_project(server.default_organization().id, p1_id));
    assert!(verified_org.authorizes_project(server.default_organization().id, p2_id));

    let verified_proj = verify_bearer_token(server.pool(), &raw_proj_token)
        .await
        .expect("verify proj token");
    assert!(verified_proj.authorizes_project(server.default_organization().id, p1_id));
    assert!(!verified_proj.authorizes_project(server.default_organization().id, p2_id));

    // Verify Bearer-only POST endpoint is EXEMPT from CSRF (no Origin, no Sec-Fetch-Site, no X-CSRF-Token).
    let mut cfg = ServerConfig::with_defaults(server.database_url());
    cfg.session_cookie_secure = false;
    let bearer_state = AppState::from_config(
        &cfg,
        server.pool().clone(),
        server.default_organization().clone(),
    );
    let bearer_router = Router::new()
        .route(
            "/api/v1/projects/default/repo-alpha/scans",
            post(|BearerApiToken(tok): BearerApiToken| async move {
                Json(json!({ "accepted_for_prefix": tok.token_prefix }))
            }),
        )
        .layer(from_fn_with_state(
            bearer_state.clone(),
            session_and_csrf_middleware,
        ))
        .with_state(bearer_state);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let bearer_addr = listener.local_addr().expect("addr");
    let bearer_task = tokio::spawn(async move {
        let _ = axum::serve(listener, bearer_router).await;
    });

    let ingest_resp = client
        .post(format!(
            "http://{bearer_addr}/api/v1/projects/default/repo-alpha/scans"
        ))
        .header(AUTHORIZATION, format!("Bearer {raw_proj_token}"))
        .send()
        .await
        .expect("bearer POST without CSRF");
    assert_eq!(ingest_resp.status(), StatusCode::OK);
    bearer_task.abort();

    // Expiring token: expires_at in 1 second -> valid now, rejected (401) after expiry.
    let exp_at = Utc::now() + chrono::Duration::seconds(1);
    let exp_resp = client
        .post(format!("{base}/api/v1/organizations/default/tokens"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "short-lived",
            "expires_at": exp_at.to_rfc3339(),
        }))
        .send()
        .await
        .expect("create expiring token");
    assert_eq!(exp_resp.status(), StatusCode::CREATED);
    let raw_exp_token = exp_resp.json::<Value>().await.expect("json")["raw_token"]
        .as_str()
        .expect("raw")
        .to_string();

    tokio::time::sleep(Duration::from_millis(1200)).await;
    let expired_check = client
        .get(format!("{base}/api/v1/tokens/self"))
        .header(AUTHORIZATION, format!("Bearer {raw_exp_token}"))
        .send()
        .await
        .expect("expired check");
    assert_eq!(expired_check.status(), StatusCode::UNAUTHORIZED);

    // Revocation: DELETE revokes immediately -> Bearer auth returns 401!
    let revoke = client
        .delete(format!(
            "{base}/api/v1/organizations/default/tokens/{org_token_id}"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .send()
        .await
        .expect("revoke org token");
    assert_eq!(revoke.status(), StatusCode::NO_CONTENT);

    let revoked_check = client
        .get(format!("{base}/api/v1/tokens/self"))
        .header(AUTHORIZATION, format!("Bearer {raw_org_token}"))
        .send()
        .await
        .expect("revoked check");
    assert_eq!(revoked_check.status(), StatusCode::UNAUTHORIZED);

    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn audit_logs_are_append_only_admin_only_filterable_exportable_and_document_openapi() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let client = Client::new();
    let base = server.base_url();

    // Trigger a failed login event first.
    let bad = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({ "email": ADMIN_EMAIL, "password": "wrong-password-audit" }))
        .send()
        .await
        .expect("bad login");
    assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);

    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;

    // Create a SecurityLead user to verify non-Admin cannot read audit logs.
    let sec_user: Value = client
        .post(format!("{base}/api/v1/organizations/default/users"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "email": "sec@ephor.local",
            "display_name": "Sec Lead",
            "password": "SecLead-Audit-42!",
            "role": "security_lead"
        }))
        .send()
        .await
        .expect("create sec user")
        .json()
        .await
        .expect("json");
    let sec = login_as(&client, base, "sec@ephor.local", "SecLead-Audit-42!").await;

    // Perform auditable mutations: org update, project create, token create + revoke.
    assert_eq!(
        client
            .patch(format!("{base}/api/v1/organizations/default"))
            .header(COOKIE, &admin.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &admin.csrf)
            .json(&json!({ "quality_gate_min_severity": "medium" }))
            .send()
            .await
            .expect("patch org")
            .status(),
        StatusCode::OK
    );

    assert_eq!(
        client
            .post(format!("{base}/api/v1/organizations/default/projects"))
            .header(COOKIE, &admin.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &admin.csrf)
            .json(&json!({ "slug": "audit-repo", "name": "Audit Repo" }))
            .send()
            .await
            .expect("create proj")
            .status(),
        StatusCode::CREATED
    );

    let tok_body: Value = client
        .post(format!("{base}/api/v1/organizations/default/tokens"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "name": "audit-token" }))
        .send()
        .await
        .expect("create token")
        .json()
        .await
        .expect("json");
    let raw_token = tok_body["raw_token"].as_str().expect("raw_token");
    let token_id = tok_body["token"]["id"].as_str().expect("id");

    assert_eq!(
        client
            .delete(format!(
                "{base}/api/v1/organizations/default/tokens/{token_id}"
            ))
            .header(COOKIE, &admin.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &admin.csrf)
            .send()
            .await
            .expect("revoke token")
            .status(),
        StatusCode::NO_CONTENT
    );

    // Non-admin (SecurityLead) CANNOT query or export audit logs.
    assert_eq!(
        client
            .get(format!("{base}/api/v1/organizations/default/audit-logs"))
            .header(COOKIE, &sec.cookie)
            .send()
            .await
            .expect("sec get audit")
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .get(format!(
                "{base}/api/v1/organizations/default/audit-logs/export"
            ))
            .header(COOKIE, &sec.cookie)
            .send()
            .await
            .expect("sec export audit")
            .status(),
        StatusCode::FORBIDDEN
    );

    // Admin queries full audit log and verifies every sensitive action is recorded.
    let audit_resp = client
        .get(format!("{base}/api/v1/organizations/default/audit-logs"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("admin get audit");
    assert_eq!(audit_resp.status(), StatusCode::OK);
    let audit_page: Value = audit_resp.json().await.expect("audit page json");
    let items = audit_page["items"].as_array().expect("items array");
    let actions: Vec<&str> = items.iter().filter_map(|e| e["action"].as_str()).collect();

    for expected in [
        "auth.login.failed",
        "auth.login.succeeded",
        "user.created",
        "organization.updated",
        "project.created",
        "api_token.created",
        "api_token.revoked",
    ] {
        assert!(
            actions.contains(&expected),
            "expected audit action '{expected}' in {actions:?}"
        );
    }

    // Filtered query by action + actor_user_id.
    let filtered: Value = client
        .get(format!(
            "{base}/api/v1/organizations/default/audit-logs?action=api_token.created&target_type=api_token"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("filtered audit")
        .json()
        .await
        .expect("json");
    assert_eq!(filtered["total"], 1);
    assert_eq!(filtered["items"][0]["action"], "api_token.created");

    // JSON export downloads valid JSON array with Content-Disposition and ZERO raw secrets!
    let export_resp = client
        .get(format!(
            "{base}/api/v1/organizations/default/audit-logs/export"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("export audit");
    assert_eq!(export_resp.status(), StatusCode::OK);
    let cd = export_resp
        .headers()
        .get(CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
        .expect("Content-Disposition header");
    assert!(cd.contains("attachment"));
    let exported_text = export_resp.text().await.expect("export text");
    assert!(
        !exported_text.contains(raw_token),
        "export must never contain raw API token"
    );
    assert!(
        !exported_text.contains(ADMIN_PASS),
        "export must never contain passwords"
    );
    assert!(
        !exported_text.contains(&admin.cookie),
        "export must never contain session cookies"
    );
    let exported_json: Vec<Value> =
        serde_json::from_str(&exported_text).expect("export must be valid JSON array");
    assert_ne!(exported_json.len(), 0);

    // Append-only immutability enforced directly in PostgreSQL via trigger.
    let first_id: Uuid = exported_json[0]["id"]
        .as_str()
        .expect("entry id")
        .parse()
        .expect("uuid");
    let update_res = sqlx::query("UPDATE audit_logs SET action = 'tampered' WHERE id = $1")
        .bind(first_id)
        .execute(server.pool())
        .await;
    assert!(
        update_res.is_err(),
        "UPDATE on append-only audit_logs must be rejected by PostgreSQL trigger"
    );
    let delete_res = sqlx::query("DELETE FROM audit_logs WHERE id = $1")
        .bind(first_id)
        .execute(server.pool())
        .await;
    assert!(
        delete_res.is_err(),
        "DELETE on append-only audit_logs must be rejected by PostgreSQL trigger"
    );

    // Verify OpenAPI 3.1 documents all #53 endpoint families.
    let openapi: Value = client
        .get(format!("{base}/api/v1/openapi.json"))
        .send()
        .await
        .expect("GET openapi.json")
        .json()
        .await
        .expect("openapi json");
    let paths = openapi["paths"].as_object().expect("openapi paths object");
    for expected_path in [
        "/api/v1/auth/login",
        "/api/v1/auth/logout",
        "/api/v1/auth/me",
        "/api/v1/organizations",
        "/api/v1/organizations/{org}",
        "/api/v1/organizations/{org}/teams",
        "/api/v1/organizations/{org}/projects",
        "/api/v1/organizations/{org}/tokens",
        "/api/v1/organizations/{org}/audit-logs",
        "/api/v1/organizations/{org}/audit-logs/export",
        "/api/v1/tokens/self",
    ] {
        assert!(
            paths.contains_key(expected_path),
            "OpenAPI 3.1 spec must document path '{expected_path}'"
        );
    }

    let _ = sec_user;
    server.shutdown().await;
}
