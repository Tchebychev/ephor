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

    // Developer & Viewer CANNOT create project or org tokens, and listing exposes only their own personal tokens.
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
        assert_eq!(list_resp.status(), StatusCode::OK);
        let listed: Vec<Value> = list_resp.json().await.expect("list json");
        assert_eq!(listed, Vec::<Value>::new());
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

    let tokens_without_filter: Vec<Value> = client
        .get(format!("{base}/api/v1/organizations/default/tokens"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("list all tokens after revocation")
        .json()
        .await
        .expect("all tokens JSON");
    let revoked_org_token = tokens_without_filter
        .iter()
        .find(|token| token["id"] == org_token_id)
        .expect("default listing preserves the existing all-token behavior");
    assert!(!revoked_org_token["revoked_at"].is_null());

    let non_revoked_tokens: Vec<Value> = client
        .get(format!(
            "{base}/api/v1/organizations/default/tokens?revoked=false"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("list non-revoked tokens")
        .json()
        .await
        .expect("non-revoked tokens JSON");
    assert!(
        non_revoked_tokens
            .iter()
            .all(|token| token["id"] != org_token_id),
        "revoked tokens must be excluded when revoked=false"
    );

    let revoked_tokens: Vec<Value> = client
        .get(format!(
            "{base}/api/v1/organizations/default/tokens?revoked=true"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("list revoked tokens")
        .json()
        .await
        .expect("revoked tokens JSON");
    assert_eq!(revoked_tokens.len(), 1);
    assert_eq!(revoked_tokens[0]["id"], org_token_id);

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

fn minimal_sast_report(rule_id: &str, fp: &str) -> Value {
    json!({
        "schema_version": 1,
        "target": ".",
        "findings": [{
            "pillar": "sast",
            "rule_id": rule_id,
            "title": format!("Finding {rule_id}"),
            "message": "Potential SQL injection",
            "severity": "high",
            "location": {
                "file": "src/app.py",
                "start_line": 12
            },
            "fingerprint": fp,
            "engine": "opengrep",
            "snippet": "cursor.execute(f'SELECT {x}')",
            "remediation": { "summary": "Parameterize the query" },
            "metadata": {}
        }],
        "suppressed": [],
        "outcomes": [{
            "engine": "opengrep",
            "pillar": "sast",
            "status": { "state": "succeeded" },
            "findings_count": 1,
            "duration_ms": 20
        }],
        "warnings": [],
        "summary": {
            "total_active": 1,
            "total_suppressed": 0,
            "by_severity": { "high": 1 },
            "by_pillar": { "sast": 1 },
            "engines_succeeded": 1,
            "engines_failed": 0,
            "engines_skipped": 0
        }
    })
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn scoped_and_personal_api_tokens_enforce_permissions_and_live_rbac() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        run_worker: true,
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;

    // Create second organization to test cross-org isolation of personal tokens.
    let other_org_resp = client
        .post(format!("{base}/api/v1/organizations"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "slug": "other-org", "name": "Other Org" }))
        .send()
        .await
        .expect("create other-org");
    assert_eq!(other_org_resp.status(), StatusCode::CREATED);

    // Create two projects in default org and one in other-org.
    for (org, slug, name) in [
        ("default", "repo-alpha", "Repo Alpha"),
        ("default", "repo-beta", "Repo Beta"),
        ("other-org", "other-repo", "Other Repo"),
    ] {
        let resp = client
            .post(format!("{base}/api/v1/organizations/{org}/projects"))
            .header(COOKIE, &admin.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &admin.csrf)
            .json(&json!({ "slug": slug, "name": name }))
            .send()
            .await
            .expect("create project");
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    // Create users:
    // - dev_alpha: no org role in default, Developer ONLY on repo-alpha; Admin on other-org.
    // - viewer_org: Viewer on default org.
    // - outsider: Admin on other-org ONLY (zero membership in default).
    let dev_user: Value = client
        .post(format!("{base}/api/v1/organizations/other-org/users"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "email": "dev-alpha@ephor.local",
            "display_name": "Dev Alpha",
            "password": "DevAlpha-Pass-42!",
            "role": "admin"
        }))
        .send()
        .await
        .expect("create dev_alpha")
        .json()
        .await
        .expect("dev json");
    let dev_id = dev_user["id"].as_str().expect("dev id").to_string();

    assert_eq!(
        client
            .put(format!(
                "{base}/api/v1/organizations/default/projects/repo-alpha/members/{dev_id}"
            ))
            .header(COOKIE, &admin.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &admin.csrf)
            .json(&json!({ "role": "developer" }))
            .send()
            .await
            .expect("grant dev on repo-alpha")
            .status(),
        StatusCode::NO_CONTENT
    );

    assert_eq!(
        client
            .post(format!("{base}/api/v1/organizations/default/users"))
            .header(COOKIE, &admin.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &admin.csrf)
            .json(&json!({
                "email": "viewer-default@ephor.local",
                "display_name": "Viewer Default",
                "password": "ViewerDef-Pass-42!",
                "role": "viewer"
            }))
            .send()
            .await
            .expect("create viewer")
            .status(),
        StatusCode::CREATED
    );

    assert_eq!(
        client
            .post(format!("{base}/api/v1/organizations/other-org/users"))
            .header(COOKIE, &admin.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &admin.csrf)
            .json(&json!({
                "email": "outsider@ephor.local",
                "display_name": "Outsider",
                "password": "Outsider-Pass-42!",
                "role": "admin"
            }))
            .send()
            .await
            .expect("create outsider")
            .status(),
        StatusCode::CREATED
    );

    let dev = login_as(&client, base, "dev-alpha@ephor.local", "DevAlpha-Pass-42!").await;
    let viewer = login_as(
        &client,
        base,
        "viewer-default@ephor.local",
        "ViewerDef-Pass-42!",
    )
    .await;
    let outsider = login_as(&client, base, "outsider@ephor.local", "Outsider-Pass-42!").await;

    // Seed one completed scan + alert on repo-alpha and one on repo-beta via admin session.
    let mut scan_ids = Vec::new();
    for (proj, fp) in [("repo-alpha", "fp-alpha-1"), ("repo-beta", "fp-beta-1")] {
        let resp = client
            .post(format!("{base}/api/v1/projects/default/{proj}/scans"))
            .header(COOKIE, &admin.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &admin.csrf)
            .json(&json!({
                "context": { "commit_sha": "1111111111111111111111111111111111111111", "ref_name": "main" },
                "report": minimal_sast_report("sast.py.sqli", fp)
            }))
            .send()
            .await
            .expect("seed scan");
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        let body: Value = resp.json().await.expect("scan json");
        let scan_id = body["scan_run_id"]
            .as_str()
            .expect("scan_run_id")
            .to_string();
        let mut completed = false;
        for _ in 0..80 {
            let status_json: Value = client
                .get(format!("{base}/api/v1/scans/{scan_id}"))
                .header(COOKIE, &admin.cookie)
                .send()
                .await
                .expect("poll scan")
                .json()
                .await
                .expect("poll json");
            if status_json["status"] == "completed" {
                completed = true;
                break;
            }
            assert_ne!(
                status_json["status"], "failed",
                "seed scan failed: {}",
                status_json["error_message"]
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(completed, "timed out waiting for seed scan {scan_id}");
        scan_ids.push(scan_id);
    }
    let alpha_scan_id = &scan_ids[0];

    let alpha_alerts: Value = client
        .get(format!("{base}/api/v1/projects/default/repo-alpha/alerts"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("admin alpha alerts")
        .json()
        .await
        .expect("json");
    let alpha_alert_id = alpha_alerts["items"][0]["id"]
        .as_str()
        .expect("alpha alert id")
        .to_string();
    let beta_alerts: Value = client
        .get(format!("{base}/api/v1/projects/default/repo-beta/alerts"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("admin beta alerts")
        .json()
        .await
        .expect("json");
    let beta_alert_id = beta_alerts["items"][0]["id"]
        .as_str()
        .expect("beta alert id")
        .to_string();

    // Validation rejections: empty permissions, mismatched scope/project, outsider.
    for invalid_payload in [
        json!({ "name": "empty-perms", "scope": "organization", "permissions": [] }),
        json!({ "name": "proj-no-slug", "scope": "project", "permissions": ["scans:write"] }),
        json!({ "name": "org-with-slug", "scope": "organization", "project_slug": "repo-alpha" }),
        json!({ "name": "user-with-slug", "scope": "user", "project_slug": "repo-alpha" }),
    ] {
        let resp = client
            .post(format!("{base}/api/v1/organizations/default/tokens"))
            .header(COOKIE, &admin.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &admin.csrf)
            .json(&invalid_payload)
            .send()
            .await
            .expect("invalid token req");
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "payload {invalid_payload} must return 400"
        );
    }

    assert_eq!(
        client
            .post(format!("{base}/api/v1/organizations/default/tokens"))
            .header(COOKIE, &outsider.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &outsider.csrf)
            .json(
                &json!({ "name": "outsider-pat", "scope": "user", "permissions": ["alerts:read"] })
            )
            .send()
            .await
            .expect("outsider create user token")
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .get(format!("{base}/api/v1/organizations/default/tokens"))
            .header(COOKIE, &outsider.cookie)
            .send()
            .await
            .expect("outsider list tokens")
            .status(),
        StatusCode::FORBIDDEN
    );

    // 1. Legacy/default permissions token (omitted permissions => scans:write + scans:read, NO alerts:read).
    let legacy_tok: Value = client
        .post(format!("{base}/api/v1/organizations/default/tokens"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "name": "legacy-default-org" }))
        .send()
        .await
        .expect("create legacy org token")
        .json()
        .await
        .expect("json");
    let raw_legacy = legacy_tok["raw_token"].as_str().expect("raw");
    assert_eq!(
        legacy_tok["token"]["permissions"],
        json!(["scans:write", "scans:read"])
    );
    assert_eq!(
        client
            .get(format!("{base}/api/v1/scans/{alpha_scan_id}"))
            .header(AUTHORIZATION, format!("Bearer {raw_legacy}"))
            .send()
            .await
            .expect("legacy scan read")
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .get(format!("{base}/api/v1/organizations/default/alerts"))
            .header(AUTHORIZATION, format!("Bearer {raw_legacy}"))
            .send()
            .await
            .expect("legacy alerts denied")
            .status(),
        StatusCode::FORBIDDEN
    );

    // 2. Org token with ONLY alerts:read -> reads alerts, denied scans:write, scans:read, alert writes, other APIs.
    let org_alerts_tok: Value = client
        .post(format!("{base}/api/v1/organizations/default/tokens"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "org-alerts-only",
            "scope": "organization",
            "permissions": ["alerts:read"]
        }))
        .send()
        .await
        .expect("create org alerts token")
        .json()
        .await
        .expect("json");
    let raw_org_alerts = org_alerts_tok["raw_token"].as_str().expect("raw");
    let org_alerts_resp: Value = client
        .get(format!("{base}/api/v1/organizations/default/alerts"))
        .header(AUTHORIZATION, format!("Bearer {raw_org_alerts}"))
        .send()
        .await
        .expect("org token list alerts")
        .json()
        .await
        .expect("json");
    assert_eq!(org_alerts_resp["total"], 2);
    assert_eq!(
        client
            .get(format!("{base}/api/v1/alerts/{alpha_alert_id}"))
            .header(AUTHORIZATION, format!("Bearer {raw_org_alerts}"))
            .send()
            .await
            .expect("org token get alert")
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .get(format!("{base}/api/v1/scans/{alpha_scan_id}"))
            .header(AUTHORIZATION, format!("Bearer {raw_org_alerts}"))
            .send()
            .await
            .expect("org alerts-only denied scan read")
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(format!("{base}/api/v1/projects/default/repo-alpha/scans"))
            .header(AUTHORIZATION, format!("Bearer {raw_org_alerts}"))
            .json(&json!({
                "context": { "commit_sha": "2222222222222222222222222222222222222222", "ref_name": "main" },
                "report": minimal_sast_report("sast.py.sqli", "fp-denied")
            }))
            .send()
            .await
            .expect("org alerts-only denied scan write")
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(format!("{base}/api/v1/alerts/{alpha_alert_id}/triage"))
            .header(AUTHORIZATION, format!("Bearer {raw_org_alerts}"))
            .json(&json!({ "decision": "false_positive", "reason": "nope" }))
            .send()
            .await
            .expect("bearer denied triage")
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .get(format!("{base}/api/v1/organizations/default/projects"))
            .header(AUTHORIZATION, format!("Bearer {raw_org_alerts}"))
            .send()
            .await
            .expect("bearer denied projects API")
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // 3. Project token on repo-alpha with ONLY alerts:read -> isolated to repo-alpha, no slug enumeration.
    let proj_alerts_tok: Value = client
        .post(format!("{base}/api/v1/organizations/default/tokens"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "alpha-alerts-only",
            "scope": "project",
            "project_slug": "repo-alpha",
            "permissions": ["alerts:read"]
        }))
        .send()
        .await
        .expect("create project alerts token")
        .json()
        .await
        .expect("json");
    let raw_proj_alerts = proj_alerts_tok["raw_token"].as_str().expect("raw");
    let proj_scoped_org_alerts: Value = client
        .get(format!("{base}/api/v1/organizations/default/alerts"))
        .header(AUTHORIZATION, format!("Bearer {raw_proj_alerts}"))
        .send()
        .await
        .expect("project token org alerts")
        .json()
        .await
        .expect("json");
    assert_eq!(proj_scoped_org_alerts["total"], 1);
    assert_eq!(
        proj_scoped_org_alerts["items"][0]["project_slug"],
        "repo-alpha"
    );
    assert_eq!(
        client
            .get(format!("{base}/api/v1/projects/default/repo-beta/alerts"))
            .header(AUTHORIZATION, format!("Bearer {raw_proj_alerts}"))
            .send()
            .await
            .expect("project token beta denied")
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .get(format!(
                "{base}/api/v1/organizations/default/alerts?project=nonexistent-slug"
            ))
            .header(AUTHORIZATION, format!("Bearer {raw_proj_alerts}"))
            .send()
            .await
            .expect("project token no enumeration")
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .get(format!("{base}/api/v1/alerts/{beta_alert_id}"))
            .header(AUTHORIZATION, format!("Bearer {raw_proj_alerts}"))
            .send()
            .await
            .expect("project token beta alert detail denied")
            .status(),
        StatusCode::FORBIDDEN
    );

    // 4. Personal token created by dev_alpha in default org: live RBAC + cross-org isolation.
    let dev_pat_resp = client
        .post(format!("{base}/api/v1/organizations/default/tokens"))
        .header(COOKIE, &dev.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &dev.csrf)
        .json(&json!({
            "name": "dev-local-cli",
            "scope": "user",
            "permissions": ["scans:write", "scans:read", "alerts:read"]
        }))
        .send()
        .await
        .expect("dev create personal token");
    assert_eq!(dev_pat_resp.status(), StatusCode::CREATED);
    let dev_pat_body: Value = dev_pat_resp.json().await.expect("pat json");
    let raw_dev_pat = dev_pat_body["raw_token"]
        .as_str()
        .expect("raw pat")
        .to_string();
    let dev_pat_id = dev_pat_body["token"]["id"]
        .as_str()
        .expect("pat id")
        .to_string();
    assert!(raw_dev_pat.starts_with("ephor_user_"));
    assert_eq!(dev_pat_body["token"]["scope"], "user");
    assert_eq!(dev_pat_body["token"]["owner_user_id"], dev_id);

    // Listing isolation: dev sees ONLY own personal token; viewer sees []; admin sees all.
    let dev_list: Vec<Value> = client
        .get(format!("{base}/api/v1/organizations/default/tokens"))
        .header(COOKIE, &dev.cookie)
        .send()
        .await
        .expect("dev list own")
        .json()
        .await
        .expect("json");
    assert_eq!(dev_list.len(), 1);
    assert_eq!(dev_list[0]["id"], dev_pat_id);

    let viewer_list: Vec<Value> = client
        .get(format!("{base}/api/v1/organizations/default/tokens"))
        .header(COOKIE, &viewer.cookie)
        .send()
        .await
        .expect("viewer list own")
        .json()
        .await
        .expect("json");
    assert_eq!(viewer_list, Vec::<Value>::new());

    // Viewer cannot revoke dev's personal token.
    assert_eq!(
        client
            .delete(format!(
                "{base}/api/v1/organizations/default/tokens/{dev_pat_id}"
            ))
            .header(COOKIE, &viewer.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &viewer.csrf)
            .send()
            .await
            .expect("viewer revoke dev pat")
            .status(),
        StatusCode::FORBIDDEN
    );

    // dev's personal token works on repo-alpha (Developer), denied on repo-beta (no access) and other-org (wrong org).
    let dev_org_alerts: Value = client
        .get(format!("{base}/api/v1/organizations/default/alerts"))
        .header(AUTHORIZATION, format!("Bearer {raw_dev_pat}"))
        .send()
        .await
        .expect("dev pat org alerts")
        .json()
        .await
        .expect("json");
    assert_eq!(dev_org_alerts["total"], 1);
    assert_eq!(dev_org_alerts["items"][0]["project_slug"], "repo-alpha");

    assert_eq!(
        client
            .post(format!("{base}/api/v1/projects/default/repo-alpha/scans"))
            .header(AUTHORIZATION, format!("Bearer {raw_dev_pat}"))
            .json(&json!({
                "context": { "commit_sha": "3333333333333333333333333333333333333333", "ref_name": "main" },
                "report": minimal_sast_report("sast.py.sqli", "fp-alpha-1")
            }))
            .send()
            .await
            .expect("dev pat push alpha")
            .status(),
        StatusCode::ACCEPTED
    );
    assert_eq!(
        client
            .post(format!("{base}/api/v1/projects/default/repo-beta/scans"))
            .header(AUTHORIZATION, format!("Bearer {raw_dev_pat}"))
            .json(&json!({
                "context": { "commit_sha": "3333333333333333333333333333333333333333", "ref_name": "main" },
                "report": minimal_sast_report("sast.py.sqli", "fp-beta-1")
            }))
            .send()
            .await
            .expect("dev pat push beta denied")
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(format!("{base}/api/v1/projects/other-org/other-repo/scans"))
            .header(AUTHORIZATION, format!("Bearer {raw_dev_pat}"))
            .json(&json!({
                "context": { "commit_sha": "3333333333333333333333333333333333333333", "ref_name": "main" },
                "report": minimal_sast_report("sast.py.sqli", "fp-other")
            }))
            .send()
            .await
            .expect("dev pat cross-org denied")
            .status(),
        StatusCode::FORBIDDEN
    );

    // Downgrade dev_alpha on repo-alpha from developer -> viewer: scans:write immediately denied, reads still allowed!
    assert_eq!(
        client
            .put(format!(
                "{base}/api/v1/organizations/default/projects/repo-alpha/members/{dev_id}"
            ))
            .header(COOKIE, &admin.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &admin.csrf)
            .json(&json!({ "role": "viewer" }))
            .send()
            .await
            .expect("downgrade dev to viewer")
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        client
            .post(format!("{base}/api/v1/projects/default/repo-alpha/scans"))
            .header(AUTHORIZATION, format!("Bearer {raw_dev_pat}"))
            .json(&json!({
                "context": { "commit_sha": "4444444444444444444444444444444444444444", "ref_name": "main" },
                "report": minimal_sast_report("sast.py.sqli", "fp-alpha-1")
            }))
            .send()
            .await
            .expect("downgraded dev pat denied scan write")
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .get(format!("{base}/api/v1/projects/default/repo-alpha/alerts"))
            .header(AUTHORIZATION, format!("Bearer {raw_dev_pat}"))
            .send()
            .await
            .expect("downgraded dev pat still reads alerts")
            .status(),
        StatusCode::OK
    );

    // Remove dev_alpha from repo-alpha: alerts immediately denied.
    assert_eq!(
        client
            .delete(format!(
                "{base}/api/v1/organizations/default/projects/repo-alpha/members/{dev_id}"
            ))
            .header(COOKIE, &admin.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &admin.csrf)
            .send()
            .await
            .expect("remove dev membership")
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        client
            .get(format!("{base}/api/v1/alerts/{alpha_alert_id}"))
            .header(AUTHORIZATION, format!("Bearer {raw_dev_pat}"))
            .send()
            .await
            .expect("removed dev pat denied alert detail")
            .status(),
        StatusCode::FORBIDDEN
    );

    // Deactivating the user immediately rejects the personal token with 401.
    let dev_uuid: Uuid = dev_id.parse().expect("dev uuid");
    sqlx::query("UPDATE users SET is_active = FALSE WHERE id = $1")
        .bind(dev_uuid)
        .execute(server.pool())
        .await
        .expect("deactivate user");
    assert_eq!(
        client
            .get(format!("{base}/api/v1/tokens/self"))
            .header(AUTHORIZATION, format!("Bearer {raw_dev_pat}"))
            .send()
            .await
            .expect("deactivated user pat rejected")
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Admin can revoke a member's personal token.
    assert_eq!(
        client
            .delete(format!(
                "{base}/api/v1/organizations/default/tokens/{dev_pat_id}"
            ))
            .header(COOKIE, &admin.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &admin.csrf)
            .send()
            .await
            .expect("admin revokes dev pat")
            .status(),
        StatusCode::NO_CONTENT
    );

    server.shutdown().await;
}
