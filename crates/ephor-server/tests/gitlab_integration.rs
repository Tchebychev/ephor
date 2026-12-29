//! Real-PostgreSQL integration tests for GitLab & Self-Managed CE/EE integration (#62):
//! - Commit Status (`pipeline_id` + automatic `409 Conflict` retry)
//! - Idempotent MR Note upsert (`POST` then `PUT`) + strict anti-quick-actions sanitization
//! - GitLab CI `id_tokens` RS256 OIDC (live JWKS + offline pinned JWKS, immutable `project_id`,
//!   `source_project_id` fork guard, `ref_protected`, PostgreSQL `jti` anti-replay, auto-provisioning)
//! - Incoming webhooks (Standard Webhooks `HMAC-SHA256` + constant-time `X-Gitlab-Token`)
//! - Admin CRUD, RBAC (`Admin` vs `SecurityLead` vs `Developer`), guided project import, and
//!   Self-Managed HTTPS with custom private PEM CA through `OutboundHttpClient`.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::Utc;
use ephor_core::model::{
    EngineOutcome, EngineStatus, Finding, Location, Pillar, ScanReport, ScanSummary, Severity,
    SuppressedFinding, SuppressionSource,
};
use ephor_server::crypto::KeyRing;
use ephor_server::integrations::gitlab::webhook::sign_standard_webhook_v1;
use ephor_server::net::SsrfPolicy;
use ephor_server::test_harness::{TestServer, TestServerOptions};
use rand_core::OsRng;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rsa::pkcs1v15::SigningKey;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use rustls::ServerConfig as RustlsServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

const ADMIN_EMAIL: &str = "admin@gitlab-test.local";
const ADMIN_PASS: &str = "GitLab-Adm1n-Pass!";

fn test_keyring() -> KeyRing {
    KeyRing::from_raw_key("v1", [0x5Au8; 32]).expect("valid test keyring")
}

fn loopback_test_ssrf_policy() -> SsrfPolicy {
    SsrfPolicy::new()
        .allow_loopback_for_tests()
        .allow_cidr("127.0.0.0/8")
        .expect("valid loopback CIDR")
        .allow_http(true)
}

fn ephemeral_rsa_key() -> &'static RsaPrivateKey {
    static KEY: OnceLock<RsaPrivateKey> = OnceLock::new();
    KEY.get_or_init(|| {
        RsaPrivateKey::new(&mut OsRng, 2048).expect("ephemeral 2048-bit RSA key generation")
    })
}

fn build_jwks_json(key: &RsaPrivateKey, kid: &str) -> Value {
    let pub_key = key.to_public_key();
    let n = URL_SAFE_NO_PAD.encode(pub_key.n().to_bytes_be());
    let e = URL_SAFE_NO_PAD.encode(pub_key.e().to_bytes_be());
    json!({
        "keys": [{
            "kty": "RSA",
            "kid": kid,
            "use": "sig",
            "alg": "RS256",
            "n": n,
            "e": e
        }]
    })
}

fn sign_rs256_jwt(key: &RsaPrivateKey, kid: &str, claims: &Value) -> String {
    let header_json = json!({
        "alg": "RS256",
        "typ": "JWT",
        "kid": kid
    });
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header_json).unwrap());
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    let signing_input = format!("{header_b64}.{payload_b64}");

    let signing_key = SigningKey::<Sha256>::new(key.clone());
    let sig = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    format!("{signing_input}.{sig_b64}")
}

#[derive(Debug, Clone)]
struct RecordedCommitStatus {
    project_id: i64,
    sha: String,
    body: Value,
}

#[derive(Debug, Clone)]
struct RecordedNoteOp {
    method: String,
    project_id: i64,
    mr_iid: i32,
    note_id: i64,
    body: String,
}

#[derive(Debug)]
struct StubGitLabState {
    expected_token: String,
    issuer_url: String,
    jwks: Value,
    projects: Mutex<HashMap<i64, Value>>,
    status_conflicts_remaining: Mutex<usize>,
    commit_statuses: Mutex<Vec<RecordedCommitStatus>>,
    note_ops: Mutex<Vec<RecordedNoteOp>>,
    next_note_id: AtomicUsize,
    jwks_fetches: AtomicUsize,
}

impl StubGitLabState {
    fn new(expected_token: String, issuer_url: String, jwks: Value, conflicts: usize) -> Arc<Self> {
        let mut projects = HashMap::new();
        projects.insert(
            4242,
            json!({
                "id": 4242,
                "name": "Billing API",
                "path": "billing-api",
                "path_with_namespace": "platform/billing-api",
                "default_branch": "main",
                "web_url": format!("{issuer_url}/platform/billing-api"),
                "visibility": "private",
                "namespace": { "id": 700 }
            }),
        );
        projects.insert(
            5001,
            json!({
                "id": 5001,
                "name": "Payments Core",
                "path": "payments-core",
                "path_with_namespace": "finance/payments-core",
                "default_branch": "develop",
                "web_url": format!("{issuer_url}/finance/payments-core"),
                "visibility": "internal",
                "namespace": { "id": 700 }
            }),
        );

        Arc::new(Self {
            expected_token,
            issuer_url,
            jwks,
            projects: Mutex::new(projects),
            status_conflicts_remaining: Mutex::new(conflicts),
            commit_statuses: Mutex::new(Vec::new()),
            note_ops: Mutex::new(Vec::new()),
            next_note_id: AtomicUsize::new(777),
            jwks_fetches: AtomicUsize::new(0),
        })
    }
}

async fn spawn_stub_gitlab(
    expected_token: String,
    jwks: Value,
    conflicts: usize,
) -> (String, Arc<StubGitLabState>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let state = StubGitLabState::new(expected_token, base_url.clone(), jwks, conflicts);

    let router = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(stub_oidc_discovery),
        )
        .route("/oauth/discovery/keys", get(stub_jwks))
        .route("/api/v4/projects", get(stub_list_projects))
        .route("/api/v4/projects/{id}", get(stub_get_project))
        .route(
            "/api/v4/projects/{id}/repository/branches",
            get(stub_list_repository_branches),
        )
        .route(
            "/api/v4/projects/{id}/repository/tags",
            get(stub_list_repository_tags),
        )
        .route(
            "/api/v4/projects/{id}/statuses/{sha}",
            post(stub_post_commit_status),
        )
        .route(
            "/api/v4/projects/{id}/merge_requests/{iid}/notes",
            post(stub_create_mr_note),
        )
        .route(
            "/api/v4/projects/{id}/merge_requests/{iid}/notes/{note_id}",
            put(stub_update_mr_note),
        )
        .with_state(Arc::clone(&state));

    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    (base_url, state, handle)
}

fn verify_stub_token(state: &StubGitLabState, headers: &HeaderMap) -> Result<(), StatusCode> {
    let provided = headers
        .get("private-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if provided == state.expected_token {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

async fn stub_oidc_discovery(State(state): State<Arc<StubGitLabState>>) -> Json<Value> {
    Json(json!({
        "issuer": state.issuer_url,
        "jwks_uri": format!("{}/oauth/discovery/keys", state.issuer_url),
        "id_token_signing_alg_values_supported": ["RS256"]
    }))
}

async fn stub_jwks(State(state): State<Arc<StubGitLabState>>) -> Json<Value> {
    state.jwks_fetches.fetch_add(1, Ordering::SeqCst);
    Json(state.jwks.clone())
}

async fn stub_list_projects(
    State(state): State<Arc<StubGitLabState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    verify_stub_token(&state, &headers)?;
    let list: Vec<Value> = state.projects.lock().unwrap().values().cloned().collect();
    Ok(Json(Value::Array(list)))
}

async fn stub_get_project(
    State(state): State<Arc<StubGitLabState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<Value>, StatusCode> {
    verify_stub_token(&state, &headers)?;
    state
        .projects
        .lock()
        .unwrap()
        .get(&id)
        .cloned()
        .map(Json)
        .ok_or(StatusCode::NOT_FOUND)
}

async fn stub_list_repository_branches(
    State(state): State<Arc<StubGitLabState>>,
    headers: HeaderMap,
    Path(project_id): Path<i64>,
) -> Result<Json<Value>, StatusCode> {
    verify_stub_token(&state, &headers)?;
    if project_id != 4242 {
        return Err(StatusCode::NOT_FOUND);
    }

    Ok(Json(json!([
        {
            "name": "feature/checkout",
            "commit": { "committed_date": "2026-12-23T21:10:00Z" }
        },
        {
            "name": "main",
            "commit": { "committed_date": "2026-12-24T00:14:00Z" }
        }
    ])))
}

async fn stub_list_repository_tags(
    State(state): State<Arc<StubGitLabState>>,
    headers: HeaderMap,
    Path(project_id): Path<i64>,
) -> Result<Json<Value>, StatusCode> {
    verify_stub_token(&state, &headers)?;
    if project_id != 4242 {
        return Err(StatusCode::NOT_FOUND);
    }

    Ok(Json(json!([{ "name": "v2.4.0" }])))
}

async fn stub_post_commit_status(
    State(state): State<Arc<StubGitLabState>>,
    headers: HeaderMap,
    Path((project_id, sha)): Path<(i64, String)>,
    Json(body): Json<Value>,
) -> Result<(StatusCode, Json<Value>), StatusCode> {
    verify_stub_token(&state, &headers)?;
    state
        .commit_statuses
        .lock()
        .unwrap()
        .push(RecordedCommitStatus {
            project_id,
            sha,
            body: body.clone(),
        });

    {
        let mut remaining = state.status_conflicts_remaining.lock().unwrap();
        if *remaining > 0 {
            *remaining -= 1;
            return Err(StatusCode::CONFLICT);
        }
    }

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": 9001,
            "status": body.get("state").and_then(Value::as_str).unwrap_or("success"),
            "pipeline_id": body.get("pipeline_id")
        })),
    ))
}

async fn stub_create_mr_note(
    State(state): State<Arc<StubGitLabState>>,
    headers: HeaderMap,
    Path((project_id, mr_iid)): Path<(i64, i32)>,
    Json(body): Json<Value>,
) -> Result<(StatusCode, Json<Value>), StatusCode> {
    verify_stub_token(&state, &headers)?;
    let note_id = i64::try_from(state.next_note_id.fetch_add(1, Ordering::SeqCst)).unwrap();
    let note_body = body
        .get("body")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    state.note_ops.lock().unwrap().push(RecordedNoteOp {
        method: "POST".to_string(),
        project_id,
        mr_iid,
        note_id,
        body: note_body.clone(),
    });
    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": note_id, "body": note_body })),
    ))
}

async fn stub_update_mr_note(
    State(state): State<Arc<StubGitLabState>>,
    headers: HeaderMap,
    Path((project_id, mr_iid, note_id)): Path<(i64, i32, i64)>,
    Json(body): Json<Value>,
) -> Result<(StatusCode, Json<Value>), StatusCode> {
    verify_stub_token(&state, &headers)?;
    let note_body = body
        .get("body")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    state.note_ops.lock().unwrap().push(RecordedNoteOp {
        method: "PUT".to_string(),
        project_id,
        mr_iid,
        note_id,
        body: note_body.clone(),
    });
    Ok((
        StatusCode::OK,
        Json(json!({ "id": note_id, "body": note_body })),
    ))
}

async fn login_session(
    http: &reqwest::Client,
    base_url: &str,
    email: &str,
    password: &str,
) -> (String, String) {
    let resp = http
        .post(format!("{base_url}/api/v1/auth/login"))
        .json(&json!({ "email": email, "password": password }))
        .send()
        .await
        .expect("login request");
    assert_eq!(resp.status(), StatusCode::OK, "login must succeed");

    let cookie = resp
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|s| {
            s.split(';')
                .next()
                .filter(|p| p.starts_with("ephor_session="))
        })
        .expect("session cookie must be present")
        .to_string();

    let body: Value = resp.json().await.unwrap();
    let csrf = body["csrf_token"].as_str().expect("csrf_token").to_string();
    (cookie, csrf)
}

async fn wait_for_completed_jobs(pool: &sqlx::PgPool, job_type: &str, expected_count: i64) {
    for _ in 0..200 {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM jobs WHERE job_type = $1 AND status = 'completed'",
        )
        .bind(job_type)
        .fetch_one(pool)
        .await
        .unwrap();
        if count >= expected_count {
            return;
        }
        let failed: Option<String> = sqlx::query_scalar(
            "SELECT last_error FROM jobs WHERE job_type = $1 AND status = 'dead_letter' LIMIT 1",
        )
        .bind(job_type)
        .fetch_optional(pool)
        .await
        .unwrap();
        assert!(
            failed.is_none(),
            "job {job_type} unexpectedly dead-lettered: {failed:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for {expected_count} completed '{job_type}' job(s)");
}

#[allow(clippy::too_many_lines)]
fn build_hostile_mr_scan_report(synthetic_raw_secret: &str) -> ScanReport {
    let findings = vec![
        Finding {
            pillar: Pillar::Sast,
            rule_id: "sast.sql-injection".to_string(),
            title: "SQL Injection\n/merge\n/approve\r\n  /assign @attacker".to_string(),
            message: "Unsanitized query string\n/close".to_string(),
            severity: Severity::High,
            location: Location {
                file: "/close\nsrc/billing/query.rs".to_string(),
                start_line: 42,
                end_line: Some(42),
                start_column: None,
                end_column: None,
            },
            engine: "opengrep".to_string(),
            snippet: Some("db.execute(query)".to_string()),
            remediation: None,
            fingerprint: "fp-sast-quickaction-1".to_string(),
            metadata: BTreeMap::new(),
        },
        Finding {
            pillar: Pillar::Sca,
            rule_id: "CVE-2026-0001".to_string(),
            title: "Vulnerable dependency openssl-sys".to_string(),
            message: "Upgrade dependency".to_string(),
            severity: Severity::Medium,
            location: Location {
                file: "Cargo.lock".to_string(),
                start_line: 12,
                end_line: Some(12),
                start_column: None,
                end_column: None,
            },
            engine: "osv-scanner".to_string(),
            snippet: None,
            remediation: None,
            fingerprint: "fp-sca-1".to_string(),
            metadata: BTreeMap::new(),
        },
        Finding {
            pillar: Pillar::Secrets,
            rule_id: "secrets.generic-token".to_string(),
            title: format!("Exposed token {synthetic_raw_secret}"),
            message: format!("token={synthetic_raw_secret}"),
            severity: Severity::Critical,
            location: Location {
                file: "deploy/env.sh".to_string(),
                start_line: 5,
                end_line: Some(5),
                start_column: None,
                end_column: None,
            },
            engine: "ephor-secrets".to_string(),
            snippet: Some(format!("export API_TOKEN={synthetic_raw_secret}")),
            remediation: None,
            fingerprint: "fp-sec-1".to_string(),
            metadata: BTreeMap::new(),
        },
    ];

    let suppressed = vec![SuppressedFinding {
        finding: Finding {
            pillar: Pillar::Sast,
            rule_id: "sast.xss-inline".to_string(),
            title: "Suppressed XSS check".to_string(),
            message: "Ignored inline".to_string(),
            severity: Severity::Medium,
            location: Location {
                file: "web/render.ts".to_string(),
                start_line: 88,
                end_line: Some(88),
                start_column: None,
                end_column: None,
            },
            engine: "opengrep".to_string(),
            snippet: None,
            remediation: None,
            fingerprint: "fp-supp-1".to_string(),
            metadata: BTreeMap::new(),
        },
        source: SuppressionSource::Inline,
        reason: "/label ~approved\n/reopen\nReviewed by AppSec".to_string(),
    }];

    let by_severity = BTreeMap::from([
        (Severity::Critical, 1),
        (Severity::High, 1),
        (Severity::Medium, 1),
    ]);
    let by_pillar = BTreeMap::from([(Pillar::Sast, 1), (Pillar::Sca, 1), (Pillar::Secrets, 1)]);

    ScanReport {
        schema_version: ScanReport::CURRENT_SCHEMA_VERSION,
        target: "/repo".to_string(),
        outcomes: vec![
            EngineOutcome {
                pillar: Pillar::Sast,
                engine: "opengrep".to_string(),
                status: EngineStatus::Succeeded,
                duration_ms: 40,
                findings_count: 1,
            },
            EngineOutcome {
                pillar: Pillar::Sca,
                engine: "osv-scanner".to_string(),
                status: EngineStatus::Succeeded,
                duration_ms: 40,
                findings_count: 1,
            },
            EngineOutcome {
                pillar: Pillar::Secrets,
                engine: "ephor-secrets".to_string(),
                status: EngineStatus::Succeeded,
                duration_ms: 40,
                findings_count: 1,
            },
        ],
        findings,
        suppressed,
        warnings: Vec::new(),
        dependency_graphs: None,
        summary: ScanSummary {
            total_active: 3,
            total_suppressed: 1,
            by_severity,
            by_pillar,
            engines_succeeded: 3,
            engines_failed: 0,
            engines_skipped: 0,
        },
    }
}

fn build_clean_mr_scan_report() -> ScanReport {
    ScanReport {
        schema_version: ScanReport::CURRENT_SCHEMA_VERSION,
        target: "/repo".to_string(),
        outcomes: vec![
            EngineOutcome {
                pillar: Pillar::Sast,
                engine: "opengrep".to_string(),
                status: EngineStatus::Succeeded,
                duration_ms: 20,
                findings_count: 0,
            },
            EngineOutcome {
                pillar: Pillar::Sca,
                engine: "osv-scanner".to_string(),
                status: EngineStatus::Succeeded,
                duration_ms: 15,
                findings_count: 0,
            },
            EngineOutcome {
                pillar: Pillar::Secrets,
                engine: "ephor-secrets".to_string(),
                status: EngineStatus::Succeeded,
                duration_ms: 15,
                findings_count: 0,
            },
        ],
        findings: Vec::new(),
        suppressed: Vec::new(),
        warnings: Vec::new(),
        dependency_graphs: None,
        summary: ScanSummary {
            total_active: 0,
            total_suppressed: 0,
            by_severity: BTreeMap::new(),
            by_pillar: BTreeMap::new(),
            engines_succeeded: 3,
            engines_failed: 0,
            engines_skipped: 0,
        },
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn gitlab_commit_status_409_retry_and_idempotent_sanitized_mr_note_e2e() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        ssrf_policy: Some(loopback_test_ssrf_policy()),
        run_worker: true,
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let bot_token = format!("{}-{}-{}", "stub", "gitlab-bot", "token-998877");
    let jwks = build_jwks_json(ephemeral_rsa_key(), "kid-mr-1");
    // Simulate 2x HTTP 409 Conflict responses before Commit Status succeeds on the 3rd attempt.
    let (gitlab_url, stub, stub_handle) = spawn_stub_gitlab(bot_token.clone(), jwks, 2).await;

    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let (cookie, csrf) = login_session(&http, server.base_url(), ADMIN_EMAIL, ADMIN_PASS).await;

    // 1. Admin creates a GitLab Service Account connection.
    let create_conn = http
        .post(format!(
            "{}/api/v1/organizations/default/integrations/gitlab",
            server.base_url()
        ))
        .header("Cookie", &cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &csrf)
        .json(&json!({
            "display_name": "GitLab Stub Primary",
            "base_url": gitlab_url.clone(),
            "auth_kind": "service_account",
            "access_token": bot_token,
            "oidc_audience": "https://ephor.test.local",
            "mr_note_enabled_default": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_conn.status(), StatusCode::CREATED);
    let conn_json: Value = create_conn.json().await.unwrap();
    let conn_id = conn_json["id"].as_str().unwrap().to_string();

    // 2. Guided import of GitLab project 4242.
    let import_resp = http
        .post(format!(
            "{}/api/v1/organizations/default/integrations/gitlab/{conn_id}/import",
            server.base_url()
        ))
        .header("Cookie", &cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &csrf)
        .json(&json!({
            "projects": [{ "gitlab_project_id": 4242, "slug": "billing-api" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(import_resp.status(), StatusCode::CREATED);
    let import_body: Value = import_resp.json().await.unwrap();
    let project_id = Uuid::parse_str(
        import_body["imported"][0]["project"]["id"]
            .as_str()
            .unwrap(),
    )
    .unwrap();

    let links_response = http
        .get(format!(
            "{}/api/v1/organizations/default/integrations/gitlab/{conn_id}/links",
            server.base_url()
        ))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    let links_status = links_response.status();
    let links_body = links_response.text().await.unwrap_or_default();
    assert_eq!(
        links_status,
        StatusCode::OK,
        "project links response: {links_body}"
    );
    let links: Value = serde_json::from_str(&links_body).unwrap();
    assert_eq!(links.as_array().map(Vec::len), Some(1));
    assert_eq!(links[0]["project_id"], project_id.to_string());
    assert_eq!(links[0]["project_name"], "Billing API");
    assert_eq!(links[0]["project_slug"], "billing-api");
    assert_eq!(links[0]["path_with_namespace"], "platform/billing-api");
    assert_eq!(
        links[0]["web_url"],
        format!("{}/platform/billing-api", gitlab_url.trim_end_matches('/'))
    );

    let inventory_resp = http
        .get(format!(
            "{}/api/v1/organizations/default/projects/billing-api/refs/inventory",
            server.base_url()
        ))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(
        inventory_resp.status(),
        StatusCode::OK,
        "reference inventory response: {}",
        inventory_resp.text().await.unwrap_or_default()
    );
    let inventory: Value = inventory_resp.json().await.unwrap();
    assert_eq!(inventory["total"], 3);
    assert_eq!(inventory["default_ref"], "refs/heads/main");
    let items = inventory["items"].as_array().expect("reference items");
    let main = items
        .iter()
        .find(|item| item["name"] == "main")
        .expect("main branch");
    assert_eq!(main["last_activity_at"], "2026-12-24T00:14:00Z");
    assert_eq!(main["scan_status"], "never");
    let tag = items
        .iter()
        .find(|item| item["name"] == "v2.4.0")
        .expect("release tag");
    assert!(tag["last_activity_at"].is_null());

    // 3. Ingest MR Scan #1 with hostile quick-actions payload, pipeline_id, SuppressedInCode & synthetic secret.
    let synthetic_raw_secret = format!("{}{}{}", "AKIA", "99887766", "55443322");
    let hostile_report = build_hostile_mr_scan_report(&synthetic_raw_secret);

    let scan1 = http
        .post(format!(
            "{}/api/v1/projects/default/billing-api/scans",
            server.base_url()
        ))
        .header("Cookie", &cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &csrf)
        .header("X-Ephor-Commit-Sha", "abc123def456")
        .header("X-Ephor-Ref", "feat/mr-17")
        .header("X-Ephor-Pr-Number", "17")
        .header("X-Ephor-Ci-Run-Id", "987654")
        .json(&hostile_report)
        .send()
        .await
        .unwrap();
    assert_eq!(scan1.status(), StatusCode::ACCEPTED);

    // Wait for `ingest_scan` -> `PostScanHook` -> `gitlab_mr_feedback` to finish!
    wait_for_completed_jobs(server.pool(), "gitlab_mr_feedback", 1).await;

    // Verify 2x 409 Conflict retries succeeded on attempt 3 with exact `pipeline_id` and `state: failed`.
    {
        let statuses = stub.commit_statuses.lock().unwrap();
        assert_eq!(
            statuses.len(),
            3,
            "expected 3 Commit Status calls (2x 409 Conflict + 1x 201 Created), got {}",
            statuses.len()
        );
        for rec in statuses.iter() {
            assert_eq!(rec.project_id, 4242);
            assert_eq!(rec.sha, "abc123def456");
            assert_eq!(rec.body["state"], "failed");
            assert_eq!(rec.body["name"], "ephor");
            assert_eq!(rec.body["pipeline_id"], 987_654);
        }
    }

    // Verify 1 MR Note created via POST, persisted in `gitlab_mr_notes`, strictly sanitized, zero raw secret!
    let persisted_note_id: i64 = sqlx::query_scalar(
        "SELECT note_id FROM gitlab_mr_notes WHERE project_id = $1 AND mr_iid = 17",
    )
    .bind(project_id)
    .fetch_one(server.pool())
    .await
    .unwrap();
    assert_eq!(persisted_note_id, 777);

    {
        let notes = stub.note_ops.lock().unwrap();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].method, "POST");
        assert_eq!(notes[0].project_id, 4242);
        assert_eq!(notes[0].mr_iid, 17);
        let body = &notes[0].body;
        assert!(body.contains("<!-- ephor:mr-summary:v1 -->"));
        assert!(body.contains("FAILED"));
        assert!(body.contains("SAST"));
        assert!(body.contains("SCA"));
        assert!(body.contains("Secrets"));
        assert!(body.contains("SuppressedInCode"));
        assert!(body.contains(server.base_url()));
        assert!(
            !body.contains(&synthetic_raw_secret),
            "MR note MUST NEVER leak raw secret values"
        );
        // Anti-quick-actions invariant: NO line may start with '/' (even after trimming whitespace)!
        for line in body.lines() {
            assert!(
                !line.trim_start().starts_with('/'),
                "MR note contains unsanitized slash command line: {line:?}"
            );
        }
        assert!(!body.contains("\n/merge"));
        assert!(!body.contains("\n/approve"));
        assert!(!body.contains("\n/assign"));
        assert!(!body.contains("\n/close"));
        assert!(!body.contains("\n/label"));
        assert!(!body.contains("\n/reopen"));
        assert!(body.contains("&#47;merge"));
        assert!(body.contains("&#47;approve"));
        assert!(body.contains("&#47;label"));
        assert!(body.contains("&#47;reopen"));
    }

    // 4. Ingest MR Scan #2 (clean scan on same MR #17) -> must UPDATE existing note via PUT (no duplicate POST)!
    let scan2 = http
        .post(format!(
            "{}/api/v1/projects/default/billing-api/scans",
            server.base_url()
        ))
        .header("Cookie", &cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &csrf)
        .header("X-Ephor-Commit-Sha", "fed987cba654")
        .header("X-Ephor-Ref", "feat/mr-17")
        .header("X-Ephor-Pr-Number", "17")
        .header("X-Ephor-Ci-Run-Id", "987655")
        .json(&build_clean_mr_scan_report())
        .send()
        .await
        .unwrap();
    assert_eq!(scan2.status(), StatusCode::ACCEPTED);

    wait_for_completed_jobs(server.pool(), "gitlab_mr_feedback", 2).await;

    {
        let statuses = stub.commit_statuses.lock().unwrap();
        let last = statuses.last().unwrap();
        assert_eq!(last.sha, "fed987cba654");
        assert_eq!(last.body["state"], "success");
        assert_eq!(last.body["pipeline_id"], 987_655);
    }

    {
        let notes = stub.note_ops.lock().unwrap();
        assert_eq!(notes.len(), 2, "expected exactly 1 POST + 1 PUT");
        assert_eq!(notes[0].method, "POST");
        assert_eq!(notes[1].method, "PUT");
        assert_eq!(notes[1].note_id, 777);
        assert!(notes[1].body.contains("PASSED"));
    }

    stub_handle.abort();
    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn gitlab_ci_oidc_immutable_project_fork_guard_jti_replay_and_auto_provision() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        ssrf_policy: Some(loopback_test_ssrf_policy()),
        run_worker: false,
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let rsa_key = ephemeral_rsa_key();
    let jwks = build_jwks_json(rsa_key, "kid-oidc-1");
    let bot_token = format!("{}-{}", "oidc-bot", "token-123456");
    let (gitlab_url, stub, stub_handle) =
        spawn_stub_gitlab(bot_token.clone(), jwks.clone(), 0).await;

    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let (cookie, csrf) = login_session(&http, server.base_url(), ADMIN_EMAIL, ADMIN_PASS).await;

    let dedicated_aud = "https://ephor.example.internal";

    // Create connection #1 using live OIDC discovery + JWKS caching.
    let conn_resp = http
        .post(format!(
            "{}/api/v1/organizations/default/integrations/gitlab",
            server.base_url()
        ))
        .header("Cookie", &cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &csrf)
        .json(&json!({
            "display_name": "GitLab OIDC Live",
            "base_url": gitlab_url,
            "auth_kind": "project_token",
            "access_token": bot_token,
            "oidc_issuer_url": gitlab_url,
            "oidc_audience": dedicated_aud,
            "auto_provision_enabled": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(conn_resp.status(), StatusCode::CREATED);
    let conn_id = conn_resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Import project 5001 with `require_protected_ref: true` and explicit allowlisted fork `8888`.
    let import_resp = http
        .post(format!(
            "{}/api/v1/organizations/default/integrations/gitlab/{conn_id}/import",
            server.base_url()
        ))
        .header("Cookie", &cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &csrf)
        .json(&json!({
            "projects": [{
                "gitlab_project_id": 5001,
                "slug": "payments-core",
                "require_protected_ref": true,
                "allowed_source_project_ids": [8888]
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(import_resp.status(), StatusCode::CREATED);

    let now = Utc::now().timestamp();
    let report = build_clean_mr_scan_report();

    // 1. Valid GitLab CI OIDC token -> 202 Accepted!
    let valid_jwt = sign_rs256_jwt(
        rsa_key,
        "kid-oidc-1",
        &json!({
            "iss": gitlab_url,
            "sub": "project_path:finance/payments-core:ref_type:branch:ref:develop",
            "aud": dedicated_aud,
            "exp": now + 300,
            "nbf": now - 5,
            "iat": now,
            "jti": "jti-live-unique-1",
            "project_id": "5001",
            "namespace_id": "700",
            "project_path": "finance/payments-core",
            "source_project_id": "5001",
            "ref_protected": "true",
            "ref": "develop",
            "sha": "111122223333",
            "pipeline_id": "551122"
        }),
    );

    let r1 = http
        .post(format!(
            "{}/api/v1/projects/default/payments-core/scans",
            server.base_url()
        ))
        .header("Authorization", format!("Bearer {valid_jwt}"))
        .json(&report)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::ACCEPTED);
    let scan_run_id = r1.json::<Value>().await.unwrap()["scan_run_id"]
        .as_str()
        .unwrap()
        .to_string();
    let stored_ci_run_id: Option<String> =
        sqlx::query_scalar("SELECT ci_run_id FROM scan_runs WHERE id = $1")
            .bind(Uuid::parse_str(&scan_run_id).unwrap())
            .fetch_one(server.pool())
            .await
            .unwrap();
    assert_eq!(stored_ci_run_id.as_deref(), Some("551122"));
    assert_eq!(stub.jwks_fetches.load(Ordering::SeqCst), 1);

    // An older client may send a short ref; the verified tag claim supplies its kind.
    let tag_claims = |jti: &str| {
        sign_rs256_jwt(
            rsa_key,
            "kid-oidc-1",
            &json!({
                "iss": gitlab_url,
                "sub": "project_path:finance/payments-core:ref_type:tag:ref:develop",
                "aud": dedicated_aud,
                "exp": now + 300,
                "nbf": now - 5,
                "iat": now,
                "jti": jti,
                "project_id": "5001",
                "namespace_id": "700",
                "project_path": "finance/payments-core",
                "source_project_id": "5001",
                "ref_protected": "true",
                "ref": "develop",
                "ref_type": "tag",
                "ref_path": "refs/tags/develop",
                "sha": "111122223333",
                "pipeline_id": "551122"
            }),
        )
    };
    let upload_tag = |jti: &str, reference: &str| {
        http.post(format!(
            "{}/api/v1/projects/default/payments-core/scans",
            server.base_url()
        ))
        .bearer_auth(tag_claims(jti))
        .header("X-Ephor-Ref", reference)
        .json(&report)
        .send()
    };
    let tag = upload_tag("jti-tag-develop", "develop").await.unwrap();
    assert_eq!(tag.status(), StatusCode::ACCEPTED);
    let tag: Value = tag.json().await.unwrap();
    assert_ne!(tag["scan_run_id"], scan_run_id);
    let stored_ref: String = sqlx::query_scalar(
        "SELECT tb.ref_kind FROM scan_runs sr JOIN tracked_branches tb ON tb.id = sr.tracked_branch_id
         WHERE sr.id = $1",
    )
    .bind(Uuid::parse_str(tag["scan_run_id"].as_str().unwrap()).unwrap())
    .fetch_one(server.pool()).await.unwrap();
    assert_eq!(stored_ref, "tag");
    assert_eq!(
        upload_tag("jti-tag-ref-mismatch", "refs/heads/develop")
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // 2. Replaying the exact same JWT (`jti` replay) MUST return 401 Unauthorized!
    let replay = http
        .post(format!(
            "{}/api/v1/projects/default/payments-core/scans",
            server.base_url()
        ))
        .header("Authorization", format!("Bearer {valid_jwt}"))
        .json(&report)
        .send()
        .await
        .unwrap();
    assert_eq!(
        replay.status(),
        StatusCode::UNAUTHORIZED,
        "replayed jti MUST be rejected with 401"
    );

    // 3. Unauthorized `source_project_id` (fork impersonation!) MUST be rejected with 403 Forbidden!
    let fork_attack_jwt = sign_rs256_jwt(
        rsa_key,
        "kid-oidc-1",
        &json!({
            "iss": gitlab_url,
            "sub": "project_path:finance/payments-core:ref_type:branch:ref:develop",
            "aud": dedicated_aud,
            "exp": now + 300,
            "jti": "jti-fork-attack-1",
            "project_id": "5001",
            "namespace_id": "700",
            "source_project_id": "9999",
            "ref_protected": "true",
            "sha": "aaaa1111bbbb"
        }),
    );
    let fork_resp = http
        .post(format!(
            "{}/api/v1/projects/default/payments-core/scans",
            server.base_url()
        ))
        .header("Authorization", format!("Bearer {fork_attack_jwt}"))
        .json(&report)
        .send()
        .await
        .unwrap();
    assert_eq!(
        fork_resp.status(),
        StatusCode::FORBIDDEN,
        "unauthorized source_project_id must be rejected"
    );

    // 4. Explicitly allowlisted `source_project_id = 8888` succeeds (202 Accepted) using cached JWKS!
    let allowed_fork_jwt = sign_rs256_jwt(
        rsa_key,
        "kid-oidc-1",
        &json!({
            "iss": gitlab_url,
            "sub": "project_path:finance/payments-core:ref_type:branch:ref:develop",
            "aud": dedicated_aud,
            "exp": now + 300,
            "jti": "jti-fork-allowed-1",
            "project_id": "5001",
            "namespace_id": "700",
            "source_project_id": "8888",
            "ref_protected": "true",
            "sha": "aaaa2222bbbb"
        }),
    );
    let allowed_fork_resp = http
        .post(format!(
            "{}/api/v1/projects/default/payments-core/scans",
            server.base_url()
        ))
        .header("Authorization", format!("Bearer {allowed_fork_jwt}"))
        .json(&report)
        .send()
        .await
        .unwrap();
    assert_eq!(allowed_fork_resp.status(), StatusCode::ACCEPTED);
    assert_eq!(
        stub.jwks_fetches.load(Ordering::SeqCst),
        1,
        "JWKS should be served from in-memory cache without re-fetching"
    );

    // 5. Unprotected ref when `require_protected_ref == true` -> 403 Forbidden!
    let unprotected_jwt = sign_rs256_jwt(
        rsa_key,
        "kid-oidc-1",
        &json!({
            "iss": gitlab_url,
            "sub": "project_path:finance/payments-core:ref_type:branch:ref:feature",
            "aud": dedicated_aud,
            "exp": now + 300,
            "jti": "jti-unprotected-1",
            "project_id": "5001",
            "namespace_id": "700",
            "source_project_id": "5001",
            "ref_protected": "false",
            "sha": "aaaa3333bbbb"
        }),
    );
    let unprotected_resp = http
        .post(format!(
            "{}/api/v1/projects/default/payments-core/scans",
            server.base_url()
        ))
        .header("Authorization", format!("Bearer {unprotected_jwt}"))
        .json(&report)
        .send()
        .await
        .unwrap();
    assert_eq!(unprotected_resp.status(), StatusCode::FORBIDDEN);

    // 6. Immutable `project_id` mismatch -> 403 Forbidden!
    let wrong_pid_jwt = sign_rs256_jwt(
        rsa_key,
        "kid-oidc-1",
        &json!({
            "iss": gitlab_url,
            "sub": "project_path:finance/payments-core:ref_type:branch:ref:develop",
            "aud": dedicated_aud,
            "exp": now + 300,
            "jti": "jti-wrong-pid-1",
            "project_id": "5999",
            "namespace_id": "700",
            "ref_protected": "true",
            "sha": "aaaa4444bbbb"
        }),
    );
    let wrong_pid_resp = http
        .post(format!(
            "{}/api/v1/projects/default/payments-core/scans",
            server.base_url()
        ))
        .header("Authorization", format!("Bearer {wrong_pid_jwt}"))
        .json(&report)
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_pid_resp.status(), StatusCode::FORBIDDEN);

    // 7. Wrong `aud` & expired `exp` -> 401 Unauthorized!
    let wrong_aud_jwt = sign_rs256_jwt(
        rsa_key,
        "kid-oidc-1",
        &json!({
            "iss": gitlab_url,
            "sub": "s",
            "aud": "https://other-service.example",
            "exp": now + 300,
            "jti": "jti-wrong-aud",
            "project_id": "5001",
            "namespace_id": "700",
            "ref_protected": "true",
            "sha": "aaaa5555bbbb"
        }),
    );
    assert_eq!(
        http.post(format!(
            "{}/api/v1/projects/default/payments-core/scans",
            server.base_url()
        ))
        .header("Authorization", format!("Bearer {wrong_aud_jwt}"))
        .json(&report)
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::UNAUTHORIZED
    );

    let expired_jwt = sign_rs256_jwt(
        rsa_key,
        "kid-oidc-1",
        &json!({
            "iss": gitlab_url,
            "sub": "s",
            "aud": dedicated_aud,
            "exp": now - 120,
            "jti": "jti-expired",
            "project_id": "5001",
            "namespace_id": "700",
            "ref_protected": "true",
            "sha": "aaaa6666bbbb"
        }),
    );
    assert_eq!(
        http.post(format!(
            "{}/api/v1/projects/default/payments-core/scans",
            server.base_url()
        ))
        .header("Authorization", format!("Bearer {expired_jwt}"))
        .json(&report)
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::UNAUTHORIZED
    );

    // 8. Offline `pinned_jwks_json` + opt-in `auto_provision_enabled = true` with `allowed_namespace_ids: [700]`:
    let offline_issuer = "https://gitlab.airgapped.invalid";
    let pinned_conn = http
        .post(format!(
            "{}/api/v1/organizations/default/integrations/gitlab",
            server.base_url()
        ))
        .header("Cookie", &cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &csrf)
        .json(&json!({
            "display_name": "Air-Gapped GitLab",
            "base_url": gitlab_url,
            "auth_kind": "group_token",
            "access_token": bot_token,
            "oidc_issuer_url": offline_issuer,
            "oidc_audience": dedicated_aud,
            "pinned_jwks_json": jwks,
            "auto_provision_enabled": true,
            "allowed_namespace_ids": [700]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(pinned_conn.status(), StatusCode::CREATED);

    // Unapproved namespace_id (701) rejected with 403.
    let bad_ns_jwt = sign_rs256_jwt(
        rsa_key,
        "kid-oidc-1",
        &json!({
            "iss": offline_issuer,
            "sub": "project_path:rogue/service:ref_type:branch:ref:main",
            "aud": dedicated_aud,
            "exp": now + 300,
            "jti": "jti-bad-ns",
            "project_id": "6002",
            "namespace_id": "701",
            "project_path": "rogue/service",
            "ref": "main",
            "sha": "cccc1111dddd"
        }),
    );
    assert_eq!(
        http.post(format!(
            "{}/api/v1/projects/default/rogue-service/scans",
            server.base_url()
        ))
        .header("Authorization", format!("Bearer {bad_ns_jwt}"))
        .json(&report)
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::FORBIDDEN
    );

    // Approved namespace_id (700) auto-provisions project + gitlab_project_links using offline pinned JWKS!
    let autoprov_jwt = sign_rs256_jwt(
        rsa_key,
        "kid-oidc-1",
        &json!({
            "iss": offline_issuer,
            "sub": "project_path:sec/new-service:ref_type:branch:ref:main",
            "aud": dedicated_aud,
            "exp": now + 300,
            "jti": "jti-autoprov-1",
            "project_id": "6001",
            "namespace_id": "700",
            "project_path": "sec/new-service",
            "source_project_id": "6001",
            "ref": "main",
            "sha": "cccc2222dddd"
        }),
    );
    let autoprov_resp = http
        .post(format!(
            "{}/api/v1/projects/default/new-service/scans",
            server.base_url()
        ))
        .header("Authorization", format!("Bearer {autoprov_jwt}"))
        .json(&report)
        .send()
        .await
        .unwrap();
    assert_eq!(autoprov_resp.status(), StatusCode::ACCEPTED);

    let linked_gl_id: i64 = sqlx::query_scalar(
        "SELECT l.gitlab_project_id
         FROM gitlab_project_links l
         JOIN projects p ON p.id = l.project_id
         WHERE p.slug = 'new-service'",
    )
    .fetch_one(server.pool())
    .await
    .unwrap();
    assert_eq!(linked_gl_id, 6001);

    // Replaying the auto-provision JWT is rejected with 401!
    assert_eq!(
        http.post(format!(
            "{}/api/v1/projects/default/new-service/scans",
            server.base_url()
        ))
        .header("Authorization", format!("Bearer {autoprov_jwt}"))
        .json(&report)
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::UNAUTHORIZED
    );

    stub_handle.abort();
    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn gitlab_webhooks_standard_hmac_legacy_token_rbac_and_custom_ca_self_managed() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        ssrf_policy: Some(loopback_test_ssrf_policy()),
        run_worker: false,
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let bot_token = format!("{}-{}", "sm-ca-bot", "tok-556677");
    let webhook_key_bytes = [0x33u8; 32];
    let webhook_secret = format!("{}{}", "whsec_", STANDARD.encode(webhook_key_bytes));

    // Spawn a real TLS (HTTPS) stub GitLab Self-Managed server signed by a custom private CA!
    let (ca_pem, https_base_url, tls_handle) =
        spawn_custom_ca_https_gitlab_stub(bot_token.clone()).await;

    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let (admin_cookie, admin_csrf) =
        login_session(&http, server.base_url(), ADMIN_EMAIL, ADMIN_PASS).await;

    // 1. SSRF guard MUST reject IMDS URL on connection creation!
    let ssrf_bad = http
        .post(format!(
            "{}/api/v1/organizations/default/integrations/gitlab",
            server.base_url()
        ))
        .header("Cookie", &admin_cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &admin_csrf)
        .json(&json!({
            "display_name": "Evil IMDS",
            "base_url": "https://169.254.169.254",
            "auth_kind": "project_token",
            "access_token": bot_token,
            "oidc_audience": "https://ephor.local"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ssrf_bad.status(), StatusCode::BAD_REQUEST);

    // 2. Create a Self-Managed HTTPS GitLab connection with custom private PEM CA & webhook secret.
    let created = http
        .post(format!(
            "{}/api/v1/organizations/default/integrations/gitlab",
            server.base_url()
        ))
        .header("Cookie", &admin_cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &admin_csrf)
        .json(&json!({
            "display_name": "Self-Managed CE TLS",
            "base_url": https_base_url,
            "auth_kind": "project_token",
            "access_token": bot_token,
            "webhook_secret": webhook_secret,
            "extra_ca_pem": ca_pem,
            "oidc_audience": "https://ephor.local"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_text = created.text().await.unwrap();
    assert!(
        !created_text.contains(&bot_token) && !created_text.contains(&webhook_secret),
        "connection response must NEVER echo raw secrets"
    );
    let conn: Value = serde_json::from_str(&created_text).unwrap();
    let conn_id = conn["id"].as_str().unwrap().to_string();
    assert_eq!(conn["has_webhook_secret"], true);
    assert_eq!(conn["has_extra_ca_pem"], true);

    // 3. Create SecurityLead and Developer users to verify RBAC boundaries.
    let create_user = |email: &str, role: &str| {
        let http = http.clone();
        let base = server.base_url().to_string();
        let cookie = admin_cookie.clone();
        let csrf = admin_csrf.clone();
        let email = email.to_string();
        let role = role.to_string();
        async move {
            let r = http
                .post(format!("{base}/api/v1/organizations/default/users"))
                .header("Cookie", &cookie)
                .header("Origin", &base)
                .header("X-CSRF-Token", &csrf)
                .json(&json!({
                    "email": email,
                    "display_name": "Test User",
                    "password": "User-Pass-12345!",
                    "role": role
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::CREATED);
        }
    };
    create_user("seclead@gitlab-test.local", "security_lead").await;
    create_user("dev@gitlab-test.local", "developer").await;

    let (lead_cookie, lead_csrf) = login_session(
        &http,
        server.base_url(),
        "seclead@gitlab-test.local",
        "User-Pass-12345!",
    )
    .await;
    let (dev_cookie, dev_csrf) = login_session(
        &http,
        server.base_url(),
        "dev@gitlab-test.local",
        "User-Pass-12345!",
    )
    .await;

    // Developer gets 403 on list, browse, and import.
    assert_eq!(
        http.get(format!(
            "{}/api/v1/organizations/default/integrations/gitlab",
            server.base_url()
        ))
        .header("Cookie", &dev_cookie)
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        http.post(format!(
            "{}/api/v1/organizations/default/integrations/gitlab/{conn_id}/import",
            server.base_url()
        ))
        .header("Cookie", &dev_cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &dev_csrf)
        .json(&json!({ "projects": [{ "gitlab_project_id": 7701 }] }))
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::FORBIDDEN
    );

    // SecurityLead can browse Self-Managed HTTPS GitLab (proving custom private CA works!) and import!
    let browse = http
        .get(format!(
            "{}/api/v1/organizations/default/integrations/gitlab/{conn_id}/projects",
            server.base_url()
        ))
        .header("Cookie", &lead_cookie)
        .send()
        .await
        .unwrap();
    let browse_status = browse.status();
    let browse_body = browse.text().await.unwrap();
    assert_eq!(
        browse_status,
        StatusCode::OK,
        "browse over custom private CA must succeed, got body: {browse_body}"
    );
    let projects_list: Vec<Value> = serde_json::from_str(&browse_body).unwrap();
    assert_eq!(projects_list.len(), 1);
    assert_eq!(projects_list[0]["gitlab_project_id"], 7701);
    assert_eq!(projects_list[0]["already_imported"], false);

    // SecurityLead cannot mutate connection (Admin only -> 403).
    assert_eq!(
        http.delete(format!(
            "{}/api/v1/organizations/default/integrations/gitlab/{conn_id}",
            server.base_url()
        ))
        .header("Cookie", &lead_cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &lead_csrf)
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::FORBIDDEN
    );

    // SecurityLead imports project 7701 via guided import.
    let imported = http
        .post(format!(
            "{}/api/v1/organizations/default/integrations/gitlab/{conn_id}/import",
            server.base_url()
        ))
        .header("Cookie", &lead_cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &lead_csrf)
        .json(&json!({ "projects": [{ "gitlab_project_id": 7701 }] }))
        .send()
        .await
        .unwrap();
    assert_eq!(imported.status(), StatusCode::CREATED);

    // 4. Incoming Webhooks: Standard Webhooks HMAC-SHA256 + legacy X-Gitlab-Token!
    let wh_url = format!("{}/api/v1/webhooks/gitlab/{conn_id}", server.base_url());
    let now_ts = Utc::now().timestamp();
    let mr_payload = br#"{"object_kind":"merge_request","project":{"id":7701,"path_with_namespace":"corp/renamed-service"}}"#;
    let valid_sig =
        sign_standard_webhook_v1("wh_evt_1", now_ts, mr_payload, &webhook_secret).unwrap();

    // Valid Standard Webhooks HMAC-SHA256 (with multi-sig rotation header).
    let wh_ok = http
        .post(&wh_url)
        .header("X-Gitlab-Event", "Merge Request Hook")
        .header("webhook-id", "wh_evt_1")
        .header("webhook-timestamp", now_ts.to_string())
        .header("webhook-signature", format!("v1,oldbad {valid_sig}"))
        .body(mr_payload.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(wh_ok.status(), StatusCode::OK);
    let wh_ok_json: Value = wh_ok.json().await.unwrap();
    assert_eq!(wh_ok_json["verification_mode"], "standard_webhooks");
    assert_eq!(wh_ok_json["gitlab_project_id"], 7701);

    // Verify path_with_namespace updated while immutable gitlab_project_id stays 7701.
    let updated_path: String = sqlx::query_scalar(
        "SELECT path_with_namespace FROM gitlab_project_links WHERE gitlab_project_id = 7701",
    )
    .fetch_one(server.pool())
    .await
    .unwrap();
    assert_eq!(updated_path, "corp/renamed-service");

    // Tampered Standard Webhooks body -> 401.
    let wh_bad = http
        .post(&wh_url)
        .header("webhook-id", "wh_evt_1")
        .header("webhook-timestamp", now_ts.to_string())
        .header("webhook-signature", &valid_sig)
        .body(br#"{"object_kind":"tampered"}"#.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(wh_bad.status(), StatusCode::UNAUTHORIZED);

    // Legacy X-Gitlab-Token valid -> 200 OK; invalid -> 401.
    let legacy_ok = http
        .post(&wh_url)
        .header("X-Gitlab-Event", "Push Hook")
        .header("X-Gitlab-Token", &webhook_secret)
        .body(br#"{"object_kind":"push","project":{"id":7701}}"#.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(legacy_ok.status(), StatusCode::OK);
    let legacy_json: Value = legacy_ok.json().await.unwrap();
    assert_eq!(legacy_json["verification_mode"], "x_gitlab_token");

    let legacy_bad = http
        .post(&wh_url)
        .header("X-Gitlab-Token", "wrong-secret")
        .body(br#"{"object_kind":"push"}"#.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(legacy_bad.status(), StatusCode::UNAUTHORIZED);

    // 5. Admin updates & deletes the connection cleanly.
    let updated_conn = http
        .put(format!(
            "{}/api/v1/organizations/default/integrations/gitlab/{conn_id}",
            server.base_url()
        ))
        .header("Cookie", &admin_cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &admin_csrf)
        .json(&json!({
            "display_name": "Self-Managed CE TLS Updated",
            "auto_provision_enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(updated_conn.status(), StatusCode::OK);
    let updated_conn_json: Value = updated_conn.json().await.unwrap();
    assert_eq!(
        updated_conn_json["display_name"],
        "Self-Managed CE TLS Updated"
    );
    assert_eq!(updated_conn_json["auto_provision_enabled"], true);

    let deleted = http
        .delete(format!(
            "{}/api/v1/organizations/default/integrations/gitlab/{conn_id}",
            server.base_url()
        ))
        .header("Cookie", &admin_cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &admin_csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);

    tls_handle.abort();
    server.shutdown().await;
}

/// Spawns a minimal HTTPS stub GitLab server on `127.0.0.1:0` using a freshly generated custom CA
/// (returns `(ca_pem, https_base_url, join_handle)`).
async fn spawn_custom_ca_https_gitlab_stub(
    expected_token: String,
) -> (String, String, tokio::task::JoinHandle<()>) {
    ephor_server::net::ensure_rustls_crypto_provider();

    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "ephor GitLab Test Root CA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();

    let mut leaf_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "127.0.0.1");
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

    let cert_chain = vec![
        CertificateDer::from(leaf_cert.der().to_vec()),
        CertificateDer::from(ca_cert.der().to_vec()),
    ];
    let priv_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    #[allow(deprecated)]
    let tls_cfg = RustlsServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(cert_chain, priv_key)
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let https_base = format!("https://{addr}");

    let project_json = json!({
        "id": 7701,
        "name": "Corp Service",
        "path": "corp-service",
        "path_with_namespace": "corp/corp-service",
        "default_branch": "main",
        "visibility": "private",
        "namespace": { "id": 900 }
    });

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let expected = expected_token.clone();
            let proj = project_json.clone();
            tokio::spawn(async move {
                let Ok(mut tls_stream) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buf = vec![0u8; 8192];
                let Ok(n) = tls_stream.read(&mut buf).await else {
                    return;
                };
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_text.lines().next().unwrap_or("");
                let has_token = req_text.lines().any(|l| {
                    l.split_once(':').is_some_and(|(k, v)| {
                        k.eq_ignore_ascii_case("private-token") && v.trim() == expected
                    })
                });
                let (status_line, body) = if !has_token {
                    (
                        "HTTP/1.1 401 Unauthorized",
                        json!({"message": "401 Unauthorized"}).to_string(),
                    )
                } else if first_line.starts_with("GET /api/v4/projects/7701 ") {
                    ("HTTP/1.1 200 OK", proj.to_string())
                } else if first_line.starts_with("GET /api/v4/projects") {
                    ("HTTP/1.1 200 OK", Value::Array(vec![proj]).to_string())
                } else {
                    (
                        "HTTP/1.1 404 Not Found",
                        json!({"message": "not found"}).to_string(),
                    )
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tls_stream.write_all(resp.as_bytes()).await;
                let _ = tls_stream.shutdown().await;
            });
        }
    });

    (ca_pem, https_base, handle)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn gitlab_verify_connection_before_save_checks_api_scope_and_test_endpoint() {
    let app = Router::new()
        .route(
            "/api/v4/personal_access_tokens/self",
            get(|headers: HeaderMap| async move {
                let tok = headers
                    .get("private-token")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                match tok {
                    "glpat-good-api" => (
                        StatusCode::OK,
                        Json(json!({ "active": true, "revoked": false, "scopes": ["api"] })),
                    ),
                    "glpat-good-api-repo" => (
                        StatusCode::OK,
                        Json(json!({
                            "active": true,
                            "revoked": false,
                            "scopes": ["api", "read_repository"]
                        })),
                    ),
                    "glpat-read-only" => (
                        StatusCode::OK,
                        Json(json!({ "active": true, "revoked": false, "scopes": ["read_api"] })),
                    ),
                    _ => (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({ "message": "401 Unauthorized" })),
                    ),
                }
            }),
        )
        .route(
            "/api/v4/projects",
            get(|headers: HeaderMap| async move {
                let tok = headers
                    .get("private-token")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if tok == "glpat-good-api" || tok == "glpat-good-api-repo" {
                    (
                        StatusCode::OK,
                        Json(json!([{
                            "id": 9001,
                            "name": "demo",
                            "path": "demo",
                            "path_with_namespace": "acme/demo",
                            "default_branch": "main",
                            "web_url": "http://127.0.0.1/acme/demo",
                            "visibility": "private",
                            "namespace": { "id": 10 }
                        }])),
                    )
                } else {
                    (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({ "message": "401 Unauthorized" })),
                    )
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_base = format!("http://{}", listener.local_addr().unwrap());
    let mock_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        outbound_ssrf_policy: loopback_test_ssrf_policy(),
        ..TestServerOptions::default()
    })
    .await
    else {
        mock_handle.abort();
        return;
    };

    let http = reqwest::Client::new();
    let (cookie, csrf) = login_session(&http, server.base_url(), ADMIN_EMAIL, ADMIN_PASS).await;
    let url = format!(
        "{}/api/v1/organizations/default/integrations/gitlab",
        server.base_url()
    );

    // 1. Missing `api` scope (`read_api` only) rejected BEFORE saving with 422 and zero DB/secret writes.
    let read_only = http
        .post(&url)
        .header("Cookie", &cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &csrf)
        .json(&json!({
            "display_name": "Read Only Token",
            "base_url": mock_base,
            "auth_kind": "service_account",
            "access_token": "glpat-read-only",
            "oidc_audience": "https://ephor.example",
            "verify_connection": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(read_only.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let ro_body: Value = read_only.json().await.unwrap();
    assert!(
        ro_body["message"]
            .as_str()
            .unwrap_or("")
            .contains("read_api"),
        "expected missing scope error, got {ro_body}"
    );
    let conn_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM gitlab_connections")
        .fetch_one(server.pool())
        .await
        .unwrap();
    let secret_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM encrypted_secrets")
        .fetch_one(server.pool())
        .await
        .unwrap();
    assert_eq!(conn_count, 0);
    assert_eq!(secret_count, 0);

    // 2. Bad token (401) also rejected BEFORE saving.
    let bad = http
        .post(&url)
        .header("Cookie", &cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &csrf)
        .json(&json!({
            "display_name": "Bad Token",
            "base_url": mock_base,
            "auth_kind": "service_account",
            "access_token": "glpat-wrong",
            "oidc_audience": "https://ephor.example",
            "verify_connection": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 3. Valid `api` token succeeds (201) and POST .../test returns ok: true.
    let ok_resp = http
        .post(&url)
        .header("Cookie", &cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &csrf)
        .json(&json!({
            "display_name": "Verified GitLab",
            "base_url": mock_base,
            "auth_kind": "service_account",
            "access_token": "glpat-good-api",
            "oidc_audience": "https://ephor.example",
            "verify_connection": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::CREATED);
    let created: Value = ok_resp.json().await.unwrap();
    assert_eq!(created["server_scan_enabled"], false);
    let conn_id = created["id"].as_str().unwrap();

    let test_resp: Value = http
        .post(format!("{url}/{conn_id}/test"))
        .header("Cookie", &cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &csrf)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(test_resp["ok"], true, "test response: {test_resp}");

    // 4. Enabling `server_scan_enabled` on a `group_token` without `read_repository` fails 422.
    let grat_missing_read = http
        .post(&url)
        .header("Cookie", &cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &csrf)
        .json(&json!({
            "display_name": "GrAT Missing Read Repo",
            "base_url": mock_base,
            "auth_kind": "group_token",
            "access_token": "glpat-good-api",
            "oidc_audience": "https://ephor.example",
            "server_scan_enabled": true,
            "verify_connection": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(grat_missing_read.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let grat_err: Value = grat_missing_read.json().await.unwrap();
    assert!(
        grat_err["message"]
            .as_str()
            .unwrap_or("")
            .contains("read_repository"),
        "expected read_repository error, got: {grat_err}"
    );

    // 5. Same `group_token` with `server_scan_enabled: false` does NOT require `read_repository`.
    let grat_push_only = http
        .post(&url)
        .header("Cookie", &cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &csrf)
        .json(&json!({
            "display_name": "GrAT Push Only",
            "base_url": mock_base,
            "auth_kind": "group_token",
            "access_token": "glpat-good-api",
            "oidc_audience": "https://ephor.example",
            "server_scan_enabled": false,
            "verify_connection": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(grat_push_only.status(), StatusCode::CREATED);
    let grat_push_body: Value = grat_push_only.json().await.unwrap();
    let grat_id = grat_push_body["id"].as_str().unwrap();

    // 6. Rotating token to include `read_repository` and enabling `server_scan_enabled` succeeds
    //    and records the transition in `audit_logs`.
    let grat_enable_ok = http
        .put(format!("{url}/{grat_id}"))
        .header("Cookie", &cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &csrf)
        .json(&json!({
            "access_token": "glpat-good-api-repo",
            "server_scan_enabled": true,
            "verify_connection": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(grat_enable_ok.status(), StatusCode::OK);
    let grat_updated: Value = grat_enable_ok.json().await.unwrap();
    assert_eq!(grat_updated["server_scan_enabled"], true);

    let grat_test_ok: Value = http
        .post(format!("{url}/{grat_id}/test"))
        .header("Cookie", &cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &csrf)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(grat_test_ok["ok"], true, "expected ok test: {grat_test_ok}");
    assert!(
        grat_test_ok["message"]
            .as_str()
            .unwrap_or("")
            .contains("read_repository"),
        "expected read_repository confirmation, got: {grat_test_ok}"
    );

    // 7. If `server_scan_enabled` is turned on without `verify_connection` (legacy API client)
    //    on a token lacking `read_repository`, `POST .../test` still reports ok: false.
    let grat_downgrade = http
        .put(format!("{url}/{grat_id}"))
        .header("Cookie", &cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &csrf)
        .json(&json!({
            "access_token": "glpat-good-api",
            "server_scan_enabled": true,
            "verify_connection": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(grat_downgrade.status(), StatusCode::OK);
    let grat_test_fail: Value = http
        .post(format!("{url}/{grat_id}/test"))
        .header("Cookie", &cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &csrf)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(grat_test_fail["ok"], false);
    assert!(grat_test_fail["message"]
        .as_str()
        .unwrap_or("")
        .contains("read_repository"));

    let audit_meta: Value = sqlx::query_scalar(
        "SELECT metadata FROM audit_logs
         WHERE action = 'gitlab.connection.updated' AND target_id = $1
         ORDER BY created_at ASC
         LIMIT 1",
    )
    .bind(grat_id)
    .fetch_one(server.pool())
    .await
    .unwrap();
    assert_eq!(audit_meta["previous_server_scan_enabled"], false);
    assert_eq!(audit_meta["server_scan_enabled"], true);

    mock_handle.abort();
    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn gitlab_oidc_pipeline_id_precedence_get_scan_rejection_jwk_validation_and_multi_instance_monorepo(
) {
    let oidc_key_a = ephemeral_rsa_key();
    let oidc_key_b =
        RsaPrivateKey::new(&mut OsRng, 2048).expect("ephemeral 2048-bit RSA key for instance B");
    let jwks_a = build_jwks_json(oidc_key_a, "gl-a-kid");
    let jwks_b = build_jwks_json(&oidc_key_b, "gl-b-kid");
    let bot_token = format!("{}-{}", "glpat", "test_multi_inst_62");

    let (primary_url, primary_state, primary_handle) =
        spawn_stub_gitlab(bot_token.clone(), jwks_a.clone(), 0).await;
    let (secondary_url, secondary_state, secondary_handle) =
        spawn_stub_gitlab(bot_token.clone(), jwks_b.clone(), 0).await;

    primary_state.projects.lock().unwrap().insert(
        42,
        json!({
            "id": 42,
            "name": "monorepo",
            "path": "monorepo",
            "path_with_namespace": "corp-a/monorepo",
            "default_branch": "main",
            "visibility": "private",
            "namespace": { "id": 100 }
        }),
    );
    secondary_state.projects.lock().unwrap().insert(
        42,
        json!({
            "id": 42,
            "name": "payments",
            "path": "payments",
            "path_with_namespace": "corp-b/payments",
            "default_branch": "main",
            "visibility": "private",
            "namespace": { "id": 200 }
        }),
    );

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        outbound_ssrf_policy: loopback_test_ssrf_policy(),
        ..TestServerOptions::default()
    })
    .await
    else {
        primary_handle.abort();
        secondary_handle.abort();
        return;
    };

    let http = reqwest::Client::new();
    let (admin_cookie, admin_csrf) =
        login_session(&http, server.base_url(), ADMIN_EMAIL, ADMIN_PASS).await;

    // 1. Finding #9: pinned_jwks_json with private 'd' or symmetric 'k' MUST be rejected with 400.
    let mut bad_jwk = jwks_a.clone();
    bad_jwk["keys"][0]["d"] = json!("leaked-private-exponent");
    let reject_jwk = http
        .post(format!(
            "{}/api/v1/organizations/default/integrations/gitlab",
            server.base_url()
        ))
        .header("Cookie", &admin_cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &admin_csrf)
        .json(&json!({
            "display_name": "Bad JWK GitLab",
            "base_url": primary_url,
            "auth_kind": "project_token",
            "access_token": bot_token,
            "oidc_issuer_url": primary_url,
            "oidc_audience": "https://ephor.corp.example",
            "pinned_jwks_json": bad_jwk,
        }))
        .send()
        .await
        .expect("reject bad jwk");
    assert_eq!(reject_jwk.status(), StatusCode::BAD_REQUEST);

    // 2. Finding #10: Create TWO Self-Managed GitLab connections and import project ID 42 on BOTH,
    //    including TWO monorepo subpath projects on connection A!
    let conn_a: Value = http
        .post(format!(
            "{}/api/v1/organizations/default/integrations/gitlab",
            server.base_url()
        ))
        .header("Cookie", &admin_cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &admin_csrf)
        .json(&json!({
            "display_name": "GitLab A",
            "base_url": primary_url,
            "auth_kind": "project_token",
            "access_token": bot_token,
            "oidc_issuer_url": primary_url,
            "oidc_audience": "https://ephor.corp.example",
            "pinned_jwks_json": jwks_a,
        }))
        .send()
        .await
        .expect("create conn A")
        .json()
        .await
        .expect("conn A json");
    let primary_conn_id = conn_a["id"].as_str().expect("conn A id").to_string();

    let conn_b: Value = http
        .post(format!(
            "{}/api/v1/organizations/default/integrations/gitlab",
            server.base_url()
        ))
        .header("Cookie", &admin_cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &admin_csrf)
        .json(&json!({
            "display_name": "GitLab B",
            "base_url": secondary_url,
            "auth_kind": "project_token",
            "access_token": bot_token,
            "oidc_issuer_url": secondary_url,
            "oidc_audience": "https://ephor.corp.example",
            "pinned_jwks_json": jwks_b,
        }))
        .send()
        .await
        .expect("create conn B")
        .json()
        .await
        .expect("conn B json");
    let secondary_conn_id = conn_b["id"].as_str().expect("conn B id").to_string();

    let imp_a = http
        .post(format!(
            "{}/api/v1/organizations/default/integrations/gitlab/{primary_conn_id}/import",
            server.base_url()
        ))
        .header("Cookie", &admin_cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &admin_csrf)
        .json(&json!({
            "projects": [
                { "gitlab_project_id": 42, "slug": "gl-mono-api", "subpath": "services/api" },
                { "gitlab_project_id": 42, "slug": "gl-mono-web", "subpath": "services/web" }
            ]
        }))
        .send()
        .await
        .expect("import monorepo on conn A");
    assert_eq!(imp_a.status(), StatusCode::CREATED);

    let imp_b = http
        .post(format!(
            "{}/api/v1/organizations/default/integrations/gitlab/{secondary_conn_id}/import",
            server.base_url()
        ))
        .header("Cookie", &admin_cookie)
        .header("Origin", server.base_url())
        .header("X-CSRF-Token", &admin_csrf)
        .json(&json!({
            "projects": [{ "gitlab_project_id": 42, "slug": "gl-b-payments" }]
        }))
        .send()
        .await
        .expect("import same gitlab_project_id 42 on conn B");
    assert_eq!(imp_b.status(), StatusCode::CREATED);

    // 3. Finding #2 (server): Verified GitLab OIDC `pipeline_id` MUST take precedence over untrusted
    //    `X-Ephor-Ci-Run-Id` header (e.g. a job ID)!
    let now = Utc::now().timestamp();
    let report = build_hostile_mr_scan_report("safe_placeholder");
    let jwt_a = sign_rs256_jwt(
        oidc_key_a,
        "gl-a-kid",
        &json!({
            "iss": primary_url,
            "aud": "https://ephor.corp.example",
            "sub": "project_path:corp-a/monorepo:ref_type:branch:ref:main",
            "jti": "gl-jti-pipeline-precedence-1",
            "iat": now - 10,
            "nbf": now - 10,
            "exp": now + 300,
            "project_id": "42",
            "namespace_id": "100",
            "project_path": "corp-a/monorepo",
            "ref": "main",
            "ref_type": "branch",
            "ref_protected": "true",
            "sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "pipeline_id": "991122"
        }),
    );
    let up_a = http
        .post(format!(
            "{}/api/v1/projects/default/gl-mono-api/scans",
            server.base_url()
        ))
        .header("Authorization", format!("Bearer {jwt_a}"))
        .header("X-Ephor-Ci-Run-Id", "554433")
        .json(&report)
        .send()
        .await
        .expect("upload gitlab oidc scan");
    assert_eq!(up_a.status(), StatusCode::ACCEPTED);
    let scan_id = up_a.json::<Value>().await.expect("json")["scan_run_id"]
        .as_str()
        .expect("id")
        .to_string();

    // Poll with admin session -> `ci_run_id` MUST be verified `pipeline_id` ("991122"), NOT "554433"!
    let scan_doc: Value = http
        .get(format!("{}/api/v1/scans/{scan_id}", server.base_url()))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .expect("get scan")
        .json()
        .await
        .expect("json");
    assert_eq!(
        scan_doc["ci_run_id"], "991122",
        "verified GitLab OIDC pipeline_id must take precedence over X-Ephor-Ci-Run-Id header"
    );

    // 4. Finding #4: GET /api/v1/scans/{id} with a GitLab OIDC JWT MUST return 401 with consistent message!
    let poll_gl_jwt = sign_rs256_jwt(
        oidc_key_a,
        "gl-a-kid",
        &json!({
            "iss": primary_url,
            "aud": "https://ephor.corp.example",
            "sub": "project_path:corp-a/monorepo:ref_type:branch:ref:main",
            "jti": "gl-jti-never-consumed-on-get",
            "iat": now - 10,
            "nbf": now - 10,
            "exp": now + 300,
            "project_id": "42",
            "namespace_id": "100",
            "ref": "main",
            "sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "pipeline_id": "991122"
        }),
    );
    let poll_oidc = http
        .get(format!("{}/api/v1/scans/{scan_id}", server.base_url()))
        .header("Authorization", format!("Bearer {poll_gl_jwt}"))
        .send()
        .await
        .expect("get scan with gitlab oidc");
    assert_eq!(poll_oidc.status(), StatusCode::UNAUTHORIZED);
    let poll_err: Value = poll_oidc.json().await.expect("err json");
    assert!(
        poll_err["message"]
            .as_str()
            .unwrap_or("")
            .contains("single-use for POST /scans"),
        "expected consistent single-use OIDC message, got: {poll_err}"
    );

    // 5. Verify GitLab Instance B OIDC authorizes `gl-b-payments` (same numeric gitlab_project_id 42!).
    let jwt_b = sign_rs256_jwt(
        &oidc_key_b,
        "gl-b-kid",
        &json!({
            "iss": secondary_url,
            "aud": "https://ephor.corp.example",
            "sub": "project_path:corp-b/payments:ref_type:branch:ref:main",
            "jti": "gl-jti-inst-b-42",
            "iat": now - 10,
            "nbf": now - 10,
            "exp": now + 300,
            "project_id": "42",
            "namespace_id": "200",
            "project_path": "corp-b/payments",
            "ref": "main",
            "ref_type": "branch",
            "ref_protected": "true",
            "sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "pipeline_id": "334455"
        }),
    );
    let up_b = http
        .post(format!(
            "{}/api/v1/projects/default/gl-b-payments/scans",
            server.base_url()
        ))
        .header("Authorization", format!("Bearer {jwt_b}"))
        .json(&report)
        .send()
        .await
        .expect("upload gitlab B project 42");
    assert_eq!(up_b.status(), StatusCode::ACCEPTED);

    // 6. Verify second monorepo subpath project `gl-mono-web` on Instance A also works!
    let jwt_a_web = sign_rs256_jwt(
        oidc_key_a,
        "gl-a-kid",
        &json!({
            "iss": primary_url,
            "aud": "https://ephor.corp.example",
            "sub": "project_path:corp-a/monorepo:ref_type:branch:ref:main",
            "jti": "gl-jti-mono-web-42",
            "iat": now - 10,
            "nbf": now - 10,
            "exp": now + 300,
            "project_id": "42",
            "namespace_id": "100",
            "project_path": "corp-a/monorepo",
            "ref": "main",
            "ref_type": "branch",
            "ref_protected": "true",
            "sha": "cccccccccccccccccccccccccccccccccccccccc",
            "pipeline_id": "991123"
        }),
    );
    let up_a_web = http
        .post(format!(
            "{}/api/v1/projects/default/gl-mono-web/scans",
            server.base_url()
        ))
        .header("Authorization", format!("Bearer {jwt_a_web}"))
        .json(&report)
        .send()
        .await
        .expect("upload gitlab monorepo web");
    assert_eq!(up_a_web.status(), StatusCode::ACCEPTED);

    primary_handle.abort();
    secondary_handle.abort();
    server.shutdown().await;
}
