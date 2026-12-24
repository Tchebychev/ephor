use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{Duration as ChronoDuration, Utc};
use ephor_core::model::{
    EngineOutcome, EngineStatus, Finding, Location, Pillar, Remediation, ScanReport, ScanSummary,
    Severity, SuppressedFinding, SuppressionSource,
};
use ephor_server::crypto::KeyRing;
use ephor_server::integrations::github::webhook::compute_webhook_signature;
use ephor_server::net::SsrfPolicy;
use ephor_server::test_harness::{TestServer, TestServerOptions};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use reqwest::header::{AUTHORIZATION, COOKIE, ORIGIN, SET_COOKIE};
use reqwest::Client;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use rustls::ServerConfig as RustlsServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

const ADMIN_EMAIL: &str = "admin@ephor.local";
const ADMIN_PASS: &str = "Admin-GitHub-Pass-61!";

struct AuthedSession {
    cookie: String,
    csrf: String,
}

struct GeneratedRsaKey {
    private_pem: String,
    n_b64: String,
    e_b64: String,
    decoding_key: DecodingKey,
}

impl GeneratedRsaKey {
    fn generate() -> Self {
        let mut rng = aes_gcm::aead::OsRng;
        let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("generate 2048-bit RSA test key");
        let pem = priv_key
            .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
            .expect("encode PKCS#1 PEM")
            .to_string();
        let n_b64 = URL_SAFE_NO_PAD.encode(priv_key.n().to_bytes_be());
        let e_b64 = URL_SAFE_NO_PAD.encode(priv_key.e().to_bytes_be());
        let decoding_key =
            DecodingKey::from_rsa_components(&n_b64, &e_b64).expect("build RSA DecodingKey");
        Self {
            private_pem: pem,
            n_b64,
            e_b64,
            decoding_key,
        }
    }

    fn jwks_json(&self, kid: &str) -> Value {
        json!({
            "keys": [{
                "kty": "RSA",
                "kid": kid,
                "alg": "RS256",
                "use": "sig",
                "n": self.n_b64,
                "e": self.e_b64,
            }]
        })
    }

    fn sign_rs256(&self, kid: Option<&str>, claims: &Value) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = kid.map(str::to_string);
        let enc = EncodingKey::from_rsa_pem(self.private_pem.as_bytes()).expect("RSA encoding key");
        jsonwebtoken::encode(&header, claims, &enc).expect("sign RS256 JWT")
    }
}

fn test_keyring() -> KeyRing {
    KeyRing::from_raw_key("v1", [0x42u8; 32]).expect("valid test keyring")
}

fn test_loopback_policy(allow_http: bool) -> SsrfPolicy {
    SsrfPolicy::new()
        .allow_http(allow_http)
        .allow_loopback_for_tests()
        .allow_cidr("127.0.0.1/32")
        .expect("valid loopback CIDR")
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

async fn create_user(
    client: &Client,
    base: &str,
    admin: &AuthedSession,
    email: &str,
    name: &str,
    password: &str,
    role: &str,
) {
    let resp = client
        .post(format!("{base}/api/v1/organizations/default/users"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "email": email,
            "display_name": name,
            "password": password,
            "role": role,
        }))
        .send()
        .await
        .expect("create user");
    assert_eq!(resp.status(), StatusCode::CREATED);
}

async fn create_api_token(
    client: &Client,
    base: &str,
    admin: &AuthedSession,
    name: &str,
) -> String {
    let resp = client
        .post(format!("{base}/api/v1/organizations/default/tokens"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "name": name }))
        .send()
        .await
        .expect("create token");
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body: Value = resp.json().await.expect("token json");
    body["raw_token"].as_str().expect("raw_token").to_string()
}

#[derive(Default)]
struct StubGitHubState {
    expected_app_iss: String,
    app_decoding_key: Option<DecodingKey>,
    issued_iat: String,
    token_exchanges: usize,
    repos: Vec<Value>,
    check_run_posts: Vec<Value>,
    check_run_patches: Vec<(i64, Value)>,
    comment_posts: Vec<(i32, Value)>,
    comment_patches: Vec<(i64, Value)>,
    next_check_run_id: i64,
    next_comment_id: i64,
    stored_comments: Vec<(i32, i64, String)>,
    oidc_issuer_url: String,
    oidc_jwks: Value,
    jwks_fetches: usize,
    iat_permissions: Option<Value>,
}

type SharedStub = Arc<Mutex<StubGitHubState>>;

async fn stub_exchange_iat(
    State(stub): State<SharedStub>,
    Path(installation_id): Path<i64>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    assert!(installation_id > 0);
    let auth = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let jwt = auth.strip_prefix("Bearer ").unwrap_or("");

    let mut guard = stub.lock().expect("stub lock");
    let decoding_key = guard
        .app_decoding_key
        .as_ref()
        .expect("app_decoding_key configured");

    let mut validation = Validation::new(Algorithm::RS256);
    validation.validate_aud = false;
    validation.set_issuer(&[guard.expected_app_iss.as_str()]);
    let Ok(decoded) = jsonwebtoken::decode::<Value>(jwt, decoding_key, &validation) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "message": "A JSON web token could not be decoded" })),
        );
    };

    let iat = decoded.claims["iat"].as_i64().expect("iat claim");
    let exp = decoded.claims["exp"].as_i64().expect("exp claim");
    let now = Utc::now().timestamp();
    assert!(iat <= now, "App JWT iat must be backdated for clock drift");
    assert!(
        exp > now && exp <= now + 600,
        "App JWT exp must be <= 10 minutes in the future"
    );

    guard.token_exchanges += 1;
    let token = guard.issued_iat.clone();
    let permissions = guard.iat_permissions.clone();
    let expires_at = (Utc::now() + ChronoDuration::hours(1)).to_rfc3339();
    let mut body = json!({
        "token": token,
        "expires_at": expires_at,
    });
    if let Some(perms) = permissions {
        body["permissions"] = perms;
    }
    (StatusCode::CREATED, Json(body))
}

async fn stub_list_repos(
    State(stub): State<SharedStub>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let guard = stub.lock().expect("stub lock");
    let expected = format!("Bearer {}", guard.issued_iat);
    if headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) != Some(expected.as_str()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "message": "Bad credentials" })),
        );
    }
    (
        StatusCode::OK,
        Json(json!({
            "total_count": guard.repos.len(),
            "repositories": guard.repos,
        })),
    )
}

async fn stub_graphql_refs(
    State(stub): State<SharedStub>,
    headers: HeaderMap,
    Json(request): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let guard = stub.lock().expect("stub lock");
    let expected = format!("Bearer {}", guard.issued_iat);
    if headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) != Some(expected.as_str()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "message": "Bad credentials" })),
        );
    }

    assert_eq!(request["variables"]["owner"], "octo-corp");
    assert_eq!(request["variables"]["name"], "payments");
    let nodes = match request["variables"]["refPrefix"].as_str() {
        Some("refs/heads/") => json!([
            {
                "name": "main",
                "target": { "committedDate": "2026-12-24T00:14:00Z" }
            },
            {
                "name": "feature/checkout",
                "target": { "committedDate": "2026-12-23T21:10:00Z" }
            }
        ]),
        Some("refs/tags/") => json!([{ "name": "v2.4.0", "target": null }]),
        other => panic!("unexpected Git reference prefix: {other:?}"),
    };

    (
        StatusCode::OK,
        Json(json!({
            "data": {
                "repository": {
                    "refs": {
                        "nodes": nodes,
                        "pageInfo": {
                            "hasNextPage": false,
                            "endCursor": null
                        }
                    }
                }
            }
        })),
    )
}

async fn stub_create_check_run(
    State(stub): State<SharedStub>,
    Path((_owner, _repo)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let mut guard = stub.lock().expect("stub lock");
    let expected = format!("Bearer {}", guard.issued_iat);
    if headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) != Some(expected.as_str()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "message": "Bad credentials" })),
        );
    }
    guard.next_check_run_id += 1;
    let id = guard.next_check_run_id;
    guard.check_run_posts.push(body);
    (
        StatusCode::CREATED,
        Json(json!({
            "id": id,
            "html_url": format!("https://github.example/check-runs/{id}"),
        })),
    )
}

async fn stub_patch_check_run(
    State(stub): State<SharedStub>,
    Path((_owner, _repo, check_run_id)): Path<(String, String, i64)>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let mut guard = stub.lock().expect("stub lock");
    let expected = format!("Bearer {}", guard.issued_iat);
    if headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) != Some(expected.as_str()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "message": "Bad credentials" })),
        );
    }
    guard.check_run_patches.push((check_run_id, body));
    (
        StatusCode::OK,
        Json(json!({
            "id": check_run_id,
            "html_url": format!("https://github.example/check-runs/{check_run_id}"),
        })),
    )
}

async fn stub_list_issue_comments(
    State(stub): State<SharedStub>,
    Path((_owner, _repo, pr_number)): Path<(String, String, i32)>,
) -> Json<Value> {
    let guard = stub.lock().expect("stub lock");
    let items: Vec<Value> = guard
        .stored_comments
        .iter()
        .filter(|(pr, _, _)| *pr == pr_number)
        .map(|(_, id, body)| json!({ "id": id, "body": body }))
        .collect();
    Json(Value::Array(items))
}

async fn stub_create_issue_comment(
    State(stub): State<SharedStub>,
    Path((_owner, _repo, pr_number)): Path<(String, String, i32)>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let mut guard = stub.lock().expect("stub lock");
    guard.next_comment_id += 1;
    let id = guard.next_comment_id;
    let text = body["body"].as_str().unwrap_or("").to_string();
    guard.comment_posts.push((pr_number, body));
    guard.stored_comments.push((pr_number, id, text));
    (
        StatusCode::CREATED,
        Json(json!({
            "id": id,
            "html_url": format!("https://github.example/comments/{id}"),
        })),
    )
}

async fn stub_patch_issue_comment(
    State(stub): State<SharedStub>,
    Path((_owner, _repo, comment_id)): Path<(String, String, i64)>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let mut guard = stub.lock().expect("stub lock");
    let text = body["body"].as_str().unwrap_or("").to_string();
    guard.comment_patches.push((comment_id, body));
    for (_, id, stored_body) in &mut guard.stored_comments {
        if *id == comment_id {
            stored_body.clone_from(&text);
        }
    }
    (
        StatusCode::OK,
        Json(json!({
            "id": comment_id,
            "html_url": format!("https://github.example/comments/{comment_id}"),
        })),
    )
}

async fn stub_oidc_discovery(State(stub): State<SharedStub>) -> Json<Value> {
    let guard = stub.lock().expect("stub lock");
    Json(json!({
        "issuer": guard.oidc_issuer_url,
        "jwks_uri": format!("{}/.well-known/jwks", guard.oidc_issuer_url),
    }))
}

async fn stub_oidc_jwks(State(stub): State<SharedStub>) -> Json<Value> {
    let mut guard = stub.lock().expect("stub lock");
    guard.jwks_fetches += 1;
    Json(guard.oidc_jwks.clone())
}

async fn spawn_github_stub(
    app_key: &GeneratedRsaKey,
    oidc_key: &GeneratedRsaKey,
    oidc_kid: &str,
) -> (String, SharedStub, tokio::task::JoinHandle<()>) {
    // Deliberately > 40 characters to assert stateless `ghs_APPID_JWT` token compatibility!
    let long_stateless_iat = format!(
        "ghs_123456_{}",
        "eyJhbGciOiJSUzI1NiJ9.stateless_installation_access_token_payload_over_100_chars_0123456789abcdef"
    );
    assert!(long_stateless_iat.len() > 80);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub GitHub API");
    let addr = listener.local_addr().expect("stub local addr");
    let base_url = format!("http://{addr}");

    let state = Arc::new(Mutex::new(StubGitHubState {
        expected_app_iss: "123456".to_string(),
        app_decoding_key: Some(app_key.decoding_key.clone()),
        issued_iat: long_stateless_iat,
        repos: vec![
            json!({
                "id": 424_242,
                "name": "payments",
                "full_name": "octo-corp/payments",
                "owner": { "id": 7777, "login": "octo-corp" },
                "default_branch": "main",
                "private": true,
                "html_url": "https://github.example/octo-corp/payments"
            }),
            json!({
                "id": 424_243,
                "name": "ledger",
                "full_name": "octo-corp/ledger",
                "owner": { "id": 7777, "login": "octo-corp" },
                "default_branch": "develop",
                "private": false,
                "html_url": "https://github.example/octo-corp/ledger"
            }),
        ],
        next_check_run_id: 1000,
        next_comment_id: 5000,
        oidc_issuer_url: base_url.clone(),
        oidc_jwks: oidc_key.jwks_json(oidc_kid),
        ..StubGitHubState::default()
    }));

    let router = Router::new()
        .route(
            "/app/installations/{installation_id}/access_tokens",
            post(stub_exchange_iat),
        )
        .route("/installation/repositories", get(stub_list_repos))
        .route("/graphql", post(stub_graphql_refs))
        .route(
            "/repos/{owner}/{repo}/check-runs",
            post(stub_create_check_run),
        )
        .route(
            "/repos/{owner}/{repo}/check-runs/{check_run_id}",
            patch(stub_patch_check_run),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{pr_number}/comments",
            get(stub_list_issue_comments).post(stub_create_issue_comment),
        )
        .route(
            "/repos/{owner}/{repo}/issues/comments/{comment_id}",
            patch(stub_patch_issue_comment),
        )
        .route(
            "/.well-known/openid-configuration",
            get(stub_oidc_discovery),
        )
        .route("/.well-known/jwks", get(stub_oidc_jwks))
        .with_state(Arc::clone(&state));

    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    (base_url, state, handle)
}

async fn wait_for_all_jobs_completed(server: &TestServer, expected_feedback_jobs: i64) {
    for _ in 0..160 {
        let pending_or_running: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM jobs WHERE status IN ('pending', 'running')")
                .fetch_one(server.pool())
                .await
                .expect("count jobs");

        let completed_feedback: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM jobs WHERE job_type = 'github_pr_feedback' AND status = 'completed'",
        )
        .fetch_one(server.pool())
        .await
        .expect("count completed feedback jobs");

        let dead_letters: Vec<(String, Option<String>)> =
            sqlx::query_as("SELECT job_type, last_error FROM jobs WHERE status = 'dead_letter'")
                .fetch_all(server.pool())
                .await
                .expect("check dead letters");
        assert!(
            dead_letters.is_empty(),
            "unexpected dead_letter jobs: {dead_letters:?}"
        );

        if pending_or_running == 0 && completed_feedback >= expected_feedback_jobs {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for {expected_feedback_jobs} github_pr_feedback jobs to complete");
}

#[allow(clippy::too_many_arguments)]
fn make_finding(
    idx: usize,
    pillar: Pillar,
    severity: Severity,
    rule_id: &str,
    title: &str,
    message: &str,
    snippet: Option<String>,
    multiline: bool,
) -> Finding {
    let start_line = u32::try_from(idx + 1).expect("u32 line");
    Finding {
        pillar,
        rule_id: rule_id.to_string(),
        title: title.to_string(),
        message: message.to_string(),
        severity,
        location: Location {
            file: format!("src/service_{}.rs", idx % 5),
            start_line,
            end_line: Some(if multiline {
                start_line + 3
            } else {
                start_line
            }),
            start_column: Some(4),
            end_column: Some(20),
        },
        engine: match pillar {
            Pillar::Sast => "opengrep".to_string(),
            Pillar::Sca => "osv-scanner".to_string(),
            Pillar::Secrets => "ephor-secrets".to_string(),
        },
        snippet,
        remediation: Some(Remediation {
            summary: "Fix the security issue".to_string(),
            fixed_version: None,
            reference_url: None,
        }),
        fingerprint: format!("fp-{idx:04}-{rule_id}"),
        metadata: BTreeMap::new(),
    }
}

fn build_scan_report(
    findings: Vec<Finding>,
    suppressed: Vec<SuppressedFinding>,
    outcomes: Vec<EngineOutcome>,
) -> ScanReport {
    let mut by_severity = BTreeMap::new();
    let mut by_pillar = BTreeMap::new();
    for f in &findings {
        *by_severity.entry(f.severity).or_insert(0) += 1;
        *by_pillar.entry(f.pillar).or_insert(0) += 1;
    }
    let engines_succeeded = outcomes
        .iter()
        .filter(|o| matches!(o.status, EngineStatus::Succeeded))
        .count();
    let engines_failed = outcomes
        .iter()
        .filter(|o| matches!(o.status, EngineStatus::Failed { .. }))
        .count();
    let engines_skipped = outcomes
        .iter()
        .filter(|o| matches!(o.status, EngineStatus::Skipped { .. }))
        .count();

    let summary = ScanSummary {
        total_active: findings.len(),
        total_suppressed: suppressed.len(),
        by_severity,
        by_pillar,
        engines_succeeded,
        engines_failed,
        engines_skipped,
    };

    ScanReport {
        schema_version: ScanReport::CURRENT_SCHEMA_VERSION,
        target: ".".to_string(),
        findings,
        suppressed,
        outcomes,
        warnings: Vec::new(),
        dependency_graphs: None,
        summary,
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn github_app_jwt_check_run_pagination_over_50_and_idempotent_pr_comment_upsert() {
    let app_key = GeneratedRsaKey::generate();
    let oidc_key = GeneratedRsaKey::generate();
    let (stub_url, stub, stub_handle) = spawn_github_stub(&app_key, &oidc_key, "k-1").await;

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        public_base_url: Some("https://ephor.corp.example".to_string()),
        run_worker: true,
        keyring: Some(test_keyring()),
        outbound_ssrf_policy: test_loopback_policy(true),
        ..TestServerOptions::default()
    })
    .await
    else {
        stub_handle.abort();
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;
    create_user(
        &client,
        base,
        &admin,
        "lead@ephor.local",
        "Sec Lead",
        "Lead-Pass-61!",
        "security_lead",
    )
    .await;
    create_user(
        &client,
        base,
        &admin,
        "dev@ephor.local",
        "Dev User",
        "Dev-Pass-61!",
        "developer",
    )
    .await;
    let lead = login_as(&client, base, "lead@ephor.local", "Lead-Pass-61!").await;
    let dev = login_as(&client, base, "dev@ephor.local", "Dev-Pass-61!").await;

    // SSRF guard must reject cloud IMDS as api_base_url.
    let ssrf_resp = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/github"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "app_id": 123_456,
            "installation_id": 7890,
            "api_base_url": "https://169.254.169.254/latest/meta-data",
            "private_key_pem": app_key.private_pem,
            "oidc_audience": "https://ephor.corp.example",
        }))
        .send()
        .await
        .expect("ssrf check");
    assert_eq!(ssrf_resp.status(), StatusCode::BAD_REQUEST);

    // SecurityLead cannot create GitHub App installation (Admin-only).
    let lead_create = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/github"
        ))
        .header(COOKIE, &lead.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &lead.csrf)
        .json(&json!({
            "app_id": 123_456,
            "installation_id": 7890,
            "api_base_url": stub_url,
            "private_key_pem": app_key.private_pem,
            "oidc_audience": "https://ephor.corp.example",
        }))
        .send()
        .await
        .expect("lead create");
    assert_eq!(lead_create.status(), StatusCode::FORBIDDEN);

    // Admin creates GitHub App installation.
    let webhook_secret = ["whsec", "_github_", "test_secret_61"].join("");
    let create_resp = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/github"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "Corp GitHub App",
            "app_id": 123_456,
            "installation_id": 7890,
            "api_base_url": stub_url,
            "private_key_pem": app_key.private_pem,
            "webhook_secret": webhook_secret,
            "oidc_issuer_url": stub_url,
            "oidc_audience": "https://ephor.corp.example",
            "auto_provision_enabled": false,
            "pr_comment_enabled_default": true,
        }))
        .send()
        .await
        .expect("admin create installation");
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let inst_text = create_resp.text().await.expect("inst text");
    assert!(
        !inst_text.contains("PRIVATE KEY") && !inst_text.contains(&webhook_secret),
        "installation API response must NEVER leak private key or webhook secret"
    );
    let inst: Value = serde_json::from_str(&inst_text).expect("inst json");
    let inst_id = inst["id"].as_str().expect("inst uuid").to_string();
    assert_eq!(inst["has_webhook_secret"], true);

    // Developer cannot list repositories or import.
    let dev_repos = client
        .get(format!(
            "{base}/api/v1/organizations/default/integrations/github/{inst_id}/repositories"
        ))
        .header(COOKIE, &dev.cookie)
        .send()
        .await
        .expect("dev list repos");
    assert_eq!(dev_repos.status(), StatusCode::FORBIDDEN);

    // SecurityLead discovers repos via GitHub App RS256 JWT -> stateless IAT exchange!
    let repos_resp = client
        .get(format!(
            "{base}/api/v1/organizations/default/integrations/github/{inst_id}/repositories"
        ))
        .header(COOKIE, &lead.cookie)
        .send()
        .await
        .expect("lead list repos");
    assert_eq!(repos_resp.status(), StatusCode::OK);
    let repos: Vec<Value> = repos_resp.json().await.expect("repos json");
    assert_eq!(repos.len(), 2);
    assert_eq!(repos[0]["repository_id"], 424_242);
    assert_eq!(repos[0]["already_imported"], false);

    // SecurityLead imports `octo-corp/payments` binding immutable repository_id & default branch.
    let import_resp = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/github/{inst_id}/import"
        ))
        .header(COOKIE, &lead.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &lead.csrf)
        .json(&json!({
            "repositories": [{
                "repository_id": 424_242,
                "repository_owner_id": 7777,
                "repo_full_name": "octo-corp/payments",
                "default_branch": "main"
            }]
        }))
        .send()
        .await
        .expect("import repo");
    assert_eq!(import_resp.status(), StatusCode::CREATED);
    let import_body: Value = import_resp.json().await.expect("import json");
    assert_eq!(import_body["imported"][0]["project_slug"], "payments");
    assert_eq!(import_body["imported"][0]["repository_id"], 424_242);
    assert_eq!(import_body["imported"][0]["default_branch"], "main");

    let inventory_resp = client
        .get(format!(
            "{base}/api/v1/organizations/default/projects/payments/refs/inventory"
        ))
        .header(COOKIE, &lead.cookie)
        .send()
        .await
        .expect("list remote references");
    assert_eq!(inventory_resp.status(), StatusCode::OK);
    let inventory: Value = inventory_resp
        .json()
        .await
        .expect("reference inventory json");
    assert_eq!(inventory["total"], 3);
    assert_eq!(inventory["default_ref"], "refs/heads/main");
    let items = inventory["items"].as_array().expect("reference items");
    let main = items
        .iter()
        .find(|item| item["name"] == "main")
        .expect("main branch");
    assert_eq!(main["last_activity_at"], "2026-12-24T00:14:00Z");
    assert_eq!(main["scan_status"], "never");
    assert!(main["last_scanned_at"].is_null());
    let tag = items
        .iter()
        .find(|item| item["name"] == "v2.4.0")
        .expect("release tag");
    assert!(tag["last_activity_at"].is_null());

    // Re-listing repos shows `already_imported = true` for payments.
    let repos_after: Vec<Value> = client
        .get(format!(
            "{base}/api/v1/organizations/default/integrations/github/{inst_id}/repositories"
        ))
        .header(COOKIE, &lead.cookie)
        .send()
        .await
        .expect("repos after import")
        .json()
        .await
        .expect("repos after json");
    assert_eq!(repos_after[0]["already_imported"], true);
    assert_eq!(repos_after[0]["linked_project_slug"], "payments");

    let api_token = create_api_token(&client, base, &admin, "ci-github-pr").await;

    // Assemble a synthetic raw secret dynamically (NEVER committed as a literal) to prove zero leakage!
    let raw_secret = ["AKIA", "IOSFODNN", "7EXAMPLE"].join("");

    // Build 75 active findings (1 secret + 2 SCA + 72 SAST) + 2 newly added SuppressedInCode findings.
    let mut findings = Vec::with_capacity(75);
    findings.push(make_finding(
        0,
        Pillar::Secrets,
        Severity::Critical,
        "aws-access-key-id",
        &format!("Hardcoded AWS key {raw_secret}"),
        &format!("Found exposed credential {raw_secret} in config"),
        Some(format!("AWS_ACCESS_KEY_ID=\"{raw_secret}\"")),
        false,
    ));
    for i in 1..=2 {
        findings.push(make_finding(
            i,
            Pillar::Sca,
            Severity::High,
            &format!("GHSA-vuln-{i}"),
            "Vulnerable dependency",
            "Upgrade crate to patched version",
            None,
            false,
        ));
    }
    for i in 3..75 {
        findings.push(make_finding(
            i,
            Pillar::Sast,
            if i < 15 {
                Severity::High
            } else {
                Severity::Medium
            },
            &format!("rust.sast.rule-{i}"),
            "Potential unsafe query construction",
            "Use parameterized queries",
            Some("let q = format!(\"SELECT ...\");".to_string()),
            i % 2 == 0,
        ));
    }

    let suppressed = vec![
        SuppressedFinding {
            finding: make_finding(
                200,
                Pillar::Sast,
                Severity::Medium,
                "rust.sast.suppressed-1",
                "Suppressed warning 1",
                "Ignored inline",
                None,
                false,
            ),
            source: SuppressionSource::Inline,
            reason: "Reviewed by security".to_string(),
        },
        SuppressedFinding {
            finding: make_finding(
                201,
                Pillar::Sast,
                Severity::Low,
                "rust.sast.suppressed-2",
                "Suppressed warning 2",
                "Ignored inline",
                None,
                false,
            ),
            source: SuppressionSource::Inline,
            reason: "False positive in test helper".to_string(),
        },
    ];

    let ok_outcomes = vec![
        EngineOutcome {
            pillar: Pillar::Sast,
            engine: "opengrep".to_string(),
            status: EngineStatus::Succeeded,
            findings_count: 72,
            duration_ms: 120,
        },
        EngineOutcome {
            pillar: Pillar::Sca,
            engine: "osv-scanner".to_string(),
            status: EngineStatus::Succeeded,
            findings_count: 2,
            duration_ms: 80,
        },
        EngineOutcome {
            pillar: Pillar::Secrets,
            engine: "ephor-secrets".to_string(),
            status: EngineStatus::Succeeded,
            findings_count: 1,
            duration_ms: 40,
        },
    ];

    let report_1 = build_scan_report(findings, suppressed, ok_outcomes.clone());

    // Scan #1 on PR #42.
    let ingest_1 = client
        .post(format!("{base}/api/v1/projects/default/payments/scans"))
        .header(AUTHORIZATION, format!("Bearer {api_token}"))
        .header(
            "X-Ephor-Commit-Sha",
            "1111111111111111111111111111111111111111",
        )
        .header("X-Ephor-Pr-Number", "42")
        .header("X-Ephor-Pr-Base-Branch", "main")
        .json(&report_1)
        .send()
        .await
        .expect("ingest scan 1");
    assert_eq!(ingest_1.status(), StatusCode::ACCEPTED);

    wait_for_all_jobs_completed(&server, 1).await;

    {
        let guard = stub.lock().expect("stub lock");
        assert_eq!(
            guard.token_exchanges, 1,
            "IAT should be cached after initial repo list and reused by PR feedback worker"
        );
        assert_eq!(guard.check_run_posts.len(), 1, "expected 1 Check Run POST");
        assert_eq!(
            guard.check_run_patches.len(),
            1,
            "expected 1 Check Run PATCH for remaining 25 annotations"
        );

        let first_cr = &guard.check_run_posts[0];
        assert_eq!(first_cr["conclusion"], "failure");
        assert_eq!(
            first_cr["head_sha"],
            "1111111111111111111111111111111111111111"
        );
        let first_ann = first_cr["output"]["annotations"]
            .as_array()
            .expect("first batch annotations");
        assert_eq!(
            first_ann.len(),
            50,
            "first POST batch must contain 50 annotations"
        );

        let (patched_id, second_cr) = &guard.check_run_patches[0];
        assert_eq!(*patched_id, 1001);
        let second_ann = second_cr["output"]["annotations"]
            .as_array()
            .expect("second batch annotations");
        assert_eq!(
            second_ann.len(),
            25,
            "second PATCH batch must contain remaining 25 annotations"
        );

        // Verify start_column/end_column rules (only present when start_line == end_line).
        for ann in first_ann.iter().chain(second_ann.iter()) {
            let sl = ann["start_line"].as_i64().unwrap();
            let el = ann["end_line"].as_i64().unwrap();
            if sl != el {
                assert!(
                    ann.get("start_column").is_none() && ann.get("end_column").is_none(),
                    "columns must be omitted on multiline annotations"
                );
            }
        }

        // Verify ZERO raw secrets anywhere in Check Run payloads.
        let cr_dump = format!("{first_cr}{second_cr}");
        assert!(
            !cr_dump.contains(&raw_secret),
            "raw secret must NEVER leak in Check Run output or annotations"
        );

        // Verify 1st PR comment was created via POST (not PATCH).
        assert_eq!(guard.comment_posts.len(), 1);
        assert_eq!(guard.comment_patches.len(), 0);
        assert_eq!(guard.comment_posts[0].0, 42);
        let comment_body = guard.comment_posts[0].1["body"]
            .as_str()
            .expect("comment body");
        assert!(comment_body.starts_with("<!-- ephor:pr-summary -->"));
        assert!(
            comment_body.contains("SAST")
                && comment_body.contains("SCA")
                && comment_body.contains("Secrets")
        );
        assert!(
            comment_body.contains("SuppressedInCode") && comment_body.contains("**2**"),
            "PR comment must highlight newly added SuppressedInCode count: {comment_body}"
        );
        assert!(
            comment_body.contains("https://ephor.corp.example/?org=default&project=payments&pr=42"),
            "PR comment must deep link to ephor Server UI"
        );
        assert!(
            !comment_body.contains(&raw_secret),
            "raw secret must NEVER leak in PR comment"
        );
    }

    // Scan #2 on the SAME PR #42 (clean active findings, 1 SuppressedInCode -> PASS + PATCH same comment!).
    let report_2 = build_scan_report(
        vec![],
        vec![SuppressedFinding {
            finding: make_finding(
                200,
                Pillar::Sast,
                Severity::Medium,
                "rust.sast.suppressed-1",
                "Suppressed warning 1",
                "Ignored inline",
                None,
                false,
            ),
            source: SuppressionSource::Inline,
            reason: "Reviewed by security".to_string(),
        }],
        ok_outcomes,
    );

    let ingest_2 = client
        .post(format!("{base}/api/v1/projects/default/payments/scans"))
        .header(AUTHORIZATION, format!("Bearer {api_token}"))
        .header(
            "X-Ephor-Commit-Sha",
            "2222222222222222222222222222222222222222",
        )
        .header("X-Ephor-Pr-Number", "42")
        .header("X-Ephor-Pr-Base-Branch", "main")
        .json(&report_2)
        .send()
        .await
        .expect("ingest scan 2");
    assert_eq!(ingest_2.status(), StatusCode::ACCEPTED);

    wait_for_all_jobs_completed(&server, 2).await;

    {
        let guard = stub.lock().expect("stub lock");
        assert_eq!(
            guard.token_exchanges, 1,
            "cached IAT must still be reused without re-exchanging"
        );
        assert_eq!(guard.check_run_posts.len(), 2);
        assert_eq!(guard.check_run_posts[1]["conclusion"], "success");
        // Idempotent PR comment upsert: STILL 1 POST total, now 1 PATCH on comment_id 5001!
        assert_eq!(guard.comment_posts.len(), 1);
        assert_eq!(guard.comment_patches.len(), 1);
        assert_eq!(guard.comment_patches[0].0, 5001);
        let updated_body = guard.comment_patches[0].1["body"]
            .as_str()
            .expect("patched comment body");
        assert!(updated_body.starts_with("<!-- ephor:pr-summary -->"));
        assert!(updated_body.contains("PASS"));
        assert!(updated_body.contains("SuppressedInCode"));
    }

    // Disable PR comments on `payments` and run a partial scan (1 failed engine -> neutral conclusion).
    let toggle_resp = client
        .put(format!(
            "{base}/api/v1/organizations/default/projects/payments/integrations/github"
        ))
        .header(COOKIE, &lead.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &lead.csrf)
        .json(&json!({ "pr_comment_enabled": false }))
        .send()
        .await
        .expect("disable PR comment");
    assert_eq!(toggle_resp.status(), StatusCode::OK);

    let partial_report = build_scan_report(
        vec![],
        vec![],
        vec![
            EngineOutcome {
                pillar: Pillar::Sast,
                engine: "opengrep".to_string(),
                status: EngineStatus::Succeeded,
                findings_count: 0,
                duration_ms: 90,
            },
            EngineOutcome {
                pillar: Pillar::Sca,
                engine: "osv-scanner".to_string(),
                status: EngineStatus::Failed {
                    reason: "offline DB missing".to_string(),
                },
                findings_count: 0,
                duration_ms: 10,
            },
        ],
    );

    let ingest_3 = client
        .post(format!("{base}/api/v1/projects/default/payments/scans"))
        .header(AUTHORIZATION, format!("Bearer {api_token}"))
        .header(
            "X-Ephor-Commit-Sha",
            "3333333333333333333333333333333333333333",
        )
        .header("X-Ephor-Pr-Number", "43")
        .header("X-Ephor-Pr-Base-Branch", "main")
        .json(&partial_report)
        .send()
        .await
        .expect("ingest scan 3");
    assert_eq!(ingest_3.status(), StatusCode::ACCEPTED);

    wait_for_all_jobs_completed(&server, 3).await;

    {
        let guard = stub.lock().expect("stub lock");
        assert_eq!(guard.check_run_posts.len(), 3);
        assert_eq!(guard.check_run_posts[2]["conclusion"], "neutral");
        // PR comment disabled -> no new POST or PATCH for PR #43.
        assert_eq!(guard.comment_posts.len(), 1);
        assert_eq!(guard.comment_patches.len(), 1);
    }

    stub_handle.abort();
    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn github_actions_oidc_keyless_upload_jti_replay_filters_and_auto_provision() {
    let app_key = GeneratedRsaKey::generate();
    let oidc_key = GeneratedRsaKey::generate();
    let offline_key = GeneratedRsaKey::generate();
    let (stub_url, stub, stub_handle) = spawn_github_stub(&app_key, &oidc_key, "live-kid-1").await;

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        public_base_url: Some("https://ephor.corp.example".to_string()),
        run_worker: false,
        keyring: Some(test_keyring()),
        outbound_ssrf_policy: test_loopback_policy(true),
        ..TestServerOptions::default()
    })
    .await
    else {
        stub_handle.abort();
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;

    // 1. Live JWKS GitHub installation.
    let create_live = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/github"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "Live OIDC App",
            "app_id": 123_456,
            "installation_id": 7890,
            "api_base_url": stub_url,
            "private_key_pem": app_key.private_pem,
            "oidc_issuer_url": stub_url,
            "oidc_audience": "https://ephor.corp.example",
            "oidc_allowed_owner_id": 555,
            "auto_provision_enabled": false,
        }))
        .send()
        .await
        .expect("create live installation");
    assert_eq!(create_live.status(), StatusCode::CREATED);
    let live_inst: Value = create_live.json().await.expect("live inst json");
    let live_inst_id = live_inst["id"].as_str().expect("live id").to_string();

    // Import project bound to immutable repository_id 900100 with ref & workflow allowlists.
    let import_resp = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/github/{live_inst_id}/import"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "repositories": [{
                "repository_id": 900_100,
                "repository_owner_id": 555,
                "repo_full_name": "octo-corp/core-api",
                "default_branch": "main",
                "slug": "core-api",
                "allowed_refs": ["refs/heads/main", "refs/pull/*"],
                "allowed_workflow_refs": ["octo-corp/ci/.github/workflows/ephor.yml@*"]
            }]
        }))
        .send()
        .await
        .expect("import core-api");
    assert_eq!(import_resp.status(), StatusCode::CREATED);

    let minimal_report = build_scan_report(
        vec![],
        vec![],
        vec![EngineOutcome {
            pillar: Pillar::Sast,
            engine: "opengrep".to_string(),
            status: EngineStatus::Succeeded,
            findings_count: 0,
            duration_ms: 50,
        }],
    );

    let now = Utc::now().timestamp();
    let make_claims =
        |jti: &str, aud: &str, repo_id: &str, owner_id: &str, git_ref: &str, wf_ref: &str| {
            json!({
                "iss": stub_url,
                "sub": "repo:octo-corp/core-api:ref:refs/heads/main",
                "aud": aud,
                "jti": jti,
                "iat": now - 10,
                "nbf": now - 10,
                "exp": now + 300,
                "repository": "octo-corp/core-api",
                "repository_id": repo_id,
                "repository_owner": "octo-corp",
                "repository_owner_id": owner_id,
                "ref": git_ref,
                "sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "job_workflow_ref": wf_ref,
                "run_id": "987654321",
            })
        };

    // Valid OIDC upload succeeds (202 Accepted) and derives commit_sha / ref from OIDC claims.
    let valid_jwt = oidc_key.sign_rs256(
        Some("live-kid-1"),
        &make_claims(
            "jti-unique-001",
            "https://ephor.corp.example",
            "900100",
            "555",
            "refs/heads/main",
            "octo-corp/ci/.github/workflows/ephor.yml@refs/heads/main",
        ),
    );
    let ok_resp = client
        .post(format!("{base}/api/v1/projects/default/core-api/scans"))
        .header(AUTHORIZATION, format!("Bearer {valid_jwt}"))
        .json(&minimal_report)
        .send()
        .await
        .expect("oidc upload");
    assert_eq!(ok_resp.status(), StatusCode::ACCEPTED);
    assert_eq!(stub.lock().unwrap().jwks_fetches, 1);

    // Replaying the EXACT same JWT (`jti-unique-001`) MUST be rejected with 401!
    let replay_resp = client
        .post(format!("{base}/api/v1/projects/default/core-api/scans"))
        .header(AUTHORIZATION, format!("Bearer {valid_jwt}"))
        .json(&minimal_report)
        .send()
        .await
        .expect("oidc replay");
    assert_eq!(
        replay_resp.status(),
        StatusCode::UNAUTHORIZED,
        "replayed OIDC jti must be rejected with 401 Unauthorized"
    );

    // Wrong audience (e.g. default GitHub org URL) MUST be rejected with 401!
    let wrong_aud_jwt = oidc_key.sign_rs256(
        Some("live-kid-1"),
        &make_claims(
            "jti-wrong-aud",
            "https://github.com/octo-corp",
            "900100",
            "555",
            "refs/heads/main",
            "octo-corp/ci/.github/workflows/ephor.yml@refs/heads/main",
        ),
    );
    let wrong_aud_resp = client
        .post(format!("{base}/api/v1/projects/default/core-api/scans"))
        .header(AUTHORIZATION, format!("Bearer {wrong_aud_jwt}"))
        .json(&minimal_report)
        .send()
        .await
        .expect("wrong aud");
    assert_eq!(wrong_aud_resp.status(), StatusCode::UNAUTHORIZED);

    // Mismatched immutable `repository_id` (namespace squatting attempt with same repo name!) -> 403!
    let wrong_repo_jwt = oidc_key.sign_rs256(
        Some("live-kid-1"),
        &make_claims(
            "jti-wrong-repo",
            "https://ephor.corp.example",
            "999999",
            "555",
            "refs/heads/main",
            "octo-corp/ci/.github/workflows/ephor.yml@refs/heads/main",
        ),
    );
    let wrong_repo_resp = client
        .post(format!("{base}/api/v1/projects/default/core-api/scans"))
        .header(AUTHORIZATION, format!("Bearer {wrong_repo_jwt}"))
        .json(&minimal_report)
        .send()
        .await
        .expect("wrong repo_id");
    assert_eq!(wrong_repo_resp.status(), StatusCode::FORBIDDEN);

    // Disallowed ref -> 403!
    let bad_ref_jwt = oidc_key.sign_rs256(
        Some("live-kid-1"),
        &make_claims(
            "jti-bad-ref",
            "https://ephor.corp.example",
            "900100",
            "555",
            "refs/heads/feature/untrusted",
            "octo-corp/ci/.github/workflows/ephor.yml@refs/heads/main",
        ),
    );
    let bad_ref_resp = client
        .post(format!("{base}/api/v1/projects/default/core-api/scans"))
        .header(AUTHORIZATION, format!("Bearer {bad_ref_jwt}"))
        .json(&minimal_report)
        .send()
        .await
        .expect("bad ref");
    assert_eq!(bad_ref_resp.status(), StatusCode::FORBIDDEN);

    // Disallowed workflow ref -> 403!
    let bad_wf_jwt = oidc_key.sign_rs256(
        Some("live-kid-1"),
        &make_claims(
            "jti-bad-wf",
            "https://ephor.corp.example",
            "900100",
            "555",
            "refs/heads/main",
            "evil/workflows/.github/workflows/hack.yml@refs/heads/main",
        ),
    );
    let bad_wf_resp = client
        .post(format!("{base}/api/v1/projects/default/core-api/scans"))
        .header(AUTHORIZATION, format!("Bearer {bad_wf_jwt}"))
        .json(&minimal_report)
        .send()
        .await
        .expect("bad workflow ref");
    assert_eq!(bad_wf_resp.status(), StatusCode::FORBIDDEN);

    // Auto-provisioning disabled -> uploading to non-existent project `auto-svc` returns 403!
    let auto_disabled_jwt = oidc_key.sign_rs256(
        Some("live-kid-1"),
        &json!({
            "iss": stub_url,
            "aud": "https://ephor.corp.example",
            "jti": "jti-auto-disabled",
            "iat": now - 10,
            "nbf": now - 10,
            "exp": now + 300,
            "repository": "octo-corp/auto-svc",
            "repository_id": "900200",
            "repository_owner_id": "555",
            "ref": "refs/heads/main",
            "sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        }),
    );
    let auto_disabled_resp = client
        .post(format!("{base}/api/v1/projects/default/auto-svc/scans"))
        .header(AUTHORIZATION, format!("Bearer {auto_disabled_jwt}"))
        .json(&minimal_report)
        .send()
        .await
        .expect("auto provision disabled");
    assert_eq!(auto_disabled_resp.status(), StatusCode::FORBIDDEN);

    // Admin enables opt-in auto-provisioning (restricted to oidc_allowed_owner_id = 555).
    let enable_auto = client
        .put(format!(
            "{base}/api/v1/organizations/default/integrations/github/{live_inst_id}"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "auto_provision_enabled": true }))
        .send()
        .await
        .expect("enable auto provision");
    assert_eq!(enable_auto.status(), StatusCode::OK);

    // Wrong owner_id (888 != 555) is still denied auto-provisioning (403).
    let wrong_owner_jwt = oidc_key.sign_rs256(
        Some("live-kid-1"),
        &json!({
            "iss": stub_url,
            "aud": "https://ephor.corp.example",
            "jti": "jti-auto-wrong-owner",
            "iat": now - 10,
            "nbf": now - 10,
            "exp": now + 300,
            "repository": "other-org/auto-svc",
            "repository_id": "900201",
            "repository_owner_id": "888",
            "ref": "refs/heads/main",
            "sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        }),
    );
    let wrong_owner_resp = client
        .post(format!("{base}/api/v1/projects/default/auto-svc/scans"))
        .header(AUTHORIZATION, format!("Bearer {wrong_owner_jwt}"))
        .json(&minimal_report)
        .send()
        .await
        .expect("auto wrong owner");
    assert_eq!(wrong_owner_resp.status(), StatusCode::FORBIDDEN);

    // Matching owner_id (555) auto-provisions `auto-svc` and ingests scan (202 Accepted)!
    let auto_ok_jwt = oidc_key.sign_rs256(
        Some("live-kid-1"),
        &json!({
            "iss": stub_url,
            "aud": "https://ephor.corp.example",
            "jti": "jti-auto-ok",
            "iat": now - 10,
            "nbf": now - 10,
            "exp": now + 300,
            "repository": "octo-corp/auto-svc",
            "repository_id": "900200",
            "repository_owner_id": "555",
            "ref": "refs/heads/main",
            "sha": "cccccccccccccccccccccccccccccccccccccccc",
        }),
    );
    let auto_ok_resp = client
        .post(format!("{base}/api/v1/projects/default/auto-svc/scans"))
        .header(AUTHORIZATION, format!("Bearer {auto_ok_jwt}"))
        .json(&minimal_report)
        .send()
        .await
        .expect("auto provision ok");
    assert_eq!(auto_ok_resp.status(), StatusCode::ACCEPTED);

    // Confirm project & immutable link were created in PostgreSQL.
    let linked_repo_id: i64 = sqlx::query_scalar(
        "SELECT gpl.repository_id
         FROM github_project_links gpl
         JOIN projects p ON p.id = gpl.project_id
         WHERE p.slug = 'auto-svc'",
    )
    .fetch_one(server.pool())
    .await
    .expect("auto-provisioned link must exist");
    assert_eq!(linked_repo_id, 900_200);

    // 2. Air-gapped offline `pinned_jwks_json` verification (zero outbound HTTP calls!).
    let offline_issuer = "https://airgap.ghes.internal/_services/token";
    let create_offline = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/github"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "Air-Gapped GHES",
            "app_id": 654_321,
            "installation_id": 9999,
            "api_base_url": stub_url,
            "private_key_pem": app_key.private_pem,
            "oidc_issuer_url": offline_issuer,
            "oidc_audience": "https://ephor.airgap.internal",
            "pinned_jwks_json": offline_key.jwks_json("offline-kid-1"),
            "auto_provision_enabled": true,
        }))
        .send()
        .await
        .expect("create offline pinned installation");
    assert_eq!(create_offline.status(), StatusCode::CREATED);

    let offline_jwt = offline_key.sign_rs256(
        Some("offline-kid-1"),
        &json!({
            "iss": offline_issuer,
            "aud": "https://ephor.airgap.internal",
            "jti": "jti-offline-001",
            "iat": now - 10,
            "nbf": now - 10,
            "exp": now + 300,
            "repository": "airgap/reactor",
            "repository_id": "777001",
            "repository_owner_id": "333",
            "ref": "refs/heads/main",
            "sha": "dddddddddddddddddddddddddddddddddddddddd",
        }),
    );
    let offline_resp = client
        .post(format!("{base}/api/v1/projects/default/reactor/scans"))
        .header(AUTHORIZATION, format!("Bearer {offline_jwt}"))
        .json(&minimal_report)
        .send()
        .await
        .expect("offline pinned jwks upload");
    assert_eq!(offline_resp.status(), StatusCode::ACCEPTED);

    stub_handle.abort();
    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn github_webhook_hmac_sha256_verification_and_repo_rename_handling() {
    let app_key = GeneratedRsaKey::generate();
    let oidc_key = GeneratedRsaKey::generate();
    let (stub_url, _stub, stub_handle) = spawn_github_stub(&app_key, &oidc_key, "k-w").await;

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        outbound_ssrf_policy: test_loopback_policy(true),
        ..TestServerOptions::default()
    })
    .await
    else {
        stub_handle.abort();
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;
    let webhook_secret = ["whsec", "_verify_", "hmac_sha256_61"].join("");

    let inst: Value = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/github"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "app_id": 123_456,
            "installation_id": 7890,
            "api_base_url": stub_url,
            "private_key_pem": app_key.private_pem,
            "webhook_secret": webhook_secret,
            "oidc_audience": "https://ephor.corp.example",
        }))
        .send()
        .await
        .expect("create inst")
        .json()
        .await
        .expect("inst json");
    let inst_id = inst["id"].as_str().expect("inst uuid").to_string();

    // Import repo 424242.
    let imp = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/github/{inst_id}/import"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "repositories": [{
                "repository_id": 424_242,
                "repo_full_name": "octo-corp/payments",
                "default_branch": "main"
            }]
        }))
        .send()
        .await
        .expect("import");
    assert_eq!(imp.status(), StatusCode::CREATED);

    let webhook_url = format!("{base}/api/v1/webhooks/github/{inst_id}");
    let ping_body = br#"{"zen":"Speak like a human."}"#;

    // Missing signature -> 401.
    let missing_sig = client
        .post(&webhook_url)
        .header("X-GitHub-Event", "ping")
        .body(ping_body.to_vec())
        .send()
        .await
        .expect("missing sig");
    assert_eq!(missing_sig.status(), StatusCode::UNAUTHORIZED);

    // Tampered signature -> 401.
    let bad_sig = client
        .post(&webhook_url)
        .header("X-GitHub-Event", "ping")
        .header(
            "X-Hub-Signature-256",
            "sha256=0000000000000000000000000000000000000000000000000000000000000000",
        )
        .body(ping_body.to_vec())
        .send()
        .await
        .expect("bad sig");
    assert_eq!(bad_sig.status(), StatusCode::UNAUTHORIZED);

    // Valid HMAC-SHA256 ping -> 200 OK.
    let valid_ping_sig = compute_webhook_signature(webhook_secret.as_bytes(), ping_body);
    let ok_ping = client
        .post(&webhook_url)
        .header("X-GitHub-Event", "ping")
        .header("X-GitHub-Delivery", Uuid::new_v4().to_string())
        .header("X-Hub-Signature-256", valid_ping_sig)
        .body(ping_body.to_vec())
        .send()
        .await
        .expect("valid ping");
    assert_eq!(ok_ping.status(), StatusCode::OK);
    let ping_json: Value = ok_ping.json().await.expect("ping json");
    assert_eq!(ping_json["status"], "ok");

    // Valid signed `repository` `renamed` event updates `repo_full_name` while keeping `repository_id`.
    let rename_body =
        br#"{"action":"renamed","repository":{"id":424242,"full_name":"octo-corp/payments-v2"}}"#;
    let rename_sig = compute_webhook_signature(webhook_secret.as_bytes(), rename_body);
    let ok_rename = client
        .post(&webhook_url)
        .header("X-GitHub-Event", "repository")
        .header("X-Hub-Signature-256", rename_sig)
        .body(rename_body.to_vec())
        .send()
        .await
        .expect("rename webhook");
    assert_eq!(ok_rename.status(), StatusCode::OK);

    let updated_name: String = sqlx::query_scalar(
        "SELECT repo_full_name FROM github_project_links WHERE repository_id = 424242",
    )
    .fetch_one(server.pool())
    .await
    .expect("updated link");
    assert_eq!(updated_name, "octo-corp/payments-v2");

    // Deleting the installation cleans up its encrypted secrets too.
    let del = client
        .delete(format!(
            "{base}/api/v1/organizations/default/integrations/github/{inst_id}"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .send()
        .await
        .expect("delete inst");
    assert_eq!(del.status(), StatusCode::NO_CONTENT);

    let remaining_secrets: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM encrypted_secrets")
        .fetch_one(server.pool())
        .await
        .expect("count secrets");
    assert_eq!(remaining_secrets, 0);

    stub_handle.abort();
    server.shutdown().await;
}

/// Spawns a minimal TLS HTTPS stub GHES server signed by a freshly generated private CA (`rcgen`).
async fn spawn_private_ca_ghes_stub() -> (SocketAddr, String, tokio::task::JoinHandle<()>) {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut ca_params = CertificateParams::new(Vec::new()).expect("CA params");
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "GHES Private Root CA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate().expect("CA key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-signed CA");
    let ca_pem = ca_cert.pem();

    let mut leaf_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).expect("leaf");
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "127.0.0.1");
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate().expect("leaf key");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_cert, &ca_key)
        .expect("signed leaf");

    let cert_chain: Vec<CertificateDer<'static>> =
        vec![leaf_cert.der().clone(), ca_cert.der().clone()];
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

    let tls_cfg = RustlsServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_no_client_auth()
        .with_single_cert(cert_chain, key_der)
        .expect("TLS config");
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind TLS GHES stub");
    let addr = listener.local_addr().expect("TLS addr");

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let Ok(n) = tls.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let (status, body) = if first_line.contains("/access_tokens") {
                    (
                        "201 Created",
                        json!({
                            "token": "ghs_ghes_stateless_custom_ca_token_over_40_characters_0123456789",
                            "expires_at": (Utc::now() + ChronoDuration::hours(1)).to_rfc3339(),
                        })
                        .to_string(),
                    )
                } else {
                    (
                        "200 OK",
                        json!({
                            "total_count": 1,
                            "repositories": [{
                                "id": 888_001,
                                "name": "ghes-app",
                                "full_name": "enterprise/ghes-app",
                                "owner": { "id": 444, "login": "enterprise" },
                                "default_branch": "main",
                                "private": true
                            }]
                        })
                        .to_string(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });

    (addr, ca_pem, handle)
}

#[tokio::test]
async fn github_ghes_custom_private_ca_pem_tls_connection() {
    let app_key = GeneratedRsaKey::generate();
    let (ghes_addr, ca_pem, ghes_handle) = spawn_private_ca_ghes_stub().await;

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        outbound_ssrf_policy: test_loopback_policy(false),
        ..TestServerOptions::default()
    })
    .await
    else {
        ghes_handle.abort();
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;
    let ghes_api = format!("https://{ghes_addr}/api/v3");

    let inst: Value = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/github"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "Internal GHES",
            "app_id": 99001,
            "installation_id": 1122,
            "api_base_url": ghes_api,
            "private_key_pem": app_key.private_pem,
            "custom_ca_pem": ca_pem,
            "oidc_audience": "https://ephor.corp.example",
        }))
        .send()
        .await
        .expect("create GHES inst")
        .json()
        .await
        .expect("inst json");
    let inst_id = inst["id"].as_str().expect("inst id").to_string();
    assert_eq!(inst["has_custom_ca"], true);

    // Listing repos over HTTPS succeeds using the private CA PEM.
    let repos_resp = client
        .get(format!(
            "{base}/api/v1/organizations/default/integrations/github/{inst_id}/repositories"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("GHES list repos");
    assert_eq!(repos_resp.status(), StatusCode::OK);
    let repos: Vec<Value> = repos_resp.json().await.expect("repos json");
    assert_eq!(repos.len(), 1);
    assert_eq!(repos[0]["repository_id"], 888_001);
    assert_eq!(repos[0]["full_name"], "enterprise/ghes-app");

    // Clearing custom_ca_pem causes TLS verification to reject the private CA (no insecure_skip_verify!).
    let clear_ca = client
        .put(format!(
            "{base}/api/v1/organizations/default/integrations/github/{inst_id}"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "custom_ca_pem": "" }))
        .send()
        .await
        .expect("clear ca");
    assert_eq!(clear_ca.status(), StatusCode::OK);

    let untrusted_resp = client
        .get(format!(
            "{base}/api/v1/organizations/default/integrations/github/{inst_id}/repositories"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("untrusted GHES request");
    assert_eq!(untrusted_resp.status(), StatusCode::BAD_REQUEST);

    ghes_handle.abort();
    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn github_oidc_pr_isolation_get_scan_rejection_jwk_validation_and_multi_instance_monorepo() {
    let app_key = GeneratedRsaKey::generate();
    let oidc_key_a = GeneratedRsaKey::generate();
    let oidc_key_b = GeneratedRsaKey::generate();

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        outbound_ssrf_policy: test_loopback_policy(true),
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

    // 1. Finding #9: pinned_jwks_json with private 'd' or symmetric 'k' MUST be rejected with 400.
    let mut bad_jwk_d = oidc_key_a.jwks_json("k-bad-d");
    bad_jwk_d["keys"][0]["d"] = json!("private-key-material");
    let reject_d = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/github"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "Bad JWK D",
            "app_id": 1001,
            "installation_id": 2001,
            "api_base_url": "https://api.github.com",
            "private_key_pem": app_key.private_pem,
            "oidc_issuer_url": "https://ghes-bad.internal/_services/token",
            "oidc_audience": "https://ephor.corp.example",
            "pinned_jwks_json": bad_jwk_d,
        }))
        .send()
        .await
        .expect("reject private jwk d");
    assert_eq!(reject_d.status(), StatusCode::BAD_REQUEST);

    // 2. Finding #10: TWO separate GHES installations can both import numeric repository_id = 42,
    //    AND one installation can import TWO monorepo subpath projects from repository_id = 42!
    let inst_a: Value = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/github"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "GHES Instance A",
            "app_id": 1001,
            "installation_id": 3001,
            "api_base_url": "https://ghes-a.internal/api/v3",
            "private_key_pem": app_key.private_pem,
            "oidc_issuer_url": "https://ghes-a.internal/_services/token",
            "oidc_audience": "https://ephor.corp.example",
            "pinned_jwks_json": oidc_key_a.jwks_json("ghes-a-kid"),
        }))
        .send()
        .await
        .expect("create inst A")
        .json()
        .await
        .expect("inst A json");
    let primary_inst_id = inst_a["id"].as_str().expect("inst A id").to_string();

    let inst_b: Value = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/github"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "GHES Instance B",
            "app_id": 1002,
            "installation_id": 3002,
            "api_base_url": "https://ghes-b.internal/api/v3",
            "private_key_pem": app_key.private_pem,
            "oidc_issuer_url": "https://ghes-b.internal/_services/token",
            "oidc_audience": "https://ephor.corp.example",
            "pinned_jwks_json": oidc_key_b.jwks_json("ghes-b-kid"),
        }))
        .send()
        .await
        .expect("create inst B")
        .json()
        .await
        .expect("inst B json");
    let secondary_inst_id = inst_b["id"].as_str().expect("inst B id").to_string();

    let imp_a = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/github/{primary_inst_id}/import"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "repositories": [
                {
                    "repository_id": 42,
                    "repository_owner_id": 700,
                    "repo_full_name": "org-a/monorepo",
                    "slug": "mono-api",
                    "subpath": "services/api",
                    "default_branch": "main"
                },
                {
                    "repository_id": 42,
                    "repository_owner_id": 700,
                    "repo_full_name": "org-a/monorepo",
                    "slug": "mono-web",
                    "subpath": "services/web",
                    "default_branch": "main"
                }
            ]
        }))
        .send()
        .await
        .expect("import monorepo subpaths on inst A");
    assert_eq!(imp_a.status(), StatusCode::CREATED);

    let imp_b = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/github/{secondary_inst_id}/import"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "repositories": [{
                "repository_id": 42,
                "repository_owner_id": 800,
                "repo_full_name": "org-b/other-repo",
                "slug": "ghes-b-repo",
                "default_branch": "main"
            }]
        }))
        .send()
        .await
        .expect("import same repository_id 42 on inst B");
    assert_eq!(imp_b.status(), StatusCode::CREATED);

    // 3. Seed `main` on `mono-api` with 1 High SAST finding.
    let now = Utc::now().timestamp();
    let main_report = ScanReport {
        schema_version: 1,
        target: ".".to_string(),
        findings: vec![Finding {
            pillar: Pillar::Sast,
            rule_id: "sast.main.only".to_string(),
            title: "Main vuln".to_string(),
            message: "Main vuln".to_string(),
            severity: Severity::High,
            location: Location {
                file: "src/main.rs".to_string(),
                start_line: 10,
                end_line: Some(10),
                start_column: None,
                end_column: None,
            },
            fingerprint: "1111111111111111111111111111111111111111111111111111111111111111"
                .to_string(),
            engine: "opengrep".to_string(),
            snippet: Some("bad()".to_string()),
            remediation: None,
            metadata: BTreeMap::new(),
        }],
        suppressed: Vec::new(),
        outcomes: vec![EngineOutcome {
            engine: "opengrep".to_string(),
            pillar: Pillar::Sast,
            status: EngineStatus::Succeeded,
            findings_count: 1,
            duration_ms: 10,
        }],
        warnings: Vec::new(),
        dependency_graphs: None,
        summary: ScanSummary::default(),
    };

    let main_jwt = oidc_key_a.sign_rs256(
        Some("ghes-a-kid"),
        &json!({
            "iss": "https://ghes-a.internal/_services/token",
            "aud": "https://ephor.corp.example",
            "jti": "jti-mono-main-1",
            "iat": now - 10,
            "nbf": now - 10,
            "exp": now + 300,
            "repository": "org-a/monorepo",
            "repository_id": "42",
            "repository_owner_id": "700",
            "ref": "refs/heads/main",
            "sha": "1111111111111111111111111111111111111111",
        }),
    );
    let main_up = client
        .post(format!("{base}/api/v1/projects/default/mono-api/scans"))
        .header(AUTHORIZATION, format!("Bearer {main_jwt}"))
        .json(&main_report)
        .send()
        .await
        .expect("upload main scan");
    assert_eq!(main_up.status(), StatusCode::ACCEPTED);
    let main_scan_id = main_up.json::<Value>().await.expect("json")["scan_run_id"]
        .as_str()
        .expect("id")
        .to_string();

    // Finding #4: GET /api/v1/scans/{id} with a GitHub OIDC JWT MUST return 401 consistently
    // (without triggering jti replay insertion!).
    let poll_jwt = oidc_key_a.sign_rs256(
        Some("ghes-a-kid"),
        &json!({
            "iss": "https://ghes-a.internal/_services/token",
            "aud": "https://ephor.corp.example",
            "jti": "jti-never-consumed-on-get",
            "iat": now - 10,
            "nbf": now - 10,
            "exp": now + 300,
            "repository": "org-a/monorepo",
            "repository_id": "42",
            "repository_owner_id": "700",
            "ref": "refs/heads/main",
            "sha": "1111111111111111111111111111111111111111",
        }),
    );
    let poll_oidc = client
        .get(format!("{base}/api/v1/scans/{main_scan_id}"))
        .header(AUTHORIZATION, format!("Bearer {poll_jwt}"))
        .send()
        .await
        .expect("get scan with github oidc");
    assert_eq!(poll_oidc.status(), StatusCode::UNAUTHORIZED);
    let poll_err: Value = poll_oidc.json().await.expect("err json");
    assert!(
        poll_err["message"]
            .as_str()
            .unwrap_or("")
            .contains("single-use for POST /scans"),
        "expected consistent single-use OIDC message, got: {poll_err}"
    );
    let consumed_on_get: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM oidc_jti_replay WHERE jti = 'jti-never-consumed-on-get')",
    )
    .fetch_one(server.pool())
    .await
    .expect("check jti not consumed");
    assert!(!consumed_on_get, "GET /scans/{{id}} must not consume jti");

    // Wait for main scan completion using admin session.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let doc: Value = client
            .get(format!("{base}/api/v1/scans/{main_scan_id}"))
            .header(COOKIE, &admin.cookie)
            .send()
            .await
            .expect("poll")
            .json()
            .await
            .expect("json");
        if doc["status"] == "completed" {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 4. Finding #3 (Non-PR OIDC scan with `base_ref = "main"` and `ref = "refs/heads/feat/foo"`):
    //    MUST ignore `base_ref`, track under `feat/foo`, and NEVER close or pollute `main`!
    let empty_sast_report = ScanReport {
        schema_version: 1,
        target: ".".to_string(),
        findings: vec![Finding {
            pillar: Pillar::Sast,
            rule_id: "sast.feat.only".to_string(),
            title: "Feature vuln".to_string(),
            message: "Feature vuln".to_string(),
            severity: Severity::High,
            location: Location {
                file: "src/feat.rs".to_string(),
                start_line: 20,
                end_line: Some(20),
                start_column: None,
                end_column: None,
            },
            fingerprint: "2222222222222222222222222222222222222222222222222222222222222222"
                .to_string(),
            engine: "opengrep".to_string(),
            snippet: Some("feat_bad()".to_string()),
            remediation: None,
            metadata: BTreeMap::new(),
        }],
        suppressed: Vec::new(),
        outcomes: vec![EngineOutcome {
            engine: "opengrep".to_string(),
            pillar: Pillar::Sast,
            status: EngineStatus::Succeeded,
            findings_count: 1,
            duration_ms: 10,
        }],
        warnings: Vec::new(),
        dependency_graphs: None,
        summary: ScanSummary::default(),
    };

    let non_pr_base_ref_jwt = oidc_key_a.sign_rs256(
        Some("ghes-a-kid"),
        &json!({
            "iss": "https://ghes-a.internal/_services/token",
            "aud": "https://ephor.corp.example",
            "jti": "jti-non-pr-base-ref",
            "iat": now - 10,
            "nbf": now - 10,
            "exp": now + 300,
            "repository": "org-a/monorepo",
            "repository_id": "42",
            "repository_owner_id": "700",
            "ref": "refs/heads/feat/foo",
            "base_ref": "main",
            "sha": "2222222222222222222222222222222222222222",
        }),
    );
    let non_pr_up = client
        .post(format!("{base}/api/v1/projects/default/mono-api/scans"))
        .header(AUTHORIZATION, format!("Bearer {non_pr_base_ref_jwt}"))
        .json(&empty_sast_report)
        .send()
        .await
        .expect("upload non-pr with base_ref");
    assert_eq!(non_pr_up.status(), StatusCode::ACCEPTED);
    let non_pr_scan_id = non_pr_up.json::<Value>().await.expect("json")["scan_run_id"]
        .as_str()
        .expect("id")
        .to_string();

    loop {
        let doc: Value = client
            .get(format!("{base}/api/v1/scans/{non_pr_scan_id}"))
            .header(COOKIE, &admin.cookie)
            .send()
            .await
            .expect("poll")
            .json()
            .await
            .expect("json");
        if doc["status"] == "completed" {
            assert_eq!(doc["pr_number"], Value::Null);
            assert_eq!(doc["pr_base_branch"], Value::Null);
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // `main` MUST still have ONLY its original open alert (NOT closed and NOT polluted with feat vuln!).
    let main_alerts: Vec<(String, String)> = sqlx::query_as(
        "SELECT a.fingerprint, a.presence
         FROM alerts a
         JOIN tracked_branches tb ON tb.id = a.tracked_branch_id
         JOIN projects p ON p.id = tb.project_id
         WHERE p.slug = 'mono-api' AND tb.name = 'main'",
    )
    .fetch_all(server.pool())
    .await
    .expect("main alerts");
    assert_eq!(
        main_alerts,
        vec![(
            "1111111111111111111111111111111111111111111111111111111111111111".to_string(),
            "open".to_string()
        )]
    );

    // 5. Finding #3 (PR ref inference): GitHub OIDC with `ref = refs/pull/42/merge` and `base_ref = main`
    //    WITHOUT X-Ephor-Pr-Number infers `pr_number = 42` and isolates into PR delta!
    let pr_inferred_jwt = oidc_key_a.sign_rs256(
        Some("ghes-a-kid"),
        &json!({
            "iss": "https://ghes-a.internal/_services/token",
            "aud": "https://ephor.corp.example",
            "jti": "jti-pr-inferred-42",
            "iat": now - 10,
            "nbf": now - 10,
            "exp": now + 300,
            "repository": "org-a/monorepo",
            "repository_id": "42",
            "repository_owner_id": "700",
            "ref": "refs/pull/42/merge",
            "base_ref": "main",
            "sha": "3333333333333333333333333333333333333333",
        }),
    );
    let pr_up = client
        .post(format!("{base}/api/v1/projects/default/mono-web/scans"))
        .header(AUTHORIZATION, format!("Bearer {pr_inferred_jwt}"))
        .json(&empty_sast_report)
        .send()
        .await
        .expect("upload pr inferred");
    assert_eq!(pr_up.status(), StatusCode::ACCEPTED);
    let pr_scan_id = pr_up.json::<Value>().await.expect("json")["scan_run_id"]
        .as_str()
        .expect("id")
        .to_string();
    let pr_doc: Value = client
        .get(format!("{base}/api/v1/scans/{pr_scan_id}"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("get pr scan")
        .json()
        .await
        .expect("json");
    assert_eq!(pr_doc["pr_number"], 42);
    assert_eq!(pr_doc["pr_base_branch"], "main");

    // 6. Verify GHES Instance B OIDC also authorizes `ghes-b-repo` (repository_id 42 on instance B)!
    let inst_b_jwt = oidc_key_b.sign_rs256(
        Some("ghes-b-kid"),
        &json!({
            "iss": "https://ghes-b.internal/_services/token",
            "aud": "https://ephor.corp.example",
            "jti": "jti-inst-b-42",
            "iat": now - 10,
            "nbf": now - 10,
            "exp": now + 300,
            "repository": "org-b/other-repo",
            "repository_id": "42",
            "repository_owner_id": "800",
            "ref": "refs/heads/main",
            "sha": "4444444444444444444444444444444444444444",
        }),
    );
    let inst_b_up = client
        .post(format!("{base}/api/v1/projects/default/ghes-b-repo/scans"))
        .header(AUTHORIZATION, format!("Bearer {inst_b_jwt}"))
        .json(&empty_sast_report)
        .send()
        .await
        .expect("upload inst B repo 42");
    assert_eq!(inst_b_up.status(), StatusCode::ACCEPTED);

    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn github_verify_connection_before_save_and_test_endpoint() {
    let app_key = GeneratedRsaKey::generate();
    let wrong_key = GeneratedRsaKey::generate();
    let oidc_key = GeneratedRsaKey::generate();
    let (stub_url, stub, stub_handle) = spawn_github_stub(&app_key, &oidc_key, "k-verify").await;

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        outbound_ssrf_policy: test_loopback_policy(true),
        ..TestServerOptions::default()
    })
    .await
    else {
        stub_handle.abort();
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;
    let url = format!("{base}/api/v1/organizations/default/integrations/github");

    // 1. Wrong private key fails pre-save verification with 422 and zero DB/secret writes.
    let bad = client
        .post(&url)
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "Wrong Key App",
            "app_id": 123_456,
            "installation_id": 7890,
            "api_base_url": stub_url,
            "private_key_pem": wrong_key.private_pem,
            "oidc_audience": "https://ephor.corp.example",
            "verify_connection": true
        }))
        .send()
        .await
        .expect("bad gh create");
    assert_eq!(bad.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let inst_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM github_installations")
        .fetch_one(server.pool())
        .await
        .unwrap();
    let secret_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM encrypted_secrets")
        .fetch_one(server.pool())
        .await
        .unwrap();
    assert_eq!(inst_count, 0);
    assert_eq!(secret_count, 0);

    // 2. Valid key succeeds (201) and POST .../test returns ok: true.
    let ok_resp = client
        .post(&url)
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "Verified GitHub App",
            "app_id": 123_456,
            "installation_id": 7890,
            "api_base_url": stub_url,
            "private_key_pem": app_key.private_pem,
            "oidc_audience": "https://ephor.corp.example",
            "verify_connection": true
        }))
        .send()
        .await
        .expect("good gh create");
    assert_eq!(ok_resp.status(), StatusCode::CREATED);
    let created: Value = ok_resp.json().await.expect("json");
    assert_eq!(created["server_scan_enabled"], false);
    let inst_id = created["id"].as_str().expect("id");

    let test_resp: Value = client
        .post(format!("{url}/{inst_id}/test"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .send()
        .await
        .expect("test gh")
        .json()
        .await
        .expect("json");
    assert_eq!(test_resp["ok"], true, "test response: {test_resp}");

    // 3. With `checks:write` + `pull_requests:write` only, `server_scan_enabled: false` succeeds,
    //    while enabling `server_scan_enabled: true` fails with 422 demanding `contents:read`.
    stub.lock().unwrap().iat_permissions = Some(json!({
        "checks": "write",
        "pull_requests": "write",
        "metadata": "read"
    }));
    let test_push_only: Value = client
        .post(format!("{url}/{inst_id}/test"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .send()
        .await
        .expect("test push only")
        .json()
        .await
        .expect("json");
    assert_eq!(test_push_only["ok"], true);

    let enable_missing_contents = client
        .put(format!("{url}/{inst_id}"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "server_scan_enabled": true,
            "verify_connection": true
        }))
        .send()
        .await
        .expect("enable without contents:read");
    assert_eq!(
        enable_missing_contents.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let missing_body: Value = enable_missing_contents.json().await.expect("json");
    assert!(
        missing_body["message"]
            .as_str()
            .unwrap_or("")
            .contains("contents:read"),
        "expected contents:read error, got: {missing_body}"
    );

    // 4. Granting `contents:read` allows enabling `server_scan_enabled: true` and audits the change.
    stub.lock().unwrap().iat_permissions = Some(json!({
        "checks": "write",
        "pull_requests": "write",
        "metadata": "read",
        "contents": "read"
    }));
    let enable_ok = client
        .put(format!("{url}/{inst_id}"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "server_scan_enabled": true,
            "verify_connection": true
        }))
        .send()
        .await
        .expect("enable with contents:read");
    assert_eq!(enable_ok.status(), StatusCode::OK);
    let updated: Value = enable_ok.json().await.expect("json");
    assert_eq!(updated["server_scan_enabled"], true);

    let test_with_contents: Value = client
        .post(format!("{url}/{inst_id}/test"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .send()
        .await
        .expect("test with contents")
        .json()
        .await
        .expect("json");
    assert_eq!(test_with_contents["ok"], true);
    assert!(test_with_contents["message"]
        .as_str()
        .unwrap_or("")
        .contains("contents:read"));

    // 5. Revoking `contents:read` makes `POST .../test` fail when `server_scan_enabled = true`.
    stub.lock().unwrap().iat_permissions = Some(json!({
        "checks": "write",
        "pull_requests": "write",
        "metadata": "read"
    }));
    let test_revoked: Value = client
        .post(format!("{url}/{inst_id}/test"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .send()
        .await
        .expect("test revoked contents")
        .json()
        .await
        .expect("json");
    assert_eq!(test_revoked["ok"], false);
    assert!(test_revoked["message"]
        .as_str()
        .unwrap_or("")
        .contains("contents:read"));

    let audit_meta: Value = sqlx::query_scalar(
        "SELECT metadata FROM audit_logs
         WHERE action = 'github.installation.updated' AND target_id = $1
         ORDER BY created_at DESC
         LIMIT 1",
    )
    .bind(inst_id)
    .fetch_one(server.pool())
    .await
    .unwrap();
    assert_eq!(audit_meta["previous_server_scan_enabled"], false);
    assert_eq!(audit_meta["server_scan_enabled"], true);

    stub_handle.abort();
    server.shutdown().await;
}
