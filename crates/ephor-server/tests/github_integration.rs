use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{Duration as ChronoDuration, Utc};
use ephor_core::model::{
    EngineOutcome, EngineStatus, Finding, Pillar, ScanReport, ScanSummary, SuppressedFinding,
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

#[derive(Default)]
struct StubGitHubState {
    expected_app_iss: String,
    app_decoding_key: Option<DecodingKey>,
    issued_iat: String,
    token_exchanges: usize,
    repos: Vec<Value>,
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
            "base_ref": "",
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

    let pr_auto_jwt = oidc_key.sign_rs256(
        Some("live-kid-1"),
        &json!({
            "iss": stub_url,
            "aud": "https://ephor.corp.example",
            "jti": "jti-auto-pr",
            "iat": now - 10,
            "nbf": now - 10,
            "exp": now + 300,
            "repository": "octo-corp/auto-pr-svc",
            "repository_id": "900202",
            "repository_owner_id": "555",
            "ref": "refs/pull/42/merge",
            "base_ref": "main",
            "head_ref": "feature/scan",
            "event_name": "pull_request",
            "sha": "dddddddddddddddddddddddddddddddddddddddd",
        }),
    );
    let pr_auto_resp = client
        .post(format!("{base}/api/v1/projects/default/auto-pr-svc/scans"))
        .header(AUTHORIZATION, format!("Bearer {pr_auto_jwt}"))
        .json(&minimal_report)
        .send()
        .await
        .expect("PR auto-provision rejection");
    assert_eq!(pr_auto_resp.status(), StatusCode::BAD_REQUEST);
    let pr_project_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM projects WHERE slug = 'auto-pr-svc'")
            .fetch_one(server.pool())
            .await
            .expect("count projects after rejected PR scan");
    assert_eq!(pr_project_count, 0);

    let envelope_auto_jwt = oidc_key.sign_rs256(
        Some("live-kid-1"),
        &json!({
            "iss": stub_url,
            "aud": "https://ephor.corp.example",
            "jti": "jti-auto-pr-envelope",
            "iat": now - 10,
            "nbf": now - 10,
            "exp": now + 300,
            "repository": "octo-corp/auto-envelope-pr-svc",
            "repository_id": "900203",
            "repository_owner_id": "555",
            "ref": "refs/heads/main",
            "base_ref": "",
            "event_name": "push",
            "sha": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        }),
    );
    let envelope_auto_resp = client
        .post(format!(
            "{base}/api/v1/projects/default/auto-envelope-pr-svc/scans"
        ))
        .header(AUTHORIZATION, format!("Bearer {envelope_auto_jwt}"))
        .json(&json!({
            "context": {
                "commit_sha": "pr-envelope-sha",
                "ref_name": "refs/heads/main",
                "mode": "diff",
                "pr_number": 43,
                "pr_base_branch": "main",
            },
            "report": minimal_report.clone(),
        }))
        .send()
        .await
        .expect("PR envelope auto-provision rejection");
    assert_eq!(envelope_auto_resp.status(), StatusCode::BAD_REQUEST);
    let envelope_project_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM projects WHERE slug = 'auto-envelope-pr-svc'")
            .fetch_one(server.pool())
            .await
            .expect("count projects after rejected PR envelope");
    assert_eq!(envelope_project_count, 0);

    let header_ref_auto_jwt = oidc_key.sign_rs256(
        Some("live-kid-1"),
        &json!({
            "iss": stub_url,
            "aud": "https://ephor.corp.example",
            "jti": "jti-auto-pr-header-ref",
            "iat": now - 10,
            "nbf": now - 10,
            "exp": now + 300,
            "repository": "octo-corp/auto-header-pr-ref-svc",
            "repository_id": "900204",
            "repository_owner_id": "555",
            "ref": "refs/heads/main",
            "base_ref": "",
            "event_name": "push",
            "sha": "ffffffffffffffffffffffffffffffffffffffff",
        }),
    );
    let header_ref_auto_resp = client
        .post(format!(
            "{base}/api/v1/projects/default/auto-header-pr-ref-svc/scans"
        ))
        .header(AUTHORIZATION, format!("Bearer {header_ref_auto_jwt}"))
        .header("X-Ephor-Ref", "refs/pull/44/merge")
        .json(&minimal_report)
        .send()
        .await
        .expect("PR header-ref auto-provision rejection");
    assert_eq!(header_ref_auto_resp.status(), StatusCode::BAD_REQUEST);
    let header_ref_project_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM projects WHERE slug = 'auto-header-pr-ref-svc'")
            .fetch_one(server.pool())
            .await
            .expect("count projects after rejected PR header ref");
    assert_eq!(header_ref_project_count, 0);

    let context_ref_auto_jwt = oidc_key.sign_rs256(
        Some("live-kid-1"),
        &json!({
            "iss": stub_url,
            "aud": "https://ephor.corp.example",
            "jti": "jti-auto-mr-context-ref",
            "iat": now - 10,
            "nbf": now - 10,
            "exp": now + 300,
            "repository": "octo-corp/auto-mr-context-ref-svc",
            "repository_id": "900205",
            "repository_owner_id": "555",
            "ref": "refs/heads/main",
            "base_ref": "",
            "event_name": "push",
            "sha": "abababababababababababababababababababab",
        }),
    );
    let context_ref_auto_resp = client
        .post(format!(
            "{base}/api/v1/projects/default/auto-mr-context-ref-svc/scans"
        ))
        .header(AUTHORIZATION, format!("Bearer {context_ref_auto_jwt}"))
        .json(&json!({
            "context": {
                "ref_name": "refs/merge-requests/44/head",
            },
            "report": minimal_report.clone(),
        }))
        .send()
        .await
        .expect("MR context-ref auto-provision rejection");
    assert_eq!(context_ref_auto_resp.status(), StatusCode::BAD_REQUEST);
    let context_ref_project_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM projects WHERE slug = 'auto-mr-context-ref-svc'")
            .fetch_one(server.pool())
            .await
            .expect("count projects after rejected MR context ref");
    assert_eq!(context_ref_project_count, 0);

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

    // 3. Without `contents:read`, regular installation checks succeed but server scanning cannot be enabled.
    stub.lock().unwrap().iat_permissions = Some(json!({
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
