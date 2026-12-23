#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use ephor_core::model::{
    EngineOutcome, EngineStatus, Finding, Location, Pillar, Remediation, ScanReport, ScanSummary,
    Severity, SuppressedFinding, SuppressionSource,
};
use ephor_server::net::{
    DnsLookup, OutboundHttpClient, OutboundHttpConfig, ProxyMode, RedirectMode, SsrfPolicy,
};
use ephor_server::test_harness::{TestServer, TestServerOptions};
use ephor_server::webhooks::signing::{
    decode_signing_secret, hmac_sha256, verify_v1, HEADER_WEBHOOK_ID, HEADER_WEBHOOK_SIGNATURE,
    HEADER_WEBHOOK_TIMESTAMP, WEBHOOK_SECRET_PREFIX,
};
use ephor_server::webhooks::MAX_WEBHOOK_PAYLOAD_BYTES;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use reqwest::header::{AUTHORIZATION, COOKIE, ORIGIN, SET_COOKIE};
use reqwest::Client;
use rustls::ServerConfig as RustlsServerConfig;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

const ADMIN_EMAIL: &str = "admin@ephor.local";
const ADMIN_PASS: &str = "Admin-Webhook-Pass-63!";

struct AuthedSession {
    cookie: String,
    csrf: String,
}

#[derive(Debug, Clone)]
struct CapturedWebhook {
    path: String,
    webhook_id: String,
    webhook_timestamp: String,
    webhook_signature: String,
    raw_body: Vec<u8>,
}

impl CapturedWebhook {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.raw_body).expect("webhook body must be valid JSON")
    }

    fn assert_valid_standard_webhook_signature(&self, whsec_secret: &str) {
        assert!(
            self.webhook_id.starts_with("msg_"),
            "webhook-id must start with msg_: {}",
            self.webhook_id
        );
        let ts: i64 = self
            .webhook_timestamp
            .parse()
            .expect("webhook-timestamp must be Unix seconds");
        let delta = (Utc::now().timestamp() - ts).abs();
        assert!(delta < 60, "webhook-timestamp too skewed: delta={delta}s");
        assert!(
            self.webhook_signature.starts_with("v1,"),
            "webhook-signature must start with v1,: {}",
            self.webhook_signature
        );

        // Independent HMAC-SHA256 verification directly from the Standard Webhooks v1.0.0 spec:
        // signed_content = "{webhook-id}.{webhook-timestamp}.{raw_body}"
        let secret_bytes = decode_signing_secret(whsec_secret).expect("valid whsec secret");
        let mut signed = Vec::new();
        signed.extend_from_slice(self.webhook_id.as_bytes());
        signed.push(b'.');
        signed.extend_from_slice(self.webhook_timestamp.as_bytes());
        signed.push(b'.');
        signed.extend_from_slice(&self.raw_body);
        let expected_mac = hmac_sha256(&secret_bytes, &signed);
        let expected_header = format!("v1,{}", STANDARD.encode(expected_mac));
        assert_eq!(
            self.webhook_signature, expected_header,
            "Standard Webhooks v1.0.0 HMAC-SHA256 signature mismatch"
        );
        assert!(verify_v1(
            &secret_bytes,
            &self.webhook_id,
            ts,
            &self.raw_body,
            &self.webhook_signature
        ));
    }
}

#[derive(Clone)]
struct MockReceiverState {
    captured: Arc<Mutex<Vec<CapturedWebhook>>>,
    status_code: Arc<AtomicU16>,
    redirect_location: Arc<Mutex<Option<String>>>,
}

impl MockReceiverState {
    fn new(initial_status: u16) -> Self {
        Self {
            captured: Arc::new(Mutex::new(Vec::new())),
            status_code: Arc::new(AtomicU16::new(initial_status)),
            redirect_location: Arc::new(Mutex::new(None)),
        }
    }

    fn set_status(&self, code: u16) {
        self.status_code.store(code, Ordering::SeqCst);
    }

    fn set_redirect(&self, code: u16, location: String) {
        *self.redirect_location.lock().unwrap() = Some(location);
        self.status_code.store(code, Ordering::SeqCst);
    }

    fn captured(&self) -> Vec<CapturedWebhook> {
        self.captured.lock().unwrap().clone()
    }
}

async fn spawn_mock_receiver(
    state: MockReceiverState,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    async fn handle_hook(
        State(state): State<MockReceiverState>,
        Path(route): Path<String>,
        headers: HeaderMap,
        body: Bytes,
    ) -> impl IntoResponse {
        let header_str = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string()
        };

        state.captured.lock().unwrap().push(CapturedWebhook {
            path: format!("/{route}"),
            webhook_id: header_str(HEADER_WEBHOOK_ID),
            webhook_timestamp: header_str(HEADER_WEBHOOK_TIMESTAMP),
            webhook_signature: header_str(HEADER_WEBHOOK_SIGNATURE),
            raw_body: body.to_vec(),
        });

        let code = StatusCode::from_u16(state.status_code.load(Ordering::SeqCst))
            .unwrap_or(StatusCode::OK);
        let mut resp_headers = HeaderMap::new();
        if let Some(loc) = state.redirect_location.lock().unwrap().clone() {
            resp_headers.insert(reqwest::header::LOCATION, loc.parse().unwrap());
        }
        (code, resp_headers, "ok")
    }

    let router = Router::new()
        .route("/{route}", post(handle_hook))
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (addr, task)
}

#[derive(Debug)]
struct StaticDnsLookup {
    map: BTreeMap<String, Vec<IpAddr>>,
}

impl DnsLookup for StaticDnsLookup {
    fn lookup(
        &self,
        host: String,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send>> {
        let result = self
            .map
            .get(&host.to_ascii_lowercase())
            .cloned()
            .ok_or_else(|| format!("no mock DNS entry for {host}"));
        Box::pin(async move { result })
    }
}

fn loopback_test_ssrf_policy() -> SsrfPolicy {
    SsrfPolicy::new()
        .allow_loopback_for_tests()
        .allow_http(true)
        .allow_cidr("127.0.0.1/32")
        .expect("loopback CIDR")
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

async fn create_project(
    client: &Client,
    base: &str,
    admin: &AuthedSession,
    slug: &str,
    name: &str,
) -> Value {
    let resp = client
        .post(format!("{base}/api/v1/organizations/default/projects"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "slug": slug, "name": name }))
        .send()
        .await
        .expect("create project");
    assert_eq!(resp.status(), StatusCode::CREATED);
    resp.json().await.expect("project json")
}

async fn create_org_token(client: &Client, base: &str, admin: &AuthedSession) -> String {
    let resp = client
        .post(format!("{base}/api/v1/organizations/default/tokens"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "name": "ci-webhook-test-token" }))
        .send()
        .await
        .expect("create token");
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body: Value = resp.json().await.unwrap();
    body["raw_token"].as_str().unwrap().to_string()
}

fn make_finding(
    pillar: Pillar,
    rule_id: &str,
    title: &str,
    severity: Severity,
    file: &str,
    line: u32,
    snippet: Option<&str>,
) -> Finding {
    Finding {
        pillar,
        rule_id: rule_id.to_string(),
        title: title.to_string(),
        message: format!("Detailed diagnostic for {rule_id}"),
        severity,
        location: Location {
            file: file.to_string(),
            start_line: line,
            end_line: Some(line),
            start_column: Some(1),
            end_column: Some(20),
        },
        snippet: snippet.map(str::to_string),
        remediation: Some(Remediation {
            summary: "Fix finding".to_string(),
            fixed_version: None,
            reference_url: None,
        }),
        engine: "ephor-test".to_string(),
        fingerprint: String::new(),
        metadata: BTreeMap::new(),
    }
}

async fn upload_scan_and_wait(
    client: &Client,
    base: &str,
    token: &str,
    project_slug: &str,
    commit_sha: &str,
    report: &ScanReport,
) -> Value {
    let resp = client
        .post(format!(
            "{base}/api/v1/projects/default/{project_slug}/scans"
        ))
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .json(&json!({
            "context": {
                "ref_name": "main",
                "commit_sha": commit_sha,
                "mode": "full",
                "format": "ephor_json",
            },
            "report": report,
        }))
        .send()
        .await
        .expect("upload scan");
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let accepted: Value = resp.json().await.unwrap();
    let scan_id = accepted["scan_run_id"].as_str().unwrap().to_string();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let status_resp = client
            .get(format!("{base}/api/v1/scans/{scan_id}"))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .send()
            .await
            .expect("poll scan");
        assert_eq!(status_resp.status(), StatusCode::OK);
        let run: Value = status_resp.json().await.unwrap();
        if run["status"] == "completed" {
            return run;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for scan_run {scan_id} to complete: {run}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn admin_crud_rbac_aead_encryption_and_signed_test_delivery() {
    let receiver_state = MockReceiverState::new(200);
    let (receiver_addr, receiver_task) = spawn_mock_receiver(receiver_state.clone()).await;

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        outbound_ssrf_policy: loopback_test_ssrf_policy(),
        ..TestServerOptions::default()
    })
    .await
    else {
        receiver_task.abort();
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;

    // Non-admin roles (SecurityLead, Developer, Viewer) must be denied (403).
    create_user(
        &client,
        base,
        &admin,
        "lead@ephor.local",
        "Sec Lead",
        "Lead-Pass-63!",
        "security_lead",
    )
    .await;
    let lead = login_as(&client, base, "lead@ephor.local", "Lead-Pass-63!").await;

    let forbidden_list = client
        .get(format!("{base}/api/v1/organizations/default/webhooks"))
        .header(COOKIE, &lead.cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden_list.status(), StatusCode::FORBIDDEN);

    let target_url = format!("http://{receiver_addr}/siem");
    let create_resp = client
        .post(format!("{base}/api/v1/organizations/default/webhooks"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "SIEM Primary",
            "target_url": target_url,
            "subscribed_events": ["scan.completed", "alert.opened"],
            "min_severity": "high",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created: Value = create_resp.json().await.unwrap();
    let webhook_id = created["webhook"]["id"].as_str().unwrap().to_string();
    let secret_v1 = created["signing_secret"].as_str().unwrap().to_string();
    assert!(secret_v1.starts_with(WEBHOOK_SECRET_PREFIX));

    // Confirm secret is encrypted AEAD in PostgreSQL and NEVER appears in ciphertext or GET responses.
    let raw_cipher: Vec<u8> = sqlx::query_scalar(
        "SELECT es.ciphertext
         FROM outbound_webhooks w
         JOIN encrypted_secrets es ON es.id = w.signing_secret_id
         WHERE w.id = $1",
    )
    .bind(Uuid::parse_str(&webhook_id).unwrap())
    .fetch_one(server.pool())
    .await
    .unwrap();
    assert!(
        !raw_cipher
            .windows(secret_v1.len())
            .any(|w| w == secret_v1.as_bytes()),
        "signing secret must be encrypted AEAD at rest"
    );

    let list_resp = client
        .get(format!("{base}/api/v1/organizations/default/webhooks"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_text = list_resp.text().await.unwrap();
    assert!(
        !list_text.contains(&secret_v1),
        "GET /webhooks must never expose signing_secret"
    );

    // Trigger POST .../test and verify exact Standard Webhooks v1.0.0 HMAC-SHA256 signature on receiver.
    let test_resp = client
        .post(format!(
            "{base}/api/v1/organizations/default/webhooks/{webhook_id}/test"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(test_resp.status(), StatusCode::OK);
    let delivery: Value = test_resp.json().await.unwrap();
    assert_eq!(delivery["status"], "delivered");
    assert_eq!(delivery["last_http_status"], 200);
    assert_eq!(delivery["event_type"], "webhook.test");
    let last_test_attempt: Option<chrono::DateTime<Utc>> =
        sqlx::query_scalar("SELECT last_attempt_at FROM webhook_deliveries WHERE id = $1")
            .bind(delivery["id"].as_str().expect("test delivery ID"))
            .fetch_one(server.pool())
            .await
            .expect("query test delivery attempt timestamp");
    assert!(last_test_attempt.is_some());

    let captured = receiver_state.captured();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].webhook_id, delivery["id"].as_str().unwrap());
    captured[0].assert_valid_standard_webhook_signature(&secret_v1);
    assert_eq!(captured[0].json()["type"], "webhook.test");

    // Rotate signing secret via PUT and confirm subsequent test delivery signs with the NEW secret.
    let update_resp = client
        .put(format!(
            "{base}/api/v1/organizations/default/webhooks/{webhook_id}"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "SIEM Rotated",
            "target_url": target_url,
            "subscribed_events": ["scan.completed", "alert.opened", "alert.triaged"],
            "min_severity": "medium",
            "enabled": true,
            "rotate_secret": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(update_resp.status(), StatusCode::OK);
    let updated: Value = update_resp.json().await.unwrap();
    let secret_v2 = updated["signing_secret"].as_str().unwrap().to_string();
    assert_ne!(secret_v1, secret_v2);

    let test2 = client
        .post(format!(
            "{base}/api/v1/organizations/default/webhooks/{webhook_id}/test"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(test2.status(), StatusCode::OK);
    let captured2 = receiver_state.captured();
    assert_eq!(captured2.len(), 2);
    captured2[1].assert_valid_standard_webhook_signature(&secret_v2);
    assert!(!verify_v1(
        &decode_signing_secret(&secret_v1).unwrap(),
        &captured2[1].webhook_id,
        captured2[1].webhook_timestamp.parse().unwrap(),
        &captured2[1].raw_body,
        &captured2[1].webhook_signature,
    ));

    // Delete webhook and confirm encrypted secret is also removed + AuditLog has zero raw secrets.
    let del_resp = client
        .delete(format!(
            "{base}/api/v1/organizations/default/webhooks/{webhook_id}"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);

    let remaining_secrets: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM encrypted_secrets")
        .fetch_one(server.pool())
        .await
        .unwrap();
    assert_eq!(remaining_secrets, 0);

    let audit_resp = client
        .get(format!("{base}/api/v1/organizations/default/audit-logs"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .unwrap();
    let audit_text = audit_resp.text().await.unwrap();
    assert!(audit_text.contains("webhook.created"));
    assert!(audit_text.contains("webhook.tested"));
    assert!(audit_text.contains("webhook.updated"));
    assert!(audit_text.contains("webhook.deleted"));
    assert!(!audit_text.contains(&secret_v1));
    assert!(!audit_text.contains(&secret_v2));

    receiver_task.abort();
    server.shutdown().await;
}

#[tokio::test]
async fn redirect_3xx_to_internal_loopback_is_never_followed_and_fails_delivery() {
    let internal_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&internal_hits);
    let internal_router = Router::new().route(
        "/internal-secret",
        post(move || {
            let hits = Arc::clone(&hits_clone);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                (StatusCode::OK, "pwned")
            }
        })
        .get({
            let hits = Arc::clone(&internal_hits);
            move || {
                let hits = Arc::clone(&hits);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, "pwned")
                }
            }
        }),
    );
    let internal_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let internal_addr = internal_listener.local_addr().unwrap();
    let internal_task = tokio::spawn(async move {
        let _ = axum::serve(internal_listener, internal_router).await;
    });

    let redirector_state = MockReceiverState::new(302);
    redirector_state.set_redirect(302, format!("http://{internal_addr}/internal-secret"));
    let (redirector_addr, redirector_task) = spawn_mock_receiver(redirector_state.clone()).await;

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        outbound_ssrf_policy: loopback_test_ssrf_policy(),
        ..TestServerOptions::default()
    })
    .await
    else {
        internal_task.abort();
        redirector_task.abort();
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;

    let created: Value = client
        .post(format!("{base}/api/v1/organizations/default/webhooks"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "Malicious Redirector",
            "target_url": format!("http://{redirector_addr}/bounce"),
            "subscribed_events": ["scan.completed"],
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let webhook_id = created["webhook"]["id"].as_str().unwrap();

    let test_resp = client
        .post(format!(
            "{base}/api/v1/organizations/default/webhooks/{webhook_id}/test"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(test_resp.status(), StatusCode::OK);
    let delivery: Value = test_resp.json().await.unwrap();
    assert_eq!(delivery["status"], "dead_letter");
    assert_eq!(delivery["last_http_status"], 302);
    assert!(
        delivery["last_error"]
            .as_str()
            .unwrap()
            .to_ascii_lowercase()
            .contains("redirect"),
        "expected redirect rejection error, got: {delivery}"
    );
    assert_eq!(redirector_state.captured().len(), 1);
    assert_eq!(
        internal_hits.load(Ordering::SeqCst),
        0,
        "3xx redirect target MUST NEVER receive a request"
    );

    internal_task.abort();
    redirector_task.abort();
    server.shutdown().await;
}

#[tokio::test]
async fn ssrf_guard_blocks_imds_and_rfc1918_at_registration_and_dns_rebinding_delivery() {
    let mut dns_entries = BTreeMap::new();
    dns_entries.insert(
        "imds-rebind.example.test".to_string(),
        vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
    );
    dns_entries.insert(
        "rfc1918-rebind.example.test".to_string(),
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))],
    );
    let dns = Arc::new(StaticDnsLookup { map: dns_entries });

    let strict_client = OutboundHttpClient::with_dns_lookup(
        OutboundHttpConfig::with_ssrf_policy(SsrfPolicy::new())
            .with_proxy(ProxyMode::Disabled)
            .with_redirect_mode(RedirectMode::None),
        dns,
    )
    .expect("strict SSRF client");

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        outbound_ssrf_policy: SsrfPolicy::new(),
        webhook_http_client: Some(strict_client),
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;

    // 1. Direct IMDS, loopback, and disallowed RFC 1918 URLs must be rejected at registration (400).
    for blocked_url in [
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/webhook",
        "https://172.16.0.10/webhook",
        "https://192.168.1.10/webhook",
        "https://127.0.0.1/webhook",
        "https://[::1]/webhook",
        "https://metadata.google.internal/computeMetadata/v1/",
    ] {
        let resp = client
            .post(format!("{base}/api/v1/organizations/default/webhooks"))
            .header(COOKIE, &admin.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &admin.csrf)
            .json(&json!({
                "name": "Blocked Target",
                "target_url": blocked_url,
                "subscribed_events": ["scan.completed"],
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "SSRF target {blocked_url} must be rejected on create"
        );
    }

    // 2. Hostnames resolving to IMDS (169.254.169.254) or disallowed RFC 1918 (10.0.0.5) via DNS
    //    must be blocked at delivery time by SsrfPinnedResolver.
    for rebind_host in ["imds-rebind.example.test", "rfc1918-rebind.example.test"] {
        let created: Value = client
            .post(format!("{base}/api/v1/organizations/default/webhooks"))
            .header(COOKIE, &admin.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &admin.csrf)
            .json(&json!({
                "name": format!("Rebind {rebind_host}"),
                "target_url": format!("https://{rebind_host}/hook"),
                "subscribed_events": ["scan.completed"],
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let webhook_id = created["webhook"]["id"].as_str().unwrap();

        let delivery: Value = client
            .post(format!(
                "{base}/api/v1/organizations/default/webhooks/{webhook_id}/test"
            ))
            .header(COOKIE, &admin.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &admin.csrf)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        assert_eq!(delivery["status"], "dead_letter");
        assert!(delivery["last_http_status"].is_null());
        let err = delivery["last_error"].as_str().unwrap();
        assert!(
            err.contains("SSRF"),
            "expected SSRF block message for {rebind_host}, got: {err}"
        );
    }

    server.shutdown().await;
}

#[tokio::test]
async fn exponential_backoff_retries_to_dead_letter_and_manual_replay_succeeds() {
    let receiver_state = MockReceiverState::new(503);
    let (receiver_addr, receiver_task) = spawn_mock_receiver(receiver_state.clone()).await;

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        outbound_ssrf_policy: loopback_test_ssrf_policy(),
        run_worker: true,
        webhook_max_attempts: 3,
        ..TestServerOptions::default()
    })
    .await
    else {
        receiver_task.abort();
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;
    let _proj = create_project(&client, base, &admin, "dlq-app", "DLQ App").await;
    let token = create_org_token(&client, base, &admin).await;

    let created: Value = client
        .post(format!("{base}/api/v1/organizations/default/webhooks"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "Flaky Receiver",
            "target_url": format!("http://{receiver_addr}/dlq"),
            "subscribed_events": ["scan.completed"],
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let webhook_id = created["webhook"]["id"].as_str().unwrap().to_string();
    let secret = created["signing_secret"].as_str().unwrap().to_string();

    // Trigger a clean scan -> enqueues scan.completed delivery.
    let report = ScanReport {
        schema_version: ScanReport::CURRENT_SCHEMA_VERSION,
        target: ".".to_string(),
        findings: vec![],
        suppressed: vec![],
        outcomes: vec![EngineOutcome {
            engine: "ephor-test".to_string(),
            pillar: Pillar::Sast,
            status: EngineStatus::Succeeded,
            findings_count: 0,
            duration_ms: 5,
        }],
        warnings: vec![],
        dependency_graphs: None,
        summary: ScanSummary::default(),
    };
    upload_scan_and_wait(&client, base, &token, "dlq-app", "1111aaaa", &report).await;

    // Wait for all 3 exponential-backoff retries to exhaust and move delivery into dead_letter.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let dead_delivery_id = loop {
        let dlq_list: Value = client
            .get(format!(
                "{base}/api/v1/organizations/default/webhooks/{webhook_id}/deliveries?status=dead_letter"
            ))
            .header(COOKIE, &admin.cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if dlq_list["dead_letter_count"].as_i64() == Some(1) {
            let item = &dlq_list["items"][0];
            assert_eq!(item["attempt_count"], 3);
            assert_eq!(item["max_attempts"], 3);
            assert_eq!(item["last_http_status"], 503);
            break item["id"].as_str().unwrap().to_string();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for delivery to enter dead_letter: {dlq_list}"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    };
    assert_eq!(receiver_state.captured().len(), 3);
    let dead_letter_attempt: chrono::DateTime<Utc> =
        sqlx::query_scalar("SELECT last_attempt_at FROM webhook_deliveries WHERE id = $1")
            .bind(&dead_delivery_id)
            .fetch_one(server.pool())
            .await
            .expect("query dead-letter attempt timestamp");
    assert!(dead_letter_attempt <= Utc::now());

    // Recover the receiver (200 OK) and trigger manual Admin replay via API.
    receiver_state.set_status(200);
    let replay_resp = client
        .post(format!(
            "{base}/api/v1/organizations/default/webhooks/{webhook_id}/deliveries/{dead_delivery_id}/replay"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::ACCEPTED);

    // Wait for worker to deliver the replayed message cleanly.
    let replay_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let list: Value = client
            .get(format!(
                "{base}/api/v1/organizations/default/webhooks/{webhook_id}/deliveries"
            ))
            .header(COOKIE, &admin.cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if list["delivered_count"].as_i64() == Some(1) {
            let item = &list["items"][0];
            assert_eq!(item["id"], dead_delivery_id);
            assert_eq!(item["status"], "delivered");
            assert_eq!(item["attempt_count"], 4);
            assert_eq!(item["last_http_status"], 200);
            assert!(item["delivered_at"].is_string());
            let replayed_attempt: chrono::DateTime<Utc> =
                sqlx::query_scalar("SELECT last_attempt_at FROM webhook_deliveries WHERE id = $1")
                    .bind(&dead_delivery_id)
                    .fetch_one(server.pool())
                    .await
                    .expect("query replayed delivery attempt timestamp");
            assert!(replayed_attempt > dead_letter_attempt);
            break;
        }
        assert!(
            tokio::time::Instant::now() < replay_deadline,
            "timed out waiting for replayed delivery to succeed: {list}"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    let all_attempts = receiver_state.captured();
    assert_eq!(all_attempts.len(), 4);
    for attempt in &all_attempts {
        assert_eq!(attempt.webhook_id, dead_delivery_id);
        attempt.assert_valid_standard_webhook_signature(&secret);
    }

    // AuditLog must record manual replay.
    let audit: Value = client
        .get(format!(
            "{base}/api/v1/organizations/default/audit-logs?action=webhook.delivery.replayed"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(audit["total"].as_i64(), Some(1));

    receiver_task.abort();
    server.shutdown().await;
}

#[tokio::test]
async fn scan_and_triage_events_enforce_20kib_limit_zero_snippets_secrets_and_min_severity() {
    let receiver_state = MockReceiverState::new(200);
    let (receiver_addr, receiver_task) = spawn_mock_receiver(receiver_state.clone()).await;

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        public_base_url: Some("https://ephor.example.internal".to_string()),
        outbound_ssrf_policy: loopback_test_ssrf_policy(),
        run_worker: true,
        ..TestServerOptions::default()
    })
    .await
    else {
        receiver_task.abort();
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;
    let _proj = create_project(&client, base, &admin, "payments", "Payments Service").await;
    let token = create_org_token(&client, base, &admin).await;

    // Webhook A: all 5 events, min_severity = high for alert.opened.
    let wh_a: Value = client
        .post(format!("{base}/api/v1/organizations/default/webhooks"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "All AppSec Events",
            "target_url": format!("http://{receiver_addr}/all"),
            "subscribed_events": [
                "scan.completed",
                "quality_gate.failed",
                "alert.opened",
                "alert.triaged",
                "suppression.added"
            ],
            "min_severity": "high",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let secret_a = wh_a["signing_secret"].as_str().unwrap().to_string();

    // Webhook B: alert.opened ONLY with min_severity = critical.
    let wh_b: Value = client
        .post(format!("{base}/api/v1/organizations/default/webhooks"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "Critical Alerts Only",
            "target_url": format!("http://{receiver_addr}/critical-only"),
            "subscribed_events": ["alert.opened"],
            "min_severity": "critical",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let secret_b = wh_b["signing_secret"].as_str().unwrap().to_string();

    // 1. Scan with ONLY a low severity finding: scan.completed fires on A, NO alert.opened on A or B.
    let low_snippet = "let debug_only_secret_line = \"RAW_SNIPPET_MARKER_LOW\";";
    let low_report = ScanReport {
        schema_version: ScanReport::CURRENT_SCHEMA_VERSION,
        target: ".".to_string(),
        findings: vec![make_finding(
            Pillar::Sast,
            "sast.low.info-leak",
            "Minor debug statement",
            Severity::Low,
            "src/debug.rs",
            12,
            Some(low_snippet),
        )],
        suppressed: vec![],
        outcomes: vec![EngineOutcome {
            engine: "ephor-sast".to_string(),
            pillar: Pillar::Sast,
            status: EngineStatus::Succeeded,
            findings_count: 1,
            duration_ms: 8,
        }],
        warnings: vec![],
        dependency_graphs: None,
        summary: ScanSummary::default(),
    };
    upload_scan_and_wait(&client, base, &token, "payments", "aaaa0001", &low_report).await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if !receiver_state.captured().is_empty() {
            tokio::time::sleep(Duration::from_millis(120)).await;
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let after_low = receiver_state.captured();
    assert_eq!(
        after_low.len(),
        1,
        "only scan.completed should fire for low-only scan when min_severity=high/critical"
    );
    assert_eq!(after_low[0].path, "/all");
    assert_eq!(after_low[0].json()["type"], "scan.completed");

    // 2. Huge scan with 220 findings (mix of critical secrets, high SAST, low SAST, and inline suppression)
    //    proving < 20 KiB enforcement, zero snippets/raw secrets, min_severity filtering, and all scan events.
    let fake_aws_key = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
    let forbidden_snippet_marker = "SUPER_SECRET_SOURCE_SNIPPET_NEVER_EXPORT";
    let mut big_findings = Vec::with_capacity(220);
    big_findings.push(make_finding(
        Pillar::Secrets,
        "secrets.aws.access-key",
        &format!("Exposed AWS key {fake_aws_key}"),
        Severity::Critical,
        "config/aws.env",
        3,
        Some(&format!(
            "AWS_ACCESS_KEY_ID={fake_aws_key} # {forbidden_snippet_marker}"
        )),
    ));
    for i in 0..219u32 {
        let sev = if i % 10 == 0 {
            Severity::Critical
        } else {
            Severity::High
        };
        big_findings.push(make_finding(
            Pillar::Sast,
            &format!("sast.sql.injection.{i}"),
            &format!("Potential SQL injection in payment handler module {i}"),
            sev,
            &format!("services/payments/handlers/route_{i}.rs"),
            i + 10,
            Some(&format!(
                "query(&format!(\"SELECT * FROM t WHERE x = '{{}}'\", input)) // {forbidden_snippet_marker}_{i}"
            )),
        ));
    }

    let suppressed_finding = SuppressedFinding {
        finding: make_finding(
            Pillar::Sast,
            "sast.hardcoded-path",
            "Expected static fixture path",
            Severity::Medium,
            "src/fixtures.rs",
            42,
            Some(&format!(
                "const FIXTURE: &str = \"{forbidden_snippet_marker}\";"
            )),
        ),
        source: SuppressionSource::Inline,
        reason: "Reviewed fixture constant".to_string(),
    };

    let big_report = ScanReport {
        schema_version: ScanReport::CURRENT_SCHEMA_VERSION,
        target: ".".to_string(),
        findings: big_findings,
        suppressed: vec![suppressed_finding],
        outcomes: vec![
            EngineOutcome {
                engine: "ephor-sast".to_string(),
                pillar: Pillar::Sast,
                status: EngineStatus::Succeeded,
                findings_count: 219,
                duration_ms: 40,
            },
            EngineOutcome {
                engine: "ephor-secrets".to_string(),
                pillar: Pillar::Secrets,
                status: EngineStatus::Succeeded,
                findings_count: 1,
                duration_ms: 15,
            },
        ],
        warnings: vec![],
        dependency_graphs: None,
        summary: ScanSummary::default(),
    };
    upload_scan_and_wait(&client, base, &token, "payments", "bbbb0002", &big_report).await;

    // Expect 1 (from scan 1) + 4 (Webhook A: scan.completed, quality_gate.failed, alert.opened, suppression.added)
    //        + 1 (Webhook B: alert.opened critical-only) = 6 deliveries total.
    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(12);
    loop {
        if receiver_state.captured().len() >= 6 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline2,
            "timed out waiting for scan 2 webhooks; received {}",
            receiver_state.captured().len()
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    let captured_after_big = receiver_state.captured();
    assert_eq!(captured_after_big.len(), 6);

    let mut seen_a_types = Vec::new();
    let mut saw_b_critical = false;
    for msg in &captured_after_big {
        assert!(
            msg.raw_body.len() < MAX_WEBHOOK_PAYLOAD_BYTES,
            "every webhook payload MUST be strictly < 20 KiB; got {} bytes for {}",
            msg.raw_body.len(),
            msg.path
        );
        let body_str = std::str::from_utf8(&msg.raw_body).unwrap();
        assert!(
            !body_str.contains(&fake_aws_key),
            "raw secret MUST NEVER appear in webhook payload"
        );
        assert!(
            !body_str.contains(forbidden_snippet_marker)
                && !body_str.contains("RAW_SNIPPET_MARKER_LOW"),
            "raw code snippet MUST NEVER appear in webhook payload"
        );
        assert!(
            !body_str.contains("\"snippet\""),
            "snippet field MUST NEVER exist in webhook payload"
        );

        let parsed = msg.json();
        if msg.path == "/all" {
            msg.assert_valid_standard_webhook_signature(&secret_a);
            seen_a_types.push(parsed["type"].as_str().unwrap().to_string());
            let deep_link = url::Url::parse(parsed["data"]["scan"]["deep_link"].as_str().unwrap())
                .expect("valid webhook deep link");
            assert_eq!(deep_link.host_str(), Some("ephor.example.internal"));
            assert!(deep_link
                .query_pairs()
                .any(|(key, value)| key == "ref" && value == "refs/heads/main"));
        } else if msg.path == "/critical-only" {
            msg.assert_valid_standard_webhook_signature(&secret_b);
            assert_eq!(parsed["type"], "alert.opened");
            let alerts = parsed["data"]["alerts"].as_array().unwrap();
            assert_ne!(alerts.len(), 0);
            for alert in alerts {
                assert_eq!(
                    alert["severity"], "critical",
                    "min_severity=critical webhook must only receive critical alerts"
                );
            }
            saw_b_critical = true;
        }
    }

    assert!(saw_b_critical);
    for expected_ev in [
        "scan.completed",
        "quality_gate.failed",
        "alert.opened",
        "suppression.added",
    ] {
        assert!(
            seen_a_types.iter().any(|t| t == expected_ev),
            "expected Webhook A to receive {expected_ev}; got {seen_a_types:?}"
        );
    }

    // 3. Triage an alert and verify alert.triaged fires automatically to Webhook A.
    let alerts_page: Value = client
        .get(format!(
            "{base}/api/v1/projects/default/payments/alerts?limit=1"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let alert_id = alerts_page["items"][0]["id"].as_str().unwrap();

    let triage_resp = client
        .post(format!("{base}/api/v1/alerts/{alert_id}/triage"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "decision": "false_positive",
            "reason": "Verified test fixture in isolated sandbox",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(triage_resp.status(), StatusCode::OK);

    let deadline3 = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if receiver_state.captured().len() >= 7 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline3);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let final_msgs = receiver_state.captured();
    let triaged = final_msgs.last().unwrap();
    assert_eq!(triaged.path, "/all");
    triaged.assert_valid_standard_webhook_signature(&secret_a);
    let triaged_json = triaged.json();
    assert_eq!(triaged_json["type"], "alert.triaged");
    assert_eq!(triaged_json["data"]["alert"]["id"], alert_id);
    assert_eq!(triaged_json["data"]["triage"]["decision"], "false_positive");
    assert_eq!(triaged_json["data"]["triage"]["actor"], ADMIN_EMAIL);
    assert!(triaged_json["data"]["alert"]["deep_link"]
        .as_str()
        .unwrap()
        .starts_with("https://ephor.example.internal/"));

    receiver_task.abort();
    server.shutdown().await;
}

#[tokio::test]
async fn custom_ca_pem_tls_webhook_delivery_succeeds_for_air_gapped_pki() {
    ephor_server::net::ensure_rustls_crypto_provider();

    // Generate ephemeral private CA + server cert for `webhook.corp.test`.
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.distinguished_name.push(
        rcgen::DnType::CommonName,
        "ephor Private Webhook Test Root CA",
    );
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem().into_bytes();

    let mut leaf_params = CertificateParams::new(vec!["webhook.corp.test".to_string()]).unwrap();
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "webhook.corp.test");
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_cfg = RustlsServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf_cert.der().clone(), ca_cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = listener.local_addr().unwrap();
    let received_raw = Arc::new(Mutex::new(String::new()));
    let received_clone = Arc::clone(&received_raw);
    let tls_task = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            if let Ok(mut tls_stream) = acceptor.accept(stream).await {
                let mut acc = Vec::new();
                let mut buf = [0u8; 4096];
                while let Ok(n) = tls_stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    acc.extend_from_slice(&buf[..n]);
                    if let Some(pos) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers_str = String::from_utf8_lossy(&acc[..pos]);
                        let content_len: usize = headers_str
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if acc.len() >= pos + 4 + content_len {
                            break;
                        }
                    }
                }
                *received_clone.lock().unwrap() = String::from_utf8_lossy(&acc).to_string();
                let _ = tls_stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = tls_stream.shutdown().await;
            }
        }
    });

    let mut dns_entries = BTreeMap::new();
    dns_entries.insert(
        "webhook.corp.test".to_string(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    let policy = SsrfPolicy::new()
        .allow_loopback_for_tests()
        .allow_host("webhook.corp.test")
        .unwrap();
    let custom_ca_client = OutboundHttpClient::with_dns_lookup(
        OutboundHttpConfig::with_ssrf_policy(policy.clone())
            .with_extra_ca_cert_pem(ca_pem.clone())
            .with_proxy(ProxyMode::Disabled)
            .with_redirect_mode(RedirectMode::None),
        Arc::new(StaticDnsLookup { map: dns_entries }),
    )
    .expect("custom CA client");

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        outbound_ssrf_policy: policy,
        outbound_ca_certs_pem: vec![ca_pem],
        webhook_http_client: Some(custom_ca_client),
        ..TestServerOptions::default()
    })
    .await
    else {
        tls_task.abort();
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;

    let created: Value = client
        .post(format!("{base}/api/v1/organizations/default/webhooks"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "Air-Gapped Internal SIEM",
            "target_url": format!("https://webhook.corp.test:{}/hook", tls_addr.port()),
            "subscribed_events": ["scan.completed"],
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let webhook_id = created["webhook"]["id"].as_str().unwrap();

    let delivery: Value = client
        .post(format!(
            "{base}/api/v1/organizations/default/webhooks/{webhook_id}/test"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(delivery["status"], "delivered");
    assert_eq!(delivery["last_http_status"], 200);
    let raw_req = received_raw.lock().unwrap().clone();
    assert!(raw_req
        .to_ascii_lowercase()
        .contains("webhook-signature: v1,"));

    let _ = tls_task.await;
    server.shutdown().await;
}
