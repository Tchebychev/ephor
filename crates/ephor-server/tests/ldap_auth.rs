use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use ephor_server::crypto::KeyRing;
use ephor_server::test_harness::{TestServer, TestServerOptions};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use reqwest::header::{COOKIE, ORIGIN, SET_COOKIE};
use reqwest::StatusCode;
use rustls::ServerConfig as RustlsServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

const ADMIN_EMAIL: &str = "admin@ephor.local";
const ADMIN_PASS: &str = "Correct-Horse-Battery-42!";

struct AuthedClient {
    http: reqwest::Client,
    base_url: String,
    cookie: String,
    csrf_token: String,
}

impl AuthedClient {
    async fn login_local(base_url: &str, email: &str, password: &str) -> Self {
        let http = reqwest::Client::new();
        let resp = http
            .post(format!("{base_url}/api/v1/auth/login"))
            .json(&json!({ "email": email, "password": password }))
            .send()
            .await
            .expect("POST /api/v1/auth/login must send");
        assert_eq!(resp.status(), StatusCode::OK);
        let cookie = resp
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|v| v.starts_with("ephor_session="))
            .expect("Set-Cookie header must contain ephor_session")
            .split(';')
            .next()
            .expect("cookie pair")
            .to_string();
        let body: Value = resp.json().await.expect("login JSON");
        let csrf_token = body["csrf_token"].as_str().expect("csrf_token").to_string();
        Self {
            http,
            base_url: base_url.to_string(),
            cookie,
            csrf_token,
        }
    }

    fn post(&self, path: &str) -> reqwest::RequestBuilder {
        self.http
            .post(format!("{}{path}", self.base_url))
            .header(COOKIE, &self.cookie)
            .header(ORIGIN, &self.base_url)
            .header("x-csrf-token", &self.csrf_token)
    }

    fn put(&self, path: &str) -> reqwest::RequestBuilder {
        self.http
            .put(format!("{}{path}", self.base_url))
            .header(COOKIE, &self.cookie)
            .header(ORIGIN, &self.base_url)
            .header("x-csrf-token", &self.csrf_token)
    }

    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.http
            .get(format!("{}{path}", self.base_url))
            .header(COOKIE, &self.cookie)
    }

    fn delete(&self, path: &str) -> reqwest::RequestBuilder {
        self.http
            .delete(format!("{}{path}", self.base_url))
            .header(COOKIE, &self.cookie)
            .header(ORIGIN, &self.base_url)
            .header("x-csrf-token", &self.csrf_token)
    }
}

fn test_keyring() -> KeyRing {
    KeyRing::from_raw_key("v1", [0x5Au8; 32]).expect("valid test keyring")
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn plaintext_ldap_without_starttls_is_rejected_and_admin_crud_encrypts_bind_password() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let admin = AuthedClient::login_local(server.base_url(), ADMIN_EMAIL, ADMIN_PASS).await;
    let svc_bind_secret = format!("{}-{}", "svc-bind-pass", "998877");

    // 1. Plaintext ldap:// with default tls_mode ("ldaps") MUST be rejected with 400 Bad Request.
    let reject_default = admin
        .post("/api/v1/organizations/default/auth/ldap")
        .json(&json!({
            "slug": "plaintext-corp",
            "display_name": "Plaintext Corp",
            "url": "ldap://ldap.corp.local:389",
            "bind_dn": "cn=svc,dc=corp,dc=local",
            "bind_password": svc_bind_secret,
            "user_base_dn": "ou=users,dc=corp,dc=local",
        }))
        .send()
        .await
        .expect("POST plaintext ldap");
    assert_eq!(
        reject_default.status(),
        StatusCode::BAD_REQUEST,
        "plaintext ldap:// without StartTLS must be rejected by default"
    );

    // Mismatched ldaps:// with starttls must also be rejected.
    let reject_mismatch = admin
        .post("/api/v1/organizations/default/auth/ldap")
        .json(&json!({
            "slug": "mismatch-corp",
            "display_name": "Mismatch Corp",
            "url": "ldaps://ldap.corp.local:636",
            "tls_mode": "starttls",
            "bind_dn": "cn=svc,dc=corp,dc=local",
            "bind_password": svc_bind_secret,
            "user_base_dn": "ou=users,dc=corp,dc=local",
        }))
        .send()
        .await
        .expect("POST mismatched starttls");
    assert_eq!(reject_mismatch.status(), StatusCode::BAD_REQUEST);

    // Explicit tls_mode = "insecure_dev_only" opts in to plaintext ldap:// (then deleted immediately).
    let dev_opt_in = admin
        .post("/api/v1/organizations/default/auth/ldap")
        .json(&json!({
            "slug": "dev-plaintext",
            "display_name": "Dev Plaintext",
            "url": "ldap://ldap.dev.local:389",
            "tls_mode": "insecure_dev_only",
            "bind_dn": "cn=svc,dc=dev,dc=local",
            "bind_password": svc_bind_secret,
            "user_base_dn": "ou=users,dc=dev,dc=local",
            "enabled": false,
        }))
        .send()
        .await
        .expect("POST insecure_dev_only");
    assert_eq!(dev_opt_in.status(), StatusCode::CREATED);
    let dev_id = dev_opt_in.json::<Value>().await.expect("dev json")["id"]
        .as_str()
        .expect("dev id")
        .to_string();
    assert_eq!(
        admin
            .delete(&format!("/api/v1/organizations/default/auth/ldap/{dev_id}"))
            .send()
            .await
            .expect("delete dev provider")
            .status(),
        StatusCode::NO_CONTENT
    );

    // OpenAPI 3.1 document exposes all LDAP admin and login endpoints.
    let openapi_doc: Value = reqwest::Client::new()
        .get(format!("{}/api/v1/openapi.json", server.base_url()))
        .send()
        .await
        .expect("GET openapi.json")
        .json()
        .await
        .expect("openapi json");
    assert!(openapi_doc
        .pointer("/paths/~1api~1v1~1organizations~1{org}~1auth~1ldap/post")
        .is_some());
    assert!(openapi_doc
        .pointer("/paths/~1api~1v1~1organizations~1{org}~1auth~1ldap~1{id}~1test/post")
        .is_some());
    assert!(openapi_doc
        .pointer("/paths/~1api~1v1~1auth~1ldap~1providers/get")
        .is_some());
    assert!(openapi_doc
        .pointer("/paths/~1api~1v1~1auth~1ldap~1{slug}~1login/post")
        .is_some());

    // 2. Non-Admin (Viewer) must be rejected with 403 Forbidden.
    let viewer_pass = "Viewer-Pass-42!";
    let create_viewer = admin
        .post("/api/v1/organizations/default/users")
        .json(&json!({
            "email": "viewer@ephor.local",
            "display_name": "Org Viewer",
            "password": viewer_pass,
            "role": "viewer",
        }))
        .send()
        .await
        .expect("create viewer");
    assert_eq!(create_viewer.status(), StatusCode::CREATED);
    let viewer =
        AuthedClient::login_local(server.base_url(), "viewer@ephor.local", viewer_pass).await;

    let viewer_list = viewer
        .get("/api/v1/organizations/default/auth/ldap")
        .send()
        .await
        .expect("viewer list ldap");
    assert_eq!(viewer_list.status(), StatusCode::FORBIDDEN);

    // 3. Auth modes initially show ldap_enabled = false.
    let modes_before: Value = reqwest::Client::new()
        .get(format!("{}/api/v1/auth/modes", server.base_url()))
        .send()
        .await
        .expect("GET /auth/modes")
        .json()
        .await
        .expect("modes json");
    assert_eq!(modes_before["ldap_enabled"], json!(false));

    // 4. Valid LDAPS provider creation succeeds (201), encrypts bind_password in encrypted_secrets,
    //    and never leaks bind_password in API response or AuditLog.
    let created_resp = admin
        .post("/api/v1/organizations/default/auth/ldap")
        .json(&json!({
            "slug": "corp-ad",
            "display_name": "Corp Active Directory",
            "url": "ldaps://ad.corp.local:636",
            "tls_mode": "ldaps",
            "bind_dn": "cn=ephor-svc,ou=service,dc=corp,dc=local",
            "bind_password": svc_bind_secret,
            "user_base_dn": "ou=people,dc=corp,dc=local",
            "user_filter_template": "(sAMAccountName={username})",
            "uid_attribute": "objectGUID",
            "email_attribute": "mail",
            "display_name_attribute": "displayName",
            "group_attribute": "memberOf",
            "group_mappings": [
                {
                    "ldap_group": "CN=AppSec,OU=Groups,DC=corp,DC=local",
                    "team_slug": "appsec",
                    "organization_role": "security_lead"
                }
            ],
            "enabled": true
        }))
        .send()
        .await
        .expect("POST valid ldaps provider");
    assert_eq!(created_resp.status(), StatusCode::CREATED);
    let created_text = created_resp.text().await.expect("body text");
    assert!(
        !created_text.contains(&svc_bind_secret),
        "API response must NEVER leak bind_password"
    );
    let created: Value = serde_json::from_str(&created_text).expect("valid JSON");
    let provider_id = created["id"].as_str().expect("provider id").to_string();
    assert_eq!(created["slug"], "corp-ad");
    assert_eq!(created["tls_mode"], "ldaps");
    assert_eq!(created["has_bind_password"], json!(true));

    // Verify encrypted_secrets row holds AEAD ciphertext, NOT plaintext bind_password.
    let secret_row: (String, Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT es.key_id, es.nonce, es.ciphertext
         FROM ldap_providers lp
         JOIN encrypted_secrets es ON es.id = lp.bind_password_secret_id
         WHERE lp.id = $1::uuid",
    )
    .bind(&provider_id)
    .fetch_one(server.pool())
    .await
    .expect("encrypted_secrets row must exist");
    assert_eq!(secret_row.0, "v1");
    assert_eq!(secret_row.1.len(), 12);
    assert!(
        !secret_row
            .2
            .windows(svc_bind_secret.len())
            .any(|w| w == svc_bind_secret.as_bytes()),
        "ciphertext in DB must NOT contain plaintext bind_password"
    );

    // 5. /api/v1/auth/modes now reports ldap_enabled = true.
    let modes_after: Value = reqwest::Client::new()
        .get(format!("{}/api/v1/auth/modes", server.base_url()))
        .send()
        .await
        .expect("GET /auth/modes")
        .json()
        .await
        .expect("modes json");
    assert_eq!(modes_after["ldap_enabled"], json!(true));

    // 6. PUT updates provider cleanly (keeping bind password when omitted) and rejects bad tls_mode.
    let update_resp = admin
        .put(&format!(
            "/api/v1/organizations/default/auth/ldap/{provider_id}"
        ))
        .json(&json!({
            "display_name": "Corp AD Updated",
            "url": "ldaps://ad2.corp.local:636",
            "tls_mode": "ldaps",
            "bind_dn": "cn=ephor-svc,ou=service,dc=corp,dc=local",
            "user_base_dn": "ou=people,dc=corp,dc=local",
            "user_filter_template": "(uid={username})",
            "uid_attribute": "entryUUID",
            "email_attribute": "mail",
            "display_name_attribute": "displayName",
            "group_attribute": "memberOf",
            "group_mappings": [],
            "enabled": false
        }))
        .send()
        .await
        .expect("PUT ldap provider");
    assert_eq!(update_resp.status(), StatusCode::OK);
    let updated: Value = update_resp.json().await.expect("updated json");
    assert_eq!(updated["display_name"], "Corp AD Updated");
    assert_eq!(updated["enabled"], json!(false));

    // Disabling the only provider flips ldap_enabled back to false.
    let modes_disabled: Value = reqwest::Client::new()
        .get(format!("{}/api/v1/auth/modes", server.base_url()))
        .send()
        .await
        .expect("GET /auth/modes")
        .json()
        .await
        .expect("modes json");
    assert_eq!(modes_disabled["ldap_enabled"], json!(false));

    // 7. DELETE removes provider and its encrypted_secrets row, and AuditLog records CRUD without leaking secrets.
    let del_resp = admin
        .delete(&format!(
            "/api/v1/organizations/default/auth/ldap/{provider_id}"
        ))
        .send()
        .await
        .expect("DELETE ldap provider");
    assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);

    let remaining_secrets: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM encrypted_secrets WHERE purpose = 'ldap_bind_password'",
    )
    .fetch_one(server.pool())
    .await
    .expect("count encrypted secrets");
    assert_eq!(remaining_secrets, 0);

    let audit_resp = admin
        .get("/api/v1/organizations/default/audit-logs?target_type=ldap_provider")
        .send()
        .await
        .expect("GET audit logs");
    assert_eq!(audit_resp.status(), StatusCode::OK);
    let audit_text = audit_resp.text().await.expect("audit text");
    assert!(
        !audit_text.contains(&svc_bind_secret),
        "AuditLog must NEVER contain bind_password"
    );
    assert!(audit_text.contains("ldap_provider.created"));
    assert!(audit_text.contains("ldap_provider.updated"));
    assert!(audit_text.contains("ldap_provider.deleted"));

    server.shutdown().await;
}

// ============================================================================
// In-process RFC 4511 BER / LDAP v3 server over real LDAPS & StartTLS (rcgen)
// ============================================================================

#[derive(Debug, Clone)]
enum BerFilter {
    And(Vec<BerFilter>),
    Or(Vec<BerFilter>),
    Not(Box<BerFilter>),
    Equality {
        attr: String,
        value: Vec<u8>,
    },
    Present(String),
    Substrings {
        attr: String,
        initial: Option<Vec<u8>>,
        any: Vec<Vec<u8>>,
        final_part: Option<Vec<u8>>,
    },
}

impl BerFilter {
    fn contains_present(&self) -> bool {
        match self {
            Self::Present(_) => true,
            Self::And(children) | Self::Or(children) => children.iter().any(Self::contains_present),
            Self::Not(inner) => inner.contains_present(),
            Self::Equality { .. } | Self::Substrings { .. } => false,
        }
    }

    fn contains_equality_value(&self, expected: &[u8]) -> bool {
        match self {
            Self::Equality { value, .. } => value.as_slice() == expected,
            Self::And(children) | Self::Or(children) => {
                children.iter().any(|c| c.contains_equality_value(expected))
            }
            Self::Not(inner) => inner.contains_equality_value(expected),
            Self::Present(_) | Self::Substrings { .. } => false,
        }
    }

    fn matches(&self, entry: &MockLdapEntry) -> bool {
        match self {
            Self::And(children) => children.iter().all(|c| c.matches(entry)),
            Self::Or(children) => children.iter().any(|c| c.matches(entry)),
            Self::Not(inner) => !inner.matches(entry),
            Self::Present(attr) => attr.eq_ignore_ascii_case("objectClass") || entry.has_attr(attr),
            Self::Equality { attr, value } => entry.attr_values(attr).into_iter().any(|v| {
                if let (Ok(a), Ok(b)) = (std::str::from_utf8(v), std::str::from_utf8(value)) {
                    a.eq_ignore_ascii_case(b)
                } else {
                    v == value.as_slice()
                }
            }),
            Self::Substrings {
                attr,
                initial,
                any,
                final_part,
            } => entry.attr_values(attr).into_iter().any(|val| {
                let lower_val = String::from_utf8_lossy(val).to_ascii_lowercase();
                let mut pos = 0usize;
                if let Some(init) = initial {
                    let needle = String::from_utf8_lossy(init).to_ascii_lowercase();
                    if !lower_val.starts_with(&needle) {
                        return false;
                    }
                    pos = needle.len();
                }
                for part in any {
                    let needle = String::from_utf8_lossy(part).to_ascii_lowercase();
                    if let Some(found) = lower_val[pos..].find(&needle) {
                        pos += found + needle.len();
                    } else {
                        return false;
                    }
                }
                if let Some(fin) = final_part {
                    let needle = String::from_utf8_lossy(fin).to_ascii_lowercase();
                    return lower_val[pos..].ends_with(&needle);
                }
                true
            }),
        }
    }
}

#[derive(Debug, Clone)]
struct MockLdapEntry {
    dn: String,
    password: Option<String>,
    attrs: HashMap<String, Vec<Vec<u8>>>,
}

impl MockLdapEntry {
    fn new(dn: impl Into<String>) -> Self {
        Self {
            dn: dn.into(),
            password: None,
            attrs: HashMap::new(),
        }
    }

    fn with_password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    fn with_attr(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.attrs
            .entry(name.into())
            .or_default()
            .push(value.into().into_bytes());
        self
    }

    fn with_bin_attr(mut self, name: impl Into<String>, value: Vec<u8>) -> Self {
        self.attrs.entry(name.into()).or_default().push(value);
        self
    }

    fn has_attr(&self, name: &str) -> bool {
        self.attrs.keys().any(|k| k.eq_ignore_ascii_case(name))
    }

    fn attr_values(&self, name: &str) -> Vec<&[u8]> {
        self.attrs
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .flat_map(|(_, vals)| vals.iter().map(Vec::as_slice))
            .collect()
    }
}

#[derive(Debug, Clone)]
struct RecordedSearch {
    base_dn: String,
    filter: BerFilter,
}

#[derive(Debug)]
struct MockDirectory {
    service_bind_dn: String,
    service_bind_password: String,
    entries: Vec<MockLdapEntry>,
    recorded_searches: Vec<RecordedSearch>,
    recorded_binds: Vec<(String, bool)>,
}

impl MockDirectory {
    fn new(service_bind_dn: impl Into<String>, service_bind_password: impl Into<String>) -> Self {
        Self {
            service_bind_dn: service_bind_dn.into(),
            service_bind_password: service_bind_password.into(),
            entries: Vec::new(),
            recorded_searches: Vec::new(),
            recorded_binds: Vec::new(),
        }
    }

    fn check_bind(&mut self, dn: &str, password: &str) -> bool {
        let ok = if password.is_empty() {
            false
        } else if dn.eq_ignore_ascii_case(&self.service_bind_dn) {
            password == self.service_bind_password
        } else {
            self.entries
                .iter()
                .find(|e| e.dn.eq_ignore_ascii_case(dn))
                .and_then(|e| e.password.as_deref())
                .is_some_and(|expected| expected == password)
        };
        self.recorded_binds.push((dn.to_string(), ok));
        ok
    }

    fn search(&mut self, base_dn: &str, scope: u8, filter: &BerFilter) -> Vec<MockLdapEntry> {
        self.recorded_searches.push(RecordedSearch {
            base_dn: base_dn.to_string(),
            filter: filter.clone(),
        });
        let base_lower = base_dn.trim().to_ascii_lowercase();
        self.entries
            .iter()
            .filter(|entry| {
                let dn_lower = entry.dn.to_ascii_lowercase();
                let in_scope = match scope {
                    0 => dn_lower == base_lower,
                    _ => dn_lower == base_lower || dn_lower.ends_with(&format!(",{base_lower}")),
                };
                in_scope && filter.matches(entry)
            })
            .cloned()
            .collect()
    }
}

#[derive(Debug, Clone, Copy)]
enum MockTransport {
    Ldaps,
    StartTls,
}

struct MockLdapServer {
    addr: SocketAddr,
    ca_cert_pem: String,
    shutdown: CancellationToken,
}

impl MockLdapServer {
    async fn spawn(directory: Arc<Mutex<MockDirectory>>, transport: MockTransport) -> Self {
        ephor_server::net::ensure_rustls_crypto_provider();
        let (ca_cert_pem, tls_acceptor) = build_test_ca_and_tls_acceptor();
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock LDAP listener");
        let addr = listener.local_addr().expect("mock LDAP local addr");
        let shutdown = CancellationToken::new();
        let shutdown_loop = shutdown.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = shutdown_loop.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else { break; };
                        let acceptor = tls_acceptor.clone();
                        let dir = Arc::clone(&directory);
                        tokio::spawn(async move {
                            match transport {
                                MockTransport::Ldaps => {
                                    if let Ok(tls_stream) = acceptor.accept(stream).await {
                                        let _ = serve_ldap_loop(tls_stream, dir).await;
                                    }
                                }
                                MockTransport::StartTls => {
                                    let _ = serve_starttls_then_ldap(stream, dir, acceptor).await;
                                }
                            }
                        });
                    }
                }
            }
        });

        Self {
            addr,
            ca_cert_pem,
            shutdown,
        }
    }

    fn ldaps_url(&self) -> String {
        format!("ldaps://127.0.0.1:{}", self.addr.port())
    }

    fn ldap_url(&self) -> String {
        format!("ldap://127.0.0.1:{}", self.addr.port())
    }
}

impl Drop for MockLdapServer {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

fn build_test_ca_and_tls_acceptor() -> (String, TlsAcceptor) {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "ephor-test-ldap-ca");
    let ca_key = KeyPair::generate().expect("generate CA key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign CA");
    let ca_pem = ca_cert.pem();

    let mut leaf_params = CertificateParams::default();
    leaf_params.subject_alt_names = vec![
        SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        SanType::DnsName("localhost".try_into().expect("dns name")),
    ];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    let leaf_key = KeyPair::generate().expect("generate leaf key");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_cert, &ca_key)
        .expect("sign leaf cert");

    let cert_chain = vec![
        CertificateDer::from(leaf_cert.der().to_vec()),
        CertificateDer::from(ca_cert.der().to_vec()),
    ];
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = RustlsServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(cert_chain, private_key)
        .expect("valid server TLS config");

    (ca_pem, TlsAcceptor::from(Arc::new(server_cfg)))
}

#[derive(Debug, Clone)]
struct BerElement {
    tag: u8,
    content: Vec<u8>,
}

async fn read_ber_message<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> std::io::Result<Option<BerElement>> {
    let mut tag_buf = [0u8; 1];
    match stream.read_exact(&mut tag_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let tag = tag_buf[0];

    let mut len_first = [0u8; 1];
    stream.read_exact(&mut len_first).await?;
    let length = if len_first[0] & 0x80 == 0 {
        usize::from(len_first[0])
    } else {
        let num_bytes = usize::from(len_first[0] & 0x7F);
        let mut len_bytes = vec![0u8; num_bytes];
        stream.read_exact(&mut len_bytes).await?;
        let mut acc = 0usize;
        for b in len_bytes {
            acc = (acc << 8) | usize::from(b);
        }
        acc
    };

    let mut content = vec![0u8; length];
    stream.read_exact(&mut content).await?;
    Ok(Some(BerElement { tag, content }))
}

fn parse_ber_children(mut slice: &[u8]) -> Result<Vec<BerElement>, &'static str> {
    let mut items = Vec::new();
    while !slice.is_empty() {
        let tag = slice[0];
        slice = &slice[1..];
        if slice.is_empty() {
            return Err("truncated BER length");
        }
        let first = slice[0];
        slice = &slice[1..];
        let len = if first & 0x80 == 0 {
            usize::from(first)
        } else {
            let n = usize::from(first & 0x7F);
            if slice.len() < n {
                return Err("truncated BER long length");
            }
            let mut acc = 0usize;
            for &b in &slice[..n] {
                acc = (acc << 8) | usize::from(b);
            }
            slice = &slice[n..];
            acc
        };
        if slice.len() < len {
            return Err("truncated BER content");
        }
        items.push(BerElement {
            tag,
            content: slice[..len].to_vec(),
        });
        slice = &slice[len..];
    }
    Ok(items)
}

fn parse_ber_int(bytes: &[u8]) -> i64 {
    let mut acc: i64 = 0;
    for &b in bytes {
        acc = (acc << 8) | i64::from(b);
    }
    acc
}

fn parse_ber_filter(el: &BerElement) -> Result<BerFilter, &'static str> {
    match el.tag {
        0xA0 => {
            let children = parse_ber_children(&el.content)?
                .iter()
                .map(parse_ber_filter)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(BerFilter::And(children))
        }
        0xA1 => {
            let children = parse_ber_children(&el.content)?
                .iter()
                .map(parse_ber_filter)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(BerFilter::Or(children))
        }
        0xA2 => {
            let children = parse_ber_children(&el.content)?;
            let first = children.first().ok_or("empty NOT filter")?;
            Ok(BerFilter::Not(Box::new(parse_ber_filter(first)?)))
        }
        0xA3 => {
            let children = parse_ber_children(&el.content)?;
            if children.len() < 2 {
                return Err("invalid equalityMatch filter");
            }
            let attr = String::from_utf8_lossy(&children[0].content).into_owned();
            Ok(BerFilter::Equality {
                attr,
                value: children[1].content.clone(),
            })
        }
        0xA4 => {
            let children = parse_ber_children(&el.content)?;
            if children.len() < 2 {
                return Err("invalid substrings filter");
            }
            let attr = String::from_utf8_lossy(&children[0].content).into_owned();
            let parts = parse_ber_children(&children[1].content)?;
            let mut initial = None;
            let mut any = Vec::new();
            let mut final_part = None;
            for part in parts {
                match part.tag {
                    0x80 => initial = Some(part.content),
                    0x81 => any.push(part.content),
                    0x82 => final_part = Some(part.content),
                    _ => {}
                }
            }
            Ok(BerFilter::Substrings {
                attr,
                initial,
                any,
                final_part,
            })
        }
        0x87 => Ok(BerFilter::Present(
            String::from_utf8_lossy(&el.content).into_owned(),
        )),
        _ => Err("unsupported BER filter tag"),
    }
}

fn ber_tlv(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 6);
    out.push(tag);
    let len = payload.len();
    if len < 128 {
        #[allow(clippy::cast_possible_truncation)]
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        #[allow(clippy::cast_possible_truncation)]
        out.push(len as u8);
    } else {
        out.push(0x82);
        #[allow(clippy::cast_possible_truncation)]
        out.push((len >> 8) as u8);
        #[allow(clippy::cast_possible_truncation)]
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(payload);
    out
}

fn ber_int(tag: u8, val: i64) -> Vec<u8> {
    let mut bytes = val.to_be_bytes().to_vec();
    while bytes.len() > 1 && bytes[0] == 0 && (bytes[1] & 0x80) == 0 {
        bytes.remove(0);
    }
    ber_tlv(tag, &bytes)
}

fn ber_octet_string(bytes: &[u8]) -> Vec<u8> {
    ber_tlv(0x04, bytes)
}

fn encode_ldap_result(msg_id: i64, app_tag: u8, result_code: i64, diag: &str) -> Vec<u8> {
    let mut op = Vec::new();
    op.extend_from_slice(&ber_int(0x0A, result_code));
    op.extend_from_slice(&ber_octet_string(b""));
    op.extend_from_slice(&ber_octet_string(diag.as_bytes()));

    let mut seq = Vec::new();
    seq.extend_from_slice(&ber_int(0x02, msg_id));
    seq.extend_from_slice(&ber_tlv(app_tag, &op));
    ber_tlv(0x30, &seq)
}

fn encode_search_entry(msg_id: i64, entry: &MockLdapEntry) -> Vec<u8> {
    let mut attr_list = Vec::new();
    for (name, values) in &entry.attrs {
        let mut vals_buf = Vec::new();
        for v in values {
            vals_buf.extend_from_slice(&ber_octet_string(v));
        }
        let mut partial = Vec::new();
        partial.extend_from_slice(&ber_octet_string(name.as_bytes()));
        partial.extend_from_slice(&ber_tlv(0x31, &vals_buf));
        attr_list.extend_from_slice(&ber_tlv(0x30, &partial));
    }

    let mut op = Vec::new();
    op.extend_from_slice(&ber_octet_string(entry.dn.as_bytes()));
    op.extend_from_slice(&ber_tlv(0x30, &attr_list));

    let mut seq = Vec::new();
    seq.extend_from_slice(&ber_int(0x02, msg_id));
    seq.extend_from_slice(&ber_tlv(0x64, &op));
    ber_tlv(0x30, &seq)
}

async fn serve_starttls_then_ldap(
    mut stream: tokio::net::TcpStream,
    directory: Arc<Mutex<MockDirectory>>,
    acceptor: TlsAcceptor,
) -> std::io::Result<()> {
    let Some(msg) = read_ber_message(&mut stream).await? else {
        return Ok(());
    };
    if msg.tag != 0x30 {
        return Ok(());
    }
    let Ok(children) = parse_ber_children(&msg.content) else {
        return Ok(());
    };
    if children.len() < 2 {
        return Ok(());
    }
    let msg_id = parse_ber_int(&children[0].content);
    let op = &children[1];
    // Expect ExtendedRequest [APPLICATION 23] with StartTLS OID 1.3.6.1.4.1.1466.20037.
    if op.tag != 0x77 {
        let resp = encode_ldap_result(msg_id, 0x61, 13, "confidentiality required (StartTLS)");
        stream.write_all(&resp).await?;
        stream.flush().await?;
        return Ok(());
    }
    let Ok(parts) = parse_ber_children(&op.content) else {
        return Ok(());
    };
    let oid = parts
        .first()
        .map(|p| String::from_utf8_lossy(&p.content).into_owned())
        .unwrap_or_default();
    if oid != "1.3.6.1.4.1.1466.20037" {
        let resp = encode_ldap_result(msg_id, 0x78, 2, "unsupported extended op");
        stream.write_all(&resp).await?;
        stream.flush().await?;
        return Ok(());
    }

    let resp = encode_ldap_result(msg_id, 0x78, 0, "");
    stream.write_all(&resp).await?;
    stream.flush().await?;

    if let Ok(tls_stream) = acceptor.accept(stream).await {
        serve_ldap_loop(tls_stream, directory).await?;
    }
    Ok(())
}

async fn serve_ldap_loop<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    directory: Arc<Mutex<MockDirectory>>,
) -> std::io::Result<()> {
    let mut bound = false;

    while let Some(msg) = read_ber_message(&mut stream).await? {
        if msg.tag != 0x30 {
            break;
        }
        let Ok(children) = parse_ber_children(&msg.content) else {
            break;
        };
        if children.len() < 2 {
            break;
        }
        let msg_id = parse_ber_int(&children[0].content);
        let op = &children[1];

        match op.tag {
            // BindRequest [APPLICATION 0]
            0x60 => {
                let Ok(parts) = parse_ber_children(&op.content) else {
                    break;
                };
                if parts.len() < 3 {
                    break;
                }
                let dn = String::from_utf8_lossy(&parts[1].content).into_owned();
                let password = String::from_utf8_lossy(&parts[2].content).into_owned();
                let ok = directory
                    .lock()
                    .expect("mock dir lock")
                    .check_bind(&dn, &password);
                bound = ok;
                let rc = if ok { 0 } else { 49 };
                let diag = if ok { "" } else { "invalid credentials" };
                let resp = encode_ldap_result(msg_id, 0x61, rc, diag);
                stream.write_all(&resp).await?;
                stream.flush().await?;
            }
            // SearchRequest [APPLICATION 3]
            0x63 => {
                if !bound {
                    let resp = encode_ldap_result(msg_id, 0x65, 50, "bind required");
                    stream.write_all(&resp).await?;
                    stream.flush().await?;
                    continue;
                }
                let Ok(parts) = parse_ber_children(&op.content) else {
                    break;
                };
                if parts.len() < 7 {
                    break;
                }
                let base_dn = String::from_utf8_lossy(&parts[0].content).into_owned();
                let scope = parts[1].content.first().copied().unwrap_or(2);
                let Ok(filter) = parse_ber_filter(&parts[6]) else {
                    let resp = encode_ldap_result(msg_id, 0x65, 87, "invalid filter");
                    stream.write_all(&resp).await?;
                    stream.flush().await?;
                    continue;
                };
                let matches = directory
                    .lock()
                    .expect("mock dir lock")
                    .search(&base_dn, scope, &filter);
                for entry in &matches {
                    let encoded = encode_search_entry(msg_id, entry);
                    stream.write_all(&encoded).await?;
                }
                let done = encode_ldap_result(msg_id, 0x65, 0, "");
                stream.write_all(&done).await?;
                stream.flush().await?;
            }
            // UnbindRequest [APPLICATION 2] (0x42) or any unsupported op closes the stream.
            _ => {
                break;
            }
        }
    }

    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn ldaps_and_starttls_with_custom_ca_test_connection_and_authenticate_end_to_end() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let svc_dn = "cn=ephor-svc,ou=service,dc=corp,dc=local";
    let svc_pass = format!("{}-{}", "SvcBind", "Secret42!");
    let alice_pass = format!("{}-{}", "AliceLdap", "Pass99!");
    let alice_uuid = "11111111-2222-3333-4444-555555555555";

    let mut dir = MockDirectory::new(svc_dn, &svc_pass);
    dir.entries.push(
        MockLdapEntry::new("uid=alice,ou=people,dc=corp,dc=local")
            .with_password(&alice_pass)
            .with_attr("uid", "alice")
            .with_attr("entryUUID", alice_uuid)
            .with_attr("mail", "alice@corp.local")
            .with_attr("displayName", "Alice Security"),
    );
    let directory = Arc::new(Mutex::new(dir));

    let ldaps_mock = MockLdapServer::spawn(Arc::clone(&directory), MockTransport::Ldaps).await;
    let starttls_mock =
        MockLdapServer::spawn(Arc::clone(&directory), MockTransport::StartTls).await;

    let admin = AuthedClient::login_local(server.base_url(), ADMIN_EMAIL, ADMIN_PASS).await;

    // 1. Create LDAPS provider WITHOUT custom CA -> test connection MUST fail TLS verification.
    let create_no_ca = admin
        .post("/api/v1/organizations/default/auth/ldap")
        .json(&json!({
            "slug": "corp-ldaps",
            "display_name": "Corp LDAPS",
            "url": ldaps_mock.ldaps_url(),
            "tls_mode": "ldaps",
            "bind_dn": svc_dn,
            "bind_password": svc_pass,
            "user_base_dn": "ou=people,dc=corp,dc=local",
            "user_filter_template": "(uid={username})",
            "uid_attribute": "entryUUID",
            "enabled": true
        }))
        .send()
        .await
        .expect("create ldaps provider");
    assert_eq!(create_no_ca.status(), StatusCode::CREATED);
    let created: Value = create_no_ca.json().await.expect("json");
    let provider_id = created["id"].as_str().expect("id").to_string();

    let fail_test: Value = admin
        .post(&format!(
            "/api/v1/organizations/default/auth/ldap/{provider_id}/test"
        ))
        .send()
        .await
        .expect("test without CA")
        .json()
        .await
        .expect("test json");
    assert_eq!(
        fail_test["ok"],
        json!(false),
        "LDAPS handshake MUST reject untrusted self-signed CA: {fail_test}"
    );

    // 2. Attach custom PEM CA -> /test succeeds over real LDAPS + rustls!
    let update_with_ca = admin
        .put(&format!(
            "/api/v1/organizations/default/auth/ldap/{provider_id}"
        ))
        .json(&json!({
            "display_name": "Corp LDAPS",
            "url": ldaps_mock.ldaps_url(),
            "tls_mode": "ldaps",
            "ca_cert_pem": ldaps_mock.ca_cert_pem,
            "bind_dn": svc_dn,
            "user_base_dn": "ou=people,dc=corp,dc=local",
            "user_filter_template": "(uid={username})",
            "uid_attribute": "entryUUID",
            "enabled": true
        }))
        .send()
        .await
        .expect("update with CA");
    assert_eq!(update_with_ca.status(), StatusCode::OK);

    let pass_test_resp = admin
        .post(&format!(
            "/api/v1/organizations/default/auth/ldap/{provider_id}/test"
        ))
        .send()
        .await
        .expect("test with CA");
    assert_eq!(pass_test_resp.status(), StatusCode::OK);
    let pass_test: Value = pass_test_resp.json().await.expect("test json");
    assert_eq!(
        pass_test["ok"],
        json!(true),
        "LDAPS test with custom CA must succeed: {pass_test}"
    );
    assert_eq!(pass_test["tls_mode"], json!("ldaps"));

    // 3. Public providers endpoint lists enabled LDAP providers without sensitive fields.
    let public_providers: Value = reqwest::Client::new()
        .get(format!("{}/api/v1/auth/ldap/providers", server.base_url()))
        .send()
        .await
        .expect("GET public ldap providers")
        .json()
        .await
        .expect("json");
    let providers_arr = public_providers.as_array().expect("array");
    assert_eq!(providers_arr.len(), 1);
    assert_eq!(providers_arr[0]["slug"], "corp-ldaps");
    assert!(providers_arr[0].get("bind_dn").is_none());

    // 4. Empty password & wrong password are rejected (401).
    let http = reqwest::Client::new();
    let empty_pw = http
        .post(format!(
            "{}/api/v1/auth/ldap/corp-ldaps/login",
            server.base_url()
        ))
        .json(&json!({ "username": "alice", "password": "" }))
        .send()
        .await
        .expect("empty password login");
    assert_eq!(empty_pw.status(), StatusCode::UNAUTHORIZED);

    let wrong_pw = http
        .post(format!(
            "{}/api/v1/auth/ldap/corp-ldaps/login",
            server.base_url()
        ))
        .json(&json!({ "username": "alice", "password": "wrong-password" }))
        .send()
        .await
        .expect("wrong password login");
    assert_eq!(wrong_pw.status(), StatusCode::UNAUTHORIZED);

    // 5. Valid LDAPS login succeeds, sets opaque session cookie, returns auth_method = "ldap".
    let login_resp = http
        .post(format!(
            "{}/api/v1/auth/ldap/corp-ldaps/login",
            server.base_url()
        ))
        .json(&json!({ "username": "alice", "password": alice_pass }))
        .send()
        .await
        .expect("valid ldap login");
    assert_eq!(login_resp.status(), StatusCode::OK);
    let session_cookie = login_resp
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("ephor_session="))
        .expect("Set-Cookie header")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_string();
    let login_body: Value = login_resp.json().await.expect("login body");
    assert_eq!(login_body["auth_method"], json!("ldap"));
    assert_eq!(login_body["user"]["email"], json!("alice@corp.local"));
    assert_eq!(login_body["user"]["display_name"], json!("Alice Security"));

    // Session works on /api/v1/auth/me.
    let me_resp = http
        .get(format!("{}/api/v1/auth/me", server.base_url()))
        .header(COOKIE, &session_cookie)
        .send()
        .await
        .expect("GET /me");
    assert_eq!(me_resp.status(), StatusCode::OK);
    let me_body: Value = me_resp.json().await.expect("me body");
    assert_eq!(me_body["auth_method"], json!("ldap"));
    assert_eq!(me_body["user"]["email"], json!("alice@corp.local"));

    // Verify user password is NEVER stored in DB or AuditLog!
    let stored_pw: Option<String> =
        sqlx::query_scalar("SELECT password_hash FROM users WHERE email = 'alice@corp.local'")
            .fetch_one(server.pool())
            .await
            .expect("query user");
    assert!(
        stored_pw.is_none(),
        "LDAP user must NEVER have a password_hash stored"
    );

    let audit_text = admin
        .get("/api/v1/organizations/default/audit-logs")
        .send()
        .await
        .expect("GET audit logs")
        .text()
        .await
        .expect("audit text");
    assert!(!audit_text.contains(&alice_pass));
    assert!(!audit_text.contains(&svc_pass));
    assert!(audit_text.contains("ldap_provider.tested"));
    assert!(audit_text.contains("auth.login.succeeded"));

    // 6. Real StartTLS provider over ldap:// + custom CA works end-to-end!
    let create_starttls = admin
        .post("/api/v1/organizations/default/auth/ldap")
        .json(&json!({
            "slug": "corp-starttls",
            "display_name": "Corp StartTLS",
            "url": starttls_mock.ldap_url(),
            "tls_mode": "starttls",
            "ca_cert_pem": starttls_mock.ca_cert_pem,
            "bind_dn": svc_dn,
            "bind_password": svc_pass,
            "user_base_dn": "ou=people,dc=corp,dc=local",
            "user_filter_template": "(uid={username})",
            "uid_attribute": "entryUUID",
            "enabled": true
        }))
        .send()
        .await
        .expect("create starttls provider");
    assert_eq!(create_starttls.status(), StatusCode::CREATED);
    let st_created: Value = create_starttls.json().await.expect("st json");
    let st_id = st_created["id"].as_str().expect("st id");

    let st_test: Value = admin
        .post(&format!(
            "/api/v1/organizations/default/auth/ldap/{st_id}/test"
        ))
        .send()
        .await
        .expect("test starttls")
        .json()
        .await
        .expect("st test json");
    assert_eq!(
        st_test["ok"],
        json!(true),
        "StartTLS test must succeed: {st_test}"
    );
    assert_eq!(st_test["tls_mode"], json!("starttls"));

    let st_login = http
        .post(format!(
            "{}/api/v1/auth/ldap/corp-starttls/login",
            server.base_url()
        ))
        .json(&json!({ "username": "alice", "password": alice_pass }))
        .send()
        .await
        .expect("starttls login");
    // Note: alice@corp.local was already provisioned under corp-ldaps (a distinct provider_id),
    // so logging in under corp-starttls with the same email MUST return 409 Conflict (no silent email merge!).
    assert_eq!(
        st_login.status(),
        StatusCode::CONFLICT,
        "distinct LDAP provider_id with same email must refuse silent email auto-merge"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn rfc4515_filter_escaping_blocks_ldap_injection_payloads() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let svc_dn = "cn=ephor-svc,ou=service,dc=corp,dc=local";
    let svc_pass = format!("{}-{}", "SvcBind", "InjectTest1!");
    let alice_pass = format!("{}-{}", "AlicePass", "Inject1!");

    let mut dir = MockDirectory::new(svc_dn, &svc_pass);
    dir.entries.push(
        MockLdapEntry::new("uid=alice,ou=people,dc=corp,dc=local")
            .with_password(&alice_pass)
            .with_attr("uid", "alice")
            .with_attr("entryUUID", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
            .with_attr("mail", "alice@corp.local")
            .with_attr("displayName", "Alice"),
    );
    let directory = Arc::new(Mutex::new(dir));
    let ldaps_mock = MockLdapServer::spawn(Arc::clone(&directory), MockTransport::Ldaps).await;

    let admin = AuthedClient::login_local(server.base_url(), ADMIN_EMAIL, ADMIN_PASS).await;
    let created = admin
        .post("/api/v1/organizations/default/auth/ldap")
        .json(&json!({
            "slug": "inject-test",
            "display_name": "Inject Test LDAPS",
            "url": ldaps_mock.ldaps_url(),
            "tls_mode": "ldaps",
            "ca_cert_pem": ldaps_mock.ca_cert_pem,
            "bind_dn": svc_dn,
            "bind_password": svc_pass,
            "user_base_dn": "ou=people,dc=corp,dc=local",
            "user_filter_template": "(uid={username})",
            "uid_attribute": "entryUUID",
            "enabled": true
        }))
        .send()
        .await
        .expect("create provider");
    assert_eq!(created.status(), StatusCode::CREATED);

    let http = reqwest::Client::new();
    let injection_payload = "*)(uid=*))(|(uid=*";

    // Attempt classic RFC 4515 filter injection payload — MUST fail with 401!
    let inj_resp = http
        .post(format!(
            "{}/api/v1/auth/ldap/inject-test/login",
            server.base_url()
        ))
        .json(&json!({ "username": injection_payload, "password": alice_pass }))
        .send()
        .await
        .expect("injection login");
    assert_eq!(inj_resp.status(), StatusCode::UNAUTHORIZED);

    // Attempt wildcard bypass "*" — MUST fail with 401!
    let wildcard_resp = http
        .post(format!(
            "{}/api/v1/auth/ldap/inject-test/login",
            server.base_url()
        ))
        .json(&json!({ "username": "*", "password": alice_pass }))
        .send()
        .await
        .expect("wildcard login");
    assert_eq!(wildcard_resp.status(), StatusCode::UNAUTHORIZED);

    // Verify wire-level BER filters received by the LDAP directory:
    // NO Present (wildcard) filter was ever constructed; both were literal EqualityMatch!
    {
        let guard = directory.lock().expect("dir lock");
        assert_eq!(guard.recorded_searches.len(), 2);
        for recorded in &guard.recorded_searches {
            assert!(
                !recorded.filter.contains_present(),
                "RFC 4515 escaping MUST prevent Present (*) wildcard filter injection: {:?}",
                recorded.filter
            );
        }
        assert!(
            guard.recorded_searches[0]
                .filter
                .contains_equality_value(injection_payload.as_bytes()),
            "injection payload must arrive as a literal equality assertion value: {:?}",
            guard.recorded_searches[0].filter
        );
        assert!(
            guard.recorded_searches[1]
                .filter
                .contains_equality_value(b"*"),
            "wildcard '*' must arrive as a literal equality assertion value: {:?}",
            guard.recorded_searches[1].filter
        );
        assert_eq!(
            guard.recorded_searches[0].base_dn,
            "ou=people,dc=corp,dc=local"
        );
    }

    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn jit_objectguid_anchoring_dynamic_group_resync_and_refusal_of_local_email_auto_merge() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let admin = AuthedClient::login_local(server.base_url(), ADMIN_EMAIL, ADMIN_PASS).await;

    // Create Teams ("appsec", "backend") and a Project ("payments") bound to those teams.
    assert_eq!(
        admin
            .post("/api/v1/organizations/default/teams")
            .json(&json!({ "slug": "appsec", "name": "AppSec Team" }))
            .send()
            .await
            .expect("create appsec team")
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        admin
            .post("/api/v1/organizations/default/teams")
            .json(&json!({ "slug": "backend", "name": "Backend Team" }))
            .send()
            .await
            .expect("create backend team")
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        admin
            .post("/api/v1/organizations/default/projects")
            .json(&json!({ "slug": "payments", "name": "Payments API" }))
            .send()
            .await
            .expect("create payments project")
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        admin
            .put("/api/v1/organizations/default/teams/appsec/projects/payments")
            .json(&json!({ "role": "security_lead" }))
            .send()
            .await
            .expect("bind appsec->payments")
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        admin
            .put("/api/v1/organizations/default/teams/backend/projects/payments")
            .json(&json!({ "role": "developer" }))
            .send()
            .await
            .expect("bind backend->payments")
            .status(),
        StatusCode::OK
    );

    // Create an existing Local user to verify ZERO silent email auto-merge with LDAP.
    assert_eq!(
        admin
            .post("/api/v1/organizations/default/users")
            .json(&json!({
                "email": "collision@corp.local",
                "display_name": "Existing Local User",
                "password": "Local-User-Pass-77!",
                "role": "viewer"
            }))
            .send()
            .await
            .expect("create local collision user")
            .status(),
        StatusCode::CREATED
    );

    // Prepare mock AD/LDAP directory with:
    // - Bob using binary 16-byte Active Directory objectGUID (mixed-endian UUID) + memberOf + secondary posixGroup
    // - Collision user having the exact same email as the existing Local user
    let svc_dn = "cn=ephor-svc,ou=service,dc=corp,dc=local";
    let svc_pass = format!("{}-{}", "SvcAdBind", "Resync88!");
    let bob_pass = format!("{}-{}", "BobAdPass", "Resync88!");
    let collision_pass = format!("{}-{}", "CollidePass", "88!");

    let bob_guid = uuid::Uuid::parse_str("00112233-4455-6677-8899-aabbccddeeff").expect("uuid");
    // AD stores objectGUID in Microsoft mixed-endian binary representation (16 bytes, non-UTF-8!).
    let bob_guid_bytes = bob_guid.to_bytes_le().to_vec();

    let mut dir = MockDirectory::new(svc_dn, &svc_pass);
    dir.entries.push(
        MockLdapEntry::new("CN=Bob Builder,OU=People,DC=corp,DC=local")
            .with_password(&bob_pass)
            .with_attr("sAMAccountName", "bob")
            .with_bin_attr("objectGUID", bob_guid_bytes.clone())
            .with_attr("mail", "bob@corp.local")
            .with_attr("displayName", "Bob Builder")
            .with_attr("memberOf", "CN=AppSec Leads,OU=Groups,DC=corp,DC=local"),
    );
    // Secondary group entry found via group_base_dn + group_filter!
    dir.entries.push(
        MockLdapEntry::new("CN=backend-devs,OU=Groups,DC=corp,DC=local")
            .with_attr("cn", "backend-devs")
            .with_attr("member", "CN=Bob Builder,OU=People,DC=corp,DC=local"),
    );
    dir.entries.push(
        MockLdapEntry::new("CN=Local Collision,OU=People,DC=corp,DC=local")
            .with_password(&collision_pass)
            .with_attr("sAMAccountName", "collision")
            .with_attr("entryUUID", "99999999-8888-7777-6666-555555555555")
            .with_attr("mail", "collision@corp.local")
            .with_attr("displayName", "LDAP Collision"),
    );

    let directory = Arc::new(Mutex::new(dir));
    let ldaps_mock = MockLdapServer::spawn(Arc::clone(&directory), MockTransport::Ldaps).await;

    // Configure LDAPS provider with group mappings + secondary group_base_dn.
    let create_resp = admin
        .post("/api/v1/organizations/default/auth/ldap")
        .json(&json!({
            "slug": "corp-ad-sync",
            "display_name": "Corp AD Group Sync",
            "url": ldaps_mock.ldaps_url(),
            "tls_mode": "ldaps",
            "ca_cert_pem": ldaps_mock.ca_cert_pem,
            "bind_dn": svc_dn,
            "bind_password": svc_pass,
            "user_base_dn": "OU=People,DC=corp,DC=local",
            "user_filter_template": "(sAMAccountName={username})",
            "uid_attribute": "objectGUID",
            "email_attribute": "mail",
            "display_name_attribute": "displayName",
            "group_attribute": "memberOf",
            "group_base_dn": "OU=Groups,DC=corp,DC=local",
            "group_filter": "(member={dn})",
            "group_mappings": [
                {
                    "ldap_group": "CN=AppSec Leads,OU=Groups,DC=corp,DC=local",
                    "team_slug": "appsec",
                    "organization_role": "security_lead"
                },
                {
                    "ldap_group": "backend-devs",
                    "team_slug": "backend"
                }
            ],
            "enabled": true
        }))
        .send()
        .await
        .expect("create AD provider");
    assert_eq!(create_resp.status(), StatusCode::CREATED);

    let http = reqwest::Client::new();

    // 1. Refuse silent email auto-merge with existing Local user (409 Conflict!).
    let collision_resp = http
        .post(format!(
            "{}/api/v1/auth/ldap/corp-ad-sync/login",
            server.base_url()
        ))
        .json(&json!({ "username": "collision", "password": collision_pass }))
        .send()
        .await
        .expect("collision login");
    assert_eq!(
        collision_resp.status(),
        StatusCode::CONFLICT,
        "LDAP login MUST refuse silent email auto-merge with an existing Local account"
    );

    // 2. First login for Bob: JIT provisions user anchored on canonical UUID from 16-byte objectGUID,
    //    and grants BOTH team 'appsec' (+ org SecurityLead) via memberOf AND team 'backend' via secondary group search!
    let bob_login_1 = http
        .post(format!(
            "{}/api/v1/auth/ldap/corp-ad-sync/login",
            server.base_url()
        ))
        .json(&json!({ "username": "bob", "password": bob_pass }))
        .send()
        .await
        .expect("bob login 1");
    assert_eq!(bob_login_1.status(), StatusCode::OK);
    let bob_body_1: Value = bob_login_1.json().await.expect("bob login 1 json");
    let bob_user_id = bob_body_1["user"]["id"]
        .as_str()
        .expect("bob user id")
        .to_string();

    // Confirm user_identities anchored on normalized objectGUID UUID.
    let stored_subject: String = sqlx::query_scalar(
        "SELECT subject FROM user_identities WHERE user_id = $1::uuid AND provider_type = 'ldap'",
    )
    .bind(&bob_user_id)
    .fetch_one(server.pool())
    .await
    .expect("ldap identity row");
    assert_eq!(stored_subject, "00112233-4455-6677-8899-aabbccddeeff");

    // Confirm Bob received organization SecurityLead role AND project security_lead (via appsec + backend teams).
    assert_eq!(
        bob_body_1["organization_roles"][0]["role"],
        json!("security_lead")
    );
    assert_eq!(
        bob_body_1["project_roles"][0]["role"],
        json!("security_lead")
    );

    let bob_teams_1: Vec<String> = sqlx::query_scalar(
        "SELECT t.slug FROM team_members tm JOIN teams t ON t.id = tm.team_id
         WHERE tm.user_id = $1::uuid ORDER BY t.slug ASC",
    )
    .bind(&bob_user_id)
    .fetch_all(server.pool())
    .await
    .expect("bob teams 1");
    assert_eq!(
        bob_teams_1,
        vec!["appsec".to_string(), "backend".to_string()]
    );

    // 3. Remove Bob from 'AppSec Leads' in LDAP AND rename his sAMAccountName + DN (keeping SAME objectGUID!).
    {
        let mut guard = directory.lock().expect("dir lock");
        let new_dn = "CN=Bob Renamed,OU=People,DC=corp,DC=local";
        guard.entries[0] = MockLdapEntry::new(new_dn)
            .with_password(&bob_pass)
            .with_attr("sAMAccountName", "bob.renamed")
            .with_bin_attr("objectGUID", bob_guid_bytes)
            .with_attr("mail", "bob@corp.local")
            .with_attr("displayName", "Bob Builder");
        // Keep Bob in backend-devs secondary group under his new DN.
        guard.entries[1] = MockLdapEntry::new("CN=backend-devs,OU=Groups,DC=corp,DC=local")
            .with_attr("cn", "backend-devs")
            .with_attr("member", new_dn);
    }

    // 4. Second login for Bob under renamed username:
    //    - Resolves the EXACT SAME ephor user ID via immutable objectGUID,
    //    - REVOKES 'appsec' team membership and REVOKES org SecurityLead role,
    //    - Preserves 'backend' team membership -> effective project role drops to 'developer'!
    let bob_login_2 = http
        .post(format!(
            "{}/api/v1/auth/ldap/corp-ad-sync/login",
            server.base_url()
        ))
        .json(&json!({ "username": "bob.renamed", "password": bob_pass }))
        .send()
        .await
        .expect("bob login 2");
    assert_eq!(bob_login_2.status(), StatusCode::OK);
    let bob_body_2: Value = bob_login_2.json().await.expect("bob login 2 json");
    assert_eq!(
        bob_body_2["user"]["id"].as_str(),
        Some(bob_user_id.as_str()),
        "immutable objectGUID must anchor to the SAME ephor user across DN/username rename"
    );
    assert_eq!(
        bob_body_2["organization_roles"]
            .as_array()
            .expect("org roles")
            .len(),
        0,
        "org SecurityLead role MUST be revoked when removed from AppSec Leads LDAP group"
    );
    assert_eq!(
        bob_body_2["project_roles"][0]["role"],
        json!("developer"),
        "project role MUST downgrade from security_lead to developer after leaving AppSec Leads"
    );

    let bob_teams_2: Vec<String> = sqlx::query_scalar(
        "SELECT t.slug FROM team_members tm JOIN teams t ON t.id = tm.team_id
         WHERE tm.user_id = $1::uuid ORDER BY t.slug ASC",
    )
    .bind(&bob_user_id)
    .fetch_all(server.pool())
    .await
    .expect("bob teams 2");
    assert_eq!(bob_teams_2, vec!["backend".to_string()]);

    server.shutdown().await;
}

#[tokio::test]
async fn ldaps_honors_global_extra_ca_certs_without_per_provider_ca_cert_pem() {
    let svc_dn = "cn=svc-global-ca,dc=corp,dc=local";
    let svc_pass = format!("{}-{}", "GlobalCaBind", "5566!");
    let user_pass = format!("{}-{}", "GlobalCaUser", "7788!");

    let mut dir = MockDirectory::new(svc_dn, &svc_pass);
    dir.entries.push(
        MockLdapEntry::new("uid=carol,ou=people,dc=corp,dc=local")
            .with_password(&user_pass)
            .with_attr("uid", "carol")
            .with_attr("entryUUID", "11111111-2222-3333-4444-555555555555")
            .with_attr("mail", "carol@corp.local")
            .with_attr("displayName", "Carol GlobalCA"),
    );
    let directory = Arc::new(Mutex::new(dir));
    let ldaps_mock = MockLdapServer::spawn(Arc::clone(&directory), MockTransport::Ldaps).await;

    // Configure global extra CA certs (mirroring EPHOR_EXTRA_CA_CERTS) on the server,
    // while leaving per-provider `ca_cert_pem` unset (`null`)!
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        extra_ca_certs_pem: vec![ldaps_mock.ca_cert_pem.as_bytes().to_vec()],
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let admin = AuthedClient::login_local(server.base_url(), ADMIN_EMAIL, ADMIN_PASS).await;
    let create_resp = admin
        .post("/api/v1/organizations/default/auth/ldap")
        .json(&json!({
            "slug": "global-ca-ldap",
            "display_name": "Global CA LDAPS",
            "url": ldaps_mock.ldaps_url(),
            "tls_mode": "ldaps",
            "bind_dn": svc_dn,
            "bind_password": svc_pass,
            "user_base_dn": "ou=people,dc=corp,dc=local",
            "user_filter_template": "(uid={username})",
            "uid_attribute": "entryUUID",
            "enabled": true
        }))
        .send()
        .await
        .expect("create provider without per-provider ca_cert_pem");
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created: Value = create_resp.json().await.expect("json");
    let provider_id = created["id"].as_str().expect("id");

    // 1. Admin test-connection over LDAPS succeeds using ONLY global EPHOR_EXTRA_CA_CERTS!
    let test_resp = admin
        .post(&format!(
            "/api/v1/organizations/default/auth/ldap/{provider_id}/test"
        ))
        .send()
        .await
        .expect("test ldap connection");
    assert_eq!(test_resp.status(), StatusCode::OK);
    let test_json: Value = test_resp.json().await.expect("test json");
    assert_eq!(
        test_json["ok"], true,
        "LDAPS test connection must trust global EPHOR_EXTRA_CA_CERTS: {test_json}"
    );

    // 2. Live LDAPS user login also succeeds using ONLY global EPHOR_EXTRA_CA_CERTS!
    let http = reqwest::Client::new();
    let login_resp = http
        .post(format!(
            "{}/api/v1/auth/ldap/global-ca-ldap/login",
            server.base_url()
        ))
        .json(&json!({ "username": "carol", "password": user_pass }))
        .send()
        .await
        .expect("ldap login");
    assert_eq!(
        login_resp.status(),
        StatusCode::OK,
        "LDAPS login must succeed using global EPHOR_EXTRA_CA_CERTS"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn ldap_verify_connection_before_save_blocks_bad_bind_and_accepts_valid_ldaps() {
    let svc_dn = "cn=ephor-svc,ou=service,dc=corp,dc=local";
    let svc_pass = ["Svc", "Verify", "Bind", "60!"].join("-");
    let dir = MockDirectory::new(svc_dn, &svc_pass);
    let directory = Arc::new(Mutex::new(dir));
    let ldaps_mock = MockLdapServer::spawn(Arc::clone(&directory), MockTransport::Ldaps).await;

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let admin = AuthedClient::login_local(server.base_url(), ADMIN_EMAIL, ADMIN_PASS).await;

    // 1. Wrong service bind password with verify_connection: true returns 422 and writes zero rows/secrets.
    let bad = admin
        .post("/api/v1/organizations/default/auth/ldap")
        .json(&json!({
            "slug": "bad-bind-ldap",
            "display_name": "Bad Bind",
            "url": ldaps_mock.ldaps_url(),
            "tls_mode": "ldaps",
            "ca_cert_pem": ldaps_mock.ca_cert_pem,
            "bind_dn": svc_dn,
            "bind_password": "wrong-bind-password",
            "user_base_dn": "ou=people,dc=corp,dc=local",
            "enabled": true,
            "verify_connection": true
        }))
        .send()
        .await
        .expect("bad ldap create");
    assert_eq!(bad.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let ldap_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ldap_providers")
        .fetch_one(server.pool())
        .await
        .unwrap();
    let secret_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM encrypted_secrets")
        .fetch_one(server.pool())
        .await
        .unwrap();
    assert_eq!(ldap_count, 0);
    assert_eq!(secret_count, 0);

    // 2. Valid bind password succeeds with 201 Created.
    let good = admin
        .post("/api/v1/organizations/default/auth/ldap")
        .json(&json!({
            "slug": "verified-ldaps",
            "display_name": "Verified LDAPS",
            "url": ldaps_mock.ldaps_url(),
            "tls_mode": "ldaps",
            "ca_cert_pem": ldaps_mock.ca_cert_pem,
            "bind_dn": svc_dn,
            "bind_password": svc_pass,
            "user_base_dn": "ou=people,dc=corp,dc=local",
            "enabled": true,
            "verify_connection": true
        }))
        .send()
        .await
        .expect("good ldap create");
    assert_eq!(good.status(), StatusCode::CREATED);

    server.shutdown().await;
}
