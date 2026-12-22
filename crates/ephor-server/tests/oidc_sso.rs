use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::Query;
use axum::http::header::CONTENT_TYPE;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Form, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::{Duration as ChronoDuration, Utc};
use ephor_server::app;
use ephor_server::auth::oidc::{DynamicOidcClaims, OidcCache};
use ephor_server::config::ServerConfig;
use ephor_server::crypto::{load_encrypted_secret, KeyRing, KEY_LEN};
use ephor_server::net::{
    OutboundHttpClient, OutboundHttpConfig, ProxyMode, RedirectMode, SsrfPolicy,
};
use ephor_server::state::AppState;
use ephor_server::test_harness::{TestServer, TestServerOptions};
use openidconnect::core::{
    CoreGenderClaim, CoreJsonWebKeySet, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm,
    CoreRsaPrivateSigningKey,
};
use openidconnect::{
    AccessToken, Audience, EndUserEmail, EndUserName, IdToken, IdTokenClaims, IssuerUrl,
    JsonWebKeyId, LocalizedClaim, Nonce, PrivateSigningKey, StandardClaims, SubjectIdentifier,
};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
    SanType,
};
use reqwest::header::{COOKIE, LOCATION, ORIGIN, SET_COOKIE};
use reqwest::StatusCode;
use rsa::pkcs1::{EncodeRsaPrivateKey, LineEnding};
use rsa::RsaPrivateKey;
use rustls::ServerConfig as RustlsServerConfig;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use url::Url;
use uuid::Uuid;

const ADMIN_EMAIL: &str = "admin@ephor.local";
const ADMIN_PASS: &str = "Correct-Horse-Battery-42!";

struct AuthClient {
    http: reqwest::Client,
    base_url: String,
    cookie: String,
    csrf_token: String,
}

impl AuthClient {
    async fn login(base_url: &str, email: &str, password: &str) -> Self {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("client build");
        let resp = http
            .post(format!("{base_url}/api/v1/auth/login"))
            .json(&json!({ "email": email, "password": password }))
            .send()
            .await
            .expect("POST /auth/login");
        assert_eq!(resp.status(), StatusCode::OK, "login must succeed");

        let cookie = resp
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

        let body: Value = resp.json().await.expect("login JSON");
        let csrf_token = body["csrf_token"].as_str().expect("csrf_token").to_string();

        Self {
            http,
            base_url: base_url.to_string(),
            cookie,
            csrf_token,
        }
    }

    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.http
            .get(format!("{}{path}", self.base_url))
            .header(COOKIE, &self.cookie)
    }

    fn post(&self, path: &str) -> reqwest::RequestBuilder {
        self.http
            .post(format!("{}{path}", self.base_url))
            .header(COOKIE, &self.cookie)
            .header(ORIGIN, &self.base_url)
            .header("X-CSRF-Token", &self.csrf_token)
    }

    fn put(&self, path: &str) -> reqwest::RequestBuilder {
        self.http
            .put(format!("{}{path}", self.base_url))
            .header(COOKIE, &self.cookie)
            .header(ORIGIN, &self.base_url)
            .header("X-CSRF-Token", &self.csrf_token)
    }

    fn delete(&self, path: &str) -> reqwest::RequestBuilder {
        self.http
            .delete(format!("{}{path}", self.base_url))
            .header(COOKIE, &self.cookie)
            .header(ORIGIN, &self.base_url)
            .header("X-CSRF-Token", &self.csrf_token)
    }
}

fn test_keyring() -> KeyRing {
    KeyRing::from_raw_key("v1", [0x5Au8; KEY_LEN]).expect("valid test keyring")
}

fn test_loopback_http_client() -> OutboundHttpClient {
    let policy = SsrfPolicy::new()
        .allow_http(true)
        .allow_loopback_for_tests()
        .allow_cidr("127.0.0.0/8")
        .expect("allow loopback cidr");
    OutboundHttpClient::new(
        OutboundHttpConfig::with_ssrf_policy(policy)
            .with_proxy(ProxyMode::Disabled)
            .with_redirect_mode(RedirectMode::None),
    )
    .expect("build loopback http client")
}

fn generate_ephemeral_rsa_signing_key(kid: &str) -> CoreRsaPrivateSigningKey {
    let mut rng = rand::rngs::OsRng;
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("generate ephemeral 2048-bit RSA key");
    let pem = priv_key
        .to_pkcs1_pem(LineEnding::LF)
        .expect("encode ephemeral pkcs1 pem");
    CoreRsaPrivateSigningKey::from_pem(pem.as_str(), Some(JsonWebKeyId::new(kid.to_string())))
        .expect("construct CoreRsaPrivateSigningKey")
}

#[derive(Clone)]
struct MockIdpUser {
    sub: String,
    email: String,
    name: String,
    groups: Vec<String>,
}

#[derive(Clone)]
struct IssuedAuthCode {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    nonce: String,
    user: MockIdpUser,
}

struct MockIdpState {
    issuer: String,
    expected_client_id: String,
    expected_client_secret: Option<String>,
    active_key: Mutex<Arc<CoreRsaPrivateSigningKey>>,
    published_keys: Mutex<Vec<openidconnect::core::CoreJsonWebKey>>,
    next_user: Mutex<MockIdpUser>,
    codes: Mutex<HashMap<String, IssuedAuthCode>>,
    discovery_hits: AtomicUsize,
    jwks_hits: AtomicUsize,
    token_hits: AtomicUsize,
}

impl MockIdpState {
    fn jwks_json(&self) -> Value {
        let keys = self.published_keys.lock().expect("lock").clone();
        let jwks = CoreJsonWebKeySet::new(keys);
        serde_json::to_value(jwks).expect("serialize jwks")
    }

    fn set_next_user(&self, user: MockIdpUser) {
        *self.next_user.lock().expect("lock") = user;
    }

    #[allow(dead_code)]
    fn rotate_key(&self, new_kid: &str) {
        let next = Arc::new(generate_ephemeral_rsa_signing_key(new_kid));
        let pub_jwk = next.as_verification_key();
        *self.active_key.lock().expect("lock") = next;
        *self.published_keys.lock().expect("lock") = vec![pub_jwk];
    }

    #[allow(dead_code)]
    fn sign_with_unpublished_key(&self, unpublished_kid: &str) {
        let next = Arc::new(generate_ephemeral_rsa_signing_key(unpublished_kid));
        *self.active_key.lock().expect("lock") = next;
    }

    #[allow(dead_code)]
    fn jwks_hits(&self) -> usize {
        self.jwks_hits.load(Ordering::SeqCst)
    }
}

struct MockOidcIdp {
    state: Arc<MockIdpState>,
    issuer_url: String,
    task: tokio::task::JoinHandle<()>,
}

impl MockOidcIdp {
    async fn spawn(
        expected_client_id: &str,
        expected_client_secret: Option<String>,
        initial_user: MockIdpUser,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock idp");
        let addr = listener.local_addr().expect("mock idp addr");
        let issuer_url = format!("http://{addr}");

        let initial_key = Arc::new(generate_ephemeral_rsa_signing_key("key-v1"));
        let initial_pub = initial_key.as_verification_key();

        let state = Arc::new(MockIdpState {
            issuer: issuer_url.clone(),
            expected_client_id: expected_client_id.to_string(),
            expected_client_secret,
            active_key: Mutex::new(initial_key),
            published_keys: Mutex::new(vec![initial_pub]),
            next_user: Mutex::new(initial_user),
            codes: Mutex::new(HashMap::new()),
            discovery_hits: AtomicUsize::new(0),
            jwks_hits: AtomicUsize::new(0),
            token_hits: AtomicUsize::new(0),
        });

        let router = build_mock_idp_router(&state);
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        Self {
            state,
            issuer_url,
            task,
        }
    }

    fn shutdown(self) {
        self.task.abort();
    }
}

#[derive(Deserialize)]
struct AuthorizeParams {
    client_id: String,
    redirect_uri: String,
    state: String,
    nonce: String,
    code_challenge: String,
    code_challenge_method: String,
    scope: String,
}

#[derive(Deserialize)]
struct TokenForm {
    grant_type: String,
    code: String,
    redirect_uri: String,
    code_verifier: String,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
}

#[allow(clippy::too_many_lines)]
fn build_mock_idp_router(state: &Arc<MockIdpState>) -> Router {
    Router::new()
        .route(
            "/.well-known/openid-configuration",
            get({
                let st = Arc::clone(state);
                move || {
                    let st = Arc::clone(&st);
                    async move {
                        st.discovery_hits.fetch_add(1, Ordering::SeqCst);
                        axum::Json(json!({
                            "issuer": st.issuer,
                            "authorization_endpoint": format!("{}/authorize", st.issuer),
                            "token_endpoint": format!("{}/token", st.issuer),
                            "jwks_uri": format!("{}/jwks", st.issuer),
                            "response_types_supported": ["code"],
                            "subject_types_supported": ["public"],
                            "id_token_signing_alg_values_supported": ["RS256"],
                            "code_challenge_methods_supported": ["S256"]
                        }))
                    }
                }
            }),
        )
        .route(
            "/jwks",
            get({
                let st = Arc::clone(state);
                move || {
                    let st = Arc::clone(&st);
                    async move {
                        st.jwks_hits.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::OK,
                            [
                                (CONTENT_TYPE, "application/json"),
                                (axum::http::header::CACHE_CONTROL, "public, max-age=300"),
                            ],
                            st.jwks_json().to_string(),
                        )
                    }
                }
            }),
        )
        .route(
            "/authorize",
            get({
                let st = Arc::clone(state);
                move |Query(params): Query<AuthorizeParams>| {
                    let st = Arc::clone(&st);
                    async move {
                        assert_eq!(params.code_challenge_method, "S256");
                        assert!(params.scope.split_whitespace().any(|s| s == "openid"));
                        assert_eq!(params.client_id, st.expected_client_id);

                        let code = format!("code_{}", Uuid::new_v4().simple());
                        let user = st.next_user.lock().expect("lock").clone();
                        st.codes.lock().expect("lock").insert(
                            code.clone(),
                            IssuedAuthCode {
                                client_id: params.client_id,
                                redirect_uri: params.redirect_uri.clone(),
                                code_challenge: params.code_challenge,
                                nonce: params.nonce,
                                user,
                            },
                        );

                        let mut cb = Url::parse(&params.redirect_uri).expect("valid redirect_uri");
                        cb.query_pairs_mut()
                            .append_pair("code", &code)
                            .append_pair("state", &params.state);

                        (StatusCode::FOUND, [(LOCATION, cb.to_string())]).into_response()
                    }
                }
            }),
        )
        .route(
            "/token",
            post({
                let st = Arc::clone(state);
                move |headers: axum::http::HeaderMap, Form(form): Form<TokenForm>| {
                    let st = Arc::clone(&st);
                    async move {
                        st.token_hits.fetch_add(1, Ordering::SeqCst);
                        if form.grant_type != "authorization_code" {
                            return (
                                StatusCode::BAD_REQUEST,
                                axum::Json(json!({ "error": "unsupported_grant_type" })),
                            )
                                .into_response();
                        }

                        // Verify client authentication (HTTP Basic or form body).
                        let (auth_cid, auth_secret) = extract_client_auth(
                            &headers,
                            form.client_id.as_deref(),
                            form.client_secret.as_deref(),
                        );
                        if auth_cid.as_deref() != Some(st.expected_client_id.as_str()) {
                            return (
                                StatusCode::UNAUTHORIZED,
                                axum::Json(json!({ "error": "invalid_client" })),
                            )
                                .into_response();
                        }
                        if let Some(ref expected_sec) = st.expected_client_secret {
                            if auth_secret.as_deref() != Some(expected_sec.as_str()) {
                                return (
                                    StatusCode::UNAUTHORIZED,
                                    axum::Json(json!({ "error": "invalid_client" })),
                                )
                                    .into_response();
                            }
                        }

                        let Some(issued) = st.codes.lock().expect("lock").remove(&form.code) else {
                            return (
                                StatusCode::BAD_REQUEST,
                                axum::Json(json!({ "error": "invalid_grant" })),
                            )
                                .into_response();
                        };

                        if issued.redirect_uri != form.redirect_uri
                            || issued.client_id != st.expected_client_id
                        {
                            return (
                                StatusCode::BAD_REQUEST,
                                axum::Json(json!({ "error": "invalid_grant" })),
                            )
                                .into_response();
                        }

                        // Verify PKCE S256: BASE64URL_NOPAD(SHA256(code_verifier)) == code_challenge.
                        let digest = Sha256::digest(form.code_verifier.as_bytes());
                        let computed_challenge = URL_SAFE_NO_PAD.encode(digest);
                        if computed_challenge != issued.code_challenge {
                            return (
                                StatusCode::BAD_REQUEST,
                                axum::Json(json!({
                                    "error": "invalid_grant",
                                    "error_description": "PKCE S256 verification failed"
                                })),
                            )
                                .into_response();
                        }

                        let access_token =
                            AccessToken::new(format!("at_{}", Uuid::new_v4().simple()));
                        let now = Utc::now();
                        let mut extra = std::collections::BTreeMap::new();
                        extra.insert("groups".to_string(), json!(issued.user.groups));

                        let mut name_claim = LocalizedClaim::new();
                        name_claim.insert(None, EndUserName::new(issued.user.name.clone()));

                        let standard_claims =
                            StandardClaims::new(SubjectIdentifier::new(issued.user.sub.clone()))
                                .set_email(Some(EndUserEmail::new(issued.user.email.clone())))
                                .set_email_verified(Some(true))
                                .set_name(Some(name_claim));

                        let claims = IdTokenClaims::new(
                            IssuerUrl::new(st.issuer.clone()).expect("issuer"),
                            vec![Audience::new(issued.client_id)],
                            now + ChronoDuration::minutes(5),
                            now,
                            standard_claims,
                            DynamicOidcClaims { extra },
                        )
                        .set_nonce(Some(Nonce::new(issued.nonce)));

                        let signing_key = st.active_key.lock().expect("lock").clone();
                        let id_token: IdToken<
                            DynamicOidcClaims,
                            CoreGenderClaim,
                            CoreJweContentEncryptionAlgorithm,
                            CoreJwsSigningAlgorithm,
                        > = IdToken::new(
                            claims,
                            signing_key.as_ref(),
                            CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
                            Some(&access_token),
                            None,
                        )
                        .expect("sign id_token");

                        (
                            StatusCode::OK,
                            axum::Json(json!({
                                "access_token": access_token.secret(),
                                "token_type": "Bearer",
                                "expires_in": 3600,
                                "id_token": id_token.to_string()
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        )
}

fn extract_client_auth(
    headers: &axum::http::HeaderMap,
    form_cid: Option<&str>,
    form_secret: Option<&str>,
) -> (Option<String>, Option<String>) {
    if let Some(raw) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic "))
    {
        if let Ok(decoded) = STANDARD.decode(raw.trim()) {
            if let Ok(text) = String::from_utf8(decoded) {
                if let Some((cid, sec)) = text.split_once(':') {
                    let cid_dec = url::form_urlencoded::parse(format!("x={cid}").as_bytes())
                        .next()
                        .map_or_else(|| cid.to_string(), |(_, v)| v.into_owned());
                    let sec_dec = url::form_urlencoded::parse(format!("x={sec}").as_bytes())
                        .next()
                        .map_or_else(|| sec.to_string(), |(_, v)| v.into_owned());
                    return (Some(cid_dec), Some(sec_dec));
                }
            }
        }
    }
    (
        form_cid.map(str::to_string),
        form_secret.map(str::to_string),
    )
}

async fn run_oidc_login_flow(
    http: &reqwest::Client,
    login_pod_base: &str,
    callback_pod_base: &str,
    slug: &str,
    redirect_to: Option<&str>,
) -> (reqwest::Response, String) {
    let login_url = match redirect_to {
        Some(target) => format!(
            "{login_pod_base}/api/v1/auth/oidc/{slug}/login?redirect_to={}",
            url::form_urlencoded::byte_serialize(target.as_bytes()).collect::<String>()
        ),
        None => format!("{login_pod_base}/api/v1/auth/oidc/{slug}/login"),
    };
    let start_resp = http.get(&login_url).send().await.expect("GET oidc login");
    assert_eq!(
        start_resp.status(),
        StatusCode::FOUND,
        "OIDC login start must redirect to IdP"
    );
    let auth_location = start_resp
        .headers()
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("Location header on /login")
        .to_string();

    // Hit mock IdP /authorize -> returns redirect back to callback with code & state.
    let idp_resp = http
        .get(&auth_location)
        .send()
        .await
        .expect("GET mock IdP /authorize");
    assert_eq!(idp_resp.status(), StatusCode::FOUND);
    let cb_location = idp_resp
        .headers()
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("Location header from IdP")
        .to_string();

    // Rewrite callback host to `callback_pod_base` to simulate HA multi-pod routing (Pod A -> Pod B).
    let parsed_cb = Url::parse(&cb_location).expect("callback URL");
    let query = parsed_cb.query().expect("callback query");
    let callback_url = format!("{callback_pod_base}{}?{query}", parsed_cb.path());

    let cb_resp = http
        .get(&callback_url)
        .send()
        .await
        .expect("GET oidc callback");
    (cb_resp, callback_url)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn oidc_provider_admin_crud_encrypts_secret_enforces_rbac_and_records_audit() {
    let keyring = test_keyring();
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(keyring.clone()),
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let admin = AuthClient::login(server.base_url(), ADMIN_EMAIL, ADMIN_PASS).await;
    let anon = reqwest::Client::new();

    // Initially no OIDC provider is configured: modes.oidc_enabled == false and providers == [].
    let modes: Value = anon
        .get(format!("{}/api/v1/auth/modes", server.base_url()))
        .send()
        .await
        .expect("GET /auth/modes")
        .json()
        .await
        .expect("modes json");
    assert_eq!(modes["oidc_enabled"], false);

    let providers: Value = anon
        .get(format!("{}/api/v1/auth/providers", server.base_url()))
        .send()
        .await
        .expect("GET /auth/providers")
        .json()
        .await
        .expect("providers json");
    assert_eq!(providers, json!([]));

    // Provision a non-admin (SecurityLead) user and confirm they are forbidden from OIDC Admin CRUD.
    let sec_pass = format!("SecLead-Pass-{}", "99!");
    let sec_resp = admin
        .post("/api/v1/organizations/default/users")
        .json(&json!({
            "email": "seclead@ephor.local",
            "display_name": "Sec Lead",
            "password": sec_pass,
            "role": "security_lead"
        }))
        .send()
        .await
        .expect("create security_lead");
    assert_eq!(sec_resp.status(), StatusCode::CREATED);

    let seclead = AuthClient::login(server.base_url(), "seclead@ephor.local", &sec_pass).await;
    let forbidden = seclead
        .get("/api/v1/organizations/default/auth/oidc")
        .send()
        .await
        .expect("seclead list oidc");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // SSRF guard must reject cloud IMDS issuer URLs even at creation time.
    let bad_issuer = admin
        .post("/api/v1/organizations/default/auth/oidc")
        .json(&json!({
            "slug": "bad-imds",
            "display_name": "Bad IMDS",
            "issuer_url": "https://169.254.169.254/latest",
            "client_id": "ephor-web",
            "enabled": true
        }))
        .send()
        .await
        .expect("create bad issuer");
    assert_eq!(bad_issuer.status(), StatusCode::BAD_REQUEST);

    // Reject private JWK material ("d") accidentally pasted into pinned_jwks_json.
    let bad_jwks = admin
        .post("/api/v1/organizations/default/auth/oidc")
        .json(&json!({
            "slug": "bad-jwks",
            "display_name": "Bad JWKS",
            "issuer_url": "https://idp.example.com",
            "client_id": "ephor-web",
            "pinned_jwks_json": {
                "keys": [{ "kty": "RSA", "kid": "k1", "n": "AQAB", "e": "AQAB", "d": "private-material" }]
            },
            "enabled": true
        }))
        .send()
        .await
        .expect("create bad jwks");
    assert_eq!(bad_jwks.status(), StatusCode::BAD_REQUEST);

    // Assemble dynamic test client secret from fragments (never literal token in repo).
    let initial_secret = format!("{}-{}", "oidc-client-val", Uuid::new_v4().simple());
    let create_resp = admin
        .post("/api/v1/organizations/default/auth/oidc")
        .json(&json!({
            "slug": "okta-corp",
            "display_name": "Okta Corporate",
            "issuer_url": "https://idp.example.com",
            "client_id": "ephor-console-client",
            "client_secret": initial_secret,
            "scopes": ["openid", "email", "profile", "groups"],
            "groups_claim": "groups",
            "group_mappings": [
                { "idp_group": "appsec-leads", "org_role": "security_lead" }
            ],
            "enabled": true
        }))
        .send()
        .await
        .expect("POST /auth/oidc");
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created_text = create_resp.text().await.expect("created text");
    assert!(
        !created_text.contains(&initial_secret),
        "plaintext client_secret must NEVER appear in API response"
    );
    let created: Value = serde_json::from_str(&created_text).expect("created json");
    let provider_id = Uuid::parse_str(created["id"].as_str().expect("id")).expect("uuid");
    assert_eq!(created["slug"], "okta-corp");
    assert_eq!(created["has_client_secret"], true);
    assert_eq!(
        created["callback_path"],
        "/api/v1/auth/oidc/okta-corp/callback"
    );

    // Verify client_secret is stored AEAD-encrypted in `encrypted_secrets` (never plaintext).
    let secret_id: Uuid =
        sqlx::query_scalar("SELECT client_secret_secret_id FROM oidc_providers WHERE id = $1")
            .bind(provider_id)
            .fetch_one(server.pool())
            .await
            .expect("secret_id fk");

    let raw_ct: Vec<u8> =
        sqlx::query_scalar("SELECT ciphertext FROM encrypted_secrets WHERE id = $1")
            .bind(secret_id)
            .fetch_one(server.pool())
            .await
            .expect("ciphertext row");
    assert!(
        !String::from_utf8_lossy(&raw_ct).contains(&initial_secret),
        "ciphertext in PostgreSQL must never contain plaintext secret"
    );

    let decrypted = load_encrypted_secret(
        server.pool(),
        &keyring,
        server.default_organization().id,
        "oidc_client_secret",
        secret_id,
    )
    .await
    .expect("decrypt query")
    .expect("secret exists");
    assert_eq!(decrypted.as_slice(), initial_secret.as_bytes());

    // Public discovery endpoints now expose the enabled provider without secrets/client_id.
    let modes_after: Value = anon
        .get(format!("{}/api/v1/auth/modes", server.base_url()))
        .send()
        .await
        .expect("GET /auth/modes")
        .json()
        .await
        .expect("modes json");
    assert_eq!(modes_after["oidc_enabled"], true);

    let public_providers: Value = anon
        .get(format!("{}/api/v1/auth/providers", server.base_url()))
        .send()
        .await
        .expect("GET /auth/providers")
        .json()
        .await
        .expect("providers json");
    let arr = public_providers.as_array().expect("providers array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["slug"], "okta-corp");
    assert_eq!(arr[0]["display_name"], "Okta Corporate");
    assert_eq!(arr[0]["login_url"], "/api/v1/auth/oidc/okta-corp/login");
    assert!(arr[0].get("client_id").is_none());
    assert!(arr[0].get("client_secret").is_none());

    // Update provider: rotate secret and disable it.
    let rotated_secret = format!("{}-{}", "oidc-rotated-val", Uuid::new_v4().simple());
    let update_resp = admin
        .put("/api/v1/organizations/default/auth/oidc/okta-corp")
        .json(&json!({
            "display_name": "Okta Corp SSO",
            "client_secret": rotated_secret,
            "enabled": false
        }))
        .send()
        .await
        .expect("PUT /auth/oidc/okta-corp");
    assert_eq!(update_resp.status(), StatusCode::OK);
    let updated_text = update_resp.text().await.expect("updated text");
    assert!(!updated_text.contains(&rotated_secret));

    let decrypted_rotated = load_encrypted_secret(
        server.pool(),
        &keyring,
        server.default_organization().id,
        "oidc_client_secret",
        secret_id,
    )
    .await
    .expect("decrypt rotated")
    .expect("secret exists");
    assert_eq!(decrypted_rotated.as_slice(), rotated_secret.as_bytes());

    // Disabled provider disappears from public /auth/providers and /auth/modes.
    let modes_disabled: Value = anon
        .get(format!("{}/api/v1/auth/modes", server.base_url()))
        .send()
        .await
        .expect("GET /auth/modes")
        .json()
        .await
        .expect("modes json");
    assert_eq!(modes_disabled["oidc_enabled"], false);

    // Delete provider -> 204 and encrypted_secrets row removed.
    let del_resp = admin
        .delete("/api/v1/organizations/default/auth/oidc/okta-corp")
        .send()
        .await
        .expect("DELETE /auth/oidc/okta-corp");
    assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);

    let secret_still_exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM encrypted_secrets WHERE id = $1)")
            .bind(secret_id)
            .fetch_one(server.pool())
            .await
            .expect("check secret deleted");
    assert!(
        !secret_still_exists,
        "deleting OIDC provider must remove its encrypted_secrets row"
    );

    // AuditLog must have recorded created, updated, and deleted with zero plaintext secret leakage.
    let audit_resp: Value = admin
        .get("/api/v1/organizations/default/audit-logs?target_type=oidc_provider")
        .send()
        .await
        .expect("GET audit-logs")
        .json()
        .await
        .expect("audit json");
    let audit_str = audit_resp.to_string();
    assert!(!audit_str.contains(&initial_secret));
    assert!(!audit_str.contains(&rotated_secret));
    let actions: Vec<&str> = audit_resp["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|row| row["action"].as_str())
        .collect();
    assert!(actions.contains(&"oidc_provider.created"));
    assert!(actions.contains(&"oidc_provider.updated"));
    assert!(actions.contains(&"oidc_provider.deleted"));

    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn oidc_pkce_ha_multi_pod_jit_group_mapping_and_revocation() {
    let keyring = test_keyring();
    let client_secret = format!("{}-{}", "idp-client-val", Uuid::new_v4().simple());
    let idp = MockOidcIdp::spawn(
        "ephor-ha-client",
        Some(client_secret.clone()),
        MockIdpUser {
            sub: "idp-sub-bob-001".to_string(),
            email: "bob@corp.example".to_string(),
            name: "Bob Engineer".to_string(),
            groups: vec!["eng-backend".to_string(), "sec-leads".to_string()],
        },
    )
    .await;

    let public_base_url = "https://console.ephor.local".to_string();
    let Some(pod_a) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(keyring.clone()),
        outbound_http: Some(test_loopback_http_client()),
        public_base_url: Some(public_base_url.clone()),
        ..TestServerOptions::default()
    })
    .await
    else {
        idp.shutdown();
        return;
    };

    // Spawn a second independent API replica (Pod B) sharing the exact same PostgreSQL DB.
    let mut pod_b_cfg = ServerConfig::with_defaults(pod_a.database_url());
    pod_b_cfg.keyring = Some(keyring.clone());
    pod_b_cfg.public_base_url = Some(public_base_url);
    pod_b_cfg.session_cookie_secure = false;
    let pod_b_state = AppState::from_config_with_clients(
        &pod_b_cfg,
        pod_a.pool().clone(),
        pod_a.default_organization().clone(),
        Arc::new(test_loopback_http_client()),
        Arc::new(OidcCache::default()),
    );
    let pod_b_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind pod b");
    let pod_b_base = format!(
        "http://{}",
        pod_b_listener.local_addr().expect("pod b addr")
    );
    let pod_b_task = tokio::spawn(async move {
        let _ = axum::serve(pod_b_listener, app::build_router(pod_b_state)).await;
    });

    let admin = AuthClient::login(pod_a.base_url(), ADMIN_EMAIL, ADMIN_PASS).await;

    // Create Team `backend` and Project `payments-api` with Team -> Project `developer` binding.
    assert_eq!(
        admin
            .post("/api/v1/organizations/default/teams")
            .json(&json!({ "slug": "backend", "name": "Backend Engineering" }))
            .send()
            .await
            .expect("create team")
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        admin
            .post("/api/v1/organizations/default/projects")
            .json(&json!({ "slug": "payments-api", "name": "Payments API" }))
            .send()
            .await
            .expect("create project")
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        admin
            .put("/api/v1/organizations/default/teams/backend/projects/payments-api")
            .json(&json!({ "role": "developer" }))
            .send()
            .await
            .expect("bind team project role")
            .status(),
        StatusCode::OK
    );

    // Configure OIDC provider mapping `eng-backend` -> Team `backend`, `sec-leads` -> Org `security_lead`.
    let create_oidc = admin
        .post("/api/v1/organizations/default/auth/oidc")
        .json(&json!({
            "slug": "corp-idp",
            "display_name": "Corp SSO",
            "issuer_url": idp.issuer_url,
            "client_id": "ephor-ha-client",
            "client_secret": client_secret,
            "scopes": ["openid", "profile", "email", "groups"],
            "groups_claim": "groups",
            "group_mappings": [
                { "idp_group": "eng-backend", "team_slug": "backend" },
                { "idp_group": "sec-leads", "org_role": "security_lead" }
            ],
            "enabled": true
        }))
        .send()
        .await
        .expect("create oidc provider");
    assert_eq!(create_oidc.status(), StatusCode::CREATED);

    let no_redirect = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("http client");

    // Start login on Pod A, finish callback on Pod B (multi-replica K8s HA!).
    let (cb_resp, cb_url) = run_oidc_login_flow(
        &no_redirect,
        pod_a.base_url(),
        &pod_b_base,
        "corp-idp",
        Some("/admin/projects"),
    )
    .await;
    assert_eq!(cb_resp.status(), StatusCode::FOUND);
    assert_eq!(
        cb_resp
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/admin/projects")
    );

    let set_cookie = cb_resp
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("ephor_session="))
        .expect("OIDC callback must emit ephor_session cookie")
        .to_string();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    let session_cookie = set_cookie
        .split(';')
        .next()
        .expect("cookie pair")
        .to_string();

    // Verify JIT-provisioned user, auth_method == "oidc", Team role & Org role via Pod A!
    let me_resp = no_redirect
        .get(format!("{}/api/v1/auth/me", pod_a.base_url()))
        .header(COOKIE, &session_cookie)
        .send()
        .await
        .expect("GET /auth/me");
    assert_eq!(me_resp.status(), StatusCode::OK);
    let me: Value = me_resp.json().await.expect("me json");
    let bob_user_id = me["user"]["id"].as_str().expect("bob id").to_string();
    assert_eq!(me["user"]["email"], "bob@corp.example");
    assert_eq!(me["user"]["display_name"], "Bob Engineer");
    assert_eq!(me["auth_method"], "oidc");
    assert_eq!(me["organization_roles"][0]["role"], "security_lead");
    assert_eq!(me["project_roles"][0]["project_slug"], "payments-api");
    assert_eq!(me["project_roles"][0]["role"], "developer");

    // Replaying the same callback state must be rejected (single-use atomic consumption).
    let replay_resp = no_redirect
        .get(&cb_url)
        .send()
        .await
        .expect("replay callback");
    assert_eq!(replay_resp.status(), StatusCode::BAD_REQUEST);

    // Now remove Bob from ALL IdP groups and log in again -> access must be revoked immediately!
    idp.state.set_next_user(MockIdpUser {
        sub: "idp-sub-bob-001".to_string(),
        email: "bob@corp.example".to_string(),
        name: "Bob Engineer".to_string(),
        groups: vec![],
    });
    let (revoked_cb_resp, _) = run_oidc_login_flow(
        &no_redirect,
        pod_a.base_url(),
        &pod_b_base,
        "corp-idp",
        None,
    )
    .await;
    assert_eq!(revoked_cb_resp.status(), StatusCode::FOUND);
    let session_cookie_2 = revoked_cb_resp
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("ephor_session="))
        .expect("session cookie on 2nd login")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_string();

    let me2: Value = no_redirect
        .get(format!("{}/api/v1/auth/me", pod_a.base_url()))
        .header(COOKIE, &session_cookie_2)
        .send()
        .await
        .expect("GET /auth/me after revocation")
        .json()
        .await
        .expect("me2 json");
    assert_eq!(
        me2["user"]["id"].as_str(),
        Some(bob_user_id.as_str()),
        "same (provider_id, sub) must reuse the exact same user account"
    );
    assert_eq!(me2["organization_roles"], json!([]));
    assert_eq!(me2["project_roles"], json!([]));

    // Bob can no longer access `payments-api`.
    let denied_proj = no_redirect
        .get(format!(
            "{}/api/v1/organizations/default/projects/payments-api",
            pod_a.base_url()
        ))
        .header(COOKIE, &session_cookie_2)
        .send()
        .await
        .expect("GET payments-api after group removal");
    assert_eq!(denied_proj.status(), StatusCode::FORBIDDEN);

    // AuditLog must have recorded the OIDC login success event.
    let audit_resp: Value = admin
        .get("/api/v1/organizations/default/audit-logs?action=auth.login.succeeded")
        .send()
        .await
        .expect("GET audit logs")
        .json()
        .await
        .expect("audit json");
    let has_oidc_login = audit_resp["items"]
        .as_array()
        .expect("items")
        .iter()
        .any(|entry| {
            entry["metadata"]["auth_method"] == "oidc" && entry["actor_label"] == "bob@corp.example"
        });
    assert!(has_oidc_login, "AuditLog must record OIDC login success");

    pod_b_task.abort();
    pod_a.shutdown().await;
    idp.shutdown();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn oidc_rejects_silent_email_auto_merge_for_local_and_other_provider_accounts() {
    let keyring = test_keyring();
    let idp_a = MockOidcIdp::spawn(
        "client-a",
        None,
        MockIdpUser {
            sub: "idp-a-alice-sub".to_string(),
            email: "alice@corp.example".to_string(),
            name: "Alice OIDC".to_string(),
            groups: vec!["admins".to_string()],
        },
    )
    .await;
    let idp_b = MockOidcIdp::spawn(
        "client-b",
        None,
        MockIdpUser {
            sub: "idp-b-carol-sub".to_string(),
            email: "carol@corp.example".to_string(),
            name: "Carol Provider B".to_string(),
            groups: vec![],
        },
    )
    .await;

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(keyring),
        outbound_http: Some(test_loopback_http_client()),
        ..TestServerOptions::default()
    })
    .await
    else {
        idp_a.shutdown();
        idp_b.shutdown();
        return;
    };

    let admin = AuthClient::login(server.base_url(), ADMIN_EMAIL, ADMIN_PASS).await;

    // 1. Pre-create a Local account for `alice@corp.example`.
    let alice_pass = format!("Alice-Local-{}", "42!");
    let create_local = admin
        .post("/api/v1/organizations/default/users")
        .json(&json!({
            "email": "alice@corp.example",
            "display_name": "Alice Local",
            "password": alice_pass,
            "role": "viewer"
        }))
        .send()
        .await
        .expect("create local alice");
    assert_eq!(create_local.status(), StatusCode::CREATED);

    // Register two separate OIDC providers: `idp-a` and `idp-b`.
    assert_eq!(
        admin
            .post("/api/v1/organizations/default/auth/oidc")
            .json(&json!({
                "slug": "idp-a",
                "display_name": "IdP A",
                "issuer_url": idp_a.issuer_url,
                "client_id": "client-a",
                "group_mappings": [{ "idp_group": "admins", "org_role": "admin" }],
                "enabled": true
            }))
            .send()
            .await
            .expect("create idp-a")
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        admin
            .post("/api/v1/organizations/default/auth/oidc")
            .json(&json!({
                "slug": "idp-b",
                "display_name": "IdP B",
                "issuer_url": idp_b.issuer_url,
                "client_id": "client-b",
                "enabled": true
            }))
            .send()
            .await
            .expect("create idp-b")
            .status(),
        StatusCode::CREATED
    );

    let no_redirect = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("http client");

    // Attempting OIDC login as `alice@corp.example` MUST be rejected with 409 Conflict (no silent auto-merge!).
    let (conflict_resp, _) = run_oidc_login_flow(
        &no_redirect,
        server.base_url(),
        server.base_url(),
        "idp-a",
        None,
    )
    .await;
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);
    assert!(
        conflict_resp.headers().get(SET_COOKIE).is_none(),
        "rejected email auto-merge must NEVER issue a session cookie"
    );
    let body: Value = conflict_resp.json().await.expect("conflict json");
    assert_eq!(body["error"], "conflict");

    // Confirm no OIDC identity was linked to Local Alice, and Alice remained Viewer (not escalated to Admin!).
    let oidc_link_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM user_identities ui
         JOIN users u ON u.id = ui.user_id
         WHERE u.email = 'alice@corp.example' AND ui.provider_type = 'oidc'",
    )
    .fetch_one(server.pool())
    .await
    .expect("count oidc links");
    assert_eq!(oidc_link_count, 0);

    let alice_role: String = sqlx::query_scalar(
        "SELECT om.role FROM organization_members om
         JOIN users u ON u.id = om.user_id
         WHERE u.email = 'alice@corp.example'",
    )
    .fetch_one(server.pool())
    .await
    .expect("alice role");
    assert_eq!(alice_role, "viewer");

    // 2. Also confirm cross-OIDC-provider anti-auto-merge: Carol JIT-provisions on IdP A,
    //    then IdP B tries to sign in with the same email `carol@corp.example` -> 409 Conflict.
    idp_a.state.set_next_user(MockIdpUser {
        sub: "idp-a-carol-sub".to_string(),
        email: "carol@corp.example".to_string(),
        name: "Carol Provider A".to_string(),
        groups: vec![],
    });
    let (first_carol_resp, _) = run_oidc_login_flow(
        &no_redirect,
        server.base_url(),
        server.base_url(),
        "idp-a",
        None,
    )
    .await;
    assert_eq!(first_carol_resp.status(), StatusCode::FOUND);

    let (second_carol_resp, _) = run_oidc_login_flow(
        &no_redirect,
        server.base_url(),
        server.base_url(),
        "idp-b",
        None,
    )
    .await;
    assert_eq!(second_carol_resp.status(), StatusCode::CONFLICT);
    assert!(second_carol_resp.headers().get(SET_COOKIE).is_none());

    // AuditLog must have recorded `identity_conflict_no_email_merge`.
    let audit_resp: Value = admin
        .get("/api/v1/organizations/default/audit-logs?action=auth.login.failed")
        .send()
        .await
        .expect("GET audit logs")
        .json()
        .await
        .expect("audit json");
    let conflict_logged = audit_resp["items"]
        .as_array()
        .expect("items")
        .iter()
        .any(|entry| entry["metadata"]["reason"] == "identity_conflict_no_email_merge");
    assert!(
        conflict_logged,
        "AuditLog must record rejected email auto-merge"
    );

    server.shutdown().await;
    idp_a.shutdown();
    idp_b.shutdown();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn oidc_jwks_cache_handles_live_key_rotation_and_rate_limits_unknown_kid() {
    let keyring = test_keyring();
    let idp = MockOidcIdp::spawn(
        "ephor-rotation-client",
        None,
        MockIdpUser {
            sub: "sub-rot-1".to_string(),
            email: "rot@corp.example".to_string(),
            name: "Rotation User".to_string(),
            groups: vec![],
        },
    )
    .await;

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(keyring),
        outbound_http: Some(test_loopback_http_client()),
        oidc_jwks_min_refresh_interval: Some(Duration::from_secs(60)),
        ..TestServerOptions::default()
    })
    .await
    else {
        idp.shutdown();
        return;
    };

    let admin = AuthClient::login(server.base_url(), ADMIN_EMAIL, ADMIN_PASS).await;
    assert_eq!(
        admin
            .post("/api/v1/organizations/default/auth/oidc")
            .json(&json!({
                "slug": "rot-idp",
                "display_name": "Rotation IdP",
                "issuer_url": idp.issuer_url,
                "client_id": "ephor-rotation-client",
                "enabled": true
            }))
            .send()
            .await
            .expect("create provider")
            .status(),
        StatusCode::CREATED
    );

    let no_redirect = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("http client");

    // Login 1: fetches JWKS once (`key-v1`) and caches it.
    let (r1, _) = run_oidc_login_flow(
        &no_redirect,
        server.base_url(),
        server.base_url(),
        "rot-idp",
        None,
    )
    .await;
    assert_eq!(r1.status(), StatusCode::FOUND);
    assert_eq!(idp.state.jwks_hits(), 1);

    // Login 2: hits cached JWKS -> ZERO additional /jwks HTTP fetch.
    let (r2, _) = run_oidc_login_flow(
        &no_redirect,
        server.base_url(),
        server.base_url(),
        "rot-idp",
        None,
    )
    .await;
    assert_eq!(r2.status(), StatusCode::FOUND);
    assert_eq!(
        idp.state.jwks_hits(),
        1,
        "subsequent login within TTL must use cached JWKS"
    );

    // IdP rotates its signing key live to `key-v2`!
    idp.state.rotate_key("key-v2");

    // Login 3: unknown `kid` (`key-v2`) triggers forced JWKS re-fetch and succeeds seamlessly!
    let (r3, _) = run_oidc_login_flow(
        &no_redirect,
        server.base_url(),
        server.base_url(),
        "rot-idp",
        None,
    )
    .await;
    assert_eq!(
        r3.status(),
        StatusCode::FOUND,
        "unknown kid must trigger JWKS re-fetch and succeed after key rotation"
    );
    assert_eq!(idp.state.jwks_hits(), 2);

    // Login 4: IdP signs with an unpublished unknown key within the 60s cooldown window.
    // Forced refresh MUST be rate-limited (still 2 `/jwks` hits total, rejected with 401).
    idp.state.sign_with_unpublished_key("key-unknown-999");
    let (r4, _) = run_oidc_login_flow(
        &no_redirect,
        server.base_url(),
        server.base_url(),
        "rot-idp",
        None,
    )
    .await;
    assert_eq!(r4.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        idp.state.jwks_hits(),
        2,
        "repeated unknown kid within cooldown window must be rate-limited without hitting /jwks"
    );

    server.shutdown().await;
    idp.shutdown();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn oidc_offline_pinned_jwks_verifies_with_zero_jwks_fetch_and_local_disabled_break_glass() {
    let keyring = test_keyring();
    let idp = MockOidcIdp::spawn(
        "ephor-airgap-client",
        None,
        MockIdpUser {
            sub: "sub-airgap-1".to_string(),
            email: "airgap@corp.example".to_string(),
            name: "Airgap Operator".to_string(),
            groups: vec!["ops".to_string()],
        },
    )
    .await;

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        local_auth_enabled: false,
        break_glass_enabled: true,
        keyring: Some(keyring),
        outbound_http: Some(test_loopback_http_client()),
        ..TestServerOptions::default()
    })
    .await
    else {
        idp.shutdown();
        return;
    };

    // Bootstrap Admin is break-glass -> still allowed even with local_auth_enabled = false.
    let admin = AuthClient::login(server.base_url(), ADMIN_EMAIL, ADMIN_PASS).await;

    // Create normal local user and confirm non-break-glass local login is rejected (403).
    let normal_pass = format!("Normal-User-{}", "88!");
    assert_eq!(
        admin
            .post("/api/v1/organizations/default/users")
            .json(&json!({
                "email": "normal@ephor.local",
                "display_name": "Normal Local",
                "password": normal_pass,
                "role": "viewer"
            }))
            .send()
            .await
            .expect("create normal local")
            .status(),
        StatusCode::CREATED
    );
    let no_redirect = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("http client");
    let local_denied = no_redirect
        .post(format!("{}/api/v1/auth/login", server.base_url()))
        .json(&json!({ "email": "normal@ephor.local", "password": normal_pass }))
        .send()
        .await
        .expect("normal local login");
    assert_eq!(local_denied.status(), StatusCode::FORBIDDEN);

    // Pin IdP's public JWKS statically in PostgreSQL (`pinned_jwks_json`).
    let pinned_jwks = idp.state.jwks_json();
    let create_resp = admin
        .post("/api/v1/organizations/default/auth/oidc")
        .json(&json!({
            "slug": "airgap-idp",
            "display_name": "Air-Gapped OIDC",
            "issuer_url": idp.issuer_url,
            "client_id": "ephor-airgap-client",
            "pinned_jwks_json": pinned_jwks,
            "group_mappings": [{ "idp_group": "ops", "org_role": "viewer" }],
            "enabled": true
        }))
        .send()
        .await
        .expect("create pinned provider");
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created: Value = create_resp.json().await.expect("created json");
    assert_eq!(created["pinned_jwks_enabled"], true);

    // Full PKCE login succeeds with ZERO HTTP fetches to `/jwks`!
    let (cb_resp, _) = run_oidc_login_flow(
        &no_redirect,
        server.base_url(),
        server.base_url(),
        "airgap-idp",
        None,
    )
    .await;
    assert_eq!(cb_resp.status(), StatusCode::FOUND);
    assert_eq!(
        idp.state.jwks_hits(),
        0,
        "offline pinned JWKS mode must make ZERO HTTP requests to IdP /jwks"
    );

    let session_cookie = cb_resp
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("ephor_session="))
        .expect("session cookie")
        .split(';')
        .next()
        .expect("pair")
        .to_string();

    let me: Value = no_redirect
        .get(format!("{}/api/v1/auth/me", server.base_url()))
        .header(COOKIE, &session_cookie)
        .send()
        .await
        .expect("GET /auth/me")
        .json()
        .await
        .expect("me json");
    assert_eq!(me["user"]["email"], "airgap@corp.example");
    assert_eq!(me["organization_roles"][0]["role"], "viewer");
    assert_eq!(me["auth_modes"]["local_auth_enabled"], false);
    assert_eq!(me["auth_modes"]["break_glass_enabled"], true);
    assert_eq!(me["auth_modes"]["oidc_enabled"], true);

    server.shutdown().await;
    idp.shutdown();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn oidc_uses_hardened_outbound_http_client_with_private_ca_tls_bundle() {
    ephor_server::net::ensure_rustls_crypto_provider();

    // Generate an ephemeral private CA and server certificate for 127.0.0.1 using rcgen.
    #[allow(deprecated)]
    let crypto_provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut ca_params = CertificateParams::new(Vec::new()).expect("ca params");
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "ephor Private OIDC Test Root CA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-signed ca");
    let ca_pem = ca_cert.pem();

    let mut leaf_params = CertificateParams::new(Vec::new()).expect("leaf params");
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "127.0.0.1");
    leaf_params.subject_alt_names = vec![SanType::IpAddress(IpAddr::V4(
        std::net::Ipv4Addr::LOCALHOST,
    ))];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate().expect("leaf key");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_cert, &ca_key)
        .expect("signed leaf");

    let tls_cfg = RustlsServerConfig::builder_with_provider(crypto_provider)
        .with_safe_default_protocol_versions()
        .expect("safe TLS versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf_cert.der().clone(), ca_cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
        .expect("rustls server config");
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tls idp");
    let addr = listener.local_addr().expect("tls idp addr");
    let issuer_url = format!("https://{addr}");

    let initial_key = Arc::new(generate_ephemeral_rsa_signing_key("tls-key-1"));
    let initial_pub = initial_key.as_verification_key();
    let idp_state = Arc::new(MockIdpState {
        issuer: issuer_url.clone(),
        expected_client_id: "ephor-tls-client".to_string(),
        expected_client_secret: None,
        active_key: Mutex::new(initial_key),
        published_keys: Mutex::new(vec![initial_pub]),
        next_user: Mutex::new(MockIdpUser {
            sub: "sub-tls-1".to_string(),
            email: "tlsuser@corp.example".to_string(),
            name: "Private CA User".to_string(),
            groups: vec![],
        }),
        codes: Mutex::new(HashMap::new()),
        discovery_hits: AtomicUsize::new(0),
        jwks_hits: AtomicUsize::new(0),
        token_hits: AtomicUsize::new(0),
    });

    // Serve our axum mock OIDC IdP over real TLS using tokio-rustls + hyper!
    let idp_router = build_mock_idp_router(&idp_state);
    let tls_task = tokio::spawn(async move {
        use hyper::server::conn::http1;
        use hyper_util::rt::TokioIo;
        use tower::ServiceExt as _;

        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let router = idp_router.clone();
            tokio::spawn(async move {
                let Ok(tls_stream) = acceptor.accept(tcp).await else {
                    return;
                };
                let io = TokioIo::new(tls_stream);
                let svc = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let router = router.clone();
                        async move {
                            let axum_req = req.map(axum::body::Body::new);
                            Ok::<_, std::convert::Infallible>(
                                router
                                    .oneshot(axum_req)
                                    .await
                                    .expect("infallible axum router"),
                            )
                        }
                    },
                );
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    let keyring = test_keyring();

    // Build an OutboundHttpClient trusting ONLY our private CA (HTTPS-only, allow_http=false!).
    let policy = SsrfPolicy::new()
        .allow_loopback_for_tests()
        .allow_cidr("127.0.0.0/8")
        .expect("allow loopback cidr");
    let outbound_with_ca = OutboundHttpClient::new(
        OutboundHttpConfig::with_ssrf_policy(policy)
            .with_extra_ca_cert_pem(ca_pem.as_bytes())
            .with_proxy(ProxyMode::Disabled)
            .with_redirect_mode(RedirectMode::None),
    )
    .expect("build outbound client with private CA");

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(keyring),
        outbound_http: Some(outbound_with_ca),
        ..TestServerOptions::default()
    })
    .await
    else {
        tls_task.abort();
        return;
    };

    let admin = AuthClient::login(server.base_url(), ADMIN_EMAIL, ADMIN_PASS).await;
    assert_eq!(
        admin
            .post("/api/v1/organizations/default/auth/oidc")
            .json(&json!({
                "slug": "private-ca-idp",
                "display_name": "Private PKI OIDC",
                "issuer_url": issuer_url,
                "client_id": "ephor-tls-client",
                "enabled": true
            }))
            .send()
            .await
            .expect("create private CA provider")
            .status(),
        StatusCode::CREATED
    );

    // Browser client also trusts our private CA so it can follow the redirect to the HTTPS IdP /authorize.
    let ca_reqwest_cert =
        reqwest::Certificate::from_pem(ca_pem.as_bytes()).expect("parse ca cert for test browser");
    let browser = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .add_root_certificate(ca_reqwest_cert)
        .build()
        .expect("browser client");

    let (cb_resp, _) = run_oidc_login_flow(
        &browser,
        server.base_url(),
        server.base_url(),
        "private-ca-idp",
        None,
    )
    .await;
    assert_eq!(
        cb_resp.status(),
        StatusCode::FOUND,
        "HTTPS OIDC login through OutboundHttpClient with private PEM CA bundle must succeed"
    );
    assert_eq!(idp_state.jwks_hits(), 1);

    server.shutdown().await;
    tls_task.abort();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn oidc_login_preserves_manual_org_and_team_memberships_when_group_mappings_empty_and_protects_last_admin(
) {
    let keyring = test_keyring();
    let idp = MockOidcIdp::spawn(
        "ephor-manual-roles-client",
        None,
        MockIdpUser {
            sub: "sub-manual-admin-1".to_string(),
            email: "manual-admin@corp.example".to_string(),
            name: "Manual Admin".to_string(),
            groups: vec!["some-unmapped-group".to_string()],
        },
    )
    .await;

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(keyring),
        outbound_http: Some(test_loopback_http_client()),
        ..TestServerOptions::default()
    })
    .await
    else {
        idp.shutdown();
        return;
    };

    let admin = AuthClient::login(server.base_url(), ADMIN_EMAIL, ADMIN_PASS).await;

    // Create a manual team & project.
    assert_eq!(
        admin
            .post("/api/v1/organizations/default/teams")
            .json(&json!({ "slug": "manual-sec", "name": "Manual Security" }))
            .send()
            .await
            .expect("create manual team")
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        admin
            .post("/api/v1/organizations/default/projects")
            .json(&json!({ "slug": "vault-core", "name": "Vault Core" }))
            .send()
            .await
            .expect("create project")
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        admin
            .put("/api/v1/organizations/default/teams/manual-sec/projects/vault-core")
            .json(&json!({ "role": "developer" }))
            .send()
            .await
            .expect("bind team")
            .status(),
        StatusCode::OK
    );

    // Configure OIDC provider with EMPTY group_mappings = [] (SSO authentication only; roles managed manually in ephor).
    assert_eq!(
        admin
            .post("/api/v1/organizations/default/auth/oidc")
            .json(&json!({
                "slug": "manual-sso",
                "display_name": "Manual Roles SSO",
                "issuer_url": idp.issuer_url,
                "client_id": "ephor-manual-roles-client",
                "group_mappings": [],
                "enabled": true
            }))
            .send()
            .await
            .expect("create oidc provider")
            .status(),
        StatusCode::CREATED
    );

    let no_redirect = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("http client");

    // 1. First OIDC login JIT-provisions `manual-admin@corp.example`.
    let (cb1, _) = run_oidc_login_flow(
        &no_redirect,
        server.base_url(),
        server.base_url(),
        "manual-sso",
        None,
    )
    .await;
    assert_eq!(cb1.status(), StatusCode::FOUND);

    let manual_user_id: uuid::Uuid =
        sqlx::query_scalar("SELECT id FROM users WHERE email = 'manual-admin@corp.example'")
            .fetch_one(server.pool())
            .await
            .expect("jit user exists");

    // 2. Org Admin manually grants `admin` org role AND `manual-sec` team membership in ephor!
    sqlx::query(
        "INSERT INTO organization_members (organization_id, user_id, role)
         VALUES ($1, $2, 'admin')
         ON CONFLICT (organization_id, user_id) DO UPDATE SET role = 'admin'",
    )
    .bind(server.default_organization().id)
    .bind(manual_user_id)
    .execute(server.pool())
    .await
    .expect("grant manual admin");

    let team_id: uuid::Uuid = sqlx::query_scalar(
        "SELECT id FROM teams WHERE organization_id = $1 AND slug = 'manual-sec'",
    )
    .bind(server.default_organization().id)
    .fetch_one(server.pool())
    .await
    .expect("team id");

    sqlx::query("INSERT INTO team_members (team_id, user_id) VALUES ($1, $2)")
        .bind(team_id)
        .bind(manual_user_id)
        .execute(server.pool())
        .await
        .expect("grant manual team");

    // 3. Second OIDC login with `group_mappings = []`: MUST preserve BOTH manual Admin org role & manual-sec team!
    let (cb2, _) = run_oidc_login_flow(
        &no_redirect,
        server.base_url(),
        server.base_url(),
        "manual-sso",
        None,
    )
    .await;
    assert_eq!(cb2.status(), StatusCode::FOUND);
    let cookie2 = cb2
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("ephor_session="))
        .expect("session cookie")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_string();

    let me: Value = no_redirect
        .get(format!("{}/api/v1/auth/me", server.base_url()))
        .header(COOKIE, &cookie2)
        .send()
        .await
        .expect("GET /auth/me")
        .json()
        .await
        .expect("me json");
    assert_eq!(
        me["organization_roles"][0]["role"], "admin",
        "OIDC login with empty group_mappings MUST preserve manually assigned Admin role"
    );
    let teams: Vec<String> = sqlx::query_scalar(
        "SELECT t.slug FROM team_members tm JOIN teams t ON t.id = tm.team_id
         WHERE tm.user_id = $1",
    )
    .bind(manual_user_id)
    .fetch_all(server.pool())
    .await
    .expect("query teams");
    assert_eq!(
        teams,
        vec!["manual-sec".to_string()],
        "OIDC login with empty group_mappings MUST preserve manually assigned Team membership"
    );

    // 4. Even if an org-role mapping is configured AND this user is the SOLE remaining Admin
    //    of the organization, losing their IdP admin group MUST NOT lock out the org by removing
    //    the last Admin!
    let bootstrap_admin_id: uuid::Uuid =
        sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
            .bind(ADMIN_EMAIL)
            .fetch_one(server.pool())
            .await
            .expect("bootstrap admin id");
    sqlx::query("DELETE FROM organization_members WHERE organization_id = $1 AND user_id = $2")
        .bind(server.default_organization().id)
        .bind(bootstrap_admin_id)
        .execute(server.pool())
        .await
        .expect("leave manual_user as sole org admin");

    let provider_id: uuid::Uuid =
        sqlx::query_scalar("SELECT id FROM oidc_providers WHERE slug = 'manual-sso'")
            .fetch_one(server.pool())
            .await
            .expect("provider id");
    sqlx::query(
        "UPDATE oidc_providers
         SET group_mappings_json = '[{\"idp_group\":\"corp-admins\",\"org_role\":\"admin\"}]'::jsonb
         WHERE id = $1",
    )
    .bind(provider_id)
    .execute(server.pool())
    .await
    .expect("update mappings");

    let (cb3, _) = run_oidc_login_flow(
        &no_redirect,
        server.base_url(),
        server.base_url(),
        "manual-sso",
        None,
    )
    .await;
    assert_eq!(cb3.status(), StatusCode::FOUND);

    let remaining_role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM organization_members WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(server.default_organization().id)
    .bind(manual_user_id)
    .fetch_optional(server.pool())
    .await
    .expect("remaining role");
    assert_eq!(
        remaining_role.as_deref(),
        Some("admin"),
        "OIDC group sync MUST NEVER remove the sole remaining Organization Admin"
    );

    server.shutdown().await;
    idp.shutdown();
}

#[tokio::test]
async fn oidc_verify_connection_before_save_and_test_endpoint() {
    let keyring = test_keyring();
    let idp = MockOidcIdp::spawn(
        "ephor-verify-client",
        None,
        MockIdpUser {
            sub: "sub-verify-1".to_string(),
            email: "verify@corp.example".to_string(),
            name: "Verify User".to_string(),
            groups: vec![],
        },
    )
    .await;

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(keyring),
        outbound_http: Some(test_loopback_http_client()),
        ..TestServerOptions::default()
    })
    .await
    else {
        idp.shutdown();
        return;
    };

    let admin = AuthClient::login(server.base_url(), ADMIN_EMAIL, ADMIN_PASS).await;

    // 1. Unreachable issuer with verify_connection: true returns 422 and writes zero rows/secrets.
    let bad = admin
        .post("/api/v1/organizations/default/auth/oidc")
        .json(&json!({
            "slug": "broken-idp",
            "display_name": "Broken IdP",
            "issuer_url": format!("{}/nonexistent", idp.issuer_url),
            "client_id": "ephor-verify-client",
            "client_secret": "not-persisted",
            "enabled": true,
            "verify_connection": true
        }))
        .send()
        .await
        .expect("bad oidc");
    assert_eq!(bad.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let provider_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM oidc_providers")
        .fetch_one(server.pool())
        .await
        .unwrap();
    let secret_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM encrypted_secrets")
        .fetch_one(server.pool())
        .await
        .unwrap();
    assert_eq!(provider_count, 0);
    assert_eq!(secret_count, 0);

    // 2. Valid discovery + JWKS succeeds (201) and POST .../test returns ok: true.
    let ok = admin
        .post("/api/v1/organizations/default/auth/oidc")
        .json(&json!({
            "slug": "verified-idp",
            "display_name": "Verified IdP",
            "issuer_url": idp.issuer_url,
            "client_id": "ephor-verify-client",
            "enabled": true,
            "verify_connection": true
        }))
        .send()
        .await
        .expect("good oidc");
    assert_eq!(ok.status(), StatusCode::CREATED);

    let test_resp: Value = admin
        .post("/api/v1/organizations/default/auth/oidc/verified-idp/test")
        .send()
        .await
        .expect("test oidc")
        .json()
        .await
        .expect("json");
    assert_eq!(test_resp["ok"], true, "oidc test: {test_resp}");

    server.shutdown().await;
    idp.shutdown();
}
