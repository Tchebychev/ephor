use std::time::Duration;

use chrono::{DateTime, Utc};
use ephor_server::app;
use ephor_server::auth::session::sha256_hex;
use ephor_server::auth::{
    bootstrap_admin_user, resolve_or_provision_identity, AuthError, AuthIdentity, AuthMethod,
};
use ephor_server::config::ServerConfig;
use ephor_server::state::AppState;
use ephor_server::test_harness::{TestDb, TestServer, TestServerOptions};
use reqwest::header::{COOKIE, ORIGIN, SET_COOKIE};
use reqwest::StatusCode;
use serde_json::{json, Value};
use tokio::net::TcpListener;

const ADMIN_EMAIL: &str = "admin@ephor.local";
const ADMIN_PASS: &str = "Correct-Horse-Battery-42!";

fn extract_session_cookie(resp: &reqwest::Response) -> (String, String) {
    let raw_header = resp
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("ephor_session="))
        .expect("response must include Set-Cookie for ephor_session")
        .to_string();

    let pair = raw_header
        .split(';')
        .next()
        .expect("cookie header must contain name=value")
        .to_string();
    (pair, raw_header)
}

fn assert_strict_security_headers(resp: &reqwest::Response) {
    let csp = resp
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .expect("Content-Security-Policy header must be present");
    assert!(
        csp.contains("script-src 'self'"),
        "CSP must restrict scripts to 'self': {csp}"
    );
    assert!(
        !csp.contains("script-src 'self' 'unsafe-inline'")
            && !csp.contains("script-src 'unsafe-inline'"),
        "CSP must not allow unsafe-inline scripts: {csp}"
    );
    assert_eq!(
        resp.headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        resp.headers()
            .get("referrer-policy")
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    assert_eq!(
        resp.headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn bootstrap_admin_login_sets_argon2id_hash_opaque_cookie_and_me_payload() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        session_cookie_secure: true,
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    // Bootstrap is idempotent even when re-invoked with a different password.
    let first_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(ADMIN_EMAIL)
        .fetch_one(server.pool())
        .await
        .expect("bootstrap admin must exist");
    let second = bootstrap_admin_user(
        server.pool(),
        server.default_organization().id,
        ADMIN_EMAIL,
        "Different-Password-99!",
        "Bootstrap Admin",
        true,
    )
    .await
    .expect("idempotent re-bootstrap must succeed");
    assert_eq!(second.id, first_id);

    // Stored hash must be Argon2id, never plaintext.
    let stored_hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(first_id)
        .fetch_one(server.pool())
        .await
        .expect("password_hash must exist");
    assert!(
        stored_hash.starts_with("$argon2id$"),
        "expected Argon2id PHC hash, got {stored_hash}"
    );
    assert!(!stored_hash.contains(ADMIN_PASS));

    let client = reqwest::Client::new();

    // Unauthenticated /auth/me must return 401.
    let unauth = client
        .get(format!("{}/api/v1/auth/me", server.base_url()))
        .send()
        .await
        .expect("GET /auth/me");
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Wrong password returns 401.
    let bad_login = client
        .post(format!("{}/api/v1/auth/login", server.base_url()))
        .json(&json!({ "email": ADMIN_EMAIL, "password": "wrong-password-123" }))
        .send()
        .await
        .expect("POST /auth/login");
    assert_eq!(bad_login.status(), StatusCode::UNAUTHORIZED);

    // Valid login succeeds and sets HttpOnly; SameSite=Lax; Secure opaque cookie.
    let login_resp = client
        .post(format!("{}/api/v1/auth/login", server.base_url()))
        .json(&json!({ "email": ADMIN_EMAIL, "password": ADMIN_PASS }))
        .send()
        .await
        .expect("POST /auth/login");
    assert_eq!(login_resp.status(), StatusCode::OK);

    assert_strict_security_headers(&login_resp);

    let (cookie_pair, raw_set_cookie) = extract_session_cookie(&login_resp);
    let raw_token = cookie_pair
        .strip_prefix("ephor_session=")
        .expect("cookie value");
    assert!(
        raw_set_cookie.contains("HttpOnly"),
        "missing HttpOnly: {raw_set_cookie}"
    );
    assert!(
        raw_set_cookie.contains("SameSite=Lax"),
        "missing SameSite=Lax: {raw_set_cookie}"
    );
    assert!(
        raw_set_cookie.contains("Secure"),
        "missing Secure: {raw_set_cookie}"
    );
    assert!(
        raw_set_cookie.contains("Path=/"),
        "missing Path=/: {raw_set_cookie}"
    );

    // PostgreSQL must store ONLY the SHA-256 hash, never the raw opaque token.
    let stored_hashes: Vec<String> = sqlx::query_scalar("SELECT token_hash FROM sessions")
        .fetch_all(server.pool())
        .await
        .expect("select sessions");
    assert_eq!(stored_hashes.len(), 1);
    assert_ne!(stored_hashes[0], raw_token);
    assert_eq!(stored_hashes[0].len(), 64);

    let login_body: Value = login_resp.json().await.expect("login json");
    let csrf_token = login_body["csrf_token"]
        .as_str()
        .expect("csrf_token must be present")
        .to_string();
    assert_ne!(csrf_token, "");
    assert_eq!(login_body["user"]["email"], ADMIN_EMAIL);

    // GET /api/v1/auth/me returns user, roles, CSRF token, and active auth modes.
    let me_resp = client
        .get(format!("{}/api/v1/auth/me", server.base_url()))
        .header(COOKIE, &cookie_pair)
        .send()
        .await
        .expect("GET /auth/me");
    assert_eq!(me_resp.status(), StatusCode::OK);
    let me_body: Value = me_resp.json().await.expect("me json");
    assert_eq!(me_body["user"]["email"], ADMIN_EMAIL);
    assert_eq!(me_body["csrf_token"], csrf_token);
    assert_eq!(me_body["auth_modes"]["local_auth_enabled"], true);
    assert_eq!(me_body["organization_roles"][0]["role"], "admin");

    server.shutdown().await;
}

#[tokio::test]
async fn logout_revokes_session_immediately_across_separate_router_instances() {
    let Some(server_a) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    // Spawn a second independent axum Router instance backed by the SAME PostgreSQL database
    // (simulating two Kubernetes API replicas behind a load balancer).
    let mut cfg_b = ServerConfig::with_defaults(server_a.database_url());
    cfg_b.session_cookie_secure = false;
    let state_b = AppState::from_config(
        &cfg_b,
        server_a.pool().clone(),
        server_a.default_organization().clone(),
    );
    let router_b = app::build_router(state_b);
    let listener_b = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind replica B");
    let addr_b = listener_b.local_addr().expect("addr B");
    let base_b = format!("http://{addr_b}");
    let task_b = tokio::spawn(async move {
        let _ = axum::serve(listener_b, router_b).await;
    });

    let client = reqwest::Client::new();

    // Login on replica A.
    let login_resp = client
        .post(format!("{}/api/v1/auth/login", server_a.base_url()))
        .json(&json!({ "email": ADMIN_EMAIL, "password": ADMIN_PASS }))
        .send()
        .await
        .expect("login on A");
    assert_eq!(login_resp.status(), StatusCode::OK);
    let (cookie_pair, _) = extract_session_cookie(&login_resp);
    let csrf_token = login_resp.json::<Value>().await.expect("json")["csrf_token"]
        .as_str()
        .expect("csrf")
        .to_string();

    // Session works immediately on replica B.
    let me_b_before = client
        .get(format!("{base_b}/api/v1/auth/me"))
        .header(COOKIE, &cookie_pair)
        .send()
        .await
        .expect("me on B");
    assert_eq!(me_b_before.status(), StatusCode::OK);

    // Logout on replica A (requires valid CSRF headers).
    let logout_a = client
        .post(format!("{}/api/v1/auth/logout", server_a.base_url()))
        .header(COOKIE, &cookie_pair)
        .header(ORIGIN, server_a.base_url())
        .header("X-CSRF-Token", &csrf_token)
        .send()
        .await
        .expect("logout on A");
    assert_eq!(logout_a.status(), StatusCode::NO_CONTENT);

    // Replica B immediately rejects the revoked session cookie.
    let me_b_after = client
        .get(format!("{base_b}/api/v1/auth/me"))
        .header(COOKIE, &cookie_pair)
        .send()
        .await
        .expect("me on B after logout");
    assert_eq!(me_b_after.status(), StatusCode::UNAUTHORIZED);

    task_b.abort();
    server_a.shutdown().await;
}

#[tokio::test]
async fn csrf_guard_rejects_missing_or_mismatched_origin_and_token_and_accepts_valid() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let client = reqwest::Client::new();
    let login_resp = client
        .post(format!("{}/api/v1/auth/login", server.base_url()))
        .json(&json!({ "email": ADMIN_EMAIL, "password": ADMIN_PASS }))
        .send()
        .await
        .expect("login");
    let (cookie_pair, _) = extract_session_cookie(&login_resp);
    let csrf_token = login_resp.json::<Value>().await.expect("json")["csrf_token"]
        .as_str()
        .expect("csrf")
        .to_string();

    // 1. Missing X-CSRF-Token -> 403.
    let r1 = client
        .post(format!("{}/api/v1/auth/logout", server.base_url()))
        .header(COOKIE, &cookie_pair)
        .header(ORIGIN, server.base_url())
        .send()
        .await
        .expect("logout missing csrf");
    assert_eq!(r1.status(), StatusCode::FORBIDDEN);

    // 2. Wrong X-CSRF-Token -> 403.
    let r2 = client
        .post(format!("{}/api/v1/auth/logout", server.base_url()))
        .header(COOKIE, &cookie_pair)
        .header(ORIGIN, server.base_url())
        .header("X-CSRF-Token", "wrong-csrf-token")
        .send()
        .await
        .expect("logout wrong csrf");
    assert_eq!(r2.status(), StatusCode::FORBIDDEN);

    // 3. Mismatched Origin even with valid X-CSRF-Token -> 403.
    let r3 = client
        .post(format!("{}/api/v1/auth/logout", server.base_url()))
        .header(COOKIE, &cookie_pair)
        .header(ORIGIN, "https://evil.example")
        .header("X-CSRF-Token", &csrf_token)
        .send()
        .await
        .expect("logout evil origin");
    assert_eq!(r3.status(), StatusCode::FORBIDDEN);

    // 4. Cross-site Sec-Fetch-Site even with valid X-CSRF-Token -> 403.
    let r4 = client
        .post(format!("{}/api/v1/auth/logout", server.base_url()))
        .header(COOKIE, &cookie_pair)
        .header("Sec-Fetch-Site", "cross-site")
        .header("X-CSRF-Token", &csrf_token)
        .send()
        .await
        .expect("logout cross-site");
    assert_eq!(r4.status(), StatusCode::FORBIDDEN);

    // 5. Missing BOTH Origin and Sec-Fetch-Site -> 403.
    let r5 = client
        .post(format!("{}/api/v1/auth/logout", server.base_url()))
        .header(COOKIE, &cookie_pair)
        .header("X-CSRF-Token", &csrf_token)
        .send()
        .await
        .expect("logout missing origin & sec-fetch-site");
    assert_eq!(r5.status(), StatusCode::FORBIDDEN);

    // 6. Valid Sec-Fetch-Site: same-origin + valid X-CSRF-Token -> 204!
    let r6 = client
        .post(format!("{}/api/v1/auth/logout", server.base_url()))
        .header(COOKIE, &cookie_pair)
        .header("Sec-Fetch-Site", "same-origin")
        .header("X-CSRF-Token", &csrf_token)
        .send()
        .await
        .expect("logout valid");
    assert_eq!(r6.status(), StatusCode::NO_CONTENT);

    server.shutdown().await;
}

#[tokio::test]
async fn login_rate_limiter_blocks_after_threshold_with_429() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        login_rate_limit_max_attempts: 3,
        login_rate_limit_window: Duration::from_secs(60),
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let client = reqwest::Client::new();
    for attempt in 1..=3 {
        let resp = client
            .post(format!("{}/api/v1/auth/login", server.base_url()))
            .json(&json!({ "email": ADMIN_EMAIL, "password": "bad-password-attempt" }))
            .send()
            .await
            .expect("failed login attempt");
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "attempt #{attempt} should return 401 before rate limit kicks in"
        );
    }

    // 4th attempt is rate-limited even with the correct password.
    let blocked = client
        .post(format!("{}/api/v1/auth/login", server.base_url()))
        .json(&json!({ "email": ADMIN_EMAIL, "password": ADMIN_PASS }))
        .send()
        .await
        .expect("rate-limited login attempt");
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(
        blocked.headers().contains_key("retry-after"),
        "429 response should include Retry-After header"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn local_auth_disabled_blocks_normal_users_and_honors_break_glass_flag() {
    // Mode A: local_auth_enabled = false, break_glass_enabled = true
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        local_auth_enabled: false,
        break_glass_enabled: true,
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    // Create a normal (non-break-glass) local user in DB.
    let hash = ephor_server::auth::password::hash_password("Normal-User-Pass-123!")
        .await
        .expect("hash password");
    sqlx::query(
        "INSERT INTO users (email, display_name, password_hash, is_active, is_break_glass)
         VALUES ($1, $2, $3, TRUE, FALSE)",
    )
    .bind("dev@ephor.local")
    .bind("Dev User")
    .bind(&hash)
    .execute(server.pool())
    .await
    .expect("insert normal user");

    let client = reqwest::Client::new();

    // Normal user cannot log in when local_auth_enabled = false.
    let normal_resp = client
        .post(format!("{}/api/v1/auth/login", server.base_url()))
        .json(&json!({ "email": "dev@ephor.local", "password": "Normal-User-Pass-123!" }))
        .send()
        .await
        .expect("normal user login");
    assert_eq!(normal_resp.status(), StatusCode::FORBIDDEN);

    // Break-glass bootstrap admin CAN still log in when break_glass_enabled = true.
    let bg_resp = client
        .post(format!("{}/api/v1/auth/login", server.base_url()))
        .json(&json!({ "email": ADMIN_EMAIL, "password": ADMIN_PASS }))
        .send()
        .await
        .expect("break-glass login");
    assert_eq!(bg_resp.status(), StatusCode::OK);

    server.shutdown().await;

    // Mode B: local_auth_enabled = false, break_glass_enabled = false -> even break-glass blocked!
    let Some(server_locked) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        local_auth_enabled: false,
        break_glass_enabled: false,
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let locked_resp = client
        .post(format!("{}/api/v1/auth/login", server_locked.base_url()))
        .json(&json!({ "email": ADMIN_EMAIL, "password": ADMIN_PASS }))
        .send()
        .await
        .expect("locked login");
    assert_eq!(locked_resp.status(), StatusCode::FORBIDDEN);

    server_locked.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn session_respects_sliding_and_absolute_ttl() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        session_sliding_ttl: Duration::from_secs(30),
        session_absolute_ttl: Duration::from_secs(60),
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let client = reqwest::Client::new();
    let login_resp = client
        .post(format!("{}/api/v1/auth/login", server.base_url()))
        .json(&json!({ "email": ADMIN_EMAIL, "password": ADMIN_PASS }))
        .send()
        .await
        .expect("login");
    assert_eq!(login_resp.status(), StatusCode::OK);
    let (cookie_pair, _) = extract_session_cookie(&login_resp);
    let raw_cookie_token = cookie_pair
        .strip_prefix("ephor_session=")
        .expect("ephor_session= prefix");
    let token_hash = sha256_hex(raw_cookie_token);

    // 1. Backdate sliding_expires_at (still active) and touch /auth/me: sliding TTL must extend
    //    forward without exceeding absolute_expires_at.
    let (backdated_sliding, original_absolute): (DateTime<Utc>, DateTime<Utc>) = sqlx::query_as(
        "UPDATE sessions
         SET sliding_expires_at = now() + INTERVAL '5 seconds'
         WHERE token_hash = $1
         RETURNING sliding_expires_at, absolute_expires_at",
    )
    .bind(&token_hash)
    .fetch_one(server.pool())
    .await
    .expect("backdate sliding_expires_at");

    let r1 = client
        .get(format!("{}/api/v1/auth/me", server.base_url()))
        .header(COOKIE, &cookie_pair)
        .send()
        .await
        .expect("first touch");
    assert_eq!(r1.status(), StatusCode::OK);

    let refreshed_sliding: DateTime<Utc> =
        sqlx::query_scalar("SELECT sliding_expires_at FROM sessions WHERE token_hash = $1")
            .bind(&token_hash)
            .fetch_one(server.pool())
            .await
            .expect("read refreshed sliding_expires_at");
    assert!(
        refreshed_sliding > backdated_sliding,
        "touching /auth/me must extend sliding_expires_at"
    );
    assert!(
        refreshed_sliding <= original_absolute,
        "refreshed sliding_expires_at must remain capped at absolute_expires_at"
    );

    // 2. When remaining absolute lifetime < sliding_ttl, touching /auth/me caps sliding_expires_at
    //    exactly at absolute_expires_at.
    let capped_absolute: DateTime<Utc> = sqlx::query_scalar(
        "UPDATE sessions
         SET sliding_expires_at = now() + INTERVAL '5 seconds',
             absolute_expires_at = now() + INTERVAL '10 seconds'
         WHERE token_hash = $1
         RETURNING absolute_expires_at",
    )
    .bind(&token_hash)
    .fetch_one(server.pool())
    .await
    .expect("shorten absolute_expires_at");

    let r2 = client
        .get(format!("{}/api/v1/auth/me", server.base_url()))
        .header(COOKIE, &cookie_pair)
        .send()
        .await
        .expect("touch near absolute ceiling");
    assert_eq!(r2.status(), StatusCode::OK);

    let capped_sliding: DateTime<Utc> =
        sqlx::query_scalar("SELECT sliding_expires_at FROM sessions WHERE token_hash = $1")
            .bind(&token_hash)
            .fetch_one(server.pool())
            .await
            .expect("read capped sliding_expires_at");
    assert_eq!(
        capped_sliding, capped_absolute,
        "sliding_expires_at must cap at absolute_expires_at"
    );

    // 3. Past sliding TTL (idle session) -> MUST return 401 even if absolute TTL is in the future.
    sqlx::query(
        "UPDATE sessions
         SET sliding_expires_at = now() - INTERVAL '1 second',
             absolute_expires_at = now() + INTERVAL '60 seconds'
         WHERE token_hash = $1",
    )
    .bind(&token_hash)
    .execute(server.pool())
    .await
    .expect("expire sliding TTL");

    let idle_resp = client
        .get(format!("{}/api/v1/auth/me", server.base_url()))
        .header(COOKIE, &cookie_pair)
        .send()
        .await
        .expect("touch past sliding ttl");
    assert_eq!(idle_resp.status(), StatusCode::UNAUTHORIZED);

    // 4. Past absolute TTL -> MUST return 401 even if sliding_expires_at is still in the future.
    sqlx::query(
        "UPDATE sessions
         SET sliding_expires_at = now() + INTERVAL '30 seconds',
             absolute_expires_at = now() - INTERVAL '1 second'
         WHERE token_hash = $1",
    )
    .bind(&token_hash)
    .execute(server.pool())
    .await
    .expect("expire absolute TTL");

    let abs_resp = client
        .get(format!("{}/api/v1/auth/me", server.base_url()))
        .header(COOKIE, &cookie_pair)
        .send()
        .await
        .expect("touch past absolute ttl");
    assert_eq!(abs_resp.status(), StatusCode::UNAUTHORIZED);

    server.shutdown().await;
}

#[tokio::test]
async fn auth_provider_identity_resolution_never_silently_merges_by_email() {
    let Some(db) = TestDb::with_migrations().await else {
        return;
    };

    let org = ephor_server::db::bootstrap_default_organization(
        db.pool(),
        "default",
        "Default Organization",
    )
    .await
    .expect("bootstrap org");

    // Existing local user with email alice@example.com.
    bootstrap_admin_user(
        db.pool(),
        org.id,
        "alice@example.com",
        "Alice-Local-Pass-42!",
        "Alice Local",
        false,
    )
    .await
    .expect("create local user");

    // An OIDC provider presenting the same email with a new (provider_id, sub) MUST NOT merge!
    let conflict = resolve_or_provision_identity(
        db.pool(),
        &AuthIdentity {
            provider_type: AuthMethod::Oidc,
            provider_id: "oidc-keycloak".to_string(),
            subject: "sub-12345".to_string(),
            email: "alice@example.com".to_string(),
            display_name: "Alice SSO".to_string(),
            groups: vec!["appsec".to_string()],
        },
    )
    .await;

    assert!(
        matches!(conflict, Err(AuthError::IdentityConflict(_))),
        "expected IdentityConflict when different provider presents existing email, got {conflict:?}"
    );

    // Distinct email provisions cleanly and re-resolves idempotently by (provider_id, subject).
    let jit_user = resolve_or_provision_identity(
        db.pool(),
        &AuthIdentity {
            provider_type: AuthMethod::Oidc,
            provider_id: "oidc-keycloak".to_string(),
            subject: "sub-99999".to_string(),
            email: "bob@example.com".to_string(),
            display_name: "Bob SSO".to_string(),
            groups: vec![],
        },
    )
    .await
    .expect("JIT provisioning for new email should succeed");

    let again = resolve_or_provision_identity(
        db.pool(),
        &AuthIdentity {
            provider_type: AuthMethod::Oidc,
            provider_id: "oidc-keycloak".to_string(),
            subject: "sub-99999".to_string(),
            email: "bob.renamed@example.com".to_string(),
            display_name: "Bob Renamed".to_string(),
            groups: vec![],
        },
    )
    .await
    .expect("lookup by immutable (provider_id, subject) should return same user");
    assert_eq!(again.id, jit_user.id);

    db.cleanup().await;
}
