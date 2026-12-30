#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

use axum::body::Body;
use axum::http::{HeaderValue, Response};
use ephor_server::crypto::KeyRing;
use ephor_server::net::SsrfPolicy;
use reqwest::header::SET_COOKIE;
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use uuid::Uuid;

/// Authenticated cookie + CSRF token pair obtained via `POST /api/v1/auth/login`.
#[derive(Debug, Clone)]
pub struct AuthedSession {
    pub cookie: String,
    pub csrf: String,
}

/// Logs in via `POST /api/v1/auth/login` and extracts the `ephor_session=...` cookie pair and CSRF token.
pub async fn login_as(
    client: &Client,
    base_url: &str,
    email: &str,
    password: &str,
) -> AuthedSession {
    let response = client
        .post(format!("{base_url}/api/v1/auth/login"))
        .json(&json!({ "email": email, "password": password }))
        .send()
        .await
        .expect("POST /api/v1/auth/login request");
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "login failed for {email}: status={}",
        response.status()
    );
    let cookie = response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("ephor_session="))
        .expect("Set-Cookie header for ephor_session")
        .split(';')
        .next()
        .expect("cookie name=value pair")
        .to_string();
    let body: Value = response.json().await.expect("login response JSON");
    let csrf = body["csrf_token"]
        .as_str()
        .expect("csrf_token in login response")
        .to_string();
    AuthedSession { cookie, csrf }
}

/// Builds a deterministic test AEAD [`KeyRing`] (`v1`).
pub fn test_keyring() -> KeyRing {
    KeyRing::from_raw_key("v1", [0x5Au8; 32]).expect("valid test keyring")
}

/// Builds an [`SsrfPolicy`] that permits plaintext loopback HTTP (`127.0.0.0/8`) for local mock servers.
pub fn loopback_test_ssrf_policy() -> SsrfPolicy {
    SsrfPolicy::new()
        .allow_loopback_for_tests()
        .allow_cidr("127.0.0.0/8")
        .expect("valid loopback CIDR")
        .allow_http(true)
}

/// Encodes a Git pkt-line frame (`<4-hex-len><payload>`).
pub fn pkt_line(payload: &str) -> Vec<u8> {
    let mut packet = format!("{:04x}", payload.len() + 4).into_bytes();
    packet.extend_from_slice(payload.as_bytes());
    packet
}

/// Builds a Git Smart HTTP upload-pack advertisement response.
pub fn git_advertisement_response(body: Vec<u8>) -> Response<Body> {
    let mut response = Response::new(Body::from(body));
    response.headers_mut().insert(
        "content-type",
        HeaderValue::from_static("application/x-git-upload-pack-advertisement"),
    );
    response
}

/// RAII temporary directory guard that cleans up automatically on drop.
#[derive(Debug)]
pub struct TempDirGuard(PathBuf);

impl TempDirGuard {
    pub fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
