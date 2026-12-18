//! Opaque PostgreSQL-backed browser sessions with sliding + absolute TTLs and instant revocation.

use std::fmt;
use std::time::Duration;

use argon2::password_hash::rand_core::{OsRng, RngCore};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::auth::{AuthMethod, UserSummary};
use crate::error::ApiResult;

/// Canonical cookie name carrying the opaque 256-bit browser session token.
pub const SESSION_COOKIE_NAME: &str = "ephor_session";

/// Authenticated browser session loaded from PostgreSQL and attached to request extensions.
#[derive(Debug, Clone)]
pub struct AuthenticatedSession {
    /// Persistent session identifier.
    pub session_id: Uuid,
    /// Authenticated active user summary.
    pub user: UserSummary,
    /// Session-bound CSRF token (sent in `X-CSRF-Token` on mutating requests).
    pub csrf_token: String,
    /// Authentication method that established this session (`local`, `oidc`, `ldap`).
    pub auth_method: AuthMethod,
    /// Current sliding expiration timestamp (UTC).
    pub sliding_expires_at: DateTime<Utc>,
    /// Hard maximum expiration timestamp (UTC).
    pub absolute_expires_at: DateTime<Utc>,
}

/// Newly created session bundle returned to the login handler so it can emit `Set-Cookie`.
#[derive(Clone)]
pub struct CreatedSession {
    /// Opaque raw cookie secret (emitted ONCE in `Set-Cookie`, never persisted in plaintext).
    pub raw_cookie_token: String,
    /// Authenticated session metadata.
    pub session: AuthenticatedSession,
}

impl fmt::Debug for CreatedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedSession")
            .field("raw_cookie_token", &"[REDACTED]")
            .field("session", &self.session)
            .finish()
    }
}

/// Computes a lowercase 64-character hex SHA-256 digest of `raw`.
pub fn sha256_hex(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}

/// Generates 256 bits of cryptographic randomness encoded as URL-safe unpadded base64 (43 chars).
pub fn generate_random_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Persists a new PostgreSQL session storing ONLY the SHA-256 hash of the opaque cookie token.
pub async fn create_session(
    pool: &PgPool,
    user: UserSummary,
    auth_method: AuthMethod,
    sliding_ttl: Duration,
    absolute_ttl: Duration,
) -> ApiResult<CreatedSession> {
    let raw_cookie_token = generate_random_token();
    let token_hash = sha256_hex(&raw_cookie_token);
    let csrf_token = generate_random_token();

    let now = Utc::now();
    let abs_chrono =
        chrono::Duration::from_std(absolute_ttl).unwrap_or_else(|_| chrono::Duration::hours(24));
    let slide_chrono =
        chrono::Duration::from_std(sliding_ttl).unwrap_or_else(|_| chrono::Duration::hours(8));

    let absolute_expires_at = now + abs_chrono;
    let sliding_expires_at = (now + slide_chrono).min(absolute_expires_at);

    let session_id: Uuid = sqlx::query_scalar(
        "INSERT INTO sessions
            (user_id, token_hash, csrf_token, auth_method, last_seen_at, sliding_expires_at, absolute_expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id",
    )
    .bind(user.id)
    .bind(&token_hash)
    .bind(&csrf_token)
    .bind(auth_method.as_str())
    .bind(now)
    .bind(sliding_expires_at)
    .bind(absolute_expires_at)
    .fetch_one(pool)
    .await?;

    Ok(CreatedSession {
        raw_cookie_token,
        session: AuthenticatedSession {
            session_id,
            user,
            csrf_token,
            auth_method,
            sliding_expires_at,
            absolute_expires_at,
        },
    })
}

#[derive(sqlx::FromRow)]
struct SessionJoinRow {
    session_id: Uuid,
    csrf_token: String,
    auth_method: String,
    sliding_expires_at: DateTime<Utc>,
    absolute_expires_at: DateTime<Utc>,
    user_id: Uuid,
    email: String,
    display_name: String,
    is_active: bool,
    is_break_glass: bool,
}

/// Looks up an active, non-revoked, non-expired session by raw cookie token and extends its
/// sliding window (capped at `absolute_expires_at`) in a single atomic `UPDATE ... RETURNING`.
pub async fn validate_and_touch_session(
    pool: &PgPool,
    raw_cookie_token: &str,
    sliding_ttl: Duration,
) -> ApiResult<Option<AuthenticatedSession>> {
    if raw_cookie_token.is_empty() || raw_cookie_token.len() > 256 {
        return Ok(None);
    }

    let token_hash = sha256_hex(raw_cookie_token);
    let sliding_secs = sliding_ttl.as_secs_f64().max(1.0);

    let row: Option<SessionJoinRow> = sqlx::query_as(
        "UPDATE sessions s
         SET last_seen_at = now(),
             sliding_expires_at = LEAST(
                 now() + make_interval(secs => $2),
                 s.absolute_expires_at
             )
         FROM users u
         WHERE s.user_id = u.id
           AND s.token_hash = $1
           AND s.revoked_at IS NULL
           AND s.sliding_expires_at > now()
           AND s.absolute_expires_at > now()
           AND u.is_active = TRUE
         RETURNING
             s.id AS session_id,
             s.csrf_token,
             s.auth_method,
             s.sliding_expires_at,
             s.absolute_expires_at,
             u.id AS user_id,
             u.email,
             u.display_name,
             u.is_active,
             u.is_break_glass",
    )
    .bind(&token_hash)
    .bind(sliding_secs)
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    let auth_method = row
        .auth_method
        .parse::<AuthMethod>()
        .unwrap_or(AuthMethod::Local);

    Ok(Some(AuthenticatedSession {
        session_id: row.session_id,
        user: UserSummary {
            id: row.user_id,
            email: row.email,
            display_name: row.display_name,
            is_active: row.is_active,
            is_break_glass: row.is_break_glass,
        },
        csrf_token: row.csrf_token,
        auth_method,
        sliding_expires_at: row.sliding_expires_at,
        absolute_expires_at: row.absolute_expires_at,
    }))
}

/// Immediately revokes a session in PostgreSQL (visible to all API replicas on the next request).
pub async fn revoke_session(pool: &PgPool, session_id: Uuid) -> ApiResult<()> {
    sqlx::query(
        "UPDATE sessions
         SET revoked_at = now()
         WHERE id = $1 AND revoked_at IS NULL",
    )
    .bind(session_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Immediately revokes all active sessions belonging to `user_id`.
pub async fn revoke_all_user_sessions(pool: &PgPool, user_id: Uuid) -> ApiResult<u64> {
    let result = sqlx::query(
        "UPDATE sessions
         SET revoked_at = now()
         WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

/// Formats the `Set-Cookie` header value for an active session.
pub fn build_session_cookie_header(raw_token: &str, max_age: Duration, secure: bool) -> String {
    let secs = max_age.as_secs();
    if secure {
        format!(
            "{SESSION_COOKIE_NAME}={raw_token}; HttpOnly; Path=/; SameSite=Lax; Max-Age={secs}; Secure"
        )
    } else {
        format!("{SESSION_COOKIE_NAME}={raw_token}; HttpOnly; Path=/; SameSite=Lax; Max-Age={secs}")
    }
}

/// Formats the `Set-Cookie` header value that expires and clears the browser session cookie.
pub fn build_clear_session_cookie_header(secure: bool) -> String {
    if secure {
        format!("{SESSION_COOKIE_NAME}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0; Secure")
    } else {
        format!("{SESSION_COOKIE_NAME}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0")
    }
}

/// Extracts a named cookie value from an HTTP `Cookie` header string.
pub fn extract_cookie_value<'a>(cookie_header: &'a str, name: &str) -> Option<&'a str> {
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == name {
                let value = v.trim();
                if !value.is_empty() {
                    return Some(value);
                }
            }
        }
    }
    None
}
