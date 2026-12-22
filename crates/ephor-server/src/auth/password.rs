//! Argon2id password hashing and constant-time verification executed on Tokio blocking threads.

use std::sync::OnceLock;

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};

use crate::error::{ServerError, ServerResult};

/// Minimum allowed password length for local user accounts.
pub const MIN_PASSWORD_LENGTH: usize = 8;

/// Precomputed Argon2id dummy hash used when verifying login attempts for unknown emails
/// so response latency remains roughly uniform and does not trivially enumerate accounts.
static DUMMY_HASH: OnceLock<String> = OnceLock::new();

fn build_argon2() -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::default())
}

fn dummy_hash() -> &'static str {
    DUMMY_HASH.get_or_init(|| {
        let salt = SaltString::generate(&mut OsRng);
        build_argon2()
            .hash_password(b"ephor-dummy-timing-equalizer", &salt)
            .expect("Argon2id default parameters must hash dummy secret")
            .to_string()
    })
}

/// Hashes a plaintext password using `Argon2id` (v0x13, OWASP default parameters) with a fresh
/// cryptographic random salt, running off the async executor via `spawn_blocking`.
pub async fn hash_password(plain: &str) -> ServerResult<String> {
    if plain.len() < MIN_PASSWORD_LENGTH {
        return Err(ServerError::Config(format!(
            "password must be at least {MIN_PASSWORD_LENGTH} characters long"
        )));
    }

    let owned = plain.to_string();
    tokio::task::spawn_blocking(move || {
        let salt = SaltString::generate(&mut OsRng);
        build_argon2()
            .hash_password(owned.as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|err| ServerError::Crypto(format!("Argon2id hashing failed: {err}")))
    })
    .await
    .map_err(|err| ServerError::Crypto(format!("password hashing task failed: {err}")))?
}

/// Verifies a plaintext password against a stored PHC-formatted `Argon2id` hash
/// using `spawn_blocking`.
pub async fn verify_password(plain: &str, stored_hash: &str) -> ServerResult<bool> {
    let plain_owned = plain.to_string();
    let hash_owned = stored_hash.to_string();

    tokio::task::spawn_blocking(move || {
        let parsed = PasswordHash::new(&hash_owned)
            .map_err(|err| ServerError::Crypto(format!("invalid password hash format: {err}")))?;
        Ok(build_argon2()
            .verify_password(plain_owned.as_bytes(), &parsed)
            .is_ok())
    })
    .await
    .map_err(|err| ServerError::Crypto(format!("password verification task failed: {err}")))?
}

/// Performs a dummy `Argon2id` verification for non-existent accounts to equalize login timing.
pub async fn verify_dummy_password(plain: &str) {
    let plain_owned = plain.to_string();
    let _ = tokio::task::spawn_blocking(move || {
        if let Ok(parsed) = PasswordHash::new(dummy_hash()) {
            let _ = build_argon2().verify_password(plain_owned.as_bytes(), &parsed);
        }
    })
    .await;
}
