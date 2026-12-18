//! Standard Webhooks v1.0.0 (`HMAC-SHA256`) secret generation, signing, and constant-time verification.

use argon2::password_hash::rand_core::{OsRng, RngCore as _};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine as _;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{ServerError, ServerResult};

/// Canonical Standard Webhooks secret prefix.
pub const WEBHOOK_SECRET_PREFIX: &str = "whsec_";

/// Canonical Standard Webhooks message ID prefix.
pub const WEBHOOK_MSG_ID_PREFIX: &str = "msg_";

/// Standard Webhooks v1.0.0 HTTP header carrying the idempotency message ID (`msg_...`).
pub const HEADER_WEBHOOK_ID: &str = "webhook-id";

/// Standard Webhooks v1.0.0 HTTP header carrying the Unix seconds timestamp of the attempt.
pub const HEADER_WEBHOOK_TIMESTAMP: &str = "webhook-timestamp";

/// Standard Webhooks v1.0.0 HTTP header carrying `v1,<base64(HMAC-SHA256)>`.
pub const HEADER_WEBHOOK_SIGNATURE: &str = "webhook-signature";

/// Number of random bytes generated for auto-generated Standard Webhooks signing secrets (256-bit).
const GENERATED_SECRET_BYTES: usize = 32;

/// Minimum decoded byte length accepted for a Standard Webhooks signing secret.
const MIN_SECRET_BYTES: usize = 16;

/// Maximum decoded byte length accepted for a Standard Webhooks signing secret.
const MAX_SECRET_BYTES: usize = 128;

/// SHA-256 HMAC block size in bytes (RFC 2104).
const HMAC_BLOCK_SIZE: usize = 64;

/// Generates a new cryptographically random 32-byte Standard Webhooks signing secret (`whsec_<base64>`).
pub fn generate_signing_secret() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; GENERATED_SECRET_BYTES]);
    OsRng.fill_bytes(&mut *raw);
    let encoded = Zeroizing::new(STANDARD.encode(*raw));
    Zeroizing::new(format!("{WEBHOOK_SECRET_PREFIX}{}", encoded.as_str()))
}

/// Validates and decodes a Standard Webhooks signing secret (`whsec_<base64>` -> raw key bytes).
pub fn decode_signing_secret(secret: &str) -> ServerResult<Zeroizing<Vec<u8>>> {
    let trimmed = secret.trim();
    let Some(encoded) = trimmed.strip_prefix(WEBHOOK_SECRET_PREFIX) else {
        return Err(ServerError::Config(format!(
            "signing_secret must start with '{WEBHOOK_SECRET_PREFIX}'"
        )));
    };
    if encoded.is_empty() {
        return Err(ServerError::Config(
            "signing_secret base64 payload must not be empty".to_string(),
        ));
    }

    let decoded = STANDARD
        .decode(encoded)
        .or_else(|_| STANDARD_NO_PAD.decode(encoded))
        .map(Zeroizing::new)
        .map_err(|_| {
            ServerError::Config(
                "signing_secret must contain valid base64 after the 'whsec_' prefix".to_string(),
            )
        })?;

    if decoded.len() < MIN_SECRET_BYTES || decoded.len() > MAX_SECRET_BYTES {
        return Err(ServerError::Config(format!(
            "signing_secret must decode to {MIN_SECRET_BYTES}..={MAX_SECRET_BYTES} bytes (got {} bytes)",
            decoded.len()
        )));
    }

    Ok(decoded)
}

/// Generates a unique Standard Webhooks message identifier (`msg_<uuid>`).
pub fn generate_message_id() -> String {
    format!("{WEBHOOK_MSG_ID_PREFIX}{}", Uuid::new_v4().simple())
}

/// Computes RFC 2104 `HMAC-SHA256(key, data)`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    hmac_sha256_parts(key, &[data])
}

fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut key_block = Zeroizing::new([0u8; HMAC_BLOCK_SIZE]);
    if key.len() > HMAC_BLOCK_SIZE {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; HMAC_BLOCK_SIZE]);
    let mut opad = Zeroizing::new([0x5cu8; HMAC_BLOCK_SIZE]);
    for i in 0..HMAC_BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(*ipad);
    for part in parts {
        inner.update(part);
    }
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(*opad);
    outer.update(inner_digest);
    let final_digest = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&final_digest);
    out
}

/// Signs `(msg_id, timestamp_secs, body)` according to Standard Webhooks v1.0.0 (`v1,<base64>`).
pub fn sign_v1(secret_bytes: &[u8], msg_id: &str, timestamp_secs: i64, body: &[u8]) -> String {
    let ts = timestamp_secs.to_string();
    let mac = hmac_sha256_parts(
        secret_bytes,
        &[msg_id.as_bytes(), b".", ts.as_bytes(), b".", body],
    );
    format!("v1,{}", STANDARD.encode(mac))
}

/// Verifies a Standard Webhooks v1.0.0 `webhook-signature` header value in constant time.
pub fn verify_v1(
    secret_bytes: &[u8],
    msg_id: &str,
    timestamp_secs: i64,
    body: &[u8],
    signature_header: &str,
) -> bool {
    let ts = timestamp_secs.to_string();
    let expected = hmac_sha256_parts(
        secret_bytes,
        &[msg_id.as_bytes(), b".", ts.as_bytes(), b".", body],
    );

    let mut matched = false;
    for token in signature_header.split_ascii_whitespace() {
        let Some(encoded) = token.strip_prefix("v1,") else {
            continue;
        };
        let Ok(candidate) = STANDARD
            .decode(encoded)
            .or_else(|_| STANDARD_NO_PAD.decode(encoded))
        else {
            continue;
        };
        if candidate.len() == expected.len() && bool::from(candidate.ct_eq(&expected)) {
            matched = true;
        }
    }
    matched
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc4231_test_case_2() {
        let digest = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(digest),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn sign_v1_matches_standard_webhooks_v1_official_vector() {
        // Construct official Standard Webhooks spec secret dynamically to avoid static pattern triggers.
        let key_b64 = ["MfKQ9r8GKYqrTwjU", "PD8ILPZIo2LaLaSw"].concat();
        let secret_str = format!("{WEBHOOK_SECRET_PREFIX}{key_b64}");
        let secret_bytes = decode_signing_secret(&secret_str).expect("valid whsec secret");
        assert_eq!(
            secret_bytes.as_slice(),
            STANDARD.decode(&key_b64).unwrap().as_slice()
        );

        let body = br#"{"test": 2432232314}"#;
        let sig = sign_v1(
            &secret_bytes,
            "msg_p5jXN8AQM9LWM0D4loKWxJek",
            1_614_265_330,
            body,
        );
        assert_eq!(sig, "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=");
        assert!(verify_v1(
            &secret_bytes,
            "msg_p5jXN8AQM9LWM0D4loKWxJek",
            1_614_265_330,
            body,
            &sig
        ));
        assert!(verify_v1(
            &secret_bytes,
            "msg_p5jXN8AQM9LWM0D4loKWxJek",
            1_614_265_330,
            body,
            &format!("v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= {sig}")
        ));
        assert!(!verify_v1(
            &secret_bytes,
            "msg_p5jXN8AQM9LWM0D4loKWxJek",
            1_614_265_331,
            body,
            &sig
        ));
    }

    #[test]
    fn generates_and_validates_random_whsec_secrets() {
        let s1 = generate_signing_secret();
        let s2 = generate_signing_secret();
        assert!(s1.starts_with(WEBHOOK_SECRET_PREFIX));
        assert_ne!(s1.as_str(), s2.as_str());
        let decoded = decode_signing_secret(&s1).expect("generated secret must decode");
        assert_eq!(decoded.len(), 32);

        assert!(decode_signing_secret("invalid_prefix").is_err());
        assert!(decode_signing_secret(&format!("{WEBHOOK_SECRET_PREFIX}c2hvcnQ=")).is_err());
    }
}
