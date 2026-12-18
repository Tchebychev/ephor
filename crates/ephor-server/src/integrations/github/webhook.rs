//! GitHub incoming webhook `X-Hub-Signature-256` constant-time HMAC-SHA256 verification.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq as _;

type HmacSha256 = Hmac<Sha256>;

/// Canonical GitHub HMAC-SHA256 webhook signature header.
pub const GITHUB_WEBHOOK_SIGNATURE_HEADER: &str = "x-hub-signature-256";

/// Canonical GitHub webhook event name header.
pub const GITHUB_WEBHOOK_EVENT_HEADER: &str = "x-github-event";

/// Canonical GitHub webhook delivery UUID header.
pub const GITHUB_WEBHOOK_DELIVERY_HEADER: &str = "x-github-delivery";

/// Computes `sha256=<lowercase-hex-hmac>` for `raw_body` using `secret`.
pub fn compute_webhook_signature(secret: &[u8], raw_body: &[u8]) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret).expect("HMAC-SHA256 accepts keys of any length");
    mac.update(raw_body);
    let digest = mac.finalize().into_bytes();
    format!("sha256={}", hex::encode(digest))
}

/// Verifies `X-Hub-Signature-256` (`sha256=<hex>`) in constant time over the exact raw request body.
///
/// Explicitly rejects SHA-1 `X-Hub-Signature` values, missing prefixes, non-hex digests, or
/// wrong-length digests without timing side channels.
pub fn verify_webhook_signature(secret: &[u8], raw_body: &[u8], signature_header: &str) -> bool {
    let Some(hex_digest) = signature_header.trim().strip_prefix("sha256=") else {
        return false;
    };
    let Ok(provided_bytes) = hex::decode(hex_digest) else {
        return false;
    };
    if provided_bytes.len() != 32 {
        return false;
    }

    let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
        return false;
    };
    mac.update(raw_body);
    let expected_bytes = mac.finalize().into_bytes();

    bool::from(expected_bytes.as_slice().ct_eq(provided_bytes.as_slice()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_valid_sha256_signature_and_rejects_tampering() {
        let secret = b"unit-test-webhook-secret-value";
        let body = br#"{"zen":"Keep it logically awesome."}"#;
        let sig = compute_webhook_signature(secret, body);

        assert!(sig.starts_with("sha256="));
        assert!(verify_webhook_signature(secret, body, &sig));
        assert!(!verify_webhook_signature(
            secret,
            br#"{"zen":"tampered"}"#,
            &sig
        ));
        assert!(!verify_webhook_signature(b"wrong-secret", body, &sig));
        assert!(!verify_webhook_signature(secret, body, "sha1=deadbeef"));
        assert!(!verify_webhook_signature(secret, body, "sha256=not-hex"));
        assert!(!verify_webhook_signature(secret, body, ""));
    }
}
