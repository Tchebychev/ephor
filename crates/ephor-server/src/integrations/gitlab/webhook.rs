//! Incoming GitLab webhook authentication supporting both Standard Webhooks v1.0.0 (`HMAC-SHA256`)
//! and legacy `X-Gitlab-Token` (constant-time comparison).

use axum::http::HeaderMap;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine as _;
use chrono::Utc;
use ring::hmac;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;

use crate::error::{ApiError, ApiResult};

/// Maximum permitted clock skew / replay window for Standard Webhooks `webhook-timestamp` (±5 min).
pub const STANDARD_WEBHOOK_TOLERANCE_SECS: i64 = 300;

/// Verification mechanism that authenticated an incoming GitLab webhook request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebhookVerificationMode {
    /// Standard Webhooks v1.0.0 (`webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<b64>`).
    StandardWebhooks,
    /// Legacy GitLab static token header (`X-Gitlab-Token`), verified in constant time.
    XGitlabToken,
}

impl WebhookVerificationMode {
    /// Returns the canonical lowercase label for responses and `AuditLog` entries.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StandardWebhooks => "standard_webhooks",
            Self::XGitlabToken => "x_gitlab_token",
        }
    }
}

/// Verifies an incoming GitLab webhook request against the connection's decrypted `secret`.
///
/// Behavior:
/// - If ANY Standard Webhooks header (`webhook-signature`, `webhook-id`, `webhook-timestamp`) is
///   present, strict Standard Webhooks v1.0.0 verification is enforced (no fallback to
///   `X-Gitlab-Token`, preventing downgrade attacks).
/// - Otherwise, falls back to constant-time `X-Gitlab-Token` verification for older Self-Managed
///   GitLab instances or legacy project webhook configurations.
pub fn verify_gitlab_webhook(
    headers: &HeaderMap,
    raw_body: &[u8],
    secret: &str,
) -> ApiResult<WebhookVerificationMode> {
    verify_gitlab_webhook_at(headers, raw_body, secret, Utc::now().timestamp())
}

/// Deterministic timestamp variant of [`verify_gitlab_webhook`] for unit and integration testing.
pub fn verify_gitlab_webhook_at(
    headers: &HeaderMap,
    raw_body: &[u8],
    secret: &str,
    now_unix_secs: i64,
) -> ApiResult<WebhookVerificationMode> {
    let secret = secret.trim();
    if secret.is_empty() {
        return Err(ApiError::unauthorized(
            "webhook secret is not configured for this GitLab connection",
        ));
    }

    let wh_id = header_str(headers, "webhook-id");
    let wh_ts = header_str(headers, "webhook-timestamp");
    let wh_sig = header_str(headers, "webhook-signature");

    if wh_sig.is_some() || wh_id.is_some() || wh_ts.is_some() {
        let id = wh_id.ok_or_else(|| {
            ApiError::unauthorized("missing webhook-id header for Standard Webhooks verification")
        })?;
        let ts_raw = wh_ts.ok_or_else(|| {
            ApiError::unauthorized(
                "missing webhook-timestamp header for Standard Webhooks verification",
            )
        })?;
        let sig_header = wh_sig.ok_or_else(|| {
            ApiError::unauthorized(
                "missing webhook-signature header for Standard Webhooks verification",
            )
        })?;

        verify_standard_webhook_signature(id, ts_raw, sig_header, raw_body, secret, now_unix_secs)?;
        return Ok(WebhookVerificationMode::StandardWebhooks);
    }

    if let Some(provided_token) = header_str(headers, "x-gitlab-token") {
        if constant_time_str_eq(provided_token, secret) {
            return Ok(WebhookVerificationMode::XGitlabToken);
        }
        return Err(ApiError::unauthorized("invalid X-Gitlab-Token header"));
    }

    Err(ApiError::unauthorized(
        "missing GitLab webhook authentication headers (webhook-signature or X-Gitlab-Token)",
    ))
}

/// Computes a Standard Webhooks `v1,<base64>` HMAC-SHA256 signature for `(webhook_id, timestamp, body)`.
pub fn sign_standard_webhook_v1(
    webhook_id: &str,
    timestamp_unix: i64,
    raw_body: &[u8],
    secret: &str,
) -> ApiResult<String> {
    let key_bytes = decode_standard_webhook_secret(secret)?;
    let mac = compute_standard_webhook_mac(
        &key_bytes,
        webhook_id,
        &timestamp_unix.to_string(),
        raw_body,
    );
    Ok(format!("v1,{}", STANDARD.encode(mac.as_ref())))
}

fn verify_standard_webhook_signature(
    webhook_id: &str,
    timestamp_raw: &str,
    signature_header: &str,
    raw_body: &[u8],
    secret: &str,
    now_unix_secs: i64,
) -> ApiResult<()> {
    let ts: i64 = timestamp_raw
        .parse()
        .map_err(|_| ApiError::unauthorized("invalid webhook-timestamp header"))?;

    let delta = now_unix_secs.saturating_sub(ts).abs();
    if delta > STANDARD_WEBHOOK_TOLERANCE_SECS {
        return Err(ApiError::unauthorized(
            "webhook-timestamp is outside the allowed replay tolerance window",
        ));
    }

    let key_bytes = decode_standard_webhook_secret(secret)?;
    let expected = compute_standard_webhook_mac(&key_bytes, webhook_id, timestamp_raw, raw_body);
    let expected_bytes = expected.as_ref();

    let mut found_v1 = false;
    for candidate in signature_header.split_whitespace() {
        let Some(encoded_sig) = candidate.strip_prefix("v1,") else {
            continue;
        };
        found_v1 = true;
        let Ok(decoded) = STANDARD
            .decode(encoded_sig)
            .or_else(|_| STANDARD_NO_PAD.decode(encoded_sig))
        else {
            continue;
        };
        if decoded.len() == expected_bytes.len() && bool::from(decoded.ct_eq(expected_bytes)) {
            return Ok(());
        }
    }

    if !found_v1 {
        return Err(ApiError::unauthorized(
            "webhook-signature header contains no supported v1 signature",
        ));
    }

    Err(ApiError::unauthorized("invalid webhook-signature HMAC"))
}

fn compute_standard_webhook_mac(
    key_bytes: &[u8],
    webhook_id: &str,
    timestamp_raw: &str,
    raw_body: &[u8],
) -> hmac::Tag {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key_bytes);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(webhook_id.as_bytes());
    ctx.update(b".");
    ctx.update(timestamp_raw.as_bytes());
    ctx.update(b".");
    ctx.update(raw_body);
    ctx.sign()
}

fn decode_standard_webhook_secret(secret: &str) -> ApiResult<Vec<u8>> {
    let trimmed = secret.trim();
    if let Some(encoded) = trimmed.strip_prefix("whsec_") {
        STANDARD
            .decode(encoded)
            .or_else(|_| STANDARD_NO_PAD.decode(encoded))
            .map_err(|_| {
                ApiError::unauthorized("invalid base64 material in Standard Webhooks secret")
            })
    } else {
        Ok(trimmed.as_bytes().to_vec())
    }
}

/// Constant-time comparison using SHA-256 digests so neither content nor length leaks via timing.
fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let da = Sha256::digest(a.as_bytes());
    let db = Sha256::digest(b.as_bytes());
    bool::from(da.as_slice().ct_eq(db.as_slice())) && a.len() == b.len()
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderMap, HeaderValue};
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    use super::{sign_standard_webhook_v1, verify_gitlab_webhook_at, WebhookVerificationMode};

    #[test]
    fn verifies_standard_webhooks_single_and_multi_signature_rotation() {
        let raw_key = [0x42u8; 32];
        let secret = format!("{}{}", "whsec_", STANDARD.encode(raw_key));
        let body = br#"{"object_kind":"merge_request","project":{"id":101}}"#;
        let now = 1_750_000_000_i64;
        let sig = sign_standard_webhook_v1("msg_123", now, body, &secret).expect("sign");

        let mut headers = HeaderMap::new();
        headers.insert("webhook-id", HeaderValue::from_static("msg_123"));
        headers.insert(
            "webhook-timestamp",
            HeaderValue::from_str(&now.to_string()).unwrap(),
        );
        headers.insert(
            "webhook-signature",
            HeaderValue::from_str(&format!("v1,AAAA {sig}")).unwrap(),
        );

        let mode =
            verify_gitlab_webhook_at(&headers, body, &secret, now + 30).expect("valid signature");
        assert_eq!(mode, WebhookVerificationMode::StandardWebhooks);

        // Stale timestamp outside ±5 min window must fail.
        assert!(verify_gitlab_webhook_at(&headers, body, &secret, now + 400).is_err());

        // Tampered body must fail.
        assert!(verify_gitlab_webhook_at(&headers, br#"{"tampered":true}"#, &secret, now).is_err());
    }

    #[test]
    fn verifies_legacy_x_gitlab_token_and_blocks_downgrade_when_standard_headers_present() {
        let secret = format!("{}-{}", "legacy-gitlab-hook", "secret-val");
        let body = br#"{"object_kind":"push"}"#;
        let now = 1_750_000_000_i64;

        let mut headers = HeaderMap::new();
        headers.insert("x-gitlab-token", HeaderValue::from_str(&secret).unwrap());
        let mode = verify_gitlab_webhook_at(&headers, body, &secret, now).expect("valid token");
        assert_eq!(mode, WebhookVerificationMode::XGitlabToken);

        // Wrong token rejected.
        headers.insert("x-gitlab-token", HeaderValue::from_static("wrong-token"));
        assert!(verify_gitlab_webhook_at(&headers, body, &secret, now).is_err());

        // Downgrade prevention: if Standard Webhooks signature is present and invalid, even a
        // valid X-Gitlab-Token must NOT bypass verification.
        headers.insert("x-gitlab-token", HeaderValue::from_str(&secret).unwrap());
        headers.insert("webhook-id", HeaderValue::from_static("msg_9"));
        headers.insert(
            "webhook-timestamp",
            HeaderValue::from_str(&now.to_string()).unwrap(),
        );
        headers.insert("webhook-signature", HeaderValue::from_static("v1,badmac"));
        assert!(verify_gitlab_webhook_at(&headers, body, &secret, now).is_err());
    }
}
