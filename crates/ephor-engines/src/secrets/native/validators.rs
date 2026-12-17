use serde::Deserialize;
use serde_json::Value;

const BASE62_ALPHABET: &[u8; 62] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

const PUTTY_KEY_ALGORITHMS: &[&str] = &[
    "ssh-rsa",
    "ssh-dss",
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

/// Declarative offline structural validator applied after regex & entropy matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretValidator {
    /// Verifies GitHub classic token CRC32 Base62 checksums (`ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`)
    /// and fine-grained PAT (`github_pat_`) structural separator.
    GithubCrc32,
    /// Verifies that a 3-part JWT has valid `Base64URL` JSON object header (with non-`none` `alg`)
    /// and non-empty JSON object payload.
    JwtJson,
    /// Verifies PEM private key headers have accompanying key payload data (when multi-line
    /// buffer context is available) and `PuTTY` key headers declare a known SSH algorithm.
    PemStructure,
}

/// Validates a matched secret offline using the rule's declared `SecretValidator`.
pub fn validate_secret(
    validator: SecretValidator,
    secret: &str,
    line: &str,
    remaining_buffer: Option<&str>,
) -> bool {
    match validator {
        SecretValidator::GithubCrc32 => validate_github_token(secret),
        SecretValidator::JwtJson => validate_jwt_json(secret),
        SecretValidator::PemStructure => validate_pem_or_putty(secret, line, remaining_buffer),
    }
}

/// Computes standard IEEE 802.3 CRC32 (polynomial `0xEDB8_8320`).
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Encodes a `u32` into fixed-width zero-padded Base62 using GitHub's alphabet (`0-9A-Za-z`).
pub fn encode_base62_u32(mut value: u32, width: usize) -> String {
    let mut out = vec![b'0'; width];
    for slot in out.iter_mut().rev() {
        let rem = usize::try_from(value % 62).unwrap_or(0);
        *slot = BASE62_ALPHABET[rem];
        value /= 62;
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Computes the 6-character Base62 CRC32 suffix for a 30-character GitHub classic token body.
pub fn github_crc32_checksum(entropy: &str) -> String {
    encode_base62_u32(crc32_ieee(entropy.as_bytes()), 6)
}

fn validate_github_token(secret: &str) -> bool {
    if let Some(rest) = secret.strip_prefix("github_pat_") {
        return rest.len() == 82 && rest.contains('_');
    }

    let Some(body) = ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"]
        .iter()
        .find_map(|prefix| secret.strip_prefix(prefix))
    else {
        return false;
    };

    if body.len() != 36 || !body.is_ascii() {
        return false;
    }

    let (entropy, checksum) = body.split_at(30);
    github_crc32_checksum(entropy) == checksum
}

fn validate_jwt_json(secret: &str) -> bool {
    let mut parts = secret.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };

    if sig_b64.len() < 22 || !is_base64url_chars(sig_b64) {
        return false;
    }

    let Some(header_bytes) = decode_base64_flexible(header_b64) else {
        return false;
    };
    let Ok(Value::Object(header_map)) = serde_json::from_slice::<Value>(&header_bytes) else {
        return false;
    };
    let Some(alg) = header_map.get("alg").and_then(Value::as_str) else {
        return false;
    };
    let trimmed_alg = alg.trim();
    if trimmed_alg.is_empty() || trimmed_alg.eq_ignore_ascii_case("none") {
        return false;
    }

    let Some(payload_bytes) = decode_base64_flexible(payload_b64) else {
        return false;
    };
    let Ok(Value::Object(payload_map)) = serde_json::from_slice::<Value>(&payload_bytes) else {
        return false;
    };
    !payload_map.is_empty()
}

fn validate_pem_or_putty(secret: &str, line: &str, remaining_buffer: Option<&str>) -> bool {
    if let Some(after_colon) = secret
        .strip_prefix("PuTTY-User-Key-File-2:")
        .or_else(|| secret.strip_prefix("PuTTY-User-Key-File-3:"))
    {
        let algo = after_colon.trim();
        return PUTTY_KEY_ALGORITHMS
            .iter()
            .any(|known| algo.eq_ignore_ascii_case(known));
    }

    if !secret.starts_with("-----BEGIN ") || !secret.ends_with("PRIVATE KEY-----") {
        return false;
    }

    // Inline JSON-escaped PEM block on the same line (escaped newline followed by base64 key data).
    if let Some(pos) = line.find(secret) {
        let trailing = &line[pos + secret.len()..];
        if let Some(after_escaped_nl) = trailing.strip_prefix("\\n") {
            let chunk: String = after_escaped_nl
                .chars()
                .take_while(|ch| *ch != '\\' && *ch != '"')
                .collect();
            if is_pem_body_line(chunk.trim()) {
                return true;
            }
        }
    }

    // Single-line streaming context (e.g. `git diff` added line) has no subsequent lines yet.
    let Some(rest) = remaining_buffer else {
        return true;
    };

    rest.split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l).trim())
        .filter(|l| !l.is_empty())
        .take(8)
        .any(is_pem_body_line)
}

fn is_pem_body_line(line: &str) -> bool {
    if line.starts_with("Proc-Type:")
        || line.starts_with("DEK-Info:")
        || line.starts_with("Version:")
        || line.starts_with("Comment:")
    {
        return true;
    }
    line.len() >= 16
        && line
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

fn is_base64url_chars(input: &str) -> bool {
    input
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
}

/// Decodes standard Base64 or `Base64URL` (with or without `=` padding).
pub(crate) fn decode_base64_flexible(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 == 1 {
        return None;
    }

    let mut out = Vec::with_capacity((bytes.len() / 4) * 3 + 3);
    let mut quad = [0_u8; 4];
    let mut count = 0_usize;
    let mut saw_padding = false;

    for &b in bytes {
        if b == b'=' {
            if count < 2 {
                return None;
            }
            saw_padding = true;
            quad[count] = 0;
            count += 1;
            if count == 4 {
                flush_quad(quad, &mut out, bytes);
                count = 0;
            }
            continue;
        }
        if saw_padding {
            return None;
        }
        let val = decode_b64_char(b)?;
        quad[count] = val;
        count += 1;
        if count == 4 {
            out.push((quad[0] << 2) | (quad[1] >> 4));
            out.push((quad[1] << 4) | (quad[2] >> 2));
            out.push((quad[2] << 6) | quad[3]);
            count = 0;
        }
    }

    match count {
        0 => Some(out),
        2 => {
            out.push((quad[0] << 2) | (quad[1] >> 4));
            Some(out)
        }
        3 => {
            out.push((quad[0] << 2) | (quad[1] >> 4));
            out.push((quad[1] << 4) | (quad[2] >> 2));
            Some(out)
        }
        _ => None,
    }
}

fn flush_quad(quad: [u8; 4], out: &mut Vec<u8>, raw: &[u8]) {
    let pad = raw.iter().rev().take(2).filter(|&&b| b == b'=').count();
    out.push((quad[0] << 2) | (quad[1] >> 4));
    if pad < 2 {
        out.push((quad[1] << 4) | (quad[2] >> 2));
    }
    if pad == 0 {
        out.push((quad[2] << 6) | quad[3]);
    }
}

const fn decode_b64_char(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_crc32_matches_reference_vector_and_rejects_tampered_tokens() {
        assert_eq!(
            github_crc32_checksum("zQWBuTSOoRi4A9spHcVY5ncnsDkxkJ"),
            "0mLq17"
        );
        let valid = ["gh", "p_", "zQWBuTSOoRi4A9spHcVY5ncnsDkxkJ", "0mLq17"].concat();
        let bad_chk = ["gh", "p_", "zQWBuTSOoRi4A9spHcVY5ncnsDkxkJ", "0mLq18"].concat();
        assert!(validate_github_token(&valid));
        assert!(!validate_github_token(&bad_chk));
    }

    #[test]
    fn jwt_json_validator_accepts_signed_jwt_and_rejects_invalid_or_alg_none() {
        let valid_jwt = [
            "eyJ",
            "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",
            "eyJ",
            "zdWIiOiJ1c2VyXzEyMyJ9.",
            "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5",
        ]
        .concat();
        assert!(validate_jwt_json(&valid_jwt));

        // alg: "none" (base64url of {"alg":"none","typ":"JWT"})
        let none_jwt = [
            "eyJ",
            "hbGciOiJub25lIiwidHlwIjoiSldUIn0.",
            "eyJ",
            "zdWIiOiJ1c2VyXzEyMyJ9.",
            "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5",
        ]
        .concat();
        assert!(!validate_jwt_json(&none_jwt));

        // Invalid JSON inside header/payload
        let garbage_jwt = [
            "eyJ",
            "ub3RfYS1qc29uX29iamVjdA.",
            "eyJ",
            "ub3RfYS1qc29uX29iamVjdA.",
            "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5",
        ]
        .concat();
        assert!(!validate_jwt_json(&garbage_jwt));
    }

    #[test]
    fn pem_structure_validator_distinguishes_real_keys_from_doc_comments() {
        let hdr = ["-----BE", "GIN RSA PRIVATE ", "KEY-----"].concat();
        let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ==\n";
        assert!(validate_pem_or_putty(&hdr, &hdr, Some(body)));
        assert!(!validate_pem_or_putty(
            &hdr,
            &format!("// Never commit {hdr}"),
            Some("fn main() {}\n")
        ));

        let valid_ppk = ["PuTTY-User-", "Key-File-3: ", "ssh-ed25519"].concat();
        let bogus_ppk = ["PuTTY-User-", "Key-File-3: ", "not-an-algo"].concat();
        assert!(validate_pem_or_putty(&valid_ppk, &valid_ppk, Some("")));
        assert!(!validate_pem_or_putty(&bogus_ppk, &bogus_ppk, Some("")));
    }
}
