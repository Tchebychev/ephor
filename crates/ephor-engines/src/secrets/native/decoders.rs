use serde::Deserialize;

use crate::secrets::native::validators::decode_base64_flexible;

const MIN_BASE64_TOKEN_LEN: usize = 20;
const MAX_BASE64_TOKEN_LEN: usize = 2048;

/// Controlled decoding passes supported by the native Rust secrets detector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DecoderKind {
    Percent,
    Base64,
}

impl DecoderKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Percent => "percent",
            Self::Base64 => "base64",
        }
    }
}

/// Returns `true` if `input` contains at least one valid `%XX` ASCII hex escape.
pub fn has_percent_escape(input: &str) -> bool {
    let bytes = input.as_bytes();
    let mut idx = 0;
    while idx + 2 < bytes.len() {
        if bytes[idx] == b'%'
            && bytes[idx + 1].is_ascii_hexdigit()
            && bytes[idx + 2].is_ascii_hexdigit()
        {
            return true;
        }
        idx += 1;
    }
    false
}

/// Percent-decodes `%XX` hex sequences into UTF-8 text (lossy for invalid byte sequences).
pub fn percent_decode_ascii(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%' && idx + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[idx + 1]), hex_nibble(bytes[idx + 2])) {
                out.push((hi << 4) | lo);
                idx += 3;
                continue;
            }
        }
        out.push(bytes[idx]);
        idx += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Extracts Base64-encoded tokens from `line` that decode cleanly to printable UTF-8 text.
///
/// Returns `(raw_encoded_token, decoded_text)` pairs for tokens that look like standalone Base64
/// payloads (such as Kubernetes `Secret.data` values or Base64-obfuscated environment values).
pub fn extract_base64_decoded_segments(line: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut idx = 0;

    while idx < bytes.len() {
        if !is_base64_candidate_byte(bytes[idx]) {
            idx += 1;
            continue;
        }
        let start = idx;
        while idx < bytes.len() && is_base64_candidate_byte(bytes[idx]) {
            idx += 1;
        }
        let token = &line[start..idx];
        if token.len() < MIN_BASE64_TOKEN_LEN || token.len() > MAX_BASE64_TOKEN_LEN {
            continue;
        }
        // Require valid Base64 block length (padded or unpadded multiple-of-4/2/3 without mod 1)
        // and reject ordinary lowercase words or hex-only digests without case/symbol variety.
        if token.len() % 4 == 1 || is_plain_identifier_or_hex(token) {
            continue;
        }

        let Some(decoded_bytes) = decode_base64_flexible(token) else {
            continue;
        };
        if decoded_bytes.len() < 12 || decoded_bytes.contains(&0) {
            continue;
        }
        let Ok(decoded_text) = std::str::from_utf8(&decoded_bytes) else {
            continue;
        };
        if is_printable_text(decoded_text) {
            out.push((token.to_string(), decoded_text.to_string()));
        }
    }

    out
}

const fn is_base64_candidate_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
}

fn is_plain_identifier_or_hex(token: &str) -> bool {
    let has_upper = token.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = token.bytes().any(|b| b.is_ascii_lowercase());
    let has_b64_sym = token
        .bytes()
        .any(|b| matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'));
    if !has_b64_sym && (!has_upper || !has_lower) {
        return true;
    }
    token.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_printable_text(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|ch| matches!(ch, '\t' | '\n' | '\r') || !ch.is_control())
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_percent_escapes_accurately() {
        assert!(has_percent_escape("KEY=AKIA%4D7X"));
        assert!(!has_percent_escape("100% clean text"));
        assert_eq!(percent_decode_ascii("AKIA%4D7X%3D"), "AKIAM7X=");
    }

    #[test]
    fn extracts_printable_base64_segments_and_skips_binary_or_hex() {
        // Base64 of "AWS_ACCESS_KEY_ID=hello-world-1234"
        let b64 = "QVdTX0FDQ0VTU19LRVlfSUQ9aGVsbG8td29ybGQtMTIzNA==";
        let line = format!("  AWS_KEY: {b64}");
        let segments = extract_base64_decoded_segments(&line);
        assert_eq!(segments.len(), 1);
        assert_eq!(segments[0].0, b64);
        assert_eq!(segments[0].1, "AWS_ACCESS_KEY_ID=hello-world-1234");

        // Hex SHA-256 digest should not be decoded as Base64.
        let sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(extract_base64_decoded_segments(sha).len(), 0);
    }
}
