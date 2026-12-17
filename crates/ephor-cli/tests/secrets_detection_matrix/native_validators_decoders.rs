use ephor_engines::secrets::native::{github_crc32_checksum, DecoderKind, NativeSecretsDetector};

use crate::{join, workspace_rules_dir};

fn load_curated_detector() -> NativeSecretsDetector {
    let toml_path = workspace_rules_dir().join("secrets").join("gitleaks.toml");
    NativeSecretsDetector::from_toml_file(&toml_path).expect("compile curated gitleaks.toml")
}

fn encode_base64_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = usize::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, usize::from);
        let b2 = chunk.get(2).copied().map_or(0, usize::from);
        out.push(char::from(TABLE[b0 >> 2]));
        out.push(char::from(TABLE[((b0 & 0x03) << 4) | (b1 >> 4)]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((b1 & 0x0f) << 2) | (b2 >> 6)]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[b2 & 0x3f]));
        } else {
            out.push('=');
        }
    }
    out
}

#[test]
fn github_crc32_validator_accepts_valid_checksums_and_rejects_corrupted_tokens() {
    let detector = load_curated_detector();
    assert_eq!(
        detector.pack().default_decoders(),
        &[DecoderKind::Percent, DecoderKind::Base64]
    );

    let entropy = "9a8B7c6D5e4F3g2H1i0J9k8L7m6N5o";
    let valid_chk = github_crc32_checksum(entropy);
    let valid_tok = join(&["gh", "p_", entropy, &valid_chk]);

    // Flip last character of checksum -> invalid CRC32.
    let bad_tok = join(&["gh", "p_", entropy, "0HdpIa"]);
    let bad_gho = join(&["gh", "o_", "1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o", "AAAAAA"]);

    let good_findings = detector.scan_buffer("src/good.env", &format!("T={valid_tok}\n"), None);
    assert_eq!(good_findings.len(), 1);
    assert_eq!(good_findings[0].rule_id, "secrets.github.pat");

    let bad_buf = format!("BAD1={bad_tok}\nBAD2={bad_gho}\n");
    let bad_findings = detector.scan_buffer("src/bad.env", &bad_buf, None);
    assert_eq!(
        bad_findings.len(),
        0,
        "malformed CRC32 GitHub tokens must be rejected: {bad_findings:?}"
    );
}

#[test]
fn jwt_json_validator_rejects_non_json_alg_none_and_empty_payload_tokens() {
    let detector = load_curated_detector();

    let sig = "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR";
    let valid_hdr = encode_base64_std(br#"{"alg":"HS256","typ":"JWT"}"#).replace('=', "");
    let valid_pay = encode_base64_std(br#"{"sub":"usr_42","role":"admin"}"#).replace('=', "");
    let valid_jwt = format!("{valid_hdr}.{valid_pay}.{sig}");

    let good = detector.scan_buffer("auth/good.env", &format!("JWT={valid_jwt}\n"), None);
    assert_eq!(good.len(), 1);
    assert_eq!(good[0].rule_id, "secrets.generic.jwt");

    let none_hdr = encode_base64_std(br#"{"alg":"none","typ":"JWT"}"#).replace('=', "");
    let no_alg_hdr = encode_base64_std(br#"{"typ":"JWT","kid":"k1"}"#).replace('=', "");
    let empty_pay = encode_base64_std(b"{}              ").replace('=', "");
    let garbage_hdr = encode_base64_std(b"{not-valid-json-at-all}").replace('=', "");

    let bad_buf = format!(
        "NONE={none_hdr}.{valid_pay}.{sig}\n\
         NOALG={no_alg_hdr}.{valid_pay}.{sig}\n\
         EMPTYPAY={valid_hdr}.{empty_pay}.{sig}\n\
         GARBAGE={garbage_hdr}.{valid_pay}.{sig}\n"
    );
    let bad = detector.scan_buffer("auth/bad.env", &bad_buf, None);
    assert_eq!(
        bad.len(),
        0,
        "invalid or unsigned JWT-like strings must be rejected: {bad:?}"
    );
}

#[test]
fn pem_structure_validator_rejects_isolated_doc_headers_and_bogus_putty_algos() {
    let detector = load_curated_detector();
    let pem_hdr = join(&["-----BE", "GIN RSA PRIVATE ", "KEY-----"]);
    let bogus_ppk = join(&["PuTTY-User-", "Key-File-2: ", "bogus-algo"]);

    let doc_buf = format!(
        "// Documentation warning: never commit {pem_hdr} into Git\n\
         fn helper() -> bool {{ true }}\n\
         // Sample invalid header: {bogus_ppk}\n"
    );
    let doc_findings = detector.scan_buffer("docs/guide.rs", &doc_buf, None);
    assert_eq!(
        doc_findings.len(),
        0,
        "isolated PEM doc comments and invalid PuTTY headers must be rejected: {doc_findings:?}"
    );

    let real_pem = format!(
        "{pem_hdr}\n\
         MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ==\n"
    );
    let pem_findings = detector.scan_buffer("certs/server.key", &real_pem, None);
    assert_eq!(pem_findings.len(), 1);
    assert_eq!(pem_findings[0].rule_id, "secrets.generic.private-key");
}

#[test]
fn controlled_percent_decoder_catches_encoded_leaks_without_duplicating_raw_urls() {
    let detector = load_curated_detector();

    let encoded_aws = join(&["AK", "IA", "%4D7X4Q9K2P8R3T5V6"]);
    let decoded_aws = join(&["AK", "IA", "M7X4Q9K2P8R3T5V6"]);

    let gh_entropy = "9a8B7c6D5e4F3g2H1i0J9k8L7m6N5o";
    let gh_chk = github_crc32_checksum(gh_entropy);
    let encoded_gh = join(&["gh", "p%5F", gh_entropy, &gh_chk]);
    let decoded_gh = join(&["gh", "p_", gh_entropy, &gh_chk]);

    // Raw SAS token with %3D and DB URL with %21 must each emit ONLY 1 finding (no duplicate!).
    let raw_sas = join(&[
        "sv=2025-07-01&ss=bfqt&srt=sco&sp=rwdl&se=2027-01-01T00:00:00Z&spr=https",
        "&sig=",
        "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT%3D",
    ]);
    let raw_db = join(&[
        "postgres://",
        "dbuser:K8mN2pQ5%21rT9vW",
        "@pg.internal:5432/prod",
    ]);

    let buf = format!(
        "URL1=https://api.internal/?k={encoded_aws}\n\
         URL2=https://api.internal/?t={encoded_gh}\n\
         SAS=\"https://store.blob.core.windows.net/c?{raw_sas}\"\n\
         DB={raw_db}\n"
    );
    let findings = detector.scan_buffer("deploy/encoded.env", &buf, None);
    assert_eq!(
        findings.len(),
        4,
        "expected exactly 4 findings (2 decoded + 2 raw without dupes): {findings:?}"
    );

    let pct_count = findings
        .iter()
        .filter(|f| f.metadata.get("decoded_from").map(String::as_str) == Some("percent"))
        .count();
    assert_eq!(pct_count, 2);

    for finding in &findings {
        let serialized = serde_json::to_string(finding).expect("serialize");
        for leak in [&encoded_aws, &decoded_aws, &encoded_gh, &decoded_gh] {
            assert!(!serialized.contains(leak));
        }
    }
}

#[test]
fn controlled_base64_decoder_catches_k8s_secret_data_with_zero_leaks_and_validation() {
    let detector = load_curated_detector();

    let raw_aws = join(&["AK", "IA", "M7X4Q9K2P8R3T5V6"]);
    let b64_aws = encode_base64_std(raw_aws.as_bytes());

    let gh_entropy = "1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o";
    let gh_chk = github_crc32_checksum(gh_entropy);
    let raw_gh = join(&["gh", "o_", gh_entropy, &gh_chk]);
    let b64_gh = encode_base64_std(raw_gh.as_bytes());

    // Base64 of a tampered GitHub token (bad CRC32) must still be rejected by validator!
    let bad_gh = join(&["gh", "p_", gh_entropy, "000000"]);
    let b64_bad_gh = encode_base64_std(bad_gh.as_bytes());

    let k8s_yaml = format!(
        "apiVersion: v1\n\
         kind: Secret\n\
         metadata:\n\
           name: prod-creds\n\
         data:\n\
           AWS_KEY: {b64_aws}\n\
           GITHUB_OAUTH: {b64_gh}\n\
           INVALID_GH: {b64_bad_gh}\n"
    );

    let findings = detector.scan_buffer("deploy/k8s-secret.yaml", &k8s_yaml, None);
    assert_eq!(
        findings.len(),
        2,
        "expected 2 valid Base64 secrets and 0 bad-CRC32 findings: {findings:?}"
    );
    for finding in &findings {
        assert_eq!(
            finding.metadata.get("decoded_from").map(String::as_str),
            Some("base64")
        );
        let serialized = serde_json::to_string(finding).expect("serialize");
        for leak in [&raw_aws, &b64_aws, &raw_gh, &b64_gh] {
            assert!(!serialized.contains(leak));
        }
    }
}

#[test]
fn minimal_rule_pack_without_validators_or_decoders_remains_backward_compatible() {
    let legacy_pack = r#"
title = "minimal legacy pack"

[[rules]]
id = "secrets.custom.token"
description = "Custom Token"
regex = '\b(CUST_[A-Z0-9]{16})\b'
secretGroup = 1
keywords = ["cust_"]
"#;
    let detector = NativeSecretsDetector::from_toml_str(legacy_pack).expect("compile legacy pack");
    assert!(!detector.pack().has_decoders());
    let tok = join(&["CUST_", "A1B2C3D4E5F6G7H8"]);
    let findings = detector.scan_buffer("app.env", &format!("K={tok}\n"), None);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "secrets.custom.token");
    assert!(!findings[0].metadata.contains_key("decoded_from"));
}
