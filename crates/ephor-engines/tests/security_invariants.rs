use ephor_engines::sast::opengrep::parse_opengrep_json;
use ephor_engines::sca::osv::parse_osv_json;
use ephor_engines::secrets::native::rules::{CompiledRulePack, RuleCompileError};
use ephor_engines::secrets::redaction::{redact_secret, scrub_secret, REDACTED_MARKER};

#[test]
fn redact_secret_enforces_length_boundaries_utf8_safety_and_full_redaction_classes() {
    // Empty, whitespace, and short secrets (<= 12 chars) must redact completely.
    for short in ["", "   ", "a", "123456", "123456789012", "  123456789012  "] {
        assert_eq!(redact_secret(short), REDACTED_MARKER);
    }

    // 13..=16 chars: at most 2-char prefix, never leaking the tail or full value.
    let len_13 = ["ab", "CDEFGHIJKLM"].concat();
    let r13 = redact_secret(&len_13);
    assert_eq!(r13, "ab***REDACTED***");
    assert!(!r13.contains("CDEFGHIJKLM"));

    let len_16 = ["xy", "1234567890abcd"].concat();
    let r16 = redact_secret(&len_16);
    assert_eq!(r16, "xy***REDACTED***");
    assert!(!r16.contains("abcd"));

    // 17+ chars: at most 4-char prefix, never leaking the tail or full value.
    let len_17 = ["tok_", "9876543210abc"].concat();
    let r17 = redact_secret(&len_17);
    assert_eq!(r17, "tok_***REDACTED***");
    assert!(!r17.contains(&len_17));
    assert!(!r17.contains("abc"));

    // Multi-byte UTF-8 secrets must slice by char boundary without panicking.
    let utf8_12 = "éàüöçñβγδεζη";
    assert_eq!(utf8_12.chars().count(), 12);
    assert_eq!(redact_secret(utf8_12), REDACTED_MARKER);

    let utf8_17 = "🔑🔒αβγδεζηθικλμνξο";
    assert_eq!(utf8_17.chars().count(), 17);
    let r_utf8 = redact_secret(utf8_17);
    assert_eq!(r_utf8, "🔑🔒αβ***REDACTED***");
    assert!(!r_utf8.contains("νξο"));

    // High-risk structured credentials must ALWAYS become `[REDACTED]` completely.
    let pem = ["-----BE", "GIN OPENSSH PRIVATE ", "KEY-----\nbody"].concat();
    let putty = ["PuTTY-User-Key-", "File-2: ssh-rsa"].concat();
    let url = [
        "https://admin:",
        "TopSecretValue99",
        "@git.internal/repo.git",
    ]
    .concat();
    let sas = [
        "sv=2022-11-02&ss=bfqt&srt=sco",
        "&sig=AbCdEfGhIjKlMnOpQrStUvWxYz",
    ]
    .concat();
    for sensitive in [pem, putty, url, sas] {
        let out = redact_secret(&sensitive);
        assert_eq!(out, REDACTED_MARKER, "must fully redact structured secret");
    }
}

#[test]
fn scrub_secret_removes_raw_and_trimmed_occurrences_and_handles_empty_input() {
    let raw = ["  tok_", "SecretBody1234567890  "].concat();
    let trimmed = raw.trim();
    let msg = format!("Detected {raw} and also {trimmed} in config");
    let scrubbed = scrub_secret(&msg, &raw, "[REDACTED]");
    assert!(!scrubbed.contains(trimmed));
    assert_eq!(
        scrubbed,
        "Detected [REDACTED] and also [REDACTED] in config"
    );

    // Empty / whitespace secrets must leave text untouched.
    assert_eq!(scrub_secret("hello world", "", "[REDACTED]"), "hello world");
    assert_eq!(
        scrub_secret("hello world", "   ", "[REDACTED]"),
        "hello world"
    );
}

#[test]
fn native_rule_pack_compiler_rejects_malformed_definitions_cleanly() {
    let empty_id = r#"
[[rules]]
id = "   "
regex = "foo"
"#;
    assert!(matches!(
        CompiledRulePack::from_toml_str(empty_id),
        Err(RuleCompileError::EmptyRuleId)
    ));

    let dup_id = r#"
[[rules]]
id = "dup.rule"
regex = "foo"

[[rules]]
id = "dup.rule"
regex = "bar"
"#;
    assert!(matches!(
        CompiledRulePack::from_toml_str(dup_id),
        Err(RuleCompileError::DuplicateRuleId(id)) if id == "dup.rule"
    ));

    let bad_regex = r#"
[[rules]]
id = "bad.regex"
regex = "[unclosed"
"#;
    assert!(matches!(
        CompiledRulePack::from_toml_str(bad_regex),
        Err(RuleCompileError::InvalidRegex { rule_id, .. }) if rule_id == "bad.regex"
    ));

    let bad_group = r#"
[[rules]]
id = "bad.group"
regex = "(only_one)"
secretGroup = 3
"#;
    assert!(matches!(
        CompiledRulePack::from_toml_str(bad_group),
        Err(RuleCompileError::InvalidSecretGroup { rule_id, group: 3, max_group: 1 })
            if rule_id == "bad.group"
    ));

    let bad_entropy = r#"
[[rules]]
id = "bad.entropy"
regex = "token_[a-z]+"
entropy = -1.5
"#;
    assert!(matches!(
        CompiledRulePack::from_toml_str(bad_entropy),
        Err(RuleCompileError::InvalidEntropy { rule_id, .. }) if rule_id == "bad.entropy"
    ));

    let bad_allowlist = r#"
[allowlist]
regexes = ["[invalid"]

[[rules]]
id = "ok.rule"
regex = "token_[a-z]+"
"#;
    assert!(matches!(
        CompiledRulePack::from_toml_str(bad_allowlist),
        Err(RuleCompileError::InvalidAllowlistRegex { .. })
    ));
}

#[test]
fn engine_json_parsers_reject_corrupted_json_and_handle_empty_payloads() {
    assert!(parse_opengrep_json("{not json").is_err());
    assert!(parse_osv_json("{not json").is_err());

    let empty_sast = parse_opengrep_json(r#"{"results":[],"errors":[]}"#).expect("empty SAST");
    assert_eq!(empty_sast, Vec::new());

    let empty_sca = parse_osv_json(r#"{"results":[]}"#).expect("empty SCA");
    assert_eq!(empty_sca, Vec::new());
}
