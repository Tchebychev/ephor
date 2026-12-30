use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use ephor_core::fingerprint::{compute_fingerprint, normalize_path};
use ephor_core::model::{Finding, Location, Pillar, Remediation, Severity};
use ephor_core::scanner::{
    Capabilities, DiffScope, EngineError, EngineKind, ScanMode, ScanRequest, Scanner,
};
use serde::Deserialize;

pub use crate::secrets::redaction::redact_secret;
use crate::secrets::redaction::{scrub_secret, REDACTED_MARKER, REMEDIATION_SUMMARY};

const MAX_STDERR_CHARS: usize = 512;

const SECRET_PREFIXES: &[&str] = &[
    "AKIA",
    "ASIA",
    "ABIA",
    "ACCA",
    "FwoGZXIvYXdzE",
    "amzn.mws.",
    "ABSK",
    "AIza",
    "ya29.",
    "8Q~",
    "&sig=",
    "dop_v1_",
    "doo_v1_",
    "dor_v1_",
    "LTAI",
    "SCW",
    "cfut_",
    "cfat_",
    "hvs.",
    "hvb.",
    "hvr.",
    "atlasv1.",
    "pul-",
    "fo1_",
    "fm1r_",
    "fm2_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "glptt-",
    "glrt-",
    "gldt-",
    "gloas-",
    "glimt-",
    "glcbt-",
    "glsoat-",
    "glft-",
    "glagent-",
    "ATATT3xFfGF0",
    "ATCTT3xFfGN0",
    "ATBB",
    "npm_",
    "pypi-AgEI",
    "pypi-AgEN",
    "rubygems_",
    "dckr_pat_",
    "dckr_oat_",
    "cmVmdGtuOjAxO",
    "AKCp",
    "CCIPAT_",
    "sqp_",
    "squ_",
    "sqa_",
    "sqb_",
    "vcp_",
    "vck_",
    "vca_",
    "nfp_",
    "rnd_",
    "dp.st.",
    "dp.pt.",
    "dp.sa.",
    "dp.scim.",
    "dp.audit.",
    "dp.ct.",
    "ops_eyJ",
    "sk_live_",
    "rk_live_",
    "whsec_",
    "shpat_",
    "shpca_",
    "shppa_",
    "shpss_",
    "sq0atp-",
    "sq0csp-",
    "EAAA",
    "access_token$production$",
    "FLWSECK-",
    "sk-proj-",
    "sk-svcacct-",
    "sk-admin-",
    "sk-ant-",
    "T3BlbkFJ",
    "hf_",
    "api_org_",
    "gsk_",
    "r8_",
    "pplx-",
    "xai-",
    "sk-or-v1-",
    "lsv2_pt_",
    "lsv2_sk_",
    "pcsk_",
    "xoxb-",
    "xoxa-",
    "xoxp-",
    "xoxr-",
    "xoxs-",
    "xoxe-",
    "xoxe.",
    "xapp-",
    "hooks.slack.com/",
    "discord.com/api/webhooks/",
    "discordapp.com/api/webhooks/",
    "webhook.office.com/webhookb2/",
    "SG.",
    "sntrys_",
    "sntryu_",
    "NRAK-",
    "NRII-",
    "NRJS-",
    "glsa_",
    "glc_",
    "lin_api_",
    "ntn_",
    "pat-na1-",
    "pat-eu1-",
    "PMAK-",
    "PMAT-",
    "sbp_",
    "sb_secret_",
    "pscale_pw_",
    "pscale_tkn_",
    "pscale_oauth_",
    "sk.eyJ1Ijoi",
    "PuTTY-User-Key-File-",
    "AGE-SECRET-KEY-1",
    "eyJ",
    "tskey-auth-",
    "tskey-api-",
    "tskey-client-",
    "napi_",
    "ddp_",
    "bkua_",
    "bkag_",
    "CLOJARS_",
    "AQE",
    "pdl_live_apikey_",
    "EZAK",
    "duffel_live_",
    "csk-",
    "xkeysib-",
    "xsmtpsib-",
    "mlsn.",
    "dG9rO",
    "hcaik_",
    "hceik_",
    "dt0c01.",
    "figd_",
    "tfp_",
    "CFPAT-",
];

/// V1 Secrets adapter backed by `Gitleaks` (MIT, 100% offline).
/// Raw secrets are always redacted before leaving this adapter.
#[derive(Debug, Clone)]
pub struct GitleaksAdapter {
    binary: PathBuf,
    config_path: Option<PathBuf>,
}

impl GitleaksAdapter {
    pub const fn new(binary: PathBuf, config_path: Option<PathBuf>) -> Self {
        Self {
            binary,
            config_path,
        }
    }

    fn execute_gitleaks(
        &self,
        subcommand_args: &[OsString],
        target: &Path,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Vec<Finding>, EngineError> {
        let mut cmd = Command::new(&self.binary);
        cmd.args(subcommand_args)
            .arg("--report-format")
            .arg("json")
            .arg("--report-path")
            .arg("-")
            .arg("--no-banner")
            .arg("--no-color")
            .arg("--exit-code")
            .arg("0");

        if let Some(cfg) = &self.config_path {
            cmd.arg("--config").arg(cfg);
        }

        let output = crate::process::run_cancellable_output(&mut cmd, &self.binary, cancel)?;

        if !output.status.success() {
            let raw_stderr = String::from_utf8_lossy(&output.stderr);
            let sanitized = sanitize_stderr(&raw_stderr);
            return Err(EngineError::ExecutionFailed(format!(
                "gitleaks exited with {}: {sanitized}",
                output.status
            )));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_gitleaks_json_with_target(&stdout, Some(target))
    }

    fn scan_directory(
        &self,
        target: &Path,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Vec<Finding>, EngineError> {
        let args = [OsString::from("dir"), OsString::from(target)];
        self.execute_gitleaks(&args, target, cancel)
    }

    fn scan_git(
        &self,
        target: &Path,
        log_opts: Option<&str>,
        staged: bool,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Vec<Finding>, EngineError> {
        let args = build_git_args(target, log_opts, staged);
        self.execute_gitleaks(&args, target, cancel)
    }
}

fn build_git_args(target: &Path, log_opts: Option<&str>, staged: bool) -> Vec<OsString> {
    let mut args = vec![OsString::from("git"), OsString::from(target)];
    if staged {
        args.push(OsString::from("--staged"));
    }
    if let Some(range) = log_opts {
        args.push(OsString::from("--log-opts"));
        args.push(OsString::from(range));
    }
    args
}

fn resolve_diff_git_range(base_ref: &str, diff_scope: Option<&DiffScope>) -> String {
    diff_scope
        .and_then(|scope| scope.git_range.as_deref())
        .map(str::trim)
        .filter(|range| !range.is_empty())
        .map_or_else(|| format!("{base_ref}..HEAD"), ToString::to_string)
}

impl Scanner for GitleaksAdapter {
    fn name(&self) -> &'static str {
        "gitleaks"
    }

    fn pillar(&self) -> Pillar {
        Pillar::Secrets
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            supports_offline: true,
            supports_diff: true,
            supports_staged: true,
            kind: EngineKind::ExternalAdapter,
        }
    }

    fn scan(&self, request: &ScanRequest) -> Result<Vec<Finding>, EngineError> {
        self.scan_cancellable(request, None)
    }

    fn scan_cancellable(
        &self,
        request: &ScanRequest,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Vec<Finding>, EngineError> {
        match &request.mode {
            ScanMode::Full => {
                let dir_findings = self.scan_directory(&request.target, cancel)?;
                if is_git_repo(&request.target) {
                    let history_findings = self.scan_git(&request.target, None, false, cancel)?;
                    Ok(merge_findings(dir_findings, history_findings))
                } else {
                    Ok(dir_findings)
                }
            }
            ScanMode::Staged => self.scan_git(&request.target, None, true, cancel),
            ScanMode::Diff { base_ref } => {
                let range = resolve_diff_git_range(base_ref, request.diff_scope.as_ref());
                self.scan_git(&request.target, Some(&range), false, cancel)
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct GitleaksItem {
    #[serde(rename = "RuleID")]
    rule_id: String,
    #[serde(default)]
    description: String,
    file: String,
    #[serde(default)]
    start_line: u32,
    #[serde(default)]
    end_line: Option<u32>,
    #[serde(default)]
    start_column: Option<u32>,
    #[serde(default)]
    end_column: Option<u32>,
    #[serde(default)]
    secret: String,
    #[serde(default)]
    commit: String,
}

pub fn parse_gitleaks_json(raw: &str) -> Result<Vec<Finding>, EngineError> {
    parse_gitleaks_json_with_target(raw, None)
}

fn parse_gitleaks_json_with_target(
    raw: &str,
    target: Option<&Path>,
) -> Result<Vec<Finding>, EngineError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "null" || trimmed == "[]" {
        return Ok(Vec::new());
    }

    let items: Vec<GitleaksItem> =
        serde_json::from_str(trimmed).map_err(|err| EngineError::ParseFailed(err.to_string()))?;
    let items = collapse_percent_decoded_duplicates(items, target);

    let mut findings = Vec::with_capacity(items.len());
    for item in items {
        let file = relativize_file_path(&item.file, target);
        let context = if item.secret.is_empty() {
            format!("line:{}", item.start_line)
        } else {
            item.secret.clone()
        };
        // Hash raw secret into the stable fingerprint so identical leaks deduplicate,
        // while keeping the plaintext secret completely out of emitted Finding fields.
        let fingerprint = compute_fingerprint(Pillar::Secrets, &item.rule_id, &file, &context);
        let redacted = redact_secret(&item.secret);

        let mut metadata = BTreeMap::new();
        if !item.commit.is_empty() {
            let safe_commit = scrub_secret(&item.commit, &item.secret, &redacted);
            metadata.insert("commit".to_string(), safe_commit);
        }

        let raw_title = if item.description.is_empty() {
            format!("Hardcoded secret ({})", item.rule_id)
        } else {
            item.description
        };
        let title = scrub_secret(&raw_title, &item.secret, &redacted);
        let raw_message = format!("Potential secret detected (redacted: {redacted})");
        let message = scrub_secret(&raw_message, &item.secret, &redacted);

        findings.push(Finding {
            pillar: Pillar::Secrets,
            rule_id: item.rule_id,
            title,
            message,
            severity: Severity::Critical,
            location: Location {
                file,
                start_line: item.start_line,
                end_line: item.end_line.filter(|&v| v > 0),
                start_column: item.start_column.filter(|&v| v > 0),
                end_column: item.end_column.filter(|&v| v > 0),
            },
            fingerprint,
            engine: "gitleaks".to_string(),
            snippet: Some(redacted),
            remediation: Some(Remediation {
                summary: REMEDIATION_SUMMARY.to_string(),
                fixed_version: None,
                reference_url: None,
            }),
            metadata,
        });
    }

    Ok(findings)
}

fn collapse_percent_decoded_duplicates(
    items: Vec<GitleaksItem>,
    target: Option<&Path>,
) -> Vec<GitleaksItem> {
    let mut kept: Vec<GitleaksItem> = Vec::with_capacity(items.len());
    let mut decoded_secrets: Vec<String> = Vec::with_capacity(items.len());
    let mut by_line: HashMap<(String, String, u32, String), Vec<usize>> = HashMap::new();

    for item in items {
        let key = (
            item.rule_id.clone(),
            relativize_file_path(&item.file, target),
            item.start_line,
            item.commit.clone(),
        );
        let decoded = percent_decode_ascii(&item.secret);

        let mut merged_idx = None;
        if !decoded.is_empty() {
            if let Some(indices) = by_line.get(&key) {
                for &idx in indices {
                    let existing = &kept[idx];
                    if existing.secret != item.secret
                        && (decoded_secrets[idx].contains(&decoded)
                            || decoded.contains(&decoded_secrets[idx]))
                    {
                        merged_idx = Some(idx);
                        break;
                    }
                }
            }
        }

        if let Some(idx) = merged_idx {
            if item.secret.len() > kept[idx].secret.len() {
                kept[idx] = item;
                decoded_secrets[idx] = decoded;
            }
        } else {
            let idx = kept.len();
            kept.push(item);
            decoded_secrets.push(decoded);
            by_line.entry(key).or_default().push(idx);
        }
    }

    kept
}

fn percent_decode_ascii(input: &str) -> String {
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

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn sanitize_stderr(stderr: &str) -> String {
    let mut sanitized_lines = Vec::new();
    for line in stderr.lines() {
        let cleaned = strip_ansi(line);
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            continue;
        }
        let upper = trimmed.to_ascii_uppercase();
        if upper.contains("PRIVATE KEY")
            || upper.contains("-----BEGIN")
            || upper.contains("PUTTY-USER-KEY-FILE")
        {
            sanitized_lines.push(REDACTED_MARKER.to_string());
            continue;
        }
        let mut safe_words = Vec::new();
        for word in trimmed.split_whitespace() {
            safe_words.push(redact_suspicious_token(word));
        }
        sanitized_lines.push(safe_words.join(" "));
    }

    let joined = sanitized_lines.join(" | ");
    let mut truncated: String = joined.chars().take(MAX_STDERR_CHARS).collect();
    if joined.chars().count() > MAX_STDERR_CHARS {
        truncated.push_str("...");
    }
    truncated
}

fn redact_suspicious_token(token: &str) -> &str {
    if token.contains("://") && (token.contains('@') || token.contains("/hooks/")) {
        return REDACTED_MARKER;
    }
    if SECRET_PREFIXES.iter().any(|p| token.contains(p)) {
        return REDACTED_MARKER;
    }
    let lower = token.to_ascii_lowercase();
    if [
        "secret=",
        "token=",
        "password=",
        "passwd=",
        "pwd=",
        "apikey=",
        "api_key=",
        "accountkey=",
        "&sig=",
        "x-amz-signature=",
        "jdbc:",
    ]
    .iter()
    .any(|key| lower.contains(key))
    {
        return REDACTED_MARKER;
    }
    if looks_like_opaque_secret(token) {
        return REDACTED_MARKER;
    }
    token
}

fn looks_like_opaque_secret(token: &str) -> bool {
    let trimmed = token.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-');
    if trimmed.len() < 20
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('.')
    {
        return false;
    }
    let has_upper = trimmed.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = trimmed.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = trimmed.bytes().any(|b| b.is_ascii_digit());
    (u8::from(has_upper) + u8::from(has_lower) + u8::from(has_digit)) >= 2
}

fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for next in chars.by_ref() {
                if next.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn is_git_repo(target: &Path) -> bool {
    if target.join(".git").exists() {
        return true;
    }
    let start = if target.is_file() {
        target.parent()
    } else {
        Some(target)
    };
    let Some(dir) = start else {
        return false;
    };
    dir.canonicalize()
        .is_ok_and(|abs| abs.ancestors().any(|a| a.join(".git").exists()))
}

fn relativize_file_path(raw_file: &str, target: Option<&Path>) -> String {
    let normalized_file = normalize_path(raw_file);
    let Some(target_path) = target else {
        return normalized_file;
    };

    if let Some(rel) = strip_normalized_prefix(&normalized_file, target_path) {
        return rel;
    }

    if let Some(rel) = canonical_relative_path(raw_file, target_path) {
        return rel;
    }

    normalized_file
}

fn strip_normalized_prefix(normalized_file: &str, target_path: &Path) -> Option<String> {
    let raw_target = target_path.to_string_lossy();
    let normalized_target = normalize_path(&raw_target);
    let trimmed_target = normalized_target.trim_end_matches('/');
    if trimmed_target.is_empty() || trimmed_target == "." {
        return None;
    }

    let prefix = format!("{trimmed_target}/");
    let stripped = normalized_file.strip_prefix(&prefix);
    if let Some(rel) = stripped.filter(|rel| !rel.is_empty()) {
        return Some(rel.to_string());
    }

    if cfg!(windows) {
        let matched = normalized_file
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(&prefix));
        if matched {
            let rest = &normalized_file[prefix.len()..];
            if !rest.is_empty() {
                return Some(rest.to_string());
            }
        }
    }

    None
}

fn canonical_relative_path(raw_file: &str, target_path: &Path) -> Option<String> {
    let canon_target = fs::canonicalize(target_path).ok()?;
    let canon_file = fs::canonicalize(raw_file).ok()?;
    let rel = canon_file.strip_prefix(&canon_target).ok()?;
    let rel_str = normalize_path(&rel.to_string_lossy());
    (!rel_str.is_empty()).then_some(rel_str)
}

fn merge_findings(dir_findings: Vec<Finding>, history_findings: Vec<Finding>) -> Vec<Finding> {
    use std::collections::hash_map::Entry;

    let mut merged = Vec::with_capacity(dir_findings.len() + history_findings.len());
    let mut index_by_fp: HashMap<String, usize> = HashMap::new();

    for finding in dir_findings {
        if let Entry::Vacant(slot) = index_by_fp.entry(finding.fingerprint.clone()) {
            slot.insert(merged.len());
            merged.push(finding);
        }
    }

    for finding in history_findings {
        match index_by_fp.entry(finding.fingerprint.clone()) {
            Entry::Occupied(slot) => {
                let idx = *slot.get();
                if let Some(commit) = finding.metadata.get("commit") {
                    let entry = merged[idx].metadata.entry("commit".to_string());
                    entry.or_insert_with(|| commit.clone());
                }
            }
            Entry::Vacant(slot) => {
                slot.insert(merged.len());
                merged.push(finding);
            }
        }
    }

    merged
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synth_aws_key() -> String {
        let prefix = "AK";
        let head = "IA";
        let body = "Z9K8M7N6P5Q4R3S2";
        format!("{prefix}{head}{body}")
    }

    fn synth_alt_aws_key() -> String {
        let prefix = "AK";
        let head = "IA";
        let body = "T1U2V3W4X5Y6Z7A8";
        format!("{prefix}{head}{body}")
    }

    fn synth_github_pat() -> String {
        let prefix = "gh";
        let kind = "p_";
        let body = "9a8B7c6D5e4F3g2H1i0J9k8L7m6N5o4P3q2R";
        format!("{prefix}{kind}{body}")
    }

    fn synth_pem_header() -> String {
        let lead = "-----BE";
        let mid = "GIN RSA PRIVATE ";
        let tail = "KEY-----";
        format!("{lead}{mid}{tail}")
    }

    fn synth_db_url() -> String {
        let scheme = "postgres://";
        let creds = "appuser:S3cur3PassW0rd99";
        let host = "@db.internal:5432/prod";
        format!("{scheme}{creds}{host}")
    }

    fn assert_secret_absent(finding: &Finding, raw_secret: &str) {
        assert!(!finding.title.contains(raw_secret));
        assert!(!finding.message.contains(raw_secret));
        assert!(!finding.fingerprint.contains(raw_secret));
        assert!(!finding.rule_id.contains(raw_secret));

        let snippet = finding.snippet.as_deref().expect("snippet");
        assert!(!snippet.contains(raw_secret));
        assert!(snippet.contains("REDACTED"));

        for val in finding.metadata.values() {
            assert!(!val.contains(raw_secret));
        }
    }

    #[test]
    fn parses_and_redacts_secrets_across_all_fields() {
        let aws_key = synth_aws_key();
        let pem = synth_pem_header();
        let raw = serde_json::json!([
            {
                "RuleID": "secrets.aws.access-key-id",
                "Description": format!("Leaked key {aws_key}"),
                "File": "config/prod.env",
                "StartLine": 4,
                "Secret": aws_key,
                "Commit": "deadbeef"
            },
            {
                "RuleID": "secrets.generic.private-key",
                "Description": "PEM Private Key Header",
                "File": "certs/id.pem",
                "StartLine": 1,
                "Secret": pem,
                "Commit": ""
            }
        ])
        .to_string();

        let findings = parse_gitleaks_json(&raw).expect("must parse");
        assert_eq!(findings.len(), 2);

        for finding in &findings {
            assert_eq!(finding.pillar, Pillar::Secrets);
            assert_eq!(finding.severity, Severity::Critical);
            assert_eq!(finding.engine, "gitleaks");
            let remediation = finding.remediation.as_ref().expect("remediation");
            let summary = remediation.summary.to_ascii_lowercase();
            assert!(summary.contains("rotate"));
        }

        assert_secret_absent(&findings[0], &aws_key);
        assert_secret_absent(&findings[1], &pem);
        assert_eq!(findings[1].snippet.as_deref(), Some(REDACTED_MARKER));
    }

    #[test]
    fn fingerprints_deduplicate_identical_leaks_and_distinguish_secrets() {
        let first_key = synth_aws_key();
        let second_key = synth_alt_aws_key();
        let raw = serde_json::json!([
            {
                "RuleID": "secrets.aws.access-key-id",
                "Description": "AWS Access Key ID",
                "File": "config/prod.env",
                "StartLine": 4,
                "Secret": first_key
            },
            {
                "RuleID": "secrets.aws.access-key-id",
                "Description": "AWS Access Key ID",
                "File": "./config/prod.env",
                "StartLine": 12,
                "Secret": first_key
            },
            {
                "RuleID": "secrets.aws.access-key-id",
                "Description": "AWS Access Key ID",
                "File": "config/prod.env",
                "StartLine": 20,
                "Secret": second_key
            }
        ])
        .to_string();

        let findings = parse_gitleaks_json(&raw).expect("must parse");
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].fingerprint, findings[1].fingerprint);
        assert_ne!(findings[0].fingerprint, findings[2].fingerprint);
        assert_eq!(findings[0].fingerprint.len(), 64);
    }

    #[test]
    fn redact_secret_handles_short_long_pem_and_urls_safely() {
        assert_eq!(redact_secret(""), REDACTED_MARKER);
        assert_eq!(redact_secret("short"), REDACTED_MARKER);
        assert_eq!(redact_secret("twelvechars1"), REDACTED_MARKER);

        let mid = redact_secret("thirteen13chr");
        assert_eq!(mid, "th***REDACTED***");
        assert!(!mid.ends_with("hr"));

        let aws_key = synth_aws_key();
        let aws_redacted = redact_secret(&aws_key);
        assert_eq!(aws_redacted, "AKIA***REDACTED***");
        assert!(!aws_redacted.contains(&aws_key));
        assert!(!aws_redacted.ends_with("S2"));

        let gh_token = synth_github_pat();
        let gh_redacted = redact_secret(&gh_token);
        assert_eq!(gh_redacted, "ghp_***REDACTED***");
        assert!(!gh_redacted.contains(&gh_token));

        let pem = synth_pem_header();
        assert_eq!(redact_secret(&pem), REDACTED_MARKER);

        let db_url = synth_db_url();
        assert_eq!(redact_secret(&db_url), REDACTED_MARKER);
    }

    #[test]
    fn merge_findings_deduplicates_and_preserves_commit_metadata() {
        let shared_key = synth_aws_key();
        let history_only_token = synth_github_pat();

        let working_tree_json = serde_json::json!([
            {
                "RuleID": "secrets.aws.access-key-id",
                "Description": "AWS Access Key ID",
                "File": "config/prod.env",
                "StartLine": 2,
                "Secret": shared_key
            }
        ])
        .to_string();

        let commit_history_json = serde_json::json!([
            {
                "RuleID": "secrets.aws.access-key-id",
                "Description": "AWS Access Key ID",
                "File": "config/prod.env",
                "StartLine": 2,
                "Secret": shared_key,
                "Commit": "abc1234"
            },
            {
                "RuleID": "secrets.github.pat",
                "Description": "GitHub Personal Access Token",
                "File": "legacy/token.env",
                "StartLine": 1,
                "Secret": history_only_token,
                "Commit": "def5678"
            }
        ])
        .to_string();

        let dir_findings = parse_gitleaks_json(&working_tree_json).expect("dir parse");
        let history_findings = parse_gitleaks_json(&commit_history_json).expect("git parse");
        let merged = merge_findings(dir_findings, history_findings);

        assert_eq!(merged.len(), 2);
        let first_commit = merged[0].metadata.get("commit").map(String::as_str);
        let second_commit = merged[1].metadata.get("commit").map(String::as_str);
        assert_eq!(first_commit, Some("abc1234"));
        assert_eq!(second_commit, Some("def5678"));
    }

    #[test]
    fn relativize_file_path_strips_target_prefix_cross_platform() {
        let posix_target = Path::new("/tmp/ephor-repo");
        let from_abs = relativize_file_path("/tmp/ephor-repo/src/app.env", Some(posix_target));
        assert_eq!(from_abs, "src/app.env");

        let from_rel = relativize_file_path("src/app.env", Some(posix_target));
        assert_eq!(from_rel, "src/app.env");

        let win_root = Path::new(r"C:\dev\repo");
        let from_win = relativize_file_path(r"C:\dev\repo\config\prod.env", Some(win_root));
        assert_eq!(from_win, "config/prod.env");
    }

    #[test]
    fn sanitize_stderr_scrubs_embedded_credentials() {
        let aws_key = synth_aws_key();
        let db_url = synth_db_url();
        let pem = synth_pem_header();
        let opaque = ["CustomTok", "9AbC8dEf7GhI6jKl5MnO"].concat();
        let kv_secret = ["token=", "S3cr3tValu3"].concat();
        let odbc = [
            "Server=sql.corp.internal,1433;Database=ledger;",
            "Pwd=R3sT6uV9wX2yZ5aB",
        ]
        .concat();
        let jdbc = [
            "JDBC:sqlserver://sql.internal:1433;",
            "pwd=K8mN2pQ5rT9vW3xZ",
        ]
        .concat();
        let s3 = [
            "https://acme.s3.amazonaws.com/db.tar.gz?",
            "x-amz-signature=9a8b7c6d5e4f3021",
        ]
        .concat();
        let hook = [
            "https://chat.acme.internal",
            "/hooks/",
            "k8m4n2p9q5r7s3t6u1v8w4x2y9",
        ]
        .concat();
        let noisy = format!(
            "\x1b[31mERR\x1b[0m fail {aws_key}, {db_url}, {opaque}, {kv_secret}, \
             {odbc}, {jdbc}, {s3}, {hook}\n{pem}\nplain ok"
        );

        let cleaned = sanitize_stderr(&noisy);
        assert!(!cleaned.contains(&aws_key));
        assert!(!cleaned.contains(&db_url));
        assert!(!cleaned.contains(&pem));
        assert!(!cleaned.contains(&opaque));
        assert!(!cleaned.contains("S3cr3tValu3"));
        assert!(!cleaned.contains("R3sT6uV9wX2yZ5aB"));
        assert!(!cleaned.contains("K8mN2pQ5rT9vW3xZ"));
        assert!(!cleaned.contains("9a8b7c6d5e4f3021"));
        assert!(!cleaned.contains("k8m4n2p9q5r7s3t6u1v8w4x2y9"));
        assert!(!cleaned.contains("\x1b["));
        assert!(cleaned.contains("plain ok"));
    }

    #[test]
    fn builds_git_args_for_diff_range_and_staged_modes() {
        let target = Path::new("/tmp/repo");

        let diff_args = build_git_args(target, Some("main..HEAD"), false);
        assert_eq!(
            diff_args,
            vec![
                OsString::from("git"),
                OsString::from("/tmp/repo"),
                OsString::from("--log-opts"),
                OsString::from("main..HEAD"),
            ]
        );

        let staged_args = build_git_args(target, None, true);
        assert_eq!(
            staged_args,
            vec![
                OsString::from("git"),
                OsString::from("/tmp/repo"),
                OsString::from("--staged"),
            ]
        );

        let scope = DiffScope {
            git_range: Some("origin/main..HEAD".to_string()),
            ..DiffScope::default()
        };
        let explicit = resolve_diff_git_range("main", Some(&scope));
        assert_eq!(explicit, "origin/main..HEAD");
        assert_eq!(resolve_diff_git_range("main", None), "main..HEAD");

        let blank_scope = DiffScope {
            git_range: Some("   ".to_string()),
            ..DiffScope::default()
        };
        let fallback = resolve_diff_git_range("main", Some(&blank_scope));
        assert_eq!(fallback, "main..HEAD");
    }

    #[test]
    fn redact_secret_and_stderr_handle_putty_webhooks_sas_and_new_prefixes() {
        let putty = ["PuTTY-User-", "Key-File-3: ", "ssh-ed25519"].concat();
        let slack_hook = [
            "https://hooks.",
            "slack.com/services/",
            "T1A2B3C4D5/",
            "B9Z8Y7X6W5/",
            "q1W2e3R4t5Y6u7I8o9P0a1S2",
        ]
        .concat();
        let discord_hook = [
            "https://discord",
            ".com/api/webhooks/",
            "123456789012345678/",
            "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0u1V2w3X4y5Z6a7B8c9D0",
        ]
        .concat();
        let teams_hook = [
            "https://contoso.",
            "webhook.office.com/webhookb2/",
            "11111111-2222-3333-4444-555555555555@",
            "66666666-7777-8888-9999-aaaaaaaaaaaa/",
            "IncomingWebhook/0123456789abcdef0123456789abcdef/",
            "bbbbbbbb-cccc-dddd-eeee-ffffffffffff",
        ]
        .concat();
        let sas_token = [
            "sv=2025-07-01&ss=bfqt&srt=sco&sp=rwdl",
            "&se=2027-01-01T00:00:00Z&spr=https",
            "&sig=K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT%3D",
        ]
        .concat();
        let do_token = [
            "dop_",
            "v1_",
            "0123456789abcdef0123456789abcdef",
            "fedcba9876543210fedcba9876543210",
        ]
        .concat();
        let vault_token = ["hvs", ".", "K9mN2pQ5rT8vW3xZ7aB4cD6eF1gH"].concat();
        let age_key = [
            "AGE-SECRET-",
            "KEY-1",
            "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L",
            "QPZRY9X8GF2TVDW0S3JN54KHCE",
        ]
        .concat();
        let jwt_token = [
            "eyJ",
            "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",
            "eyJ",
            "zdWIiOiJ1c2VyXzkxODI3MyIsInJvbGUiOiJhZG1pbiJ9.",
            "K9mN2pQ5rT8vW3xZ7aB4cD6eF1gH0jL5",
        ]
        .concat();

        for full_redact in [&putty, &slack_hook, &discord_hook, &teams_hook, &sas_token] {
            assert_eq!(redact_secret(full_redact), REDACTED_MARKER);
        }
        assert_eq!(redact_secret(&do_token), "dop_***REDACTED***");
        assert_eq!(redact_secret(&vault_token), "hvs.***REDACTED***");
        assert_eq!(redact_secret(&age_key), "AGE-***REDACTED***");
        assert_eq!(redact_secret(&jwt_token), "eyJh***REDACTED***");

        let noisy = format!(
            "err {slack_hook} {discord_hook} {teams_hook} {sas_token}\n\
             {putty}\n\
             tok {do_token} {vault_token} {age_key} {jwt_token}\n\
             clean marker"
        );
        let cleaned = sanitize_stderr(&noisy);
        for raw in [
            &putty,
            &slack_hook,
            &discord_hook,
            &teams_hook,
            &sas_token,
            &do_token,
            &vault_token,
            &age_key,
            &jwt_token,
        ] {
            assert!(!cleaned.contains(raw));
        }
        assert!(cleaned.contains("clean marker"));
    }

    #[test]
    fn collapses_gitleaks_percent_decoded_duplicate_findings() {
        let raw_db = [
            "postgres://",
            "dbuser:K8mN2pQ5%21rT9vW",
            "@pg.internal:5432/prod",
        ]
        .concat();
        let dec_db = [
            "postgres://",
            "dbuser:K8mN2pQ5!rT9vW",
            "@pg.internal:5432/prod",
        ]
        .concat();
        let raw_sas = [
            "sv=2025-07-01&ss=bfqt&sig=",
            "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5%3D",
        ]
        .concat();
        let dec_sas = [
            "sv=2025-07-01&ss=bfqt&sig=",
            "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5=",
        ]
        .concat();

        let payload = serde_json::json!([
            {
                "RuleID": "secrets.generic.database-url",
                "Description": "Database URL",
                "File": "docker-compose.yml",
                "StartLine": 4,
                "Secret": raw_db
            },
            {
                "RuleID": "secrets.generic.database-url",
                "Description": "Database URL",
                "File": "docker-compose.yml",
                "StartLine": 4,
                "Secret": dec_db
            },
            {
                "RuleID": "secrets.azure.sas-token",
                "Description": "Azure SAS",
                "File": "azure.env",
                "StartLine": 2,
                "Secret": dec_sas
            },
            {
                "RuleID": "secrets.azure.sas-token",
                "Description": "Azure SAS",
                "File": "azure.env",
                "StartLine": 2,
                "Secret": raw_sas
            }
        ])
        .to_string();

        let findings = parse_gitleaks_json(&payload).expect("parse payload");
        assert_eq!(findings.len(), 2);
    }

    #[test]
    fn handles_empty_diff_and_staged_outputs_cleanly() {
        for raw in ["", "   \n", "null", "[]", " [] \n"] {
            let parsed = parse_gitleaks_json(raw).expect("empty output must succeed");
            assert_eq!(parsed, Vec::<Finding>::new());
        }
    }

    #[test]
    fn scan_cancellable_aborts_immediately_when_already_cancelled() {
        let adapter = GitleaksAdapter::new(PathBuf::from("nonexistent-gitleaks-bin"), None);
        let request = ScanRequest {
            target: PathBuf::from("."),
            mode: ScanMode::Full,
            diff_scope: None,
            excludes: Vec::new(),
            offline: true,
        };
        let cancel = std::sync::atomic::AtomicBool::new(true);
        let err = adapter
            .scan_cancellable(&request, Some(&cancel))
            .unwrap_err();
        assert!(matches!(err, EngineError::ExecutionFailed(msg) if msg == "cancelled"));
    }
}
