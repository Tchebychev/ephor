use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ephor_core::model::{Finding, Pillar, Severity};
use ephor_core::policy::{evaluate_exit_code, ExitCode};
use ephor_core::reporter::Reporter;
use ephor_core::runner::{RunOptions, Runner};
use ephor_core::scanner::{Capabilities, EngineError, EngineKind, ScanMode, ScanRequest, Scanner};
use ephor_engines::secrets::gitleaks::parse_gitleaks_json;
use ephor_reporters::json::JsonReporter;
use ephor_reporters::sarif::SarifReporter;
use ephor_reporters::terminal::TerminalReporter;
use serde_json::Value;

static MATRIX_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

const REQUIRED_RULE_IDS: &[&str] = &[
    "secrets.aws.access-key-id",
    "secrets.github.pat",
    "secrets.gitlab.pat",
    "secrets.slack.token",
    "secrets.stripe.secret-key",
    "secrets.gcp.api-key",
    "secrets.azure.storage-key",
    "secrets.ai.api-key",
    "secrets.generic.private-key",
    "secrets.generic.database-url",
];

const REQUIRED_STOPWORDS: &[&str] = &[
    "EXAMPLE_KEY",
    "YOUR_API_KEY",
    "REPLACE_ME",
    "CHANGEME",
    "DUMMY_TOKEN",
    "PLACEHOLDER",
];

const REQUIRED_ALLOWLIST_PATH_PATTERNS: &[&str] = &[
    r"Cargo\.lock",
    r"package-lock\.json",
    r"pnpm-lock\.yaml",
    r"yarn\.lock",
    r"go\.sum",
    r"poetry\.lock",
    r"uv\.lock",
    "node_modules",
    "vendor",
    r"\.min\.",
];

#[derive(Debug)]
struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = MATRIX_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir_name = format!("{prefix}-{pid}-{seq}-{nonce}");
        let path = std::env::temp_dir().join(dir_name);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug)]
struct StaticSecretsScanner {
    findings: Vec<Finding>,
}

impl Scanner for StaticSecretsScanner {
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

    fn scan(&self, _request: &ScanRequest) -> Result<Vec<Finding>, EngineError> {
        Ok(self.findings.clone())
    }
}

#[derive(Debug, Clone)]
struct MatrixCase {
    file: &'static str,
    rule_id: &'static str,
    raw_secret: String,
    extra_leak_probe: Option<String>,
    file_line: String,
}

fn workspace_rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("rules")
}

fn write_relative_file(root: &Path, rel: &str, content: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&full, content).expect("write fixture file");
}

fn run_git(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(repo)
        .args(args)
        .output()
        .expect("invoke git");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let ok = output.status.success();
    assert!(ok, "git {args:?} failed: {stderr}");
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn init_temp_git_repo(prefix: &str) -> TempDirGuard {
    let repo = TempDirGuard::new(prefix);
    run_git(repo.path(), &["init"]);
    run_git(repo.path(), &["config", "user.name", "Ephor Matrix"]);
    run_git(repo.path(), &["config", "user.email", "matrix@ephor.local"]);
    run_git(repo.path(), &["config", "commit.gpgsign", "false"]);
    repo
}

fn run_ephor_secrets_scan(target: &Path, format: &str) -> Output {
    let bin = env!("CARGO_BIN_EXE_ephor");
    let rules_dir = workspace_rules_dir();
    Command::new(bin)
        .arg("scan")
        .arg(target)
        .args(["--only", "secrets", "--offline", "--format", format])
        .env("EPHOR_RULES_DIR", rules_dir)
        .output()
        .expect("run ephor scan")
}

fn is_valid_sha256_hex(fp: &str) -> bool {
    let is_hex = |b: u8| b.is_ascii_hexdigit() && !b.is_ascii_uppercase();
    fp.len() == 64 && fp.bytes().all(is_hex)
}

fn assert_no_secret_leaked(haystack: &str, probes: &[&str], context: &str) {
    for probe in probes {
        assert!(
            !haystack.contains(probe),
            "plaintext secret leaked into {context}"
        );
    }
}

// --- Strict TOML validator for rules/secrets/gitleaks.toml (zero external TOML crate) ---

#[derive(Debug, Clone, PartialEq, Eq)]
enum TomlValue {
    Str(String),
    Int(i64),
    Array(Vec<String>),
}

#[derive(Debug, Default)]
struct ParsedGitleaksToml {
    title: Option<String>,
    allowlist: Option<BTreeMap<String, TomlValue>>,
    rules: Vec<BTreeMap<String, TomlValue>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TomlSection {
    Root,
    Allowlist,
    Rule(usize),
}

#[derive(Debug)]
struct TomlCursor<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> TomlCursor<'a> {
    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn skip_inline_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.pos += 1;
        }
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while matches!(self.peek(), Some(' ' | '\t' | '\r' | '\n')) {
                self.pos += 1;
            }
            if self.peek() == Some('#') {
                while let Some(ch) = self.peek() {
                    self.pos += ch.len_utf8();
                    if ch == '\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn expect_str(&mut self, lit: &str) -> Result<(), String> {
        if self.rest().starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("expected '{lit}' at byte {}", self.pos))
        }
    }

    fn parse_bare_key(&mut self) -> Result<String, String> {
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected TOML key at byte {}", self.pos));
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn parse_multiline_literal(&mut self) -> Result<String, String> {
        self.expect_str("'''")?;
        if self.rest().starts_with("\r\n") {
            self.pos += 2;
        } else if self.rest().starts_with('\n') {
            self.pos += 1;
        }
        let Some(end) = self.rest().find("'''") else {
            return Err(format!("unterminated ''' string at byte {}", self.pos));
        };
        let value = self.rest()[..end].to_string();
        self.pos += end + 3;
        Ok(value)
    }

    fn parse_single_literal(&mut self) -> Result<String, String> {
        self.expect_str("'")?;
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if ch == '\'' {
                let value = self.src[start..self.pos].to_string();
                self.pos += 1;
                return Ok(value);
            }
            if ch == '\n' || ch == '\r' {
                return Err(format!("newline in literal string at byte {}", self.pos));
            }
            self.pos += ch.len_utf8();
        }
        Err(format!("unterminated ' string at byte {start}"))
    }

    fn parse_basic_string(&mut self) -> Result<String, String> {
        self.expect_str("\"")?;
        let mut out = String::new();
        while let Some(ch) = self.peek() {
            self.pos += ch.len_utf8();
            if ch == '"' {
                return Ok(out);
            }
            if ch == '\n' || ch == '\r' {
                return Err(format!("newline in basic string at byte {}", self.pos));
            }
            if ch == '\\' {
                let Some(esc) = self.peek() else {
                    return Err("unterminated escape sequence".to_string());
                };
                self.pos += esc.len_utf8();
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => return Err(format!("unsupported escape \\{other}")),
                }
            } else {
                out.push(ch);
            }
        }
        Err("unterminated basic string".to_string())
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.rest().starts_with("'''") {
            self.parse_multiline_literal()
        } else if self.rest().starts_with('\'') {
            self.parse_single_literal()
        } else if self.rest().starts_with('"') {
            self.parse_basic_string()
        } else {
            Err(format!("expected TOML string at byte {}", self.pos))
        }
    }

    fn parse_string_array(&mut self) -> Result<Vec<String>, String> {
        self.expect_str("[")?;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(']') {
                self.pos += 1;
                return Ok(items);
            }
            items.push(self.parse_string()?);
            self.skip_ws_and_comments();
            match self.peek() {
                Some(',') => self.pos += 1,
                Some(']') => {
                    self.pos += 1;
                    return Ok(items);
                }
                _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
            }
        }
    }

    fn parse_integer(&mut self) -> Result<i64, String> {
        let start = self.pos;
        if self.peek() == Some('-') {
            self.pos += 1;
        }
        while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
            self.pos += 1;
        }
        self.src[start..self.pos]
            .parse::<i64>()
            .map_err(|err| format!("invalid integer at byte {start}: {err}"))
    }

    fn parse_value(&mut self) -> Result<TomlValue, String> {
        match self.peek() {
            Some('\'' | '"') => self.parse_string().map(TomlValue::Str),
            Some('[') => self.parse_string_array().map(TomlValue::Array),
            Some(c) if c == '-' || c.is_ascii_digit() => self.parse_integer().map(TomlValue::Int),
            _ => Err(format!("unexpected TOML value at byte {}", self.pos)),
        }
    }

    fn expect_line_end(&mut self) -> Result<(), String> {
        self.skip_inline_ws();
        match self.peek() {
            None => Ok(()),
            Some('\n') => {
                self.pos += 1;
                Ok(())
            }
            Some('\r') => {
                self.pos += 1;
                if self.peek() == Some('\n') {
                    self.pos += 1;
                }
                Ok(())
            }
            Some('#') => {
                while let Some(ch) = self.peek() {
                    self.pos += ch.len_utf8();
                    if ch == '\n' {
                        break;
                    }
                }
                Ok(())
            }
            Some(ch) => Err(format!("unexpected char '{ch}' at byte {}", self.pos)),
        }
    }
}

fn insert_unique(
    table: &mut BTreeMap<String, TomlValue>,
    key: String,
    value: TomlValue,
) -> Result<(), String> {
    if table.contains_key(&key) {
        return Err(format!("duplicate TOML key '{key}'"));
    }
    table.insert(key, value);
    Ok(())
}

fn parse_gitleaks_toml(src: &str) -> Result<ParsedGitleaksToml, String> {
    let mut cursor = TomlCursor { src, pos: 0 };
    let mut doc = ParsedGitleaksToml::default();
    let mut section = TomlSection::Root;

    loop {
        cursor.skip_ws_and_comments();
        if cursor.rest().is_empty() {
            break;
        }
        if cursor.rest().starts_with("[[") {
            cursor.expect_str("[[")?;
            let name = cursor.parse_bare_key()?;
            cursor.expect_str("]]")?;
            cursor.expect_line_end()?;
            if name != "rules" {
                return Err(format!("unexpected array table [[{name}]]"));
            }
            doc.rules.push(BTreeMap::new());
            section = TomlSection::Rule(doc.rules.len() - 1);
            continue;
        }
        if cursor.rest().starts_with('[') {
            cursor.expect_str("[")?;
            let name = cursor.parse_bare_key()?;
            cursor.expect_str("]")?;
            cursor.expect_line_end()?;
            if name != "allowlist" {
                return Err(format!("unexpected table [{name}]"));
            }
            if doc.allowlist.is_some() {
                return Err("duplicate [allowlist] table".to_string());
            }
            doc.allowlist = Some(BTreeMap::new());
            section = TomlSection::Allowlist;
            continue;
        }

        let key = cursor.parse_bare_key()?;
        cursor.skip_inline_ws();
        cursor.expect_str("=")?;
        cursor.skip_inline_ws();
        let value = cursor.parse_value()?;
        cursor.expect_line_end()?;

        match section {
            TomlSection::Root => {
                if let ("title", TomlValue::Str(s)) = (key.as_str(), value) {
                    doc.title = Some(s);
                } else {
                    return Err(format!("unexpected root key '{key}'"));
                }
            }
            TomlSection::Allowlist => {
                let table = doc.allowlist.as_mut().expect("allowlist initialized");
                insert_unique(table, key, value)?;
            }
            TomlSection::Rule(idx) => {
                insert_unique(&mut doc.rules[idx], key, value)?;
            }
        }
    }

    Ok(doc)
}

fn require_non_empty_str<'a>(table: &'a BTreeMap<String, TomlValue>, key: &str) -> &'a str {
    let Some(TomlValue::Str(s)) = table.get(key) else {
        panic!("expected string for '{key}', got {:?}", table.get(key));
    };
    assert_ne!(s.trim(), "", "expected non-empty string for '{key}'");
    s.as_str()
}

fn require_non_empty_array<'a>(table: &'a BTreeMap<String, TomlValue>, key: &str) -> &'a [String] {
    let Some(TomlValue::Array(items)) = table.get(key) else {
        let got = table.get(key);
        panic!("expected string array for '{key}', got {got:?}");
    };
    assert_ne!(
        items.as_slice(),
        &[] as &[String],
        "expected non-empty array for '{key}'"
    );
    for item in items {
        assert_ne!(item.trim(), "", "empty element inside '{key}'");
    }
    items.as_slice()
}

// --- Dynamic synthetic secret constructors (constructed from inert fragments at runtime) ---

fn synth_aws_key(head: &str, mid: &str, first: &str, second: &str) -> String {
    [head, mid, first, second].concat()
}

fn synth_github_classic(kind: &str, first: &str, middle: &str, last: &str) -> String {
    ["gh", kind, "_", first, middle, last].concat()
}

fn synth_github_fine_grained() -> String {
    [
        "github",
        "_pat_",
        "11AABB22CC33",
        "DD44EE55FF_0",
        "a1B2c3D4e5F6",
        "g7H8i9J0k1L2",
        "m3N4o5P6q7R8",
        "s9T0u1V2w3X4",
        "y5Z6a7B8c9",
    ]
    .concat()
}

fn synth_gitlab_token(first: &str, second: &str) -> String {
    ["gl", "pat-", first, second].concat()
}

fn synth_slack_xox(kind: &str, team: &str, workspace: &str, tail: &str) -> String {
    ["xox", kind, "-", team, "-", workspace, "-", tail].concat()
}

fn synth_slack_xapp() -> String {
    [
        "xap",
        "p-",
        "1-",
        "A01B2C3D4E5-",
        "1234567890123-",
        "a1b2c3d4e5f6",
        "a7b8c9d0e1f2",
        "a3b4c5d6",
    ]
    .concat()
}

fn synth_stripe_key(kind: &str, mode: &str, first: &str, second: &str) -> String {
    [kind, "_", mode, "_", first, second].concat()
}

fn synth_gcp_key(first: &str, middle: &str, last: &str) -> String {
    ["AI", "za", first, middle, last].concat()
}

fn synth_azure_key() -> String {
    [
        "K9mNpQrStUvW",
        "xYz012345678",
        "9+/AbCdEfGhI",
        "jKlMnOpQrStU",
        "vWxYz0123456",
        "789+/BcDeFgH",
        "iJkLmNoPqRsTuV",
        "==",
    ]
    .concat()
}

fn synth_azure_conn_string(raw_key: &str) -> String {
    let prefix = [
        "DefaultEndpointsProtocol=https;AccountName=ephor;",
        "Account",
        "Key=",
    ]
    .concat();
    format!("{prefix}{raw_key};EndpointSuffix=core.windows.net")
}

fn synth_openai_scoped(scope: &str, seed: &str) -> String {
    [
        "sk-",
        scope,
        "-",
        seed,
        "a1B2c3D4e5F6",
        "g7H8i9J0k1L2",
        "m3N4o5P6q7R8",
        "s9T0u1",
    ]
    .concat()
}

fn synth_openai_legacy() -> String {
    [
        "sk-",
        "a1B2c3D4e5",
        "F6g7H8i9J0",
        "T3Bl",
        "bkFJ",
        "k1L2m3N4o5",
        "P6q7R8s9T0",
    ]
    .concat()
}

fn synth_anthropic_key(variant: &str, seed: &str) -> String {
    [
        "sk-",
        "ant-",
        variant,
        "-",
        seed,
        "a1B2c3D4e5F6",
        "g7H8i9J0k1L2",
        "m3N4o5P6q7R8",
        "s9T0u1V2w3X4",
        "y5Z6a7B8c9D0",
        "e1F2g3H4i5J6",
        "k7L8m9N0p1Q2",
    ]
    .concat()
}

fn synth_pem_header(kind: &str) -> String {
    ["-----BE", "GIN ", kind, "PRI", "VATE ", "KEY-----"].concat()
}

fn synth_db_url(
    scheme: &str,
    user: &str,
    pass_head: &str,
    pass_tail: &str,
    host: &str,
    path: &str,
) -> (String, String) {
    let password = [pass_head, pass_tail].concat();
    let url = [scheme, "://", user, ":", &password, "@", host, path].concat();
    (url, password)
}

fn build_aws_and_gitlab_env_cases() -> Vec<MatrixCase> {
    let mut out = Vec::new();
    let aws_specs: &[(&str, &str, &str, &str, &str)] = &[
        ("AK", "IA", "Q2W3E4R5", "T6Y7U8I9", "AWS_MAIN_KEY"),
        ("AS", "IA", "Z9X8C7V6", "B5N4M3K2", "AWS_STS_KEY"),
        ("AB", "IA", "H1J2K3L4", "P5Q6R7S8", "AWS_SRV_KEY"),
        ("AC", "CA", "D9F8G7H6", "J5K4L3M2", "AWS_CTX_KEY"),
    ];
    for &(head, mid, first, second, env_var) in aws_specs {
        let secret = synth_aws_key(head, mid, first, second);
        let line = format!("{env_var}={secret}");
        out.push(MatrixCase {
            file: ".env",
            rule_id: "secrets.aws.access-key-id",
            raw_secret: secret,
            extra_leak_probe: None,
            file_line: line,
        });
    }

    let gitlab = synth_gitlab_token("k9L8m7N6p5Q4", "r3S2t1U0v9W8");
    out.push(MatrixCase {
        file: ".env",
        rule_id: "secrets.gitlab.pat",
        file_line: format!("GITLAB_PAT={gitlab}"),
        raw_secret: gitlab,
        extra_leak_probe: None,
    });

    let (pg_url, pg_pass) = synth_db_url(
        "postgres",
        "svc_pg",
        "P9gK2m",
        "N4qR6t",
        "pg.internal:5432",
        "/prod",
    );
    out.push(MatrixCase {
        file: ".env",
        rule_id: "secrets.generic.database-url",
        file_line: format!("DATABASE_URL={pg_url}"),
        raw_secret: pg_url,
        extra_leak_probe: Some(pg_pass),
    });

    out
}

fn build_github_json_cases() -> Vec<MatrixCase> {
    let classic_specs: &[(&str, &str, &str, &str)] = &[
        ("p", "a1B2c3D4e5F6", "g7H8i9J0k1L2", "m3N4o5P6q7R8"),
        ("o", "b2C3d4E5f6G7", "h8I9j0K1l2M3", "n4O5p6Q7r8S9"),
        ("u", "c3D4e5F6g7H8", "i9J0k1L2m3N4", "o5P6q7R8s9T0"),
        ("s", "d4E5f6G7h8I9", "j0K1l2M3n4O5", "p6Q7r8S9t0U1"),
        ("r", "e5F6g7H8i9J0", "k1L2m3N4o5P6", "q7R8s9T0u1V2"),
    ];
    let mut out = Vec::new();
    for &(kind, first, middle, last) in classic_specs {
        let token = synth_github_classic(kind, first, middle, last);
        let line = format!("  \"gh-gh{kind}\": \"{token}\"");
        out.push(MatrixCase {
            file: "config.json",
            rule_id: "secrets.github.pat",
            raw_secret: token,
            extra_leak_probe: None,
            file_line: line,
        });
    }

    let fine_grained = synth_github_fine_grained();
    out.push(MatrixCase {
        file: "config.json",
        rule_id: "secrets.github.pat",
        file_line: format!("  \"gh-fine-grained\": \"{fine_grained}\""),
        raw_secret: fine_grained,
        extra_leak_probe: None,
    });

    out
}

#[derive(Debug)]
struct SlackSpec {
    kind: &'static str,
    team: &'static str,
    workspace: &'static str,
    tail: &'static str,
}

fn build_slack_yaml_cases() -> Vec<MatrixCase> {
    let xox_specs = [
        SlackSpec {
            kind: "b",
            team: "112233445566",
            workspace: "998877665544",
            tail: "AbCdEfGhIjKlMnOpQrStUvWx",
        },
        SlackSpec {
            kind: "a",
            team: "223344556677",
            workspace: "887766554433",
            tail: "BcDeFgHiJkLmNoPqRsTuVwXy",
        },
        SlackSpec {
            kind: "p",
            team: "334455667788",
            workspace: "776655443322",
            tail: "CdEfGhIjKlMnOpQrStUvWxYz",
        },
        SlackSpec {
            kind: "r",
            team: "445566778899",
            workspace: "665544332211",
            tail: "DeFgHiJkLmNoPqRsTuVwXyZa",
        },
        SlackSpec {
            kind: "s",
            team: "556677889900",
            workspace: "554433221100",
            tail: "EfGhIjKlMnOpQrStUvWxYzAb",
        },
    ];
    let mut out = Vec::new();
    for spec in &xox_specs {
        let token = synth_slack_xox(spec.kind, spec.team, spec.workspace, spec.tail);
        let kind = spec.kind;
        let line = format!("slack-xox{kind}: \"{token}\"");
        out.push(MatrixCase {
            file: "settings.yaml",
            rule_id: "secrets.slack.token",
            raw_secret: token,
            extra_leak_probe: None,
            file_line: line,
        });
    }

    let app_tok = synth_slack_xapp();
    out.push(MatrixCase {
        file: "settings.yaml",
        rule_id: "secrets.slack.token",
        file_line: format!("slack-xapp: \"{app_tok}\""),
        raw_secret: app_tok,
        extra_leak_probe: None,
    });

    out
}

fn build_ai_python_cases() -> Vec<MatrixCase> {
    let mut out = Vec::new();
    let scoped_specs: &[(&str, &str, &str)] = &[
        ("proj", "P1q2R3", "OPENAI_PROJ"),
        ("svcacct", "S4t5U6", "OPENAI_SVCACCT"),
        ("admin", "A7b8C9", "OPENAI_ADMIN"),
    ];
    for &(scope, seed, var_name) in scoped_specs {
        let token = synth_openai_scoped(scope, seed);
        out.push(MatrixCase {
            file: "app.py",
            rule_id: "secrets.ai.api-key",
            file_line: format!("{var_name} = \"{token}\""),
            raw_secret: token,
            extra_leak_probe: None,
        });
    }

    let legacy = synth_openai_legacy();
    out.push(MatrixCase {
        file: "app.py",
        rule_id: "secrets.ai.api-key",
        file_line: format!("OPENAI_LEGACY = \"{legacy}\""),
        raw_secret: legacy,
        extra_leak_probe: None,
    });

    let anthropic_specs: &[(&str, &str, &str)] = &[
        ("api03", "C1d2E3", "ANTHROPIC_API"),
        ("admin01", "F4g5H6", "ANTHROPIC_ADMIN"),
    ];
    for &(variant, seed, var_name) in anthropic_specs {
        let token = synth_anthropic_key(variant, seed);
        out.push(MatrixCase {
            file: "app.py",
            rule_id: "secrets.ai.api-key",
            file_line: format!("{var_name} = \"{token}\""),
            raw_secret: token,
            extra_leak_probe: None,
        });
    }

    out
}

fn build_stripe_gcp_js_cases() -> Vec<MatrixCase> {
    let mut out = Vec::new();
    let secret_live = synth_stripe_key("sk", "live", "9a8B7c6D5e4F3g2H", "1i0J9k8L7m6N5o4P");
    out.push(MatrixCase {
        file: "client.js",
        rule_id: "secrets.stripe.secret-key",
        file_line: format!("const STRIPE_SECRET = \"{secret_live}\";"),
        raw_secret: secret_live,
        extra_leak_probe: None,
    });

    let restricted_live = synth_stripe_key("rk", "live", "1z2Y3x4W5v6U7t8S", "9r0Q1p2O3n4M5l6K");
    out.push(MatrixCase {
        file: "client.js",
        rule_id: "secrets.stripe.secret-key",
        file_line: format!("const STRIPE_RESTRICTED = \"{restricted_live}\";"),
        raw_secret: restricted_live,
        extra_leak_probe: None,
    });

    let gcp_key = synth_gcp_key("SyB1c2D3e4F5", "g6H7i8J9k0L1", "m2N3o4P5q6R");
    out.push(MatrixCase {
        file: "client.js",
        rule_id: "secrets.gcp.api-key",
        file_line: format!("const GCP_API_KEY = \"{gcp_key}\";"),
        raw_secret: gcp_key,
        extra_leak_probe: None,
    });

    let (rediss_url, rediss_pass) = synth_db_url(
        "rediss",
        "svc_rds",
        "U4mQ7s",
        "T9xY1z",
        "redis.internal:6379",
        "/0",
    );
    out.push(MatrixCase {
        file: "client.js",
        rule_id: "secrets.generic.database-url",
        file_line: format!("const REDIS_TLS = \"{rediss_url}\";"),
        raw_secret: rediss_url,
        extra_leak_probe: Some(rediss_pass),
    });

    out
}

#[derive(Debug)]
struct DbSpec {
    scheme: &'static str,
    user: &'static str,
    pass_head: &'static str,
    pass_tail: &'static str,
    host: &'static str,
    path: &'static str,
    var_name: &'static str,
}

fn build_azure_and_db_go_cases() -> Vec<MatrixCase> {
    let mut out = Vec::new();
    let azure_key = synth_azure_key();
    let conn = synth_azure_conn_string(&azure_key);
    out.push(MatrixCase {
        file: "main.go",
        rule_id: "secrets.azure.storage-key",
        file_line: format!("\tazureConn = \"{conn}\""),
        raw_secret: azure_key,
        extra_leak_probe: None,
    });

    let go_dbs = [
        DbSpec {
            scheme: "mariadb",
            user: "svc_ma",
            pass_head: "S6kN5q",
            pass_tail: "R7vW9x",
            host: "mariadb.internal:3306",
            path: "/core",
            var_name: "mariadbURL",
        },
        DbSpec {
            scheme: "mongodb+srv",
            user: "svc_msrv",
            pass_head: "T5lP6r",
            pass_tail: "S8wX0y",
            host: "cluster0.internal",
            path: "/prod",
            var_name: "mongoSrvURL",
        },
        DbSpec {
            scheme: "amqps",
            user: "svc_aq",
            pass_head: "V3nR8t",
            pass_tail: "U0yZ2a",
            host: "mq.internal:5671",
            path: "/vhost",
            var_name: "amqpsURL",
        },
    ];
    for spec in &go_dbs {
        let (url, pass) = synth_db_url(
            spec.scheme,
            spec.user,
            spec.pass_head,
            spec.pass_tail,
            spec.host,
            spec.path,
        );
        let var_name = spec.var_name;
        out.push(MatrixCase {
            file: "main.go",
            rule_id: "secrets.generic.database-url",
            file_line: format!("\t{var_name} = \"{url}\""),
            raw_secret: url,
            extra_leak_probe: Some(pass),
        });
    }

    out
}

fn build_db_java_cases() -> Vec<MatrixCase> {
    let java_dbs = [
        DbSpec {
            scheme: "postgresql",
            user: "svc_psql",
            pass_head: "Q8hL3n",
            pass_tail: "P5sT7v",
            host: "psql.internal:5432",
            path: "/billing",
            var_name: "PGSQL_URL",
        },
        DbSpec {
            scheme: "mysql",
            user: "svc_my",
            pass_head: "R7jM4p",
            pass_tail: "Q6uV8w",
            host: "mysql.internal:3306",
            path: "/orders",
            var_name: "MYSQL_URL",
        },
        DbSpec {
            scheme: "mongodb",
            user: "svc_mg",
            pass_head: "W2pS9u",
            pass_tail: "V1zA3b",
            host: "mongo.internal:27017",
            path: "/events",
            var_name: "MONGO_URL",
        },
        DbSpec {
            scheme: "redis",
            user: "svc_rd",
            pass_head: "X1qT0v",
            pass_tail: "W2aB4c",
            host: "cache.internal:6379",
            path: "/1",
            var_name: "REDIS_URL",
        },
        DbSpec {
            scheme: "amqp",
            user: "svc_am",
            pass_head: "Y0rU1w",
            pass_tail: "X3bC5d",
            host: "broker.internal:5672",
            path: "/jobs",
            var_name: "AMQP_URL",
        },
    ];
    let mut out = Vec::new();
    for spec in &java_dbs {
        let (url, pass) = synth_db_url(
            spec.scheme,
            spec.user,
            spec.pass_head,
            spec.pass_tail,
            spec.host,
            spec.path,
        );
        let var_name = spec.var_name;
        out.push(MatrixCase {
            file: "Config.java",
            rule_id: "secrets.generic.database-url",
            file_line: format!("    static final String {var_name} = \"{url}\";"),
            raw_secret: url,
            extra_leak_probe: Some(pass),
        });
    }
    out
}

fn build_pem_toml_cases() -> Vec<MatrixCase> {
    let pem_specs: &[(&str, &str)] = &[
        ("RSA ", "rsa_key"),
        ("EC ", "ec_key"),
        ("DSA ", "dsa_key"),
        ("OPENSSH ", "openssh_key"),
        ("PGP ", "pgp_key"),
        ("ENCRYPTED ", "encrypted_key"),
        ("", "generic_key"),
    ];
    let mut out = Vec::new();
    for &(kind, key_name) in pem_specs {
        let header = synth_pem_header(kind);
        out.push(MatrixCase {
            file: "secrets.toml",
            rule_id: "secrets.generic.private-key",
            file_line: format!("{key_name} = \"{header}\""),
            raw_secret: header,
            extra_leak_probe: None,
        });
    }
    out
}

fn build_full_provider_matrix() -> Vec<MatrixCase> {
    let mut cases = Vec::new();
    cases.extend(build_aws_and_gitlab_env_cases());
    cases.extend(build_github_json_cases());
    cases.extend(build_slack_yaml_cases());
    cases.extend(build_ai_python_cases());
    cases.extend(build_stripe_gcp_js_cases());
    cases.extend(build_azure_and_db_go_cases());
    cases.extend(build_db_java_cases());
    cases.extend(build_pem_toml_cases());
    cases
}

fn materialize_matrix_files(root: &Path, cases: &[MatrixCase]) {
    let mut by_file: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for case in cases {
        by_file
            .entry(case.file)
            .or_default()
            .push(case.file_line.as_str());
    }

    for (file, lines) in by_file {
        let joined = lines.join("\n");
        let body = match file {
            "config.json" => format!("{{\n{}\n}}\n", lines.join(",\n")),
            "main.go" => format!("package main\n\nconst (\n{joined}\n)\n"),
            "Config.java" => format!("public final class Config {{\n{joined}\n}}\n"),
            "secrets.toml" => format!("title = \"fixture keys\"\n{joined}\n"),
            _ => format!("{joined}\n"),
        };
        write_relative_file(root, file, &body);
    }
}

fn collect_leak_probes(cases: &[MatrixCase]) -> Vec<&str> {
    let mut probes = Vec::new();
    for case in cases {
        probes.push(case.raw_secret.as_str());
        if let Some(extra) = case.extra_leak_probe.as_deref() {
            probes.push(extra);
        }
    }
    probes
}

// --- Always-on deterministic offline tests (run in `cargo test --workspace` on all OSes) ---

#[test]
fn curated_gitleaks_toml_declares_all_ten_required_rules_and_allowlist() {
    assert!(parse_gitleaks_toml("[[rules]]\nregex = '''unclosed\n").is_err());
    assert!(parse_gitleaks_toml("[allowlist]\npaths = [\"a\"").is_err());

    let toml_path = workspace_rules_dir().join("secrets").join("gitleaks.toml");
    let raw = fs::read_to_string(&toml_path).expect("read curated rules/secrets/gitleaks.toml");
    let parsed = parse_gitleaks_toml(&raw).expect("curated gitleaks.toml must be valid TOML");

    let title = parsed.title.as_deref().expect("top-level title");
    assert_ne!(title.trim(), "");

    let allowlist = parsed
        .allowlist
        .as_ref()
        .expect("[allowlist] section must exist");
    let paths = require_non_empty_array(allowlist, "paths");
    let stopwords = require_non_empty_array(allowlist, "stopwords");

    for required_pattern in REQUIRED_ALLOWLIST_PATH_PATTERNS {
        let matched = paths.iter().any(|p| p.contains(required_pattern));
        assert!(
            matched,
            "allowlist.paths missing pattern containing '{required_pattern}'"
        );
    }

    for required_word in REQUIRED_STOPWORDS {
        let matched = stopwords.iter().any(|w| w == required_word);
        assert!(
            matched,
            "allowlist.stopwords missing required placeholder '{required_word}'"
        );
    }

    let mut seen_ids = BTreeSet::new();
    for rule in &parsed.rules {
        let id = require_non_empty_str(rule, "id");
        assert!(seen_ids.insert(id), "duplicate rule id '{id}'");
        let _ = require_non_empty_str(rule, "description");
        let _ = require_non_empty_str(rule, "regex");
        assert_eq!(
            rule.get("secretGroup"),
            Some(&TomlValue::Int(1)),
            "rule '{id}' must set secretGroup = 1"
        );
        let _ = require_non_empty_array(rule, "keywords");
    }

    let expected_ids: BTreeSet<&str> = REQUIRED_RULE_IDS.iter().copied().collect();
    assert_eq!(
        seen_ids, expected_ids,
        "curated gitleaks.toml rule IDs drifted from required contract"
    );
}

fn gitleaks_entry(rule_id: &str, file: &str, start_line: u32, secret: &str) -> Value {
    serde_json::json!({
        "RuleID": rule_id,
        "Description": format!("Curated secret ({rule_id})"),
        "File": file,
        "StartLine": start_line,
        "Secret": secret,
    })
}

fn build_offline_ten_family_items() -> (Vec<Value>, Vec<String>) {
    let aws_key = synth_aws_key("AK", "IA", "W9X8Y7Z6", "A5B4C3D2");
    let backup_aws = synth_aws_key("AS", "IA", "L1K2J3H4", "G5F6D7S8");
    let github_pat = synth_github_classic("p", "Q1w2E3r4T5y6", "U7i8O9p0A1s2", "D3f4G5h6J7k8");
    let gitlab_tok = synth_gitlab_token("M1n2B3v4C5x6", "Z7l8K9j0H1g2");
    let slack_bot = synth_slack_xox("b", "112233445566", "778899001122", "AbCdEfGhIjKlMnOpQr");
    let stripe_live = synth_stripe_key("sk", "live", "8z7Y6x5W4v3U2t1S", "0r9Q8p7O6n5M4l3K");
    let gcp_api_key = synth_gcp_key("SyD1e2F3g4H5", "i6J7k8L9m0N1", "o2P3q4R5s6T");
    let azure_key = synth_azure_key();
    let openai_key = synth_openai_scoped("proj", "Z9y8X7");
    let pem_header = synth_pem_header("RSA ");
    let (pg_url, pg_pass) = synth_db_url(
        "postgres",
        "svc_off",
        "OffP4s",
        "W0rd99",
        "db.internal:5432",
        "/prod",
    );

    let aws_rule = "secrets.aws.access-key-id";
    let mut primary_aws = gitleaks_entry(aws_rule, "config/prod.env", 2, &aws_key);
    primary_aws["Description"] = Value::String(format!("AWS Access Key ID ({aws_key})"));

    let mut dup_aws = gitleaks_entry(aws_rule, "./config/prod.env", 2, &aws_key);
    dup_aws["Commit"] = Value::String("1111111111111111111111111111111111111111".to_string());

    let stripe_rule = "secrets.stripe.secret-key";
    let pem_rule = "secrets.generic.private-key";
    let db_rule = "secrets.generic.database-url";
    let extra_entries: &[(&str, &str, u32, &str)] = &[
        (aws_rule, "config/prod.env", 3, &backup_aws),
        ("secrets.github.pat", "config.json", 4, &github_pat),
        ("secrets.gitlab.pat", "deploy.env", 5, &gitlab_tok),
        ("secrets.slack.token", "settings.yaml", 6, &slack_bot),
        (stripe_rule, "client.js", 7, &stripe_live),
        ("secrets.gcp.api-key", "client.js", 8, &gcp_api_key),
        ("secrets.azure.storage-key", "main.go", 9, &azure_key),
        ("secrets.ai.api-key", "app.py", 10, &openai_key),
        (pem_rule, "secrets.toml", 11, &pem_header),
        (db_rule, "Config.java", 12, &pg_url),
    ];

    let mut items = vec![primary_aws, dup_aws];
    for &(rule_id, file, line, secret) in extra_entries {
        items.push(gitleaks_entry(rule_id, file, line, secret));
    }

    let probes = vec![
        aws_key,
        backup_aws,
        github_pat,
        gitlab_tok,
        slack_bot,
        stripe_live,
        gcp_api_key,
        azure_key,
        openai_key,
        pem_header,
        pg_url,
        pg_pass,
    ];
    (items, probes)
}

#[test]
fn offline_pipeline_redacts_deduplicates_and_serializes_all_ten_rule_families() {
    let (items, probes) = build_offline_ten_family_items();
    let raw_json = Value::Array(items).to_string();
    let parsed_findings = parse_gitleaks_json(&raw_json).expect("parse gitleaks JSON");
    assert_eq!(parsed_findings.len(), 12);

    let scanners: Vec<Box<dyn Scanner>> = vec![Box::new(StaticSecretsScanner {
        findings: parsed_findings,
    })];
    let target = TempDirGuard::new("ephor-secrets-matrix-offline");
    let report = Runner.run(
        &scanners,
        &RunOptions {
            request: ScanRequest {
                target: target.path().to_path_buf(),
                mode: ScanMode::Full,
                diff_scope: None,
                excludes: Vec::new(),
                offline: true,
            },
            pillars: vec![Pillar::Secrets],
            honor_legacy_ignores: false,
            baseline: None,
            today_ymd: Some("2026-12-17".to_string()),
        },
    );

    assert_eq!(report.findings.len(), 11);
    assert_eq!(
        evaluate_exit_code(&report, Severity::Critical, false),
        ExitCode::FindingsDetected
    );

    let mut seen_rules = BTreeSet::new();
    let mut seen_fps = BTreeSet::new();
    for finding in &report.findings {
        assert_eq!(finding.pillar, Pillar::Secrets);
        assert_eq!(finding.severity, Severity::Critical);
        assert_eq!(finding.engine, "gitleaks");
        assert!(is_valid_sha256_hex(&finding.fingerprint));
        assert!(seen_fps.insert(finding.fingerprint.clone()));
        seen_rules.insert(finding.rule_id.as_str());
        let rem = finding.remediation.as_ref().expect("rotation remediation");
        assert!(rem.summary.to_ascii_lowercase().contains("rotate"));
        let snippet = finding.snippet.as_deref().expect("redacted snippet");
        assert!(snippet.contains("REDACTED"));
    }

    let expected_rules: BTreeSet<&str> = REQUIRED_RULE_IDS.iter().copied().collect();
    assert_eq!(seen_rules, expected_rules);

    let terminal = TerminalReporter.render(&report).expect("render terminal");
    let json = JsonReporter.render(&report).expect("render json");
    let sarif = SarifReporter.render(&report).expect("render sarif");

    let probe_refs: Vec<&str> = probes.iter().map(String::as_str).collect();
    assert_no_secret_leaked(&terminal, &probe_refs, "offline terminal report");
    assert_no_secret_leaked(&json, &probe_refs, "offline JSON report");
    assert_no_secret_leaked(&sarif, &probe_refs, "offline SARIF report");

    for rule_id in REQUIRED_RULE_IDS {
        assert!(terminal.contains(rule_id), "terminal missing {rule_id}");
    }

    let json_doc: Value = serde_json::from_str(&json).expect("valid canonical JSON");
    assert_eq!(json_doc["schema_version"], 1);
    assert_eq!(json_doc["summary"]["total_active"], 11);

    let sarif_doc: Value = serde_json::from_str(&sarif).expect("valid SARIF 2.1.0");
    assert_eq!(sarif_doc["version"], "2.1.0");
    let results = sarif_doc["runs"][0]["results"]
        .as_array()
        .expect("sarif results array");
    assert_eq!(results.len(), 11);
    for result in results {
        assert_eq!(result["level"], "error");
        assert_eq!(result["properties"]["pillar"], "secrets");
        assert_eq!(result["properties"]["severity"], "critical");
        let fp = result["partialFingerprints"]["ephor/v1"].as_str();
        assert!(fp.is_some_and(is_valid_sha256_hex));
    }
}

// --- Real-engine Gitleaks detection matrix (run in CI via EPHOR_RUN_REAL_ENGINES=1) ---

fn verify_provider_matrix_json(target: &Path, cases: &[MatrixCase], probes: &[&str]) {
    let out = run_ephor_secrets_scan(target, "json");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected exit 1 on matrix scan\nstderr:\n{stderr}"
    );
    assert_no_secret_leaked(&stdout, probes, "real JSON stdout");
    assert_no_secret_leaked(&stderr, probes, "real JSON stderr");

    let doc: Value = serde_json::from_str(&stdout).expect("valid JSON report");
    assert_eq!(doc["summary"]["engines_succeeded"], 1);
    assert_eq!(doc["summary"]["engines_failed"], 0);

    let findings = doc["findings"].as_array().expect("findings array");
    assert_eq!(
        findings.len(),
        cases.len(),
        "finding count mismatch: expected {} cases, got {}",
        cases.len(),
        findings.len()
    );

    let mut actual_pairs: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut fingerprints = BTreeSet::new();
    for finding in findings {
        assert_eq!(finding["severity"], "critical");
        assert_eq!(finding["pillar"], "secrets");
        assert_eq!(finding["engine"], "gitleaks");

        let rem = finding["remediation"]["summary"]
            .as_str()
            .expect("remediation summary");
        assert!(rem.to_ascii_lowercase().contains("rotate"));

        let fp = finding["fingerprint"].as_str().expect("fingerprint string");
        assert!(is_valid_sha256_hex(fp), "invalid fingerprint '{fp}'");
        assert!(fingerprints.insert(fp.to_string()), "duplicate fingerprint");

        let snippet = finding["snippet"].as_str().expect("redacted snippet");
        assert!(snippet.contains("REDACTED"));

        let file = finding["location"]["file"]
            .as_str()
            .expect("location.file")
            .to_string();
        let rule_id = finding["rule_id"].as_str().expect("rule_id").to_string();
        *actual_pairs.entry((file, rule_id)).or_insert(0) += 1;
    }

    let mut expected_pairs: BTreeMap<(String, String), usize> = BTreeMap::new();
    for case in cases {
        let key = (case.file.to_string(), case.rule_id.to_string());
        *expected_pairs.entry(key).or_insert(0) += 1;
    }
    assert_eq!(
        actual_pairs, expected_pairs,
        "detected (file, rule_id) counts drifted from planted matrix"
    );
}

fn verify_provider_matrix_sarif_and_terminal(
    target: &Path,
    expected_count: usize,
    probes: &[&str],
) {
    let sarif_out = run_ephor_secrets_scan(target, "sarif");
    let sarif_stdout = String::from_utf8_lossy(&sarif_out.stdout);
    let sarif_stderr = String::from_utf8_lossy(&sarif_out.stderr);
    assert_eq!(sarif_out.status.code(), Some(1));
    assert_no_secret_leaked(&sarif_stdout, probes, "real SARIF stdout");
    assert_no_secret_leaked(&sarif_stderr, probes, "real SARIF stderr");

    let sarif: Value = serde_json::from_str(&sarif_stdout).expect("valid SARIF 2.1.0");
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "ephor");
    let results = sarif["runs"][0]["results"]
        .as_array()
        .expect("sarif results array");
    assert_eq!(results.len(), expected_count);
    for result in results {
        assert_eq!(result["level"], "error");
        assert_eq!(result["properties"]["pillar"], "secrets");
        assert_eq!(result["properties"]["severity"], "critical");
        let fp = result["partialFingerprints"]["ephor/v1"].as_str();
        assert!(fp.is_some_and(is_valid_sha256_hex));
    }

    let term_out = run_ephor_secrets_scan(target, "terminal");
    let term_stdout = String::from_utf8_lossy(&term_out.stdout);
    let term_stderr = String::from_utf8_lossy(&term_out.stderr);
    assert_eq!(term_out.status.code(), Some(1));
    assert_no_secret_leaked(&term_stdout, probes, "real terminal stdout");
    assert_no_secret_leaked(&term_stderr, probes, "real terminal stderr");
    assert!(term_stdout.contains("CRITICAL"));
    assert!(term_stdout.to_ascii_lowercase().contains("rotate"));
    for rule_id in REQUIRED_RULE_IDS {
        assert!(
            term_stdout.contains(rule_id),
            "terminal output missing rule {rule_id}"
        );
    }
}

#[test]
fn real_gitleaks_detects_all_provider_formats_and_redacts_all_outputs() {
    if std::env::var("EPHOR_RUN_REAL_ENGINES").is_err() {
        return;
    }

    let workspace = TempDirGuard::new("ephor-secrets-matrix-providers");
    let cases = build_full_provider_matrix();
    assert!(cases.len() >= 25, "matrix must cover at least 25 variants");
    materialize_matrix_files(workspace.path(), &cases);

    let probes = collect_leak_probes(&cases);
    verify_provider_matrix_json(workspace.path(), &cases, &probes);
    verify_provider_matrix_sarif_and_terminal(workspace.path(), cases.len(), &probes);
}

fn populate_false_positive_lockfiles_and_vendored(repo: &Path) {
    let decoy_aws = synth_aws_key("AK", "IA", "M1N2B3V4", "C5X6Z7L8");
    let decoy_gh_pat = synth_github_classic("p", "Z9y8X7w6V5u4", "T3s2R1q0P9o8", "N7m6L5k4J3i2");
    let decoy_gitlab = synth_gitlab_token("Q9w8E7r6T5y4", "U3i2O1p0A9s8");
    let decoy_stripe = synth_stripe_key("sk", "live", "2b3C4d5E6f7G8h9I", "0j1K2l3M4n5O6p7Q");
    let decoy_slack = synth_slack_xox("b", "667788990011", "223344556677", "ZyXwVuTsRqPoNmLkJi");
    let decoy_gcp = synth_gcp_key("SyX9w8V7u6T5", "s4R3q2P1o0N9", "m8L7k6J5i4H");
    let decoy_openai = synth_openai_scoped("proj", "K9l8M7");
    let (decoy_pg, _) = synth_db_url(
        "postgres",
        "lock_usr",
        "LockP4",
        "ss9988",
        "lock.internal:5432",
        "/lockdb",
    );

    let cargo_lock = format!("checksum = \"{decoy_aws}\"\npat = \"{decoy_gh_pat}\"\n");
    let pkg_lock = format!("{{\"integrity\":\"{decoy_aws}\",\"k\":\"{decoy_stripe}\"}}\n");
    let pnpm_lock = format!("integrity: \"{decoy_gitlab}\"\ngcp: \"{decoy_gcp}\"\n");
    let yarn_lock = format!("integrity \"{decoy_slack}\"\naws \"{decoy_aws}\"\n");
    let go_sum = format!("example.com/mod v1.0.0 h1:{decoy_gh_pat}=\n");
    let poetry_lock = format!("hash = \"sha256:{decoy_openai}\"\n");
    let uv_lock = format!("url = \"{decoy_pg}\"\n");

    let lockfiles: &[(&str, &str)] = &[
        ("Cargo.lock", &cargo_lock),
        ("package-lock.json", &pkg_lock),
        ("pnpm-lock.yaml", &pnpm_lock),
        ("yarn.lock", &yarn_lock),
        ("go.sum", &go_sum),
        ("poetry.lock", &poetry_lock),
        ("uv.lock", &uv_lock),
    ];
    for &(rel, body) in lockfiles {
        write_relative_file(repo, rel, body);
    }

    let nm_js = format!("module.exports = {{ a: \"{decoy_aws}\", b: \"{decoy_stripe}\" }};\n");
    let mut vendor_go = String::from("package lib\n");
    let _ = writeln!(vendor_go, "const tok = \"{decoy_gh_pat}\"");
    let _ = writeln!(vendor_go, "const db = \"{decoy_pg}\"");
    let dist_min = format!("var k=\"{decoy_gcp}\",s=\"{decoy_slack}\";\n");
    let bundle_min = format!("var g=\"{decoy_gitlab}\";\n");
    write_relative_file(repo, "node_modules/pkg/index.js", &nm_js);
    write_relative_file(repo, "vendor/lib/cred.go", &vendor_go);
    write_relative_file(repo, "dist/app.min.js", &dist_min);
    write_relative_file(repo, "assets/bundle.min.js", &bundle_min);
}

fn populate_false_positive_placeholders_and_near_misses(repo: &Path) {
    let mut placeholders = String::new();
    for (idx, word) in REQUIRED_STOPWORDS.iter().enumerate() {
        let gl_stub = ["gl", "pat-", word, "_12345678901234"].concat();
        let _ = writeln!(placeholders, "BARE_{idx}={word}");
        let _ = writeln!(placeholders, "SHAPED_{idx}={gl_stub}");
    }
    let (db_placeholder, _) = synth_db_url(
        "postgres",
        "demo",
        "PLACE",
        "HOLDER_99",
        "db.example.com:5432",
        "/demo",
    );
    let _ = writeln!(placeholders, "DOC_DB={db_placeholder}");
    write_relative_file(repo, "docs/placeholders.env", &placeholders);

    let cert_begin = ["-----BE", "GIN CERTI", "FICATE-----"].concat();
    let cert_end = ["-----EN", "D CERTI", "FICATE-----"].concat();
    let pub_key_begin = ["-----BE", "GIN PUBLIC ", "KEY-----"].concat();
    let test_secret_key = synth_stripe_key("sk", "test", "9a8B7c6D5e4F3g2H", "1i0J9k8L7m6N5o4P");
    let test_restricted = synth_stripe_key("rk", "test", "1z2Y3x4W5v6U7t8S", "9r0Q1p2O3n4M5l6K");
    let short_aws_id = ["AK", "IA", "1234"].concat();
    let short_gh_pat = ["gh", "p_", "short"].concat();
    let short_gitlab_tok = ["gl", "pat-", "short123"].concat();
    let short_gcp_key = ["AI", "za", "ShortKey123"].concat();
    let short_openai_key = ["sk-", "proj-", "tooShortKey12345"].concat();
    let short_azure_kv = ["Account", "Key=", "shortbase64=="].concat();

    let near_misses = [
        cert_begin,
        cert_end,
        pub_key_begin,
        "postgres://localhost:5432/mydb".to_string(),
        "postgresql://readonly@localhost:5432/mydb".to_string(),
        "postgres://app:${DB_PASSWORD}@db.internal:5432/prod".to_string(),
        "postgres://app:short@db.internal:5432/prod".to_string(),
        format!("SHORT_AWS={short_aws_id}"),
        format!("SHORT_GH={short_gh_pat}"),
        format!("SHORT_GL={short_gitlab_tok}"),
        format!("STRIPE_TEST={test_secret_key}"),
        format!("STRIPE_RK_TEST={test_restricted}"),
        format!("SHORT_GCP={short_gcp_key}"),
        format!("SHORT_AI={short_openai_key}"),
        short_azure_kv,
    ]
    .join("\n");
    write_relative_file(repo, "src/near_misses.txt", &format!("{near_misses}\n"));
}

#[test]
fn real_gitleaks_suppresses_lockfiles_vendored_placeholders_and_near_misses() {
    if std::env::var("EPHOR_RUN_REAL_ENGINES").is_err() {
        return;
    }

    let repo = init_temp_git_repo("ephor-secrets-matrix-fp");
    populate_false_positive_lockfiles_and_vendored(repo.path());
    populate_false_positive_placeholders_and_near_misses(repo.path());
    run_git(repo.path(), &["add", "."]);
    run_git(
        repo.path(),
        &["commit", "-m", "add allowlisted and near-miss inputs"],
    );

    let output = run_ephor_secrets_scan(repo.path(), "json");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "expected exit 0 on allowlisted/near-miss repo\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let parsed: Value = serde_json::from_str(&stdout).expect("valid JSON report");
    assert_eq!(parsed["summary"]["engines_succeeded"], 1);
    assert_eq!(parsed["summary"]["engines_failed"], 0);
    assert_eq!(parsed["summary"]["total_active"], 0);

    let findings = parsed["findings"].as_array().expect("findings array");
    assert_eq!(findings.as_slice(), &[] as &[Value]);
}

#[test]
fn real_gitleaks_multi_leak_file_produces_distinct_fingerprints() {
    if std::env::var("EPHOR_RUN_REAL_ENGINES").is_err() {
        return;
    }

    let dir = TempDirGuard::new("ephor-secrets-matrix-multileak");
    let primary_aws = synth_aws_key("AK", "IA", "M9N8B7V6", "C5X4Z3L2");
    let secondary_aws = synth_aws_key("AS", "IA", "K1J2H3G4", "F5D6S7A8");
    let gh_token = synth_github_classic("p", "M1n2O3p4Q5r6", "S7t8U9v0W1x2", "Y3z4A5b6C7d8");
    let stripe_token = synth_stripe_key("sk", "live", "4c5D6e7F8g9H0i1J", "2k3L4m5N6o7P8q9R");
    let (db_url, db_pass) = synth_db_url(
        "postgres",
        "multi_usr",
        "MulP4s",
        "sW0rd7",
        "multi.internal:5432",
        "/app",
    );

    let content = format!(
        "PRIMARY_AWS={primary_aws}\n\
         SECONDARY_AWS={secondary_aws}\n\
         GITHUB_PAT={gh_token}\n\
         STRIPE_LIVE={stripe_token}\n\
         DATABASE_URL={db_url}\n"
    );
    write_relative_file(dir.path(), "config/multi_leaks.env", &content);

    let out = run_ephor_secrets_scan(dir.path(), "json");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1));

    let probes = [
        primary_aws.as_str(),
        secondary_aws.as_str(),
        gh_token.as_str(),
        stripe_token.as_str(),
        db_url.as_str(),
        db_pass.as_str(),
    ];
    assert_no_secret_leaked(&stdout, &probes, "multi-leak JSON stdout");
    assert_no_secret_leaked(&stderr, &probes, "multi-leak JSON stderr");

    let doc: Value = serde_json::from_str(&stdout).expect("valid JSON");
    let findings = doc["findings"].as_array().expect("findings array");
    assert_eq!(findings.len(), 5);

    let mut aws_count = 0usize;
    let mut fingerprints = BTreeSet::new();
    for finding in findings {
        assert_eq!(finding["location"]["file"], "config/multi_leaks.env");
        assert_eq!(finding["severity"], "critical");
        assert_eq!(finding["pillar"], "secrets");
        if finding["rule_id"] == "secrets.aws.access-key-id" {
            aws_count += 1;
        }
        let fp = finding["fingerprint"].as_str().expect("fingerprint");
        assert!(is_valid_sha256_hex(fp));
        assert!(
            fingerprints.insert(fp.to_string()),
            "fingerprint collision inside same file"
        );
    }
    assert_eq!(aws_count, 2);
    assert_eq!(fingerprints.len(), 5);
}

fn verify_history_findings(repo: &Path, valid_commits: &[&str], probes: &[&str]) {
    let json_out = run_ephor_secrets_scan(repo, "json");
    let json_stdout = String::from_utf8_lossy(&json_out.stdout);
    let json_stderr = String::from_utf8_lossy(&json_out.stderr);
    assert_eq!(json_out.status.code(), Some(1));
    assert_no_secret_leaked(&json_stdout, probes, "history JSON stdout");
    assert_no_secret_leaked(&json_stderr, probes, "history JSON stderr");

    let doc: Value = serde_json::from_str(&json_stdout).expect("valid JSON");
    assert_eq!(doc["summary"]["engines_succeeded"], 1);
    assert_eq!(doc["summary"]["engines_failed"], 0);
    let findings = doc["findings"].as_array().expect("findings array");
    assert_eq!(findings.len(), 4);

    let mut rule_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut fingerprints = BTreeSet::new();
    for finding in findings {
        assert_eq!(finding["location"]["file"], "deploy/rotated.env");
        assert_eq!(finding["severity"], "critical");
        assert_eq!(finding["pillar"], "secrets");
        let commit = finding["metadata"]["commit"]
            .as_str()
            .expect("historical finding must preserve commit metadata");
        assert!(
            valid_commits.contains(&commit),
            "unexpected commit metadata '{commit}'"
        );
        let fp = finding["fingerprint"].as_str().expect("fingerprint");
        assert!(is_valid_sha256_hex(fp));
        assert!(fingerprints.insert(fp.to_string()));
        let rule_id = finding["rule_id"].as_str().expect("rule_id").to_string();
        *rule_counts.entry(rule_id).or_insert(0) += 1;
    }

    assert_eq!(rule_counts.get("secrets.aws.access-key-id"), Some(&2));
    assert_eq!(rule_counts.get("secrets.gitlab.pat"), Some(&1));
    assert_eq!(rule_counts.get("secrets.stripe.secret-key"), Some(&1));

    for fmt in ["sarif", "terminal"] {
        let out = run_ephor_secrets_scan(repo, fmt);
        assert_eq!(out.status.code(), Some(1));
        assert_no_secret_leaked(&String::from_utf8_lossy(&out.stdout), probes, fmt);
        assert_no_secret_leaked(&String::from_utf8_lossy(&out.stderr), probes, fmt);
    }
}

#[test]
fn real_gitleaks_multi_commit_history_catches_introduced_replaced_and_deleted_secrets() {
    if std::env::var("EPHOR_RUN_REAL_ENGINES").is_err() {
        return;
    }

    let repo = init_temp_git_repo("ephor-secrets-matrix-history");
    let initial_aws = synth_aws_key("AK", "IA", "R1T2Y3U4", "I5O6P7A8");
    let initial_gitlab = synth_gitlab_token("H1j2K3l4M5n6", "P7q8R9s0T1u2");
    let replaced_aws = synth_aws_key("AS", "IA", "S9D8F7G6", "H5J4K3L2");
    let replaced_stripe = synth_stripe_key("rk", "live", "7a6B5c4D3e2F1g0H", "9i8J7k6L5m4N3o2P");

    write_relative_file(
        repo.path(),
        "deploy/rotated.env",
        &format!("AWS_ACCESS_KEY_ID={initial_aws}\nGITLAB_TOKEN={initial_gitlab}\n"),
    );
    run_git(repo.path(), &["add", "deploy/rotated.env"]);
    run_git(
        repo.path(),
        &["commit", "-m", "commit 1: introduce secrets"],
    );
    let sha_one = run_git(repo.path(), &["rev-parse", "HEAD"]);

    write_relative_file(
        repo.path(),
        "deploy/rotated.env",
        &format!("AWS_ACCESS_KEY_ID={replaced_aws}\nSTRIPE_KEY={replaced_stripe}\n"),
    );
    run_git(repo.path(), &["add", "deploy/rotated.env"]);
    run_git(repo.path(), &["commit", "-m", "commit 2: replace secrets"]);
    let sha_two = run_git(repo.path(), &["rev-parse", "HEAD"]);

    run_git(repo.path(), &["rm", "deploy/rotated.env"]);
    write_relative_file(repo.path(), "README.md", "# Cleaned repo\n");
    run_git(repo.path(), &["add", "README.md"]);
    run_git(repo.path(), &["commit", "-m", "commit 3: delete secrets"]);
    let sha_three = run_git(repo.path(), &["rev-parse", "HEAD"]);

    assert!(!repo.path().join("deploy/rotated.env").exists());

    let valid_commits = [sha_one.as_str(), sha_two.as_str(), sha_three.as_str()];
    let probes = [
        initial_aws.as_str(),
        initial_gitlab.as_str(),
        replaced_aws.as_str(),
        replaced_stripe.as_str(),
    ];
    verify_history_findings(repo.path(), &valid_commits, &probes);
}
