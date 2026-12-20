use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ephor_server::test_harness::{TestServer, TestServerOptions};
use flate2::read::GzDecoder;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use reqwest::header::{AUTHORIZATION, COOKIE, ORIGIN, SET_COOKIE};
use reqwest::{Client, StatusCode};
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use uuid::Uuid;

const ADMIN_EMAIL: &str = "admin@ephor.local";
const ADMIN_PASS: &str = "Admin-Cli-E2e-Pass-56!";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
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

fn synth_aws_key(tail: &str) -> String {
    let prefix = "AK";
    let head = "IA";
    format!("{prefix}{head}{tail}")
}

fn run_git(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(repo)
        .args(args)
        .output()
        .expect("invoke git");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "git {args:?} failed: {stderr}");
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn init_git_repo(prefix: &str) -> TempDirGuard {
    let repo = TempDirGuard::new(prefix);
    run_git(repo.path(), &["init", "-b", "main"]);
    run_git(repo.path(), &["config", "user.name", "Ephor CLI Test"]);
    run_git(
        repo.path(),
        &["config", "user.email", "cli-test@ephor.local"],
    );
    run_git(repo.path(), &["config", "commit.gpgsign", "false"]);
    repo
}

fn clean_ci_env(cmd: &mut Command) {
    for var in [
        "EPHOR_SERVER_URL",
        "EPHOR_PROJECT",
        "EPHOR_API_TOKEN",
        "EPHOR_CA_CERT",
        "EPHOR_OIDC_TOKEN",
        "EPHOR_OIDC_AUDIENCE",
        "ACTIONS_ID_TOKEN_REQUEST_URL",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        "GITHUB_SHA",
        "GITHUB_REF",
        "GITHUB_REF_NAME",
        "GITHUB_REF_TYPE",
        "GITHUB_HEAD_REF",
        "GITHUB_BASE_REF",
        "GITHUB_RUN_ID",
        "CI_COMMIT_SHA",
        "CI_COMMIT_REF_NAME",
        "CI_COMMIT_TAG",
        "CI_MERGE_REQUEST_IID",
        "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME",
        "CI_MERGE_REQUEST_TARGET_BRANCH_NAME",
        "CI_JOB_ID",
        "CI_JOB_JWT_V2",
    ] {
        cmd.env_remove(var);
    }
}

struct AuthedSession {
    cookie: String,
    csrf: String,
}

async fn login_as(client: &Client, base_url: &str, email: &str, password: &str) -> AuthedSession {
    let resp = client
        .post(format!("{base_url}/api/v1/auth/login"))
        .json(&json!({ "email": email, "password": password }))
        .send()
        .await
        .expect("login request");
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = resp
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("ephor_session="))
        .expect("Set-Cookie")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_string();
    let body: Value = resp.json().await.expect("login json");
    let csrf = body["csrf_token"].as_str().expect("csrf").to_string();
    AuthedSession { cookie, csrf }
}

async fn create_project(
    client: &Client,
    base: &str,
    admin: &AuthedSession,
    slug: &str,
    name: &str,
) {
    let resp = client
        .post(format!("{base}/api/v1/organizations/default/projects"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "slug": slug, "name": name }))
        .send()
        .await
        .expect("create project");
    assert_eq!(resp.status(), StatusCode::CREATED);
}

async fn create_project_token(
    client: &Client,
    base: &str,
    admin: &AuthedSession,
    name: &str,
    project_slug: &str,
) -> String {
    let resp = client
        .post(format!("{base}/api/v1/organizations/default/tokens"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "name": name, "project_slug": project_slug }))
        .send()
        .await
        .expect("create api token");
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body: Value = resp.json().await.expect("token json");
    body["raw_token"].as_str().expect("raw_token").to_string()
}

async fn wait_for_scan_terminal(
    client: &Client,
    base: &str,
    token: &str,
    scan_run_id: &str,
) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let resp = client
            .get(format!("{base}/api/v1/scans/{scan_run_id}"))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .send()
            .await
            .expect("poll scan status");
        assert_eq!(resp.status(), StatusCode::OK);
        let doc: Value = resp.json().await.expect("scan status json");
        let status = doc["status"].as_str().expect("status");
        if status == "completed" || status == "failed" {
            return doc;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for scan {scan_run_id} to complete (current: {status})"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn extract_scan_run_id(text: &str) -> String {
    let marker = "scan_run_id=";
    let start = text
        .find(marker)
        .unwrap_or_else(|| panic!("expected `{marker}` in output:\n{text}"))
        + marker.len();
    let id: String = text[start..]
        .chars()
        .take_while(|c| c.is_ascii_hexdigit() || *c == '-')
        .collect();
    assert!(
        Uuid::parse_str(&id).is_ok(),
        "expected valid UUID after `{marker}`, got `{id}` in:\n{text}"
    );
    id
}

#[test]
fn scan_without_upload_makes_zero_network_calls_even_when_server_env_and_config_set() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind spy listener");
    let spy_addr = listener.local_addr().expect("spy addr");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");

    let hits = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let hits_bg = Arc::clone(&hits);
    let stop_bg = Arc::clone(&stop);

    let spy_thread = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            if let Ok((_stream, _)) = listener.accept() {
                hits_bg.fetch_add(1, Ordering::SeqCst);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    });

    let repo = init_git_repo("ephor-offline-invariant");
    fs::write(
        repo.path().join("ephor.toml"),
        format!(
            "version = 1\n\n[server]\nurl = \"http://{spy_addr}\"\nproject = \"default/offline-app\"\n"
        ),
    )
    .expect("write ephor.toml");
    fs::write(repo.path().join("hello.txt"), "hello world\n").expect("write clean file");
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "initial"]);

    let bin = env!("CARGO_BIN_EXE_ephor");
    let mut cmd = Command::new(bin);
    clean_ci_env(&mut cmd);
    let output = cmd
        .arg("scan")
        .arg(repo.path())
        .args(["--only", "secrets", "--format", "json"])
        .env("EPHOR_SERVER_URL", format!("http://{spy_addr}"))
        .env("EPHOR_PROJECT", "default/offline-app")
        .env("EPHOR_API_TOKEN", "dummy-unused-token")
        .env(
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            format!("http://{spy_addr}/oidc"),
        )
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "dummy-oidc-req")
        .output()
        .expect("run offline ephor scan");

    stop.store(true, Ordering::Relaxed);
    spy_thread.join().expect("join spy thread");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "expected clean exit 0:\nstdout={stdout}\nstderr={stderr}"
    );
    let parsed: Value = serde_json::from_str(&stdout).expect("stdout must be valid JSON");
    assert_eq!(parsed["summary"]["total_active"], 0);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "ephor scan without --upload MUST NOT open any network connections"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn scan_with_upload_sends_gzipped_report_to_real_ephor_server_and_persists_alerts() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        run_worker: true,
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let client = Client::new();
    let base = server.base_url().to_string();
    let admin = login_as(&client, &base, ADMIN_EMAIL, ADMIN_PASS).await;
    create_project(&client, &base, &admin, "cli-app", "CLI Upload App").await;
    let token = create_project_token(&client, &base, &admin, "ci-cli-upload", "cli-app").await;

    let repo = init_git_repo("ephor-cli-scan-upload");
    let aws_secret = synth_aws_key("K1L2M3N4O5P6Q7R8");
    fs::write(
        repo.path().join("ephor.toml"),
        format!("version = 1\n\n[server]\nurl = \"{base}\"\nproject = \"default/cli-app\"\n"),
    )
    .expect("write ephor.toml");
    fs::write(
        repo.path().join("prod.env"),
        format!("AWS_ACCESS_KEY_ID={aws_secret}\n"),
    )
    .expect("write secret fixture");
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "add fixture"]);
    let head_sha = run_git(repo.path(), &["rev-parse", "HEAD"]);

    let repo_path = repo.path().to_path_buf();
    let token_for_cli = token.clone();
    let output = tokio::task::spawn_blocking(move || {
        let bin = env!("CARGO_BIN_EXE_ephor");
        let mut cmd = Command::new(bin);
        clean_ci_env(&mut cmd);
        cmd.arg("scan")
            .arg(&repo_path)
            .args(["--only", "secrets", "--format", "json", "--upload"])
            .env("EPHOR_API_TOKEN", &token_for_cli)
            .output()
            .expect("run ephor scan --upload")
    })
    .await
    .expect("join blocking cli");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(1),
        "expected exit code 1 for critical secret finding:\nstdout={stdout}\nstderr={stderr}"
    );
    assert!(
        !stdout.contains(&aws_secret),
        "stdout must never leak raw secret"
    );
    assert!(
        !stderr.contains(&aws_secret),
        "stderr must never leak raw secret"
    );

    // stdout must remain 100% pure JSON report without upload messages mixed in.
    let report_json: Value =
        serde_json::from_str(&stdout).expect("stdout must stay pure JSON report");
    assert_eq!(report_json["summary"]["total_active"], 1);
    assert_eq!(
        report_json["findings"][0]["rule_id"],
        "secrets.aws.access-key-id"
    );

    // stderr must report the created scan_run_id and status URL.
    let scan_run_id = extract_scan_run_id(&stderr);
    assert!(
        stderr.contains(&format!("/api/v1/scans/{scan_run_id}")),
        "stderr should include ScanRun URL:\n{stderr}"
    );

    // Wait for real ephor-server background worker to correlate & persist alerts.
    let scan_doc = wait_for_scan_terminal(&client, &base, &token, &scan_run_id).await;
    assert_eq!(scan_doc["status"], "completed");
    assert_eq!(scan_doc["commit_sha"], head_sha);
    assert_eq!(scan_doc["ref_name"], "main");
    assert_eq!(scan_doc["mode"], "full");
    assert_eq!(scan_doc["format"], "ephor_json");
    assert_eq!(scan_doc["raw_payload_purged"], true);

    let (rule_id, presence, snippet, message): (String, String, Option<String>, String) =
        sqlx::query_as(
            "SELECT rule_id, presence, snippet, message
             FROM alerts
             WHERE rule_id = 'secrets.aws.access-key-id'
             LIMIT 1",
        )
        .fetch_one(server.pool())
        .await
        .expect("persisted alert in PostgreSQL");
    assert_eq!(rule_id, "secrets.aws.access-key-id");
    assert_eq!(presence, "open");
    assert!(
        !message.contains(&aws_secret),
        "persisted alert message must never contain raw secret"
    );
    if let Some(snip) = snippet {
        assert!(
            !snip.contains(&aws_secret),
            "persisted alert snippet must never contain raw secret"
        );
    }

    server.shutdown().await;
}

#[derive(Debug, Clone)]
struct CapturedHttpRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn read_http_request<R: Read>(reader: &mut R) -> Option<CapturedHttpRequest> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = reader.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let head_str = String::from_utf8_lossy(&raw[..header_end - 4]).into_owned();
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = raw[header_end..].to_vec();
    while body.len() < content_len {
        let n = reader.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);

    Some(CapturedHttpRequest {
        method,
        target,
        headers,
        body,
    })
}

fn write_http_json_response<W: Write>(writer: &mut W, status_line: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = writer.write_all(resp.as_bytes());
    let _ = writer.flush();
}

fn spawn_status_stub_server(
    status_line: &'static str,
    body: &'static str,
) -> (String, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind stub status listener");
    let addr = listener.local_addr().expect("stub status addr");
    let handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = read_http_request(&mut stream);
            write_http_json_response(&mut stream, status_line, body);
        }
    });
    (format!("http://{addr}"), handle)
}

#[test]
#[allow(clippy::too_many_lines)]
fn upload_failure_returns_exit_two_by_default_and_preserves_scan_exit_with_allow_upload_failure() {
    let bin = env!("CARGO_BIN_EXE_ephor");

    // 1. Clean repo + unreachable/failing server WITHOUT --allow-upload-failure => exit 2 (fail-closed).
    let clean_repo = init_git_repo("ephor-upload-fail-clean");
    fs::write(clean_repo.path().join("README.md"), "# clean\n").expect("write clean file");
    run_git(clean_repo.path(), &["add", "."]);
    run_git(clean_repo.path(), &["commit", "-m", "clean"]);

    let (stub_url_1, h1) = spawn_status_stub_server(
        "503 Service Unavailable",
        r#"{"error":{"message":"server maintenance"}}"#,
    );
    let mut cmd = Command::new(bin);
    clean_ci_env(&mut cmd);
    let fail_closed = cmd
        .arg("scan")
        .arg(clean_repo.path())
        .args([
            "--only",
            "secrets",
            "--format",
            "json",
            "--upload",
            "--server",
            &stub_url_1,
            "--project",
            "default/fail-test",
            "--token",
            "ephor_proj_dummy_token",
        ])
        .output()
        .expect("run fail-closed upload");
    h1.join().expect("join stub 1");

    let stdout_1 = String::from_utf8_lossy(&fail_closed.stdout);
    let stderr_1 = String::from_utf8_lossy(&fail_closed.stderr);
    assert_eq!(
        fail_closed.status.code(),
        Some(2),
        "upload failure must return exit code 2 by default:\nstdout={stdout_1}\nstderr={stderr_1}"
    );
    assert!(
        serde_json::from_str::<Value>(&stdout_1).is_ok(),
        "stdout must still contain valid JSON scan report"
    );
    assert!(
        stderr_1.contains("503") && stderr_1.contains("server maintenance"),
        "stderr should include actionable server error detail:\n{stderr_1}"
    );

    // 2. Clean repo + failing upload WITH --allow-upload-failure => preserves exit 0.
    let (stub_url_2, h2) = spawn_status_stub_server(
        "503 Service Unavailable",
        r#"{"error":{"message":"temporary outage"}}"#,
    );
    let mut cmd = Command::new(bin);
    clean_ci_env(&mut cmd);
    let allow_clean = cmd
        .arg("scan")
        .arg(clean_repo.path())
        .args([
            "--only",
            "secrets",
            "--format",
            "json",
            "--upload",
            "--allow-upload-failure",
            "--server",
            &stub_url_2,
            "--project",
            "default/fail-test",
            "--token",
            "ephor_proj_dummy_token",
        ])
        .output()
        .expect("run allow-upload-failure clean");
    h2.join().expect("join stub 2");

    let stderr_2 = String::from_utf8_lossy(&allow_clean.stderr);
    assert_eq!(
        allow_clean.status.code(),
        Some(0),
        "clean scan with --allow-upload-failure must exit 0:\nstderr={stderr_2}"
    );
    assert!(
        stderr_2.contains("warning: failed to upload scan report"),
        "expected warning on stderr:\n{stderr_2}"
    );

    // 3. Findings repo + unreachable closed port WITH --allow-upload-failure => preserves exit 1.
    let dirty_repo = init_git_repo("ephor-upload-fail-dirty");
    let aws_secret = synth_aws_key("A9B8C7D6E5F4G3H2");
    fs::write(
        dirty_repo.path().join("leak.env"),
        format!("AWS_ACCESS_KEY_ID={aws_secret}\n"),
    )
    .expect("write secret fixture");
    run_git(dirty_repo.path(), &["add", "."]);
    run_git(dirty_repo.path(), &["commit", "-m", "add leak"]);

    // Grab an unused port and close it immediately to force a real TCP connection error.
    let closed_port = {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        l.local_addr().expect("addr").port()
    };
    let unreachable_url = format!("http://127.0.0.1:{closed_port}");

    let mut cmd = Command::new(bin);
    clean_ci_env(&mut cmd);
    let allow_dirty = cmd
        .arg("scan")
        .arg(dirty_repo.path())
        .args([
            "--only",
            "secrets",
            "--format",
            "json",
            "--upload",
            "--allow-upload-failure",
            "--server",
            &unreachable_url,
            "--project",
            "default/fail-test",
            "--token",
            "ephor_proj_dummy_token",
        ])
        .output()
        .expect("run allow-upload-failure findings");

    let stderr_3 = String::from_utf8_lossy(&allow_dirty.stderr);
    assert_eq!(
        allow_dirty.status.code(),
        Some(1),
        "findings scan with --allow-upload-failure must preserve exit 1:\nstderr={stderr_3}"
    );
    assert!(
        stderr_3.contains("warning: failed to upload scan report"),
        "expected warning on stderr:\n{stderr_3}"
    );
}

#[tokio::test]
async fn config_precedence_prefers_cli_flags_over_env_over_ephor_toml() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        run_worker: false,
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let client = Client::new();
    let base = server.base_url().to_string();
    let admin = login_as(&client, &base, ADMIN_EMAIL, ADMIN_PASS).await;
    create_project(&client, &base, &admin, "prec-app", "Precedence App").await;
    let token = create_project_token(&client, &base, &admin, "ci-prec", "prec-app").await;

    let repo = init_git_repo("ephor-cli-precedence");
    fs::write(
        repo.path().join("ephor.toml"),
        "version = 1\n\n[server]\nurl = \"http://127.0.0.1:1\"\nproject = \"wrong/from-toml\"\n",
    )
    .expect("write ephor.toml");
    fs::write(repo.path().join("main.txt"), "hello\n").expect("write file");
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "init"]);

    // Env overrides ephor.toml.
    let repo_path_1 = repo.path().to_path_buf();
    let base_1 = base.clone();
    let tok_1 = token.clone();
    let env_out = tokio::task::spawn_blocking(move || {
        let bin = env!("CARGO_BIN_EXE_ephor");
        let mut cmd = Command::new(bin);
        clean_ci_env(&mut cmd);
        cmd.arg("scan")
            .arg(&repo_path_1)
            .args(["--only", "secrets", "--format", "json", "--upload"])
            .env("EPHOR_SERVER_URL", &base_1)
            .env("EPHOR_PROJECT", "default/prec-app")
            .env("EPHOR_API_TOKEN", &tok_1)
            .output()
            .expect("run env precedence")
    })
    .await
    .expect("join env test");
    assert_eq!(
        env_out.status.code(),
        Some(0),
        "env vars must override ephor.toml:\nstderr={}",
        String::from_utf8_lossy(&env_out.stderr)
    );

    // CLI flags override both env vars and ephor.toml.
    let repo_path_2 = repo.path().to_path_buf();
    let base_2 = base.clone();
    let tok_2 = token.clone();
    let cli_out = tokio::task::spawn_blocking(move || {
        let bin = env!("CARGO_BIN_EXE_ephor");
        let mut cmd = Command::new(bin);
        clean_ci_env(&mut cmd);
        cmd.arg("scan")
            .arg(&repo_path_2)
            .args([
                "--only",
                "secrets",
                "--format",
                "json",
                "--upload",
                "--server",
                &base_2,
                "--project",
                "default/prec-app",
                "--token",
                &tok_2,
            ])
            .env("EPHOR_SERVER_URL", "http://127.0.0.1:2")
            .env("EPHOR_PROJECT", "wrong/from-env")
            .env("EPHOR_API_TOKEN", "wrong-token")
            .output()
            .expect("run cli precedence")
    })
    .await
    .expect("join cli test");
    assert_eq!(
        cli_out.status.code(),
        Some(0),
        "CLI flags must override env vars and ephor.toml:\nstderr={}",
        String::from_utf8_lossy(&cli_out.stderr)
    );

    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn push_uploads_native_json_and_sarif_reports_idempotently_to_real_ephor_server() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        run_worker: true,
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let client = Client::new();
    let base = server.base_url().to_string();
    let admin = login_as(&client, &base, ADMIN_EMAIL, ADMIN_PASS).await;
    create_project(&client, &base, &admin, "push-app", "Push App").await;
    let token = create_project_token(&client, &base, &admin, "ci-push", "push-app").await;

    let repo = init_git_repo("ephor-cli-push-e2e");
    let aws_secret = synth_aws_key("Z1X2C3V4B5N6M7Q8");
    fs::write(
        repo.path().join("deploy.env"),
        format!("AWS_ACCESS_KEY_ID={aws_secret}\n"),
    )
    .expect("write secret fixture");
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "add secret fixture"]);
    let head_sha = run_git(repo.path(), &["rev-parse", "HEAD"]);

    let json_report_path = repo.path().join("report.json");
    let sarif_report_path = repo.path().join("report.sarif");

    // Generate both native JSON and SARIF 2.1.0 offline first.
    let bin = env!("CARGO_BIN_EXE_ephor");
    for (fmt, out_path) in [("json", &json_report_path), ("sarif", &sarif_report_path)] {
        let mut cmd = Command::new(bin);
        clean_ci_env(&mut cmd);
        let out = cmd
            .arg("scan")
            .arg(repo.path())
            .args(["--only", "secrets", "--format", fmt, "-o"])
            .arg(out_path)
            .output()
            .expect("generate offline report");
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected secret finding for {fmt}"
        );
    }

    // 1. Push native JSON report (auto-detected format).
    let run_push =
        |file: PathBuf, extra: Vec<String>, cwd: PathBuf, base_url: String, tok: String| {
            tokio::task::spawn_blocking(move || {
                let mut cmd = Command::new(env!("CARGO_BIN_EXE_ephor"));
                clean_ci_env(&mut cmd);
                cmd.current_dir(&cwd)
                    .arg("push")
                    .arg(&file)
                    .args([
                        "--server",
                        &base_url,
                        "--project",
                        "default/push-app",
                        "--token",
                        &tok,
                    ])
                    .args(&extra)
                    .output()
                    .expect("run ephor push")
            })
        };

    let push_json_1 = run_push(
        json_report_path.clone(),
        Vec::new(),
        repo.path().to_path_buf(),
        base.clone(),
        token.clone(),
    )
    .await
    .expect("join push json 1");
    let stderr_1 = String::from_utf8_lossy(&push_json_1.stderr);
    assert_eq!(
        push_json_1.status.code(),
        Some(0),
        "push native JSON failed:\nstderr={stderr_1}"
    );
    let json_scan_id = extract_scan_run_id(&stderr_1);
    assert!(!stderr_1.contains("idempotent replay"));

    let scan_1 = wait_for_scan_terminal(&client, &base, &token, &json_scan_id).await;
    assert_eq!(scan_1["status"], "completed");
    assert_eq!(scan_1["format"], "ephor_json");
    assert_eq!(scan_1["commit_sha"], head_sha);
    assert_eq!(scan_1["ref_name"], "main");
    assert_eq!(scan_1["raw_payload_purged"], true);

    // 2. Push the exact same JSON report a second time => idempotent replay with identical scan_run_id.
    let push_json_2 = run_push(
        json_report_path.clone(),
        Vec::new(),
        repo.path().to_path_buf(),
        base.clone(),
        token.clone(),
    )
    .await
    .expect("join push json 2");
    let stderr_2 = String::from_utf8_lossy(&push_json_2.stderr);
    assert_eq!(
        push_json_2.status.code(),
        Some(0),
        "idempotent push JSON failed:\nstderr={stderr_2}"
    );
    let replay_scan_id = extract_scan_run_id(&stderr_2);
    assert_eq!(
        replay_scan_id, json_scan_id,
        "idempotent push must return the exact same scan_run_id"
    );
    assert!(
        stderr_2.contains("idempotent replay"),
        "expected idempotent replay note:\n{stderr_2}"
    );

    // 3. Push SARIF 2.1.0 file (auto-detected without --format) => new ScanRun with format=sarif.
    let push_sarif = run_push(
        sarif_report_path.clone(),
        Vec::new(),
        repo.path().to_path_buf(),
        base.clone(),
        token.clone(),
    )
    .await
    .expect("join push sarif");
    let stderr_3 = String::from_utf8_lossy(&push_sarif.stderr);
    assert_eq!(
        push_sarif.status.code(),
        Some(0),
        "push SARIF failed:\nstderr={stderr_3}"
    );
    let sarif_scan_id = extract_scan_run_id(&stderr_3);
    assert_ne!(
        sarif_scan_id, json_scan_id,
        "SARIF push must create a distinct ScanRun from native JSON"
    );

    let scan_sarif = wait_for_scan_terminal(&client, &base, &token, &sarif_scan_id).await;
    assert_eq!(scan_sarif["status"], "completed");
    assert_eq!(scan_sarif["format"], "sarif");
    assert_eq!(scan_sarif["raw_payload_purged"], true);

    // 4. Push SARIF with explicit --format, --mode diff, --commit, --ref, --pr-number, --pr-base-branch, --idempotency-key.
    let push_pr = run_push(
        sarif_report_path.clone(),
        vec![
            "--format".to_string(),
            "sarif".to_string(),
            "--mode".to_string(),
            "diff".to_string(),
            "--commit".to_string(),
            "deadbeef12345678".to_string(),
            "--ref".to_string(),
            "feat/pr-push".to_string(),
            "--pr-number".to_string(),
            "42".to_string(),
            "--pr-base-branch".to_string(),
            "main".to_string(),
            "--idempotency-key".to_string(),
            "custom-pr-key-42".to_string(),
        ],
        repo.path().to_path_buf(),
        base.clone(),
        token.clone(),
    )
    .await
    .expect("join push pr");
    let stderr_4 = String::from_utf8_lossy(&push_pr.stderr);
    assert_eq!(
        push_pr.status.code(),
        Some(0),
        "push PR SARIF failed:\nstderr={stderr_4}"
    );
    let pr_scan_id = extract_scan_run_id(&stderr_4);
    let scan_pr = wait_for_scan_terminal(&client, &base, &token, &pr_scan_id).await;
    assert_eq!(scan_pr["status"], "completed");
    assert_eq!(scan_pr["format"], "sarif");
    assert_eq!(scan_pr["mode"], "diff");
    assert_eq!(scan_pr["commit_sha"], "deadbeef12345678");
    assert_eq!(scan_pr["ref_name"], "feat/pr-push");
    assert_eq!(scan_pr["pr_number"], 42);
    assert_eq!(scan_pr["pr_base_branch"], "main");
    assert_eq!(scan_pr["idempotency_key"], "key:custom-pr-key-42");

    // Verify persisted alerts in PostgreSQL and zero raw secret leakage.
    let alert_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM alerts WHERE rule_id = 'secrets.aws.access-key-id'",
    )
    .fetch_one(server.pool())
    .await
    .expect("count alerts");
    assert!(alert_count >= 1, "expected persisted alerts from push");

    // 5. Missing file returns exit 2 cleanly.
    let missing_push = run_push(
        repo.path().join("does-not-exist.json"),
        Vec::new(),
        repo.path().to_path_buf(),
        base.clone(),
        token.clone(),
    )
    .await
    .expect("join missing push");
    assert_eq!(missing_push.status.code(), Some(2));

    server.shutdown().await;
}

#[test]
#[allow(clippy::too_many_lines)]
fn github_actions_oidc_and_gitlab_ci_auto_detect_tokens_and_ci_headers() {
    let repo = init_git_repo("ephor-cli-oidc-e2e");
    fs::write(repo.path().join("index.txt"), "clean repo\n").expect("write clean file");
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "initial"]);
    let head_sha = run_git(repo.path(), &["rev-parse", "HEAD"]);

    // Assemble synthetic OIDC tokens dynamically (never literal JWTs).
    let gh_req_token = format!("{}-{}", "gh_actions_req", "stub_secret_token");
    let gh_fetched_jwt = format!(
        "{}.{}.{}",
        "oidc_hdr_stub", "oidc_payload_claims", "oidc_sig_stub"
    );

    // 1. Local stub GitHub Actions OIDC server.
    let oidc_listener = TcpListener::bind("127.0.0.1:0").expect("bind oidc listener");
    let oidc_addr = oidc_listener.local_addr().expect("oidc addr");
    let captured_oidc = Arc::new(Mutex::new(None::<CapturedHttpRequest>));
    let captured_oidc_bg = Arc::clone(&captured_oidc);
    let jwt_for_oidc = gh_fetched_jwt.clone();
    let oidc_thread = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = oidc_listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            if let Some(req) = read_http_request(&mut stream) {
                *captured_oidc_bg.lock().expect("lock oidc") = Some(req);
                let body = json!({ "value": jwt_for_oidc }).to_string();
                write_http_json_response(&mut stream, "200 OK", &body);
            }
        }
    });

    // 2. Local stub ephor-server ingestion receiver (handles 3 requests: GitHub OIDC, GitLab EPHOR_OIDC_TOKEN, GitLab CI_JOB_JWT_V2).
    let ingest_listener = TcpListener::bind("127.0.0.1:0").expect("bind ingest listener");
    let ingest_addr = ingest_listener.local_addr().expect("ingest addr");
    let captured_ingests = Arc::new(Mutex::new(Vec::<CapturedHttpRequest>::new()));
    let captured_ingests_bg = Arc::clone(&captured_ingests);
    let ingest_thread = std::thread::spawn(move || {
        for _ in 0..3 {
            if let Ok((mut stream, _)) = ingest_listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                if let Some(req) = read_http_request(&mut stream) {
                    captured_ingests_bg.lock().expect("lock ingest").push(req);
                    let resp = json!({
                        "scan_run_id": Uuid::new_v4().to_string(),
                        "status": "queued",
                        "idempotent_replay": false
                    })
                    .to_string();
                    write_http_json_response(&mut stream, "202 Accepted", &resp);
                }
            }
        }
    });

    let server_url = format!("http://{ingest_addr}");
    let bin = env!("CARGO_BIN_EXE_ephor");

    // Case A: GitHub Actions OIDC auto-fetch + PR/Run header auto-detection.
    let mut cmd = Command::new(bin);
    clean_ci_env(&mut cmd);
    let gh_out = cmd
        .arg("scan")
        .arg(repo.path())
        .args([
            "--only",
            "secrets",
            "--format",
            "json",
            "--upload",
            "--server",
            &server_url,
            "--project",
            "acme/web-api",
        ])
        .env(
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            format!("http://{oidc_addr}/oidc?api-version=2.0"),
        )
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", &gh_req_token)
        .env("GITHUB_REF", "refs/pull/42/merge")
        .env("GITHUB_HEAD_REF", "feat/oidc-branch")
        .env("GITHUB_BASE_REF", "main")
        .env("GITHUB_RUN_ID", "99887766")
        .output()
        .expect("run github oidc upload");

    let gh_stderr = String::from_utf8_lossy(&gh_out.stderr);
    assert_eq!(
        gh_out.status.code(),
        Some(0),
        "GitHub Actions OIDC upload failed:\nstderr={gh_stderr}"
    );

    // Save the JSON report from stdout to test GitLab CI `ephor push`.
    let report_path = repo.path().join("clean-report.json");
    fs::write(&report_path, &gh_out.stdout).expect("save clean json report");

    // Case B: GitLab CI with EPHOR_OIDC_TOKEN + MR headers (CI_PIPELINE_ID takes precedence over CI_JOB_ID).
    let gitlab_oidc_token = format!("{}.{}.{}", "gl_hdr", "gl_id_token", "gl_sig");
    let mut cmd = Command::new(bin);
    clean_ci_env(&mut cmd);
    let gitlab_out = cmd
        .current_dir(repo.path())
        .arg("push")
        .arg(&report_path)
        .args(["--server", &server_url, "--project", "acme/web-api"])
        .env("EPHOR_OIDC_TOKEN", &gitlab_oidc_token)
        .env("CI_MERGE_REQUEST_IID", "77")
        .env("CI_MERGE_REQUEST_SOURCE_BRANCH_NAME", "feat/gitlab-mr")
        .env("CI_MERGE_REQUEST_TARGET_BRANCH_NAME", "develop")
        .env("CI_PIPELINE_ID", "88888")
        .env("CI_JOB_ID", "55555")
        .output()
        .expect("run gitlab oidc push");
    assert_eq!(
        gitlab_out.status.code(),
        Some(0),
        "GitLab EPHOR_OIDC_TOKEN push failed:\nstderr={}",
        String::from_utf8_lossy(&gitlab_out.stderr)
    );

    // Case C: GitLab CI legacy fallback CI_JOB_JWT_V2.
    let gitlab_legacy_jwt = format!("{}.{}.{}", "gl_v2_hdr", "gl_v2_claims", "gl_v2_sig");
    let mut cmd = Command::new(bin);
    clean_ci_env(&mut cmd);
    let gitlab_v2_out = cmd
        .current_dir(repo.path())
        .arg("push")
        .arg(&report_path)
        .args(["--server", &server_url, "--project", "acme/web-api"])
        .env("CI_JOB_JWT_V2", &gitlab_legacy_jwt)
        .env("CI_COMMIT_REF_NAME", "release/v2")
        .env("CI_JOB_ID", "66666")
        .output()
        .expect("run gitlab legacy jwt push");
    assert_eq!(
        gitlab_v2_out.status.code(),
        Some(0),
        "GitLab CI_JOB_JWT_V2 push failed:\nstderr={}",
        String::from_utf8_lossy(&gitlab_v2_out.stderr)
    );

    oidc_thread.join().expect("join oidc server");
    ingest_thread.join().expect("join ingest server");

    // Verify GitHub OIDC request sent bearer request token + ?audience=<server_origin>.
    let oidc_req = captured_oidc
        .lock()
        .expect("lock oidc")
        .clone()
        .expect("oidc request captured");
    assert_eq!(oidc_req.method, "GET");
    assert_eq!(
        oidc_req.headers.get("authorization").map(String::as_str),
        Some(format!("Bearer {gh_req_token}").as_str())
    );
    assert!(
        oidc_req.target.contains("api-version=2.0") && oidc_req.target.contains("audience="),
        "OIDC URL must preserve query params and include audience: {}",
        oidc_req.target
    );

    let ingests = captured_ingests.lock().expect("lock ingests");
    assert_eq!(ingests.len(), 3);

    // Assert GitHub Actions ingestion request.
    let gh_req = &ingests[0];
    assert_eq!(gh_req.method, "POST");
    assert_eq!(
        gh_req.target,
        "/api/v1/projects/acme/web-api/scans?format=ephor_json"
    );
    assert_eq!(
        gh_req.headers.get("authorization").map(String::as_str),
        Some(format!("Bearer {gh_fetched_jwt}").as_str())
    );
    assert_eq!(
        gh_req.headers.get("content-encoding").map(String::as_str),
        Some("gzip")
    );
    assert_eq!(
        gh_req.headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    assert_eq!(
        gh_req.headers.get("x-ephor-commit-sha").map(String::as_str),
        Some(head_sha.as_str())
    );
    assert_eq!(
        gh_req.headers.get("x-ephor-ref").map(String::as_str),
        Some("feat/oidc-branch")
    );
    assert_eq!(
        gh_req.headers.get("x-ephor-pr-number").map(String::as_str),
        Some("42")
    );
    assert_eq!(
        gh_req
            .headers
            .get("x-ephor-pr-base-branch")
            .map(String::as_str),
        Some("main")
    );
    assert_eq!(
        gh_req.headers.get("x-ephor-ci-run-id").map(String::as_str),
        Some("99887766")
    );
    assert!(
        gh_req
            .headers
            .get("idempotency-key")
            .is_some_and(|k| k.starts_with("cli-")),
        "expected deterministic Idempotency-Key header"
    );

    // Decompress gzip body and assert valid ScanReport JSON.
    let mut decompressed = String::new();
    GzDecoder::new(&gh_req.body[..])
        .read_to_string(&mut decompressed)
        .expect("gzip body must decompress cleanly");
    let decoded: Value = serde_json::from_str(&decompressed).expect("valid JSON inside gzip");
    assert_eq!(decoded["schema_version"], 1);

    // Assert GitLab CI requests.
    let gitlab_req = &ingests[1];
    assert_eq!(
        gitlab_req.headers.get("authorization").map(String::as_str),
        Some(format!("Bearer {gitlab_oidc_token}").as_str())
    );
    assert_eq!(
        gitlab_req
            .headers
            .get("x-ephor-pr-number")
            .map(String::as_str),
        Some("77")
    );
    assert_eq!(
        gitlab_req
            .headers
            .get("x-ephor-pr-base-branch")
            .map(String::as_str),
        Some("develop")
    );
    assert_eq!(
        gitlab_req.headers.get("x-ephor-ref").map(String::as_str),
        Some("feat/gitlab-mr")
    );
    assert_eq!(
        gitlab_req
            .headers
            .get("x-ephor-ci-run-id")
            .map(String::as_str),
        Some("88888")
    );

    let gitlab_v2_req = &ingests[2];
    assert_eq!(
        gitlab_v2_req
            .headers
            .get("authorization")
            .map(String::as_str),
        Some(format!("Bearer {gitlab_legacy_jwt}").as_str())
    );
    assert_eq!(
        gitlab_v2_req.headers.get("x-ephor-ref").map(String::as_str),
        Some("release/v2")
    );
    assert_eq!(
        gitlab_v2_req
            .headers
            .get("x-ephor-ci-run-id")
            .map(String::as_str),
        Some("66666")
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn custom_ca_cert_enables_tls_upload_to_private_ca_https_server() {
    // Dynamically generate an ephemeral private root CA + 127.0.0.1 leaf cert (zero static keys in repo).
    let mut ca_params = CertificateParams::new(Vec::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");

    let leaf_params =
        CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".to_string()])
            .expect("leaf params");
    let leaf_key = KeyPair::generate().expect("leaf key");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_cert, &ca_key)
        .expect("leaf cert");

    let cert_chain = vec![leaf_cert.der().clone(), ca_cert.der().clone()];
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_tls = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_no_client_auth()
            .with_single_cert(cert_chain, key_der)
            .expect("server tls config"),
    );

    let tls_listener = TcpListener::bind("127.0.0.1:0").expect("bind tls listener");
    let tls_addr = tls_listener.local_addr().expect("tls addr");
    let accepted_count = Arc::new(AtomicUsize::new(0));
    let accepted_count_bg = Arc::clone(&accepted_count);

    // Expect 4 connections total: 1 untrusted client (fails handshake), 3 trusted (--ca-cert, EPHOR_CA_CERT, ephor.toml).
    let tls_thread = std::thread::spawn(move || {
        for _ in 0..4 {
            let Ok((tcp, _)) = tls_listener.accept() else {
                break;
            };
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let conn = rustls::ServerConnection::new(Arc::clone(&server_tls)).expect("server conn");
            let mut tls_stream = rustls::StreamOwned::new(conn, tcp);
            if let Some(req) = read_http_request(&mut tls_stream) {
                assert_eq!(
                    req.headers.get("content-encoding").map(String::as_str),
                    Some("gzip")
                );
                accepted_count_bg.fetch_add(1, Ordering::SeqCst);
                let resp = json!({
                    "scan_run_id": Uuid::new_v4().to_string(),
                    "status": "queued",
                    "idempotent_replay": false
                })
                .to_string();
                write_http_json_response(&mut tls_stream, "202 Accepted", &resp);
            }
        }
    });

    let workdir = TempDirGuard::new("ephor-cli-tls-ca");
    let ca_path = workdir.path().join("private-ca.pem");
    fs::write(&ca_path, ca_cert.pem()).expect("write ca pem");
    let bad_ca_path = workdir.path().join("not-a-cert.pem");
    fs::write(&bad_ca_path, "not valid pem content\n").expect("write bad pem");

    let report_path = workdir.path().join("report.json");
    fs::write(
        &report_path,
        json!({
            "schema_version": 1,
            "target": ".",
            "findings": [],
            "suppressed": [],
            "outcomes": [{
                "engine": "ephor-secrets",
                "pillar": "secrets",
                "status": { "state": "succeeded" },
                "findings_count": 0,
                "duration_ms": 5
            }],
            "warnings": [],
            "summary": {
                "total_active": 0,
                "total_suppressed": 0,
                "by_severity": {},
                "by_pillar": {},
                "engines_succeeded": 1,
                "engines_failed": 0,
                "engines_skipped": 0
            }
        })
        .to_string(),
    )
    .expect("write minimal report");

    let https_url = format!("https://{tls_addr}");
    fs::write(
        workdir.path().join("ephor.toml"),
        format!(
            "version = 1\n\n[server]\nurl = \"{https_url}\"\nproject = \"default/tls-app\"\nca_cert = \"private-ca.pem\"\n"
        ),
    )
    .expect("write ephor.toml with relative ca_cert");

    let bin = env!("CARGO_BIN_EXE_ephor");

    // 1. Without --ca-cert (and ignoring ephor.toml via --config pointing to nonexistent file) => TLS rejected, exit 2.
    let mut cmd = Command::new(bin);
    clean_ci_env(&mut cmd);
    let untrusted = cmd
        .current_dir(workdir.path())
        .arg("push")
        .arg(&report_path)
        .args([
            "--config",
            workdir.path().join("none.toml").to_str().expect("utf8"),
            "--server",
            &https_url,
            "--project",
            "default/tls-app",
            "--token",
            "ephor_proj_tls_tok",
            "--commit",
            "abc1234567890",
        ])
        .output()
        .expect("run untrusted https push");
    assert_eq!(
        untrusted.status.code(),
        Some(2),
        "private CA without --ca-cert must fail TLS verification:\nstderr={}",
        String::from_utf8_lossy(&untrusted.stderr)
    );

    // 2. With explicit --ca-cert => TLS succeeds, exit 0.
    let mut cmd = Command::new(bin);
    clean_ci_env(&mut cmd);
    let with_flag = cmd
        .current_dir(workdir.path())
        .arg("push")
        .arg(&report_path)
        .args([
            "--config",
            workdir.path().join("none.toml").to_str().expect("utf8"),
            "--server",
            &https_url,
            "--project",
            "default/tls-app",
            "--token",
            "ephor_proj_tls_tok",
            "--commit",
            "abc1234567890",
            "--ca-cert",
            ca_path.to_str().expect("utf8 ca path"),
        ])
        .output()
        .expect("run --ca-cert push");
    assert_eq!(
        with_flag.status.code(),
        Some(0),
        "push with --ca-cert must succeed over HTTPS:\nstderr={}",
        String::from_utf8_lossy(&with_flag.stderr)
    );

    // 3. With EPHOR_CA_CERT env var => TLS succeeds, exit 0.
    let mut cmd = Command::new(bin);
    clean_ci_env(&mut cmd);
    let with_env = cmd
        .current_dir(workdir.path())
        .arg("push")
        .arg(&report_path)
        .args([
            "--config",
            workdir.path().join("none.toml").to_str().expect("utf8"),
            "--server",
            &https_url,
            "--project",
            "default/tls-app",
            "--token",
            "ephor_proj_tls_tok",
            "--commit",
            "abc1234567890",
        ])
        .env("EPHOR_CA_CERT", &ca_path)
        .output()
        .expect("run EPHOR_CA_CERT push");
    assert_eq!(
        with_env.status.code(),
        Some(0),
        "push with EPHOR_CA_CERT must succeed over HTTPS:\nstderr={}",
        String::from_utf8_lossy(&with_env.stderr)
    );

    // 4. With `[server].ca_cert` from ephor.toml => TLS succeeds, exit 0.
    let mut cmd = Command::new(bin);
    clean_ci_env(&mut cmd);
    let with_toml = cmd
        .current_dir(workdir.path())
        .arg("push")
        .arg(&report_path)
        .args(["--token", "ephor_proj_tls_tok", "--commit", "abc1234567890"])
        .output()
        .expect("run ephor.toml ca_cert push");
    assert_eq!(
        with_toml.status.code(),
        Some(0),
        "push with ephor.toml [server].ca_cert must succeed over HTTPS:\nstderr={}",
        String::from_utf8_lossy(&with_toml.stderr)
    );

    // 5. Malformed PEM CA file fails cleanly before connecting, exit 2.
    let mut cmd = Command::new(bin);
    clean_ci_env(&mut cmd);
    let bad_pem = cmd
        .current_dir(workdir.path())
        .arg("push")
        .arg(&report_path)
        .args([
            "--server",
            &https_url,
            "--project",
            "default/tls-app",
            "--token",
            "ephor_proj_tls_tok",
            "--commit",
            "abc1234567890",
            "--ca-cert",
            bad_ca_path.to_str().expect("utf8 bad ca path"),
        ])
        .output()
        .expect("run bad pem push");
    assert_eq!(bad_pem.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bad_pem.stderr).contains("no PEM certificates found"),
        "expected clear PEM error:\nstderr={}",
        String::from_utf8_lossy(&bad_pem.stderr)
    );

    tls_thread.join().expect("join tls server");
    assert_eq!(accepted_count.load(Ordering::SeqCst), 3);
}
