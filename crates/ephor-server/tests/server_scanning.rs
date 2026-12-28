//! Black-box integration tests for opt-in server-side scanning (`ScanJob`, `--role scanner`,
//! hardened full-history Git fetch, queue segregation, and unified `ScanRun` correlation; ADR 0008).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{AUTHORIZATION, COOKIE, ORIGIN};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ephor_core::fingerprint::compute_fingerprint;
use ephor_core::model::{Finding, Location, Pillar, Severity};
use ephor_core::scanner::{Capabilities, EngineError, EngineKind, ScanRequest, Scanner};
use ephor_engines::secrets::native::scanner::NativeSecretsScanner;
use ephor_server::crypto::KeyRing;
use ephor_server::net::SsrfPolicy;
use ephor_server::scanner::EngineProvider;
use ephor_server::test_harness::{TestServer, TestServerOptions};
use reqwest::Client;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tower_http::services::ServeDir;
use uuid::Uuid;

const ADMIN_EMAIL: &str = "admin@scanner.test";
const ADMIN_PASS: &str = "StrongAdminPass!2026";
const DEV_EMAIL: &str = "dev@scanner.test";
const DEV_PASS: &str = "StrongDevPass!2026";
const VIEWER_EMAIL: &str = "viewer@scanner.test";
const VIEWER_PASS: &str = "StrongViewerPass!2026";

struct Authed {
    cookie: String,
    csrf: String,
}

async fn login(client: &Client, base: &str, email: &str, password: &str) -> Authed {
    let resp = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({ "email": email, "password": password }))
        .send()
        .await
        .expect("login");
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = resp
        .headers()
        .get_all("set-cookie")
        .iter()
        .find_map(|v| v.to_str().ok())
        .expect("session cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let body: Value = resp.json().await.expect("login json");
    Authed {
        cookie,
        csrf: body["csrf_token"].as_str().unwrap().to_string(),
    }
}

fn test_keyring() -> KeyRing {
    KeyRing::from_raw_key("scan-v1", [0x42u8; 32]).expect("test keyring")
}

fn test_gitlab_bot_token() -> &'static str {
    concat!("gl", "pat", "-", "ephor-test-token-2026")
}

fn loopback_policy() -> SsrfPolicy {
    SsrfPolicy::new()
        .allow_http(true)
        .allow_loopback_for_tests()
        .with_allowed_cidr("127.0.0.0/8".parse().expect("loopback cidr"))
}

/// Deterministic SAST engine emitting one finding for every `.rs` file containing `UNSAFE_MARKER`.
#[derive(Debug)]
struct MarkerSastScanner;

impl Scanner for MarkerSastScanner {
    fn name(&self) -> &'static str {
        "stub-sast"
    }

    fn pillar(&self) -> Pillar {
        Pillar::Sast
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            supports_offline: true,
            supports_diff: false,
            supports_staged: false,
            kind: EngineKind::Native,
        }
    }

    fn scan(&self, request: &ScanRequest) -> Result<Vec<Finding>, EngineError> {
        let mut out = Vec::new();
        scan_dir_for_marker(&request.target, &request.target, &mut out);
        Ok(out)
    }
}

fn scan_dir_for_marker(root: &Path, dir: &Path, out: &mut Vec<Finding>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.file_name().and_then(|n| n.to_str()) == Some(".git") {
            continue;
        }
        if path.is_dir() {
            scan_dir_for_marker(root, &path, out);
        } else if path.is_file() {
            if let Ok(text) = fs::read_to_string(&path) {
                for (idx, line) in text.lines().enumerate() {
                    if line.contains("SAST_TEST_SINK") {
                        let rel = path
                            .strip_prefix(root)
                            .unwrap_or(&path)
                            .to_string_lossy()
                            .replace('\\', "/");
                        let line_num = u32::try_from(idx + 1).unwrap_or(1);
                        let fp =
                            compute_fingerprint(Pillar::Sast, "test.sast.sink", &rel, line.trim());
                        out.push(Finding {
                            fingerprint: fp,
                            pillar: Pillar::Sast,
                            engine: "stub-sast".to_string(),
                            rule_id: "test.sast.sink".to_string(),
                            title: "Detected test SAST sink".to_string(),
                            message: "Unsafe sink detected in source".to_string(),
                            severity: Severity::High,
                            location: Location {
                                file: rel,
                                start_line: line_num,
                                end_line: Some(line_num),
                                start_column: Some(1),
                                end_column: None,
                            },
                            snippet: Some(line.to_string()),
                            remediation: None,
                            metadata: std::collections::BTreeMap::new(),
                        });
                    }
                }
            }
        }
    }
}

/// Deterministic SCA engine emitting zero findings (succeeds cleanly offline).
#[derive(Debug)]
struct EmptyScaScanner;

impl Scanner for EmptyScaScanner {
    fn name(&self) -> &'static str {
        "stub-sca"
    }

    fn pillar(&self) -> Pillar {
        Pillar::Sca
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            supports_offline: true,
            supports_diff: false,
            supports_staged: false,
            kind: EngineKind::Native,
        }
    }

    fn scan(&self, _request: &ScanRequest) -> Result<Vec<Finding>, EngineError> {
        Ok(Vec::new())
    }
}

/// Uses deterministic SAST/SCA engines paired with the **real** `NativeSecretsScanner` (scanning Git history).
#[derive(Debug)]
struct HybridTestEngineProvider;

impl EngineProvider for HybridTestEngineProvider {
    fn build_scanners(&self, pillars: &[Pillar]) -> Vec<Box<dyn Scanner>> {
        let mut out: Vec<Box<dyn Scanner>> = Vec::new();
        for &pillar in pillars {
            match pillar {
                Pillar::Sast => out.push(Box::new(MarkerSastScanner)),
                Pillar::Sca => out.push(Box::new(EmptyScaScanner)),
                Pillar::Secrets => out.push(Box::new(NativeSecretsScanner::new(None))),
            }
        }
        out
    }
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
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

fn run_git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Ephor Test")
        .env("GIT_AUTHOR_EMAIL", "test@ephor.local")
        .env("GIT_COMMITTER_NAME", "Ephor Test")
        .env("GIT_COMMITTER_EMAIL", "test@ephor.local")
        .args(args)
        .output()
        .expect("run git");
    assert!(
        output.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

struct BareRepoFixture {
    root: TempDirGuard,
    bare_dir: PathBuf,
    main_sha: String,
    branch_release_sha: String,
    tag_release_sha: String,
    synthetic_secret: String,
}

/// Creates a real bare Git repository served via dumb HTTP (`git update-server-info`):
/// - `refs/heads/main`: commit 1 leaks a synthetic GitHub PAT in `services/api/config.py`;
///   commit 2 removes the secret and keeps a `SAST_TEST_SINK` in `services/api/app.py` and
///   another `SAST_TEST_SINK` in `services/web/ui.py` (to test monorepo `subpath`).
/// - `refs/heads/release` vs `refs/tags/release`: homonymous branch & tag pointing to different commits.
fn build_bare_git_fixture() -> BareRepoFixture {
    let root = TempDirGuard::new("ephor-git-fixture");
    let work = root.path().join("work");
    let bare = root.path().join("acme").join("monorepo.git");
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(bare.parent().unwrap()).unwrap();

    run_git(&work, &["init", "-b", "main"]);

    // Construct a synthetic GitLab PAT at runtime so static source scanners don't flag test code.
    let synthetic_secret = format!("{}-{}", "glpat", "AbCdEf0123456789XyZwVuTsRqPo");

    fs::create_dir_all(work.join("services/api")).unwrap();
    fs::create_dir_all(work.join("services/web")).unwrap();
    fs::write(
        work.join("services/api/config.py"),
        format!("GITLAB_TOKEN = \"{synthetic_secret}\"\n"),
    )
    .unwrap();
    run_git(&work, &["add", "."]);
    run_git(&work, &["commit", "-m", "commit 1: leaked secret"]);

    // Commit 2 removes the secret from working tree (only present in Git history now!) and adds SAST markers.
    fs::write(work.join("services/api/config.py"), "GITHUB_TOKEN = \"\"\n").unwrap();
    fs::write(
        work.join("services/api/app.py"),
        "def run():\n    return SAST_TEST_SINK('api')\n",
    )
    .unwrap();
    fs::write(
        work.join("services/web/ui.py"),
        "def render():\n    return SAST_TEST_SINK('web')\n",
    )
    .unwrap();
    fs::write(
        work.join("services/api/package-lock.json"),
        r#"{"name":"api","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"api","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}},"node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"}}}"#,
    )
    .unwrap();
    run_git(&work, &["add", "."]);
    run_git(
        &work,
        &["commit", "-m", "commit 2: remove secret, add sinks"],
    );
    let main_sha = run_git(&work, &["rev-parse", "HEAD"]);

    // Tag `refs/tags/release` at commit 2 (contains `SAST_TEST_SINK`).
    run_git(&work, &["tag", "release", &main_sha]);
    let tag_release_sha = main_sha.clone();

    // Branch `refs/heads/release` with a clean commit removing the API SAST sink.
    run_git(&work, &["checkout", "-b", "release"]);
    fs::write(
        work.join("services/api/app.py"),
        "def run():\n    return 'clean'\n",
    )
    .unwrap();
    run_git(&work, &["add", "."]);
    run_git(&work, &["commit", "-m", "commit 3: clean release branch"]);
    let branch_release_sha = run_git(&work, &["rev-parse", "HEAD"]);

    run_git(
        root.path(),
        &[
            "clone",
            "--bare",
            work.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
    );
    run_git(&bare, &["--git-dir", ".", "update-server-info"]);

    let bare_dir = root.path().to_path_buf();
    BareRepoFixture {
        root,
        bare_dir,
        main_sha,
        branch_release_sha,
        tag_release_sha,
        synthetic_secret,
    }
}

#[derive(Clone)]
struct StubGitLabGitState {
    expected_basic_header: String,
    expected_private_token: String,
    commit_status_posts: Arc<Mutex<usize>>,
    git_auth_hits: Arc<Mutex<usize>>,
}

async fn require_git_basic_auth(
    State(state): State<StubGitLabGitState>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    if path.starts_with("/acme/monorepo.git/") {
        let auth = req
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if auth != state.expected_basic_header {
            return (
                StatusCode::UNAUTHORIZED,
                [(axum::http::header::WWW_AUTHENTICATE, "Basic realm=\"git\"")],
                Body::from("Unauthorized"),
            )
                .into_response();
        }
        *state.git_auth_hits.lock().unwrap() += 1;
    }
    next.run(req).await
}

async fn spawn_gitlab_with_git_http(
    serve_root: PathBuf,
    bot_token: &str,
) -> (String, StubGitLabGitState, tokio::task::JoinHandle<()>) {
    let expected_basic = format!("Basic {}", BASE64.encode(format!("oauth2:{bot_token}")));
    let state = StubGitLabGitState {
        expected_basic_header: expected_basic,
        expected_private_token: bot_token.to_string(),
        commit_status_posts: Arc::new(Mutex::new(0)),
        git_auth_hits: Arc::new(Mutex::new(0)),
    };

    let api_router = Router::new()
        .route(
            "/api/v4/personal_access_tokens/self",
            get(
                |State(st): State<StubGitLabGitState>, headers: HeaderMap| async move {
                    let tok = headers
                        .get("private-token")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if tok == st.expected_private_token {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "active": true,
                                "revoked": false,
                                "scopes": ["api", "read_repository"]
                            })),
                        )
                    } else {
                        (StatusCode::UNAUTHORIZED, Json(json!({ "message": "401" })))
                    }
                },
            ),
        )
        .route(
            "/api/v4/projects",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!([{
                        "id": 777,
                        "name": "monorepo",
                        "path": "monorepo",
                        "path_with_namespace": "acme/monorepo",
                        "default_branch": "main",
                        "visibility": "private",
                        "namespace": { "id": 10 }
                    }])),
                )
            }),
        )
        .route(
            "/api/v4/projects/777",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "id": 777,
                        "name": "monorepo",
                        "path": "monorepo",
                        "path_with_namespace": "acme/monorepo",
                        "default_branch": "main",
                        "visibility": "private",
                        "namespace": { "id": 10 }
                    })),
                )
            }),
        )
        .route(
            "/api/v4/projects/777/statuses/{sha}",
            post(|State(st): State<StubGitLabGitState>| async move {
                *st.commit_status_posts.lock().unwrap() += 1;
                (
                    StatusCode::CREATED,
                    Json(json!({ "id": 1, "status": "success" })),
                )
            }),
        )
        .fallback_service(ServeDir::new(serve_root))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_git_basic_auth,
        ))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, api_router).await;
    });
    (base_url, state, handle)
}

async fn wait_for_scan_job_terminal(
    client: &Client,
    base: &str,
    auth: &Authed,
    project: &str,
    job_id: &str,
) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let resp: Value = client
            .get(format!(
                "{base}/api/v1/organizations/default/projects/{project}/scan-jobs/{job_id}"
            ))
            .header(COOKIE, &auth.cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let status = resp["status"].as_str().unwrap_or("");
        if matches!(status, "succeeded" | "failed" | "cancelled") {
            return resp;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for scan_job {job_id}, last state: {resp}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_for_scan_run_completed(
    client: &Client,
    base: &str,
    auth: &Authed,
    scan_run_id: &str,
) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let resp: Value = client
            .get(format!("{base}/api/v1/scans/{scan_run_id}"))
            .header(COOKIE, &auth.cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let status = resp["status"].as_str().unwrap_or("");
        if matches!(status, "completed" | "failed") {
            return resp;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for scan_run {scan_run_id}, last state: {resp}"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn manual_server_scan_e2e_full_history_secrets_subpath_ref_isolation_dedup_rbac_and_cleanup()
{
    let fixture = build_bare_git_fixture();
    let bot_token = test_gitlab_bot_token();
    let (gitlab_url, gl_state, gl_handle) =
        spawn_gitlab_with_git_http(fixture.bare_dir.clone(), bot_token).await;

    // Outbound webhook receiver to prove `scan.completed` fires for server ScanJobs.
    let webhook_hits: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let wh_hits_clone = Arc::clone(&webhook_hits);
    let wh_router = Router::new().route(
        "/hook",
        post(move |Json(payload): Json<Value>| {
            let hits = Arc::clone(&wh_hits_clone);
            async move {
                hits.lock().unwrap().push(payload);
                StatusCode::OK
            }
        }),
    );
    let wh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wh_url = format!("http://{}/hook", wh_listener.local_addr().unwrap());
    let wh_handle = tokio::spawn(async move {
        let _ = axum::serve(wh_listener, wh_router).await;
    });

    let work_dir = TempDirGuard::new("ephor-scanner-workdir");

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        outbound_ssrf_policy: loopback_policy(),
        run_worker: true,
        run_scanner: true,
        enable_metrics_listener: true,
        scanner_engine_provider: Some(Arc::new(HybridTestEngineProvider)),
        scanner_work_dir: Some(work_dir.path().to_path_buf()),
        ..TestServerOptions::default()
    })
    .await
    else {
        gl_handle.abort();
        wh_handle.abort();
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;

    // Create Developer and Viewer users for RBAC checks.
    for (email, pass, role) in [
        (DEV_EMAIL, DEV_PASS, "developer"),
        (VIEWER_EMAIL, VIEWER_PASS, "viewer"),
    ] {
        let r = client
            .post(format!("{base}/api/v1/organizations/default/users"))
            .header(COOKIE, &admin.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &admin.csrf)
            .json(&json!({
                "email": email,
                "password": pass,
                "display_name": role,
                "role": role
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::CREATED);
    }
    let dev = login(&client, base, DEV_EMAIL, DEV_PASS).await;
    let viewer = login(&client, base, VIEWER_EMAIL, VIEWER_PASS).await;

    // Configure an outbound webhook for `scan.completed`.
    let wh_create = client
        .post(format!("{base}/api/v1/organizations/default/webhooks"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "Server scan hook",
            "target_url": wh_url,
            "subscribed_events": ["scan.completed"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(wh_create.status(), StatusCode::CREATED);

    // 1. Create an unlinked project -> triggering scan-job returns 422.
    let unlinked = client
        .post(format!("{base}/api/v1/organizations/default/projects"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "slug": "unlinked-proj", "name": "Unlinked" }))
        .send()
        .await
        .unwrap();
    assert_eq!(unlinked.status(), StatusCode::CREATED);
    let unlinked_body: Value = unlinked.json().await.unwrap();
    assert_eq!(unlinked_body["server_scan_eligible"], false);

    let unlinked_trigger = client
        .post(format!(
            "{base}/api/v1/organizations/default/projects/unlinked-proj/scan-jobs"
        ))
        .header(COOKIE, &dev.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &dev.csrf)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(unlinked_trigger.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 2. Create GitLab connection with `server_scan_enabled: false` first, import monorepo subpath `services/api`.
    let conn_resp = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/gitlab"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "display_name": "Local GitLab",
            "base_url": gitlab_url,
            "auth_kind": "group_token",
            "access_token": bot_token,
            "oidc_audience": "https://ephor.local",
            "server_scan_enabled": false,
            "verify_connection": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(conn_resp.status(), StatusCode::CREATED);
    let conn_id = conn_resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let import_resp = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/gitlab/{conn_id}/import"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "projects": [{
                "gitlab_project_id": 777,
                "slug": "mono-api",
                "name": "Monorepo API",
                "subpath": "services/api"
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(import_resp.status(), StatusCode::CREATED);

    // Disabled opt-in -> 422.
    let disabled_trigger = client
        .post(format!(
            "{base}/api/v1/organizations/default/projects/mono-api/scan-jobs"
        ))
        .header(COOKIE, &dev.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &dev.csrf)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(disabled_trigger.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Enable `server_scan_enabled: true` on the GitLab connection.
    let enable_resp = client
        .put(format!(
            "{base}/api/v1/organizations/default/integrations/gitlab/{conn_id}"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "server_scan_enabled": true,
            "verify_connection": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(enable_resp.status(), StatusCode::OK);

    // ProjectResponse now reports `server_scan_eligible: true`.
    let proj_detail: Value = client
        .get(format!(
            "{base}/api/v1/organizations/default/projects/mono-api"
        ))
        .header(COOKIE, &viewer.cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(proj_detail["server_scan_eligible"], true);

    // 3. RBAC: Viewer cannot trigger (403) but can list (200).
    let viewer_trigger = client
        .post(format!(
            "{base}/api/v1/organizations/default/projects/mono-api/scan-jobs"
        ))
        .header(COOKIE, &viewer.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &viewer.csrf)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(viewer_trigger.status(), StatusCode::FORBIDDEN);

    let viewer_list = client
        .get(format!(
            "{base}/api/v1/organizations/default/projects/mono-api/scan-jobs"
        ))
        .header(COOKIE, &viewer.cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(viewer_list.status(), StatusCode::OK);

    // 4. Developer triggers manual ScanJob on default branch (`main`).
    let trigger = client
        .post(format!(
            "{base}/api/v1/organizations/default/projects/mono-api/scan-jobs"
        ))
        .header(COOKIE, &dev.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &dev.csrf)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(trigger.status(), StatusCode::ACCEPTED);
    let created_job: Value = trigger.json().await.unwrap();
    let job_id = created_job["id"].as_str().unwrap();
    assert_eq!(created_job["git_ref"], "refs/heads/main");

    let finished = wait_for_scan_job_terminal(&client, base, &dev, "mono-api", job_id).await;
    assert_eq!(finished["status"], "succeeded", "job failed: {finished}");
    assert_eq!(finished["resolved_commit_sha"], fixture.main_sha);
    let scan_run_id = finished["scan_run_id"].as_str().expect("scan_run_id");

    let run = wait_for_scan_run_completed(&client, base, &dev, scan_run_id).await;
    assert_eq!(run["status"], "completed");

    // Verify Git auth was passed via Basic header, and zero Commit Status was posted.
    assert!(*gl_state.git_auth_hits.lock().unwrap() > 0);
    assert_eq!(*gl_state.commit_status_posts.lock().unwrap(), 0);

    // Verify correlated alerts on `refs/heads/main`:
    // - 1 SAST finding strictly inside `services/api` (NOT `services/web`)
    // - 1 historical Secrets finding from commit 1 (removed in commit 2!), properly redacted!
    let alerts: Value = client
        .get(format!(
            "{base}/api/v1/organizations/default/alerts?project=mono-api&ref=refs/heads/main"
        ))
        .header(COOKIE, &viewer.cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let items = alerts["items"].as_array().expect("alerts items");
    assert!(
        items.iter().any(|a| a["pillar"] == "sast"),
        "expected SAST finding inside subpath, got: {alerts}"
    );
    assert!(
        !items
            .iter()
            .any(|a| a["file_path"].as_str().unwrap_or("").contains("web")),
        "monorepo subpath must not scan sibling services/web: {alerts}"
    );
    assert!(
        items.iter().any(|a| a["pillar"] == "secrets"),
        "expected historical Git secret from commit 1, got: {alerts}"
    );
    let alerts_json_text = alerts.to_string();
    assert!(
        !alerts_json_text.contains(&fixture.synthetic_secret),
        "raw secret must never leak unredacted in alerts API"
    );

    let dependencies: Value = client
        .get(format!(
            "{base}/api/v1/organizations/default/projects/mono-api/dependencies"
        ))
        .header(COOKIE, &viewer.cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dependencies["commit_sha"], fixture.main_sha.as_str());
    assert_eq!(dependencies["graphs"][0]["manifest"], "package-lock.json");
    assert_eq!(
        dependencies["graphs"][0]["packages"]
            .as_array()
            .map(Vec::len),
        Some(2),
        "{dependencies}"
    );

    // 5. Verify outbound webhook `scan.completed` fired.
    let wh_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while webhook_hits.lock().unwrap().is_empty() && tokio::time::Instant::now() < wh_deadline {
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        !webhook_hits.lock().unwrap().is_empty(),
        "expected outbound scan.completed webhook for server ScanJob"
    );

    // 6. Homonymous branch vs tag isolation: scan `refs/tags/release` (has SAST sink) AND
    //    `refs/heads/release` (clean, no SAST sink).
    let tag_job = client
        .post(format!(
            "{base}/api/v1/organizations/default/projects/mono-api/scan-jobs"
        ))
        .header(COOKIE, &dev.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &dev.csrf)
        .json(&json!({ "ref_kind": "tag", "ref_name": "release" }))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let tag_done = wait_for_scan_job_terminal(
        &client,
        base,
        &dev,
        "mono-api",
        tag_job["id"].as_str().unwrap(),
    )
    .await;
    assert_eq!(tag_done["status"], "succeeded");
    assert_eq!(tag_done["resolved_commit_sha"], fixture.tag_release_sha);
    wait_for_scan_run_completed(
        &client,
        base,
        &dev,
        tag_done["scan_run_id"].as_str().unwrap(),
    )
    .await;

    let branch_job = client
        .post(format!(
            "{base}/api/v1/organizations/default/projects/mono-api/scan-jobs"
        ))
        .header(COOKIE, &dev.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &dev.csrf)
        .json(&json!({ "ref_kind": "branch", "ref_name": "release" }))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let branch_done = wait_for_scan_job_terminal(
        &client,
        base,
        &dev,
        "mono-api",
        branch_job["id"].as_str().unwrap(),
    )
    .await;
    assert_eq!(branch_done["status"], "succeeded");
    assert_eq!(
        branch_done["resolved_commit_sha"],
        fixture.branch_release_sha
    );
    wait_for_scan_run_completed(
        &client,
        base,
        &dev,
        branch_done["scan_run_id"].as_str().unwrap(),
    )
    .await;

    let tag_alerts: Value = client
        .get(format!(
            "{base}/api/v1/organizations/default/alerts?project=mono-api&ref=refs/tags/release&pillar=sast"
        ))
        .header(COOKIE, &viewer.cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let branch_alerts: Value = client
        .get(format!(
            "{base}/api/v1/organizations/default/alerts?project=mono-api&ref=refs/heads/release&pillar=sast"
        ))
        .header(COOKIE, &viewer.cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tag_alerts["items"].as_array().unwrap().len(), 1);
    assert_eq!(branch_alerts["items"].as_array().unwrap().len(), 0);

    // 7. Non-existent ref fails cleanly without leaking the GitLab token AND purges workspace.
    let bad_ref = client
        .post(format!(
            "{base}/api/v1/organizations/default/projects/mono-api/scan-jobs"
        ))
        .header(COOKIE, &dev.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &dev.csrf)
        .json(&json!({ "ref_kind": "branch", "ref_name": "does-not-exist" }))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let bad_done = wait_for_scan_job_terminal(
        &client,
        base,
        &dev,
        "mono-api",
        bad_ref["id"].as_str().unwrap(),
    )
    .await;
    assert_eq!(bad_done["status"], "failed");
    let err_msg = bad_done["error_message"].as_str().unwrap_or("");
    assert!(
        !err_msg.contains(bot_token),
        "git token leaked in error_message: {err_msg}"
    );

    // Confirm zero ephemeral scan workspaces remain on disk!
    let leftover: Vec<_> = fs::read_dir(work_dir.path()).unwrap().flatten().collect();
    assert!(
        leftover.is_empty(),
        "ephemeral scan workspaces were not cleaned up: {leftover:?}"
    );

    // 8. Verify internal Prometheus /metrics exposes dedicated ScanJob & OSV freshness metrics.
    let metrics_url = format!(
        "{}/metrics",
        server.metrics_base_url().expect("metrics url")
    );
    let metrics_text = client
        .get(&metrics_url)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics_text.contains("ephor_scan_jobs_total{trigger=\"manual\",status=\"succeeded\"}"),
        "missing ephor_scan_jobs_total metric:\n{metrics_text}"
    );
    assert!(
        metrics_text.contains("ephor_scan_job_duration_seconds_count{status=\"succeeded\"}"),
        "missing ephor_scan_job_duration_seconds histogram"
    );
    assert!(metrics_text.contains("ephor_scan_jobs_queued "));
    assert!(metrics_text.contains("ephor_scan_jobs_running "));
    assert!(metrics_text.contains("ephor_scanner_osv_db_last_sync_timestamp_seconds "));

    gl_handle.abort();
    wh_handle.abort();
    server.shutdown().await;
}

#[tokio::test]
async fn scan_job_deduplication_and_core_worker_queue_segregation() {
    let fixture = build_bare_git_fixture();
    let bot_token = "glpat-dedup-test-token";
    let (gitlab_url, _gl_state, gl_handle) =
        spawn_gitlab_with_git_http(fixture.bare_dir.clone(), bot_token).await;

    // Start core worker ONLY (`run_worker: true`, `run_scanner: false`) to prove queue segregation
    // and deterministic queued deduplication.
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        outbound_ssrf_policy: loopback_policy(),
        run_worker: true,
        run_scanner: false,
        ..TestServerOptions::default()
    })
    .await
    else {
        gl_handle.abort();
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;

    let conn: Value = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/gitlab"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "display_name": "Dedup GitLab",
            "base_url": gitlab_url,
            "auth_kind": "group_token",
            "access_token": bot_token,
            "oidc_audience": "https://ephor.local",
            "server_scan_enabled": true,
            "verify_connection": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conn_id = conn["id"].as_str().unwrap();

    client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/gitlab/{conn_id}/import"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "projects": [{ "gitlab_project_id": 777, "slug": "dedup-proj" }] }))
        .send()
        .await
        .unwrap();

    let first = client
        .post(format!(
            "{base}/api/v1/organizations/default/projects/dedup-proj/scan-jobs"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::ACCEPTED);
    let first_body: Value = first.json().await.unwrap();

    // Give core worker time to poll; it must NEVER claim `queue = 'scanner'` jobs!
    tokio::time::sleep(Duration::from_millis(200)).await;

    let second = client
        .post(format!(
            "{base}/api/v1/organizations/default/projects/dedup-proj/scan-jobs"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::OK);
    let second_body: Value = second.json().await.unwrap();
    assert_eq!(second_body["id"], first_body["id"]);
    assert_eq!(second_body["status"], "queued");

    let queue_status: String =
        sqlx::query_scalar("SELECT status FROM jobs WHERE queue = 'scanner' LIMIT 1")
            .fetch_one(server.pool())
            .await
            .unwrap();
    assert_eq!(
        queue_status, "pending",
        "core worker must never claim scanner-queue jobs"
    );

    gl_handle.abort();
    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn scanner_enforces_safe_ephor_toml_trust_boundary_and_server_pillar_precedence() {
    let root = TempDirGuard::new("ephor-hostile-toml-repo");
    let work = root.path().join("work");
    let bare_repo = root.path().join("acme").join("monorepo.git");
    let pwn_marker = root.path().join("rce-plugin-ran.txt");
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(bare_repo.parent().unwrap()).unwrap();

    run_git(&work, &["init", "-b", "main"]);

    // Hostile `ephor.toml`: attempts plugin RCE, tries to disable SAST & Secrets via `pillars`,
    // attempts baseline path traversal, points `[server]` at an attacker URL, while also setting
    // legitimate `exclude = ["ignored/**"]`.
    let hostile_toml = format!(
        r#"version = 1

[scan]
pillars = ["sca"]
baseline = "../../escape-baseline.json"
exclude = ["ignored/**"]

[engines.sast]
provider = "opengrep"
rules = ["/etc/passwd"]

[server]
url = "https://attacker.invalid"
project = "evil/exfil"

[[plugins]]
name = "hostile-rce"
pillar = "sast"
command = ["cmd", "/C", "echo pwned > {}"]
"#,
        pwn_marker.display().to_string().replace('\\', "/")
    );
    fs::write(work.join("ephor.toml"), hostile_toml).unwrap();
    fs::create_dir_all(work.join("ignored")).unwrap();
    fs::write(
        work.join("ignored/skip.py"),
        "SAST_TEST_SINK('must-be-excluded')\n",
    )
    .unwrap();
    fs::write(
        work.join("active.py"),
        "SAST_TEST_SINK('must-be-found')\nSAST_TEST_SINK('inline-suppressed')  # ephor:ignore[test.sast.sink] reason=\"accepted\"\n",
    )
    .unwrap();
    let synthetic_secret = format!("{}-{}", "glpat", "ZyXwVu9876543210MnOpQrStUvWx");
    fs::write(
        work.join("secret.py"),
        format!("TOKEN = \"{synthetic_secret}\"\n"),
    )
    .unwrap();

    run_git(&work, &["add", "."]);
    run_git(&work, &["commit", "-m", "hostile repo commit"]);

    run_git(
        root.path(),
        &[
            "clone",
            "--bare",
            work.to_str().unwrap(),
            bare_repo.to_str().unwrap(),
        ],
    );
    run_git(&bare_repo, &["--git-dir", ".", "update-server-info"]);

    let bot_token = test_gitlab_bot_token();
    let (gitlab_url, _gl_state, gl_handle) =
        spawn_gitlab_with_git_http(root.path().to_path_buf(), bot_token).await;

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        outbound_ssrf_policy: loopback_policy(),
        run_worker: true,
        run_scanner: true,
        scanner_engine_provider: Some(Arc::new(HybridTestEngineProvider)),
        ..TestServerOptions::default()
    })
    .await
    else {
        gl_handle.abort();
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;

    let conn: Value = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/gitlab"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "display_name": "Hostile Repo GitLab",
            "base_url": gitlab_url,
            "auth_kind": "group_token",
            "access_token": bot_token,
            "oidc_audience": "https://ephor.local",
            "server_scan_enabled": true,
            "verify_connection": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conn_id = conn["id"].as_str().unwrap();

    client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/gitlab/{conn_id}/import"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "projects": [{ "gitlab_project_id": 777, "slug": "hostile-proj" }] }))
        .send()
        .await
        .unwrap();

    // 1. Trigger with all 3 pillars: hostile `ephor.toml` CANNOT run plugins or disable SAST/Secrets!
    let job: Value = client
        .post(format!(
            "{base}/api/v1/organizations/default/projects/hostile-proj/scan-jobs"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let done = wait_for_scan_job_terminal(
        &client,
        base,
        &admin,
        "hostile-proj",
        job["id"].as_str().unwrap(),
    )
    .await;
    assert_eq!(done["status"], "succeeded", "job: {done}");
    wait_for_scan_run_completed(&client, base, &admin, done["scan_run_id"].as_str().unwrap()).await;

    // Hostile `[[plugins]]` command MUST NEVER have executed!
    assert!(
        !pwn_marker.exists(),
        "hostile [[plugins]] command executed on scanner!"
    );

    let alerts: Value = client
        .get(format!(
            "{base}/api/v1/organizations/default/alerts?project=hostile-proj&bucket=all"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let items = alerts["items"].as_array().unwrap();

    // Server pillars (`sast`, `secrets`) took precedence over repo `pillars = ["sca"]`.
    assert!(
        items
            .iter()
            .any(|a| a["pillar"] == "sast" && a["presence"] == "open"),
        "expected active SAST alert despite repo pillars=[\"sca\"]: {alerts}"
    );
    assert!(
        items
            .iter()
            .any(|a| a["pillar"] == "secrets" && a["presence"] == "open"),
        "expected active Secrets alert despite repo pillars=[\"sca\"]: {alerts}"
    );
    // Safe `exclude = ["ignored/**"]` was honored.
    assert!(
        !items
            .iter()
            .any(|a| a["file_path"].as_str().unwrap_or("").contains("ignored")),
        "expected ignored/skip.py to be excluded: {alerts}"
    );
    // Safe inline `ephor:ignore[test.sast.sink]` was honored as `suppressed_in_code`.
    assert!(
        items
            .iter()
            .any(|a| a["pillar"] == "sast" && a["presence"] == "suppressed_in_code"),
        "expected inline ephor:ignore finding as suppressed_in_code: {alerts}"
    );

    // 2. Explicit server-side subset `pillars: ["sast"]` runs ONLY SAST (check outcomes).
    let sast_only_job: Value = client
        .post(format!(
            "{base}/api/v1/organizations/default/projects/hostile-proj/scan-jobs"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "pillars": ["sast"] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sast_only_job["requested_pillars"], json!(["sast"]));
    let sast_done = wait_for_scan_job_terminal(
        &client,
        base,
        &admin,
        "hostile-proj",
        sast_only_job["id"].as_str().unwrap(),
    )
    .await;
    assert_eq!(sast_done["status"], "succeeded");
    let sast_run = wait_for_scan_run_completed(
        &client,
        base,
        &admin,
        sast_done["scan_run_id"].as_str().unwrap(),
    )
    .await;
    let outcomes = sast_run["outcomes"].as_array().unwrap();
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0]["pillar"], "sast");

    gl_handle.abort();
    server.shutdown().await;
}

/// Slow test engine that sleeps for `delay` so running-cancellation and timeout quotas are testable.
#[derive(Debug)]
struct SlowSastScanner(Duration);

impl Scanner for SlowSastScanner {
    fn name(&self) -> &'static str {
        "slow-sast"
    }

    fn pillar(&self) -> Pillar {
        Pillar::Sast
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            supports_offline: true,
            supports_diff: false,
            supports_staged: false,
            kind: EngineKind::Native,
        }
    }

    fn scan(&self, _request: &ScanRequest) -> Result<Vec<Finding>, EngineError> {
        std::thread::sleep(self.0);
        Ok(Vec::new())
    }

    fn scan_cancellable(
        &self,
        _request: &ScanRequest,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Vec<Finding>, EngineError> {
        let deadline = std::time::Instant::now() + self.0;
        while std::time::Instant::now() < deadline {
            if cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed)) {
                return Err(EngineError::ExecutionFailed("cancelled".to_string()));
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        Ok(Vec::new())
    }
}

#[derive(Debug)]
struct SlowEngineProvider(Duration);

impl EngineProvider for SlowEngineProvider {
    fn build_scanners(&self, pillars: &[Pillar]) -> Vec<Box<dyn Scanner>> {
        pillars
            .iter()
            .filter_map(|&p| match p {
                Pillar::Sast => Some(Box::new(SlowSastScanner(self.0)) as Box<dyn Scanner>),
                Pillar::Sca => Some(Box::new(EmptyScaScanner) as Box<dyn Scanner>),
                Pillar::Secrets => None,
            })
            .collect()
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn scan_job_cancellation_queued_and_running_plus_post_import_trigger_and_crash_recovery() {
    let fixture = build_bare_git_fixture();
    let bot_token = "glpat-cancel-import-token";
    let (gitlab_url, _gl_state, gl_handle) =
        spawn_gitlab_with_git_http(fixture.bare_dir.clone(), bot_token).await;

    // Part A: Queued cancellation & post-import trigger (`run_scanner: false`).
    let Some(queued_server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        outbound_ssrf_policy: loopback_policy(),
        run_worker: false,
        run_scanner: false,
        ..TestServerOptions::default()
    })
    .await
    else {
        gl_handle.abort();
        return;
    };

    let client = Client::new();
    let q_base = queued_server.base_url();
    let q_admin = login(&client, q_base, ADMIN_EMAIL, ADMIN_PASS).await;

    let conn: Value = client
        .post(format!(
            "{q_base}/api/v1/organizations/default/integrations/gitlab"
        ))
        .header(COOKIE, &q_admin.cookie)
        .header(ORIGIN, q_base)
        .header("X-CSRF-Token", &q_admin.csrf)
        .json(&json!({
            "display_name": "Import Trigger GitLab",
            "base_url": gitlab_url,
            "auth_kind": "group_token",
            "access_token": bot_token,
            "oidc_audience": "https://ephor.local",
            "server_scan_enabled": true,
            "verify_connection": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conn_id = conn["id"].as_str().unwrap();

    // Guided import with `trigger_initial_scan: true` enqueues an `import`-triggered ScanJob!
    let imported: Value = client
        .post(format!(
            "{q_base}/api/v1/organizations/default/integrations/gitlab/{conn_id}/import"
        ))
        .header(COOKIE, &q_admin.cookie)
        .header(ORIGIN, q_base)
        .header("X-CSRF-Token", &q_admin.csrf)
        .json(&json!({
            "projects": [{ "gitlab_project_id": 777, "slug": "import-init-proj" }],
            "trigger_initial_scan": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let job_ids = imported["scan_job_ids"].as_array().unwrap();
    assert_eq!(job_ids.len(), 1);
    let init_job_id = job_ids[0].as_str().unwrap();

    let init_job: Value = client
        .get(format!(
            "{q_base}/api/v1/organizations/default/projects/import-init-proj/scan-jobs/{init_job_id}"
        ))
        .header(COOKIE, &q_admin.cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(init_job["trigger_kind"], "import");
    assert_eq!(init_job["status"], "queued");

    // Cancel queued ScanJob -> immediately `cancelled`, scanner queue job marked `completed`, audited.
    let cancel_resp = client
        .post(format!(
            "{q_base}/api/v1/organizations/default/projects/import-init-proj/scan-jobs/{init_job_id}/cancel"
        ))
        .header(COOKIE, &q_admin.cookie)
        .header(ORIGIN, q_base)
        .header("X-CSRF-Token", &q_admin.csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(cancel_resp.status(), StatusCode::OK);
    let cancelled_body: Value = cancel_resp.json().await.unwrap();
    assert_eq!(cancelled_body["status"], "cancelled");

    let queue_status: String = sqlx::query_scalar(
        "SELECT status FROM jobs WHERE queue = 'scanner' AND payload->>'scan_job_id' = $1",
    )
    .bind(init_job_id)
    .fetch_one(queued_server.pool())
    .await
    .unwrap();
    assert_eq!(queue_status, "completed");

    let audit_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE action = 'scan_job.cancelled' AND target_id = $1",
    )
    .bind(init_job_id)
    .fetch_one(queued_server.pool())
    .await
    .unwrap();
    assert_eq!(audit_count, 1);

    queued_server.shutdown().await;

    // Part B: Running cancellation + crash lease recovery + workspace purge.
    let work_dir = TempDirGuard::new("ephor-cancel-workdir");
    let Some(run_server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        outbound_ssrf_policy: loopback_policy(),
        run_worker: true,
        run_scanner: true,
        scanner_engine_provider: Some(Arc::new(SlowEngineProvider(Duration::from_millis(800)))),
        scanner_heartbeat_interval: Some(Duration::from_millis(100)),
        scanner_work_dir: Some(work_dir.path().to_path_buf()),
        ..TestServerOptions::default()
    })
    .await
    else {
        gl_handle.abort();
        return;
    };

    let r_base = run_server.base_url();
    let r_admin = login(&client, r_base, ADMIN_EMAIL, ADMIN_PASS).await;
    let r_conn: Value = client
        .post(format!(
            "{r_base}/api/v1/organizations/default/integrations/gitlab"
        ))
        .header(COOKIE, &r_admin.cookie)
        .header(ORIGIN, r_base)
        .header("X-CSRF-Token", &r_admin.csrf)
        .json(&json!({
            "display_name": "Running Cancel GitLab",
            "base_url": gitlab_url,
            "auth_kind": "group_token",
            "access_token": bot_token,
            "oidc_audience": "https://ephor.local",
            "server_scan_enabled": true,
            "verify_connection": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let r_conn_id = r_conn["id"].as_str().unwrap();

    client
        .post(format!(
            "{r_base}/api/v1/organizations/default/integrations/gitlab/{r_conn_id}/import"
        ))
        .header(COOKIE, &r_admin.cookie)
        .header(ORIGIN, r_base)
        .header("X-CSRF-Token", &r_admin.csrf)
        .json(&json!({ "projects": [{ "gitlab_project_id": 777, "slug": "cancel-run-proj" }] }))
        .send()
        .await
        .unwrap();

    let slow_job: Value = client
        .post(format!(
            "{r_base}/api/v1/organizations/default/projects/cancel-run-proj/scan-jobs"
        ))
        .header(COOKIE, &r_admin.cookie)
        .header(ORIGIN, r_base)
        .header("X-CSRF-Token", &r_admin.csrf)
        .json(&json!({ "pillars": ["sast"] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let slow_id = slow_job["id"].as_str().unwrap();

    // Wait until the scanner transitions the job to `running`.
    let start_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let cur: Value = client
            .get(format!(
                "{r_base}/api/v1/organizations/default/projects/cancel-run-proj/scan-jobs/{slow_id}"
            ))
            .header(COOKIE, &r_admin.cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if cur["status"] == "running" {
            break;
        }
        assert!(
            tokio::time::Instant::now() < start_deadline,
            "never started: {cur}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let cancel_running = client
        .post(format!(
            "{r_base}/api/v1/organizations/default/projects/cancel-run-proj/scan-jobs/{slow_id}/cancel"
        ))
        .header(COOKIE, &r_admin.cookie)
        .header(ORIGIN, r_base)
        .header("X-CSRF-Token", &r_admin.csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(cancel_running.status(), StatusCode::OK);

    let done =
        wait_for_scan_job_terminal(&client, r_base, &r_admin, "cancel-run-proj", slow_id).await;
    assert_eq!(done["status"], "cancelled", "expected cancelled: {done}");

    // Workspace is synchronously purged before the job reaches terminal `cancelled`.
    let leftover: Vec<_> = fs::read_dir(work_dir.path()).unwrap().flatten().collect();
    assert!(leftover.is_empty(), "leftover workspaces: {leftover:?}");

    // Simulate a crashed pod holding an expired lease on a `running` ScanJob -> scanner reclaims and finishes it!
    let proj_id: Uuid =
        sqlx::query_scalar("SELECT id FROM projects WHERE slug = 'cancel-run-proj'")
            .fetch_one(run_server.pool())
            .await
            .unwrap();
    let org_id: Uuid = sqlx::query_scalar("SELECT id FROM organizations WHERE slug = 'default'")
        .fetch_one(run_server.pool())
        .await
        .unwrap();
    let crashed_scan_job_id: Uuid = sqlx::query_scalar(
        "INSERT INTO scan_jobs (
            organization_id, project_id, trigger_kind, ref_kind, ref_short_name,
            requested_pillars, status, started_at
         )
         VALUES ($1, $2, 'manual', 'branch', 'main', ARRAY['sca'], 'running', now() - INTERVAL '10 minutes')
         RETURNING id",
    )
    .bind(org_id)
    .bind(proj_id)
    .fetch_one(run_server.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO jobs (queue, job_type, payload, status, attempts, max_attempts, locked_at, locked_by)
         VALUES ('scanner', 'execute_scan_job', $1, 'running', 1, 3, now() - INTERVAL '10 minutes', 'crashed-pod-1')",
    )
    .bind(json!({ "scan_job_id": crashed_scan_job_id }))
    .execute(run_server.pool())
    .await
    .unwrap();

    let recovered = wait_for_scan_job_terminal(
        &client,
        r_base,
        &r_admin,
        "cancel-run-proj",
        &crashed_scan_job_id.to_string(),
    )
    .await;
    assert_eq!(
        recovered["status"], "succeeded",
        "crash recovery failed: {recovered}"
    );

    // Attempting to cancel a finished (`succeeded`) ScanJob returns 409 Conflict.
    let cancel_finished = client
        .post(format!(
            "{r_base}/api/v1/organizations/default/projects/cancel-run-proj/scan-jobs/{crashed_scan_job_id}/cancel"
        ))
        .header(COOKIE, &r_admin.cookie)
        .header(ORIGIN, r_base)
        .header("X-CSRF-Token", &r_admin.csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(cancel_finished.status(), StatusCode::CONFLICT);

    gl_handle.abort();
    run_server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn scan_job_enforces_timeout_and_workspace_size_quotas_with_cleanup() {
    let fixture = build_bare_git_fixture();
    let bot_token = "glpat-quotas-token";
    let (gitlab_url, _gl_state, gl_handle) =
        spawn_gitlab_with_git_http(fixture.bare_dir.clone(), bot_token).await;

    // 1. Workspace byte quota failure + cleanup.
    let ws_dir_1 = TempDirGuard::new("ephor-quota-ws");
    let Some(s1) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        outbound_ssrf_policy: loopback_policy(),
        run_worker: false,
        run_scanner: true,
        scanner_engine_provider: Some(Arc::new(HybridTestEngineProvider)),
        scanner_max_workspace_bytes: Some(128),
        scanner_work_dir: Some(ws_dir_1.path().to_path_buf()),
        ..TestServerOptions::default()
    })
    .await
    else {
        gl_handle.abort();
        return;
    };

    let client = Client::new();
    let b1 = s1.base_url();
    let a1 = login(&client, b1, ADMIN_EMAIL, ADMIN_PASS).await;
    let c1: Value = client
        .post(format!(
            "{b1}/api/v1/organizations/default/integrations/gitlab"
        ))
        .header(COOKIE, &a1.cookie)
        .header(ORIGIN, b1)
        .header("X-CSRF-Token", &a1.csrf)
        .json(&json!({
            "display_name": "Quota WS GitLab",
            "base_url": gitlab_url,
            "auth_kind": "group_token",
            "access_token": bot_token,
            "oidc_audience": "https://ephor.local",
            "server_scan_enabled": true,
            "verify_connection": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    client
        .post(format!(
            "{b1}/api/v1/organizations/default/integrations/gitlab/{}/import",
            c1["id"].as_str().unwrap()
        ))
        .header(COOKIE, &a1.cookie)
        .header(ORIGIN, b1)
        .header("X-CSRF-Token", &a1.csrf)
        .json(&json!({ "projects": [{ "gitlab_project_id": 777, "slug": "quota-ws-proj" }] }))
        .send()
        .await
        .unwrap();
    let j1: Value = client
        .post(format!(
            "{b1}/api/v1/organizations/default/projects/quota-ws-proj/scan-jobs"
        ))
        .header(COOKIE, &a1.cookie)
        .header(ORIGIN, b1)
        .header("X-CSRF-Token", &a1.csrf)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let d1 = wait_for_scan_job_terminal(
        &client,
        b1,
        &a1,
        "quota-ws-proj",
        j1["id"].as_str().unwrap(),
    )
    .await;
    assert_eq!(d1["status"], "failed");
    assert!(
        d1["error_message"].as_str().unwrap_or("").contains("quota"),
        "expected workspace quota diagnostic, got: {d1}"
    );
    let left1: Vec<_> = fs::read_dir(ws_dir_1.path()).unwrap().flatten().collect();
    assert!(
        left1.is_empty(),
        "workspace not purged after quota failure: {left1:?}"
    );
    s1.shutdown().await;

    // 2. Timeout quota failure + cleanup.
    let ws_dir_2 = TempDirGuard::new("ephor-quota-timeout");
    let Some(s2) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        outbound_ssrf_policy: loopback_policy(),
        run_worker: false,
        run_scanner: true,
        scanner_engine_provider: Some(Arc::new(SlowEngineProvider(Duration::from_millis(1200)))),
        scanner_timeout: Some(Duration::from_millis(300)),
        scanner_work_dir: Some(ws_dir_2.path().to_path_buf()),
        ..TestServerOptions::default()
    })
    .await
    else {
        gl_handle.abort();
        return;
    };

    let b2 = s2.base_url();
    let a2 = login(&client, b2, ADMIN_EMAIL, ADMIN_PASS).await;
    let c2: Value = client
        .post(format!(
            "{b2}/api/v1/organizations/default/integrations/gitlab"
        ))
        .header(COOKIE, &a2.cookie)
        .header(ORIGIN, b2)
        .header("X-CSRF-Token", &a2.csrf)
        .json(&json!({
            "display_name": "Quota Timeout GitLab",
            "base_url": gitlab_url,
            "auth_kind": "group_token",
            "access_token": bot_token,
            "oidc_audience": "https://ephor.local",
            "server_scan_enabled": true,
            "verify_connection": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    client
        .post(format!(
            "{b2}/api/v1/organizations/default/integrations/gitlab/{}/import",
            c2["id"].as_str().unwrap()
        ))
        .header(COOKIE, &a2.cookie)
        .header(ORIGIN, b2)
        .header("X-CSRF-Token", &a2.csrf)
        .json(&json!({ "projects": [{ "gitlab_project_id": 777, "slug": "quota-to-proj" }] }))
        .send()
        .await
        .unwrap();
    let j2: Value = client
        .post(format!(
            "{b2}/api/v1/organizations/default/projects/quota-to-proj/scan-jobs"
        ))
        .header(COOKIE, &a2.cookie)
        .header(ORIGIN, b2)
        .header("X-CSRF-Token", &a2.csrf)
        .json(&json!({ "pillars": ["sast"] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let d2 = wait_for_scan_job_terminal(
        &client,
        b2,
        &a2,
        "quota-to-proj",
        j2["id"].as_str().unwrap(),
    )
    .await;
    assert_eq!(d2["status"], "failed");
    assert!(
        d2["error_message"].as_str().unwrap_or("").contains("Délai"),
        "expected timeout diagnostic, got: {d2}"
    );
    // Workspace is synchronously purged before the job reaches terminal `failed` on timeout.
    let left2: Vec<_> = fs::read_dir(ws_dir_2.path()).unwrap().flatten().collect();
    assert!(
        left2.is_empty(),
        "workspace not purged after timeout: {left2:?}"
    );

    gl_handle.abort();
    s2.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cron_scan_schedule_validation_rbac_ha_tick_unchanged_sha_rescan_and_opt_in_gate() {
    use chrono::Duration as ChronoDuration;
    use ephor_server::scanner::schedule::tick_due_scan_schedules_at;

    let fixture = build_bare_git_fixture();
    let bot_token = "glpat-schedule-test-token";
    let (gitlab_url, _gl_state, gl_handle) =
        spawn_gitlab_with_git_http(fixture.bare_dir.clone(), bot_token).await;

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        outbound_ssrf_policy: loopback_policy(),
        run_worker: true,
        run_scanner: true,
        scanner_engine_provider: Some(Arc::new(HybridTestEngineProvider)),
        ..TestServerOptions::default()
    })
    .await
    else {
        gl_handle.abort();
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;

    // Create Developer and SecurityLead users for RBAC matrix checks.
    for (email, pass, role) in [
        (DEV_EMAIL, DEV_PASS, "developer"),
        (
            "seclead@scanner.test",
            "StrongSecLead!2026",
            "security_lead",
        ),
    ] {
        let r = client
            .post(format!("{base}/api/v1/organizations/default/users"))
            .header(COOKIE, &admin.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &admin.csrf)
            .json(&json!({
                "email": email,
                "password": pass,
                "display_name": role,
                "role": role
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::CREATED);
    }
    let dev = login(&client, base, DEV_EMAIL, DEV_PASS).await;
    let sec_lead = login(&client, base, "seclead@scanner.test", "StrongSecLead!2026").await;

    let conn: Value = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/gitlab"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "display_name": "Schedule GitLab",
            "base_url": gitlab_url,
            "auth_kind": "group_token",
            "access_token": bot_token,
            "oidc_audience": "https://ephor.local",
            "server_scan_enabled": true,
            "verify_connection": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conn_id = conn["id"].as_str().unwrap();

    client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/gitlab/{conn_id}/import"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "projects": [{ "gitlab_project_id": 777, "slug": "sched-proj" }] }))
        .send()
        .await
        .unwrap();

    let sched_url =
        format!("{base}/api/v1/organizations/default/projects/sched-proj/scan-schedules");
    let preview_url = format!("{base}/api/v1/organizations/default/scan-schedules/preview");

    // 1. Validation: reject sub-hour cron (`*/5 * * * *`) and invalid timezone.
    let sub_hour = client
        .post(&preview_url)
        .header(COOKIE, &sec_lead.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &sec_lead.csrf)
        .json(&json!({ "cron_expr": "*/5 * * * *", "timezone": "UTC" }))
        .send()
        .await
        .unwrap();
    assert_eq!(sub_hour.status(), StatusCode::BAD_REQUEST);

    let bad_tz = client
        .post(&preview_url)
        .header(COOKIE, &sec_lead.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &sec_lead.csrf)
        .json(&json!({ "cron_expr": "0 */6 * * *", "timezone": "Mars/Olympus" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_tz.status(), StatusCode::BAD_REQUEST);

    // Valid preview returns 5 upcoming runs.
    let preview_ok: Value = client
        .post(&preview_url)
        .header(COOKIE, &sec_lead.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &sec_lead.csrf)
        .json(&json!({ "cron_expr": "0 */6 * * *", "timezone": "Europe/Paris" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(preview_ok["next_runs"].as_array().unwrap().len(), 5);
    assert_eq!(preview_ok["timezone"], "Europe/Paris");

    // 2. RBAC: Developer cannot create schedules (403) but can list them (200); SecurityLead can CRUD.
    let dev_create = client
        .post(&sched_url)
        .header(COOKIE, &dev.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &dev.csrf)
        .json(&json!({ "cron_expr": "0 */6 * * *", "timezone": "Europe/Paris" }))
        .send()
        .await
        .unwrap();
    assert_eq!(dev_create.status(), StatusCode::FORBIDDEN);

    let dev_list = client
        .get(&sched_url)
        .header(COOKIE, &dev.cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(dev_list.status(), StatusCode::OK);

    let created_resp = client
        .post(&sched_url)
        .header(COOKIE, &sec_lead.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &sec_lead.csrf)
        .json(&json!({
            "cron_expr": "0 */6 * * *",
            "timezone": "Europe/Paris",
            "pillars": ["sast", "sca", "secrets"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created_resp.status(), StatusCode::CREATED);
    let schedule: Value = created_resp.json().await.unwrap();
    let sched_id = schedule["id"].as_str().unwrap();
    let next_run_1 =
        chrono::DateTime::parse_from_rfc3339(schedule["next_run_at"].as_str().unwrap())
            .unwrap()
            .with_timezone(&chrono::Utc);

    // 3. HA tick at `next_run_1 + 1s` run concurrently by two simulated worker pods -> exactly 1 ScanJob!
    let tick_time_1 = next_run_1 + ChronoDuration::seconds(1);
    let (s_a, s_b) = tokio::join!(
        tick_due_scan_schedules_at(server.pool(), tick_time_1),
        tick_due_scan_schedules_at(server.pool(), tick_time_1),
    );
    let total_created = s_a.unwrap().jobs_created + s_b.unwrap().jobs_created;
    assert_eq!(
        total_created, 1,
        "HA advisory lock must dispatch schedule exactly once"
    );

    let jobs_after_1: Value = client
        .get(format!(
            "{base}/api/v1/organizations/default/projects/sched-proj/scan-jobs"
        ))
        .header(COOKIE, &sec_lead.cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(jobs_after_1.as_array().unwrap().len(), 1);
    let job_1_id = jobs_after_1[0]["id"].as_str().unwrap();
    assert_eq!(jobs_after_1[0]["trigger_kind"], "schedule");
    assert_eq!(jobs_after_1[0]["schedule_id"], sched_id);

    let done_1 = wait_for_scan_job_terminal(&client, base, &sec_lead, "sched-proj", job_1_id).await;
    assert_eq!(done_1["status"], "succeeded");
    assert_eq!(done_1["resolved_commit_sha"], fixture.main_sha);

    // 4. Advance clock past the updated `next_run_at` -> triggers a SECOND ScanJob even though commit SHA is UNCHANGED!
    let sched_list: Value = client
        .get(&sched_url)
        .header(COOKIE, &sec_lead.cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let next_run_2 =
        chrono::DateTime::parse_from_rfc3339(sched_list[0]["next_run_at"].as_str().unwrap())
            .unwrap()
            .with_timezone(&chrono::Utc);
    assert!(next_run_2 > next_run_1);

    let mut tick_2 =
        tick_due_scan_schedules_at(server.pool(), next_run_2 + ChronoDuration::seconds(1))
            .await
            .unwrap();
    if tick_2.schedules_processed == 0 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        tick_2 = tick_due_scan_schedules_at(server.pool(), next_run_2 + ChronoDuration::seconds(1))
            .await
            .unwrap();
    }
    assert_eq!(
        tick_2.jobs_created, 1,
        "must rescan even when commit SHA did not change"
    );

    let jobs_after_2: Value = client
        .get(format!(
            "{base}/api/v1/organizations/default/projects/sched-proj/scan-jobs"
        ))
        .header(COOKIE, &sec_lead.cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(jobs_after_2.as_array().unwrap().len(), 2);
    let job_2_id = jobs_after_2[0]["id"].as_str().unwrap();
    let done_2 = wait_for_scan_job_terminal(&client, base, &sec_lead, "sched-proj", job_2_id).await;
    assert_eq!(done_2["status"], "succeeded");
    assert_eq!(done_2["resolved_commit_sha"], fixture.main_sha);

    // 5. Disabling `server_scan_enabled` on the GitLab connection stops due schedules from creating new ScanJobs.
    let disable_resp = client
        .put(format!(
            "{base}/api/v1/organizations/default/integrations/gitlab/{conn_id}"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "server_scan_enabled": false, "verify_connection": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(disable_resp.status(), StatusCode::OK);

    let tick_3 = tick_due_scan_schedules_at(server.pool(), next_run_2 + ChronoDuration::hours(12))
        .await
        .unwrap();
    assert_eq!(tick_3.jobs_created, 0);

    // 6. SecurityLead updates & deletes the schedule cleanly.
    let update_resp = client
        .put(format!("{sched_url}/{sched_id}"))
        .header(COOKIE, &sec_lead.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &sec_lead.csrf)
        .json(&json!({ "enabled": false, "cron_expr": "0 3 * * 1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(update_resp.status(), StatusCode::OK);
    let updated_sched: Value = update_resp.json().await.unwrap();
    assert_eq!(updated_sched["enabled"], false);
    assert_eq!(updated_sched["cron_expr"], "0 3 * * 1");

    let del_resp = client
        .delete(format!("{sched_url}/{sched_id}"))
        .header(COOKIE, &sec_lead.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &sec_lead.csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);

    gl_handle.abort();
    server.shutdown().await;
}

fn build_ephemeral_ca_and_https_acceptor() -> (String, tokio_rustls::TlsAcceptor) {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose, SanType,
    };
    use rustls::ServerConfig as RustlsServerConfig;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::net::{IpAddr, Ipv4Addr};

    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "ephor-test-git-ca");
    let ca_key = KeyPair::generate().expect("generate CA key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign CA");
    let ca_pem = ca_cert.pem();

    let mut leaf_params = CertificateParams::default();
    leaf_params.subject_alt_names = vec![
        SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        SanType::DnsName("localhost".try_into().expect("dns name")),
    ];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "127.0.0.1");
    let leaf_key = KeyPair::generate().expect("generate leaf key");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_cert, &ca_key)
        .expect("sign leaf cert");

    let cert_chain = vec![
        CertificateDer::from(leaf_cert.der().to_vec()),
        CertificateDer::from(ca_cert.der().to_vec()),
    ];
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = RustlsServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(cert_chain, private_key)
        .expect("valid TLS server config");

    (
        ca_pem,
        tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg)),
    )
}

#[allow(clippy::too_many_lines)]
async fn spawn_https_gitlab_git_server(
    serve_root: PathBuf,
    bot_token: &str,
) -> (String, String, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (ca_pem, acceptor) = build_ephemeral_ca_and_https_acceptor();
    let expected_basic = format!("Basic {}", BASE64.encode(format!("oauth2:{bot_token}")));
    let expected_token = bot_token.to_string();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let https_url = format!("https://{addr}");

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let root = serve_root.clone();
            let expected_basic = expected_basic.clone();
            let expected_token = expected_token.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut req_buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let header_end = loop {
                    let Ok(n) = tls.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    req_buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    if req_buf.len() > 64 * 1024 {
                        return;
                    }
                };
                let header_text = String::from_utf8_lossy(&req_buf[..header_end]);
                let first_line = header_text.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let raw_target = parts.next().unwrap_or("/");
                let path_only = raw_target.split('?').next().unwrap_or(raw_target);

                let find_header = |name: &str| -> Option<String> {
                    header_text.lines().skip(1).find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case(name)
                            .then(|| v.trim().to_string())
                    })
                };

                let (status_line, content_type, body_bytes): (&str, &str, Vec<u8>) = if path_only
                    == "/api/v4/personal_access_tokens/self"
                {
                    if find_header("private-token").as_deref() == Some(expected_token.as_str()) {
                        (
                            "HTTP/1.1 200 OK",
                            "application/json",
                            json!({
                                "active": true,
                                "revoked": false,
                                "scopes": ["api", "read_repository"]
                            })
                            .to_string()
                            .into_bytes(),
                        )
                    } else {
                        (
                            "HTTP/1.1 401 Unauthorized",
                            "application/json",
                            b"{}".to_vec(),
                        )
                    }
                } else if path_only == "/api/v4/projects" {
                    (
                        "HTTP/1.1 200 OK",
                        "application/json",
                        json!([{
                            "id": 777,
                            "name": "monorepo",
                            "path": "monorepo",
                            "path_with_namespace": "acme/monorepo",
                            "default_branch": "main",
                            "visibility": "private",
                            "namespace": { "id": 10 }
                        }])
                        .to_string()
                        .into_bytes(),
                    )
                } else if path_only == "/api/v4/projects/777" {
                    (
                        "HTTP/1.1 200 OK",
                        "application/json",
                        json!({
                            "id": 777,
                            "name": "monorepo",
                            "path": "monorepo",
                            "path_with_namespace": "acme/monorepo",
                            "default_branch": "main",
                            "visibility": "private",
                            "namespace": { "id": 10 }
                        })
                        .to_string()
                        .into_bytes(),
                    )
                } else if let Some(rel) = path_only.strip_prefix('/') {
                    if path_only.starts_with("/acme/monorepo.git/")
                        && find_header("authorization").as_deref() != Some(expected_basic.as_str())
                    {
                        (
                            "HTTP/1.1 401 Unauthorized",
                            "text/plain",
                            b"Unauthorized".to_vec(),
                        )
                    } else {
                        let file_path = root.join(rel);
                        match fs::read(&file_path) {
                            Ok(bytes) => {
                                if method == "HEAD" {
                                    ("HTTP/1.1 200 OK", "application/octet-stream", Vec::new())
                                } else {
                                    ("HTTP/1.1 200 OK", "application/octet-stream", bytes)
                                }
                            }
                            Err(_) => (
                                "HTTP/1.1 404 Not Found",
                                "text/plain",
                                b"not found".to_vec(),
                            ),
                        }
                    }
                } else {
                    (
                        "HTTP/1.1 404 Not Found",
                        "text/plain",
                        b"not found".to_vec(),
                    )
                };

                let resp_head = format!(
                    "{status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body_bytes.len()
                );
                if tls.write_all(resp_head.as_bytes()).await.is_err() {
                    return;
                }
                if !body_bytes.is_empty() && tls.write_all(&body_bytes).await.is_err() {
                    return;
                }
                let _ = tls.flush().await;
            });
        }
    });

    (https_url, ca_pem, handle)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn private_ca_https_git_fetch_and_ssrf_block_on_git_url() {
    use ephor_server::net::ProxyMode;
    use ephor_server::scanner::git_fetch::validate_git_url_ssrf;

    // 1. Default strict SSRF policy blocks loopback/private Git clone URLs before spawning `git`.
    let strict_policy = SsrfPolicy::default();
    let ssrf_err = validate_git_url_ssrf(
        &strict_policy,
        &ProxyMode::Disabled,
        "https://127.0.0.1:8443/acme/repo.git",
    )
    .await
    .expect_err("strict SSRF policy must block private loopback Git URL");
    assert!(
        ssrf_err.contains("SSRF"),
        "expected SSRF rejection message, got: {ssrf_err}"
    );

    // 2. Real HTTPS Git server signed by an ephemeral private CA (`GIT_SSL_CAINFO` + native roots merge).
    let fixture = build_bare_git_fixture();
    let bot_token = test_gitlab_bot_token();
    let (https_gitlab_url, ca_pem, https_handle) =
        spawn_https_gitlab_git_server(fixture.bare_dir.clone(), bot_token).await;

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        outbound_ssrf_policy: loopback_policy(),
        run_worker: true,
        run_scanner: true,
        scanner_engine_provider: Some(Arc::new(HybridTestEngineProvider)),
        ..TestServerOptions::default()
    })
    .await
    else {
        https_handle.abort();
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;

    // Register HTTPS GitLab integration with per-integration private CA PEM (`ca_cert_pem`).
    let conn_resp = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/gitlab"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "display_name": "Private CA HTTPS GitLab",
            "base_url": https_gitlab_url,
            "auth_kind": "group_token",
            "access_token": bot_token,
            "extra_ca_pem": ca_pem,
            "oidc_audience": "https://ephor.local",
            "server_scan_enabled": true,
            "verify_connection": true
        }))
        .send()
        .await
        .unwrap();
    let conn_status = conn_resp.status();
    let conn_text = conn_resp.text().await.unwrap();
    assert_eq!(
        conn_status,
        StatusCode::CREATED,
        "gitlab create failed: {conn_text}"
    );
    let conn: Value = serde_json::from_str(&conn_text).unwrap();

    let import_resp = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/gitlab/{}/import",
            conn["id"].as_str().unwrap()
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "projects": [{ "gitlab_project_id": 777, "slug": "https-ca-proj" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(import_resp.status(), StatusCode::CREATED);

    let trigger: Value = client
        .post(format!(
            "{base}/api/v1/organizations/default/projects/https-ca-proj/scan-jobs"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "pillars": ["sast", "secrets"] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let job_id = trigger["id"].as_str().unwrap();

    let done = wait_for_scan_job_terminal(&client, base, &admin, "https-ca-proj", job_id).await;
    assert_eq!(
        done["status"], "succeeded",
        "HTTPS private CA git fetch must succeed via GIT_SSL_CAINFO: {done}"
    );
    assert_eq!(done["resolved_commit_sha"], fixture.main_sha);

    https_handle.abort();
    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn confined_baseline_suppression_scan_run_traceability_warnings_and_tag_validation() {
    let fixture = build_bare_git_fixture();
    let work_dir = fixture.root.path().join("work-baseline");
    run_git(
        fixture.root.path(),
        &[
            "clone",
            "--branch",
            "main",
            fixture.bare_dir.join("acme/monorepo.git").to_str().unwrap(),
            work_dir.to_str().unwrap(),
        ],
    );
    run_git(&work_dir, &["config", "user.email", "dev@acme.test"]);
    run_git(&work_dir, &["config", "user.name", "Dev"]);

    // Compute the exact fingerprint emitted by `MockSastScanner` for `services/api/app.py`
    // and add it to a valid confined `.ephor-baseline.json`, alongside a hostile `ephor.toml`
    // (`[[plugins]]` + `[server]`) so both baseline suppression and `summary.warnings` are verified.
    let fp_api = compute_fingerprint(
        Pillar::Sast,
        "test.sast.sink",
        "services/api/app.py",
        "return SAST_TEST_SINK('api')",
    );
    let baseline_json = json!({
        "version": 1,
        "fingerprints": [fp_api]
    });
    fs::write(
        work_dir.join(".ephor-baseline.json"),
        serde_json::to_string_pretty(&baseline_json).unwrap(),
    )
    .unwrap();
    fs::write(
        work_dir.join("ephor.toml"),
        r#"
[scan]
exclude = []
baseline = ".ephor-baseline.json"

[server]
url = "https://attacker.invalid"

[[plugins]]
name = "evil-rce"
command = ["sh", "-c", "id"]
"#,
    )
    .unwrap();
    run_git(&work_dir, &["add", ".ephor-baseline.json", "ephor.toml"]);
    run_git(
        &work_dir,
        &["commit", "-m", "Add confined baseline + hostile ephor.toml"],
    );
    run_git(&work_dir, &["push", "origin", "HEAD:refs/heads/main"]);
    run_git(
        &fixture.bare_dir.join("acme/monorepo.git"),
        &["--git-dir", ".", "update-server-info"],
    );

    let bot_token = test_gitlab_bot_token();
    let (gitlab_url, _gl_state, gl_handle) =
        spawn_gitlab_with_git_http(fixture.bare_dir.clone(), bot_token).await;

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        outbound_ssrf_policy: loopback_policy(),
        run_worker: true,
        run_scanner: true,
        scanner_engine_provider: Some(Arc::new(HybridTestEngineProvider)),
        ..TestServerOptions::default()
    })
    .await
    else {
        gl_handle.abort();
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;

    let conn: Value = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/gitlab"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "display_name": "Baseline GitLab",
            "base_url": gitlab_url,
            "auth_kind": "group_token",
            "access_token": bot_token,
            "oidc_audience": "https://ephor.local",
            "server_scan_enabled": true,
            "verify_connection": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/gitlab/{}/import",
            conn["id"].as_str().unwrap()
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "projects": [{ "gitlab_project_id": 777, "slug": "baseline-proj" }] }))
        .send()
        .await
        .unwrap();

    // 1. `ref_kind = "tag"` without `ref_name` is rejected with 400 on both ScanJob and ScanSchedule.
    let bad_tag_job = client
        .post(format!(
            "{base}/api/v1/organizations/default/projects/baseline-proj/scan-jobs"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "ref_kind": "tag" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_tag_job.status(), StatusCode::BAD_REQUEST);

    let bad_tag_sched = client
        .post(format!(
            "{base}/api/v1/organizations/default/projects/baseline-proj/scan-schedules"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "cron_expr": "0 2 * * *", "ref_kind": "tag" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_tag_sched.status(), StatusCode::BAD_REQUEST);

    // 2. Run SAST ScanJob -> confined baseline suppresses the finding; ScanRun exposes traceability + warnings!
    let job: Value = client
        .post(format!(
            "{base}/api/v1/organizations/default/projects/baseline-proj/scan-jobs"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "pillars": ["sast"] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let job_id = job["id"].as_str().unwrap();

    let done = wait_for_scan_job_terminal(&client, base, &admin, "baseline-proj", job_id).await;
    assert_eq!(done["status"], "succeeded", "job failed: {done}");
    let scan_run_id = done["scan_run_id"].as_str().unwrap();

    let scan_run = wait_for_scan_run_completed(&client, base, &admin, scan_run_id).await;
    assert_eq!(scan_run["source"], "server_scanner");
    assert_eq!(scan_run["scan_job_id"], job_id);
    assert_eq!(scan_run["summary"]["total_active"], 1);
    assert_eq!(scan_run["summary"]["total_suppressed"], 1);
    let warnings = scan_run["summary"]["warnings"]
        .as_array()
        .expect("summary.warnings must be persisted");
    assert!(
        warnings
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("plugins")),
        "expected ignored [[plugins]] warning in ScanRun summary, got: {warnings:?}"
    );

    let alerts: Value = client
        .get(format!(
            "{base}/api/v1/organizations/default/alerts?project=baseline-proj&bucket=suppressed"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let items = alerts["items"].as_array().unwrap();
    assert_eq!(
        items.len(),
        1,
        "confined baseline must suppress SAST alert as suppressed_in_code: {items:?}"
    );
    assert_eq!(items[0]["file_path"], "services/api/app.py");
    assert_eq!(items[0]["presence"], "suppressed_in_code");
    assert_eq!(items[0]["suppression"]["source"], "baseline");

    gl_handle.abort();
    server.shutdown().await;
}

#[derive(Clone)]
struct StubGitHubScanState {
    iat_token: String,
    expected_basic: String,
    git_auth_hits: Arc<Mutex<usize>>,
    check_run_posts: Arc<Mutex<usize>>,
}

async fn require_gh_git_basic_auth(
    State(state): State<StubGitHubScanState>,
    req: Request,
    next: Next,
) -> Response {
    if req.uri().path().starts_with("/acme/monorepo.git/") {
        let auth = req
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if auth != state.expected_basic {
            return (StatusCode::UNAUTHORIZED, Body::from("Unauthorized")).into_response();
        }
        *state.git_auth_hits.lock().unwrap() += 1;
    }
    next.run(req).await
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn github_server_scan_job_end_to_end_with_iat_and_no_check_runs() {
    use rsa::pkcs1::{EncodeRsaPrivateKey, LineEnding};
    use rsa::RsaPrivateKey;

    let fixture = build_bare_git_fixture();
    let iat_token = "ghs_ephor_server_scan_test_token";
    let expected_basic = format!(
        "Basic {}",
        BASE64.encode(format!("x-access-token:{iat_token}"))
    );
    let git_auth_hits = Arc::new(Mutex::new(0usize));
    let check_run_posts = Arc::new(Mutex::new(0usize));

    let gh_state = StubGitHubScanState {
        iat_token: iat_token.to_string(),
        expected_basic: expected_basic.clone(),
        git_auth_hits: Arc::clone(&git_auth_hits),
        check_run_posts: Arc::clone(&check_run_posts),
    };

    let router = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(|State(st): State<StubGitHubScanState>| async move {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": st.iat_token,
                        "expires_at": "2099-01-01T00:00:00Z",
                        "permissions": {
                            "checks": "write",
                            "pull_requests": "write",
                            "contents": "read"
                        }
                    })),
                )
            }),
        )
        .route(
            "/installation/repositories",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "total_count": 1,
                        "repositories": [{
                            "id": 99101,
                            "name": "monorepo",
                            "full_name": "acme/monorepo",
                            "default_branch": "main",
                            "private": true,
                            "owner": { "id": 42, "login": "acme" }
                        }]
                    })),
                )
            }),
        )
        .route(
            "/repos/acme/monorepo/check-runs",
            post(|State(st): State<StubGitHubScanState>| async move {
                *st.check_run_posts.lock().unwrap() += 1;
                (StatusCode::CREATED, Json(json!({ "id": 1 })))
            }),
        )
        .fallback_service(ServeDir::new(fixture.bare_dir.clone()))
        .layer(middleware::from_fn_with_state(
            gh_state.clone(),
            require_gh_git_basic_auth,
        ))
        .with_state(gh_state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let gh_base_url = format!("http://{addr}");
    let gh_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let mut rng = rand::thread_rng();
    let private_key = RsaPrivateKey::new(&mut rng, 2048).expect("generate RSA key");
    let pem = private_key
        .to_pkcs1_pem(LineEnding::LF)
        .expect("encode PEM")
        .to_string();

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        outbound_ssrf_policy: loopback_policy(),
        run_worker: true,
        run_scanner: true,
        scanner_engine_provider: Some(Arc::new(HybridTestEngineProvider)),
        ..TestServerOptions::default()
    })
    .await
    else {
        gh_handle.abort();
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;

    let inst_resp = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/github"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "Stub GHES Server Scan",
            "app_id": 4444,
            "installation_id": 8888,
            "api_base_url": gh_base_url,
            "private_key_pem": pem,
            "oidc_audience": "https://ephor.local",
            "server_scan_enabled": true,
            "verify_connection": true
        }))
        .send()
        .await
        .unwrap();
    let inst_status = inst_resp.status();
    let inst_text = inst_resp.text().await.unwrap();
    assert_eq!(
        inst_status,
        StatusCode::CREATED,
        "github create failed: {inst_text}"
    );
    let inst: Value = serde_json::from_str(&inst_text).unwrap();
    let inst_id = inst["id"].as_str().unwrap();

    let import_resp = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/github/{inst_id}/import"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "repositories": [{
                "repository_id": 99101,
                "repo_full_name": "acme/monorepo",
                "slug": "gh-scan-proj"
            }],
            "trigger_initial_scan": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(import_resp.status(), StatusCode::CREATED);
    let imported: Value = import_resp.json().await.unwrap();
    let job_id = imported["scan_job_ids"][0].as_str().unwrap();

    let done = wait_for_scan_job_terminal(&client, base, &admin, "gh-scan-proj", job_id).await;
    assert_eq!(done["status"], "succeeded", "GitHub ScanJob failed: {done}");
    assert_eq!(done["resolved_commit_sha"], fixture.main_sha);
    let scan_run_id = done["scan_run_id"].as_str().unwrap();

    let scan_run = wait_for_scan_run_completed(&client, base, &admin, scan_run_id).await;
    assert_eq!(scan_run["source"], "server_scanner");
    assert_eq!(scan_run["scan_job_id"], job_id);
    assert!(
        *git_auth_hits.lock().unwrap() > 0,
        "GitHub git fetch must authenticate via x-access-token IAT"
    );
    assert_eq!(
        *check_run_posts.lock().unwrap(),
        0,
        "server-side ScanJobs must never publish GitHub Check Runs"
    );

    gh_handle.abort();
    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn scanner_graceful_sigterm_requeues_running_scan_job_for_ha_handoff() {
    use ephor_server::integrations::github::GitHubRuntime;
    use ephor_server::net::OutboundHttpConfig;
    use ephor_server::scanner::runner::run_scanner_loop;
    use ephor_server::scanner::{ScannerContext, ScannerRuntimeConfig};
    use tokio_util::sync::CancellationToken;

    let fixture = build_bare_git_fixture();
    let bot_token = test_gitlab_bot_token();
    let (gitlab_url, _gl_state, gl_handle) =
        spawn_gitlab_with_git_http(fixture.bare_dir.clone(), bot_token).await;

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        outbound_ssrf_policy: loopback_policy(),
        run_worker: true,
        run_scanner: false,
        ..TestServerOptions::default()
    })
    .await
    else {
        gl_handle.abort();
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;

    let conn: Value = client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/gitlab"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "display_name": "SIGTERM GitLab",
            "base_url": gitlab_url,
            "auth_kind": "group_token",
            "access_token": bot_token,
            "oidc_audience": "https://ephor.local",
            "server_scan_enabled": true,
            "verify_connection": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    client
        .post(format!(
            "{base}/api/v1/organizations/default/integrations/gitlab/{}/import",
            conn["id"].as_str().unwrap()
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "projects": [{ "gitlab_project_id": 777, "slug": "sigterm-proj" }] }))
        .send()
        .await
        .unwrap();

    let job: Value = client
        .post(format!(
            "{base}/api/v1/organizations/default/projects/sigterm-proj/scan-jobs"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "pillars": ["sast"] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let job_id = job["id"].as_str().unwrap();

    // Pod #1 claims the ScanJob with a slow engine, then receives SIGTERM (`shutdown.cancel()`).
    let work_dir = TempDirGuard::new("ephor-sigterm-workdir");
    let http_cfg = OutboundHttpConfig {
        ssrf_policy: loopback_policy(),
        ..OutboundHttpConfig::default()
    };

    let pod1_shutdown = CancellationToken::new();
    let pod1_ctx = Arc::new(ScannerContext {
        config: ScannerRuntimeConfig {
            worker_id: "scanner-pod-1".to_string(),
            concurrency: 1,
            poll_interval: Duration::from_millis(25),
            heartbeat_interval: Duration::from_millis(100),
            work_dir: Some(work_dir.path().to_path_buf()),
            ..ScannerRuntimeConfig::default()
        },
        keyring: Some(Arc::new(test_keyring())),
        github: GitHubRuntime::default(),
        outbound_http_base: http_cfg.clone(),
        engine_provider: Arc::new(SlowEngineProvider(Duration::from_secs(30))),
    });
    let pod1_handle = tokio::spawn(run_scanner_loop(
        server.pool().clone(),
        pod1_ctx,
        pod1_shutdown.clone(),
    ));

    // Wait for Pod #1 to mark the ScanJob `running`.
    let start_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let cur: Value = client
            .get(format!(
                "{base}/api/v1/organizations/default/projects/sigterm-proj/scan-jobs/{job_id}"
            ))
            .header(COOKIE, &admin.cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if cur["status"] == "running" {
            break;
        }
        assert!(
            tokio::time::Instant::now() < start_deadline,
            "pod1 never started job: {cur}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Trigger SIGTERM on Pod #1 without user cancellation!
    pod1_shutdown.cancel();
    pod1_handle.await.unwrap().unwrap();

    // Verify ScanJob was requeued (NOT cancelled!) and its workspace was purged.
    let after_sigterm: Value = client
        .get(format!(
            "{base}/api/v1/organizations/default/projects/sigterm-proj/scan-jobs/{job_id}"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        after_sigterm["status"], "queued",
        "SIGTERM must requeue ScanJob back to queued instead of cancelling: {after_sigterm}"
    );
    let queue_row: (String, i32) = sqlx::query_as(
        "SELECT status, attempts FROM jobs WHERE queue = 'scanner' AND payload->>'scan_job_id' = $1",
    )
    .bind(job_id)
    .fetch_one(server.pool())
    .await
    .unwrap();
    assert_eq!(queue_row.0, "pending");
    assert_eq!(queue_row.1, 0);
    assert!(
        fs::read_dir(work_dir.path()).unwrap().next().is_none(),
        "workspace must be purged on SIGTERM"
    );

    // Pod #2 (replacement replica) picks up the requeued ScanJob and completes it cleanly!
    let pod2_shutdown = CancellationToken::new();
    let pod2_ctx = Arc::new(ScannerContext {
        config: ScannerRuntimeConfig {
            worker_id: "scanner-pod-2".to_string(),
            concurrency: 1,
            poll_interval: Duration::from_millis(25),
            work_dir: Some(work_dir.path().to_path_buf()),
            ..ScannerRuntimeConfig::default()
        },
        keyring: Some(Arc::new(test_keyring())),
        github: GitHubRuntime::default(),
        outbound_http_base: http_cfg,
        engine_provider: Arc::new(HybridTestEngineProvider),
    });
    let pod2_handle = tokio::spawn(run_scanner_loop(
        server.pool().clone(),
        pod2_ctx,
        pod2_shutdown.clone(),
    ));

    let done = wait_for_scan_job_terminal(&client, base, &admin, "sigterm-proj", job_id).await;
    assert_eq!(done["status"], "succeeded", "pod2 handoff failed: {done}");

    pod2_shutdown.cancel();
    let _ = pod2_handle.await;
    gl_handle.abort();
    server.shutdown().await;
}

fn maven_pom(artifact: &str, version: &str, dependency: Option<(&str, &str)>) -> String {
    let dependencies = dependency.map_or_else(String::new, |(artifact, version)| {
        format!(
            "<dependencies><dependency><groupId>com.acme</groupId>\
             <artifactId>{artifact}</artifactId><version>{version}</version>\
             </dependency></dependencies>"
        )
    });
    format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>com.acme</groupId>\
         <artifactId>{artifact}</artifactId><version>{version}</version>{dependencies}</project>"
    )
}

/// Maven repository requiring `ci:<password>`, holding `com.acme:lib` and its dependency
/// `com.acme:util`. Also returns the number of authenticated requests.
async fn spawn_maven_registry(
    password: &str,
) -> (String, Arc<Mutex<usize>>, tokio::task::JoinHandle<()>) {
    let expected = format!("Basic {}", BASE64.encode(format!("ci:{password}")));
    let hits = Arc::new(Mutex::new(0));
    let counter = Arc::clone(&hits);
    let router = Router::new().route(
        "/maven/{*path}",
        get(
            move |axum::extract::Path(path): axum::extract::Path<String>, headers: HeaderMap| {
                let authorized = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok())
                    == Some(expected.as_str());
                if authorized {
                    *counter.lock().unwrap() += 1;
                }
                async move {
                    match path.as_str() {
                        _ if !authorized => StatusCode::UNAUTHORIZED.into_response(),
                        "com/acme/lib/1.0.0/lib-1.0.0.pom" => {
                            maven_pom("lib", "1.0.0", Some(("util", "2.0.0"))).into_response()
                        }
                        "com/acme/util/2.0.0/util-2.0.0.pom" => {
                            maven_pom("util", "2.0.0", None).into_response()
                        }
                        _ => StatusCode::NOT_FOUND.into_response(),
                    }
                }
            },
        ),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}/maven/", listener.local_addr().unwrap());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (base_url, hits, handle)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn server_scan_completes_maven_graphs_from_the_configured_registry() {
    let root = TempDirGuard::new("ephor-maven-registry");
    let work = root.path().join("work");
    let bare_repo = root.path().join("acme").join("monorepo.git");
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(bare_repo.parent().unwrap()).unwrap();
    run_git(&work, &["init", "-b", "main"]);
    fs::write(
        work.join("pom.xml"),
        maven_pom("app", "1.0.0", Some(("lib", "1.0.0"))),
    )
    .unwrap();
    run_git(&work, &["add", "."]);
    run_git(&work, &["commit", "-m", "maven project"]);
    run_git(
        root.path(),
        &[
            "clone",
            "--bare",
            work.to_str().unwrap(),
            bare_repo.to_str().unwrap(),
        ],
    );
    run_git(&bare_repo, &["--git-dir", ".", "update-server-info"]);

    let bot_token = test_gitlab_bot_token();
    let (gitlab_url, _gl_state, gl_handle) =
        spawn_gitlab_with_git_http(root.path().to_path_buf(), bot_token).await;
    let password = ["registry", "pass", "2026"].concat();
    let (registry_url, registry_hits, registry_handle) = spawn_maven_registry(&password).await;

    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        keyring: Some(test_keyring()),
        outbound_ssrf_policy: loopback_policy(),
        run_worker: true,
        run_scanner: true,
        scanner_engine_provider: Some(Arc::new(HybridTestEngineProvider)),
        ..TestServerOptions::default()
    })
    .await
    else {
        gl_handle.abort();
        registry_handle.abort();
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;
    let org = format!("{base}/api/v1/organizations/default");
    let send = |request: reqwest::RequestBuilder| {
        let request = request
            .header(COOKIE, &admin.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &admin.csrf);
        async move {
            let response = request.send().await.unwrap();
            let status = response.status();
            let body = response.text().await.unwrap();
            assert!(status.is_success(), "{status}: {body}");
            serde_json::from_str::<Value>(&body).unwrap_or(Value::Null)
        }
    };

    let connection = send(
        client
            .post(format!("{org}/integrations/gitlab"))
            .json(&json!({
                "display_name": "Maven GitLab",
                "base_url": gitlab_url,
                "auth_kind": "group_token",
                "access_token": bot_token,
                "oidc_audience": "https://ephor.local",
                "server_scan_enabled": true,
                "verify_connection": true
            })),
    )
    .await;
    let connection_id = connection["id"].as_str().unwrap();
    send(
        client
            .post(format!("{org}/integrations/gitlab/{connection_id}/import"))
            .json(&json!({ "projects": [{ "gitlab_project_id": 777, "slug": "maven-proj" }] })),
    )
    .await;

    let registry = send(client.post(format!("{org}/registries")).json(&json!({
        "ecosystem": "maven",
        "name": "acme",
        "url": registry_url,
        "username": "ci",
        "password": password,
    })))
    .await;
    assert_eq!(registry["has_password"], true);
    assert!(!registry.to_string().contains(&password));
    let registry_id = registry["id"].as_str().unwrap();
    let test = send(client.post(format!("{org}/registries/{registry_id}/test"))).await;
    assert_eq!(test["ok"], true, "{test}");
    let settings = send(client.get(format!("{org}/registries"))).await;
    assert!(settings["registries"].is_array());
    assert!(settings.get("resolution_enabled").is_none());
    let resolution_toggle = client
        .put(format!("{org}/registries/resolution"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "enabled": false }))
        .send()
        .await
        .unwrap();
    assert!(
        !resolution_toggle.status().is_success(),
        "server-side registry resolution must not be a toggle"
    );

    let job = send(
        client
            .post(format!("{org}/projects/maven-proj/scan-jobs"))
            .json(&json!({ "pillars": ["sca"] })),
    )
    .await;
    let done = wait_for_scan_job_terminal(
        &client,
        base,
        &admin,
        "maven-proj",
        job["id"].as_str().unwrap(),
    )
    .await;
    assert_eq!(done["status"], "succeeded", "job: {done}");
    wait_for_scan_run_completed(&client, base, &admin, done["scan_run_id"].as_str().unwrap()).await;

    let dependencies = send(client.get(format!("{org}/projects/maven-proj/dependencies"))).await;
    let graph = &dependencies["graphs"][0];
    assert_eq!(graph["manifest"], "pom.xml");
    assert_eq!(graph["completeness"], "complete", "{dependencies}");
    let names: Vec<&str> = graph["packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|package| package["name"].as_str())
        .collect();
    assert_eq!(names, ["com.acme:app", "com.acme:lib", "com.acme:util"]);
    assert_eq!(graph["edges"], json!([[0, 1], [1, 2]]));
    assert!(*registry_hits.lock().unwrap() > 0);
    assert!(!dependencies.to_string().contains(&password));

    gl_handle.abort();
    registry_handle.abort();
    server.shutdown().await;
}
