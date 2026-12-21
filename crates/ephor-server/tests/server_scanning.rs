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
    _root: TempDirGuard,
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
        _root: root,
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
    let bot_token = "glpat-server-scanner-test-token";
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

    let bot_token = "glpat-trust-boundary-token";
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

    // Wait briefly for the background blocking thread to release the workspace Arc, then verify purge.
    tokio::time::sleep(Duration::from_millis(900)).await;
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
    tokio::time::sleep(Duration::from_millis(1300)).await;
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

    let tick_2 = tick_due_scan_schedules_at(server.pool(), next_run_2 + ChronoDuration::seconds(1))
        .await
        .unwrap();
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
