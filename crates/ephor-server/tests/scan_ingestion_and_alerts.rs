use std::collections::BTreeMap;
use std::io::Write;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ephor_core::dependencies::{
    DependencyGraphBuilder, DependencyPackage, Ecosystem, GraphCompleteness, PackageOrigin,
    REGISTRY_RESOLUTION_KEY,
};
use ephor_core::model::{
    EngineOutcome, EngineStatus, Finding, Location, Pillar, Remediation, ScanReport, ScanSummary,
    Severity, SuppressedFinding, SuppressionSource,
};
use ephor_server::test_harness::{TestServer, TestServerOptions};
use flate2::write::GzEncoder;
use flate2::Compression;
use reqwest::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use uuid::Uuid;

const ADMIN_EMAIL: &str = "admin@ephor.local";
const ADMIN_PASS: &str = "Admin-Ingest-Pass-54!";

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

async fn create_user(
    client: &Client,
    base: &str,
    admin: &AuthedSession,
    email: &str,
    name: &str,
    password: &str,
    role: &str,
) {
    let resp = client
        .post(format!("{base}/api/v1/organizations/default/users"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "email": email,
            "display_name": name,
            "password": password,
            "role": role,
        }))
        .send()
        .await
        .expect("create user");
    assert_eq!(resp.status(), StatusCode::CREATED);
}

async fn create_project(
    client: &Client,
    base: &str,
    admin: &AuthedSession,
    slug: &str,
    name: &str,
) -> Value {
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
    resp.json().await.expect("project json")
}

async fn create_token(
    client: &Client,
    base: &str,
    admin: &AuthedSession,
    name: &str,
    project_slug: Option<&str>,
) -> String {
    let mut payload = json!({ "name": name });
    if let Some(slug) = project_slug {
        payload["project_slug"] = json!(slug);
    }
    let resp = client
        .post(format!("{base}/api/v1/organizations/default/tokens"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&payload)
        .send()
        .await
        .expect("create api token");
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body: Value = resp.json().await.expect("token json");
    body["raw_token"].as_str().expect("raw_token").to_string()
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).expect("gzip write");
    enc.finish().expect("gzip finish")
}

fn sample_sast_report(rule_id: &str, file: &str, severity: Severity, fp: &str) -> ScanReport {
    let finding = Finding {
        pillar: Pillar::Sast,
        rule_id: rule_id.to_string(),
        title: format!("Title for {rule_id}"),
        message: format!("Vulnerable code in {file}"),
        severity,
        location: Location {
            file: file.to_string(),
            start_line: 42,
            end_line: Some(44),
            start_column: Some(4),
            end_column: Some(30),
        },
        fingerprint: fp.to_string(),
        engine: "opengrep".to_string(),
        snippet: Some("cursor.execute(f\"SELECT * FROM users WHERE id={uid}\")".to_string()),
        remediation: Some(Remediation {
            summary: "Use parameterized queries.".to_string(),
            fixed_version: None,
            reference_url: Some("https://cwe.mitre.org/data/definitions/89.html".to_string()),
        }),
        metadata: BTreeMap::from([("cwe".to_string(), "CWE-89".to_string())]),
    };

    let mut by_severity = BTreeMap::new();
    by_severity.insert(severity, 1);
    let mut by_pillar = BTreeMap::new();
    by_pillar.insert(Pillar::Sast, 1);

    ScanReport {
        schema_version: ScanReport::CURRENT_SCHEMA_VERSION,
        target: ".".to_string(),
        findings: vec![finding],
        suppressed: Vec::new(),
        outcomes: vec![EngineOutcome {
            engine: "opengrep".to_string(),
            pillar: Pillar::Sast,
            status: EngineStatus::Succeeded,
            findings_count: 1,
            duration_ms: 120,
        }],
        warnings: Vec::new(),
        dependency_graphs: None,
        summary: ScanSummary {
            total_active: 1,
            total_suppressed: 0,
            by_severity,
            by_pillar,
            engines_succeeded: 1,
            engines_failed: 0,
            engines_skipped: 0,
        },
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn ingestion_endpoint_enforces_auth_gzip_anti_zip_bomb_idempotency_and_scan_status() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        max_ingestion_bytes: 4096,
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;

    create_user(
        &client,
        base,
        &admin,
        "dev@ephor.local",
        "Dev User",
        "Dev-Ingest-Pass-54!",
        "developer",
    )
    .await;
    create_user(
        &client,
        base,
        &admin,
        "viewer@ephor.local",
        "Viewer User",
        "Viewer-Ingest-Pass-54!",
        "viewer",
    )
    .await;
    let dev = login_as(&client, base, "dev@ephor.local", "Dev-Ingest-Pass-54!").await;
    let viewer = login_as(
        &client,
        base,
        "viewer@ephor.local",
        "Viewer-Ingest-Pass-54!",
    )
    .await;

    create_project(&client, base, &admin, "app-one", "App One").await;
    create_project(&client, base, &admin, "app-two", "App Two").await;

    let org_token = create_token(&client, base, &admin, "ci-org", None).await;
    let proj_token = create_token(&client, base, &admin, "ci-proj-one", Some("app-one")).await;

    let report = sample_sast_report(
        "sast.py.sqli",
        "src/db.py",
        Severity::High,
        "1111111111111111111111111111111111111111111111111111111111111111",
    );
    let report_bytes = serde_json::to_vec(&report).expect("serialize report");

    // 1. Unauthenticated upload -> 401.
    let unauth = client
        .post(format!("{base}/api/v1/projects/default/app-one/scans"))
        .header(CONTENT_TYPE, "application/json")
        .header("X-Ephor-Commit-Sha", "abc1234")
        .body(report_bytes.clone())
        .send()
        .await
        .expect("unauth request");
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. Project-scoped token cannot upload to a different project -> 403.
    let wrong_proj = client
        .post(format!("{base}/api/v1/projects/default/app-two/scans"))
        .header(AUTHORIZATION, format!("Bearer {proj_token}"))
        .header(CONTENT_TYPE, "application/json")
        .header("X-Ephor-Commit-Sha", "abc1234")
        .body(report_bytes.clone())
        .send()
        .await
        .expect("wrong project token");
    assert_eq!(wrong_proj.status(), StatusCode::FORBIDDEN);

    // 3. Viewer session cannot upload -> 403.
    let viewer_upload = client
        .post(format!("{base}/api/v1/projects/default/app-one/scans"))
        .header(COOKIE, &viewer.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &viewer.csrf)
        .header(CONTENT_TYPE, "application/json")
        .header("X-Ephor-Commit-Sha", "abc1234")
        .body(report_bytes.clone())
        .send()
        .await
        .expect("viewer upload");
    assert_eq!(viewer_upload.status(), StatusCode::FORBIDDEN);

    // 4. Anti-zip-bomb: small compressed gzip payload (~100 bytes) expanding to 64 KiB (> 4096 limit) -> 413.
    let bomb_raw = format!(
        "{{\"schema_version\":1,\"target\":\"{}\",\"findings\":[],\"suppressed\":[],\"outcomes\":[],\"summary\":{{\"total_active\":0,\"total_suppressed\":0,\"by_severity\":{{}},\"by_pillar\":{{}},\"engines_succeeded\":0,\"engines_failed\":0,\"engines_skipped\":0}}}}",
        "A".repeat(65_536)
    );
    let bomb_gz = gzip_bytes(bomb_raw.as_bytes());
    assert!(
        bomb_gz.len() < 1024,
        "compressed zip bomb must be small ({} bytes) while decompressed exceeds 4 KiB limit",
        bomb_gz.len()
    );
    let bomb_resp = client
        .post(format!("{base}/api/v1/projects/default/app-one/scans"))
        .header(AUTHORIZATION, format!("Bearer {proj_token}"))
        .header(CONTENT_TYPE, "application/json")
        .header(CONTENT_ENCODING, "gzip")
        .header("X-Ephor-Commit-Sha", "bombsha1")
        .body(bomb_gz)
        .send()
        .await
        .expect("zip bomb upload");
    assert_eq!(bomb_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Verify no scan_run or job was created for rejected zip bomb.
    let runs_after_bomb: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scan_runs")
        .fetch_one(server.pool())
        .await
        .expect("count scan_runs");
    assert_eq!(runs_after_bomb, 0);

    // 5. Gzipped valid upload with explicit Idempotency-Key -> 202 Accepted.
    let gz_body = gzip_bytes(&report_bytes);
    let first_resp = client
        .post(format!("{base}/api/v1/projects/default/app-one/scans"))
        .header(AUTHORIZATION, format!("Bearer {proj_token}"))
        .header(CONTENT_TYPE, "application/json")
        .header(CONTENT_ENCODING, "gzip")
        .header("X-Ephor-Commit-Sha", "commit-aaa111")
        .header("X-Ephor-Ref", "refs/heads/main")
        .header("X-Ephor-Mode", "full")
        .header("Idempotency-Key", "ci-idem-key-1")
        .body(gz_body.clone())
        .send()
        .await
        .expect("gzip upload");
    assert_eq!(first_resp.status(), StatusCode::ACCEPTED);
    let first_json: Value = first_resp.json().await.expect("202 json");
    let scan_run_id: Uuid = first_json["scan_run_id"]
        .as_str()
        .expect("scan_run_id")
        .parse()
        .expect("uuid");
    assert_eq!(first_json["status"], "queued");
    assert_eq!(first_json["idempotent_replay"], false);

    // 6. Repeating same Idempotency-Key returns same scan_run_id and does NOT create a duplicate job.
    let replay_resp = client
        .post(format!("{base}/api/v1/projects/default/app-one/scans"))
        .header(AUTHORIZATION, format!("Bearer {proj_token}"))
        .header(CONTENT_TYPE, "application/json")
        .header(CONTENT_ENCODING, "gzip")
        .header("X-Ephor-Commit-Sha", "commit-aaa111")
        .header("X-Ephor-Ref", "refs/heads/main")
        .header("X-Ephor-Mode", "full")
        .header("Idempotency-Key", "ci-idem-key-1")
        .body(gz_body)
        .send()
        .await
        .expect("idempotent replay");
    assert_eq!(replay_resp.status(), StatusCode::ACCEPTED);
    let replay_json: Value = replay_resp.json().await.expect("replay json");
    assert_eq!(replay_json["scan_run_id"], scan_run_id.to_string());
    assert_eq!(replay_json["idempotent_replay"], true);

    let job_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM jobs WHERE job_type = 'ingest_scan'")
            .fetch_one(server.pool())
            .await
            .expect("count ingest_scan jobs");
    assert_eq!(job_count, 1, "idempotent replay must not duplicate jobs");

    // 7. Natural composite key idempotency (without Idempotency-Key) via JSON envelope & Developer session.
    let envelope = json!({
        "context": {
            "commit_sha": "commit-bbb222",
            "ref_name": "main",
            "mode": "full",
            "ci_run_id": "gh-run-999"
        },
        "report": report,
    });
    let env_1 = client
        .post(format!("{base}/api/v1/projects/default/app-one/scans"))
        .header(COOKIE, &dev.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &dev.csrf)
        .json(&envelope)
        .send()
        .await
        .expect("envelope 1");
    assert_eq!(env_1.status(), StatusCode::ACCEPTED);
    let env_1_json: Value = env_1.json().await.expect("env 1 json");
    let env_scan_id = env_1_json["scan_run_id"]
        .as_str()
        .expect("scan_run_id")
        .to_string();

    let env_2 = client
        .post(format!("{base}/api/v1/projects/default/app-one/scans"))
        .header(AUTHORIZATION, format!("Bearer {org_token}"))
        .json(&envelope)
        .send()
        .await
        .expect("envelope 2");
    assert_eq!(env_2.status(), StatusCode::ACCEPTED);
    let env_2_json: Value = env_2.json().await.expect("env 2 json");
    assert_eq!(env_2_json["scan_run_id"], env_scan_id);
    assert_eq!(env_2_json["idempotent_replay"], true);

    let total_jobs: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM jobs WHERE job_type = 'ingest_scan'")
            .fetch_one(server.pool())
            .await
            .expect("count jobs");
    assert_eq!(total_jobs, 2);

    // 8. GET /api/v1/scans/{id} returns queued ScanRun details and respects RBAC/token scoping.
    let status_resp = client
        .get(format!("{base}/api/v1/scans/{scan_run_id}"))
        .header(AUTHORIZATION, format!("Bearer {proj_token}"))
        .send()
        .await
        .expect("get scan run");
    assert_eq!(status_resp.status(), StatusCode::OK);
    let scan_doc: Value = status_resp.json().await.expect("scan json");
    assert_eq!(scan_doc["id"], scan_run_id.to_string());
    assert_eq!(scan_doc["status"], "queued");
    assert_eq!(scan_doc["quality_gate_status"], "pending");
    assert_eq!(scan_doc["ref_name"], "main");
    assert_eq!(scan_doc["commit_sha"], "commit-aaa111");
    assert_eq!(scan_doc["mode"], "full");
    assert_eq!(scan_doc["format"], "ephor_json");
    assert_eq!(scan_doc["raw_payload_purged"], false);

    // Viewer session can read scan status (GET is read-only >= Viewer).
    let viewer_get = client
        .get(format!("{base}/api/v1/scans/{scan_run_id}"))
        .header(COOKIE, &viewer.cookie)
        .send()
        .await
        .expect("viewer get scan");
    assert_eq!(viewer_get.status(), StatusCode::OK);

    // Token for app-two CANNOT read app-one's scan -> 403.
    let proj_two_token = create_token(&client, base, &admin, "ci-proj-two", Some("app-two")).await;
    let forbidden_get = client
        .get(format!("{base}/api/v1/scans/{scan_run_id}"))
        .header(AUTHORIZATION, format!("Bearer {proj_two_token}"))
        .send()
        .await
        .expect("wrong project token get scan");
    assert_eq!(forbidden_get.status(), StatusCode::FORBIDDEN);

    // 9. OpenAPI document includes both new ingestion paths.
    let openapi: Value = client
        .get(format!("{base}/api/v1/openapi.json"))
        .send()
        .await
        .expect("openapi")
        .json()
        .await
        .expect("openapi json");
    assert!(
        openapi
            .pointer("/paths/~1api~1v1~1projects~1{org}~1{project}~1scans/post")
            .is_some(),
        "OpenAPI must document POST /api/v1/projects/{{org}}/{{project}}/scans"
    );
    assert!(
        openapi
            .pointer("/paths/~1api~1v1~1scans~1{id}/get")
            .is_some(),
        "OpenAPI must document GET /api/v1/scans/{{id}}"
    );

    server.shutdown().await;
}

async fn wait_for_scan_terminal(
    client: &Client,
    base: &str,
    token: &str,
    scan_run_id: &str,
) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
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

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn homonymous_branch_and_tag_scans_are_idempotent_and_have_independent_lifecycles() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.into()),
        bootstrap_admin_password: Some(ADMIN_PASS.into()),
        run_worker: true,
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };
    let client = Client::new();
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;
    let project = create_project(&client, base, &admin, "references", "References").await;
    let project_id = Uuid::parse_str(project["id"].as_str().unwrap()).unwrap();
    let token = create_token(
        &client,
        base,
        &admin,
        "reference-uploader",
        Some("references"),
    )
    .await;
    let refs_url = format!("{base}/api/v1/organizations/default/projects/references/refs");
    let refs = |params: &str| {
        client
            .get(format!("{refs_url}{params}"))
            .header(COOKIE, &admin.cookie)
    };
    let empty: Value = refs("")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(empty["total"], 0);
    assert_eq!(empty["default_ref"], Value::Null);
    assert_eq!(
        client.get(&refs_url).send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    let report = sample_sast_report("test.reference", "src/demo.py", Severity::High, "reference");
    let submit = |git_ref: &str, sha: &str, report: &ScanReport| {
        client
            .post(format!("{base}/api/v1/projects/default/references/scans"))
            .bearer_auth(&token)
            .header("X-Ephor-Commit-Sha", sha)
            .header("X-Ephor-Ref", git_ref)
            .json(report)
            .send()
    };

    let mut clean = report.clone();
    clean.findings.clear();
    clean.outcomes[0].findings_count = 0;
    clean.summary.total_active = 0;
    clean.summary.by_pillar.clear();
    clean.summary.by_severity.clear();
    let clean_tag = submit("refs/tags/clean", "abcdef3", &clean).await.unwrap();
    assert_eq!(clean_tag.status(), StatusCode::ACCEPTED);
    let clean_tag: Value = clean_tag.json().await.unwrap();
    wait_for_scan_terminal(
        &client,
        base,
        &token,
        clean_tag["scan_run_id"].as_str().unwrap(),
    )
    .await;
    let tag_only: Value = refs("")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tag_only["total"], 1);
    assert_eq!(tag_only["default_ref"], "refs/tags/clean");
    assert_eq!(tag_only["items"][0]["git_ref"], "refs/tags/clean");

    let branch = submit("refs/heads/release", "abcdef1", &report)
        .await
        .unwrap();
    assert_eq!(branch.status(), StatusCode::ACCEPTED);
    let branch: Value = branch.json().await.unwrap();
    let tag = submit("refs/tags/release", "abcdef1", &report)
        .await
        .unwrap();
    assert_eq!(tag.status(), StatusCode::ACCEPTED);
    let tag: Value = tag.json().await.unwrap();
    assert_ne!(branch["scan_run_id"], tag["scan_run_id"]);
    for (git_ref, accepted) in [("release", &branch), ("refs/tags/release", &tag)] {
        let replay = submit(git_ref, "abcdef1", &report).await.unwrap();
        assert_eq!(replay.status(), StatusCode::ACCEPTED);
        let replay: Value = replay.json().await.unwrap();
        assert_eq!(replay["idempotent_replay"], true);
        assert_eq!(replay["scan_run_id"], accepted["scan_run_id"]);
        let completed = wait_for_scan_terminal(
            &client,
            base,
            &token,
            accepted["scan_run_id"].as_str().unwrap(),
        )
        .await;
        assert_eq!(completed["quality_gate_status"], "fail");
        assert_eq!(
            completed["git_ref"],
            if git_ref == "release" {
                "refs/heads/release"
            } else {
                git_ref
            }
        );
    }

    let branch_alert: Uuid = sqlx::query_scalar(
        "SELECT a.id FROM alerts a JOIN tracked_branches tb ON tb.id = a.tracked_branch_id
         WHERE a.project_id = $1 AND tb.ref_kind = 'branch' AND tb.name = 'release'",
    )
    .bind(project_id)
    .fetch_one(server.pool())
    .await
    .unwrap();
    let triage = client
        .post(format!("{base}/api/v1/alerts/{branch_alert}/triage"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "decision": "false_positive", "reason": "shared fingerprint" }))
        .send()
        .await
        .unwrap();
    assert_eq!(triage.status(), StatusCode::OK);
    let tag_alert: Value = client
        .get(format!(
            "{base}/api/v1/projects/default/references/alerts?ref=refs/tags/release&bucket=triaged"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        tag_alert["items"][0]["active_triage"]["decision"],
        "false_positive"
    );
    assert_eq!(tag_alert["quality_gate"]["status"], "pass");
    let reopen = client
        .post(format!("{base}/api/v1/alerts/{branch_alert}/reopen"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(reopen.status(), StatusCode::OK);

    let fixed = submit("release", "abcdef2", &clean).await.unwrap();
    assert_eq!(fixed.status(), StatusCode::ACCEPTED);
    let fixed: Value = fixed.json().await.unwrap();
    let completed = wait_for_scan_terminal(
        &client,
        base,
        &token,
        fixed["scan_run_id"].as_str().unwrap(),
    )
    .await;
    assert_eq!(completed["quality_gate_status"], "pass");

    let scopes: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT tb.ref_kind, tb.name, a.presence FROM alerts a
         JOIN tracked_branches tb ON tb.id = a.tracked_branch_id
         WHERE a.project_id = $1 ORDER BY tb.ref_kind",
    )
    .bind(project_id)
    .fetch_all(server.pool())
    .await
    .unwrap();
    assert_eq!(
        scopes,
        [
            ("branch".into(), "release".into(), "fixed".into()),
            ("tag".into(), "release".into(), "open".into()),
        ]
    );

    let alerts_url = format!("{base}/api/v1/projects/default/references/alerts");
    let alerts = |params: &str| {
        client
            .get(format!("{alerts_url}?{params}"))
            .header(COOKIE, &admin.cookie)
    };
    for (param, reference, expected_open, expected_gate) in [
        ("ref", "refs/heads/release", 0, "pass"),
        ("ref", "refs/tags/release", 1, "fail"),
        ("branch", "release", 0, "pass"),
    ] {
        let result: Value = alerts(&format!("{param}={reference}&bucket=open"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(result["total"], expected_open);
        assert_eq!(result["bucket_counts"]["open"], expected_open);
        assert_eq!(result["quality_gate"]["status"], expected_gate);
        if expected_open == 1 {
            assert_eq!(result["items"][0]["git_ref"], reference);
            assert_eq!(result["items"][0]["tracked_branch_name"], Value::Null);
        }
    }
    assert_eq!(
        alerts("bucket=all")
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["total"],
        2
    );
    for invalid in [
        "ref=refs/tags/release&pr_number=2",
        "ref=refs/tags/release&branch=release",
        "ref=release",
        "ref=refs/tags/",
    ] {
        assert_eq!(
            alerts(invalid).send().await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
    }
    let inventory: Value = refs("?limit=1&offset=1")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        inventory["total"], 3,
        "unscanned main is not in the inventory"
    );
    assert_eq!(inventory["items"][0]["git_ref"], "refs/tags/release");
    assert_eq!(inventory["default_ref"], "refs/heads/release");

    server.shutdown().await;
}

#[allow(clippy::too_many_arguments)]
async fn upload_json_scan(
    client: &Client,
    base: &str,
    project_slug: &str,
    token: &str,
    commit_sha: &str,
    ref_name: &str,
    mode: &str,
    pr_number: Option<i32>,
    pr_base_branch: Option<&str>,
    idempotency_key: &str,
    body: &Value,
) -> String {
    let mut req = client
        .post(format!(
            "{base}/api/v1/projects/default/{project_slug}/scans"
        ))
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .header(CONTENT_TYPE, "application/json")
        .header("X-Ephor-Commit-Sha", commit_sha)
        .header("X-Ephor-Ref", ref_name)
        .header("X-Ephor-Mode", mode)
        .header("Idempotency-Key", idempotency_key);
    if let Some(pr) = pr_number {
        req = req.header("X-Ephor-Pr-Number", pr.to_string());
    }
    if let Some(base_branch) = pr_base_branch {
        req = req.header("X-Ephor-Pr-Base-Branch", base_branch);
    }
    let resp = req.json(body).send().await.expect("upload scan");
    assert_eq!(
        resp.status(),
        StatusCode::ACCEPTED,
        "expected 202 Accepted for {idempotency_key}"
    );
    let doc: Value = resp.json().await.expect("202 json");
    doc["scan_run_id"]
        .as_str()
        .expect("scan_run_id")
        .to_string()
}

#[allow(clippy::too_many_arguments)]
fn make_finding(
    pillar: Pillar,
    rule_id: &str,
    file: &str,
    line: u32,
    severity: Severity,
    fp: &str,
    engine: &str,
    fixed_version: Option<&str>,
) -> Finding {
    Finding {
        pillar,
        rule_id: rule_id.to_string(),
        title: format!("Title {rule_id}"),
        message: format!("Message {rule_id}"),
        severity,
        location: Location {
            file: file.to_string(),
            start_line: line,
            end_line: Some(line),
            start_column: Some(1),
            end_column: Some(20),
        },
        fingerprint: fp.to_string(),
        engine: engine.to_string(),
        snippet: Some("vulnerable_call(user_input)".to_string()),
        remediation: Some(Remediation {
            summary: format!("Fix {rule_id}"),
            fixed_version: fixed_version.map(str::to_string),
            reference_url: Some("https://example.com/advisory".to_string()),
        }),
        metadata: BTreeMap::from([("cwe".to_string(), "CWE-89".to_string())]),
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn worker_correlates_tracked_branch_alert_lifecycle_fixed_rules_suppressions_and_payload_retention(
) {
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
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;
    create_project(&client, base, &admin, "lifecycle-app", "Lifecycle App").await;
    let token = create_token(&client, base, &admin, "ci-lifecycle", Some("lifecycle-app")).await;

    let fp_sast = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let fp_sca = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let fp_supp = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    // Scan 1 (full, all 3 pillars succeeded): opens SAST + SCA and records SuppressedInCode.
    let report_1 = ScanReport {
        schema_version: 1,
        target: ".".to_string(),
        findings: vec![
            make_finding(
                Pillar::Sast,
                "sast.py.sqli",
                "src/db.py",
                42,
                Severity::High,
                fp_sast,
                "opengrep",
                None,
            ),
            make_finding(
                Pillar::Sca,
                "CVE-2026-0001",
                "Cargo.lock",
                120,
                Severity::Medium,
                fp_sca,
                "osv-scanner",
                Some("2.4.0"),
            ),
        ],
        suppressed: vec![SuppressedFinding {
            finding: make_finding(
                Pillar::Sast,
                "sast.py.eval",
                "src/legacy.py",
                10,
                Severity::Low,
                fp_supp,
                "opengrep",
                None,
            ),
            source: SuppressionSource::Inline,
            reason: "audited legacy parser".to_string(),
        }],
        outcomes: vec![
            EngineOutcome {
                engine: "opengrep".to_string(),
                pillar: Pillar::Sast,
                status: EngineStatus::Succeeded,
                findings_count: 1,
                duration_ms: 50,
            },
            EngineOutcome {
                engine: "osv-scanner".to_string(),
                pillar: Pillar::Sca,
                status: EngineStatus::Succeeded,
                findings_count: 1,
                duration_ms: 40,
            },
            EngineOutcome {
                engine: "ephor-secrets".to_string(),
                pillar: Pillar::Secrets,
                status: EngineStatus::Succeeded,
                findings_count: 0,
                duration_ms: 30,
            },
        ],
        warnings: Vec::new(),
        dependency_graphs: None,
        summary: ScanSummary::default(),
    };

    let scan_1_id = upload_json_scan(
        &client,
        base,
        "lifecycle-app",
        &token,
        "commit-001",
        "main",
        "full",
        None,
        None,
        "lc-1",
        &serde_json::to_value(&report_1).expect("val"),
    )
    .await;
    let scan_1 = wait_for_scan_terminal(&client, base, &token, &scan_1_id).await;
    assert_eq!(scan_1["status"], "completed");
    assert_eq!(scan_1["raw_payload_purged"], true);

    // Confirm raw_payload is actually NULL in PostgreSQL.
    let raw_is_null: bool =
        sqlx::query_scalar("SELECT raw_payload IS NULL FROM scan_runs WHERE id = $1")
            .bind(Uuid::parse_str(&scan_1_id).expect("uuid"))
            .fetch_one(server.pool())
            .await
            .expect("query raw_payload");
    assert!(
        raw_is_null,
        "raw_payload must be purged on successful completion"
    );

    // Inspect initial persisted alerts.
    let (sast_alert_id, sast_first_seen_at, sast_first_commit, sast_presence): (
        Uuid,
        DateTime<Utc>,
        String,
        String,
    ) = sqlx::query_as(
        "SELECT id, first_seen_at, first_seen_commit, presence
         FROM alerts WHERE fingerprint = $1 AND tracked_branch_id IS NOT NULL",
    )
    .bind(fp_sast)
    .fetch_one(server.pool())
    .await
    .expect("sast alert");
    assert_eq!(sast_first_commit, "commit-001");
    assert_eq!(sast_presence, "open");

    let (supp_presence, supp_source, supp_reason): (String, Option<String>, Option<String>) =
        sqlx::query_as(
            "SELECT presence, suppression_source, suppression_reason
             FROM alerts WHERE fingerprint = $1",
        )
        .bind(fp_supp)
        .fetch_one(server.pool())
        .await
        .expect("suppressed alert");
    assert_eq!(supp_presence, "suppressed_in_code");
    assert_eq!(supp_source.as_deref(), Some("inline"));
    assert_eq!(supp_reason.as_deref(), Some("audited legacy parser"));

    // Verify append-only trigger blocks direct UPDATE and DELETE on alert_events.
    let update_err = sqlx::query("UPDATE alert_events SET actor_label = 'tampered'")
        .execute(server.pool())
        .await;
    assert!(
        update_err.is_err(),
        "UPDATE on alert_events must be rejected"
    );
    let delete_err = sqlx::query("DELETE FROM alert_events WHERE alert_id = $1")
        .bind(sast_alert_id)
        .execute(server.pool())
        .await;
    assert!(
        delete_err.is_err(),
        "direct DELETE on alert_events must be rejected"
    );

    // Scan 2 (full): SAST shifts line 42 -> 58 and upgrades severity High -> Critical.
    let mut report_2 = report_1.clone();
    report_2.findings[0].location.start_line = 58;
    report_2.findings[0].severity = Severity::Critical;
    let scan_2_id = upload_json_scan(
        &client,
        base,
        "lifecycle-app",
        &token,
        "commit-002",
        "main",
        "full",
        None,
        None,
        "lc-2",
        &serde_json::to_value(&report_2).expect("val"),
    )
    .await;
    let scan_2 = wait_for_scan_terminal(&client, base, &token, &scan_2_id).await;
    assert_eq!(scan_2["status"], "completed");

    let (
        updated_first_at,
        updated_first_commit,
        updated_last_commit,
        updated_line,
        updated_severity,
    ): (DateTime<Utc>, String, String, i32, String) = sqlx::query_as(
        "SELECT first_seen_at, first_seen_commit, last_seen_commit, start_line, severity
         FROM alerts WHERE id = $1",
    )
    .bind(sast_alert_id)
    .fetch_one(server.pool())
    .await
    .expect("updated sast alert");
    assert_eq!(
        updated_first_at, sast_first_seen_at,
        "first_seen_at must be immutable"
    );
    assert_eq!(
        updated_first_commit, "commit-001",
        "first_seen_commit must be immutable"
    );
    assert_eq!(updated_last_commit, "commit-002");
    assert_eq!(updated_line, 58);
    assert_eq!(updated_severity, "critical");

    // Scan 3 (`--only sast`, full, SAST succeeded with 0 findings; SCA NOT run):
    // SAST alerts MUST close to Fixed, while SCA alert MUST remain Open!
    let report_3 = ScanReport {
        schema_version: 1,
        target: ".".to_string(),
        findings: Vec::new(),
        suppressed: report_1.suppressed.clone(),
        outcomes: vec![EngineOutcome {
            engine: "opengrep".to_string(),
            pillar: Pillar::Sast,
            status: EngineStatus::Succeeded,
            findings_count: 0,
            duration_ms: 45,
        }],
        warnings: Vec::new(),
        dependency_graphs: None,
        summary: ScanSummary::default(),
    };
    let scan_3_id = upload_json_scan(
        &client,
        base,
        "lifecycle-app",
        &token,
        "commit-003",
        "main",
        "full",
        None,
        None,
        "lc-3",
        &serde_json::to_value(&report_3).expect("val"),
    )
    .await;
    assert_eq!(
        wait_for_scan_terminal(&client, base, &token, &scan_3_id).await["status"],
        "completed"
    );

    let (sast_after_3, sast_fixed_at): (String, Option<DateTime<Utc>>) =
        sqlx::query_as("SELECT presence, fixed_at FROM alerts WHERE id = $1")
            .bind(sast_alert_id)
            .fetch_one(server.pool())
            .await
            .expect("sast after scan 3");
    assert_eq!(sast_after_3, "fixed");
    assert!(sast_fixed_at.is_some());

    let sca_after_3: String =
        sqlx::query_scalar("SELECT presence FROM alerts WHERE fingerprint = $1")
            .bind(fp_sca)
            .fetch_one(server.pool())
            .await
            .expect("sca after scan 3");
    assert_eq!(
        sca_after_3, "open",
        "--only sast scan must NEVER close SCA alerts"
    );

    // Scan 4 (full, SCA engine FAILED with 0 findings): SCA alert MUST remain Open!
    let report_4 = ScanReport {
        schema_version: 1,
        target: ".".to_string(),
        findings: Vec::new(),
        suppressed: Vec::new(),
        outcomes: vec![EngineOutcome {
            engine: "osv-scanner".to_string(),
            pillar: Pillar::Sca,
            status: EngineStatus::Failed {
                reason: "offline database missing".to_string(),
            },
            findings_count: 0,
            duration_ms: 10,
        }],
        warnings: Vec::new(),
        dependency_graphs: None,
        summary: ScanSummary::default(),
    };
    let scan_4_id = upload_json_scan(
        &client,
        base,
        "lifecycle-app",
        &token,
        "commit-004",
        "main",
        "full",
        None,
        None,
        "lc-4",
        &serde_json::to_value(&report_4).expect("val"),
    )
    .await;
    assert_eq!(
        wait_for_scan_terminal(&client, base, &token, &scan_4_id).await["status"],
        "completed"
    );
    let sca_after_4: String =
        sqlx::query_scalar("SELECT presence FROM alerts WHERE fingerprint = $1")
            .bind(fp_sca)
            .fetch_one(server.pool())
            .await
            .expect("sca after failed engine");
    assert_eq!(sca_after_4, "open", "failed engine must NEVER close alerts");

    // Scan 5 (`diff`) & Scan 6 (`staged`) with SCA succeeded and 0 findings: NEVER close SCA alert!
    let empty_sca_ok = ScanReport {
        schema_version: 1,
        target: ".".to_string(),
        findings: Vec::new(),
        suppressed: Vec::new(),
        outcomes: vec![EngineOutcome {
            engine: "osv-scanner".to_string(),
            pillar: Pillar::Sca,
            status: EngineStatus::Succeeded,
            findings_count: 0,
            duration_ms: 12,
        }],
        warnings: Vec::new(),
        dependency_graphs: None,
        summary: ScanSummary::default(),
    };
    for (commit, mode, key) in [
        ("commit-005", "diff", "lc-5"),
        ("commit-006", "staged", "lc-6"),
    ] {
        let sid = upload_json_scan(
            &client,
            base,
            "lifecycle-app",
            &token,
            commit,
            "main",
            mode,
            None,
            None,
            key,
            &serde_json::to_value(&empty_sca_ok).expect("val"),
        )
        .await;
        assert_eq!(
            wait_for_scan_terminal(&client, base, &token, &sid).await["status"],
            "completed"
        );
    }
    let sca_after_diff_staged: String =
        sqlx::query_scalar("SELECT presence FROM alerts WHERE fingerprint = $1")
            .bind(fp_sca)
            .fetch_one(server.pool())
            .await
            .expect("sca after diff/staged");
    assert_eq!(
        sca_after_diff_staged, "open",
        "diff and staged scans must NEVER close TrackedBranch alerts"
    );

    // Scan 7 (full, SAST regression): previously Fixed fp_sast reappears -> Reopened (no duplicate!).
    let report_7 = ScanReport {
        schema_version: 1,
        target: ".".to_string(),
        findings: vec![make_finding(
            Pillar::Sast,
            "sast.py.sqli",
            "src/db.py",
            60,
            Severity::Critical,
            fp_sast,
            "opengrep",
            None,
        )],
        suppressed: report_1.suppressed.clone(),
        outcomes: vec![EngineOutcome {
            engine: "opengrep".to_string(),
            pillar: Pillar::Sast,
            status: EngineStatus::Succeeded,
            findings_count: 1,
            duration_ms: 48,
        }],
        warnings: Vec::new(),
        dependency_graphs: None,
        summary: ScanSummary::default(),
    };
    let scan_7_id = upload_json_scan(
        &client,
        base,
        "lifecycle-app",
        &token,
        "commit-007",
        "main",
        "full",
        None,
        None,
        "lc-7",
        &serde_json::to_value(&report_7).expect("val"),
    )
    .await;
    assert_eq!(
        wait_for_scan_terminal(&client, base, &token, &scan_7_id).await["status"],
        "completed"
    );

    let sast_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alerts WHERE fingerprint = $1")
        .bind(fp_sast)
        .fetch_one(server.pool())
        .await
        .expect("count sast alerts");
    assert_eq!(
        sast_count, 1,
        "reappearing alert must reuse existing row without duplication"
    );

    let (reopened_presence, reopened_count, fixed_at_after, first_commit_after): (
        String,
        i32,
        Option<DateTime<Utc>>,
        String,
    ) = sqlx::query_as(
        "SELECT presence, reopened_count, fixed_at, first_seen_commit FROM alerts WHERE id = $1",
    )
    .bind(sast_alert_id)
    .fetch_one(server.pool())
    .await
    .expect("reopened alert");
    assert_eq!(reopened_presence, "open");
    assert_eq!(reopened_count, 1);
    assert!(fixed_at_after.is_none());
    assert_eq!(first_commit_after, "commit-001");

    let event_types: Vec<String> = sqlx::query_scalar(
        "SELECT event_type FROM alert_events WHERE alert_id = $1 ORDER BY created_at ASC, id ASC",
    )
    .bind(sast_alert_id)
    .fetch_all(server.pool())
    .await
    .expect("alert_events timeline");
    assert_eq!(
        event_types,
        vec!["opened", "severity_changed", "fixed", "reopened"]
    );

    // Scan 8: Malformed ScanReport fails cleanly and retains raw_payload for 7 days.
    let bad_scan_id = upload_json_scan(
        &client,
        base,
        "lifecycle-app",
        &token,
        "commit-bad",
        "main",
        "full",
        None,
        None,
        "lc-bad",
        &json!({ "schema_version": 999, "not_valid": true }),
    )
    .await;
    let bad_scan = wait_for_scan_terminal(&client, base, &token, &bad_scan_id).await;
    assert_eq!(bad_scan["status"], "failed");
    assert!(bad_scan["error_message"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
    assert_eq!(bad_scan["raw_payload_purged"], false);

    let (has_payload, expires_at): (bool, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT raw_payload IS NOT NULL, raw_payload_expires_at FROM scan_runs WHERE id = $1",
    )
    .bind(Uuid::parse_str(&bad_scan_id).expect("uuid"))
    .fetch_one(server.pool())
    .await
    .expect("failed scan raw_payload check");
    assert!(
        has_payload,
        "failed scan must keep raw_payload for 7d debugging"
    );
    let exp = expires_at.expect("raw_payload_expires_at must be set on failure");
    let delta_days = (exp - Utc::now()).num_hours();
    assert!(
        (160..=172).contains(&delta_days),
        "expected ~7 days (168h) retention, got {delta_days}h"
    );

    // Deleting the project cascades alerts and alert_events cleanly despite append-only trigger.
    let del = client
        .delete(format!(
            "{base}/api/v1/organizations/default/projects/lifecycle-app"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .send()
        .await
        .expect("delete project");
    assert_eq!(del.status(), StatusCode::NO_CONTENT);

    server.shutdown().await;
}

#[derive(sqlx::FromRow)]
struct AlertTextRow {
    title: String,
    message: String,
    snippet: Option<String>,
    remediation_summary: Option<String>,
    meta: String,
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn sarif_2_1_0_ingestion_computes_fingerprints_and_redacts_all_raw_secrets_defense_in_depth()
{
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
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;
    create_project(&client, base, &admin, "sarif-app", "SARIF App").await;
    let token = create_token(&client, base, &admin, "ci-sarif", Some("sarif-app")).await;

    // Assemble synthetic test secrets dynamically from fragments so zero raw secret literals exist in source code.
    let fake_aws = ["AKIA", "Z9X8C7V6", "B5N4M3K2"].concat();
    let fake_ghp = ["ghp_", "9a8b7c6d5e4f3g2h", "1j2k3m4n5p6q7r8s9t0u"].concat();
    let fake_db_pass = ["Sup3r", "S3cr3t", "DbP4ss99!"].concat();
    let fake_db_url = format!("postgres://prod_admin:{fake_db_pass}@db.internal:5432/payments");
    let fake_pem = [
        "-----BEGIN ",
        "RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA",
        "1234567890abcdef\n-----END ",
        "RSA PRIVATE KEY-----",
    ]
    .concat();
    let fake_opaque = ["opaque_custom_", "credential_value_", "9988776655443322"].concat();

    let huge_sast_snippet = (0..200)
        .map(|i| format!("let line_{i} = execute_something({i});"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(huge_sast_snippet.len() > 6000);

    let sarif_doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "gitleaks",
                        "version": "8.18.0",
                        "rules": [
                            {
                                "id": "aws-access-token",
                                "shortDescription": { "text": format!("Exposed AWS key {fake_aws}") },
                                "help": { "text": "Revoke and rotate the exposed credential." },
                                "helpUri": "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
                                "defaultConfiguration": { "level": "error" },
                                "properties": {
                                    "security-severity": "9.5",
                                    "tags": ["security", "secrets", "CWE-798"]
                                }
                            },
                            {
                                "id": "generic-db-url",
                                "shortDescription": { "text": "Exposed database connection string" },
                                "defaultConfiguration": { "level": "error" },
                                "properties": { "pillar": "secrets", "tags": ["secrets"] }
                            },
                            {
                                "id": "rsa-private-key",
                                "shortDescription": { "text": "Exposed private key" },
                                "defaultConfiguration": { "level": "error" },
                                "properties": { "pillar": "secrets" }
                            }
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "aws-access-token",
                        "ruleIndex": 0,
                        "level": "error",
                        "message": { "text": format!("Found raw AWS key {fake_aws} and token {fake_ghp}") },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": { "uri": "config/prod.env" },
                                    "region": {
                                        "startLine": 7,
                                        "endLine": 7,
                                        "startColumn": 1,
                                        "endColumn": 45,
                                        "snippet": { "text": format!("AWS_ACCESS_KEY_ID={fake_aws}") }
                                    }
                                }
                            }
                        ],
                        "properties": {
                            "secret": fake_aws,
                            "match": format!("AWS_ACCESS_KEY_ID={fake_aws}"),
                            "raw_token": fake_ghp
                        }
                    },
                    {
                        "ruleId": "generic-db-url",
                        "ruleIndex": 1,
                        "level": "error",
                        "message": { "text": format!("Hardcoded DB URL {fake_db_url}") },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": { "uri": "config/db.toml" },
                                    "region": {
                                        "startLine": 3,
                                        "snippet": { "text": format!("url = \"{fake_db_url}\"") }
                                    }
                                }
                            }
                        ],
                        "properties": { "secret": fake_db_url }
                    },
                    {
                        "ruleId": "rsa-private-key",
                        "ruleIndex": 2,
                        "level": "error",
                        "message": { "text": format!("Private key leaked: {fake_pem}") },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": { "uri": "keys/id_rsa" },
                                    "region": {
                                        "startLine": 1,
                                        "snippet": { "text": fake_pem }
                                    }
                                }
                            }
                        ]
                    }
                ]
            },
            {
                "tool": {
                    "driver": {
                        "name": "opengrep",
                        "rules": [
                            {
                                "id": "sast.rust.cmd-injection",
                                "shortDescription": { "text": "Command injection" },
                                "help": { "text": "Avoid passing user input to shell." },
                                "helpUri": "https://cwe.mitre.org/data/definitions/78.html",
                                "defaultConfiguration": { "level": "error" },
                                "properties": {
                                    "security-severity": "9.2",
                                    "tags": ["security", "sast", "CWE-78"]
                                }
                            }
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "sast.rust.cmd-injection",
                        "ruleIndex": 0,
                        "level": "error",
                        "message": { "text": "Unsanitized command execution" },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": { "uri": "./src/exec.rs" },
                                    "region": {
                                        "startLine": 15,
                                        "endLine": 18,
                                        "snippet": { "text": huge_sast_snippet }
                                    }
                                }
                            }
                        ],
                        "partialFingerprints": {
                            "ephor/v1": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
                        },
                        "properties": {
                            "pillar": "sast",
                            "engine": "opengrep"
                        }
                    },
                    {
                        "ruleId": "sast.rust.cmd-injection",
                        "ruleIndex": 0,
                        "level": "warning",
                        "message": { "text": "Suppressed command call" },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": { "uri": "src/test_helper.rs" },
                                    "region": { "startLine": 9 }
                                }
                            }
                        ],
                        "suppressions": [
                            {
                                "kind": "inSource",
                                "status": "accepted",
                                "justification": "controlled test fixture"
                            }
                        ],
                        "properties": { "pillar": "sast" }
                    }
                ]
            }
        ]
    });

    // Upload SARIF 1 via `application/sarif+json`.
    let resp_1 = client
        .post(format!("{base}/api/v1/projects/default/sarif-app/scans"))
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .header(CONTENT_TYPE, "application/sarif+json")
        .header("X-Ephor-Commit-Sha", "sarif-commit-1")
        .header("X-Ephor-Ref", "main")
        .header("X-Ephor-Mode", "full")
        .header("Idempotency-Key", "sarif-run-1")
        .json(&sarif_doc)
        .send()
        .await
        .expect("upload sarif 1");
    assert_eq!(resp_1.status(), StatusCode::ACCEPTED);
    let scan_1_id = resp_1.json::<Value>().await.expect("json")["scan_run_id"]
        .as_str()
        .expect("id")
        .to_string();
    let scan_1 = wait_for_scan_terminal(&client, base, &token, &scan_1_id).await;
    assert_eq!(
        scan_1["status"], "completed",
        "SARIF scan must succeed, got error: {:?}",
        scan_1["error_message"]
    );
    assert_eq!(scan_1["format"], "sarif");
    assert_eq!(scan_1["raw_payload_purged"], true);

    // Re-upload the SAME SARIF via `?format=sarif` on commit-2: deterministic fingerprints must correlate without duplicates!
    let resp_2 = client
        .post(format!(
            "{base}/api/v1/projects/default/sarif-app/scans?format=sarif"
        ))
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .header(CONTENT_TYPE, "application/json")
        .header("X-Ephor-Commit-Sha", "sarif-commit-2")
        .header("X-Ephor-Ref", "main")
        .header("X-Ephor-Mode", "full")
        .header("Idempotency-Key", "sarif-run-2")
        .json(&sarif_doc)
        .send()
        .await
        .expect("upload sarif 2");
    assert_eq!(resp_2.status(), StatusCode::ACCEPTED);
    let scan_2_id = resp_2.json::<Value>().await.expect("json")["scan_run_id"]
        .as_str()
        .expect("id")
        .to_string();
    assert_eq!(
        wait_for_scan_terminal(&client, base, &token, &scan_2_id).await["status"],
        "completed"
    );

    // Also upload an unredacted native ephor_json Secrets finding (defense-in-depth for native JSON too!).
    let native_secret_report = ScanReport {
        schema_version: 1,
        target: ".".to_string(),
        findings: vec![Finding {
            pillar: Pillar::Secrets,
            rule_id: "custom-opaque-secret".to_string(),
            title: format!("Opaque secret {fake_ghp}"),
            message: format!("Raw token found: {fake_opaque}"),
            severity: Severity::Critical,
            location: Location {
                file: "config/app.yaml".to_string(),
                start_line: 14,
                end_line: Some(14),
                start_column: None,
                end_column: None,
            },
            fingerprint: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
                .to_string(),
            engine: "custom-scanner".to_string(),
            snippet: Some(format!("MY_CUSTOM_TOKEN={fake_opaque}")),
            remediation: Some(Remediation {
                summary: format!("Rotate {fake_ghp} immediately"),
                fixed_version: None,
                reference_url: None,
            }),
            metadata: BTreeMap::from([("secret".to_string(), fake_opaque.clone())]),
        }],
        suppressed: Vec::new(),
        outcomes: vec![EngineOutcome {
            engine: "custom-scanner".to_string(),
            pillar: Pillar::Secrets,
            status: EngineStatus::Succeeded,
            findings_count: 1,
            duration_ms: 5,
        }],
        warnings: Vec::new(),
        dependency_graphs: None,
        summary: ScanSummary::default(),
    };
    let scan_3_id = upload_json_scan(
        &client,
        base,
        "sarif-app",
        &token,
        "native-secret-commit",
        "main",
        "diff",
        None,
        None,
        "native-secret-1",
        &serde_json::to_value(&native_secret_report).expect("val"),
    )
    .await;
    assert_eq!(
        wait_for_scan_terminal(&client, base, &token, &scan_3_id).await["status"],
        "completed"
    );

    // 1. Verify exact alert count (3 SARIF secrets + 1 active SAST + 1 suppressed SAST + 1 native secret = 6, NO duplicates from sarif-run-2!).
    let alert_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alerts")
        .fetch_one(server.pool())
        .await
        .expect("count alerts");
    assert_eq!(
        alert_count, 6,
        "re-ingesting SARIF must correlate deterministically without duplicates"
    );

    // 2. Verify SARIF partialFingerprints["ephor/v1"], severity, metadata CWE, and snippet cap.
    let (sast_sev, sast_file, sast_snippet, sast_meta, sast_first_commit, sast_last_commit): (
        String,
        String,
        Option<String>,
        Value,
        String,
        String,
    ) = sqlx::query_as(
        "SELECT severity, file_path, snippet, metadata_json, first_seen_commit, last_seen_commit
         FROM alerts WHERE fingerprint = $1",
    )
    .bind("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd")
    .fetch_one(server.pool())
    .await
    .expect("sast sarif alert");
    assert_eq!(sast_sev, "critical");
    assert_eq!(sast_file, "src/exec.rs");
    assert_eq!(sast_meta["cwe"], "CWE-78");
    assert_eq!(sast_first_commit, "sarif-commit-1");
    assert_eq!(sast_last_commit, "sarif-commit-2");
    assert!(
        sast_snippet.as_ref().is_some_and(|s| s.len() <= 4096),
        "oversized snippet must be capped so full source code is never stored"
    );

    // 3. Verify suppressed SARIF result mapped to SuppressedInCode.
    let (supp_presence, supp_source, supp_reason): (String, Option<String>, Option<String>) =
        sqlx::query_as(
            "SELECT presence, suppression_source, suppression_reason
             FROM alerts WHERE file_path = 'src/test_helper.rs'",
        )
        .fetch_one(server.pool())
        .await
        .expect("suppressed sarif alert");
    assert_eq!(supp_presence, "suppressed_in_code");
    assert_eq!(supp_source.as_deref(), Some("inline"));
    assert_eq!(supp_reason.as_deref(), Some("controlled test fixture"));

    // 4. Verify AWS secret alert got deterministic 64-char SHA-256 fingerprint and correlated across both runs.
    let (aws_fp, aws_first, aws_last): (String, String, String) = sqlx::query_as(
        "SELECT fingerprint, first_seen_commit, last_seen_commit
         FROM alerts WHERE rule_id = 'aws-access-token'",
    )
    .fetch_one(server.pool())
    .await
    .expect("aws alert");
    assert_eq!(aws_fp.len(), 64);
    assert_eq!(aws_first, "sarif-commit-1");
    assert_eq!(aws_last, "sarif-commit-2");

    // 5. ZERO raw secrets persisted anywhere in alerts, alert_events, or scan_runs!
    let forbidden_secrets = [
        fake_aws.as_str(),
        fake_ghp.as_str(),
        fake_db_pass.as_str(),
        "MIIEpAIBAAKCAQEA1234567890abcdef",
        fake_opaque.as_str(),
    ];

    let all_alert_blobs: Vec<AlertTextRow> = sqlx::query_as(
        "SELECT title, message, snippet, remediation_summary, metadata_json::text AS meta
         FROM alerts",
    )
    .fetch_all(server.pool())
    .await
    .expect("fetch all alerts");
    for row in &all_alert_blobs {
        let combined = format!(
            "{}\n{}\n{}\n{}\n{}",
            row.title,
            row.message,
            row.snippet.as_deref().unwrap_or(""),
            row.remediation_summary.as_deref().unwrap_or(""),
            row.meta
        );
        for secret in &forbidden_secrets {
            assert!(
                !combined.contains(secret),
                "raw secret leaked into alerts row! combined={combined}"
            );
        }
    }

    // Every Secrets alert snippet must carry an explicit redaction marker.
    let secret_snippets: Vec<Option<String>> =
        sqlx::query_scalar("SELECT snippet FROM alerts WHERE pillar = 'secrets'")
            .fetch_all(server.pool())
            .await
            .expect("secret snippets");
    assert_eq!(secret_snippets.len(), 4);
    for snip in secret_snippets {
        let s = snip.expect("secret snippet present");
        assert!(
            s.contains("[REDACTED]") || s.contains("***REDACTED***"),
            "secret snippet must be explicitly redacted, got: {s}"
        );
    }

    let event_blobs: Vec<String> =
        sqlx::query_scalar("SELECT details_json::text FROM alert_events")
            .fetch_all(server.pool())
            .await
            .expect("event blobs");
    for blob in &event_blobs {
        for secret in &forbidden_secrets {
            assert!(
                !blob.contains(secret),
                "raw secret leaked into alert_events: {blob}"
            );
        }
    }

    let scan_blobs: Vec<(String, String, Option<String>, bool)> = sqlx::query_as(
        "SELECT outcomes_json::text, summary_json::text, error_message, raw_payload IS NULL
         FROM scan_runs",
    )
    .fetch_all(server.pool())
    .await
    .expect("scan_run blobs");
    for (outcomes, summary, err_msg, purged) in &scan_blobs {
        assert!(*purged, "raw_payload must be purged on all completed scans");
        let combined = format!(
            "{outcomes}\n{summary}\n{}",
            err_msg.as_deref().unwrap_or("")
        );
        for secret in &forbidden_secrets {
            assert!(
                !combined.contains(secret),
                "raw secret leaked into scan_runs: {combined}"
            );
        }
    }

    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn pr_delta_isolation_quality_gate_thresholds_and_triage_decisions() {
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
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;
    let project = create_project(&client, base, &admin, "pr-gate-app", "PR Gate App").await;
    let project_id: Uuid = project["id"]
        .as_str()
        .expect("project id")
        .parse()
        .expect("uuid");
    let token = create_token(&client, base, &admin, "ci-pr-gate", Some("pr-gate-app")).await;

    let fp_main_high = "1000000000000000000000000000000000000000000000000000000000000001";
    let fp_pr_medium = "2000000000000000000000000000000000000000000000000000000000000002";
    let fp_pr_high = "3000000000000000000000000000000000000000000000000000000000000003";
    let fp_pr_supp_high = "4000000000000000000000000000000000000000000000000000000000000004";
    let fp_triaged_fp = "5000000000000000000000000000000000000000000000000000000000000005";
    let fp_expired_risk = "6000000000000000000000000000000000000000000000000000000000000006";
    let fp_override_med = "7000000000000000000000000000000000000000000000000000000000000007";
    let fp_org_crit_high = "8000000000000000000000000000000000000000000000000000000000000008";

    let sast_ok = vec![EngineOutcome {
        engine: "opengrep".to_string(),
        pillar: Pillar::Sast,
        status: EngineStatus::Succeeded,
        findings_count: 1,
        duration_ms: 20,
    }];

    // 1. Seed baseline `main` with 1 pre-existing High alert.
    let main_report = ScanReport {
        schema_version: 1,
        target: ".".to_string(),
        findings: vec![make_finding(
            Pillar::Sast,
            "sast.main.existing",
            "src/legacy.rs",
            10,
            Severity::High,
            fp_main_high,
            "opengrep",
            None,
        )],
        suppressed: Vec::new(),
        outcomes: sast_ok.clone(),
        warnings: Vec::new(),
        dependency_graphs: None,
        summary: ScanSummary::default(),
    };
    let main_scan_id = upload_json_scan(
        &client,
        base,
        "pr-gate-app",
        &token,
        "main-sha-1",
        "main",
        "full",
        None,
        None,
        "pr-main-seed",
        &serde_json::to_value(&main_report).expect("val"),
    )
    .await;
    let main_scan = wait_for_scan_terminal(&client, base, &token, &main_scan_id).await;
    assert_eq!(main_scan["status"], "completed");
    assert_eq!(main_scan["quality_gate_status"], "fail");

    // 2. PR #101: contains pre-existing main High + new Medium (< default org threshold 'high') -> PASS!
    let pr101_report = ScanReport {
        schema_version: 1,
        target: ".".to_string(),
        findings: vec![
            make_finding(
                Pillar::Sast,
                "sast.main.existing",
                "src/legacy.rs",
                10,
                Severity::High,
                fp_main_high,
                "opengrep",
                None,
            ),
            make_finding(
                Pillar::Sast,
                "sast.pr.medium",
                "src/new_feature.rs",
                25,
                Severity::Medium,
                fp_pr_medium,
                "opengrep",
                None,
            ),
        ],
        suppressed: Vec::new(),
        outcomes: sast_ok.clone(),
        warnings: Vec::new(),
        dependency_graphs: None,
        summary: ScanSummary::default(),
    };
    let pr101_id = upload_json_scan(
        &client,
        base,
        "pr-gate-app",
        &token,
        "pr101-sha-1",
        "feat/pr-101",
        "full",
        Some(101),
        Some("main"),
        "pr-101-run-1",
        &serde_json::to_value(&pr101_report).expect("val"),
    )
    .await;
    let pr101 = wait_for_scan_terminal(&client, base, &token, &pr101_id).await;
    assert_eq!(pr101["status"], "completed");
    assert_eq!(
        pr101["quality_gate_status"], "pass",
        "pre-existing main alert and below-threshold medium must pass PR Security Gate"
    );

    // Verify PR #101 delta contains ONLY fp_pr_medium, and main is untouched!
    let pr101_fps: Vec<String> = sqlx::query_scalar(
        "SELECT fingerprint FROM alerts WHERE project_id = $1 AND pr_number = 101 AND tracked_branch_id IS NULL",
    )
    .bind(project_id)
    .fetch_all(server.pool())
    .await
    .expect("pr101 fps");
    assert_eq!(pr101_fps, vec![fp_pr_medium]);

    let main_fps: Vec<String> = sqlx::query_scalar(
        "SELECT fingerprint FROM alerts WHERE project_id = $1 AND tracked_branch_id IS NOT NULL AND pr_number IS NULL",
    )
    .bind(project_id)
    .fetch_all(server.pool())
    .await
    .expect("main fps");
    assert_eq!(main_fps, vec![fp_main_high]);

    // 3. PR #102 commit 1: introduces a new High finding -> FAIL!
    let pr102_fail_report = ScanReport {
        schema_version: 1,
        target: ".".to_string(),
        findings: vec![
            make_finding(
                Pillar::Sast,
                "sast.main.existing",
                "src/legacy.rs",
                10,
                Severity::High,
                fp_main_high,
                "opengrep",
                None,
            ),
            make_finding(
                Pillar::Sast,
                "sast.pr.high",
                "src/api.rs",
                88,
                Severity::High,
                fp_pr_high,
                "opengrep",
                None,
            ),
        ],
        suppressed: Vec::new(),
        outcomes: sast_ok.clone(),
        warnings: Vec::new(),
        dependency_graphs: None,
        summary: ScanSummary::default(),
    };
    let pr102_run1_id = upload_json_scan(
        &client,
        base,
        "pr-gate-app",
        &token,
        "pr102-sha-1",
        "feat/pr-102",
        "diff",
        Some(102),
        Some("main"),
        "pr-102-run-1",
        &serde_json::to_value(&pr102_fail_report).expect("val"),
    )
    .await;
    let pr102_run1 = wait_for_scan_terminal(&client, base, &token, &pr102_run1_id).await;
    assert_eq!(pr102_run1["quality_gate_status"], "fail");

    // 4. PR #102 commit 2: developer fixes fp_pr_high -> PR #102 flips to PASS while main stays untouched!
    let pr102_fix_report = ScanReport {
        schema_version: 1,
        target: ".".to_string(),
        findings: vec![make_finding(
            Pillar::Sast,
            "sast.main.existing",
            "src/legacy.rs",
            10,
            Severity::High,
            fp_main_high,
            "opengrep",
            None,
        )],
        suppressed: Vec::new(),
        outcomes: sast_ok.clone(),
        warnings: Vec::new(),
        dependency_graphs: None,
        summary: ScanSummary::default(),
    };
    let pr102_run2_id = upload_json_scan(
        &client,
        base,
        "pr-gate-app",
        &token,
        "pr102-sha-2",
        "feat/pr-102",
        "diff",
        Some(102),
        Some("main"),
        "pr-102-run-2",
        &serde_json::to_value(&pr102_fix_report).expect("val"),
    )
    .await;
    let pr102_run2 = wait_for_scan_terminal(&client, base, &token, &pr102_run2_id).await;
    assert_eq!(pr102_run2["quality_gate_status"], "pass");

    // 5. PR #103: introduces a High finding suppressed in code -> SuppressedInCode is non-blocking (PASS).
    let pr103_report = ScanReport {
        schema_version: 1,
        target: ".".to_string(),
        findings: Vec::new(),
        suppressed: vec![SuppressedFinding {
            finding: make_finding(
                Pillar::Sast,
                "sast.pr.suppressed-high",
                "src/safe.rs",
                12,
                Severity::High,
                fp_pr_supp_high,
                "opengrep",
                None,
            ),
            source: SuppressionSource::Inline,
            reason: "validated static constant".to_string(),
        }],
        outcomes: sast_ok.clone(),
        warnings: Vec::new(),
        dependency_graphs: None,
        summary: ScanSummary::default(),
    };
    let pr103_id = upload_json_scan(
        &client,
        base,
        "pr-gate-app",
        &token,
        "pr103-sha-1",
        "feat/pr-103",
        "full",
        Some(103),
        Some("main"),
        "pr-103-run-1",
        &serde_json::to_value(&pr103_report).expect("val"),
    )
    .await;
    let pr103 = wait_for_scan_terminal(&client, base, &token, &pr103_id).await;
    assert_eq!(pr103["quality_gate_status"], "pass");

    // 6. Active TriageDecision (`false_positive`) suppresses Critical PR-delta alert -> PASS!
    sqlx::query(
        "INSERT INTO triage_decisions (project_id, fingerprint, decision, reason, actor_label, is_active)
         VALUES ($1, $2, 'false_positive', 'confirmed false positive by AppSec', 'admin@ephor.local', TRUE)",
    )
    .bind(project_id)
    .bind(fp_triaged_fp)
    .execute(server.pool())
    .await
    .expect("insert active triage decision");

    let pr104_report = ScanReport {
        schema_version: 1,
        target: ".".to_string(),
        findings: vec![make_finding(
            Pillar::Sast,
            "sast.pr.triaged-crit",
            "src/auth.rs",
            44,
            Severity::Critical,
            fp_triaged_fp,
            "opengrep",
            None,
        )],
        suppressed: Vec::new(),
        outcomes: sast_ok.clone(),
        warnings: Vec::new(),
        dependency_graphs: None,
        summary: ScanSummary::default(),
    };
    let pr104_id = upload_json_scan(
        &client,
        base,
        "pr-gate-app",
        &token,
        "pr104-sha-1",
        "feat/pr-104",
        "full",
        Some(104),
        Some("main"),
        "pr-104-run-1",
        &serde_json::to_value(&pr104_report).expect("val"),
    )
    .await;
    let pr104 = wait_for_scan_terminal(&client, base, &token, &pr104_id).await;
    assert_eq!(
        pr104["quality_gate_status"], "pass",
        "active project triage decision must exclude finding from blocking Security Gate"
    );

    // 7. EXPIRED AcceptedRisk TriageDecision MUST NOT suppress PR Security Gate -> FAIL!
    sqlx::query(
        "INSERT INTO triage_decisions
            (project_id, fingerprint, decision, reason, expires_at, actor_label, is_active)
         VALUES ($1, $2, 'accepted_risk', 'temporary waiver expired', now() - INTERVAL '1 hour', 'admin@ephor.local', TRUE)",
    )
    .bind(project_id)
    .bind(fp_expired_risk)
    .execute(server.pool())
    .await
    .expect("insert expired triage decision");

    let pr105_report = ScanReport {
        schema_version: 1,
        target: ".".to_string(),
        findings: vec![make_finding(
            Pillar::Sast,
            "sast.pr.expired-risk",
            "src/billing.rs",
            91,
            Severity::High,
            fp_expired_risk,
            "opengrep",
            None,
        )],
        suppressed: Vec::new(),
        outcomes: sast_ok.clone(),
        warnings: Vec::new(),
        dependency_graphs: None,
        summary: ScanSummary::default(),
    };
    let pr105_id = upload_json_scan(
        &client,
        base,
        "pr-gate-app",
        &token,
        "pr105-sha-1",
        "feat/pr-105",
        "full",
        Some(105),
        Some("main"),
        "pr-105-run-1",
        &serde_json::to_value(&pr105_report).expect("val"),
    )
    .await;
    let pr105 = wait_for_scan_terminal(&client, base, &token, &pr105_id).await;
    assert_eq!(
        pr105["quality_gate_status"], "fail",
        "expired AcceptedRisk must fail Security Gate"
    );

    // 8. Project-level Security Gate override (`medium`) overrides Org default (`high`) -> Medium FAILS!
    let patch_proj = client
        .patch(format!(
            "{base}/api/v1/organizations/default/projects/pr-gate-app"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "quality_gate_min_severity": "medium" }))
        .send()
        .await
        .expect("patch project qg");
    assert_eq!(patch_proj.status(), StatusCode::OK);

    let pr106_report = ScanReport {
        schema_version: 1,
        target: ".".to_string(),
        findings: vec![make_finding(
            Pillar::Sast,
            "sast.pr.override-med",
            "src/handler.rs",
            31,
            Severity::Medium,
            fp_override_med,
            "opengrep",
            None,
        )],
        suppressed: Vec::new(),
        outcomes: sast_ok.clone(),
        warnings: Vec::new(),
        dependency_graphs: None,
        summary: ScanSummary::default(),
    };
    let pr106_id = upload_json_scan(
        &client,
        base,
        "pr-gate-app",
        &token,
        "pr106-sha-1",
        "feat/pr-106",
        "full",
        Some(106),
        Some("main"),
        "pr-106-run-1",
        &serde_json::to_value(&pr106_report).expect("val"),
    )
    .await;
    let pr106 = wait_for_scan_terminal(&client, base, &token, &pr106_id).await;
    assert_eq!(
        pr106["quality_gate_status"], "fail",
        "project override 'medium' must fail on new Medium PR-delta alert"
    );

    // 9. Clear project override & raise Org default to 'critical' -> High alert PASSES!
    let clear_proj = client
        .patch(format!(
            "{base}/api/v1/organizations/default/projects/pr-gate-app"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "quality_gate_min_severity": null }))
        .send()
        .await
        .expect("clear project qg");
    assert_eq!(clear_proj.status(), StatusCode::OK);

    let patch_org = client
        .patch(format!("{base}/api/v1/organizations/default"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "quality_gate_min_severity": "critical" }))
        .send()
        .await
        .expect("patch org qg");
    assert_eq!(patch_org.status(), StatusCode::OK);

    let pr107_report = ScanReport {
        schema_version: 1,
        target: ".".to_string(),
        findings: vec![make_finding(
            Pillar::Sast,
            "sast.pr.high-under-crit",
            "src/worker.rs",
            55,
            Severity::High,
            fp_org_crit_high,
            "opengrep",
            None,
        )],
        suppressed: Vec::new(),
        outcomes: sast_ok,
        warnings: Vec::new(),
        dependency_graphs: None,
        summary: ScanSummary::default(),
    };
    let pr107_id = upload_json_scan(
        &client,
        base,
        "pr-gate-app",
        &token,
        "pr107-sha-1",
        "feat/pr-107",
        "full",
        Some(107),
        Some("main"),
        "pr-107-run-1",
        &serde_json::to_value(&pr107_report).expect("val"),
    )
    .await;
    let pr107 = wait_for_scan_terminal(&client, base, &token, &pr107_id).await;
    assert_eq!(
        pr107["quality_gate_status"], "pass",
        "org default 'critical' must pass when PR only introduces High finding"
    );

    // Final invariant: throughout all 7 PR scans, `main` TrackedBranch remained 100% untouched!
    let main_after: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT fingerprint, presence, last_seen_commit
         FROM alerts
         WHERE project_id = $1 AND tracked_branch_id IS NOT NULL AND pr_number IS NULL",
    )
    .bind(project_id)
    .fetch_all(server.pool())
    .await
    .expect("main final check");
    assert_eq!(
        main_after,
        vec![(
            fp_main_high.to_string(),
            "open".to_string(),
            "main-sha-1".to_string()
        )],
        "PR scans must NEVER mutate TrackedBranch alerts or metadata"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn post_scan_hook_receives_completion_event_for_downstream_scm_and_webhooks() {
    use std::sync::{Arc, Mutex};

    use ephor_server::ingestion::{
        register_ingestion_handlers_with_hook, PostScanHook, PostScanHookFuture, QualityGateStatus,
        ScanCompletedEvent,
    };
    use ephor_server::worker::{run_worker_loop, JobRegistry, WorkerConfig};
    use sqlx::PgPool;
    use tokio_util::sync::CancellationToken;

    #[derive(Debug, Default)]
    struct CaptureHook {
        events: Arc<Mutex<Vec<ScanCompletedEvent>>>,
    }

    impl PostScanHook for CaptureHook {
        fn on_scan_completed(
            &self,
            _pool: PgPool,
            event: ScanCompletedEvent,
        ) -> PostScanHookFuture {
            let events = Arc::clone(&self.events);
            Box::pin(async move {
                events.lock().expect("lock").push(event);
                Ok(())
            })
        }
    }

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
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;
    create_project(&client, base, &admin, "hook-app", "Hook App").await;
    let token = create_token(&client, base, &admin, "ci-hook", Some("hook-app")).await;

    let report = sample_sast_report(
        "sast.hook.test",
        "src/lib.rs",
        Severity::High,
        "9000000000000000000000000000000000000000000000000000000000000009",
    );
    let scan_id = upload_json_scan(
        &client,
        base,
        "hook-app",
        &token,
        "hook-sha-1",
        "feat/hook",
        "full",
        Some(77),
        Some("main"),
        "hook-run-1",
        &serde_json::to_value(&report).expect("val"),
    )
    .await;

    let captured = Arc::new(Mutex::new(Vec::new()));
    let hook = Arc::new(CaptureHook {
        events: Arc::clone(&captured),
    });
    let mut registry = JobRegistry::new();
    register_ingestion_handlers_with_hook(&mut registry, hook);

    let shutdown = CancellationToken::new();
    let worker = tokio::spawn(run_worker_loop(
        server.pool().clone(),
        Arc::new(registry),
        WorkerConfig {
            poll_interval: Duration::from_millis(15),
            ..WorkerConfig::default()
        },
        shutdown.clone(),
    ));

    let completed = wait_for_scan_terminal(&client, base, &token, &scan_id).await;
    assert_eq!(completed["status"], "completed");

    shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), worker).await;

    let events = captured.lock().expect("lock").clone();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].scan_run_id.to_string(), scan_id);
    assert_eq!(events[0].pr_number, Some(77));
    assert_eq!(events[0].quality_gate_status, QualityGateStatus::Fail);
    assert_eq!(events[0].alerts_opened, 1);

    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn non_pr_scan_rejects_explicit_pr_base_branch_and_never_pollutes_main_tracked_branch() {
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
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;
    create_project(&client, base, &admin, "branch-iso", "Branch Isolation").await;
    let token = create_token(&client, base, &admin, "ci-iso", Some("branch-iso")).await;

    let main_fp = "1212121212121212121212121212121212121212121212121212121212121212";
    let main_report = sample_sast_report("sast.main.vuln", "src/main.rs", Severity::High, main_fp);
    let main_scan_id = upload_json_scan(
        &client,
        base,
        "branch-iso",
        &token,
        "main-sha-1",
        "main",
        "full",
        None,
        None,
        "iso-main-1",
        &serde_json::to_value(&main_report).expect("val"),
    )
    .await;
    assert_eq!(
        wait_for_scan_terminal(&client, base, &token, &main_scan_id).await["status"],
        "completed"
    );

    // 1. Explicit X-Ephor-Pr-Base-Branch header without X-Ephor-Pr-Number -> 400 Bad Request!
    let feat_fp = "3434343434343434343434343434343434343434343434343434343434343434";
    let feat_report = sample_sast_report("sast.feat.vuln", "src/feat.rs", Severity::High, feat_fp);
    let bad_header = client
        .post(format!("{base}/api/v1/projects/default/branch-iso/scans"))
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .header(CONTENT_TYPE, "application/json")
        .header("X-Ephor-Commit-Sha", "feat-sha-1")
        .header("X-Ephor-Ref", "feat/work")
        .header("X-Ephor-Pr-Base-Branch", "main")
        .header("Idempotency-Key", "iso-bad-header")
        .json(&feat_report)
        .send()
        .await
        .expect("upload with pr_base_branch header without pr_number");
    assert_eq!(bad_header.status(), StatusCode::BAD_REQUEST);

    // 2. Explicit envelope context.pr_base_branch without pr_number -> 400 Bad Request!
    let bad_envelope = client
        .post(format!("{base}/api/v1/projects/default/branch-iso/scans"))
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .json(&json!({
            "context": {
                "commit_sha": "feat-sha-2",
                "ref_name": "feat/work",
                "pr_base_branch": "main",
                "mode": "full",
                "idempotency_key": "iso-bad-env"
            },
            "report": feat_report
        }))
        .send()
        .await
        .expect("upload with envelope pr_base_branch without pr_number");
    assert_eq!(bad_envelope.status(), StatusCode::BAD_REQUEST);

    // Verify `main` still has ONLY its original open alert (untouched & unclosed).
    let main_alerts: Vec<(String, String)> = sqlx::query_as(
        "SELECT a.fingerprint, a.presence
         FROM alerts a
         JOIN tracked_branches tb ON tb.id = a.tracked_branch_id
         WHERE tb.name = 'main'",
    )
    .fetch_all(server.pool())
    .await
    .expect("query main alerts");
    assert_eq!(main_alerts, vec![(main_fp.to_string(), "open".to_string())]);

    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn unredacted_sarif_secrets_are_scrubbed_before_persisting_scan_runs_raw_payload() {
    // Worker intentionally DISABLED so `scan_runs.raw_payload` stays persisted in PostgreSQL!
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
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;
    create_project(&client, base, &admin, "raw-scrub", "Raw Scrub").await;
    let token = create_token(&client, base, &admin, "ci-scrub", Some("raw-scrub")).await;

    // Dynamically assembled test secrets (never static literals in source code).
    let fake_aws = ["AKIA", "Q1W2E3R4", "T5Y6U7I8"].concat();
    let fake_ghp = ["ghp_", "1a2b3c4d5e6f7g8h", "9j0k1m2n3p4q5r6s7t8u"].concat();
    let fake_db_pass = ["R4w", "P4yl0ad", "S3cr3t!"].concat();
    let fake_db_url = format!("postgres://svc:{fake_db_pass}@db.internal:5432/app");
    let fake_pem = [
        "-----BEGIN ",
        "RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA",
        "abcdef0123456789\n-----END ",
        "RSA PRIVATE KEY-----",
    ]
    .concat();
    let fake_opaque = ["opaque_raw_payload_", "secret_token_", "445566778899"].concat();

    let sarif_doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "gitleaks",
                    "rules": [{
                        "id": "aws-access-token",
                        "shortDescription": { "text": format!("Exposed AWS key {fake_aws}") },
                        "properties": { "tags": ["secrets"] }
                    }]
                }
            },
            "results": [
                {
                    "ruleId": "aws-access-token",
                    "level": "error",
                    "message": { "text": format!("Leaked {fake_aws} and {fake_ghp} and {fake_db_url}") },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "config/.env" },
                            "region": {
                                "startLine": 5,
                                "snippet": { "text": format!("AWS_ACCESS_KEY_ID={fake_aws}") }
                            }
                        }
                    }],
                    "properties": {
                        "secret": fake_aws,
                        "raw_token": fake_ghp,
                        "custom_opaque": fake_opaque
                    }
                },
                {
                    "ruleId": "custom-opaque-secret",
                    "level": "error",
                    "message": { "text": format!("Opaque credential {fake_opaque}") },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "keys/id_rsa" },
                            "region": {
                                "startLine": 1,
                                "snippet": { "text": fake_pem }
                            },
                            "contextRegion": {
                                "startLine": 1,
                                "snippet": { "text": format!("CUSTOM={fake_opaque}") }
                            }
                        }
                    }],
                    "properties": {
                        "pillar": "secrets",
                        "secret": fake_opaque
                    }
                }
            ]
        }]
    });

    let resp = client
        .post(format!("{base}/api/v1/projects/default/raw-scrub/scans"))
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .header(CONTENT_TYPE, "application/sarif+json")
        .header("X-Ephor-Commit-Sha", "scrub-sha-1")
        .header("X-Ephor-Ref", "main")
        .header("Idempotency-Key", "raw-scrub-sarif-1")
        .json(&sarif_doc)
        .send()
        .await
        .expect("upload unredacted sarif");
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let scan_id: Uuid = resp.json::<Value>().await.expect("json")["scan_run_id"]
        .as_str()
        .expect("id")
        .parse()
        .expect("uuid");

    let raw_bytes: Vec<u8> = sqlx::query_scalar("SELECT raw_payload FROM scan_runs WHERE id = $1")
        .bind(scan_id)
        .fetch_one(server.pool())
        .await
        .expect("raw_payload must exist while queued");
    let raw_text = String::from_utf8(raw_bytes).expect("utf8 json");

    for secret in [
        fake_aws.as_str(),
        fake_ghp.as_str(),
        fake_db_pass.as_str(),
        fake_db_url.as_str(),
        fake_pem.as_str(),
        fake_opaque.as_str(),
    ] {
        assert!(
            !raw_text.contains(secret),
            "plaintext secret MUST NEVER exist in scan_runs.raw_payload: leaked '{secret}' in {raw_text}"
        );
    }

    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn custom_security_gate_evaluates_per_pillar_thresholds_and_alert_limits() {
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
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;
    let created_gate = client
        .post(format!(
            "{base}/api/v1/organizations/default/security-gates"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "Pillar-specific policy",
            "conditions": [
                {
                    "type": "severity_threshold",
                    "pillar": "sca",
                    "minimum_severity": "high"
                },
                {
                    "type": "maximum_alerts",
                    "pillar": "secrets",
                    "severity": "medium",
                    "maximum_count": 0
                }
            ],
            "condition_logic": "and"
        }))
        .send()
        .await
        .expect("create custom Security Gate");
    assert_eq!(created_gate.status(), StatusCode::CREATED);
    let gate: Value = created_gate.json().await.expect("Security Gate JSON");
    let gate_id = gate["id"].as_str().expect("Security Gate ID");

    create_project(&client, base, &admin, "custom-gate-app", "Custom Gate App").await;
    let assigned = client
        .patch(format!(
            "{base}/api/v1/organizations/default/projects/custom-gate-app"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "security_gate_id": gate_id }))
        .send()
        .await
        .expect("assign custom Security Gate");
    assert_eq!(assigned.status(), StatusCode::OK);

    let token = create_token(
        &client,
        base,
        &admin,
        "ci-custom-gate",
        Some("custom-gate-app"),
    )
    .await;
    let outcomes = vec![
        EngineOutcome {
            engine: "opengrep".to_string(),
            pillar: Pillar::Sast,
            status: EngineStatus::Succeeded,
            findings_count: 1,
            duration_ms: 10,
        },
        EngineOutcome {
            engine: "osv-scanner".to_string(),
            pillar: Pillar::Sca,
            status: EngineStatus::Succeeded,
            findings_count: 1,
            duration_ms: 10,
        },
        EngineOutcome {
            engine: "ephor-secrets".to_string(),
            pillar: Pillar::Secrets,
            status: EngineStatus::Succeeded,
            findings_count: 1,
            duration_ms: 10,
        },
    ];

    for (pr_number, pillar, severity, fingerprint, engine, expected_gate_status) in [
        (
            701,
            Pillar::Sast,
            Severity::Critical,
            "a100000000000000000000000000000000000000000000000000000000000001",
            "opengrep",
            "pass",
        ),
        (
            702,
            Pillar::Sca,
            Severity::High,
            "a200000000000000000000000000000000000000000000000000000000000002",
            "osv-scanner",
            "pass",
        ),
        (
            703,
            Pillar::Secrets,
            Severity::Medium,
            "a300000000000000000000000000000000000000000000000000000000000003",
            "ephor-secrets",
            "pass",
        ),
    ] {
        let report = ScanReport {
            schema_version: ScanReport::CURRENT_SCHEMA_VERSION,
            target: ".".to_string(),
            findings: vec![make_finding(
                pillar,
                "custom.gate.test",
                "src/main.rs",
                17,
                severity,
                fingerprint,
                engine,
                None,
            )],
            suppressed: Vec::new(),
            outcomes: outcomes.clone(),
            warnings: Vec::new(),
            dependency_graphs: None,
            summary: ScanSummary::default(),
        };
        let key = format!("custom-gate-pr-{pr_number}");
        let scan_id = upload_json_scan(
            &client,
            base,
            "custom-gate-app",
            &token,
            &format!("custom-gate-sha-{pr_number}"),
            &format!("feat/custom-gate-{pr_number}"),
            "full",
            Some(pr_number),
            Some("main"),
            &key,
            &serde_json::to_value(&report).expect("report JSON"),
        )
        .await;
        let scan = wait_for_scan_terminal(&client, base, &token, &scan_id).await;
        assert_eq!(scan["status"], "completed");
        assert_eq!(scan["quality_gate_status"], expected_gate_status);
    }

    let combined_report = ScanReport {
        schema_version: ScanReport::CURRENT_SCHEMA_VERSION,
        target: ".".to_string(),
        findings: vec![
            make_finding(
                Pillar::Sca,
                "custom.gate.sca",
                "Cargo.lock",
                1,
                Severity::High,
                "a400000000000000000000000000000000000000000000000000000000000004",
                "osv-scanner",
                None,
            ),
            make_finding(
                Pillar::Secrets,
                "custom.gate.secret",
                "src/main.rs",
                42,
                Severity::Medium,
                "a500000000000000000000000000000000000000000000000000000000000005",
                "ephor-secrets",
                None,
            ),
        ],
        suppressed: Vec::new(),
        outcomes: outcomes.clone(),
        warnings: Vec::new(),
        dependency_graphs: None,
        summary: ScanSummary::default(),
    };
    let combined_scan_id = upload_json_scan(
        &client,
        base,
        "custom-gate-app",
        &token,
        "custom-gate-sha-704",
        "feat/custom-gate-704",
        "full",
        Some(704),
        Some("main"),
        "custom-gate-pr-704",
        &serde_json::to_value(&combined_report).expect("combined report JSON"),
    )
    .await;
    let combined_scan = wait_for_scan_terminal(&client, base, &token, &combined_scan_id).await;
    assert_eq!(combined_scan["status"], "completed");
    assert_eq!(
        combined_scan["summary"]["security_gate_condition_logic"],
        "and"
    );
    assert_eq!(
        combined_scan["quality_gate_status"], "fail",
        "AND should fail only when both configured conditions are violated"
    );

    let live_response = client
        .get(format!(
            "{base}/api/v1/projects/default/custom-gate-app/alerts?pr_number=701"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("fetch live Security Gate overview");
    assert_eq!(live_response.status(), StatusCode::OK);
    let live_overview: Value = live_response.json().await.expect("live Security Gate JSON");
    assert_eq!(live_overview["quality_gate"]["status"], "pass");
    assert_eq!(
        live_overview["quality_gate"]["gate_name"],
        "Pillar-specific policy"
    );

    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn mixed_security_gate_expression_evaluates_nested_and_or_groups() {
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
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;
    let expression = json!({
        "operator": "or",
        "children": [
            {
                "type": "group",
                "operator": "and",
                "children": [
                    {
                        "type": "condition",
                        "condition": {
                            "type": "severity_threshold",
                            "pillar": "sca",
                            "minimum_severity": "high"
                        }
                    },
                    {
                        "type": "group",
                        "operator": "or",
                        "children": [
                            {
                                "type": "condition",
                                "condition": {
                                    "type": "maximum_alerts",
                                    "pillar": "secrets",
                                    "severity": "medium",
                                    "maximum_count": 0
                                }
                            },
                            {
                                "type": "condition",
                                "condition": {
                                    "type": "severity_threshold",
                                    "pillar": "sast",
                                    "minimum_severity": "critical"
                                }
                            }
                        ]
                    }
                ]
            },
            {
                "type": "condition",
                "condition": {
                    "type": "maximum_alerts",
                    "pillar": "secrets",
                    "severity": "critical",
                    "maximum_count": 0
                }
            }
        ]
    });
    let created_gate = client
        .post(format!(
            "{base}/api/v1/organizations/default/security-gates"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "Mixed nested policy",
            "expression": expression
        }))
        .send()
        .await
        .expect("create mixed Security Gate");
    assert_eq!(created_gate.status(), StatusCode::CREATED);
    let gate: Value = created_gate.json().await.expect("Security Gate JSON");
    assert_eq!(gate["expression"], expression);

    create_project(&client, base, &admin, "mixed-gate-app", "Mixed Gate App").await;
    let assigned = client
        .patch(format!(
            "{base}/api/v1/organizations/default/projects/mixed-gate-app"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "security_gate_id": gate["id"] }))
        .send()
        .await
        .expect("assign mixed Security Gate");
    assert_eq!(assigned.status(), StatusCode::OK);

    let token = create_token(
        &client,
        base,
        &admin,
        "ci-mixed-gate",
        Some("mixed-gate-app"),
    )
    .await;
    let outcomes = vec![
        EngineOutcome {
            engine: "opengrep".to_string(),
            pillar: Pillar::Sast,
            status: EngineStatus::Succeeded,
            findings_count: 1,
            duration_ms: 10,
        },
        EngineOutcome {
            engine: "osv-scanner".to_string(),
            pillar: Pillar::Sca,
            status: EngineStatus::Succeeded,
            findings_count: 1,
            duration_ms: 10,
        },
        EngineOutcome {
            engine: "ephor-secrets".to_string(),
            pillar: Pillar::Secrets,
            status: EngineStatus::Succeeded,
            findings_count: 1,
            duration_ms: 10,
        },
    ];
    let cases = [
        (
            801,
            vec![make_finding(
                Pillar::Sca,
                "mixed.gate.sca",
                "Cargo.lock",
                1,
                Severity::High,
                "b100000000000000000000000000000000000000000000000000000000000001",
                "osv-scanner",
                None,
            )],
            "pass",
            0,
        ),
        (
            802,
            vec![
                make_finding(
                    Pillar::Sca,
                    "mixed.gate.sca",
                    "Cargo.lock",
                    1,
                    Severity::High,
                    "b200000000000000000000000000000000000000000000000000000000000002",
                    "osv-scanner",
                    None,
                ),
                make_finding(
                    Pillar::Secrets,
                    "mixed.gate.secret",
                    "src/main.rs",
                    42,
                    Severity::Medium,
                    "b300000000000000000000000000000000000000000000000000000000000003",
                    "ephor-secrets",
                    None,
                ),
            ],
            "fail",
            2,
        ),
        (
            803,
            vec![make_finding(
                Pillar::Sast,
                "mixed.gate.sast",
                "src/main.rs",
                12,
                Severity::Critical,
                "b400000000000000000000000000000000000000000000000000000000000004",
                "opengrep",
                None,
            )],
            "pass",
            0,
        ),
        (
            804,
            vec![make_finding(
                Pillar::Secrets,
                "mixed.gate.secret",
                "src/main.rs",
                42,
                Severity::Critical,
                "b500000000000000000000000000000000000000000000000000000000000005",
                "ephor-secrets",
                None,
            )],
            "fail",
            1,
        ),
    ];

    for (pr_number, findings, expected_gate_status, expected_blocking_alerts) in cases {
        let report = ScanReport {
            schema_version: ScanReport::CURRENT_SCHEMA_VERSION,
            target: ".".to_string(),
            findings,
            suppressed: Vec::new(),
            outcomes: outcomes.clone(),
            warnings: Vec::new(),
            dependency_graphs: None,
            summary: ScanSummary::default(),
        };
        let key = format!("mixed-gate-pr-{pr_number}");
        let scan_id = upload_json_scan(
            &client,
            base,
            "mixed-gate-app",
            &token,
            &format!("mixed-gate-sha-{pr_number}"),
            &format!("feat/mixed-gate-{pr_number}"),
            "full",
            Some(pr_number),
            Some("main"),
            &key,
            &serde_json::to_value(&report).expect("report JSON"),
        )
        .await;
        let scan = wait_for_scan_terminal(&client, base, &token, &scan_id).await;
        assert_eq!(scan["status"], "completed");
        assert_eq!(
            scan["quality_gate_status"], expected_gate_status,
            "unexpected verdict for PR #{pr_number}"
        );
        assert_eq!(
            scan["summary"]["blocking_alerts"], expected_blocking_alerts,
            "unexpected blocking alert count for PR #{pr_number}"
        );
        assert_eq!(scan["summary"]["security_gate_expression"], expression);
    }

    server.shutdown().await;
}

fn dependency_report(transitive_version: &str, sca_status: EngineStatus) -> ScanReport {
    let mut builder = DependencyGraphBuilder::new("Cargo.lock", Ecosystem::CratesIo);
    let root = builder.add_package(DependencyPackage::new("app", "0.1.0"));
    let direct = builder.add_package(DependencyPackage::new("hyper", "1.0.0"));
    let transitive = builder.add_package(
        DependencyPackage::new("itoa", transitive_version).with_origin(
            PackageOrigin::PrivateRegistry,
            Some("crates.acme.example".to_string()),
        ),
    );
    builder.add_root(root);
    builder.add_edge(root, direct);
    builder.add_edge(direct, transitive);

    let fingerprint = "d".repeat(64);
    let mut finding = make_finding(
        Pillar::Sca,
        "CVE-2026-0042",
        "Cargo.lock",
        3,
        Severity::High,
        &fingerprint,
        "osv-scanner",
        Some("1.0.1"),
    );
    finding.metadata = BTreeMap::from([
        ("ecosystem".to_string(), "crates.io".to_string()),
        ("package".to_string(), "itoa".to_string()),
        ("version".to_string(), "1.0.0".to_string()),
    ]);

    ScanReport {
        schema_version: 1,
        target: ".".to_string(),
        findings: vec![finding],
        suppressed: Vec::new(),
        outcomes: vec![EngineOutcome {
            engine: "osv-scanner".to_string(),
            pillar: Pillar::Sca,
            status: sca_status,
            findings_count: 1,
            duration_ms: 1,
        }],
        warnings: Vec::new(),
        dependency_graphs: Some(vec![builder.finish()]),
        summary: ScanSummary::default(),
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn project_dependencies_keep_the_latest_full_sca_graph_of_each_tracked_branch() {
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
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;
    create_project(&client, base, &admin, "dep-app", "Dependency App").await;
    let token = create_token(&client, base, &admin, "ci-dep", Some("dep-app")).await;
    let url = format!("{base}/api/v1/organizations/default/projects/dep-app/dependencies");
    let get = |query: &'static str| {
        let request = client
            .get(format!("{url}{query}"))
            .header(COOKIE, &admin.cookie);
        async move {
            let response = request.send().await.expect("get dependencies");
            assert_eq!(response.status(), StatusCode::OK);
            response.json::<Value>().await.expect("dependencies json")
        }
    };

    let empty = get("").await;
    assert_eq!(empty["ref_name"], "main");
    assert!(empty["collected_at"].is_null());
    assert_eq!(empty["graphs"], json!([]));

    // Only the successful full SCA scans of the branch itself replace its graph.
    let uploads = [
        (
            "dep-001",
            "main",
            "full",
            None,
            EngineStatus::Succeeded,
            "1.0.0",
        ),
        (
            "dep-002",
            "feat/x",
            "full",
            Some(5),
            EngineStatus::Succeeded,
            "2.0.0",
        ),
        (
            "dep-003",
            "main",
            "diff",
            None,
            EngineStatus::Succeeded,
            "3.0.0",
        ),
        (
            "dep-004",
            "main",
            "full",
            None,
            EngineStatus::Failed {
                reason: "OSV unavailable".to_string(),
            },
            "4.0.0",
        ),
    ];
    for (commit, ref_name, mode, pr_number, status, version) in uploads {
        let report = serde_json::to_value(dependency_report(version, status)).expect("json");
        let scan_id = upload_json_scan(
            &client,
            base,
            "dep-app",
            &token,
            commit,
            ref_name,
            mode,
            pr_number,
            pr_number.map(|_| "main"),
            commit,
            &report,
        )
        .await;
        let scan = wait_for_scan_terminal(&client, base, &token, &scan_id).await;
        assert_eq!(scan["status"], "completed", "{commit}");
    }

    let response = get("?branch=main").await;
    assert_eq!(response["commit_sha"], "dep-001");
    let graph = &response["graphs"][0];
    assert_eq!(graph["ecosystem"], "crates.io");
    assert_eq!(graph["completeness"], "complete");
    assert_eq!(graph["edges"], json!([[0, 1], [1, 2]]));
    assert_eq!(graph["packages"][2]["origin"], "private_registry");
    assert_eq!(graph["packages"][2]["registry_host"], "crates.acme.example");
    let vulnerability = &response["vulnerabilities"][0];
    assert_eq!(vulnerability["package"], "itoa");
    assert_eq!(vulnerability["version"], "1.0.0");
    assert_eq!(vulnerability["manifest"], "Cargo.lock");
    assert_eq!(vulnerability["triaged"], false);
    assert_eq!(vulnerability["graph"], 0);
    assert_eq!(vulnerability["packages"], json!([2]));

    let report =
        serde_json::to_value(dependency_report("5.0.0", EngineStatus::Succeeded)).expect("json");
    let scan_id = upload_json_scan(
        &client, base, "dep-app", &token, "dep-005", "main", "full", None, None, "dep-005", &report,
    )
    .await;
    wait_for_scan_terminal(&client, base, &token, &scan_id).await;
    let updated = get("?ref=refs/heads/main").await;
    assert_eq!(updated["commit_sha"], "dep-005");
    assert_eq!(updated["graphs"][0]["packages"][2]["version"], "5.0.0");

    let unknown = get("?branch=never-scanned").await;
    assert!(unknown["collected_at"].is_null());

    let anonymous = client.get(&url).send().await.expect("anonymous request");
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    // Members of another organization never see the graphs.
    for (path, body) in [
        (
            "organizations",
            json!({ "slug": "other-org", "name": "Other Org" }),
        ),
        (
            "organizations/other-org/users",
            json!({
                "email": "outsider@acme.test",
                "display_name": "Outsider",
                "password": "Outsider-Passw0rd!",
                "role": "admin",
            }),
        ),
    ] {
        let created = client
            .post(format!("{base}/api/v1/{path}"))
            .header(COOKIE, &admin.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &admin.csrf)
            .json(&body)
            .send()
            .await
            .expect("create");
        assert_eq!(created.status(), StatusCode::CREATED, "{path}");
    }
    let outsider = login_as(&client, base, "outsider@acme.test", "Outsider-Passw0rd!").await;
    let refused = client
        .get(&url)
        .header(COOKIE, &outsider.cookie)
        .send()
        .await
        .expect("outsider request");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);

    server.shutdown().await;
}

/// Maven report where `log4j` is only visible through registry resolution.
fn maven_report(completeness: GraphCompleteness, with_log4j: bool) -> ScanReport {
    let log4j = "org.apache.logging.log4j:log4j-core";
    let mut builder = DependencyGraphBuilder::new("pom.xml", Ecosystem::Maven);
    let root = builder.add_package(DependencyPackage::new("com.example:app", "1.0.0"));
    let direct = builder.add_package(DependencyPackage::new("com.example:web", "1.0.0"));
    builder.add_root(root);
    builder.add_edge(root, direct);
    let mut report = dependency_report("1.0.0", EngineStatus::Succeeded);
    report.findings.clear();
    if with_log4j {
        let transitive = builder.add_package(DependencyPackage::new(log4j, "2.14.1"));
        builder.add_edge(direct, transitive);
        let mut finding = make_finding(
            Pillar::Sca,
            "GHSA-jfh8-c2jp-5v3q",
            "pom.xml",
            1,
            Severity::Critical,
            &"e".repeat(64),
            "osv-scanner",
            Some("2.17.1"),
        );
        finding.metadata = BTreeMap::from([
            ("ecosystem".to_string(), "Maven".to_string()),
            ("package".to_string(), log4j.to_string()),
            ("version".to_string(), "2.14.1".to_string()),
            (REGISTRY_RESOLUTION_KEY.to_string(), "true".to_string()),
        ]);
        report.findings.push(finding);
    }
    builder.degrade(completeness);
    report.dependency_graphs = Some(vec![builder.finish()]);
    report
}

#[tokio::test]
async fn registry_resolved_alerts_are_only_fixed_when_their_absence_is_proven() {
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
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;
    create_project(&client, base, &admin, "mvn-app", "Maven App").await;
    let token = create_token(&client, base, &admin, "ci-mvn", Some("mvn-app")).await;

    let mut without_graphs = maven_report(GraphCompleteness::Flat, false);
    without_graphs.dependency_graphs = None;
    let uploads = [
        (
            "mvn-001",
            maven_report(GraphCompleteness::Complete, true),
            "open",
        ),
        (
            "mvn-002",
            maven_report(GraphCompleteness::Flat, false),
            "open",
        ),
        ("mvn-003", without_graphs, "open"),
        (
            "mvn-004",
            maven_report(GraphCompleteness::Complete, false),
            "fixed",
        ),
    ];
    for (commit, report, expected) in uploads {
        let report = serde_json::to_value(report).expect("json");
        let scan_id = upload_json_scan(
            &client, base, "mvn-app", &token, commit, "main", "full", None, None, commit, &report,
        )
        .await;
        wait_for_scan_terminal(&client, base, &token, &scan_id).await;
        let presence: String = sqlx::query_scalar("SELECT presence FROM alerts")
            .fetch_one(server.pool())
            .await
            .expect("alert");
        assert_eq!(presence, expected, "{commit}");
    }

    server.shutdown().await;
}
