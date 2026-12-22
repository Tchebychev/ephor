use std::collections::BTreeMap;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use ephor_core::model::{
    EngineOutcome, EngineStatus, Finding, Location, Pillar, Remediation, ScanReport, ScanSummary,
    Severity, SuppressedFinding, SuppressionSource,
};
use ephor_server::test_harness::{TestServer, TestServerOptions};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use uuid::Uuid;

const ADMIN_EMAIL: &str = "admin@ephor.local";
const ADMIN_PASS: &str = "Admin-Triage-Pass-55!";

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
    role: Option<&str>,
) -> Uuid {
    let mut payload = json!({
        "email": email,
        "display_name": name,
        "password": password,
    });
    if let Some(r) = role {
        payload["role"] = json!(r);
    }
    let resp = client
        .post(format!("{base}/api/v1/organizations/default/users"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&payload)
        .send()
        .await
        .expect("create user");
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body: Value = resp.json().await.expect("user json");
    Uuid::parse_str(body["id"].as_str().expect("user id")).expect("valid uuid")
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

async fn assign_project_member(
    client: &Client,
    base: &str,
    admin: &AuthedSession,
    project_slug: &str,
    user_id: Uuid,
    role: &str,
) {
    let resp = client
        .put(format!(
            "{base}/api/v1/organizations/default/projects/{project_slug}/members/{user_id}"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "role": role }))
        .send()
        .await
        .expect("assign project member");
    assert!(
        resp.status().is_success(),
        "assign project member failed: {}",
        resp.status()
    );
}

async fn create_org_token(
    client: &Client,
    base: &str,
    admin: &AuthedSession,
    name: &str,
) -> String {
    let resp = client
        .post(format!("{base}/api/v1/organizations/default/tokens"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "name": name }))
        .send()
        .await
        .expect("create token");
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body: Value = resp.json().await.expect("token json");
    body["raw_token"].as_str().expect("raw_token").to_string()
}

#[allow(clippy::too_many_arguments)]
fn make_finding(
    pillar: Pillar,
    rule_id: &str,
    title: &str,
    file: &str,
    severity: Severity,
    fp: &str,
    snippet: Option<&str>,
    fixed_version: Option<&str>,
    metadata: Vec<(&str, &str)>,
) -> Finding {
    Finding {
        pillar,
        rule_id: rule_id.to_string(),
        title: title.to_string(),
        message: format!("Detailed finding for {rule_id} in {file}"),
        severity,
        location: Location {
            file: file.to_string(),
            start_line: 18,
            end_line: Some(20),
            start_column: Some(1),
            end_column: Some(42),
        },
        fingerprint: fp.to_string(),
        engine: match pillar {
            Pillar::Sast => "opengrep".to_string(),
            Pillar::Sca => "trivy".to_string(),
            Pillar::Secrets => "ephor-secrets".to_string(),
        },
        snippet: snippet.map(str::to_string),
        remediation: Some(Remediation {
            summary: format!("Remediate {rule_id}"),
            fixed_version: fixed_version.map(str::to_string),
            reference_url: Some("https://ephor.dev/docs/remediation".to_string()),
        }),
        metadata: metadata
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    }
}

fn build_report(
    findings: Vec<Finding>,
    suppressed: Vec<SuppressedFinding>,
    pillars: &[Pillar],
) -> ScanReport {
    let mut by_severity = BTreeMap::new();
    let mut by_pillar = BTreeMap::new();
    for f in &findings {
        *by_severity.entry(f.severity).or_insert(0) += 1;
        *by_pillar.entry(f.pillar).or_insert(0) += 1;
    }
    let outcomes = pillars
        .iter()
        .map(|&pillar| EngineOutcome {
            engine: match pillar {
                Pillar::Sast => "opengrep".to_string(),
                Pillar::Sca => "trivy".to_string(),
                Pillar::Secrets => "ephor-secrets".to_string(),
            },
            pillar,
            status: EngineStatus::Succeeded,
            findings_count: by_pillar.get(&pillar).copied().unwrap_or(0),
            duration_ms: 45,
        })
        .collect();

    ScanReport {
        schema_version: ScanReport::CURRENT_SCHEMA_VERSION,
        target: ".".to_string(),
        summary: ScanSummary {
            total_active: findings.len(),
            total_suppressed: suppressed.len(),
            by_severity,
            by_pillar,
            engines_succeeded: pillars.len(),
            engines_failed: 0,
            engines_skipped: 0,
        },
        findings,
        suppressed,
        outcomes,
        warnings: Vec::new(),
        dependency_graphs: None,
    }
}

#[allow(clippy::too_many_arguments)]
async fn ingest_and_wait(
    client: &Client,
    base: &str,
    token: &str,
    project_slug: &str,
    commit_sha: &str,
    ref_name: &str,
    pr_number: Option<i32>,
    report: &ScanReport,
) -> Value {
    let mut req = client
        .post(format!(
            "{base}/api/v1/projects/default/{project_slug}/scans"
        ))
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .header(CONTENT_TYPE, "application/json")
        .header("X-Ephor-Commit-Sha", commit_sha)
        .header("X-Ephor-Ref", ref_name)
        .header("X-Ephor-Mode", "full");
    if let Some(pr) = pr_number {
        req = req
            .header("X-Ephor-Pr-Number", pr.to_string())
            .header("X-Ephor-Pr-Base-Branch", "main");
    }
    let resp = req
        .body(serde_json::to_vec(report).expect("serialize report"))
        .send()
        .await
        .expect("ingest scan");
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let accepted: Value = resp.json().await.expect("accepted json");
    let scan_id = accepted["scan_run_id"].as_str().expect("scan_run_id");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let status_resp = client
            .get(format!("{base}/api/v1/scans/{scan_id}"))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .send()
            .await
            .expect("poll scan");
        assert_eq!(status_resp.status(), StatusCode::OK);
        let body: Value = status_resp.json().await.expect("scan json");
        let status = body["status"].as_str().expect("status");
        if status == "completed" {
            return body;
        }
        assert_ne!(status, "failed", "scan failed unexpectedly: {body}");
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for scan {scan_id} to complete"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn alert_search_filtering_pagination_bucket_counts_detail_and_rbac_scoping() {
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

    create_project(&client, base, &admin, "app-alpha", "App Alpha").await;
    create_project(&client, base, &admin, "app-beta", "App Beta").await;

    let alpha_only_id = create_user(
        &client,
        base,
        &admin,
        "alpha-viewer@ephor.local",
        "Alpha Viewer",
        "Alpha-View-Pass-55!",
        None,
    )
    .await;
    assign_project_member(&client, base, &admin, "app-alpha", alpha_only_id, "viewer").await;
    let alpha_viewer = login_as(
        &client,
        base,
        "alpha-viewer@ephor.local",
        "Alpha-View-Pass-55!",
    )
    .await;

    let token = create_org_token(&client, base, &admin, "ci-ingest").await;

    // Scan 1 on app-alpha main: SAST Critical (to be fixed later), SCA High (CVE), Secrets High (open), SAST Medium (suppressed in code).
    let f_fixed = make_finding(
        Pillar::Sast,
        "sast.rs.eval",
        "Dynamic eval usage",
        "src/eval.rs",
        Severity::Critical,
        "aaaa111111111111111111111111111111111111111111111111111111111111",
        Some("eval(user_input)"),
        None,
        vec![("cwe", "CWE-95")],
    );
    let f_sca = make_finding(
        Pillar::Sca,
        "sca.openssl.overflow",
        "Buffer overflow in openssl",
        "Cargo.lock",
        Severity::High,
        "aaaa222222222222222222222222222222222222222222222222222222222222",
        Some("openssl = \"0.10.1\""),
        Some("0.10.66"),
        vec![("cve", "CVE-2026-9999"), ("package", "openssl")],
    );
    let f_secret = make_finding(
        Pillar::Secrets,
        "secrets.aws.access-key",
        "Hardcoded AWS key",
        "config/deploy.env",
        Severity::Critical,
        "aaaa333333333333333333333333333333333333333333333333333333333333",
        Some("AWS_ACCESS_KEY_ID=AKIA***REDACTED***"),
        None,
        vec![("category", "cloud-key")],
    );
    let f_suppressed = SuppressedFinding {
        finding: make_finding(
            Pillar::Sast,
            "sast.py.sqli",
            "SQL injection in legacy query",
            "src/legacy_db.py",
            Severity::Medium,
            "aaaa444444444444444444444444444444444444444444444444444444444444",
            Some("cursor.execute(query) # ephor:ignore[sast.py.sqli]"),
            None,
            vec![("cwe", "CWE-89")],
        ),
        source: SuppressionSource::Inline,
        reason: "sanitized upstream".to_string(),
    };

    let report1 = build_report(
        vec![f_fixed, f_sca.clone(), f_secret.clone()],
        vec![f_suppressed.clone()],
        &[Pillar::Sast, Pillar::Sca, Pillar::Secrets],
    );
    ingest_and_wait(
        &client,
        base,
        &token,
        "app-alpha",
        "commit-alpha-1",
        "main",
        None,
        &report1,
    )
    .await;

    // Scan 2 on app-alpha main: fixes `f_fixed` so we have open + suppressed + fixed buckets on main!
    let report2 = build_report(
        vec![f_sca.clone(), f_secret.clone()],
        vec![f_suppressed.clone()],
        &[Pillar::Sast, Pillar::Sca, Pillar::Secrets],
    );
    ingest_and_wait(
        &client,
        base,
        &token,
        "app-alpha",
        "commit-alpha-2",
        "main",
        None,
        &report2,
    )
    .await;

    // PR #42 delta scan on app-alpha introducing one new High SAST finding.
    let f_pr = make_finding(
        Pillar::Sast,
        "sast.js.xss",
        "Reflected XSS in search view",
        "web/search.tsx",
        Severity::High,
        "aaaa555555555555555555555555555555555555555555555555555555555555",
        Some("div.innerHTML = query"),
        None,
        vec![("cwe", "CWE-79")],
    );
    let pr_report = build_report(vec![f_sca, f_pr], vec![], &[Pillar::Sast, Pillar::Sca]);
    let pr_scan = ingest_and_wait(
        &client,
        base,
        &token,
        "app-alpha",
        "commit-pr-42",
        "feat/search",
        Some(42),
        &pr_report,
    )
    .await;
    assert_eq!(pr_scan["quality_gate_status"], "fail");

    // Scan on app-beta main: 1 Low SAST finding (should be hidden from alpha-viewer!).
    let f_beta = make_finding(
        Pillar::Sast,
        "sast.go.debug-log",
        "Debug logging left enabled",
        "cmd/beta/main.go",
        Severity::Low,
        "bbbb111111111111111111111111111111111111111111111111111111111111",
        Some("log.Debug(req)"),
        None,
        vec![],
    );
    let beta_report = build_report(vec![f_beta], vec![], &[Pillar::Sast]);
    ingest_and_wait(
        &client,
        base,
        &token,
        "app-beta",
        "commit-beta-1",
        "main",
        None,
        &beta_report,
    )
    .await;

    // 1. Unauthenticated access -> 401.
    let unauth = client
        .get(format!("{base}/api/v1/organizations/default/alerts"))
        .send()
        .await
        .expect("unauth alerts");
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. Admin sees all tracked-branch alerts across app-alpha + app-beta (5 total), EXCLUDING PR #42 delta!
    let org_all: Value = client
        .get(format!("{base}/api/v1/organizations/default/alerts"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("org alerts")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(org_all["total"], 5);
    assert_eq!(org_all["bucket_counts"]["open"], 3); // sca, secret (alpha) + debug-log (beta)
    assert_eq!(org_all["bucket_counts"]["suppressed"], 1); // sqli (alpha)
    assert_eq!(org_all["bucket_counts"]["triaged"], 0);
    assert_eq!(org_all["bucket_counts"]["fixed"], 1); // eval (alpha)
    assert_eq!(org_all["bucket_counts"]["all"], 5);
    assert_eq!(org_all["quality_gate"]["status"], "fail");

    // 3. Combined filtering: project + pillar + severity + bucket.
    let filtered: Value = client
        .get(format!(
            "{base}/api/v1/organizations/default/alerts?project=app-alpha&pillar=sca&severity=high&bucket=open"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("filtered alerts")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(filtered["total"], 1);
    assert_eq!(filtered["items"][0]["rule_id"], "sca.openssl.overflow");
    assert_eq!(filtered["items"][0]["bucket"], "open");
    assert_eq!(filtered["items"][0]["fixed_version"], "0.10.66");

    // 4. Case-insensitive text search across metadata (CVE / CWE), file_path, rule_id.
    let by_cve: Value = client
        .get(format!(
            "{base}/api/v1/organizations/default/alerts?q=cve-2026-9999"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("search cve")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(by_cve["total"], 1);
    assert_eq!(by_cve["items"][0]["rule_id"], "sca.openssl.overflow");

    let cwe_matches: Value = client
        .get(format!(
            "{base}/api/v1/organizations/default/alerts?q=cwe-89&bucket=suppressed"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("search cwe")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(cwe_matches["total"], 1);
    assert_eq!(cwe_matches["items"][0]["rule_id"], "sast.py.sqli");
    assert_eq!(cwe_matches["items"][0]["presence"], "suppressed_in_code");
    assert_eq!(cwe_matches["items"][0]["bucket"], "suppressed");

    // 5. Pagination (limit + offset) preserves total and bucket_counts.
    let page1: Value = client
        .get(format!(
            "{base}/api/v1/projects/default/app-alpha/alerts?limit=2&offset=0"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("page 1")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(page1["total"], 4);
    assert_eq!(page1["items"].as_array().expect("items").len(), 2);
    assert_eq!(page1["bucket_counts"]["all"], 4);

    let page2: Value = client
        .get(format!(
            "{base}/api/v1/projects/default/app-alpha/alerts?limit=2&offset=2"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("page 2")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(page2["total"], 4);
    assert_eq!(page2["items"].as_array().expect("items").len(), 2);
    assert_ne!(page1["items"][0]["id"], page2["items"][0]["id"]);

    // 6. PR delta scope query + PR Security Gate status.
    let pr_alerts: Value = client
        .get(format!(
            "{base}/api/v1/projects/default/app-alpha/alerts?pr_number=42"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("pr alerts")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(pr_alerts["total"], 1);
    assert_eq!(pr_alerts["items"][0]["rule_id"], "sast.js.xss");
    assert_eq!(pr_alerts["items"][0]["pr_number"], 42);
    assert_eq!(pr_alerts["quality_gate"]["status"], "fail");
    assert_eq!(pr_alerts["quality_gate"]["blocking_alerts"], 1);
    assert_eq!(pr_alerts["quality_gate"]["pr_number"], 42);

    // 7. RBAC project scoping: alpha-viewer sees only app-alpha (4 alerts), never app-beta!
    let viewer_org: Value = client
        .get(format!("{base}/api/v1/organizations/default/alerts"))
        .header(COOKIE, &alpha_viewer.cookie)
        .send()
        .await
        .expect("viewer org alerts")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(viewer_org["total"], 4);
    assert!(viewer_org["items"]
        .as_array()
        .expect("items")
        .iter()
        .all(|a| a["project_slug"] == "app-alpha"));

    // alpha-viewer querying app-beta explicitly -> 403 Forbidden.
    let forbidden_beta = client
        .get(format!("{base}/api/v1/projects/default/app-beta/alerts"))
        .header(COOKIE, &alpha_viewer.cookie)
        .send()
        .await
        .expect("forbidden beta");
    assert_eq!(forbidden_beta.status(), StatusCode::FORBIDDEN);

    // Find app-beta alert ID as admin and verify alpha-viewer gets 403 on GET /api/v1/alerts/{id}.
    let beta_list: Value = client
        .get(format!("{base}/api/v1/projects/default/app-beta/alerts"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("admin beta alerts")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    let beta_alert_id = beta_list["items"][0]["id"].as_str().expect("beta id");

    let forbidden_detail = client
        .get(format!("{base}/api/v1/alerts/{beta_alert_id}"))
        .header(COOKIE, &alpha_viewer.cookie)
        .send()
        .await
        .expect("forbidden detail");
    assert_eq!(forbidden_detail.status(), StatusCode::FORBIDDEN);

    // 8. Alert detail endpoint returns redacted snippet, remediation, suppression info, and ordered timeline!
    let supp_id = cwe_matches["items"][0]["id"].as_str().expect("supp id");
    let detail: Value = client
        .get(format!("{base}/api/v1/alerts/{supp_id}"))
        .header(COOKIE, &alpha_viewer.cookie)
        .send()
        .await
        .expect("alert detail")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(detail["id"], supp_id);
    assert_eq!(detail["rule_id"], "sast.py.sqli");
    assert_eq!(detail["presence"], "suppressed_in_code");
    assert_eq!(detail["bucket"], "suppressed");
    assert_eq!(detail["suppression"]["source"], "inline");
    assert_eq!(detail["suppression"]["reason"], "sanitized upstream");
    assert!(detail["active_triage"].is_null());
    assert_eq!(detail["remediation_summary"], "Remediate sast.py.sqli");
    assert!(detail["snippet"]
        .as_str()
        .expect("snippet")
        .contains("cursor.execute"));
    let events = detail["events"].as_array().expect("events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["event_type"], "suppressed_in_code");

    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn triage_rbac_validation_and_comments_enforce_matrix_and_org_policy() {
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
    create_project(&client, base, &admin, "payments", "Payments").await;

    create_user(
        &client,
        base,
        &admin,
        "viewer@ephor.local",
        "Viewer User",
        "Viewer-Triage-55!",
        Some("viewer"),
    )
    .await;
    create_user(
        &client,
        base,
        &admin,
        "dev@ephor.local",
        "Developer User",
        "Dev-Triage-55!",
        Some("developer"),
    )
    .await;
    create_user(
        &client,
        base,
        &admin,
        "seclead@ephor.local",
        "SecLead User",
        "SecLead-Triage-55!",
        Some("security_lead"),
    )
    .await;

    let viewer = login_as(&client, base, "viewer@ephor.local", "Viewer-Triage-55!").await;
    let dev = login_as(&client, base, "dev@ephor.local", "Dev-Triage-55!").await;
    let seclead = login_as(&client, base, "seclead@ephor.local", "SecLead-Triage-55!").await;
    let token = create_org_token(&client, base, &admin, "ci-payments").await;

    let f_sast = make_finding(
        Pillar::Sast,
        "sast.rs.sql",
        "Unparameterized SQL",
        "src/repo.rs",
        Severity::High,
        "cccc111111111111111111111111111111111111111111111111111111111111",
        Some("db.execute(&format!(\"SELECT {x}\"))"),
        None,
        vec![("cwe", "CWE-89")],
    );
    let f_secret = make_finding(
        Pillar::Secrets,
        "secrets.stripe.key",
        "Revoked test credential in history",
        "scripts/old.sh",
        Severity::Critical,
        "cccc222222222222222222222222222222222222222222222222222222222222",
        Some("STRIPE_KEY=[REDACTED]"),
        None,
        vec![],
    );
    let report = build_report(
        vec![f_sast, f_secret],
        vec![],
        &[Pillar::Sast, Pillar::Secrets],
    );
    ingest_and_wait(
        &client,
        base,
        &token,
        "payments",
        "commit-pay-1",
        "main",
        None,
        &report,
    )
    .await;

    let list: Value = client
        .get(format!("{base}/api/v1/projects/default/payments/alerts"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("list alerts")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    let items = list["items"].as_array().expect("items");
    let sast_id = items
        .iter()
        .find(|i| i["rule_id"] == "sast.rs.sql")
        .expect("sast alert")["id"]
        .as_str()
        .expect("id")
        .to_string();
    let secret_id = items
        .iter()
        .find(|i| i["rule_id"] == "secrets.stripe.key")
        .expect("secret alert")["id"]
        .as_str()
        .expect("id")
        .to_string();

    // 1. Missing CSRF token on triage -> 403 csrf_failed.
    let no_csrf = client
        .post(format!("{base}/api/v1/alerts/{sast_id}/triage"))
        .header(COOKIE, &dev.cookie)
        .header(ORIGIN, base)
        .json(&json!({ "decision": "false_positive", "reason": "test" }))
        .send()
        .await
        .expect("no csrf");
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    // 2. Viewer gets 403 on triage, reopen, and comments.
    for (suffix, body) in [
        (
            "triage",
            json!({ "decision": "false_positive", "reason": "viewer attempt" }),
        ),
        ("reopen", json!({ "reason": "viewer reopen" })),
        ("comments", json!({ "body": "viewer comment" })),
    ] {
        let resp = client
            .post(format!("{base}/api/v1/alerts/{sast_id}/{suffix}"))
            .header(COOKIE, &viewer.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &viewer.csrf)
            .json(&body)
            .send()
            .await
            .expect("viewer mutation");
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "viewer must be forbidden on /{suffix}"
        );
    }

    // 3. Validation: empty/whitespace reason -> 400; past expires_at -> 400; expires_at on false_positive -> 400.
    let empty_reason = client
        .post(format!("{base}/api/v1/alerts/{sast_id}/triage"))
        .header(COOKIE, &dev.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &dev.csrf)
        .json(&json!({ "decision": "false_positive", "reason": "   \t  " }))
        .send()
        .await
        .expect("empty reason");
    assert_eq!(empty_reason.status(), StatusCode::BAD_REQUEST);

    let past_expiry = (Utc::now() - ChronoDuration::hours(1)).to_rfc3339();
    let bad_past = client
        .post(format!("{base}/api/v1/alerts/{sast_id}/triage"))
        .header(COOKIE, &seclead.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &seclead.csrf)
        .json(&json!({
            "decision": "accepted_risk",
            "reason": "temporary waiver",
            "expires_at": past_expiry,
        }))
        .send()
        .await
        .expect("past expiry");
    assert_eq!(bad_past.status(), StatusCode::BAD_REQUEST);

    let future_expiry = (Utc::now() + ChronoDuration::days(30)).to_rfc3339();
    let bad_fp_expiry = client
        .post(format!("{base}/api/v1/alerts/{sast_id}/triage"))
        .header(COOKIE, &dev.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &dev.csrf)
        .json(&json!({
            "decision": "false_positive",
            "reason": "static constant",
            "expires_at": future_expiry,
        }))
        .send()
        .await
        .expect("fp expiry");
    assert_eq!(bad_fp_expiry.status(), StatusCode::BAD_REQUEST);

    // 4. Developer can triage `mitigated` (e.g. revoked secret) and add comments (empty comment -> 400).
    let mitigated: Value = client
        .post(format!("{base}/api/v1/alerts/{secret_id}/triage"))
        .header(COOKIE, &dev.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &dev.csrf)
        .json(&json!({
            "decision": "mitigated",
            "reason": "Key revoked in provider IAM and rotated",
        }))
        .send()
        .await
        .expect("dev mitigate")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(mitigated["bucket"], "triaged");
    assert_eq!(mitigated["active_triage"]["decision"], "mitigated");

    let empty_comment = client
        .post(format!("{base}/api/v1/alerts/{sast_id}/comments"))
        .header(COOKIE, &dev.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &dev.csrf)
        .json(&json!({ "body": "   " }))
        .send()
        .await
        .expect("empty comment");
    assert_eq!(empty_comment.status(), StatusCode::BAD_REQUEST);

    let comment_resp = client
        .post(format!("{base}/api/v1/alerts/{sast_id}/comments"))
        .header(COOKIE, &dev.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &dev.csrf)
        .json(&json!({ "body": "Investigating input validation path" }))
        .send()
        .await
        .expect("valid comment");
    assert_eq!(comment_resp.status(), StatusCode::CREATED);
    let comment_body: Value = comment_resp.json().await.expect("comment json");
    assert_eq!(comment_body["event_type"], "commented");
    assert_eq!(comment_body["actor_label"], "dev@ephor.local");
    assert_eq!(
        comment_body["details"]["body"],
        "Investigating input validation path"
    );

    // 5. Developer gets 403 on `accepted_risk` by default!
    let dev_ar_denied = client
        .post(format!("{base}/api/v1/alerts/{sast_id}/triage"))
        .header(COOKIE, &dev.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &dev.csrf)
        .json(&json!({
            "decision": "accepted_risk",
            "reason": "deferring to next sprint",
            "expires_at": future_expiry,
        }))
        .send()
        .await
        .expect("dev accepted_risk denied");
    assert_eq!(dev_ar_denied.status(), StatusCode::FORBIDDEN);

    // 6. SecurityLead IS allowed `accepted_risk`.
    let seclead_ar: Value = client
        .post(format!("{base}/api/v1/alerts/{sast_id}/triage"))
        .header(COOKIE, &seclead.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &seclead.csrf)
        .json(&json!({
            "decision": "accepted_risk",
            "reason": "Compensating WAF rule verified",
            "expires_at": future_expiry,
        }))
        .send()
        .await
        .expect("seclead accepted_risk")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(seclead_ar["bucket"], "triaged");
    assert_eq!(seclead_ar["active_triage"]["decision"], "accepted_risk");
    assert_eq!(
        seclead_ar["active_triage"]["actor_label"],
        "seclead@ephor.local"
    );

    // 7. Reopen as Developer, enable `allow_developer_accepted_risk` on org, then Developer succeeds!
    let reopened: Value = client
        .post(format!("{base}/api/v1/alerts/{sast_id}/reopen"))
        .header(COOKIE, &dev.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &dev.csrf)
        .json(&json!({ "reason": "Re-evaluating with updated scope" }))
        .send()
        .await
        .expect("reopen")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(reopened["bucket"], "open");
    assert!(reopened["active_triage"].is_null());

    let org_patch = client
        .patch(format!("{base}/api/v1/organizations/default"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "allow_developer_accepted_risk": true }))
        .send()
        .await
        .expect("patch org");
    assert_eq!(org_patch.status(), StatusCode::OK);

    let dev_ar_allowed: Value = client
        .post(format!("{base}/api/v1/alerts/{sast_id}/triage"))
        .header(COOKIE, &dev.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &dev.csrf)
        .json(&json!({
            "decision": "accepted_risk",
            "reason": "Allowed by org policy",
            "expires_at": future_expiry,
        }))
        .send()
        .await
        .expect("dev accepted_risk allowed")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(dev_ar_allowed["bucket"], "triaged");
    assert_eq!(dev_ar_allowed["active_triage"]["decision"], "accepted_risk");
    assert_eq!(
        dev_ar_allowed["active_triage"]["actor_label"],
        "dev@ephor.local"
    );

    // 8. Verify AlertEvent timeline order & AuditLog trail!
    let events = dev_ar_allowed["events"].as_array().expect("events");
    let event_types: Vec<&str> = events
        .iter()
        .map(|e| e["event_type"].as_str().expect("event_type"))
        .collect();
    assert_eq!(
        event_types,
        vec!["opened", "commented", "triaged", "reopened", "triaged"]
    );

    let audit_triaged: Value = client
        .get(format!(
            "{base}/api/v1/organizations/default/audit-logs?action=alert.triaged"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("audit triaged")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(audit_triaged["total"], 3);

    let audit_reopened: Value = client
        .get(format!(
            "{base}/api/v1/organizations/default/audit-logs?action=alert.reopened"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("audit reopened")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(audit_reopened["total"], 1);

    let audit_commented: Value = client
        .get(format!(
            "{base}/api/v1/organizations/default/audit-logs?action=alert.commented"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("audit commented")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(audit_commented["total"], 1);

    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn triage_propagates_across_project_fingerprint_from_main_to_pr_and_flips_quality_gate() {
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
    create_project(&client, base, &admin, "billing", "Billing API").await;
    let token = create_org_token(&client, base, &admin, "ci-billing").await;

    let shared_fp = "dddd111111111111111111111111111111111111111111111111111111111111";
    let finding = make_finding(
        Pillar::Sast,
        "sast.py.cmdi",
        "Command injection in invoice worker",
        "src/invoice.py",
        Severity::High,
        shared_fp,
        Some("subprocess.run(cmd, shell=True)"),
        None,
        vec![("cwe", "CWE-78")],
    );
    let report = build_report(vec![finding], vec![], &[Pillar::Sast]);

    // 1. PR #77 scan detects `shared_fp` -> PR Security Gate FAILS.
    let pr_scan = ingest_and_wait(
        &client,
        base,
        &token,
        "billing",
        "commit-pr-77",
        "feat/invoice",
        Some(77),
        &report,
    )
    .await;
    let pr_scan_id = pr_scan["id"].as_str().expect("pr scan id").to_string();
    assert_eq!(pr_scan["quality_gate_status"], "fail");

    // 2. `main` scan also has `shared_fp` -> both `main` and PR #77 have persistent Alert rows for (billing, shared_fp).
    let main_scan = ingest_and_wait(
        &client,
        base,
        &token,
        "billing",
        "commit-main-1",
        "main",
        None,
        &report,
    )
    .await;
    let main_scan_id = main_scan["id"].as_str().expect("main scan id").to_string();
    assert_eq!(main_scan["quality_gate_status"], "fail");

    let main_alerts: Value = client
        .get(format!(
            "{base}/api/v1/projects/default/billing/alerts?branch=main"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("main alerts")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    let main_alert_id = main_alerts["items"][0]["id"]
        .as_str()
        .expect("main alert id")
        .to_string();

    let pr_alerts_before: Value = client
        .get(format!(
            "{base}/api/v1/projects/default/billing/alerts?pr_number=77"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("pr alerts before")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    let pr_alert_id = pr_alerts_before["items"][0]["id"]
        .as_str()
        .expect("pr alert id")
        .to_string();
    assert_ne!(main_alert_id, pr_alert_id);
    assert_eq!(pr_alerts_before["quality_gate"]["status"], "fail");

    // 3. Triage ONLY the `main` alert -> propagates to PR #77 and flips PR Security Gate from FAIL to PASS!
    let triaged: Value = client
        .post(format!("{base}/api/v1/alerts/{main_alert_id}/triage"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "decision": "false_positive",
            "reason": "Command string is static enum constant",
        }))
        .send()
        .await
        .expect("triage main")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(triaged["bucket"], "triaged");

    // PR alert is now triaged with a `triaged` AlertEvent in its timeline!
    let pr_detail: Value = client
        .get(format!("{base}/api/v1/alerts/{pr_alert_id}"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("pr alert detail")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(pr_detail["bucket"], "triaged");
    assert_eq!(pr_detail["active_triage"]["decision"], "false_positive");
    assert!(pr_detail["events"]
        .as_array()
        .expect("pr events")
        .iter()
        .any(|e| e["event_type"] == "triaged"));

    // PR Security Gate on BOTH `GET /api/v1/scans/{pr_scan_id}` and alerts overview flipped to PASS!
    let pr_scan_after: Value = client
        .get(format!("{base}/api/v1/scans/{pr_scan_id}"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("pr scan after triage")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(pr_scan_after["quality_gate_status"], "pass");
    assert_eq!(pr_scan_after["summary"]["blocking_alerts"], 0);

    let main_scan_after: Value = client
        .get(format!("{base}/api/v1/scans/{main_scan_id}"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("main scan after triage")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(main_scan_after["quality_gate_status"], "pass");

    let pr_alerts_after: Value = client
        .get(format!(
            "{base}/api/v1/projects/default/billing/alerts?pr_number=77"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("pr alerts after")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(pr_alerts_after["quality_gate"]["status"], "pass");
    assert_eq!(pr_alerts_after["quality_gate"]["blocking_alerts"], 0);
    assert_eq!(pr_alerts_after["bucket_counts"]["open"], 0);
    assert_eq!(pr_alerts_after["bucket_counts"]["triaged"], 1);

    // 4. Reopen on `main` propagates back to PR #77 and flips PR Security Gate back to FAIL!
    let _reopened: Value = client
        .post(format!("{base}/api/v1/alerts/{main_alert_id}/reopen"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "reason": "Dynamic arg path discovered" }))
        .send()
        .await
        .expect("reopen main")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");

    let pr_scan_reopened: Value = client
        .get(format!("{base}/api/v1/scans/{pr_scan_id}"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("pr scan after reopen")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(pr_scan_reopened["quality_gate_status"], "fail");
    assert_eq!(pr_scan_reopened["summary"]["blocking_alerts"], 1);

    let pr_detail_reopened: Value = client
        .get(format!("{base}/api/v1/alerts/{pr_alert_id}"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("pr detail reopened")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(pr_detail_reopened["bucket"], "open");
    assert!(pr_detail_reopened["active_triage"].is_null());
    assert!(pr_detail_reopened["events"]
        .as_array()
        .expect("events")
        .iter()
        .any(|e| e["event_type"] == "reopened"));

    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn suppressed_in_code_and_ui_triage_coexist_nondestructively() {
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
    create_project(&client, base, &admin, "coexist", "Coexist Repo").await;
    let token = create_org_token(&client, base, &admin, "ci-coexist").await;

    let fp_a = "eeee111111111111111111111111111111111111111111111111111111111111";
    let fp_b = "eeee222222222222222222222222222222222222222222222222222222222222";

    let finding_a = make_finding(
        Pillar::Sast,
        "sast.py.exec",
        "Dynamic exec call",
        "src/plugin.py",
        Severity::High,
        fp_a,
        Some("exec(code) # ephor:ignore[sast.py.exec]"),
        None,
        vec![],
    );
    let finding_b = make_finding(
        Pillar::Sast,
        "sast.py.yaml",
        "Unsafe YAML load",
        "src/config.py",
        Severity::High,
        fp_b,
        Some("yaml.load(data)"),
        None,
        vec![],
    );

    // Scan 1: A is SuppressedInCode (inline), B is Open.
    let report1 = build_report(
        vec![finding_b.clone()],
        vec![SuppressedFinding {
            finding: finding_a.clone(),
            source: SuppressionSource::Inline,
            reason: "sandboxed plugin loader".to_string(),
        }],
        &[Pillar::Sast],
    );
    ingest_and_wait(
        &client,
        base,
        &token,
        "coexist",
        "commit-co-1",
        "main",
        None,
        &report1,
    )
    .await;

    let list1: Value = client
        .get(format!("{base}/api/v1/projects/default/coexist/alerts"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("list1")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    let items1 = list1["items"].as_array().expect("items");
    let id_a = items1
        .iter()
        .find(|i| i["fingerprint"] == fp_a)
        .expect("alert A")["id"]
        .as_str()
        .expect("id A")
        .to_string();
    let id_b = items1
        .iter()
        .find(|i| i["fingerprint"] == fp_b)
        .expect("alert B")["id"]
        .as_str()
        .expect("id B")
        .to_string();

    // Direction A: Triage SuppressedInCode alert A -> bucket becomes `triaged`, presence STAYS `suppressed_in_code`!
    let a_triaged: Value = client
        .post(format!("{base}/api/v1/alerts/{id_a}/triage"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "decision": "false_positive",
            "reason": "Verified AST sandbox prevents escape",
        }))
        .send()
        .await
        .expect("triage A")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(a_triaged["presence"], "suppressed_in_code");
    assert_eq!(a_triaged["bucket"], "triaged");
    assert_eq!(a_triaged["suppression"]["source"], "inline");
    assert_eq!(
        a_triaged["suppression"]["reason"],
        "sandboxed plugin loader"
    );
    assert_eq!(a_triaged["active_triage"]["decision"], "false_positive");

    // Direction B: Triage Open alert B in UI (`mitigated`), then add baseline suppression in Scan 2!
    let b_triaged: Value = client
        .post(format!("{base}/api/v1/alerts/{id_b}/triage"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "decision": "mitigated",
            "reason": "Config files are signed before parse",
        }))
        .send()
        .await
        .expect("triage B")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(b_triaged["presence"], "open");
    assert_eq!(b_triaged["bucket"], "triaged");

    // Scan 2: Both A and B are now reported as SuppressedInCode. Neither UI triage may be lost!
    let report2 = build_report(
        vec![],
        vec![
            SuppressedFinding {
                finding: finding_a,
                source: SuppressionSource::Inline,
                reason: "sandboxed plugin loader".to_string(),
            },
            SuppressedFinding {
                finding: finding_b,
                source: SuppressionSource::Baseline,
                reason: "tracked in legacy baseline".to_string(),
            },
        ],
        &[Pillar::Sast],
    );
    ingest_and_wait(
        &client,
        base,
        &token,
        "coexist",
        "commit-co-2",
        "main",
        None,
        &report2,
    )
    .await;

    let a_after_scan: Value = client
        .get(format!("{base}/api/v1/alerts/{id_a}"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("get A")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(a_after_scan["presence"], "suppressed_in_code");
    assert_eq!(a_after_scan["bucket"], "triaged");
    assert_eq!(a_after_scan["active_triage"]["decision"], "false_positive");
    assert_eq!(a_after_scan["suppression"]["source"], "inline");

    let b_after_scan: Value = client
        .get(format!("{base}/api/v1/alerts/{id_b}"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("get B")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(b_after_scan["presence"], "suppressed_in_code");
    assert_eq!(b_after_scan["bucket"], "triaged");
    assert_eq!(b_after_scan["active_triage"]["decision"], "mitigated");
    assert_eq!(b_after_scan["suppression"]["source"], "baseline");
    let b_events: Vec<&str> = b_after_scan["events"]
        .as_array()
        .expect("events")
        .iter()
        .map(|e| e["event_type"].as_str().expect("event_type"))
        .collect();
    assert_eq!(b_events, vec!["opened", "triaged", "suppressed_in_code"]);

    // Reopening UI triage on A returns it to `suppressed` bucket while keeping `presence == suppressed_in_code`!
    let a_reopened: Value = client
        .post(format!("{base}/api/v1/alerts/{id_a}/reopen"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({}))
        .send()
        .await
        .expect("reopen A")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(a_reopened["presence"], "suppressed_in_code");
    assert_eq!(a_reopened["bucket"], "suppressed");
    assert!(a_reopened["active_triage"].is_null());
    assert_eq!(a_reopened["suppression"]["source"], "inline");

    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn list_projects_returns_exact_sql_aggregated_open_and_critical_counts() {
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
    create_project(&client, base, &admin, "proj-risk", "Risk Project").await;
    create_project(&client, base, &admin, "proj-clean", "Clean Project").await;
    let token = create_org_token(&client, base, &admin, "proj-counts-token").await;

    let crit = make_finding(
        Pillar::Sast,
        "sast.py.sqli",
        "SQL injection",
        "src/db.py",
        Severity::Critical,
        "fp-proj-count-crit-01",
        Some("cursor.execute(f\"{u}\")"),
        None,
        vec![],
    );
    let high = make_finding(
        Pillar::Sca,
        "GHSA-test-1",
        "Vulnerable urllib3",
        "poetry.lock",
        Severity::High,
        "fp-proj-count-high-02",
        Some("urllib3==2.2.3"),
        Some("2.3.1"),
        vec![],
    );
    let supp = make_finding(
        Pillar::Sast,
        "sast.py.exec",
        "Dynamic exec",
        "src/run.py",
        Severity::Critical,
        "fp-proj-count-supp-03",
        Some("exec(cmd)"),
        None,
        vec![],
    );
    let report = build_report(
        vec![crit, high],
        vec![SuppressedFinding {
            finding: supp,
            source: SuppressionSource::Inline,
            reason: "verified safe".to_string(),
        }],
        &[Pillar::Sast, Pillar::Sca],
    );
    ingest_and_wait(
        &client,
        base,
        &token,
        "proj-risk",
        "commit-risk-1",
        "main",
        None,
        &report,
    )
    .await;

    // PR-delta finding must NOT inflate TrackedBranch project counts
    let pr_only = make_finding(
        Pillar::Sast,
        "sast.py.pr-only",
        "PR eval",
        "src/pr.py",
        Severity::Critical,
        "fp-proj-count-pr-04",
        Some("eval(x)"),
        None,
        vec![],
    );
    let pr_report = build_report(vec![pr_only], vec![], &[Pillar::Sast]);
    ingest_and_wait(
        &client,
        base,
        &token,
        "proj-clean",
        "commit-pr-1",
        "refs/pull/9/merge",
        Some(9),
        &pr_report,
    )
    .await;

    let projects: Vec<Value> = client
        .get(format!("{base}/api/v1/organizations/default/projects"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("list projects")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    let risk = projects
        .iter()
        .find(|p| p["slug"] == "proj-risk")
        .expect("proj-risk");
    let clean = projects
        .iter()
        .find(|p| p["slug"] == "proj-clean")
        .expect("proj-clean");
    assert_eq!(risk["open_alerts_count"], 2);
    assert_eq!(risk["critical_alerts_count"], 1);
    assert_eq!(clean["open_alerts_count"], 0);
    assert_eq!(clean["critical_alerts_count"], 0);

    // Triaging the critical alert decrements BOTH open_alerts_count and critical_alerts_count!
    let alerts: Value = client
        .get(format!(
            "{base}/api/v1/projects/default/proj-risk/alerts?severity=critical&bucket=open"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("crit alert")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    let crit_id = alerts["items"][0]["id"].as_str().expect("crit id");
    client
        .post(format!("{base}/api/v1/alerts/{crit_id}/triage"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "decision": "false_positive",
            "reason": "static query",
        }))
        .send()
        .await
        .expect("triage crit")
        .error_for_status()
        .expect("200");

    let projects_after: Vec<Value> = client
        .get(format!("{base}/api/v1/organizations/default/projects"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("list projects after")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    let risk_after = projects_after
        .iter()
        .find(|p| p["slug"] == "proj-risk")
        .expect("proj-risk after");
    assert_eq!(risk_after["open_alerts_count"], 1);
    assert_eq!(risk_after["critical_alerts_count"], 0);

    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn accepted_risk_expiration_returns_alert_to_open_flips_pr_quality_gate_and_is_concurrency_safe(
) {
    use ephor_server::ingestion::register_ingestion_handlers;
    use ephor_server::triage::expire_accepted_risk_decisions;
    use ephor_server::worker::{run_worker_loop, JobRegistry, WorkerConfig};
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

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

    // Start a temporary ingestion worker solely to process the setup scans, then stop it before
    // testing concurrent direct `expire_accepted_risk_decisions` calls deterministically.
    let worker_shutdown = CancellationToken::new();
    let mut registry = JobRegistry::new();
    register_ingestion_handlers(&mut registry);
    let worker_handle = tokio::spawn(run_worker_loop(
        server.pool().clone(),
        Arc::new(registry),
        WorkerConfig {
            poll_interval: Duration::from_millis(15),
            ..WorkerConfig::default()
        },
        worker_shutdown.clone(),
    ));

    let client = Client::new();
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;
    create_project(&client, base, &admin, "expiry-app", "Expiry App").await;
    let token = create_org_token(&client, base, &admin, "ci-expiry").await;

    let fp_expiring = "ffff111111111111111111111111111111111111111111111111111111111111";
    let fp_future = "ffff222222222222222222222222222222222222222222222222222222222222";

    let expiring_finding = make_finding(
        Pillar::Sast,
        "sast.rs.ssrf",
        "Unvalidated outbound URL",
        "src/http.rs",
        Severity::High,
        fp_expiring,
        Some("client.get(user_url)"),
        None,
        vec![("cwe", "CWE-918")],
    );
    let future_finding = make_finding(
        Pillar::Sast,
        "sast.rs.path",
        "Path traversal candidate",
        "src/fs.rs",
        Severity::High,
        fp_future,
        Some("fs::read(path)"),
        None,
        vec![("cwe", "CWE-22")],
    );

    let pr_report = build_report(vec![expiring_finding.clone()], vec![], &[Pillar::Sast]);
    let pr_scan = ingest_and_wait(
        &client,
        base,
        &token,
        "expiry-app",
        "commit-exp-pr-88",
        "feat/outbound",
        Some(88),
        &pr_report,
    )
    .await;
    let pr_scan_id = pr_scan["id"].as_str().expect("pr scan id").to_string();
    assert_eq!(pr_scan["quality_gate_status"], "fail");

    let main_report = build_report(
        vec![expiring_finding, future_finding],
        vec![],
        &[Pillar::Sast],
    );
    ingest_and_wait(
        &client,
        base,
        &token,
        "expiry-app",
        "commit-exp-main-1",
        "main",
        None,
        &main_report,
    )
    .await;

    // Stop setup worker so expiration is driven strictly by our concurrent calls below.
    worker_shutdown.cancel();
    let _ = worker_handle.await;

    let main_list: Value = client
        .get(format!(
            "{base}/api/v1/projects/default/expiry-app/alerts?branch=main"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("main list")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    let items = main_list["items"].as_array().expect("items");
    let expiring_id = items
        .iter()
        .find(|i| i["fingerprint"] == fp_expiring)
        .expect("expiring alert")["id"]
        .as_str()
        .expect("id")
        .to_string();
    let future_id = items
        .iter()
        .find(|i| i["fingerprint"] == fp_future)
        .expect("future alert")["id"]
        .as_str()
        .expect("id")
        .to_string();

    let pr_list: Value = client
        .get(format!(
            "{base}/api/v1/projects/default/expiry-app/alerts?pr_number=88"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("pr list")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    let pr_alert_id = pr_list["items"][0]["id"]
        .as_str()
        .expect("pr alert id")
        .to_string();

    // Triage both as `accepted_risk` with future expiration -> PR #88 Security Gate flips to PASS.
    let exp_triage: Value = client
        .post(format!("{base}/api/v1/alerts/{expiring_id}/triage"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "decision": "accepted_risk",
            "reason": "Temporary 1-hour waiver pending SSRF guard",
            "expires_at": (Utc::now() + ChronoDuration::hours(1)).to_rfc3339(),
        }))
        .send()
        .await
        .expect("triage expiring")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    let expiring_triage_id = Uuid::parse_str(
        exp_triage["active_triage"]["id"]
            .as_str()
            .expect("triage id"),
    )
    .expect("valid uuid");

    let _future_triage: Value = client
        .post(format!("{base}/api/v1/alerts/{future_id}/triage"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "decision": "accepted_risk",
            "reason": "Long-term approved waiver",
            "expires_at": (Utc::now() + ChronoDuration::days(30)).to_rfc3339(),
        }))
        .send()
        .await
        .expect("triage future")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");

    let pr_scan_pass: Value = client
        .get(format!("{base}/api/v1/scans/{pr_scan_id}"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("pr scan pass")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(pr_scan_pass["quality_gate_status"], "pass");

    // Fast-forward `expires_at` of ONLY `expiring_triage_id` into the past.
    sqlx::query(
        "UPDATE triage_decisions SET expires_at = now() - INTERVAL '1 minute' WHERE id = $1",
    )
    .bind(expiring_triage_id)
    .execute(server.pool())
    .await
    .expect("backdate expires_at");

    // Invoke two concurrent expiration sweeps simultaneously (simulating 2 HA worker pods).
    let (res_a, res_b) = tokio::join!(
        expire_accepted_risk_decisions(server.pool()),
        expire_accepted_risk_decisions(server.pool()),
    );
    let sum_a = res_a.expect("sweep a succeeds");
    let sum_b = res_b.expect("sweep b succeeds");

    // Exactly ONE pod must have expired the decision (advisory lock prevents races & duplicates!).
    assert_eq!(sum_a.expired_decisions + sum_b.expired_decisions, 1);
    assert_eq!(sum_a.affected_alerts + sum_b.affected_alerts, 2); // main + PR #88

    // Expiring alert on BOTH main and PR #88 returned to `open` with exactly ONE `triage_expired` event!
    for alert_id in [&expiring_id, &pr_alert_id] {
        let detail: Value = client
            .get(format!("{base}/api/v1/alerts/{alert_id}"))
            .header(COOKIE, &admin.cookie)
            .send()
            .await
            .expect("expired alert detail")
            .error_for_status()
            .expect("200")
            .json()
            .await
            .expect("json");
        assert_eq!(detail["bucket"], "open");
        assert!(detail["active_triage"].is_null());
        let expired_events: Vec<&Value> = detail["events"]
            .as_array()
            .expect("events")
            .iter()
            .filter(|e| e["event_type"] == "triage_expired")
            .collect();
        assert_eq!(
            expired_events.len(),
            1,
            "must record exactly one triage_expired AlertEvent without duplicates"
        );
    }

    // Non-expired future AcceptedRisk remains untouched in `triaged` bucket!
    let future_detail: Value = client
        .get(format!("{base}/api/v1/alerts/{future_id}"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("future detail")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(future_detail["bucket"], "triaged");
    assert_eq!(future_detail["active_triage"]["decision"], "accepted_risk");

    // PR #88 Security Gate flipped BACK from PASS to FAIL!
    let pr_scan_fail: Value = client
        .get(format!("{base}/api/v1/scans/{pr_scan_id}"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("pr scan fail")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(pr_scan_fail["quality_gate_status"], "fail");
    assert_eq!(pr_scan_fail["summary"]["blocking_alerts"], 1);

    // Exactly ONE `triage.expired` AuditLog entry recorded!
    let audit_expired: Value = client
        .get(format!(
            "{base}/api/v1/organizations/default/audit-logs?action=triage.expired"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("audit expired")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(audit_expired["total"], 1);

    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn worker_loop_periodically_expires_accepted_risk_and_openapi_exposes_alert_routes() {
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
    create_project(&client, base, &admin, "auto-exp", "Auto Expiry").await;
    let token = create_org_token(&client, base, &admin, "ci-auto-exp").await;

    // 1. Verify OpenAPI 3.1 contract exposes all alert/triage routes and schemas for #57 SPA.
    let spec: Value = client
        .get(format!("{base}/api/v1/openapi.json"))
        .send()
        .await
        .expect("openapi")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    for pointer in [
        "/paths/~1api~1v1~1organizations~1{org}~1alerts/get",
        "/paths/~1api~1v1~1projects~1{org}~1{project}~1alerts/get",
        "/paths/~1api~1v1~1alerts~1{id}/get",
        "/paths/~1api~1v1~1alerts~1{id}~1triage/post",
        "/paths/~1api~1v1~1alerts~1{id}~1reopen/post",
        "/paths/~1api~1v1~1alerts~1{id}~1comments/post",
        "/components/schemas/AlertListResponse",
        "/components/schemas/AlertDetailResponse",
        "/components/schemas/AlertBucketCounts",
        "/components/schemas/QualityGateOverview",
        "/components/schemas/TriageAlertRequest",
        "/components/schemas/ReopenAlertRequest",
        "/components/schemas/CreateAlertCommentRequest",
        "/components/schemas/EffectiveAlertBucket",
    ] {
        assert!(
            spec.pointer(pointer).is_some(),
            "OpenAPI 3.1 document missing required contract at {pointer}"
        );
    }

    // 2. Ingest PR #99 High finding, triage with short 250ms AcceptedRisk, and wait for the
    //    periodic worker loop to automatically expire it and flip PR #99 back to FAIL!
    let finding = make_finding(
        Pillar::Sast,
        "sast.go.sqli",
        "SQL injection",
        "db/query.go",
        Severity::High,
        "9999111111111111111111111111111111111111111111111111111111111111",
        Some("db.Query(raw)"),
        None,
        vec![],
    );
    let report = build_report(vec![finding], vec![], &[Pillar::Sast]);
    let pr_scan = ingest_and_wait(
        &client,
        base,
        &token,
        "auto-exp",
        "commit-pr-99",
        "feat/auto",
        Some(99),
        &report,
    )
    .await;
    let pr_scan_id = pr_scan["id"].as_str().expect("pr scan id").to_string();
    assert_eq!(pr_scan["quality_gate_status"], "fail");

    let pr_alerts: Value = client
        .get(format!(
            "{base}/api/v1/projects/default/auto-exp/alerts?pr_number=99"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("pr alerts")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    let alert_id = pr_alerts["items"][0]["id"]
        .as_str()
        .expect("alert id")
        .to_string();

    let short_expiry = (Utc::now() + ChronoDuration::milliseconds(250)).to_rfc3339();
    let _triaged: Value = client
        .post(format!("{base}/api/v1/alerts/{alert_id}/triage"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "decision": "accepted_risk",
            "reason": "Short-lived waiver for worker expiration verification",
            "expires_at": short_expiry,
        }))
        .send()
        .await
        .expect("triage short")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");

    // Poll until the background worker loop automatically expires the AcceptedRisk and flips PR #99 back to FAIL.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let scan_now: Value = client
            .get(format!("{base}/api/v1/scans/{pr_scan_id}"))
            .header(COOKIE, &admin.cookie)
            .send()
            .await
            .expect("poll scan")
            .error_for_status()
            .expect("200")
            .json()
            .await
            .expect("json");
        let detail: Value = client
            .get(format!("{base}/api/v1/alerts/{alert_id}"))
            .header(COOKIE, &admin.cookie)
            .send()
            .await
            .expect("poll alert")
            .error_for_status()
            .expect("200")
            .json()
            .await
            .expect("json");

        let has_expired_event = detail["events"]
            .as_array()
            .expect("events")
            .iter()
            .any(|e| e["event_type"] == "triage_expired");

        if detail["bucket"] == "open"
            && scan_now["quality_gate_status"] == "fail"
            && has_expired_event
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for worker loop to expire AcceptedRisk (bucket={}, qg={}, has_event={})",
            detail["bucket"],
            scan_now["quality_gate_status"],
            has_expired_event
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    server.shutdown().await;
}
