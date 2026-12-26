use std::io;
use std::sync::{Arc, Mutex, OnceLock};

use ephor_server::observability::{
    build_json_fmt_layer, global_metrics, otlp_endpoint_from_value, record_outbound_error,
    record_scan_ingested, MetricsRegistry, REQUEST_ID_HEADER,
};
use ephor_server::test_harness::{TestServer, TestServerOptions};
use reqwest::header::{AUTHORIZATION, COOKIE};
use reqwest::StatusCode;
use serde_json::Value;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;

#[derive(Clone, Default)]
struct SharedLogBuffer(Arc<Mutex<Vec<u8>>>);

impl SharedLogBuffer {
    fn contents(&self) -> String {
        let guard = self.0.lock().expect("log buffer mutex poisoned");
        String::from_utf8_lossy(&guard).into_owned()
    }
}

struct BufferWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for BufferWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self.0.lock().expect("log buffer mutex poisoned");
        guard.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn captured_json_logs() -> &'static SharedLogBuffer {
    static LOG_BUFFER: OnceLock<SharedLogBuffer> = OnceLock::new();
    LOG_BUFFER.get_or_init(|| {
        let buf = SharedLogBuffer::default();
        let writer_buf = Arc::clone(&buf.0);
        let _ = tracing_subscriber::registry()
            .with(EnvFilter::new("info"))
            .with(build_json_fmt_layer(move || {
                BufferWriter(Arc::clone(&writer_buf))
            }))
            .try_init();
        buf
    })
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn metrics_listener_exposes_prometheus_metrics_and_public_router_does_not() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        enable_metrics_listener: true,
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let client = reqwest::Client::new();

    // 1. Public API port MUST NOT expose /metrics.
    let public_metrics = client
        .get(format!("{}/metrics", server.base_url()))
        .send()
        .await
        .expect("GET public /metrics should respond");
    assert_eq!(
        public_metrics.status(),
        StatusCode::NOT_FOUND,
        "/metrics must NEVER be exposed on the public Ingress API port"
    );

    // 2. Make real API requests and enqueue pending + dead_letter jobs to observe live gauges.
    let health = client
        .get(format!("{}/healthz", server.base_url()))
        .header(REQUEST_ID_HEADER, "req-observability-123")
        .send()
        .await
        .expect("GET /healthz should succeed");
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(
        health
            .headers()
            .get(REQUEST_ID_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("req-observability-123"),
        "X-Request-Id header must be propagated back on HTTP responses"
    );

    // Also verify server generates a fresh X-Request-Id when client omits it.
    let ready = client
        .get(format!("{}/readyz", server.base_url()))
        .send()
        .await
        .expect("GET /readyz should succeed");
    assert_eq!(ready.status(), StatusCode::OK);
    let generated_id = ready
        .headers()
        .get(REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .expect("server must generate X-Request-Id when missing");
    assert!(
        !generated_id.is_empty(),
        "generated X-Request-Id must be non-empty"
    );

    // Insert 1 overdue pending job (65s old) and 1 dead_letter job directly in PG.
    sqlx::query(
        "INSERT INTO jobs (job_type, payload, status, run_at)
         VALUES ('test_pending', '{}'::jsonb, 'pending', now() - INTERVAL '65 seconds'),
                ('test_dlq', '{}'::jsonb, 'dead_letter', now() - INTERVAL '10 seconds')",
    )
    .execute(server.pool())
    .await
    .expect("seed jobs for queue depth metrics");

    record_scan_ingested("ephor_json", "completed");
    record_outbound_error("webhook");

    // 3. Scrape dedicated internal metrics port.
    let metrics_url = server
        .metrics_base_url()
        .expect("metrics listener must be bound when enable_metrics_listener=true");
    let scrape = client
        .get(format!("{metrics_url}/metrics"))
        .send()
        .await
        .expect("GET internal /metrics should succeed");
    assert_eq!(scrape.status(), StatusCode::OK);
    let content_type = scrape
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        content_type.contains("text/plain"),
        "expected Prometheus text exposition content-type, got {content_type}"
    );

    let body = scrape.text().await.expect("metrics body must be UTF-8");
    for required_metric in [
        "ephor_http_requests_total",
        "ephor_http_request_duration_seconds_bucket",
        "ephor_http_request_duration_seconds_sum",
        "ephor_http_request_duration_seconds_count",
        "ephor_db_pool_connections",
        "ephor_db_pool_idle",
        "ephor_jobs_pending",
        "ephor_jobs_dead_letter",
        "ephor_jobs_oldest_pending_seconds",
        "ephor_scans_ingested_total",
        "ephor_outbound_errors_total",
    ] {
        assert!(
            body.contains(required_metric),
            "missing metric `{required_metric}` in /metrics output:\n{body}"
        );
    }

    assert!(
        body.contains(r#"ephor_http_requests_total{method="GET",path="/healthz",status="200"}"#),
        "expected labeled HTTP request counter for GET /healthz 200:\n{body}"
    );
    assert!(
        body.contains("ephor_jobs_pending 1\n"),
        "expected ephor_jobs_pending 1:\n{body}"
    );
    assert!(
        body.contains("ephor_jobs_dead_letter 1\n"),
        "expected ephor_jobs_dead_letter 1:\n{body}"
    );
    let oldest_age = parse_gauge_value(&body, "ephor_jobs_oldest_pending_seconds")
        .expect("ephor_jobs_oldest_pending_seconds gauge present");
    assert!(
        oldest_age >= 60.0,
        "expected oldest pending job age >= 60s, got {oldest_age}"
    );

    assert!(
        body.contains(r#"ephor_scans_ingested_total{format="ephor_json",status="completed"}"#),
        "expected ephor_scans_ingested_total series:\n{body}"
    );
    assert!(
        body.contains(r#"ephor_outbound_errors_total{target="webhook"}"#),
        "expected ephor_outbound_errors_total series:\n{body}"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn structured_json_logs_propagate_request_and_trace_id_with_zero_secret_leakage() {
    let buf = captured_json_logs();
    let Some(server) = TestServer::spawn().await else {
        return;
    };

    // Dynamically assembled fake secrets so repo secret scanner never sees static literals.
    let bearer_secret = ["ephor", "_tok_", "NEVER_LOG_THIS_BEARER_9999"].join("");
    let cookie_secret = ["ephor_session=", "NEVER_LOG_THIS_COOKIE_8888"].join("");
    let query_secret = ["NEVER_LOG_THIS_QUERY_", "7777"].join("");
    let csrf_secret = ["NEVER_LOG_THIS_CSRF_", "6666"].join("");

    let client = reqwest::Client::new();
    let resp = client
        .get(format!(
            "{}/healthz?token={query_secret}",
            server.base_url()
        ))
        .header(REQUEST_ID_HEADER, "req-json-log-check-42")
        .header(
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )
        .header(AUTHORIZATION, format!("Bearer {bearer_secret}"))
        .header(COOKIE, &cookie_secret)
        .header("x-csrf-token", &csrf_secret)
        .send()
        .await
        .expect("GET /healthz with sensitive headers should succeed");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(REQUEST_ID_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("req-json-log-check-42")
    );

    let logs = buf.contents();
    assert!(
        !logs.is_empty(),
        "expected structured JSON HTTP request logs to be emitted"
    );

    let mut saw_request_log = false;
    for line in logs.lines().filter(|l| !l.trim().is_empty()) {
        let parsed: Value = serde_json::from_str(line)
            .unwrap_or_else(|err| panic!("log line must be valid JSON: {err}\nline={line}"));
        if line.contains("req-json-log-check-42") {
            saw_request_log = true;
            assert!(
                line.contains("4bf92f3577b34da6a3ce929d0e0e4736"),
                "expected W3C trace_id in structured JSON log: {parsed}"
            );
        }
    }
    assert!(
        saw_request_log,
        "expected JSON log entry with request_id `req-json-log-check-42`, got:\n{logs}"
    );

    for forbidden in [
        &bearer_secret,
        "NEVER_LOG_THIS_COOKIE_8888",
        &query_secret,
        &csrf_secret,
    ] {
        assert!(
            !logs.contains(forbidden),
            "SECRET LEAKED INTO STRUCTURED LOGS (`{forbidden}`):\n{logs}"
        );
    }

    server.shutdown().await;
}

#[test]
fn otlp_is_strictly_opt_in_and_disabled_when_endpoint_unset_or_blank() {
    assert_eq!(otlp_endpoint_from_value(None), None);
    assert_eq!(otlp_endpoint_from_value(Some("")), None);
    assert_eq!(otlp_endpoint_from_value(Some("   \t\n ")), None);
    assert_eq!(
        otlp_endpoint_from_value(Some("  http://otel-collector:4318  ")),
        Some("http://otel-collector:4318".to_string())
    );

    // Sanity check standalone MetricsRegistry histogram/counter rendering.
    let reg = MetricsRegistry::new();
    reg.record_http_request("POST", "/api/v1/projects/{org}/{project}/scans", 202, 0.042);
    let rendered = reg.render_text(4, 2, 0, 0, 0.0);
    assert!(rendered.contains("ephor_http_requests_total"));
    assert!(rendered.contains("ephor_http_request_duration_seconds_bucket"));
    let _ = global_metrics();
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn retention_policy_api_is_admin_only_validated_audited_and_in_openapi() {
    let admin_password = ["Admin", "Retention", "Pass", "2026!"].join("-");
    let dev_password = ["Dev", "Retention", "Pass", "2026!"].join("-");
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some("admin@acme.test".to_string()),
        bootstrap_admin_password: Some(admin_password.clone()),
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let client = reqwest::Client::new();
    let (admin_cookie, admin_csrf) = login_session(
        &client,
        server.base_url(),
        "admin@acme.test",
        &admin_password,
    )
    .await;

    // Seed a Developer user to confirm Admin-only RBAC on retention endpoints.
    let create_dev = client
        .post(format!(
            "{}/api/v1/organizations/default/users",
            server.base_url()
        ))
        .header(COOKIE, &admin_cookie)
        .header("origin", server.base_url())
        .header("x-csrf-token", &admin_csrf)
        .json(&serde_json::json!({
            "email": "dev@acme.test",
            "display_name": "Dev User",
            "password": dev_password,
            "role": "developer"
        }))
        .send()
        .await
        .expect("create dev user");
    assert_eq!(create_dev.status(), StatusCode::CREATED);

    let (dev_cookie, dev_csrf) =
        login_session(&client, server.base_url(), "dev@acme.test", &dev_password).await;

    // Developer cannot read or update org retention policy.
    let dev_get = client
        .get(format!(
            "{}/api/v1/organizations/default/retention",
            server.base_url()
        ))
        .header(COOKIE, &dev_cookie)
        .send()
        .await
        .expect("dev GET retention");
    assert_eq!(dev_get.status(), StatusCode::FORBIDDEN);

    let dev_put = client
        .put(format!(
            "{}/api/v1/organizations/default/retention",
            server.base_url()
        ))
        .header(COOKIE, &dev_cookie)
        .header("origin", server.base_url())
        .header("x-csrf-token", &dev_csrf)
        .json(&serde_json::json!({ "failed_payload_retention_days": 14 }))
        .send()
        .await
        .expect("dev PUT retention");
    assert_eq!(dev_put.status(), StatusCode::FORBIDDEN);

    // Admin sees canonical default retention days (7 / 90 / 365 / 365).
    let get_default = client
        .get(format!(
            "{}/api/v1/organizations/default/retention",
            server.base_url()
        ))
        .header(COOKIE, &admin_cookie)
        .send()
        .await
        .expect("admin GET retention");
    assert_eq!(get_default.status(), StatusCode::OK);
    let default_body: Value = get_default.json().await.expect("retention JSON");
    assert_eq!(default_body["failed_payload_retention_days"], 7);
    assert_eq!(default_body["ephemeral_scan_retention_days"], 90);
    assert_eq!(default_body["fixed_alert_retention_days"], 365);
    assert_eq!(default_body["audit_log_retention_days"], 365);
    assert_eq!(default_body["revoked_api_token_retention_days"], 90);

    // Invalid bounds rejected with 400 Bad Request.
    let invalid_zero = client
        .put(format!(
            "{}/api/v1/organizations/default/retention",
            server.base_url()
        ))
        .header(COOKIE, &admin_cookie)
        .header("origin", server.base_url())
        .header("x-csrf-token", &admin_csrf)
        .json(&serde_json::json!({ "fixed_alert_retention_days": 0 }))
        .send()
        .await
        .expect("PUT invalid 0");
    assert_eq!(invalid_zero.status(), StatusCode::BAD_REQUEST);

    let invalid_revoked_token_retention = client
        .put(format!(
            "{}/api/v1/organizations/default/retention",
            server.base_url()
        ))
        .header(COOKIE, &admin_cookie)
        .header("origin", server.base_url())
        .header("x-csrf-token", &admin_csrf)
        .json(&serde_json::json!({ "revoked_api_token_retention_days": 0 }))
        .send()
        .await
        .expect("PUT invalid revoked token retention");
    assert_eq!(
        invalid_revoked_token_retention.status(),
        StatusCode::BAD_REQUEST
    );

    let invalid_high = client
        .put(format!(
            "{}/api/v1/organizations/default/retention",
            server.base_url()
        ))
        .header(COOKIE, &admin_cookie)
        .header("origin", server.base_url())
        .header("x-csrf-token", &admin_csrf)
        .json(&serde_json::json!({ "audit_log_retention_days": 5000 }))
        .send()
        .await
        .expect("PUT invalid 5000");
    assert_eq!(invalid_high.status(), StatusCode::BAD_REQUEST);

    // Admin updates retention policy -> persisted + audited.
    let updated = client
        .put(format!(
            "{}/api/v1/organizations/default/retention",
            server.base_url()
        ))
        .header(COOKIE, &admin_cookie)
        .header("origin", server.base_url())
        .header("x-csrf-token", &admin_csrf)
        .json(&serde_json::json!({
            "failed_payload_retention_days": 14,
            "ephemeral_scan_retention_days": 30,
            "fixed_alert_retention_days": 180,
            "audit_log_retention_days": 90,
            "revoked_api_token_retention_days": 30
        }))
        .send()
        .await
        .expect("admin PUT retention");
    assert_eq!(updated.status(), StatusCode::OK);
    let updated_body: Value = updated.json().await.expect("updated retention JSON");
    assert_eq!(updated_body["failed_payload_retention_days"], 14);
    assert_eq!(updated_body["ephemeral_scan_retention_days"], 30);
    assert_eq!(updated_body["fixed_alert_retention_days"], 180);
    assert_eq!(updated_body["audit_log_retention_days"], 90);
    assert_eq!(updated_body["revoked_api_token_retention_days"], 30);

    // Verify AuditLog captured the retention policy change.
    let audit_resp = client
        .get(format!(
            "{}/api/v1/organizations/default/audit-logs?action=organization.retention_policy.updated",
            server.base_url()
        ))
        .header(COOKIE, &admin_cookie)
        .send()
        .await
        .expect("query audit logs");
    assert_eq!(audit_resp.status(), StatusCode::OK);
    let audit_body: Value = audit_resp.json().await.expect("audit JSON");
    assert_eq!(audit_body["total"], 1);

    // Verify OpenAPI 3.1 documents GET and PUT on /api/v1/organizations/{org}/retention.
    let spec_resp = client
        .get(format!("{}/api/v1/openapi.json", server.base_url()))
        .send()
        .await
        .expect("GET openapi.json");
    assert_eq!(spec_resp.status(), StatusCode::OK);
    let spec: Value = spec_resp.json().await.expect("openapi JSON");
    assert!(
        spec.pointer("/paths/~1api~1v1~1organizations~1{org}~1retention/get")
            .is_some(),
        "OpenAPI spec must document GET /api/v1/organizations/{{org}}/retention"
    );
    assert!(
        spec.pointer("/paths/~1api~1v1~1organizations~1{org}~1retention/put")
            .is_some(),
        "OpenAPI spec must document PUT /api/v1/organizations/{{org}}/retention"
    );

    server.shutdown().await;
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn retention_sweep_purges_expired_data_preserves_all_active_alerts_and_keeps_audit_trigger_enforced(
) {
    let admin_password = ["Admin", "Sweep", "Pass", "2026!"].join("-");
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some("admin@sweep.test".to_string()),
        bootstrap_admin_password: Some(admin_password.clone()),
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let pool = server.pool();
    let org_id = server.default_organization().id;

    // Seed project + default tracked branch.
    let project_id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO projects (organization_id, slug, name, default_branch)
         VALUES ($1, 'retention-app', 'Retention App', 'main')
         RETURNING id",
    )
    .bind(org_id)
    .fetch_one(pool)
    .await
    .expect("seed project");

    let branch_id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO tracked_branches (project_id, name, is_default)
         VALUES ($1, 'main', TRUE)
         RETURNING id",
    )
    .bind(project_id)
    .fetch_one(pool)
    .await
    .expect("seed tracked branch");

    // 1. Failed scan_runs: 1 expired raw_payload (10d old > 7d), 1 fresh raw_payload (2d old < 7d).
    let expired_failed_scan: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO scan_runs (
            project_id, tracked_branch_id, ref_name, commit_sha, mode, format,
            idempotency_key, status, raw_payload, raw_payload_expires_at,
            created_at, updated_at, completed_at
         ) VALUES (
            $1, $2, 'main', 'aaaa', 'full', 'ephor_json',
            'failed-old', 'failed', E'\\\\x6f6c64', now() - INTERVAL '3 days',
            now() - INTERVAL '10 days', now() - INTERVAL '10 days', now() - INTERVAL '10 days'
         ) RETURNING id",
    )
    .bind(project_id)
    .bind(branch_id)
    .fetch_one(pool)
    .await
    .expect("seed expired failed scan");

    let fresh_failed_scan: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO scan_runs (
            project_id, tracked_branch_id, ref_name, commit_sha, mode, format,
            idempotency_key, status, raw_payload, raw_payload_expires_at,
            created_at, updated_at, completed_at
         ) VALUES (
            $1, $2, 'main', 'bbbb', 'full', 'ephor_json',
            'failed-fresh', 'failed', E'\\\\x6e6577', now() + INTERVAL '5 days',
            now() - INTERVAL '2 days', now() - INTERVAL '2 days', now() - INTERVAL '2 days'
         ) RETURNING id",
    )
    .bind(project_id)
    .bind(branch_id)
    .fetch_one(pool)
    .await
    .expect("seed fresh failed scan");

    // 2. Ephemeral PR scan_runs (100d old -> deleted; 10d old -> kept) + old main tracked-branch scan (200d -> kept).
    let expired_pr_scan: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO scan_runs (
            project_id, tracked_branch_id, ref_name, commit_sha, pr_number, mode, format,
            idempotency_key, status, quality_gate_status, created_at, updated_at, completed_at
         ) VALUES (
            $1, NULL, 'feat/old-pr', 'cccc', 42, 'diff', 'ephor_json',
            'pr-old', 'completed', 'pass', now() - INTERVAL '100 days',
            now() - INTERVAL '100 days', now() - INTERVAL '100 days'
         ) RETURNING id",
    )
    .bind(project_id)
    .fetch_one(pool)
    .await
    .expect("seed expired PR scan");

    let fresh_pr_scan: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO scan_runs (
            project_id, tracked_branch_id, ref_name, commit_sha, pr_number, mode, format,
            idempotency_key, status, quality_gate_status, created_at, updated_at, completed_at
         ) VALUES (
            $1, NULL, 'feat/fresh-pr', 'dddd', 43, 'diff', 'ephor_json',
            'pr-fresh', 'completed', 'pass', now() - INTERVAL '10 days',
            now() - INTERVAL '10 days', now() - INTERVAL '10 days'
         ) RETURNING id",
    )
    .bind(project_id)
    .fetch_one(pool)
    .await
    .expect("seed fresh PR scan");

    let old_main_scan: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO scan_runs (
            project_id, tracked_branch_id, ref_name, commit_sha, pr_number, mode, format,
            idempotency_key, status, quality_gate_status, created_at, updated_at, completed_at
         ) VALUES (
            $1, $2, 'main', 'eeee', NULL, 'full', 'ephor_json',
            'main-old', 'completed', 'pass', now() - INTERVAL '200 days',
            now() - INTERVAL '200 days', now() - INTERVAL '200 days'
         ) RETURNING id",
    )
    .bind(project_id)
    .bind(branch_id)
    .fetch_one(pool)
    .await
    .expect("seed old tracked-branch scan");

    // 3. Alerts:
    // - expired Fixed (400d) + alert_event -> MUST be deleted (cascades cleanly)
    // - fresh Fixed (30d) -> MUST be preserved
    // - ancient Open (500d) -> MUST be preserved
    // - ancient SuppressedInCode (500d) -> MUST be preserved
    // - ancient Open with active TriageDecision (500d) -> MUST be preserved
    let expired_fixed_alert = seed_alert(
        pool,
        project_id,
        branch_id,
        "fp-fixed-old",
        "fixed",
        Some(400),
        500,
    )
    .await;
    sqlx::query(
        "INSERT INTO alert_events (alert_id, actor_label, event_type, details_json)
         VALUES ($1, 'system:ingestion', 'fixed', '{}'::jsonb)",
    )
    .bind(expired_fixed_alert)
    .execute(pool)
    .await
    .expect("seed alert event on expired fixed alert");

    let fresh_fixed_alert = seed_alert(
        pool,
        project_id,
        branch_id,
        "fp-fixed-fresh",
        "fixed",
        Some(30),
        200,
    )
    .await;
    let ancient_open_alert = seed_alert(
        pool,
        project_id,
        branch_id,
        "fp-open-ancient",
        "open",
        None,
        500,
    )
    .await;
    let ancient_suppressed_alert = seed_alert(
        pool,
        project_id,
        branch_id,
        "fp-suppressed-ancient",
        "suppressed_in_code",
        None,
        500,
    )
    .await;
    let ancient_triaged_alert = seed_alert(
        pool,
        project_id,
        branch_id,
        "fp-triaged-ancient",
        "open",
        None,
        500,
    )
    .await;
    sqlx::query(
        "INSERT INTO triage_decisions (project_id, fingerprint, decision, reason, actor_label, is_active)
         VALUES ($1, 'fp-triaged-ancient', 'accepted_risk', 'Compensating WAF control', 'admin@sweep.test', TRUE)",
    )
    .bind(project_id)
    .execute(pool)
    .await
    .expect("seed active triage decision");

    // 4. Audit logs: 1 expired (400d > 365d) -> deleted, 1 recent (5d < 365d) -> preserved.
    let expired_audit_id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO audit_logs (organization_id, actor_label, action, target_type, metadata, created_at)
         VALUES ($1, 'admin@sweep.test', 'test.old_event', 'organization', '{}'::jsonb, now() - INTERVAL '400 days')
         RETURNING id",
    )
    .bind(org_id)
    .fetch_one(pool)
    .await
    .expect("seed old audit log");

    let fresh_audit_id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO audit_logs (organization_id, actor_label, action, target_type, metadata, created_at)
         VALUES ($1, 'admin@sweep.test', 'test.fresh_event', 'organization', '{}'::jsonb, now() - INTERVAL '5 days')
         RETURNING id",
    )
    .bind(org_id)
    .fetch_one(pool)
    .await
    .expect("seed fresh audit log");

    // 5. Revoked API tokens: purge after 90 days, preserve recent and non-revoked rows.
    let old_revoked_token_id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO api_tokens (
            organization_id, name, token_prefix, token_hash, revoked_at, created_at
         ) VALUES (
            $1, 'old-revoked-token', 'oldrev01', $2, now() - INTERVAL '91 days', now() - INTERVAL '100 days'
         )
         RETURNING id",
    )
    .bind(org_id)
    .bind("a".repeat(64))
    .fetch_one(pool)
    .await
    .expect("seed expired revoked API token");

    let recent_revoked_token_id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO api_tokens (
            organization_id, name, token_prefix, token_hash, revoked_at, created_at
         ) VALUES (
            $1, 'recent-revoked-token', 'newrev01', $2, now() - INTERVAL '89 days', now() - INTERVAL '100 days'
         )
         RETURNING id",
    )
    .bind(org_id)
    .bind("b".repeat(64))
    .fetch_one(pool)
    .await
    .expect("seed recent revoked API token");

    let old_active_token_id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO api_tokens (
            organization_id, name, token_prefix, token_hash, created_at
         ) VALUES (
            $1, 'old-active-token', 'active01', $2, now() - INTERVAL '500 days'
         )
         RETURNING id",
    )
    .bind(org_id)
    .bind("c".repeat(64))
    .fetch_one(pool)
    .await
    .expect("seed old active API token");

    let revoked_token_audit_id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO audit_logs (
            organization_id, actor_label, action, target_type, target_id, metadata, created_at
         ) VALUES (
            $1, 'admin@sweep.test', 'api_token.revoked', 'api_token', $2,
            '{\"name\":\"old-revoked-token\"}'::jsonb, now() - INTERVAL '100 days'
         )
         RETURNING id",
    )
    .bind(org_id)
    .bind(old_revoked_token_id.to_string())
    .fetch_one(pool)
    .await
    .expect("seed audit row for revoked token");

    // 6. Expired vs active oidc_jti_replay, sessions, oidc_auth_states.
    sqlx::query(
        "INSERT INTO oidc_jti_replay (jti, issuer, expires_at)
         VALUES ('jti-expired', 'https://token.actions.githubusercontent.com', now() - INTERVAL '1 hour'),
                ('jti-active', 'https://token.actions.githubusercontent.com', now() + INTERVAL '1 hour')",
    )
    .execute(pool)
    .await
    .expect("seed oidc_jti_replay");

    let admin_user_id: uuid::Uuid =
        sqlx::query_scalar("SELECT id FROM users WHERE email = 'admin@sweep.test'")
            .fetch_one(pool)
            .await
            .expect("find admin user");

    let expired_session_hash = "a".repeat(64);
    let active_session_hash = "b".repeat(64);
    sqlx::query(
        "INSERT INTO sessions (user_id, token_hash, csrf_token, sliding_expires_at, absolute_expires_at)
         VALUES ($1, $2, 'csrf-expired', now() - INTERVAL '1 hour', now() + INTERVAL '1 hour'),
                ($1, $3, 'csrf-active', now() + INTERVAL '1 hour', now() + INTERVAL '2 hours')",
    )
    .bind(admin_user_id)
    .bind(&expired_session_hash)
    .bind(&active_session_hash)
    .execute(pool)
    .await
    .expect("seed sessions");

    let oidc_provider_id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO oidc_providers (organization_id, slug, display_name, issuer_url, client_id)
         VALUES ($1, 'corp-sso', 'Corp SSO', 'https://idp.corp.local', 'ephor-client')
         RETURNING id",
    )
    .bind(org_id)
    .fetch_one(pool)
    .await
    .expect("seed oidc provider");

    let expired_state_hash = "c".repeat(64);
    let active_state_hash = "d".repeat(64);
    sqlx::query(
        "INSERT INTO oidc_auth_states (state_hash, provider_id, pkce_verifier_enc, nonce, expires_at)
         VALUES ($1, $2, E'\\\\x01', 'nonce-old', now() - INTERVAL '1 hour'),
                ($3, $2, E'\\\\x02', 'nonce-new', now() + INTERVAL '10 minutes')",
    )
    .bind(&expired_state_hash)
    .bind(oidc_provider_id)
    .bind(&active_state_hash)
    .execute(pool)
    .await
    .expect("seed oidc auth states");

    let expired_log_job: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO scan_jobs (
            organization_id, project_id, trigger_kind, ref_kind, ref_short_name,
            requested_pillars, status, finished_at, created_at, updated_at
         ) VALUES (
            $1, $2, 'manual', 'branch', 'logs-expired', ARRAY['sast'], 'succeeded',
            now() - INTERVAL '100 days', now() - INTERVAL '100 days', now() - INTERVAL '100 days'
         )
         RETURNING id",
    )
    .bind(org_id)
    .bind(project_id)
    .fetch_one(pool)
    .await
    .expect("seed expired log ScanJob");
    let fresh_log_job: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO scan_jobs (
            organization_id, project_id, trigger_kind, ref_kind, ref_short_name,
            requested_pillars, status, finished_at, created_at, updated_at
         ) VALUES (
            $1, $2, 'manual', 'branch', 'logs-fresh', ARRAY['sast'], 'succeeded',
            now() - INTERVAL '10 days', now() - INTERVAL '10 days', now() - INTERVAL '10 days'
         )
         RETURNING id",
    )
    .bind(org_id)
    .bind(project_id)
    .fetch_one(pool)
    .await
    .expect("seed fresh log ScanJob");
    let active_log_job: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO scan_jobs (
            organization_id, project_id, trigger_kind, ref_kind, ref_short_name,
            requested_pillars, status, started_at, created_at, updated_at
         ) VALUES (
            $1, $2, 'manual', 'branch', 'logs-active', ARRAY['sast'], 'running',
            now() - INTERVAL '100 days', now() - INTERVAL '100 days', now() - INTERVAL '100 days'
         )
         RETURNING id",
    )
    .bind(org_id)
    .bind(project_id)
    .fetch_one(pool)
    .await
    .expect("seed active log ScanJob");
    sqlx::query(
        "INSERT INTO scan_job_logs (scan_job_id, level, message)
         VALUES ($1, 'info', 'expired'),
                ($2, 'info', 'fresh'),
                ($3, 'info', 'active')",
    )
    .bind(expired_log_job)
    .bind(fresh_log_job)
    .bind(active_log_job)
    .execute(pool)
    .await
    .expect("seed ScanJob logs for retention");

    // Execute retention sweep directly (serialized via pg_advisory_xact_lock).
    let report = ephor_server::retention::run_retention_sweep(pool)
        .await
        .expect("retention sweep must succeed");

    assert_eq!(report.failed_payloads_purged, 1);
    assert_eq!(report.ephemeral_scan_runs_deleted, 1);
    assert_eq!(report.fixed_alerts_deleted, 1);
    assert_eq!(report.audit_logs_deleted, 1);
    assert_eq!(report.revoked_api_tokens_deleted, 1);
    assert_eq!(report.expired_sessions_deleted, 1);
    assert_eq!(report.expired_oidc_jtis_deleted, 1);
    assert_eq!(report.expired_oidc_auth_states_deleted, 1);
    assert_eq!(report.scan_job_logs_deleted, 1);
    for (job_id, expected_count) in [
        (expired_log_job, 0_i64),
        (fresh_log_job, 1_i64),
        (active_log_job, 1_i64),
    ] {
        let actual_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM scan_job_logs WHERE scan_job_id = $1")
                .bind(job_id)
                .fetch_one(pool)
                .await
                .expect("query retained ScanJob logs");
        assert_eq!(actual_count, expected_count);
    }

    // Assert failed scan raw_payload states.
    let old_payload_is_null: bool =
        sqlx::query_scalar("SELECT raw_payload IS NULL FROM scan_runs WHERE id = $1")
            .bind(expired_failed_scan)
            .fetch_one(pool)
            .await
            .expect("query expired failed scan");
    assert!(
        old_payload_is_null,
        "expired failed raw_payload must be purged"
    );

    let fresh_payload_present: bool =
        sqlx::query_scalar("SELECT raw_payload IS NOT NULL FROM scan_runs WHERE id = $1")
            .bind(fresh_failed_scan)
            .fetch_one(pool)
            .await
            .expect("query fresh failed scan");
    assert!(
        fresh_payload_present,
        "fresh failed raw_payload must be preserved"
    );

    // Assert PR vs tracked-branch scan_runs.
    assert!(!row_exists(pool, "scan_runs", expired_pr_scan).await);
    assert!(row_exists(pool, "scan_runs", fresh_pr_scan).await);
    assert!(row_exists(pool, "scan_runs", old_main_scan).await);

    // Assert expired Fixed deleted, while 100% of active alerts & fresh Fixed preserved!
    assert!(!row_exists(pool, "alerts", expired_fixed_alert).await);
    assert!(row_exists(pool, "alerts", fresh_fixed_alert).await);
    assert!(
        row_exists(pool, "alerts", ancient_open_alert).await,
        "retention sweep must NEVER delete Open alerts"
    );
    assert!(
        row_exists(pool, "alerts", ancient_suppressed_alert).await,
        "retention sweep must NEVER delete SuppressedInCode alerts"
    );
    assert!(
        row_exists(pool, "alerts", ancient_triaged_alert).await,
        "retention sweep must NEVER delete actively triaged alerts"
    );

    // Assert expired audit log deleted, fresh audit log preserved.
    assert!(!row_exists(pool, "audit_logs", expired_audit_id).await);
    assert!(row_exists(pool, "audit_logs", fresh_audit_id).await);
    assert!(
        row_exists(pool, "audit_logs", revoked_token_audit_id).await,
        "revoked token audit metadata must remain until normal audit retention expires"
    );

    // Assert only revoked tokens older than the configured duration are purged.
    assert!(!row_exists(pool, "api_tokens", old_revoked_token_id).await);
    assert!(row_exists(pool, "api_tokens", recent_revoked_token_id).await);
    assert!(row_exists(pool, "api_tokens", old_active_token_id).await);

    // Assert expired jti/sessions/auth_states purged and active ones preserved.
    let remaining_jtis: Vec<String> =
        sqlx::query_scalar("SELECT jti FROM oidc_jti_replay ORDER BY jti")
            .fetch_all(pool)
            .await
            .expect("query jtis");
    assert_eq!(remaining_jtis, vec!["jti-active"]);

    let remaining_sessions: Vec<String> =
        sqlx::query_scalar("SELECT token_hash FROM sessions ORDER BY token_hash")
            .fetch_all(pool)
            .await
            .expect("query sessions");
    assert_eq!(remaining_sessions, vec![active_session_hash]);

    let remaining_states: Vec<String> =
        sqlx::query_scalar("SELECT state_hash FROM oidc_auth_states ORDER BY state_hash")
            .fetch_all(pool)
            .await
            .expect("query states");
    assert_eq!(remaining_states, vec![active_state_hash]);

    // CRITICAL: Normal direct DELETE and UPDATE on audit_logs MUST STILL be blocked by trigger!
    let direct_delete = sqlx::query("DELETE FROM audit_logs WHERE id = $1")
        .bind(fresh_audit_id)
        .execute(pool)
        .await;
    assert!(
        direct_delete.is_err(),
        "direct DELETE FROM audit_logs must remain blocked by append-only trigger"
    );

    let direct_update = sqlx::query("UPDATE audit_logs SET action = 'tampered' WHERE id = $1")
        .bind(fresh_audit_id)
        .execute(pool)
        .await;
    assert!(
        direct_update.is_err(),
        "direct UPDATE on audit_logs must remain blocked by append-only trigger"
    );

    server.shutdown().await;
}

async fn login_session(
    client: &reqwest::Client,
    base_url: &str,
    email: &str,
    password: &str,
) -> (String, String) {
    let resp = client
        .post(format!("{base_url}/api/v1/auth/login"))
        .json(&serde_json::json!({ "email": email, "password": password }))
        .send()
        .await
        .expect("login request");
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .expect("Set-Cookie header")
        .to_string();
    let body: Value = resp.json().await.expect("login JSON");
    let csrf = body["csrf_token"]
        .as_str()
        .expect("csrf_token in login response")
        .to_string();
    (cookie, csrf)
}

async fn seed_alert(
    pool: &sqlx::PgPool,
    project_id: uuid::Uuid,
    branch_id: uuid::Uuid,
    fingerprint: &str,
    presence: &str,
    fixed_days_ago: Option<i32>,
    first_seen_days_ago: i32,
) -> uuid::Uuid {
    sqlx::query_scalar(
        "INSERT INTO alerts (
            project_id, tracked_branch_id, fingerprint, pillar, rule_id, title, message,
            severity, file_path, start_line, engine, presence,
            first_seen_at, first_seen_commit, last_seen_at, last_seen_commit,
            fixed_at, created_at, updated_at
         ) VALUES (
            $1, $2, $3, 'sast', 'sast.test.rule', 'Test finding', 'Test message',
            'high', 'src/lib.rs', 10, 'opengrep', $4,
            now() - ($5::int * INTERVAL '1 day'), 'deadbeef',
            now() - ($5::int * INTERVAL '1 day'), 'deadbeef',
            CASE WHEN $6::int IS NOT NULL THEN now() - ($6::int * INTERVAL '1 day') ELSE NULL END,
            now() - ($5::int * INTERVAL '1 day'),
            now() - ($5::int * INTERVAL '1 day')
         ) RETURNING id",
    )
    .bind(project_id)
    .bind(branch_id)
    .bind(fingerprint)
    .bind(presence)
    .bind(first_seen_days_ago)
    .bind(fixed_days_ago)
    .fetch_one(pool)
    .await
    .expect("seed alert")
}

async fn row_exists(pool: &sqlx::PgPool, table: &str, id: uuid::Uuid) -> bool {
    let sql = format!("SELECT EXISTS (SELECT 1 FROM {table} WHERE id = $1)");
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("check row existence")
}

fn parse_gauge_value(metrics_text: &str, name: &str) -> Option<f64> {
    for line in metrics_text.lines() {
        if let Some(rest) = line.strip_prefix(name) {
            if let Some(value_str) = rest.strip_prefix(' ') {
                if let Ok(val) = value_str.trim().parse::<f64>() {
                    return Some(val);
                }
            }
        }
    }
    None
}
