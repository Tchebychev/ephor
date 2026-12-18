use ephor_server::db::{bootstrap_default_organization, run_migrations};
use ephor_server::test_harness::TestDb;

#[tokio::test]
async fn concurrent_migrations_succeed_idempotently_via_advisory_lock() {
    let Some(db) = TestDb::connect_or_skip().await else {
        return;
    };

    let pool_a = db.pool().clone();
    let pool_b = db.pool().clone();

    let (res_a, res_b) = tokio::join!(run_migrations(&pool_a), run_migrations(&pool_b));
    res_a.expect("first concurrent run_migrations must succeed");
    res_b.expect("second concurrent run_migrations must succeed");

    // Re-running after convergence remains idempotent.
    run_migrations(db.pool())
        .await
        .expect("subsequent idempotent run_migrations must succeed");

    // Verify all foundation + auth/RBAC/audit tables exist.
    let expected_tables = [
        "organizations",
        "teams",
        "projects",
        "team_project_roles",
        "tracked_branches",
        "jobs",
        "users",
        "user_identities",
        "organization_members",
        "team_members",
        "project_members",
        "sessions",
        "api_tokens",
        "audit_logs",
        "scan_runs",
        "alerts",
        "alert_events",
        "triage_decisions",
        "encrypted_secrets",
        "oidc_providers",
        "oidc_auth_states",
        "ldap_providers",
        "outbound_webhooks",
        "webhook_deliveries",
    ];
    for table in expected_tables {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM information_schema.tables
                WHERE table_schema = 'public' AND table_name = $1
            )",
        )
        .bind(table)
        .fetch_one(db.pool())
        .await
        .expect("table existence query should succeed");
        assert!(exists, "expected table `{table}` to exist after migration");
    }

    // Verify SKIP LOCKED index on jobs(status, run_at) exists.
    let index_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM pg_indexes
            WHERE schemaname = 'public'
              AND tablename = 'jobs'
              AND indexdef LIKE '%(status, run_at%'
        )",
    )
    .fetch_one(db.pool())
    .await
    .expect("index existence query should succeed");
    assert!(
        index_exists,
        "expected an index covering (status, run_at) on `jobs`"
    );

    db.cleanup().await;
}

#[tokio::test]
async fn bootstrap_default_organization_is_idempotent_under_concurrency() {
    let Some(db) = TestDb::with_migrations().await else {
        return;
    };

    let pool_a = db.pool().clone();
    let pool_b = db.pool().clone();

    let (org_a, org_b) = tokio::join!(
        bootstrap_default_organization(&pool_a, "default", "Default Organization"),
        bootstrap_default_organization(&pool_b, "default", "Default Organization"),
    );
    let org_a = org_a.expect("first concurrent bootstrap should succeed");
    let org_b = org_b.expect("second concurrent bootstrap should succeed");
    let org_c = bootstrap_default_organization(db.pool(), "default", "Default Organization")
        .await
        .expect("repeated sequential bootstrap should succeed");

    assert_eq!(org_a.id, org_b.id);
    assert_eq!(org_a.id, org_c.id);
    assert_eq!(org_a.slug, "default");
    assert_eq!(org_a.name, "Default Organization");

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM organizations WHERE slug = $1")
        .bind("default")
        .fetch_one(db.pool())
        .await
        .expect("count query should succeed");
    assert_eq!(count, 1, "default organization must not be duplicated");

    db.cleanup().await;
}
