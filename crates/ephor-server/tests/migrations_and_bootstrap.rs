use std::borrow::Cow;

use ephor_server::db::{bootstrap_default_organization, run_migrations, MIGRATOR};
use ephor_server::test_harness::TestDb;
use sqlx::{migrate::Migrator, PgPool};
use uuid::Uuid;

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

#[tokio::test]
async fn git_reference_upgrade_preserves_branch_history_and_accepts_a_homonymous_tag() {
    let Some(db) = TestDb::connect_or_skip().await else {
        return;
    };
    let pool = db.pool();
    Migrator {
        migrations: Cow::Owned(
            MIGRATOR
                .iter()
                .filter(|m| m.version <= 12)
                .cloned()
                .collect(),
        ),
        ..Migrator::DEFAULT
    }
    .run(pool)
    .await
    .expect("install historical schema");

    let (project, branch, scan, alert) = seed_legacy_branch_history(pool).await;
    run_migrations(pool).await.expect("upgrade typed Git refs");

    let migrated: (String, Uuid, String, String) = sqlx::query_as(
        "SELECT tb.ref_kind, a.tracked_branch_id, sr.ref_name, td.reason
         FROM alert_events ev
         JOIN alerts a ON a.id = ev.alert_id
         JOIN tracked_branches tb ON tb.id = a.tracked_branch_id
         JOIN scan_runs sr ON sr.id = ev.scan_run_id AND sr.tracked_branch_id = tb.id
         JOIN triage_decisions td
           ON td.project_id = a.project_id AND td.fingerprint = a.fingerprint AND td.is_active
         WHERE ev.alert_id = $1 AND ev.scan_run_id = $2",
    )
    .bind(alert)
    .bind(scan)
    .fetch_one(pool)
    .await
    .expect("read migrated alert history");
    assert_eq!(
        migrated,
        (
            "branch".into(),
            branch,
            "release".into(),
            "legacy rationale".into()
        )
    );
    let tag: Uuid = sqlx::query_scalar(
        "INSERT INTO tracked_branches (project_id, name, ref_kind)
         VALUES ($1, 'release', 'tag') RETURNING id",
    )
    .bind(project)
    .fetch_one(pool)
    .await
    .expect("add tag with same short name");
    assert_ne!(branch, tag);
    assert!(
        sqlx::query("UPDATE tracked_branches SET is_default = TRUE WHERE id = $1")
            .bind(tag)
            .execute(pool)
            .await
            .is_err()
    );

    db.cleanup().await;
}

async fn seed_legacy_branch_history(pool: &PgPool) -> (Uuid, Uuid, Uuid, Uuid) {
    let org = bootstrap_default_organization(pool, "default", "Default Organization")
        .await
        .expect("create organization");
    let project: Uuid = sqlx::query_scalar(
        "INSERT INTO projects (organization_id, slug, name, default_branch)
         VALUES ($1, 'scope-test', 'Scope test', 'release') RETURNING id",
    )
    .bind(org.id)
    .fetch_one(pool)
    .await
    .expect("create project");
    let branch: Uuid = sqlx::query_scalar(
        "INSERT INTO tracked_branches (project_id, name, is_default)
         VALUES ($1, 'release', TRUE) RETURNING id",
    )
    .bind(project)
    .fetch_one(pool)
    .await
    .expect("create legacy branch");
    let scan: Uuid = sqlx::query_scalar(
        "INSERT INTO scan_runs
            (project_id, tracked_branch_id, ref_name, commit_sha, mode, format, idempotency_key, status)
         VALUES ($1, $2, 'release', 'abcdef1', 'full', 'ephor_json', 'legacy', 'completed')
         RETURNING id",
    )
    .bind(project)
    .bind(branch)
    .fetch_one(pool)
    .await
    .expect("create legacy scan");
    let alert: Uuid = sqlx::query_scalar(
        "INSERT INTO alerts (
            project_id, tracked_branch_id, fingerprint, pillar, rule_id, title, message,
            severity, file_path, start_line, engine, first_seen_commit, last_seen_commit
         )
         VALUES ($1, $2, 'fingerprint', 'sast', 'test', 'Demo', 'Demo', 'high',
                 'test.rs', 1, 'test', 'abcdef1', 'abcdef1')
         RETURNING id",
    )
    .bind(project)
    .bind(branch)
    .fetch_one(pool)
    .await
    .expect("create legacy alert");
    sqlx::query(
        "INSERT INTO alert_events (alert_id, scan_run_id, actor_label, event_type)
         VALUES ($1, $2, 'system:test', 'opened')",
    )
    .bind(alert)
    .bind(scan)
    .execute(pool)
    .await
    .expect("create legacy alert event");
    sqlx::query(
        "INSERT INTO triage_decisions (project_id, fingerprint, decision, reason, actor_label)
         VALUES ($1, 'fingerprint', 'accepted_risk', 'legacy rationale', 'test:admin')",
    )
    .bind(project)
    .execute(pool)
    .await
    .expect("create legacy triage decision");

    (project, branch, scan, alert)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_token_scopes_upgrade_preserves_legacy_permissions_and_enforces_constraints() {
    let Some(db) = TestDb::connect_or_skip().await else {
        return;
    };
    let pool = db.pool();
    Migrator {
        migrations: Cow::Owned(
            MIGRATOR
                .iter()
                .filter(|m| m.version <= 13)
                .cloned()
                .collect(),
        ),
        ..Migrator::DEFAULT
    }
    .run(pool)
    .await
    .expect("install schema up to v13");

    let org = bootstrap_default_organization(pool, "default", "Default Organization")
        .await
        .expect("bootstrap org");
    let project_id: Uuid = sqlx::query_scalar(
        "INSERT INTO projects (organization_id, slug, name, default_branch)
         VALUES ($1, 'legacy-proj', 'Legacy Proj', 'main') RETURNING id",
    )
    .bind(org.id)
    .fetch_one(pool)
    .await
    .expect("create project");
    let user_id: Uuid = sqlx::query_scalar(
        "INSERT INTO users (email, display_name)
         VALUES ('owner@ephor.local', 'Owner') RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("create user");

    let legacy_org_tok: Uuid = sqlx::query_scalar(
        "INSERT INTO api_tokens (organization_id, project_id, name, token_prefix, token_hash)
         VALUES ($1, NULL, 'legacy-org', '12345678', repeat('a', 64)) RETURNING id",
    )
    .bind(org.id)
    .fetch_one(pool)
    .await
    .expect("insert legacy org token");
    let legacy_proj_tok: Uuid = sqlx::query_scalar(
        "INSERT INTO api_tokens (organization_id, project_id, name, token_prefix, token_hash)
         VALUES ($1, $2, 'legacy-proj', '87654321', repeat('b', 64)) RETURNING id",
    )
    .bind(org.id)
    .bind(project_id)
    .fetch_one(pool)
    .await
    .expect("insert legacy project token");

    run_migrations(pool)
        .await
        .expect("upgrade to api_token scopes migration");

    for token_id in [legacy_org_tok, legacy_proj_tok] {
        let (owner, perms): (Option<Uuid>, Vec<String>) =
            sqlx::query_as("SELECT owner_user_id, permissions FROM api_tokens WHERE id = $1")
                .bind(token_id)
                .fetch_one(pool)
                .await
                .expect("query upgraded token");
        assert_eq!(owner, None);
        assert_eq!(
            perms,
            vec!["scans:write".to_string(), "scans:read".to_string()]
        );
    }

    // Mutually exclusive project_id and owner_user_id constraint.
    assert!(
        sqlx::query(
            "INSERT INTO api_tokens
                (organization_id, project_id, owner_user_id, name, token_prefix, token_hash, permissions)
             VALUES ($1, $2, $3, 'invalid-both', '11111111', repeat('c', 64), ARRAY['scans:read'])",
        )
        .bind(org.id)
        .bind(project_id)
        .bind(user_id)
        .execute(pool)
        .await
        .is_err()
    );

    // Empty permissions rejected.
    assert!(sqlx::query(
        "INSERT INTO api_tokens
                (organization_id, name, token_prefix, token_hash, permissions)
             VALUES ($1, 'empty-perms', '22222222', repeat('d', 64), ARRAY[]::text[])",
    )
    .bind(org.id)
    .execute(pool)
    .await
    .is_err());

    // Unknown permission rejected.
    assert!(sqlx::query(
        "INSERT INTO api_tokens
                (organization_id, name, token_prefix, token_hash, permissions)
             VALUES ($1, 'bad-perm', '33333333', repeat('e', 64), ARRAY['alerts:write'])",
    )
    .bind(org.id)
    .execute(pool)
    .await
    .is_err());

    // NULL element inside permissions rejected.
    assert!(sqlx::query(
        "INSERT INTO api_tokens
                (organization_id, name, token_prefix, token_hash, permissions)
             VALUES ($1, 'null-perm', '44444444', repeat('f', 64), ARRAY['scans:read', NULL])",
    )
    .bind(org.id)
    .execute(pool)
    .await
    .is_err());

    db.cleanup().await;
}
