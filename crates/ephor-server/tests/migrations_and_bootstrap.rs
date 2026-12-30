use ephor_server::db::{bootstrap_default_organization, run_migrations, MIGRATOR};
use ephor_server::test_harness::TestDb;
use sqlx::PgPool;
use uuid::Uuid;

const EXPECTED_TABLES: &[&str] = &[
    // 0001_foundation
    "organizations",
    "teams",
    "projects",
    "project_tags",
    "team_project_roles",
    "tracked_branches",
    "security_gates",
    "jobs",
    // 0002_auth_rbac_and_audit
    "users",
    "user_identities",
    "organization_members",
    "team_members",
    "project_members",
    "sessions",
    "api_tokens",
    "audit_logs",
    "encrypted_secrets",
    // 0003_scans_alerts_and_dependencies
    "scan_runs",
    "alerts",
    "alert_events",
    "triage_decisions",
    "dependency_snapshots",
    // 0004_sso_oidc_and_ldap
    "oidc_providers",
    "oidc_auth_states",
    "oidc_synced_team_memberships",
    "oidc_synced_org_roles",
    "oidc_jti_replay",
    "ldap_providers",
    "ldap_synced_team_memberships",
    "ldap_synced_org_roles",
    // 0005_scm_integrations_and_webhooks
    "github_installations",
    "github_project_links",
    "github_pr_comments",
    "gitlab_connections",
    "gitlab_project_links",
    "gitlab_mr_notes",
    "outbound_webhooks",
    "webhook_deliveries",
    "integration_health_checks",
    // 0006_server_scanning
    "organization_scan_schedules",
    "scan_jobs",
    "scan_schedules",
    "scan_job_logs",
    "package_registries",
    "scanner_workers",
    // 0007_public_scm_and_rate_limits
    "organization_public_scm_settings",
    "public_project_links",
    "outbound_host_rate_limits",
    "outbound_host_rate_limit_leases",
    "remote_reference_inventory_cache",
    "public_repository_probe_cache",
];

const EXPECTED_TRIGGERS: &[&str] = &[
    "trg_organization_default_security_gate",
    "trg_sync_security_gate_expression_from_legacy",
    "trg_audit_logs_append_only",
    "trg_alert_events_append_only",
];

#[test]
fn consolidated_migrations_are_sequential_and_complete() {
    let migrations = MIGRATOR
        .iter()
        .map(|migration| (migration.version, migration.description.as_ref()))
        .collect::<Vec<_>>();

    assert_eq!(
        migrations,
        vec![
            (1, "foundation"),
            (2, "auth rbac and audit"),
            (3, "scans alerts and dependencies"),
            (4, "sso oidc and ldap"),
            (5, "scm integrations and webhooks"),
            (6, "server scanning"),
            (7, "public scm and rate limits"),
        ],
        "expected sequential consolidated migrations 0001..0007 without gaps"
    );
}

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

    for table in EXPECTED_TABLES {
        assert!(
            table_exists(db.pool(), table).await,
            "expected table `{table}` to exist after migration"
        );
    }

    assert!(
        !table_exists(db.pool(), "registry_resolution").await,
        "dropped table `registry_resolution` must not be recreated"
    );

    for index_fragment in [
        "(status, run_at, created_at)",
        "(queue, status, run_at, created_at)",
    ] {
        let index_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM pg_indexes
                WHERE schemaname = 'public'
                  AND tablename = 'jobs'
                  AND indexdef LIKE $1
            )",
        )
        .bind(format!("%{index_fragment}%"))
        .fetch_one(db.pool())
        .await
        .expect("index existence query should succeed");
        assert!(
            index_exists,
            "expected an index matching `{index_fragment}` on `jobs`"
        );
    }

    let org_schedule_index_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM pg_indexes
            WHERE schemaname = 'public'
              AND tablename = 'organization_scan_schedules'
              AND indexname = 'idx_organization_scan_schedules_org'
        )",
    )
    .fetch_one(db.pool())
    .await
    .expect("organization_scan_schedules index query should succeed");
    assert!(
        org_schedule_index_exists,
        "expected index `idx_organization_scan_schedules_org` on `organization_scan_schedules`"
    );

    for trigger in EXPECTED_TRIGGERS {
        let trigger_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM pg_trigger t
                JOIN pg_class c ON c.oid = t.tgrelid
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public'
                  AND NOT t.tgisinternal
                  AND t.tgname = $1
            )",
        )
        .bind(trigger)
        .fetch_one(db.pool())
        .await
        .expect("trigger existence query should succeed");
        assert!(trigger_exists, "expected trigger `{trigger}` to exist");
    }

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
    assert_eq!(
        org_a.default_security_gate_id,
        org_b.default_security_gate_id
    );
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
async fn tracked_git_references_support_homonymous_branch_and_tag() {
    let Some(db) = TestDb::with_migrations().await else {
        return;
    };
    let pool = db.pool();
    let org = bootstrap_default_organization(pool, "git-refs-test", "Git Refs Test")
        .await
        .expect("bootstrap organization");

    let project_id: Uuid = sqlx::query_scalar(
        "INSERT INTO projects (organization_id, slug, name, default_branch)
         VALUES ($1, 'scope-test', 'Scope test', 'release')
         RETURNING id",
    )
    .bind(org.id)
    .fetch_one(pool)
    .await
    .expect("create project");

    let branch_id: Uuid = sqlx::query_scalar(
        "INSERT INTO tracked_branches (project_id, name, is_default)
         VALUES ($1, 'release', TRUE)
         RETURNING id",
    )
    .bind(project_id)
    .fetch_one(pool)
    .await
    .expect("create default branch");

    let tag_id: Uuid = sqlx::query_scalar(
        "INSERT INTO tracked_branches (project_id, name, ref_kind)
         VALUES ($1, 'release', 'tag')
         RETURNING id",
    )
    .bind(project_id)
    .fetch_one(pool)
    .await
    .expect("create homonymous tag");
    assert_ne!(branch_id, tag_id);

    // A tag cannot be marked as the project default reference.
    assert!(
        sqlx::query("UPDATE tracked_branches SET is_default = TRUE WHERE id = $1")
            .bind(tag_id)
            .execute(pool)
            .await
            .is_err(),
        "tags must never be allowed as default references"
    );

    db.cleanup().await;
}

#[tokio::test]
async fn api_tokens_enforce_scope_exclusivity_and_permission_constraints() {
    let Some(db) = TestDb::with_migrations().await else {
        return;
    };
    let pool = db.pool();
    let org = bootstrap_default_organization(pool, "token-test", "Token Test")
        .await
        .expect("bootstrap organization");

    let project_id: Uuid = sqlx::query_scalar(
        "INSERT INTO projects (organization_id, slug, name, default_branch)
         VALUES ($1, 'token-proj', 'Token Proj', 'main')
         RETURNING id",
    )
    .bind(org.id)
    .fetch_one(pool)
    .await
    .expect("create project");
    let user_id: Uuid = sqlx::query_scalar(
        "INSERT INTO users (email, display_name)
         VALUES ('owner@ephor.local', 'Owner')
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("create user");

    let default_token_id: Uuid = sqlx::query_scalar(
        "INSERT INTO api_tokens (organization_id, project_id, name, token_prefix, token_hash)
         VALUES ($1, NULL, 'default-org', '12345678', repeat('a', 64))
         RETURNING id",
    )
    .bind(org.id)
    .fetch_one(pool)
    .await
    .expect("insert org token with default permissions");
    let (owner, perms): (Option<Uuid>, Vec<String>) =
        sqlx::query_as("SELECT owner_user_id, permissions FROM api_tokens WHERE id = $1")
            .bind(default_token_id)
            .fetch_one(pool)
            .await
            .expect("query default token");
    assert_eq!(owner, None);
    assert_eq!(
        perms,
        vec!["scans:write".to_string(), "scans:read".to_string()]
    );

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

    // Empty, unknown, or NULL-containing permission arrays must be rejected.
    for (label, query) in [
        (
            "empty permissions",
            "INSERT INTO api_tokens (organization_id, name, token_prefix, token_hash, permissions)
             VALUES ($1, 'empty-perms', '22222222', repeat('d', 64), ARRAY[]::text[])",
        ),
        (
            "unknown permission",
            "INSERT INTO api_tokens (organization_id, name, token_prefix, token_hash, permissions)
             VALUES ($1, 'bad-perm', '33333333', repeat('e', 64), ARRAY['alerts:write'])",
        ),
        (
            "NULL permission element",
            "INSERT INTO api_tokens (organization_id, name, token_prefix, token_hash, permissions)
             VALUES ($1, 'null-perm', '44444444', repeat('f', 64), ARRAY['scans:read', NULL])",
        ),
    ] {
        assert!(
            sqlx::query(query).bind(org.id).execute(pool).await.is_err(),
            "expected `{label}` to be rejected"
        );
    }

    db.cleanup().await;
}

#[tokio::test]
async fn security_gates_auto_sync_legacy_writes_and_protect_nested_expressions() {
    let Some(db) = TestDb::with_migrations().await else {
        return;
    };
    let pool = db.pool();
    let org = bootstrap_default_organization(pool, "gates-test", "Gates Test")
        .await
        .expect("bootstrap organization");

    let default_expression: sqlx::types::Json<serde_json::Value> =
        sqlx::query_scalar("SELECT expression FROM security_gates WHERE id = $1")
            .bind(org.default_security_gate_id)
            .fetch_one(pool)
            .await
            .expect("load auto-created default Security Gate");
    assert_eq!(default_expression.0["operator"], "or");
    assert_eq!(
        default_expression.0["children"]
            .as_array()
            .expect("children array")
            .len(),
        3
    );

    let flat_conditions = serde_json::json!([
        {
            "type": "severity_threshold",
            "pillar": "sast",
            "minimum_severity": "high"
        },
        {
            "type": "maximum_alerts",
            "pillar": "secrets",
            "severity": "medium",
            "maximum_count": 0
        }
    ]);
    let flat_gate_id: Uuid = sqlx::query_scalar(
        "INSERT INTO security_gates (organization_id, name, conditions, condition_logic)
         VALUES ($1, 'Legacy AND', $2, 'and')
         RETURNING id",
    )
    .bind(org.id)
    .bind(sqlx::types::Json(flat_conditions.clone()))
    .fetch_one(pool)
    .await
    .expect("legacy insert without expression should auto-sync expression");

    let synced: sqlx::types::Json<serde_json::Value> =
        sqlx::query_scalar("SELECT expression FROM security_gates WHERE id = $1")
            .bind(flat_gate_id)
            .fetch_one(pool)
            .await
            .expect("read synced Security Gate expression");
    assert_eq!(synced.0["operator"], "and");
    assert_eq!(synced.0["children"][0]["type"], "condition");

    let nested_expression = serde_json::json!({
        "operator": "and",
        "children": [{
            "type": "group",
            "operator": "or",
            "children": [
                {
                    "type": "condition",
                    "condition": {
                        "type": "severity_threshold",
                        "pillar": "sast",
                        "minimum_severity": "high"
                    }
                },
                {
                    "type": "condition",
                    "condition": {
                        "type": "maximum_alerts",
                        "pillar": "secrets",
                        "severity": "medium",
                        "maximum_count": 0
                    }
                }
            ]
        }]
    });
    let nested_gate_id: Uuid = sqlx::query_scalar(
        "INSERT INTO security_gates
            (organization_id, name, conditions, condition_logic, expression)
         VALUES ($1, 'Nested Gate', $2, 'or', $3)
         RETURNING id",
    )
    .bind(org.id)
    .bind(sqlx::types::Json(flat_conditions))
    .bind(sqlx::types::Json(nested_expression))
    .fetch_one(pool)
    .await
    .expect("create nested Security Gate");

    assert!(
        sqlx::query("UPDATE security_gates SET condition_logic = 'and' WHERE id = $1")
            .bind(nested_gate_id)
            .execute(pool)
            .await
            .is_err(),
        "legacy writes must not silently flatten nested expressions"
    );

    db.cleanup().await;
}

#[tokio::test]
async fn public_scm_schema_enforces_defaults_identity_and_omits_obsolete_tuning_columns() {
    let Some(db) = TestDb::with_migrations().await else {
        return;
    };
    let pool = db.pool();
    let org = bootstrap_default_organization(pool, "public-scm-test", "Public SCM Test")
        .await
        .expect("bootstrap organization");

    let enabled: bool = sqlx::query_scalar(
        "INSERT INTO organization_public_scm_settings (organization_id)
         VALUES ($1)
         RETURNING enabled",
    )
    .bind(org.id)
    .fetch_one(pool)
    .await
    .expect("insert organization public SCM settings with defaults");
    assert!(
        enabled,
        "public repository support must be available by default"
    );

    for obsolete_col in ["inventory_cache_ttl_secs", "max_active_scan_jobs"] {
        assert!(
            !column_exists(pool, "organization_public_scm_settings", obsolete_col).await,
            "obsolete public SCM setting `{obsolete_col}` must not exist"
        );
    }

    let project_id: Uuid = sqlx::query_scalar(
        "INSERT INTO projects (organization_id, slug, name, default_branch)
         VALUES ($1, 'public-project', 'Public project', 'main')
         RETURNING id",
    )
    .bind(org.id)
    .fetch_one(pool)
    .await
    .expect("create project for public SCM link");

    assert!(
        sqlx::query(
            "INSERT INTO public_project_links
                (project_id, provider, host, repo_full_name, clone_url, web_url)
             VALUES ($1, 'github', 'github.com', 'octo/repo',
                     'https://github.com/octo/repo.git', 'https://github.com/octo/repo')",
        )
        .bind(project_id)
        .execute(pool)
        .await
        .is_err(),
        "a public link must require its immutable provider repository ID"
    );

    sqlx::query(
        "INSERT INTO public_project_links
            (project_id, provider, host, repo_full_name, clone_url, web_url, external_repo_id)
         VALUES ($1, 'github', 'github.com', 'octo/repo',
                 'https://github.com/octo/repo.git', 'https://github.com/octo/repo', '12345')",
    )
    .bind(project_id)
    .execute(pool)
    .await
    .expect("create identity-bound public repository link");

    sqlx::query(
        "INSERT INTO outbound_host_rate_limits (host, auth_scope, channel)
         VALUES ('github.com', 'user:42', 'api')",
    )
    .execute(pool)
    .await
    .expect("store provider-user scoped rate-limit state");

    assert!(
        sqlx::query(
            "INSERT INTO outbound_host_rate_limits (host, auth_scope, channel)
             VALUES ('github.com', 'authenticated', 'api')",
        )
        .execute(pool)
        .await
        .is_err(),
        "legacy unscoped 'authenticated' auth_scope must be rejected"
    );

    for (table, column) in [
        ("outbound_host_rate_limits", "next_request_at"),
        ("public_repository_probe_cache", "references_json"),
        ("public_repository_probe_cache", "source_mode"),
        ("public_repository_probe_cache", "stale_until"),
        ("remote_reference_inventory_cache", "cache_status"),
        ("remote_reference_inventory_cache", "stale_until"),
    ] {
        assert!(
            column_exists(pool, table, column).await,
            "expected `{table}.{column}` to exist"
        );
    }

    db.cleanup().await;
}

async fn table_exists(pool: &PgPool, table: &str) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM information_schema.tables
            WHERE table_schema = 'public' AND table_name = $1
        )",
    )
    .bind(table)
    .fetch_one(pool)
    .await
    .expect("table existence query should succeed")
}

async fn column_exists(pool: &PgPool, table: &str, column: &str) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM information_schema.columns
            WHERE table_schema = 'public'
              AND table_name = $1
              AND column_name = $2
        )",
    )
    .bind(table)
    .bind(column)
    .fetch_one(pool)
    .await
    .expect("column existence query should succeed")
}
