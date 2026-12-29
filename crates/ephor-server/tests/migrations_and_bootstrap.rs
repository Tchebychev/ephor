use std::borrow::Cow;

use ephor_server::db::{bootstrap_default_organization, run_migrations, MIGRATOR};
use ephor_server::test_harness::TestDb;
use sqlx::{migrate::Migrator, PgPool};
use uuid::Uuid;

const LEGACY_0038_CHECKSUM_CRLF: [u8; 48] = [
    0x5e, 0x24, 0xd6, 0xb6, 0x16, 0x83, 0xd6, 0xf4, 0xfd, 0xaf, 0xf6, 0x7f, 0x54, 0xd7, 0x42, 0x89,
    0x48, 0x3d, 0xc0, 0xef, 0x72, 0x27, 0x0d, 0x09, 0x3c, 0x75, 0x0b, 0x68, 0x96, 0xcd, 0x0a, 0x02,
    0x2f, 0xb0, 0x7a, 0x3e, 0x5e, 0x97, 0x80, 0x76, 0x25, 0xdf, 0x1d, 0xf2, 0xed, 0xaa, 0x87, 0x39,
];
const LEGACY_0038_CHECKSUM_LF: [u8; 48] = [
    0xd2, 0x09, 0xb6, 0x64, 0xe9, 0xe0, 0xe9, 0x28, 0xf1, 0x00, 0x0a, 0x26, 0xa8, 0x4a, 0x43, 0x7c,
    0x40, 0xb1, 0x2f, 0xa8, 0xea, 0x33, 0x07, 0x72, 0x0a, 0x4a, 0x35, 0xc3, 0x40, 0x0c, 0xe1, 0xca,
    0xf2, 0x61, 0x8d, 0xc2, 0xea, 0xdd, 0xa8, 0x60, 0x7d, 0x37, 0x27, 0xcb, 0x4c, 0x35, 0x0a, 0xd6,
];

#[test]
fn public_scm_migration_is_registered() {
    let migrations = MIGRATOR
        .iter()
        .map(|migration| (migration.version, migration.description.as_ref()))
        .collect::<Vec<_>>();
    assert!(
        migrations.iter().any(|(version, description)| {
            *version == 30 && *description == "public repositories and rate limits"
        }),
        "expected public SCM migration 0030 to be embedded; discovered {migrations:?}"
    );
}

#[tokio::test]
async fn run_migrations_repairs_known_legacy_0038_checksum() {
    let Some(db) = TestDb::with_migrations().await else {
        return;
    };

    let expected = MIGRATOR
        .iter()
        .find(|migration| migration.version == 38)
        .expect("migration 0038 is embedded")
        .checksum
        .to_vec();
    for legacy_checksum in [LEGACY_0038_CHECKSUM_CRLF, LEGACY_0038_CHECKSUM_LF] {
        let updated = sqlx::query(
            "UPDATE _sqlx_migrations
             SET checksum = $1
             WHERE version = 38 AND success = TRUE",
        )
        .bind(legacy_checksum.to_vec())
        .execute(db.pool())
        .await
        .expect("replace migration 0038 checksum with a known legacy value");
        assert_eq!(updated.rows_affected(), 1);

        run_migrations(db.pool())
            .await
            .expect("known legacy migration checksum should be repaired");

        let actual: Vec<u8> =
            sqlx::query_scalar("SELECT checksum FROM _sqlx_migrations WHERE version = 38")
                .fetch_one(db.pool())
                .await
                .expect("query repaired migration 0038 checksum");
        assert_eq!(actual, expected);
    }

    db.cleanup().await;
}

#[test]
fn public_scm_identity_and_lease_migration_is_registered() {
    let migrations = MIGRATOR
        .iter()
        .map(|migration| (migration.version, migration.description.as_ref()))
        .collect::<Vec<_>>();
    assert!(
        migrations.iter().any(|(version, description)| {
            *version == 31 && *description == "public scm identity and leases"
        }),
        "expected public SCM identity migration 0031 to be embedded; discovered {migrations:?}"
    );
}

#[test]
fn public_scm_request_budget_migration_is_registered() {
    let migrations = MIGRATOR
        .iter()
        .map(|migration| (migration.version, migration.description.as_ref()))
        .collect::<Vec<_>>();
    assert!(
        migrations
            .iter()
            .any(|(version, description)| {
                *version == 32 && *description == "public scm request budget and probe inventory"
            }),
        "expected public SCM request budget migration 0032 to be embedded; discovered {migrations:?}"
    );
}

#[test]
fn public_scm_always_enabled_migration_is_registered() {
    let migrations = MIGRATOR
        .iter()
        .map(|migration| (migration.version, migration.description.as_ref()))
        .collect::<Vec<_>>();
    assert!(
        migrations.iter().any(|(version, description)| {
            *version == 33 && *description == "public scm always enabled"
        }),
        "expected public SCM default-on migration 0033 to be embedded; discovered {migrations:?}"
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
async fn public_scm_migration_defaults_to_enabled_without_tuning_columns() {
    let Some(db) = TestDb::with_migrations().await else {
        return;
    };

    let organization =
        bootstrap_default_organization(db.pool(), "public-scm-test", "Public SCM Test")
            .await
            .expect("bootstrap public SCM test organization");

    let enabled: bool = sqlx::query_scalar(
        "INSERT INTO organization_public_scm_settings (organization_id)
         VALUES ($1)
         RETURNING enabled",
    )
    .bind(organization.id)
    .fetch_one(db.pool())
    .await
    .expect("insert organization public SCM settings with defaults");

    assert!(
        enabled,
        "public repository support must be available by default"
    );

    for table in [
        "public_project_links",
        "outbound_host_rate_limits",
        "remote_reference_inventory_cache",
    ] {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM information_schema.tables
                WHERE table_schema = 'public' AND table_name = $1
            )",
        )
        .bind(table)
        .fetch_one(db.pool())
        .await
        .expect("public SCM table existence query should succeed");
        assert!(exists, "expected public SCM table `{table}`");
    }

    for column in ["inventory_cache_ttl_secs", "max_active_scan_jobs"] {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM information_schema.columns
                WHERE table_schema = 'public'
                  AND table_name = 'organization_public_scm_settings'
                  AND column_name = $1
            )",
        )
        .bind(column)
        .fetch_one(db.pool())
        .await
        .expect("public SCM settings column query should succeed");
        assert!(
            !exists,
            "obsolete public SCM setting `{column}` must be removed"
        );
    }

    db.cleanup().await;
}

#[tokio::test]
async fn public_scm_migration_enables_existing_disabled_organizations() {
    let Some(db) = TestDb::with_migrations().await else {
        return;
    };

    let organization =
        bootstrap_default_organization(db.pool(), "public-scm-legacy", "Public SCM Legacy")
            .await
            .expect("bootstrap public SCM legacy organization");
    sqlx::query(
        "INSERT INTO organization_public_scm_settings (organization_id, enabled)
         VALUES ($1, FALSE)",
    )
    .bind(organization.id)
    .execute(db.pool())
    .await
    .expect("insert legacy disabled public SCM setting");
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = $1")
        .bind(33_i64)
        .execute(db.pool())
        .await
        .expect("simulate the database before migration 0033");

    run_migrations(db.pool())
        .await
        .expect("reapply public SCM default-on migration");

    let enabled: bool = sqlx::query_scalar(
        "SELECT enabled FROM organization_public_scm_settings WHERE organization_id = $1",
    )
    .bind(organization.id)
    .fetch_one(db.pool())
    .await
    .expect("read migrated public SCM setting");
    assert!(
        enabled,
        "existing organizations must become available by default"
    );

    db.cleanup().await;
}

#[tokio::test]
async fn public_scm_migration_backfills_organizations_without_settings_rows() {
    let Some(db) = TestDb::with_migrations().await else {
        return;
    };

    let organization = bootstrap_default_organization(
        db.pool(),
        "public-scm-missing-settings",
        "Public SCM Missing Settings",
    )
    .await
    .expect("bootstrap organization without public SCM settings");
    let settings_exist: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM organization_public_scm_settings WHERE organization_id = $1
         )",
    )
    .bind(organization.id)
    .fetch_one(db.pool())
    .await
    .expect("check initial public SCM settings state");
    assert!(
        !settings_exist,
        "organization should start without settings"
    );

    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = $1")
        .bind(35_i64)
        .execute(db.pool())
        .await
        .expect("simulate the database before migration 0035");
    run_migrations(db.pool())
        .await
        .expect("apply public SCM settings backfill migration");

    let enabled: bool = sqlx::query_scalar(
        "SELECT enabled
         FROM organization_public_scm_settings
         WHERE organization_id = $1",
    )
    .bind(organization.id)
    .fetch_one(db.pool())
    .await
    .expect("read backfilled public SCM settings");
    assert!(
        enabled,
        "existing organizations must have public SCM enabled"
    );

    db.cleanup().await;
}

#[tokio::test]
async fn public_scm_identity_schema_requires_repository_ids_and_scopes_leases() {
    let Some(db) = TestDb::with_migrations().await else {
        return;
    };
    let pool = db.pool();
    let organization = bootstrap_default_organization(
        pool,
        "public-scm-identity-test",
        "Public SCM Identity Test",
    )
    .await
    .expect("bootstrap public SCM identity test organization");

    sqlx::query("INSERT INTO organization_public_scm_settings (organization_id) VALUES ($1)")
        .bind(organization.id)
        .execute(pool)
        .await
        .expect("insert public SCM settings without per-organization tuning");

    let project_id: Uuid = sqlx::query_scalar(
        "INSERT INTO projects (organization_id, slug, name, default_branch)
         VALUES ($1, 'public-project', 'Public project', 'main')
         RETURNING id",
    )
    .bind(organization.id)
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
        "a public link must not be created without its immutable provider repository ID"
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

    for (table, column) in [
        ("outbound_host_rate_limits", "next_request_at"),
        ("public_repository_probe_cache", "references_json"),
        ("public_repository_probe_cache", "source_mode"),
        ("public_repository_probe_cache", "stale_until"),
    ] {
        let exists: bool = sqlx::query_scalar(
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
        .expect("public SCM request-budget column query should succeed");
        assert!(exists, "expected `{table}.{column}` from migration 0032");
    }

    db.cleanup().await;
}

#[tokio::test]
async fn public_scm_tuning_migration_removes_legacy_columns_and_preserves_tokens() {
    let Some(db) = TestDb::with_migrations().await else {
        return;
    };
    let organization = bootstrap_default_organization(
        db.pool(),
        "public-scm-tuning-removal",
        "Public SCM tuning removal",
    )
    .await
    .expect("bootstrap organization with existing public SCM settings");
    sqlx::query(
        "INSERT INTO organization_public_scm_settings (
                organization_id, github_token_owner_id
             )
             VALUES ($1, 42)",
    )
    .bind(organization.id)
    .execute(db.pool())
    .await
    .expect("insert existing public SCM settings");

    let public_project_id = seed_reference_inventory_cache(
        db.pool(),
        organization.id,
        "public-cache",
        "git_smart_http",
    )
    .await;
    link_public_test_repository(db.pool(), public_project_id).await;
    let unrelated_project_id =
        seed_reference_inventory_cache(db.pool(), organization.id, "unrelated-cache", "github_api")
            .await;

    sqlx::query(
        "ALTER TABLE organization_public_scm_settings
             ADD COLUMN IF NOT EXISTS inventory_cache_ttl_secs INTEGER NOT NULL DEFAULT 3600,
             ADD COLUMN IF NOT EXISTS max_active_scan_jobs SMALLINT NOT NULL DEFAULT 3",
    )
    .execute(db.pool())
    .await
    .expect("simulate legacy public SCM tuning columns");
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = $1")
        .bind(38_i64)
        .execute(db.pool())
        .await
        .expect("simulate the database before migration 0038");
    run_migrations(db.pool())
        .await
        .expect("apply public SCM tuning removal migration");

    let retained_owner: Option<i64> = sqlx::query_scalar(
        "SELECT github_token_owner_id
             FROM organization_public_scm_settings
             WHERE organization_id = $1",
    )
    .bind(organization.id)
    .fetch_one(db.pool())
    .await
    .expect("read retained public SCM token identity");
    assert_eq!(retained_owner, Some(42));
    for column in ["inventory_cache_ttl_secs", "max_active_scan_jobs"] {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                    SELECT 1 FROM information_schema.columns
                    WHERE table_schema = 'public'
                      AND table_name = 'organization_public_scm_settings'
                      AND column_name = $1
                )",
        )
        .bind(column)
        .fetch_one(db.pool())
        .await
        .expect("public SCM settings column query should succeed");
        assert!(
            !exists,
            "obsolete public SCM setting `{column}` must be removed"
        );
    }

    assert!(
        reference_inventory_uses_fixed_freshness(db.pool(), public_project_id).await,
        "existing public reference inventories must use the fixed cache and stale-grace periods"
    );
    assert!(
        unrelated_reference_inventory_keeps_its_freshness(db.pool(), unrelated_project_id).await,
        "the migration must not change unrelated reference inventory caches"
    );

    db.cleanup().await;
}

async fn seed_reference_inventory_cache(
    pool: &PgPool,
    organization_id: Uuid,
    slug: &str,
    source_mode: &str,
) -> Uuid {
    let project_id: Uuid = sqlx::query_scalar(
        "INSERT INTO projects (organization_id, slug, name, default_branch)
         VALUES ($1, $2, $2, 'main')
         RETURNING id",
    )
    .bind(organization_id)
    .bind(slug)
    .fetch_one(pool)
    .await
    .expect("create project for reference inventory cache");
    sqlx::query(
        "INSERT INTO remote_reference_inventory_cache (
            project_id, items_json, source_mode, fetched_at, expires_at,
            cache_status, stale_until
         )
         VALUES (
            $1, '[]'::jsonb, $2, now() - INTERVAL '30 minutes',
            now() + INTERVAL '1 hour', 'fresh', now() + INTERVAL '30 days'
         )",
    )
    .bind(project_id)
    .bind(source_mode)
    .execute(pool)
    .await
    .expect("insert existing reference inventory cache");
    project_id
}

async fn link_public_test_repository(pool: &PgPool, project_id: Uuid) {
    sqlx::query(
        "INSERT INTO public_project_links (
            project_id, provider, host, repo_full_name, clone_url, web_url, external_repo_id
         )
         VALUES (
            $1, 'github', 'github.com', 'octo/public-cache',
            'https://github.com/octo/public-cache.git',
            'https://github.com/octo/public-cache', '12345'
         )",
    )
    .bind(project_id)
    .execute(pool)
    .await
    .expect("link project to its public repository");
}

async fn reference_inventory_uses_fixed_freshness(pool: &PgPool, project_id: Uuid) -> bool {
    sqlx::query_scalar(
        "SELECT expires_at = fetched_at + INTERVAL '10 minutes'
                AND stale_until = fetched_at + INTERVAL '24 hours 10 minutes'
         FROM remote_reference_inventory_cache
         WHERE project_id = $1",
    )
    .bind(project_id)
    .fetch_one(pool)
    .await
    .expect("read fixed public reference inventory freshness")
}

async fn unrelated_reference_inventory_keeps_its_freshness(
    pool: &PgPool,
    project_id: Uuid,
) -> bool {
    sqlx::query_scalar(
        "SELECT expires_at > fetched_at + INTERVAL '10 minutes'
                AND stale_until > fetched_at + INTERVAL '24 hours 10 minutes'
         FROM remote_reference_inventory_cache
         WHERE project_id = $1",
    )
    .bind(project_id)
    .fetch_one(pool)
    .await
    .expect("read unrelated reference inventory freshness")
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
    let organization_id = insert_legacy_organization(pool).await;
    let project: Uuid = sqlx::query_scalar(
        "INSERT INTO projects (organization_id, slug, name, default_branch)
         VALUES ($1, 'scope-test', 'Scope test', 'release') RETURNING id",
    )
    .bind(organization_id)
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

async fn insert_legacy_organization(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO organizations (slug, name)
         VALUES ('default', 'Default Organization')
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("create organization in historical schema")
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

    let organization_id = insert_legacy_organization(pool).await;
    let project_id: Uuid = sqlx::query_scalar(
        "INSERT INTO projects (organization_id, slug, name, default_branch)
         VALUES ($1, 'legacy-proj', 'Legacy Proj', 'main') RETURNING id",
    )
    .bind(organization_id)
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
    .bind(organization_id)
    .fetch_one(pool)
    .await
    .expect("insert legacy org token");
    let legacy_proj_tok: Uuid = sqlx::query_scalar(
        "INSERT INTO api_tokens (organization_id, project_id, name, token_prefix, token_hash)
         VALUES ($1, $2, 'legacy-proj', '87654321', repeat('b', 64)) RETURNING id",
    )
    .bind(organization_id)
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
        .bind(organization_id)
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
    .bind(organization_id)
    .execute(pool)
    .await
    .is_err());

    // Unknown permission rejected.
    assert!(sqlx::query(
        "INSERT INTO api_tokens
                (organization_id, name, token_prefix, token_hash, permissions)
             VALUES ($1, 'bad-perm', '33333333', repeat('e', 64), ARRAY['alerts:write'])",
    )
    .bind(organization_id)
    .execute(pool)
    .await
    .is_err());

    // NULL element inside permissions rejected.
    assert!(sqlx::query(
        "INSERT INTO api_tokens
                (organization_id, name, token_prefix, token_hash, permissions)
             VALUES ($1, 'null-perm', '44444444', repeat('f', 64), ARRAY['scans:read', NULL])",
    )
    .bind(organization_id)
    .execute(pool)
    .await
    .is_err());

    db.cleanup().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn nested_security_gate_expression_migration_preserves_legacy_logic() {
    let Some(db) = TestDb::connect_or_skip().await else {
        return;
    };
    let pool = db.pool();
    Migrator {
        migrations: Cow::Owned(
            MIGRATOR
                .iter()
                .filter(|migration| migration.version <= 25)
                .cloned()
                .collect(),
        ),
        ..Migrator::DEFAULT
    }
    .run(pool)
    .await
    .expect("install schema up to the flat Security Gate representation");

    let organization_id = insert_legacy_organization(pool).await;
    let legacy_conditions = serde_json::json!([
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
    let gate_id: Uuid = sqlx::query_scalar(
        "INSERT INTO security_gates (organization_id, name, conditions, condition_logic)
         VALUES ($1, 'Legacy AND', $2, 'and')
         RETURNING id",
    )
    .bind(organization_id)
    .bind(sqlx::types::Json(legacy_conditions.clone()))
    .fetch_one(pool)
    .await
    .expect("create legacy AND Security Gate");

    run_migrations(pool)
        .await
        .expect("upgrade to nested Security Gate expressions");

    let (legacy_logic, migrated_expression): (String, sqlx::types::Json<serde_json::Value>) =
        sqlx::query_as("SELECT condition_logic, expression FROM security_gates WHERE id = $1")
            .bind(gate_id)
            .fetch_one(pool)
            .await
            .expect("read migrated Security Gate");
    assert_eq!(legacy_logic, "and");
    assert_eq!(
        migrated_expression.0,
        serde_json::json!({
            "operator": "and",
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
        })
    );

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
    .bind(organization_id)
    .bind(sqlx::types::Json(legacy_conditions))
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
