use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use ephor_server::config::{Role, ServerConfig};
use ephor_server::runtime::{run_migrate, run_server};
use ephor_server::test_harness::TestDb;
use ephor_server::worker::JobRegistry;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn binary_migrate_subcommand_applies_schema_idempotently() {
    let Some(db) = TestDb::connect_or_skip().await else {
        return;
    };

    let bin = env!("CARGO_BIN_EXE_ephor-server");
    for run in 1..=2 {
        let output = Command::new(bin)
            .args(["migrate", "--database-url", db.database_url()])
            .output()
            .expect("failed to execute ephor-server migrate");
        assert!(
            output.status.success(),
            "ephor-server migrate run #{run} failed: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM information_schema.tables
            WHERE table_schema = 'public' AND table_name = 'organizations'
        )",
    )
    .fetch_one(db.pool())
    .await
    .expect("query organizations existence");
    assert!(exists);

    db.cleanup().await;
}

#[tokio::test]
async fn run_server_supports_all_api_and_worker_roles_with_graceful_shutdown() {
    let Some(db) = TestDb::connect_or_skip().await else {
        return;
    };

    run_migrate(db.database_url())
        .await
        .expect("run_migrate should succeed");

    for role in [Role::All, Role::Api, Role::Worker] {
        let mut config = ServerConfig::with_defaults(db.database_url());
        config.role = role;
        config.bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        config.worker_poll_interval = Duration::from_millis(20);
        config.bootstrap_org_slug = "acme".to_string();
        config.bootstrap_org_name = "Acme Security".to_string();

        let shutdown = CancellationToken::new();
        let trigger = shutdown.clone();
        let registry = Arc::new(JobRegistry::new());

        let handle = tokio::spawn(async move { run_server(config, registry, shutdown).await });

        // Wait deterministically until bootstrap has populated the organization row, and verify
        // the server task remains live until the shutdown cancellation signal fires.
        let startup_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            assert!(
                !handle.is_finished(),
                "role {role:?} exited unexpectedly before shutdown signal"
            );
            let bootstrapped: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM organizations WHERE slug = $1)")
                    .bind("acme")
                    .fetch_one(db.pool())
                    .await
                    .expect("poll bootstrapped organization");
            if bootstrapped {
                // Yield once so the runtime enters its steady-state select loop before cancel.
                tokio::task::yield_now().await;
                break;
            }
            assert!(
                tokio::time::Instant::now() < startup_deadline,
                "timed out waiting for role {role:?} to bootstrap organization"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            !handle.is_finished(),
            "role {role:?} should stay running until shutdown is requested"
        );
        trigger.cancel();

        let result = tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .unwrap_or_else(|_| panic!("role {role:?} did not shut down within 5s"))
            .expect("server task should not panic");
        result.unwrap_or_else(|err| panic!("role {role:?} returned error: {err}"));
    }

    let org_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM organizations WHERE slug = $1")
        .bind("acme")
        .fetch_one(db.pool())
        .await
        .expect("count bootstrapped org");
    assert_eq!(org_count, 1);

    db.cleanup().await;
}
