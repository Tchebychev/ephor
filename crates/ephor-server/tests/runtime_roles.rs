use std::net::{SocketAddr, TcpListener};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use ephor_server::config::{Role, ServerConfig};
use ephor_server::runtime::{run_migrate, run_server};
use ephor_server::test_harness::TestDb;
use ephor_server::worker::{enqueue_job, JobRegistry};
use reqwest::{Client, StatusCode};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

fn reserve_loopback_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
    listener.local_addr().expect("ephemeral local addr")
}

async fn wait_for_readyz(
    client: &Client,
    addr: SocketAddr,
    role: Role,
    handle: &tokio::task::JoinHandle<ephor_server::error::ServerResult<()>>,
) {
    let url = format!("http://{addr}/readyz");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        assert!(
            !handle.is_finished(),
            "role {role:?} exited unexpectedly before /readyz returned 200"
        );
        if let Ok(resp) = client.get(&url).send().await {
            if resp.status() == StatusCode::OK {
                return;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for role {role:?} /readyz at {url}"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn wait_for_probe_job(
    mut rx: watch::Receiver<bool>,
    role: Role,
    handle: &tokio::task::JoinHandle<ephor_server::error::ServerResult<()>>,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if *rx.borrow() {
            return;
        }
        assert!(
            !handle.is_finished(),
            "role {role:?} exited unexpectedly before processing startup probe job"
        );
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for role {role:?} worker loop to execute startup probe job"
        );
        let _ = tokio::time::timeout(remaining.min(Duration::from_millis(50)), rx.changed()).await;
    }
}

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

    let client = Client::new();

    for role in [Role::All, Role::Api, Role::Worker] {
        let addr = reserve_loopback_addr();
        let mut config = ServerConfig::with_defaults(db.database_url());
        config.role = role;
        config.bind = addr;
        config.worker_poll_interval = Duration::from_millis(20);
        config.bootstrap_org_slug = "acme".to_string();
        config.bootstrap_org_name = "Acme Security".to_string();

        let shutdown = CancellationToken::new();
        let trigger = shutdown.clone();
        let (probe_tx, probe_rx) = watch::channel(false);
        let mut registry = JobRegistry::new();
        registry.register("test.startup_probe", move |_pool, _job| {
            let tx = probe_tx.clone();
            async move {
                let _ = tx.send(true);
                Ok(())
            }
        });
        let registry = Arc::new(registry);

        let handle = tokio::spawn(async move { run_server(config, registry, shutdown).await });

        if role.runs_api() {
            wait_for_readyz(&client, addr, role, &handle).await;
        }
        if role.runs_worker() {
            enqueue_job(
                db.pool(),
                "test.startup_probe",
                serde_json::json!({ "role": format!("{role:?}") }),
                1,
            )
            .await
            .expect("enqueue startup probe job");
            wait_for_probe_job(probe_rx, role, &handle).await;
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
