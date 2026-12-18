use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ephor_server::test_harness::TestDb;
use ephor_server::worker::{enqueue_job, run_worker_loop, JobRegistry, WorkerConfig};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[tokio::test]
async fn two_concurrent_workers_claim_each_job_exactly_once_via_skip_locked_and_stop_cleanly() {
    let Some(db) = TestDb::with_migrations().await else {
        return;
    };

    let job_count = 16usize;
    let mut enqueued_ids = HashSet::with_capacity(job_count);
    for seq in 0..job_count {
        let id = enqueue_job(db.pool(), "test.echo", serde_json::json!({ "seq": seq }), 3)
            .await
            .expect("enqueue_job should succeed");
        enqueued_ids.insert(id);
    }

    let processed: Arc<Mutex<Vec<Uuid>>> = Arc::new(Mutex::new(Vec::new()));
    let processed_clone = Arc::clone(&processed);

    let mut registry = JobRegistry::new();
    registry.register("test.echo", move |_pool, job| {
        let processed = Arc::clone(&processed_clone);
        async move {
            // Brief delay ensures both workers overlap while polling PostgreSQL.
            tokio::time::sleep(Duration::from_millis(15)).await;
            processed.lock().expect("mutex not poisoned").push(job.id);
            Ok(())
        }
    });
    let registry = Arc::new(registry);

    let shutdown = CancellationToken::new();

    let cfg1 = WorkerConfig {
        worker_id: "worker-1".to_string(),
        poll_interval: Duration::from_millis(20),
        lease_timeout_secs: 60,
        base_retry_backoff: Duration::from_millis(10),
        ..WorkerConfig::default()
    };
    let cfg2 = WorkerConfig {
        worker_id: "worker-2".to_string(),
        poll_interval: Duration::from_millis(20),
        lease_timeout_secs: 60,
        base_retry_backoff: Duration::from_millis(10),
        ..WorkerConfig::default()
    };

    let w1 = tokio::spawn(run_worker_loop(
        db.pool().clone(),
        Arc::clone(&registry),
        cfg1,
        shutdown.clone(),
    ));
    let w2 = tokio::spawn(run_worker_loop(
        db.pool().clone(),
        Arc::clone(&registry),
        cfg2,
        shutdown.clone(),
    ));

    // Wait for all enqueued jobs to finish.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let done_count = processed.lock().expect("mutex not poisoned").len();
        if done_count >= job_count {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for workers to process all jobs ({done_count}/{job_count})"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Signal graceful shutdown and verify both workers stop promptly.
    shutdown.cancel();
    let res1 = tokio::time::timeout(Duration::from_secs(2), w1)
        .await
        .expect("worker-1 must stop promptly on shutdown")
        .expect("worker-1 task must not panic");
    let res2 = tokio::time::timeout(Duration::from_secs(2), w2)
        .await
        .expect("worker-2 must stop promptly on shutdown")
        .expect("worker-2 task must not panic");
    res1.expect("worker-1 must exit cleanly");
    res2.expect("worker-2 must exit cleanly");

    let recorded = processed.lock().expect("mutex not poisoned").clone();
    assert_eq!(
        recorded.len(),
        job_count,
        "each job must be executed exactly once"
    );
    let unique_recorded: HashSet<Uuid> = recorded.into_iter().collect();
    assert_eq!(unique_recorded, enqueued_ids);

    // Confirm database state converged to `completed` with attempts = 1.
    let completed_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM jobs WHERE status = 'completed' AND attempts = 1 AND completed_at IS NOT NULL",
    )
    .fetch_one(db.pool())
    .await
    .expect("completed job count query should succeed");
    assert_eq!(completed_count, i64::try_from(job_count).expect("fits i64"));

    db.cleanup().await;
}

#[tokio::test]
async fn failing_job_retries_then_moves_to_dead_letter() {
    let Some(db) = TestDb::with_migrations().await else {
        return;
    };

    let job_id = enqueue_job(
        db.pool(),
        "test.always_fail",
        serde_json::json!({ "case": "retry" }),
        2,
    )
    .await
    .expect("enqueue_job should succeed");

    let mut registry = JobRegistry::new();
    registry.register("test.always_fail", |_pool, _job| async {
        Err("simulated transient failure".to_string())
    });
    let registry = Arc::new(registry);

    let shutdown = CancellationToken::new();
    let cfg = WorkerConfig {
        worker_id: "worker-dlq".to_string(),
        poll_interval: Duration::from_millis(15),
        lease_timeout_secs: 60,
        base_retry_backoff: Duration::from_millis(15),
        ..WorkerConfig::default()
    };
    let worker = tokio::spawn(run_worker_loop(
        db.pool().clone(),
        registry,
        cfg,
        shutdown.clone(),
    ));

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
            .bind(job_id)
            .fetch_one(db.pool())
            .await
            .expect("job status query should succeed");
        if status == "dead_letter" {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for job to transition to dead_letter (current: {status})"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(2), worker)
        .await
        .expect("worker must stop on shutdown")
        .expect("worker task must not panic")
        .expect("worker loop must exit cleanly");

    let (attempts, last_error): (i32, Option<String>) =
        sqlx::query_as("SELECT attempts, last_error FROM jobs WHERE id = $1")
            .bind(job_id)
            .fetch_one(db.pool())
            .await
            .expect("job details query should succeed");
    assert_eq!(attempts, 2);
    assert_eq!(last_error.as_deref(), Some("simulated transient failure"));

    db.cleanup().await;
}
