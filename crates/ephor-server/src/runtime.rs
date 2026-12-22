//! Multi-role server runtime orchestration (`all`, `api`, `worker`, `migrate`) and graceful shutdown.

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::app;
use crate::auth;
use crate::config::{Role, ServerConfig};
use crate::crypto::{self, KeyRing, RotateStats};
use crate::db;
use crate::error::ServerResult;
use crate::integration_health::run_periodic_integration_health_checks;
use crate::integrations::github::GitHubRuntime;
use crate::observability::{global_metrics, serve_metrics_on_listener};
use crate::scanner::{runner::run_scanner_loop, ScannerContext};
use crate::state::AppState;
use crate::worker::{self, JobRegistry, WorkerConfig};

/// Connects to PostgreSQL, executes embedded migrations under `pg_advisory_lock`, and closes the pool.
pub async fn run_migrate(database_url: &str) -> ServerResult<()> {
    let pool = db::connect_pool(database_url, 2).await?;
    let result = db::run_migrations(&pool).await;
    pool.close().await;
    result
}

/// Connects to PostgreSQL, rotates stale `encrypted_secrets` rows to the active key in batches, and closes the pool.
pub async fn run_rotate_keys(
    database_url: &str,
    keyring: &KeyRing,
    batch_size: i64,
) -> ServerResult<RotateStats> {
    let pool = db::connect_pool(database_url, 4).await?;
    let result = crypto::rotate_encrypted_secrets_with_batch_size(&pool, keyring, batch_size).await;
    pool.close().await;
    result
}

/// Runs `ephor-server` according to [`ServerConfig::role`] until `shutdown` is cancelled.
#[allow(clippy::too_many_lines)]
pub async fn run_server(
    config: ServerConfig,
    registry: Arc<JobRegistry>,
    shutdown: CancellationToken,
) -> ServerResult<()> {
    crate::net::ensure_rustls_crypto_provider();
    let pool = db::connect_pool(&config.database_url, config.max_db_connections).await?;

    if config.auto_migrate {
        tracing::info!("running automatic PostgreSQL migrations on startup");
        if let Err(err) = db::run_migrations(&pool).await {
            pool.close().await;
            return Err(err);
        }
    }

    let default_org = match db::bootstrap_default_organization(
        &pool,
        &config.bootstrap_org_slug,
        &config.bootstrap_org_name,
    )
    .await
    {
        Ok(org) => org,
        Err(err) => {
            pool.close().await;
            return Err(err);
        }
    };

    if let (Some(email), Some(password)) = (
        config.bootstrap_admin_email.as_deref(),
        config.bootstrap_admin_password.as_deref(),
    ) {
        if let Err(err) = auth::bootstrap_admin_user(
            &pool,
            default_org.id,
            email,
            password,
            &config.bootstrap_admin_name,
            true,
        )
        .await
        {
            pool.close().await;
            return Err(err);
        }
    }

    tracing::info!(
        role = ?config.role,
        organization_id = %default_org.id,
        organization_slug = %default_org.slug,
        "ephor-server initialized"
    );

    let worker_cfg = WorkerConfig {
        poll_interval: config.worker_poll_interval,
        lease_timeout_secs: config.worker_lease_timeout_secs,
        retention_sweep_interval: config.retention_sweep_interval,
        ..WorkerConfig::default()
    };

    let metrics_task = match spawn_metrics_listener(config.metrics_bind, &pool, &shutdown).await {
        Ok(task) => task,
        Err(err) => {
            pool.close().await;
            return Err(err);
        }
    };

    let run_result = match config.role {
        Role::Api => {
            let state = AppState::try_from_config(&config, pool.clone(), default_org)?;
            serve_http(config.bind, state, shutdown.clone()).await
        }
        Role::Worker => {
            run_worker_with_health_checks(
                &config,
                pool.clone(),
                default_org,
                registry,
                worker_cfg,
                shutdown.clone(),
            )
            .await
        }
        Role::Scanner => {
            let github_runtime = GitHubRuntime::from_server_config(&config)?;
            let scanner_ctx = Arc::new(ScannerContext::from_server_config(&config, github_runtime));
            run_scanner_loop(pool.clone(), scanner_ctx, shutdown.clone()).await
        }
        Role::All => {
            let state = AppState::try_from_config(&config, pool.clone(), default_org)?;
            let scanner_ctx = if config.enable_scanner {
                let github_runtime = GitHubRuntime::from_server_config(&config)?;
                Some(Arc::new(ScannerContext::from_server_config(
                    &config,
                    github_runtime,
                )))
            } else {
                None
            };
            run_all_roles(
                config.bind,
                state,
                pool.clone(),
                registry,
                worker_cfg,
                scanner_ctx,
                &shutdown,
            )
            .await
        }
    };

    shutdown.cancel();
    let metrics_result = if let Some(task) = metrics_task {
        task.await.map_err(|err| {
            crate::error::ServerError::Io(std::io::Error::other(format!(
                "metrics listener task panicked: {err}"
            )))
        })?
    } else {
        Ok(())
    };

    pool.close().await;
    run_result.and(metrics_result)
}

async fn run_worker_with_health_checks(
    config: &ServerConfig,
    pool: sqlx::PgPool,
    default_organization: crate::db::Organization,
    registry: Arc<JobRegistry>,
    worker_config: WorkerConfig,
    shutdown: CancellationToken,
) -> ServerResult<()> {
    let health_state = AppState::try_from_config(config, pool.clone(), default_organization)?;
    let worker_pool = pool;
    let worker_shutdown = shutdown.clone();
    let mut worker_task = tokio::spawn(async move {
        worker::run_worker_loop(worker_pool, registry, worker_config, worker_shutdown).await
    });

    let health_shutdown = shutdown.clone();
    let mut health_task = tokio::spawn(async move {
        run_periodic_integration_health_checks(health_state, health_shutdown).await
    });

    let (worker_result, health_result) = tokio::select! {
        result = &mut worker_task => {
            shutdown.cancel();
            let health_result = (&mut health_task).await;
            (result, health_result)
        }
        result = &mut health_task => {
            shutdown.cancel();
            let worker_result = (&mut worker_task).await;
            (worker_result, result)
        }
    };

    let worker_result = worker_result.map_err(|err| {
        crate::error::ServerError::Io(std::io::Error::other(format!(
            "worker task panicked: {err}"
        )))
    })?;
    let health_result = health_result.map_err(|err| {
        crate::error::ServerError::Io(std::io::Error::other(format!(
            "integration health task panicked: {err}"
        )))
    })?;

    worker_result?;
    health_result
}

async fn spawn_metrics_listener(
    metrics_bind: Option<SocketAddr>,
    pool: &sqlx::PgPool,
    shutdown: &CancellationToken,
) -> ServerResult<Option<tokio::task::JoinHandle<ServerResult<()>>>> {
    let Some(metrics_addr) = metrics_bind else {
        return Ok(None);
    };
    let metrics_listener = TcpListener::bind(metrics_addr).await?;
    let bound_metrics_addr = metrics_listener.local_addr()?;
    tracing::info!(
        %bound_metrics_addr,
        "internal Prometheus /metrics listener started"
    );
    let metrics_pool = pool.clone();
    let metrics_shutdown = shutdown.clone();
    Ok(Some(tokio::spawn(async move {
        let res = serve_metrics_on_listener(
            metrics_listener,
            metrics_pool,
            global_metrics(),
            metrics_shutdown.clone(),
        )
        .await;
        if res.is_err() {
            metrics_shutdown.cancel();
        }
        res
    })))
}

async fn run_all_roles(
    bind: SocketAddr,
    state: AppState,
    pool: sqlx::PgPool,
    registry: Arc<JobRegistry>,
    worker_cfg: WorkerConfig,
    scanner_ctx: Option<Arc<ScannerContext>>,
    shutdown: &CancellationToken,
) -> ServerResult<()> {
    let listener = TcpListener::bind(bind).await?;
    let bound_addr = listener.local_addr()?;
    tracing::info!(%bound_addr, "HTTP API listening");

    let health_state = state.clone();
    let health_shutdown = shutdown.clone();
    let health_task = tokio::spawn(async move {
        let result =
            run_periodic_integration_health_checks(health_state, health_shutdown.clone()).await;
        if result.is_err() {
            health_shutdown.cancel();
        }
        result
    });

    let api_shutdown = shutdown.clone();
    let api_task = tokio::spawn(async move {
        let res = serve_http_on_listener(listener, state, api_shutdown.clone()).await;
        api_shutdown.cancel();
        res
    });

    let worker_pool = pool.clone();
    let worker_shutdown = shutdown.clone();
    let worker_task = tokio::spawn(async move {
        let res =
            worker::run_worker_loop(worker_pool, registry, worker_cfg, worker_shutdown.clone())
                .await;
        worker_shutdown.cancel();
        res
    });

    let scanner_task = scanner_ctx.map(|ctx| {
        let scanner_shutdown = shutdown.clone();
        tokio::spawn(async move {
            let res = run_scanner_loop(pool, ctx, scanner_shutdown.clone()).await;
            scanner_shutdown.cancel();
            res
        })
    });

    let api_res = api_task.await.map_err(|err| {
        crate::error::ServerError::Io(std::io::Error::other(format!(
            "HTTP API task panicked: {err}"
        )))
    })?;
    let worker_res = worker_task.await.map_err(|err| {
        crate::error::ServerError::Io(std::io::Error::other(format!(
            "worker task panicked: {err}"
        )))
    })?;
    let scanner_res = if let Some(task) = scanner_task {
        task.await.map_err(|err| {
            crate::error::ServerError::Io(std::io::Error::other(format!(
                "scanner task panicked: {err}"
            )))
        })?
    } else {
        Ok(())
    };
    let health_res = health_task.await.map_err(|err| {
        crate::error::ServerError::Io(std::io::Error::other(format!(
            "integration health task panicked: {err}"
        )))
    })?;
    api_res.and(worker_res).and(scanner_res).and(health_res)
}

async fn serve_http(
    bind: std::net::SocketAddr,
    state: AppState,
    shutdown: CancellationToken,
) -> ServerResult<()> {
    let listener = TcpListener::bind(bind).await?;
    let bound_addr = listener.local_addr()?;
    tracing::info!(%bound_addr, "HTTP API listening");
    serve_http_on_listener(listener, state, shutdown).await
}

async fn serve_http_on_listener(
    listener: TcpListener,
    state: AppState,
    shutdown: CancellationToken,
) -> ServerResult<()> {
    let router = app::build_router(state);
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown.cancelled().await;
        tracing::info!("HTTP API draining connections for graceful shutdown");
    })
    .await?;
    Ok(())
}

/// Waits for `Ctrl-C` or `SIGTERM` (on Unix) and cancels `token` to trigger graceful shutdown.
pub async fn wait_for_shutdown_signal(token: CancellationToken) {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "failed to listen for Ctrl-C signal");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to install SIGTERM signal handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {
            tracing::info!("received Ctrl-C; initiating graceful shutdown");
        }
        () = terminate => {
            tracing::info!("received SIGTERM; initiating graceful shutdown");
        }
        () = token.cancelled() => {}
    }

    token.cancel();
}
