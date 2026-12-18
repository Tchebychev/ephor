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
        ..WorkerConfig::default()
    };

    let run_result = match config.role {
        Role::Api => {
            let state = AppState::try_from_config(&config, pool.clone(), default_org)?;
            serve_http(config.bind, state, shutdown.clone()).await
        }
        Role::Worker => {
            worker::run_worker_loop(pool.clone(), registry, worker_cfg, shutdown.clone()).await
        }
        Role::All => {
            let state = AppState::try_from_config(&config, pool.clone(), default_org)?;
            let listener = TcpListener::bind(config.bind).await?;
            let bound_addr = listener.local_addr()?;
            tracing::info!(%bound_addr, "HTTP API listening");

            let api_shutdown = shutdown.clone();
            let api_task = tokio::spawn(async move {
                let res = serve_http_on_listener(listener, state, api_shutdown.clone()).await;
                api_shutdown.cancel();
                res
            });

            let worker_shutdown = shutdown.clone();
            let worker_pool = pool.clone();
            let worker_task = tokio::spawn(async move {
                let res = worker::run_worker_loop(
                    worker_pool,
                    registry,
                    worker_cfg,
                    worker_shutdown.clone(),
                )
                .await;
                worker_shutdown.cancel();
                res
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
            api_res.and(worker_res)
        }
    };

    pool.close().await;
    run_result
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
