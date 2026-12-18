use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use ephor_server::cli::{Action, Cli};
use ephor_server::ingestion::register_ingestion_handlers;
use ephor_server::runtime::{run_migrate, run_server, wait_for_shutdown_signal};
use ephor_server::worker::JobRegistry;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();

    let cli = Cli::parse();
    let action = match cli.into_action() {
        Ok(action) => action,
        Err(err) => {
            tracing::error!(error = %err, "invalid configuration");
            return ExitCode::FAILURE;
        }
    };

    match action {
        Action::Migrate { database_url } => {
            tracing::info!("running ephor-server database migrations");
            match run_migrate(&database_url).await {
                Ok(()) => {
                    tracing::info!("database migrations completed successfully");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    tracing::error!(error = %err, "database migrations failed");
                    ExitCode::FAILURE
                }
            }
        }
        Action::Serve(config) => {
            let shutdown = CancellationToken::new();
            let signal_task = tokio::spawn(wait_for_shutdown_signal(shutdown.clone()));
            let mut registry = JobRegistry::new();
            register_ingestion_handlers(&mut registry);
            let registry = Arc::new(registry);

            let result = run_server(config, registry, shutdown.clone()).await;
            shutdown.cancel();
            let _ = signal_task.await;

            match result {
                Ok(()) => {
                    tracing::info!("ephor-server stopped cleanly");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    tracing::error!(error = %err, "ephor-server exited with error");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .json()
        .init();
}
