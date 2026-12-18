use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use ephor_server::cli::{Action, Cli};
use ephor_server::ingestion::{
    register_ingestion_handlers_with_hook, CompositePostScanHook, PostScanHook,
};
use ephor_server::integrations::github::{
    register_github_handlers, GitHubPostScanHook, GitHubRuntime,
};
use ephor_server::integrations::gitlab::feedback::{
    register_gitlab_feedback_handler, GitLabPostScanHook, GitLabWorkerContext,
};
use ephor_server::net::OutboundHttpClient;
use ephor_server::openapi::ApiDoc;
use ephor_server::runtime::{run_migrate, run_rotate_keys, run_server, wait_for_shutdown_signal};
use ephor_server::webhooks::{
    register_webhook_handlers, WebhookDeliveryContext, WebhookPostScanHook,
};
use ephor_server::worker::{JobRegistry, WorkerConfig};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;
use utoipa::OpenApi;

#[allow(clippy::too_many_lines)]
#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();
    ephor_server::net::ensure_rustls_crypto_provider();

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
        Action::RotateKeys {
            database_url,
            keyring,
            batch_size,
        } => {
            tracing::info!(
                active_key_id = %keyring.active_key_id(),
                batch_size,
                "rotating encrypted integration secrets"
            );
            match run_rotate_keys(&database_url, &keyring, batch_size).await {
                Ok(stats) => {
                    tracing::info!(
                        active_key_id = %stats.active_key_id,
                        rotated = stats.rotated,
                        batches = stats.batches,
                        "encrypted secret key rotation completed"
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    tracing::error!(error = %err, "encrypted secret key rotation failed");
                    ExitCode::FAILURE
                }
            }
        }
        Action::Openapi { output } => {
            let json = match serde_json::to_string_pretty(&ApiDoc::openapi()) {
                Ok(doc) => doc,
                Err(err) => {
                    tracing::error!(error = %err, "failed to serialize OpenAPI specification");
                    return ExitCode::FAILURE;
                }
            };
            if let Some(path) = output {
                if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    if let Err(err) = std::fs::create_dir_all(parent) {
                        tracing::error!(error = %err, path = %path.display(), "failed to create OpenAPI output directory");
                        return ExitCode::FAILURE;
                    }
                }
                if let Err(err) = std::fs::write(&path, format!("{json}\n")) {
                    tracing::error!(error = %err, path = %path.display(), "failed to write OpenAPI specification");
                    return ExitCode::FAILURE;
                }
                ExitCode::SUCCESS
            } else {
                println!("{json}");
                ExitCode::SUCCESS
            }
        }
        Action::Serve(config) => {
            let webhook_http_client = match config.build_webhook_http_client() {
                Ok(client) => Arc::new(client),
                Err(err) => {
                    tracing::error!(error = %err, "failed to configure outbound webhook HTTP client");
                    return ExitCode::FAILURE;
                }
            };
            let github_runtime = match GitHubRuntime::from_server_config(&config) {
                Ok(rt) => rt,
                Err(err) => {
                    tracing::error!(error = %err, "invalid outbound SSRF/GitHub runtime configuration");
                    return ExitCode::FAILURE;
                }
            };
            let shutdown = CancellationToken::new();
            let signal_task = tokio::spawn(wait_for_shutdown_signal(shutdown.clone()));
            let registry = build_job_registry(&config, webhook_http_client, github_runtime);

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

fn build_job_registry(
    config: &ephor_server::config::ServerConfig,
    webhook_http_client: Arc<OutboundHttpClient>,
    github_runtime: GitHubRuntime,
) -> Arc<JobRegistry> {
    let mut registry = JobRegistry::new();
    let post_scan_hook: Arc<dyn PostScanHook> = Arc::new(CompositePostScanHook::new(vec![
        Arc::new(WebhookPostScanHook::new(
            config.public_base_url.clone(),
            config.webhook_max_attempts,
        )),
        Arc::new(GitHubPostScanHook),
        Arc::new(GitLabPostScanHook),
    ]));
    register_ingestion_handlers_with_hook(&mut registry, post_scan_hook);
    register_webhook_handlers(
        &mut registry,
        WebhookDeliveryContext {
            keyring: config.keyring.clone().map(Arc::new),
            http_client: webhook_http_client,
            base_retry_backoff: WorkerConfig::default().base_retry_backoff,
        },
    );
    register_github_handlers(&mut registry, github_runtime);
    let gitlab_ctx = Arc::new(GitLabWorkerContext::new(
        config.keyring.clone().map(Arc::new),
        config.outbound_http_config(),
        config.public_base_url.clone(),
    ));
    register_gitlab_feedback_handler(&mut registry, gitlab_ctx);
    Arc::new(registry)
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .json()
        .init();
}
