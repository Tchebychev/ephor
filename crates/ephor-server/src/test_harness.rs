//! Reusable black-box integration test harness backed by ephemeral PostgreSQL databases.

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Connection, PgConnection, PgPool};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::app;
use crate::auth;
use crate::auth::oidc::OidcCache;
use crate::config::{
    ServerConfig, DEFAULT_BOOTSTRAP_ADMIN_NAME, DEFAULT_BOOTSTRAP_ORG_NAME,
    DEFAULT_BOOTSTRAP_ORG_SLUG, DEFAULT_LOGIN_RATE_LIMIT_MAX_ATTEMPTS,
    DEFAULT_LOGIN_RATE_LIMIT_WINDOW_SECS, DEFAULT_MAX_INGESTION_BYTES,
    DEFAULT_SESSION_ABSOLUTE_TTL_SECS, DEFAULT_SESSION_SLIDING_TTL_SECS,
};
use crate::crypto::KeyRing;
use crate::db::{self, Organization};
use crate::ingestion::{
    register_ingestion_handlers_with_hook, CompositePostScanHook, PostScanHook,
};
use crate::integrations::github::{register_github_handlers, GitHubPostScanHook, GitHubRuntime};
use crate::integrations::gitlab::feedback::{
    register_gitlab_feedback_handler, GitLabPostScanHook, GitLabWorkerContext,
};
use crate::net::{OutboundHttpClient, ProxyMode, SsrfPolicy};
use crate::observability::serve_metrics_on_listener;
use crate::scanner::runner::run_scanner_loop;
use crate::scanner::{DefaultEngineProvider, EngineProvider, ScannerContext, ScannerRuntimeConfig};
use crate::state::AppState;
use crate::webhooks::{
    register_webhook_handlers, WebhookDeliveryContext, WebhookPostScanHook,
    DEFAULT_WEBHOOK_MAX_ATTEMPTS,
};
use crate::worker::{run_worker_loop, JobRegistry, WorkerConfig};

/// Environment variable pointing to an administrative PostgreSQL connection URL
/// used to create and drop ephemeral `ephor_test_<uuid>` databases.
pub const ENV_TEST_DATABASE_URL: &str = "EPHOR_TEST_DATABASE_URL";

/// Environment variable that, when set to `1` or `true`, turns missing
/// `EPHOR_TEST_DATABASE_URL` into a hard test failure instead of a clean skip.
pub const ENV_REQUIRE_POSTGRES: &str = "EPHOR_REQUIRE_POSTGRES";

/// Handle to an isolated ephemeral PostgreSQL database (`ephor_test_<uuid>`).
///
/// Dropping `TestDb` automatically drops the ephemeral database if [`Self::cleanup`]
/// was not called explicitly.
#[derive(Debug)]
pub struct TestDb {
    admin_url: String,
    database_name: String,
    database_url: String,
    pool: Option<PgPool>,
    cleaned_up: bool,
}

impl TestDb {
    /// Creates an empty ephemeral PostgreSQL database when `EPHOR_TEST_DATABASE_URL` is set.
    ///
    /// Returns `None` to cleanly skip Postgres-dependent tests when `EPHOR_TEST_DATABASE_URL`
    /// is unset, unless `EPHOR_REQUIRE_POSTGRES=1` (or `true`), in which case it panics loudly.
    pub async fn connect_or_skip() -> Option<Self> {
        crate::net::ensure_rustls_crypto_provider();
        let admin_url = resolve_admin_database_url()?;
        Some(Self::create_with_admin_url(&admin_url).await)
    }

    /// Creates an ephemeral PostgreSQL database and applies all embedded migrations.
    pub async fn with_migrations() -> Option<Self> {
        let db = Self::connect_or_skip().await?;
        db::run_migrations(db.pool())
            .await
            .expect("embedded migrations must succeed on fresh ephemeral database");
        Some(db)
    }

    async fn create_with_admin_url(admin_url: &str) -> Self {
        let database_name = format!("ephor_test_{}", Uuid::new_v4().simple());
        assert_safe_identifier(&database_name);

        let admin_opts = PgConnectOptions::from_str(admin_url)
            .expect("EPHOR_TEST_DATABASE_URL must be a valid PostgreSQL connection string");

        let mut admin_conn = PgConnection::connect_with(&admin_opts)
            .await
            .expect("failed to connect to admin PostgreSQL instance");

        let create_sql = format!("CREATE DATABASE \"{database_name}\"");
        sqlx::query(sqlx::AssertSqlSafe(create_sql))
            .execute(&mut admin_conn)
            .await
            .expect("failed to create ephemeral test database");
        let _ = admin_conn.close().await;

        let db_opts = admin_opts.database(&database_name);
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect_with(db_opts)
            .await
            .expect("failed to connect pool to ephemeral test database");

        let database_url = replace_database_in_url(admin_url, &database_name);

        Self {
            admin_url: admin_url.to_string(),
            database_name,
            database_url,
            pool: Some(pool),
            cleaned_up: false,
        }
    }

    /// Returns the live [`PgPool`] bound to this ephemeral database.
    pub fn pool(&self) -> &PgPool {
        self.pool
            .as_ref()
            .expect("TestDb pool accessed after cleanup")
    }

    /// Returns the ephemeral database name (`ephor_test_<uuid>`).
    pub fn database_name(&self) -> &str {
        &self.database_name
    }

    /// Returns a PostgreSQL connection URL pointing directly to this ephemeral database.
    pub fn database_url(&self) -> &str {
        &self.database_url
    }

    /// Closes the connection pool and drops the ephemeral database immediately.
    pub async fn cleanup(mut self) {
        self.cleanup_async().await;
    }

    async fn cleanup_async(&mut self) {
        if self.cleaned_up {
            return;
        }
        self.cleaned_up = true;

        if let Some(pool) = self.pool.take() {
            pool.close().await;
        }

        if let Err(err) = drop_database(&self.admin_url, &self.database_name).await {
            eprintln!(
                "warning: failed to drop ephemeral test database `{}`: {err}",
                self.database_name
            );
        }
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        if self.cleaned_up {
            return;
        }
        self.cleaned_up = true;
        drop(self.pool.take());

        let admin_url = self.admin_url.clone();
        let database_name = self.database_name.clone();

        // Run cleanup on a dedicated thread with its own lightweight runtime so
        // synchronous Drop works safely even when invoked from inside a Tokio test.
        let handle = std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            let _ = rt.block_on(drop_database(&admin_url, &database_name));
        });
        let _ = handle.join();
    }
}

/// Configuration options for spawning a black-box [`TestServer`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone)]
pub struct TestServerOptions {
    /// Mount the vendored Swagger UI at `/api/v1/docs`.
    pub enable_swagger_ui: bool,
    /// Slug of the bootstrapped default `Organization`.
    pub bootstrap_org_slug: String,
    /// Display name of the bootstrapped default `Organization`.
    pub bootstrap_org_name: String,
    /// Optional email of the bootstrap `Admin` user.
    pub bootstrap_admin_email: Option<String>,
    /// Optional initial password of the bootstrap `Admin` user.
    pub bootstrap_admin_password: Option<String>,
    /// Display name of the bootstrap `Admin` user.
    pub bootstrap_admin_name: String,
    /// Enable standard local email+password authentication (`true` by default).
    pub local_auth_enabled: bool,
    /// Allow break-glass local logins when `local_auth_enabled` is `false`.
    pub break_glass_enabled: bool,
    /// Emit `Secure` attribute on session cookies (defaults to `false` for HTTP loopback tests).
    pub session_cookie_secure: bool,
    /// Sliding session expiration duration.
    pub session_sliding_ttl: Duration,
    /// Hard absolute session lifetime.
    pub session_absolute_ttl: Duration,
    /// Maximum failed local login attempts inside the rate-limit window.
    pub login_rate_limit_max_attempts: u32,
    /// Anti-bruteforce login rate-limit window.
    pub login_rate_limit_window: Duration,
    /// Optional canonical public base URL for CSRF `Origin` checks.
    pub public_base_url: Option<String>,
    /// Optional directory containing the built Web Console SPA assets.
    pub web_dir: Option<PathBuf>,
    /// Maximum decompressed scan ingestion payload size in bytes (defaults to 50 MiB).
    pub max_ingestion_bytes: usize,
    /// Start an embedded PostgreSQL `SKIP LOCKED` worker running built-in handlers (`ingest_scan`,
    /// `deliver_webhook`, `github_pr_feedback`, `gitlab_mr_feedback`).
    pub run_worker: bool,
    /// Start an embedded isolated `--role scanner` loop consuming `queue = 'scanner'` (`ScanJob`s).
    pub run_scanner: bool,
    /// Optional custom [`EngineProvider`] override injected into the embedded `--role scanner` loop.
    pub scanner_engine_provider: Option<Arc<dyn EngineProvider>>,
    /// Optional override for the embedded scanner's concurrency limit (defaults to `2`).
    pub scanner_concurrency: Option<usize>,
    /// Optional override for the embedded scanner's per-job timeout.
    pub scanner_timeout: Option<Duration>,
    /// Optional override for the embedded scanner's max workspace bytes quota.
    pub scanner_max_workspace_bytes: Option<u64>,
    /// Optional override for the embedded scanner's temporary workspace base directory.
    pub scanner_work_dir: Option<PathBuf>,
    /// Optional override for the embedded scanner's heartbeat interval.
    pub scanner_heartbeat_interval: Option<Duration>,
    /// Optional override for the embedded scanner's lease timeout in seconds.
    pub scanner_lease_timeout_secs: Option<i64>,
    /// Optional AEAD keyring for encrypting/signing integration secrets (defaults to a test key).
    pub keyring: Option<KeyRing>,
    /// Optional custom [`OutboundHttpClient`] override for OIDC/SSO tests.
    pub outbound_http: Option<OutboundHttpClient>,
    /// Optional override for the minimum cooldown between forced OIDC JWKS refreshes.
    pub oidc_jwks_min_refresh_interval: Option<Duration>,
    /// SSRF policy for outbound webhooks/integrations (defaults to strict production `SsrfPolicy::new()`).
    pub outbound_ssrf_policy: SsrfPolicy,
    /// Optional outbound SSRF policy override for tests talking to local stub servers.
    pub ssrf_policy: Option<SsrfPolicy>,
    /// Additional private PEM CA bundles trusted by outbound TLS calls.
    pub outbound_ca_certs_pem: Vec<Vec<u8>>,
    /// Optional extra PEM CA bundles trusted by outbound HTTP clients in tests.
    pub extra_ca_certs_pem: Vec<Vec<u8>>,
    /// Optional proxy routing mode override for tests (defaults to `ProxyMode::Disabled`).
    pub outbound_proxy: Option<ProxyMode>,
    /// Optional pre-built [`OutboundHttpClient`] override (e.g. with custom mock [`crate::net::DnsLookup`]).
    pub webhook_http_client: Option<OutboundHttpClient>,
    /// Maximum delivery attempts for outbound webhooks before moving to `dead_letter`.
    pub webhook_max_attempts: i32,
    /// Spawn the dedicated internal Prometheus `/metrics` listener on an ephemeral loopback port (`127.0.0.1:0`).
    pub enable_metrics_listener: bool,
}

impl fmt::Debug for TestServerOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestServerOptions")
            .field("enable_swagger_ui", &self.enable_swagger_ui)
            .field("bootstrap_org_slug", &self.bootstrap_org_slug)
            .field("bootstrap_org_name", &self.bootstrap_org_name)
            .field("bootstrap_admin_email", &self.bootstrap_admin_email)
            .field(
                "bootstrap_admin_password",
                &self.bootstrap_admin_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("bootstrap_admin_name", &self.bootstrap_admin_name)
            .field("local_auth_enabled", &self.local_auth_enabled)
            .field("break_glass_enabled", &self.break_glass_enabled)
            .field("session_cookie_secure", &self.session_cookie_secure)
            .field("session_sliding_ttl", &self.session_sliding_ttl)
            .field("session_absolute_ttl", &self.session_absolute_ttl)
            .field(
                "login_rate_limit_max_attempts",
                &self.login_rate_limit_max_attempts,
            )
            .field("login_rate_limit_window", &self.login_rate_limit_window)
            .field("public_base_url", &self.public_base_url)
            .field("web_dir", &self.web_dir)
            .field("max_ingestion_bytes", &self.max_ingestion_bytes)
            .field("run_worker", &self.run_worker)
            .field("run_scanner", &self.run_scanner)
            .field(
                "scanner_engine_provider_override",
                &self.scanner_engine_provider.is_some(),
            )
            .field("scanner_concurrency", &self.scanner_concurrency)
            .field("scanner_timeout", &self.scanner_timeout)
            .field(
                "scanner_max_workspace_bytes",
                &self.scanner_max_workspace_bytes,
            )
            .field("scanner_work_dir", &self.scanner_work_dir)
            .field(
                "scanner_heartbeat_interval",
                &self.scanner_heartbeat_interval,
            )
            .field(
                "scanner_lease_timeout_secs",
                &self.scanner_lease_timeout_secs,
            )
            .field("keyring", &self.keyring)
            .field("outbound_http", &self.outbound_http.is_some())
            .field(
                "oidc_jwks_min_refresh_interval",
                &self.oidc_jwks_min_refresh_interval,
            )
            .field("outbound_ssrf_policy", &self.outbound_ssrf_policy)
            .field("ssrf_policy", &self.ssrf_policy)
            .field(
                "outbound_ca_certs_pem_count",
                &self.outbound_ca_certs_pem.len(),
            )
            .field("extra_ca_certs_pem_count", &self.extra_ca_certs_pem.len())
            .field("outbound_proxy", &self.outbound_proxy)
            .field(
                "webhook_http_client_override",
                &self.webhook_http_client.is_some(),
            )
            .field("webhook_max_attempts", &self.webhook_max_attempts)
            .field("enable_metrics_listener", &self.enable_metrics_listener)
            .finish()
    }
}

impl Default for TestServerOptions {
    fn default() -> Self {
        Self {
            enable_swagger_ui: false,
            bootstrap_org_slug: DEFAULT_BOOTSTRAP_ORG_SLUG.to_string(),
            bootstrap_org_name: DEFAULT_BOOTSTRAP_ORG_NAME.to_string(),
            bootstrap_admin_email: None,
            bootstrap_admin_password: None,
            bootstrap_admin_name: DEFAULT_BOOTSTRAP_ADMIN_NAME.to_string(),
            local_auth_enabled: true,
            break_glass_enabled: true,
            session_cookie_secure: false,
            session_sliding_ttl: Duration::from_secs(DEFAULT_SESSION_SLIDING_TTL_SECS),
            session_absolute_ttl: Duration::from_secs(DEFAULT_SESSION_ABSOLUTE_TTL_SECS),
            login_rate_limit_max_attempts: DEFAULT_LOGIN_RATE_LIMIT_MAX_ATTEMPTS,
            login_rate_limit_window: Duration::from_secs(DEFAULT_LOGIN_RATE_LIMIT_WINDOW_SECS),
            public_base_url: None,
            web_dir: None,
            max_ingestion_bytes: DEFAULT_MAX_INGESTION_BYTES,
            run_worker: false,
            run_scanner: false,
            scanner_engine_provider: None,
            scanner_concurrency: None,
            scanner_timeout: None,
            scanner_max_workspace_bytes: None,
            scanner_work_dir: None,
            scanner_heartbeat_interval: None,
            scanner_lease_timeout_secs: None,
            keyring: Some(
                KeyRing::from_raw_key("test-v1", [0x5Au8; 32]).expect("valid default test keyring"),
            ),
            outbound_http: None,
            oidc_jwks_min_refresh_interval: None,
            outbound_ssrf_policy: SsrfPolicy::new(),
            ssrf_policy: None,
            outbound_ca_certs_pem: Vec::new(),
            extra_ca_certs_pem: Vec::new(),
            outbound_proxy: Some(ProxyMode::Disabled),
            webhook_http_client: None,
            webhook_max_attempts: DEFAULT_WEBHOOK_MAX_ATTEMPTS,
            enable_metrics_listener: false,
        }
    }
}

/// Reusable black-box integration test server: real `axum` HTTP server bound to `127.0.0.1:0`
/// backed by an isolated ephemeral PostgreSQL database with embedded migrations applied.
#[derive(Debug)]
pub struct TestServer {
    db: Option<TestDb>,
    addr: SocketAddr,
    base_url: String,
    metrics_base_url: Option<String>,
    default_organization: Organization,
    shutdown: CancellationToken,
    server_task: Option<JoinHandle<()>>,
    metrics_task: Option<JoinHandle<()>>,
    worker_task: Option<JoinHandle<()>>,
    scanner_task: Option<JoinHandle<()>>,
}

impl TestServer {
    /// Spawns a [`TestServer`] with default options, or returns `None` to skip when
    /// `EPHOR_TEST_DATABASE_URL` is unset (and `EPHOR_REQUIRE_POSTGRES` is not set).
    pub async fn spawn() -> Option<Self> {
        Self::spawn_with_options(TestServerOptions::default()).await
    }

    /// Spawns a [`TestServer`] with custom [`TestServerOptions`].
    #[allow(clippy::too_many_lines)]
    pub async fn spawn_with_options(options: TestServerOptions) -> Option<Self> {
        let db = TestDb::with_migrations().await?;
        let default_organization = db::bootstrap_default_organization(
            db.pool(),
            &options.bootstrap_org_slug,
            &options.bootstrap_org_name,
        )
        .await
        .expect("default organization bootstrap must succeed");

        if let (Some(email), Some(password)) = (
            options.bootstrap_admin_email.as_deref(),
            options.bootstrap_admin_password.as_deref(),
        ) {
            auth::bootstrap_admin_user(
                db.pool(),
                default_organization.id,
                email,
                password,
                &options.bootstrap_admin_name,
                true,
            )
            .await
            .expect("bootstrap admin creation must succeed");
        }

        let mut cfg = ServerConfig::with_defaults(db.database_url());
        cfg.enable_swagger_ui = options.enable_swagger_ui;
        cfg.bootstrap_org_slug = options.bootstrap_org_slug;
        cfg.bootstrap_org_name = options.bootstrap_org_name;
        cfg.bootstrap_admin_email = options.bootstrap_admin_email;
        cfg.bootstrap_admin_password = options.bootstrap_admin_password;
        cfg.bootstrap_admin_name = options.bootstrap_admin_name;
        cfg.local_auth_enabled = options.local_auth_enabled;
        cfg.break_glass_enabled = options.break_glass_enabled;
        cfg.session_cookie_secure = options.session_cookie_secure;
        cfg.session_sliding_ttl = options.session_sliding_ttl;
        cfg.session_absolute_ttl = options.session_absolute_ttl;
        cfg.login_rate_limit_max_attempts = options.login_rate_limit_max_attempts;
        cfg.login_rate_limit_window = options.login_rate_limit_window;
        cfg.public_base_url = options.public_base_url;
        cfg.web_dir = options.web_dir;
        cfg.max_ingestion_bytes = options.max_ingestion_bytes;
        cfg.keyring = options.keyring;
        cfg.outbound_ssrf_policy = options.ssrf_policy.unwrap_or(options.outbound_ssrf_policy);
        cfg.outbound_ca_certs_pem = options.outbound_ca_certs_pem;
        cfg.outbound_ca_certs_pem.extend(options.extra_ca_certs_pem);
        if let Some(proxy) = options.outbound_proxy {
            cfg.outbound_proxy = proxy;
        }
        cfg.webhook_max_attempts = options.webhook_max_attempts.max(1);

        let github_runtime =
            GitHubRuntime::from_server_config(&cfg).expect("valid test SSRF/GitHub config");
        let mut state =
            AppState::from_config(&cfg, db.pool().clone(), default_organization.clone());
        state.github = github_runtime.clone();
        if let Some(custom_http) = options.webhook_http_client {
            state = state.with_webhook_http_client(custom_http);
        }
        if let Some(custom_oidc_http) = options.outbound_http {
            state = state.with_outbound_http_client(custom_oidc_http);
        }
        if let Some(min_refresh) = options.oidc_jwks_min_refresh_interval {
            state = state.with_oidc_cache(OidcCache::new(min_refresh));
        }
        let worker_keyring = state.keyring.clone();
        let worker_http_client = Arc::clone(&state.webhook_http_client);
        let worker_public_base_url = state.public_base_url.clone();
        let worker_webhook_max_attempts = state.webhook_max_attempts;
        let metrics_registry = Arc::clone(&state.metrics);
        let router = app::build_router(state);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("failed to bind ephemeral loopback port");
        let addr = listener
            .local_addr()
            .expect("bound listener must have local address");
        let base_url = format!("http://{addr}");

        let shutdown = CancellationToken::new();
        let shutdown_signal = shutdown.clone();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                shutdown_signal.cancelled().await;
            })
            .await;
        });

        let (metrics_base_url, metrics_task) = if options.enable_metrics_listener {
            let metrics_listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("failed to bind ephemeral loopback metrics port");
            let metrics_addr = metrics_listener
                .local_addr()
                .expect("bound metrics listener must have local address");
            let metrics_pool = db.pool().clone();
            let metrics_shutdown = shutdown.clone();
            let handle = tokio::spawn(async move {
                let _ = serve_metrics_on_listener(
                    metrics_listener,
                    metrics_pool,
                    metrics_registry,
                    metrics_shutdown,
                )
                .await;
            });
            (Some(format!("http://{metrics_addr}")), Some(handle))
        } else {
            (None, None)
        };

        let scanner_keyring = worker_keyring.clone();
        let scanner_github = github_runtime.clone();
        let scanner_outbound_cfg = cfg.outbound_http_config();

        let worker_task = if options.run_worker {
            let worker_cfg = WorkerConfig {
                poll_interval: Duration::from_millis(15),
                base_retry_backoff: Duration::from_millis(25),
                triage_expiration_interval: Duration::from_millis(50),
                ..WorkerConfig::default()
            };
            let mut registry = JobRegistry::new();
            let post_scan_hook: Arc<dyn PostScanHook> = Arc::new(CompositePostScanHook::new(vec![
                Arc::new(WebhookPostScanHook::new(
                    worker_public_base_url,
                    worker_webhook_max_attempts,
                )),
                Arc::new(GitHubPostScanHook),
                Arc::new(GitLabPostScanHook),
            ]));
            register_ingestion_handlers_with_hook(&mut registry, post_scan_hook);
            register_webhook_handlers(
                &mut registry,
                WebhookDeliveryContext {
                    keyring: worker_keyring.clone(),
                    http_client: worker_http_client,
                    base_retry_backoff: worker_cfg.base_retry_backoff,
                },
            );
            register_github_handlers(&mut registry, github_runtime);
            let mut gitlab_ctx = GitLabWorkerContext::new(
                worker_keyring,
                cfg.outbound_http_config(),
                cfg.public_base_url
                    .clone()
                    .or_else(|| Some(base_url.clone())),
            );
            gitlab_ctx.conflict_retry_base_delay = Duration::from_millis(15);
            register_gitlab_feedback_handler(&mut registry, Arc::new(gitlab_ctx));
            let worker_pool = db.pool().clone();
            let worker_shutdown = shutdown.clone();
            Some(tokio::spawn(async move {
                let _ =
                    run_worker_loop(worker_pool, Arc::new(registry), worker_cfg, worker_shutdown)
                        .await;
            }))
        } else {
            None
        };

        let scanner_task = if options.run_scanner {
            let mut scanner_cfg = ScannerRuntimeConfig {
                poll_interval: Duration::from_millis(15),
                base_retry_backoff: Duration::from_millis(25),
                heartbeat_interval: options
                    .scanner_heartbeat_interval
                    .unwrap_or(Duration::from_millis(250)),
                ..ScannerRuntimeConfig::default()
            };
            if let Some(c) = options.scanner_concurrency {
                scanner_cfg.concurrency = c.max(1);
            }
            if let Some(t) = options.scanner_timeout {
                scanner_cfg.job_timeout = t;
            }
            if let Some(max_bytes) = options.scanner_max_workspace_bytes {
                scanner_cfg.max_workspace_bytes = max_bytes;
            }
            if let Some(work_dir) = options.scanner_work_dir {
                scanner_cfg.work_dir = Some(work_dir);
            }
            if let Some(lease) = options.scanner_lease_timeout_secs {
                scanner_cfg.lease_timeout_secs = lease;
            }
            let engine_provider: Arc<dyn EngineProvider> = options
                .scanner_engine_provider
                .unwrap_or_else(|| Arc::new(DefaultEngineProvider::new(None, None)));
            let scanner_ctx = Arc::new(ScannerContext {
                keyring: scanner_keyring,
                github: scanner_github,
                outbound_http_base: scanner_outbound_cfg,
                config: scanner_cfg,
                engine_provider,
            });
            let scanner_pool = db.pool().clone();
            let scanner_shutdown = shutdown.clone();
            Some(tokio::spawn(async move {
                let _ = run_scanner_loop(scanner_pool, scanner_ctx, scanner_shutdown).await;
            }))
        } else {
            None
        };

        Some(Self {
            db: Some(db),
            addr,
            base_url,
            metrics_base_url,
            default_organization,
            shutdown,
            server_task: Some(server_task),
            metrics_task,
            worker_task,
            scanner_task,
        })
    }

    /// Returns the base HTTP URL (`http://127.0.0.1:<port>`).
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns the dedicated internal Prometheus metrics base URL when enabled.
    pub fn metrics_base_url(&self) -> Option<&str> {
        self.metrics_base_url.as_deref()
    }

    /// Returns the bound loopback socket address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the live PostgreSQL connection pool for this test server.
    pub fn pool(&self) -> &PgPool {
        self.db
            .as_ref()
            .expect("TestServer accessed after shutdown")
            .pool()
    }

    /// Returns the PostgreSQL connection URL for this test server's ephemeral database.
    pub fn database_url(&self) -> &str {
        self.db
            .as_ref()
            .expect("TestServer accessed after shutdown")
            .database_url()
    }

    /// Returns the bootstrapped default `Organization`.
    pub fn default_organization(&self) -> &Organization {
        &self.default_organization
    }

    /// Gracefully stops the HTTP server and drops the ephemeral PostgreSQL database.
    pub async fn shutdown(mut self) {
        self.shutdown.cancel();
        if let Some(task) = self.server_task.take() {
            let _ = task.await;
        }
        if let Some(task) = self.metrics_task.take() {
            let _ = task.await;
        }
        if let Some(task) = self.worker_task.take() {
            let _ = task.await;
        }
        if let Some(task) = self.scanner_task.take() {
            let _ = task.await;
        }
        if let Some(db) = self.db.take() {
            db.cleanup().await;
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.cancel();
        if let Some(task) = self.server_task.take() {
            task.abort();
        }
        if let Some(task) = self.metrics_task.take() {
            task.abort();
        }
        if let Some(task) = self.worker_task.take() {
            task.abort();
        }
        if let Some(task) = self.scanner_task.take() {
            task.abort();
        }
        // Dropping `self.db` triggers ephemeral database teardown automatically.
        drop(self.db.take());
    }
}

fn resolve_admin_database_url() -> Option<String> {
    let url = std::env::var(ENV_TEST_DATABASE_URL)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());

    if url.is_some() {
        return url;
    }

    let require_pg = std::env::var(ENV_REQUIRE_POSTGRES).is_ok_and(|val| {
        matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    });

    assert!(
        !require_pg,
        "{ENV_REQUIRE_POSTGRES} is set, but {ENV_TEST_DATABASE_URL} is unset or empty"
    );

    eprintln!("skipping Postgres integration test: {ENV_TEST_DATABASE_URL} is not set");
    None
}

async fn drop_database(admin_url: &str, database_name: &str) -> Result<(), sqlx::Error> {
    assert_safe_identifier(database_name);
    let admin_opts = PgConnectOptions::from_str(admin_url)?;
    let mut admin_conn = PgConnection::connect_with(&admin_opts).await?;
    let sql = format!("DROP DATABASE IF EXISTS \"{database_name}\" WITH (FORCE)");
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .execute(&mut admin_conn)
        .await?;
    admin_conn.close().await?;
    Ok(())
}

fn assert_safe_identifier(name: &str) {
    assert!(
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
        "unsafe PostgreSQL identifier: {name}"
    );
}

/// Replaces the database path segment in a `postgres://` or `postgresql://` URL
/// while preserving credentials, host/port, and query parameters.
fn replace_database_in_url(admin_url: &str, db_name: &str) -> String {
    let (base_and_path, query) = match admin_url.split_once('?') {
        Some((left, right)) => (left, Some(right)),
        None => (admin_url, None),
    };

    let replaced = if let Some(scheme_end) = base_and_path.find("://") {
        let authority_start = scheme_end + 3;
        match base_and_path[authority_start..].find('/') {
            Some(rel_slash) => {
                let prefix = &base_and_path[..authority_start + rel_slash];
                format!("{prefix}/{db_name}")
            }
            None => format!("{base_and_path}/{db_name}"),
        }
    } else {
        format!("{base_and_path}/{db_name}")
    };

    match query {
        Some(q) => format!("{replaced}?{q}"),
        None => replaced,
    }
}

#[cfg(test)]
mod tests {
    use super::replace_database_in_url;

    #[test]
    fn replaces_database_segment_preserving_query_params() {
        assert_eq!(
            replace_database_in_url(
                "postgres://postgres@127.0.0.1:54329/postgres",
                "ephor_test_1"
            ),
            "postgres://postgres@127.0.0.1:54329/ephor_test_1"
        );
        assert_eq!(
            replace_database_in_url(
                "postgresql://user:pass@localhost:5432/postgres?sslmode=disable",
                "ephor_test_2"
            ),
            "postgresql://user:pass@localhost:5432/ephor_test_2?sslmode=disable"
        );
        assert_eq!(
            replace_database_in_url("postgres://postgres@127.0.0.1:54329", "ephor_test_3"),
            "postgres://postgres@127.0.0.1:54329/ephor_test_3"
        );
    }
}
