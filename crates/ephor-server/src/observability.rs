//! Structured JSON logging, request/trace ID propagation, internal Prometheus `/metrics`,
//! and opt-in OpenTelemetry OTLP tracing (`OTEL_EXPORTER_OTLP_ENDPOINT`).

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Instant;

use axum::extract::{MatchedPath, Request, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry::KeyValue;
use opentelemetry_otlp::{SpanExporter, WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::trace::SdkTracerProvider;
use opentelemetry_sdk::Resource;
use sqlx::PgPool;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::Instrument as _;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;
use tracing_subscriber::{EnvFilter, Layer};
use uuid::Uuid;

use crate::error::ServerResult;
use crate::state::AppState;

/// HTTP header used to propagate a correlation identifier across requests and logs.
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// Environment variable that enables opt-in OpenTelemetry OTLP span export when non-empty.
pub const ENV_OTEL_EXPORTER_OTLP_ENDPOINT: &str = "OTEL_EXPORTER_OTLP_ENDPOINT";

/// Environment variable pointing to an extra PEM CA bundle trusted by outbound TLS clients (including OTLP).
pub const ENV_EXTRA_CA_CERTS: &str = "EPHOR_EXTRA_CA_CERTS";

/// Legacy alias for [`ENV_EXTRA_CA_CERTS`] also honored by outbound TLS clients (including OTLP).
pub const ENV_OUTBOUND_CA_CERT_PATH: &str = "EPHOR_OUTBOUND_CA_CERT_PATH";

/// Default bind address for the dedicated internal Prometheus `/metrics` listener (`0.0.0.0:9090`).
pub const DEFAULT_METRICS_BIND_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9090);

/// Prometheus text exposition format media type (`0.0.4`).
const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Standard HTTP latency histogram buckets in seconds.
const HTTP_DURATION_BUCKETS: [f64; 11] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// `ScanJob` wall-clock execution duration buckets in seconds.
const SCAN_JOB_DURATION_BUCKETS: [f64; 9] =
    [1.0, 5.0, 15.0, 30.0, 60.0, 180.0, 300.0, 600.0, 900.0];

/// Maximum accepted client-supplied `X-Request-Id` length to prevent log abuse.
const MAX_REQUEST_ID_LEN: usize = 128;

/// Process-wide singleton metrics registry updated by HTTP middleware, ingestion workers, and outbound clients.
static GLOBAL_METRICS: OnceLock<Arc<MetricsRegistry>> = OnceLock::new();

/// Returns the shared process-wide [`MetricsRegistry`].
pub fn global_metrics() -> Arc<MetricsRegistry> {
    Arc::clone(GLOBAL_METRICS.get_or_init(|| Arc::new(MetricsRegistry::new())))
}

/// Records a scan ingestion counter event on the global metrics registry.
pub fn record_scan_ingested(format: &str, status: &str) {
    global_metrics().record_scan_ingested(format, status);
}

/// Records an outbound integration/webhook delivery error on the global metrics registry.
pub fn record_outbound_error(target: &str) {
    global_metrics().record_outbound_error(target);
}

/// Records a completed/failed/cancelled server-side `ScanJob` event and its wall-clock duration.
pub fn record_scan_job_finished(trigger: &str, status: &str, duration_secs: f64) {
    global_metrics().record_scan_job_finished(trigger, status, duration_secs);
}

/// Records the latest offline OSV vulnerability database freshness timestamp (Unix epoch seconds).
pub fn set_scanner_osv_db_last_sync_timestamp(unix_secs: u64) {
    global_metrics().set_scanner_osv_db_last_sync_timestamp(unix_secs);
}

/// Guard holding an optional OpenTelemetry [`SdkTracerProvider`] so spans flush cleanly on shutdown.
pub struct TracingGuard {
    tracer_provider: Option<SdkTracerProvider>,
}

impl fmt::Debug for TracingGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TracingGuard")
            .field("otlp_enabled", &self.tracer_provider.is_some())
            .finish()
    }
}

impl TracingGuard {
    /// Returns `true` when OpenTelemetry OTLP export was initialized.
    pub fn is_otlp_enabled(&self) -> bool {
        self.tracer_provider.is_some()
    }
}

impl Drop for TracingGuard {
    fn drop(&mut self) {
        if let Some(provider) = self.tracer_provider.take() {
            if let Err(err) = provider.shutdown() {
                eprintln!("warning: OpenTelemetry tracer provider shutdown failed: {err}");
            }
        }
    }
}

/// Parses an optional `OTEL_EXPORTER_OTLP_ENDPOINT` string, returning `None` when unset or blank
/// so air-gapped deployments never emit unsolicited OTLP network traffic.
pub fn otlp_endpoint_from_value(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

/// Builds the structured JSON `tracing-subscriber` formatting layer writing to `writer`.
pub fn build_json_fmt_layer<S, W>(writer: W) -> impl Layer<S>
where
    S: tracing::Subscriber + for<'span> tracing_subscriber::registry::LookupSpan<'span>,
    W: for<'writer> MakeWriter<'writer> + Send + Sync + 'static,
{
    tracing_subscriber::fmt::layer()
        .json()
        .flatten_event(true)
        .with_current_span(true)
        .with_span_list(false)
        .with_target(true)
        .with_writer(writer)
}

/// Initializes process-wide structured JSON logging and, ONLY when `OTEL_EXPORTER_OTLP_ENDPOINT`
/// is non-empty, enables OpenTelemetry OTLP HTTP trace export.
pub fn init_tracing() -> TracingGuard {
    crate::net::ensure_rustls_crypto_provider();
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let otlp_endpoint = std::env::var(ENV_OTEL_EXPORTER_OTLP_ENDPOINT)
        .ok()
        .and_then(|val| otlp_endpoint_from_value(Some(&val)));

    if let Some(endpoint) = otlp_endpoint {
        let extra_ca_paths = resolve_env_extra_ca_paths();
        match build_otlp_tracer_provider(&endpoint, &extra_ca_paths, &[]) {
            Ok(provider) => {
                let tracer = provider.tracer("ephor-server");
                opentelemetry::global::set_tracer_provider(provider.clone());
                let otel_layer = tracing_opentelemetry::layer().with_tracer(tracer);
                let _ = tracing_subscriber::registry()
                    .with(filter)
                    .with(build_json_fmt_layer(std::io::stdout))
                    .with(otel_layer)
                    .try_init();
                tracing::info!(
                    otlp_endpoint = %endpoint,
                    "initialized structured JSON logging with opt-in OpenTelemetry OTLP tracing"
                );
                return TracingGuard {
                    tracer_provider: Some(provider),
                };
            }
            Err(err) => {
                let _ = tracing_subscriber::registry()
                    .with(filter)
                    .with(build_json_fmt_layer(std::io::stdout))
                    .try_init();
                tracing::error!(
                    error = %err,
                    "failed to initialize opt-in OpenTelemetry OTLP exporter; continuing with JSON logs only"
                );
                return TracingGuard {
                    tracer_provider: None,
                };
            }
        }
    }

    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(build_json_fmt_layer(std::io::stdout))
        .try_init();
    TracingGuard {
        tracer_provider: None,
    }
}

fn resolve_env_extra_ca_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for env_name in [ENV_EXTRA_CA_CERTS, ENV_OUTBOUND_CA_CERT_PATH] {
        if let Ok(raw) = std::env::var(env_name) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let pb = PathBuf::from(trimmed);
                if !paths.contains(&pb) {
                    paths.push(pb);
                }
            }
        }
    }
    paths
}

/// Builds an OpenTelemetry OTLP HTTP [`SdkTracerProvider`] using `rustls` (>= TLS 1.2) and
/// merging any global `EPHOR_EXTRA_CA_CERTS` / in-memory private PEM CA bundles.
pub fn build_otlp_tracer_provider(
    endpoint: &str,
    extra_ca_paths: &[PathBuf],
    extra_ca_pems: &[Vec<u8>],
) -> Result<SdkTracerProvider, String> {
    crate::net::ensure_rustls_crypto_provider();
    let mut extra_certs = crate::net::http_client::load_extra_ca_certificates(extra_ca_pems, None)
        .map_err(|err| format!("failed to load in-memory extra CA certificates for OTLP: {err}"))?;
    for path in extra_ca_paths {
        let certs = crate::net::http_client::load_extra_ca_certificates(&[], Some(path.as_path()))
            .map_err(|err| {
                format!(
                    "failed to load extra CA bundle '{}' for OTLP exporter: {err}",
                    path.display()
                )
            })?;
        extra_certs.extend(certs);
    }

    let mut client_builder = reqwest::Client::builder()
        .tls_backend_rustls()
        .tls_version_min(reqwest::tls::Version::TLS_1_2);
    if !extra_certs.is_empty() {
        client_builder = client_builder.tls_certs_merge(extra_certs);
    }
    let http_client = client_builder
        .build()
        .map_err(|err| format!("failed to build rustls HTTP client for OTLP exporter: {err}"))?;

    let exporter = SpanExporter::builder()
        .with_http()
        .with_http_client(http_client)
        .with_endpoint(endpoint.to_string())
        .build()
        .map_err(|err| format!("failed to build OTLP HTTP span exporter: {err}"))?;

    let resource = Resource::builder()
        .with_service_name("ephor-server")
        .with_attribute(KeyValue::new("service.version", env!("CARGO_PKG_VERSION")))
        .build();

    Ok(SdkTracerProvider::builder()
        .with_resource(resource)
        .with_batch_exporter(exporter)
        .build())
}

/// Convenience helper for verifying OTLP private CA loading with a single optional path.
pub fn build_otlp_tracer_provider_with_ca_path(
    endpoint: &str,
    extra_ca_path: Option<&Path>,
) -> Result<SdkTracerProvider, String> {
    let paths: Vec<PathBuf> = extra_ca_path.map(Path::to_path_buf).into_iter().collect();
    build_otlp_tracer_provider(endpoint, &paths, &[])
}

#[derive(Debug, Clone)]
struct HistogramState<const N: usize> {
    bucket_counts: [u64; N],
    count: u64,
    sum: f64,
}

impl<const N: usize> Default for HistogramState<N> {
    fn default() -> Self {
        Self {
            bucket_counts: [0; N],
            count: 0,
            sum: 0.0,
        }
    }
}

impl<const N: usize> HistogramState<N> {
    fn observe(&mut self, bounds: &[f64; N], seconds: f64) {
        let value = if seconds.is_finite() && seconds >= 0.0 {
            seconds
        } else {
            0.0
        };
        for (idx, bound) in bounds.iter().enumerate() {
            if value <= *bound {
                self.bucket_counts[idx] = self.bucket_counts[idx].saturating_add(1);
            }
        }
        self.count = self.count.saturating_add(1);
        self.sum += value;
    }
}

#[derive(Debug, Default)]
struct MetricsStore {
    http_requests: BTreeMap<(String, String, u16), u64>,
    http_durations: BTreeMap<(String, String), HistogramState<11>>,
    scans_ingested: BTreeMap<(String, String), u64>,
    outbound_errors: BTreeMap<String, u64>,
    scan_jobs: BTreeMap<(String, String), u64>,
    scan_job_durations: BTreeMap<String, HistogramState<9>>,
    osv_db_last_sync_unix: u64,
}

/// Thread-safe Prometheus metrics registry rendered in text exposition format (`0.0.4`).
#[derive(Debug, Default)]
pub struct MetricsRegistry {
    store: RwLock<MetricsStore>,
}

impl MetricsRegistry {
    /// Creates a fresh empty [`MetricsRegistry`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Records an HTTP request count and duration observation.
    pub fn record_http_request(&self, method: &str, path: &str, status: u16, duration_secs: f64) {
        let Ok(mut store) = self.store.write() else {
            return;
        };
        let req_key = (method.to_string(), path.to_string(), status);
        let entry = store.http_requests.entry(req_key).or_insert(0);
        *entry = entry.saturating_add(1);

        let dur_key = (method.to_string(), path.to_string());
        store
            .http_durations
            .entry(dur_key)
            .or_default()
            .observe(&HTTP_DURATION_BUCKETS, duration_secs);
    }

    /// Increments `ephor_scans_ingested_total{format,status}`.
    pub fn record_scan_ingested(&self, format: &str, status: &str) {
        let Ok(mut store) = self.store.write() else {
            return;
        };
        let key = (format.to_string(), status.to_string());
        let entry = store.scans_ingested.entry(key).or_insert(0);
        *entry = entry.saturating_add(1);
    }

    /// Increments `ephor_outbound_errors_total{target}`.
    pub fn record_outbound_error(&self, target: &str) {
        let Ok(mut store) = self.store.write() else {
            return;
        };
        let entry = store.outbound_errors.entry(target.to_string()).or_insert(0);
        *entry = entry.saturating_add(1);
    }

    /// Records a server-side `ScanJob` outcome (`trigger`, `status`) and execution duration.
    pub fn record_scan_job_finished(&self, trigger: &str, status: &str, duration_secs: f64) {
        let Ok(mut store) = self.store.write() else {
            return;
        };
        let key = (trigger.to_string(), status.to_string());
        let entry = store.scan_jobs.entry(key).or_insert(0);
        *entry = entry.saturating_add(1);

        store
            .scan_job_durations
            .entry(status.to_string())
            .or_default()
            .observe(&SCAN_JOB_DURATION_BUCKETS, duration_secs);
    }

    /// Sets `ephor_scanner_osv_db_last_sync_timestamp_seconds`.
    pub fn set_scanner_osv_db_last_sync_timestamp(&self, unix_secs: u64) {
        let Ok(mut store) = self.store.write() else {
            return;
        };
        store.osv_db_last_sync_unix = unix_secs;
    }

    /// Renders all recorded counters, histograms, and live PostgreSQL pool/queue gauges in
    /// Prometheus text exposition format (`0.0.4`).
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn render_text(
        &self,
        pool_connections: u32,
        pool_idle: usize,
        jobs_pending: i64,
        jobs_dead_letter: i64,
        jobs_oldest_pending_seconds: f64,
    ) -> String {
        self.render_text_with_scan_jobs(
            pool_connections,
            pool_idle,
            jobs_pending,
            jobs_dead_letter,
            jobs_oldest_pending_seconds,
            0,
            0,
        )
    }

    /// Renders all metrics including live `scan_jobs` queued/running gauges.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn render_text_with_scan_jobs(
        &self,
        pool_connections: u32,
        pool_idle: usize,
        jobs_pending: i64,
        jobs_dead_letter: i64,
        jobs_oldest_pending_seconds: f64,
        scan_jobs_queued: i64,
        scan_jobs_running: i64,
    ) -> String {
        let mut out = String::with_capacity(2048);

        if let Ok(store) = self.store.read() {
            out.push_str(
                "# HELP ephor_http_requests_total Total HTTP requests handled by ephor-server.\n",
            );
            out.push_str("# TYPE ephor_http_requests_total counter\n");
            for ((method, path, status), count) in &store.http_requests {
                let _ = writeln!(
                    out,
                    "ephor_http_requests_total{{method=\"{}\",path=\"{}\",status=\"{status}\"}} {count}",
                    escape_label_value(method),
                    escape_label_value(path),
                );
            }

            out.push_str(
                "# HELP ephor_http_request_duration_seconds HTTP request latency in seconds.\n",
            );
            out.push_str("# TYPE ephor_http_request_duration_seconds histogram\n");
            for ((method, path), hist) in &store.http_durations {
                let m = escape_label_value(method);
                let p = escape_label_value(path);
                for (idx, bound) in HTTP_DURATION_BUCKETS.iter().enumerate() {
                    let count = hist.bucket_counts[idx];
                    let _ = writeln!(
                        out,
                        "ephor_http_request_duration_seconds_bucket{{method=\"{m}\",path=\"{p}\",le=\"{bound}\"}} {count}",
                    );
                }
                let _ = writeln!(
                    out,
                    "ephor_http_request_duration_seconds_bucket{{method=\"{m}\",path=\"{p}\",le=\"+Inf\"}} {}",
                    hist.count,
                );
                let _ = writeln!(
                    out,
                    "ephor_http_request_duration_seconds_sum{{method=\"{m}\",path=\"{p}\"}} {:.6}",
                    hist.sum,
                );
                let _ = writeln!(
                    out,
                    "ephor_http_request_duration_seconds_count{{method=\"{m}\",path=\"{p}\"}} {}",
                    hist.count,
                );
            }

            out.push_str("# HELP ephor_scans_ingested_total Total scan ingestion events by format and status.\n");
            out.push_str("# TYPE ephor_scans_ingested_total counter\n");
            for ((format, status), count) in &store.scans_ingested {
                let _ = writeln!(
                    out,
                    "ephor_scans_ingested_total{{format=\"{}\",status=\"{}\"}} {count}",
                    escape_label_value(format),
                    escape_label_value(status),
                );
            }

            out.push_str("# HELP ephor_outbound_errors_total Total outbound SCM and webhook delivery errors.\n");
            out.push_str("# TYPE ephor_outbound_errors_total counter\n");
            for (target, count) in &store.outbound_errors {
                let _ = writeln!(
                    out,
                    "ephor_outbound_errors_total{{target=\"{}\"}} {count}",
                    escape_label_value(target),
                );
            }

            out.push_str("# HELP ephor_scan_jobs_total Total server-side ScanJob outcomes by trigger and status.\n");
            out.push_str("# TYPE ephor_scan_jobs_total counter\n");
            for ((trigger, status), count) in &store.scan_jobs {
                let _ = writeln!(
                    out,
                    "ephor_scan_jobs_total{{trigger=\"{}\",status=\"{}\"}} {count}",
                    escape_label_value(trigger),
                    escape_label_value(status),
                );
            }

            out.push_str("# HELP ephor_scan_job_duration_seconds Server-side ScanJob execution duration in seconds.\n");
            out.push_str("# TYPE ephor_scan_job_duration_seconds histogram\n");
            for (status, hist) in &store.scan_job_durations {
                let s = escape_label_value(status);
                for (idx, bound) in SCAN_JOB_DURATION_BUCKETS.iter().enumerate() {
                    let count = hist.bucket_counts[idx];
                    let _ = writeln!(
                        out,
                        "ephor_scan_job_duration_seconds_bucket{{status=\"{s}\",le=\"{bound}\"}} {count}",
                    );
                }
                let _ = writeln!(
                    out,
                    "ephor_scan_job_duration_seconds_bucket{{status=\"{s}\",le=\"+Inf\"}} {}",
                    hist.count,
                );
                let _ = writeln!(
                    out,
                    "ephor_scan_job_duration_seconds_sum{{status=\"{s}\"}} {:.6}",
                    hist.sum,
                );
                let _ = writeln!(
                    out,
                    "ephor_scan_job_duration_seconds_count{{status=\"{s}\"}} {}",
                    hist.count,
                );
            }

            out.push_str("# HELP ephor_scanner_osv_db_last_sync_timestamp_seconds Unix timestamp of latest local offline OSV database update.\n");
            out.push_str("# TYPE ephor_scanner_osv_db_last_sync_timestamp_seconds gauge\n");
            let _ = writeln!(
                out,
                "ephor_scanner_osv_db_last_sync_timestamp_seconds {}",
                store.osv_db_last_sync_unix
            );
        }

        out.push_str(
            "# HELP ephor_scan_jobs_queued Current number of queued server-side ScanJobs.\n",
        );
        out.push_str("# TYPE ephor_scan_jobs_queued gauge\n");
        let _ = writeln!(out, "ephor_scan_jobs_queued {}", scan_jobs_queued.max(0));

        out.push_str(
            "# HELP ephor_scan_jobs_running Current number of running server-side ScanJobs.\n",
        );
        out.push_str("# TYPE ephor_scan_jobs_running gauge\n");
        let _ = writeln!(out, "ephor_scan_jobs_running {}", scan_jobs_running.max(0));

        out.push_str(
            "# HELP ephor_db_pool_connections Current total connections in the PostgreSQL pool.\n",
        );
        out.push_str("# TYPE ephor_db_pool_connections gauge\n");
        let _ = writeln!(out, "ephor_db_pool_connections {pool_connections}");

        out.push_str(
            "# HELP ephor_db_pool_idle Current idle connections in the PostgreSQL pool.\n",
        );
        out.push_str("# TYPE ephor_db_pool_idle gauge\n");
        let _ = writeln!(out, "ephor_db_pool_idle {pool_idle}");

        out.push_str(
            "# HELP ephor_jobs_pending Current number of pending jobs in the PostgreSQL SKIP LOCKED queue.\n",
        );
        out.push_str("# TYPE ephor_jobs_pending gauge\n");
        let _ = writeln!(out, "ephor_jobs_pending {}", jobs_pending.max(0));

        out.push_str(
            "# HELP ephor_jobs_dead_letter Current number of dead-letter jobs in the PostgreSQL queue.\n",
        );
        out.push_str("# TYPE ephor_jobs_dead_letter gauge\n");
        let _ = writeln!(out, "ephor_jobs_dead_letter {}", jobs_dead_letter.max(0));

        out.push_str(
            "# HELP ephor_jobs_oldest_pending_seconds Age in seconds of the oldest ready pending job.\n",
        );
        out.push_str("# TYPE ephor_jobs_oldest_pending_seconds gauge\n");
        let clamped_age =
            if jobs_oldest_pending_seconds.is_finite() && jobs_oldest_pending_seconds >= 0.0 {
                jobs_oldest_pending_seconds
            } else {
                0.0
            };
        let _ = writeln!(out, "ephor_jobs_oldest_pending_seconds {clamped_age:.3}");

        out
    }
}

fn escape_label_value(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            other => escaped.push(other),
        }
    }
    escaped
}

fn render_integration_health_metrics(
    metrics: &[crate::integration_health::IntegrationHealthMetrics],
) -> String {
    let mut out = String::new();
    out.push_str("# HELP ephor_integration_up Whether every configured connection for a provider is healthy or has at most one consecutive failure.\n");
    out.push_str("# TYPE ephor_integration_up gauge\n");
    for metric in metrics {
        let _ = writeln!(
            out,
            "ephor_integration_up{{provider=\"{}\"}} {}",
            escape_label_value(&metric.provider),
            u8::from(metric.up),
        );
    }

    out.push_str("# HELP ephor_integration_last_success_timestamp_seconds Oldest latest successful check or delivery across provider connections; 0 means at least one has no success.\n");
    out.push_str("# TYPE ephor_integration_last_success_timestamp_seconds gauge\n");
    for metric in metrics {
        let _ = writeln!(
            out,
            "ephor_integration_last_success_timestamp_seconds{{provider=\"{}\"}} {}",
            escape_label_value(&metric.provider),
            metric.last_success_timestamp_seconds,
        );
    }

    out.push_str("# HELP ephor_integration_connections Number of configured connections by provider and health status.\n");
    out.push_str("# TYPE ephor_integration_connections gauge\n");
    for metric in metrics {
        for (status, count) in &metric.status_counts {
            let _ = writeln!(
                out,
                "ephor_integration_connections{{provider=\"{}\",status=\"{}\"}} {count}",
                escape_label_value(&metric.provider),
                escape_label_value(status),
            );
        }
    }
    out
}

#[derive(Debug, Clone)]
struct MetricsRouterState {
    pool: PgPool,
    registry: Arc<MetricsRegistry>,
}

/// Builds the dedicated internal Prometheus router exposing ONLY `GET /metrics`.
///
/// This router is intentionally isolated from the public Ingress HTTP router so `/metrics`
/// is never reachable on the public application port.
pub fn build_metrics_router(pool: PgPool, registry: Arc<MetricsRegistry>) -> Router {
    let state = MetricsRouterState { pool, registry };
    Router::new()
        .route("/metrics", get(metrics_handler))
        .with_state(state)
}

#[derive(Debug, sqlx::FromRow)]
struct QueueDepthSnapshot {
    pending: i64,
    dead_letter: i64,
    oldest_pending_seconds: f64,
}

#[derive(Debug, sqlx::FromRow)]
struct ScanJobsDepthSnapshot {
    queued: i64,
    running: i64,
}

async fn query_scan_jobs_depth(pool: &PgPool) -> ScanJobsDepthSnapshot {
    let row: Result<ScanJobsDepthSnapshot, sqlx::Error> = sqlx::query_as(
        "SELECT
             COUNT(*) FILTER (WHERE status = 'queued')::bigint AS queued,
             COUNT(*) FILTER (WHERE status = 'running')::bigint AS running
         FROM scan_jobs",
    )
    .fetch_one(pool)
    .await;
    row.unwrap_or(ScanJobsDepthSnapshot {
        queued: 0,
        running: 0,
    })
}

async fn query_queue_depth(pool: &PgPool) -> QueueDepthSnapshot {
    let row: Result<QueueDepthSnapshot, sqlx::Error> = sqlx::query_as(
        "SELECT
             COUNT(*) FILTER (WHERE status = 'pending')::bigint AS pending,
             COUNT(*) FILTER (WHERE status = 'dead_letter')::bigint AS dead_letter,
             COALESCE(
                 EXTRACT(
                     EPOCH FROM (
                         now() - MIN(run_at) FILTER (WHERE status = 'pending' AND run_at <= now())
                     )
                 ),
                 0
             )::double precision AS oldest_pending_seconds
         FROM jobs",
    )
    .fetch_one(pool)
    .await;

    match row {
        Ok(snapshot) => snapshot,
        Err(err) => {
            tracing::warn!(
                error = %err,
                "failed to query PostgreSQL job queue depth metrics"
            );
            QueueDepthSnapshot {
                pending: 0,
                dead_letter: 0,
                oldest_pending_seconds: 0.0,
            }
        }
    }
}

async fn metrics_handler(State(state): State<MetricsRouterState>) -> Response {
    let pool_connections = state.pool.size();
    let pool_idle = state.pool.num_idle();
    let queue = query_queue_depth(&state.pool).await;
    let scan_jobs = query_scan_jobs_depth(&state.pool).await;
    let integration_health =
        match crate::integration_health::load_integration_health_metrics(&state.pool).await {
            Ok(metrics) => metrics,
            Err(err) => {
                tracing::error!(error = %err, "failed to collect integration health metrics");
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(
                        CONTENT_TYPE,
                        HeaderValue::from_static("text/plain; charset=utf-8"),
                    )],
                    "integration health metrics unavailable",
                )
                    .into_response();
            }
        };

    let mut body = state.registry.render_text_with_scan_jobs(
        pool_connections,
        pool_idle,
        queue.pending,
        queue.dead_letter,
        queue.oldest_pending_seconds,
        scan_jobs.queued,
        scan_jobs.running,
    );
    body.push_str(&render_integration_health_metrics(&integration_health));

    (
        StatusCode::OK,
        [(
            CONTENT_TYPE,
            HeaderValue::from_static(PROMETHEUS_CONTENT_TYPE),
        )],
        body,
    )
        .into_response()
}

/// Serves the dedicated internal Prometheus `/metrics` listener until `shutdown` is cancelled.
pub async fn serve_metrics_on_listener(
    listener: TcpListener,
    pool: PgPool,
    registry: Arc<MetricsRegistry>,
    shutdown: CancellationToken,
) -> ServerResult<()> {
    let router = build_metrics_router(pool, registry);
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            shutdown.cancelled().await;
            tracing::info!("internal Prometheus metrics listener stopping cleanly");
        })
        .await?;
    Ok(())
}

/// Secret-safe HTTP observability middleware:
/// - Propagates or generates `X-Request-Id` on every request/response.
/// - Extracts W3C `traceparent` trace ID (falling back to `request_id`).
/// - Emits structured JSON request logs containing ONLY `request_id`, `trace_id`, `method`,
///   matched route template (never query strings), `status`, and `latency_ms` — NEVER logging
///   headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-CSRF-Token`, webhook secrets) or bodies.
/// - Records Prometheus HTTP request count and duration histogram metrics.
pub async fn request_observability_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let request_id = extract_or_generate_request_id(req.headers());
    let trace_id =
        extract_traceparent_trace_id(req.headers()).unwrap_or_else(|| request_id.clone());
    let method = req.method().as_str().to_string();
    let route_label = req
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| "unmatched".to_string(), |m| m.as_str().to_string());

    let started = Instant::now();
    let span = tracing::info_span!(
        "http_request",
        request_id = %request_id,
        trace_id = %trace_id,
        method = %method,
        path = %route_label,
    );

    let mut response = next.run(req).instrument(span).await;
    let elapsed = started.elapsed();
    let status = response.status().as_u16();
    let latency_ms = (elapsed.as_secs_f64() * 1_000_000.0).round() / 1_000.0;

    state
        .metrics
        .record_http_request(&method, &route_label, status, elapsed.as_secs_f64());

    tracing::info!(
        request_id = %request_id,
        trace_id = %trace_id,
        method = %method,
        path = %route_label,
        status,
        latency_ms,
        "http request completed"
    );

    if let Ok(header_val) = HeaderValue::from_str(&request_id) {
        response
            .headers_mut()
            .insert(HeaderName::from_static(REQUEST_ID_HEADER), header_val);
    }

    response
}

fn extract_or_generate_request_id(headers: &axum::http::HeaderMap) -> String {
    if let Some(raw) = headers.get(REQUEST_ID_HEADER).and_then(|v| v.to_str().ok()) {
        let trimmed = raw.trim();
        if !trimmed.is_empty()
            && trimmed.len() <= MAX_REQUEST_ID_LEN
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        {
            return trimmed.to_string();
        }
    }
    Uuid::new_v4().to_string()
}

/// Extracts the 32-hex-char W3C `trace-id` from a valid `traceparent` header
/// (`00-<32-hex-trace-id>-<16-hex-parent-id>-<2-hex-flags>`).
fn extract_traceparent_trace_id(headers: &axum::http::HeaderMap) -> Option<String> {
    let raw = headers.get("traceparent")?.to_str().ok()?.trim();
    let mut parts = raw.split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let parent_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let valid = version.len() == 2
        && version.bytes().all(|b| b.is_ascii_hexdigit())
        && trace_id.len() == 32
        && trace_id.bytes().all(|b| b.is_ascii_hexdigit())
        && !trace_id.bytes().all(|b| b == b'0')
        && parent_id.len() == 16
        && parent_id.bytes().all(|b| b.is_ascii_hexdigit())
        && flags.len() == 2
        && flags.bytes().all(|b| b.is_ascii_hexdigit());
    if valid {
        Some(trace_id.to_ascii_lowercase())
    } else {
        None
    }
}
