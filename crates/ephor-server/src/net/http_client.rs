//! SSRF-hardened, air-gapped `rustls` outbound HTTP client.

use std::error::Error as StdError;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use thiserror::Error;
use url::Url;

use crate::net::ssrf::{DnsLookup, SsrfError, SsrfPinnedResolver, SsrfPolicy, SystemDnsLookup};

/// Default TCP connect timeout for outbound HTTP requests.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default total request timeout for outbound HTTP requests.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Errors returned by [`OutboundHttpClient`].
#[derive(Debug, Error)]
pub enum OutboundHttpError {
    /// Target URL, redirect hop, or resolved IP violated [`SsrfPolicy`].
    #[error(transparent)]
    Ssrf(#[from] SsrfError),

    /// Invalid TLS CA bundle, proxy URL, or HTTP client configuration.
    #[error("outbound HTTP client configuration error: {0}")]
    Config(String),

    /// Transport, TLS handshake, timeout, or HTTP protocol failure.
    #[error("outbound HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
}

/// Redirect handling mode for [`OutboundHttpClient`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RedirectMode {
    /// Do not follow HTTP `3xx` redirects (default; required for webhooks and JWKS fetches).
    #[default]
    None,
    /// Follow up to `max_hops` redirects, re-validating every target URL and resolved IP against [`SsrfPolicy`].
    ValidatedHops(usize),
}

/// Explicit HTTP/HTTPS proxy settings (`HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ProxyConfig {
    /// Proxy URL for `https://` requests (e.g. `http://proxy.corp.local:3128`).
    pub https_proxy: Option<String>,
    /// Proxy URL for `http://` requests (e.g. `http://proxy.corp.local:3128`).
    pub http_proxy: Option<String>,
    /// Comma-separated `NO_PROXY` bypass list (e.g. `gitlab.corp.local,.internal,10.0.0.0/8`).
    pub no_proxy: Option<String>,
}

impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyConfig")
            .field(
                "https_proxy",
                &self.https_proxy.as_deref().map(redact_proxy_url),
            )
            .field(
                "http_proxy",
                &self.http_proxy.as_deref().map(redact_proxy_url),
            )
            .field("no_proxy", &self.no_proxy)
            .finish()
    }
}

/// Proxy resolution mode for [`OutboundHttpClient`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ProxyMode {
    /// Respect standard `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, and `NO_PROXY` environment variables.
    #[default]
    Env,
    /// Use explicit proxy settings (safe for per-integration configs and parallel tests).
    Explicit(ProxyConfig),
    /// Disable all proxying regardless of environment variables.
    Disabled,
}

/// Configuration for constructing an [`OutboundHttpClient`].
#[derive(Debug, Clone)]
pub struct OutboundHttpConfig {
    /// SSRF guard policy applied to every target URL, redirect hop, and DNS resolution.
    pub ssrf_policy: SsrfPolicy,
    /// Additional private PEM CA certificate bundles injected into `rustls`.
    pub extra_ca_certs_pem: Vec<Vec<u8>>,
    /// Optional path to a PEM CA bundle file on disk (e.g. mounted Kubernetes `ConfigMap`).
    pub extra_ca_certs_path: Option<PathBuf>,
    /// Proxy routing mode (`Env`, `Explicit`, or `Disabled`).
    pub proxy: ProxyMode,
    /// Redirect policy (`None` by default).
    pub redirect_mode: RedirectMode,
    /// TCP connect timeout.
    pub connect_timeout: Duration,
    /// Total end-to-end request timeout.
    pub request_timeout: Duration,
    /// HTTP `User-Agent` header value.
    pub user_agent: String,
}

impl Default for OutboundHttpConfig {
    fn default() -> Self {
        Self {
            ssrf_policy: SsrfPolicy::new(),
            extra_ca_certs_pem: Vec::new(),
            extra_ca_certs_path: None,
            proxy: ProxyMode::Env,
            redirect_mode: RedirectMode::None,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            user_agent: format!("ephor-server/{}", env!("CARGO_PKG_VERSION")),
        }
    }
}

impl OutboundHttpConfig {
    /// Creates a new configuration using the given [`SsrfPolicy`] and secure defaults.
    pub fn with_ssrf_policy(ssrf_policy: SsrfPolicy) -> Self {
        Self {
            ssrf_policy,
            ..Self::default()
        }
    }

    /// Appends an in-memory PEM CA bundle to be trusted by `rustls`.
    #[must_use]
    pub fn with_extra_ca_cert_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.extra_ca_certs_pem.push(pem.into());
        self
    }

    /// Sets a filesystem path to a PEM CA bundle to be trusted by `rustls`.
    #[must_use]
    pub fn with_extra_ca_certs_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.extra_ca_certs_path = Some(path.into());
        self
    }

    /// Configures proxy behavior.
    #[must_use]
    pub fn with_proxy(mut self, proxy: ProxyMode) -> Self {
        self.proxy = proxy;
        self
    }

    /// Configures redirect handling.
    #[must_use]
    pub fn with_redirect_mode(mut self, redirect_mode: RedirectMode) -> Self {
        self.redirect_mode = redirect_mode;
        self
    }

    /// Sets connect and total request timeouts.
    #[must_use]
    pub fn with_timeouts(mut self, connect_timeout: Duration, request_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self.request_timeout = request_timeout;
        self
    }
}

/// Reusable SSRF-hardened, air-gapped `rustls` outbound HTTP client.
#[derive(Debug, Clone)]
pub struct OutboundHttpClient {
    policy: Arc<SsrfPolicy>,
    client: reqwest::Client,
}

impl OutboundHttpClient {
    /// Builds an [`OutboundHttpClient`] using the system DNS resolver wrapped by [`SsrfPinnedResolver`].
    pub fn new(config: OutboundHttpConfig) -> Result<Self, OutboundHttpError> {
        Self::with_dns_lookup(config, Arc::new(SystemDnsLookup))
    }

    /// Builds an [`OutboundHttpClient`] with a custom [`DnsLookup`] implementation wrapped by [`SsrfPinnedResolver`].
    pub fn with_dns_lookup(
        config: OutboundHttpConfig,
        lookup: Arc<dyn DnsLookup>,
    ) -> Result<Self, OutboundHttpError> {
        ensure_rustls_crypto_provider();

        let extra_certs = load_extra_ca_certificates(
            &config.extra_ca_certs_pem,
            config.extra_ca_certs_path.as_deref(),
        )?;

        let policy = Arc::new(config.ssrf_policy);
        let mut builder = reqwest::Client::builder()
            .tls_backend_rustls()
            .tls_version_min(reqwest::tls::Version::TLS_1_2)
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout)
            .user_agent(&config.user_agent);

        if !extra_certs.is_empty() {
            builder = builder.tls_certs_merge(extra_certs);
        }

        let proxy_hosts = match &config.proxy {
            ProxyMode::Env => collect_env_proxy_hosts(),
            ProxyMode::Disabled => {
                builder = builder.no_proxy();
                Vec::new()
            }
            ProxyMode::Explicit(proxy_cfg) => {
                let (updated_builder, hosts) = apply_explicit_proxy(builder, proxy_cfg)?;
                builder = updated_builder;
                hosts
            }
        };

        let redirect_policy = match config.redirect_mode {
            RedirectMode::None => reqwest::redirect::Policy::none(),
            RedirectMode::ValidatedHops(max_hops) => {
                let ssrf_for_redirect = Arc::clone(&policy);
                reqwest::redirect::Policy::custom(move |attempt| {
                    if attempt.previous().len() >= max_hops {
                        return attempt.error(SsrfError::InvalidUrl(format!(
                            "exceeded maximum of {max_hops} HTTP redirects"
                        )));
                    }
                    if let Err(err) = ssrf_for_redirect.validate_url(attempt.url()) {
                        return attempt.error(err);
                    }
                    attempt.follow()
                })
            }
        };

        let pinned_resolver =
            SsrfPinnedResolver::new(Arc::clone(&policy), lookup).with_proxy_hosts(proxy_hosts);

        let client = builder
            .redirect(redirect_policy)
            .dns_resolver(Arc::new(pinned_resolver))
            .build()
            .map_err(|err| {
                OutboundHttpError::Config(format!("failed to build rustls HTTP client: {err}"))
            })?;

        Ok(Self { policy, client })
    }

    /// Returns the active [`SsrfPolicy`].
    pub fn policy(&self) -> &SsrfPolicy {
        &self.policy
    }

    /// Parses and validates a raw target URL against this client's [`SsrfPolicy`].
    pub fn validate_url(&self, raw_url: &str) -> Result<Url, OutboundHttpError> {
        Ok(self.policy.parse_and_validate_url(raw_url)?)
    }

    /// Creates a pre-validated [`reqwest::RequestBuilder`] for `(method, raw_url)`.
    pub fn request(
        &self,
        method: reqwest::Method,
        raw_url: &str,
    ) -> Result<reqwest::RequestBuilder, OutboundHttpError> {
        let url = self.validate_url(raw_url)?;
        Ok(self.client.request(method, url))
    }

    /// Validates and executes a [`reqwest::Request`] through the pinned `rustls` client.
    pub async fn send(
        &self,
        request: reqwest::Request,
    ) -> Result<reqwest::Response, OutboundHttpError> {
        self.policy.validate_url(request.url())?;
        self.client.execute(request).await.map_err(|err| {
            if let Some(ssrf) = extract_ssrf_error(&err) {
                OutboundHttpError::Ssrf(ssrf)
            } else {
                OutboundHttpError::Http(err)
            }
        })
    }

    /// Builds and executes a [`reqwest::RequestBuilder`] through [`Self::send`].
    pub async fn execute(
        &self,
        builder: reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, OutboundHttpError> {
        let request = builder.build()?;
        self.send(request).await
    }

    /// Sends an SSRF-validated `GET` request.
    pub async fn get(&self, raw_url: &str) -> Result<reqwest::Response, OutboundHttpError> {
        let builder = self.request(reqwest::Method::GET, raw_url)?;
        self.execute(builder).await
    }

    /// Sends an SSRF-validated `POST` request with a JSON body.
    pub async fn post_json<T: Serialize + ?Sized>(
        &self,
        raw_url: &str,
        body: &T,
    ) -> Result<reqwest::Response, OutboundHttpError> {
        let builder = self.request(reqwest::Method::POST, raw_url)?.json(body);
        self.execute(builder).await
    }
}

/// Ensures the `ring` `rustls` crypto provider (ADR 0006) is installed once per process.
pub fn ensure_rustls_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        // ADR 0006 standardizes on the ring provider (shared with sqlx) to avoid
        // OpenSSL and aws-lc-rs CMake/NASM build dependencies across platforms.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
}

pub(crate) fn load_extra_ca_certificates(
    pem_bundles: &[Vec<u8>],
    pem_path: Option<&std::path::Path>,
) -> Result<Vec<reqwest::Certificate>, OutboundHttpError> {
    let mut certs = Vec::new();

    for (idx, pem) in pem_bundles.iter().enumerate() {
        let parsed = parse_pem_bundle(pem, &format!("in-memory PEM bundle #{idx}"))?;
        certs.extend(parsed);
    }

    if let Some(path) = pem_path {
        let bytes = std::fs::read(path).map_err(|err| {
            OutboundHttpError::Config(format!(
                "failed to read extra CA bundle '{}': {err}",
                path.display()
            ))
        })?;
        let parsed = parse_pem_bundle(&bytes, &format!("file '{}'", path.display()))?;
        certs.extend(parsed);
    }

    Ok(certs)
}

fn parse_pem_bundle(
    pem: &[u8],
    source_label: &str,
) -> Result<Vec<reqwest::Certificate>, OutboundHttpError> {
    let parsed = reqwest::Certificate::from_pem_bundle(pem).map_err(|err| {
        OutboundHttpError::Config(format!("invalid PEM CA bundle in {source_label}: {err}"))
    })?;
    if parsed.is_empty() {
        return Err(OutboundHttpError::Config(format!(
            "extra CA bundle in {source_label} contained no valid PEM certificates"
        )));
    }
    Ok(parsed)
}

fn apply_explicit_proxy(
    mut builder: reqwest::ClientBuilder,
    cfg: &ProxyConfig,
) -> Result<(reqwest::ClientBuilder, Vec<String>), OutboundHttpError> {
    let tls_proxy_url = cfg
        .https_proxy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let plain_proxy_url = cfg
        .http_proxy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if tls_proxy_url.is_none() && plain_proxy_url.is_none() {
        return Ok((builder.no_proxy(), Vec::new()));
    }

    let no_proxy = cfg
        .no_proxy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(reqwest::NoProxy::from_string);

    let mut proxy_hosts = Vec::new();

    if let Some(raw) = tls_proxy_url {
        let parsed = parse_proxy_url(raw, "https_proxy")?;
        if let Some(host) = parsed.host_str() {
            proxy_hosts.push(host.to_string());
        }
        let proxy = reqwest::Proxy::https(parsed)
            .map_err(|err| OutboundHttpError::Config(format!("invalid https_proxy: {err}")))?
            .no_proxy(no_proxy.clone());
        builder = builder.proxy(proxy);
    }

    if let Some(raw) = plain_proxy_url {
        let parsed = parse_proxy_url(raw, "http_proxy")?;
        if let Some(host) = parsed.host_str() {
            proxy_hosts.push(host.to_string());
        }
        let proxy = reqwest::Proxy::http(parsed)
            .map_err(|err| OutboundHttpError::Config(format!("invalid http_proxy: {err}")))?
            .no_proxy(no_proxy);
        builder = builder.proxy(proxy);
    }

    Ok((builder, proxy_hosts))
}

fn parse_proxy_url(raw: &str, field: &str) -> Result<Url, OutboundHttpError> {
    let url = Url::parse(raw)
        .map_err(|err| OutboundHttpError::Config(format!("invalid {field} URL: {err}")))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(OutboundHttpError::Config(format!(
            "unsupported {field} scheme '{}'; expected http or https",
            url.scheme()
        )));
    }
    Ok(url)
}

fn collect_env_proxy_hosts() -> Vec<String> {
    const PROXY_ENV_VARS: [&str; 6] = [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ];
    let mut hosts = Vec::new();
    for var in PROXY_ENV_VARS {
        if let Ok(raw) = std::env::var(var) {
            if let Ok(url) = Url::parse(raw.trim()) {
                if let Some(host) = url.host_str() {
                    hosts.push(host.to_string());
                }
            }
        }
    }
    hosts
}

fn redact_proxy_url(raw: &str) -> String {
    let Ok(mut url) = Url::parse(raw.trim()) else {
        return "[INVALID_PROXY_URL]".to_string();
    };
    if !url.username().is_empty() || url.password().is_some() {
        let _ = url.set_username("REDACTED");
        let _ = url.set_password(Some("REDACTED"));
    }
    url.to_string()
}

fn extract_ssrf_error(err: &reqwest::Error) -> Option<SsrfError> {
    let mut current: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(source) = current {
        if let Some(ssrf) = source.downcast_ref::<SsrfError>() {
            return Some(ssrf.clone());
        }
        current = source.source();
    }
    None
}
