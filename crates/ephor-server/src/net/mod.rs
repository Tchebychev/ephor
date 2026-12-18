//! SSRF-hardened, air-gapped outbound HTTP client and network policy.

pub mod http_client;
pub mod ssrf;

pub use http_client::{
    ensure_rustls_crypto_provider, OutboundHttpClient, OutboundHttpConfig, OutboundHttpError,
    ProxyConfig, ProxyMode, RedirectMode, DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT,
};
pub use ssrf::{
    AllowedHost, DnsLookup, SsrfError, SsrfPinnedResolver, SsrfPolicy, SystemDnsLookup,
};
