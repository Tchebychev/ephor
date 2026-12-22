//! SSRF policy enforcement, IP classification, URL validation, and single-resolution DNS pinning.

use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;

use ipnet::IpNet;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use thiserror::Error;
use url::{Host, Url};

use crate::error::{ServerError, ServerResult};

/// Errors produced when a URL or resolved IP violates [`SsrfPolicy`].
#[derive(Debug, Clone, Error)]
pub enum SsrfError {
    /// URL syntax, scheme, userinfo, or structure is disallowed.
    #[error("disallowed outbound URL: {0}")]
    InvalidUrl(String),

    /// Target IP falls within an unconditionally blocked range (e.g. cloud IMDS, loopback, link-local).
    #[error("outbound target IP {ip} is unconditionally blocked: {reason}")]
    UnconditionallyBlockedIp {
        /// Rejected IP address.
        ip: IpAddr,
        /// Security reason for the unconditional block.
        reason: &'static str,
    },

    /// Target hostname is unconditionally blocked (e.g. `localhost`, `metadata.google.internal`).
    #[error("outbound target host '{host}' is unconditionally blocked: {reason}")]
    UnconditionallyBlockedHost {
        /// Rejected hostname.
        host: String,
        /// Security reason for the unconditional block.
        reason: &'static str,
    },

    /// Target IP falls within a private/internal range (RFC 1918, CGNAT, ULA) not in the admin allowlist.
    #[error("outbound private IP {ip} is denied by SSRF policy (not in admin allowlist)")]
    PrivateIpDenied {
        /// Rejected private IP address.
        ip: IpAddr,
        /// Optional hostname that resolved to this IP.
        host: Option<String>,
    },

    /// Hostname matched a port-restricted admin allowlist entry on a disallowed port.
    #[error("outbound target '{host}:{port}' is not permitted by port-scoped host allowlist")]
    PortNotAllowed {
        /// Target hostname.
        host: String,
        /// Attempted port.
        port: u16,
    },

    /// DNS lookup failed or returned no usable addresses.
    #[error("DNS resolution failed for '{host}': {message}")]
    DnsResolutionFailed {
        /// Hostname that failed resolution.
        host: String,
        /// Underlying error description.
        message: String,
    },
}

/// Exact hostname allowlist entry (no wildcards) with an optional port restriction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedHost {
    /// Normalized lowercase hostname (or canonical IP string) without trailing dot.
    pub host: String,
    /// Optional exact port restriction (e.g. `443` or `8443`).
    pub port: Option<u16>,
}

impl AllowedHost {
    /// Parses an exact host or `host:port` specification (rejects wildcards `*`, schemes, paths).
    pub fn parse(spec: &str) -> ServerResult<Self> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(ServerError::Config(
                "allowed host entry must not be empty".to_string(),
            ));
        }
        if trimmed.contains('*') {
            return Err(ServerError::Config(
                "wildcard host allowlist entries ('*') are not permitted".to_string(),
            ));
        }
        if trimmed.contains("://")
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains('@')
            || trimmed.contains('?')
            || trimmed.contains('#')
            || trimmed.chars().any(char::is_whitespace)
        {
            return Err(ServerError::Config(format!(
                "allowed host entry '{trimmed}' must be a bare hostname or host:port without scheme/path"
            )));
        }

        let (raw_host, port) = if let Some(rest) = trimmed.strip_prefix('[') {
            let (ipv6_str, suffix) = rest.split_once(']').ok_or_else(|| {
                ServerError::Config(format!("unclosed IPv6 bracket in allowed host '{trimmed}'"))
            })?;
            let ipv6 = Ipv6Addr::from_str(ipv6_str).map_err(|_| {
                ServerError::Config(format!("invalid IPv6 literal in allowed host '{trimmed}'"))
            })?;
            let port = if suffix.is_empty() {
                None
            } else if let Some(port_str) = suffix.strip_prefix(':') {
                Some(parse_nonzero_port(port_str, trimmed)?)
            } else {
                return Err(ServerError::Config(format!(
                    "unexpected trailing characters in allowed host '{trimmed}'"
                )));
            };
            (ipv6.to_string(), port)
        } else if let Ok(ipv6) = Ipv6Addr::from_str(trimmed) {
            (ipv6.to_string(), None)
        } else if let Some((h, p)) = trimmed.rsplit_once(':') {
            if h.contains(':') {
                return Err(ServerError::Config(format!(
                    "bracket IPv6 literals when specifying a port: '{trimmed}'"
                )));
            }
            (h.to_string(), Some(parse_nonzero_port(p, trimmed)?))
        } else {
            (trimmed.to_string(), None)
        };

        let host = normalize_hostname(&raw_host);
        if host.is_empty() {
            return Err(ServerError::Config(format!(
                "empty hostname in allowed host entry '{trimmed}'"
            )));
        }
        if !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':'))
        {
            return Err(ServerError::Config(format!(
                "invalid characters in allowed host entry '{trimmed}'"
            )));
        }

        Ok(Self { host, port })
    }
}

/// Outbound SSRF policy enforcing unconditional IMDS/loopback blocks and deny-by-default private ranges.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SsrfPolicy {
    allowed_cidrs: Vec<IpNet>,
    allowed_hosts: Vec<AllowedHost>,
    allow_http: bool,
    #[cfg(any(test, feature = "test-support"))]
    allow_loopback_for_tests: bool,
}

impl SsrfPolicy {
    /// Creates a strict default policy: HTTPS-only, unconditional IMDS/loopback blocks, deny-by-default RFC 1918/ULA.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a parsed CIDR block to the admin private-network allowlist.
    ///
    /// Note: Unconditionally blocked ranges (cloud IMDS, loopback, link-local, unspecified,
    /// multicast, broadcast) can NEVER be overridden by any allowlist entry.
    #[must_use]
    pub fn with_allowed_cidr(mut self, cidr: IpNet) -> Self {
        if unconditional_block_reason(normalize_ip(cidr.addr()), false).is_some() {
            tracing::warn!(
                cidr = %cidr,
                "ignoring effective override for unconditionally blocked CIDR in SSRF allowlist"
            );
        }
        self.allowed_cidrs.push(cidr);
        self
    }

    /// Parses and adds a CIDR (`10.20.0.0/16`) or single IP (`10.20.0.5`) to the admin allowlist.
    pub fn allow_cidr(self, cidr: &str) -> ServerResult<Self> {
        let trimmed = cidr.trim();
        let net = IpNet::from_str(trimmed)
            .or_else(|_| IpAddr::from_str(trimmed).map(IpNet::from))
            .map_err(|_| {
                ServerError::Config(format!("invalid CIDR or IP in SSRF allowlist: '{trimmed}'"))
            })?;
        Ok(self.with_allowed_cidr(net))
    }

    /// Parses and adds an exact hostname (`gitlab.corp.local` or `gitlab.corp.local:8443`) to the admin allowlist.
    pub fn allow_host(mut self, spec: &str) -> ServerResult<Self> {
        let entry = AllowedHost::parse(spec)?;
        if unconditionally_blocked_host_reason(&entry.host).is_some() {
            tracing::warn!(
                host = %entry.host,
                "unconditionally blocked host in SSRF allowlist will remain blocked"
            );
        }
        self.allowed_hosts.push(entry);
        Ok(self)
    }

    /// Controls whether plaintext `http://` URLs are permitted (default: `false`, HTTPS-only).
    #[must_use]
    pub fn allow_http(mut self, allow: bool) -> Self {
        self.allow_http = allow;
        self
    }

    /// Test-only hook allowing loopback (`127.0.0.0/8`, `::1`) to be treated as an allowlistable
    /// private range for local mock HTTPS server tests. Never compiled into production binaries.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn allow_loopback_for_tests(mut self) -> Self {
        self.allow_loopback_for_tests = true;
        self
    }

    /// Returns whether plaintext `http://` URLs are allowed by this policy.
    pub fn allows_http(&self) -> bool {
        self.allow_http
    }

    fn loopback_permitted_as_private(&self) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        {
            self.allow_loopback_for_tests
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            false
        }
    }

    /// Parses a raw URL string and validates it against this policy.
    pub fn parse_and_validate_url(&self, raw_url: &str) -> Result<Url, SsrfError> {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return Err(SsrfError::InvalidUrl("URL must not be empty".to_string()));
        }
        if trimmed.contains('\\') {
            return Err(SsrfError::InvalidUrl(
                "URL must not contain backslash characters".to_string(),
            ));
        }
        let url = Url::parse(trimmed)
            .map_err(|err| SsrfError::InvalidUrl(format!("failed to parse URL: {err}")))?;
        self.validate_url(&url)?;
        Ok(url)
    }

    /// Validates an already-parsed [`Url`] against this policy.
    pub fn validate_url(&self, url: &Url) -> Result<(), SsrfError> {
        match url.scheme() {
            "https" => {}
            "http" if self.allow_http => {}
            other => {
                return Err(SsrfError::InvalidUrl(format!(
                    "scheme '{other}' is not permitted by outbound HTTP policy"
                )));
            }
        }

        if !url.username().is_empty() || url.password().is_some() {
            return Err(SsrfError::InvalidUrl(
                "URL userinfo (username/password) is not permitted".to_string(),
            ));
        }

        let port = url.port_or_known_default();
        let host = url
            .host()
            .ok_or_else(|| SsrfError::InvalidUrl("URL is missing a host".to_string()))?;

        match host {
            Host::Ipv4(v4) => {
                self.check_ip(IpAddr::V4(v4), None, port)?;
            }
            Host::Ipv6(v6) => {
                self.check_ip(IpAddr::V6(v6), None, port)?;
            }
            Host::Domain(raw_domain) => {
                let domain = normalize_hostname(raw_domain);
                if domain.is_empty() {
                    return Err(SsrfError::InvalidUrl(
                        "URL host must not be empty".to_string(),
                    ));
                }

                if let Some(reason) = unconditionally_blocked_host_reason(&domain) {
                    return Err(SsrfError::UnconditionallyBlockedHost {
                        host: domain,
                        reason,
                    });
                }

                // Catch any IP literal that remained as a Domain variant.
                if let Ok(ip) = IpAddr::from_str(&domain) {
                    self.check_ip(ip, None, port)?;
                    return Ok(());
                }

                // Enforce port-scoped host allowlist entries when present for this exact host.
                if let Some(effective_port) = port {
                    self.check_host_port_restriction(&domain, effective_port)?;
                }
            }
        }

        Ok(())
    }

    fn check_host_port_restriction(
        &self,
        normalized_host: &str,
        port: u16,
    ) -> Result<(), SsrfError> {
        let mut has_host_entry = false;
        let mut matches_port = false;
        for entry in &self.allowed_hosts {
            if entry.host == normalized_host {
                has_host_entry = true;
                if entry.port.is_none() || entry.port == Some(port) {
                    matches_port = true;
                    break;
                }
            }
        }
        if has_host_entry && !matches_port {
            return Err(SsrfError::PortNotAllowed {
                host: normalized_host.to_string(),
                port,
            });
        }
        Ok(())
    }

    /// Validates a single IP address (normalizing IPv4-mapped IPv6 and NAT64) against this policy.
    pub fn check_ip(
        &self,
        ip: IpAddr,
        host: Option<&str>,
        port: Option<u16>,
    ) -> Result<IpAddr, SsrfError> {
        self.check_ip_internal(ip, host, port, false)
    }

    pub(crate) fn check_ip_internal(
        &self,
        ip: IpAddr,
        host: Option<&str>,
        port: Option<u16>,
        allow_private_for_proxy: bool,
    ) -> Result<IpAddr, SsrfError> {
        let normalized = normalize_ip(ip);
        let allow_loopback = self.loopback_permitted_as_private();

        // Step 1: Unconditional blocks ALWAYS win and can never be allowlisted.
        if let Some(reason) = unconditional_block_reason(normalized, allow_loopback) {
            return Err(SsrfError::UnconditionallyBlockedIp { ip, reason });
        }

        // Step 2: Deny-by-default private / internal address space.
        if is_private_range(normalized, allow_loopback) {
            if allow_private_for_proxy {
                return Ok(ip);
            }
            if self.is_private_ip_allowlisted(ip, normalized, host, port) {
                return Ok(ip);
            }
            return Err(SsrfError::PrivateIpDenied {
                ip,
                host: host.map(normalize_hostname),
            });
        }

        // Step 3: Globally routable public address.
        Ok(ip)
    }

    fn is_private_ip_allowlisted(
        &self,
        original: IpAddr,
        normalized: IpAddr,
        host: Option<&str>,
        port: Option<u16>,
    ) -> bool {
        if self
            .allowed_cidrs
            .iter()
            .any(|cidr| cidr.contains(&normalized) || cidr.contains(&original))
        {
            return true;
        }

        if let Some(raw_host) = host {
            let normalized_host = normalize_hostname(raw_host);
            if self.allowed_hosts.iter().any(|entry| {
                entry.host == normalized_host
                    && (entry.port.is_none() || port.is_none() || entry.port == port)
            }) {
                return true;
            }
        } else {
            let norm_str = normalized.to_string();
            let orig_str = original.to_string();
            if self.allowed_hosts.iter().any(|entry| {
                (entry.host == norm_str || entry.host == orig_str)
                    && (entry.port.is_none() || port.is_none() || entry.port == port)
            }) {
                return true;
            }
        }

        false
    }
}

/// Pluggable asynchronous DNS lookup abstraction used by [`SsrfPinnedResolver`].
pub trait DnsLookup: Send + Sync + fmt::Debug {
    /// Resolves `host` to one or more IP addresses.
    fn lookup(
        &self,
        host: String,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send>>;
}

/// Default system DNS resolver backed by [`tokio::net::lookup_host`].
#[derive(Debug, Default, Clone)]
pub struct SystemDnsLookup;

impl DnsLookup for SystemDnsLookup {
    fn lookup(
        &self,
        host: String,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send>> {
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|err| err.to_string())?;
            Ok(addrs.map(|sa| sa.ip()).collect())
        })
    }
}

/// Custom `reqwest::dns::Resolve` wrapper that resolves once, validates every IP against
/// [`SsrfPolicy`], and returns only validated pinned socket addresses to prevent DNS rebinding.
#[derive(Debug, Clone)]
pub struct SsrfPinnedResolver {
    policy: Arc<SsrfPolicy>,
    lookup: Arc<dyn DnsLookup>,
    proxy_hosts: Arc<Vec<String>>,
}

impl SsrfPinnedResolver {
    /// Constructs a pinned resolver enforcing `policy` over `lookup`.
    pub fn new(policy: Arc<SsrfPolicy>, lookup: Arc<dyn DnsLookup>) -> Self {
        Self {
            policy,
            lookup,
            proxy_hosts: Arc::new(Vec::new()),
        }
    }

    /// Configures operator-supplied proxy hostnames permitted to resolve to internal RFC 1918 IPs
    /// while still enforcing all unconditional IMDS/unspecified/multicast blocks.
    #[must_use]
    pub fn with_proxy_hosts(mut self, proxy_hosts: Vec<String>) -> Self {
        let normalized: Vec<String> = proxy_hosts
            .into_iter()
            .map(|h| normalize_hostname(&h))
            .filter(|h| !h.is_empty())
            .collect();
        self.proxy_hosts = Arc::new(normalized);
        self
    }

    /// Resolves `host` once and validates every returned IP against `self.policy`.
    ///
    /// Rejects the entire resolution if ANY returned IP is blocked, preventing mixed-record
    /// fallback bypasses and DNS rebinding.
    pub async fn resolve_and_validate(&self, host: &str) -> Result<Vec<IpAddr>, SsrfError> {
        let normalized_host = normalize_hostname(host);
        if normalized_host.is_empty() {
            return Err(SsrfError::InvalidUrl(
                "DNS host must not be empty".to_string(),
            ));
        }

        let is_proxy_host = self.proxy_hosts.iter().any(|h| h == &normalized_host);
        if !is_proxy_host {
            if let Some(reason) = unconditionally_blocked_host_reason(&normalized_host) {
                return Err(SsrfError::UnconditionallyBlockedHost {
                    host: normalized_host,
                    reason,
                });
            }
        }

        let resolved = self
            .lookup
            .lookup(normalized_host.clone())
            .await
            .map_err(|message| SsrfError::DnsResolutionFailed {
                host: normalized_host.clone(),
                message,
            })?;

        if resolved.is_empty() {
            return Err(SsrfError::DnsResolutionFailed {
                host: normalized_host,
                message: "DNS lookup returned zero addresses".to_string(),
            });
        }

        let mut validated = Vec::with_capacity(resolved.len());
        for ip in resolved {
            let checked =
                self.policy
                    .check_ip_internal(ip, Some(&normalized_host), None, is_proxy_host)?;
            validated.push(checked);
        }

        Ok(validated)
    }
}

impl Resolve for SsrfPinnedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let resolver = self.clone();
        let host = name.as_str().to_string();
        Box::pin(async move {
            let ips = resolver
                .resolve_and_validate(&host)
                .await
                .map_err(|err| Box::new(err) as Box<dyn std::error::Error + Send + Sync>)?;
            let addrs: Addrs = Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

fn parse_nonzero_port(port_str: &str, full_spec: &str) -> ServerResult<u16> {
    let port: u16 = port_str.parse().map_err(|_| {
        ServerError::Config(format!(
            "invalid port '{port_str}' in allowed host entry '{full_spec}'"
        ))
    })?;
    if port == 0 {
        return Err(ServerError::Config(format!(
            "port must be 1..=65535 in allowed host entry '{full_spec}'"
        )));
    }
    Ok(port)
}

pub(crate) fn normalize_hostname(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let seg = v6.segments();
            // IPv4-translated (RFC 2765): ::ffff:0:a.b.c.d
            if seg[0] == 0
                && seg[1] == 0
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0xffff
                && seg[5] == 0
            {
                return IpAddr::V4(ipv4_from_segments(seg[6], seg[7]));
            }
            // NAT64 well-known prefix (RFC 6052): 64:ff9b::/96
            if seg[0] == 0x0064
                && seg[1] == 0xff9b
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
            {
                return IpAddr::V4(ipv4_from_segments(seg[6], seg[7]));
            }
            IpAddr::V6(v6)
        }
    }
}

fn ipv4_from_segments(hi: u16, lo: u16) -> Ipv4Addr {
    let [a, b] = hi.to_be_bytes();
    let [c, d] = lo.to_be_bytes();
    Ipv4Addr::new(a, b, c, d)
}

fn unconditionally_blocked_host_reason(normalized_host: &str) -> Option<&'static str> {
    if normalized_host == "localhost" || normalized_host.ends_with(".localhost") {
        return Some("localhost hostname is unconditionally blocked");
    }
    if matches!(
        normalized_host,
        "metadata.google.internal"
            | "metadata.goog"
            | "metadata"
            | "instance-data"
            | "instance-data.ec2.internal"
            | "metadata.azure.internal"
    ) {
        return Some("cloud metadata hostname is unconditionally blocked");
    }
    None
}

fn unconditional_block_reason(normalized: IpAddr, allow_loopback: bool) -> Option<&'static str> {
    match normalized {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            if a == 127 && !allow_loopback {
                return Some("loopback range (127.0.0.0/8) is unconditionally blocked");
            }
            if a == 0 {
                return Some("unspecified range (0.0.0.0/8) is unconditionally blocked");
            }
            if a == 169 && b == 254 {
                return Some(
                    "link-local / cloud IMDS range (169.254.0.0/16) is unconditionally blocked",
                );
            }
            if [a, b, c, d] == [100, 100, 100, 200] {
                return Some(
                    "Alibaba Cloud IMDS address (100.100.100.200) is unconditionally blocked",
                );
            }
            if a == 192 && b == 0 && c == 0 {
                return Some(
                    "IETF protocol / cloud metadata range (192.0.0.0/24) is unconditionally blocked",
                );
            }
            if (a == 192 && b == 0 && c == 2)
                || (a == 198 && b == 51 && c == 100)
                || (a == 203 && b == 0 && c == 113)
            {
                return Some("documentation range (RFC 5737) is unconditionally blocked");
            }
            if a == 198 && (b == 18 || b == 19) {
                return Some("benchmarking range (198.18.0.0/15) is unconditionally blocked");
            }
            if (a & 0xf0) == 224 {
                return Some("multicast range (224.0.0.0/4) is unconditionally blocked");
            }
            if (a & 0xf0) == 240 {
                return Some("reserved / broadcast range (240.0.0.0/4) is unconditionally blocked");
            }
            None
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() && !allow_loopback {
                return Some("IPv6 loopback address (::1) is unconditionally blocked");
            }
            if v6.is_unspecified() {
                return Some("IPv6 unspecified address (::) is unconditionally blocked");
            }
            // AWS IPv6 IMDS: fd00:ec2::254
            if v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
                return Some("AWS IPv6 IMDS address (fd00:ec2::254) is unconditionally blocked");
            }
            let seg = v6.segments();
            if (seg[0] & 0xffc0) == 0xfe80 {
                return Some("IPv6 link-local range (fe80::/10) is unconditionally blocked");
            }
            if (seg[0] & 0xffc0) == 0xfec0 {
                return Some(
                    "deprecated IPv6 site-local range (fec0::/10) is unconditionally blocked",
                );
            }
            if v6.is_multicast() {
                return Some("IPv6 multicast range (ff00::/8) is unconditionally blocked");
            }
            if seg[0] == 0x2001 && seg[1] == 0x0db8 {
                return Some("IPv6 documentation range (2001:db8::/32) is unconditionally blocked");
            }
            if seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 {
                return Some("IPv6 discard-only range (100::/64) is unconditionally blocked");
            }
            if seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0 {
                return Some("IPv6 benchmarking range (2001:2::/48) is unconditionally blocked");
            }
            if seg[0] == 0x2001 && ((seg[1] & 0xfff0) == 0x0010 || (seg[1] & 0xfff0) == 0x0020) {
                return Some("IPv6 ORCHID range is unconditionally blocked");
            }
            if seg[0] == 0x2001 && seg[1] == 0x0000 {
                return Some("IPv6 Teredo tunneling range (2001::/32) is unconditionally blocked");
            }
            if seg[0] == 0x2002 {
                return Some("deprecated IPv6 6to4 range (2002::/16) is unconditionally blocked");
            }
            // Deprecated IPv4-compatible IPv6 (::a.b.c.d)
            if seg[0] == 0
                && seg[1] == 0
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
                && !v6.is_unspecified()
                && !v6.is_loopback()
            {
                return Some("deprecated IPv4-compatible IPv6 address is unconditionally blocked");
            }
            None
        }
    }
}

fn is_private_range(normalized: IpAddr, allow_loopback: bool) -> bool {
    match normalized {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 10
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 100 && (64..=127).contains(&b))
                || (allow_loopback && a == 127)
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            (seg[0] & 0xfe00) == 0xfc00
                || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001)
                || (allow_loopback && v6.is_loopback())
        }
    }
}
