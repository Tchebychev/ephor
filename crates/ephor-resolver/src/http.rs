//! HTTPS document fetching for command-line use.

use std::fmt;
use std::io::Read;
use std::time::Duration;

use base64::Engine;
use url::{Host, Url};

use crate::documents::MAX_DOCUMENT_BYTES;
use crate::{Credential, FetchError, Fetcher};

const MAX_REDIRECTS: usize = 5;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// [`Fetcher`] over `ureq`. It sends basic credentials only to the origin of the requested
/// URL, never follows a redirect from HTTPS to HTTP and bounds response sizes. `HTTPS_PROXY`,
/// `HTTP_PROXY` and `NO_PROXY` are honored.
#[derive(Clone)]
pub struct HttpFetcher {
    direct: ureq::Agent,
    proxied: ureq::Agent,
    no_proxy: Vec<String>,
    max_bytes: usize,
}

impl HttpFetcher {
    pub fn new() -> Self {
        Self::with_limits(REQUEST_TIMEOUT, MAX_DOCUMENT_BYTES)
    }

    pub fn with_limits(timeout: Duration, max_bytes: usize) -> Self {
        let builder = || {
            ureq::AgentBuilder::new()
                .redirects(0)
                .timeout_connect(CONNECT_TIMEOUT.min(timeout))
                .timeout(timeout)
                .user_agent(concat!("ephor-resolver/", env!("CARGO_PKG_VERSION")))
        };
        let no_proxy = ["NO_PROXY", "no_proxy"]
            .iter()
            .find_map(|name| std::env::var(name).ok())
            .unwrap_or_default()
            .split(',')
            .map(|entry| entry.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|entry| !entry.is_empty())
            .collect();
        Self {
            direct: builder().try_proxy_from_env(false).build(),
            proxied: builder().try_proxy_from_env(true).build(),
            no_proxy,
            max_bytes,
        }
    }

    fn agent(&self, url: &Url) -> &ureq::Agent {
        let direct = match url.host() {
            Some(Host::Ipv4(address)) => address.is_loopback(),
            Some(Host::Ipv6(address)) => address.is_loopback(),
            Some(Host::Domain(domain)) => {
                domain == "localhost"
                    || self.no_proxy.iter().any(|entry| {
                        entry == "*" || domain == entry || domain.ends_with(&format!(".{entry}"))
                    })
            }
            None => true,
        };
        if direct {
            &self.direct
        } else {
            &self.proxied
        }
    }
}

impl Default for HttpFetcher {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for HttpFetcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpFetcher")
            .field("max_bytes", &self.max_bytes)
            .finish_non_exhaustive()
    }
}

impl Fetcher for HttpFetcher {
    fn get(
        &self,
        url: &str,
        credential: Option<&Credential>,
    ) -> Result<Option<Vec<u8>>, FetchError> {
        let mut original = Url::parse(url).map_err(|_| FetchError("invalid URL".to_string()))?;
        if !matches!(original.scheme(), "http" | "https") {
            return Err(FetchError("only HTTP and HTTPS are supported".to_string()));
        }
        original.set_username("").ok();
        original.set_password(None).ok();
        let mut current = original.clone();
        for _ in 0..=MAX_REDIRECTS {
            let host = current.host_str().unwrap_or_default().to_string();
            let mut request = self.agent(&current).request_url("GET", &current);
            if let Some(credential) = credential.filter(|_| current.origin() == original.origin()) {
                let token = base64::engine::general_purpose::STANDARD
                    .encode(format!("{}:{}", credential.username, credential.password));
                request = request.set("Authorization", &format!("Basic {token}"));
            }
            let response = match request.call() {
                Ok(response) => response,
                Err(ureq::Error::Status(404 | 410, _)) => return Ok(None),
                Err(ureq::Error::Status(status, _)) => {
                    return Err(FetchError(format!("HTTP {status} from {host}")))
                }
                Err(ureq::Error::Transport(error)) => {
                    return Err(FetchError(format!("{} from {host}", error.kind())))
                }
            };
            match response.status() {
                200..=299 => return self.body(response, &host).map(Some),
                300..=399 => {
                    let location = response.header("location").ok_or_else(|| {
                        FetchError(format!("redirect without location from {host}"))
                    })?;
                    let next = current
                        .join(location)
                        .map_err(|_| FetchError(format!("invalid redirect from {host}")))?;
                    let downgrade = current.scheme() == "https" && next.scheme() != "https";
                    if downgrade || !matches!(next.scheme(), "http" | "https") {
                        return Err(FetchError(format!("insecure redirect from {host}")));
                    }
                    current = next;
                }
                status => return Err(FetchError(format!("HTTP {status} from {host}"))),
            }
        }
        Err(FetchError("too many redirects".to_string()))
    }
}

impl HttpFetcher {
    fn body(&self, response: ureq::Response, host: &str) -> Result<Vec<u8>, FetchError> {
        let too_large = || FetchError(format!("response from {host} is too large"));
        let length = response
            .header("content-length")
            .and_then(|value| value.parse::<u64>().ok());
        if length.is_some_and(|length| length > self.max_bytes as u64) {
            return Err(too_large());
        }
        let mut body = Vec::new();
        response
            .into_reader()
            .take(self.max_bytes as u64 + 1)
            .read_to_end(&mut body)
            .map_err(|error| FetchError(format!("{} from {host}", error.kind())))?;
        if body.len() > self.max_bytes {
            return Err(too_large());
        }
        Ok(body)
    }
}
