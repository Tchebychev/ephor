//! Bounded, anonymous Git Smart HTTP reference discovery for public cloud repositories.

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

use crate::git_refs::{GitRefKind, GitReference};
use crate::integrations::rate_limit::parse_rate_limit_headers;
use crate::integrations::RemoteGitReference;
use crate::net::OutboundHttpClient;

const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_PACKET_LINES: usize = 100_000;
const MAX_REFERENCES: usize = 10_000;

/// Discovered default branch and scannable remote references.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitSmartHttpInventory {
    /// Git wire protocol used by the provider for this inventory.
    pub protocol: GitSmartHttpProtocol,
    /// Symbolic HEAD target, if the remote advertises it.
    pub default_branch: Option<String>,
    /// Branches and tags only; pull/merge request refs are excluded.
    pub references: Vec<RemoteGitReference>,
}

/// Git Smart HTTP protocol that produced a reference inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitSmartHttpProtocol {
    /// Protocol v0 advertisement.
    V0,
    /// Protocol v2 `ls-refs`.
    V2,
}

impl GitSmartHttpProtocol {
    /// Stable source label persisted with public reference inventories.
    pub const fn source_mode(self) -> &'static str {
        match self {
            Self::V0 => "git_smart_http_v0",
            Self::V2 => "git_smart_http_v2",
        }
    }
}

/// Failure while discovering references from a public Git Smart HTTP remote.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum GitSmartHttpError {
    /// The URL is not a canonical HTTPS URL for a supported public provider.
    #[error("invalid public Git repository URL")]
    InvalidUrl,
    /// The Git server redirected, so the caller must use a canonical repository URL.
    #[error("Git server redirected the repository URL; use the canonical clone URL")]
    Redirect,
    /// The repository is missing, private, or does not permit anonymous Git access.
    #[error("repository is not publicly accessible or does not exist")]
    NotPublic,
    /// The provider rate-limited the Git request.
    #[error("Git provider rate-limited reference discovery")]
    RateLimited {
        /// Provider-specified minimum retry delay.
        retry_after_secs: Option<u64>,
    },
    /// The Git server does not support reference discovery with the requested protocol.
    #[error("Git server does not support reference discovery")]
    UnsupportedProtocol,
    /// The remote advertised more data than the configured safety limit.
    #[error("Git reference advertisement exceeded its size limit")]
    ResponseTooLarge,
    /// The remote advertised too many branch and tag references.
    #[error("Git reference advertisement exceeded its reference limit")]
    TooManyReferences,
    /// The remote returned an invalid pkt-line or ref record.
    #[error("Git server returned an invalid reference advertisement")]
    InvalidResponse,
    /// The provider failed temporarily or the connection was interrupted.
    #[error("Git provider temporarily unavailable")]
    Transient,
}

/// Anonymous Git Smart HTTP client backed by the repository's SSRF-pinned HTTP client.
#[derive(Debug, Clone)]
pub struct GitSmartHttpClient {
    http: OutboundHttpClient,
}

impl GitSmartHttpClient {
    /// Constructs a client using an already configured outbound HTTP policy.
    pub fn new(http: OutboundHttpClient) -> Self {
        Self { http }
    }

    /// Lists only branches and tags. Prefers Git protocol v2 `ls-refs`, with a bounded v0 fallback.
    pub async fn list_references(
        &self,
        clone_url: &str,
    ) -> Result<GitSmartHttpInventory, GitSmartHttpError> {
        let base = validate_clone_url(clone_url)?;
        let info_refs_url = append_path(&base, &["info", "refs"], true)?;
        let advertisement = match self.fetch_info_refs(&info_refs_url, true).await {
            Ok(advertisement) => advertisement,
            Err(GitSmartHttpError::UnsupportedProtocol) => {
                let fallback = self.fetch_info_refs(&info_refs_url, false).await?;
                return parse_v0_advertisement(&fallback);
            }
            Err(error) => return Err(error),
        };

        match parse_v2_capabilities(&advertisement) {
            Ok(Some(true)) => {
                let upload_pack_url = append_path(&base, &["git-upload-pack"], false)?;
                let body = build_ls_refs_request();
                let response = self
                    .http
                    .request(reqwest::Method::POST, upload_pack_url.as_str())
                    .map_err(|_| GitSmartHttpError::InvalidUrl)?
                    .header(
                        reqwest::header::ACCEPT,
                        "application/x-git-upload-pack-result",
                    )
                    .header(
                        reqwest::header::CONTENT_TYPE,
                        "application/x-git-upload-pack-request",
                    )
                    .header("Git-Protocol", "version=2")
                    .body(body);
                let response = self.http.execute(response).await.map_err(map_http_error)?;
                if response.status() == StatusCode::BAD_REQUEST
                    || response.status() == StatusCode::NOT_IMPLEMENTED
                {
                    return Err(GitSmartHttpError::UnsupportedProtocol);
                }
                let body = read_success_response(response).await?;
                parse_v2_refs(&body)
            }
            Ok(Some(false)) | Err(GitSmartHttpError::UnsupportedProtocol) => {
                let fallback = self.fetch_info_refs(&info_refs_url, false).await?;
                parse_v0_advertisement(&fallback)
            }
            Ok(None) => parse_v0_advertisement(&advertisement),
            Err(error) => Err(error),
        }
    }

    async fn fetch_info_refs(
        &self,
        url: &Url,
        request_v2: bool,
    ) -> Result<Vec<u8>, GitSmartHttpError> {
        let mut request = self
            .http
            .request(reqwest::Method::GET, url.as_str())
            .map_err(|_| GitSmartHttpError::InvalidUrl)?
            .header(
                reqwest::header::ACCEPT,
                "application/x-git-upload-pack-advertisement",
            );
        if request_v2 {
            request = request.header("Git-Protocol", "version=2");
        }
        let response = self.http.execute(request).await.map_err(map_http_error)?;
        if response.status() == StatusCode::BAD_REQUEST
            || response.status() == StatusCode::NOT_IMPLEMENTED
        {
            return Err(GitSmartHttpError::UnsupportedProtocol);
        }
        read_success_response(response).await
    }
}

fn validate_clone_url(raw_url: &str) -> Result<Url, GitSmartHttpError> {
    let url = Url::parse(raw_url).map_err(|_| GitSmartHttpError::InvalidUrl)?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(GitSmartHttpError::InvalidUrl);
    }

    let host = url.host_str().ok_or(GitSmartHttpError::InvalidUrl)?;
    let is_cloud_host =
        host.eq_ignore_ascii_case("github.com") || host.eq_ignore_ascii_case("gitlab.com");
    #[cfg(feature = "test-support")]
    let is_test_loopback = host == "127.0.0.1" && url.scheme() == "http";
    #[cfg(not(feature = "test-support"))]
    let is_test_loopback = false;
    let valid_scheme = url.scheme() == "https" || is_test_loopback;
    let valid_port = is_test_loopback || url.port_or_known_default() == Some(443);
    let path_segments: Vec<&str> = url
        .path_segments()
        .ok_or(GitSmartHttpError::InvalidUrl)?
        .filter(|segment| !segment.is_empty())
        .collect();

    if (!is_cloud_host && !is_test_loopback)
        || !valid_scheme
        || !valid_port
        || path_segments.len() < 2
        || path_segments
            .iter()
            .any(|segment| *segment == "." || *segment == "..")
    {
        return Err(GitSmartHttpError::InvalidUrl);
    }

    Ok(url)
}

fn append_path(
    base: &Url,
    suffix: &[&str],
    add_service_query: bool,
) -> Result<Url, GitSmartHttpError> {
    let mut url = base.clone();
    {
        let mut path = url
            .path_segments_mut()
            .map_err(|()| GitSmartHttpError::InvalidUrl)?;
        path.pop_if_empty();
        for segment in suffix {
            path.push(segment);
        }
    }
    if add_service_query {
        url.query_pairs_mut()
            .append_pair("service", "git-upload-pack");
    }
    Ok(url)
}

async fn read_success_response(
    mut response: reqwest::Response,
) -> Result<Vec<u8>, GitSmartHttpError> {
    let status = response.status();
    if status.is_redirection() {
        return Err(GitSmartHttpError::Redirect);
    }
    if let Some(error) = response_error(status, response.headers(), Utc::now()) {
        return Err(error);
    }
    if status == StatusCode::UNAUTHORIZED
        || status == StatusCode::FORBIDDEN
        || status == StatusCode::NOT_FOUND
    {
        return Err(GitSmartHttpError::NotPublic);
    }
    if status.is_server_error() {
        return Err(GitSmartHttpError::Transient);
    }
    if !status.is_success() {
        return Err(GitSmartHttpError::InvalidResponse);
    }
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        return Err(GitSmartHttpError::ResponseTooLarge);
    }

    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| GitSmartHttpError::Transient)?
    {
        if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(GitSmartHttpError::ResponseTooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn response_error(
    status: StatusCode,
    headers: &reqwest::header::HeaderMap,
    now: DateTime<Utc>,
) -> Option<GitSmartHttpError> {
    let rate_limit = parse_rate_limit_headers(headers, now);
    if status == StatusCode::TOO_MANY_REQUESTS
        || (status == StatusCode::FORBIDDEN
            && (rate_limit.retry_after_secs.is_some() || rate_limit.remaining == Some(0)))
    {
        return Some(GitSmartHttpError::RateLimited {
            retry_after_secs: rate_limit.retry_after_secs.or_else(|| {
                rate_limit.reset_at.map(|reset_at| {
                    u64::try_from(reset_at.timestamp().saturating_sub(now.timestamp()).max(0))
                        .unwrap_or(0)
                })
            }),
        });
    }
    None
}

fn map_http_error(_error: crate::net::OutboundHttpError) -> GitSmartHttpError {
    GitSmartHttpError::Transient
}

#[derive(Debug, Clone, Copy)]
enum Packet<'a> {
    Data(&'a [u8]),
    Flush,
    Delimiter,
    ResponseEnd,
}

fn parse_packets(body: &[u8]) -> Result<Vec<Packet<'_>>, GitSmartHttpError> {
    let mut packets = Vec::new();
    let mut offset = 0;
    while offset < body.len() {
        if body.len() - offset < 4 {
            return Err(GitSmartHttpError::InvalidResponse);
        }
        let length = std::str::from_utf8(&body[offset..offset + 4])
            .ok()
            .and_then(|hex| usize::from_str_radix(hex, 16).ok())
            .ok_or(GitSmartHttpError::InvalidResponse)?;
        offset += 4;
        match length {
            0 => packets.push(Packet::Flush),
            1 => packets.push(Packet::Delimiter),
            2 => packets.push(Packet::ResponseEnd),
            3 => return Err(GitSmartHttpError::InvalidResponse),
            _ => {
                let payload_len = length - 4;
                let end = offset
                    .checked_add(payload_len)
                    .filter(|end| *end <= body.len())
                    .ok_or(GitSmartHttpError::InvalidResponse)?;
                packets.push(Packet::Data(&body[offset..end]));
                offset = end;
            }
        }
        if packets.len() > MAX_PACKET_LINES {
            return Err(GitSmartHttpError::TooManyReferences);
        }
    }
    Ok(packets)
}

fn parse_v2_capabilities(body: &[u8]) -> Result<Option<bool>, GitSmartHttpError> {
    let packets = parse_packets(body)?;
    if !matches!(packets.last(), Some(Packet::Flush)) {
        return Err(GitSmartHttpError::InvalidResponse);
    }
    let version_index = if let Some(Packet::Data(first)) = packets.first() {
        if trim_lf(first)? == "# service=git-upload-pack" {
            if !matches!(packets.get(1), Some(Packet::Flush)) {
                return Err(GitSmartHttpError::InvalidResponse);
            }
            2
        } else {
            0
        }
    } else {
        0
    };
    let Some(Packet::Data(version)) = packets.get(version_index) else {
        return Ok(None);
    };
    if trim_lf(version)? != "version 2" {
        return Ok(None);
    }

    let mut supports_ls_refs = false;
    for packet in packets.iter().skip(version_index + 1) {
        match packet {
            Packet::Data(capability) => {
                let capability = trim_lf(capability)?;
                if capability == "ls-refs" || capability.starts_with("ls-refs=") {
                    supports_ls_refs = true;
                }
            }
            Packet::Flush => break,
            Packet::Delimiter | Packet::ResponseEnd => {
                return Err(GitSmartHttpError::InvalidResponse);
            }
        }
    }
    Ok(Some(supports_ls_refs))
}

fn build_ls_refs_request() -> Vec<u8> {
    let mut request = pkt_line("command=ls-refs\n");
    request.extend_from_slice(b"0001");
    request.extend(pkt_line("symrefs\n"));
    request.extend(pkt_line("ref-prefix HEAD\n"));
    request.extend(pkt_line("ref-prefix refs/heads/\n"));
    request.extend(pkt_line("ref-prefix refs/tags/\n"));
    request.extend_from_slice(b"0000");
    request
}

fn pkt_line(payload: &str) -> Vec<u8> {
    let mut packet = format!("{:04x}", payload.len() + 4).into_bytes();
    packet.extend_from_slice(payload.as_bytes());
    packet
}

fn parse_v2_refs(body: &[u8]) -> Result<GitSmartHttpInventory, GitSmartHttpError> {
    let packets = parse_packets(body)?;
    parse_ref_records(&packets, 0, GitSmartHttpProtocol::V2)
}

fn parse_v0_advertisement(body: &[u8]) -> Result<GitSmartHttpInventory, GitSmartHttpError> {
    let packets = parse_packets(body)?;
    let mut start = 0;
    if let Some(Packet::Data(first)) = packets.first() {
        if trim_lf(first)? == "# service=git-upload-pack" {
            start = 1;
            if !matches!(packets.get(start), Some(Packet::Flush)) {
                return Err(GitSmartHttpError::InvalidResponse);
            }
            start += 1;
        }
    }
    parse_ref_records(&packets, start, GitSmartHttpProtocol::V0)
}

#[allow(clippy::too_many_lines)]
fn parse_ref_records(
    packets: &[Packet<'_>],
    start: usize,
    protocol: GitSmartHttpProtocol,
) -> Result<GitSmartHttpInventory, GitSmartHttpError> {
    let response_packets = if protocol == GitSmartHttpProtocol::V2
        && matches!(packets.last(), Some(Packet::ResponseEnd))
    {
        if !matches!(
            packets.get(packets.len().saturating_sub(2)),
            Some(Packet::Flush)
        ) {
            return Err(GitSmartHttpError::InvalidResponse);
        }
        &packets[..packets.len() - 1]
    } else {
        packets
    };
    if !matches!(response_packets.last(), Some(Packet::Flush)) {
        return Err(GitSmartHttpError::InvalidResponse);
    }
    let mut default_branch = None;
    let mut head_oid: Option<String> = None;
    let mut references = Vec::new();
    let mut branch_oids = Vec::new();
    let mut seen: HashSet<(&'static str, String)> = HashSet::new();

    let ref_packets = response_packets.iter().skip(start);
    for (index, packet) in ref_packets.enumerate() {
        let Packet::Data(payload) = packet else {
            if matches!(packet, Packet::Flush) {
                if response_packets.get(start + index + 1).is_some() {
                    return Err(GitSmartHttpError::InvalidResponse);
                }
                break;
            }
            return Err(GitSmartHttpError::InvalidResponse);
        };
        let line = trim_lf(payload)?;
        let (record, capabilities) = line.split_once('\0').unwrap_or((line, ""));
        let mut fields = record.split_ascii_whitespace();
        let object_id = fields.next().ok_or(GitSmartHttpError::InvalidResponse)?;
        let ref_name = fields.next().ok_or(GitSmartHttpError::InvalidResponse)?;
        let attributes: Vec<&str> = fields.collect();
        if object_id != "unborn" && !valid_object_id(object_id) {
            return Err(GitSmartHttpError::InvalidResponse);
        }

        if ref_name == "HEAD" {
            if object_id != "unborn" {
                head_oid = Some(object_id.to_ascii_lowercase());
            }
            if let Some(target) = capabilities
                .split_ascii_whitespace()
                .find_map(|capability| capability.strip_prefix("symref=HEAD:"))
            {
                default_branch = branch_from_qualified(target)?;
            }
            for attribute in attributes
                .iter()
                .copied()
                .chain(capabilities.split_ascii_whitespace())
            {
                if let Some(target) = attribute.strip_prefix("symref-target:") {
                    default_branch = branch_from_qualified(target)?;
                }
            }
            continue;
        }

        let (kind, short_name) = if let Some(name) = ref_name.strip_prefix("refs/heads/") {
            (GitRefKind::Branch, name)
        } else if let Some(name) = ref_name.strip_prefix("refs/tags/") {
            if name.ends_with("^{}") {
                continue;
            }
            (GitRefKind::Tag, name)
        } else {
            continue;
        };
        GitReference::new(kind, short_name).map_err(|_| GitSmartHttpError::InvalidResponse)?;
        if seen.insert((kind.as_str(), short_name.to_string())) {
            if references.len() >= MAX_REFERENCES {
                return Err(GitSmartHttpError::TooManyReferences);
            }
            if kind == GitRefKind::Branch {
                branch_oids.push((short_name.to_string(), object_id.to_ascii_lowercase()));
            }
            references.push(RemoteGitReference {
                name: short_name.to_string(),
                kind,
                last_activity_at: None,
            });
        }
    }

    if default_branch.is_none() {
        if let Some(head_oid) = head_oid {
            let matching_branches: Vec<&str> = branch_oids
                .iter()
                .filter(|(_, object_id)| object_id == &head_oid)
                .map(|(name, _)| name.as_str())
                .collect();
            if matching_branches.len() == 1 {
                default_branch = Some(matching_branches[0].to_string());
            }
        }
    }

    references.sort_by(|left, right| {
        let left_kind = u8::from(left.kind != GitRefKind::Branch);
        let right_kind = u8::from(right.kind != GitRefKind::Branch);
        left_kind
            .cmp(&right_kind)
            .then_with(|| left.name.cmp(&right.name))
    });

    Ok(GitSmartHttpInventory {
        protocol,
        default_branch,
        references,
    })
}

fn branch_from_qualified(raw: &str) -> Result<Option<String>, GitSmartHttpError> {
    let Some(name) = raw.strip_prefix("refs/heads/") else {
        return Ok(None);
    };
    GitReference::new(GitRefKind::Branch, name).map_err(|_| GitSmartHttpError::InvalidResponse)?;
    Ok(Some(name.to_string()))
}

fn valid_object_id(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn trim_lf(payload: &[u8]) -> Result<&str, GitSmartHttpError> {
    let payload = payload.strip_suffix(b"\n").unwrap_or(payload);
    std::str::from_utf8(payload).map_err(|_| GitSmartHttpError::InvalidResponse)
}
