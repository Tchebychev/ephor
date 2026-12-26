//! Normalized rate-limit headers shared by public SCM clients.

use chrono::{DateTime, Utc};
use http::{header::RETRY_AFTER, HeaderMap};

/// Rate-limit state exposed by GitHub REST/GraphQL and GitLab API responses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RateLimitHeaders {
    /// Maximum requests or points in the current window.
    pub limit: Option<u64>,
    /// Remaining requests or points in the current window.
    pub remaining: Option<u64>,
    /// Provider-reported window reset time.
    pub reset_at: Option<DateTime<Utc>>,
    /// Minimum delay before retrying, in seconds.
    pub retry_after_secs: Option<u64>,
}

/// Parses the `Retry-After` delta-seconds or HTTP-date value.
pub fn parse_retry_after(headers: &HeaderMap, now: DateTime<Utc>) -> Option<u64> {
    let value = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(seconds);
    }

    let retry_at = DateTime::parse_from_rfc2822(value)
        .ok()?
        .with_timezone(&Utc);
    let seconds = retry_at.timestamp().saturating_sub(now.timestamp()).max(0);
    u64::try_from(seconds).ok()
}

/// Parses provider-specific headers into one normalized snapshot.
pub fn parse_rate_limit_headers(headers: &HeaderMap, now: DateTime<Utc>) -> RateLimitHeaders {
    let limit = parse_header_u64(headers, &["x-ratelimit-limit", "ratelimit-limit"]);
    let remaining = parse_header_u64(headers, &["x-ratelimit-remaining", "ratelimit-remaining"]);
    let reset_at = parse_header_u64(headers, &["x-ratelimit-reset", "ratelimit-reset"])
        .and_then(|timestamp| i64::try_from(timestamp).ok())
        .and_then(|timestamp| DateTime::from_timestamp(timestamp, 0))
        .or_else(|| {
            headers
                .get("ratelimit-resettime")
                .and_then(|value| value.to_str().ok())
                .and_then(parse_http_date)
        });

    RateLimitHeaders {
        limit,
        remaining,
        reset_at,
        retry_after_secs: parse_retry_after(headers, now),
    }
}

fn parse_header_u64(headers: &HeaderMap, names: &[&str]) -> Option<u64> {
    names.iter().find_map(|name| {
        headers
            .get(*name)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<u64>().ok())
    })
}

fn parse_http_date(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .or_else(|_| DateTime::parse_from_rfc2822(value))
        .ok()
        .map(|date| date.with_timezone(&Utc))
}
