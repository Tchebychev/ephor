//! Normalized rate-limit headers shared by public SCM clients.

use chrono::{DateTime, Utc};
use http::{header::RETRY_AFTER, HeaderMap};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{ServerError, ServerResult};

const DEFAULT_RETRY_DELAY_SECS: u64 = 60;
const MAX_EXPONENTIAL_BACKOFF_SECS: u64 = 60 * 60;
const MAX_PROVIDER_RETRY_SECS: u64 = 7 * 24 * 60 * 60;
/// Conservative fallback when anonymous API responses do not report their remaining budget.
pub const ANONYMOUS_API_MIN_INTERVAL_SECS: u64 = 72;
/// Authenticated API pacing stays below GitLab Free's 100/minute burst ceiling.
pub const AUTHENTICATED_API_MIN_INTERVAL_SECS: u64 = 1;
/// Avoid bursts against public Git HTTP endpoints even when API quotas do not apply.
pub const PUBLIC_GIT_MIN_INTERVAL_SECS: u64 = 1;
const ANONYMOUS_API_BURST_MIN_INTERVAL_SECS: u64 = 2;
const ANONYMOUS_API_BURST_THRESHOLD: u64 = 15;
const ANONYMOUS_API_INTERACTIVE_RESERVE: u64 = 10;
const AUTHENTICATED_API_BACKGROUND_RESERVE: u64 = 25;
const AUTHENTICATED_API_ADAPTIVE_THRESHOLD: u64 = 100;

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

/// Provider host whose quota is being tracked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScmRateLimitHost {
    /// Public GitHub host.
    GitHub,
    /// Public GitLab host.
    GitLab,
}

impl ScmRateLimitHost {
    const fn as_str(self) -> &'static str {
        match self {
            Self::GitHub => "github.com",
            Self::GitLab => "gitlab.com",
        }
    }
}

/// Outbound request channel covered by a rate-limit record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitChannel {
    /// Provider REST or GraphQL API.
    Api,
    /// Git Smart HTTP or scanner Git fetch.
    Git,
}

impl RateLimitChannel {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Api => "api",
            Self::Git => "git",
        }
    }
}

/// Provider quota identity. PAT-backed requests use the stable provider account ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitScope {
    /// Anonymous requests sharing this Ephor deployment's egress IP.
    Anonymous,
    /// Authenticated requests sharing one provider user's quota.
    ProviderUser(i64),
}

impl RateLimitScope {
    fn as_key(self) -> ServerResult<String> {
        match self {
            Self::Anonymous => Ok("anonymous".to_string()),
            Self::ProviderUser(user_id) if user_id > 0 => Ok(format!("user:{user_id}")),
            Self::ProviderUser(_) => Err(ServerError::Config(
                "provider user ID for rate-limit scope must be positive".to_string(),
            )),
        }
    }
}

/// Priority used when allocating shared provider API request slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestPriority {
    /// User-triggered probes and token-verification requests.
    Interactive,
    /// Background `ScanJob`s and scheduled work.
    Background,
}

/// Why an API request must wait before contacting the provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitRejectionReason {
    /// The provider reported a cooldown or exhausted quota.
    ProviderCooldown,
    /// Ephor's shared request pacing has not reached its next slot.
    LocalPacing,
    /// Background work is preserving the remaining budget for interactive requests.
    InteractiveReserve,
    /// Another request currently holds the single-flight lease.
    ConcurrentRequest,
    /// The provider throttled the Git transport.
    GitProviderRateLimited,
}

/// Result of evaluating one authenticated or anonymous API request against its quota.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiRequestPolicy {
    /// The request may proceed after this minimum spacing from the previous request.
    Allow { min_interval_secs: u64 },
    /// The request should be deferred until `retry_at`.
    Defer {
        retry_at: DateTime<Utc>,
        reason: RateLimitRejectionReason,
    },
}

/// A provider request reservation that was declined until its shared retry time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimitRejection {
    /// Earliest time the request can be retried.
    pub retry_at: DateTime<Utc>,
    /// Whether the provider, local pacing, or background reserve caused the deferral.
    pub reason: RateLimitRejectionReason,
}

/// Shared database key for provider cooldowns and distributed request leases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostRateLimitKey {
    /// Public provider host.
    pub host: ScmRateLimitHost,
    /// Anonymous egress IP or authenticated provider account.
    pub scope: RateLimitScope,
    /// API or Git transport.
    pub channel: RateLimitChannel,
}

impl HostRateLimitKey {
    fn parts(self) -> ServerResult<(&'static str, String, &'static str)> {
        Ok((
            self.host.as_str(),
            self.scope.as_key()?,
            self.channel.as_str(),
        ))
    }

    fn advisory_lock_key(self) -> ServerResult<String> {
        let (host, scope, channel) = self.parts()?;
        Ok(format!("ephor-public-scm:{host}:{scope}:{channel}"))
    }
}

/// Current persisted provider cooldown and quota headers for the Admin UI.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct HostRateLimitState {
    /// Provider host.
    pub host: String,
    /// Quota scope (`anonymous` or `user:<provider-id>`).
    pub auth_scope: String,
    /// API or Git transport.
    pub channel: String,
    /// Earliest time the provider should be contacted again.
    pub cooldown_until: Option<DateTime<Utc>>,
    /// Remaining requests or points in the current window.
    pub rate_limit_remaining: Option<i64>,
    /// Maximum requests or points in the current window.
    pub rate_limit_limit: Option<i64>,
    /// Provider window reset time.
    pub rate_limit_reset_at: Option<DateTime<Utc>>,
    /// Next request slot reserved by Ephor's local pacing.
    pub next_request_at: Option<DateTime<Utc>>,
    /// Consecutive rate-limit responses.
    pub consecutive_hits: i32,
    /// Last observed HTTP status.
    pub last_status: Option<i16>,
    /// Sanitized stable error code; never contains a provider response body.
    pub last_error_code: Option<String>,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Lease token for one in-flight request against a provider quota bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostRateLimitLease {
    /// Database lease identifier.
    pub id: Uuid,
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

/// Computes a safe retry delay, honoring provider instructions before exponential fallback.
pub fn rate_limit_delay_secs(
    headers: &RateLimitHeaders,
    now: DateTime<Utc>,
    consecutive_hits: u32,
) -> u64 {
    let provider_delay = headers.retry_after_secs.or_else(|| {
        (headers.remaining == Some(0))
            .then_some(headers.reset_at)
            .flatten()
            .map(|reset_at| {
                u64::try_from(reset_at.timestamp().saturating_sub(now.timestamp()).max(0))
                    .unwrap_or(0)
            })
    });
    if let Some(delay) = provider_delay {
        return delay.clamp(1, MAX_PROVIDER_RETRY_SECS);
    }

    let exponent = consecutive_hits.saturating_sub(1).min(6);
    DEFAULT_RETRY_DELAY_SECS
        .saturating_mul(1u64 << exponent)
        .min(MAX_EXPONENTIAL_BACKOFF_SECS)
}

/// Detects provider rate-limit failures without mistaking ordinary 403 permissions for throttling.
pub fn is_rate_limited_response(
    status: u16,
    headers: &HeaderMap,
    error_message: &str,
    now: DateTime<Utc>,
) -> bool {
    if status == u16::from(http::StatusCode::TOO_MANY_REQUESTS) {
        return true;
    }

    let parsed = parse_rate_limit_headers(headers, now);
    if status == u16::from(http::StatusCode::FORBIDDEN)
        && (parsed.retry_after_secs.is_some() || parsed.remaining == Some(0))
    {
        return true;
    }

    let message = error_message.to_ascii_lowercase();
    let mentions_limit = message.contains("rate limit")
        || message.contains("ratelimit")
        || message.contains("abuse detection");
    mentions_limit
        && (status == u16::from(http::StatusCode::FORBIDDEN)
            || (status == u16::from(http::StatusCode::OK)
                && (parsed.retry_after_secs.is_some() || parsed.remaining == Some(0))))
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

/// Chooses a quota-aware API request interval and applies the interactive quota reserve.
///
/// The first anonymous request can proceed quickly so that Ephor learns the provider's actual
/// budget. Once a response is known, anonymous requests use provider headers to pace remaining
/// budget through the current window; missing headers fall back to the conservative 72-second
/// interval. Background requests yield the final 10 anonymous or 25 authenticated requests to
/// interactive work until the provider reset.
pub fn adaptive_api_request_policy(
    scope: RateLimitScope,
    priority: RequestPriority,
    remaining: Option<i64>,
    reset_at: Option<DateTime<Utc>>,
    cooldown_until: Option<DateTime<Utc>>,
    has_prior_response: bool,
    now: DateTime<Utc>,
) -> ApiRequestPolicy {
    if let Some(retry_at) = cooldown_until.filter(|retry_at| *retry_at > now) {
        return ApiRequestPolicy::Defer {
            retry_at,
            reason: RateLimitRejectionReason::ProviderCooldown,
        };
    }

    let remaining = remaining.and_then(|value| u64::try_from(value).ok());
    let reset_at = reset_at.filter(|reset| *reset > now);
    if remaining == Some(0) {
        return ApiRequestPolicy::Defer {
            retry_at: reset_at.unwrap_or_else(|| {
                now + chrono::Duration::seconds(
                    i64::try_from(DEFAULT_RETRY_DELAY_SECS).unwrap_or(i64::MAX),
                )
            }),
            reason: RateLimitRejectionReason::ProviderCooldown,
        };
    }

    let background_reserve = match scope {
        RateLimitScope::Anonymous => ANONYMOUS_API_INTERACTIVE_RESERVE,
        RateLimitScope::ProviderUser(_) => AUTHENTICATED_API_BACKGROUND_RESERVE,
    };
    if priority == RequestPriority::Background
        && remaining.is_some_and(|budget| budget <= background_reserve)
    {
        if let Some(retry_at) = reset_at {
            return ApiRequestPolicy::Defer {
                retry_at,
                reason: RateLimitRejectionReason::InteractiveReserve,
            };
        }
    }

    match scope {
        RateLimitScope::Anonymous => match remaining {
            Some(budget) if budget > ANONYMOUS_API_BURST_THRESHOLD => ApiRequestPolicy::Allow {
                min_interval_secs: ANONYMOUS_API_BURST_MIN_INTERVAL_SECS,
            },
            Some(budget) if budget > 0 => ApiRequestPolicy::Allow {
                min_interval_secs: adaptive_interval_secs(
                    reset_at,
                    now,
                    budget,
                    ANONYMOUS_API_MIN_INTERVAL_SECS,
                    ANONYMOUS_API_BURST_MIN_INTERVAL_SECS,
                ),
            },
            Some(_) => ApiRequestPolicy::Defer {
                retry_at: now
                    + chrono::Duration::seconds(
                        i64::try_from(DEFAULT_RETRY_DELAY_SECS).unwrap_or(i64::MAX),
                    ),
                reason: RateLimitRejectionReason::ProviderCooldown,
            },
            None if has_prior_response => ApiRequestPolicy::Allow {
                min_interval_secs: ANONYMOUS_API_MIN_INTERVAL_SECS,
            },
            None => ApiRequestPolicy::Allow {
                min_interval_secs: ANONYMOUS_API_BURST_MIN_INTERVAL_SECS,
            },
        },
        RateLimitScope::ProviderUser(_) => match remaining {
            Some(budget) if budget > 0 && budget <= AUTHENTICATED_API_ADAPTIVE_THRESHOLD => {
                ApiRequestPolicy::Allow {
                    min_interval_secs: adaptive_interval_secs(
                        reset_at,
                        now,
                        budget,
                        AUTHENTICATED_API_MIN_INTERVAL_SECS,
                        60,
                    ),
                }
            }
            _ => ApiRequestPolicy::Allow {
                min_interval_secs: AUTHENTICATED_API_MIN_INTERVAL_SECS,
            },
        },
    }
}

fn adaptive_interval_secs(
    reset_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    remaining: u64,
    fallback_secs: u64,
    min_interval_secs: u64,
) -> u64 {
    let Some(reset_at) = reset_at else {
        return fallback_secs;
    };
    let reset_delay = (reset_at - now).num_seconds().max(0);
    let reset_delay = u64::try_from(reset_delay).unwrap_or(0);
    if reset_delay == 0 || remaining == 0 {
        return min_interval_secs;
    }
    let interval = reset_delay
        .saturating_add(remaining.saturating_sub(1))
        .checked_div(remaining)
        .unwrap_or(fallback_secs);
    interval.clamp(min_interval_secs, fallback_secs)
}

/// Reads an active cooldown shared by all API/scanner replicas.
pub async fn host_cooldown_until(
    pool: &PgPool,
    key: HostRateLimitKey,
) -> ServerResult<Option<DateTime<Utc>>> {
    let (host, auth_scope, channel) = key.parts()?;
    let cooldown_until: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT cooldown_until
         FROM outbound_host_rate_limits
         WHERE host = $1 AND auth_scope = $2 AND channel = $3
           AND cooldown_until > now()",
    )
    .bind(host)
    .bind(auth_scope)
    .bind(channel)
    .fetch_optional(pool)
    .await?;
    Ok(cooldown_until)
}

/// Reserves one provider request slot. `Ok(Some(time))` means the caller must wait until `time`.
pub async fn reserve_host_request(
    pool: &PgPool,
    key: HostRateLimitKey,
    min_interval_secs: u64,
) -> ServerResult<Option<DateTime<Utc>>> {
    reserve_host_request_with_reason(pool, key, min_interval_secs)
        .await
        .map(|rejection| rejection.map(|rejection| rejection.retry_at))
}

/// Reserves a fixed-interval provider request slot and preserves its rejection reason.
pub async fn reserve_host_request_with_reason(
    pool: &PgPool,
    key: HostRateLimitKey,
    min_interval_secs: u64,
) -> ServerResult<Option<RateLimitRejection>> {
    reserve_host_request_slot(pool, key, Some(min_interval_secs), None).await
}

/// Reserves an API request slot using the persisted provider budget and request priority.
pub async fn reserve_host_api_request(
    pool: &PgPool,
    key: HostRateLimitKey,
    priority: RequestPriority,
) -> ServerResult<Option<RateLimitRejection>> {
    if key.channel != RateLimitChannel::Api {
        return Err(ServerError::Config(
            "adaptive provider request reservation requires the API channel".to_string(),
        ));
    }
    reserve_host_request_slot(pool, key, None, Some(priority)).await
}

async fn reserve_host_request_slot(
    pool: &PgPool,
    key: HostRateLimitKey,
    min_interval_secs: Option<u64>,
    priority: Option<RequestPriority>,
) -> ServerResult<Option<RateLimitRejection>> {
    let fixed_interval_secs = if let Some(interval) = min_interval_secs {
        if !(1..=86_400).contains(&interval) {
            return Err(ServerError::Config(
                "provider request interval must be between 1 second and 86400 seconds".to_string(),
            ));
        }
        Some(i64::try_from(interval).map_err(|_| {
            ServerError::Config("provider request interval is out of range".to_string())
        })?)
    } else {
        None
    };
    if fixed_interval_secs.is_some() == priority.is_some() {
        return Err(ServerError::Config(
            "provider request reservation requires either a fixed interval or an API priority"
                .to_string(),
        ));
    }

    let (host, auth_scope, channel) = key.parts()?;
    let mut tx = pool.begin().await?;
    lock_rate_limit_bucket(&mut tx, key).await?;
    let state: Option<HostRequestState> = sqlx::query_as(
        "SELECT cooldown_until, next_request_at,
                rate_limit_remaining, rate_limit_reset_at, last_status
         FROM outbound_host_rate_limits
         WHERE host = $1 AND auth_scope = $2 AND channel = $3",
    )
    .bind(host)
    .bind(&auth_scope)
    .bind(channel)
    .fetch_optional(&mut *tx)
    .await?;
    let now = Utc::now();

    let policy =
        request_policy_for_reservation(key, state.as_ref(), fixed_interval_secs, priority, now)?;

    let min_interval_secs = match policy {
        ApiRequestPolicy::Allow { min_interval_secs } => min_interval_secs,
        ApiRequestPolicy::Defer { retry_at, reason } => {
            tx.rollback().await?;
            return Ok(Some(RateLimitRejection { retry_at, reason }));
        }
    };
    if let Some(retry_at) = state
        .as_ref()
        .and_then(|state| state.next_request_at)
        .filter(|retry_at| *retry_at > now)
    {
        tx.rollback().await?;
        return Ok(Some(RateLimitRejection {
            retry_at,
            reason: RateLimitRejectionReason::LocalPacing,
        }));
    }

    sqlx::query(
        "INSERT INTO outbound_host_rate_limits
            (host, auth_scope, channel, next_request_at)
         VALUES ($1, $2, $3, now() + ($4::bigint * interval '1 second'))
         ON CONFLICT (host, auth_scope, channel) DO UPDATE SET
            next_request_at = EXCLUDED.next_request_at,
            rate_limit_remaining = CASE
                WHEN $5::boolean
                  AND outbound_host_rate_limits.rate_limit_remaining IS NOT NULL
                    THEN GREATEST(outbound_host_rate_limits.rate_limit_remaining - 1, 0)
                ELSE outbound_host_rate_limits.rate_limit_remaining
            END,
            updated_at = now()",
    )
    .bind(host)
    .bind(auth_scope)
    .bind(channel)
    .bind(i64::try_from(min_interval_secs).map_err(|_| {
        ServerError::Config("provider request interval is out of range".to_string())
    })?)
    .bind(priority.is_some())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(None)
}

fn request_policy_for_reservation(
    key: HostRateLimitKey,
    state: Option<&HostRequestState>,
    fixed_interval_secs: Option<i64>,
    priority: Option<RequestPriority>,
    now: DateTime<Utc>,
) -> ServerResult<ApiRequestPolicy> {
    if let Some(priority) = priority {
        return Ok(adaptive_api_request_policy(
            key.scope,
            priority,
            state.and_then(|state| state.rate_limit_remaining),
            state.and_then(|state| state.rate_limit_reset_at),
            state.and_then(|state| state.cooldown_until),
            state.is_some_and(|state| state.last_status.is_some()),
            now,
        ));
    }

    let fixed_interval_secs = fixed_interval_secs.ok_or_else(|| {
        ServerError::Config("fixed provider request interval is missing".to_string())
    })?;
    let provider_reset = state.and_then(|state| {
        (state.rate_limit_remaining == Some(0))
            .then_some(state.rate_limit_reset_at)
            .flatten()
            .filter(|reset| *reset > now)
    });
    let cooldown = state.and_then(|state| state.cooldown_until.filter(|retry_at| *retry_at > now));
    if let Some(retry_at) = cooldown.or(provider_reset) {
        return Ok(ApiRequestPolicy::Defer {
            retry_at,
            reason: RateLimitRejectionReason::ProviderCooldown,
        });
    }

    Ok(ApiRequestPolicy::Allow {
        min_interval_secs: u64::try_from(fixed_interval_secs).map_err(|_| {
            ServerError::Config("provider request interval is out of range".to_string())
        })?,
    })
}

/// Records successful provider quota headers without clearing an unexpired cooldown.
pub async fn record_host_success(
    pool: &PgPool,
    key: HostRateLimitKey,
    status: u16,
    headers: &RateLimitHeaders,
) -> ServerResult<()> {
    let (host, auth_scope, channel) = key.parts()?;
    let status = i16::try_from(status)
        .map_err(|_| ServerError::Config("invalid HTTP status for rate-limit state".to_string()))?;
    let has_quota_snapshot = headers.remaining.is_some() && headers.reset_at.is_some();
    let (remaining, limit, reset_at) = if has_quota_snapshot {
        (headers.remaining, headers.limit, headers.reset_at)
    } else {
        (None, None, None)
    };
    let cooldown_until = if remaining == Some(0) {
        reset_at.filter(|reset_at| *reset_at > Utc::now())
    } else {
        None
    };

    let mut tx = pool.begin().await?;
    lock_rate_limit_bucket(&mut tx, key).await?;
    sqlx::query(
        "INSERT INTO outbound_host_rate_limits (
            host, auth_scope, channel, cooldown_until,
            rate_limit_remaining, rate_limit_limit, rate_limit_reset_at,
            consecutive_hits, last_status, last_error_code
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, 0, $8, NULL)
         ON CONFLICT (host, auth_scope, channel) DO UPDATE SET
            cooldown_until = CASE
                WHEN outbound_host_rate_limits.cooldown_until > now()
                    THEN outbound_host_rate_limits.cooldown_until
                ELSE EXCLUDED.cooldown_until
            END,
            rate_limit_remaining = CASE WHEN $9::boolean
                THEN EXCLUDED.rate_limit_remaining
                ELSE NULL
            END,
            rate_limit_limit = CASE WHEN $9::boolean
                THEN EXCLUDED.rate_limit_limit
                ELSE NULL
            END,
            rate_limit_reset_at = CASE WHEN $9::boolean
                THEN EXCLUDED.rate_limit_reset_at
                ELSE NULL
            END,
            consecutive_hits = CASE
                WHEN outbound_host_rate_limits.cooldown_until IS NULL
                  OR outbound_host_rate_limits.cooldown_until <= now()
                    THEN 0
                ELSE outbound_host_rate_limits.consecutive_hits
            END,
            last_status = EXCLUDED.last_status,
            last_error_code = NULL,
            updated_at = now()",
    )
    .bind(host)
    .bind(auth_scope)
    .bind(channel)
    .bind(cooldown_until)
    .bind(remaining.and_then(|value| i64::try_from(value).ok()))
    .bind(limit.and_then(|value| i64::try_from(value).ok()))
    .bind(reset_at)
    .bind(status)
    .bind(has_quota_snapshot)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Records a provider rate limit and returns the shared cooldown deadline.
pub async fn record_host_rate_limit(
    pool: &PgPool,
    key: HostRateLimitKey,
    status: u16,
    headers: &RateLimitHeaders,
) -> ServerResult<DateTime<Utc>> {
    let (host, auth_scope, channel) = key.parts()?;
    let status = i16::try_from(status)
        .map_err(|_| ServerError::Config("invalid HTTP status for rate-limit state".to_string()))?;
    let mut tx = pool.begin().await?;
    lock_rate_limit_bucket(&mut tx, key).await?;

    let previous_hits: Option<i32> = sqlx::query_scalar(
        "SELECT consecutive_hits
         FROM outbound_host_rate_limits
         WHERE host = $1 AND auth_scope = $2 AND channel = $3",
    )
    .bind(host)
    .bind(&auth_scope)
    .bind(channel)
    .fetch_optional(&mut *tx)
    .await?;
    let hits = previous_hits.unwrap_or(0).saturating_add(1).max(1);
    let consecutive_hits = u32::try_from(hits)
        .map_err(|_| ServerError::Config("rate-limit hit count is out of range".to_string()))?;
    let delay_secs = rate_limit_delay_secs(headers, Utc::now(), consecutive_hits);
    let jitter_bound = (delay_secs / 10).max(1);
    let jitter =
        u64::try_from(Uuid::new_v4().as_u128() % u128::from(jitter_bound + 1)).unwrap_or(0);
    let delay = delay_secs.saturating_add(jitter);
    let retry_at = Utc::now()
        .checked_add_signed(chrono::Duration::seconds(
            i64::try_from(delay).unwrap_or(i64::MAX),
        ))
        .ok_or_else(|| ServerError::Config("rate-limit cooldown is out of range".to_string()))?;

    sqlx::query(
        "INSERT INTO outbound_host_rate_limits (
            host, auth_scope, channel, cooldown_until,
            rate_limit_remaining, rate_limit_limit, rate_limit_reset_at,
            consecutive_hits, last_status, last_error_code
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'rate_limited')
         ON CONFLICT (host, auth_scope, channel) DO UPDATE SET
            cooldown_until = GREATEST(
                COALESCE(outbound_host_rate_limits.cooldown_until, EXCLUDED.cooldown_until),
                EXCLUDED.cooldown_until
            ),
            rate_limit_remaining = COALESCE(EXCLUDED.rate_limit_remaining,
                                             outbound_host_rate_limits.rate_limit_remaining),
            rate_limit_limit = COALESCE(EXCLUDED.rate_limit_limit,
                                        outbound_host_rate_limits.rate_limit_limit),
            rate_limit_reset_at = COALESCE(EXCLUDED.rate_limit_reset_at,
                                           outbound_host_rate_limits.rate_limit_reset_at),
            consecutive_hits = EXCLUDED.consecutive_hits,
            last_status = EXCLUDED.last_status,
            last_error_code = EXCLUDED.last_error_code,
            updated_at = now()",
    )
    .bind(host)
    .bind(auth_scope)
    .bind(channel)
    .bind(retry_at)
    .bind(
        headers
            .remaining
            .and_then(|value| i64::try_from(value).ok()),
    )
    .bind(headers.limit.and_then(|value| i64::try_from(value).ok()))
    .bind(headers.reset_at)
    .bind(hits)
    .bind(status)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(retry_at)
}

/// Returns the earliest expiry among active leases for a provider bucket.
pub async fn earliest_active_host_lease_expiry(
    pool: &PgPool,
    key: HostRateLimitKey,
) -> ServerResult<Option<DateTime<Utc>>> {
    let (host, auth_scope, channel) = key.parts()?;
    let expires_at: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT MIN(expires_at)
         FROM outbound_host_rate_limit_leases
         WHERE host = $1 AND auth_scope = $2 AND channel = $3
           AND expires_at > now()",
    )
    .bind(host)
    .bind(auth_scope)
    .bind(channel)
    .fetch_one(pool)
    .await?;
    Ok(expires_at)
}

/// Acquires a cross-replica lease, returning `None` when the provider bucket is full.
pub async fn try_acquire_host_lease(
    pool: &PgPool,
    key: HostRateLimitKey,
    max_concurrent: i32,
    lease_secs: i64,
) -> ServerResult<Option<HostRateLimitLease>> {
    if !(1..=64).contains(&max_concurrent) || lease_secs <= 0 {
        return Err(ServerError::Config(
            "host rate-limit lease requires concurrency 1..=64 and a positive TTL".to_string(),
        ));
    }
    let (host, auth_scope, channel) = key.parts()?;
    let mut tx = pool.begin().await?;
    lock_rate_limit_bucket(&mut tx, key).await?;

    sqlx::query(
        "DELETE FROM outbound_host_rate_limit_leases
         WHERE host = $1 AND auth_scope = $2 AND channel = $3
           AND expires_at <= now()",
    )
    .bind(host)
    .bind(&auth_scope)
    .bind(channel)
    .execute(&mut *tx)
    .await?;
    let active_leases: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)
         FROM outbound_host_rate_limit_leases
         WHERE host = $1 AND auth_scope = $2 AND channel = $3
           AND expires_at > now()",
    )
    .bind(host)
    .bind(&auth_scope)
    .bind(channel)
    .fetch_one(&mut *tx)
    .await?;
    if active_leases >= i64::from(max_concurrent) {
        tx.rollback().await?;
        return Ok(None);
    }

    let lease = HostRateLimitLease { id: Uuid::new_v4() };
    sqlx::query(
        "INSERT INTO outbound_host_rate_limit_leases
            (lease_id, host, auth_scope, channel, expires_at)
         VALUES ($1, $2, $3, $4, now() + ($5::bigint * interval '1 second'))",
    )
    .bind(lease.id)
    .bind(host)
    .bind(auth_scope)
    .bind(channel)
    .bind(lease_secs)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(lease))
}

/// Renews a live cross-replica request lease.
pub async fn renew_host_lease(
    pool: &PgPool,
    lease: HostRateLimitLease,
    lease_secs: i64,
) -> ServerResult<bool> {
    if lease_secs <= 0 {
        return Err(ServerError::Config(
            "host rate-limit lease TTL must be positive".to_string(),
        ));
    }
    let result = sqlx::query(
        "UPDATE outbound_host_rate_limit_leases
         SET expires_at = now() + ($2::bigint * interval '1 second')
         WHERE lease_id = $1 AND expires_at > now()",
    )
    .bind(lease.id)
    .bind(lease_secs)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Releases a request lease; an already expired lease is harmless.
pub async fn release_host_lease(pool: &PgPool, lease: HostRateLimitLease) -> ServerResult<()> {
    sqlx::query("DELETE FROM outbound_host_rate_limit_leases WHERE lease_id = $1")
        .bind(lease.id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Lists persisted provider quota state for the administrative health view.
pub async fn list_host_rate_limits(pool: &PgPool) -> ServerResult<Vec<HostRateLimitState>> {
    Ok(sqlx::query_as(
        "SELECT host, auth_scope, channel, cooldown_until,
                rate_limit_remaining, rate_limit_limit, rate_limit_reset_at,
                next_request_at, consecutive_hits, last_status, last_error_code, updated_at
         FROM outbound_host_rate_limits
         ORDER BY host, auth_scope, channel",
    )
    .fetch_all(pool)
    .await?)
}

async fn lock_rate_limit_bucket(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    key: HostRateLimitKey,
) -> ServerResult<()> {
    let advisory_key = key.advisory_lock_key()?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(advisory_key)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

#[derive(Debug, sqlx::FromRow)]
struct HostRequestState {
    cooldown_until: Option<DateTime<Utc>>,
    next_request_at: Option<DateTime<Utc>>,
    rate_limit_remaining: Option<i64>,
    rate_limit_reset_at: Option<DateTime<Utc>>,
    last_status: Option<i16>,
}
