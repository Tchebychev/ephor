//! Normalized rate-limit headers shared by public SCM clients.

use chrono::{DateTime, Utc};
use http::{header::RETRY_AFTER, HeaderMap};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{ServerError, ServerResult};

const DEFAULT_RETRY_DELAY_SECS: u64 = 60;
const MAX_EXPONENTIAL_BACKOFF_SECS: u64 = 60 * 60;
const MAX_PROVIDER_RETRY_SECS: u64 = 7 * 24 * 60 * 60;
/// Conservative pacing for anonymous API calls under the documented 60/hour provider limit.
pub const ANONYMOUS_API_MIN_INTERVAL_SECS: u64 = 72;
/// Authenticated API pacing stays below GitLab Free's 100/minute burst ceiling.
pub const AUTHENTICATED_API_MIN_INTERVAL_SECS: u64 = 1;
/// Avoid bursts against public Git HTTP endpoints even when API quotas do not apply.
pub const PUBLIC_GIT_MIN_INTERVAL_SECS: u64 = 1;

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
    if !(1..=86_400).contains(&min_interval_secs) {
        return Err(ServerError::Config(
            "provider request interval must be between 1 second and 86400 seconds".to_string(),
        ));
    }
    let interval_secs = i64::try_from(min_interval_secs).map_err(|_| {
        ServerError::Config("provider request interval is out of range".to_string())
    })?;
    let (host, auth_scope, channel) = key.parts()?;
    let mut tx = pool.begin().await?;
    lock_rate_limit_bucket(&mut tx, key).await?;
    let state: Option<HostRequestState> = sqlx::query_as(
        "SELECT cooldown_until, next_request_at,
                rate_limit_remaining, rate_limit_reset_at
         FROM outbound_host_rate_limits
         WHERE host = $1 AND auth_scope = $2 AND channel = $3",
    )
    .bind(host)
    .bind(&auth_scope)
    .bind(channel)
    .fetch_optional(&mut *tx)
    .await?;
    let now = Utc::now();

    if let Some(state) = state {
        let provider_reset = if state.rate_limit_remaining == Some(0) {
            state.rate_limit_reset_at.filter(|reset| *reset > now)
        } else {
            None
        };
        let retry_at = [state.cooldown_until, state.next_request_at, provider_reset]
            .into_iter()
            .flatten()
            .filter(|time| *time > now)
            .max();
        if retry_at.is_some() {
            tx.rollback().await?;
            return Ok(retry_at);
        }
    }

    sqlx::query(
        "INSERT INTO outbound_host_rate_limits
            (host, auth_scope, channel, next_request_at)
         VALUES ($1, $2, $3, now() + ($4::bigint * interval '1 second'))
         ON CONFLICT (host, auth_scope, channel) DO UPDATE SET
            next_request_at = EXCLUDED.next_request_at,
            updated_at = now()",
    )
    .bind(host)
    .bind(auth_scope)
    .bind(channel)
    .bind(interval_secs)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(None)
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
    let cooldown_until = if headers.remaining == Some(0) {
        headers.reset_at.filter(|reset_at| *reset_at > Utc::now())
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
            rate_limit_remaining = COALESCE(EXCLUDED.rate_limit_remaining,
                                             outbound_host_rate_limits.rate_limit_remaining),
            rate_limit_limit = COALESCE(EXCLUDED.rate_limit_limit,
                                        outbound_host_rate_limits.rate_limit_limit),
            rate_limit_reset_at = COALESCE(EXCLUDED.rate_limit_reset_at,
                                           outbound_host_rate_limits.rate_limit_reset_at),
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
    .bind(
        headers
            .remaining
            .and_then(|value| i64::try_from(value).ok()),
    )
    .bind(headers.limit.and_then(|value| i64::try_from(value).ok()))
    .bind(headers.reset_at)
    .bind(status)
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
                consecutive_hits, last_status, last_error_code, updated_at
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
}
