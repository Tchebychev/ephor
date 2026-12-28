use chrono::{DateTime, Duration, Utc};
use ephor_server::integrations::rate_limit::{
    adaptive_api_request_policy, earliest_active_host_lease_expiry, host_cooldown_until,
    is_rate_limited_response, list_host_rate_limits, parse_rate_limit_headers, parse_retry_after,
    rate_limit_delay_secs, record_host_rate_limit, record_host_success, release_host_lease,
    renew_host_lease, reserve_host_api_request, reserve_host_request,
    reserve_host_request_with_reason, try_acquire_host_lease, ApiRequestPolicy, HostRateLimitKey,
    RateLimitChannel, RateLimitHeaders, RateLimitRejectionReason, RateLimitScope, RequestPriority,
    ScmRateLimitHost,
};
use ephor_server::test_harness::TestDb;
use http::{HeaderMap, HeaderValue};

#[test]
fn retry_after_accepts_seconds_and_http_dates() {
    let now = DateTime::parse_from_rfc2822("Wed, 21 Oct 2015 07:27:00 GMT")
        .unwrap()
        .with_timezone(&Utc);

    let mut seconds = HeaderMap::new();
    seconds.insert("retry-after", HeaderValue::from_static("30"));
    assert_eq!(parse_retry_after(&seconds, now), Some(30));

    let mut date = HeaderMap::new();
    date.insert(
        "retry-after",
        HeaderValue::from_static("Wed, 21 Oct 2015 07:29:00 GMT"),
    );
    assert_eq!(parse_retry_after(&date, now), Some(120));
}

#[test]
fn provider_headers_normalize_to_one_rate_limit_snapshot() {
    let now = DateTime::parse_from_rfc2822("Wed, 21 Oct 2015 07:27:00 GMT")
        .unwrap()
        .with_timezone(&Utc);
    let reset_at = now.timestamp() + 3600;
    let mut github = HeaderMap::new();
    github.insert("x-ratelimit-limit", HeaderValue::from_static("5000"));
    github.insert("x-ratelimit-remaining", HeaderValue::from_static("0"));
    github.insert(
        "x-ratelimit-reset",
        HeaderValue::from_str(&reset_at.to_string()).unwrap(),
    );

    let parsed = parse_rate_limit_headers(&github, now);
    assert_eq!(parsed.limit, Some(5000));
    assert_eq!(parsed.remaining, Some(0));
    assert_eq!(
        parsed.reset_at.map(|reset| reset.timestamp()),
        Some(reset_at)
    );

    let mut gitlab = HeaderMap::new();
    gitlab.insert("ratelimit-limit", HeaderValue::from_static("60"));
    gitlab.insert("ratelimit-remaining", HeaderValue::from_static("12"));
    gitlab.insert(
        "ratelimit-reset",
        HeaderValue::from_str(&reset_at.to_string()).unwrap(),
    );
    gitlab.insert("retry-after", HeaderValue::from_static("45"));

    let parsed = parse_rate_limit_headers(&gitlab, now);
    assert_eq!(parsed.limit, Some(60));
    assert_eq!(parsed.remaining, Some(12));
    assert_eq!(
        parsed.reset_at.map(|reset| reset.timestamp()),
        Some(reset_at)
    );
    assert_eq!(parsed.retry_after_secs, Some(45));
}

#[test]
fn malformed_rate_limit_values_are_ignored_without_panicking() {
    let now = Utc::now();
    let mut headers = HeaderMap::new();
    headers.insert("retry-after", HeaderValue::from_static("-1"));
    headers.insert("ratelimit-limit", HeaderValue::from_static("not-a-number"));
    headers.insert(
        "ratelimit-remaining",
        HeaderValue::from_static("999999999999999999999"),
    );
    headers.insert("ratelimit-reset", HeaderValue::from_static("tomorrow"));

    assert_eq!(parse_retry_after(&headers, now), None);
    let parsed = parse_rate_limit_headers(&headers, now);
    assert_eq!(parsed.limit, None);
    assert_eq!(parsed.remaining, None);
    assert_eq!(parsed.reset_at, None);
}

#[test]
fn rate_limit_delay_respects_provider_retry_after_and_reset() {
    let now = DateTime::parse_from_rfc2822("Wed, 21 Oct 2015 07:27:00 GMT")
        .unwrap()
        .with_timezone(&Utc);
    let provider_delay = RateLimitHeaders {
        retry_after_secs: Some(86_400),
        ..RateLimitHeaders::default()
    };
    assert_eq!(rate_limit_delay_secs(&provider_delay, now, 1), 86_400);

    let reset_delay = RateLimitHeaders {
        remaining: Some(0),
        reset_at: Some(now + chrono::Duration::minutes(10)),
        ..RateLimitHeaders::default()
    };
    assert_eq!(rate_limit_delay_secs(&reset_delay, now, 1), 600);
}

#[test]
fn rate_limit_delay_uses_a_bounded_exponential_default() {
    let now = Utc::now();
    let headers = RateLimitHeaders::default();

    assert_eq!(rate_limit_delay_secs(&headers, now, 1), 60);
    assert_eq!(rate_limit_delay_secs(&headers, now, 2), 120);
    assert_eq!(rate_limit_delay_secs(&headers, now, 20), 3600);
}

#[test]
fn anonymous_api_policy_allows_a_short_burst_with_a_healthy_or_unknown_budget() {
    let now = Utc::now();
    let reset_at = now + Duration::hours(1);

    assert_eq!(
        adaptive_api_request_policy(
            RateLimitScope::Anonymous,
            RequestPriority::Interactive,
            Some(59),
            Some(reset_at),
            None,
            true,
            now,
        ),
        ApiRequestPolicy::Allow {
            min_interval_secs: 2
        }
    );
    assert_eq!(
        adaptive_api_request_policy(
            RateLimitScope::Anonymous,
            RequestPriority::Interactive,
            None,
            None,
            None,
            false,
            now,
        ),
        ApiRequestPolicy::Allow {
            min_interval_secs: 2
        }
    );
}

#[test]
fn anonymous_api_policy_smooths_low_budgets_and_falls_back_when_headers_are_missing() {
    let now = Utc::now();
    let reset_at = now + Duration::minutes(15);

    assert_eq!(
        adaptive_api_request_policy(
            RateLimitScope::Anonymous,
            RequestPriority::Interactive,
            Some(15),
            Some(reset_at),
            None,
            true,
            now,
        ),
        ApiRequestPolicy::Allow {
            min_interval_secs: 60
        }
    );
    assert_eq!(
        adaptive_api_request_policy(
            RateLimitScope::Anonymous,
            RequestPriority::Interactive,
            None,
            None,
            None,
            true,
            now,
        ),
        ApiRequestPolicy::Allow {
            min_interval_secs: 72
        }
    );
}

#[test]
fn background_requests_preserve_the_anonymous_quota_for_interactive_work() {
    let now = Utc::now();
    let reset_at = now + Duration::minutes(10);

    assert_eq!(
        adaptive_api_request_policy(
            RateLimitScope::Anonymous,
            RequestPriority::Background,
            Some(10),
            Some(reset_at),
            None,
            true,
            now,
        ),
        ApiRequestPolicy::Defer {
            retry_at: reset_at,
            reason: RateLimitRejectionReason::InteractiveReserve
        }
    );
    assert_eq!(
        adaptive_api_request_policy(
            RateLimitScope::Anonymous,
            RequestPriority::Interactive,
            Some(10),
            Some(reset_at),
            None,
            true,
            now,
        ),
        ApiRequestPolicy::Allow {
            min_interval_secs: 60
        }
    );
}

#[test]
fn authenticated_api_policy_uses_account_budget_and_obeys_provider_cooldowns() {
    let now = Utc::now();
    let reset_at = now + Duration::hours(1);

    assert_eq!(
        adaptive_api_request_policy(
            RateLimitScope::ProviderUser(42),
            RequestPriority::Interactive,
            Some(5000),
            Some(reset_at),
            None,
            true,
            now,
        ),
        ApiRequestPolicy::Allow {
            min_interval_secs: 1
        }
    );
    assert_eq!(
        adaptive_api_request_policy(
            RateLimitScope::ProviderUser(42),
            RequestPriority::Background,
            Some(25),
            Some(reset_at),
            None,
            true,
            now,
        ),
        ApiRequestPolicy::Defer {
            retry_at: reset_at,
            reason: RateLimitRejectionReason::InteractiveReserve
        }
    );
    assert_eq!(
        adaptive_api_request_policy(
            RateLimitScope::ProviderUser(42),
            RequestPriority::Interactive,
            Some(5000),
            Some(reset_at),
            Some(reset_at),
            true,
            now,
        ),
        ApiRequestPolicy::Defer {
            retry_at: reset_at,
            reason: RateLimitRejectionReason::ProviderCooldown
        }
    );
}

#[test]
fn distinguishes_provider_limits_from_permission_denials_and_graphql_errors() {
    let now = Utc::now();
    let mut exhausted = HeaderMap::new();
    exhausted.insert("x-ratelimit-remaining", HeaderValue::from_static("0"));

    assert!(is_rate_limited_response(
        403,
        &exhausted,
        "API rate limit exceeded",
        now
    ));
    assert!(is_rate_limited_response(
        200,
        &exhausted,
        "API rate limit exceeded",
        now
    ));
    assert!(!is_rate_limited_response(
        403,
        &HeaderMap::new(),
        "Resource not accessible by integration",
        now
    ));
}

#[tokio::test]
async fn provider_cooldowns_and_leases_are_shared_in_postgres() {
    let Some(db) = TestDb::with_migrations().await else {
        return;
    };
    let pool = db.pool();
    let key = HostRateLimitKey {
        host: ScmRateLimitHost::GitHub,
        scope: RateLimitScope::Anonymous,
        channel: RateLimitChannel::Api,
    };

    let first = try_acquire_host_lease(pool, key, 1, 60)
        .await
        .expect("acquire first host lease")
        .expect("first lease should be available");
    assert!(
        try_acquire_host_lease(pool, key, 1, 60)
            .await
            .expect("check second host lease")
            .is_none(),
        "concurrency limit is enforced across database clients"
    );
    assert!(renew_host_lease(pool, first, 60)
        .await
        .expect("renew host lease"));
    release_host_lease(pool, first)
        .await
        .expect("release first host lease");
    assert!(try_acquire_host_lease(pool, key, 1, 60)
        .await
        .expect("acquire host lease after release")
        .is_some());

    let headers = RateLimitHeaders {
        limit: Some(60),
        remaining: Some(0),
        retry_after_secs: Some(60),
        ..RateLimitHeaders::default()
    };
    let retry_at = record_host_rate_limit(pool, key, 429, &headers)
        .await
        .expect("record provider rate limit");
    assert!(retry_at > Utc::now());
    assert!(host_cooldown_until(pool, key)
        .await
        .expect("read shared cooldown")
        .is_some());
    assert_eq!(
        list_host_rate_limits(pool)
            .await
            .expect("read host rate-limit state")
            .len(),
        1
    );

    sqlx::query(
        "UPDATE outbound_host_rate_limits
         SET cooldown_until = now() - INTERVAL '1 second'
         WHERE host = 'github.com' AND auth_scope = 'anonymous' AND channel = 'api'",
    )
    .execute(pool)
    .await
    .expect("expire test cooldown");
    record_host_success(
        pool,
        key,
        200,
        &RateLimitHeaders {
            limit: Some(60),
            remaining: Some(59),
            ..RateLimitHeaders::default()
        },
    )
    .await
    .expect("record provider success");
    assert!(host_cooldown_until(pool, key)
        .await
        .expect("read expired cooldown")
        .is_none());

    db.cleanup().await;
}

#[tokio::test]
async fn api_request_spacing_is_shared_across_provider_clients() {
    let Some(db) = TestDb::with_migrations().await else {
        return;
    };
    let pool = db.pool();
    let key = HostRateLimitKey {
        host: ScmRateLimitHost::GitHub,
        scope: RateLimitScope::Anonymous,
        channel: RateLimitChannel::Api,
    };

    let (first, second) = tokio::join!(
        reserve_host_request(pool, key, 72),
        reserve_host_request(pool, key, 72)
    );
    let first = first.expect("reserve first API request");
    let second = second.expect("reserve concurrent API request");
    assert_ne!(
        first.is_some(),
        second.is_some(),
        "exactly one concurrent request reserves the shared slot"
    );
    let retry_at = first.or(second).expect("one request must wait");
    assert!(retry_at > Utc::now());

    sqlx::query(
        "UPDATE outbound_host_rate_limits
         SET next_request_at = now() - INTERVAL '1 second'
         WHERE host = 'github.com' AND auth_scope = 'anonymous' AND channel = 'api'",
    )
    .execute(pool)
    .await
    .expect("expire API request spacing");
    assert!(reserve_host_request(pool, key, 72)
        .await
        .expect("reserve after interval")
        .is_none());

    db.cleanup().await;
}

#[tokio::test]
async fn adaptive_api_slots_are_shared_and_keep_anonymous_budget_for_interactive_requests() {
    let Some(db) = TestDb::with_migrations().await else {
        return;
    };
    let pool = db.pool();
    let key = HostRateLimitKey {
        host: ScmRateLimitHost::GitHub,
        scope: RateLimitScope::Anonymous,
        channel: RateLimitChannel::Api,
    };
    record_host_success(
        pool,
        key,
        200,
        &RateLimitHeaders {
            limit: Some(60),
            remaining: Some(59),
            reset_at: Some(Utc::now() + Duration::hours(1)),
            ..RateLimitHeaders::default()
        },
    )
    .await
    .expect("seed a healthy anonymous provider budget");

    let (first, second) = tokio::join!(
        reserve_host_api_request(pool, key, RequestPriority::Interactive),
        reserve_host_api_request(pool, key, RequestPriority::Interactive)
    );
    let first = first.expect("reserve first adaptive API request");
    let second = second.expect("reserve concurrent adaptive API request");
    assert_ne!(
        first.is_some(),
        second.is_some(),
        "concurrent API clients share one adaptive request slot"
    );
    let local_rejection = first
        .or(second)
        .expect("one concurrent request must wait for local pacing");
    assert_eq!(
        local_rejection.reason,
        RateLimitRejectionReason::LocalPacing
    );

    sqlx::query(
        "UPDATE outbound_host_rate_limits
         SET next_request_at = now() - INTERVAL '1 second',
             rate_limit_remaining = 10,
             rate_limit_reset_at = now() + INTERVAL '10 minutes'
         WHERE host = 'github.com' AND auth_scope = 'anonymous' AND channel = 'api'",
    )
    .execute(pool)
    .await
    .expect("seed the interactive reserve boundary");

    let background = reserve_host_api_request(pool, key, RequestPriority::Background)
        .await
        .expect("background reservation");
    assert!(matches!(
        background,
        Some(rejection)
            if rejection.reason == RateLimitRejectionReason::InteractiveReserve
                && rejection.retry_at > Utc::now()
    ));

    assert!(
        reserve_host_api_request(pool, key, RequestPriority::Interactive)
            .await
            .expect("interactive request uses its reserved budget")
            .is_none()
    );
    db.cleanup().await;
}

#[tokio::test]
async fn headerless_success_clears_stale_quota_and_uses_conservative_pacing() {
    let Some(db) = TestDb::with_migrations().await else {
        return;
    };
    let pool = db.pool();
    let key = HostRateLimitKey {
        host: ScmRateLimitHost::GitHub,
        scope: RateLimitScope::Anonymous,
        channel: RateLimitChannel::Api,
    };

    record_host_success(
        pool,
        key,
        200,
        &RateLimitHeaders {
            limit: Some(60),
            remaining: Some(50),
            reset_at: Some(Utc::now() + Duration::hours(1)),
            ..RateLimitHeaders::default()
        },
    )
    .await
    .expect("seed a known provider quota");
    sqlx::query(
        "UPDATE outbound_host_rate_limits
         SET next_request_at = now() - INTERVAL '1 second'
         WHERE host = 'github.com' AND auth_scope = 'anonymous' AND channel = 'api'",
    )
    .execute(pool)
    .await
    .expect("allow the next request slot");

    record_host_success(pool, key, 200, &RateLimitHeaders::default())
        .await
        .expect("record a response without provider quota headers");

    let quota_state: (Option<i64>, Option<i64>, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT rate_limit_remaining, rate_limit_limit, rate_limit_reset_at
         FROM outbound_host_rate_limits
         WHERE host = 'github.com' AND auth_scope = 'anonymous' AND channel = 'api'",
    )
    .fetch_one(pool)
    .await
    .expect("read the cleared provider quota snapshot");
    assert_eq!(quota_state, (None, None, None));

    assert!(
        reserve_host_api_request(pool, key, RequestPriority::Interactive)
            .await
            .expect("reserve with unknown provider quota")
            .is_none()
    );
    let next_interval: f64 = sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM (next_request_at - now()))::double precision
         FROM outbound_host_rate_limits
         WHERE host = 'github.com' AND auth_scope = 'anonymous' AND channel = 'api'",
    )
    .fetch_one(pool)
    .await
    .expect("read the conservative fallback interval");
    assert!(
        (70.0..=72.0).contains(&next_interval),
        "anonymous requests without quota headers use the 72-second fallback, got {next_interval}"
    );

    db.cleanup().await;
}

#[tokio::test]
async fn active_host_lease_retry_uses_the_earliest_expiry() {
    let Some(db) = TestDb::with_migrations().await else {
        return;
    };
    let pool = db.pool();
    let key = HostRateLimitKey {
        host: ScmRateLimitHost::GitHub,
        scope: RateLimitScope::Anonymous,
        channel: RateLimitChannel::Git,
    };
    let lease = try_acquire_host_lease(pool, key, 1, 120)
        .await
        .expect("acquire public Git lease")
        .expect("first public Git request owns the lease");

    let retry_at = earliest_active_host_lease_expiry(pool, key)
        .await
        .expect("read active lease expiry")
        .expect("active lease has an expiry");
    assert!(
        retry_at > Utc::now() + Duration::seconds(90),
        "retry should wait for the active lease, got {retry_at}"
    );

    release_host_lease(pool, lease)
        .await
        .expect("release public Git lease");
    assert!(earliest_active_host_lease_expiry(pool, key)
        .await
        .expect("read released lease state")
        .is_none());

    db.cleanup().await;
}

#[tokio::test]
async fn fixed_provider_slots_distinguish_local_pacing_from_provider_cooldown() {
    let Some(db) = TestDb::with_migrations().await else {
        return;
    };
    let pool = db.pool();
    let key = HostRateLimitKey {
        host: ScmRateLimitHost::GitHub,
        scope: RateLimitScope::Anonymous,
        channel: RateLimitChannel::Git,
    };

    assert!(reserve_host_request_with_reason(pool, key, 72)
        .await
        .expect("reserve initial Git request")
        .is_none());
    let local_rejection = reserve_host_request_with_reason(pool, key, 72)
        .await
        .expect("reserve concurrent Git request")
        .expect("local pacing should reject a second request");
    assert_eq!(
        local_rejection.reason,
        RateLimitRejectionReason::LocalPacing
    );

    record_host_rate_limit(
        pool,
        key,
        429,
        &RateLimitHeaders {
            retry_after_secs: Some(60),
            ..RateLimitHeaders::default()
        },
    )
    .await
    .expect("record a public Git provider rate limit");
    let provider_rejection = reserve_host_request_with_reason(pool, key, 72)
        .await
        .expect("reserve during provider cooldown")
        .expect("provider cooldown should reject the request");
    assert_eq!(
        provider_rejection.reason,
        RateLimitRejectionReason::ProviderCooldown
    );

    db.cleanup().await;
}

#[tokio::test]
async fn api_request_spacing_rejects_unsafe_intervals_without_database_access() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://localhost/ephor_test")
        .expect("construct lazy pool");
    let key = HostRateLimitKey {
        host: ScmRateLimitHost::GitHub,
        scope: RateLimitScope::Anonymous,
        channel: RateLimitChannel::Api,
    };

    for interval in [0, 86_401] {
        assert!(
            reserve_host_request(&pool, key, interval).await.is_err(),
            "interval {interval} must be rejected before attempting a database connection"
        );
    }
}
