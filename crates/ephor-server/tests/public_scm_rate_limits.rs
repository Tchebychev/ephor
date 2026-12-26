use chrono::{DateTime, Utc};
use ephor_server::integrations::rate_limit::{parse_rate_limit_headers, parse_retry_after};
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
