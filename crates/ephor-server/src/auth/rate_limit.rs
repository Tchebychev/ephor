//! In-memory anti-bruteforce rate limiter for local authentication attempts.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const PRUNE_THRESHOLD_PER_MAP: usize = 2048;
const MAX_BUCKETS_PER_MAP: usize = 8192;

#[derive(Debug, Default)]
struct RateLimitBuckets {
    ip: HashMap<String, VecDeque<Instant>>,
    email: HashMap<String, VecDeque<Instant>>,
}

/// Fixed/sliding-window rate limiter tracking authentication attempts independently per client IP
/// and per normalized email with bounded memory per dimension.
#[derive(Debug)]
pub struct LoginRateLimiter {
    max_attempts: u32,
    window: Duration,
    max_buckets_per_map: usize,
    buckets: Mutex<RateLimitBuckets>,
}

impl LoginRateLimiter {
    /// Creates a new [`LoginRateLimiter`] permitting `max_attempts` attempts within `window`
    /// independently for each client IP and each normalized email.
    pub fn new(max_attempts: u32, window: Duration) -> Self {
        Self::with_max_buckets_per_map(max_attempts, window, MAX_BUCKETS_PER_MAP)
    }

    fn with_max_buckets_per_map(
        max_attempts: u32,
        window: Duration,
        max_buckets_per_map: usize,
    ) -> Self {
        Self {
            max_attempts: max_attempts.max(1),
            window: window.max(Duration::from_secs(1)),
            max_buckets_per_map: max_buckets_per_map.max(4),
            buckets: Mutex::new(RateLimitBuckets::default()),
        }
    }

    /// Checks whether a login attempt for `(client_ip, email)` is currently rate-limited.
    ///
    /// Returns `Ok(())` when allowed or `Err(retry_after_secs)` when throttled.
    pub fn check_allowed(&self, client_ip: &str, normalized_email: &str) -> Result<(), u64> {
        let now = Instant::now();
        let mut guard = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let max_attempts = self.max_attempts as usize;
        let ip_wait = check_map_bucket(&mut guard.ip, client_ip, now, self.window, max_attempts);
        let email_wait = check_map_bucket(
            &mut guard.email,
            normalized_email,
            now,
            self.window,
            max_attempts,
        );
        let retry_after = match (ip_wait, email_wait) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };

        let prune_threshold = PRUNE_THRESHOLD_PER_MAP.min(self.max_buckets_per_map);
        if guard.ip.len() > prune_threshold {
            prune_empty_buckets(&mut guard.ip, now, self.window);
        }
        if guard.email.len() > prune_threshold {
            prune_empty_buckets(&mut guard.email, now, self.window);
        }

        match retry_after {
            Some(secs) => Err(secs),
            None => Ok(()),
        }
    }

    /// Records a failed authentication attempt against both the client IP and normalized email.
    pub fn record_failure(&self, client_ip: &str, normalized_email: &str) {
        let now = Instant::now();
        let mut guard = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let max_attempts = self.max_attempts as usize;
        record_in_map(
            &mut guard.ip,
            client_ip,
            now,
            self.window,
            self.max_buckets_per_map,
            max_attempts,
        );
        record_in_map(
            &mut guard.email,
            normalized_email,
            now,
            self.window,
            self.max_buckets_per_map,
            max_attempts,
        );
    }

    /// Clears the per-email failure counter after a successful login.
    pub fn record_success(&self, normalized_email: &str) {
        let mut guard = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.email.remove(normalized_email);
    }
}

fn check_map_bucket(
    map: &mut HashMap<String, VecDeque<Instant>>,
    key: &str,
    now: Instant,
    window: Duration,
    max_attempts: usize,
) -> Option<u64> {
    let entries = map.get_mut(key)?;
    prune_old(entries, now, window);
    if entries.len() >= max_attempts {
        let wait = entries
            .front()
            .and_then(|oldest| window.checked_sub(now.duration_since(*oldest)))
            .map_or(1, |d| d.as_secs().max(1));
        Some(wait)
    } else {
        None
    }
}

fn record_in_map(
    map: &mut HashMap<String, VecDeque<Instant>>,
    key: &str,
    now: Instant,
    window: Duration,
    max_buckets: usize,
    max_attempts: usize,
) {
    if !map.contains_key(key) && map.len() >= max_buckets {
        prune_empty_buckets(map, now, window);
        if map.len() >= max_buckets {
            evict_one_bucket(map, max_attempts);
        }
    }
    let entries = map.entry(key.to_string()).or_default();
    prune_old(entries, now, window);
    entries.push_back(now);
}

fn prune_empty_buckets(
    buckets: &mut HashMap<String, VecDeque<Instant>>,
    now: Instant,
    window: Duration,
) {
    buckets.retain(|_, entries| {
        prune_old(entries, now, window);
        !entries.is_empty()
    });
}

/// Evicts one bucket when a map reaches its capacity, always preferring non-throttled buckets
/// over actively locked-out buckets so spray traffic cannot clear active lockouts.
fn evict_one_bucket(buckets: &mut HashMap<String, VecDeque<Instant>>, max_attempts: usize) {
    let victim = buckets
        .iter()
        .min_by_key(|(_, entries)| (entries.len() >= max_attempts, entries.back().copied()))
        .map(|(k, _)| k.clone());

    if let Some(key) = victim {
        buckets.remove(&key);
    }
}

fn prune_old(entries: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    while let Some(front) = entries.front() {
        if now.duration_since(*front) >= window {
            entries.pop_front();
        } else {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_memory_under_email_spray_while_preserving_ip_throttling() {
        let limiter = LoginRateLimiter::with_max_buckets_per_map(3, Duration::from_secs(60), 8);
        for i in 0..50 {
            limiter.record_failure("203.0.113.10", &format!("victim{i}@example.com"));
        }

        let guard = limiter.buckets.lock().expect("lock buckets");
        assert!(
            guard.email.len() <= 8,
            "expected bounded email map, got {}",
            guard.email.len()
        );
        assert!(
            guard.ip.len() <= 8,
            "expected bounded ip map, got {}",
            guard.ip.len()
        );
        drop(guard);

        assert!(
            limiter
                .check_allowed("203.0.113.10", "brand-new@example.com")
                .is_err(),
            "active IP bucket must survive email-spray eviction"
        );
    }

    #[test]
    fn preserves_locked_out_email_under_multi_ip_and_dummy_email_spray() {
        let limiter = LoginRateLimiter::with_max_buckets_per_map(3, Duration::from_secs(60), 6);
        for attempt in 0..3 {
            limiter.record_failure(&format!("198.51.100.{attempt}"), "target@example.com");
        }
        assert!(limiter
            .check_allowed("198.51.100.99", "target@example.com")
            .is_err());

        // Spray many distinct IPs and dummy emails (below threshold) to trigger eviction.
        for i in 0..50 {
            limiter.record_failure(
                &format!("203.0.113.{}", i % 250),
                &format!("dummy-{i}@example.com"),
            );
        }

        let guard = limiter.buckets.lock().expect("lock buckets");
        assert!(guard.ip.len() <= 6);
        assert!(guard.email.len() <= 6);
        drop(guard);

        assert!(
            limiter
                .check_allowed("192.0.2.1", "target@example.com")
                .is_err(),
            "actively locked-out email must not be evicted by multi-IP or dummy-email churn"
        );
    }
}
