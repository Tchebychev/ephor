//! In-memory anti-bruteforce rate limiter for local authentication attempts.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Fixed/sliding-window rate limiter tracking authentication attempts per client IP and per email.
#[derive(Debug)]
pub struct LoginRateLimiter {
    max_attempts: u32,
    window: Duration,
    buckets: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl LoginRateLimiter {
    /// Creates a new [`LoginRateLimiter`] permitting `max_attempts` attempts within `window`
    /// per independent key (`ip:<addr>` and `email:<normalized>`).
    pub fn new(max_attempts: u32, window: Duration) -> Self {
        Self {
            max_attempts: max_attempts.max(1),
            window: window.max(Duration::from_secs(1)),
            buckets: Mutex::new(HashMap::new()),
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

        let ip_key = format!("ip:{client_ip}");
        let email_key = format!("email:{normalized_email}");

        let mut retry_after: Option<u64> = None;
        for key in [&ip_key, &email_key] {
            if let Some(entries) = guard.get_mut(key) {
                prune_old(entries, now, self.window);
                if entries.len() >= self.max_attempts as usize {
                    let wait = entries
                        .front()
                        .and_then(|oldest| self.window.checked_sub(now.duration_since(*oldest)))
                        .map_or(1, |d| d.as_secs().max(1));
                    retry_after = Some(retry_after.map_or(wait, |prev| prev.max(wait)));
                }
            }
        }

        // Periodically keep map bounded by dropping empty buckets.
        if guard.len() > 4096 {
            guard.retain(|_, entries| {
                prune_old(entries, now, self.window);
                !entries.is_empty()
            });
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

        for key in [
            format!("ip:{client_ip}"),
            format!("email:{normalized_email}"),
        ] {
            let entries = guard.entry(key).or_default();
            prune_old(entries, now, self.window);
            entries.push_back(now);
        }
    }

    /// Clears the per-email failure counter after a successful login.
    pub fn record_success(&self, normalized_email: &str) {
        let mut guard = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(&format!("email:{normalized_email}"));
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
