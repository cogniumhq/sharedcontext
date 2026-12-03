//! Rate-limit awareness: a token bucket for content-creating requests (GitHub's secondary limit is
//! ~80 POST/PATCH/PUT/DELETE per minute, 500 per hour) and `Retry-After` / `x-ratelimit-reset`
//! honouring for the primary and secondary limits.

use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::Instant;

#[derive(Clone, Debug)]
pub struct LimitConfig {
    /// Content-creating requests allowed per `window`. GitHub documents ~80/min; default 60/min.
    pub writes_per_window: u32,
    pub window: Duration,
    /// Max retries on 403/429 with a `Retry-After` or an exhausted primary limit.
    pub max_retries: u32,
    /// Upper bound on one sleep (a far `x-ratelimit-reset` is capped, then retried).
    pub max_sleep: Duration,
}

impl Default for LimitConfig {
    fn default() -> Self {
        LimitConfig {
            writes_per_window: 60,
            window: Duration::from_secs(60),
            max_retries: 3,
            max_sleep: Duration::from_secs(120),
        }
    }
}

/// A token bucket over tokio time: `writes_per_window` tokens refilled continuously.
#[derive(Debug)]
pub struct TokenBucket {
    capacity: f64,
    refill_per_sec: f64,
    state: Mutex<(f64, Instant)>,
}

impl TokenBucket {
    pub fn new(cfg: &LimitConfig) -> Self {
        let cap = cfg.writes_per_window.max(1) as f64;
        TokenBucket {
            capacity: cap,
            refill_per_sec: cap / cfg.window.as_secs_f64().max(0.001),
            state: Mutex::new((cap, Instant::now())),
        }
    }

    /// Wait until one token is available, then take it.
    pub async fn acquire(&self) {
        loop {
            let wait = {
                let mut st = self.state.lock().await;
                let now = Instant::now();
                let elapsed = now.duration_since(st.1).as_secs_f64();
                st.0 = (st.0 + elapsed * self.refill_per_sec).min(self.capacity);
                st.1 = now;
                if st.0 >= 1.0 {
                    st.0 -= 1.0;
                    return;
                }
                Duration::from_secs_f64((1.0 - st.0) / self.refill_per_sec)
            };
            tokio::time::sleep(wait).await;
        }
    }

    /// Tokens currently available (rounded down); for tests and metrics.
    pub async fn available(&self) -> u32 {
        let mut st = self.state.lock().await;
        let now = Instant::now();
        let elapsed = now.duration_since(st.1).as_secs_f64();
        st.0 = (st.0 + elapsed * self.refill_per_sec).min(self.capacity);
        st.1 = now;
        st.0.floor() as u32
    }
}

/// How long to back off after a limited response, from its headers (RFC 9110 `Retry-After` in
/// seconds, or GitHub's `x-ratelimit-remaining: 0` + `x-ratelimit-reset` epoch seconds).
pub fn backoff_from_headers(status: u16, headers: &reqwest::header::HeaderMap, now_unix: u64, cfg: &LimitConfig) -> Option<Duration> {
    if status != 403 && status != 429 {
        return None;
    }
    if let Some(v) = headers.get("retry-after").and_then(|v| v.to_str().ok()) {
        if let Ok(secs) = v.trim().parse::<u64>() {
            return Some(Duration::from_secs(secs).min(cfg.max_sleep));
        }
    }
    let remaining = headers.get("x-ratelimit-remaining").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<u64>().ok());
    if remaining == Some(0) {
        let reset = headers.get("x-ratelimit-reset").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<u64>().ok());
        let secs = reset.map(|r| r.saturating_sub(now_unix)).unwrap_or(60);
        return Some(Duration::from_secs(secs.max(1)).min(cfg.max_sleep));
    }
    if status == 429 {
        return Some(Duration::from_secs(60).min(cfg.max_sleep));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderValue};

    #[test]
    fn retry_after_wins() {
        let mut h = HeaderMap::new();
        h.insert("retry-after", HeaderValue::from_static("7"));
        let cfg = LimitConfig::default();
        assert_eq!(backoff_from_headers(403, &h, 0, &cfg), Some(Duration::from_secs(7)));
        assert_eq!(backoff_from_headers(200, &h, 0, &cfg), None);
    }

    #[test]
    fn primary_reset_is_capped() {
        let mut h = HeaderMap::new();
        h.insert("x-ratelimit-remaining", HeaderValue::from_static("0"));
        h.insert("x-ratelimit-reset", HeaderValue::from_static("10000"));
        let cfg = LimitConfig { max_sleep: Duration::from_secs(30), ..Default::default() };
        assert_eq!(backoff_from_headers(403, &h, 1000, &cfg), Some(Duration::from_secs(30)));
        assert_eq!(backoff_from_headers(403, &HeaderMap::new(), 0, &cfg), None);
    }

    #[tokio::test(start_paused = true)]
    async fn bucket_refills_over_time() {
        let cfg = LimitConfig { writes_per_window: 2, window: Duration::from_secs(2), ..Default::default() };
        let b = TokenBucket::new(&cfg);
        b.acquire().await;
        b.acquire().await;
        assert_eq!(b.available().await, 0);
        let t0 = Instant::now();
        b.acquire().await; // must wait ~1 s for one token
        assert!(Instant::now().duration_since(t0) >= Duration::from_millis(900));
    }
}
