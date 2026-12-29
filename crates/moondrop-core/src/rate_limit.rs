//! Shared async token bucket. UI limits are decimal MB/s, never megabits/s.
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::Notify, time::Instant};

// Limit individual paced writes as well as accumulated credit. A large
// caller buffer must not reassemble all its tokens into a single wire burst.
fn quantum(rate: f64) -> usize {
    (rate * 0.003).clamp(1200., 16. * 1024.).ceil() as usize
}

struct Bucket {
    bytes_per_sec: Option<f64>,
    tokens: f64,
    last: Instant,
}

struct Inner {
    bucket: Mutex<Bucket>,
    changed: Notify,
}

#[derive(Clone)]
pub struct RateLimiter(Arc<Inner>);

fn bytes_per_sec(rate: Option<f64>) -> Option<f64> {
    rate.map(|v| v * 1_000_000.0)
        .filter(|v| v.is_finite() && *v > 0.0)
}

impl RateLimiter {
    /// Start empty to avoid a burst on connection. None or a non-positive
    /// or non-finite rate disables throttling.
    pub fn new(limit_mb_per_sec: Option<f64>) -> Self {
        Self(Arc::new(Inner {
            bucket: Mutex::new(Bucket {
                bytes_per_sec: bytes_per_sec(limit_mb_per_sec),
                tokens: 0.0,
                last: Instant::now(),
            }),
            changed: Notify::new(),
        }))
    }

    pub fn limit_bytes_per_sec(&self) -> Option<f64> {
        self.0.bucket.lock().unwrap().bytes_per_sec
    }

    /// Bound the next physical write, rechecking policy between slices even
    /// on a previously unlimited connection.
    pub fn write_size(&self, remaining: usize) -> usize {
        remaining.min(self.limit_bytes_per_sec().map_or(64 * 1024, quantum))
    }

    /// Wake existing waiters immediately, including when removing the limit.
    pub fn set_limit_mb_per_sec(&self, limit: Option<f64>) {
        let mut bucket = self.0.bucket.lock().unwrap();
        let rate = bytes_per_sec(limit);
        if bucket.bytes_per_sec == rate {
            return;
        }
        bucket.bytes_per_sec = rate;
        bucket.tokens = 0.0;
        bucket.last = Instant::now();
        drop(bucket);
        self.0.changed.notify_waiters();
    }

    /// Share the same allowance across clones. No lock is held while asleep.
    pub async fn acquire(&self, mut bytes: usize) {
        while bytes != 0 {
            let changed = self.0.changed.notified();
            let delay = {
                let mut bucket = self.0.bucket.lock().unwrap();
                let Some(rate) = bucket.bytes_per_sec else {
                    return;
                };
                let now = Instant::now();
                let elapsed = now.duration_since(bucket.last).as_secs_f64();
                bucket.last = now;
                // Keep limited credit for timer overshoot, especially on Windows.
                let quantum = quantum(rate);
                let capacity = (2 * quantum) as f64;
                bucket.tokens = (bucket.tokens + elapsed * rate).min(capacity);
                let chunk = bytes.min(quantum);
                if bucket.tokens >= chunk as f64 {
                    bucket.tokens -= chunk as f64;
                    bytes -= chunk;
                    continue;
                }
                Duration::from_secs_f64(((chunk as f64 - bucket.tokens) / rate).min(60.0))
            };
            tokio::select! {
                _ = tokio::time::sleep(delay) => {},
                _ = changed => {},
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;

    #[test]
    fn paced_writes_track_rate_without_accumulating_a_whole_file_chunk() {
        let limiter = RateLimiter::new(None);
        assert_eq!(limiter.write_size(1 << 22), 65536);
        for (rate, expected) in [(0.1, 1200), (1., 3000), (10., 16384)] {
            limiter.set_limit_mb_per_sec(Some(rate));
            assert_eq!(limiter.write_size(1 << 22), expected);
            assert_eq!(limiter.write_size(71), 71);
        }
    }

    #[tokio::test]
    async fn unlimited_completes_without_yielding_and_wakes_waiters() {
        let limiter = RateLimiter::new(None);
        tokio::select! {
            biased;
            _ = limiter.acquire(usize::MAX) => {},
            _ = std::future::ready(()) => panic!("unlimited acquire yielded"),
        }
        limiter.set_limit_mb_per_sec(Some(0.000001));
        let other = limiter.clone();
        let pending = tokio::spawn(async move { other.acquire(1024).await });
        tokio::task::yield_now().await;
        assert!(!pending.is_finished());
        limiter.set_limit_mb_per_sec(None);
        timeout(Duration::from_secs(1), pending)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn shared_decimal_megabyte_rate_is_paced() {
        let limiter = RateLimiter::new(Some(1.0));
        assert_eq!(limiter.limit_bytes_per_sec(), Some(1_000_000.0));
        let clone = limiter.clone();
        let start = Instant::now();
        timeout(Duration::from_secs(3), async {
            tokio::join!(limiter.acquire(100_000), clone.acquire(100_000));
        })
        .await
        .unwrap();
        assert!(start.elapsed() >= Duration::from_millis(180));
    }
}
