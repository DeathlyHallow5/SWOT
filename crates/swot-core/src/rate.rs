//! Shared request budget for a whole scan.
//!
//! Every module asks the same [`RateLimiter`] before it touches the network, so the total rate of a
//! scan stays at the configured requests per second no matter how many modules run in parallel.
//! Slots are handed out in order (a simple GCRA), with a small burst allowance, and waiting stops as
//! soon as the scan is cancelled.

use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("scan cancelled")]
pub struct Cancelled;

#[derive(Debug)]
pub struct RateLimiter {
    interval: Duration,
    burst: Duration,
    next: Mutex<Instant>,
    cancel: CancellationToken,
}

impl RateLimiter {
    /// `per_second` requests per second on average, up to `burst` of them back to back.
    pub fn new(per_second: u32, burst: u32, cancel: CancellationToken) -> Self {
        let interval = Duration::from_secs_f64(1.0 / f64::from(per_second.max(1)));
        Self {
            interval,
            burst: interval * burst.max(1).saturating_sub(1),
            next: Mutex::new(Instant::now()),
            cancel,
        }
        .primed()
    }

    /// Start with a full burst allowance.
    fn primed(self) -> Self {
        let now = Instant::now();
        *self.next.try_lock().expect("fresh limiter") = now.checked_sub(self.burst).unwrap_or(now);
        self
    }

    pub fn per_second(&self) -> f64 {
        1.0 / self.interval.as_secs_f64()
    }

    /// Wait for the next request slot. Fails once the scan is cancelled.
    pub async fn acquire(&self) -> Result<(), Cancelled> {
        if self.cancel.is_cancelled() {
            return Err(Cancelled);
        }
        let slot = {
            let mut next = self.next.lock().await;
            let now = Instant::now();
            // Unused time turns into burst, but never more than the allowance.
            let earliest = now.checked_sub(self.burst).unwrap_or(now);
            let slot = (*next).max(earliest);
            *next = slot + self.interval;
            slot
        };
        tokio::select! {
            _ = tokio::time::sleep_until(slot) => Ok(()),
            _ = self.cancel.cancelled() => Err(Cancelled),
        }
    }

    pub fn cancel_token(&self) -> &CancellationToken {
        &self.cancel
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn spaces_requests_after_the_burst() {
        let r = RateLimiter::new(10, 3, CancellationToken::new());
        let t0 = Instant::now();
        for _ in 0..3 {
            r.acquire().await.unwrap();
        }
        assert!(
            t0.elapsed() < Duration::from_millis(5),
            "burst is immediate"
        );
        for _ in 0..10 {
            r.acquire().await.unwrap();
        }
        let e = t0.elapsed();
        assert!(
            e >= Duration::from_millis(990) && e < Duration::from_millis(1100),
            "{e:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_stops_waiting() {
        let c = CancellationToken::new();
        let r = std::sync::Arc::new(RateLimiter::new(1, 1, c.clone()));
        r.acquire().await.unwrap();
        let r2 = r.clone();
        let h = tokio::spawn(async move { r2.acquire().await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        c.cancel();
        assert_eq!(h.await.unwrap(), Err(Cancelled));
        assert_eq!(r.acquire().await, Err(Cancelled));
    }
}
