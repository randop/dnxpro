//! Query admission (plan section 8.2, `core/server`): per-client token
//! buckets and the global in-flight cap. Everything is bounded: the client
//! table caps at `CLIENT_CAP` entries with oldest-eviction (AGENTS.md
//! rule 18).

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Refill rate per client (queries/second).
#[expect(unreachable_pub, reason = "public API constant for controls")]
pub const RATE_PER_SEC: u32 = 200;
/// Burst size.
#[expect(unreachable_pub, reason = "public API constant for controls")]
pub const RATE_BURST: u32 = 100;
/// Client table cap.
#[expect(unreachable_pub, reason = "public API constant for controls")]
pub const CLIENT_CAP: usize = 1024;

/// Per-client token bucket admission.
#[derive(Debug)]
pub struct Admission {
    clients: HashMap<IpAddr, Bucket>,
}

/// One client bucket.
#[derive(Debug, Clone)]
struct Bucket {
    tokens: u32,
    last: Instant,
}

impl Admission {
    /// A fresh admission table.
    #[must_use]
    pub fn new() -> Self {
        Admission {
            clients: HashMap::new(),
        }
    }

    /// Whether the query from `client` may proceed (ACL already checked).
    #[must_use]
    pub fn admit(&mut self, client: IpAddr) -> bool {
        let now = Instant::now();
        let Some(bucket) = self.clients.get_mut(&client) else {
            if self.clients.len() >= CLIENT_CAP {
                // Evict the oldest entry to stay bounded.
                if let Some(oldest) = self
                    .clients
                    .iter()
                    .min_by_key(|(_, bucket)| bucket.last)
                    .map(|(ip, _)| *ip)
                {
                    self.clients.remove(&oldest);
                }
            }
            self.clients.insert(
                client,
                Bucket {
                    tokens: RATE_BURST.saturating_sub(1),
                    last: now,
                },
            );
            return true;
        };
        let elapsed = now.duration_since(bucket.last);
        let period = Duration::from_secs(1) / RATE_PER_SEC;
        let refill = u32::try_from(elapsed.as_nanos() / period.as_nanos()).unwrap_or(u32::MAX);
        bucket.tokens = bucket.tokens.saturating_add(refill).min(RATE_BURST);
        bucket.last = if bucket.tokens == RATE_BURST {
            now
        } else {
            bucket
                .last
                .checked_add(period.saturating_mul(refill))
                .unwrap_or(now)
        };
        if bucket.tokens == 0 {
            return false;
        }
        bucket.tokens = bucket.tokens.saturating_sub(1);
        true
    }

    /// Tracked client count.
    #[must_use]
    pub fn clients(&self) -> usize {
        self.clients.len()
    }
}

impl Default for Admission {
    fn default() -> Self {
        Self::new()
    }
}

/// In-flight cap check helper.
#[must_use]
#[expect(unreachable_pub, reason = "public API function for controls")]
pub fn within_inflight(in_flight: u32, cap: u32) -> bool {
    in_flight < cap
}

/// Idle window for stale buckets (test hook).
#[must_use]
#[expect(unreachable_pub, reason = "public API function for controls")]
#[expect(dead_code, reason = "test hook; unused in production builds")]
pub fn bucket_window() -> Duration {
    Duration::from_secs(60)
}
