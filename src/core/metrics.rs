//! Metrics counters (plan section 8, `core/metrics.rs`). RAM only: never
//! persisted to the store (AGENTS.md rule 8), exposed through the control
//! protocol and REST.

use std::collections::BTreeMap;

/// Counters, ordered by key for deterministic output (AGENTS.md:
/// determinism rule).
#[derive(Debug, Clone, Copy, Default)]
pub struct Metrics {
    /// UDP packets received on listeners.
    pub udp_received: u64,
    /// Queries admitted past the ACL.
    pub admitted: u64,
    /// Queries refused by the ACL.
    pub acl_refused: u64,
    /// Queries refused for over-limit (in-flight cap / rate limit).
    pub shed: u64,
    /// Queries answered from the admin cache.
    pub answered_local: u64,
    /// Queries forwarded upstream.
    pub forwarded: u64,
    /// Upstream replies matched and returned.
    pub upstream_replied: u64,
    /// Upstream timeouts after all attempts.
    pub upstream_timeouts: u64,
    /// Late or unsolicited upstream replies dropped.
    pub upstream_late: u64,
    /// Malformed queries answered with FORMERR or dropped.
    pub malformed: u64,
    /// TCP DNS connections accepted.
    pub tcp_accepted: u64,
    /// Control connections accepted.
    pub ctl_accepted: u64,
    /// Control requests served.
    pub ctl_requests: u64,
    /// Durable commits completed.
    pub commits: u64,
    /// Cache rebuilds (generation swaps).
    pub cache_rebuilds: u64,
    /// Commits rejected by the rate limiter.
    pub commit_rejected: u64,
}

impl Metrics {
    /// Snapshot as an ordered counter map.
    #[must_use]
    pub fn to_map(&self) -> BTreeMap<&'static str, u64> {
        let mut out = BTreeMap::new();
        out.insert("udp_received", self.udp_received);
        out.insert("admitted", self.admitted);
        out.insert("acl_refused", self.acl_refused);
        out.insert("shed", self.shed);
        out.insert("answered_local", self.answered_local);
        out.insert("forwarded", self.forwarded);
        out.insert("upstream_replied", self.upstream_replied);
        out.insert("upstream_timeouts", self.upstream_timeouts);
        out.insert("upstream_late", self.upstream_late);
        out.insert("malformed", self.malformed);
        out.insert("tcp_accepted", self.tcp_accepted);
        out.insert("ctl_accepted", self.ctl_accepted);
        out.insert("ctl_requests", self.ctl_requests);
        out.insert("commits", self.commits);
        out.insert("cache_rebuilds", self.cache_rebuilds);
        out.insert("commit_rejected", self.commit_rejected);
        out
    }
}
