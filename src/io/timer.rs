//! Timer helpers (plan section 7.2, file `timer.rs`).
//!
//! The reactor arms one `IORING_OP_TIMEOUT` per deadline with its timespec
//! embedded in the slot entry (valid until the CQE, AGENTS.md rule 3). The
//! hashed timer wheel on top of a single re-armed TIMEOUT (plan 7.2) is
//! only needed beyond ~64 live timers; this build caps live timers by the
//! slot table and per-query deadlines instead, and `docs/io-uring.md`
//! records the bound.

use std::time::Duration;

/// Default upstream query deadline (plan section 8.3: per-query 5 s split
/// into attempts).
pub const QUERY_DEADLINE: Duration = Duration::from_secs(5);

/// TCP/control connection idle timeout (plan section 7.5).
pub const CONN_IDLE: Duration = Duration::from_secs(30);

/// Control-socket per-request timeout.
pub const CTL_REQUEST: Duration = Duration::from_secs(5);

/// Upstream health re-probe interval.
pub const UPSTREAM_PROBE: Duration = Duration::from_secs(30);

/// Converts milliseconds into a `Duration` without overflow.
#[must_use]
pub fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

#[cfg(feature = "server")]
pub(crate) fn now() -> std::time::Instant {
    std::time::Instant::now()
}
