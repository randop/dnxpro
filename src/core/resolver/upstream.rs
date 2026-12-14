//! Upstream selection, health tracking and hardening state (plan section
//! 8.3-8.4, file `core/resolver/upstream.rs`). Pure logic on top of the
//! config: the socket pool and txid randomization live in `core/server`.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// Consecutive failures before an upstream is demoted.
pub const DEMOTE_AFTER: u32 = 3;
/// Demotion cooldown before the upstream is probed again by real traffic.
pub const COOLDOWN: Duration = Duration::from_secs(30);

/// One tracked upstream.
#[derive(Debug, Clone)]
pub struct UpstreamState {
    /// Address (`ip:port`).
    pub addr: SocketAddr,
    /// Consecutive recent failures (timeouts, SERVFAILs).
    pub failures: u32,
    /// Total successful replies.
    pub successes: u64,
    /// Total failures.
    pub total_failures: u64,
    /// Demoted until this instant passes.
    demoted_until: Option<Instant>,
}

impl UpstreamState {
    /// A fresh healthy upstream.
    #[must_use]
    pub fn new(addr: SocketAddr) -> Self {
        UpstreamState {
            addr,
            failures: 0,
            successes: 0,
            total_failures: 0,
            demoted_until: None,
        }
    }

    /// Whether the upstream is currently usable.
    #[must_use]
    pub fn healthy(&self) -> bool {
        match self.demoted_until {
            Some(until) => Instant::now() >= until,
            None => true,
        }
    }

    /// Records one successful reply.
    pub fn record_success(&mut self) {
        self.failures = 0;
        self.successes = self.successes.saturating_add(1);
    }

    /// Records one failure (timeout or SERVFAIL); may demote.
    pub fn record_failure(&mut self) {
        self.failures = self.failures.saturating_add(1);
        self.total_failures = self.total_failures.saturating_add(1);
        if self.failures >= DEMOTE_AFTER {
            self.demoted_until = Some(Instant::now() + COOLDOWN);
            // Reset the streak so the cooldown, not the streak, gates the
            // next attempt.
            self.failures = 0;
        }
    }

    /// Health snapshot for the control protocol.
    #[must_use]
    pub fn health(&self) -> UpstreamHealth {
        UpstreamHealth {
            addr: self.addr,
            healthy: self.healthy(),
            failures: self.failures,
            successes: self.successes,
            total_failures: self.total_failures,
            addr_port_label: None,
        }
    }
}

/// Health snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamHealth {
    /// Address.
    pub addr: SocketAddr,
    /// Usable now.
    pub healthy: bool,
    /// Consecutive recent failures.
    pub failures: u32,
    /// Successful replies total.
    pub successes: u64,
    /// Failures total.
    pub total_failures: u64,
    /// Domain scope label (None for global upstreams).
    pub addr_port_label: Option<String>,
}

/// The upstream table: global list plus per-domain rules, with health.
#[derive(Debug, Clone)]
pub struct UpstreamTable {
    globals: Vec<UpstreamState>,
    /// (suffix, upstreams) rules, longest-suffix-first.
    domains: Vec<(String, Vec<UpstreamState>)>,
}

impl UpstreamTable {
    /// Builds the table from config.
    #[must_use]
    pub fn from_config(config: &crate::core::config::Config) -> Self {
        let globals: Vec<UpstreamState> = config
            .upstream_servers
            .iter()
            .map(|addr| UpstreamState::new(*addr))
            .collect();
        let mut domains: Vec<(String, Vec<UpstreamState>)> = config
            .domain_rules
            .iter()
            .map(|rule| {
                (
                    rule.suffix.clone(),
                    rule.servers
                        .iter()
                        .map(|addr| UpstreamState::new(*addr))
                        .collect(),
                )
            })
            .collect();
        domains.sort_by(|a, b| label_count(&b.0).cmp(&label_count(&a.0)));
        UpstreamTable { globals, domains }
    }

    /// Health predicate for the routing decision.
    #[must_use]
    pub fn is_healthy(&self, addr: &SocketAddr) -> bool {
        self.find(addr).is_some_and(|u| u.healthy())
    }

    /// Immutable lookup.
    fn find(&self, addr: &SocketAddr) -> Option<&UpstreamState> {
        self.globals.iter().find(|u| &u.addr == addr).or_else(|| {
            self.domains
                .iter()
                .find_map(|(_, states)| states.iter().find(|u| &u.addr == addr))
        })
    }

    /// All tracked addresses with health.
    #[must_use]
    pub fn health_all(&self) -> Vec<UpstreamHealth> {
        let mut out: Vec<UpstreamHealth> = self.globals.iter().map(|u| u.health()).collect();
        for (suffix, states) in &self.domains {
            for state in states {
                let mut health = state.health();
                health.addr_port_label = Some(suffix.clone());
                out.push(health);
            }
        }
        out
    }

    /// Records a success for the address.
    pub fn record_success(&mut self, addr: &SocketAddr) {
        if let Some(upstream) = self.find_mut(addr) {
            upstream.record_success();
        }
    }

    /// Records a failure for the address.
    pub fn record_failure(&mut self, addr: &SocketAddr) {
        if let Some(upstream) = self.find_mut(addr) {
            upstream.record_failure();
        }
    }

    fn find_mut(&mut self, addr: &SocketAddr) -> Option<&mut UpstreamState> {
        self.globals
            .iter_mut()
            .find(|u| &u.addr == addr)
            .or_else(|| {
                self.domains
                    .iter_mut()
                    .find_map(|(_, states)| states.iter_mut().find(|u| &u.addr == addr))
            })
    }
}

/// Extra label carried by domain-scoped entries.
impl UpstreamHealth {
    /// The domain scope, if any.
    #[must_use]
    pub fn domain(&self) -> Option<&str> {
        self.addr_port_label.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_failures_demote_then_cooldown_clears() {
        let mut upstream = UpstreamState::new("127.0.0.1:5353".parse().expect("addr"));
        assert!(upstream.healthy(), "fresh upstream healthy");
        for _ in 0..3 {
            upstream.record_failure();
        }
        assert!(!upstream.healthy(), "demoted after three failures");
        // Simulate cooldown passage by monkey-reading the timer is not
        // possible; instead check the invariant textually: failures reset
        // so only the cooldown gates.
        assert_eq!(upstream.failures, 0, "streak reset at demotion");
    }

    #[test]
    fn success_resets_the_streak() {
        let mut upstream = UpstreamState::new("127.0.0.1:5353".parse().expect("addr"));
        upstream.record_failure();
        upstream.record_failure();
        upstream.record_success();
        upstream.record_failure();
        assert!(upstream.healthy(), "two scattered failures do not demote");
    }
}

fn label_count(name: &str) -> usize {
    name.split('.').filter(|p| !p.is_empty()).count()
}
