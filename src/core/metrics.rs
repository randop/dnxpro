//! Bounded in-process metrics and the RAM query log.
//!
//! Metrics are cumulative counters plus a fixed latency histogram. The query
//! log is an optional bounded ring; it is never written to storage by default.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Histogram bucket ceilings in microseconds.
pub const LATENCY_BUCKETS_MICROS: &[u64] = &[
    50,
    100,
    250,
    500,
    1_000,
    2_500,
    5_000,
    10_000,
    25_000,
    50_000,
    100_000,
    250_000,
    500_000,
    1_000_000,
    5_000_000,
    10_000_000,
    u64::MAX,
];

macro_rules! counters {
    ($($field:ident => $name:literal),+ $(,)?) => {
        /// Cumulative counters.
        #[derive(Debug, Default)]
        pub struct Counters {
            $(pub $field: AtomicU64,)+
        }

        impl Counters {
            /// Render counters in protocol order.
            #[must_use]
            pub fn snapshot(&self) -> Vec<(String, u64)> {
                vec![$( ($name.to_owned(), self.$field.load(Ordering::Relaxed)) ),+]
            }
        }

impl Metrics {
            $(
                /// Increment one counter.
                pub fn $field(&self) {
                    self.counters.$field.fetch_add(1, Ordering::Relaxed);
                }
            )+
        }
    };
}

counters! {
    queries => "queries",
    answers => "answers",
    local_answers => "answers_local",
    forwarded => "answers_forwarded",
    nxdomain => "answers_nxdomain",
    nodata => "answers_nodata",
    servfail => "answers_servfail",
    refused => "answers_refused",
    formerr => "answers_formerr",
    notimp => "answers_notimp",
    acl_denied => "acl_denied",
    rate_limited => "rate_limited",
    malformed => "malformed_queries",
    truncated => "responses_truncated",
    tcp_fallback => "tcp_fallbacks",
    upstream_timeouts => "upstream_timeouts",
    upstream_failures => "upstream_failures",
    index_reloads => "index_reloads",
    commits => "storage_commits",
    dropped => "dropped_queries",
}

/// One optional query-log entry.
#[derive(Clone, Debug)]
pub struct QueryLogEntry {
    /// Client address text.
    pub client: String,
    /// Query name.
    pub name: String,
    /// Query type mnemonic.
    pub qtype: String,
    /// Answer source (`local`, `forward`, `error`).
    pub source: &'static str,
    /// Response code.
    pub rcode: u8,
    /// Elapsed microseconds.
    pub elapsed_micros: u64,
    /// Monotonic sequence number for ordering.
    pub sequence: u64,
}

/// Metrics registry shared by the pipeline and control plane.
#[derive(Debug)]
pub struct Metrics {
    /// Counter set.
    pub counters: Counters,
    latency: Vec<AtomicU64>,
    started: Instant,
    query_log: Mutex<VecDeque<QueryLogEntry>>,
    query_log_capacity: std::sync::atomic::AtomicUsize,
    sequence: AtomicU64,
}

#[expect(
    clippy::expect_used,
    reason = "lock poisoning is fatal in this codebase"
)]
impl Metrics {
    /// Create metrics with an optional bounded query log.
    #[must_use]
    pub fn new(query_log_capacity: usize) -> Self {
        Self {
            counters: Counters::default(),
            latency: LATENCY_BUCKETS_MICROS
                .iter()
                .map(|_| AtomicU64::new(0))
                .collect(),
            started: Instant::now(),
            query_log: Mutex::new(VecDeque::with_capacity(query_log_capacity.min(4096))),
            query_log_capacity: query_log_capacity.into(),
            sequence: AtomicU64::new(1),
        }
    }

    /// Process uptime.
    #[must_use]
    pub fn uptime(&self) -> Duration {
        self.started.elapsed()
    }

    /// Record one query latency.
    pub fn observe(&self, elapsed: Duration) {
        let micros = u64::try_from(elapsed.as_nanos().div_ceil(1000)).unwrap_or(u64::MAX);
        let index = LATENCY_BUCKETS_MICROS
            .iter()
            .position(|ceiling| micros <= *ceiling)
            .unwrap_or(LATENCY_BUCKETS_MICROS.len() - 1);
        self.latency[index].fetch_add(1, Ordering::Relaxed);
    }

    /// Histogram snapshot.
    #[must_use]
    pub fn latency(&self) -> Vec<(u64, u64)> {
        LATENCY_BUCKETS_MICROS
            .iter()
            .zip(&self.latency)
            .map(|(ceiling, count)| (*ceiling, count.load(Ordering::Relaxed)))
            .collect()
    }

    /// Append a query-log entry when logging is enabled.
    pub fn log_query(&self, entry: QueryLogEntry) {
        let mut log = self.query_log.lock().expect("query log lock");
        let capacity = self.query_log_capacity.load(Ordering::Relaxed);
        if capacity == 0 {
            return;
        }
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
        if log.len() == capacity {
            log.pop_front();
        }
        log.push_back(QueryLogEntry { sequence, ..entry });
    }

    #[cfg(feature = "server")]
    pub(super) fn configure_log(&self, capacity: usize) {
        let mut log = self.query_log.lock().expect("query log lock");
        self.query_log_capacity.store(capacity, Ordering::Relaxed);
        if capacity == 0 {
            *log = VecDeque::new();
            return;
        }
        while log.len() > capacity {
            log.pop_front();
        }
        log.shrink_to(capacity);
    }
    /// Tail the query log, oldest first.
    #[must_use]
    pub fn query_log(&self, limit: usize) -> Vec<QueryLogEntry> {
        let log = self.query_log.lock().expect("query log lock");
        let limit = limit.clamp(1, 4096).min(log.len());
        log.iter().skip(log.len() - limit).cloned().collect()
    }

    /// Resident set size in bytes from `/proc/self/status`, when available.
    #[must_use]
    pub fn rss_bytes(&self) -> u64 {
        read_proc_value("/proc/self/status", "VmRSS:").unwrap_or(0) * 1024
    }

    /// Number of open file descriptors from `/proc/self/fd`, when available.
    #[must_use]
    pub fn open_fds(&self) -> u32 {
        std::fs::read_dir("/proc/self/fd")
            .map(|entries| u32::try_from(entries.count()).unwrap_or(u32::MAX))
            .unwrap_or(0)
    }

    /// Format a compact text summary for logs.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut output = String::new();
        for (name, value) in self.counters.snapshot() {
            let _ = write!(output, "{name}={value} ");
        }
        output.trim_end().to_owned()
    }
}

fn read_proc_value(path: &str, key: &str) -> Option<u64> {
    let text = std::fs::read_to_string(path).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_and_counters() {
        let metrics = Metrics::new(2);
        metrics.observe(Duration::from_micros(40));
        metrics.observe(Duration::from_millis(2));
        metrics.observe(Duration::from_secs(10));
        metrics.observe(Duration::from_micros(10_000_001));
        let histogram = metrics.latency();
        assert_eq!(histogram[15..], [(10_000_000, 1), (u64::MAX, 1)]);
        assert_eq!(histogram[0].1, 1);
        assert_eq!(histogram[5].1, 1);
        metrics.queries();
        assert_eq!(metrics.counters.queries.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn query_log_is_bounded() {
        let metrics = Metrics::new(2);
        for index in 0..5 {
            metrics.log_query(QueryLogEntry {
                client: "127.0.0.1".to_owned(),
                name: format!("n{index}.example"),
                qtype: "A".to_owned(),
                source: "local",
                rcode: 0,
                elapsed_micros: 1,
                sequence: 0,
            });
        }
        let entries = metrics.query_log(10);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].name, "n4.example");
        #[cfg(feature = "server")]
        {
            metrics.configure_log(1);
            assert_eq!(metrics.query_log(10)[0].sequence, 5);
            metrics.configure_log(0);
            assert!(metrics.query_log(10).is_empty());
            assert_eq!(metrics.query_log.lock().expect("log").capacity(), 0);
        }
    }
}
