//! Conventional forwarding-resolver upstream selection: failover, strict order and all-servers.
//!
//! Every non-local query leaves the process fresh. There is no positive,
//! negative or stale cache here: TTLs belong to the upstream answer and are
//! passed through unchanged. The only retained per-upstream state is health
//! (failure counts, backoff and cumulative counters).
//!
//! Hardening: a fresh random transaction ID per attempt, an ephemeral source
//! port per attempt, a connected UDP socket (the kernel drops datagrams from
//! any other source), strict reply validation on `(id, qr, question)`, and a
//! size ceiling enforced by the codec.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::core::codec::{self, Message, Name};
use crate::core::config::{Config, ForwardMode, UpstreamSpec};

/// Cumulative and current health for one upstream.
#[derive(Clone, Debug, Default)]
pub struct HealthSnapshot {
    /// Whether the upstream is eligible for normal selection.
    pub healthy: bool,
    /// Consecutive failures (reset on success).
    pub consecutive_failures: u32,
    /// Total queries attempted.
    pub queries: u64,
    /// Timeouts.
    pub timeouts: u64,
    /// Other failures (I/O, invalid reply, SERVFAIL/REFUSED).
    pub failures: u64,
    /// Last successful round-trip in microseconds.
    pub last_latency_micros: u64,
}

#[derive(Debug, Default)]
struct Health {
    consecutive_failures: u32,
    retry_after: Option<Instant>,
    queries: u64,
    timeouts: u64,
    failures: u64,
    last_latency_micros: u64,
}

/// One upstream resolver.
#[derive(Debug)]
pub struct Upstream {
    spec: UpstreamSpec,
    address_text: String,
    address: Option<SocketAddr>,
    health: Mutex<Health>,
}

#[expect(
    clippy::expect_used,
    reason = "lock poisoning is fatal in this codebase"
)]
impl Upstream {
    fn new(spec: UpstreamSpec) -> Self {
        let address = resolve_spec(&spec);
        let address_text = spec.to_string();
        Self {
            spec,
            address_text,
            address,
            health: Mutex::new(Health::default()),
        }
    }

    /// Configured upstream in canonical spec form (for example,
    /// `192.0.2.1#53` or `[2001:db8::1]#5353`).
    #[must_use]
    pub fn address(&self) -> &str {
        &self.address_text
    }

    /// Numeric endpoint, when the host resolved at startup.
    #[must_use]
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        self.address
    }

    /// Current health view.
    #[must_use]
    pub fn health(&self) -> HealthSnapshot {
        let health = self.health.lock().expect("health lock");
        let healthy = health
            .retry_after
            .is_none_or(|until| Instant::now() >= until);
        HealthSnapshot {
            healthy,
            consecutive_failures: health.consecutive_failures,
            queries: health.queries,
            timeouts: health.timeouts,
            failures: health.failures,
            last_latency_micros: health.last_latency_micros,
        }
    }

    fn spec_string(&self) -> String {
        self.spec.to_string()
    }

    fn note_query(&self) {
        self.health.lock().expect("health lock").queries += 1;
    }

    fn note_success(&self, latency: Duration) {
        let mut health = self.health.lock().expect("health lock");
        health.consecutive_failures = 0;
        health.retry_after = None;
        health.last_latency_micros = u64::try_from(latency.as_micros()).unwrap_or(u64::MAX);
    }

    fn note_failure(&self, timeout: bool) {
        let mut health = self.health.lock().expect("health lock");
        health.consecutive_failures = health.consecutive_failures.saturating_add(1);
        if timeout {
            health.timeouts = health.timeouts.saturating_add(1);
        } else {
            health.failures = health.failures.saturating_add(1);
        }
        let exponent = health.consecutive_failures.min(6);
        let backoff = Duration::from_millis(500u64.saturating_mul(1u64 << exponent));
        health.retry_after = Some(Instant::now() + backoff.min(Duration::from_secs(30)));
    }
}

/// Forwarding failure.
#[derive(Clone, Debug)]
pub enum ForwardError {
    /// The name matched a local-only suffix and must not be forwarded.
    LocalOnly,
    /// No upstream is configured.
    NoUpstream,
    /// Every eligible upstream failed.
    NoAnswer {
        /// Last failure text for diagnostics.
        detail: String,
    },
}

impl fmt::Display for ForwardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocalOnly => f.write_str("name is local-only"),
            Self::NoUpstream => f.write_str("no upstream resolver is configured"),
            Self::NoAnswer { detail } => write!(f, "no upstream answered: {detail}"),
        }
    }
}

impl std::error::Error for ForwardError {}

/// A validated upstream reply.
#[derive(Clone, Debug)]
pub struct Forwarded {
    /// Response message, re-keyed to the client's transaction ID and question.
    pub response: Message,
    /// Configured upstream that produced it.
    pub upstream: String,
    /// Round-trip time.
    pub elapsed: Duration,
}

#[derive(Clone, Debug)]
struct DomainRoute {
    suffix: Name,
    servers: Vec<Arc<Upstream>>,
    local_only: bool,
}

/// The forwarding engine.
#[derive(Debug)]
pub struct Forwarder {
    mode: ForwardMode,
    timeout: Duration,
    tcp_fallback: bool,
    upstreams: Vec<Arc<Upstream>>,
    domains: Vec<DomainRoute>,
}

impl Forwarder {
    /// Build the engine from configuration, including optional
    /// `resolv.conf`-style upstream import.
    ///
    /// # Errors
    /// Returns a configuration error when a domain suffix or server is
    /// invalid.
    pub fn new(config: &Config) -> Result<Self, String> {
        let mut remaining = config
            .forward
            .remaining_endpoints()
            .map_err(|e| e.to_string())?;
        let mut specs: Vec<UpstreamSpec> = Vec::new();
        for text in &config.forward.upstreams {
            specs.push(crate::core::config::parse_upstream(text).map_err(|err| err.to_string())?);
        }
        if !config.forward.resolv_file.trim().is_empty() {
            match crate::io::read_text(config.forward.resolv_file.as_ref(), 65536) {
                Ok(text) => {
                    for line in text.lines() {
                        let line = line.split('#').next().unwrap_or("").trim();
                        if let Some(server) = line.strip_prefix("nameserver") {
                            let server = server.trim();
                            if !server.is_empty() {
                                if let Ok(spec) = crate::core::config::parse_upstream(server) {
                                    remaining = remaining
                                        .checked_sub(1)
                                        .ok_or("too many upstream endpoints")?;
                                    specs.push(spec);
                                }
                            }
                        }
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::InvalidData => return Err(err.to_string()),
                Err(err) => {
                    log::warn!(
                        "forward.resolv_file {} could not be read: {err}",
                        config.forward.resolv_file
                    );
                }
            }
        }

        let mut by_spec: BTreeMap<String, Arc<Upstream>> = BTreeMap::new();
        let mut upstreams = Vec::new();
        for spec in specs {
            let key = spec.to_string();
            by_spec.entry(key).or_insert_with(|| {
                let u = Arc::new(Upstream::new(spec));
                upstreams.push(Arc::clone(&u));
                u
            });
        }

        let mut domains = Vec::new();
        for domain in &config.forward.domains {
            let suffix = Name::from_ascii(&domain.suffix).map_err(|err| err.to_string())?;
            let mut servers = Vec::new();
            for text in &domain.servers {
                let spec =
                    crate::core::config::parse_upstream(text).map_err(|err| err.to_string())?;
                let upstream = by_spec
                    .get(&spec.to_string())
                    .cloned()
                    .unwrap_or_else(|| Arc::new(Upstream::new(spec)));
                servers.push(upstream);
            }
            domains.push(DomainRoute {
                suffix,
                servers,
                local_only: domain.local_only,
            });
        }
        domains.sort_by(|left, right| {
            right
                .suffix
                .label_count()
                .cmp(&left.suffix.label_count())
                .then_with(|| left.suffix.cmp(&right.suffix))
        });

        Ok(Self {
            mode: config.forward.mode,
            timeout: Duration::from_millis(u64::from(config.forward.timeout_ms)),
            tcp_fallback: config.forward.tcp_fallback,
            upstreams,
            domains,
        })
    }

    /// Configured selection mode.
    #[must_use]
    pub fn mode(&self) -> ForwardMode {
        self.mode
    }

    /// Configured upstreams in stable order.
    #[must_use]
    pub fn upstreams(&self) -> &[Arc<Upstream>] {
        &self.upstreams
    }

    /// Resolve one query through the configured upstreams.
    ///
    /// # Errors
    /// Returns [`ForwardError`] for local-only names, missing upstreams and
    /// exhausted retries.
    pub fn resolve(&self, query: &Message) -> Result<Forwarded, ForwardError> {
        let Some(question) = query.questions.first() else {
            return Err(ForwardError::NoAnswer {
                detail: "query has no question".to_owned(),
            });
        };
        let route = self.route(&question.name);
        let servers: Vec<Arc<Upstream>> = match route {
            Some(route) if route.local_only => return Err(ForwardError::LocalOnly),
            Some(route) => route.servers.clone(),
            None => self.upstreams.clone(),
        };
        if servers.is_empty() {
            return Err(ForwardError::NoUpstream);
        }
        let deadline = Instant::now() + self.timeout;
        match self.mode {
            ForwardMode::AllServers => self.resolve_all_servers(&servers, query, deadline),
            ForwardMode::Failover | ForwardMode::StrictOrder => {
                self.resolve_sequential(&servers, query, deadline)
            }
        }
    }

    fn route(&self, name: &Name) -> Option<&DomainRoute> {
        self.domains
            .iter()
            .find(|route| name.is_subdomain_of(&route.suffix))
    }

    fn resolve_sequential(
        &self,
        servers: &[Arc<Upstream>],
        query: &Message,
        deadline: Instant,
    ) -> Result<Forwarded, ForwardError> {
        let mut order: Vec<Arc<Upstream>> = Vec::with_capacity(servers.len());
        if self.mode == ForwardMode::Failover {
            // Demoted upstreams move to the back but remain probes of last
            // resort, so recovery needs no external prober.
            let (healthy, unhealthy): (Vec<_>, Vec<_>) = servers
                .iter()
                .cloned()
                .partition(|upstream| upstream.health().healthy);
            order.extend(healthy);
            order.extend(unhealthy);
        } else {
            order.extend(servers.iter().cloned());
        }
        let mut last_detail = String::from("no attempts made");
        let mut last_response: Option<(Message, String, Duration)> = None;
        let attempts = order.len();
        for (index, upstream) in order.into_iter().enumerate() {
            let now = Instant::now();
            if now >= deadline {
                last_detail = "deadline exhausted".to_owned();
                break;
            }
            let remaining = deadline.saturating_duration_since(now);
            // Split the remaining budget evenly across the attempts left so
            // a silent first upstream cannot starve failover of all time.
            let attempts_left = u32::try_from(attempts - index).unwrap_or(1).max(1);
            let budget = remaining / attempts_left;
            upstream.note_query();
            let started = Instant::now();
            let id = random_id().map_err(|e| ForwardError::NoAnswer {
                detail: e.to_string(),
            })?;
            match exchange(upstream.address, query, budget, self.tcp_fallback, id) {
                Ok(response) => {
                    let elapsed = started.elapsed();
                    match response.header.rcode {
                        2 | 5 => {
                            // SERVFAIL / REFUSED: try the next upstream, but
                            // remember the response for the final decision.
                            upstream.note_failure(false);
                            last_detail = format!(
                                "{} returned rcode {}",
                                upstream.spec_string(),
                                response.header.rcode
                            );
                            last_response = Some((response, upstream.spec_string(), elapsed));
                        }
                        _ => {
                            upstream.note_success(elapsed);
                            return Ok(Forwarded {
                                response: finalize(query, response),
                                upstream: upstream.spec_string(),
                                elapsed,
                            });
                        }
                    }
                }
                Err(err) => {
                    let timeout = matches!(err, ExchangeError::Timeout);
                    upstream.note_failure(timeout);
                    last_detail = format!("{}: {err}", upstream.spec_string());
                }
            }
        }
        if let Some((response, upstream, elapsed)) = last_response {
            return Ok(Forwarded {
                response: finalize(query, response),
                upstream,
                elapsed,
            });
        }
        Err(ForwardError::NoAnswer {
            detail: last_detail,
        })
    }

    fn resolve_all_servers(
        &self,
        servers: &[Arc<Upstream>],
        query: &Message,
        deadline: Instant,
    ) -> Result<Forwarded, ForwardError> {
        let mut sockets = Vec::new();
        let problem = |e: io::Error| ForwardError::NoAnswer {
            detail: e.to_string(),
        };
        for upstream in servers {
            let mut outbound = query.clone();
            outbound.header.id = random_id().map_err(problem)?;
            let bytes = codec::serialize(&outbound, codec::MAX_MESSAGE_BYTES).map_err(|e| {
                ForwardError::NoAnswer {
                    detail: e.to_string(),
                }
            })?;
            let Some(addr) = upstream.address else {
                upstream.note_failure(false);
                continue;
            };
            let Ok(socket) = connected_udp(addr) else {
                upstream.note_failure(false);
                continue;
            };
            socket.set_nonblocking(true).map_err(problem)?;
            upstream.note_query();
            if socket.send(&bytes).is_err() {
                upstream.note_failure(false);
                continue;
            }
            sockets.push((upstream, socket, Instant::now(), outbound, bytes, addr));
        }
        let mut detail = String::from("no reply");
        let mut buffer = [0; 65535];
        let mut pending = Vec::new();
        while (!sockets.is_empty() || !pending.is_empty()) && Instant::now() < deadline {
            // While racing TCP, bound the UDP wait so a completed fallback can win
            // even if all remaining UDP peers stay silent.
            let wait_until = if pending.is_empty() {
                deadline
            } else {
                deadline.min(Instant::now() + Duration::from_millis(2))
            };
            let ready = match crate::io::ring::ready(sockets.iter().map(|s| &s.1), wait_until) {
                Ok(v) => v,
                Err(e) if e.kind() == io::ErrorKind::TimedOut => Vec::new(),
                Err(e) => return Err(problem(e)),
            };
            for i in ready.into_iter().rev() {
                let (_, socket, _, outbound, _, _) = &sockets[i];
                let result = match socket.recv(&mut buffer) {
                    Ok(n) => match validate_reply(&buffer[..n], outbound) {
                        Err(e) => {
                            detail = e.to_string();
                            continue;
                        }
                        Ok(reply) if reply.header.tc && self.tcp_fallback => {
                            let (upstream, _, started, outbound, bytes, addr) = sockets.remove(i);
                            if sockets.is_empty() && pending.is_empty() {
                                let result = exchange_tcp(addr, &bytes, &outbound, deadline);
                                if let Some(answer) =
                                    accept(query, upstream, started, result, &mut detail)
                                {
                                    return Ok(answer);
                                }
                            } else {
                                match start_fallback(addr, bytes, outbound, deadline) {
                                    Ok(task) => pending.push((upstream, started, task)),
                                    Err(e) => {
                                        upstream.note_failure(false);
                                        detail = e.to_string();
                                    }
                                }
                            }
                            continue;
                        }
                        Ok(reply) => Ok(reply),
                    },
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) =>
                    {
                        continue
                    }
                    Err(e) => Err(e),
                };
                let (upstream, _, started, ..) = sockets.remove(i);
                if let Some(answer) = accept(query, upstream, started, result, &mut detail) {
                    return Ok(answer);
                }
            }
            for i in (0..pending.len()).rev() {
                if pending[i].2.is_finished() {
                    let (upstream, started, task) = pending.swap_remove(i);
                    let result = task
                        .join()
                        .unwrap_or_else(|_| Err(io::Error::other("TCP fallback panicked")));
                    if let Some(answer) = accept(query, upstream, started, result, &mut detail) {
                        return Ok(answer);
                    }
                }
            }
        }
        for (upstream, ..) in pending {
            upstream.note_failure(true);
        }
        for (upstream, ..) in sockets {
            upstream.note_failure(true)
        }
        Err(ForwardError::NoAnswer { detail })
    }
}

fn accept(
    query: &Message,
    upstream: &Upstream,
    started: Instant,
    result: io::Result<Message>,
    detail: &mut String,
) -> Option<Forwarded> {
    match result {
        Ok(reply) if !matches!(reply.header.rcode, 2 | 5) => {
            let elapsed = started.elapsed();
            upstream.note_success(elapsed);
            return Some(Forwarded {
                response: finalize(query, reply),
                upstream: upstream.spec_string(),
                elapsed,
            });
        }
        Ok(reply) => {
            upstream.note_failure(false);
            *detail = format!("rcode {}", reply.header.rcode)
        }
        Err(e) => {
            upstream.note_failure(matches!(
                e.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ));
            *detail = e.to_string()
        }
    }
    None
}

// Losing attempts may outlive their caller until the query deadline. Bound
// them across queries, including attempts from a previous configuration.
fn start_fallback(
    addr: SocketAddr,
    bytes: Vec<u8>,
    outbound: Message,
    deadline: Instant,
) -> io::Result<std::thread::JoinHandle<io::Result<Message>>> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static ACTIVE: AtomicUsize = AtomicUsize::new(0);
    struct Permit;
    impl Drop for Permit {
        fn drop(&mut self) {
            ACTIVE.fetch_sub(1, Ordering::Relaxed);
        }
    }
    ACTIVE
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            (n < 64).then_some(n + 1)
        })
        .map_err(|_| io::Error::other("TCP fallback capacity exhausted"))?;
    let permit = Permit;
    std::thread::Builder::new()
        .name("dnxpro-fallback".into())
        .stack_size(256 * 1024)
        .spawn(move || {
            let _permit = permit;
            exchange_tcp(addr, &bytes, &outbound, deadline)
        })
}

#[derive(Debug)]
enum ExchangeError {
    Timeout,
    Io(io::Error),
    Invalid(String),
    Encode(String),
}

impl fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => f.write_str("timeout"),
            Self::Io(err) => write!(f, "{err}"),
            Self::Invalid(message) => write!(f, "invalid reply: {message}"),
            Self::Encode(message) => write!(f, "encoding query: {message}"),
        }
    }
}

fn exchange(
    address: Option<SocketAddr>,
    query: &Message,
    budget: Duration,
    tcp_fallback: bool,
    id: u16,
) -> Result<Message, ExchangeError> {
    let Some(address) = address else {
        return Err(ExchangeError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            "upstream host did not resolve",
        )));
    };
    let mut outbound = query.clone();
    outbound.header.id = id;
    let bytes = codec::serialize(&outbound, codec::MAX_MESSAGE_BYTES)
        .map_err(|err| ExchangeError::Encode(err.to_string()))?;
    let started = Instant::now();
    let socket = connected_udp(address).map_err(ExchangeError::Io)?;
    socket
        .set_read_timeout(Some(budget))
        .map_err(ExchangeError::Io)?;
    socket.send(&bytes).map_err(ExchangeError::Io)?;
    let deadline = started + budget;
    let mut buffer = [0u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ExchangeError::Timeout);
        }
        let _ = socket.set_read_timeout(Some(remaining));
        match socket.recv(&mut buffer) {
            Ok(length) => match validate_reply(&buffer[..length], &outbound) {
                Ok(response) => {
                    if response.header.tc && tcp_fallback {
                        return exchange_tcp(address, &bytes, &outbound, deadline).map_err(|e| {
                            match e.kind() {
                                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                                    ExchangeError::Timeout
                                }
                                _ => ExchangeError::Io(e),
                            }
                        });
                    }
                    return Ok(response);
                }
                Err(error) => {
                    // A connected socket means the source is already correct;
                    // a bad ID/question is either a late reply or a spoofing
                    // attempt. Keep listening until the deadline.
                    if matches!(error, ExchangeError::Timeout) {
                        return Err(ExchangeError::Timeout);
                    }
                }
            },
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(ExchangeError::Timeout);
            }
            Err(err) => return Err(ExchangeError::Io(err)),
        }
    }
}

fn exchange_tcp(
    address: SocketAddr,
    query: &[u8],
    outbound: &Message,
    deadline: Instant,
) -> io::Result<Message> {
    use std::io::{Read, Write};
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "TCP fallback"));
    }
    let mut stream =
        crate::io::ring::Timed(TcpStream::connect_timeout(&address, remaining)?, deadline);
    let mut frame = Vec::with_capacity(query.len() + 2);
    let length = u16::try_from(query.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "query too large"))?;
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(query);
    stream.write_all(&frame)?;
    let mut length_bytes = [0u8; 2];
    stream.read_exact(&mut length_bytes)?;
    let mut response = vec![0u8; usize::from(u16::from_be_bytes(length_bytes))];
    stream.read_exact(&mut response)?;
    validate_reply(&response, outbound)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
}

fn connected_udp(address: SocketAddr) -> io::Result<UdpSocket> {
    let bind: SocketAddr = match address {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let socket = UdpSocket::bind(bind)?;
    socket.connect(address)?;
    Ok(socket)
}

fn validate_reply(bytes: &[u8], query: &Message) -> Result<Message, ExchangeError> {
    let response = codec::parse(bytes).map_err(|err| ExchangeError::Invalid(err.to_string()))?;
    if response.header.id != query.header.id {
        return Err(ExchangeError::Invalid("transaction ID mismatch".to_owned()));
    }
    if !response.header.qr {
        return Err(ExchangeError::Invalid("QR bit not set".to_owned()));
    }
    if response.header.opcode != query.header.opcode {
        return Err(ExchangeError::Invalid("opcode mismatch".to_owned()));
    }
    if response.questions.len() != 1 || query.questions.len() != 1 {
        return Err(ExchangeError::Invalid("question count mismatch".to_owned()));
    }
    let expected = &query.questions[0];
    let actual = &response.questions[0];
    if expected.name.label_count() != actual.name.label_count()
        || !expected.name.is_subdomain_of(&actual.name)
        || expected.qtype != actual.qtype
        || expected.qclass != actual.qclass
    {
        return Err(ExchangeError::Invalid("question mismatch".to_owned()));
    }
    Ok(response)
}

fn finalize(query: &Message, mut response: Message) -> Message {
    response.header.id = query.header.id;
    response.header.qr = true;
    response.header.ra = true;
    // Preserve the client's case in the echoed question.
    response.questions = query.questions.clone();
    // Additional data beyond EDNS is not needed by the client and is dropped.
    response
        .additional
        .retain(|record| record.rtype == codec::rtype::OPT);
    response.echo_opt(query, u16::MAX);
    response
}

fn resolve_spec(spec: &UpstreamSpec) -> Option<SocketAddr> {
    if let Ok(ip) = spec.host.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, spec.port));
    }
    (spec.host.as_str(), spec.port)
        .to_socket_addrs()
        .ok()
        .and_then(|mut addrs| addrs.next())
}

/// Draw a fresh DNS transaction ID, failing closed on entropy failure.
pub fn random_id() -> io::Result<u16> {
    let mut bytes = [0; 2];
    getrandom::fill(&mut bytes).map_err(|_| io::Error::other("random source unavailable"))?;
    Ok(u16::from_ne_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::codec::{Header, Question, Rdata, Record};
    use crate::core::config::Config;
    use std::net::Ipv4Addr;

    fn config(upstreams: &[String], mode: ForwardMode) -> Config {
        let mut config = Config::from_toml_str(
            r#"
[server]
listen = ["127.0.0.1:0"]
[storage]
path = "/tmp/dnxpro-forward-test"
"#,
        )
        .expect("config");
        config.forward.upstreams = upstreams.to_vec();
        config.forward.mode = mode;
        config.forward.timeout_ms = 1_000;
        config
    }

    fn query() -> Message {
        Message {
            header: Header {
                id: 0x4242,
                rd: true,
                ..Header::default()
            },
            questions: vec![Question {
                name: Name::from_ascii("example.com").expect("name"),
                qtype: codec::rtype::A,
                qclass: codec::CLASS_IN,
            }],
            ..Message::default()
        }
    }

    fn fake_upstream(answer: bool) -> (String, std::thread::JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let address = socket.local_addr().expect("addr");
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        let handle = std::thread::spawn(move || {
            let mut buffer = [0u8; 4096];
            let Ok((length, peer)) = socket.recv_from(&mut buffer) else {
                return;
            };
            let request = codec::parse(&buffer[..length]).expect("parse");
            if !answer {
                return;
            }
            let mut response = Message::response_for(&request, 0);
            response.answers.push(Record {
                name: request.questions[0].name.clone(),
                rtype: codec::rtype::A,
                class: codec::CLASS_IN,
                ttl: 60,
                rdata: Rdata::A(Ipv4Addr::new(192, 0, 2, 7)),
            });
            let bytes = codec::serialize(&response, 4096).expect("serialize");
            let _ = socket.send_to(&bytes, peer);
        });
        (format!("127.0.0.1#{}", address.port()), handle)
    }

    #[test]
    fn failover_uses_second_upstream() {
        let dead = {
            let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
            format!("127.0.0.1#{}", socket.local_addr().expect("addr").port())
        };
        let (live, live_handle) = fake_upstream(true);
        let forwarder =
            Forwarder::new(&config(&[dead, live], ForwardMode::Failover)).expect("forwarder");
        let result = forwarder.resolve(&query()).expect("resolve");
        assert_eq!(result.response.answers.len(), 1);
        assert_eq!(result.response.header.id, 0x4242);
        live_handle.join().expect("join");
    }

    #[test]
    fn stalled_tcp_fallback_does_not_block_udp_winner() {
        let truncated = UdpSocket::bind("127.0.0.1:0").expect("udp");
        let addr = truncated.local_addr().expect("addr");
        let listener = std::net::TcpListener::bind(addr).expect("tcp");
        let good = UdpSocket::bind("127.0.0.1:0").expect("good");
        let good_addr = good.local_addr().expect("good addr");
        let forwarder = Forwarder::new(&config(
            &[addr.to_string(), good_addr.to_string()],
            ForwardMode::AllServers,
        ))
        .expect("forwarder");
        let worker = std::thread::spawn(move || forwarder.resolve(&query()));
        let mut buf = [0; 4096];
        let respond = |socket: &UdpSocket, buf: &mut [u8], tc| {
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("timeout");
            let (n, peer) = socket.recv_from(buf).expect("query");
            let mut reply = Message::response_for(&codec::parse(&buf[..n]).expect("parse"), 0);
            reply.header.tc = tc;
            socket
                .send_to(&codec::serialize(&reply, 1232).expect("reply"), peer)
                .expect("send");
        };
        respond(&truncated, &mut buf, true);
        listener.set_nonblocking(true).expect("nonblocking");
        let start = Instant::now();
        let _stalled = loop {
            match listener.accept() {
                Ok(stream) => break stream,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        && start.elapsed() < Duration::from_secs(2) =>
                {
                    std::thread::sleep(Duration::from_millis(1))
                }
                Err(e) => panic!("fallback connection: {e}"),
            }
        };
        respond(&good, &mut buf, false);
        let result = worker.join().expect("worker").expect("UDP winner");
        assert!(!result.response.header.tc);
        assert_eq!(result.response.header.id, query().header.id);
    }

    #[test]
    fn all_servers_takes_first_valid() {
        let (one, one_handle) = fake_upstream(true);
        let (two, two_handle) = fake_upstream(true);
        let forwarder =
            Forwarder::new(&config(&[one, two], ForwardMode::AllServers)).expect("forwarder");
        let result = forwarder.resolve(&query()).expect("resolve");
        assert_eq!(result.response.answers.len(), 1);
        one_handle.join().expect("join");
        two_handle.join().expect("join");
    }

    #[test]
    fn no_upstream_is_an_error() {
        let forwarder = Forwarder::new(&config(&[], ForwardMode::Failover)).expect("forwarder");
        assert!(matches!(
            forwarder.resolve(&query()),
            Err(ForwardError::NoUpstream)
        ));
    }

    #[test]
    fn transaction_ids_are_not_constant() {
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..64 {
            seen.insert(random_id().expect("entropy"));
        }
        assert!(seen.len() > 32);
    }

    #[test]
    fn replies_are_not_cached() {
        // Two sequential queries must both reach the upstream; the handler
        // counts requests and answers both.
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let address = socket.local_addr().expect("addr");
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        let handle = std::thread::spawn(move || {
            let mut seen = 0;
            let mut buffer = [0u8; 4096];
            while seen < 2 {
                let Ok((length, peer)) = socket.recv_from(&mut buffer) else {
                    return seen;
                };
                let request = codec::parse(&buffer[..length]).expect("parse");
                seen += 1;
                let response = Message::response_for(&request, 0);
                let bytes = codec::serialize(&response, 4096).expect("serialize");
                let _ = socket.send_to(&bytes, peer);
            }
            seen
        });
        let forwarder = Forwarder::new(&config(
            &[format!("127.0.0.1#{}", address.port())],
            ForwardMode::Failover,
        ))
        .expect("forwarder");
        forwarder.resolve(&query()).expect("first");
        forwarder.resolve(&query()).expect("second");
        assert_eq!(handle.join().expect("join"), 2);
    }
}
