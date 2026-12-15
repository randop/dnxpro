//! Query pipeline: admission, local data, forwarding policy and encoding.
//!
//! One call performs the complete resolution. It is synchronous and free of
//! shared mutable per-query state, so any worker thread can run it; the
//! admin index is swapped atomically by a generation bump rather than mutated.

use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::core::codec::{self, Header, Message, Name};
use crate::core::config::{Config, ForwardMode};
use crate::core::forwarding::{ForwardError, Forwarder};
use crate::core::local::{ip_to_reverse_name, LocalIndex, LocalLookup};
use crate::core::metrics::{Metrics, QueryLogEntry};
use crate::io::uring::Capabilities;
use crate::storage::model::Dataset;

/// Transport carrying the query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    /// Datagram transport; the answer is truncated to the EDNS ceiling.
    Udp,
    /// Stream transport; the full message is returned.
    Tcp,
}

impl Transport {
    /// Short label for metrics and logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Policy {
    edns_udp_max: u16,
    domain_needed: bool,
    bogus_priv: bool,
}

pub(super) const PUBLICATION_BUSY: &str = "index publication in progress; retry";

struct Reservation(Arc<std::sync::atomic::AtomicBool>);
impl Drop for Reservation {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Release)
    }
}
struct Runtime {
    epoch: u64,
    acl: super::server::Acl,
    config: Config,
    index: Arc<LocalIndex>,
    forwarder: Arc<Forwarder>,
    policy: Policy,
}

/// Result of resolving one message.
#[derive(Clone, Debug)]
pub struct Resolution {
    /// UDP limit from the policy that produced this reply.
    pub edns_udp_max: u16,
    /// Response message.
    pub response: Message,
    /// Answer source for diagnostics (`local`, `hosts`, `admin`, `forward`,
    /// `local-only`, `error`).
    pub source: &'static str,
    /// Wall-clock resolution time.
    pub elapsed: Duration,
    /// Ordered trace entries when requested.
    pub trace: Vec<String>,
}

/// The query pipeline shared by UDP workers, TCP handlers and the control
/// plane.
pub struct Pipeline {
    publishing: Arc<std::sync::atomic::AtomicBool>,
    runtime: RwLock<Runtime>,
    metrics: Arc<Metrics>,
    capabilities: Capabilities,
    listeners: Vec<String>,
}

impl std::fmt::Debug for Pipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pipeline")
            .field("listeners", &self.listeners)
            .finish_non_exhaustive()
    }
}

#[expect(
    clippy::expect_used,
    reason = "lock poisoning is fatal in this codebase"
)]
impl Pipeline {
    /// Build the pipeline from configuration, the loaded dataset and the
    /// probed ring capabilities.
    ///
    /// # Errors
    /// Returns a message when the local index or forwarder cannot be built.
    pub fn new(
        config: Config,
        dataset: &Dataset,
        capabilities: Capabilities,
        listeners: Vec<String>,
    ) -> Result<Self, String> {
        let index = Arc::new(LocalIndex::build(dataset, &config)?);
        let forwarder = Arc::new(Forwarder::new(&config)?);
        let policy = Policy {
            edns_udp_max: config.server.edns_udp_max,
            domain_needed: config.server.domain_needed,
            bogus_priv: config.server.bogus_priv,
        };
        let metrics = Arc::new(Metrics::new(if config.server.query_log {
            config.server.query_log_entries as usize
        } else {
            0
        }));
        Ok(Self {
            publishing: Arc::default(),
            runtime: RwLock::new(Runtime {
                epoch: 0,
                acl: super::server::Acl::new(&config).map_err(|e| e.to_string())?,
                config,
                index,
                forwarder,
                policy,
            }),
            metrics,
            capabilities,
            listeners,
        })
    }

    /// Current metrics registry.
    #[must_use]
    pub fn metrics(&self) -> Arc<Metrics> {
        Arc::clone(&self.metrics)
    }

    /// Probe result used at startup.
    #[must_use]
    pub fn capabilities(&self) -> &Capabilities {
        &self.capabilities
    }

    /// Listener descriptions.
    #[must_use]
    pub fn listeners(&self) -> &[String] {
        &self.listeners
    }

    /// Current configuration snapshot.
    #[must_use]
    pub fn config(&self) -> Config {
        self.runtime.read().expect("pipeline lock").config.clone()
    }

    /// Current admin index.
    #[must_use]
    pub fn index(&self) -> Arc<LocalIndex> {
        Arc::clone(&self.runtime.read().expect("pipeline lock").index)
    }

    /// Current forwarder.
    #[must_use]
    pub fn forwarder(&self) -> Arc<Forwarder> {
        Arc::clone(&self.runtime.read().expect("pipeline lock").forwarder)
    }

    /// Selection mode for status output.
    #[must_use]
    pub fn forward_mode(&self) -> ForwardMode {
        self.forwarder().mode()
    }

    /// Replace the admin index with a newly built generation.
    ///
    /// # Errors
    /// Returns a message when the index cannot be built under the RAM cap.
    pub fn rebuild_index(&self, dataset: &Dataset) -> Result<(), String> {
        loop {
            let (config, epoch) = {
                let r = self.runtime.read().expect("pipeline lock");
                (r.config.clone(), r.epoch)
            };
            let index = Arc::new(LocalIndex::build(dataset, &config)?);
            let mut r = self.runtime.write().expect("pipeline lock");
            if epoch != r.epoch {
                continue;
            }
            if index.generation() >= r.index.generation() {
                r.index = index;
                self.metrics.index_reloads();
            }
            return Ok(());
        }
    }
    pub(super) fn allows(&self, ip: IpAddr) -> bool {
        self.runtime.read().expect("pipeline lock").acl.allows(ip)
    }
    fn reserve(&self) -> Result<Reservation, String> {
        self.publishing
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .map_err(|_| PUBLICATION_BUSY.to_owned())?;
        Ok(Reservation(self.publishing.clone()))
    }
    pub(super) fn prepare(
        self: &Arc<Self>,
        dataset: &crate::storage::store::Candidate<'_>,
    ) -> Result<Box<dyn FnOnce() + Send>, String> {
        let reservation = self.reserve()?;
        let index = Arc::new(LocalIndex::build_candidate(dataset, &self.config())?);
        let pipeline = self.clone();
        Ok(Box::new(move || {
            let _reservation = reservation;
            let mut r = pipeline.runtime.write().expect("pipeline lock");
            if r.index.generation() <= index.generation() {
                r.index = index;
                pipeline.metrics.index_reloads();
            }
        }))
    }

    /// Atomically apply a new configuration and dataset.
    ///
    /// # Errors
    /// Returns a message when configuration validation, the index build or
    /// the forwarder build fails. The old runtime remains active.
    pub fn reload(&self, config: Config, dataset: &Dataset) -> Result<Vec<String>, String> {
        let _reservation = self.reserve()?;
        let acl = super::server::Acl::new(&config).map_err(|e| e.to_string())?;
        let capacity = if config.server.query_log {
            config.server.query_log_entries as usize
        } else {
            0
        };
        let warnings = config.validate().map_err(|err| err.to_string())?;
        let index = Arc::new(LocalIndex::build(dataset, &config)?);
        let forwarder = Arc::new(Forwarder::new(&config)?);
        let policy = Policy {
            edns_udp_max: config.server.edns_udp_max,
            domain_needed: config.server.domain_needed,
            bogus_priv: config.server.bogus_priv,
        };
        let mut runtime = self.runtime.write().expect("pipeline lock");
        if dataset.generation < runtime.index.generation() {
            return Err("stale snapshot; retry reload".into());
        }
        let old = &runtime.config;
        if old.server.listen != config.server.listen
            || old.admin_index.max_records != config.admin_index.max_records
            || old.admin_index.ram_bytes != config.admin_index.ram_bytes
            || old.control.admin_gids != config.control.admin_gids
            || old.control.read_gids != config.control.read_gids
        {
            return Err("listeners, admin index limits and control groups require restart".into());
        }
        runtime.acl = acl;
        runtime.epoch += 1;
        log::set_max_level(super::config::level_from(&config.log.level));
        runtime.config = config;
        runtime.index = index;
        runtime.forwarder = forwarder;
        runtime.policy = policy;
        drop(runtime);
        self.metrics.configure_log(capacity);
        self.metrics.index_reloads();
        Ok(warnings)
    }

    /// Resolve and serialize one request. `None` means the request must be
    /// dropped silently (a client sending a response, or a non-DNS datagram).
    #[must_use]
    pub fn handle(&self, request: &[u8], client: IpAddr, transport: Transport) -> Option<Vec<u8>> {
        let started = Instant::now();
        let query = match codec::parse(request) {
            Ok(query) => query,
            Err(error) => {
                self.metrics.malformed();
                return self.formerr(request, &error.to_string());
            }
        };
        if query.header.qr {
            // Never answer a response; that path enables reflection loops.
            self.metrics.dropped();
            return None;
        }
        let resolution = self.resolve_message(&query, client, false);
        let ceiling = match transport {
            Transport::Tcp => codec::MAX_MESSAGE_BYTES,
            Transport::Udp => usize::from(
                query
                    .udp_payload_size()
                    .min(resolution.edns_udp_max)
                    .max(512),
            ),
        };
        let encoded = if transport == Transport::Udp {
            match codec::serialize_udp(&resolution.response, ceiling) {
                Ok(bytes) => {
                    if bytes[2] & 2 != 0 {
                        self.metrics.truncated();
                    }
                    bytes
                }
                Err(_) => return self.formerr(request, "response does not fit"),
            }
        } else {
            match codec::serialize(&resolution.response, ceiling) {
                Ok(bytes) => bytes,
                Err(_) => return self.formerr(request, "response does not fit"),
            }
        };
        self.metrics.observe(started.elapsed());
        self.finish_metrics(&resolution.response, resolution.source);
        Some(encoded)
    }

    /// Resolve a message without serializing it. Used by the control plane's
    /// diagnostic query and by tests.
    #[must_use]
    pub fn resolve_message(&self, query: &Message, client: IpAddr, trace: bool) -> Resolution {
        let started = Instant::now();
        self.metrics.queries();
        // Snapshot the runtime pieces this query needs, then release the
        // lock before lookup/forwarding: a reload must not wait behind a
        // query blocked on upstream network I/O.
        let (index, forwarder, policy) = {
            let runtime = self.runtime.read().expect("pipeline lock");
            (
                Arc::clone(&runtime.index),
                Arc::clone(&runtime.forwarder),
                runtime.policy,
            )
        };
        let mut steps = Vec::new();
        if trace {
            steps.push(format!("client={client} transport=dnx"));
        }
        if query.header.opcode != 0 {
            if trace {
                steps.push("opcode is not QUERY".to_owned());
            }
            return self.finish(
                policy.edns_udp_max,
                Message::response_for(query, 4),
                "error",
                started,
                steps,
            );
        }
        if query.questions.len() != 1 {
            if trace {
                steps.push(format!("question count {} rejected", query.questions.len()));
            }
            return self.finish(
                policy.edns_udp_max,
                Message::response_for(query, 1),
                "error",
                started,
                steps,
            );
        }
        let mut opts = query
            .additional
            .iter()
            .filter(|r| r.rtype == codec::rtype::OPT);
        if let Some(opt) = opts.next() {
            if opts.next().is_some() {
                return self.finish(
                    policy.edns_udp_max,
                    Message::response_for(query, 1),
                    "error",
                    started,
                    steps,
                );
            }
            if (opt.ttl >> 16) & 255 != 0 {
                let mut reply = Message::response_for(query, 0);
                reply.echo_opt(query, policy.edns_udp_max);
                if let Some(rr) = reply.additional.last_mut() {
                    rr.ttl |= 1 << 24
                }
                return self.finish(policy.edns_udp_max, reply, "error", started, steps);
            }
        }
        let question = &query.questions[0];
        if question.qclass != codec::CLASS_IN {
            if trace {
                steps.push(format!("class {} refused", question.qclass));
            }
            return self.finish(
                policy.edns_udp_max,
                Message::response_for(query, 5),
                "error",
                started,
                steps,
            );
        }
        if trace {
            steps.push(format!(
                "query={} {}",
                question.name,
                codec::type_to_str(question.qtype)
            ));
        }

        match index.lookup(&question.name, question.qtype) {
            LocalLookup::Answer(answer) => {
                let mut response = Message::response_for(query, answer.rcode);
                response.header.aa = answer.authoritative;
                response.answers = answer.records;
                response.authority.extend(answer.soa);
                response.echo_opt(query, policy.edns_udp_max);
                if trace {
                    steps.push(format!(
                        "local:{} zone={} records={} rcode={}",
                        answer.source,
                        answer.zone.as_deref().unwrap_or("-"),
                        response.answers.len(),
                        answer.rcode
                    ));
                }
                return self.finish(policy.edns_udp_max, response, answer.source, started, steps);
            }
            LocalLookup::Forward => {
                if trace {
                    steps.push("local:miss".to_owned());
                }
            }
        }

        // Policy checks happen after local data so /etc/hosts entries and
        // overrides still answer single-label and reverse-private names.
        if policy.domain_needed && question.name.label_count() < 2 {
            if trace {
                steps.push("domain-needed: single-label name not forwarded".to_owned());
            }
            return self.finish(
                policy.edns_udp_max,
                Message::response_for(query, 3),
                "local",
                started,
                steps,
            );
        }
        if policy.bogus_priv {
            if let Some(address) = super::local::reverse_address(&question.name) {
                if is_private(address) {
                    if trace {
                        steps.push(format!("bogus-priv: {address} is private"));
                    }
                    return self.finish(
                        policy.edns_udp_max,
                        Message::response_for(query, 3),
                        "local",
                        started,
                        steps,
                    );
                }
            }
        }

        match forwarder.resolve(query) {
            Ok(forwarded) => {
                let mut response = forwarded.response;
                response.echo_opt(query, policy.edns_udp_max);
                if trace {
                    steps.push(format!(
                        "forward:{} rcode={} in {}us",
                        forwarded.upstream,
                        response.header.rcode,
                        forwarded.elapsed.as_micros()
                    ));
                }
                self.finish(policy.edns_udp_max, response, "forward", started, steps)
            }
            Err(ForwardError::LocalOnly) => {
                if trace {
                    steps.push("local-only suffix: NXDOMAIN".to_owned());
                }
                self.finish(
                    policy.edns_udp_max,
                    Message::response_for(query, 3),
                    "local-only",
                    started,
                    steps,
                )
            }
            Err(ForwardError::NoUpstream) => {
                if trace {
                    steps.push("no upstream configured".to_owned());
                }
                self.finish(
                    policy.edns_udp_max,
                    Message::response_for(query, 2),
                    "error",
                    started,
                    steps,
                )
            }
            Err(ForwardError::NoAnswer { detail }) => {
                if trace {
                    steps.push(format!("forward failed: {detail}"));
                }
                self.finish(
                    policy.edns_udp_max,
                    Message::response_for(query, 2),
                    "error",
                    started,
                    steps,
                )
            }
        }
    }

    fn finish(
        &self,
        edns_udp_max: u16,
        response: Message,
        source: &'static str,
        started: Instant,
        trace: Vec<String>,
    ) -> Resolution {
        Resolution {
            edns_udp_max,
            response,
            source,
            elapsed: started.elapsed(),
            trace,
        }
    }

    fn formerr(&self, request: &[u8], detail: &str) -> Option<Vec<u8>> {
        let bytes = formerr_bytes(request, detail)?;
        self.metrics.answers();
        self.metrics.formerr();
        Some(bytes)
    }
    fn finish_metrics(&self, response: &Message, source: &'static str) {
        self.metrics.answers();
        match source {
            "forward" => self.metrics.forwarded(),
            "error" => {}
            _ => self.metrics.local_answers(),
        }
        match response.header.rcode {
            0 if response.answers.is_empty() => {
                // Negative NODATA; kept distinct from a positive local answer.
                if source == "zone" || source == "address" {
                    self.metrics.nodata();
                }
            }
            1 => self.metrics.formerr(),
            2 => self.metrics.servfail(),
            3 => self.metrics.nxdomain(),
            4 => self.metrics.notimp(),
            5 => self.metrics.refused(),
            _ => {}
        }
    }
}

/// Build a FORMERR response when the header is readable.
fn formerr_bytes(request: &[u8], detail: &str) -> Option<Vec<u8>> {
    if request.len() < 12 || request[2] & 0x80 != 0 {
        return None;
    }
    let id = u16::from_be_bytes([request[0], request[1]]);
    let response = Message {
        header: Header {
            id,
            qr: true,
            rcode: 1,
            ..Header::default()
        },
        ..Message::default()
    };
    let _ = detail; // retained for call-site diagnostics; wire form is identical
    codec::serialize(&response, 512).ok()
}

/// RFC 1918, loopback, link-local and unique-local address detection.
#[must_use]
pub fn is_private(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            address.is_private()
                || address.is_loopback()
                || address.is_link_local()
                || address.is_unspecified()
                || address.is_broadcast()
        }
        IpAddr::V6(address) => {
            address.is_loopback()
                || address.is_unspecified()
                || address.is_unique_local()
                || address.is_unicast_link_local()
        }
    }
}

/// The reverse name for a private address, for diagnostics.
#[must_use]
pub fn reverse_name_for(address: IpAddr) -> String {
    ip_to_reverse_name(address)
}

/// Trim a name safely for logs (canonical form, bounded).
#[must_use]
pub fn display_name(name: &Name) -> String {
    let text = name.to_ascii();
    if text.len() > 253 {
        text[..text.floor_char_boundary(253)].to_owned()
    } else {
        text
    }
}

/// Build a query-log entry from a resolution.
#[must_use]
pub fn log_entry(query: &Message, client: IpAddr, resolution: &Resolution) -> QueryLogEntry {
    let question = query.questions.first();
    QueryLogEntry {
        client: client.to_string(),
        name: question.map_or_else(|| "-".to_owned(), |q| display_name(&q.name)),
        qtype: question.map_or_else(|| "-".to_owned(), |q| codec::type_to_str(q.qtype)),
        source: resolution.source,
        rcode: resolution.response.header.rcode,
        elapsed_micros: u64::try_from(resolution.elapsed.as_micros()).unwrap_or(u64::MAX),
        sequence: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::config::Config;
    use crate::storage::model::{StoredRrset, StoredZone};

    fn config() -> Config {
        Config::from_toml_str(
            r#"
[server]
listen = ["127.0.0.1:0"]
domain_needed = true
bogus_priv = true
[storage]
path = "/tmp/dnxpro-pipeline-test"
[local]
local_ttl = 30
"#,
        )
        .expect("config")
    }

    fn pipeline(config: Config, dataset: &Dataset) -> Pipeline {
        Pipeline::new(
            config,
            dataset,
            Capabilities {
                tier: Some('A'),
                missing: Vec::new(),
                present: Vec::new(),
                opcodes: Vec::new(),
                no_drop: false,
            },
            vec!["127.0.0.1:0".to_owned()],
        )
        .expect("pipeline")
    }

    fn query(name: &str, qtype: u16) -> Message {
        Message {
            header: Header {
                id: 7,
                rd: true,
                ..Header::default()
            },
            questions: vec![codec::Question {
                name: Name::from_ascii(name).expect("name"),
                qtype,
                qclass: codec::CLASS_IN,
            }],
            ..Message::default()
        }
    }

    fn dataset() -> Dataset {
        let mut dataset = Dataset::default();
        dataset
            .put(StoredRrset {
                name: "www.example.lan".to_owned(),
                rtype: 1,
                class: 1,
                ttl: 90,
                rdatas: vec![vec![10, 0, 0, 9]],
                flags: 0,
            })
            .expect("put");
        dataset
            .put_zone(StoredZone {
                apex: "example.lan".to_owned(),
                class: 1,
                serial: 1,
                authoritative: true,
                flags: 0,
            })
            .expect("zone");
        dataset
    }

    #[test]
    fn local_answer_has_aa_and_ttl() {
        let pipeline = pipeline(config(), &dataset());
        let resolution = pipeline.resolve_message(
            &query("www.example.lan", codec::rtype::A),
            "127.0.0.1".parse().expect("ip"),
            true,
        );
        assert_eq!(resolution.response.header.rcode, 0);
        assert!(resolution.response.header.aa);
        assert_eq!(resolution.response.answers[0].ttl, 90);
        assert_eq!(resolution.source, "admin");
    }

    #[test]
    fn domain_needed_blocks_single_labels_after_local_miss() {
        let pipeline = pipeline(config(), &Dataset::default());
        let resolution = pipeline.resolve_message(
            &query("printer", codec::rtype::A),
            "127.0.0.1".parse().expect("ip"),
            false,
        );
        assert_eq!(resolution.response.header.rcode, 3);
    }

    #[test]
    fn bogus_priv_blocks_private_reverse_names() {
        let pipeline = pipeline(config(), &Dataset::default());
        let resolution = pipeline.resolve_message(
            &query("5.0.0.10.in-addr.arpa", codec::rtype::PTR),
            "127.0.0.1".parse().expect("ip"),
            false,
        );
        assert_eq!(resolution.response.header.rcode, 3);
    }

    #[test]
    fn class_is_refused() {
        let pipeline = pipeline(config(), &Dataset::default());
        let mut request = query("example.com", codec::rtype::A);
        request.questions[0].qclass = 3;
        let resolution =
            pipeline.resolve_message(&request, "127.0.0.1".parse().expect("ip"), false);
        assert_eq!(resolution.response.header.rcode, 5);
    }

    #[test]
    fn parse_failure_yields_formerr_with_id() {
        let pipeline = pipeline(config(), &Dataset::default());
        let mut request = vec![0u8; 12];
        request[0] = 0xbe;
        request[1] = 0xef;
        request[4] = 0;
        request[5] = 1; // claims one question, none present
        let response = pipeline
            .handle(&request, "127.0.0.1".parse().expect("ip"), Transport::Udp)
            .expect("formerr");
        let parsed = codec::parse(&response).expect("parse");
        assert_eq!(parsed.header.id, 0xbeef);
        assert_eq!(parsed.header.rcode, 1);
    }

    #[test]
    fn responses_are_dropped() {
        let pipeline = pipeline(config(), &Dataset::default());
        let mut request = query("www.example.lan", codec::rtype::A);
        request.header.qr = true;
        assert!(pipeline
            .handle(
                &codec::serialize(&request, 512).expect("serialize"),
                "127.0.0.1".parse().expect("ip"),
                Transport::Udp
            )
            .is_none());
    }

    #[test]
    fn reload_retries_only_after_publication_and_rejects_rebinding() {
        let data = dataset();
        let pipeline = pipeline(config(), &data);
        let reservation = pipeline.reserve().expect("reserve");
        assert_eq!(
            pipeline.reload(config(), &data).expect_err("busy"),
            PUBLICATION_BUSY
        );
        drop(reservation);
        pipeline.reload(config(), &data).expect("released");
        let mut next = config();
        next.server.listen = vec!["127.0.0.1:1234".into()];
        assert!(pipeline
            .reload(next, &data)
            .expect_err("restart")
            .contains("restart"));
        assert_eq!(pipeline.config().server.listen, config().server.listen);
    }

    #[test]
    fn reload_swaps_generation() {
        let pipeline = pipeline(config(), &dataset());
        let mut dataset = dataset();
        dataset.generation = 9;
        dataset
            .put(StoredRrset {
                name: "new.example.lan".to_owned(),
                rtype: 1,
                class: 1,
                ttl: 60,
                rdatas: vec![vec![10, 0, 0, 11]],
                flags: 0,
            })
            .expect("put");
        pipeline.reload(config(), &dataset).expect("reload");
        let resolution = pipeline.resolve_message(
            &query("new.example.lan", codec::rtype::A),
            "127.0.0.1".parse().expect("ip"),
            false,
        );
        assert_eq!(resolution.response.answers.len(), 1);
        assert_eq!(pipeline.index().generation(), 9);
    }

    #[test]
    fn edns_errors_and_minimal_response_metrics() {
        let p = pipeline(config(), &dataset());
        let ip = IpAddr::from([127, 0, 0, 1]);
        let mut q = query("www.example.lan", 1);
        q.additional.push(codec::Record {
            name: Name::root(),
            rtype: codec::rtype::OPT,
            class: 1232,
            ttl: 1 << 16,
            rdata: codec::Rdata::Opt(vec![]),
        });
        let reply = p.resolve_message(&q, ip, false).response;
        assert!(reply.answers.is_empty());
        assert_eq!(reply.opt().expect("extended code").ttl >> 24, 1);
        q.additional.push(q.additional[0].clone());
        assert_eq!(p.resolve_message(&q, ip, false).response.header.rcode, 1);
        let mut malformed = [0; 12];
        malformed[5] = 1;
        assert!(p.handle(&malformed, ip, Transport::Udp).is_some());
        malformed[2] = 128;
        assert!(p.handle(&malformed, ip, Transport::Udp).is_none());
        let counts = p.metrics().counters.snapshot();
        assert!(counts.contains(&("answers_formerr".into(), 1)));
        assert!(counts.contains(&("answers".into(), 1)));
    }
    #[test]
    fn reload_rejects_empty_acl_and_older_dataset() {
        let mut data = dataset();
        let p = pipeline(config(), &data);
        let ip = IpAddr::from([127, 0, 0, 1]);
        assert!(p.allows(ip));
        let mut next = config();
        next.acl.allow.clear();
        assert!(p.reload(next.clone(), &data).is_err());
        assert!(p.allows(ip));
        next.acl.allow.push("10.0.0.0/8".into());
        data.generation = 4;
        p.reload(next, &data).expect("reload");
        assert!(!p.allows(ip));
        p.rebuild_index(&dataset()).expect("stale");
        assert_eq!(p.index().generation(), 4);
    }
    #[test]
    fn nxdomain_includes_soa_and_empty_nonterminals_exist() {
        let mut data = dataset();
        let mut rr = data.records.values().next().expect("record").clone();
        rr.name = "www.sub.example.lan".into();
        data.put(rr.clone()).expect("descendant");
        rr.name = "example.lan".into();
        rr.rtype = codec::rtype::SOA;
        rr.rdatas = vec![vec![0; 22]];
        data.put(rr).expect("soa");
        let p = pipeline(config(), &data);
        let ask = |name| {
            p.resolve_message(
                &query(name, codec::rtype::ANY),
                IpAddr::from([127, 0, 0, 1]),
                false,
            )
            .response
        };
        let missing = ask("absent.example.lan");
        assert_eq!(missing.header.rcode, 3);
        assert_eq!(missing.authority[0].rtype, codec::rtype::SOA);
        let sub = ask("sub.example.lan");
        assert_eq!(sub.header.rcode, 0);
        assert!(sub.answers.is_empty());
        assert_eq!(sub.authority[0].ttl, 0);
        assert_eq!(missing.authority[0].ttl, 0);
        assert!(ask("example.lan")
            .answers
            .iter()
            .any(|rr| rr.rtype == codec::rtype::SOA && rr.ttl > 0));
    }
}
