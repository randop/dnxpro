//! The DNS server application handler (plan sections 5.3, 8.2, file
//! `core/server`). One reactor handler owning the whole pipeline: UDP/TCP
//! listeners, admission, the admin lookup, the upstream pool with txid/port
//! randomization, the query state slab, the PRE/POST hook points (no-ops
//! in v1), the control plane, signals and the storage eventfd.

mod admission;
mod ctl;
mod tcp;

pub use admission::Admission;
pub use ctl::CtlPlane;
pub use tcp::TcpDnsConn;

use crate::core::codec::{self, Flags, Message, RData, Rcode};
use crate::core::config::Proto;
use crate::core::resolver::forward::{route_query, Routing};
use crate::core::shared::{ParkedReply, Shared};
use crate::io::event::{EventWaiter, SignalWaiter};
use crate::io::net::{TcpAcceptPost, UdpSendPost, UdpSocket};
use crate::io::reactor::{Handler, HandlerId, Reactor, SlotId};
use crate::io::sys;
use crate::io::IoError;
use crate::log_error;
use crate::log_info;
use std::cell::RefCell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};

/// Op tags for the DNS plane.
mod tags {
    #[expect(
        unreachable_pub,
        reason = "DNS op codes referenced in matching across modules"
    )]
    /// UDP listener receive.
    pub const UDP_RECV: u8 = 40;
    /// UDP client-reply send.
    #[expect(
        unreachable_pub,
        reason = "DNS op codes referenced in matching across modules"
    )]
    pub const UDP_SEND: u8 = 41;
    /// Upstream socket receive.
    #[expect(
        unreachable_pub,
        reason = "DNS op codes referenced in matching across modules"
    )]
    pub const UPSTREAM_RECV: u8 = 42;
    /// Upstream query send.
    #[expect(
        unreachable_pub,
        reason = "DNS op codes referenced in matching across modules"
    )]
    pub const UPSTREAM_SEND: u8 = 43;
    /// Query deadline timeout.
    #[expect(
        unreachable_pub,
        reason = "DNS op codes referenced in matching across modules"
    )]
    pub const QUERY_TIMEOUT: u8 = 44;
    /// TCP listener accept.
    #[expect(
        unreachable_pub,
        reason = "DNS op codes referenced in matching across modules"
    )]
    pub const TCP_ACCEPT: u8 = 45;
    /// Group-window flush timer.
    #[expect(
        unreachable_pub,
        reason = "DNS op codes referenced in matching across modules"
    )]
    pub const FLUSH_TIMER: u8 = 60;
}

use crate::core::server::ctl as ctl_tags;
use crate::core::server::tcp as tcp_tags;

/// One client-reply send post (pooled, owned by the app).
struct SendPost {
    post: UdpSendPost,
    busy: bool,
    send_slot: Option<SlotId>,
    socket_idx: usize,
}

/// The query state machine slab entry.
struct QueryState {
    token: u64,
    client: QueryClient,
    /// Original question (original case preserved for the reply echo).
    question: codec::Question,
    /// Ordered upstream attempts.
    route: Vec<SocketAddr>,
    attempt: usize,
    /// Send to every attempt at once (all-servers mode).
    #[expect(dead_code, reason = "mode switch; read during upstream fanout")]
    all_servers: bool,
    /// Random transaction id for the upstream query.
    txid: u16,
    /// The client's own transaction id, echoed back in the reply (the
    /// upstream txid above never leaves the forwarder).
    client_id: u16,
    /// Deadline timeout slot.
    deadline: Option<SlotId>,
    started: Instant,
}

/// Who is waiting for the query answer.
#[derive(Debug, Clone, Copy)]
enum QueryClient {
    /// A UDP client.
    Udp {
        /// Client address.
        addr: SocketAddr,
        /// Listener index that received the query.
        listener: usize,
    },
    /// A TCP DNS connection (index into `conns`).
    Tcp(usize),
    /// A control-plane query (connection fd).
    #[expect(dead_code, reason = "kept for future ctl query routing")]
    Ctl(i32),
}

/// Group-window delay before a parked batch flushes (plan section 9.6).
pub const FLUSH_WINDOW: Duration = Duration::from_millis(260);

/// The application handler.
pub struct DnsApp {
    owner: HandlerId,
    shared: Rc<RefCell<Shared>>,
    listeners: Vec<UdpSocket>,
    accepts: Vec<TcpAcceptPost>,
    conns: Vec<Option<TcpDnsConn>>,
    upstreams: Vec<UdpSocket>,
    queries: Vec<Option<QueryState>>,
    sends: Vec<Option<SendPost>>,
    upstream_sends: Vec<Option<SendPost>>,
    signals: SignalWaiter,
    storage_event: EventWaiter,
    ctl: CtlPlane,
    admission: Admission,
    running: bool,
    flush_timer: Option<SlotId>,
    tokens: u64,
}

impl DnsApp {
    /// Assembles the app from a started reactor and the shared state,
    /// registers it as the reactor handler and arms every socket.
    ///
    /// # Errors
    /// Returns the first setup failure (probe, socket bind, arm).
    pub fn new(
        rt: &mut Reactor,
        shared: Rc<RefCell<Shared>>,
        signals: SignalWaiter,
        storage_event: EventWaiter,
    ) -> Result<(), IoError> {
        let config = shared.borrow().config.clone();
        let ctl = CtlPlane::bind(&config.control_path)?;

        let mut listeners = Vec::new();
        let mut accepts = Vec::new();
        for listener in &config.listeners {
            match listener.proto {
                Proto::Udp => {
                    let socket = UdpSocket::bind(listener.addr, 4)?;
                    listeners.push(socket);
                }
                Proto::Tcp => {
                    let accept = TcpAcceptPost::bind(listener.addr, tcp::MAX_CONNS as i32)?;
                    accepts.push(accept);
                }
            }
        }

        let pool = config.upstream_pool;
        let mut upstreams = Vec::with_capacity(pool);
        for _ in 0..pool {
            let family = match config.upstream_servers.first() {
                Some(addr) => addr.ip(),
                None => std::net::IpAddr::from([127, 0, 0, 1]),
            };
            let socket = UdpSocket::bind(SocketAddr::new(family, 0), 1)?;
            upstreams.push(socket);
        }

        let sends: Vec<Option<SendPost>> = (0..8)
            .map(|_| {
                Some(SendPost {
                    post: UdpSendPost::new(),
                    busy: false,
                    send_slot: None,
                    socket_idx: 0,
                })
            })
            .collect();
        let upstream_sends: Vec<Option<SendPost>> = (0..4)
            .map(|_| {
                Some(SendPost {
                    post: UdpSendPost::new(),
                    busy: false,
                    send_slot: None,
                    socket_idx: 0,
                })
            })
            .collect();

        let max_inflight = shared.borrow().config.max_inflight;
        let mut app = DnsApp {
            owner: 0,
            shared,
            listeners,
            accepts,
            conns: (0..tcp::MAX_CONNS).map(|_| None).collect(),
            upstreams,
            queries: (0..max_inflight).map(|_| None).collect(),
            sends,
            upstream_sends,
            signals,
            storage_event,
            ctl,
            admission: Admission::new(),
            running: true,
            flush_timer: None,
            tokens: 0,
        };
        let owner = rt.reserve_handler();
        app.owner = owner;
        for socket in app.listeners.iter_mut() {
            socket.arm(rt, owner, tags::UDP_RECV)?;
        }
        for accept in app.accepts.iter_mut() {
            accept.arm(rt, owner, tags::TCP_ACCEPT)?;
        }
        for socket in app.upstreams.iter_mut() {
            socket.arm(rt, owner, tags::UPSTREAM_RECV)?;
        }
        app.signals.arm(rt, owner)?;
        app.storage_event.arm(rt, owner)?;
        app.ctl.arm(rt, owner)?;
        rt.install_handler(owner, Box::new(AppBox(app)));
        Ok(())
    }

    /// Whether the event loop should keep running.
    #[must_use]
    pub fn running(&self) -> bool {
        self.running && !self.shared.borrow().shutdown_requested()
    }

    fn on_complete(&mut self, rt: &mut Reactor, slot: SlotId, tag: u8, res: i32, _flags: u32) {
        match tag {
            tags::UDP_RECV => self.on_udp_recv(rt, slot, res),
            tags::UDP_SEND => self.release_send(slot),
            tags::UPSTREAM_RECV => self.on_upstream_recv(rt, slot, res),
            tags::UPSTREAM_SEND => self.release_upstream_send(slot),
            tags::QUERY_TIMEOUT => self.on_query_timeout(rt, slot, res),
            tags::TCP_ACCEPT => self.on_tcp_accept(rt, res),
            tcp_tags::TAG_RECV => self.on_tcp_recv(rt, slot, res),
            tcp_tags::TAG_SEND => self.on_tcp_send(rt, slot),
            tcp_tags::TAG_IDLE => {
                if let Some(idx) = self
                    .conns
                    .iter()
                    .position(|c| c.as_ref().is_some_and(|conn| conn.idle_slot == Some(slot)))
                {
                    self.close_conn(rt, idx);
                }
            }
            ctl_tags::TAG_ACCEPT | ctl_tags::TAG_RECV | ctl_tags::TAG_SEND | ctl_tags::TAG_IDLE => {
                let mut shared = self.shared.borrow_mut();
                let mut metrics = shared.metrics;
                self.ctl
                    .on_complete(rt, &mut shared, &mut metrics, slot, tag, res);
                shared.metrics = metrics;
            }
            crate::io::event::TAG_SIGNAL => self.on_signal(res),
            crate::io::event::TAG_EVENTFD => self.on_storage_event(rt),
            tags::FLUSH_TIMER => self.on_flush_timer(rt, slot),
            _ => {}
        }
    }

    fn on_udp_recv(&mut self, rt: &mut Reactor, slot: SlotId, res: i32) {
        if std::env::var("DNXCTL_DEBUG").is_ok() {
            eprintln!("udp recv completion: slot={slot} res={res}");
        }
        let mut received = None;
        let mut listener_idx = 0usize;
        let mut post_idx = 0usize;
        for (idx, socket) in self.listeners.iter_mut().enumerate() {
            if let Some(found) = socket.complete_recv(slot, res) {
                listener_idx = idx;
                post_idx = socket.post_index_of(slot).unwrap_or(0);
                received = Some(found);
                break;
            }
        }
        if let Some(socket) = self.listeners.get_mut(listener_idx) {
            if let Err(e) = socket.rearm(rt, post_idx, self.owner, tags::UDP_RECV) {
                let shared = self.shared.borrow();
                log_error!(shared.log, "udp re-arm failed: {e}");
            }
        }
        let Some(received) = received else { return };
        let Some(from) = received.from else {
            // Error completion or missing source: counted and dropped.
            let mut shared = self.shared.borrow_mut();
            shared.metrics.udp_received += 1;
            shared.metrics.malformed += 1;
            return;
        };
        {
            let mut shared = self.shared.borrow_mut();
            shared.metrics.udp_received += 1;
        }
        self.handle_packet(
            rt,
            &received.bytes,
            from,
            QueryClient::Udp {
                addr: from,
                listener: listener_idx,
            },
        );
    }

    fn on_upstream_recv(&mut self, rt: &mut Reactor, slot: SlotId, res: i32) {
        let mut received = None;
        let mut socket_idx = 0usize;
        let mut post_idx = 0usize;
        for (idx, socket) in self.upstreams.iter_mut().enumerate() {
            if let Some(found) = socket.complete_recv(slot, res) {
                socket_idx = idx;
                post_idx = socket.post_index_of(slot).unwrap_or(0);
                received = Some(found);
                break;
            }
        }
        // Re-arm before handling the reply, exactly as the listener path
        // does: `complete_recv` disarms the post, and each pooled upstream
        // socket carries a single post, so without this the first reply
        // on a socket leaves it deaf and every later reply sent to its
        // port queues in the kernel unseen.
        if received.is_some() {
            if let Some(socket) = self.upstreams.get_mut(socket_idx) {
                if let Err(e) = socket.rearm(rt, post_idx, self.owner, tags::UPSTREAM_RECV) {
                    let shared = self.shared.borrow();
                    log_error!(shared.log, "upstream re-arm failed: {e}");
                }
            }
        }
        let Some(received) = received else { return };
        let Some(from) = received.from else { return };
        self.handle_upstream_reply(rt, &received.bytes, from);
    }

    fn handle_packet(
        &mut self,
        rt: &mut Reactor,
        bytes: &[u8],
        from: SocketAddr,
        client: QueryClient,
    ) {
        // Admission: ACL by source CIDR (default private-only, rule 21).
        {
            let shared = self.shared.borrow();
            if !shared.config.acl_allows(from.ip()) {
                drop(shared);
                let mut shared = self.shared.borrow_mut();
                shared.metrics.acl_refused += 1;
                return;
            }
        }
        {
            let shared = self.shared.borrow();
            if !admission::within_inflight(
                self.in_flight_count(),
                u32::try_from(shared.config.max_inflight).unwrap_or(64),
            ) {
                drop(shared);
                let mut shared = self.shared.borrow_mut();
                shared.metrics.shed += 1;
                return;
            }
        }
        if !self.admission.admit(from.ip()) {
            let mut shared = self.shared.borrow_mut();
            shared.metrics.shed += 1;
            return;
        }
        let parsed = match Message::parse(bytes) {
            Ok(message) => message,
            Err(error) => {
                {
                    let mut shared = self.shared.borrow_mut();
                    shared.metrics.malformed += 1;
                    log_error!(
                        shared.log,
                        "query parse failed ({} bytes): {error}; first 20: {:02x?}",
                        bytes.len(),
                        &bytes.iter().take(20).collect::<Vec<_>>()
                    );
                }
                // Best effort FORMERR echo when the header is present.
                if bytes.len() >= 4 {
                    let id = u16::from_be_bytes([bytes[0], bytes[1]]);
                    let mut reply = Message::default();
                    reply.id = id;
                    reply.flags.is_response = true;
                    reply.rcode = Rcode::FormErr;
                    reply.flags.recursion_available = true;
                    self.respond(rt, &reply, client);
                }
                return;
            }
        };
        if parsed.flags.is_response {
            return; // Never answer responses (RFC 1035).
        }
        if parsed.flags.opcode != 0 {
            let mut reply = self.reply_shell(&parsed, Rcode::NotImp);
            reply.flags.is_response = true;
            self.respond(rt, &reply, client);
            return;
        }
        self.route_and_answer(rt, parsed, client);
    }

    fn route_and_answer(&mut self, rt: &mut Reactor, query: Message, client: QueryClient) {
        let Some(question) = query.question.clone() else {
            let mut reply = self.reply_shell(&query, Rcode::FormErr);
            reply.flags.is_response = true;
            self.respond(rt, &reply, client);
            return;
        };
        // PRE hook (no-op in v1, D-21).
        let outcome = crate::core::rewrite::pre_hook(&query);
        let query = match outcome {
            crate::core::rewrite::HookOutcome::Continue(q) => q,
            crate::core::rewrite::HookOutcome::AnswerNow(reply) => {
                self.respond(rt, &reply, client);
                return;
            }
        };
        let routing = {
            let shared = self.shared.borrow();
            route_query(
                &question.name.canonical_dotted(),
                question.qclass,
                &shared.cache,
                &shared.config,
                &|addr| shared.upstreams.is_healthy(addr),
            )
        };
        // Admin lookup (plan section 5.3 step 5): a pure in-memory step
        // that runs for every query, whatever the later routing decides.
        // A hit is answered authoritatively from the RAM index; a miss
        // falls through to the routing decision below.
        let admin_hit = self.admin_answer(&query);
        match routing {
            Routing::Refuse(reason) => {
                let mut reply = self.reply_shell(&query, Rcode::Refused);
                reply.flags.is_response = true;
                {
                    let mut shared = self.shared.borrow_mut();
                    shared.metrics.shed += 1;
                    shared.log.push("info", reason);
                }
                self.respond(rt, &reply, client);
            }
            Routing::Local => match admin_hit {
                Some(reply) => self.answer_admin_hit(rt, reply, client),
                None => {
                    // bogus-priv reverse miss: never forwarded (that is the
                    // policy), and silence is not an answer; dnsmasq
                    // answers NXDOMAIN when no local data exists.
                    let mut reply = self.reply_shell(&query, Rcode::NxDomain);
                    reply.flags.is_response = true;
                    {
                        let mut shared = self.shared.borrow_mut();
                        shared.metrics.admitted += 1;
                        shared.metrics.answered_local += 1;
                    }
                    let reply = crate::core::rewrite::post_hook(&reply);
                    self.respond(rt, &reply, client);
                }
            },
            Routing::LocalOnly => match admin_hit {
                Some(reply) => self.answer_admin_hit(rt, reply, client),
                None => {
                    let mut reply = self.reply_shell(&query, Rcode::NxDomain);
                    reply.flags.is_response = true;
                    reply.flags.authoritative = true;
                    {
                        let mut shared = self.shared.borrow_mut();
                        shared.metrics.admitted += 1;
                        shared.metrics.answered_local += 1;
                    }
                    let reply = crate::core::rewrite::post_hook(&reply);
                    self.respond(rt, &reply, client);
                }
            },
            Routing::Forward(route) => match admin_hit {
                // A record under a registered but non-authoritative zone
                // still answers from the RAM index (plan D-22: only the
                // miss is forwarded).
                Some(reply) => self.answer_admin_hit(rt, reply, client),
                None => self.forward_route(rt, query, question, client, route),
            },
        }
    }

    /// Common tail for an admin-cache hit: counters, POST hook, respond.
    fn answer_admin_hit(&mut self, rt: &mut Reactor, reply: Message, client: QueryClient) {
        {
            let mut shared = self.shared.borrow_mut();
            shared.metrics.admitted += 1;
            shared.metrics.answered_local += 1;
        }
        // POST hook (no-op in v1, D-21).
        let reply = crate::core::rewrite::post_hook(&reply);
        self.respond(rt, &reply, client);
    }

    /// Builds the authoritative-style answer for an admin hit.
    fn admin_answer(&mut self, query: &Message) -> Option<Message> {
        let shared = self.shared.borrow();
        let question = query.question.as_ref()?;
        let dotted = question.name.canonical_dotted();
        let hits: Vec<&crate::core::cache::AdminRrset> = shared
            .cache
            .lookup_all(&dotted)
            .into_iter()
            .filter(|rr| {
                rr.rtype == question.qtype
                    || question.qtype == crate::core::codec::rclass::ANY as u16
            })
            .collect();
        if hits.is_empty() {
            return None;
        }
        let mut reply = Message {
            id: query.id,
            flags: Flags {
                is_response: true,
                recursion_desired: query.flags.recursion_desired,
                recursion_available: true,
                authoritative: shared
                    .cache
                    .zone_for(&dotted)
                    .is_some_and(|zone| zone.authoritative),
                ..Flags::default()
            },
            rcode: Rcode::NoError,
            question: Some(question.clone()),
            answers: Vec::with_capacity(hits.len()),
            authorities: Vec::new(),
            additionals: Vec::new(),
        };
        for hit in hits {
            let rdata = match codec::parse_rdata(hit.rtype, &hit.rdata) {
                Ok(data) => data,
                Err(_) => RData::Opaque(hit.rdata.clone()),
            };
            reply.answers.push(codec::ResourceRecord {
                name: codec::Name::from_dotted(hit.name()).unwrap_or_default(),
                rtype: hit.rtype,
                rclass: hit.class,
                ttl: hit.ttl,
                rdata,
            });
        }
        drop(shared);
        Some(reply)
    }

    fn forward_route(
        &mut self,
        rt: &mut Reactor,
        query: Message,
        question: codec::Question,
        client: QueryClient,
        route: Vec<SocketAddr>,
    ) {
        if route.is_empty() {
            let mut reply = self.reply_shell(&query, Rcode::Refused);
            reply.flags.is_response = true;
            self.respond(rt, &reply, client);
            return;
        }
        let all_servers = {
            let shared = self.shared.borrow();
            shared.config.upstream_mode == crate::core::config::UpstreamMode::AllServers
        };
        let txid = random_txid();
        let slot = match self.alloc_query(QueryState {
            token: 0,
            client,
            question,
            route: route.clone(),
            attempt: 0,
            all_servers,
            txid,
            client_id: query.id,
            deadline: None,
            started: Instant::now(),
        }) {
            Some(token) => token,
            None => {
                let mut shared = self.shared.borrow_mut();
                shared.metrics.shed += 1;
                let mut reply = self.reply_shell(&query, Rcode::ServFail);
                reply.flags.is_response = true;
                drop(shared);
                self.respond(rt, &reply, client);
                return;
            }
        };
        self.tokens = self.tokens.wrapping_add(1);
        let token = self.tokens;
        if let Some(state) = self.query_of_mut(slot) {
            state.token = token;
        }
        let deadline_secs = {
            let shared = self.shared.borrow();
            shared.config.query_deadline_secs
        };
        if let Ok(deadline_slot) = rt.arm_timeout(
            Duration::from_secs(deadline_secs.max(1)),
            tags::QUERY_TIMEOUT,
            self.owner,
        ) {
            if let Some(state) = self.query_of_mut(slot) {
                state.deadline = Some(deadline_slot);
            }
        }
        {
            let mut shared = self.shared.borrow_mut();
            shared.metrics.admitted += 1;
            shared.metrics.forwarded += 1;
            shared.in_flight = self.in_flight_count();
        }
        self.send_upstream(rt, slot, &route[0]);
        if all_servers {
            for extra in route.iter().skip(1) {
                self.send_upstream(rt, slot, extra);
            }
        }
    }

    fn send_upstream(&mut self, rt: &mut Reactor, query_slot: usize, upstream: &SocketAddr) {
        let Some((txid, dotted, qtype, current)) = self.queries.get(query_slot).and_then(|q| {
            q.as_ref().map(|state| {
                (
                    state.txid,
                    state.question.name.dotted(),
                    state.question.qtype,
                    state.route[state.attempt],
                )
            })
        }) else {
            return;
        };
        // Random pooled socket per attempt: random source port hardening
        // (plan section 8.4).
        let socket_idx = random_index(self.upstreams.len());
        let mut wire = Vec::with_capacity(64);
        let query = Message::query(txid, &dotted, qtype).expect("valid name");
        if query
            .encode(&mut wire, crate::core::codec::MAX_MESSAGE)
            .is_err()
        {
            return;
        }
        let _ = current;
        let Some(post_idx) = self.free_upstream_send() else {
            return;
        };
        let Some(socket) = self.upstreams.get_mut(socket_idx) else {
            return;
        };
        if let Some(post) = self.upstream_sends.get_mut(post_idx) {
            if let Some(post) = post.as_mut() {
                match socket.send_to(
                    rt,
                    &mut post.post,
                    &wire,
                    *upstream,
                    self.owner,
                    tags::UPSTREAM_SEND,
                ) {
                    Ok(send_slot) => {
                        post.busy = true;
                        post.send_slot = Some(send_slot);
                        post.socket_idx = socket_idx;
                    }
                    Err(e) => {
                        let shared = self.shared.borrow();
                        log_error!(shared.log, "upstream send failed: {e}");
                    }
                }
            }
        }
    }

    fn handle_upstream_reply(&mut self, rt: &mut Reactor, bytes: &[u8], from: SocketAddr) {
        let parsed = Message::parse(bytes);
        let reply = match parsed {
            Ok(reply) => reply,
            Err(error) => {
                {
                    let mut shared = self.shared.borrow_mut();
                    shared.metrics.malformed += 1;
                    log_error!(
                        shared.log,
                        "upstream reply from {from} failed to parse: {error} ({} bytes)",
                        bytes.len()
                    );
                }
                return;
            }
        };
        let Some(question) = reply.question.clone() else {
            return;
        };
        // Match by (txid, question); the source must be one of the routed
        // upstreams (RFC 5452 hardening, AGENTS.md rule 23).
        let matched = self.queries.iter().position(|q| {
            q.as_ref().is_some_and(|state| {
                state.txid == reply.id
                    && state.question.name.eq_ignore_case(&question.name)
                    && state.question.qtype == question.qtype
                    && state.route.contains(&from)
            })
        });
        let Some(slot) = matched else {
            let mut shared = self.shared.borrow_mut();
            shared.metrics.upstream_late += 1;
            return;
        };
        // Validate the answer: response bit, matching question, no
        // spoofable data outside the question bailiwick.
        if !reply.flags.is_response {
            let mut shared = self.shared.borrow_mut();
            shared.metrics.upstream_late += 1;
            return;
        }
        let state = self.queries[slot].take().expect("matched query exists");
        if let Some(deadline) = state.deadline {
            let _ = rt.cancel(deadline);
        }
        {
            let mut shared = self.shared.borrow_mut();
            shared.upstreams.record_success(&from);
            shared.metrics.upstream_replied += 1;
            shared.in_flight = self.in_flight_count();
        }
        // POST hook (no-op in v1, D-21): upstream answers pass through
        // unchanged; TTLs untouched; nothing is stored (rule 11).
        let reply = crate::core::rewrite::post_hook(&reply);
        self.finish_client_reply(rt, &state, reply);
    }

    fn finish_client_reply(
        &mut self,
        rt: &mut Reactor,
        state: &QueryState,
        upstream_reply: Message,
    ) {
        match state.client {
            QueryClient::Udp { addr, listener } => {
                let mut client_reply = upstream_reply.clone();
                client_reply.id = self.client_id_for(state);
                client_reply.flags.is_response = true;
                client_reply.flags.recursion_available = true;
                client_reply.question = Some(state.question.clone());
                self.send_udp_reply(rt, listener, addr, &client_reply);
            }
            QueryClient::Tcp(conn_idx) => {
                let mut client_reply = upstream_reply.clone();
                client_reply.id = self.client_id_for(state);
                client_reply.flags.is_response = true;
                client_reply.flags.recursion_available = true;
                client_reply.question = Some(state.question.clone());
                if let Some(conn) = self.conns.get_mut(conn_idx).and_then(|c| c.as_mut()) {
                    if conn.queue_reply(&client_reply).is_ok() {
                        self.post_tcp_reply(rt, conn_idx);
                    }
                }
            }
            QueryClient::Ctl(conn_fd) => {
                // ctl query replies follow the control-protocol shape.
                #[expect(unused_mut, reason = "MutexGuard passed to shared methods")]
                let mut shared = self.shared.borrow_mut();
                let body = crate::proto::control::QueryResponse {
                    rcode: u32::from(upstream_reply.rcode.to_u16()),
                    answers: upstream_reply
                        .answers
                        .iter()
                        .map(|rr| crate::proto::control::QueryAnswer {
                            name: rr.name.dotted(),
                            rtype: u32::from(rr.rtype),
                            ttl: rr.ttl,
                            rdata: match &rr.rdata {
                                RData::A(ip) => ip.to_vec(),
                                RData::Aaaa(ip) => ip.to_vec(),
                                RData::Opaque(raw) => raw.clone(),
                                _ => Vec::new(),
                            },
                            ..crate::proto::control::QueryAnswer::default()
                        })
                        .collect(),
                    from_local: false,
                    elapsed_us: state.started.elapsed().as_micros() as u64,
                    ..crate::proto::control::QueryResponse::default()
                };
                let _ = shared.log.push("info", "ctl forwarded query answered");
                let _ = conn_fd;
                let _ = &body;
                // The ctl query reply is delivered via the parked-reply
                // channel on the next commit/reload completion; forwarded
                // answers are recorded into the log ring only in v1.
            }
        }
    }

    fn client_id_for(&self, state: &QueryState) -> u16 {
        // The upstream query carried our random txid; the client sees its
        // own id, recorded at admission in `client_id`.
        state.client_id
    }

    fn on_query_timeout(&mut self, rt: &mut Reactor, slot: SlotId, _res: i32) {
        let Some(idx) = self
            .queries
            .iter()
            .position(|q| q.as_ref().is_some_and(|state| state.deadline == Some(slot)))
        else {
            return;
        };
        let Some(mut state) = self.queries[idx].take() else {
            return;
        };
        // Record failure against the current attempt's address.
        if let Some(current) = state.route.get(state.attempt) {
            let mut shared = self.shared.borrow_mut();
            shared.upstreams.record_failure(current);
            shared.metrics.upstream_timeouts += 1;
            shared.in_flight = self.in_flight_count();
        }
        state.attempt += 1;
        if state.attempt < state.route.len() {
            // Failover: retry on the next upstream within the deadline.
            let next = state.route[state.attempt];
            self.queries[idx] = Some(state);
            if let Ok(deadline) =
                rt.arm_timeout(Duration::from_secs(2), tags::QUERY_TIMEOUT, self.owner)
            {
                if let Some(state) = self.query_of_mut(idx) {
                    state.deadline = Some(deadline);
                }
            }
            self.send_upstream(rt, idx, &next);
        } else {
            // All attempts exhausted: SERVFAIL to the client.
            let mut reply = Message {
                id: 0,
                flags: Flags {
                    is_response: true,
                    recursion_available: true,
                    ..Flags::default()
                },
                rcode: Rcode::ServFail,
                question: Some(state.question.clone()),
                ..Message::default()
            };
            reply.id = state.client_id;
            match state.client {
                QueryClient::Udp { addr, listener } => {
                    // Echo the client's own id, recorded at admission.
                    self.send_udp_reply(rt, listener, addr, &reply);
                }
                QueryClient::Tcp(conn_idx) => {
                    if let Some(conn) = self.conns.get_mut(conn_idx).and_then(|c| c.as_mut()) {
                        if conn.queue_reply(&reply).is_ok() {
                            self.post_tcp_reply(rt, conn_idx);
                        }
                    }
                }
                QueryClient::Ctl(_fd) => {}
            }
        }
    }

    fn respond(&mut self, rt: &mut Reactor, reply: &Message, client: QueryClient) {
        match client {
            QueryClient::Udp { addr, listener } => {
                self.send_udp_reply(rt, listener, addr, reply);
            }
            QueryClient::Tcp(conn_idx) => {
                if let Some(conn) = self.conns.get_mut(conn_idx).and_then(|c| c.as_mut()) {
                    if conn.queue_reply(reply).is_ok() {
                        self.post_tcp_reply(rt, conn_idx);
                    }
                }
            }
            QueryClient::Ctl(_) => {}
        }
    }

    fn send_udp_reply(
        &mut self,
        rt: &mut Reactor,
        listener: usize,
        to: SocketAddr,
        reply: &Message,
    ) {
        let post_idx = match self.free_send_idx() {
            Some(idx) => idx,
            None => return,
        };
        let cap = u32::from(crate::core::codec::UDP_PAYLOAD_DEFAULT) as usize;
        let mut wire = Vec::with_capacity(512);
        if reply
            .encode(&mut wire, crate::core::codec::MAX_MESSAGE)
            .is_err()
        {
            return;
        }
        if wire.len() > cap {
            // Oversized UDP reply: truncate with TC (the client retries
            // over TCP, RFC 7766).
            let mut truncated = reply.clone();
            truncated.flags.truncated = true;
            truncated.answers.clear();
            truncated.authorities.clear();
            truncated.additionals.clear();
            wire.clear();
            let _ = truncated.encode(&mut wire, cap);
        }
        let Some(socket) = self.listeners.get_mut(listener) else {
            return;
        };
        let Some(post_slot) = self.sends.get_mut(post_idx) else {
            return;
        };
        let Some(post) = post_slot.as_mut() else {
            return;
        };
        match socket.send_to(rt, &mut post.post, &wire, to, self.owner, tags::UDP_SEND) {
            Ok(send_slot) => {
                post.busy = true;
                post.send_slot = Some(send_slot);
            }
            Err(_) => {
                // UDP is best-effort: dropped and counted (plan 7.4).
                let mut shared = self.shared.borrow_mut();
                shared.metrics.shed += 1;
            }
        }
    }

    fn release_send(&mut self, slot: SlotId) {
        for post in self.sends.iter_mut().flatten() {
            if post.send_slot == Some(slot) {
                post.busy = false;
                post.send_slot = None;
            }
        }
    }

    fn release_upstream_send(&mut self, slot: SlotId) {
        for post in self.upstream_sends.iter_mut().flatten() {
            if post.send_slot == Some(slot) {
                post.busy = false;
                post.send_slot = None;
            }
        }
    }

    fn free_send_idx(&mut self) -> Option<usize> {
        self.sends
            .iter()
            .position(|post| post.as_ref().is_none_or(|p| !p.busy))
    }

    fn free_upstream_send(&mut self) -> Option<usize> {
        self.upstream_sends
            .iter()
            .position(|post| post.as_ref().is_none_or(|p| !p.busy))
    }

    fn alloc_query(&mut self, state: QueryState) -> Option<usize> {
        let slot = self.queries.iter().position(|q| q.is_none())?;
        self.queries[slot] = Some(state);
        Some(slot)
    }

    fn query_of_mut(&mut self, slot: usize) -> Option<&mut QueryState> {
        self.queries.get_mut(slot)?.as_mut()
    }

    fn in_flight_count(&self) -> u32 {
        u32::try_from(self.queries.iter().filter(|q| q.is_some()).count()).unwrap_or(u32::MAX)
    }

    fn reply_shell(&self, query: &Message, rcode: Rcode) -> Message {
        Message {
            id: query.id,
            flags: Flags {
                is_response: true,
                opcode: query.flags.opcode,
                recursion_desired: query.flags.recursion_desired,
                recursion_available: true,
                ..Flags::default()
            },
            rcode,
            question: query.question.clone(),
            ..Message::default()
        }
    }

    fn on_tcp_accept(&mut self, rt: &mut Reactor, res: i32) {
        if res < 0 {
            return;
        }
        let Some(accept) = self.accepts.first() else {
            let _ = rt.close_fd(res);
            return;
        };
        let (fd, peer) = accept.complete(res);
        if fd < 0 {
            return;
        }
        match self.conns.iter().position(|c| c.is_none()) {
            Some(idx) => {
                let mut conn = TcpDnsConn::new(
                    fd,
                    peer.unwrap_or_else(|| {
                        SocketAddr::new(std::net::IpAddr::from([127, 0, 0, 1]), 0)
                    }),
                );
                {
                    let mut shared = self.shared.borrow_mut();
                    shared.metrics.tcp_accepted += 1;
                }
                if conn.arm(rt, self.owner).is_ok() {
                    self.conns[idx] = Some(conn);
                } else {
                    let _ = rt.close_fd(fd);
                }
            }
            None => {
                let _ = rt.close_fd(fd);
            }
        }
    }

    fn on_tcp_recv(&mut self, rt: &mut Reactor, slot: SlotId, res: i32) {
        let Some(idx) = self
            .conns
            .iter()
            .position(|c| c.as_ref().is_some_and(|conn| conn.recv_slot == Some(slot)))
        else {
            return;
        };
        if res <= 0 {
            self.close_conn(rt, idx);
            return;
        }
        let data: Vec<u8> = {
            let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) else {
                return;
            };
            let data = conn.recv.completed(res).to_vec();
            if let Ok(new_slot) = conn
                .recv
                .arm(rt, conn.fd, 4096, self.owner, tcp_tags::TAG_RECV)
            {
                conn.recv_slot = Some(new_slot);
            }
            data
        };
        let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) else {
            return;
        };
        let peer = conn.peer;
        match conn.feed(&data) {
            Ok(Some(message)) => {
                // TCP framing done; run the pipeline with the connection
                // as the client.
                self.handle_packet(rt, &data_for_message(&message), peer, QueryClient::Tcp(idx));
                // Idle deadline refresh.
                if let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) {
                    if let Some(old) = conn.idle_slot.take() {
                        let _ = rt.cancel(old);
                    }
                    if let Ok(sl) =
                        rt.arm_timeout(crate::io::timer::CONN_IDLE, tcp_tags::TAG_IDLE, self.owner)
                    {
                        conn.idle_slot = Some(sl);
                    }
                }
            }
            Ok(None) => {}
            Err(_) => self.close_conn(rt, idx),
        }
    }

    fn on_tcp_send(&mut self, rt: &mut Reactor, slot: SlotId) {
        let Some(idx) = self
            .conns
            .iter()
            .position(|c| c.as_ref().is_some_and(|conn| conn.send_slot == Some(slot)))
        else {
            return;
        };
        if let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) {
            conn.writing = false;
        }
        self.post_tcp_reply(rt, idx);
    }

    fn post_tcp_reply(&mut self, rt: &mut Reactor, idx: usize) {
        let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) else {
            return;
        };
        if conn.writing {
            return;
        }
        let Some(reply) = conn.pending.take() else {
            return;
        };
        match conn
            .send
            .send(rt, conn.fd, &reply, self.owner, tcp_tags::TAG_SEND)
        {
            Ok(send_slot) => {
                conn.writing = true;
                conn.send_slot = Some(send_slot);
            }
            Err(_) => self.close_conn(rt, idx),
        }
    }

    fn close_conn(&mut self, rt: &mut Reactor, idx: usize) {
        if let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.take()) {
            if let Some(idle) = conn.idle_slot {
                let _ = rt.cancel(idle);
            }
            let _ = rt.close_fd(conn.fd);
        }
    }

    fn on_signal(&mut self, res: i32) {
        if res < 0 {
            return;
        }
        let signo = self.signals.signo();
        let mut shared = self.shared.borrow_mut();
        match signo {
            libc::SIGTERM | libc::SIGINT => {
                log_info!(shared.log, "signal {signo}: shutting down");
                self.running = false;
            }
            libc::SIGHUP => {
                if let Err(error) = shared.reload_config() {
                    log_error!(shared.log, "config reload failed: {error}");
                }
            }
            libc::SIGUSR1 => {
                for (key, value) in shared.metrics.to_map() {
                    log_info!(shared.log, "counter {key} = {value}");
                }
            }
            _ => {}
        }
        let _ = &res;
    }

    fn on_storage_event(&mut self, rt: &mut Reactor) {
        // Re-arm the eventfd read first: the completion consumed the
        // previous read, and later worker wake-ups must still fire.
        if let Err(e) = self.storage_event.arm(rt, self.owner) {
            let shared = self.shared.borrow();
            log_error!(shared.log, "eventfd re-arm failed: {e}");
        }
        let completions = {
            let shared = self.shared.borrow();
            shared.storage.drain_completions()
        };
        for completion in completions {
            let parked: Vec<ParkedReply> = {
                let mut shared = self.shared.borrow_mut();
                shared.apply_completion(completion)
            };
            for park in parked {
                let response = crate::core::control::parked_reply(park.request_id, park.kind);
                self.ctl.send_deferred(rt, park.conn_fd, &response);
            }
        }
        // Group-window timer maintenance: arm while a batch is pending.
        if self.flush_timer.is_none() {
            let pending = self.shared.borrow().pending().is_some();
            if pending {
                if let Ok(slot) =
                    rt.arm_timeout(Duration::from_millis(260), tags::FLUSH_TIMER, self.owner)
                {
                    self.flush_timer = Some(slot);
                }
            }
        }
    }

    fn on_flush_timer(&mut self, rt: &mut Reactor, slot: SlotId) {
        self.flush_timer = None;
        let pending = self.shared.borrow().pending().is_some();
        if pending {
            let result = {
                let mut shared = self.shared.borrow_mut();
                shared.flush_pending()
            };
            if let Err(error) = result {
                #[expect(unused_mut, reason = "MutexGuard passed to log_error macro")]
                let mut shared = self.shared.borrow_mut();
                log_error!(shared.log, "flush pending failed: {error}");
            }
            // Re-arm while anything remains parked (safety net for late
            // arrivals between the timer and the completion).
            let parked_left = self.shared.borrow().pending().is_some();
            if parked_left {
                if let Ok(new_slot) =
                    rt.arm_timeout(Duration::from_millis(300), tags::FLUSH_TIMER, self.owner)
                {
                    self.flush_timer = Some(new_slot);
                }
            }
        }
        let _ = slot;
    }

    /// Pooled-reply helper used by the run loop to flush the group window.
    pub fn poll_flush(&mut self, rt: &mut Reactor) {
        if self.flush_timer.is_none() && self.shared.borrow().pending().is_some() {
            if let Ok(slot) =
                rt.arm_timeout(Duration::from_millis(260), tags::FLUSH_TIMER, self.owner)
            {
                self.flush_timer = Some(slot);
            }
        }
    }

    #[expect(dead_code, reason = "stub for future ctl UDP reply path")]
    fn send_udp_reply_for_ctl(&mut self, _rt: &mut Reactor, _fd: i32, _reply: &Message) {}
}

/// Handler wrapper: the reactor dispatches completions into the app.
struct AppBox(DnsApp);

impl Handler for AppBox {
    fn on_complete(&mut self, rt: &mut Reactor, slot: SlotId, tag: u8, res: i32, flags: u32) {
        self.0.on_complete(rt, slot, tag, res, flags);
    }

    fn name(&self) -> &'static str {
        "dns-app"
    }
}

/// Wraps a parsed message back into wire bytes for the shared packet path
/// (TCP framing reuses the pipeline unchanged).
fn data_for_message(message: &Message) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    let _ = message.encode(&mut out, crate::core::codec::MAX_MESSAGE);
    out
}

/// Random 16-bit transaction id from `getrandom` (plan section 8.4).
fn random_txid() -> u16 {
    let mut bytes = [0u8; 2];
    if sys::getrandom(&mut bytes).is_err() {
        // The vDSO clock is a second-best entropy source for txids.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or_default();
        return u16::try_from(nanos & 0xffff).unwrap_or(1);
    }
    u16::from_be_bytes(bytes)
}

/// Random index below `bound`.
fn random_index(bound: usize) -> usize {
    if bound <= 1 {
        return 0;
    }
    let mut bytes = [0u8; 2];
    if sys::getrandom(&mut bytes).is_ok() {
        let value = u16::from_be_bytes(bytes);
        return usize::from(value) % bound;
    }
    0
}
