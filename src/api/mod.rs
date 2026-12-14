//! dnxapi: the HTTP REST API server (plan section 12, file `api/mod.rs`).
//! A separate process that never parses HTTP inside the DNS daemon: it is
//! a client of the unix control socket. Its own reactor drives the HTTP
//! listeners and the control client together.

pub mod auth;
pub mod dto;
pub mod handlers;
pub mod http;
pub mod json;
pub mod problem;

use crate::api::auth::Tokens;
use crate::api::handlers::{route, Render, Route};
use crate::io::net::{TcpAcceptPost, TcpRecvPost, TcpSendPost};
use crate::io::reactor::{Handler, HandlerId, Reactor, SlotId};
use crate::io::uds::client::CtlClientIo;
use crate::io::uds::frame::{FrameDecoder, MAX_RESPONSE};
use crate::io::IoError;
use crate::proto::control as ctl;
use crate::proto::control::{Code, ControlMessage, Request, Response};
use std::net::SocketAddr;
use std::path::PathBuf;

/// Maximum concurrent HTTP connections (plan section 3.4: 16).
pub const MAX_CONNS: usize = 16;

/// Op tags.
const TAG_ACCEPT: u8 = 70;
const TAG_RECV: u8 = 71;
const TAG_SEND: u8 = 72;
const TAG_IDLE: u8 = 73;
const TAG_CTL_RECV: u8 = 74;
const TAG_CTL_SEND: u8 = 75;
const TAG_DEADLINE: u8 = 76;
const TAG_RETRY: u8 = 77;

/// Top-level API error.
#[derive(Debug)]
pub struct ApiError(pub String);

impl core::fmt::Display for ApiError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ApiError {}

/// dnxapi configuration.
#[derive(Debug, Clone)]
pub struct ApiConfig {
    /// HTTP listen address.
    pub listen: SocketAddr,
    /// Control socket path.
    pub control_path: PathBuf,
    /// Bearer tokens.
    pub tokens: Tokens,
    debug: bool,
}

impl Default for ApiConfig {
    fn default() -> Self {
        ApiConfig {
            listen: SocketAddr::new(std::net::IpAddr::from([127, 0, 0, 1]), 8080),
            control_path: PathBuf::from("/run/dnxpro/dnxpro.sock"),
            tokens: Tokens::default(),
            debug: std::env::var_os("DNXAPI_DEBUG").is_some(),
        }
    }
}

/// Runs the API server.
///
/// # Errors
/// Returns an api error for startup failures.
pub fn run() -> Result<(), ApiError> {
    let config = load_config()?;
    if !config.listen.ip().is_loopback() && !config.tokens.configured() {
        return Err(ApiError("non-loopback listener requires tokens".into()));
    }
    let mut rt = Reactor::new().map_err(|e| ApiError(e.to_string()))?;
    ApiApp::new(&mut rt, config).map_err(|e| ApiError(e.to_string()))?;
    let mut running = true;
    while running {
        rt.run_once()
            .map_err(|e| ApiError(format!("reactor failure: {e}")))?;
        // The shutdown endpoint flips the shared flag; v1 keeps the loop
        // until the process is stopped by the supervisor.
        running = true;
    }
    Ok(())
}

fn load_config() -> Result<ApiConfig, ApiError> {
    use crate::settings::{Row, Value};
    let path = std::env::args().nth(1).unwrap_or_default();
    let path = if path.is_empty() {
        std::env::var_os("DNXAPI_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/etc/dnxpro/dnxapi.toml"))
    } else {
        PathBuf::from(path)
    };
    let (text, trusted) = read_config(&path)?;
    let mut config = ApiConfig::default();
    for row in crate::settings::parse(&text).map_err(|e| match e {
        crate::settings::ConfigError::Syntax { line, .. } => {
            ApiError(format!("invalid API configuration at line {line}"))
        }
        _ => ApiError("invalid API configuration".into()),
    })? {
        let Row::KeyValue(key, value) = row else {
            return Err(ApiError("unknown API section".into()));
        };
        match (key.as_str(), value) {
            ("listen", Value::Str(addr)) => {
                config.listen = addr
                    .parse()
                    .map_err(|_| ApiError("invalid listen address".into()))?
            }
            ("path", Value::Str(path)) if !path.is_empty() => config.control_path = path.into(),
            ("token_file", Value::Str(path)) => {
                let (contents, root) = read_config(std::path::Path::new(&path))?;
                if !root {
                    return Err(ApiError(
                        "token file must be root owned and protected from modification".into(),
                    ));
                }
                for line in contents.lines().map(str::trim).filter(|l| !l.is_empty()) {
                    config.tokens.load_entry(line)?;
                }
            }
            ("admin_tokens" | "read_tokens", Value::StrList(tokens)) => {
                if !trusted && !tokens.is_empty() {
                    return Err(ApiError(
                        "token configuration must be root owned and protected from modification"
                            .into(),
                    ));
                }
                for token in tokens {
                    config.tokens.add(
                        if key == "admin_tokens" {
                            auth::Scope::Admin
                        } else {
                            auth::Scope::Read
                        },
                        &token,
                    )?;
                }
            }
            _ => return Err(ApiError(format!("unknown or invalid API setting {key}"))),
        }
    }
    Ok(config)
}
fn read_config(path: &std::path::Path) -> Result<(String, bool), ApiError> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let err = |e| ApiError(format!("cannot read {}: {e}", path.display()));
    let file = std::fs::File::open(path).map_err(err)?;
    let meta = file.metadata().map_err(err)?;
    let mut text = String::new();
    file.take(1_048_577)
        .read_to_string(&mut text)
        .map_err(err)?;
    if text.len() > 1_048_576 {
        return Err(ApiError("configuration too large".into()));
    }
    Ok((
        text,
        meta.is_file() && meta.uid() == 0 && meta.mode() & 0o022 == 0,
    ))
}

/// One HTTP connection.
struct Conn {
    generation: u64,
    peer: std::net::IpAddr,
    fd: i32,
    parser: http::RequestParser,
    recv: TcpRecvPost,
    recv_slot: Option<SlotId>,
    send: TcpSendPost,
    send_slot: Option<SlotId>,
    idle_slot: Option<SlotId>,
    pending_reply: Option<Vec<u8>>,
    writing: bool,
    closing: bool,
    close_after_send: bool,
    /// The control request this connection is waiting for.
    waiting: Option<Waiting>,
}

struct Exchange {
    idx: usize,
    generation: u64,
    id: u64,
    deadline: SlotId,
}
struct Waiting {
    request: Request,
    render: Render,
}

/// The API application handler.
pub struct ApiApp {
    owner: HandlerId,
    config: ApiConfig,
    accept: TcpAcceptPost,
    conns: Vec<Option<Conn>>,
    ctl: CtlClientIo,
    ctl_decoder: FrameDecoder,
    /// Connection whose control request is in flight (one at a time,
    /// plan section 7.5: one in-flight request per control connection).
    ctl_inflight: Option<Exchange>,
    lost: bool,
    failures: std::collections::BTreeMap<std::net::IpAddr, (std::time::Instant, u32)>,
    /// Queued connections waiting for the control socket.
    ctl_queue: Vec<usize>,
    seq: u64,
}

impl ApiApp {
    /// Binds the listener, connects the control client, registers the
    /// handler and arms every socket.
    ///
    /// # Errors
    /// Returns the first setup failure.
    pub fn new(rt: &mut Reactor, config: ApiConfig) -> Result<(), IoError> {
        let accept = TcpAcceptPost::bind(config.listen, MAX_CONNS as i32)?;
        let ctl = CtlClientIo::connect(&config.control_path)
            .map_err(|e| IoError::Ring(format!("control socket: {e}")))?;
        let mut app = ApiApp {
            owner: 0,
            config,
            accept,
            conns: (0..MAX_CONNS).map(|_| None).collect(),
            ctl,
            ctl_decoder: FrameDecoder::new(),
            ctl_inflight: None,
            ctl_queue: Vec::new(),
            seq: 1,
            lost: false,
            failures: Default::default(),
        };
        let owner = rt.reserve_handler();
        app.owner = owner;
        app.accept.arm(rt, owner, TAG_ACCEPT)?;
        app.ctl.arm_recv(rt, owner, TAG_CTL_RECV)?;
        rt.install_handler(owner, Box::new(AppBox(app)));
        Ok(())
    }

    fn handle_request(&mut self, rt: &mut Reactor, conn_idx: usize, request: http::Request) {
        let auth = self.config.tokens.check(request.header("authorization"));
        if !matches!(auth, auth::AuthVerdict::Granted(_)) {
            let Some(peer) = self
                .conns
                .get(conn_idx)
                .and_then(Option::as_ref)
                .map(|c| c.peer)
            else {
                return;
            };
            let now = std::time::Instant::now();
            self.failures
                .retain(|_, (start, _)| now.duration_since(*start).as_secs() < 60);
            if self.failures.len() >= 1024 && !self.failures.contains_key(&peer) || {
                let entry = self.failures.entry(peer).or_insert((now, 0));
                entry.1 = entry.1.saturating_add(1);
                entry.1 > 10
            } {
                self.reply_static(
                    rt,
                    conn_idx,
                    429,
                    "Too Many Requests",
                    problem::problem(429, "Too Many Requests", "authentication failure limit", ""),
                );
                return;
            }
        }
        let route = route(&request, &auth);
        match route {
            Route::Static {
                status,
                reason,
                body,
            } => {
                self.reply_static(rt, conn_idx, status, reason, body);
            }
            Route::Control { request, render } => {
                self.submit_ctl(rt, conn_idx, request, render);
            }
        }
    }

    fn reply_static(
        &mut self,
        rt: &mut Reactor,
        conn_idx: usize,
        status: u16,
        reason: &'static str,
        body: Vec<u8>,
    ) {
        let content_type = if body.is_empty() {
            "text/plain"
        } else {
            "application/problem+json"
        };
        let response = http::response(status, reason, content_type, &body, false);
        if let Some(conn) = self.conns.get_mut(conn_idx).and_then(|c| c.as_mut()) {
            conn.pending_reply = Some(response);
        }
        self.post_reply(rt, conn_idx);
    }

    fn submit_ctl(&mut self, rt: &mut Reactor, conn_idx: usize, request: Request, render: Render) {
        if let Some(conn) = self.conns.get_mut(conn_idx).and_then(|c| c.as_mut()) {
            conn.waiting = Some(Waiting { request, render });
        }
        // Every waiting connection enters the queue; `send_next_ctl`
        // picks it up immediately when no request is in flight.
        self.ctl_queue.push(conn_idx);
        if self.ctl_inflight.is_none() {
            self.send_next_ctl(rt);
        }
    }

    fn send_next_ctl(&mut self, rt: &mut Reactor) {
        while self.ctl_inflight.is_none()
            && (!self.ctl.sending() || self.lost)
            && !self.ctl_queue.is_empty()
        {
            let idx = self.ctl_queue.remove(0);
            let Some(conn) = self
                .conns
                .get_mut(idx)
                .and_then(Option::as_mut)
                .filter(|c| !c.closing)
            else {
                continue;
            };
            let Some(waiting) = conn.waiting.as_mut() else {
                continue;
            };
            let id = self.seq;
            self.seq = self.seq.wrapping_add(1);
            waiting.request.request_id = id;
            let mut payload = Vec::new();
            if self.config.debug {
                note(&format!("control request {id} for connection {idx}"));
            }
            if self.lost {
                self.gateway(rt, idx, 502);
                continue;
            }
            let Ok(deadline) =
                rt.arm_timeout(crate::io::timer::CTL_REQUEST, TAG_DEADLINE, self.owner)
            else {
                self.gateway(rt, idx, 502);
                continue;
            };
            if waiting.request.encode(&mut payload).is_ok()
                && self
                    .ctl
                    .send_request(rt, &payload, self.owner, TAG_CTL_SEND)
                    .is_ok()
            {
                self.ctl_inflight = Some(Exchange {
                    idx,
                    generation: conn.generation,
                    id,
                    deadline,
                });
                return;
            }
            let _ = rt.cancel(deadline);
            self.gateway(rt, idx, 502);
        }
    }
    fn gateway(&mut self, rt: &mut Reactor, idx: usize, status: u16) {
        let title = if status == 504 {
            "Gateway Timeout"
        } else {
            "Bad Gateway"
        };
        if let Some(conn) = self.conns.get_mut(idx).and_then(Option::as_mut) {
            conn.waiting = None;
            conn.close_after_send = true;
            conn.pending_reply = Some(http::response(
                status,
                title,
                "application/problem+json",
                &problem::problem(status, title, "control socket failure", ""),
                true,
            ));
        }
        self.post_reply(rt, idx);
    }
    fn fail_exchange(&mut self, rt: &mut Reactor, status: u16) {
        if let Some(x) = self.ctl_inflight.take() {
            if status != 504 {
                let _ = rt.cancel(x.deadline);
            }
            if self
                .conns
                .get(x.idx)
                .and_then(Option::as_ref)
                .is_some_and(|c| !c.closing && c.generation == x.generation)
            {
                self.gateway(rt, x.idx, status);
            }
        }
        self.send_next_ctl(rt);
    }
    fn on_ctl_frame(&mut self, rt: &mut Reactor, frame: &[u8]) {
        let Ok(response) = Response::decode(frame) else {
            self.fail_exchange(rt, 502);
            return;
        };
        let Some(x) = self.ctl_inflight.as_ref() else {
            return;
        };
        if x.id != response.request_id {
            return;
        }
        let idx = x.idx;
        let generation = x.generation;
        let _ = rt.cancel(x.deadline);
        self.ctl_inflight = None;
        if let Some(conn) = self
            .conns
            .get_mut(idx)
            .and_then(Option::as_mut)
            .filter(|c| !c.closing && c.generation == generation)
        {
            if let Some(waiting) = conn.waiting.take() {
                let (status, reason) = match response.status.code.as_known() {
                    Some(Code::OK) => (200, "OK"),
                    Some(Code::INVALID_ARGUMENT) => (400, "Bad Request"),
                    Some(Code::NOT_FOUND) => (404, "Not Found"),
                    Some(Code::ALREADY_EXISTS) => (409, "Conflict"),
                    Some(Code::PERMISSION_DENIED) => (403, "Forbidden"),
                    Some(Code::RESOURCE_EXHAUSTED) => (429, "Too Many Requests"),
                    Some(Code::FAILED_PRECONDITION) => (412, "Precondition Failed"),
                    Some(Code::UNAVAILABLE) => (503, "Service Unavailable"),
                    Some(Code::UNSUPPORTED_VERSION) => (505, "Version Not Supported"),
                    _ => (500, "Internal Server Error"),
                };
                let (kind, body) = if status == 200 {
                    (
                        "application/json",
                        render_response(&response, waiting.render).into_bytes(),
                    )
                } else {
                    (
                        "application/problem+json",
                        problem::problem(status, reason, &response.status.message, ""),
                    )
                };
                conn.pending_reply = Some(http::response(status, reason, kind, &body, false));
                self.post_reply(rt, idx);
            }
        }
        self.send_next_ctl(rt);
    }
    fn post_reply(&mut self, rt: &mut Reactor, conn_idx: usize) {
        let Some(conn) = self.conns.get_mut(conn_idx).and_then(|c| c.as_mut()) else {
            return;
        };
        if conn.closing || conn.writing {
            return;
        }
        let Some(reply) = conn.pending_reply.take() else {
            return;
        };
        match conn.send.send(rt, conn.fd, &reply, self.owner, TAG_SEND) {
            Ok(slot) => {
                conn.writing = true;
                conn.send_slot = Some(slot);
            }
            Err(_) => {
                self.close_conn(rt, conn_idx);
            }
        }
    }

    fn close_conn(&mut self, rt: &mut Reactor, idx: usize) {
        self.ctl_queue.retain(|i| *i != idx);
        let Some(conn) = self.conns.get_mut(idx).and_then(Option::as_mut) else {
            return;
        };
        if !conn.closing {
            conn.closing = true;
            for slot in [conn.idle_slot.take(), conn.recv_slot, conn.send_slot]
                .into_iter()
                .flatten()
            {
                let _ = rt.cancel(slot);
            }
        }
        if conn.recv_slot.is_none() && conn.send_slot.is_none() {
            let _ = rt.close_fd(conn.fd);
            if let Some(entry) = self.conns.get_mut(idx) {
                *entry = None;
            }
        }
    }
}

impl Waiting {
    #[expect(
        dead_code,
        reason = "helper fn payload_of is unused in the api feature build"
    )]
    fn payload_of(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let _ = self.request.encode(&mut out);
        out
    }
}

/// Renders a control response into JSON text by its typed body.
fn render_response(response: &Response, render: Render) -> String {
    let body = response.body.as_ref();
    match render {
        Render::Status => match body {
            Some(ctl::response::Body::StatusRsp(body)) => dto::status_to_json(body),
            _ => String::new(),
        },
        Render::Stats => match body {
            Some(ctl::response::Body::Stats(body)) => dto::stats_to_json(body),
            _ => String::new(),
        },
        Render::Cache => match body {
            Some(ctl::response::Body::Cache(body)) => dto::cache_stat_to_json(body),
            _ => String::new(),
        },
        Render::ZoneList => match body {
            Some(ctl::response::Body::Zone(body)) => dto::zones_to_json(body),
            _ => String::new(),
        },
        Render::RecordList => match body {
            Some(ctl::response::Body::Record(body)) => dto::records_to_json(body),
            _ => String::new(),
        },
        Render::UpstreamList => match body {
            Some(ctl::response::Body::Upstream(body)) => dto::upstreams_to_json(body),
            _ => String::new(),
        },
        Render::Query => match body {
            Some(ctl::response::Body::Query(body)) => dto::query_to_json(body),
            _ => String::new(),
        },
        Render::Config => match body {
            Some(ctl::response::Body::Config(body)) => dto::config_to_json(body),
            _ => String::new(),
        },
        Render::Empty => String::new(),
    }
}

impl Handler for AppBox {
    fn on_complete(&mut self, rt: &mut Reactor, slot: SlotId, tag: u8, res: i32, _flags: u32) {
        let app = &mut self.0;
        match tag {
            TAG_ACCEPT => app.on_accept(rt, res),
            TAG_RECV => app.on_recv(rt, slot, res),
            TAG_SEND => app.on_send(rt, slot, res),
            TAG_IDLE => app.on_idle(slot, rt),
            TAG_CTL_RECV => app.on_ctl_recv(rt, slot, res),
            TAG_CTL_SEND => {
                if app.ctl.sent(slot) {
                    if res <= 0 {
                        app.lost = true;
                        app.fail_exchange(rt, 502);
                    } else {
                        app.send_next_ctl(rt);
                    }
                }
            }
            TAG_DEADLINE
                if app
                    .ctl_inflight
                    .as_ref()
                    .is_some_and(|x| x.deadline == slot) =>
            {
                if app.ctl.sending() {
                    app.lost = true;
                }
                app.fail_exchange(rt, 504);
            }
            TAG_RETRY => app.rearm_accept(rt, 0),
            _ => {}
        }
    }

    fn name(&self) -> &'static str {
        "dnxapi"
    }
}

/// Handler wrapper.
struct AppBox(ApiApp);

impl ApiApp {
    fn rearm_accept(&mut self, rt: &mut Reactor, res: i32) {
        if res == -libc::EMFILE || self.accept.arm(rt, self.owner, TAG_ACCEPT).is_err() {
            note("accept unavailable; retrying");
            if rt
                .arm_timeout(std::time::Duration::from_millis(100), TAG_RETRY, self.owner)
                .is_err()
            {
                note("cannot schedule accept retry");
            }
        }
    }
    fn on_accept(&mut self, rt: &mut Reactor, res: i32) {
        let (fd, peer) = self.accept.complete(res);
        self.rearm_accept(rt, res);
        if fd < 0 {
            return;
        }
        let Some(peer) = peer else {
            let _ = rt.close_fd(fd);
            return;
        };
        self.seq = self.seq.wrapping_add(1);
        match self.conns.iter().position(|c| c.is_none()) {
            Some(idx) => {
                let mut conn = Conn {
                    generation: self.seq,
                    peer: peer.ip(),
                    fd,
                    parser: http::RequestParser::default(),
                    recv: TcpRecvPost::new(),
                    recv_slot: None,
                    send: TcpSendPost::new(),
                    send_slot: None,
                    idle_slot: None,
                    pending_reply: None,
                    writing: false,
                    closing: false,
                    close_after_send: false,
                    waiting: None,
                };
                if let Ok(sl) = conn.recv.arm(rt, fd, 4096, self.owner, TAG_RECV) {
                    conn.recv_slot = Some(sl);
                } else {
                    let _ = rt.close_fd(fd);
                    return;
                }
                if let Ok(sl) = rt.arm_timeout(crate::io::timer::CONN_IDLE, TAG_IDLE, self.owner) {
                    conn.idle_slot = Some(sl);
                }
                if let Some(entry) = self.conns.get_mut(idx) {
                    *entry = Some(conn);
                }
            }
            None => {
                let _ = rt.close_fd(fd);
            }
        }
    }

    fn on_recv(&mut self, rt: &mut Reactor, slot: SlotId, res: i32) {
        if self.config.debug {
            note(&format!("api recv completion: slot={slot} res={res}"));
        }
        let Some(idx) = self
            .conns
            .iter()
            .position(|c| c.as_ref().is_some_and(|conn| conn.recv_slot == Some(slot)))
        else {
            return;
        };
        if let Some(conn) = self.conns.get_mut(idx).and_then(Option::as_mut) {
            conn.recv_slot = None;
            if conn.closing {
                self.close_conn(rt, idx);
                return;
            }
        }
        if res <= 0 {
            self.close_conn(rt, idx);
            return;
        }
        let data: Vec<u8> = {
            let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) else {
                return;
            };
            let data = conn.recv.completed(res).to_vec();
            if let Ok(new_slot) = conn.recv.arm(rt, conn.fd, 4096, self.owner, TAG_RECV) {
                conn.recv_slot = Some(new_slot);
            } else {
                self.close_conn(rt, idx);
                return;
            }
            data
        };
        let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) else {
            return;
        };
        // One request at a time: park new input while a reply is pending.
        if conn.waiting.is_some() || conn.writing || conn.pending_reply.is_some() {
            return;
        }
        match conn.parser.feed(&data) {
            Ok(Some(request)) => {
                self.handle_request(rt, idx, request);
                if let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) {
                    if let Some(old) = conn.idle_slot.take() {
                        let _ = rt.cancel(old);
                    }
                    if let Ok(sl) =
                        rt.arm_timeout(crate::io::timer::CONN_IDLE, TAG_IDLE, self.owner)
                    {
                        conn.idle_slot = Some(sl);
                    }
                }
            }
            Ok(None) => {}
            Err(_) => {
                let response = http::response(
                    400,
                    "Bad Request",
                    "application/problem+json",
                    &problem::problem(400, "Bad Request", "malformed HTTP", ""),
                    true,
                );
                if let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) {
                    conn.close_after_send = true;
                    conn.pending_reply = Some(response);
                }
                self.post_reply(rt, idx);
            }
        }
    }

    fn on_send(&mut self, rt: &mut Reactor, slot: SlotId, res: i32) {
        let Some(idx) = self
            .conns
            .iter()
            .position(|c| c.as_ref().is_some_and(|c| c.send_slot == Some(slot)))
        else {
            return;
        };
        if let Some(conn) = self.conns.get_mut(idx).and_then(Option::as_mut) {
            conn.send_slot = None;
            conn.writing = false;
            if conn.closing || res <= 0 || conn.close_after_send {
                self.close_conn(rt, idx);
                return;
            }
        }
        self.post_reply(rt, idx);
    }

    fn on_idle(&mut self, slot: SlotId, rt: &mut Reactor) {
        if let Some(idx) = self
            .conns
            .iter()
            .position(|c| c.as_ref().is_some_and(|conn| conn.idle_slot == Some(slot)))
        {
            self.close_conn(rt, idx);
        }
    }

    fn on_ctl_recv(&mut self, rt: &mut Reactor, _slot: SlotId, res: i32) {
        let bytes = self.ctl.completed(res);
        if bytes.is_empty() {
            self.lost = true;
            note("control socket lost; restart required");
            self.fail_exchange(rt, 502);
            return;
        }
        let mut input = bytes.as_slice();
        loop {
            match self.ctl_decoder.feed(input, MAX_RESPONSE) {
                Ok(Some(frame)) => self.on_ctl_frame(rt, &frame),
                Ok(None) => break,
                Err(_) => {
                    self.lost = true;
                    self.fail_exchange(rt, 502);
                    return;
                }
            }
            input = &[];
        }
        if !self.lost && self.ctl.rearm_recv(rt, self.owner, TAG_CTL_RECV).is_err() {
            self.lost = true;
            note("control receive unavailable");
            self.fail_exchange(rt, 502);
        }
    }
}

fn note(message: &str) {
    use std::io::Write as _;
    let _ = writeln!(std::io::stderr(), "dnxapi: {message}");
}
