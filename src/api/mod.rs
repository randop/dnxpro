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
}

impl Default for ApiConfig {
    fn default() -> Self {
        ApiConfig {
            listen: SocketAddr::new(std::net::IpAddr::from([127, 0, 0, 1]), 8080),
            control_path: PathBuf::from("/run/dnxpro/dnxpro.sock"),
            tokens: Tokens::default(),
        }
    }
}

/// Runs the API server.
///
/// # Errors
/// Returns an api error for startup failures.
pub fn run() -> Result<(), ApiError> {
    let config = load_config()?;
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
    let path = std::env::args().nth(1).unwrap_or_default();
    let path = if path.is_empty() {
        std::env::var_os("DNXAPI_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/etc/dnxpro/dnxapi.toml"))
    } else {
        PathBuf::from(path)
    };
    let mut config = ApiConfig::default();
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Ok(config);
    };
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if let Some(rest) = line.strip_prefix("listen = ") {
            if let Some(listen) = rest.trim_matches('"').parse().ok() {
                config.listen = listen;
            }
        }
        if let Some(rest) = line.strip_prefix("path = ") {
            config.control_path = PathBuf::from(rest.trim_matches('"'));
        }
        if let Some(rest) = line.strip_prefix("admin_tokens = ") {
            config.tokens.admin = parse_list(rest);
        }
        if let Some(rest) = line.strip_prefix("read_tokens = ") {
            config.tokens.read = parse_list(rest);
        }
    }
    Ok(config)
}

fn parse_list(text: &str) -> Vec<String> {
    text.trim_matches(|c| c == '[' || c == ']')
        .split(',')
        .map(|item| item.trim().trim_matches('"'))
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

/// One HTTP connection.
struct Conn {
    fd: i32,
    parser: http::RequestParser,
    recv: TcpRecvPost,
    recv_slot: Option<SlotId>,
    send: TcpSendPost,
    send_slot: Option<SlotId>,
    idle_slot: Option<SlotId>,
    pending_reply: Option<Vec<u8>>,
    writing: bool,
    /// The control request this connection is waiting for.
    waiting: Option<Waiting>,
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
    ctl_inflight: Option<usize>,
    /// Queued connections waiting for the control socket.
    ctl_queue: Vec<usize>,
    seq: u32,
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
        let Some(conn_idx) = self
            .ctl_inflight
            .or_else(|| self.ctl_queue.first().copied())
        else {
            return;
        };
        if self.ctl_inflight.is_none() {
            self.ctl_inflight = Some(conn_idx);
            self.ctl_queue.retain(|&idx| idx != conn_idx);
        }
        let Some(conn) = self.conns.get(conn_idx).and_then(|c| c.as_ref()) else {
            self.ctl_inflight = None;
            return;
        };
        let Some(waiting) = conn.waiting.as_ref() else {
            self.ctl_inflight = None;
            return;
        };
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        let mut request = waiting.request.clone();
        request.request_id = u64::from(seq);
        let mut payload = Vec::new();
        if std::env::var("DNXAPI_DEBUG").is_ok() {
            eprintln!(
                "send_next_ctl: conn={conn_idx} ctl_inflight={:?}",
                self.ctl_inflight
            );
        }
        if request.encode(&mut payload).is_ok() {
            if self
                .ctl
                .send_request(rt, &payload, self.owner, TAG_CTL_SEND)
                .is_ok()
            {
                return;
            }
        }
        // Send failed: answer 502 immediately.
        self.ctl_inflight = None;
        let response = http::response(
            502,
            "Bad Gateway",
            "application/problem+json",
            &problem::problem(502, "Bad Gateway", "control socket failure", ""),
            true,
        );
        if let Some(conn) = self.conns.get_mut(conn_idx).and_then(|c| c.as_mut()) {
            conn.waiting = None;
            conn.pending_reply = Some(response);
        }
        self.post_reply(rt, conn_idx);
    }

    fn on_ctl_frame(&mut self, rt: &mut Reactor, frame: &[u8]) {
        let Ok(response) = Response::decode(frame) else {
            return;
        };
        let Some(conn_idx) = self.ctl_inflight.take() else {
            return;
        };
        let Some(conn) = self.conns.get_mut(conn_idx).and_then(|c| c.as_mut()) else {
            self.send_next_ctl(rt);
            return;
        };
        let Some(waiting) = conn.waiting.take() else {
            self.send_next_ctl(rt);
            return;
        };
        let body = render_response(&response, waiting.render);
        let ok = response.status.code == Code::OK;
        let (status, reason) = if ok {
            (200u16, "OK")
        } else {
            (409u16, "Conflict")
        };
        let content_type = if body.is_empty() {
            "text/plain"
        } else {
            "application/json"
        };
        conn.pending_reply = Some(http::response(
            status,
            reason,
            content_type,
            body.as_bytes(),
            false,
        ));
        self.post_reply(rt, conn_idx);
        self.send_next_ctl(rt);
    }

    fn post_reply(&mut self, rt: &mut Reactor, conn_idx: usize) {
        let Some(conn) = self.conns.get_mut(conn_idx).and_then(|c| c.as_mut()) else {
            return;
        };
        if conn.writing {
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
        if let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.take()) {
            if let Some(idle) = conn.idle_slot {
                let _ = rt.cancel(idle);
            }
            let _ = rt.close_fd(conn.fd);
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
            TAG_SEND => app.on_send(rt, slot),
            TAG_IDLE => app.on_idle(slot, rt),
            TAG_CTL_RECV => app.on_ctl_recv(rt, slot, res),
            TAG_CTL_SEND => {
                if std::env::var("DNXAPI_DEBUG").is_ok() {
                    eprintln!("ctl send completion: slot={slot} res={res}");
                }
            }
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
    fn on_accept(&mut self, rt: &mut Reactor, res: i32) {
        if std::env::var("DNXAPI_DEBUG").is_ok() {
            eprintln!("api accept completion: res={res}");
        }
        if res < 0 {
            return;
        }
        let (fd, peer) = self.accept.complete(res);
        if fd < 0 {
            return;
        }
        let _ = peer;
        match self.conns.iter().position(|c| c.is_none()) {
            Some(idx) => {
                let mut conn = Conn {
                    fd,
                    parser: http::RequestParser::default(),
                    recv: TcpRecvPost::new(),
                    recv_slot: None,
                    send: TcpSendPost::new(),
                    send_slot: None,
                    idle_slot: None,
                    pending_reply: None,
                    writing: false,
                    waiting: None,
                };
                if let Ok(sl) = conn.recv.arm(rt, fd, 4096, self.owner, TAG_RECV) {
                    conn.recv_slot = Some(sl);
                }
                if let Ok(sl) = rt.arm_timeout(crate::io::timer::CONN_IDLE, TAG_IDLE, self.owner) {
                    conn.idle_slot = Some(sl);
                }
                self.conns[idx] = Some(conn);
            }
            None => {
                let _ = rt.close_fd(fd);
            }
        }
        if let Err(e) = self.accept.arm(rt, self.owner, TAG_ACCEPT) {
            let _ = e;
        }
    }

    fn on_recv(&mut self, rt: &mut Reactor, slot: SlotId, res: i32) {
        if std::env::var("DNXAPI_DEBUG").is_ok() {
            eprintln!("api recv completion: slot={slot} res={res}");
        }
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
            if let Ok(new_slot) = conn.recv.arm(rt, conn.fd, 4096, self.owner, TAG_RECV) {
                conn.recv_slot = Some(new_slot);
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
                    conn.pending_reply = Some(response);
                }
                self.post_reply(rt, idx);
            }
        }
    }

    fn on_send(&mut self, rt: &mut Reactor, slot: SlotId) {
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
            // Control socket lost or drained: keep the receive armed so a
            // restarted dnxpro reconnects transparently in the next
            // exchange; the supervisor handles permanent loss.
            let _ = self.ctl.rearm_recv(rt, self.owner, TAG_CTL_RECV);
            return;
        }
        match self.ctl_decoder.feed(&bytes, MAX_RESPONSE) {
            Ok(Some(frame)) => {
                let _ = self.ctl.rearm_recv(rt, self.owner, TAG_CTL_RECV);
                self.on_ctl_frame(rt, &frame);
            }
            Ok(None) => {
                let _ = self.ctl.rearm_recv(rt, self.owner, TAG_CTL_RECV);
            }
            Err(_) => {
                let _ = self.ctl.rearm_recv(rt, self.owner, TAG_CTL_RECV);
            }
        }
    }
}
