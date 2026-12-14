//! dnxapi: the HTTP REST API server (plan section 12, file `api/mod.rs`).
//! A separate process that never parses HTTP inside the DNS daemon: it is
//! a client of the unix control socket. Hyper serves HTTP/1.1 on the
//! `io_uring` adapters in `api/http.rs`; this module is the reactor
//! handler that accepts connections, polls their hyper futures, arms
//! the slab operations they ask for, and pumps control exchanges
//! (one in flight at a time, plan section 7.5).

pub mod auth;
pub mod dto;
pub mod handlers;
pub mod http;
pub mod json;
pub mod problem;

use crate::api::handlers::Render;
use crate::api::http::{gateway_outcome, render_control, Shared};
use crate::io::net::TcpAcceptPost;
use crate::io::reactor::{Handler, HandlerId, Reactor, SlotId};
use crate::io::timer::CTL_REQUEST;
use crate::io::uds::client::{CtlClientIo, ExchangeOutcome};
use crate::io::IoError;
use crate::proto::control::{ControlMessage as _, Response};
use hyper::http::StatusCode;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::task::{Context, Poll};
use std::time::Duration;

/// Maximum concurrent HTTP connections (plan section 3.4: 16).
pub const MAX_CONNS: usize = 16;

/// Op tags.
const TAG_ACCEPT: u8 = 70;
const TAG_RECV: u8 = 71;
const TAG_SEND: u8 = 72;
const TAG_TIMER: u8 = 73;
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
    pub tokens: auth::Tokens,
    /// Emit per-connection diagnostics to stderr (DNXAPI_DEBUG).
    pub debug: bool,
}

impl Default for ApiConfig {
    fn default() -> Self {
        ApiConfig {
            listen: SocketAddr::new(std::net::IpAddr::from([127, 0, 0, 1]), 8080),
            control_path: PathBuf::from("/run/dnxpro/dnxpro.sock"),
            tokens: auth::Tokens::default(),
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
    loop {
        rt.run_once()
            .map_err(|e| ApiError(format!("reactor failure: {e}")))?;
    }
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
    load_config_from(&path)
}

fn load_config_from(path: &std::path::Path) -> Result<ApiConfig, ApiError> {
    use crate::settings::{Row, Value};
    let (text, trusted) = read_config(path)?;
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

/// Reads a config file bounded at 1 MiB; the second element reports
/// whether the file is root-owned and not writable by group/other.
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

fn note(message: &str) {
    use std::io::Write as _;
    let _ = writeln!(std::io::stderr(), "dnxapi: {message}");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_temp_config(tag: &str, text: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "dnxpro-api-config-test-{tag}-{}.toml",
            std::process::id()
        ));
        std::fs::write(&path, text).expect("write temp config");
        path
    }

    #[test]
    fn strict_config_rejects_unknown_keys() {
        let path = write_temp_config("unknown", "bogus_key = 1\n");
        let err = load_config_from(&path).expect_err("unknown key rejected");
        assert!(
            err.to_string().contains("unknown or invalid API setting"),
            "error: {err}"
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn strict_config_rejects_tokens_in_untrusted_file() {
        let path = write_temp_config("tokens", "admin_tokens = [\"secret\"]\n");
        let trusted = read_config(&path).expect("readable").1;
        let result = load_config_from(&path);
        if trusted {
            assert!(result.is_ok(), "root-owned protected file may carry tokens");
        } else {
            let err = result.expect_err("untrusted token file rejected");
            assert!(err.to_string().contains("root owned"), "error: {err}");
        }
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn strict_config_parses_listen_and_path() {
        let path = write_temp_config(
            "listen",
            "listen = \"127.0.0.1:18099\"\npath = \"/tmp/test.sock\"\n",
        );
        let config = load_config_from(&path).expect("valid config parses");
        assert_eq!(config.listen.port(), 18099);
        assert_eq!(config.control_path, PathBuf::from("/tmp/test.sock"));
        let _ = std::fs::remove_file(path);
    }
}

/// One HTTP connection: the hyper future plus the slab/timer handles the
/// reactor needs between polls.
struct Conn {
    fd: i32,
    io: http::IoShared,
    timer: http::ConnTimer,
    future: http::ConnFuture,
}

/// The API application handler.
pub struct ApiApp {
    owner: HandlerId,
    accept: TcpAcceptPost,
    conns: Vec<Option<Conn>>,
    /// Slabs of closed connections whose ring operations are still in
    /// flight; kept alive until their CQEs are reaped (rule 3).
    retired: Vec<http::IoShared>,
    ctl: CtlClientIo,
    shared: Shared,
    debug: bool,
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
            accept,
            conns: (0..MAX_CONNS).map(|_| None).collect(),
            retired: Vec::new(),
            ctl,
            shared: Shared::new(config.tokens),
            debug: config.debug,
        };
        let owner = rt.reserve_handler();
        app.owner = owner;
        app.accept.arm(rt, owner, TAG_ACCEPT)?;
        app.ctl.arm_recv(rt, owner, TAG_CTL_RECV)?;
        rt.install_handler(owner, Box::new(AppBox(app)));
        Ok(())
    }

    /// Polls one connection future once, then arms whatever it asked
    /// for (recv, send, timer) and closes it if hyper finished.
    fn drive_conn(&mut self, rt: &mut Reactor, idx: usize) {
        let ready = {
            let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) else {
                return;
            };
            let waker = http::noop_waker();
            let mut cx = Context::from_waker(&waker);
            matches!(conn.future.as_mut().poll(&mut cx), Poll::Ready(_))
        };
        if ready {
            self.close_conn(rt, idx);
            return;
        }
        let (io, timer) = match self.conns.get(idx).and_then(|c| c.as_ref()) {
            Some(conn) => (conn.io.clone(), conn.timer.clone()),
            None => return,
        };
        let armed = {
            let mut inner = io.borrow_mut();
            inner
                .arm_recv_if_idle(rt, self.owner, TAG_RECV)
                .and_then(|_| inner.arm_send_if_idle(rt, self.owner, TAG_SEND))
                .map(|_| ())
        };
        if armed.is_err() || timer.arm_pending(rt, self.owner, TAG_TIMER).is_err() {
            self.close_conn(rt, idx);
            return;
        }
        // The poll may have registered a control exchange; submit it now
        // rather than waiting for an unrelated completion.
        self.pump_ctl(rt);
    }

    /// Polls every live connection and pumps the control socket.
    fn drive_all(&mut self, rt: &mut Reactor) {
        for idx in 0..MAX_CONNS {
            if self.conns.get(idx).is_some_and(|c| c.is_some()) {
                self.drive_conn(rt, idx);
            }
        }
        self.pump_ctl(rt);
    }

    /// Submits the next queued control exchange when none is in flight,
    /// arming its 5 s deadline. A lost control socket or a send failure
    /// completes exchanges with a 502 and moves on.
    fn pump_ctl(&mut self, rt: &mut Reactor) {
        while let Some((id, mut request)) = self.shared.take_next() {
            if self.shared.is_lost() {
                self.shared
                    .complete_inflight(gateway_outcome(StatusCode::BAD_GATEWAY));
                continue;
            }
            request.request_id = id;
            let Ok(deadline) = rt.arm_timeout(CTL_REQUEST, TAG_DEADLINE, self.owner) else {
                self.shared
                    .complete_inflight(gateway_outcome(StatusCode::BAD_GATEWAY));
                continue;
            };
            self.shared.set_inflight_deadline(deadline);
            let mut payload = Vec::new();
            let sent = request.encode(&mut payload).is_ok()
                && self
                    .ctl
                    .send_request(rt, &payload, self.owner, TAG_CTL_SEND)
                    .is_ok();
            if sent {
                if self.debug {
                    note(&format!("control request {id} submitted"));
                }
                return;
            }
            if let Some(slot) = self.shared.take_inflight_deadline() {
                let _ = rt.cancel(slot);
            }
            self.shared
                .complete_inflight(gateway_outcome(StatusCode::BAD_GATEWAY));
        }
    }

    /// Fails the in-flight exchange (502 or 504), cancels its deadline
    /// unless it already fired, and drives the waiters.
    fn fail_exchange(&mut self, rt: &mut Reactor, status: StatusCode) {
        if let Some(slot) = self.shared.take_inflight_deadline() {
            if status != StatusCode::GATEWAY_TIMEOUT {
                let _ = rt.cancel(slot);
            }
        }
        if self.shared.has_inflight() {
            self.shared.complete_inflight(gateway_outcome(status));
            self.drive_all(rt);
        }
    }

    fn on_ctl_frame(&mut self, rt: &mut Reactor, frame: &[u8]) {
        let Ok(response) = Response::decode(frame) else {
            self.fail_exchange(rt, StatusCode::BAD_GATEWAY);
            return;
        };
        let Some(id) = self.shared.inflight_id() else {
            return;
        };
        if id != response.request_id {
            return;
        }
        if let Some(slot) = self.shared.take_inflight_deadline() {
            let _ = rt.cancel(slot);
        }
        let render = self.shared.inflight_render().unwrap_or(Render::Empty);
        let (status, content_type, body) = render_control(&response, render);
        self.shared.complete_inflight(http::CtlOutcome {
            status,
            content_type,
            body,
        });
        self.drive_all(rt);
    }

    fn close_conn(&mut self, rt: &mut Reactor, idx: usize) {
        let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.take()) else {
            return;
        };
        let (fd, io) = (conn.fd, conn.io.clone());
        let (recv_slot, send_slot) = {
            let inner = io.borrow();
            (inner.recv_slot(), inner.send_slot())
        };
        // Cancel first: the slab buffers stay owned by the kernel until
        // their CQEs arrive, so the slab retires to the graveyard list
        // instead of being dropped with the future (rule 3).
        if let Some(slot) = recv_slot {
            let _ = rt.cancel(slot);
        }
        if let Some(slot) = send_slot {
            let _ = rt.cancel(slot);
        }
        if recv_slot.is_some() || send_slot.is_some() {
            self.retired.push(io);
        }
        let _ = rt.close_fd(fd);
        // `conn` (and its hyper future) drops here; nothing it owned is
        // referenced by an in-flight operation any more.
    }

    fn prune_retired(&mut self) {
        self.retired.retain(|io| {
            let inner = io.borrow();
            inner.recv_slot().is_some() || inner.send_slot().is_some()
        });
    }
}

/// Handler wrapper.
struct AppBox(ApiApp);

impl Handler for AppBox {
    fn on_complete(&mut self, rt: &mut Reactor, slot: SlotId, tag: u8, res: i32, _flags: u32) {
        let app = &mut self.0;
        match tag {
            TAG_ACCEPT => app.on_accept(rt, res),
            TAG_RECV => app.on_conn_recv(rt, slot, res),
            TAG_SEND => app.on_conn_send(rt, slot, res),
            TAG_TIMER => app.on_conn_timer(rt, slot),
            TAG_CTL_RECV => app.on_ctl_recv(rt, res),
            TAG_CTL_SEND => {
                if app.ctl.sent(slot) {
                    if res <= 0 {
                        app.shared.mark_lost();
                        app.fail_exchange(rt, StatusCode::BAD_GATEWAY);
                    } else {
                        app.pump_ctl(rt);
                    }
                }
            }
            TAG_DEADLINE if app.shared.inflight_deadline_is(slot) => {
                if app.ctl.sending() {
                    app.shared.mark_lost();
                }
                app.fail_exchange(rt, StatusCode::GATEWAY_TIMEOUT);
            }
            TAG_RETRY => app.rearm_accept(rt, 0),
            _ => {}
        }
    }

    fn name(&self) -> &'static str {
        "dnxapi"
    }
}

impl ApiApp {
    fn rearm_accept(&mut self, rt: &mut Reactor, res: i32) {
        if res == -libc::EMFILE || self.accept.arm(rt, self.owner, TAG_ACCEPT).is_err() {
            note("accept unavailable; retrying");
            if rt
                .arm_timeout(Duration::from_millis(100), TAG_RETRY, self.owner)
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
        let peer_ip = peer.ip();
        match self.conns.iter().position(|c| c.is_none()) {
            Some(idx) => {
                let io = http::new_io(fd);
                let timer = http::ConnTimer::new();
                let future = http::serve_connection(
                    http::ConnIo::new(io.clone()),
                    self.shared.clone(),
                    timer.clone(),
                    peer_ip,
                );
                self.conns[idx] = Some(Conn {
                    fd,
                    io,
                    timer,
                    future,
                });
                self.drive_conn(rt, idx);
            }
            None => {
                let _ = rt.close_fd(fd);
            }
        }
    }

    fn on_conn_recv(&mut self, rt: &mut Reactor, slot: SlotId, res: i32) {
        for idx in 0..MAX_CONNS {
            let hit = match self.conns.get(idx).and_then(|c| c.as_ref()) {
                Some(conn) => conn.io.borrow_mut().on_recv_complete(slot, res),
                None => false,
            };
            if hit {
                self.drive_conn(rt, idx);
                return;
            }
        }
        // Retired slab: record the completion and prune when drained.
        let mut found = false;
        for io in &self.retired {
            if io.borrow_mut().on_recv_complete(slot, res) {
                found = true;
            }
        }
        if found {
            self.prune_retired();
        }
    }

    fn on_conn_send(&mut self, rt: &mut Reactor, slot: SlotId, res: i32) {
        for idx in 0..MAX_CONNS {
            let hit = match self.conns.get(idx).and_then(|c| c.as_ref()) {
                Some(conn) => conn.io.borrow_mut().on_send_complete(slot, res),
                None => false,
            };
            if hit {
                self.drive_conn(rt, idx);
                return;
            }
        }
        let mut found = false;
        for io in &self.retired {
            if io.borrow_mut().on_send_complete(slot, res) {
                found = true;
            }
        }
        if found {
            self.prune_retired();
        }
    }

    fn on_conn_timer(&mut self, rt: &mut Reactor, slot: SlotId) {
        for idx in 0..MAX_CONNS {
            let hit = match self.conns.get(idx).and_then(|c| c.as_ref()) {
                Some(conn) => conn.timer.complete_slot(slot),
                None => false,
            };
            if hit {
                self.drive_conn(rt, idx);
                return;
            }
        }
        // Timer of a closed connection: the sleep was dropped with its
        // future, the armed timeout simply expires here.
    }

    fn on_ctl_recv(&mut self, rt: &mut Reactor, res: i32) {
        let bytes = self.ctl.completed(res);
        if self.debug {
            note(&format!(
                "control receive completion: {} bytes",
                bytes.len()
            ));
        }
        if bytes.is_empty() {
            self.shared.mark_lost();
            note("control socket lost; restart required");
            self.fail_exchange(rt, StatusCode::BAD_GATEWAY);
            return;
        }
        let mut input: &[u8] = &bytes;
        loop {
            match self.ctl.feed(input) {
                ExchangeOutcome::Frame(frame) => self.on_ctl_frame(rt, &frame),
                ExchangeOutcome::Pending => break,
                ExchangeOutcome::Oversize => {
                    self.shared.mark_lost();
                    self.fail_exchange(rt, StatusCode::BAD_GATEWAY);
                    return;
                }
            }
            input = &[];
        }
        if !self.shared.is_lost() && self.ctl.rearm_recv(rt, self.owner, TAG_CTL_RECV).is_err() {
            self.shared.mark_lost();
            note("control receive unavailable");
            self.fail_exchange(rt, StatusCode::BAD_GATEWAY);
        }
    }
}
