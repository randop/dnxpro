//! Hyper HTTP/1.1 glue (plan section 12, `api/http`): hyper parses
//! requests, owns keep-alive, the `Date` header and response framing;
//! this module supplies only the runtime pieces hyper leaves open —
//! `hyper::rt::Read`/`Write` adapters over the reactor's pinned TCP
//! posts, a `hyper::rt::Timer` over ring `TIMEOUT` ops, and the service
//! that routes requests and awaits control-socket exchanges.
//!
//! Buffer ownership follows AGENTS.md rule 3/8: a future never owns a
//! buffer submitted to the kernel. The receive/send posts (and their
//! boxed buffers) live in an [`IoInner`] shared via `Rc<RefCell<_>>`
//! between the hyper adapter inside the connection future and the
//! reactor handler outside it; `poll_read`/`poll_write` only move bytes
//! between hyper's buffers and that slab state, and the handler arms
//! ring operations between polls. A connection future therefore polls
//! `Pending` whenever an operation is in flight, and the handler
//! re-polls it on the matching completion (with a no-op waker: the
//! reactor is the executor).

use crate::api::auth::Tokens;
use crate::api::dto;
use crate::api::handlers::{route, Render, RequestView, Route};
use crate::api::problem;
use crate::io::buf::BUF_SIZE;
use crate::io::net::{TcpRecvPost, TcpSendPost};
use crate::io::reactor::{HandlerId, Reactor, SlotId};
use crate::io::timer::CONN_IDLE;
use crate::io::IoError;
use crate::proto::control as ctl;
use crate::proto::control::{Code, Request as CtlRequest, Response as CtlResponse};
use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt, Full};
use hyper::body::Body as _;
use hyper::body::Incoming;
use hyper::http::{header, HeaderMap, StatusCode};
use hyper::rt::{Read as HyperRead, ReadBufCursor, Sleep, Timer, Write as HyperWrite};
use hyper::server::conn::http1::Builder as Http1Builder;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::convert::Infallible;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

/// Maximum accepted request body (was the hand parser's cap).
pub const MAX_BODY: usize = 16 * 1024;
/// Maximum request header block, start line included (hyper answers 431).
pub const MAX_HEADER_SIZE: usize = 8 * 1024;
/// Maximum number of request headers.
pub const MAX_HEADER_COUNT: usize = 32;
/// Hyper connection buffer cap (headers plus buffered body bytes).
pub const MAX_BUF_SIZE: usize = 32 * 1024;

/// The boxed connection future driven by the reactor handler.
pub type ConnFuture = Pin<Box<dyn Future<Output = Result<(), hyper::Error>>>>;

/// Builds the no-op waker used for every poll: the reactor re-polls
/// connection futures after every relevant completion, so wakeups are
/// advisory only.
#[must_use]
pub fn noop_waker() -> Waker {
    Waker::noop().clone()
}

fn io_error(errno: i32) -> std::io::Error {
    let code = errno.checked_neg().unwrap_or(errno).max(0);
    std::io::Error::from_raw_os_error(code)
}

// ---------------------------------------------------------------------------
// Connection IO state (the slab) and the hyper::rt adapters over it.
// ---------------------------------------------------------------------------

/// Per-connection IO state shared between the hyper adapter (inside the
/// connection future) and the reactor handler (outside it).
#[derive(Debug)]
pub struct IoInner {
    fd: i32,
    recv_post: TcpRecvPost,
    send_post: TcpSendPost,
    recv_slot: Option<SlotId>,
    send_slot: Option<SlotId>,
    /// Bytes received from the kernel, not yet handed to hyper.
    read_buf: Vec<u8>,
    read_pos: usize,
    read_eof: bool,
    read_error: Option<i32>,
    /// Bytes copied from hyper, waiting for a send slot.
    write_stage: Vec<u8>,
    write_error: Option<i32>,
    waker: Option<Waker>,
}

/// Shared handle to [`IoInner`].
pub type IoShared = Rc<RefCell<IoInner>>;

/// Creates the slab state for one accepted connection.
#[must_use]
pub fn new_io(fd: i32) -> IoShared {
    Rc::new(RefCell::new(IoInner {
        fd,
        recv_post: TcpRecvPost::new(),
        send_post: TcpSendPost::new(),
        recv_slot: None,
        send_slot: None,
        read_buf: Vec::new(),
        read_pos: 0,
        read_eof: false,
        read_error: None,
        write_stage: Vec::new(),
        write_error: None,
        waker: None,
    }))
}

impl IoInner {
    /// The connection fd.
    #[must_use]
    pub fn fd(&self) -> i32 {
        self.fd
    }

    /// The outstanding receive slot, if armed.
    #[must_use]
    pub fn recv_slot(&self) -> Option<SlotId> {
        self.recv_slot
    }

    /// The outstanding send slot, if armed.
    #[must_use]
    pub fn send_slot(&self) -> Option<SlotId> {
        self.send_slot
    }

    fn buffered(&self) -> &[u8] {
        self.read_buf.get(self.read_pos..).unwrap_or(&[])
    }

    fn wake(&mut self) {
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }

    /// Arms a receive when hyper has drained the slab and no receive is
    /// in flight. Returns whether an operation was submitted.
    ///
    /// # Errors
    /// Returns the submit error.
    pub fn arm_recv_if_idle(
        &mut self,
        rt: &mut Reactor,
        owner: HandlerId,
        tag: u8,
    ) -> Result<bool, IoError> {
        if self.recv_slot.is_some() || self.read_error.is_some() || self.read_eof {
            return Ok(false);
        }
        if !self.buffered().is_empty() {
            return Ok(false);
        }
        self.read_buf.clear();
        self.read_pos = 0;
        let slot = self.recv_post.arm(rt, self.fd, BUF_SIZE, owner, tag)?;
        self.recv_slot = Some(slot);
        Ok(true)
    }

    /// Arms a send of the staged bytes when no send is in flight.
    /// Returns whether an operation was submitted.
    ///
    /// # Errors
    /// Returns the submit error.
    pub fn arm_send_if_idle(
        &mut self,
        rt: &mut Reactor,
        owner: HandlerId,
        tag: u8,
    ) -> Result<bool, IoError> {
        if self.send_slot.is_some() || self.write_error.is_some() || self.write_stage.is_empty() {
            return Ok(false);
        }
        let stage = std::mem::take(&mut self.write_stage);
        match self.send_post.send(rt, self.fd, &stage, owner, tag) {
            Ok(slot) => {
                self.send_slot = Some(slot);
                Ok(true)
            }
            Err(e) => {
                self.write_stage = stage;
                Err(e)
            }
        }
    }

    /// Records a receive completion. Returns whether `slot` was ours.
    pub fn on_recv_complete(&mut self, slot: SlotId, res: i32) -> bool {
        if self.recv_slot != Some(slot) {
            return false;
        }
        self.recv_slot = None;
        match res.cmp(&0) {
            std::cmp::Ordering::Greater => {
                if self.read_pos > 0 {
                    self.read_buf.drain(..self.read_pos);
                    self.read_pos = 0;
                }
                self.read_buf
                    .extend_from_slice(self.recv_post.completed(res));
            }
            std::cmp::Ordering::Equal => self.read_eof = true,
            std::cmp::Ordering::Less => self.read_error = Some(res),
        }
        self.wake();
        true
    }

    /// Records a send completion. The reactor's stream writes resubmit
    /// short writes internally, so a completion carries the full staged
    /// length or an error. Returns whether `slot` was ours.
    pub fn on_send_complete(&mut self, slot: SlotId, res: i32) -> bool {
        if self.send_slot != Some(slot) {
            return false;
        }
        self.send_slot = None;
        if res < 0 {
            self.write_error = Some(res);
        }
        self.wake();
        true
    }
}

/// The `hyper::rt::Read` + `hyper::rt::Write` adapter handed to hyper.
/// Holds only the shared slab handle, never a submitted buffer.
#[derive(Debug, Clone)]
pub struct ConnIo {
    inner: IoShared,
}

impl ConnIo {
    /// Wraps one connection's slab state.
    #[must_use]
    pub fn new(inner: IoShared) -> Self {
        ConnIo { inner }
    }
}

impl HyperRead for ConnIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        let mut inner = self.inner.borrow_mut();
        if let Some(errno) = inner.read_error {
            return Poll::Ready(Err(io_error(errno)));
        }
        let avail = inner.buffered().len();
        if avail > 0 {
            let take = avail.min(buf.remaining());
            let end = inner.read_pos.saturating_add(take);
            match inner.read_buf.get(inner.read_pos..end) {
                Some(data) => buf.put_slice(data),
                // read_pos/take are derived from the buffer length, so
                // this range is always in bounds.
                None => return Poll::Ready(Err(io_error(-5))),
            }
            inner.read_pos = inner.read_pos.saturating_add(take);
            if inner.read_pos == inner.read_buf.len() {
                inner.read_buf.clear();
                inner.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        if inner.read_eof {
            return Poll::Ready(Ok(()));
        }
        inner.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl HyperWrite for ConnIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        let mut inner = self.inner.borrow_mut();
        if let Some(errno) = inner.write_error {
            return Poll::Ready(Err(io_error(errno)));
        }
        if inner.send_slot.is_some() || !inner.write_stage.is_empty() {
            inner.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let take = buf.len().min(BUF_SIZE);
        inner
            .write_stage
            .extend_from_slice(buf.get(..take).unwrap_or(&[]));
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        let mut inner = self.inner.borrow_mut();
        if let Some(errno) = inner.write_error {
            return Poll::Ready(Err(io_error(errno)));
        }
        if inner.send_slot.is_none() && inner.write_stage.is_empty() {
            Poll::Ready(Ok(()))
        } else {
            inner.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        self.poll_flush(cx)
    }

    fn is_write_vectored(&self) -> bool {
        false
    }
}

// ---------------------------------------------------------------------------
// hyper::rt::Timer over ring TIMEOUT ops. `Timer`/`Sleep` require
// Send + Sync, so the per-sleep state lives behind Arc<Mutex<_>>; the
// reactor (single thread) arms the timeouts and marks sleeps elapsed.
// ---------------------------------------------------------------------------

/// Per-connection timer state: sleeps hyper asked for, waiting on the ring.
#[derive(Debug, Default)]
struct TimerInner {
    pending: Vec<Arc<Mutex<SleepState>>>,
}

#[derive(Debug)]
struct SleepState {
    deadline: Instant,
    elapsed: bool,
    slot: Option<SlotId>,
    waker: Option<Waker>,
}

/// The `hyper::rt::Timer` for one connection.
#[derive(Debug, Clone)]
pub struct ConnTimer {
    inner: Arc<Mutex<TimerInner>>,
}

/// A sleep future returned by [`ConnTimer`].
#[derive(Debug)]
pub struct ConnSleep {
    shared: Arc<Mutex<TimerInner>>,
    state: Arc<Mutex<SleepState>>,
}

impl ConnTimer {
    /// A fresh timer with no pending sleeps.
    #[must_use]
    pub fn new() -> Self {
        ConnTimer {
            inner: Arc::new(Mutex::new(TimerInner::default())),
        }
    }

    /// Arms ring timeouts for every pending sleep that has none yet.
    ///
    /// # Errors
    /// Returns the first submit error.
    ///
    /// # Panics
    /// Panics if a timer lock is poisoned (fatal, by project policy).
    pub fn arm_pending(&self, rt: &mut Reactor, owner: HandlerId, tag: u8) -> Result<(), IoError> {
        let pending = {
            let inner = self.inner.lock().expect("timer lock poisoned");
            inner.pending.clone()
        };
        for state in &pending {
            let mut state = state.lock().expect("sleep lock poisoned");
            if state.elapsed || state.slot.is_some() {
                continue;
            }
            let delay = state.deadline.saturating_duration_since(Instant::now());
            let slot = rt.arm_timeout(delay, tag, owner)?;
            state.slot = Some(slot);
        }
        Ok(())
    }

    /// Marks the sleep armed on `slot` elapsed. Returns whether `slot`
    /// belonged to this timer.
    ///
    /// # Panics
    /// Panics if a timer lock is poisoned (fatal, by project policy).
    pub fn complete_slot(&self, slot: SlotId) -> bool {
        let matched =
            {
                let mut inner = self.inner.lock().expect("timer lock poisoned");
                let Some(pos) = inner.pending.iter().position(|state| {
                    state.lock().expect("sleep lock poisoned").slot == Some(slot)
                }) else {
                    return false;
                };
                inner.pending.remove(pos)
            };
        let waker = {
            let mut state = matched.lock().expect("sleep lock poisoned");
            state.elapsed = true;
            state.slot = None;
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        true
    }
}

impl Default for ConnTimer {
    fn default() -> Self {
        Self::new()
    }
}

impl Timer for ConnTimer {
    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Sleep>> {
        // Cap absurd durations instead of overflowing Instant arithmetic.
        const MAX_SLEEP: Duration = Duration::from_secs(31_536_000); // 365 days
        let now = Instant::now();
        let deadline = now.checked_add(duration.min(MAX_SLEEP)).unwrap_or(now);
        self.sleep_until(deadline)
    }

    fn sleep_until(&self, deadline: Instant) -> Pin<Box<dyn Sleep>> {
        let state = Arc::new(Mutex::new(SleepState {
            deadline,
            elapsed: false,
            slot: None,
            waker: None,
        }));
        self.inner
            .lock()
            .expect("timer lock poisoned")
            .pending
            .push(Arc::clone(&state));
        Box::pin(ConnSleep {
            shared: Arc::clone(&self.inner),
            state,
        })
    }
}

impl Future for ConnSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut state = self.state.lock().expect("sleep lock poisoned");
        if state.elapsed {
            Poll::Ready(())
        } else {
            state.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

impl Sleep for ConnSleep {}

impl Drop for ConnSleep {
    fn drop(&mut self) {
        let mut inner = self.shared.lock().expect("timer lock poisoned");
        inner
            .pending
            .retain(|state| !Arc::ptr_eq(state, &self.state));
    }
}

// ---------------------------------------------------------------------------
// Control-socket exchange state shared between the service future and
// the reactor handler. One exchange in flight at a time (plan 7.5).
// ---------------------------------------------------------------------------

/// A finished control exchange, ready to render as an HTTP response.
#[derive(Debug)]
pub struct CtlOutcome {
    /// HTTP status.
    pub status: StatusCode,
    /// Content type.
    pub content_type: &'static str,
    /// Body bytes.
    pub body: Bytes,
}

#[derive(Debug)]
struct PendingCtl {
    id: u64,
    request: CtlRequest,
    render: Render,
    waker: Option<Waker>,
}

#[derive(Debug)]
struct InflightCtl {
    id: u64,
    render: Render,
    waker: Option<Waker>,
    deadline: Option<SlotId>,
}

#[derive(Debug)]
struct SharedInner {
    tokens: Tokens,
    next_id: u64,
    queue: VecDeque<PendingCtl>,
    inflight: Option<InflightCtl>,
    done: HashMap<u64, CtlOutcome>,
    cancelled: Vec<u64>,
    /// Set when the control socket is lost, timed out mid-send, or
    /// desynchronised; queued exchanges then fail fast with 502.
    lost: bool,
    /// Per-peer authentication failure counts: `(window start, count)`.
    failures: BTreeMap<IpAddr, (Instant, u32)>,
}

/// Maximum distinct peers tracked for authentication failures.
const MAX_FAILURE_PEERS: usize = 1024;
/// Authentication failures per peer per window before a 429.
const MAX_AUTH_FAILURES: u32 = 10;
/// Authentication failure window.
const AUTH_FAILURE_WINDOW: Duration = Duration::from_secs(60);

/// State shared by every connection service and the reactor handler.
#[derive(Debug, Clone)]
pub struct Shared {
    inner: Rc<RefCell<SharedInner>>,
}

impl Shared {
    /// Creates the shared state with the configured bearer tokens.
    #[must_use]
    pub fn new(tokens: Tokens) -> Self {
        Shared {
            inner: Rc::new(RefCell::new(SharedInner {
                tokens,
                next_id: 1,
                queue: VecDeque::new(),
                inflight: None,
                done: HashMap::new(),
                cancelled: Vec::new(),
                lost: false,
                failures: BTreeMap::new(),
            })),
        }
    }

    fn register(&self, request: CtlRequest, render: Render) -> u64 {
        let mut inner = self.inner.borrow_mut();
        let id = inner.next_id;
        inner.next_id = inner.next_id.wrapping_add(1).max(1);
        inner.queue.push_back(PendingCtl {
            id,
            request,
            render,
            waker: None,
        });
        id
    }

    fn tokens_check(&self, header: Option<&str>) -> crate::api::auth::AuthVerdict {
        self.inner.borrow().tokens.check(header)
    }

    /// Pops the next queued exchange and marks it in flight, ready for
    /// the reactor handler to send. `None` when one is already in
    /// flight or the queue is empty.
    #[must_use]
    pub fn take_next(&self) -> Option<(u64, CtlRequest)> {
        let mut inner = self.inner.borrow_mut();
        if inner.inflight.is_some() {
            return None;
        }
        let next = inner.queue.pop_front()?;
        let PendingCtl {
            id,
            request,
            render,
            waker,
        } = next;
        inner.inflight = Some(InflightCtl {
            id,
            render,
            waker,
            deadline: None,
        });
        Some((id, request))
    }

    /// The render selection of the in-flight exchange, if any.
    #[must_use]
    pub fn inflight_render(&self) -> Option<Render> {
        self.inner.borrow().inflight.as_ref().map(|f| f.render)
    }

    /// Whether an exchange is in flight.
    #[must_use]
    pub fn has_inflight(&self) -> bool {
        self.inner.borrow().inflight.is_some()
    }

    /// Whether exchanges are queued waiting for the control socket.
    #[must_use]
    pub fn has_queued(&self) -> bool {
        !self.inner.borrow().queue.is_empty()
    }

    /// Whether the control socket has been declared lost.
    #[must_use]
    pub fn is_lost(&self) -> bool {
        self.inner.borrow().lost
    }

    /// Marks the control socket lost: queued and future exchanges fail
    /// fast until the process restarts (patch semantics).
    pub fn mark_lost(&self) {
        self.inner.borrow_mut().lost = true;
    }

    /// The in-flight exchange id, if any (frame matching).
    #[must_use]
    pub fn inflight_id(&self) -> Option<u64> {
        self.inner.borrow().inflight.as_ref().map(|f| f.id)
    }

    /// Records the deadline slot armed for the in-flight exchange.
    pub fn set_inflight_deadline(&self, slot: SlotId) {
        if let Some(inflight) = &mut self.inner.borrow_mut().inflight {
            inflight.deadline = Some(slot);
        }
    }

    /// Takes (and clears) the in-flight deadline slot.
    #[must_use]
    pub fn take_inflight_deadline(&self) -> Option<SlotId> {
        self.inner
            .borrow_mut()
            .inflight
            .as_mut()
            .and_then(|f| f.deadline.take())
    }

    /// Whether `slot` is the in-flight exchange's deadline.
    #[must_use]
    pub fn inflight_deadline_is(&self, slot: SlotId) -> bool {
        self.inner
            .borrow()
            .inflight
            .as_ref()
            .is_some_and(|f| f.deadline == Some(slot))
    }

    /// Records one authentication failure for `peer`; returns whether
    /// the peer is now rate-limited (429 for this request).
    pub fn record_auth_failure(&self, peer: IpAddr) -> bool {
        let now = Instant::now();
        let mut inner = self.inner.borrow_mut();
        inner
            .failures
            .retain(|_, (start, _)| now.duration_since(*start) < AUTH_FAILURE_WINDOW);
        if inner.failures.len() >= MAX_FAILURE_PEERS && !inner.failures.contains_key(&peer) {
            return true;
        }
        let entry = inner.failures.entry(peer).or_insert((now, 0));
        entry.1 = entry.1.saturating_add(1);
        entry.1 > MAX_AUTH_FAILURES
    }

    /// Completes the in-flight exchange with `outcome` and wakes its
    /// waiter (unless the waiter was dropped meanwhile).
    pub fn complete_inflight(&self, outcome: CtlOutcome) {
        let waker = {
            let mut inner = self.inner.borrow_mut();
            let Some(inflight) = inner.inflight.take() else {
                return;
            };
            if inner.cancelled.contains(&inflight.id) {
                inner.cancelled.retain(|&id| id != inflight.id);
                None
            } else {
                inner.done.insert(inflight.id, outcome);
                inflight.waker
            }
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// The future a service handler awaits for its control exchange.
#[derive(Debug)]
pub struct CtlExchange {
    shared: Shared,
    id: u64,
}

impl Future for CtlExchange {
    type Output = CtlOutcome;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<CtlOutcome> {
        let mut inner = self.shared.inner.borrow_mut();
        if let Some(outcome) = inner.done.remove(&self.id) {
            return Poll::Ready(outcome);
        }
        for pending in &mut inner.queue {
            if pending.id == self.id {
                pending.waker = Some(cx.waker().clone());
            }
        }
        if let Some(inflight) = &mut inner.inflight {
            if inflight.id == self.id {
                inflight.waker = Some(cx.waker().clone());
            }
        }
        Poll::Pending
    }
}

impl Drop for CtlExchange {
    fn drop(&mut self) {
        let mut inner = self.shared.inner.borrow_mut();
        inner.done.remove(&self.id);
        inner.queue.retain(|pending| pending.id != self.id);
        if inner.inflight.as_ref().is_some_and(|f| f.id == self.id)
            && !inner.cancelled.contains(&self.id)
        {
            inner.cancelled.push(self.id);
        }
    }
}

/// The gateway-failure outcome used when the control socket exchange
/// fails (502) or exceeds its deadline (504).
#[must_use]
pub fn gateway_outcome(status: StatusCode) -> CtlOutcome {
    CtlOutcome {
        status,
        content_type: "application/problem+json",
        body: Bytes::from(problem::problem(
            status.as_u16(),
            status.canonical_reason().unwrap_or("Error"),
            "control socket failure",
            "",
        )),
    }
}

/// The 502 outcome used when the control socket fails.
#[must_use]
pub fn bad_gateway_outcome() -> CtlOutcome {
    gateway_outcome(StatusCode::BAD_GATEWAY)
}

/// Renders a control response to (status, content type, body).
/// `Code::OK` renders the DTO body with 200; every other code maps to
/// its HTTP status with a problem+json body carrying the daemon's
/// message (400/403/404/409/412/429/500/503/505).
#[must_use]
pub fn render_control(response: &CtlResponse, render: Render) -> (StatusCode, &'static str, Bytes) {
    let body = response.body.as_ref();
    let text = match render {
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
    };
    let (status, reason) = match response.status.code.as_known() {
        Some(Code::OK) => (StatusCode::OK, "OK"),
        Some(Code::INVALID_ARGUMENT) => (StatusCode::BAD_REQUEST, "Bad Request"),
        Some(Code::NOT_FOUND) => (StatusCode::NOT_FOUND, "Not Found"),
        Some(Code::ALREADY_EXISTS) => (StatusCode::CONFLICT, "Conflict"),
        Some(Code::PERMISSION_DENIED) => (StatusCode::FORBIDDEN, "Forbidden"),
        Some(Code::RESOURCE_EXHAUSTED) => (StatusCode::TOO_MANY_REQUESTS, "Too Many Requests"),
        Some(Code::FAILED_PRECONDITION) => (StatusCode::PRECONDITION_FAILED, "Precondition Failed"),
        Some(Code::UNAVAILABLE) => (StatusCode::SERVICE_UNAVAILABLE, "Service Unavailable"),
        Some(Code::UNSUPPORTED_VERSION) => (
            StatusCode::HTTP_VERSION_NOT_SUPPORTED,
            "Version Not Supported",
        ),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error"),
    };
    if status != StatusCode::OK {
        return (
            status,
            "application/problem+json",
            Bytes::from(problem::problem(
                status.as_u16(),
                reason,
                &response.status.message,
                "",
            )),
        );
    }
    let content_type = if text.is_empty() {
        "text/plain"
    } else {
        "application/json"
    };
    (status, content_type, Bytes::from(text))
}

// ---------------------------------------------------------------------------
// The hyper service: collect a bounded body, route, exchange if needed.
// ---------------------------------------------------------------------------

type ApiResponse = hyper::Response<Full<Bytes>>;

fn respond(status: StatusCode, content_type: &str, body: Bytes) -> ApiResponse {
    hyper::Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::SERVER, "dnxapi")
        .body(Full::new(body))
        .expect("static response headers are valid")
}

/// A problem response that also closes the connection: used for
/// requests hyper cannot cleanly resynchronise (oversized or malformed
/// bodies), mirroring the old parser's close-on-error behaviour.
fn problem_response(status: StatusCode, detail: &str, instance: &str) -> ApiResponse {
    let body = problem::problem(
        status.as_u16(),
        status.canonical_reason().unwrap_or("Error"),
        detail,
        instance,
    );
    let mut response = respond(status, "application/problem+json", Bytes::from(body));
    response.headers_mut().insert(
        header::CONNECTION,
        header::HeaderValue::from_static("close"),
    );
    response
}

enum CollectError {
    TooLarge,
    Body,
}

async fn collect_limited(mut body: Incoming) -> Result<Bytes, CollectError> {
    if let Some(exact) = body.size_hint().exact() {
        if exact > u64::try_from(MAX_BODY).unwrap_or(u64::MAX) {
            return Err(CollectError::TooLarge);
        }
    }
    let mut out = BytesMut::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| CollectError::Body)?;
        match frame.into_data() {
            Ok(data) => {
                if out
                    .len()
                    .checked_add(data.len())
                    .is_none_or(|total| total > MAX_BODY)
                {
                    return Err(CollectError::TooLarge);
                }
                out.extend_from_slice(&data);
            }
            Err(_) => break, // trailers frame: end of body
        }
    }
    Ok(out.freeze())
}

fn content_length(headers: &HeaderMap) -> Option<usize> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.parse().ok())
}

async fn handle(
    shared: Shared,
    peer: IpAddr,
    request: hyper::Request<Incoming>,
) -> Result<ApiResponse, Infallible> {
    let (parts, body) = request.into_parts();
    // Ambiguous framing is rejected before anything else (the v1
    // contract is Content-Length only): no Transfer-Encoding, at most
    // one Content-Length header. Hyper has already de-chunked any
    // chunked body by the time we see the headers, so the mere
    // presence of the header is the signal.
    let duplicate_length = parts.headers.get_all(header::CONTENT_LENGTH).iter().count() > 1;
    if parts.headers.contains_key(header::TRANSFER_ENCODING) || duplicate_length {
        return Ok(problem_response(
            StatusCode::BAD_REQUEST,
            "ambiguous request framing",
            "",
        ));
    }
    if let Some(len) = content_length(&parts.headers) {
        if len > MAX_BODY {
            return Ok(problem_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body over the cap",
                "",
            ));
        }
    }
    let bytes = match collect_limited(body).await {
        Ok(bytes) => bytes,
        Err(CollectError::TooLarge) => {
            return Ok(problem_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body over the cap",
                "",
            ));
        }
        Err(CollectError::Body) => {
            return Ok(problem_response(
                StatusCode::BAD_REQUEST,
                "malformed request body",
                "",
            ));
        }
    };
    let auth_header = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    let auth = shared.tokens_check(auth_header);
    if !matches!(auth, crate::api::auth::AuthVerdict::Granted(_))
        && shared.record_auth_failure(peer)
    {
        return Ok(respond(
            StatusCode::TOO_MANY_REQUESTS,
            "application/problem+json",
            Bytes::from(problem::problem(
                429,
                "Too Many Requests",
                "authentication failure limit",
                "",
            )),
        ));
    }
    let routed = RequestView {
        method: parts.method.as_str(),
        target_path: parts.uri.path(),
        query: parts.uri.query().unwrap_or(""),
        body: &bytes,
    };
    match route(&routed, &auth) {
        Route::Static { status, body } => Ok(respond(
            status,
            "application/problem+json",
            Bytes::from(body),
        )),
        Route::Control { request, render } => {
            let id = shared.register(request, render);
            let outcome = CtlExchange {
                shared: shared.clone(),
                id,
            }
            .await;
            Ok(respond(outcome.status, outcome.content_type, outcome.body))
        }
    }
}

/// Binds one accepted connection to hyper's HTTP/1.1 server on the
/// reactor adapters. The returned future is polled by the reactor
/// handler; dropping it abandons the connection.
pub fn serve_connection(io: ConnIo, shared: Shared, timer: ConnTimer, peer: IpAddr) -> ConnFuture {
    let mut builder = Http1Builder::new();
    builder
        .keep_alive(true)
        .max_headers(MAX_HEADER_COUNT)
        .max_header_size(MAX_HEADER_SIZE)
        .max_buf_size(MAX_BUF_SIZE)
        .header_read_timeout(Some(CONN_IDLE))
        .timer(timer)
        .writev(false);
    Box::pin(builder.serve_connection(
        io,
        hyper::service::service_fn(move |request: hyper::Request<Incoming>| {
            let shared = shared.clone();
            handle(shared, peer, request)
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expect_ready<T: std::fmt::Debug>(poll: Poll<Result<T, std::io::Error>>) -> T {
        match poll {
            Poll::Ready(Ok(value)) => value,
            Poll::Ready(Err(e)) => panic!("poll ready with error: {e:?}"),
            Poll::Pending => panic!("poll pending, expected ready"),
        }
    }

    #[test]
    fn timer_sleep_completes_on_slot() {
        let timer = ConnTimer::new();
        let mut sleep = timer.sleep(Duration::from_secs(5));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(
            sleep.as_mut().poll(&mut cx).is_pending(),
            "sleep starts pending"
        );
        // No slot armed yet: completion reports not-ours.
        assert!(!timer.complete_slot(999), "unknown slot must not match");
        let state = timer
            .inner
            .lock()
            .expect("timer lock poisoned")
            .pending
            .first()
            .cloned()
            .expect("one pending sleep");
        state.lock().expect("sleep lock poisoned").slot = Some(42);
        assert!(timer.complete_slot(42), "armed slot completes the sleep");
        assert!(
            sleep.as_mut().poll(&mut cx).is_ready(),
            "sleep is ready after completion"
        );
    }

    #[test]
    fn write_staging_and_send_completion() {
        use std::io::Read as _;
        use std::os::fd::AsRawFd as _;
        let inner = new_io(-1);
        let mut io = ConnIo::new(inner.clone());
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let written = expect_ready(Pin::new(&mut io).poll_write(&mut cx, b"hello world"));
        assert_eq!(written, 11, "all staged");
        // A second write while staged stays pending (hyper retries).
        assert!(
            Pin::new(&mut io).poll_write(&mut cx, b"x").is_pending(),
            "second write waits for the send slot"
        );
        assert!(
            Pin::new(&mut io).poll_flush(&mut cx).is_pending(),
            "flush waits for the send slot"
        );

        // Submit the stage through a real ring onto a socketpair; the
        // reactor completes the stream write in full before reporting.
        let Ok(mut rt) = Reactor::new() else {
            eprintln!("skipping: io_uring unavailable");
            return;
        };
        let (tx, mut rx) = std::os::unix::net::UnixStream::pair().expect("pair");
        let owner = rt.sink_id();
        let slot = {
            let mut guard = inner.borrow_mut();
            let stage = std::mem::take(&mut guard.write_stage);
            let slot = guard
                .send_post
                .send(&mut rt, tx.as_raw_fd(), &stage, owner, 72)
                .expect("submit staged send");
            guard.send_slot = Some(slot);
            slot
        };
        while rt.live() > 0 {
            rt.run_once().expect("reap socketpair send");
        }
        let mut guard = inner.borrow_mut();
        assert!(guard.on_send_complete(slot, 11), "slot recognized");
        assert!(
            guard.write_stage.is_empty(),
            "full send leaves nothing staged"
        );
        assert!(!guard.on_send_complete(slot, 11), "stale slot ignored");
        drop(guard);
        drop(tx);
        let mut body = Vec::new();
        rx.read_to_end(&mut body).expect("read peer");
        assert_eq!(body, b"hello world", "peer received the staged bytes");
    }

    #[test]
    fn render_control_maps_error_codes_to_problem_statuses() {
        let mut response = CtlResponse::default();
        response.status = ctl::Status {
            code: Code::NOT_FOUND.into(),
            message: "no such zone".into(),
            ..ctl::Status::default()
        }
        .into();
        let (status, content_type, body) = render_control(&response, Render::ZoneList);
        assert_eq!(status, StatusCode::NOT_FOUND, "NOT_FOUND maps to 404");
        assert_eq!(content_type, "application/problem+json");
        let text = String::from_utf8_lossy(&body).into_owned();
        assert!(text.contains("\"title\":\"Not Found\""), "{text}");
        assert!(text.contains("no such zone"), "daemon message kept: {text}");

        let mut ok = CtlResponse {
            body: Some(ctl::response::Body::StatusRsp(Box::new(
                ctl::StatusResponse {
                    version: "1-test".into(),
                    ..ctl::StatusResponse::default()
                },
            ))),
            ..CtlResponse::default()
        };
        ok.status = ctl::Status {
            code: Code::OK.into(),
            message: String::new(),
            ..ctl::Status::default()
        }
        .into();
        let (status, content_type, body) = render_control(&ok, Render::Status);
        assert_eq!(status, StatusCode::OK, "OK maps to 200");
        assert_eq!(content_type, "application/json");
        assert!(
            String::from_utf8_lossy(&body).contains("1-test"),
            "DTO body rendered"
        );
    }

    #[test]
    fn auth_failure_rate_limit_per_peer() {
        let shared = Shared::new(Tokens::default());
        let peer = IpAddr::from([192, 0, 2, 1]);
        for attempt in 1..=MAX_AUTH_FAILURES {
            assert!(
                !shared.record_auth_failure(peer),
                "failure {attempt} still under the limit"
            );
        }
        assert!(
            shared.record_auth_failure(peer),
            "failure over the limit is rate-limited"
        );
        let other = IpAddr::from([192, 0, 2, 2]);
        assert!(
            !shared.record_auth_failure(other),
            "a different peer has its own budget"
        );
    }

    #[test]
    fn read_adapter_drains_buffer_then_eof() {
        let inner = new_io(-1);
        inner.borrow_mut().read_buf = b"abcdef".to_vec();
        let mut io = ConnIo::new(inner);
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut backing = [0u8; 4];
        {
            let mut read_buf = hyper::rt::ReadBuf::new(&mut backing);
            expect_ready(Pin::new(&mut io).poll_read(&mut cx, read_buf.unfilled()));
            assert_eq!(read_buf.filled(), b"abcd", "first chunk drained");
        }
        let mut backing = [0u8; 4];
        {
            let mut read_buf = hyper::rt::ReadBuf::new(&mut backing);
            expect_ready(Pin::new(&mut io).poll_read(&mut cx, read_buf.unfilled()));
            assert_eq!(read_buf.filled(), b"ef", "second chunk drained");
        }
        // Drained and not EOF: pending.
        let mut backing = [0u8; 4];
        let mut read_buf = hyper::rt::ReadBuf::new(&mut backing);
        assert!(
            Pin::new(&mut io)
                .poll_read(&mut cx, read_buf.unfilled())
                .is_pending(),
            "empty slab waits for the kernel"
        );
    }
}
