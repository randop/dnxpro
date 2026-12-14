//! The control plane embedded in the DNS app (plan section 7.5): accepts
//! up to `MAX_CONNECTIONS` unix-socket connections, decodes framed
//! protobuf requests, dispatches them through `core::control`, and writes
//! framed responses. `SO_PEERCRED` is read once per accepted connection.
//!
//! This plane duplicates the io-generic `io::uds::server` machinery on
//! purpose: it must dispatch into the app's shared state directly (the
//! reactor cannot hand one handler a reference into another), and the
//! generic server stays available and tested on its own for
//! `tests/control_protocol.rs`.

use crate::core::control::{self, DispatchOutcome};
use crate::core::shared::{ParkedReply, Role, Shared};
use crate::io::net::{TcpRecvPost, TcpSendPost};
use crate::io::reactor::{HandlerId, Reactor, SlotId};
use crate::io::timer;
use crate::io::uds::frame::{encode_frame, FrameDecoder, MAX_REQUEST};
use crate::io::uds::server::{PeerCred, MAX_CONNECTIONS};

use crate::io::IoError;
use crate::log_info;
use crate::proto::control as ctl;
use crate::proto::control::{Code, ControlMessage, Request, Response};
use std::path::{Path, PathBuf};

/// Op tags (shared with the server module).
#[expect(unreachable_pub, reason = "public API wire values for controls")]
pub const TAG_ACCEPT: u8 = 50;
#[expect(unreachable_pub, reason = "public API wire values for controls")]
pub const TAG_RECV: u8 = 51;
#[expect(unreachable_pub, reason = "public API wire values for controls")]
pub const TAG_SEND: u8 = 52;
#[expect(unreachable_pub, reason = "public API wire values for controls")]
pub const TAG_IDLE: u8 = 53;

/// The embedded control plane.
pub struct CtlPlane {
    next_id: u64,
    fd: i32,
    owner: HandlerId,
    path: PathBuf,
    conns: Vec<Option<CtlConn>>,
}

struct CtlConn {
    id: u64,
    fd: i32,
    peer: PeerCred,
    decode: FrameDecoder,
    recv: TcpRecvPost,
    recv_slot: Option<SlotId>,
    send: TcpSendPost,
    send_slot: Option<SlotId>,
    idle_slot: Option<SlotId>,
    pending: std::collections::VecDeque<Vec<u8>>,
    close_after_send: bool,
    writing: bool,
    closing: bool,
}

impl CtlPlane {
    /// Binds the control socket (tmpfs only, plan 7.5; mode 0660).
    ///
    /// # Errors
    /// Returns the failing setup syscall.
    pub fn bind(path: &Path) -> Result<Self, IoError> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::remove_file(path);
        let fd = crate::io::sys::control_listener(path, MAX_CONNECTIONS as i32)?;
        Ok(CtlPlane {
            next_id: 0,
            fd,
            owner: 0,
            path: path.to_path_buf(),
            conns: (0..MAX_CONNECTIONS).map(|_| None).collect(),
        })
    }

    /// The bound path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Records the owning handler id and arms the first accept.
    ///
    /// # Errors
    /// Returns the submit error.
    pub fn arm(&mut self, rt: &mut Reactor, owner: HandlerId) -> Result<(), IoError> {
        self.owner = owner;
        self.arm_accept(rt)
    }

    fn arm_accept(&mut self, rt: &mut Reactor) -> Result<(), IoError> {
        let sqe = crate::io::Sqe::accept(self.fd, std::ptr::null_mut(), std::ptr::null_mut(), 0);
        rt.submit(sqe, TAG_ACCEPT, self.owner).map(|_| ())
    }

    fn peercred(fd: i32) -> PeerCred {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = core::mem::size_of::<libc::ucred>() as u32;
        let ok = crate::io::sys::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut core::ffi::c_void,
            &mut len,
        );
        if ok.is_err() {
            return PeerCred {
                uid: u32::MAX,
                gid: u32::MAX,
            };
        }
        PeerCred {
            uid: cred.uid,
            gid: cred.gid,
        }
    }

    /// Role for a peer under the default policy (root and the daemon's own
    /// user are admin; everything else read-only, plan section 7.5).
    #[must_use]
    pub fn role_of(peer: &PeerCred, own_uid: u32) -> Role {
        if peer.uid == 0 || peer.uid == own_uid {
            Role::Admin
        } else {
            Role::Read
        }
    }

    fn close_conn(&mut self, rt: &mut Reactor, idx: usize) {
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

    /// Handles one completed op of this plane.
    pub fn on_complete(
        &mut self,
        rt: &mut Reactor,
        shared: &mut Shared,
        metrics: &mut crate::core::metrics::Metrics,
        slot: SlotId,
        tag: u8,
        res: i32,
    ) {
        match tag {
            TAG_ACCEPT => self.on_accept(rt, shared, metrics, res),
            TAG_RECV => self.on_recv(rt, shared, metrics, slot, res),
            TAG_SEND => self.on_send(rt, slot, res),
            TAG_IDLE => {
                if let Some(idx) = self
                    .conns
                    .iter()
                    .position(|c| c.as_ref().is_some_and(|conn| conn.idle_slot == Some(slot)))
                {
                    self.close_conn(rt, idx);
                }
            }
            _ => {}
        }
    }

    fn on_accept(
        &mut self,
        rt: &mut Reactor,
        shared: &mut Shared,
        metrics: &mut crate::core::metrics::Metrics,
        res: i32,
    ) {
        if res >= 0 {
            metrics.ctl_accepted += 1;
            let peer = Self::peercred(res);
            match self.conns.iter().position(|c| c.is_none()) {
                Some(idx) => {
                    self.next_id = self.next_id.wrapping_add(1);
                    let mut conn = CtlConn {
                        id: self.next_id,
                        fd: res,
                        peer,
                        decode: FrameDecoder::new(),
                        recv: TcpRecvPost::new(),
                        recv_slot: None,
                        send: TcpSendPost::new(),
                        send_slot: None,
                        idle_slot: None,
                        pending: std::collections::VecDeque::new(),
                        close_after_send: false,
                        writing: false,
                        closing: false,
                    };
                    if let Ok(sl) = conn.recv.arm(rt, res, 4096, self.owner, TAG_RECV) {
                        conn.recv_slot = Some(sl);
                    } else {
                        let _ = rt.close_fd(res);
                        return self.repost_accept(rt, shared);
                    }
                    if let Ok(sl) = rt.arm_timeout(timer::CONN_IDLE, TAG_IDLE, self.owner) {
                        conn.idle_slot = Some(sl);
                    }
                    if let Some(entry) = self.conns.get_mut(idx) {
                        *entry = Some(conn);
                    }
                }
                None => {
                    // Over the connection cap: shed (plan 7.5).
                    let _ = rt.close_fd(res);
                }
            }
        }
        self.repost_accept(rt, shared);
    }

    fn repost_accept(&mut self, rt: &mut Reactor, shared: &mut Shared) {
        if let Err(e) = self.arm_accept(rt) {
            log_info!(shared.log, "ctl accept re-arm failed: {e}");
            shared.request_shutdown();
        }
    }

    fn on_recv(
        &mut self,
        rt: &mut Reactor,
        shared: &mut Shared,
        metrics: &mut crate::core::metrics::Metrics,
        slot: SlotId,
        res: i32,
    ) {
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
        let mut chunk = data.as_slice();
        loop {
            let Some(conn) = self.conns.get_mut(idx).and_then(Option::as_mut) else {
                return;
            };
            if conn.closing || conn.close_after_send || shared.shutdown_requested() {
                return;
            }
            let peer = conn.peer;
            let conn_fd = conn.fd;
            let conn_id = conn.id;
            let decoded = conn.decode.feed(chunk, MAX_REQUEST);
            chunk = &[];
            let mut response = None;
            let mut deferred = None;
            match decoded {
                Ok(Some(frame)) => {
                    metrics.ctl_requests += 1;
                    match Request::decode(&frame) {
                        Ok(request) => {
                            let role = Self::role_of(&peer, own_uid());
                            match control::dispatch(shared, &request, role) {
                                Ok(DispatchOutcome::Immediate(response_ok)) => {
                                    response = Some(Response {
                                        request_id: request.request_id,
                                        ..response_ok
                                    });
                                }
                                Ok(DispatchOutcome::Deferred { request_id, kind }) => {
                                    deferred = Some(ParkedReply {
                                        conn_fd,
                                        conn_id,
                                        request_id,
                                        kind,
                                    });
                                    // An interim acknowledgment is not sent;
                                    // the reply follows the commit.
                                }
                                Err(code) => {
                                    response = Some(ctl::err(
                                        request.request_id,
                                        code,
                                        "request rejected",
                                    ));
                                }
                            }
                        }
                        Err(decode_err) => {
                            response =
                                Some(ctl::err(0, Code::INVALID_ARGUMENT, &decode_err.to_string()));
                        }
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    // Oversized frame: empty reply then close (plan 7.5).
                    response = Some(ctl::err(0, Code::RESOURCE_EXHAUSTED, "frame too large"));
                    conn.close_after_send = true;
                }
            }
            if let Some(reply) = response.take() {
                self.enqueue(rt, idx, &reply);
            }
            if let Some(park) = deferred {
                shared.park_reply(park);
            }
            self.post_response(rt, idx);
        }
        // Re-arm the idle deadline.
        if let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) {
            if let Some(old) = conn.idle_slot.take() {
                let _ = rt.cancel(old);
            }
            if let Ok(sl) = rt.arm_timeout(timer::CONN_IDLE, TAG_IDLE, self.owner) {
                conn.idle_slot = Some(sl);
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
            if conn.closing || res <= 0 || (conn.close_after_send && conn.pending.is_empty()) {
                self.close_conn(rt, idx);
                return;
            }
        }
        self.post_response(rt, idx);
    }

    fn post_response(&mut self, rt: &mut Reactor, idx: usize) {
        let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) else {
            return;
        };
        if conn.closing || conn.writing {
            return;
        }
        let Some(reply) = conn.pending.pop_front() else {
            return;
        };
        match conn.send.send(rt, conn.fd, &reply, self.owner, TAG_SEND) {
            Ok(slot) => {
                conn.writing = true;
                conn.send_slot = Some(slot);
            }
            Err(_) => {
                self.close_conn(rt, idx);
            }
        }
    }

    /// Sends a deferred reply to a parked connection (commit completion
    /// path).
    pub fn send_deferred(&mut self, rt: &mut Reactor, park: &ParkedReply, response: &Response) {
        let Some(idx) = self.conns.iter().position(|c| {
            c.as_ref().is_some_and(|conn| {
                !conn.closing && conn.fd == park.conn_fd && conn.id == park.conn_id
            })
        }) else {
            return;
        };
        self.enqueue(rt, idx, response);
        self.post_response(rt, idx);
    }
    fn enqueue(&mut self, rt: &mut Reactor, idx: usize, response: &Response) {
        let Some(conn) = self.conns.get_mut(idx).and_then(Option::as_mut) else {
            return;
        };
        if conn.pending.len() >= 8 {
            self.close_conn(rt, idx);
            return;
        }
        let mut payload = Vec::new();
        if response.encode(&mut payload).is_err() {
            payload.clear();
            if ctl::err(
                response.request_id,
                Code::RESOURCE_EXHAUSTED,
                "response too large",
            )
            .encode(&mut payload)
            .is_err()
            {
                self.close_conn(rt, idx);
                return;
            }
        }
        let mut frame = Vec::new();
        encode_frame(&payload, &mut frame);
        conn.pending.push_back(frame);
    }
    pub(super) fn has_output(&self) -> bool {
        self.conns
            .iter()
            .flatten()
            .any(|c| !c.closing && (c.writing || !c.pending.is_empty()))
    }
    /// Sends an error reply to one parked connection (storage failure).
    pub fn send_deferred_error(&mut self, rt: &mut Reactor, park: &ParkedReply, code: Code) {
        let response = ctl::err(park.request_id, code, "commit failed");
        self.send_deferred(rt, park, &response);
    }

    /// Closes all connections (shutdown path).
    pub fn close_all(&mut self, rt: &mut Reactor) {
        for idx in 0..self.conns.len() {
            self.close_conn(rt, idx);
        }
    }
}

fn own_uid() -> u32 {
    crate::io::sys::own_uid()
}

impl Drop for CtlPlane {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = crate::io::sys::close(self.fd);
    }
}
