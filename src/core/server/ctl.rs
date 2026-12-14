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

/// Group-window timer tag.
const TAG_FLUSH: u8 = 60;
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
    fd: i32,
    owner: HandlerId,
    path: PathBuf,
    accept_from: Box<crate::io::net::sockopt::SockStorage>,
    accept_len: Box<u32>,
    conns: Vec<Option<CtlConn>>,
}

struct CtlConn {
    fd: i32,
    peer: PeerCred,
    decode: FrameDecoder,
    recv: TcpRecvPost,
    recv_slot: Option<SlotId>,
    send: TcpSendPost,
    send_slot: Option<SlotId>,
    idle_slot: Option<SlotId>,
    pending: Option<Vec<u8>>,
    writing: bool,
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
        let fd = crate::io::sys::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
            .map_err(|errno| IoError::Syscall("socket(af_unix)", errno))?;
        let mut addr: libc::sockaddr_un = unsafe { core::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as u16;
        let addr_bytes = path.as_os_str().as_encoded_bytes();
        if addr_bytes.len() >= addr.sun_path.len() {
            let _ = crate::io::sys::close(fd);
            return Err(IoError::Syscall("socket(af_unix)", libc::ENAMETOOLONG));
        }
        let path_bytes: &[libc::c_char] = unsafe {
            // SAFETY: same bytes, viewed as c_char for the libc struct.
            core::mem::transmute::<&[u8], &[libc::c_char]>(addr_bytes)
        };
        addr.sun_path[..addr_bytes.len()].copy_from_slice(path_bytes);
        let len = core::mem::size_of::<libc::sockaddr_un>() as u32;
        crate::io::sys::bind(
            fd,
            &addr as *const libc::sockaddr_un as *const libc::sockaddr,
            len,
        )
        .map_err(|errno| {
            let _ = crate::io::sys::close(fd);
            IoError::Syscall("bind(ctl)", errno)
        })?;
        crate::io::sys::listen(fd, MAX_CONNECTIONS as i32).map_err(|errno| {
            let _ = crate::io::sys::close(fd);
            IoError::Syscall("listen(ctl)", errno)
        })?;
        crate::io::sys::fchmod(fd, 0o660).map_err(|errno| {
            let _ = crate::io::sys::close(fd);
            IoError::Syscall("fchmod(ctl)", errno)
        })?;
        Ok(CtlPlane {
            fd,
            owner: 0,
            path: path.to_path_buf(),
            accept_from: Box::new(crate::io::net::sockopt::SockStorage::new()),
            accept_len: Box::new(core::mem::size_of::<libc::sockaddr_storage>() as u32),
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
        let sqe = crate::io::op::Sqe::accept(
            self.fd,
            self.accept_from.as_mut_sockaddr() as *mut libc::sockaddr_storage,
            (&mut *self.accept_len) as *mut u32,
            0,
        );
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
        if let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.take()) {
            if let Some(slot) = conn.idle_slot {
                let _ = rt.cancel(slot);
            }
            let _ = rt.close_fd(conn.fd);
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
            TAG_SEND => self.on_send(rt, slot),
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
                    let mut conn = CtlConn {
                        fd: res,
                        peer,
                        decode: FrameDecoder::new(),
                        recv: TcpRecvPost::new(),
                        recv_slot: None,
                        send: TcpSendPost::new(),
                        send_slot: None,
                        idle_slot: None,
                        pending: None,
                        writing: false,
                    };
                    if let Ok(sl) = conn.recv.arm(rt, res, 4096, self.owner, TAG_RECV) {
                        conn.recv_slot = Some(sl);
                    }
                    if let Ok(sl) = rt.arm_timeout(timer::CONN_IDLE, TAG_IDLE, self.owner) {
                        conn.idle_slot = Some(sl);
                    }
                    self.conns[idx] = Some(conn);
                }
                None => {
                    // Over the connection cap: shed (plan 7.5).
                    let _ = rt.close_fd(res);
                }
            }
        }
        if let Err(e) = self.arm_accept(rt) {
            log_info!(shared.log, "ctl accept re-arm failed: {e}");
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
        let peer = self
            .conns
            .get(idx)
            .and_then(|c| c.as_ref())
            .map(|conn| conn.peer)
            .unwrap_or(crate::io::uds::server::PeerCred {
                uid: u32::MAX,
                gid: u32::MAX,
            });
        let mut response: Option<Response> = None;
        let mut deferred: Option<ParkedReply> = None;
        let mut close = false;
        let conn_fd = self
            .conns
            .get(idx)
            .and_then(|c| c.as_ref())
            .map(|conn| conn.fd)
            .unwrap_or(-1);
        let decoded = {
            let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) else {
                return;
            };
            conn.decode.feed(&data, MAX_REQUEST)
        };
        match decoded {
            Ok(Some(frame)) => {
                metrics.ctl_requests += 1;
                match Request::decode(&frame) {
                    Ok(request) => {
                        let role = Self::role_of(&peer, own_uid());
                        match control::dispatch(shared, &request, role) {
                            Ok(DispatchOutcome::Immediate(response_ok)) => {
                                response = Some(response_ok);
                            }
                            Ok(DispatchOutcome::Deferred { request_id, kind }) => {
                                deferred = Some(ParkedReply {
                                    conn_fd,
                                    request_id,
                                    kind,
                                });
                                // An interim acknowledgment is not sent;
                                // the reply follows the commit.
                            }
                            Err(code) => {
                                response =
                                    Some(ctl::err(request.request_id, code, "request rejected"));
                            }
                        }
                    }
                    Err(decode_err) => {
                        response =
                            Some(ctl::err(0, Code::INVALID_ARGUMENT, &decode_err.to_string()));
                    }
                }
            }
            Ok(None) => {}
            Err(_) => {
                // Oversized frame: empty reply then close (plan 7.5).
                response = Some(ctl::err(0, Code::RESOURCE_EXHAUSTED, "frame too large"));
                close = true;
            }
        }
        if let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) {
            if let Some(reply) = response.take() {
                let mut framed = Vec::new();
                let mut payload = Vec::new();
                if reply.encode(&mut payload).is_ok() {
                    encode_frame(&payload, &mut framed);
                    conn.pending = Some(framed);
                }
            }
        }
        if let Some(park) = deferred {
            shared.park_reply(park);
            // Arm the group window so the batch is flushed and the parked
            // reply answers after the durable commit (plan section 9.6).
            if let Ok(slot) =
                rt.arm_timeout(crate::core::server::FLUSH_WINDOW, TAG_FLUSH, self.owner)
            {
                let _ = slot;
            }
        }
        self.post_response(rt, idx);
        // Re-arm the idle deadline.
        if let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) {
            if let Some(old) = conn.idle_slot.take() {
                let _ = rt.cancel(old);
            }
            if let Ok(sl) = rt.arm_timeout(timer::CONN_IDLE, TAG_IDLE, self.owner) {
                conn.idle_slot = Some(sl);
            }
        }
        if close {
            self.close_conn(rt, idx);
        }
    }

    fn on_send(&mut self, rt: &mut Reactor, slot: SlotId) {
        if let Some(idx) = self
            .conns
            .iter()
            .position(|c| c.as_ref().is_some_and(|conn| conn.send_slot == Some(slot)))
        {
            if let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) {
                conn.writing = false;
            }
            self.post_response(rt, idx);
        }
    }

    fn post_response(&mut self, rt: &mut Reactor, idx: usize) {
        let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) else {
            return;
        };
        if conn.writing {
            return;
        }
        let Some(reply) = conn.pending.take() else {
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
    pub fn send_deferred(&mut self, rt: &mut Reactor, conn_fd: i32, response: &Response) {
        let Some(idx) = self
            .conns
            .iter()
            .position(|c| c.as_ref().is_some_and(|conn| conn.fd == conn_fd))
        else {
            return;
        };
        let mut payload = Vec::new();
        if response.encode(&mut payload).is_err() {
            return;
        }
        let mut framed = Vec::with_capacity(payload.len() + 4);
        encode_frame(&payload, &mut framed);
        if let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) {
            conn.pending = Some(framed);
        }
        self.post_response(rt, idx);
    }

    /// Sends an error reply to one parked connection (storage failure).
    pub fn send_deferred_error(&mut self, rt: &mut Reactor, park: &ParkedReply, code: Code) {
        let response = ctl::err(park.request_id, code, "commit failed");
        self.send_deferred(rt, park.conn_fd, &response);
    }

    /// Closes all connections (shutdown path).
    pub fn close_all(&mut self, rt: &mut Reactor) {
        for idx in 0..self.conns.len() {
            self.close_conn(rt, idx);
        }
    }
}

fn own_uid() -> u32 {
    // The daemon's own uid: peers with this uid get the admin role.
    // SAFETY: `getuid` is a pure process attribute read.
    u32::try_from(unsafe { libc::getuid() }).unwrap_or(u32::MAX)
}

impl Drop for CtlPlane {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = crate::io::sys::close(self.fd);
    }
}
