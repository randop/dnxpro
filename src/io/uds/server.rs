//! Unix control socket server (plan section 7.5, file `uds/server.rs`).
//!
//! The server accepts up to `MAX_CONNECTIONS` concurrent control
//! connections, reads framed requests, hands each decoded payload to a
//! dispatcher, and writes the framed response. `SO_PEERCRED` is read once
//! per accepted connection (allowed setup syscall, plan section 3.3) for
//! authorization. Idle and per-request deadlines are enforced with reactor
//! timeouts. All steady-state I/O is through the ring.

use crate::io::net::TcpRecvPost;
use crate::io::net::TcpSendPost;
use crate::io::reactor::{Handler, HandlerId, Reactor, SlotId};
use crate::io::timer;
use crate::io::uds::frame::{encode_frame, FrameDecoder, MAX_REQUEST};
use crate::io::IoError;
use std::path::{Path, PathBuf};

/// Concurrent control connections cap (plan section 7.5).
pub const MAX_CONNECTIONS: usize = 8;

/// Peer credentials from `SO_PEERCRED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    /// The connecting process' uid.
    pub uid: u32,
    /// The connecting process' gid.
    pub gid: u32,
}

/// What to do with a request.
pub enum Reply {
    /// Respond with these bytes.
    Bytes(Vec<u8>),
    /// Close the connection (protocol violations).
    Close,
}

/// Request dispatch implemented by `src/core/control`.
pub trait ControlDispatch {
    /// Handles one decoded request payload; `peer` identifies the caller.
    fn dispatch(&mut self, request: &[u8], peer: PeerCred) -> Reply;

    /// A short description for diagnostics.
    fn name(&self) -> &'static str;
}

/// Internal op tags.
const TAG_ACCEPT: u8 = 10;
const TAG_RECV: u8 = 11;
const TAG_SEND: u8 = 12;
const TAG_IDLE: u8 = 13;
const TAG_RETRY: u8 = 14;

/// One accepted control connection.
struct Conn {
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
    closing: bool,
}

/// The control socket server.
pub struct CtlServer<D: ControlDispatch + 'static> {
    fd: i32,
    owner: HandlerId,
    conns: Vec<Option<Conn>>,
    dispatch: D,
    path: PathBuf,
}

impl<D: ControlDispatch + 'static> CtlServer<D> {
    /// Binds the control socket at `path` (tmpfs; never UBIFS, plan 7.5).
    ///
    /// # Errors
    /// Returns the failing setup syscall.
    pub fn bind(path: &Path, dispatch: D) -> Result<Self, IoError> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::remove_file(path);
        let fd = crate::io::sys::control_listener(path, MAX_CONNECTIONS as i32)?;
        Ok(CtlServer {
            fd,
            owner: 0,
            conns: (0..MAX_CONNECTIONS).map(|_| None).collect(),
            dispatch,
            path: path.to_path_buf(),
        })
    }

    /// Registers the server as a reactor handler, arms the first ACCEPT
    /// and hands ownership to the reactor. Consumes the server.
    ///
    /// # Errors
    /// Returns the submit error.
    pub fn arm(mut self, rt: &mut Reactor) -> Result<(), IoError>
    where
        D: 'static,
    {
        let owner = rt.reserve_handler();
        self.owner = owner;
        self.arm_accept(rt)?;
        rt.install_handler(owner, Box::new(self));
        Ok(())
    }

    /// Posts one ACCEPT owned by `owner`.
    ///
    /// # Errors
    /// Returns the submit error.
    fn arm_accept(&mut self, rt: &mut Reactor) -> Result<(), IoError> {
        let sqe = crate::io::Sqe::accept(self.fd, std::ptr::null_mut(), std::ptr::null_mut(), 0);
        rt.submit(sqe, TAG_ACCEPT, self.owner).map(|_| ())
    }

    /// The socket path bound.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The dispatch name.
    #[must_use]
    pub fn dispatch_name(&self) -> &'static str {
        self.dispatch.name()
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
            // Unidentifiable peers get the most restrictive identity.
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

    fn rearm_idle(&mut self, rt: &mut Reactor, idx: usize) {
        if let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) {
            if let Some(old) = conn.idle_slot.take() {
                let _ = rt.cancel(old);
            }
            if let Ok(slot) = rt.arm_timeout(timer::CONN_IDLE, TAG_IDLE, self.owner) {
                conn.idle_slot = Some(slot);
            }
        }
    }

    fn post_response(&mut self, rt: &mut Reactor, idx: usize) {
        let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) else {
            return;
        };
        if conn.closing || conn.writing {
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
            Err(e) => {
                ctl_log("send reply failed", &e);
                self.close_conn(rt, idx);
            }
        }
    }
}

impl<D: ControlDispatch + 'static> Handler for CtlServer<D> {
    fn on_complete(&mut self, rt: &mut Reactor, slot: SlotId, tag: u8, res: i32, _flags: u32) {
        match tag {
            TAG_ACCEPT => {
                self.on_accept(rt, res);
            }
            TAG_RECV => self.on_recv(rt, slot, res),
            TAG_SEND => self.on_send(rt, slot, res),
            TAG_RETRY => self.on_accept(rt, -libc::EAGAIN),
            TAG_IDLE => self.on_idle(rt, slot),
            _ => {
                let _ = slot;
            }
        }
    }

    fn name(&self) -> &'static str {
        "ctl-server"
    }
}

impl<D: ControlDispatch + 'static> CtlServer<D> {
    fn on_accept(&mut self, rt: &mut Reactor, res: i32) {
        let owner = self.owner;
        if res >= 0 {
            let peer = Self::peercred(res);
            match self.conns.iter().position(|c| c.is_none()) {
                Some(idx) => {
                    let mut conn = Conn {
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
                        closing: false,
                    };
                    if let Ok(sl) = conn.recv.arm(rt, res, 4096, owner, TAG_RECV) {
                        conn.recv_slot = Some(sl);
                    } else {
                        let _ = rt.close_fd(res);
                        return self.on_accept(rt, -libc::EAGAIN);
                    }
                    if let Some(entry) = self.conns.get_mut(idx) {
                        *entry = Some(conn);
                    }
                    self.rearm_idle(rt, idx);
                }
                None => {
                    // Over the connection cap: shed immediately.
                    let _ = rt.close_fd(res);
                }
            }
        }
        if let Err(e) = self.arm_accept(rt) {
            ctl_log("re-arm accept failed", &e);
            if let Err(e) =
                rt.arm_timeout(std::time::Duration::from_millis(100), TAG_RETRY, self.owner)
            {
                ctl_log("accept retry failed", &e);
            }
        }
    }

    fn on_recv(&mut self, rt: &mut Reactor, slot: SlotId, res: i32) {
        let owner = self.owner;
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
            if let Ok(new_slot) = conn.recv.arm(rt, conn.fd, 4096, owner, TAG_RECV) {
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
        let peer = conn.peer;
        let mut reply: Option<Vec<u8>> = None;
        let mut close = false;
        match conn.decode.feed(&data, MAX_REQUEST) {
            Ok(Some(frame)) => match self.dispatch.dispatch(&frame, peer) {
                Reply::Bytes(bytes) => {
                    let mut framed = Vec::with_capacity(bytes.len() + 4);
                    encode_frame(&bytes, &mut framed);
                    reply = Some(framed);
                }
                Reply::Close => close = true,
            },
            Ok(None) => {}
            Err(_frame_err) => {
                // Oversized request: reply with an empty frame then close
                // (plan section 7.5: rejected before allocation).
                let mut framed = Vec::with_capacity(4);
                encode_frame(&[], &mut framed);
                reply = Some(framed);
                close = true;
            }
        }
        if let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) {
            if reply.is_some() {
                conn.pending = reply;
            }
        }
        self.post_response(rt, idx);
        self.rearm_idle(rt, idx);
        if close {
            self.close_conn(rt, idx);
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
            if conn.closing || res <= 0 {
                self.close_conn(rt, idx);
                return;
            }
        }
        self.post_response(rt, idx);
    }

    fn on_idle(&mut self, rt: &mut Reactor, slot: SlotId) {
        if let Some(idx) = self
            .conns
            .iter()
            .position(|c| c.as_ref().is_some_and(|conn| conn.idle_slot == Some(slot)))
        {
            self.close_conn(rt, idx);
        }
    }
}

fn ctl_log(what: &str, err: &IoError) {
    // Control-plane faults surface in the RAM log ring of the daemon; the
    // io layer itself never writes files (plan section 7.8).
    crate::io::uds::note(what, &err.to_string());
}

impl<D: ControlDispatch + 'static> Drop for CtlServer<D> {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = crate::io::sys::close(self.fd);
    }
}
