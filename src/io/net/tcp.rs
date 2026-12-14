//! TCP listener and connection helpers (plan section 7.4, file `net/tcp.rs`).
//!
//! Tier A: `ACCEPT` posts per listener (no multishot); each connection is a
//! small state machine in `src/core/server` that reads the 2-byte DNS
//! length prefix and the message with posted `RECVMSG`s and enforces idle
//! deadlines. This file provides the ring mechanics: accept posts with
//! peer-address capture, and stream send/receive posts with boxed,
//! never-moving buffers (AGENTS.md rule 3).

use crate::io::net::sockopt::{decode_addr, SockStorage};
use crate::io::op::Sqe;
use crate::io::reactor::{HandlerId, Reactor, SlotId};
use crate::io::IoError;

/// Tag values used by core for TCP ops.
pub mod tags {
    /// Completed an ACCEPT.
    pub const ACCEPT: u8 = 30;
    /// Completed a stream RECVMSG.
    pub const RECV: u8 = 31;
    /// Completed a stream SENDMSG.
    pub const SEND: u8 = 32;
}

/// A listening TCP socket with one outstanding ACCEPT (Tier A: single-shot,
/// re-armed on completion; bounded by the listener's connection cap).
#[derive(Debug)]
pub struct TcpAcceptPost {
    fd: i32,
    from: Box<SockStorage>,
    from_len: Box<u32>,
}

impl TcpAcceptPost {
    /// Binds and listens.
    ///
    /// # Errors
    /// Returns the failing setup syscall.
    pub fn bind(addr: std::net::SocketAddr, backlog: i32) -> Result<Self, IoError> {
        let fd = crate::io::net::sockopt::tcp_listener_bound(addr, backlog)?;
        Ok(TcpAcceptPost {
            fd,
            from: Box::new(SockStorage::new()),
            from_len: Box::new(core::mem::size_of::<libc::sockaddr_storage>() as u32),
        })
    }

    /// The raw fd.
    #[must_use]
    pub fn fd(&self) -> i32 {
        self.fd
    }

    /// (Re-)arms the ACCEPT. On completion call [`TcpAcceptPost::complete`].
    ///
    /// # Errors
    /// Returns the submit error.
    pub fn arm(&mut self, rt: &mut Reactor, owner: HandlerId, tag: u8) -> Result<(), IoError> {
        // SAFETY: the sockaddr and its length pointer are boxed and stay
        // valid until the CQE is reaped (AGENTS.md rule 3).
        let sqe = Sqe::accept(
            self.fd,
            self.from.as_mut_sockaddr() as *mut libc::sockaddr_storage,
            (&mut *self.from_len) as *mut u32,
            libc::SOCK_CLOEXEC as u32,
        );
        rt.submit(sqe, tag, owner).map(|_| ())
    }

    /// Result of a completed ACCEPT: `(new_fd, peer)`.
    #[must_use]
    pub fn complete(&self, res: i32) -> (i32, Option<std::net::SocketAddr>) {
        if res < 0 {
            return (-1, None);
        }
        (res, decode_addr(&self.from, *self.from_len))
    }
}

/// A stream receive post: boxed buffer, iovec and msghdr (stable
/// addresses; the kernel reads the msghdr at `io_uring_enter` time, after
/// `arm` returns).
#[derive(Debug)]
pub struct TcpRecvPost {
    buf: Box<[u8; crate::io::buf::BUF_SIZE]>,
    iov: Box<libc::iovec>,
    hdr: Box<libc::msghdr>,
    wanted: usize,
}

impl TcpRecvPost {
    /// A fresh receive post (full 4 KiB window).
    #[must_use]
    pub fn new() -> Self {
        TcpRecvPost {
            buf: Box::new([0u8; crate::io::buf::BUF_SIZE]),
            iov: Box::new(libc::iovec {
                iov_base: core::ptr::null_mut(),
                iov_len: 0,
            }),
            hdr: Box::new(unsafe { core::mem::zeroed() }),
            wanted: 0,
        }
    }

    /// Posts a RECVMSG on `fd` for up to `max` bytes.
    ///
    /// # Errors
    /// Returns the submit error.
    pub fn arm(
        &mut self,
        rt: &mut Reactor,
        fd: i32,
        max: usize,
        owner: HandlerId,
        tag: u8,
    ) -> Result<SlotId, IoError> {
        self.wanted = max.min(self.buf.len());
        // SAFETY: the iovec and the msghdr live in the boxed fields of
        // this post: the kernel reads the msghdr at `io_uring_enter`
        // time, after `arm` returned, so a stack msghdr would be garbage.
        // msg_name stays null (stream sockets, docs/io-uring.md).
        self.iov.iov_base = self.buf.as_mut_ptr().cast();
        self.iov.iov_len = self.wanted;
        let msg: &mut libc::msghdr = &mut self.hdr;
        *msg = unsafe { core::mem::zeroed() };
        msg.msg_iov = &mut *self.iov;
        msg.msg_iovlen = 1;
        let sqe = Sqe::recvmsg(fd, msg, 0);
        rt.submit(sqe, tag, owner)
    }

    /// Bytes received after a completion (empty on error).
    #[must_use]
    pub fn completed(&self, res: i32) -> &[u8] {
        if res <= 0 {
            return &[];
        }
        let len = (res as usize).min(self.wanted).min(self.buf.len());
        &self.buf[..len]
    }

    /// Buffer for a prefix lookahead.
    #[must_use]
    pub fn buf(&self) -> &[u8] {
        &self.buf[..]
    }
}

impl Default for TcpRecvPost {
    fn default() -> Self {
        Self::new()
    }
}

/// A stream send post (boxed buffer, iovec and msghdr).
#[derive(Debug)]
pub struct TcpSendPost {
    buf: Box<[u8; crate::io::buf::BUF_SIZE]>,
    iov: Box<libc::iovec>,
    hdr: Box<libc::msghdr>,
}

impl TcpSendPost {
    /// A fresh send post.
    #[must_use]
    pub fn new() -> Self {
        TcpSendPost {
            buf: Box::new([0u8; crate::io::buf::BUF_SIZE]),
            iov: Box::new(libc::iovec {
                iov_base: core::ptr::null_mut(),
                iov_len: 0,
            }),
            hdr: Box::new(unsafe { core::mem::zeroed() }),
        }
    }

    /// Posts a SENDMSG of `data` on `fd`.
    ///
    /// # Errors
    /// Returns a ring error when `data` exceeds the post capacity.
    pub fn send(
        &mut self,
        rt: &mut Reactor,
        fd: i32,
        data: &[u8],
        owner: HandlerId,
        tag: u8,
    ) -> Result<SlotId, IoError> {
        if data.len() > self.buf.len() {
            return Err(IoError::Ring("tcp send payload over slot size".into()));
        }
        self.buf[..data.len()].copy_from_slice(data);
        // SAFETY: the iovec and msghdr reference the boxed fields of this
        // post; the post is fixed in memory and not reused until the CQE
        // is reaped.
        self.iov.iov_base = self.buf.as_mut_ptr().cast();
        self.iov.iov_len = data.len();
        let msg: &mut libc::msghdr = &mut self.hdr;
        *msg = unsafe { core::mem::zeroed() };
        msg.msg_iov = &mut *self.iov;
        msg.msg_iovlen = 1;
        let sqe = Sqe::sendmsg(fd, msg, libc::MSG_NOSIGNAL as u32);
        rt.submit(sqe, tag, owner)
    }
}

impl Default for TcpSendPost {
    fn default() -> Self {
        Self::new()
    }
}
