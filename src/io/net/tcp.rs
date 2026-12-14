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
use std::rc::Rc;

/// Tag values used by core for TCP ops.
pub mod tags {
    /// Completed an ACCEPT.
    pub const ACCEPT: u8 = 30;
    /// Completed a stream RECVMSG.
    pub const RECV: u8 = 31;
    /// Completed a stream SENDMSG.
    pub const SEND: u8 = 32;
}

#[derive(Debug)]
struct Peer {
    from: SockStorage,
    len: u32,
}
/// One outstanding accept per listener.
pub struct TcpAcceptPost {
    fd: i32,
    peer: Rc<Peer>,
    slot: Option<SlotId>,
}
impl TcpAcceptPost {
    /// Bind a TCP listener.
    ///
    /// # Errors
    /// Returns the socket setup error.
    pub fn bind(addr: std::net::SocketAddr, backlog: i32) -> Result<Self, IoError> {
        let fd = crate::io::net::sockopt::tcp_listener_bound(addr, backlog)?;
        Ok(Self {
            fd,
            peer: Rc::new(Peer {
                from: SockStorage::new(),
                len: 0,
            }),
            slot: None,
        })
    }
    /// Listening descriptor.
    pub fn fd(&self) -> i32 {
        self.fd
    }
    /// Slot identifying the listener's accept.
    pub fn slot(&self) -> Option<SlotId> {
        self.slot
    }
    /// Post an accept, retaining the address until completion.
    ///
    /// # Errors
    /// Returns an error for a busy post or a failed submission.
    pub fn arm(&mut self, rt: &mut Reactor, owner: HandlerId, tag: u8) -> Result<(), IoError> {
        let peer = exclusive(&mut self.peer)?;
        peer.len = size_of::<libc::sockaddr_storage>() as u32;
        let sqe = Sqe::accept(
            self.fd,
            peer.from.as_mut_sockaddr().cast(),
            &mut peer.len,
            libc::SOCK_CLOEXEC as u32,
        );
        self.slot = Some(rt.submit_post(sqe, tag, owner, &self.peer)?);
        Ok(())
    }
    /// Decode a reaped accept.
    pub fn complete(&mut self, res: i32) -> (i32, Option<std::net::SocketAddr>) {
        let Some(peer) = Rc::get_mut(&mut self.peer) else {
            return (-1, None);
        };
        self.slot = None;
        if res < 0 {
            return (-1, None);
        }
        (res, decode_addr(&peer.from, peer.len))
    }
}
pub(super) fn exclusive<T>(post: &mut Rc<T>) -> Result<&mut T, IoError> {
    Rc::get_mut(post).ok_or_else(|| IoError::Ring("post still in flight".into()))
}
#[derive(Debug)]
struct Receive {
    buf: [u8; crate::io::buf::BUF_SIZE],
    iov: libc::iovec,
    hdr: libc::msghdr,
}
/// A receive slot leased exclusively to the reactor during a read.
pub struct TcpRecvPost(Rc<Receive>);
impl TcpRecvPost {
    /// Allocate one receive slot.
    pub fn new() -> Self {
        Self(Rc::new(Receive {
            buf: [0; crate::io::buf::BUF_SIZE],
            iov: libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            },
            hdr: crate::io::sys::empty_header(),
        }))
    }
    /// Post a bounded receive.
    ///
    /// # Errors
    /// Returns an error for a busy post or a failed submission.
    pub fn arm(
        &mut self,
        rt: &mut Reactor,
        fd: i32,
        max: usize,
        owner: HandlerId,
        tag: u8,
    ) -> Result<SlotId, IoError> {
        let data = exclusive(&mut self.0)?;
        data.iov.iov_base = data.buf.as_mut_ptr().cast();
        data.iov.iov_len = max.min(data.buf.len());
        data.hdr = crate::io::sys::empty_header();
        data.hdr.msg_iov = std::ptr::from_mut(&mut data.iov);
        data.hdr.msg_iovlen = 1;
        let sqe = Sqe::recvmsg(fd, &mut data.hdr, 0);
        rt.submit_post(sqe, tag, owner, &self.0)
    }
    /// Read bytes only once the reactor releases its reference.
    pub fn completed(&mut self, res: i32) -> &[u8] {
        let Some(data) = Rc::get_mut(&mut self.0) else {
            return &[];
        };
        data.buf
            .get(..usize::try_from(res).unwrap_or(0).min(data.iov.iov_len))
            .unwrap_or_default()
    }
}
impl Default for TcpRecvPost {
    fn default() -> Self {
        Self::new()
    }
}
/// A stream send retains an exclusive lease until all bytes complete.
#[derive(Debug, Default)]
pub struct TcpSendPost {
    busy: Rc<()>,
}
#[derive(Debug)]
pub(crate) struct StreamWrite {
    fd: i32,
    pub(crate) bytes: Vec<u8>,
    pub(crate) offset: usize,
    pub(crate) cancelled: bool,
    iov: libc::iovec,
    hdr: libc::msghdr,
    _lease: Rc<()>,
}
impl StreamWrite {
    pub(crate) fn sqe(&mut self) -> Sqe {
        let bytes = self
            .bytes
            .get(self.offset..)
            .expect("write offset within frame");
        self.iov.iov_base = bytes.as_ptr().cast_mut().cast();
        self.iov.iov_len = bytes.len();
        self.hdr.msg_iov = std::ptr::from_mut(&mut self.iov);
        self.hdr.msg_iovlen = 1;
        Sqe::sendmsg(
            self.fd,
            std::ptr::from_ref(&self.hdr),
            libc::MSG_NOSIGNAL as u32,
        )
    }
}
impl TcpSendPost {
    /// An idle post, allocating frame storage on demand.
    pub fn new() -> Self {
        Self::default()
    }
    /// Submit the entire frame; short writes continue in the same reactor slot.
    ///
    /// # Errors
    /// Returns an error for a busy post, invalid frame length or submission failure.
    pub fn send(
        &mut self,
        rt: &mut Reactor,
        fd: i32,
        data: &[u8],
        owner: HandlerId,
        tag: u8,
    ) -> Result<SlotId, IoError> {
        exclusive(&mut self.busy)?;
        if data.is_empty() || data.len() > crate::io::uds::MAX_RESPONSE + 4 {
            return Err(IoError::Ring("invalid stream frame length".into()));
        }
        rt.send_stream(
            Box::new(StreamWrite {
                fd,
                bytes: data.to_vec(),
                offset: 0,
                cancelled: false,
                iov: libc::iovec {
                    iov_base: std::ptr::null_mut(),
                    iov_len: 0,
                },
                hdr: crate::io::sys::empty_header(),
                _lease: Rc::clone(&self.busy),
            }),
            tag,
            owner,
        )
    }
}

#[test]
fn large_frame_survives_dropped_post() {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    let Ok(mut rt) = Reactor::new() else {
        eprintln!("skipping: io_uring unavailable");
        return;
    };
    let (tx, mut rx) = std::os::unix::net::UnixStream::pair().expect("pair");
    let data = vec![42; 65539];
    let mut send = TcpSendPost::new();
    let owner = rt.sink_id();
    send.send(&mut rt, tx.as_raw_fd(), &data, owner, 32)
        .expect("large frame");
    assert!(
        send.send(&mut rt, tx.as_raw_fd(), &data, owner, 32)
            .is_err(),
        "cannot reuse a pending send"
    );
    drop(send);
    while rt.live() > 0 {
        rt.run_once().expect("sent");
    }
    drop(tx);
    let mut body = vec![];
    rx.read_to_end(&mut body).expect("read");
    assert_eq!(body, data);
}

opaque_post_debug!(TcpAcceptPost);

opaque_post_debug!(TcpRecvPost);
