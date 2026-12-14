//! UDP sockets on the reactor (plan section 7.4, file `net/udp.rs`).
//!
//! Each listening socket keeps `recv_slots` outstanding `RECVMSG` ops
//! (default 8, plan section 3.2 Tier A consequence: no multishot). Every
//! slot is a boxed, never-moving record that owns its packet buffer,
//! iovec, sockaddr storage and control buffer; the msghdr is rebuilt at
//! each post so its pointers always reference live slot memory (AGENTS.md
//! rule 3: the buffer belongs to the kernel until the CQE is reaped).

use crate::io::net::sockopt::{decode_addr, encode_addr, SockStorage};
use crate::io::op::Sqe;
use crate::io::reactor::{HandlerId, Reactor, SlotId};
use crate::io::IoError;
use std::net::SocketAddr;

/// Default outstanding RECVMSG posts per UDP listener (plan section 7.4).
pub const DEFAULT_RECV_SLOTS: usize = 8;
/// Control buffer for cmsgs (IP_PKTINFO / IPV6_PKTINFO).
pub const CTRL_LEN: usize = 128;

/// One outstanding receive post.
#[derive(Debug)]
struct RecvPost {
    armed: bool,
    pkt: Box<[u8; crate::io::buf::BUF_SIZE]>,
    from: Box<SockStorage>,
    from_len: u32,
    /// Control buffer for cmsgs (IP_PKTINFO / IPV6_PKTINFO).
    #[expect(dead_code, reason = "reserved for cmsg payload on v1")]
    ctrl: Box<[u8; CTRL_LEN]>,
    iov: Box<libc::iovec>,
    hdr: Box<libc::msghdr>,
    reactor_slot: SlotId,
}

/// A bound UDP socket with posted receives.
#[derive(Debug)]
pub struct UdpSocket {
    fd: i32,
    posts: Vec<RecvPost>,
}

/// Result of a completed receive.
#[derive(Debug)]
pub struct Received {
    /// The received bytes (borrowed into the slot; copy before re-arming).
    pub bytes: Vec<u8>,
    /// The sender.
    pub from: Option<SocketAddr>,
}

impl UdpSocket {
    /// Binds and prepares `posts` receive slots.
    ///
    /// # Errors
    /// Returns the failing setup syscall.
    pub fn bind(addr: SocketAddr, posts: usize) -> Result<Self, IoError> {
        let fd = crate::io::net::sockopt::udp_socket_bound(addr)?;
        let posts = posts.clamp(1, 16);
        let mut out = Vec::with_capacity(posts);
        for _ in 0..posts {
            out.push(RecvPost {
                armed: false,
                pkt: Box::new([0u8; crate::io::buf::BUF_SIZE]),
                from: Box::new(SockStorage::new()),
                from_len: core::mem::size_of::<libc::sockaddr_storage>() as u32,
                ctrl: Box::new([0u8; CTRL_LEN]),
                iov: Box::new(libc::iovec {
                    iov_base: core::ptr::null_mut(),
                    iov_len: 0,
                }),
                hdr: Box::new(unsafe { core::mem::zeroed() }),
                reactor_slot: 0,
            });
        }
        Ok(UdpSocket { fd, posts: out })
    }

    /// The raw fd.
    #[must_use]
    pub fn fd(&self) -> i32 {
        self.fd
    }

    /// Number of configured receive posts.
    #[must_use]
    pub fn posts(&self) -> usize {
        self.posts.len()
    }

    /// Arms all receive posts.
    ///
    /// # Errors
    /// Returns submit errors.
    pub fn arm(&mut self, rt: &mut Reactor, owner: HandlerId, tag: u8) -> Result<(), IoError> {
        for idx in 0..self.posts.len() {
            self.post(rt, idx, owner, tag)?;
        }
        Ok(())
    }

    /// (Re-)arms the post at `idx`.
    ///
    /// # Errors
    /// Returns the submit error.
    fn post(
        &mut self,
        rt: &mut Reactor,
        idx: usize,
        owner: HandlerId,
        tag: u8,
    ) -> Result<(), IoError> {
        let post = &mut self.posts[idx];
        if post.armed {
            return Ok(());
        }
        post.from_len = core::mem::size_of::<libc::sockaddr_storage>() as u32;
        let msg = libc_msghdr_recv(post);
        let sqe = Sqe::recvmsg(self.fd, msg, 0);
        let slot = rt.submit(sqe, tag, owner)?;
        post.reactor_slot = slot;
        post.armed = true;
        Ok(())
    }

    /// Handles a completed receive for `slot` and returns the data; the
    /// post stays disarmed until [`UdpSocket::rearm`] is called.
    pub fn complete_recv(&mut self, slot: SlotId, res: i32) -> Option<Received> {
        let idx = self
            .posts
            .iter()
            .position(|p| p.reactor_slot == slot && p.armed)?;
        let post = &mut self.posts[idx];
        post.armed = false;
        if res <= 0 {
            return Some(Received {
                bytes: Vec::new(),
                from: None,
            });
        }
        let len = res.min(post.pkt.len() as i32) as usize;
        let from = decode_addr(&post.from, post.from_len);
        Some(Received {
            bytes: post.pkt[..len].to_vec(),
            from,
        })
    }

    /// Index of the completed post for a slot, for re-arming.
    #[must_use]
    pub fn post_index_of(&self, slot: SlotId) -> Option<usize> {
        self.posts.iter().position(|p| p.reactor_slot == slot)
    }

    /// Re-arms the post at `idx`.
    ///
    /// # Errors
    /// Returns the submit error.
    pub fn rearm(
        &mut self,
        rt: &mut Reactor,
        idx: usize,
        owner: HandlerId,
        tag: u8,
    ) -> Result<(), IoError> {
        self.post(rt, idx, owner, tag)
    }

    /// Sends `data` to `to` through the ring; the send slot must stay
    /// valid until its CQE. The caller holds the [`UdpSendPost`] for the
    /// completion.
    ///
    /// # Errors
    /// Returns the submit error.
    pub fn send_to(
        &mut self,
        rt: &mut Reactor,
        send: &mut UdpSendPost,
        data: &[u8],
        to: SocketAddr,
        owner: HandlerId,
        tag: u8,
    ) -> Result<SlotId, IoError> {
        if data.len() > send.buf.len() {
            return Err(IoError::Ring("udp send payload over slot size".into()));
        }
        send.buf[..data.len()].copy_from_slice(data);
        let len = encode_addr(to, &mut send.to);
        let msg = libc_msghdr_send(send, len as usize, data.len());
        let sqe = Sqe::sendmsg(self.fd, msg, 0);
        rt.submit(sqe, tag, owner)
    }
}

/// One send post: boxed buffer, destination, iovec and msghdr (stable
/// addresses; the msghdr must live until `io_uring_enter` processes it).
#[derive(Debug)]
pub struct UdpSendPost {
    buf: Box<[u8; crate::io::buf::BUF_SIZE]>,
    to: Box<SockStorage>,
    iov: Box<libc::iovec>,
    hdr: Box<libc::msghdr>,
}

impl UdpSendPost {
    /// A fresh send post.
    #[must_use]
    pub fn new() -> Self {
        UdpSendPost {
            buf: Box::new([0u8; crate::io::buf::BUF_SIZE]),
            to: Box::new(SockStorage::new()),
            iov: Box::new(libc::iovec {
                iov_base: core::ptr::null_mut(),
                iov_len: 0,
            }),
            hdr: Box::new(unsafe { core::mem::zeroed() }),
        }
    }

    /// Buffer capacity.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }
}

impl Default for UdpSendPost {
    fn default() -> Self {
        Self::new()
    }
}

/// Builds the msghdr for a receive post (in the post's own boxed header).
fn libc_msghdr_recv(post: &mut RecvPost) -> &mut libc::msghdr {
    // SAFETY: all fields are zeroed and pointers reference the boxed
    // elements of this post, which is fixed in memory (boxed) and not
    // reused until the CQE is reaped. The msghdr itself is boxed because
    // the kernel reads it at `io_uring_enter` time, after `post`
    // returned.
    let msg = &mut *post.hdr;
    *msg = unsafe { core::mem::zeroed() };
    msg.msg_name = post.from.as_mut_sockaddr().cast();
    msg.msg_namelen = post.from_len;
    post.iov.iov_base = post.pkt.as_mut_ptr().cast();
    post.iov.iov_len = post.pkt.len();
    msg.msg_iov = &mut *post.iov;
    msg.msg_iovlen = 1;
    // No control buffer: this 5.10-class kernel rejects RECVMSG with
    // cmsg space (verified empirically), so IP_PKTINFO reply-source
    // selection is unavailable on Tier A; the listener's bound address
    // is used instead (documented deviation in docs/io-uring.md).
    msg
}

/// Builds the msghdr for a send post (in the post's boxed header).
fn libc_msghdr_send(send: &mut UdpSendPost, to_len: usize, data_len: usize) -> &mut libc::msghdr {
    // SAFETY: same as libc_msghdr_recv; the send post is boxed and stable
    // until its CQE is reaped. The iovec covers only the written prefix.
    let msg = &mut *send.hdr;
    *msg = unsafe { core::mem::zeroed() };
    msg.msg_name = send.to.as_mut_sockaddr().cast();
    msg.msg_namelen = to_len as u32;
    send.iov.iov_base = send.buf.as_mut_ptr().cast();
    send.iov.iov_len = data_len;
    msg.msg_iov = &mut *send.iov;
    msg.msg_iovlen = 1;
    msg
}
