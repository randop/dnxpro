//! Ring-driven UDP listener.
//!
//! One thread owns one listening socket and one ring. Receive slots are
//! pre-allocated; each slot holds its own `msghdr`, address buffer and packet
//! buffer, and the `msghdr` is only submitted after its pointers have been
//! fixed to the slot's heap allocation. Sends use `SENDMSG` with a heap
//! allocated descriptor that is reclaimed exactly when its CQE is reaped.
//!
//! A worker that finishes a query sends the response bytes over a channel and
//! writes to an `eventfd`; the eventfd is armed with a ring `POLL_ADD`, so the ring
//! thread sleeps in `io_uring_enter` and wakes as soon as a response exists.
//! This keeps the reactor free of polling and timers.
//!
//! # Safety
//! The module contains reviewed `unsafe` blocks for ring submission, pointer
//! stability of in-flight descriptors, and conversion of `sockaddr_storage`
//! into [`SocketAddr`]. Every buffer or descriptor handed to the kernel is
//! owned by the reactor until the matching completion is reaped, including
//! after cancellation.

#![allow(unsafe_code)]

use std::io;
use std::mem::size_of;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::Arc;

use io_uring::opcode;
use io_uring::types::Fd;
use io_uring::IoUring;
use libc::{c_int, socklen_t};

/// Maximum UDP payload the reactor will read.
const MAX_UDP_BYTES: usize = 65_535;
const CANCEL_RECV: u64 = 1 << 61;
const CANCEL_WAKE: u64 = 1 << 60;
const RECV_TOKEN: u64 = 1 << 63;
const WAKE_TOKEN: u64 = 1 << 62;

/// One response destined for a client.
pub struct Outbound {
    /// Client address.
    pub peer: SocketAddr,
    /// DNS message bytes.
    pub bytes: Vec<u8>,
}

/// Handle used by a worker to return one response to the reactor.
#[derive(Clone)]
pub struct Reply {
    peer: SocketAddr,
    tx: SyncSender<Outbound>,
    wake: Arc<EventFd>,
}

impl Reply {
    /// Queue a response for transmission. Dropping the bytes without calling
    /// this method models a lost datagram, which UDP permits.
    pub fn send(self, bytes: Vec<u8>) {
        if bytes.is_empty() || bytes.len() > MAX_UDP_BYTES {
            return;
        }
        if self
            .tx
            .try_send(Outbound {
                peer: self.peer,
                bytes,
            })
            .is_ok()
        {
            self.wake.notify();
        }
    }
}

/// Interface implemented by the DNS pipeline adapter.
pub trait Dispatcher: Send + Sync + 'static {
    /// Take ownership of one request. Implementations must not block; they
    /// enqueue work on the bounded worker pool and return immediately.
    fn dispatch(&self, request: &[u8], peer: SocketAddr, reply: Reply);
}

/// Wake handle for orderly shutdown.
#[derive(Clone)]
pub struct Waker {
    event: Arc<EventFd>,
    stopped: Arc<std::sync::atomic::AtomicBool>,
}

impl Waker {
    /// Ask the reactor loop to return.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.event.notify();
    }
}

struct EventFd {
    fd: OwnedFd,
    writes: AtomicU64,
}

impl EventFd {
    fn new() -> io::Result<Self> {
        // SAFETY: `eventfd` has no pointer arguments. The returned fd is
        // checked before being wrapped in `OwnedFd`.
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a fresh descriptor owned by this call.
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            writes: AtomicU64::new(0),
        })
    }

    fn notify(&self) {
        let value = 1u64.to_ne_bytes();
        // SAFETY: writing eight bytes to an eventfd is always valid; the
        // pointer refers to a live stack buffer for the duration of the call.
        let rc = unsafe { libc::write(self.fd.as_raw_fd(), value.as_ptr().cast(), 8) };
        if rc == 8 {
            self.writes.fetch_add(1, Ordering::Relaxed);
        }
    }
}

struct ReceiveSlot {
    msg: libc::msghdr,
    name: libc::sockaddr_storage,
    iov: libc::iovec,
    buffer: Vec<u8>,
}

// The slot is owned by one reactor thread. Raw pointers inside `msghdr` only
// refer to this same allocation, so moving the owning box between threads is
// sound; the box is never aliased outside the reactor.
unsafe impl Send for ReceiveSlot {}

impl ReceiveSlot {
    fn new(size: usize) -> Box<Self> {
        let mut slot = Box::new(Self {
            // SAFETY: all-zero is a valid initial representation for `msghdr`
            // and `sockaddr_storage`; every pointer is set below before use.
            msg: unsafe { core::mem::zeroed() },
            // SAFETY: as above; the kernel overwrites the address on receive.
            name: unsafe { core::mem::zeroed() },
            iov: libc::iovec {
                iov_base: core::ptr::null_mut(),
                iov_len: 0,
            },
            buffer: vec![0u8; size.clamp(512, MAX_UDP_BYTES)],
        });
        let this = &mut *slot;
        this.iov.iov_base = this.buffer.as_mut_ptr().cast();
        this.iov.iov_len = this.buffer.len();
        this.msg.msg_name = core::ptr::addr_of_mut!(this.name).cast();
        this.msg.msg_namelen = size_of::<libc::sockaddr_storage>() as socklen_t;
        this.msg.msg_iov = core::ptr::addr_of_mut!(this.iov);
        this.msg.msg_iovlen = 1;
        slot
    }

    fn reset(&mut self) {
        self.msg.msg_namelen = size_of::<libc::sockaddr_storage>() as socklen_t;
        self.msg.msg_iovlen = 1;
        self.msg.msg_flags = 0;
        self.msg.msg_controllen = 0;
        self.msg.msg_control = core::ptr::null_mut();
    }
}

struct SendSlot {
    msg: libc::msghdr,
    name: libc::sockaddr_storage,
    iov: libc::iovec,
    // Owns the payload the kernel reads; the descriptor is only reclaimed on
    // the matching completion.
    _bytes: Vec<u8>,
}

impl SendSlot {
    fn new(bytes: Vec<u8>, peer: SocketAddr) -> Box<Self> {
        let mut slot = Box::new(Self {
            // SAFETY: zeroed `msghdr` and `sockaddr_storage` are valid; all
            // active fields are populated immediately below.
            msg: unsafe { core::mem::zeroed() },
            // SAFETY: as above.
            name: unsafe { core::mem::zeroed() },
            iov: libc::iovec {
                iov_base: core::ptr::null_mut(),
                iov_len: 0,
            },
            _bytes: bytes,
        });
        let this = &mut *slot;
        fill_sockaddr(&mut this.name, peer);
        this.iov.iov_base = this._bytes.as_ptr().cast_mut().cast();
        this.iov.iov_len = this._bytes.len();
        this.msg.msg_name = core::ptr::addr_of_mut!(this.name).cast();
        this.msg.msg_namelen = sockaddr_len(peer) as socklen_t;
        this.msg.msg_iov = core::ptr::addr_of_mut!(this.iov);
        this.msg.msg_iovlen = 1;
        slot
    }
}

/// A single-socket, single-threaded UDP reactor.
pub struct UdpReactor {
    ring: IoUring,
    socket: std::net::UdpSocket,
    #[expect(
        clippy::vec_box,
        reason = "heap boxes keep each slot allocation stable while its msghdr points into it"
    )]
    slots: Vec<Box<ReceiveSlot>>,
    outbound_tx: SyncSender<Outbound>,
    outbound_rx: Receiver<Outbound>,
    wake: Arc<EventFd>,

    stopped: Arc<std::sync::atomic::AtomicBool>,
    dispatcher: Arc<dyn Dispatcher>,
    pending_receives: usize,
    pending_sends: usize,
    wake_armed: bool,
    send_errors: u64,
    receive_errors: u64,
}

impl Drop for UdpReactor {
    fn drop(&mut self) {
        // A panic or a broken ring may prevent reaping the target CQEs.
        // The kernel still owns these buffers; retain them until process exit.
        if self.pending_receives != 0 {
            std::mem::forget(std::mem::take(&mut self.slots));
        }
    }
}

impl UdpReactor {
    /// Create a reactor for `socket` with `slots` outstanding receives.
    ///
    /// # Errors
    /// Returns the ring creation or eventfd error.
    pub fn new(
        socket: std::net::UdpSocket,
        slots: usize,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> io::Result<(Self, Waker)> {
        let slots = slots.clamp(1, 64);
        let ring = IoUring::new(128)?;
        let wake = Arc::new(EventFd::new()?);
        let (outbound_tx, outbound_rx) = mpsc::sync_channel(64);
        let stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        Ok((
            Self {
                ring,
                socket,
                slots: (0..slots).map(|_| ReceiveSlot::new(2048)).collect(),
                outbound_tx,
                outbound_rx,
                wake: wake.clone(),

                stopped: stopped.clone(),
                dispatcher,
                pending_receives: 0,
                pending_sends: 0,
                wake_armed: false,
                send_errors: 0,
                receive_errors: 0,
            },
            Waker {
                event: wake,
                stopped,
            },
        ))
    }

    /// Run until [`Waker::stop`] is called.
    ///
    /// # Errors
    /// Returns a fatal ring submission error.
    pub fn run(mut self) -> io::Result<()> {
        let result = self.run_loop();
        self.stopped.store(true, Ordering::SeqCst);
        self.shutdown()?;
        result
    }
    fn wait(&self) -> io::Result<()> {
        loop {
            match self.ring.submit_and_wait(1) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                result => return result.map(|_| ()),
            }
        }
    }
    fn run_loop(&mut self) -> io::Result<()> {
        self.arm_receives()?;
        self.arm_wake()?;
        while !self.stopped.load(Ordering::SeqCst) {
            self.drain_outbound()?;
            self.wait()?;
            self.reap()?;
        }
        Ok(())
    }

    fn arm_receives(&mut self) -> io::Result<()> {
        let fd = Fd(self.socket.as_raw_fd());
        for index in 0..self.slots.len() {
            let slot = &mut self.slots[index];
            slot.reset();
            let entry = opcode::RecvMsg::new(fd, core::ptr::addr_of_mut!(slot.msg))
                .build()
                .user_data(RECV_TOKEN | index as u64);
            self.push(entry)?;
            self.pending_receives += 1;
        }
        Ok(())
    }

    fn arm_wake(&mut self) -> io::Result<()> {
        if self.wake_armed {
            return Ok(());
        }
        let entry = opcode::PollAdd::new(Fd(self.wake.fd.as_raw_fd()), libc::POLLIN as u32)
            .build()
            .user_data(WAKE_TOKEN);
        self.push(entry)?;
        self.wake_armed = true;
        Ok(())
    }

    fn push(&mut self, entry: io_uring::squeue::Entry) -> io::Result<()> {
        loop {
            // SAFETY: the entry refers only to memory owned by `self` that
            // remains alive until its completion is reaped.
            let pushed = {
                let mut queue = self.ring.submission();
                unsafe { queue.push(&entry) }
            };
            match pushed {
                Ok(()) => return Ok(()),
                Err(_) => match self.ring.submit() {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    other => {
                        other?;
                    }
                },
            }
        }
    }

    fn drain_outbound(&mut self) -> io::Result<()> {
        for _ in 0..16 {
            if self.pending_sends >= 64 {
                break;
            }
            let Ok(outbound) = self.outbound_rx.try_recv() else {
                break;
            };
            if outbound.bytes.is_empty() {
                continue;
            }
            let slot = SendSlot::new(outbound.bytes, outbound.peer);
            let pointer = Box::into_raw(slot);
            // SAFETY: `pointer` is a live heap allocation; the kernel copies
            // its `msghdr` fields and reads the payload until completion, and
            // the allocation is reclaimed exactly once in `finish_send`.
            let entry = opcode::SendMsg::new(Fd(self.socket.as_raw_fd()), unsafe {
                core::ptr::addr_of!((*pointer).msg)
            })
            .build()
            .user_data(pointer as u64);
            if let Err(e) = self.push(entry) {
                // SAFETY: push failed before insertion, leaving sole ownership here.
                unsafe { drop(Box::from_raw(pointer)) };
                return Err(e);
            }
            self.pending_sends += 1;
        }
        Ok(())
    }

    fn reap(&mut self) -> io::Result<()> {
        let count = self.ring.completion().len();
        for _ in 0..count {
            let Some(cqe) = self.ring.completion().next() else {
                break;
            };
            let token = cqe.user_data();
            let result = cqe.result();
            if token == CANCEL_RECV || token == CANCEL_WAKE {
                if result < 0 && !matches!(-result, libc::ENOENT | libc::EALREADY) {
                    return Err(io::Error::from_raw_os_error(-result));
                }
                continue;
            }
            if token & RECV_TOKEN != 0 {
                let index = usize::try_from(token & !RECV_TOKEN).unwrap_or(usize::MAX);
                self.pending_receives = self.pending_receives.saturating_sub(1);
                if let Some(slot) = self.slots.get_mut(index) {
                    if result > 0
                        && slot.msg.msg_flags & libc::MSG_TRUNC == 0
                        && !self.stopped.load(Ordering::SeqCst)
                    {
                        let length = usize::try_from(result).unwrap_or(0).min(slot.buffer.len());
                        if let Some(peer) = peer_from_sockaddr(&slot.name, slot.msg.msg_namelen) {
                            self.dispatcher.dispatch(
                                &slot.buffer[..length],
                                peer,
                                Reply {
                                    peer,
                                    tx: self.outbound_tx.clone(),
                                    wake: self.wake.clone(),
                                },
                            );
                        }
                    } else if result < 0 {
                        self.receive_errors = self.receive_errors.saturating_add(1);
                        let errno = -result;
                        // A closed or fatal socket must terminate the loop;
                        // transient errors are retried by re-arming.
                        if matches!(errno, libc::EBADF | libc::ENOTSOCK | libc::EFAULT) {
                            self.stopped.store(true, Ordering::SeqCst);
                        }
                    }
                    if !self.stopped.load(Ordering::SeqCst) {
                        slot.reset();
                        let entry = opcode::RecvMsg::new(
                            Fd(self.socket.as_raw_fd()),
                            core::ptr::addr_of_mut!(slot.msg),
                        )
                        .build()
                        .user_data(RECV_TOKEN | index as u64);
                        self.push(entry)?;
                        self.pending_receives += 1;
                    }
                }
            } else if token == WAKE_TOKEN {
                self.wake_armed = false;
                if !self.stopped.load(Ordering::SeqCst) {
                    if result < 0 {
                        return Err(io::Error::from_raw_os_error(-result));
                    }
                    if result & i32::from(libc::POLLIN) == 0 {
                        return Err(io::Error::other("unexpected wake readiness"));
                    }
                    let mut counter = [0u8; 8];
                    // SAFETY: counter is writable for eight bytes; this synchronous read retains no pointer.
                    let n = unsafe {
                        libc::read(self.wake.fd.as_raw_fd(), counter.as_mut_ptr().cast(), 8)
                    };
                    if n < 0 {
                        let e = io::Error::last_os_error();
                        if !matches!(
                            e.kind(),
                            io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                        ) {
                            return Err(e);
                        }
                    }
                    self.arm_wake()?;
                }
            } else {
                // SAFETY: send completions carry the exact pointer created by
                // `Box::into_raw` in `drain_outbound`; each is reclaimed once.
                let slot = unsafe { Box::from_raw(token as *mut SendSlot) };
                drop(slot);
                self.pending_sends = self.pending_sends.saturating_sub(1);
                if result < 0 {
                    self.send_errors = self.send_errors.saturating_add(1);
                }
            }
        }
        Ok(())
    }

    fn shutdown(&mut self) -> io::Result<()> {
        for i in 0..self.slots.len() {
            self.push(
                opcode::AsyncCancel::new(RECV_TOKEN | i as u64)
                    .build()
                    .user_data(CANCEL_RECV),
            )?;
        }
        if self.wake_armed {
            self.push(
                opcode::AsyncCancel::new(WAKE_TOKEN)
                    .build()
                    .user_data(CANCEL_WAKE),
            )?;
        }
        while self.pending_receives != 0 || self.pending_sends != 0 || self.wake_armed {
            self.wait()?;
            self.reap()?;
        }
        Ok(())
    }
}

impl UdpReactor {
    /// Counters for diagnostics.
    #[must_use]
    pub fn counters(&self) -> (u64, u64) {
        (self.send_errors, self.receive_errors)
    }
}

fn sockaddr_len(peer: SocketAddr) -> usize {
    match peer {
        SocketAddr::V4(_) => size_of::<libc::sockaddr_in>(),
        SocketAddr::V6(_) => size_of::<libc::sockaddr_in6>(),
    }
}

fn fill_sockaddr(storage: &mut libc::sockaddr_storage, peer: SocketAddr) {
    match peer {
        SocketAddr::V4(addr) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: addr.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from(*addr.ip()).to_be(),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: writing a `sockaddr_in` into zeroed storage; the storage
            // is larger than the value and is not read as another family.
            unsafe {
                core::ptr::write(storage as *mut _ as *mut libc::sockaddr_in, sin);
            }
        }
        SocketAddr::V6(addr) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: addr.port().to_be(),
                sin6_flowinfo: addr.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: addr.ip().octets(),
                },
                sin6_scope_id: addr.scope_id(),
            };
            // SAFETY: as above, with matching family and size.
            unsafe {
                core::ptr::write(storage as *mut _ as *mut libc::sockaddr_in6, sin6);
            }
        }
    }
}

fn peer_from_sockaddr(storage: &libc::sockaddr_storage, len: socklen_t) -> Option<SocketAddr> {
    if len == 0 {
        return None;
    }
    match c_int::from(storage.ss_family) {
        libc::AF_INET => {
            if usize::try_from(len).ok()? < size_of::<libc::sockaddr_in>() {
                return None;
            }
            // SAFETY: family and length confirm the variant; the storage is
            // suitably aligned and fully initialised by the kernel.
            let addr = unsafe { &*(core::ptr::from_ref(storage).cast::<libc::sockaddr_in>()) };
            Some(SocketAddr::new(
                Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr)).into(),
                u16::from_be(addr.sin_port),
            ))
        }
        libc::AF_INET6 => {
            if usize::try_from(len).ok()? < size_of::<libc::sockaddr_in6>() {
                return None;
            }
            // SAFETY: as above.
            let addr = unsafe { &*(core::ptr::from_ref(storage).cast::<libc::sockaddr_in6>()) };
            Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                Ipv6Addr::from(addr.sin6_addr.s6_addr),
                u16::from_be(addr.sin6_port),
                addr.sin6_flowinfo,
                addr.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

/// Bind a UDP listening socket with the supplied receive buffer.
///
/// # Errors
/// Returns the socket, bind or option error.
pub fn bind(addr: SocketAddr, recv_buffer: usize) -> io::Result<std::net::UdpSocket> {
    super::socket::bind_udp(addr, true, recv_buffer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::time::Duration;

    struct Echo {
        tx: Mutex<SyncSender<(SocketAddr, Vec<u8>)>>,
    }

    use std::sync::Mutex;

    impl Dispatcher for Echo {
        fn dispatch(&self, request: &[u8], peer: SocketAddr, reply: Reply) {
            let _ = self
                .tx
                .lock()
                .expect("mutex")
                .send((peer, request.to_vec()));
            let mut echoed = request.to_vec();
            echoed.reverse();
            reply.send(echoed);
        }
    }

    #[test]
    fn udp_roundtrip_through_ring() {
        let (tx, rx) = mpsc::sync_channel(64);
        let dispatcher = Arc::new(Echo { tx: Mutex::new(tx) });
        let server = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let address = server.local_addr().expect("addr");
        let (reactor, waker) = UdpReactor::new(server, 2, dispatcher).expect("reactor");
        let handle = std::thread::spawn(move || reactor.run());
        let client = std::net::UdpSocket::bind("127.0.0.1:0").expect("client");
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        client
            .send_to(&[1; 3000], address)
            .expect("oversize packet");
        client.send_to(b"hello", address).expect("send");
        let mut buffer = [0u8; 64];
        let (length, _) = client.recv_from(&mut buffer).expect("recv");
        assert_eq!(&buffer[..length], b"olleh");
        let (peer, payload) = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("dispatch record");
        assert_eq!(payload, b"hello");
        assert_eq!(peer, client.local_addr().expect("client addr"));
        waker.stop();
        handle.join().expect("join").expect("reactor");
        assert!(rx.try_recv().is_err(), "truncated datagram dispatched");
    }

    #[test]
    fn sockaddr_roundtrip_v4_and_v6() {
        for peer in [
            "192.0.2.1:5353".parse::<SocketAddr>().expect("v4"),
            "[fe80::1%7]:53".parse::<SocketAddr>().expect("scoped"),
            "[2001:db8::1]:53".parse::<SocketAddr>().expect("v6"),
        ] {
            // SAFETY: zeroed storage is valid and immediately filled.
            let mut storage: libc::sockaddr_storage = unsafe { core::mem::zeroed() };
            fill_sockaddr(&mut storage, peer);
            let parsed =
                peer_from_sockaddr(&storage, sockaddr_len(peer) as socklen_t).expect("parse");
            assert_eq!(parsed, peer);
        }
    }

    #[test]
    fn reply_rejects_oversized_datagrams() {
        let (tx, rx) = mpsc::sync_channel(64);
        let wake = Arc::new(EventFd::new().expect("eventfd"));
        let reply = Reply {
            peer: "127.0.0.1:9".parse().expect("peer"),
            tx,
            wake,
        };
        reply.clone().send(Vec::new());
        reply.send(vec![0u8; MAX_UDP_BYTES + 1]);
        assert!(matches!(
            rx.recv_timeout(Duration::from_millis(50)),
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected)
        ));
    }
}
