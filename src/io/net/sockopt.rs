//! Socket setup at startup (plan section 3.3, file `net/sockopt.rs`).
//!
//! Sockets are created blocking and registered with the reactor as posted
//! ring ops (the Tier A model, plan section 7.4): the kernel punts a would-
//! block `RECVMSG`/`ACCEPT`/`SENDMSG` to io-wq and the completion arrives
//! when data does. No `O_NONBLOCK` is set at runtime; the nonblocking forms
//! appear only in capability probes.
//!
//! All syscalls in this file are setup-time (plan section 3.3) and are
//! allowed outside the ring.

use crate::io::sys;
use crate::io::IoError;
use std::net::{IpAddr, SocketAddr};

/// A UDP socket bound to `addr` (blocking fd, ring-managed afterwards).
///
/// # Errors
/// Returns the failing syscall.
pub fn udp_socket_bound(addr: SocketAddr) -> Result<i32, IoError> {
    let domain = domain_of(addr.ip());
    let fd =
        sys::socket(domain, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0).map_err(errno("socket"))?;
    if let Err(e) = sys::setsockopt(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, int_ptr(1), 4) {
        let _ = sys::close(fd);
        return Err(errno("setsockopt(SO_REUSEADDR)")(e));
    }
    let mut storage = SockStorage::new();
    let len = encode_addr(addr, &mut storage);
    if let Err(e) = sys::bind(fd, storage.as_sockaddr(), len) {
        let _ = sys::close(fd);
        return Err(errno("bind")(e));
    }
    Ok(fd)
}

/// An unbound UDP socket for upstream queries (blocking fd).
///
/// # Errors
/// Returns the failing syscall.
pub fn udp_socket(domain_family: IpAddr) -> Result<i32, IoError> {
    sys::socket(
        domain_of(domain_family),
        libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
        0,
    )
    .map_err(errno("socket"))
}

/// A listening TCP socket bound to `addr` (blocking fd).
///
/// # Errors
/// Returns the failing syscall.
pub fn tcp_listener_bound(addr: SocketAddr, backlog: i32) -> Result<i32, IoError> {
    let domain = domain_of(addr.ip());
    let fd =
        sys::socket(domain, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0).map_err(errno("socket"))?;
    if let Err(e) = sys::setsockopt(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, int_ptr(1), 4) {
        let _ = sys::close(fd);
        return Err(errno("setsockopt(SO_REUSEADDR)")(e));
    }
    if addr.ip().is_ipv6() {
        if let Err(e) = sys::setsockopt(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, int_ptr(1), 4) {
            let _ = sys::close(fd);
            return Err(errno("setsockopt(IPV6_V6ONLY)")(e));
        }
    }
    let mut storage = SockStorage::new();
    let len = encode_addr(addr, &mut storage);
    if let Err(e) = sys::bind(fd, storage.as_sockaddr(), len) {
        let _ = sys::close(fd);
        return Err(errno("bind")(e));
    }
    if let Err(e) = sys::listen(fd, backlog) {
        let _ = sys::close(fd);
        return Err(errno("listen")(e));
    }
    Ok(fd)
}

/// A TCP client socket for upstream retries (blocking fd).
///
/// # Errors
/// Returns the failing syscall.
pub fn tcp_socket(domain_family: IpAddr) -> Result<i32, IoError> {
    sys::socket(
        domain_of(domain_family),
        libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
        0,
    )
    .map_err(errno("socket"))
}

/// Enables `IP_PKTINFO`/`IPV6_RECVPKTINFO` on a UDP socket for source-aware
/// replies (plan section 8.2).
///
/// # Errors
/// Returns the failing syscall.
pub fn enable_pktinfo(fd: i32, v6: bool) -> Result<(), IoError> {
    let (level, name) = if v6 {
        (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
    } else {
        (libc::IPPROTO_IP, libc::IP_PKTINFO)
    };
    sys::setsockopt(fd, level, name, int_ptr(1), 4).map_err(errno("setsockopt(pktinfo)"))
}

fn domain_of(ip: IpAddr) -> i32 {
    match ip {
        IpAddr::V4(_) => libc::AF_INET,
        IpAddr::V6(_) => libc::AF_INET6,
    }
}

fn errno(name: &'static str) -> impl Fn(i32) -> IoError {
    move |code| IoError::Syscall(name, code)
}

/// sockaddr storage with encoding helpers.
#[derive(Debug)]
pub struct SockStorage(libc::sockaddr_storage);

impl SockStorage {
    /// A zeroed storage.
    #[must_use]
    pub fn new() -> Self {
        SockStorage(unsafe { core::mem::zeroed() })
    }

    /// The sockaddr pointer for syscalls.
    #[must_use]
    pub fn as_sockaddr(&self) -> *const libc::sockaddr {
        &self.0 as *const libc::sockaddr_storage as *const libc::sockaddr
    }

    /// Mutable sockaddr pointer for recvmsg destinations.
    #[must_use]
    pub fn as_mut_sockaddr(&mut self) -> *mut libc::sockaddr {
        &mut self.0 as *mut libc::sockaddr_storage as *mut libc::sockaddr
    }
}

impl Default for SockStorage {
    fn default() -> Self {
        Self::new()
    }
}

/// Encodes `addr` into the storage; returns the sockaddr length.
#[must_use]
pub fn encode_addr(addr: SocketAddr, out: &mut SockStorage) -> u32 {
    match addr {
        SocketAddr::V4(v4) => {
            let sin = unsafe {
                // SAFETY: sockaddr_storage is guaranteed at least as large
                // and aligned as sockaddr_in.
                &mut *(&mut out.0 as *mut libc::sockaddr_storage as *mut libc::sockaddr_in)
            };
            sin.sin_family = libc::AF_INET as u16;
            sin.sin_port = v4.port().to_be();
            sin.sin_addr.s_addr = u32::from(*v4.ip()).to_be();
            core::mem::size_of::<libc::sockaddr_in>() as u32
        }
        SocketAddr::V6(v6) => {
            let sin6 = unsafe {
                // SAFETY: sockaddr_storage is guaranteed at least as large
                // and aligned as sockaddr_in6.
                &mut *(&mut out.0 as *mut libc::sockaddr_storage as *mut libc::sockaddr_in6)
            };
            sin6.sin6_family = libc::AF_INET6 as u16;
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_flowinfo = v6.flowinfo();
            sin6.sin6_addr.s6_addr = v6.ip().octets();
            sin6.sin6_scope_id = v6.scope_id();
            core::mem::size_of::<libc::sockaddr_in6>() as u32
        }
    }
}

/// Decodes a filled sockaddr into a `SocketAddr`; unknown families return
/// `None`.
#[must_use]
pub fn decode_addr(storage: &SockStorage, len: u32) -> Option<SocketAddr> {
    let family = unsafe {
        // SAFETY: the family field is the first u16 of every sockaddr
        // variant; a plain read within the storage bounds.
        core::ptr::read(storage.as_sockaddr() as *const u16)
    };
    if family == libc::AF_INET as u16 && len >= core::mem::size_of::<libc::sockaddr_in>() as u32 {
        let sin = unsafe {
            // SAFETY: the storage holds a valid sockaddr_in of the given
            // family; cast for a read-only view.
            &*(storage.as_sockaddr() as *const libc::sockaddr_in)
        };
        let ip = u32::from_be(sin.sin_addr.s_addr);
        return Some(SocketAddr::new(
            std::net::Ipv4Addr::from(ip).into(),
            u16::from_be(sin.sin_port),
        ));
    }
    if family == libc::AF_INET6 as u16 && len >= core::mem::size_of::<libc::sockaddr_in6>() as u32 {
        let sin6 = unsafe {
            // SAFETY: the storage holds a valid sockaddr_in6 of the given
            // family; cast for a read-only view.
            &*(storage.as_sockaddr() as *const libc::sockaddr_in6)
        };
        let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
        return Some(SocketAddr::new(ip.into(), u16::from_be(sin6.sin6_port)));
    }
    None
}

/// The address length to report after a recvmsg filled a storage.
#[must_use]
pub fn storage_len_after_recv(storage: &SockStorage) -> u32 {
    let family = unsafe {
        // SAFETY: same family read as decode_addr.
        core::ptr::read(storage.as_sockaddr() as *const u16)
    };
    if family == libc::AF_INET as u16 {
        core::mem::size_of::<libc::sockaddr_in>() as u32
    } else if family == libc::AF_INET6 as u16 {
        core::mem::size_of::<libc::sockaddr_in6>() as u32
    } else {
        0
    }
}

/// One `c_int` as an option value pointer.
fn int_ptr(value: i32) -> *const core::ffi::c_void {
    let held: Box<i32> = Box::new(value);
    Box::leak(held) as *const i32 as *const core::ffi::c_void
}
