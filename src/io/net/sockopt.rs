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
    if let Err(e) = sys::setsockopt(
        fd,
        libc::SOL_SOCKET,
        libc::SO_REUSEADDR,
        core::ptr::from_ref(&1_i32).cast(),
        4,
    ) {
        let _ = sys::close(fd);
        return Err(errno("setsockopt(SO_REUSEADDR)")(e));
    }
    if addr.ip().is_ipv6() {
        if let Err(e) = sys::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            core::ptr::from_ref(&1_i32).cast(),
            4,
        ) {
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
    if let Err(e) = sys::setsockopt(
        fd,
        libc::SOL_SOCKET,
        libc::SO_REUSEADDR,
        core::ptr::from_ref(&1_i32).cast(),
        4,
    ) {
        let _ = sys::close(fd);
        return Err(errno("setsockopt(SO_REUSEADDR)")(e));
    }
    if addr.ip().is_ipv6() {
        if let Err(e) = sys::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            core::ptr::from_ref(&1_i32).cast(),
            4,
        ) {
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
    sys::setsockopt(fd, level, name, core::ptr::from_ref(&1_i32).cast(), 4)
        .map_err(errno("setsockopt(pktinfo)"))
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

pub use crate::io::sys::{decode_addr, encode_addr, storage_len_after_recv, SockStorage};
