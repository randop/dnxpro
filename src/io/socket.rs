//! Listener bind helpers with an explicit IPv6 dual-stack policy.
//!
//! The standard library leaves `IPV6_V6ONLY` at the kernel default, which
//! differs between distributions. The daemon binds `[::]` and `0.0.0.0`
//! explicitly, so the IPv6 sockets must be v6-only or the second bind fails
//! with `EADDRINUSE`. This module owns the small reviewed amount of `unsafe`
//! needed to create, configure and bind the sockets before they are handed to
//! the safe `std` types.

#![allow(unsafe_code)] // Reviewed: fixed-layout sockaddr writes and fd ownership transfer.

use std::io;
use std::mem::{size_of, zeroed};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// Create and bind a UDP socket.
pub(crate) fn bind_udp(
    addr: SocketAddr,
    v6only: bool,
    recv_buffer: usize,
) -> io::Result<UdpSocket> {
    let fd = open(addr, libc::SOCK_DGRAM, v6only)?;
    if recv_buffer > 0 {
        let size = libc::c_int::try_from(recv_buffer).unwrap_or(libc::c_int::MAX);
        set_option(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, size)?;
    }
    let socket = UdpSocket::from(fd);
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// Create, bind and listen on a TCP socket.
pub(crate) fn bind_tcp(
    addr: SocketAddr,
    v6only: bool,
    backlog: libc::c_int,
) -> io::Result<TcpListener> {
    let fd = open(addr, libc::SOCK_STREAM, v6only)?;
    // Ports are reused across restarts while old connections drain.
    set_option(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    // SAFETY: `fd` is a live bound stream socket owned by this function.
    let rc = unsafe { libc::listen(fd.as_raw_fd(), backlog.max(1)) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(TcpListener::from(fd))
}

fn open(addr: SocketAddr, socket_type: libc::c_int, v6only: bool) -> io::Result<OwnedFd> {
    let (domain, storage, length) = sockaddr(addr);
    // SAFETY: `socket` has no pointer arguments; the returned fd is checked
    // before being wrapped in `OwnedFd`.
    let raw = unsafe { libc::socket(domain, socket_type | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a fresh, exclusively owned descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    if domain == libc::AF_INET6 {
        let value = libc::c_int::from(v6only);
        set_option(fd.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, value)?;
    }
    // SAFETY: `storage` is a fully initialised `sockaddr_storage` whose
    // concrete family and length were produced by `sockaddr` above.
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&storage as *const libc::sockaddr_storage).cast::<libc::sockaddr>(),
            length,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn set_option(
    fd: libc::c_int,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // SAFETY: `value` is a live `c_int` of exactly the size passed to the
    // kernel for the integer-valued socket options used here.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&value as *const libc::c_int).cast::<libc::c_void>(),
            libc::socklen_t::try_from(size_of::<libc::c_int>()).unwrap_or(0),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn sockaddr(addr: SocketAddr) -> (libc::c_int, libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: all-zero is a valid initial representation for the POD
    // `sockaddr_storage`; every field used by `bind` is then overwritten.
    let mut storage: libc::sockaddr_storage = unsafe { zeroed() };
    match addr {
        SocketAddr::V4(address) => {
            // SAFETY: the storage is large enough and suitably aligned for
            // `sockaddr_in`; the pointer does not outlive this function.
            let sin = unsafe {
                &mut *(&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>()
            };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = address.port().to_be();
            sin.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(address.ip().octets()),
            };
            (
                libc::AF_INET,
                storage,
                libc::socklen_t::try_from(size_of::<libc::sockaddr_in>()).unwrap_or(0),
            )
        }
        SocketAddr::V6(address) => {
            // SAFETY: the storage is large enough and suitably aligned for
            // `sockaddr_in6`; the pointer does not outlive this function.
            let sin6 = unsafe {
                &mut *(&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
            };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = address.port().to_be();
            sin6.sin6_flowinfo = address.flowinfo();
            sin6.sin6_addr = libc::in6_addr {
                s6_addr: address.ip().octets(),
            };
            sin6.sin6_scope_id = address.scope_id();
            (
                libc::AF_INET6,
                storage,
                libc::socklen_t::try_from(size_of::<libc::sockaddr_in6>()).unwrap_or(0),
            )
        }
    }
}
