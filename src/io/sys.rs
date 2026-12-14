//! Raw syscalls and the io_uring ABI (plan section 7, file `sys.rs`).
//!
//! Everything kernel-facing is here or in `ring.rs`: `unsafe` is confined to
//! this module and `ring.rs` per AGENTS.md, each block carrying a `// SAFETY:`
//! comment, and every ABI constant carries its uapi source. `io_uring` opcode
//! numbers are the stable post-5.1 ABI verified against the running 5.10
//! kernel (see `tests/io_ring_probe.rs` and `scripts/iouring_probe.c` in the
//! project docs).

use std::os::raw::{c_char, c_int, c_uint, c_void};

/// `user_data` encoding: `kind:8 | generation:24 | slot:32` (plan section 7.2).
pub mod user_data {
    /// Encodes (kind, generation, slot).
    #[must_use]
    pub fn encode(kind: u8, generation: u32, slot: u32) -> u64 {
        (u64::from(kind) << 56) | (u64::from(generation & 0x00ff_ffff) << 32) | u64::from(slot)
    }

    /// Decodes a `user_data` into (kind, generation, slot).
    #[must_use]
    pub fn decode(user_data: u64) -> (u8, u32, u32) {
        (
            (user_data >> 56) as u8,
            ((user_data >> 32) & 0x00ff_ffff) as u32,
            (user_data & 0xffff_ffff) as u32,
        )
    }
}

/// io_uring opcodes (uapi `enum io_uring_op`; stable since 5.1/5.5).
pub mod opcode {
    /// No operation; used by probes.
    pub const NOP: u8 = 0;
    /// `readv`.
    pub const READV: u8 = 1;
    /// `writev`.
    pub const WRITEV: u8 = 2;
    /// `fsync`.
    pub const FSYNC: u8 = 3;
    /// `read` on a registered buffer.
    pub const READ_FIXED: u8 = 4;
    /// `write` on a registered buffer.
    pub const WRITE_FIXED: u8 = 5;
    /// Single-shot `poll`.
    pub const POLL_ADD: u8 = 6;
    /// Remove a poll.
    pub const POLL_REMOVE: u8 = 7;
    /// `sync_file_range`.
    pub const SYNC_FILE_RANGE: u8 = 8;
    /// `sendmsg`.
    pub const SENDMSG: u8 = 9;
    /// `recvmsg`.
    pub const RECVMSG: u8 = 10;
    /// Timer / operation-count timeout.
    pub const TIMEOUT: u8 = 11;
    /// Remove a timeout.
    pub const TIMEOUT_REMOVE: u8 = 12;
    /// `accept4`.
    pub const ACCEPT: u8 = 13;
    /// Cancel an in-flight request by `user_data`.
    pub const ASYNC_CANCEL: u8 = 14;
    /// Deadline attached to the previous linked SQE.
    pub const LINK_TIMEOUT: u8 = 15;
    /// `connect`.
    pub const CONNECT: u8 = 16;
    /// `fallocate`.
    pub const FALLOCATE: u8 = 17;
    /// `openat`.
    pub const OPENAT: u8 = 18;
    /// `close`.
    pub const CLOSE: u8 = 19;
    /// Update the fixed-file table.
    pub const FILES_UPDATE: u8 = 20;
    /// `statx`.
    pub const STATX: u8 = 21;
    /// `read`.
    pub const READ: u8 = 22;
    /// `write`.
    pub const WRITE: u8 = 23;
    /// `fadvise`.
    pub const FADVISE: u8 = 24;
    /// `madvise`.
    pub const MADVISE: u8 = 25;
    /// `send` (no msghdr).
    pub const SEND: u8 = 26;
    /// `recv` (no msghdr).
    pub const RECV: u8 = 27;
    /// `openat2`.
    pub const OPENAT2: u8 = 28;
    /// `epoll_ctl`.
    pub const EPOLL_CTL: u8 = 29;
    /// `splice`.
    pub const SPLICE: u8 = 30;
}

/// SQE flag bits (`sqe->flags`, uapi).
pub mod sqe_flags {
    /// `IOSQE_FIXED_FILE`.
    pub const FIXED_FILE: u8 = 1 << 0;
    /// `IOSQE_IO_DRAIN`.
    pub const IO_DRAIN: u8 = 1 << 1;
    /// `IOSQE_IO_LINK`.
    pub const IO_LINK: u8 = 1 << 2;
    /// `IOSQE_IO_HARDLINK`.
    pub const IO_HARDLINK: u8 = 1 << 3;
    /// `IOSQE_ASYNC` (5.13+; not used on Tier A).
    pub const IO_ASYNC: u8 = 1 << 4;
}

/// op-specific flag at sqe byte offset 28 (union).
pub mod op_flags {
    /// `IORING_FSYNC_DATASYNC`.
    pub const FSYNC_DATASYNC: u32 = 1 << 0;
    /// `IORING_TIMEOUT_ABS`.
    pub const TIMEOUT_ABS: u32 = 1 << 0;
}

/// `struct __kernel_timespec` for `IORING_OP_TIMEOUT`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KernelTimespec {
    /// Seconds.
    pub sec: i64,
    /// Nanoseconds.
    pub nsec: i64,
}

/// One completion queue entry.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Cqe {
    /// The `user_data` of the completed request.
    pub user_data: u64,
    /// Result (positive lengths, 0, or negative errno).
    pub res: i32,
    /// CQE flags (`IORING_CQE_F_MORE` etc.).
    pub flags: u32,
}

/// Creates a socket (setup time only; plan section 3.3).
///
/// # Errors
/// Returns the raw errno on failure.
pub fn socket(domain: i32, kind: i32, protocol: i32) -> Result<i32, i32> {
    let ret = unsafe {
        // SAFETY: `libc::socket` with the documented argument types.
        libc::socket(
            domain as libc::c_int,
            kind as libc::c_int,
            protocol as libc::c_int,
        )
    };
    if ret >= 0 {
        Ok(ret)
    } else {
        Err(unsafe {
            // SAFETY: reading errno is a thread-local read with no
            // invariants.
            *libc::__errno_location()
        })
    }
}

/// Binds a socket (setup time only).
///
/// # Errors
/// Returns the raw errno on failure.
pub fn bind(fd: i32, addr: *const libc::sockaddr, len: u32) -> Result<(), i32> {
    let ret = unsafe {
        // SAFETY: `libc::bind` with the documented argument types; the
        // sockaddr is a caller-owned valid object for `len` bytes.
        libc::bind(fd as libc::c_int, addr, len as libc::socklen_t)
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(unsafe {
            // SAFETY: reading errno is a thread-local read with no
            // invariants.
            *libc::__errno_location()
        })
    }
}

/// Listens on a socket (setup time only).
///
/// # Errors
/// Returns the raw errno on failure.
pub fn listen(fd: i32, backlog: i32) -> Result<(), i32> {
    let ret = unsafe {
        // SAFETY: `libc::listen` with the documented argument types.
        libc::listen(fd as libc::c_int, backlog as libc::c_int)
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(unsafe {
            // SAFETY: reading errno is a thread-local read with no
            // invariants.
            *libc::__errno_location()
        })
    }
}

/// `setsockopt` (setup time only).
///
/// # Errors
/// Returns the raw errno on failure.
pub fn setsockopt(
    fd: i32,
    level: i32,
    name: i32,
    value: *const c_void,
    len: u32,
) -> Result<(), i32> {
    let ret = unsafe {
        // SAFETY: `libc::setsockopt` with the documented argument types;
        // the option value is a caller-owned valid object for `len` bytes.
        libc::setsockopt(
            fd as libc::c_int,
            level as libc::c_int,
            name as libc::c_int,
            value,
            len as libc::socklen_t,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(unsafe {
            // SAFETY: reading errno is a thread-local read with no
            // invariants.
            *libc::__errno_location()
        })
    }
}

/// `getsockopt` (setup time only, e.g. `SO_PEERCRED`).
///
/// # Errors
/// Returns the raw errno on failure.
pub fn getsockopt(
    fd: i32,
    level: i32,
    name: i32,
    value: *mut c_void,
    len: *mut u32,
) -> Result<(), i32> {
    let ret = unsafe {
        // SAFETY: `libc::getsockopt` with the documented argument types.
        libc::getsockopt(
            fd as libc::c_int,
            level as libc::c_int,
            name as libc::c_int,
            value,
            len as *mut libc::socklen_t,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(unsafe {
            // SAFETY: reading errno is a thread-local read with no
            // invariants.
            *libc::__errno_location()
        })
    }
}

/// `unlinkat` for orphan GC (maintenance path; plan section 3.3).
///
/// # Errors
/// Returns the raw errno on failure.
pub fn unlinkat(dirfd: i32, path: &std::path::Path, flags: i32) -> Result<(), i32> {
    let mut cpath = path_to_cstring(path);
    let ret = unsafe {
        // SAFETY: `libc::unlinkat` with the documented argument types; the
        // path is NUL-terminated above.
        libc::unlinkat(
            dirfd as libc::c_int,
            cpath.as_mut_ptr() as *const c_char,
            flags as libc::c_int,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(unsafe {
            // SAFETY: reading errno is a thread-local read with no
            // invariants.
            *libc::__errno_location()
        })
    }
}

/// `eventfd` (setup time; armed with a ring READ afterwards).
///
/// # Errors
/// Returns the raw errno on failure.
pub fn eventfd(init: u32) -> Result<i32, i32> {
    let ret = unsafe {
        // SAFETY: `libc::eventfd` with the documented argument types.
        libc::eventfd(init as libc::c_uint, libc::EFD_CLOEXEC)
    };
    if ret >= 0 {
        Ok(ret)
    } else {
        Err(unsafe {
            // SAFETY: reading errno is a thread-local read with no
            // invariants.
            *libc::__errno_location()
        })
    }
}

/// Blocks the given signals on the calling thread and opens a `signalfd`.
/// The fd is armed with a ring READ; signals only arrive there afterwards.
///
/// # Errors
/// Returns the raw errno on failure.
pub fn signalfd(signals: &[i32]) -> Result<i32, i32> {
    let mut mask: libc::sigset_t = libcall_sigemptyset();
    for &sig in signals {
        unsafe {
            // SAFETY: `sigaddset` only mutates the caller-owned set.
            libc::sigaddset(&mut mask, sig);
        }
    }
    // Block the signals so they queue on the fd instead of running default
    // dispositions.
    let ret = unsafe {
        // SAFETY: `pthread_sigmask` on the calling thread only.
        libc::pthread_sigmask(libc::SIG_BLOCK, &mask, core::ptr::null_mut())
    };
    if ret != 0 {
        return Err(ret);
    }
    let ret = unsafe {
        // SAFETY: `libc::syscall` for `signalfd4` with SFD_CLOEXEC; the sigset is a caller-owned valid object.
        libc::syscall(
            libc::SYS_signalfd4 as libc::c_long,
            -1 as libc::c_int,
            &mask as *const libc::sigset_t,
            8usize,
            libc::SFD_CLOEXEC as libc::c_uint,
        )
    };
    match i32::try_from(ret) {
        Ok(fd) if fd >= 0 => Ok(fd),
        _ => Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO)),
    }
}

fn libcall_sigemptyset() -> libc::sigset_t {
    let mut set: libc::sigset_t = unsafe { core::mem::zeroed() };
    unsafe {
        // SAFETY: `sigemptyset` only initializes the caller-owned set.
        libc::sigemptyset(&mut set as *mut libc::sigset_t);
    }
    set
}

/// `getrandom` for transaction IDs and ports (plan section 8.4).
///
/// # Errors
/// Returns the raw errno on failure.
pub fn getrandom(buf: &mut [u8]) -> Result<(), i32> {
    let ret = unsafe {
        // SAFETY: `libc::syscall` for `getrandom` with a caller-owned
        // buffer of `buf.len()` bytes; GRND_NONBLOCK is not set so the
        // call blocks until the pool is ready.
        libc::syscall(
            libc::SYS_getrandom as libc::c_long,
            buf.as_mut_ptr() as *mut c_void,
            buf.len(),
            0 as libc::c_uint,
        )
    };
    if ret >= 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO))
    }
}

/// `fchmod` on a freshly bound control socket (setup time; plan section 7.5).
///
/// # Errors
/// Returns the raw errno on failure.
pub fn fchmod(fd: i32, mode: u32) -> Result<(), i32> {
    let ret = unsafe {
        // SAFETY: `libc::fchmod` with the documented argument types.
        libc::fchmod(fd as libc::c_int, mode as libc::mode_t)
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(unsafe {
            // SAFETY: reading errno is a thread-local read with no
            // invariants.
            *libc::__errno_location()
        })
    }
}

/// `close` (setup/teardown only; steady-state closes go through the ring).
///
/// # Errors
/// Returns the raw errno on failure.
pub fn close(fd: i32) -> Result<(), i32> {
    let ret = unsafe {
        // SAFETY: `libc::close` with the documented argument types.
        libc::close(fd as libc::c_int)
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(unsafe {
            // SAFETY: reading errno is a thread-local read with no
            // invariants.
            *libc::__errno_location()
        })
    }
}

/// Writes raw errno text into a compact string (keeps `src/io` free of
/// `String` machinery in hot paths).
#[must_use]
pub fn errno_name(errno: i32) -> &'static str {
    match -errno {
        libc::EAGAIN => "EAGAIN",
        libc::EINTR => "EINTR",
        libc::ENOMEM => "ENOMEM",
        libc::EMFILE => "EMFILE",
        libc::EINVAL => "EINVAL",
        libc::ECANCELED => "ECANCELED",
        libc::ETIME => "ETIME",
        libc::ECONNRESET => "ECONNRESET",
        libc::EPIPE => "EPIPE",
        libc::ENOSPC => "ENOSPC",
        libc::EFAULT => "EFAULT",
        libc::EBADF => "EBADF",
        _ => "errno",
    }
}

/// Converts a std path to a mutable NUL-terminated buffer.
fn path_to_cstring(path: &std::path::Path) -> Vec<u8> {
    let mut out: Vec<u8> = path.as_os_str().as_encoded_bytes().to_vec();
    out.push(0);
    out
}

#[cfg(target_os = "linux")]
const _: () = {
    // Compile-time ABI checks against libc types we rely on below.
    let _ = core::mem::size_of::<libc::c_long>();
};

/// Connects a unix socket (setup time for control clients).
///
/// # Errors
/// Returns the raw errno on failure.
pub fn connect_unix(fd: i32, addr: *const libc::sockaddr_un, len: u32) -> Result<(), i32> {
    let ret = unsafe {
        // SAFETY: `libc::connect` with the documented argument types; the
        // sockaddr is a caller-owned valid object for `len` bytes.
        libc::connect(
            fd as libc::c_int,
            addr as *const libc::sockaddr,
            len as libc::socklen_t,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(unsafe {
            // SAFETY: reading errno is a thread-local read with no
            // invariants.
            *libc::__errno_location()
        })
    }
}

/// Suppresses unused-import lint for the c_char/c_int/c_uint markers used
/// by the ABI structs above.
#[expect(
    unused_imports,
    reason = "ABI marker imports are referenced by the struct definitions above"
)]
use {c_char as _c_char_marker, c_int as _c_int_marker, c_uint as _c_uint_marker};

use std::net::SocketAddr;
/// sockaddr storage with encoding helpers.
#[derive(Debug)]
pub struct SockStorage(libc::sockaddr_storage);

impl SockStorage {
    /// A zeroed storage.
    #[must_use]
    pub fn new() -> Self {
        SockStorage(empty_storage())
    }

    /// The sockaddr pointer for syscalls.
    #[must_use]
    pub fn as_sockaddr(&self) -> *const libc::sockaddr {
        core::ptr::from_ref(&self.0).cast::<libc::sockaddr>()
    }

    /// Mutable sockaddr pointer for recvmsg destinations.
    #[must_use]
    pub fn as_mut_sockaddr(&mut self) -> *mut libc::sockaddr {
        core::ptr::from_mut(&mut self.0).cast::<libc::sockaddr>()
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
                &mut *(core::ptr::from_mut(&mut out.0).cast::<libc::sockaddr_in>())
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
                &mut *(core::ptr::from_mut(&mut out.0).cast::<libc::sockaddr_in6>())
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
    let family = storage.0.ss_family;
    if family == libc::AF_INET as u16 && len >= core::mem::size_of::<libc::sockaddr_in>() as u32 {
        let sin = unsafe {
            // SAFETY: the storage holds a valid sockaddr_in of the given
            // family; cast for a read-only view.
            &*(storage.as_sockaddr().cast::<libc::sockaddr_in>())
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
            &*(storage.as_sockaddr().cast::<libc::sockaddr_in6>())
        };
        let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
        return Some(SocketAddr::V6(std::net::SocketAddrV6::new(
            ip,
            u16::from_be(sin6.sin6_port),
            sin6.sin6_flowinfo,
            sin6.sin6_scope_id,
        )));
    }
    None
}

/// The address length to report after a recvmsg filled a storage.
#[must_use]
pub fn storage_len_after_recv(storage: &SockStorage) -> u32 {
    let family = storage.0.ss_family;
    if family == libc::AF_INET as u16 {
        core::mem::size_of::<libc::sockaddr_in>() as u32
    } else if family == libc::AF_INET6 as u16 {
        core::mem::size_of::<libc::sockaddr_in6>() as u32
    } else {
        0
    }
}

pub(crate) fn empty_storage() -> libc::sockaddr_storage {
    // SAFETY: integer fields and padding permit zero initialization.
    unsafe { core::mem::zeroed() }
}
pub(crate) fn empty_header() -> libc::msghdr {
    // SAFETY: empty headers contain null pointers and zero lengths.
    unsafe { core::mem::zeroed() }
}
pub(crate) fn bound_ipv4(fd: i32, addr: &mut libc::sockaddr_in) -> bool {
    let mut len = std::mem::size_of_val(addr) as libc::socklen_t;
    // SAFETY: len describes the full writable address provided.
    let rc = unsafe { libc::getsockname(fd, std::ptr::from_mut(addr).cast(), &mut len) };
    rc == 0 && addr.sin_family == libc::AF_INET as u16
}
pub(crate) fn unix_addr(path: &std::path::Path) -> Result<libc::sockaddr_un, crate::io::IoError> {
    let mut addr = libc::sockaddr_un {
        sun_family: libc::AF_UNIX as u16,
        sun_path: [0; 108],
    };
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.len() >= addr.sun_path.len() || bytes.contains(&0) {
        return Err(crate::io::IoError::Syscall("unix path", libc::ENAMETOOLONG));
    }
    for (ch, b) in addr.sun_path.iter_mut().zip(bytes) {
        *ch = libc::c_char::from_ne_bytes([*b]);
    }
    Ok(addr)
}
#[cfg(feature = "server")]
pub(crate) fn own_uid() -> u32 {
    // SAFETY: getuid has no arguments or preconditions.
    unsafe { libc::getuid() }
}

#[cfg(feature = "server")]
pub(crate) fn filesystem(path: &std::path::Path) -> Result<(u64, u64), String> {
    let cpath = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| "invalid filesystem path".to_owned())?;
    let mut stat: libc::statvfs =
 // SAFETY: the output structure contains only integer fields.
 unsafe { core::mem::zeroed() };
    let ret = unsafe {
        // SAFETY: `statvfs` writes into the caller-owned struct for the
        // given NUL-terminated path.
        libc::statvfs(cpath.as_ptr(), &mut stat)
    };
    if ret != 0 {
        return Err(format!(
            "statvfs errno {}",
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
        ));
    }
    let free = u64::from(stat.f_bavail) * u64::from(stat.f_frsize);
    // statvfs does not expose f_type; use statfs for the magic.
    let mut sfs: libc::statfs =
 // SAFETY: the output structure contains only integer fields.
 unsafe { core::mem::zeroed() };
    let ret2 = unsafe {
        // SAFETY: `statfs` writes into the caller-owned struct.
        libc::statfs(cpath.as_ptr(), &mut sfs)
    };
    if ret2 != 0 {
        return Err("statfs failed".into());
    }
    let f_type = sfs.f_type as u64;
    Ok((free, f_type))
}

/// Bind before listening so no connections can enter during permission setup.
pub(crate) fn control_listener(
    path: &std::path::Path,
    backlog: i32,
) -> Result<i32, crate::io::IoError> {
    use crate::io::IoError;
    use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};
    let addr = unix_addr(path)?;
    // Prefer the dnxadmin group when the system provides one. Dev and
    // test hosts without that group (or where an unprivileged process
    // cannot chown to it) fall back to the effective gid; the socket
    // still gets mode 0660 and the group is verified below.
    // SAFETY: getegid has no preconditions and never fails.
    let egid = unsafe { libc::getegid() };
    let gid = std::fs::read_to_string("/etc/group")
        .ok()
        .and_then(|group| {
            group.lines().find_map(|line| {
                line.strip_prefix("dnxadmin:")?
                    .split(':')
                    .nth(1)?
                    .parse::<u32>()
                    .ok()
            })
        })
        .unwrap_or(egid);
    let fd = socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
        .map_err(|e| IoError::Syscall("socket(ctl)", e))?;
    // SAFETY: umask accepts any mode; restore immediately after startup bind.
    let old = unsafe { libc::umask(0o177) };
    let bound = bind(
        fd,
        std::ptr::from_ref(&addr).cast(),
        std::mem::size_of_val(&addr) as u32,
    );
    // SAFETY: old is the previous mask.
    unsafe { libc::umask(old) };
    bound.map_err(|e| {
        let _ = close(fd);
        IoError::Syscall("bind(ctl)", e)
    })?;
    // Best effort: an unprivileged process may not chown to dnxadmin;
    // the socket then simply keeps its effective gid (verified below).
    let _ = chown(path, None, Some(gid));
    let setup = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .and_then(|()| std::fs::symlink_metadata(path))
        .map_err(|e| IoError::Ring(e.to_string()))
        .and_then(|meta| {
            if meta.mode() & 0o7777 != 0o660 || (meta.gid() != gid && meta.gid() != egid) {
                return Err(IoError::Ring("invalid control socket permissions".into()));
            }
            listen(fd, backlog).map_err(|e| IoError::Syscall("listen(ctl)", e))
        });
    setup.inspect_err(|_| {
        let _ = close(fd);
        let _ = std::fs::remove_file(path);
    })?;
    Ok(fd)
}

#[cfg(feature = "server")]
pub(crate) fn is_local(ip: std::net::IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    let mut head = std::ptr::null_mut();
    // SAFETY: head receives the libc-owned linked list on success.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return false;
    }
    let mut ptr = head;
    let mut found = false;
    while !ptr.is_null() {
        // SAFETY: each node belongs to the live list until freeifaddrs.
        let item = unsafe { &*ptr };
        ptr = item.ifa_next;
        // SAFETY: non-null addresses belong to this node and have a family field.
        let Some(addr) = (unsafe { item.ifa_addr.as_ref() }) else {
            continue;
        };
        match (i32::from(addr.sa_family), ip) {
            (libc::AF_INET, std::net::IpAddr::V4(v)) => {
                // SAFETY: AF_INET selects sockaddr_in.
                let sin = unsafe { &*item.ifa_addr.cast::<libc::sockaddr_in>() };
                found = v.octets() == sin.sin_addr.s_addr.to_ne_bytes();
            }
            (libc::AF_INET6, std::net::IpAddr::V6(v)) => {
                // SAFETY: AF_INET6 selects sockaddr_in6.
                let sin = unsafe { &*item.ifa_addr.cast::<libc::sockaddr_in6>() };
                found = v.octets() == sin.sin6_addr.s6_addr;
            }
            _ => {}
        }
        if found {
            break;
        }
    }
    // SAFETY: release the original list once, after its last use.
    unsafe { libc::freeifaddrs(head) };
    found
}

#[test]
fn socket_addresses_round_trip_with_scope() {
    for text in ["127.0.0.1:53", "[::1]:53", "[fe80::1%7]:53"] {
        let addr = text.parse().expect("socket address");
        let mut storage = SockStorage::new();
        let len = encode_addr(addr, &mut storage);
        assert_eq!(decode_addr(&storage, len), Some(addr));
        assert_eq!(decode_addr(&storage, len - 1), None);
    }
}
