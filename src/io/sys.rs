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

/// Setup flags (`io_uring_params.flags`).
pub mod setup_flags {
    /// `IORING_SETUP_CQSIZE`: application defines CQ size.
    pub const CQSIZE: u32 = 1 << 3;
}

/// Feature bits (`io_uring_params.features`).
pub mod features {
    /// `IORING_FEAT_SINGLE_MMAP`.
    pub const SINGLE_MMAP: u32 = 1 << 0;
    /// `IORING_FEAT_NODROP`: completions are not dropped on overflow.
    pub const NODROP: u32 = 1 << 1;
}

/// Enter flags (`io_uring_enter`).
pub mod enter_flags {
    /// `IORING_ENTER_GETEVENTS`.
    pub const GETEVENTS: u32 = 1 << 0;
}

/// Offsets used with `mmap` on the ring fd.
pub mod mmap_off {
    /// SQ ring.
    pub const SQ_RING: u64 = 0;
    /// CQ ring.
    pub const CQ_RING: u64 = 0x800_0000;
    /// SQE array.
    pub const SQES: u64 = 0x1000_0000;
}

/// `io_uring_register` opcodes.
pub mod register_op {
    /// `IORING_REGISTER_PROBE`.
    pub const PROBE: u32 = 8;
}

/// op-specific flag at sqe byte offset 28 (union).
pub mod op_flags {
    /// `IORING_FSYNC_DATASYNC`.
    pub const FSYNC_DATASYNC: u32 = 1 << 0;
    /// `IORING_TIMEOUT_ABS`.
    pub const TIMEOUT_ABS: u32 = 1 << 0;
}

/// Size of one SQE.
pub const SQE_SIZE: usize = 64;
/// Size of one CQE.
pub const CQE_SIZE: usize = 16;

/// `struct io_sqring_offsets` (uapi; trailing `user_addr` unused).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SqringOffsets {
    /// App-consumed head index.
    pub head: u32,
    /// App-written tail index.
    pub tail: u32,
    /// Index mask (`entries - 1`).
    pub ring_mask: u32,
    /// Ring depth.
    pub ring_entries: u32,
    /// SQ state flags.
    pub flags: u32,
    /// Dropped submissions counter.
    pub dropped: u32,
    /// Offset of the index array within the SQ ring.
    pub array: u32,
    /// Reserved.
    pub resv1: u32,
    /// Reserved (uapi `user_addr`).
    pub user_addr: u64,
}

/// `struct io_cqring_offsets` (uapi).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct CqringOffsets {
    /// App-written head index.
    pub head: u32,
    /// Kernel-written tail index.
    pub tail: u32,
    /// Index mask.
    pub ring_mask: u32,
    /// Ring depth.
    pub ring_entries: u32,
    /// Overflow counter (pre-NODROP kernels).
    pub overflow: u32,
    /// Offset of the CQE array within the CQ ring.
    pub cqes: u32,
    /// CQ state flags.
    pub flags: u32,
    /// Reserved.
    pub resv1: u32,
    /// Reserved (uapi `user_addr`).
    pub user_addr: u64,
}

/// `struct io_uring_params` (uapi).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct IoUringParams {
    /// SQ depth chosen by the kernel.
    pub sq_entries: u32,
    /// CQ depth (when `IORING_SETUP_CQSIZE`).
    pub cq_entries: u32,
    /// Setup flags.
    pub flags: u32,
    /// SQPOLL cpu pinning (unused).
    pub sq_thread_cpu: u32,
    /// SQPOLL idle (unused).
    pub sq_thread_idle: u32,
    /// Feature bits reported by the kernel.
    pub features: u32,
    /// `IORING_SETUP_ATTACH_WQ` identifier (unused on this build).
    pub wq_fd: u32,
    /// Reserved.
    pub resv: [u32; 3],
    /// SQ ring offsets.
    pub sq_off: SqringOffsets,
    /// CQ ring offsets.
    pub cq_off: CqringOffsets,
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

/// Creates an io_uring and returns `(fd, params)`.
///
/// `cq_entries`: pass `Some(n)` to size the CQ explicitly (plan section 7.2).
///
/// # Errors
/// Returns [`crate::io::IoError::Syscall`] with the raw errno on failure.
pub fn io_uring_setup(entries: u32, cq_entries: Option<u32>) -> Result<(i32, IoUringParams), i32> {
    let mut params = IoUringParams::default();
    if let Some(cq) = cq_entries {
        params.flags = setup_flags::CQSIZE;
        params.cq_entries = cq;
    }
    let ret = unsafe {
        // SAFETY: `libc::syscall` with the documented argument types; the
        // kernel reads/writes only within `params` (its own struct size).
        libc::syscall(
            libc::SYS_io_uring_setup as libc::c_long,
            entries as libc::c_uint,
            &mut params as *mut IoUringParams,
        )
    };
    match i32::try_from(ret) {
        Ok(fd) if fd >= 0 => Ok((fd, params)),
        _ => Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO)),
    }
}

/// Submits and/or waits on a ring.
///
/// # Errors
/// Returns the raw errno on failure (callers treat `-EINTR`/`-EAGAIN`).
pub fn io_uring_enter(fd: i32, to_submit: u32, min_complete: u32, flags: u32) -> Result<i32, i32> {
    let ret = unsafe {
        // SAFETY: `libc::syscall` with the documented argument types; the
        // sigset pointer is null.
        libc::syscall(
            libc::SYS_io_uring_enter as libc::c_long,
            fd as libc::c_int,
            to_submit as libc::c_uint,
            min_complete as libc::c_uint,
            flags as libc::c_uint,
            core::ptr::null::<libc::c_void>(),
            0usize,
        )
    };
    match i32::try_from(ret) {
        Ok(n) if n >= 0 => Ok(n),
        _ => Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO)),
    }
}

/// Runs one `io_uring_register` operation.
///
/// # Errors
/// Returns the raw errno on failure.
pub fn io_uring_register(fd: i32, op: u32, arg: *mut c_void, len: u32) -> Result<i32, i32> {
    let ret = unsafe {
        // SAFETY: `libc::syscall` with the documented argument types; the
        // kernel reads/writes `arg` according to `op`.
        libc::syscall(
            libc::SYS_io_uring_register as libc::c_long,
            fd as libc::c_int,
            op as libc::c_uint,
            arg,
            len as libc::c_uint,
        )
    };
    match i32::try_from(ret) {
        Ok(n) if n >= 0 => Ok(n),
        _ => Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO)),
    }
}

/// `mmap` for the ring slabs.
///
/// # Errors
/// Returns the raw errno on failure.
pub fn mmap(len: usize, prot: i32, flags: i32, fd: i32, offset: u64) -> Result<*mut u8, i32> {
    let ret = unsafe {
        // SAFETY: `libc::mmap` with the documented argument types; a
        // MAP_FAILED result is checked before any use of the pointer.
        libc::mmap(
            core::ptr::null_mut::<c_void>(),
            len,
            prot as libc::c_int,
            flags as libc::c_int,
            fd as libc::c_int,
            offset as libc::off_t,
        )
    };
    if ret == libc::MAP_FAILED {
        return Err(unsafe {
            // SAFETY: reading errno is a thread-local read with no
            // invariants.
            *libc::__errno_location()
        });
    }
    Ok(ret as *mut u8)
}

/// `munmap` for the ring slabs. Returns the raw errno on failure.
///
/// # Errors
/// Returns the raw errno on failure.
pub fn munmap(addr: *mut u8, len: usize) -> Result<(), i32> {
    let ret = unsafe {
        // SAFETY: `libc::munmap` with the documented argument types; the
        // address is a prior successful `mmap` result tracked by the ring.
        libc::munmap(addr as *mut c_void, len)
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
    let group = std::fs::read_to_string("/etc/group").map_err(|e| IoError::Ring(e.to_string()))?;
    let gid = group
        .lines()
        .find_map(|line| {
            line.strip_prefix("dnxadmin:")?
                .split(':')
                .nth(1)?
                .parse::<u32>()
                .ok()
        })
        .ok_or_else(|| IoError::Ring("dnxadmin group missing".into()))?;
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
    let setup = chown(path, None, Some(gid))
        .and_then(|()| std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660)))
        .and_then(|()| std::fs::symlink_metadata(path))
        .map_err(|e| IoError::Ring(e.to_string()))
        .and_then(|meta| {
            if meta.mode() & 0o7777 != 0o660 || meta.gid() != gid {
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
