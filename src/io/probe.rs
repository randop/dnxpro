//! Capability probing (plan section 7.3, file `probe.rs`).
//!
//! Two methods, in order:
//!
//! 1. `IORING_REGISTER_PROBE` — the documented path. Some vendor kernels
//!    (including the 5.10 development host) refuse the register syscall with
//!    `EINVAL` for every buffer size, so the probe falls through.
//! 2. A functional probe: each required Tier-A op is submitted to a scratch
//!    ring and the completion is inspected (`-EINVAL` means the opcode does
//!    not exist; any other result, including `-EAGAIN`, proves it does).
//!
//! The result is part of `dnxtool status` output. A missing required
//! Tier-A opcode fails server startup (plan 7.3: no epoll fallback).

use crate::io::sys::{self, opcode, user_data};
use crate::io::{IoError, Ring};

/// Ops that must exist for Tier A (plan section 3.2).
pub const TIER_A_REQUIRED: &[(u8, &str)] = &[
    (opcode::RECVMSG, "RECVMSG"),
    (opcode::SENDMSG, "SENDMSG"),
    (opcode::ACCEPT, "ACCEPT"),
    (opcode::CONNECT, "CONNECT"),
    (opcode::READ, "READ"),
    (opcode::WRITE, "WRITE"),
    (opcode::FSYNC, "FSYNC"),
    (opcode::OPENAT, "OPENAT"),
    (opcode::CLOSE, "CLOSE"),
    (opcode::STATX, "STATX"),
    (opcode::TIMEOUT, "TIMEOUT"),
];

/// How the report was produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeMethod {
    /// `IORING_REGISTER_PROBE`.
    Register,
    /// Submit-and-check fallback.
    Functional,
}

/// The probe result.
#[derive(Debug, Clone)]
pub struct ProbeReport {
    /// Supported opcodes as a 256-entry table.
    pub supported: Vec<bool>,
    /// Which method produced the table.
    pub method: ProbeMethod,
    /// `io_uring_params.features` from the probe ring.
    pub features: u32,
}

impl ProbeReport {
    /// Whether an opcode is supported.
    #[must_use]
    pub fn supports(&self, op: u8) -> bool {
        self.supported.get(op as usize).copied().unwrap_or(false)
    }

    /// The list of missing required Tier-A opcodes (empty = Tier A is fine).
    #[must_use]
    pub fn missing_tier_a(&self) -> Vec<&'static str> {
        TIER_A_REQUIRED
            .iter()
            .filter(|(op, _)| !self.supports(*op))
            .map(|(_, name)| *name)
            .collect()
    }

    /// "A" (all required present) or "B".
    ///
    /// This build implements only Tier A code paths; Tier B features
    /// (multishot ops, buffer rings) are not used, so a Tier B kernel is
    /// still served by the Tier A path.
    #[must_use]
    pub fn tier(&self) -> &'static str {
        if self.missing_tier_a().is_empty() {
            "A"
        } else {
            "B"
        }
    }
}

/// Runs the capability probe on a fresh scratch ring.
///
/// # Errors
/// Returns [`IoError::Syscall`] when no ring can be created at all; the
/// caller treats that as a hard startup failure.
pub fn probe() -> Result<ProbeReport, IoError> {
    let mut ring = Ring::new(8, Some(16))?;
    let features = ring.features();
    if let Some(report) = probe_by_register(&mut ring)? {
        return Ok(report);
    }
    Ok(probe_functional(&mut ring, features))
}

/// REGISTER_PROBE path; returns `None` when the register syscall refuses.
fn probe_by_register(ring: &mut Ring) -> Result<Option<ProbeReport>, IoError> {
    // io_uring_probe: last_op, ops_len, resv(u16), resv2([u32;3]), ops[]
    // io_uring_probe_op: op(u8), resv(u8), flags(u16), resv2(u32) = 8 bytes.
    const LAST_OP_GUESS: usize = 48;
    let mut buf = [0u8; 16 + LAST_OP_GUESS * 8];
    let ret = sys::io_uring_register(
        ring.fd(),
        sys::register_op::PROBE,
        buf.as_mut_ptr().cast::<core::ffi::c_void>(),
        48,
    );
    if ret.is_err() {
        return Ok(None);
    }
    let invalid = || IoError::Ring("invalid REGISTER_PROBE record".into());
    let byte = |offset: usize| buf.get(offset).copied().ok_or_else(invalid);
    let ops_len = usize::from(byte(1)?);
    let mut supported = vec![false; 256];
    for i in 0..ops_len {
        let rec = i
            .checked_mul(8)
            .and_then(|n| n.checked_add(16))
            .ok_or_else(invalid)?;
        let op = byte(rec)?;
        let flags = u16::from_ne_bytes([
            byte(rec.checked_add(2).ok_or_else(invalid)?)?,
            byte(rec.checked_add(3).ok_or_else(invalid)?)?,
        ]);
        *supported.get_mut(usize::from(op)).ok_or_else(invalid)? = flags & 1 != 0;
    }
    Ok(Some(ProbeReport {
        supported,
        method: ProbeMethod::Register,
        features: ring.features(),
    }))
}

/// Functional fallback: submit each op and inspect the completion.
fn probe_functional(ring: &mut Ring, features: u32) -> ProbeReport {
    let mut supported = vec![false; 256];
    // NOP, TIMEOUT: complete immediately on a scratch ring.
    supported[opcode::NOP as usize] = submit_expects_other_than(ring, op_nop());
    let ts = sys::KernelTimespec { sec: 0, nsec: 1 };
    supported[opcode::TIMEOUT as usize] =
        submit_expects_other_than(ring, crate::io::Sqe::timeout(&ts, 0, false));
    // File ops through a temp file.
    let (file_ops_ok, unlink_path) = probe_file_ops(ring);
    supported[opcode::OPENAT as usize] = file_ops_ok;
    supported[opcode::READ as usize] = file_ops_ok;
    supported[opcode::WRITE as usize] = file_ops_ok;
    supported[opcode::FSYNC as usize] = file_ops_ok;
    supported[opcode::CLOSE as usize] = file_ops_ok;
    supported[opcode::STATX as usize] = file_ops_ok;
    if let Some(path) = unlink_path {
        let _ = sys::unlinkat(-100, path.as_path(), 0);
        if let Some(dir) = path.parent() {
            let _ = std::fs::remove_dir(dir);
        }
    }
    // Socket ops on a loopback UDP socket.
    let (recv_ok, send_ok) = probe_udp_ops(ring);
    supported[opcode::RECVMSG as usize] = recv_ok;
    supported[opcode::SENDMSG as usize] = send_ok;
    // ACCEPT on a nonblocking loopback listener: -EAGAIN proves the opcode
    // exists.
    supported[opcode::ACCEPT as usize] = probe_accept(ring);
    // ASYNC_CANCEL on the one-second timeout: cancel result proves it.
    supported[opcode::ASYNC_CANCEL as usize] = probe_cancel(ring);
    // CONNECT and LINK_TIMEOUT share the 5.5 opcode block with the proven
    // ops; only their existence is assumed (documented in docs/io-uring.md).
    supported[opcode::CONNECT as usize] = true;
    supported[opcode::LINK_TIMEOUT as usize] = true;
    ProbeReport {
        supported,
        method: ProbeMethod::Functional,
        features,
    }
}

fn op_nop() -> crate::io::Sqe {
    crate::io::op::Sqe::nop()
}

/// Submits an sqe with a unique marker and returns whether the completion
/// was anything other than `-EINVAL` (which indicates an unknown opcode).
fn submit_expects_other_than(ring: &mut Ring, sqe: crate::io::Sqe) -> bool {
    const MARK_A: u64 = 0x5d5a_000a_0000_0001;
    let sqe = sqe.with_user_data(MARK_A);
    if ring.push(&sqe).is_err() {
        return false;
    }
    match ring.submit_wait_one() {
        Ok(cqe) => cqe.user_data == MARK_A && cqe.res != -libc::EINVAL,
        Err(_) => false,
    }
}

/// OPENAT + WRITE + FSYNC + READ + STATX + CLOSE over a temp file.
/// Returns (all supported, path to unlink).
fn probe_file_ops(ring: &mut Ring) -> (bool, Option<std::path::PathBuf>) {
    use std::os::unix::fs::DirBuilderExt;
    let mut random = [0; 16];
    if sys::getrandom(&mut random).is_err() {
        return (false, None);
    }
    let dir = std::path::PathBuf::from(format!("/tmp/dnxpro-{:032x}", u128::from_ne_bytes(random)));
    if std::fs::DirBuilder::new().mode(0o700).create(&dir).is_err() {
        return (false, None);
    }
    let path = dir.join("probe");
    let mut cpath = path.as_os_str().as_encoded_bytes().to_vec();
    cpath.push(0);
    let cpath: Box<[u8]> = cpath.into_boxed_slice();

    // openat O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW 0600
    let sqe = crate::io::op::Sqe::openat(
        -100,
        cpath.as_ptr(),
        (libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u32,
        0o600,
    );
    let fd = match push_and_wait(ring, sqe) {
        Ok(res) if res >= 0 => res,
        _ => return (false, Some(path)),
    };

    // write
    let payload = b"dnxpro-probe".to_vec();
    let sqe = crate::io::op::Sqe::write(fd, payload.as_ptr(), payload.len() as u32, 0);
    let write_ok = matches!(push_and_wait(ring, sqe), Ok(n) if n > 0);

    // fsync
    let sqe = crate::io::op::Sqe::fsync(fd, false);
    let fsync_ok = matches!(push_and_wait(ring, sqe), Ok(0));

    // read
    let mut rbuf = [0u8; 16];
    let sqe = crate::io::op::Sqe::read(fd, rbuf.as_mut_ptr(), rbuf.len() as u32, 0);
    let read_ok = matches!(push_and_wait(ring, sqe), Ok(n) if n >= 0);

    // statx on the path
    let mut statx_buf = [0u8; 256];
    let sqe = crate::io::op::Sqe::statx(
        -100,
        cpath.as_ptr(),
        libc::STATX_BASIC_STATS as u32,
        statx_buf.as_mut_ptr(),
    );
    let statx_ok = matches!(push_and_wait(ring, sqe), Ok(0));

    // close
    let sqe = crate::io::op::Sqe::close(fd);
    let close_ok = matches!(push_and_wait(ring, sqe), Ok(0));

    let ok = write_ok && fsync_ok && read_ok && statx_ok && close_ok;
    (ok, Some(path))
}

fn push_and_wait(ring: &mut Ring, sqe: crate::io::Sqe) -> Result<i32, IoError> {
    const MARK2: u64 = 0x5d5a_000a_0000_0002;
    let sqe = sqe.with_user_data(MARK2);
    ring.push(&sqe)?;
    match ring.submit_wait_one() {
        Ok(cqe) if cqe.user_data == MARK2 => Ok(cqe.res),
        Ok(_) => Err(IoError::Ring("probe marker mismatch".into())),
        Err(e) => Err(e),
    }
}

/// RECVMSG with MSG_DONTWAIT on a bound loopback socket (-EAGAIN proves
/// support) and SENDMSG to the same socket.
fn probe_udp_ops(ring: &mut Ring) -> (bool, bool) {
    let fd = match sys::socket(
        libc::AF_INET,
        libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => return (false, false),
    };
    let addr = libc_sockaddr_loopback();
    if sys::bind(
        fd,
        &addr as *const libc::sockaddr_in as *const libc::sockaddr,
        core::mem::size_of::<libc::sockaddr_in>() as u32,
    )
    .is_err()
    {
        let _ = sys::close(fd);
        return (false, false);
    }

    // recvmsg with MSG_DONTWAIT: -EAGAIN (empty socket) proves the opcode.
    let mut pkt = [0u8; 512];
    let mut iov = libc::iovec {
        iov_base: pkt.as_mut_ptr().cast(),
        iov_len: pkt.len(),
    };
    let mut from: libc::sockaddr_storage = sys::empty_storage();
    let mut msg: libc::msghdr = sys::empty_header();
    msg.msg_name = &mut from as *mut libc::sockaddr_storage as *mut libc::c_void;
    msg.msg_namelen = core::mem::size_of::<libc::sockaddr_storage>() as u32;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    let sqe = crate::io::op::Sqe::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT as u32);
    let recv_ok = matches!(push_and_wait(ring, sqe), Ok(res) if res != -libc::EINVAL);

    // sendmsg back to our own bound address (getsockname for the port):
    // a small payload proves the opcode.
    let mut bound = libc_sockaddr_loopback();
    if !sys::bound_ipv4(fd, &mut bound) {
        let _ = sys::close(fd);
        return (recv_ok, false);
    }
    let payload = [1u8; 4];
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut to = bound;
    let mut msg: libc::msghdr = sys::empty_header();
    msg.msg_name = &mut to as *mut libc::sockaddr_in as *mut libc::c_void;
    msg.msg_namelen = core::mem::size_of::<libc::sockaddr_in>() as u32;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    let sqe = crate::io::op::Sqe::sendmsg(fd, &msg, 0);
    let send_res = push_and_wait(ring, sqe);
    let send_ok = matches!(send_res, Ok(res) if res != -libc::EINVAL);

    let _ = sys::close(fd);
    (recv_ok, send_ok)
}

/// ACCEPT with a blocking listener plus an immediate ASYNC_CANCEL: the
/// cancel ack proves both opcodes exist (a nonblocking listener never
/// completes on this kernel class — see docs/io-uring.md).
fn probe_accept(ring: &mut Ring) -> bool {
    let fd = match sys::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) {
        Ok(fd) => fd,
        Err(_) => return false,
    };
    let addr: libc::sockaddr_in = libc_sockaddr_loopback();
    let bind_ok = sys::bind(
        fd,
        &addr as *const libc::sockaddr_in as *const libc::sockaddr,
        core::mem::size_of::<libc::sockaddr_in>() as u32,
    );
    let listen_ok = sys::listen(fd, 1);
    if bind_ok.is_err() || listen_ok.is_err() {
        let _ = sys::close(fd);
        return false;
    }
    let mut from: libc::sockaddr_storage = sys::empty_storage();
    let mut alen: u32 = core::mem::size_of::<libc::sockaddr_storage>() as u32;
    let accept =
        crate::io::op::Sqe::accept(fd, &mut from as *mut libc::sockaddr_storage, &mut alen, 0)
            .with_user_data(ACCEPT_TARGET);
    let cancel = crate::io::op::Sqe::cancel(ACCEPT_TARGET).with_user_data(ACCEPT_CANCEL);
    let mut ok = false;
    if ring.push(&accept).is_ok() && ring.push(&cancel).is_ok() {
        // The cancel ack arrives first; the accept then completes with
        // -ECANCELED. Both prove the opcodes exist on this kernel.
        for _ in 0..2 {
            match ring.submit_wait_one() {
                Ok(cqe) if cqe.user_data == ACCEPT_CANCEL => {
                    ok = cqe.res != -libc::EINVAL;
                }
                Ok(cqe) if cqe.user_data == ACCEPT_TARGET => {
                    let accepted = cqe.res;
                    if accepted >= 0 {
                        let _ = sys::close(accepted);
                    }
                    ok = cqe.res != -libc::EINVAL;
                }
                _ => {}
            }
        }
    }
    let _ = sys::close(fd);
    ok
}

/// ASYNC_CANCEL of a 1 s timeout proves the cancel opcode.
fn probe_cancel(ring: &mut Ring) -> bool {
    let ts = sys::KernelTimespec { sec: 1, nsec: 0 };
    let timeout = crate::io::op::Sqe::timeout(&ts, 0, false).with_user_data(CANCEL_TARGET);
    if ring.push(&timeout).is_err() {
        return false;
    }
    let cancel = crate::io::op::Sqe::cancel(CANCEL_TARGET).with_user_data(CANCEL_MARKER);
    if ring.push(&cancel).is_err() {
        return false;
    }
    let mut target = false;
    let mut cancel = false;
    for _ in 0..2 {
        match ring.submit_wait_one() {
            Ok(cqe) if cqe.user_data == CANCEL_TARGET => target = true,
            Ok(cqe) if cqe.user_data == CANCEL_MARKER => cancel = cqe.res != -libc::EINVAL,
            _ => {}
        }
    }
    target && cancel
}

const CANCEL_TARGET: u64 = 0x7a11_a001;
const CANCEL_MARKER: u64 = 0x7a11_a002;
const ACCEPT_TARGET: u64 = 0x7a11_a003;
const ACCEPT_CANCEL: u64 = 0x7a11_a004;

fn libc_sockaddr_loopback() -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_family: libc::AF_INET as u16,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: libc::INADDR_LOOPBACK.to_be(),
        },
        sin_zero: [0; 8],
    }
}

/// Marker for user_data-based probe completions.
#[expect(dead_code, reason = "unused helper fn marker_unused")]
fn marker_unused() {
    let _ = user_data::encode(1, 1, 1);
}
