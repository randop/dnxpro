//! Typed SQE builders (plan section 7.2, file `op.rs`).
//!
//! The SQE is a 64-byte little struct whose field placement the kernel ABI
//! fixes. It is built as raw bytes written at documented offsets so that
//! compiler layout choices cannot desynchronize us from the uapi. Layouts
//! verified against the running 5.10 kernel by `scripts/iouring_probe.c`
//! and `tests/io_ring_probe.rs`:
//!
//! * `RECVMSG`/`SENDMSG`: `addr = msghdr*`, `len = 1`, flags at byte 28.
//! * `ACCEPT` (Tier A, 5.10): `addr = sockaddr*`, `off = &socklen_t`,
//!   accept flags at byte 28. Newer kernels read the socklen pointer from
//!   byte offset 48 (`addr2`); this build targets Tier A and documents the
//!   difference in `docs/io-uring.md`.
//! * `OPENAT`: `fd = dirfd`, `addr = path`, `len = mode`, flags at byte 28.
//! * `STATX` (Tier A, 5.10): `addr = path`, `len = mask`,
//!   `off = &statx_buffer`, flags at byte 28.
//! * `READ`/`WRITE`: `addr = buf`, `len`, `off = offset`.
//! * `CONNECT`: `addr = sockaddr*`, `len = addrlen`.

use crate::io::sys::{self, opcode, KernelTimespec};

/// A 64-byte submission queue entry under construction.
#[derive(Clone, Copy, Debug)]
pub struct Sqe {
    bytes: [u8; 64],
}

impl Default for Sqe {
    fn default() -> Self {
        Sqe { bytes: [0; 64] }
    }
}

impl Sqe {
    /// The raw bytes to copy into the SQE mmap.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.bytes
    }

    /// Mutable raw bytes for carefully-verified ABI experiments.
    ///
    /// # Safety
    /// The caller must keep the SQE layout valid for the opcode.
    pub unsafe fn as_bytes_mut(&mut self) -> &mut [u8; 64] {
        &mut self.bytes
    }

    fn put_u8(&mut self, offset: usize, value: u8) {
        self.bytes[offset] = value;
    }

    fn put_u16(&mut self, offset: usize, value: u16) {
        self.bytes[offset..offset + 2].copy_from_slice(&value.to_ne_bytes());
    }

    fn put_i32(&mut self, offset: usize, value: i32) {
        self.bytes[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
    }

    fn put_u32(&mut self, offset: usize, value: u32) {
        self.bytes[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
    }

    fn put_u64(&mut self, offset: usize, value: u64) {
        self.bytes[offset..offset + 8].copy_from_slice(&value.to_ne_bytes());
    }

    /// Byte offset of the per-op flags union (uapi: `rw_flags`,
    /// `msg_flags`, `timeout_flags`, `accept_flags`, `open_flags`, ...).
    const OP_FLAGS_OFFSET: usize = 28;

    fn set_opcode(&mut self, op: u8) -> &mut Self {
        self.put_u8(0, op);
        self
    }

    /// Sets the `user_data` (kind | generation | slot).
    pub fn with_user_data(mut self, user_data: u64) -> Self {
        self.put_u64(32, user_data);
        self
    }

    /// Sets SQE flags (e.g. `IOSQE_IO_LINK`).
    pub fn with_flags(mut self, flags: u8) -> Self {
        self.put_u8(1, flags);
        self
    }

    // --- op builders -----------------------------------------------------

    /// `IORING_OP_NOP`.
    #[must_use]
    pub fn nop() -> Self {
        let mut sqe = Sqe::default();
        sqe.set_opcode(opcode::NOP);
        sqe
    }

    /// `IORING_OP_TIMEOUT` for a relative or absolute deadline.
    ///
    /// The timespec must stay valid until the CQE is reaped (AGENTS.md
    /// rule 3); the reactor timer slab owns it.
    ///
    /// `count` must be at least 1 on the 5.10-class kernels this build
    /// targets (a zero count is rejected with `-EINVAL`; verified
    /// empirically — see docs/io-uring.md). With `count = 1` the timer
    /// behaves as a pure deadline: unrelated completions do not fire it
    /// early on this kernel, which the reactor tests pin.
    #[must_use]
    pub fn timeout(ts: &KernelTimespec, count: u32, absolute: bool) -> Self {
        let mut sqe = Sqe::default();
        sqe.set_opcode(opcode::TIMEOUT);
        sqe.put_u64(16, ts as *const KernelTimespec as u64);
        sqe.put_u32(24, count.max(1));
        let mut flags = 0u32;
        if absolute {
            flags |= sys::op_flags::TIMEOUT_ABS;
        }
        sqe.put_u32(Self::OP_FLAGS_OFFSET, flags);
        sqe
    }

    /// `IORING_OP_TIMEOUT_REMOVE` by the target's `user_data`.
    #[must_use]
    pub fn timeout_remove(target_user_data: u64) -> Self {
        let mut sqe = Sqe::default();
        sqe.set_opcode(opcode::TIMEOUT_REMOVE);
        sqe.put_u64(16, target_user_data);
        sqe
    }

    /// `IORING_OP_ASYNC_CANCEL` on the given `user_data`.
    #[must_use]
    pub fn cancel(target_user_data: u64) -> Self {
        let mut sqe = Sqe::default();
        sqe.set_opcode(opcode::ASYNC_CANCEL);
        sqe.put_u64(16, target_user_data);
        sqe
    }

    /// `IORING_OP_ACCEPT` (Tier A: socklen pointer in `off`).
    ///
    /// `addr` and `addr_len` must stay valid until the CQE is reaped.
    #[must_use]
    pub fn accept(
        fd: i32,
        addr: *mut libc::sockaddr_storage,
        addr_len: *mut u32,
        flags: u32,
    ) -> Self {
        let mut sqe = Sqe::default();
        sqe.set_opcode(opcode::ACCEPT);
        sqe.put_i32(4, fd);
        sqe.put_u64(16, addr as u64);
        sqe.put_u64(8, addr_len as u64);
        sqe.put_u32(Self::OP_FLAGS_OFFSET, flags);
        sqe
    }

    /// `IORING_OP_CONNECT`.
    ///
    /// The sockaddr must stay valid until the CQE is reaped.
    #[must_use]
    pub fn connect(fd: i32, addr: *const libc::sockaddr, len: u32) -> Self {
        let mut sqe = Sqe::default();
        sqe.set_opcode(opcode::CONNECT);
        sqe.put_i32(4, fd);
        sqe.put_u64(16, addr as u64);
        sqe.put_u32(24, len);
        sqe
    }

    /// `IORING_OP_RECVMSG`.
    ///
    /// The msghdr, its iovecs and all buffers must stay valid until the CQE
    /// is reaped.
    #[must_use]
    pub fn recvmsg(fd: i32, msg: *mut libc::msghdr, flags: u32) -> Self {
        let mut sqe = Sqe::default();
        sqe.set_opcode(opcode::RECVMSG);
        sqe.put_i32(4, fd);
        sqe.put_u64(16, msg as u64);
        sqe.put_u32(24, 1);
        sqe.put_u32(Self::OP_FLAGS_OFFSET, flags);
        sqe
    }

    /// `IORING_OP_SENDMSG`.
    ///
    /// The msghdr, its iovecs and all buffers must stay valid until the CQE
    /// is reaped.
    #[must_use]
    pub fn sendmsg(fd: i32, msg: *const libc::msghdr, flags: u32) -> Self {
        let mut sqe = Sqe::default();
        sqe.set_opcode(opcode::SENDMSG);
        sqe.put_i32(4, fd);
        sqe.put_u64(16, msg as u64);
        sqe.put_u32(24, 1);
        sqe.put_u32(Self::OP_FLAGS_OFFSET, flags);
        sqe
    }

    /// `IORING_OP_READ` (positional).
    ///
    /// The buffer must stay valid until the CQE is reaped.
    #[must_use]
    pub fn read(fd: i32, buf: *mut u8, len: u32, offset: u64) -> Self {
        let mut sqe = Sqe::default();
        sqe.set_opcode(opcode::READ);
        sqe.put_i32(4, fd);
        sqe.put_u64(16, buf as u64);
        sqe.put_u32(24, len);
        sqe.put_u64(8, offset);
        sqe
    }

    /// `IORING_OP_WRITE` (positional).
    ///
    /// The buffer must stay valid until the CQE is reaped.
    #[must_use]
    pub fn write(fd: i32, buf: *const u8, len: u32, offset: u64) -> Self {
        let mut sqe = Sqe::default();
        sqe.set_opcode(opcode::WRITE);
        sqe.put_i32(4, fd);
        sqe.put_u64(16, buf as u64);
        sqe.put_u32(24, len);
        sqe.put_u64(8, offset);
        sqe
    }

    /// `IORING_OP_OPENAT`.
    ///
    /// The path string must stay valid until the CQE is reaped.
    #[must_use]
    pub fn openat(dirfd: i32, path: *const u8, flags: u32, mode: u32) -> Self {
        let mut sqe = Sqe::default();
        sqe.set_opcode(opcode::OPENAT);
        sqe.put_i32(4, dirfd);
        sqe.put_u64(16, path as u64);
        sqe.put_u32(24, mode);
        sqe.put_u32(Self::OP_FLAGS_OFFSET, flags);
        sqe
    }

    /// `IORING_OP_CLOSE`.
    #[must_use]
    pub fn close(fd: i32) -> Self {
        let mut sqe = Sqe::default();
        sqe.set_opcode(opcode::CLOSE);
        sqe.put_i32(4, fd);
        sqe
    }

    /// `IORING_OP_FSYNC` (optionally data-only).
    #[must_use]
    pub fn fsync(fd: i32, data_only: bool) -> Self {
        let mut sqe = Sqe::default();
        sqe.set_opcode(opcode::FSYNC);
        sqe.put_i32(4, fd);
        let flags = u32::from(data_only) * sys::op_flags::FSYNC_DATASYNC;
        sqe.put_u32(Self::OP_FLAGS_OFFSET, flags);
        sqe
    }

    /// `IORING_OP_STATX` (Tier A: statx buffer pointer in `off`).
    ///
    /// The path and the statx buffer must stay valid until the CQE is
    /// reaped.
    #[must_use]
    pub fn statx(dirfd: i32, path: *const u8, mask: u32, buf: *mut u8) -> Self {
        let mut sqe = Sqe::default();
        sqe.set_opcode(opcode::STATX);
        sqe.put_i32(4, dirfd);
        sqe.put_u64(16, path as u64);
        sqe.put_u32(24, mask);
        sqe.put_u64(8, buf as u64);
        sqe
    }

    /// `IORING_OP_LINK_TIMEOUT`, submitted right after a linked SQE.
    ///
    /// The timespec must stay valid until the CQE is reaped.
    #[must_use]
    pub fn link_timeout(ts: &KernelTimespec) -> Self {
        let mut sqe = Sqe::default();
        sqe.set_opcode(opcode::LINK_TIMEOUT);
        sqe.put_u64(16, ts as *const KernelTimespec as u64);
        sqe
    }

    /// `IORING_OP_READ` on an eventfd/sigfd (reads 8/128 bytes).
    ///
    /// The buffer must stay valid until the CQE is reaped.
    #[must_use]
    pub fn read_fixed_size(fd: i32, buf: *mut u8, len: u32) -> Self {
        let mut sqe = Sqe::default();
        sqe.set_opcode(opcode::READ);
        sqe.put_i32(4, fd);
        sqe.put_u64(16, buf as u64);
        sqe.put_u32(24, len);
        sqe.put_u64(8, 0);
        sqe
    }

    /// `IORING_OP_READ_FIXED` (registered buffer index form).
    #[must_use]
    pub fn read_fixed(fd: i32, buf_idx: u16, len: u32, offset: u64) -> Self {
        let mut sqe = Sqe::default();
        sqe.set_opcode(opcode::READ_FIXED);
        sqe.put_i32(4, fd);
        sqe.put_u64(16, 0);
        sqe.put_u32(24, len);
        sqe.put_u64(8, offset);
        sqe.put_u16(40, buf_idx);
        sqe
    }

    /// Pads the 16-bit field at offset 42 (personality) — kept zero on
    /// Tier A; exists so the raw dump in tests is stable.
    #[must_use]
    pub fn with_personality_zero(self) -> Self {
        self
    }
}
