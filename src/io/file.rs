//! Ring-level file operations (plan section 7.6, file `file.rs`).
//!
//! This is mechanism only: typed ring operations for `openat`, positional
//! `read`/`write`, `fsync`, `statx` and `close`. Policy (the `FileOps`
//! trait, segment lifecycle, UBIFS rules) lives in `src/storage` (plan
//! section 9.1).
//!
//! The blocking form here is used by the storage worker thread (T1) whose
//! ring B serializes submit-and-wait calls; the synchronous wait happens
//! through `io_uring_enter` on the same ring, so every byte still crosses
//! the ring (plan section 5.2: "the synchronous calls simply submit-and-wait
//! on Ring B inside T1").

use crate::io::op::Sqe;
use crate::io::ring::Ring;
use crate::io::IoError;

/// Marker `user_data` for blocking ring calls (single outstanding op at a
/// time on a serialized ring, so one marker suffices).
const MARK: u64 = 0x5d5a_0001;

/// Blocking, single-op ring wrapper used by the storage worker.
#[derive(Debug)]
pub struct BlockingRing {
    ring: Ring,
}

impl BlockingRing {
    /// Creates the blocking ring (plan section 3.4: storage ring depth 32).
    ///
    /// # Errors
    /// Returns the ring setup error.
    pub fn new() -> Result<Self, IoError> {
        Ok(BlockingRing {
            ring: Ring::new(32, None)?,
        })
    }

    fn do_op(&mut self, sqe: Sqe) -> Result<i32, IoError> {
        let sqe = sqe.with_user_data(MARK);
        self.ring.push(&sqe)?;
        match self.ring.submit_wait_one() {
            Ok(cqe) if cqe.user_data == MARK => Ok(cqe.res),
            Ok(_) => Err(IoError::Ring("blocking marker mismatch".into())),
            Err(e) => Err(e),
        }
    }

    /// `openat` and returns the new fd.
    ///
    /// # Errors
    /// Returns the op error (negative errno as text).
    pub fn open(&mut self, path: &std::path::Path, flags: i32, mode: u32) -> Result<i32, IoError> {
        let mut cpath = path.as_os_str().as_encoded_bytes().to_vec();
        cpath.push(0);
        let cpath: Box<[u8]> = cpath.into_boxed_slice();
        let sqe = Sqe::openat(-100, cpath.as_ptr(), flags as u32, mode);
        let res = self.do_op(sqe)?;
        if res < 0 {
            return Err(IoError::Syscall("openat", -res));
        }
        Ok(res)
    }

    /// Positional read into `buf`; returns the byte count.
    ///
    /// # Errors
    /// Returns the op error.
    pub fn read_at(&mut self, fd: i32, buf: &mut [u8], offset: u64) -> Result<usize, IoError> {
        let sqe = Sqe::read(fd, buf.as_mut_ptr(), buf.len() as u32, offset);
        let res = self.do_op(sqe)?;
        if res < 0 {
            return Err(IoError::Syscall("read", -res));
        }
        Ok(res as usize)
    }

    /// Positional write from `buf`; returns the byte count.
    ///
    /// # Errors
    /// Returns the op error.
    pub fn write_at(&mut self, fd: i32, buf: &[u8], offset: u64) -> Result<usize, IoError> {
        let sqe = Sqe::write(fd, buf.as_ptr(), buf.len() as u32, offset);
        let res = self.do_op(sqe)?;
        if res < 0 {
            return Err(IoError::Syscall("write", -res));
        }
        Ok(res as usize)
    }

    /// Full `fsync` of the fd.
    ///
    /// # Errors
    /// Returns the op error.
    pub fn fsync(&mut self, fd: i32) -> Result<(), IoError> {
        let sqe = Sqe::fsync(fd, false);
        let res = self.do_op(sqe)?;
        if res < 0 {
            return Err(IoError::Syscall("fsync", -res));
        }
        Ok(())
    }

    /// `statx` on a path into `out` (raw statx layout, 144 bytes).
    ///
    /// # Errors
    /// Returns the op error.
    pub fn statx(&mut self, path: &std::path::Path, out: &mut [u8; 144]) -> Result<(), IoError> {
        let mut cpath = path.as_os_str().as_encoded_bytes().to_vec();
        cpath.push(0);
        let cpath: Box<[u8]> = cpath.into_boxed_slice();
        let sqe = Sqe::statx(
            -100,
            cpath.as_ptr(),
            libc::STATX_BASIC_STATS as u32,
            out.as_mut_ptr(),
        );
        let res = self.do_op(sqe)?;
        if res < 0 {
            return Err(IoError::Syscall("statx", -res));
        }
        Ok(())
    }

    /// Closes an fd through the ring.
    ///
    /// # Errors
    /// Returns the op error.
    pub fn close_fd(&mut self, fd: i32) -> Result<(), IoError> {
        let sqe = Sqe::close(fd);
        let res = self.do_op(sqe)?;
        if res < 0 {
            return Err(IoError::Syscall("close", -res));
        }
        Ok(())
    }

    /// Writes an eventfd wakeup (used by the storage worker to signal the
    /// reactor; the write itself goes through the ring, plan section 5.2).
    ///
    /// # Errors
    /// Returns the op error.
    pub fn write_eventfd(&mut self, fd: i32) -> Result<(), IoError> {
        let counter: u64 = 1;
        let sqe = Sqe::write(
            fd,
            &counter as *const u64 as *const u8,
            core::mem::size_of::<u64>() as u32,
            0,
        );
        let res = self.do_op(sqe)?;
        if res < 0 {
            return Err(IoError::Syscall("eventfd write", -res));
        }
        Ok(())
    }

    /// The underlying ring fd (for diagnostics).
    #[must_use]
    pub fn fd(&self) -> i32 {
        self.ring.fd()
    }
}

/// Extracts a `u64` field from a raw statx buffer at the given byte offset.
#[must_use]
pub fn statx_u64(buf: &[u8; 144], offset: usize) -> u64 {
    let mut tmp = [0u8; 8];
    if offset + 8 <= buf.len() {
        tmp.copy_from_slice(&buf[offset..offset + 8]);
    }
    u64::from_le_bytes(tmp)
}

/// Extracts the file size (`stx_size`, offset 40 in `struct statx`).
#[must_use]
pub fn statx_size(buf: &[u8; 144]) -> u64 {
    statx_u64(buf, 40)
}

/// Extracts the mtime seconds (`stx_mtime.tv_sec`, offset 88).
#[must_use]
pub fn statx_mtime_sec(buf: &[u8; 144]) -> u64 {
    statx_u64(buf, 88)
}

const _: () = {
    // statx layout sanity: stx_mask(4) blksize(4) attributes(8) ... size at 40
    // (u64), mtime sec at 88 (u64) — see uapi linux/stat.h.
};
