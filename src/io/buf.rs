//! Fixed packet buffer pool (plan section 7.2, file `buf.rs`).
//!
//! Every buffer handed to the kernel comes from a bounded pool of fixed
//! 4 KiB slots backed by individually boxed arrays (stable addresses, so
//! the msghdr built around one stays valid until its CQE). Dropping a guard frees its bytes. The submitter must call
//! `BufPool::release` once after dropping it, only after its CQE; exhausting the pool is an explicit error, never
//! unbounded growth (AGENTS.md rules 18-19).

use crate::io::IoError;

/// One packet buffer slot size (fits the largest UDP DNS payload).
pub const BUF_SIZE: usize = 4096;

/// A pooled buffer guard.
#[derive(Debug)]
pub struct BufGuard {
    buf: Box<[u8; BUF_SIZE]>,
}

impl BufGuard {
    /// Mutable access to the packet bytes.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.buf.as_mut_slice()
    }

    /// Read access to the packet bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.buf.as_slice()
    }

    /// The raw pointer used when building SQEs; valid as long as the guard
    /// is alive and not moved *into* the kernel... the boxed array address
    /// never changes (AGENTS.md rule 3).
    #[must_use]
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.buf.as_mut_ptr()
    }

    /// The iovec for this buffer.
    pub fn iovec(&mut self, len: usize) -> libc::iovec {
        libc::iovec {
            iov_base: self.buf.as_mut_ptr().cast(),
            iov_len: len,
        }
    }
}

/// A bounded pool that hands out [`BufGuard`]s.
#[derive(Debug)]
pub struct BufPool {
    /// Total capacity handed out so far.
    issued: usize,
    /// Capacity bound.
    max: usize,
}

impl BufPool {
    /// A pool capped at `max` buffers.
    #[must_use]
    pub fn new(max: usize) -> Self {
        BufPool { issued: 0, max }
    }

    /// Allocates one buffer, failing when the cap is hit.
    ///
    /// # Errors
    /// Returns [`IoError::Ring`] when the pool is exhausted.
    pub fn alloc(&mut self) -> Result<BufGuard, IoError> {
        if self.issued >= self.max {
            return Err(IoError::Ring(format!(
                "packet buffer pool exhausted (cap {})",
                self.max
            )));
        }
        self.issued += 1;
        Ok(BufGuard {
            buf: Box::new([0u8; BUF_SIZE]),
        })
    }

    /// Returns one buffer (its guard dropped elsewhere).
    pub fn release(&mut self) {
        self.issued = self.issued.saturating_sub(1);
    }

    /// Buffers currently handed out.
    #[must_use]
    pub fn in_use(&self) -> usize {
        self.issued
    }
}
