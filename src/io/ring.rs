//! SQ/CQ ring management (plan section 7.2, file `ring.rs`).
//!
//! The ring mechanics (setup, SQ/CQ mmap, batched enter) come from the
//! `io-uring` crate, pinned in `Cargo.toml`; this module is the single
//! wrapper the rest of `src/io` reaches the ring through (AGENTS.md
//! rule 7: no raw `io_uring_*` syscalls elsewhere). The crate is
//! `Send + Sync`, but a `Ring` is single-owner by design (rule 5), so
//! the wrapper is `!Send`/`!Sync` via a raw-pointer marker and never
//! gains `Send`/`Sync` impls.
//!
//! Submissions are batched and flushed with one enter per loop
//! iteration, which also waits for at least one completion. The
//! `user_data` layout is `kind:8 | generation:24 | slot:32` (plan
//! section 7.2) and is set by the submitter; this layer treats it as
//! opaque.
//!
//! Buffer ownership invariant (plan section 7.2, AGENTS.md rule 3): a
//! buffer submitted to the kernel is owned by the kernel until its CQE
//! is reaped, including after cancellation. This layer never touches
//! submitted buffers; the invariant is enforced by the op submitters
//! (the reactor slot table and the socket handlers).

use crate::io::sys::Cqe;
use crate::io::{IoError, Sqe};
use io_uring::cqueue;
use io_uring::squeue;
use std::marker::PhantomData;
use std::os::fd::AsRawFd as _;

/// `IORING_FEAT_*` bits (kernel `io_uring_params.features`), reconstructed
/// from the crate's `Parameters` predicates. `REG_REG_RING` (1 << 13)
/// and `RW_ATTR` (1 << 16) have no predicate in io-uring 0.7.17 and read
/// as clear; the tier logic only consumes `NODROP`.
mod feat {
    pub(super) const SINGLE_MMAP: u32 = 1 << 0;
    pub(super) const NODROP: u32 = 1 << 1;
    pub(super) const SUBMIT_STABLE: u32 = 1 << 2;
    pub(super) const RW_CUR_POS: u32 = 1 << 3;
    pub(super) const CUR_PERSONALITY: u32 = 1 << 4;
    pub(super) const FAST_POLL: u32 = 1 << 5;
    pub(super) const POLL_32BITS: u32 = 1 << 6;
    pub(super) const SQPOLL_NONFIXED: u32 = 1 << 7;
    pub(super) const EXT_ARG: u32 = 1 << 8;
    pub(super) const NATIVE_WORKERS: u32 = 1 << 9;
    pub(super) const RSRC_TAGS: u32 = 1 << 10;
    pub(super) const CQE_SKIP: u32 = 1 << 11;
    pub(super) const LINKED_FILE: u32 = 1 << 12;
    pub(super) const RECVSEND_BUNDLE: u32 = 1 << 14;
    pub(super) const MIN_TIMEOUT: u32 = 1 << 15;
    pub(super) const NO_IOWAIT: u32 = 1 << 17;
}

fn feature_bits(params: &io_uring::Parameters) -> u32 {
    let mut bits = 0;
    if params.is_feature_single_mmap() {
        bits |= feat::SINGLE_MMAP;
    }
    if params.is_feature_nodrop() {
        bits |= feat::NODROP;
    }
    if params.is_feature_submit_stable() {
        bits |= feat::SUBMIT_STABLE;
    }
    if params.is_feature_rw_cur_pos() {
        bits |= feat::RW_CUR_POS;
    }
    if params.is_feature_cur_personality() {
        bits |= feat::CUR_PERSONALITY;
    }
    if params.is_feature_fast_poll() {
        bits |= feat::FAST_POLL;
    }
    if params.is_feature_poll_32bits() {
        bits |= feat::POLL_32BITS;
    }
    if params.is_feature_sqpoll_nonfixed() {
        bits |= feat::SQPOLL_NONFIXED;
    }
    if params.is_feature_ext_arg() {
        bits |= feat::EXT_ARG;
    }
    if params.is_feature_native_workers() {
        bits |= feat::NATIVE_WORKERS;
    }
    if params.is_feature_resource_tagging() {
        bits |= feat::RSRC_TAGS;
    }
    if params.is_feature_skip_cqe_on_success() {
        bits |= feat::CQE_SKIP;
    }
    if params.is_feature_linked_file() {
        bits |= feat::LINKED_FILE;
    }
    if params.is_feature_recvsend_bundle() {
        bits |= feat::RECVSEND_BUNDLE;
    }
    if params.is_feature_min_timeout() {
        bits |= feat::MIN_TIMEOUT;
    }
    if params.is_feature_no_iowait() {
        bits |= feat::NO_IOWAIT;
    }
    bits
}

fn syscall_error(stage: &'static str, e: &std::io::Error) -> IoError {
    IoError::Syscall(stage, e.raw_os_error().unwrap_or(libc::EIO))
}

/// A single-owner io_uring ring backed by the `io-uring` crate.
///
/// `!Send`/`!Sync` by construction (see the module docs); the marker
/// field also keeps the type from accidentally becoming shareable if
/// the crate's bounds change.
pub struct Ring {
    inner: io_uring::IoUring<squeue::Entry, cqueue::Entry>,
    fd: i32,
    features_bits: u32,
    sq_entries: u32,
    cq_entries: u32,
    _not_send: PhantomData<*mut ()>,
}

impl core::fmt::Debug for Ring {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Ring")
            .field("fd", &self.fd)
            .field("features", &self.features_bits)
            .field("sq_entries", &self.sq_entries)
            .field("cq_entries", &self.cq_entries)
            .finish_non_exhaustive()
    }
}

impl Ring {
    /// Creates a ring. `cq_entries` of `None` lets the kernel choose.
    ///
    /// # Errors
    /// Returns [`IoError::Syscall`] when setup fails (stage
    /// `io_uring_setup`).
    pub fn new(sq_depth: u32, cq_entries: Option<u32>) -> Result<Self, IoError> {
        let mut builder = io_uring::IoUring::builder();
        if let Some(cq) = cq_entries {
            builder.setup_cqsize(cq);
        }
        let inner = builder
            .build(sq_depth)
            .map_err(|e| syscall_error("io_uring_setup", &e))?;
        let params = inner.params();
        Ok(Ring {
            fd: inner.as_raw_fd(),
            features_bits: feature_bits(params),
            sq_entries: params.sq_entries(),
            cq_entries: params.cq_entries(),
            inner,
            _not_send: PhantomData,
        })
    }

    /// Raw ring fd (for register operations and worker attach).
    #[must_use]
    pub fn fd(&self) -> i32 {
        self.fd
    }

    /// Kernel-reported feature bits (`IORING_FEAT_*`).
    #[must_use]
    pub fn features(&self) -> u32 {
        self.features_bits
    }

    /// SQ depth reported by the kernel.
    #[must_use]
    pub fn sq_entries(&self) -> u32 {
        self.sq_entries
    }

    /// CQ depth reported by the kernel.
    #[must_use]
    pub fn cq_entries(&self) -> u32 {
        self.cq_entries
    }

    /// Number of SQEs queued but not yet submitted.
    #[must_use]
    pub fn queued(&mut self) -> u32 {
        self.inner.submission().len().min(u32::MAX as usize) as u32
    }

    /// Fills `probe` from `IORING_REGISTER_PROBE` (capability-tier
    /// detection, plan section 7.3).
    ///
    /// # Errors
    /// Returns [`IoError::Syscall`] when the register op fails.
    pub(crate) fn register_probe(
        &mut self,
        probe: &mut io_uring::register::Probe,
    ) -> Result<(), IoError> {
        self.inner
            .submitter()
            .register_probe(probe)
            .map_err(|e| syscall_error("io_uring_register", &e))
    }

    /// Queues one SQE; its `user_data` must already be set.
    ///
    /// # Errors
    /// Returns [`IoError::Ring`] if the SQ is full (flush first).
    pub fn push(&mut self, sqe: &Sqe) -> Result<(), IoError> {
        // `io_uring_sqe` is 64 bytes of plain data on every supported
        // target; the ABI equivalence with the crate's x86_64 bindings
        // on ARMv7 is proven by scripts/check-io-uring-abi.sh (rule 7).
        const _: () = assert!(core::mem::size_of::<squeue::Entry>() == 64);
        const _: () = assert!(core::mem::size_of::<Sqe>() == 64);
        let entry: squeue::Entry = unsafe {
            // SAFETY: `Entry` is `#[repr(C)]` over the 64-byte kernel
            // `io_uring_sqe` (fixed-width integer fields, no padding
            // beyond the documented reserved words); `Sqe` is our typed
            // 64-byte builder over the same layout. The copy reads only
            // the initialized `as_bytes` array.
            core::mem::transmute_copy(sqe.as_bytes())
        };
        unsafe {
            // SAFETY: push copies the entry into the SQ ring; every
            // buffer the SQE references stays owned by the caller (the
            // reactor slab) until its CQE is reaped, per rule 3 — the
            // same contract the hand-rolled ring relied on.
            self.inner
                .submission()
                .push(&entry)
                .map_err(|_| IoError::Ring("submission queue full".into()))?;
        }
        Ok(())
    }

    /// Flushes queued SQEs and optionally waits for completions.
    ///
    /// With `min_complete == 0` this is a submit-only flush; with
    /// `min_complete > 0` it also blocks until that many completions are
    /// visible. `-EINTR` is retried.
    ///
    /// # Errors
    /// Returns [`IoError::Syscall`] on failure.
    pub fn flush_and_wait(&mut self, min_complete: u32) -> Result<(), IoError> {
        loop {
            let result = if min_complete == 0 {
                self.inner.submit()
            } else {
                self.inner.submit_and_wait(min_complete as usize)
            };
            match result {
                Ok(_) => return Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(syscall_error("io_uring_enter", &e)),
            }
        }
    }

    /// Number of completions available without entering the kernel.
    #[must_use]
    pub fn ready(&mut self) -> u32 {
        self.inner.completion().len().min(u32::MAX as usize) as u32
    }

    /// Reaps up to `out.len()` completions into `out`, returning the
    /// count, and publishes the consumed CQ slots to the kernel.
    ///
    /// Entries are copied out, so the kernel may reuse the CQ slots as
    /// soon as this returns; callers process the copies.
    #[must_use]
    pub fn reap(&mut self, out: &mut [Cqe]) -> usize {
        let mut cq = self.inner.completion();
        let mut count = 0;
        for slot in out.iter_mut() {
            match cq.next() {
                Some(entry) => {
                    *slot = Cqe {
                        user_data: entry.user_data(),
                        res: entry.result(),
                        flags: entry.flags(),
                    };
                    count += 1;
                }
                None => break,
            }
        }
        cq.sync();
        count
    }

    /// Publishes `count` reaped completions to the kernel. `reap`
    /// already syncs the CQ head, so this is a harmless re-sync kept
    /// for the callers' reap/process/advance rhythm.
    pub fn advance(&mut self, _count: usize) {
        self.inner.completion().sync();
    }

    /// CQ overflow counter (nonzero means completions were dropped on a
    /// pre-NODROP kernel; fatal in tests, plan section 7.2).
    #[must_use]
    pub fn overflow(&mut self) -> u32 {
        self.inner.completion().overflow()
    }

    /// Blocking helper for the storage ring: flushes submissions, waits
    /// for one completion and returns it.
    ///
    /// # Errors
    /// Returns [`IoError::Syscall`] when the wait fails.
    pub fn submit_wait_one(&mut self) -> Result<Cqe, IoError> {
        self.flush_and_wait(1)?;
        let mut single = [Cqe {
            user_data: 0,
            res: 0,
            flags: 0,
        }];
        loop {
            let n = self.reap(&mut single);
            if n > 0 {
                self.advance(n);
                return Ok(single[0]);
            }
            self.flush_and_wait(1)?;
        }
    }
}
