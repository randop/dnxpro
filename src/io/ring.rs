//! SQ/CQ ring management (plan section 7.2, file `ring.rs`).
//!
//! One `Ring` per thread that performs I/O; the type is `!Send` by design
//! (it owns raw mmap pointers). Submissions are batched and flushed with one
//! `io_uring_enter` per loop iteration, which also waits for at least one
//! completion. The `user_data` layout is `kind:8 | generation:24 | slot:32`
//! (plan section 7.2) and is set by the submitter; this layer treats it as
//! opaque.
//!
//! Buffer ownership invariant (plan section 7.2, AGENTS.md rule 3): a buffer
//! submitted to the kernel is owned by the kernel until its CQE is reaped,
//! including after cancellation. This layer never touches submitted buffers;
//! the invariant is enforced by the op submitters (the reactor slot table
//! and the socket handlers).

use crate::io::sys::{self, Cqe, IoUringParams, CQE_SIZE, SQE_SIZE};
use crate::io::{IoError, Sqe};
use std::sync::atomic::{AtomicU32, Ordering};

/// A raw, single-owner io_uring ring.
#[derive(Debug)]
pub struct Ring {
    fd: i32,
    params: IoUringParams,
    sq_mmap: *mut u8,
    sq_mmap_len: usize,
    cq_mmap: *mut u8,
    cq_mmap_len: usize,
    sqes_mmap: *mut u8,
    sqes_mmap_len: usize,
    /// SQ head as last seen from the kernel (our tail is authoritative).
    sq_cached_head: u32,
    /// Our SQ tail (monotonic; the shared copy is written on flush).
    sq_tail: u32,
    /// CQ tail as last seen from the kernel.
    cq_cached_tail: u32,
    /// Our CQ head (monotonic; the shared copy is written on advance).
    cq_head: u32,
    /// Entries reported by the kernel for the SQ.
    sq_entries: u32,
    /// Entries reported by the kernel for the CQ.
    cq_entries: u32,
}

// SAFETY-BOUNDARY: all pointer dereferences are in unsafe blocks below, each
// covered by a SAFETY comment naming the invariant (mmap region valid for
// the ring lifetime; indices masked to the ring size). Raw pointers keep the
// type !Send/!Sync by construction; never implement Send/Sync for it
// (AGENTS.md rule 5).

impl Ring {
    /// Creates a ring. `cq_entries` of `None` lets the kernel choose.
    ///
    /// # Errors
    /// Returns [`IoError::Syscall`] when setup or mmap fails; the stage is
    /// included.
    pub fn new(sq_depth: u32, cq_entries: Option<u32>) -> Result<Self, IoError> {
        let (fd, params) = sys::io_uring_setup(sq_depth, cq_entries)
            .map_err(|errno| IoError::Syscall("io_uring_setup", errno))?;
        let sq_entries = params.sq_entries;
        let cq_entries_k = params.cq_entries;
        let sq_len = params.sq_off.array as usize + sq_entries as usize * 4;
        let cq_len = params.cq_off.cqes as usize + cq_entries_k as usize * CQE_SIZE;
        let sqes_len = sq_entries as usize * SQE_SIZE;

        let sq_map = sys::mmap(
            sq_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_POPULATE,
            fd,
            sys::mmap_off::SQ_RING,
        )
        .map_err(|errno| {
            let _ = sys::close(fd);
            IoError::Syscall("mmap sq", errno)
        })?;
        let cq_map = sys::mmap(
            cq_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_POPULATE,
            fd,
            sys::mmap_off::CQ_RING,
        )
        .map_err(|errno| {
            let _ = sys::munmap(sq_map, sq_len);
            let _ = sys::close(fd);
            IoError::Syscall("mmap cq", errno)
        })?;
        let sqes_map = sys::mmap(
            sqes_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_POPULATE,
            fd,
            sys::mmap_off::SQES,
        )
        .map_err(|errno| {
            let _ = sys::munmap(sq_map, sq_len);
            let _ = sys::munmap(cq_map, cq_len);
            let _ = sys::close(fd);
            IoError::Syscall("mmap sqes", errno)
        })?;

        Ok(Ring {
            fd,
            params,
            sq_mmap: sq_map,
            sq_mmap_len: sq_len,
            cq_mmap: cq_map,
            cq_mmap_len: cq_len,
            sqes_mmap: sqes_map,
            sqes_mmap_len: sqes_len,
            sq_cached_head: 0,
            sq_tail: 0,
            cq_cached_tail: 0,
            cq_head: 0,
            sq_entries,
            cq_entries: cq_entries_k,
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
        self.params.features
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

    /// Number of SQEs queued but not yet flushed.
    #[must_use]
    pub fn queued(&self) -> u32 {
        self.sq_tail.wrapping_sub(self.sq_cached_head)
    }

    fn sq_field_u32(&self, offset: u32) -> *mut u32 {
        // Derived pointer helper; callers keep it inside the mapped SQ
        // region by using only kernel-documented offsets.
        let p = self.sq_mmap.wrapping_add(offset as usize);
        p.cast::<u32>()
    }

    fn cq_field_u32(&self, offset: u32) -> *mut u32 {
        // Derived pointer helper; callers keep it inside the mapped CQ
        // region by using only kernel-documented offsets.
        let p = self.cq_mmap.wrapping_add(offset as usize);
        p.cast::<u32>()
    }

    fn sq_mask(&self) -> u32 {
        self.sq_entries.wrapping_sub(1)
    }

    fn cq_mask(&self) -> u32 {
        self.cq_entries.wrapping_sub(1)
    }

    fn read_sq_head(&self) -> u32 {
        let p = self.sq_field_u32(self.params.sq_off.head);
        unsafe {
            // SAFETY: the pointer is the kernel-documented head field inside
            // the mapped SQ region; aligned u32 loads cannot tear, and an
            // acquire load pairs with the kernel's release stores.
            (&*p.cast::<AtomicU32>()).load(Ordering::Acquire)
        }
    }

    fn write_sq_tail_shared(&self, value: u32) {
        let p = self.sq_field_u32(self.params.sq_off.tail);
        unsafe {
            // SAFETY: the app-owned SQ tail inside the mapped region; a
            // release store publishes the SQE and array slot written before
            // this call.
            (&*p.cast::<AtomicU32>()).store(value, Ordering::Release);
        }
    }

    fn write_sq_array_slot(&self, index: u32, value: u32) {
        let p = self.sq_field_u32(self.params.sq_off.array);
        unsafe {
            // SAFETY: the index array inside the mapped SQ region; the
            // index is masked to the ring size so the write stays in
            // bounds.
            let slot = p.wrapping_add((index & self.sq_mask()) as usize);
            *slot = value;
        }
    }

    fn write_sqe(&self, index: u32, sqe: &Sqe) {
        unsafe {
            // SAFETY: `sqes_mmap` covers `sq_entries * SQE_SIZE` bytes; the
            // index is masked to the ring size; the plain copy is published
            // by the release store of the SQ tail afterwards.
            let slot = self
                .sqes_mmap
                .wrapping_add((index & self.sq_mask()) as usize * SQE_SIZE);
            core::ptr::copy_nonoverlapping(sqe.as_bytes().as_ptr(), slot, SQE_SIZE);
        }
    }

    fn read_cq_tail(&self) -> u32 {
        let p = self.cq_field_u32(self.params.cq_off.tail);
        unsafe {
            // SAFETY: kernel-written CQ tail inside the mapped region; an
            // acquire load pairs with the kernel's release store so the
            // CQE contents are visible before the tail value.
            (&*p.cast::<AtomicU32>()).load(Ordering::Acquire)
        }
    }

    fn write_cq_head(&self, value: u32) {
        let p = self.cq_field_u32(self.params.cq_off.head);
        unsafe {
            // SAFETY: the app-owned CQ head inside the mapped region; a
            // release store hands the slots back to the kernel only after
            // the CQEs were read.
            (&*p.cast::<AtomicU32>()).store(value, Ordering::Release);
        }
    }

    fn read_cq_overflow(&self) -> u32 {
        let p = self.cq_field_u32(self.params.cq_off.overflow);
        unsafe {
            // SAFETY: kernel-written overflow counter inside the mapped
            // CQ region.
            (&*p.cast::<AtomicU32>()).load(Ordering::Relaxed)
        }
    }

    fn read_cq(&self, index: u32) -> Cqe {
        unsafe {
            // SAFETY: the CQE array starts at the kernel-documented `cqes`
            // offset and spans `cq_entries * CQE_SIZE` bytes inside the
            // mapped region; the index is masked to the ring size.
            let base = self.cq_mmap.wrapping_add(self.params.cq_off.cqes as usize);
            let slot = base.wrapping_add((index & self.cq_mask()) as usize * CQE_SIZE);
            let mut out = Cqe {
                user_data: 0,
                res: 0,
                flags: 0,
            };
            core::ptr::copy_nonoverlapping(slot, &mut out as *mut Cqe as *mut u8, CQE_SIZE);
            out
        }
    }

    /// Queues one SQE; its `user_data` must already be set.
    ///
    /// # Errors
    /// Returns [`IoError::Ring`] if the SQ is full (flush first).
    pub fn push(&mut self, sqe: &Sqe) -> Result<(), IoError> {
        if self.queued() >= self.sq_entries {
            return Err(IoError::Ring("submission queue full".into()));
        }
        let index = self.sq_tail;
        self.write_sqe(index, sqe);
        self.write_sq_array_slot(index, index & self.sq_mask());
        self.sq_tail = index.wrapping_add(1);
        Ok(())
    }

    /// Flushes queued SQEs and optionally waits for completions.
    ///
    /// With `min_complete == 0` this is a submit-only flush; with
    /// `min_complete > 0` it also blocks until that many completions are
    /// visible (`IORING_ENTER_GETEVENTS`).
    ///
    /// # Errors
    /// Returns [`IoError::Syscall`] on failure; `-EINTR` is retried.
    pub fn flush_and_wait(&mut self, min_complete: u32) -> Result<(), IoError> {
        self.sq_cached_head = self.read_sq_head();
        let to_submit = self.sq_tail.wrapping_sub(self.sq_cached_head);
        let wants_events = min_complete > 0;
        if to_submit == 0 && !wants_events {
            return Ok(());
        }
        self.write_sq_tail_shared(self.sq_tail);
        let flags = u32::from(wants_events) * sys::enter_flags::GETEVENTS;
        loop {
            match sys::io_uring_enter(self.fd, to_submit, min_complete, flags) {
                Ok(_) => {
                    self.sq_cached_head = self.read_sq_head();
                    return Ok(());
                }
                Err(errno) if errno == libc::EINTR => continue,
                Err(errno) => return Err(IoError::Syscall("io_uring_enter", errno)),
            }
        }
    }

    /// Number of completions available without entering the kernel.
    #[must_use]
    pub fn ready(&self) -> u32 {
        self.read_cq_tail().wrapping_sub(self.cq_head)
    }

    /// Reaps up to `out.len()` completions into `out`, returning the count.
    ///
    /// The caller must call [`Ring::advance`] with the returned count after
    /// processing the entries.
    #[must_use]
    pub fn reap(&mut self, out: &mut [Cqe]) -> usize {
        let tail = self.read_cq_tail();
        self.cq_cached_tail = tail;
        let available = tail.wrapping_sub(self.cq_head);
        let count = (available as usize).min(out.len());
        for i in 0..count {
            out[i] = self.read_cq(self.cq_head.wrapping_add(i as u32));
        }
        count
    }

    /// Publishes `count` reaped completions to the kernel.
    pub fn advance(&mut self, count: usize) {
        self.cq_head = self.cq_head.wrapping_add(count as u32);
        self.write_cq_head(self.cq_head);
    }

    /// CQ overflow counter (nonzero means completions were dropped on a
    /// pre-NODROP kernel; fatal in tests, plan section 7.2).
    #[must_use]
    pub fn overflow(&self) -> u32 {
        self.read_cq_overflow()
    }

    /// Blocking helper for the storage ring: flushes submissions, waits for
    /// one completion and returns it.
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

impl Drop for Ring {
    fn drop(&mut self) {
        // Destructors never fail (AGENTS.md); best-effort teardown.
        let _ = sys::munmap(self.sqes_mmap, self.sqes_mmap_len);
        let _ = sys::munmap(self.cq_mmap, self.cq_mmap_len);
        let _ = sys::munmap(self.sq_mmap, self.sq_mmap_len);
        let _ = sys::close(self.fd);
    }
}
