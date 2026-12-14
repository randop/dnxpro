//! Reactor: the io_uring event loop (plan section 7.2, file `reactor.rs`).
//!
//! The reactor owns the ring, a fixed-size slot table and a registry of
//! handlers. Every submitted operation consumes one slot and carries the
//! `user_data` encoding `kind:8 | generation:24 | slot:32`. On completion the
//! generation is checked, the slot is freed (generation bumped so a late
//! completion can never be delivered to a recycled slot), and the owning
//! handler is invoked with a `&mut Reactor` so it can submit follow-up work.
//!
//! Handlers are taken out of the registry for the duration of a callback
//! (take/dispatch/restore) to make the `&mut Reactor` aliasing sound; a
//! handler that wants to remove itself sets a tombstone that the restore
//! honours.

use crate::io::ring::Ring;
use crate::io::sys::{user_data, Cqe, KernelTimespec};
use crate::io::{IoError, Sqe};
use std::time::Duration;

/// Maximum simultaneous outstanding operations (slots). Bounded by design
/// (AGENTS.md rule 18).
pub const MAX_SLOTS: usize = 512;
/// Completions reaped per iteration batch.
pub const REAP_BATCH: usize = 64;
/// Tag reserved for cancel acknowleditions delivered to the internal sink.
pub const TAG_SINK: u8 = 0;
/// Tag for cancel acks (the cancellation outcome is read from the target
/// op's own CQE, not from this one).
pub const TAG_CANCEL_ACK: u8 = 1;

/// Identifier of a registered handler.
pub type HandlerId = u32;
/// Identifier of an outstanding operation slot.
pub type SlotId = u32;

/// One in-flight operation.
#[derive(Debug, Clone)]
pub struct SlotEntry {
    generation: u32,
    owner: HandlerId,
    /// The exact `user_data` of the submitted op (used by cancel).
    user_data: u64,
    /// Embedded timespec so `IORING_OP_TIMEOUT` pointers stay valid until
    /// the CQE is reaped (AGENTS.md rule 3).
    ts: KernelTimespec,
}

/// What the reactor dispatches completions to.
pub trait Handler {
    /// One completion for `slot`; `tag` is the kind the submitter chose.
    /// `res` follows the kernel convention: positive length, 0, or negative
    /// errno.
    fn on_complete(&mut self, rt: &mut Reactor, slot: SlotId, tag: u8, res: i32, flags: u32);

    /// A short, stable description for diagnostics.
    fn name(&self) -> &'static str;
}

/// The io_uring reactor. Single-threaded; `!Send` by ownership of the ring.
pub struct Reactor {
    ring: Ring,
    slots: Box<[SlotEntry]>,
    free_slots: Vec<SlotId>,
    handlers: Vec<Option<Box<dyn Handler>>>,
    free_handlers: Vec<HandlerId>,
    dispatching: Option<HandlerId>,
    remove_dispatching: bool,
    cqe_buf: Box<[Cqe]>,
    sink: HandlerId,
    /// Live (allocated, not yet completed) slot count.
    live: u32,
    /// Counters exposed through `dnxtool status`.
    pub submissions: u64,
    /// Completions dispatched so far.
    pub completions: u64,
}

impl core::fmt::Debug for Reactor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Reactor")
            .field("live", &self.live)
            .field("submissions", &self.submissions)
            .field("completions", &self.completions)
            .finish_non_exhaustive()
    }
}

impl Reactor {
    /// Creates a reactor with a network-sized ring (plan section 3.4:
    /// SQ depth 128 for the network ring).
    ///
    /// # Errors
    /// Returns the ring-setup error.
    pub fn new() -> Result<Self, IoError> {
        Self::with_depth(128, Some(256))
    }

    /// Creates a reactor with explicit ring depths.
    ///
    /// # Errors
    /// Returns the ring-setup error.
    pub fn with_depth(sq: u32, cq: Option<u32>) -> Result<Self, IoError> {
        let ring = Ring::new(sq, cq)?;
        let slots: Box<[SlotEntry]> = (0..MAX_SLOTS as u32)
            .map(|i| SlotEntry {
                generation: i, // unique-ish start; only equality matters
                owner: 0,
                user_data: 0,
                ts: KernelTimespec::default(),
            })
            .collect();
        let free_slots: Vec<SlotId> = (0..MAX_SLOTS as u32).rev().collect();
        let mut out = Reactor {
            ring,
            slots,
            free_slots,
            handlers: Vec::new(),
            free_handlers: Vec::new(),
            dispatching: None,
            remove_dispatching: false,
            cqe_buf: vec![
                Cqe {
                    user_data: 0,
                    res: 0,
                    flags: 0,
                };
                REAP_BATCH
            ]
            .into_boxed_slice(),
            sink: 0,
            live: 0,
            submissions: 0,
            completions: 0,
        };
        // Handler 0: the internal sink that eats ack completions.
        let sink = out.add_handler(Box::new(Sink));
        out.sink = sink;
        Ok(out)
    }

    /// The raw ring fd (probe/register operations).
    #[must_use]
    pub fn ring_fd(&self) -> i32 {
        self.ring.fd()
    }

    /// The internal sink handler id (cancel/close acknowledgments).
    #[must_use]
    pub fn sink_id(&self) -> HandlerId {
        self.sink
    }

    /// Number of live outstanding operations.
    #[must_use]
    pub fn live(&self) -> u32 {
        self.live
    }

    /// Registers a handler, returning its stable identifier.
    pub fn add_handler(&mut self, handler: Box<dyn Handler>) -> HandlerId {
        if let Some(id) = self.free_handlers.pop() {
            self.handlers[id as usize] = Some(handler);
            id
        } else {
            self.handlers.push(Some(handler));
            (self.handlers.len() - 1) as HandlerId
        }
    }

    /// Reserves a handler slot without installing an object; ops can be
    /// submitted against the returned id before `install_handler` runs (no
    /// completion can be dispatched in between because only `run_once`
    /// processes the CQ).
    pub fn reserve_handler(&mut self) -> HandlerId {
        if let Some(id) = self.free_handlers.pop() {
            id
        } else {
            self.handlers.push(None);
            (self.handlers.len() - 1) as HandlerId
        }
    }

    /// Installs a handler into a reserved slot.
    pub fn install_handler(&mut self, id: HandlerId, handler: Box<dyn Handler>) {
        self.handlers[id as usize] = Some(handler);
    }

    /// Removes a handler. Outstanding slots stay valid; their completions
    /// are dropped silently.
    pub fn remove_handler(&mut self, id: HandlerId) {
        if self.dispatching == Some(id) {
            self.remove_dispatching = true;
        } else {
            self.handlers[id as usize] = None;
            self.free_handlers.push(id);
        }
    }

    fn take_handler(&mut self, id: HandlerId) -> Option<Box<dyn Handler>> {
        self.handlers.get_mut(id as usize)?.take()
    }

    fn restore_handler(&mut self, id: HandlerId, handler: Box<dyn Handler>) {
        if self.remove_dispatching {
            self.remove_dispatching = false;
            self.free_handlers.push(id);
        } else {
            self.handlers[id as usize] = Some(handler);
        }
    }

    fn alloc_slot(&mut self, _owner: HandlerId) -> Option<SlotId> {
        let slot = self.free_slots.pop()?;
        self.live = self.live.saturating_add(1);
        Some(slot)
    }

    fn free_slot(&mut self, slot: SlotId) {
        let entry = &mut self.slots[slot as usize];
        entry.generation = entry.generation.wrapping_add(1) & 0x00ff_ffff;
        entry.owner = 0;
        entry.user_data = 0;
        self.free_slots.push(slot);
        self.live = self.live.saturating_sub(1);
    }

    fn build_user_data(&self, slot: SlotId, tag: u8) -> u64 {
        let entry = &self.slots[slot as usize];
        user_data::encode(tag, entry.generation, slot)
    }

    /// Queues an SQE: allocates a slot for it, stamps the `user_data` and
    /// pushes it. The buffer lifetime rules documented on each `Sqe`
    /// builder apply.
    ///
    /// # Errors
    /// Returns [`IoError::Ring`] when the slot table is exhausted, or the
    /// ring error on a failed submission.
    pub fn submit(&mut self, mut sqe: Sqe, tag: u8, owner: HandlerId) -> Result<SlotId, IoError> {
        let slot = self
            .alloc_slot(owner)
            .ok_or_else(|| IoError::Ring("slot table exhausted".into()))?;
        let ud = self.build_user_data(slot, tag);
        sqe = sqe.with_user_data(ud);
        if self.ring.push(&sqe).is_err() {
            // SQ full: flush and retry once.
            self.ring.flush_and_wait(0)?;
            self.ring.push(&sqe).map_err(|e| {
                self.free_slot(slot);
                e
            })?;
        }
        self.slots[slot as usize].user_data = ud;
        self.slots[slot as usize].owner = owner;
        self.submissions = self.submissions.saturating_add(1);
        Ok(slot)
    }

    /// Arms a relative timer that completes as `tag` for `owner`.
    ///
    /// The timespec lives inside the slot entry until the CQE is reaped.
    ///
    /// # Errors
    /// Returns the submit error.
    pub fn arm_timeout(
        &mut self,
        delay: Duration,
        tag: u8,
        owner: HandlerId,
    ) -> Result<SlotId, IoError> {
        let slot = self
            .alloc_slot(owner)
            .ok_or_else(|| IoError::Ring("slot table exhausted".into()))?;
        self.slots[slot as usize].ts = KernelTimespec {
            sec: i64::try_from(delay.as_secs())
                .map_err(|_| IoError::Ring("timeout overflow".into()))?,
            nsec: i64::from(delay.subsec_nanos()),
        };
        // SAFETY: the timespec is inside the boxed slot array, which never
        // reallocates; the slot is not reused until the CQE for this op is
        // reaped, so the pointer stays valid for the kernel's lifetime rule.
        let ts_ptr: *const KernelTimespec = &self.slots[slot as usize].ts;
        let sqe = crate::io::op::Sqe::timeout(unsafe { &*ts_ptr }, 0, false);
        self.submit(sqe, tag, owner)?;
        Ok(slot)
    }

    /// Cancels the operation occupying `slot` (AGENTS.md rule 3: the buffer
    /// stays with the kernel until its own CQE arrives; the slot is freed
    /// only then).
    ///
    /// # Errors
    /// Returns the submit error.
    pub fn cancel(&mut self, slot: SlotId) -> Result<(), IoError> {
        let entry = &self.slots[slot as usize];
        let target = entry.user_data;
        let sqe = crate::io::op::Sqe::cancel(target);
        self.submit(sqe, TAG_CANCEL_ACK, self.sink)?;
        Ok(())
    }

    /// Submits an fd close through the ring (steady-state closes must not be
    /// plain syscalls).
    ///
    /// # Errors
    /// Returns the submit error.
    pub fn close_fd(&mut self, fd: i32) -> Result<(), IoError> {
        let sqe = crate::io::op::Sqe::close(fd);
        self.submit(sqe, TAG_SINK, self.sink)?;
        Ok(())
    }

    /// One loop iteration: flush, wait for at least one completion when
    /// work is outstanding, reap and dispatch.
    ///
    /// # Errors
    /// Returns ring errors; a fatal enter error surfaces here.
    pub fn run_once(&mut self) -> Result<u32, IoError> {
        if self.live == 0 && self.ring.queued() == 0 {
            return Ok(0);
        }
        self.ring.flush_and_wait(1)?;
        let mut total = 0u32;
        loop {
            let n = self.ring.reap(&mut self.cqe_buf);
            if n == 0 {
                break;
            }
            for i in 0..n {
                let cqe = self.cqe_buf[i];
                self.dispatch_cqe(cqe);
            }
            self.ring.advance(n);
            total = total.saturating_add(n as u32);
        }
        Ok(total)
    }

    fn dispatch_cqe(&mut self, cqe: Cqe) {
        let (tag, generation, slot) = user_data::decode(cqe.user_data);
        if self.slots.get(slot as usize).is_none() {
            return;
        }
        let entry = &self.slots[slot as usize];
        if entry.generation != generation || entry.user_data != cqe.user_data {
            // Late completion for a recycled slot: drop it (plan 7.2).
            return;
        }
        let owner = entry.owner;
        self.free_slot(slot);
        self.completions = self.completions.saturating_add(1);
        let handler = self.take_handler(owner);
        if let Some(mut handler) = handler {
            self.dispatching = Some(owner);
            handler.on_complete(self, slot, tag, cqe.res, cqe.flags);
            self.dispatching = None;
            self.restore_handler(owner, handler);
        }
    }

    /// Awaits the next completion without dispatching; used by the blocking
    /// storage ring (thread T1) only.
    ///
    /// # Errors
    /// Returns ring errors.
    pub fn wait_one_blocking(&mut self) -> Result<Cqe, IoError> {
        self.ring.submit_wait_one()
    }
}

/// Internal handler that acknowledges and discards cancel/close completions.
#[derive(Debug)]
struct Sink;

impl Handler for Sink {
    fn on_complete(&mut self, _rt: &mut Reactor, _slot: SlotId, _tag: u8, _res: i32, _flags: u32) {}

    fn name(&self) -> &'static str {
        "sink"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_data_roundtrip() {
        for (tag, generation, slot) in [
            (0u8, 0u32, 0u32),
            (7, 0x1234, 999),
            (255, 0xff_ffff, 0xffff_ffff),
        ] {
            let ud = user_data::encode(tag, generation, slot);
            let decoded = user_data::decode(ud);
            assert_eq!(
                decoded,
                (tag, generation, slot),
                "input tag {tag} gen {generation} slot {slot}"
            );
        }
    }

    #[test]
    fn ring_constructs_and_nops_on_real_kernel() {
        let mut rt = Reactor::new().expect("ring setup on host kernel");
        let before = rt.live();
        let sqe = crate::io::op::Sqe::nop();
        let slot = rt.submit(sqe, TAG_SINK, rt.sink_id()).expect("submit nop");
        assert_eq!(rt.live(), before + 1, "one live op after submit");
        let n = rt.run_once().expect("run once");
        assert!(n >= 1, "at least the nop completion, got {n}");
        assert_eq!(rt.live(), 0, "slot freed after completion");
        let _ = slot;
    }
}
