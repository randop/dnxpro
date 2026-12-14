//! Deterministic mock for host tests (plan section 7.9, file `mock.rs`).
//!
//! The mock reactor provides virtual time and a scripted completion queue
//! for unit-testing pure state machines (storage backpressure, timer
//! bookkeeping, codec drivers) without a kernel. Real-kernel behaviour is
//! covered by the integration tests in `tests/`.

use std::time::Duration;

/// Virtual clock advancing in fixed ticks.
#[derive(Debug)]
pub struct VirtualClock {
    now_ms: u64,
}

impl VirtualClock {
    /// A clock starting at zero.
    #[must_use]
    pub fn new() -> Self {
        VirtualClock { now_ms: 0 }
    }

    /// Advances by `step` and returns the new time.
    pub fn advance(&mut self, step: Duration) -> u64 {
        self.now_ms += step.as_millis() as u64;
        self.now_ms
    }

    /// Current virtual time.
    #[must_use]
    pub fn now_ms(&self) -> u64 {
        self.now_ms
    }
}

impl Default for VirtualClock {
    fn default() -> Self {
        Self::new()
    }
}

/// A scripted completion: (delay from "now", result).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScriptedCompletion {
    /// Milliseconds of virtual delay before the completion fires.
    pub after_ms: u32,
    /// The operation result (length or negative errno).
    pub res: i32,
}

/// Queue of pending scripted completions with a virtual clock.
#[derive(Debug)]
pub struct MockRuntime {
    clock: VirtualClock,
    queue: Vec<(u64 /* due_ms */, ScriptedCompletion)>,
    drained: Vec<ScriptedCompletion>,
}

impl MockRuntime {
    /// A runtime with a fresh clock.
    #[must_use]
    pub fn new() -> Self {
        MockRuntime {
            clock: VirtualClock::new(),
            queue: Vec::new(),
            drained: Vec::new(),
        }
    }

    /// Schedules a completion after a virtual delay.
    pub fn schedule(&mut self, item: ScriptedCompletion) {
        let due = self.clock.now_ms() + u64::from(item.after_ms);
        self.queue.push((due, item));
    }

    /// Runs virtual time forward until every scheduled completion has
    /// fired; returns them in completion order.
    #[must_use]
    pub fn run_to_completion(&mut self) -> Vec<ScriptedCompletion> {
        while !self.queue.is_empty() {
            self.queue.sort_by_key(|(due, _)| *due);
            let (due, _) = self.queue[0];
            self.clock.now_ms = due;
            let fired: Vec<ScriptedCompletion> = self
                .queue
                .iter()
                .filter(|(d, _)| *d <= due)
                .map(|(_, item)| *item)
                .collect();
            self.queue.retain(|(d, _)| *d > due);
            self.drained.extend(fired);
        }
        core::mem::take(&mut self.drained)
    }

    /// The virtual clock.
    #[must_use]
    pub fn clock(&self) -> &VirtualClock {
        &self.clock
    }
}

impl Default for MockRuntime {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripted_completions_fire_in_order() {
        let mut rt = MockRuntime::new();
        rt.schedule(ScriptedCompletion {
            after_ms: 50,
            res: 12,
        });
        rt.schedule(ScriptedCompletion {
            after_ms: 10,
            res: -11,
        });
        let fired = rt.run_to_completion();
        assert_eq!(fired.len(), 2, "two completions fired");
        assert_eq!(fired[0].res, -11, "earlier deadline first");
        assert_eq!(fired[1].res, 12, "later deadline second");
        assert_eq!(rt.clock().now_ms(), 50, "clock advanced to last deadline");
    }
}
