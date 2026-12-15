# Deadlock testing

How deadlock resistance is verified in this codebase, and how to run it.
This documents the shipped tooling; it does not claim formal proof.

## Run it

```sh
scripts/deadlock-watchdog.py                 # static review + runtime suite (120 s watchdog)
scripts/deadlock-watchdog.py --verbose       # also print full test output
scripts/deadlock-watchdog.py --timeout 30    # tighter hang bound
scripts/check-lock-order.py --graph          # static lock-order graph only
scripts/check-lock-order.py --json           # machine-readable graph/cycles
cargo test --test deadlock                   # runtime suite only
```

No packages beyond `python3` (stdlib) and `cargo` are needed. On timeout
the watchdog kills the whole test process group and fails with
`HANG DETECTED`, so a real deadlock surfaces in CI as a bounded failure
instead of a hung job.

## Strategies in use

| Strategy | Where | What it does |
|---|---|---|
| Lock-order review (static) | `scripts/check-lock-order.py` | Extracts the lock-acquisition graph from `src/` (brace-scope tracking distinguishes held guards from sequential temporaries), then DFS cycle detection; same-thread re-acquisition of a non-reentrant lock is reported separately. Exits non-zero on any cycle. |
| Deadlock detection (runtime) | `TrackedMutex` in `tests/deadlock.rs` | Test double that tracks per-thread held locks, registers lock-order edges at acquisition time, and DFS-checks whether the new edge closes a cycle — rejecting the acquisition with the cycle path instead of deadlocking. |
| Deadlock oracle | The order-graph check in `TrackedMutex::lock` | The graph check is a decidable oracle for the synthetic lock pairs: an acquisition order that would close a cycle is refused deterministically, with the cycle printed (e.g. `A -> B -> A`). |
| Fault injection / deadlock-guided triggering | `opposite_lock_order_is_rejected_not_deadlocked` | Barrier-synchronized threads force the exact interleaving (hold A + hold B, then cross-acquire) that deadlocks plain mutexes; a poll on the order graph makes the registration order deterministic. |
| Deadlock-revealing tests | `tests/deadlock.rs` (synthetic + real-codebase) | Synthetic opposite-order and re-acquisition tests, poison recovery, plus concurrency stress against the real pipeline and store (below). |
| Watchdog / timeout tests | `scripts/deadlock-watchdog.py`, `watchdog()` in `tests/deadlock.rs` | Runtime suites run under a hard wall-clock bound (process-group kill in the script; `recv_timeout` panics in-test), so a hang is a failure, never an infinite wait. |
| Recovery tests | `opposite_lock_order...` (retry), `poisoned_tracked_lock_recovers` | After a rejected acquisition the thread drops its locks and canonical-order acquisition succeeds with state intact; a lock poisoned by a panicking holder is recovered (`into_inner`) and the protected value survives. |

## Real-codebase watchdog tests

- **Pipeline:** resolver threads loop `resolve_message` (local answers)
  while another thread repeatedly `rebuild_index`. Completion is collected
  over a channel with a 15 s bound — this exercises the D-26 runtime
  snapshot discipline (no lock held across forwarding/lookup).
- **Store:** writer threads commit distinct records through the façade
  while reader threads hammer `dataset()`/`get_record`, then `verify()`
  must agree with the published snapshot and the generation must equal
  the commit count — exercising worker serialization, publish-before-
  reply, and queue backpressure paths under concurrency.

## Lock inventory and global order

Current invariant (enforced by the static check): **no dnxpro lock is
ever acquired while another dnxpro lock is held** — the acquisition graph
has zero edges. All guards are leaf-scoped:

| Lock | Where | Rule |
|---|---|---|
| Pipeline `runtime` (`RwLock`) | `core/pipeline.rs` | Clone `Arc`s + policy, release, then work lock-free. |
| Store `Inner` (`Mutex`) | `storage/store.rs` (`Engine`, worker thread only) | Held across engine calls on T1 only; never acquired by façade/reactor threads. |
| Shared dataset (`RwLock`) | `storage/store.rs` (`SharedState`) | Publish/snapshot clones only; never held across engine calls (worker publishes after the engine lock is released). |
| Upstream `health`, metrics `query_log`, control `log_lines`/`log_level`, token `window`, worker `receiver` | respective modules | Leaf locks: short critical sections, no nested acquisition, no I/O while held. |

If nesting ever becomes necessary, it must follow one global order
(document it here and in the commit), e.g. `runtime → index-internal`
is currently *not* needed because snapshots replace holding. The static
check will flag any new edge for review; a cycle fails the gate.

## Limitations

- The static analyzer is approximate (regex + brace scopes over stripped
  source). It can miss locks hidden behind helper functions that lock
  internally, and guards bound through unusual patterns. It is a review
  gate, not a proof.
- Engine-internal Coordinode locks are not instrumented. The maintained
  invariant is one-directional: dnxpro holds its own locks only around
  engine calls that never call back into dnxpro (the engine has no
  callbacks into `Store`), and the storage worker serializes all engine
  access on one thread.
- `TrackedMutex` is a test double for synthetic pairs; production locks
  are std `Mutex`/`RwLock` validated by the static check plus the
  real-codebase watchdog tests, not by runtime tracking.
