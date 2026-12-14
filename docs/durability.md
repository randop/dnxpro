# Durability and recovery

The database contains **current state only**: admin RRsets (namespace
0x01), zone metadata (0x02) and database metadata (0x05). There is no WAL,
no transaction log, no sequence numbers, no history — the manifest is the
only bookkeeping (AGENTS.md rules 7–9).

## Commit path (`storage/commit.rs` + `storage/engine.rs`)

1. Validate the batch: size ≤ `max_batch_bytes` (256 KiB default), key
   namespaces on the allowlist, `expected_generation` when supplied.
2. Coalesce commits arriving within the group window (250 ms default);
   the commit rate limiter caps commits per minute.
3. Apply the batch to the memtable as one atomic engine `WriteBatch`
   together with the `DatabaseMetadata` update (generation, and
   `rules_generation` when a rule changed); publish the batch seqno to
   readers only after `apply_batch` returns (atomic batch visibility).
4. Synchronously flush the memtable to an SST and fsync
   (`flush_active_memtable` under `FlushDurability::Synced`: the flush
   syncs its tables and their directories before it returns, and the
   engine's version/manifest update rides with it).
5. Publish the new generation to readers; the RAM admin index is rebuilt
   and swapped atomically.
6. Acknowledge the caller. **A commit is acknowledged only after its
   durable flush.**

## Crash model

- A batch that was not acknowledged may be lost entirely.
- An acknowledged batch is never lost.
- A partial batch is never visible (single atomic apply).
- Recovery (`engine.rs::Engine::open`): the pinned engine replays its own
  manifest edit log; `Engine::open` then re-arms the sequence-number
  watermark from `get_highest_persisted_seqno` (no WAL exists to replay).
  Engine checksum failure fails closed — no automatic destructive repair;
  the operator restores from an export dump (`docs/recovery-runbook.md`).
  Single-bit table corruption is healed by the engine's per-block ECC and
  the healed data must still be correct (`tests/lsm_storage.rs`).
- The durable generation before the crash and after it differs by at
  most one commit.

## Verification

- `tests/crash_recovery.rs` — fault injection at every flush boundary:
  segment written/manifest not, manifest written/CURRENT not, torn
  CURRENT, crash mid-import. Asserts the previous-or-new, never-torn
  invariant.
- `tests/power_cut_recovery.rs` — repeated kill/reopen cycles under a
  scripted workload; the store reopens consistent every time.
- `tests/lsm_storage.rs` — content policy: every written key belongs to
  the allowlisted namespaces; the data directory contains only engine
  files (tables, edit log, lock) — no `wal/`, no logs, no counters.

## Bulk import without a log

Large writes are chunked under a staging generation no reader uses; one
final atomic commit flips the active generation. A crash mid-import leaves
the active generation untouched; staging segments are GC'd at next start
and after each successful import.

## NAND wear control

Each durable commit rewrites the whole live set (~150 KiB at the design
envelope), bounded by the 256 KiB pending-commit cap; the rate limiter
caps commits per minute. Flush/compaction byte accounting lives in RAM
only (`storage/stats.rs`). Logs, counters, query rings, tokens and config
copies are never written to flash (AGENTS.md rule 8).
