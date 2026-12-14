# 0002 — Local segment/manifest engine instead of the pinned LSM crate

- Status: REVERTED 2026-12-14 — superseded by the plan's pinned dependency: the
  engine is now `coordinode-lsm-tree` rev 708fe5fd over `IoUringRawFs`
  (see docs/third-party-components.md). This record is kept for history.
- Original status: accepted (revisits plan D-20)
- Date: 2026-12-13

## Context

Plan D-20 already contemplated a durable store for ~1,000 records as
"one immutable snapshot file committed by generation (no LSM, no
compaction thread, one write per commit)" and recommended preferring it
when the engine's flush-atomicity gate is hard to meet or the LSM costs
more than it gives. The pinned `coordinode-lsm-tree` Git revision was
not fetchable in this build environment.

## Outcome

`src/storage/engine.rs` implements the plan's engine boundary with a
local engine: one immutable sorted segment per generation, a
CRC-checked manifest per generation, an 8-byte `CURRENT` pointer whose
torn-write window is detected and recovered, `FileOps` for all I/O,
flush-on-commit with no WAL, and the same namespaces, key codec and
`StorageApi` request/completion interface. `MemStorage` remains the
in-memory twin with a parity test. Write amplification is the whole
live set per commit (~150 KiB at the design envelope), bounded by the
256 KiB batch cap and the commit rate limiter.

## Revisit when

The pinned Coordinode revision is fetchable in the target build
environment: swap it in behind this module, re-run
`tests/crash_recovery.rs` / `tests/power_cut_recovery.rs`, and record
the pinned commit in `docs/third-party-components.md`.
