# 0001 — Build the v1 baseline in a hermetic environment

- Status: accepted
- Date: 2026-12-13

## Context

The plan's primary dependencies are a pinned `coordinode-lsm-tree` Git
revision and the Buffa generator. In the build environment available for
this baseline, neither Git dependency nor the dev-dependency oracle
(`hickory-proto`) could be fetched; crates.io access for `libc` worked
and `Cargo.lock` is committed and reproducible.

## Options

1. Stop at a scaffold and wait for network access.
2. Build the full v1 behind the plan's module boundaries with local
   implementations at the engine, schema-codec and parser seams.

## Outcome

(2). Every seam is behind the boundary the plan itself defines
(`storage/engine.rs`, `src/proto`, own parsers), so swapping in the
pinned third-party pieces later is a contained change. The
"io_uring all the way" rule was not negotiable anywhere and is enforced
by `tests/syscall_allowlist.rs` on this 5.10 kernel (same tier class as
the Luckfox target).
