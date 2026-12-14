# Third-party components

## Direct dependencies (release builds)

| Crate | Version | License | Why |
|---|---|---|---|
| `coordinode-lsm-tree` | git rev `708fe5fd62a5b5d36011ef031185c6f7860fc39d` (package v8.1.1, `rust-version` 1.99, edition 2024) | Apache-2.0 | the LSM storage engine (plan §4.1), opened over its `IoUringRawFs` backend (feature `io-uring-raw`: raw Linux syscalls, one shared ring for the hot read/write/fsync path). Pinned to a reviewed commit; `Cargo.lock` is committed. Only `src/storage` may import it; the feature gates keep it out of `dnxtool`/`dnxapi` (verified with `cargo tree` per binary). |
| `buffa` | `=0.9.2` (no default features, `std` on) | MIT OR Apache-2.0 | Protocol Buffers runtime for the generated `storage/v1`, `rules/v1` and `control/v1` message types (binary only, no JSON generation). Code generation at build time via `buffa-build` 0.9.2 in `build.rs` (requires `protoc` on `PATH` or the `PROTOC` env var). |
| `httparse` | 1.x (no default features) | MIT OR Apache-2.0 | HTTP/1.1 request parsing at the `dnxapi` edge (plan §4: audited pure-Rust parser, no HTTP framework). |
| `thiserror` | 2.x | MIT OR Apache-2.0 | error types outside `src/io` (plan D-14); compile-time only. `src/io` keeps hand-written errors so the io layer stays dependency-free. |
| `libc` | 0.2 (Cargo.lock) | MIT OR Apache-2.0 | raw syscalls for `src/io` (io_uring setup/enter/register, mmap, socket setup, eventfd, signalfd, getrandom). No async runtime, no mio, no tokio. |

The Rust toolchain floor is `rust-version = "1.99"` (the pinned engine
requires edition 2024; raised deliberately from the plan's 1.81 baseline
and recorded here). The toolchain used for the test run was 1.100.1.

## Dev-dependencies

| Crate | Version | Why |
|---|---|---|
| `hickory-proto` | 0.26.x | differential oracle for the DNS wire codec tests only (plan §4/§8.1); never enters production builds. |

## Build-time dependencies

| Crate | Version | Why |
|---|---|---|
| `buffa-build` | 0.9.2 | compiles the `.proto` schemas into Rust modules in `OUT_DIR` during `build.rs`. Needs `protoc` (or `PROTOC`). |

## Transitive notes

- `coordinode-lsm-tree` is built with `default-features = false,
  features = ["std", "io-uring-raw"]`: the rayon-backed `parallel` feature
  is off (plan §4.2 rule) and the std-bound `io-uring` wrapper crate is
  replaced by the raw-syscall backend.
- `buffa` pulls `bytes`, `hashbrown`, `foldhash`, `once_cell`, `rustversion`
  and `thiserror` — all no_std-capable, small crates.
- No dependency in the set requires a C compiler at build time (relevant
  for the Luckfox cross-build; `libc` is headers only).

## Supply-chain policy

- `Cargo.lock` is committed; builds are reproducible from the lockfile.
- The release profile is `opt-level = "s"`, `lto = "fat"`,
  `codegen-units = 1`, `panic = "abort"`, `strip = true`.
- No `#[global_allocator]`, no jemalloc/mimalloc (RSS budget).
- Never build production images from a moving `main`: the engine is pinned
  by rev (`708fe5fd62a5b5d36011ef031185c6f7860fc39d`, release v8.1.1) and
  the commit hash, package version, license and `rust-version` are recorded
  above (plan §4.1).

## Earlier substitutions (now reverted to the plan's dependencies)

The first build of this tree substituted local implementations for the
plan's dependencies because the build environment could not fetch them.
That is no longer the case; the substitutions were reverted:

| Was substituted | Now |
|---|---|
| local segment/manifest store in `src/storage/engine.rs` | the pinned `coordinode-lsm-tree` over `IoUringRawFs`, same `Engine` boundary |
| hand-rolled protobuf wire codec in `src/proto` | Buffa-generated types (`buffa` 0.9.2 + `buffa-build`) |
| own bounded HTTP/1.1 parser in `src/api/http.rs` | `httparse` driving the same parser shape and limits |
| hand-written `Display`/`Error` impls | `thiserror` outside `src/io` |
| (unused) | `hickory-proto` as the dev-dependency differential oracle (`tests/wire_roundtrip.rs`) |

Decisions 0002/0003/0004 in `docs/decisions/` record the history; the
schemas in `proto/` now match the plan text exactly (§9.3, §10.2, §11.1).
