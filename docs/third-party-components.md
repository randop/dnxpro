# Third-party components

## Direct dependencies (release builds)

| Crate | Version | License | Why |
|---|---|---|---|
| `io-uring` | =0.7.17 (exact pin) | MIT OR Apache-2.0 | The io_uring ring for all data-plane I/O, used only through the wrapper in `src/io/ring.rs` (plan §3.2, §4.3, AGENTS rule 7). On ARMv7 (no prebuilt 32-bit bindings) the crate's x86_64 kernel-ABI definitions are used via `--cfg io_uring_skip_arch_check`, gated by `scripts/check-io-uring-abi.sh` (C `_Static_assert`s + bindgen ARM comparison, version-guarded). |
| `coordinode-lsm-tree` | git rev `708fe5fd62a5b5d36011ef031185c6f7860fc39d` (package v8.1.1, `rust-version` 1.99, edition 2024) | Apache-2.0 | the LSM storage engine (plan §4.1), opened over its `IoUringRawFs` backend (feature `io-uring-raw`: raw Linux syscalls, one shared ring for the hot read/write/fsync path). Pinned to a reviewed commit; `Cargo.lock` is committed. Only `src/storage` may import it; the feature gates keep it out of `dnxtool`/`dnxapi` (verified with `cargo tree` per binary). |
| `buffa` | `=0.9.2` (no default features, `std` on) | MIT OR Apache-2.0 | Protocol Buffers runtime for the generated `storage/v1`, `rules/v1` and `control/v1` message types (binary only, no JSON generation). Code generation at build time via `buffa-build` 0.9.2 in `build.rs` (requires `protoc` on `PATH` or the `PROTOC` env var). |
| `hyper` | 1.x (`http1` + `server` features only, no default features) | MIT | HTTP/1.1 server at the `dnxapi` edge (plan §4.3, D-23): parsing, keep-alive, `Date`, header/body caps. Runs on the project's own io_uring `hyper::rt` adapters, timer and reactor-poll loop — no tokio runtime (`tokio` arrives transitively with only its `sync` feature; no `hyper-util`, no `http2`, no client). Only `src/api` may depend on it. |
| `http-body-util` | 0.1.x (no default features) | MIT OR Apache-2.0 | Request/response body combinators for the hyper service (`BodyExt::frame`, `Full`). |
| `bytes` | 1.x | MIT | Byte buffers for hyper bodies (also transitive via `buffa`/`hyper`). |
| `sha2` | 0.10.x (no default features) | MIT OR Apache-2.0 | Salted SHA-256 digests of `dnxapi` bearer tokens; plaintext tokens are never retained after startup. `api` feature only. |
| `subtle` | 2.x (no default features) | BSD-3-Clause | Constant-time digest/byte comparisons for bearer-token checks. `api` feature only. |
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
- `hyper` (`http1`, `server`) pulls `http`, `http-body`, `httparse`,
  `httpdate`, `itoa`, `pin-project-lite`, `smallvec`, `futures-core`,
  `atomic-waker` and `tokio` with only the `sync` feature (verified with
  `cargo tree -e features -i tokio`). `httparse` is therefore still in the
  tree, but only as hyper's internal parser — `src/api` no longer drives
  it directly.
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
| `httparse`-driven hand parser/response builder in `src/api/http.rs` | hyper 1.x http1 server on io_uring `hyper::rt` adapters (plan §12, D-23); the hand parser, response builder and keep-alive handling are deleted |
| hand-written `Display`/`Error` impls | `thiserror` outside `src/io` |
| (unused) | `hickory-proto` as the dev-dependency differential oracle (`tests/wire_roundtrip.rs`) |

Decisions 0002/0003/0004 in `docs/decisions/` record the history; the
schemas in `proto/` now match the plan text exactly (§9.3, §10.2, §11.1).
