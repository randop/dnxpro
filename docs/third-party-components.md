# Third-party components

Versions are from the committed `Cargo.lock`. Production images must build
from the pinned lockfile; never build from a moving branch. License/advisory
audits run in CI (`cargo deny`, `cargo audit`) when those tools are
available; the table below is the SBOM input.

| Crate | Version | Where | Purpose |
|---|---|---|---|
| `buffa` / `buffa-build` | 0.9.2 (pinned `=0.9.2`) | proto, all binaries | Binary protobuf encode/decode and code generation (`build.rs`, system `protoc`). JSON generation disabled. |
| `io-uring` | 0.7.17 (pinned `=0.7.17`) | `src/io`, all binaries | Typed io_uring opcodes, probe, SQ/CQ. ARMv7 via gated `--cfg io_uring_skip_arch_check` (see `docs/io-uring.md`). |
| `libc` | 0.2.x | `src/io` | Startup socket setup, `SO_PEERCRED`, eventfd. |
| `hyper` | 1.x | `src/api`, `dnxapi` only | HTTP/1.1 server (`http1` + `server`). Must be absent from `dnxpro`/`dnxtool` trees (CI). |
| `http-body-util` | 0.1.x | `src/api` | Bounded request-body collection. |
| `bytes` | 1.x | `src/api` | Body buffers for hyper. |
| `hyper-util` | 0.1.x | `src/api` (current) | Tokio io/timer adapters for hyper. Rev3 target removes it (own executor, D-23). |
| `tokio` | 1.x | `src/api` (current) | Runtime for hyper-serving tasks. Rev3 permits only the `sync` feature transitively via hyper; the own-executor migration removes the runtime dependency. |
| `serde-json-core` | 0.7.x | `src/api`, feature `api` (parsing gated by `api-json`) | JSON parse/serialize at the HTTP edge (rust-embedded-community `serde-json-core`). Typed DTOs only; no dynamic `Value`. |
| `serde` | 1.x | config (`toml`), JSON DTO traits | Derive for TOML config and `serde-json-core` DTOs. Never used for storage/control persistence (binary Buffa). |
| `toml` | 0.9.x | `src/core` config | Configuration format (TOML only; no JSON config). |
| `coordinode-lsm-tree` | 8.1.1 (MSRV 1.99; git `708fe5fd`, pinned) | `src/storage`, `dnxpro` only | **Critical storage engine** (decision D-20): LSM over `IoUringRawFs` (raw `io-uring` backend, `std` + `io-uring-raw` features, no `parallel`). Must not be removed or replaced without a superseding decision record. |
| `crc32c` | 0.6.x | `src/storage` | Backup snapshot payload integrity. |
| `getrandom` | 0.3.x | core/api | Random txids, ports, token secrets/salts. |
| `sha2` + `subtle` | 0.10.x / 2.x | `src/api` | Salted token hashing, constant-time comparison. |
| `signal-hook` | 0.3.x | `dnxpro` binary | Signal flags (SIGTERM/SIGINT/SIGHUP/SIGUSR1). |
| `log` | 0.4.x | all binaries | Log facade; the daemon installs a stderr logger, counters/logs stay in RAM. |
| `thiserror` | 2.x | outside `src/io` | Typed error derives (D-14); `src/io` hand-writes its errors. |

Dev-only: `tempfile` (tests).

Not used: `clap`, `anyhow`, `tracing`, `serde_json` (full), `mio`,
epoll-based runtimes. The Coordinode LSM above is the shipped engine
(decision D-20, plan rev. 5); the immutable snapshot format is only the
backup export format.

## Supply-chain gates

- `Cargo.lock` committed; `buf.gen.yaml`/`build.rs` pin the Buffa generator.
- CI: `cargo deny check`, `cargo audit`, `cargo tree --duplicates`, and the
  dependency-direction checks in `docs/buildroot.md`.
- Every addition needs a decision record (size, license, ARM32 support,
  maintenance) in `docs/decisions/`.
