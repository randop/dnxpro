# io_uring boundary

Ring access uses the **`io-uring` crate pinned to `=0.7.17`** (typed opcode
builders, `Submitter::register_probe`, submission/completion queues), per
https://docs.rs/io-uring/latest/io_uring/. Only `src/io` depends on it.

## Capability probe (`src/io/uring.rs`)

At startup the daemon creates a small ring and registers a
`register::Probe` (`IORING_REGISTER_PROBE`), then records every advertised
opcode. Tier selection:

- **Tier A (baseline, required):** `NOP`, `READV`, `WRITEV`, `FSYNC`,
  `SENDMSG`, `RECVMSG`, `TIMEOUT`, `ACCEPT`, `CONNECT`, `OPENAT`, `CLOSE`,
  `ASYNC_CANCEL`, `POLL_ADD`, `STATX`. Startup fails when any is missing.
- **Tier B (optimized, optional):** `READ`, `WRITE`, `RECV`, `SEND`,
  `PROVIDE_BUFFERS`. Reported in `dnxtool status` as `B (optimized)` vs
  `A (baseline)`; the Tier A path stays the tested default.

The probe also reports `IORING_FEAT_NODROP` (no-drop completions). The
`io_uring` crate has no prebuilt ARMv7 bindings (64-bit targets only), so
the ARM build passes `--cfg io_uring_skip_arch_check` (`scripts/arm-release.sh`)
**gated** by `scripts/check-io-uring-abi.sh`, which verifies the pinned
version and compares C-header and crate-binding layouts (sizes and
non-padding field offsets of `io_uring_sqe`, `io_uring_cqe`,
`io_uring_params`, `__kernel_timespec`). Re-run it on every crate bump and
update its version guard. `scripts/arm-release.sh check --target armv7-unknown-linux-musleabihf`
passes with this cfg on the pinned version.

## Ring-backed paths (implemented)

- **UDP listeners (`src/io/udp.rs`):** one ring per socket. Each receive
  slot owns its `msghdr`, iovec, address buffer and packet buffer; slots are
  submitted as single-shot `RECVMSG` and re-armed on completion. Worker
  replies travel over a bounded channel plus an `eventfd` armed with `POLL_ADD`
  and consumed synchronously on readiness,
  so the reactor sleeps in `io_uring_enter` with no polling or timers.
  Sends are `SENDMSG` from heap descriptors reclaimed only when their CQE is
  reaped. Shutdown submits `ASYNC_CANCEL` for in-flight operations and
  drains completions before any buffer is dropped (the buffer-ownership
  invariant: a buffer handed to the kernel is owned by the ring until its
  CQE, including after cancellation).
- **Probe:** `Probe` + `register_probe` as above, exercised by
  `tests/io_ring_probe.rs`-style unit tests in `src/io/uring.rs` (skip with
  a clear message when the kernel refuses ring setup).

## Portable paths (documented deviations)

The following currently use blocking standard-library I/O behind the same
typed traits, and are **not** claimed as ring-backed:

- DNS TCP listeners and per-connection framing (`src/io/tcp.rs`).
- The unix control socket server/client (`src/core/control.rs` framing).
- Snapshot-store file I/O is **not** used for the live store: LSM file
  I/O runs on the Coordinode engine's `IoUringRawFs` backend (raw
  `io_uring` syscalls in the engine crate). The immutable snapshot file
  in `src/storage/snapshot.rs` survives only as the backup export/import
  format, written with portable std I/O on the management path.
- `dnxapi` HTTP serving uses hyper on tokio (`hyper-util` `TokioIo` /
  `TokioTimer`). Rev3 section 12.2 specifies hyper on the project's own
  single-threaded io_uring executor (`src/io/exec.rs`) with hand-written
  `hyper::rt` adapters, no tokio runtime and no `hyper-util` (decision
  D-23, Phase 1 probe). Until that lands, tokio is confined to `dnxapi`
  and must not appear in `dnxpro`/`dnxtool` trees (CI checks this).

Socket creation/bind/listen/setsockopt at startup and `SO_PEERCRED` on
control connections are setup-time syscalls (plan section 3.3 allowlist).

## `unsafe` inventory

`unsafe_code` is denied crate-wide; the following reviewed modules opt in
with `#![allow(unsafe_code)]` and a `// SAFETY:` comment per block:

| Module | Why |
|---|---|
| `src/io/ring.rs` | `statfs` with initialized output and a NUL-terminated path; `poll` on a live descriptor array; nonblocking Unix `socket`/`connect` with owned fd and bounded address. |
| `src/io/udp.rs` | Ring submission (`SubmissionQueue::push`), pointer stability of in-flight `msghdr` descriptors, `Box::from_raw` slot reclamation on CQE, `sockaddr_storage` → `SocketAddr` conversion, eventfd creation/read/write. |
| `src/io/socket.rs` | Fixed-layout `sockaddr_in`/`sockaddr_in6` writes for bind, `setsockopt` for `IPV6_V6ONLY`/`SO_REUSEADDR`/`SO_RCVBUF`, fd ownership transfer into `OwnedFd`/`UdpSocket`/`TcpListener`. |
| `src/io/peer.rs` | One `getsockopt(SOL_SOCKET, SO_PEERCRED)` call with POD output. |

No other module contains `unsafe`. New `unsafe` must be added to this table
with its invariant.

## Verification

- `cargo test --lib io::` — probe tier assertions and a loopback ring
  round-trip (skips cleanly when io_uring is unavailable).
- `tests/forwarding.rs` — end-to-end UDP/TCP answers through the real
  reactor, including upstream failover.
- `scripts/check-io-uring-abi.sh` — pinned-version + layout gate for the
  ARMv7 cfg bypass.
- Syscall-allowlist gating (seccomp/strace after readiness) is a Phase 2
  deliverable on the target board; it is not yet enforced in CI.
