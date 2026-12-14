# io_uring in dnxpro

`src/io` owns every interaction with the kernel. No async runtime, no mio,
no epoll, no blocking file I/O after the process reports ready. Ring
mechanics come from the pinned `io-uring` crate (`=0.7.17`, see
`docs/third-party-components.md`); `libc` covers the setup-time socket
calls and constants.

## Modules

| File | Role |
|---|---|
| `sys.rs` | raw setup syscalls: `socket`, `bind`, `listen`, `setsockopt`, `eventfd`, `signalfd`, `getrandom` (no ring syscalls; the crate owns setup/enter/register) |
| `ring.rs` | wrapper over the `io-uring` crate: submission batching, CQE reaping, feature reconstruction; the one place SQEs are pushed |
| `op.rs` | typed SQE/CQE wrappers: `RECVMSG`, `SENDMSG`, `ACCEPT`, `READ`, `WRITE`, `FSYNC`, `TIMEOUT`, `LINK_TIMEOUT`, `CLOSE`, `OPENAT`, `ASYNC_CANCEL` |
| `buf.rs` | buffer pools with the ownership invariant below |
| `probe.rs` | `IORING_REGISTER_PROBE`, Tier A/B detection (`ProbeReport::tier()`, `missing_tier_a()`) |
| `reactor.rs` | event loop, op table, cancellation, shutdown |
| `timer.rs` | `TIMEOUT`/`LINK_TIMEOUT` wheel |
| `net/` | UDP multi-slot recvmsg, TCP listener/connections, sockopts |
| `uds/` | control socket server, client, length-prefixed frame codec |
| `file.rs` | ring-level file ops: openat/read/write/fsync/statx/close |
| `event.rs` | eventfd/signalfd waits via the ring |
| `mock.rs` | deterministic mock reactor for host tests |

## Capability tiers

Tier A (kernel ≥ 5.10) is required; Tier B is an optional optimization. At
startup `probe::probe()` calls `IORING_REGISTER_PROBE`:

- a required Tier-A opcode missing → startup fails with a diagnostic
  listing the missing opcodes; there is no epoll fallback;
- the probe result is part of `dnxtool status` output.

This host runs kernel 5.10.x, so the CI environment itself exercises the
Tier A path the Luckfox target needs.

## user_data tagging

Every operation carries a 64-bit `user_data` encoding
`(kind:8 | generation:24 | slot:32)`. The generation counter prevents a
late completion from being delivered to a recycled slot; the reactor
checks it before acting on any CQE.

## Buffer ownership invariant

A buffer submitted to the kernel is owned by the ring until its CQE is
reaped, **including after cancel**. Buffers are never freed, moved or
reused on cancel; they return to the pool only on the CQE. This is the
central memory-safety invariant of the layer and is covered by tests
(cancel storms, shutdown with ops in flight) in `tests/io_ring_probe.rs`.

## Unsafe inventory

`#![forbid(unsafe_code)]` everywhere except `src/io/{sys,ring,buf}.rs`
and a few well-marked kernel-ABI blocks in `probe.rs`/`reactor.rs`
(msghdr / sockaddr / timespec zero-init and access). Each block performs
exactly one operation and carries a `// SAFETY:` comment naming the
invariant. Summary:

- `sys.rs` — setup-time raw syscall wrappers (socket ops, eventfd,
  signalfd, getrandom); each unsafe site is a single libc call with
  the errno translated to `IoError`.
- `ring.rs` — the `io-uring` crate wrapper: two sites (the 64-byte
  SQE-bytes to crate `Entry` copy, gated by compile-time size asserts
  and `scripts/check-io-uring-abi.sh` on ARMv7; the crate's unsafe
  submission `push`, under the rule-3 buffer-ownership contract).
- `buf.rs` — pool bookkeeping (safe indexing; guarded slice views).
- `probe.rs` / `reactor.rs` — `libc::msghdr`/`sockaddr_storage`/
  `timespec` construction and access for probe sockets and timers.

No `unsafe impl Send/Sync` exists anywhere in the crate; rings and arenas
are per-thread and `!Send` by design.

## Testing

- `tests/io_ring_probe.rs` — real-kernel ring, UDP echo, TCP accept/echo,
  unix-socket echo, file create/read/write/fsync/reopen, cancel and
  shutdown storms. Skips with a clear message (never silently) when
  io_uring is unavailable.
- `tests/syscall_allowlist.rs` — the "io_uring all the way" gate: once
  the process reports ready, syscalls outside the allowlist (plan §3.3)
  fail the test.
- `src/io/mock.rs` — virtual time and scripted completions for host unit
  tests of core state machines.

## Stream writes, leases and teardown

Posts lease their allocations to the reactor slot (`submit_post`): the
kernel-owned reference is released only when the CQE is reaped,
including after cancel, and `completed()` reads the buffer only once
the lease is back. Stream sends (`TcpSendPost` via the reactor's
`send_stream`) advance an offset and resubmit the remainder in the
same slot until the frame is fully written, so short writes never
surface to callers. On teardown the `Reactor` fields drop in
declaration order: ring first, then slots and handlers.

`io/sys.rs` owns the Linux ABI conversions (socket address storage,
empty message headers with null pointers until backing allocations are
attached, peer credentials, `getrandom`, the umask boundary). The
control listener binds under a tight umask, restores it immediately,
applies mode 0660 and group ownership — the `dnxadmin` group when the
system provides one, otherwise the process effective gid — verifies
both, and only then listens.

## Allowlist (steady state)

Steady-state network, file, timer and control-socket work must go through
the ring. Permitted outside the ring after readiness: none. Setup-time
socket creation, `mmap` of the rings, `getrandom`, `eventfd2`, `signalfd4`,
`clock_gettime` (vDSO) and `unlinkat` in the maintenance GC path are the
documented exceptions, used before readiness or in maintenance only.
