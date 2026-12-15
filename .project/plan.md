# dnxpro — Project Plan

**Project:** dnxpro
**Document:** Technical project plan and implementation baseline, revision 7
**Revision 7 change:** all LSM engine work (open, commits, flush, compaction, verify, export/import) runs on a dedicated storage worker thread (T1, `src/storage/worker.rs`) behind a bounded job queue; it reports startup completion back to the caller that arms the network reactors, and publishes each new dataset snapshot before replying — slow storage commits never block the network reactor or query workers (§5.2, §9.2, §9.6)
**Revision 6 changes:** queries snapshot the pipeline runtime (index/forwarder/policy `Arc`s) under a short read lock and release it before lookup/forwarding, so reloads never wait behind upstream I/O (§5.3, §8.2); store commits are targeted — planned from the single requested mutation with incremental size accounting and copy-on-write in-memory update, never a whole-dataset clone/recount per admin update (§9.6, D-26)
**Revision 5 changes:** the legacy-config converter is removed (there is no legacy-config importer in any binary); the Coordinode LSM (`coordinode-lsm-tree`) is confirmed as the critical, shipped storage engine — the interim snapshot store is superseded (D-20)
**Revision 4 change:** the HTTP-edge JSON codec is the `serde-json-core` crate (D-3, §4, §4.3, §12.5)
**Status:** Revision 7. The ARMv7 static-musl Rust target, `io-uring` crate usage on ARMv7, and the core io_uring opcode subset are proven on this board/kernel class (exact firmware still recorded in Phase 0); the storage engine (Coordinode `IoUringRawFs`), TCP listener and upstream-pool paths, and `dnxapi`/hyper remain Phase 1 proof gates (§20, §22)
**Target:** Luckfox Pico Max (RV1106 family), SPI NAND, Buildroot Linux; host Linux (x86-64/aarch64) for development and CI
**Primary language:** Rust (target: static `armv7-unknown-linux-musleabihf`, musl)
**I/O model:** Linux `io_uring` for the entire data plane (network, files, timers, control socket)
**Schema/encoding:** Buffa-generated Protocol Buffers, binary only (storage records and control protocol)
**Storage engine:** `coordinode-lsm-tree` over `IoUringRawFs` (`io-uring-raw`)
**Filesystem:** UBIFS on UBI
**Date:** 2026-12-14

---

## 1. Executive summary

dnxpro is a small, memory-bounded DNS server for resource-constrained Linux devices. It provides conventional forwarding-resolver behaviour (per-domain upstreams, no caching of upstream answers, local records, hosts files, address overrides, bogus-IP filtering) and adds three things:

1. **Durable admin data, fully resident read cache**: about 100 zones with about 10 records each (roughly 1,000 records, a few hundred KiB) are stored durably on SPI NAND/UBIFS and held completely in a bounded RAM index for serving, so steady-state lookups never touch disk.
2. **Reply rewriting hooks**: a rules engine that pre-processes queries and post-processes and rewrites results is **developed later**; v1 ships the pre/post hook points as no-ops (D-21).
3. **`io_uring` all the way**: after startup, every read, write, accept, connect, send, receive, timeout and fsync is a ring submission. No epoll, no blocking file I/O, no thread-per-connection.

It ships as three cooperating executables:

| Binary | Role | Talks to |
|---|---|---|
| `dnxpro` | DNS server process. Owns the database, admin read cache, rules, upstream state, and the control socket | DNS clients, upstream resolvers, LSM files, unix control socket |
| `dnxtool` | CLI admin tool for operators and scripts | `dnxpro` via unix control socket |
| `dnxapi` | HTTP REST API server (a separate process so the DNS daemon never parses HTTP) | `dnxpro` via unix control socket; HTTP clients |

Only `dnxpro` opens the LSM database (the engine is single-process). `dnxtool` and `dnxapi` are stateless clients of the control protocol, which keeps the attack surface of the DNS process small and lets the API be stopped, upgraded or omitted from the image independently.

dnxpro does not embed or link any external resolver daemon; references to legacy-resolver behaviour below are behavioural comparisons only (governing rule 8; mapping: §13.2).

### Governing design rules

1. Preserve the boot chain; let UBI/UBIFS manage NAND.
2. The durable copy of admin DNS data lives on disk; the whole admin dataset (about 1,000 records) is held in a bounded RAM index for serving.
3. Every I/O on the data plane goes through io_uring, and a test proves it.
4. One owner of state: `dnxpro` writes; everything else asks.
5. The database holds only DNS records and metadata, and every durability claim is traceable to a tested flush-on-commit sequence.
6. Rewriting a reply is a deliberate, logged, rule-driven act; never a side effect.
7. Only admin-managed data is read-cached; answers from upstream (internet) resolvers are never stored in RAM or on flash (§8.6).
8. **dnsmasq is a behavioural reference only — never integrate it.** Do not link, embed, copy, invoke, or depend on dnsmasq (binary, libraries, config or runtime files) in any binary, test that ships, or the target image. Never mirror its option, variable, function, file, or field names in dnxpro identifiers, config keys, proto fields, or control/REST fields — use generic domain terms (upstream, forwarder, local zone, address override, bogus-answer filter). The only sanctioned uses are reading its manual and comparing observable DNS behaviour in lab tests; the legacy-option mapping lives in documentation only (§13.2).

### Critical hardware principle (unchanged)

Boot ROM and bootloader regions stay raw and untouched. The goal is **all usable non-boot NAND under one UBI device**, not formatting every physical NAND byte as UBIFS. The exact partition map must be derived from the actual board, SDK revision, NAND geometry and bootloader configuration before anything is flashed.

> **Safety correction (retained):** Do not use a guessed `250M(ubi)` partition string or any unverified partition arithmetic. Luckfox documentation and SDK examples show different allocations; inspect the exact image and device before changing anything.

---

## 2. Goals and non-goals

### 2.1 Goals

1. Serve DNS over UDP and TCP (RFC 1035, RFC 7766 TCP behavior, EDNS(0) per RFC 6891) on IPv4 and IPv6.
2. Act as a **forwarder** with conventional upstream selection (global servers, per-domain servers, strict-order or all-servers, health tracking, failover). **Upstream answers are never cached**; only admin-managed records are read-cached.
3. *(On hold, D-19)* Iterative recursion from the root: it needs retained delegation data, which is a cache of upstream data, so it is not part of v1.
4. Serve **local data**: hosts-file entries, `address`-style overrides, authoritative local zones and RRsets from the disk database.
5. **Rewrite replies** (and short-circuit queries) with a rule engine, **developed later (v1 ships only the pre/post hook points, D-21)**: synthesize, block, replace addresses, clamp TTLs, strip types, filter AAAA, bogus-IP to NXDOMAIN, DNS-rebind protection, CNAME retargeting.
6. Use **io_uring for all data-plane I/O**, including the unix control socket and the HTTP API server, with capability probing and a documented fallback tier for the Luckfox kernel.
7. Hold the admin dataset (about 100 zones × 10 records ≈ 1,000 records; design envelope 10,000) fully in RAM for serving, with a durable on-disk copy and measured write amplification. Larger datasets use the scale-up path (D-15).
8. Recover a consistent database after process crash, unclean reboot or power interruption (engine recovery from durable flushes; no log replay).
9. Provide a stable **control protocol** (binary protobuf over unix socket), a **CLI** (`dnxtool`) and a **REST API** (`dnxapi`) over it.
10. Be self-contained in a Buildroot image: no database daemon, no C/C++ database engine, no target-side `liburing`.

### 2.2 Non-goals for the first release

- DHCP, TFTP, router-advertisement or any other non-DNS function of a legacy all-in-one resolver.
- Integration with, or runtime dependence on, any external resolver daemon — including dnsmasq (governing rule 8). It is a behavioural reference only.
- Caching of upstream (internet) DNS answers of any kind: positive, negative, stale, prefetched or persisted.
- Iterative recursion from the root (on hold, D-19).
- DNSSEC **validation** (the server passes DO/AD/RRSIG data through when no rewrite touched the answer; validation is a later milestone, see §22 D-6).
- DoT, DoH, DoQ listeners or upstreams (design leaves room; not in v1).
- Authoritative zone transfers (AXFR/IXFR), dynamic UPDATE (RFC 2136), NOTIFY.
- MongoDB compatibility, BSON, general document queries, JSON persistence or JSON configuration.
- Distributed operation, replication, clustering.
- TLS termination in `dnxapi` (v1 binds loopback/LAN and documents a reverse-proxy or VPN; see §12.6).
- Loading the full dataset, full key index, all rules or all RRsets into RAM.
- Direct NAND/MTD programming from the application.
- Unverified repartitioning of a production board.

---

## 3. Target platform and constraints

### 3.1 Hardware baseline

| Item | Target |
|---|---|
| Board | Luckfox Pico Max |
| SoC family | Rockchip RV1106; verify exact board/device-tree identity |
| CPU | 32-bit ARM Cortex-A7 class. **Believed single-core on RV1106; verify with `/proc/cpuinfo`.** Design must be correct and fast on one core and must not assume parallelism |
| RAM | 256 MiB nominal; camera/NPU/ISP carve-outs reduce what Linux sees; measure `MemAvailable` on the real image |
| Storage | SPI NAND, vendor examples commonly show 256 MiB |
| OS | Luckfox Buildroot Linux SDK |
| Filesystem | UBIFS over UBI |
| ABI | ARMv7 hard-float, chosen after toolchain inspection (§15.2) |

The Luckfox Pico Max is documented with 256 MiB DDR3L and 256 MiB SPI NAND. That is physical capacity, not what dnxpro can use: boot regions, rootfs, UBI/UBIFS metadata, bad-block reserves and free-space headroom reduce usable capacity. [Luckfox Pico Pro/Max hardware specifications](https://wiki.luckfox.com/Luckfox-Pico-Pro-Max/)

The build must record the exact SDK commit, kernel version, board configuration file, device-tree file, bootloader version and NAND part number. Do not assume a wiki example matches the currently flashed firmware.

### 3.2 Kernel and io_uring capability tiers

The target board's Buildroot kernel is a 5.10-class kernel with `CONFIG_IO_URING=y`. The following io_uring operations are **proven in production use on this board/kernel class** by a static ARMv7 musl Rust deployment using the `io-uring` crate: `RECVMSG`/`SENDMSG` (including `IP_PKTINFO` ancillary data on receive), `RECV`/`SEND`, `TIMEOUT` and `ASYNC_CANCEL`, probed at startup with `IORING_REGISTER_PROBE` and verified by a loopback exchange, failing closed when unavailable. `ACCEPT` and `CONNECT` (required by dnxpro's TCP listeners and upstream pool) are long-standing Tier A-class opcodes but are **not** covered by that proof; Phase 0/1 probes them on the exact firmware before any code assumes them. The plan therefore still defines capability tiers, probed at runtime, and implements the data plane so that **Tier A is sufficient**. Tier B is an optimization.

| Tier | Kernel (per upstream io_uring history; **verify on target**) | Operations used |
|---|---|---|
| **A: baseline (required)** | ≥ 5.10 | `RECVMSG`, `SENDMSG`, `RECV`, `SEND`, `TIMEOUT`, `ASYNC_CANCEL` (proven on target class); `ACCEPT`, `CONNECT`, `READ`/`WRITE` (incl. fixed buffers), `FSYNC`, `OPENAT`, `CLOSE`, `STATX`, `LINK_TIMEOUT`, `POLL_ADD` (single-shot), `PROVIDE_BUFFERS`, registered files/buffers, eventfd registration, probe (probed in Phase 0/1) |
| **B: optimized (optional)** | ≥ 5.19 / 6.x | multishot `ACCEPT`, multishot `RECV`/`RECVMSG`, ring-mapped provided buffer rings, `SOCKET` op, multishot poll |

Tier A design consequences (these are requirements, not suggestions):

- **No multishot assumption.** The UDP receive path keeps *N* single-shot `RECVMSG` operations posted per listening socket and re-arms each on completion. N is configurable (default 8 on Pico).
- **Sockets are created at startup** with ordinary `socket`/`bind`/`listen`/`setsockopt` syscalls (the `SOCKET` op does not exist in Tier A). Upstream sockets come from a **pre-created pool** (see §8.4), so no socket creation happens on the query path.
- **`SHUTDOWN` is not available in Tier A**; connections are closed with `CLOSE` (and `SO_LINGER` where needed).
- Registered buffer pools use `PROVIDE_BUFFERS` or fixed-buffer registration, not buffer rings.

Required kernel symbols (verify the built `.config`, not only menuconfig):

```text
CONFIG_IO_URING=y
CONFIG_MTD=y
CONFIG_MTD_SPI_NAND=y
CONFIG_MTD_UBI=y
CONFIG_UBIFS_FS=y
CONFIG_UNIX=y
CONFIG_INET=y
CONFIG_IPV6=y        # if IPv6 service is required
```

Also verify at runtime that io_uring is not disabled by sysctl/policy (`kernel.io_uring_disabled` exists only on newer kernels) and that the dnxpro user may create a ring.

Ring access in `src/io` uses the **`io-uring` crate** (pinned exactly in `Cargo.lock`, currently `=0.7.17`). It provides typed submission-entry builders for the Tier A opcodes (`RecvMsg`, `SendMsg`, `Accept`, `Connect`, `Timeout`, `LinkTimeout`, `AsyncCancel`, `Fsync`, `OpenAt`, `Statx`, `Fadvise`), setup options including `setup_attach_wq`, `Submitter` registration of files, buffers and eventfds, and `register::Probe`. **Its prebuilt bindings cover only 64-bit targets; 32-bit ARM is refused at compile time** ([docs.rs/io-uring](https://docs.rs/io-uring/latest/io_uring/)). The proven workaround on this target is `--cfg io_uring_skip_arch_check` in `scripts/arm-release.sh` for `armv7-unknown-linux-musleabihf`, used **only after** `scripts/check-io-uring-abi.sh` proves the crate's selected x86_64 kernel-ABI definitions are layout-identical on ARMv7: C `_Static_assert`s on sizes/alignments and non-padding field offsets/widths of the core structs (`io_uring_sqe`, `io_uring_cqe`, `io_uring_params`, ring offsets, `__kernel_timespec`, …), plus a bindgen comparison of ARM-generated bindings compiled with rustc. The check script carries a guard on the pinned crate version and must be re-run — and its guard updated — whenever the `io-uring` crate is bumped; never remove the check while the bypass is in use. (Vendoring generated ARMv7 bindings is retained only as a fallback if this gate ever fails.) The Coordinode engine's `io-uring-raw` backend (`IoUringRawFs`) is a separate ring (Ring B); whether it can share the crate and bindings is checked in Phase 1 (D-24). ARM32 compile and runtime behaviour of the crate and of the raw backend remains a **hard proof-of-concept gate** (Phase 1).

### 3.3 Definition of "io_uring all the way"

To make the requirement testable, it is defined precisely:

**Allowed outside the ring** (startup, shutdown and control-path setup only):

`socket`, `bind`, `listen`, `setsockopt`, `getsockopt` (including `SO_PEERCRED` once per accepted control connection), `io_uring_setup/enter/register`, `eventfd2`, `signalfd4`, `getrandom`, `statfs` (startup-time filesystem-type check only), `unlinkat` (orphan zone-file GC in the maintenance path, Tier A only; Tier B uses the ring op), `mmap/munmap/mprotect`, `clone`/`futex` (thread start and park), `prctl`, `setuid/setgid/capset`, `sigprocmask`, `exit_group`, `clock_gettime` (vDSO), `madvise`, `mlock`.

**Must go through the ring** (steady state, after readiness is signalled):

UDP/TCP receive and send, accept, connect, close of sockets and files, all LSM file I/O (open, read, write, fsync, statx), timers and timeouts, unix control socket accept/read/write, HTTP accept/read/write in `dnxapi`, signal and eventfd waits.

**Acceptance test:** run each binary under a seccomp-bpf filter (or `strace -f` allowlist check in CI) that traps any syscall outside the allowed set once the process reports ready. A single trapped syscall fails the build. A standard-filesystem fallback may exist only in host unit-test builds (§7.9).

### 3.4 Runtime memory budget (targets, not proven yet)

Phase 1–3 must map each row to a real engine/runtime setting or to an application-level admission limit with a measurement.

| Resource | `dnxpro` Pico target |
|---|---:|
| LSM block cache | 1 MiB max (dataset is about 150 KiB) |
| LSM active memtable | 1 MiB |
| LSM multi-get metadata budget | 1 MiB initial (engine default is 8 MiB; lower explicitly if the pinned revision exposes it) |
| Admin record index (RAM; the entire admin dataset) | 2 MiB hard cap (about 10× the expected ~150 KiB) |
| Rewrite hot index (RAM) | 0 in v1 (rules engine later) |
| Pinned zone-read arena (scale-up only, D-15) | 256 KiB default (64 × 4 KiB slots), ≤ 1 MiB; counts against `RLIMIT_MEMLOCK` |
| Zone fence index (RAM; scale-up only) | ~64 KiB per 200k entries (prototype-measured) |
| Zone overlay mirror (RAM; scale-up only) | 1 MiB hard cap |
| Packet/I-O buffer pool | ≤ 1 MiB (e.g. 128 × 4 KiB + TCP slots) |
| In-flight query contexts | 64 default, 256 hard cap; pre-allocated slab |
| Pending commit batch | 256 KiB max |
| Compaction | 1 worker |
| LSM file-descriptor cache | 16 entries |
| io_uring SQ/CQ depth | 128 (network ring), 32 (storage ring) initial |
| Thread stacks | ≤ 3 threads × 256 KiB |
| Static binary size | ≤ 2 MiB per binary target (reference class: ≈1.1 MiB stripped static ELFs on this target); recorded per release (§15.2) |
| **Process RSS target** | **≤ 32 MiB steady state (proposal; the engine's filters, index blocks and internal buffers are *additional* to the block cache)** |
| Admin dataset in RAM | **The entire dataset (cap 2 MiB); never anything larger** |

| Resource | `dnxapi` target |
|---|---:|
| Concurrent HTTP connections | 16 max |
| Per-connection buffers | 16 KiB request + 32 KiB response cap |
| **Process RSS target** | **≤ 8 MiB** (proposal; hyper's code and buffers are included) |

`dnxtool` is a short-lived client; target ≤ 2 MiB RSS.

### 3.5 Workload and sizing envelope

- **Use case:** internal DNS for Kubernetes and the company WAN. Upstream is one or two conventional caching forwarders that do their own caching and resolving.
- **Admin dataset:** about 100 zones with about 10 records each, so roughly 1,000 RRsets. At about 150 bytes per record in the index (key, value, overhead) that is about 150 KiB; the 10× envelope (10,000 records) is about 1.5 MiB. The whole dataset is resident in RAM.
- **Consequences:** steady-state queries never read disk; disk is touched only by commits and the startup load. The LSM compaction, zone-file extents and pinned arena built for much larger data are not exercised at this scale (D-15, D-20). A ~150 KiB compact sorted index is also the first realistic chance of staying resident in L2; the RV1106 L2 size must be verified and residency measured, not assumed.
- **Scale-up trigger:** more than 10,000 records or a RAM index above 2 MiB enables the zone-file read path (§9.7).
- **Unknown, to be measured:** client count and queries per second.

---

## 4. Technology decisions

| Concern | Selected technology | Reason / qualification |
|---|---|---|
| Async runtime | **No tokio runtime and no general-purpose executor.** `src/io` reactor over the `io-uring` crate; `dnxpro` core is explicit state machines; `dnxapi` runs hyper futures on a small single-threaded io_uring executor (`src/io/exec.rs`) | No epoll-based runtime; small footprint; full control over op submission and buffer lifetimes |
| LSM storage | `coordinode-lsm-tree` | Pure-Rust embedded LSM with point, multi-get, prefix/range scan and compaction |
| Engine file backend | `IoUringRawFs` (`io-uring-raw` feature) | Raw Linux io_uring backend; avoids the normal backend's 64-bit-only bindings |
| Ring access in `src/io` | **`io-uring` crate `=0.7.17`** with `--cfg io_uring_skip_arch_check`, gated by the ABI check script | Typed opcodes, probe, registration, `attach_wq`, maintained upstream; proven on ARMv7 on this board (§3.2, **D-1 resolved**); the raw layer in the zone-read prototype is the fallback |
| Schema / wire for internal data | Buffa + `.proto`, binary only | Storage values and control protocol |
| DNS wire codec | **Own minimal codec** in `src/core/codec.rs` | Bounded, allocation-aware, fuzzed. `hickory-proto` is used only as a **dev-dependency oracle** in tests (it pulls async runtime code) |
| HTTP server | **hyper 1.x** (`http1` + `server` features only) with `http`, `http-body-util`, `bytes`; own tiny router | Correct, widely used HTTP/1 implementation (parsing, keep-alive, size limits, `Date`); no HTTP framework. hyper's `tokio` dependency (`sync` feature only) is accepted; the tokio runtime, `hyper-util` and tokio I/O features are forbidden. Measured: about +176 KB on x86-64 (`opt-level = "s"`, LTO) for a minimal http1 server plus the io-uring crate; ARM32 size is measured in Phase 1 |
| HTTP edge JSON | **`serde-json-core` 0.7** (https://github.com/rust-embedded-community/serde-json-core), linked by feature `api` with request parsing behind `api-json`: typed-DTO deserialization (`from_slice_escaped`) and typed-DTO serialization (`to_slice`) in `src/api/json.rs` | See D-3; never used outside `dnxapi`. The crate is `no_std`/allocation-light (no dynamic `Value`, no `deserialize_any` — requests are typed DTOs), integers parse directly into the target integer types (no float detour, u64 precision preserved), project MSRV 1.99 (§4.2). The full `serde_json` crate is not used |
| Config format | TOML, parsed once at startup/reload | No JSON config |
| Key encoding | Custom Rust binary codec | Lexicographic order for DNS suffix scans |
| Durability | Flush-on-commit (no WAL) | Atomic batch to memtable, then synchronous durable flush before acknowledgment; the engine manifest is the only bookkeeping. Requires the Phase 1/5 crash-atomicity verification gate |
| Filesystem | UBIFS on UBI | Raw-NAND-aware, wear-leveled |
| Randomness | `getrandom` syscall | Transaction IDs, source ports, 0x20 casing, cookies |
| Build | musl.cc ARMv7 cross toolchain + Rust `armv7-unknown-linux-musleabihf` via `scripts/` | Static musl proven on target (§15.2); no target-libc matching, no target-side `liburing` |
| Rust conventions | [BeautifulRust](https://github.com/morganlinton/BeautifulRust) agent skills (`rust-best-practices`, `rust-review`, `rust-port`) and its tested clippy config | Distilled from the Google, Rust API, Effective Rust, Design Patterns and Microsoft guides; project overrides listed in `AGENTS.md` |
| Error types | `thiserror` outside `src/io`; hand-written errors in `src/io` | Compile-time only; keeps the io layer dependency-free (decision D-14) |

### 4.1 Engine relationship and API boundary (retained)

`coordinode-lsm-tree` is the lower-level LSM engine forked from `fjall-rs/lsm-tree`; it is **not** the Fjall high-level crate. dnxpro uses the Coordinode LSM API directly because of its pluggable filesystem interface. Pin the dependency to a reviewed Git commit, commit `Cargo.lock`, and record commit, package version, license and `rust-version` in `docs/third-party-components.md`. Never build production images from a moving `main`.

### 4.2 Cargo features and binary policy

One Cargo package, one library crate, three binaries. Features keep each binary lean:

```toml
[package]
name = "dnxpro"
edition = "2021"
rust-version = "1.99"          # required by the pinned coordinode-lsm-tree revision; raise deliberately only

# [lints] block copied from BeautifulRust lints/lints.toml plus project additions (§23)

[features]
default = []
server   = ["dep:coordinode-lsm-tree", "dep:buffa"]   # core + storage + io
tool     = ["dep:buffa"]                              # CLI + control client
api      = ["dep:buffa", "dep:hyper", "dep:http-body-util", "dep:bytes", "dep:serde-json-core"]   # HTTP + control client + JSON serialization
api-json = ["api"]                                   # JSON request parsing at HTTP edge (src/api)
metrics  = []                                         # extra counters, test builds first

[[bin]]
name = "dnxpro"
path = "src/bin/dnxpro.rs"
required-features = ["server"]

[[bin]]
name = "dnxtool"
path = "src/bin/dnxtool.rs"
required-features = ["tool"]

[[bin]]
name = "dnxapi"
path = "src/bin/dnxapi.rs"
required-features = ["api"]

[dependencies]
# `coordinode-lsm-tree`: v8.1.1
coordinode-lsm-tree = { git = "https://github.com/structured-world/coordinode-lsm-tree", rev = "708fe5fd62a5b5d36011ef031185c6f7860fc39d", default-features = false, features = ["std", "io-uring-raw"], optional = true }
buffa    = { version = "=0.9.2", default-features = false, features = ["std"], optional = true }
io-uring = "=0.7.17"                                   # src/io, all binaries; ARMv7 via gated io_uring_skip_arch_check (§3.2)
libc     = "0.2"                                       # startup socket/bind/setsockopt and constants
hyper    = { version = "1", default-features = false, features = ["http1", "server"], optional = true }
http-body-util = { version = "0.1", optional = true }
bytes    = { version = "1", optional = true }
serde-json-core = { version = "0.7", default-features = false, optional = true }  # src/api only, feature api (parsing behind api-json, D-3)

[profile.release]
opt-level = "z"      # proven ≈1.1 MiB static binaries on target; revisit only with measurements
lto = "fat"
codegen-units = 1
panic = "abort"
overflow-checks = true
strip = true
```

`.cargo/config.toml` (ARMv7 musl target; mirrors `scripts/bootstrap-arm-musl.sh`, §15.2):

```toml
[target.armv7-unknown-linux-musleabihf]
linker = "armv7l-linux-musleabihf-gcc"
rustflags = ["-C", "target-feature=+crt-static"]
```

The arch-check bypass is conditional: `scripts/arm-release.sh` runs `scripts/check-io-uring-abi.sh` first and refuses to build if the ABI equivalence check fails for the pinned `io-uring` version (§3.2).

Rules: no Buffa JSON generation; do not enable Coordinode's `parallel` feature (one explicitly controlled compaction worker); the `io_uring_skip_arch_check` bypass may be used only while the ABI check passes for the pinned crate version (update the check's version guard on every `io-uring` bump); optional metrics enabled in test builds first.

### 4.3 Approved third-party crates

| Crate | Where | Notes |
|---|---|---|
| `io-uring` `=0.7.17` (and `libc`) | `src/io`, all binaries | Only way to reach the ring; ARMv7 via gated `io_uring_skip_arch_check` (§3.2); startup-only `libc` socket calls |
| `coordinode-lsm-tree` | `src/storage`, `dnxpro` only | Pinned commit (§4.1) |
| `buffa` | `src/proto` | Binary protobuf only |
| `hyper` 1.x (`http1`, `server`), `http`, `http-body-util`, `bytes` and their transitive crates (`httparse`, `httpdate`, `itoa`, `pin-project-lite`, `smallvec`, `futures-core`, `atomic-waker`) | `src/api`, `dnxapi` only | No `http2`, no `client`; no `hyper-util` |
| `tokio` with **only** the `sync` feature (transitive via hyper) | `dnxapi` only | CI check: `cargo tree -e features -i tokio` shows nothing but `sync`; no runtime, net, time or io features |
| `serde-json-core` 0.7 | `src/api` only, feature `api` (parsing gated by `api-json`) | HTTP-edge JSON (D-3); typed DTOs only (no dynamic `Value`/`deserialize_any` in the crate); `serde` traits/derive allowed only through this crate in `src/api` |
| `thiserror` | outside `src/io` | Compile-time derive (D-14) |
| `hickory-proto` | dev-dependency only | Differential-test oracle |

Forbidden: any tokio runtime or other async runtime (`async-std`, `smol`, `mio`), `hyper-util`, `anyhow`, `tracing`/`log`, the full `serde_json` crate, `clap`. `serde` itself may appear only as the trait surface of `serde-json-core` inside `src/api` (feature `api`). Every addition needs a decision record (size, license, ARM32 support, maintenance) and a clean `cargo deny` run.

---

## 5. System architecture

### 5.1 Process topology

```text
   DNS clients (UDP/TCP :53)            HTTP clients (:8080)        operator shell
            |                                   |                        |
            v                                   v                        v
   +------------------+                +----------------+        +---------------+
   |      dnxpro      |                |     dnxapi     |        |    dnxtool    |
   |  (DNS server)    |<---------------|  REST -> ctl   |        |  CLI -> ctl   |
   |                  |    unix socket |  client        |        |  client       |
   |  net ring        |<-------------------------------------------+             |
   |  storage ring    |    /run/dnxpro.sock (binary protobuf)
   +---+----------+---+
       |          |
       |          +--> upstream resolvers (UDP/TCP, io_uring)
       v
   LSM (io_uring files) -> UBIFS -> UBI -> SPI NAND
```

### 5.2 `dnxpro` internal architecture

```text
                 +-------------------- src/core --------------------+
 UDP/TCP in ---> | listeners -> admission -> query pipeline          |
                 |   ACL/rate  -> local data -> pre-rewrite          |
                 |   -> admin read cache -> forward to upstream      |
                 |   -> post-rewrite -> response (nothing stored)    |
                 +--------+-----------------------+------------------+
                          |                       |
                 storage requests          control requests
                 (bounded queue)           (from src/io ctl server)
                          |                       |
                 +--------v--------+     +--------v---------+
                 | storage worker  |     |   src/io         |
                 | thread + ring B |     |   ring A reactor |
                 | LSM only        |     |   UDP/TCP/unix   |
                 +-----------------+     +------------------+
```

**Threading model (single-core aware):**

| Thread | Ring | Responsibility |
|---|---|---|
| T0 reactor | Ring A (network) | All sockets, timers, signals, control socket, query state machines. Never blocks, never touches the LSM directly |
| T1 storage worker (`src/storage/worker.rs`) | Ring B (engine's `IoUringRawFs`, attached to ring A's kernel async-worker pool with `IORING_SETUP_ATTACH_WQ` if the kernel and backend allow it) | LSM reads, atomic batch apply, durable flush, compaction |
| T2 compaction | Ring B (engine-owned) | The single LSM compaction worker |

T0 ↔ T1 communicate through two bounded queues (requests, completions). T1 signals T0 by writing an `eventfd` that T0 has armed with an io_uring `READ`. T0 never waits on T1 synchronously. If the pinned engine's `Fs` trait turns out to be fully synchronous (verify in Phase 1), "io_uring all the way" still holds because the synchronous calls simply submit-and-wait on Ring B inside T1, and T0 stays non-blocking.

**Shipped implementation (rev. 7):** T1 is `src/storage/worker.rs`. It owns the engine (`Engine` in `src/storage/store.rs`) for its whole lifetime, opens the tree on its own thread, and **reports startup completion over a channel**; daemon startup waits for that report before arming the network reactors, so no query is served against a half-opened store. Mutations arrive as jobs on a bounded queue (depth 32; full → `RESOURCE_EXHAUSTED` instead of unbounded blocking) and execute serially on T1; the worker publishes the new dataset into the shared snapshot slot *before* replying, so control-plane callers (never the reactor or query workers) are the only threads that wait on storage, and readers serve the last published `Arc<Dataset>` with no queue hop. Channel completion replaces the sketched eventfd wake-up; the isolation property is the same. Dropping the last store handle disconnects the queue, the worker closes the tree, and only explicit `Store::shutdown` joins it.

On a single core, three threads are time-sliced, not parallel. Correctness must not depend on concurrency; the split exists to keep DNS packet handling responsive while the LSM does blocking-style work.

### 5.3 Query lifecycle (DNS path)

The flow, as specified:

1. A client sends a DNS query to `dnxpro`.
2. `dnxpro` checks the **admin read cache**. If the name falls under a registered admin zone and a matching record exists, it answers from it. (About 100 zones, about 10 records each; the entire dataset is resident.)
3. If no record is found, the query goes to the **upstream DNS service** (a conventional upstream resolver with its own caching and resolving) and the reply is returned to the client. `dnxpro` stores nothing from it.
4. A **rules engine**, developed later, will be able to pre-process and post-process the query and rewrite the result. v1 provides the hook points only.

Detailed steps on the reactor:

1. T0: `RECVMSG` completes on a listener; the packet header is parsed and validated (§8.1). Malformed → drop or FORMERR per policy.
2. **Admission**: ACL check, per-client token bucket, global in-flight cap. Over limit → REFUSED/drop and counter. The worker then snapshots the runtime generation it will resolve against — `Arc` clones of the admin index and forwarder plus the policy — under a short read lock and **releases the lock before any lookup or forwarding**, so a reload never waits behind a query blocked on upstream I/O and every in-flight query sees one consistent generation (D-26).
3. **Normalize**: lower-case the name for matching, preserve original case for the reply echo.
4. **PRE hook**: a no-op in v1; later the rules engine (§10) runs here and may answer, rewrite or select an upstream.
5. **Admin lookup** (pure in-memory): longest-suffix match of the name against the registered admin zones, then an exact `(name, type, class)` lookup in the RAM index. Found → build an authoritative answer and go to step 8. Not found → step 6, unless the zone is flagged `authoritative` (D-22), in which case NXDOMAIN/NODATA is answered locally.
6. **In-flight coalescing** (optional, default off, D-18): an identical pending upstream query may share its reply; nothing is retained afterwards.
7. **Forward**: send a fresh query to the selected upstream via pooled sockets; timers by `TIMEOUT`/`LINK_TIMEOUT`. The reply is validated and returned; **it is not stored**. The upstream's own cache is the only cache for internet names.
8. **POST hook**: a no-op in v1; later the rules engine rewrites the reply here. Re-serialize with name compression and enforce size/TC rules.
9. `SENDMSG` the response; record counters; free the slab slot.

Step 5 never waits: it needs no storage request and no disk I/O. Only step 7 waits, and only on the network.

### 5.4 Module layering and dependency rules

```text
src/io      -> depends on: (std only), src/proto (control framing types)
src/storage -> depends on: src/io (ring file ops), src/proto, coordinode-lsm-tree, buffa
src/core    -> depends on: src/storage, src/io, src/proto, buffa
src/tool    -> depends on: src/io (ctl client), src/proto
src/api     -> depends on: src/io (ring, TCP server, ctl client), src/proto
```

- `src/io` must not import `storage`, `core`, `tool` or `api`. `src/storage` must not import `core`, `tool` or `api`.
- `src/core` reaches the network and clock **only** through `src/io` traits (`Reactor`, `UdpSocket`, `TcpListener`, `Timer`) and reaches **the database only** through `src/storage` (the `StorageApi` trait); read-only input files (config, hosts, resolv, root hints) are read through `src/io` file ops. `src/storage` reaches the disk **only** through its `FileOps` trait, implemented over `src/io` ring file operations. Core is therefore testable on a deterministic mock reactor plus the in-memory `MemStorage`.
- Only `src/storage` may depend on `coordinode-lsm-tree`; CI fails if any other module imports it.
- Only `src/io` may depend on the `io-uring` crate; only `src/api` may depend on `hyper`, `http-body-util` and `bytes`. CI inspects `cargo tree`: `hyper` must be absent from `dnxpro` and `dnxtool`, and `tokio` may appear only with the `sync` feature.
- `src/tool` and `src/api` must never link the LSM or any `src/storage` or `src/core` module. The feature flags in §4.2 enforce this at compile time; CI runs `cargo tree` per binary and fails if `coordinode-lsm-tree` appears in `dnxtool`/`dnxapi`.
- A Rust note: a crate-root module named `core` shadows the extern `core` crate for bare paths in `lib.rs`. Use `::core::…` there, keep `#![deny(unused_qualifications)]`, and let rustc/clippy in CI confirm there are no ambiguity errors (Phase 1 scaffolding task).

---

## 6. Repository structure

```text
dnxpro/
├── Cargo.toml
├── Cargo.lock
├── build.rs                    # only if buffa-build is selected
├── buf.yaml
├── buf.gen.yaml
├── proto/
│   └── dnxpro/
│       ├── storage/v1/storage.proto      # RrsetValue, ZoneMetadata, DatabaseMetadata (no WAL/log messages)
│       ├── rules/v1/rules.proto          # Rewrite rule model (stored + control)
│       └── control/v1/control.proto      # Unix-socket request/response protocol
├── src/
│   ├── lib.rs
│   ├── bin/                    # thin scaffolding: ~30-line mains, no logic
│   │   ├── dnxpro.rs           #   -> dnxpro::core::run()
│   │   ├── dnxtool.rs          #   -> dnxpro::tool::run()
│   │   └── dnxapi.rs           #   -> dnxpro::api::run()
│   ├── proto/                  # Buffa-generated module wiring only (no logic)
│   │
│   ├── io/                     # >>> io_uring + unix control socket <<<
│   │   ├── mod.rs
│   │   ├── exec.rs             # single-threaded task executor (task slab, wakers) driven by the reactor loop; used only by src/api
│   │   ├── ring.rs             # wrapper over the io-uring crate: SQ/CQ batching, user_data tagging (kind|generation|slot), the one place SQEs are pushed
│   │   ├── probe.rs            # register::Probe, tier A/B detection
│   │   ├── reactor.rs          # event loop, op table, cancellation, shutdown
│   │   ├── op.rs               # typed ops: recvmsg, sendmsg, accept, connect, read, write, fsync, timeout…
│   │   ├── buf.rs              # buffer pools, fixed/provided buffers, lifetime guards
│   │   ├── timer.rs            # TIMEOUT/LINK_TIMEOUT wheel on top of ring timeouts
│   │   ├── net/
│   │   │   ├── udp.rs          # UDP socket + multi-slot recvmsg posting
│   │   │   ├── tcp.rs          # listener, connection state, framing helpers
│   │   │   └── sockopt.rs      # setup-time socket options
│   │   ├── uds/
│   │   │   ├── server.rs       # unix control socket server (accept, peercred, framed I/O)
│   │   │   ├── client.rs       # unix client used by tool and api
│   │   │   └── frame.rs        # length-prefixed frame codec (u32 BE + protobuf payload)
│   │   ├── file.rs             # ring-level file ops: openat/read/write/fsync/statx/close (mechanism only; policy lives in src/storage)
│   │   ├── event.rs            # eventfd, signalfd waits via ring
│   │   └── mock.rs             # deterministic mock reactor for host tests (cfg(test)/feature)
│   │
│   ├── core/                   # >>> service core (the DNS server) <<<
│   │   ├── mod.rs              # run(): startup order, shutdown
│   │   ├── config/             # TOML load, validation, legacy-config import map, reload diff
│   │   ├── codec.rs            # DNS wire codec: message parse/serialize, names, compression, EDNS
│   │   ├── server/             # listeners, admission, ACL, rate limit, query slab/state machine
│   │   ├── resolver/
│   │   │   ├── forward.rs      # upstream selection, failover, health
│   │   │   ├── iterative.rs    # (on hold, D-19; not built in v1)
│   │   │   ├── upstream.rs     # socket pool, txid/port randomization, 0x20, bailiwick
│   │   │   └── coalesce.rs     # optional in-flight merging (D-18); retains nothing after the reply
│   │   ├── cache/              # admin read cache: admin-managed records only; type-enforced (AdminRrset); generation-validated
│   │   ├── local/              # hosts table, address overrides, local-zone lookup
│   │   ├── rewrite/            # rule model, matcher, pre/post stage executor, hot index (persists via storage::repo::rules)
│   │   ├── control/            # control-protocol request handlers (server side)
│   │   └── metrics.rs
│   │
│   ├── storage/                # >>> database and file operations <<<
│   │   ├── mod.rs              # Storage handle, StorageApi trait, open/close, readiness
│   │   ├── api.rs              # request/completion types, deadlines, backpressure, StorageError
│   │   ├── worker.rs           # storage thread (T1), bounded queues, eventfd completion signalling
│   │   ├── engine.rs           # coordinode-lsm-tree tree + IoUringRawFs wiring, resource limits
│   │   ├── key/                # binary key encode/decode, canonical names (encode.rs, decode.rs, name.rs)
│   │   ├── repo/               # typed repositories over namespaces
│   │   │   ├── rrset.rs        #   0x01 overlay: edits (puts/tombstones) over zone files; RAM mirror, 1 MiB cap
│   │   │   ├── zone.rs         #   0x02 zone metadata; active generation per zone
│   │   │   ├── meta.rs         #   0x05 database metadata, generations
│   │   │   ├── rules.rs        #   0x06 rewrite rules
│   │   │   └── sets.rs         #   0x08 large domain sets
│   │   ├── commit.rs           # serialized writer: atomic batch apply, durable flush, group window, commit rate limiter, staged import
│   │   ├── fs/
│   │   │   ├── mod.rs          # FileOps trait: open/read_at/write_at/fsync/statx/close
│   │   │   ├── uring.rs        # IoUringFs: FileOps implemented over src/io ring file ops
│   │   │   ├── ubifs.rs        # fs-type check, UBI sysfs free-space reader, stop-write threshold
│   │   │   └── host.rs         # HostFs (std::fs): host test/dev builds only, cfg-gated
│   │   ├── zone/               # immutable zone files + io_uring read path (§9.7)
│   │   │   ├── format.rs       #   header, leaf extents, fence, CRC-32C, key encoding
│   │   │   ├── writer.rs       #   zone builder (through FileOps in the daemon)
│   │   │   ├── reader.rs       #   fence search, pinned slot cache, READ_FIXED, coalescing
│   │   │   └── publish.rs      #   generation swap, orphan GC, overlay merge
│   │   ├── maintenance/        # compaction scheduling, orphan/staging GC, integrity verify, free-space watchdog
│   │   ├── mem.rs              # MemStorage: in-memory StorageApi for core unit tests
│   │   ├── export.rs           # backup: stream records/rules/sets to and from a protobuf dump file
│   │   └── stats.rs            # flush/compaction byte ledger (RAM only, never persisted)
│   │
│   ├── tool/                   # >>> dnxtool CLI admin tool <<<
│   │   ├── mod.rs              # run(): argv dispatch
│   │   ├── args.rs             # hand-written argv parser (no clap; size)
│   │   ├── cmd/                # status, stats, cache, record, rule, upstream, zone, import, storage, query, config
│   │   ├── render.rs           # table/plain/protobuf-text output
│   │
│   └── api/                    # >>> dnxapi HTTP REST core <<<
│       ├── mod.rs              # run(): server startup
│       ├── http/               # hyper http1 server glue: hyper::rt Read/Write/Timer adapters over io_uring, service wiring, limits
│       ├── router.rs           # path templates -> handlers
│       ├── auth.rs             # bearer tokens, constant-time compare, scopes
│       ├── handlers/           # status, records, rules, upstreams, cache, zones, config, query
│       ├── dto.rs              # HTTP DTO <-> control-protocol mapping
│       ├── json.rs             # JSON codec via serde-json-core (parsing: feature api-json)
│       └── problem.rs          # RFC 9457 problem+json errors
│
├── tests/
│   ├── io_ring_probe.rs
│   ├── syscall_allowlist.rs    # seccomp/strace "io_uring all the way" gate
│   ├── wire_roundtrip.rs
│   ├── key_ordering.rs
│   ├── schema_compat.rs
│   ├── rewrite_semantics.rs
│   ├── resolver_failover.rs
│   ├── lsm_storage.rs
│   ├── crash_recovery.rs
│   ├── io_uring_ubifs.rs
│   ├── power_cut_recovery.rs
│   ├── memory_bounds.rs
│   ├── control_protocol.rs
│   └── api_contract.rs
├── fuzz/                       # cargo-fuzz targets: wire codec, zone reader, control frame, api router, json (HTTP parsing is hyper's)
├── tools/
│   └── dataset_generator/      # bigger-than-RAM record/rule/blocklist generator
├── .cargo/config.toml          # ARMv7 musl linker; bypass supplied only by gated script (§3.2)
├── scripts/
│   ├── bootstrap-arm-musl.sh     # pinned musl.cc ARMv7 toolchain (§15.2)
│   ├── arm-release.sh            # ABI check, then cargo build for the ARM target
│   ├── check-io-uring-abi.sh     # io_uring ABI equivalence check for the pinned crate (§3.2)
│   ├── compare-io-uring-bindings.py
│   └── check-static-arm.sh       # ELF32 ARM, no INTERP/NEEDED, binary-size record
├── buildroot/
│   ├── overlay/
│   └── init.d/                 # S51dnxpro, S52dnxapi
└── docs/
    ├── architecture.md
    ├── io-uring.md
    ├── storage-format.md
    ├── durability.md
    ├── rewrite-rules.md
    ├── control-protocol.md
    ├── openapi.yaml
    ├── legacy-compat.md
    ├── nand-layout-migration.md
    ├── buildroot.md
    ├── recovery-runbook.md
    ├── benchmark-plan.md
    └── third-party-components.md
```

The five mandated source directories (`src/io`, `src/storage`, `src/core`, `src/tool`, `src/api`) are preserved exactly. `src/lib.rs`, `src/bin/` and `src/proto/` are required Cargo/generated-code scaffolding and contain no logic.

---

## 7. `src/io` — io_uring layer and unix control socket

### 7.1 Responsibilities

`src/io` owns every interaction with the kernel. It exposes safe, typed operations to the other modules and hides ring mechanics, buffer lifetimes and capability tiers. It contains no DNS, HTTP or storage knowledge.

### 7.2 Ring and reactor

- One `Ring` per thread that does I/O (network ring, storage ring), built on the `io-uring` crate (`IoUring`, `Builder`, `Submitter`, `opcode::*`). Each ring is single-owner; no cross-thread submission. `src/io` adds what the crate does not: `user_data` tagging, generation checks, owned-buffer slabs, cancellation bookkeeping, timers and the executor.
- Submissions are batched: operations are queued in the SQ and flushed with one `io_uring_enter` per loop iteration, which also waits for at least one completion.
- Every operation carries a 64-bit `user_data` that encodes `(kind:8 | generation:24 | slot:32)`. The generation counter prevents a late completion from being delivered to a recycled slot.
- **Buffer ownership rule:** a buffer submitted to the kernel is owned by the ring until its completion (CQE) is reaped, *including after cancellation*. Buffers are never freed, moved or reused on cancel; they return to the pool only on the CQE. This is the central memory-safety invariant of the layer and is covered by tests (cancel storms, shutdown with ops in flight) and Miri-style review of every `unsafe` block.
- `unsafe` is confined to `src/io` modules `ring.rs` (OS queries and ring helpers), `buf.rs` (arenas), `udp.rs` (SQEs and buffers), `socket.rs` (socket setup) and `peer.rs` (credentials). The `io-uring` crate's internals are third-party code; no raw `io_uring_*` syscall appears anywhere in dnxpro. Every `unsafe` block carries a safety comment and is listed in `docs/io-uring.md`.
- CQ overflow handling: if `IORING_FEAT_NODROP` is present, drain and continue; otherwise size the CQ at 2× SQ, and treat an overflow counter increase as a fatal diagnostic in tests.
- Timeouts: `TIMEOUT` for timers, `LINK_TIMEOUT` for per-op deadlines (upstream queries, connection idle, control-socket idle). A hashed timer wheel on top of a single re-armed `TIMEOUT` is used when more than ~64 timers are live.

### 7.3 Capability probing and fallback

At startup `probe.rs` calls `Submitter::register_probe` (`io_uring::register::Probe`), records supported opcodes and features, and selects Tier A or B (§3.2). Behavior:

- Required Tier-A opcodes missing → **fail startup** with a diagnostic listing the missing opcodes and kernel version. There is no epoll fallback in production builds.
- The probe also runs a loopback exchange through the ring (`RECVMSG`/`SENDMSG` with `IP_PKTINFO` ancillary data verified on receipt) and fails startup if it does not complete — an incapable kernel must never leave a bound-but-deaf server. Tier B features present → enable multishot accept/recv and buffer rings behind a runtime switch; the Tier A code path stays the tested default and must remain correct.
- The probe result is part of `dnxtool status` output.

### 7.4 Network I/O

**UDP:** each listening socket keeps `udp_recv_slots` (default 8) outstanding `RECVMSG` ops, each with its own `msghdr`, iovec, address buffer and packet buffer from the pool. On completion the packet is handed to core, the slot is re-armed immediately. Sends use `SENDMSG`; if `sendmsg` is short or `EAGAIN`, the response is dropped and counted (UDP is best-effort), never retried unboundedly.

**TCP:** `ACCEPT` ops posted per listener (bounded `tcp_max_conns`, default 32 on Pico). Each connection is a small state machine that reads the 2-byte length, then the message, enforces idle and read deadlines with `LINK_TIMEOUT`, supports pipelining within a bounded window, and closes with `CLOSE`.

**Upstream sockets:** a pre-created pool of non-blocking UDP sockets (and TCP slots used on demand with `CONNECT`). Per RFC 5452-style hardening each upstream query uses a random 16-bit transaction ID and a source port chosen at random from the pooled sockets bound to distinct ports; the pool size and port range are configurable. Sockets are rotated/rebinding at a configurable interval during maintenance (setup-time syscalls only, off the query path).

### 7.5 Unix control socket

- Path default `/run/dnxpro.sock` (tmpfs; **never** on UBIFS), `SOCK_STREAM`, mode `0660`, owner `dnxpro`, group `dnxadmin`.
- Server: `ACCEPT` multi-armed (single-shot in Tier A), `RECVMSG`/`SENDMSG` for frames. `SO_PEERCRED` is read once per accepted connection (permitted setup syscall, §3.3) and recorded for authorization and audit.
- **Framing:** `u32` big-endian length (max 64 KiB request, 256 KiB response; rejected before allocation), followed by a Buffa message. One request → one response, except cursor-paginated lists (§11.3) and optional event subscription (later).
- Limits: max 8 simultaneous control connections, idle timeout 30 s, request timeout 5 s, one in-flight request per connection.
- `frame.rs` and `client.rs` are shared by `dnxtool` and `dnxapi`, so the client side is also io_uring-based and tested against the same server code.
- Authorization: peer UID/GID mapped to roles `read` (status/stats/list/query) and `admin` (mutations, reload, shutdown). The default policy: root and group `dnxadmin` = admin; group `dnxread` = read. The API server connects as its own service account with a configurable role cap.

### 7.6 File operations at the ring level

`src/io/file.rs` provides only the **mechanism**: typed ring operations for `openat`, `read`/`write` (positional, fixed-buffer capable), `fsync`/`fdatasync`, `statx`, `close`. It has no notion of WAL, LSM, segments or UBIFS. Everything with policy (the `FileOps` trait, segment lifecycle, engine bridge, free-space rules) lives in `src/storage` (§9.1).

- `RENAME`/`UNLINK` ring ops exist only on newer kernels. Where Tier A lacks them, storage must not depend on them outside the engine's own SST lifecycle, which Phase 1 verifies (decision D-2, §22). No WAL or log files exist to rotate.
- Phase 1 must show that LSM file operations reach the ring (SQE/CQE counting or a tracing `Fs` wrapper), not just that DNS sockets do.

### 7.7 Signals and lifecycle

`signalfd` (SIGTERM, SIGINT, SIGHUP, SIGUSR1) armed with a ring `READ`. SIGHUP = reload config; SIGUSR1 = dump counters to log; SIGTERM/SIGINT = orderly shutdown: stop accepting, drain in-flight queries (bounded), flush memtable and WAL, cancel remaining ops, reap all CQEs, exit.

### 7.8 Error handling

All ring errors map to a typed `IoError { op, errno, user_data_kind }`. `-EINTR`/`-EAGAIN` rules are per-op and documented. `-ENOMEM`/`-EMFILE` on accept → shed load and back off. A ring-level failure (e.g., enter returns an unrecoverable error) is fatal and exits non-zero for supervisor restart.

### 7.9 Testing the layer

- **Mock reactor** (`mock.rs`) provides deterministic virtual time and scripted completions so `src/core` state machines are unit-tested on the host without a kernel.
- **Real-kernel integration** on host x86-64/aarch64 (modern kernel) and on the Luckfox kernel (Tier A only).
- **Fault injection:** scripted short reads/writes, `ECONNRESET`, `ENOSPC`, CQE reordering, delayed completions.
- **Syscall allowlist gate** (§3.3) runs in CI on host and on device.

---

## 8. `src/core` — DNS service core

### 8.1 Wire codec (`core/codec.rs`)

- Single-file module (`src/core/codec.rs`); if it outgrows one file, split into private submodules behind the same `codec` path. Own minimal DNS message codec: header flags, question, RR sections, EDNS(0) OPT, name compression on write, compression-pointer loop/forward-pointer rejection on read, strict length checks, canonical lower-casing for comparison, preserve original case for reply echo.
- Bounded everywhere: max message 64 KiB (TCP), UDP payload cap = min(client EDNS size, configured `edns_udp_max`, default 1232), max name 255, max label 63, max RRs per section and total parse effort limit to resist decompression bombs.
- Unknown RR types are carried as opaque RDATA; only the types the rewrite engine and admin read cache must understand (A, AAAA, CNAME, DNAME optional, NS, SOA, PTR, MX, TXT, SRV, HTTPS/SVCB passthrough, OPT, RRSIG/NSEC* passthrough) get typed handling.
- Serialization from an in-memory `Message` model into a caller-provided buffer (no heap allocation on the hot path where practical).
- **Verification:** property tests for round-trip; differential tests against `hickory-proto` (dev-dependency only); `cargo-fuzz` parser/serializer targets in CI; corpus seeded from real captures.

### 8.2 Query state machine and admission (`core/server`)

- In-flight queries live in a pre-allocated slab (`max_inflight`, default 64, hard cap 256) so memory is bounded and there is no per-query heap churn. Each slot is a small state-machine enum (`Received → Rewriting → AdminLookup → Forwarding → PostRewrite → Sending → Free`).
- **Runtime snapshot / lock discipline:** the shared runtime (index `Arc`, forwarder `Arc`, policy) sits behind an `RwLock` that is held only long enough to clone those handles at the start of `resolve_message`. Lookup, policy checks and upstream forwarding all run lock-free against the snapshot; reload builds the new generation outside the lock and swaps it in under the write lock. No lock is ever held across network or disk I/O on the query path (D-26).
- ACLs: allow/deny by source CIDR per listener (**default: private/loopback ranges only**; the server must never be an accidental open resolver). Optional per-client token bucket; global response-rate cap.
- Listeners: any number of `(address, port, proto)` bindings, optional `SO_BINDTODEVICE` interface binding, `IPV6_V6ONLY` handled explicitly, source-address selection for multi-homed replies (`IP_PKTINFO`/`IPV6_RECVPKTINFO` in `RECVMSG` cmsg).
- Query refusal/error policy: configurable `domain-needed` (refuse unqualified names), `bogus-priv` (do not forward reverse lookups for private ranges), and class ≠ IN refusal.
- Query log: optional, off by default, kept in a **bounded RAM ring** and exposed through the control protocol. **Never written to UBIFS by default** (NAND wear).

### 8.3 Forwarder (`core/resolver/forward.rs`) — upstream selection semantics

Upstream selection follows conventional forwarding-resolver behavior so operators have predictable behavior:

| Concept | dnxpro behavior |
|---|---|
| Global upstreams | Ordered list; default **try in order with failover**, or **all-servers** (query all, first valid wins), or **strict-order** (never reorder) |
| Per-domain upstreams | `server=/example.lan/10.0.0.1` equivalent; longest matching suffix wins; `/domain/` with no address means "local only, never forward" |
| Source binding | Optional per-upstream source address / interface |
| Ports | `ip#port` syntax supported |
| Health | Per-upstream moving window of timeouts/SERVFAILs; unhealthy upstreams are demoted with exponential back-off and periodically probed (probe is a real, rate-limited query) |
| Retry | Per-query deadline (default 5 s) split into attempts; retry on next upstream on timeout/SERVFAIL/REFUSED (configurable) |
| Caching | **None.** Every non-local query is forwarded fresh; upstream TTLs pass through unchanged (a rewrite `CLAMP_TTL` rule may alter what clients see); optional in-flight coalescing (D-18) |
| Truncation | On TC=1 from an upstream over UDP, retry over TCP (pooled slot) |
| resolv.conf-style import | Optional `resolv_file` read at start/reload, with change detection by `statx` mtime on a timer |
| EDNS | Forward client EDNS with clamped payload size; add/remove OPT as configured; optionally `edns-client-subnet` is **off** and not implemented in v1 |
| Rebind protection | `stop_dns_rebind` = post-rewrite rule dropping upstream answers containing RFC 1918/loopback/link-local addresses (domain allow-list exceptions) |
| Bogus NXDOMAIN | Upstream answers whose A/AAAA match a configured address list are converted to NXDOMAIN |

All of the above are expressible as configuration plus built-in rule templates compiled into the rewrite engine, so there is one mechanism, not two.

### 8.4 Upstream security hardening (`core/resolver/upstream.rs`)

- Random transaction ID from `getrandom`; random source port per query from the pooled sockets; reject replies that do not match `(txid, port, server address, question)`.
- Optional 0x20 case randomization (off by default; auto-disabled per upstream that mangles case).
- Reply sanitization: ignore records outside the queried bailiwick; drop additional-section data that is not needed; cap RRset sizes and counts.
- Unsolicited/late replies are dropped and counted.
- Loop/self-forward detection (an upstream resolving to a local listener address is rejected at config time).

### 8.5 Iterative recursion (on hold, D-19)

Not part of v1. Walking from the root without retaining anything costs at least three upstream queries per client query (root, TLD, authoritative) plus glue lookups, which would load root and TLD servers abusively and make every lookup slow. Making it practical requires retained NS, glue and delegation data, which is a cache of upstream data and is excluded by the caching policy (§8.6). The decision (D-19) is: keep forwarding only, or explicitly allow a bounded delegation cache as a documented exception. Mode selection per domain suffix is therefore `forward` (default) or `local`.

### 8.6 Read cache for admin-managed records (`core/cache`)

**Policy.** Only data that originates in the admin-managed database is read-cached. **Answers from upstream (internet) resolvers are never cached**: no positive, negative or stale entries, no prefetch, no persistence, and no cache sizing, TTL clamping, or negative-caching behaviour of its own. The upstream performs the caching for internet names. Upstream TTLs pass through to the client unchanged.

**v1 design: the read cache is the whole admin dataset.** With about 100 zones and about 10 records each, the admin record index holds every record in RAM, so there is no eviction and no miss path to disk. It is built at startup by loading the store through the ring, and rebuilt and swapped atomically on each commit generation (the storage worker builds the new index and hands it to the reactor; the reactor swaps a pointer between queries). The index is a compact sorted array keyed by the §9.4 key, plus a small zone table for longest-suffix matching, so the hot data is a few hundred KiB that is cheap to keep warm.

**Enforced by type, not by convention.** The index accepts only `AdminRrset`, a type only `src/storage` can construct (private constructor). There is no conversion from a parsed DNS message, so the forwarding path cannot reach it. A test forwards N queries and asserts that the index, the data directory and RAM hold zero upstream-derived entries.

| Layer | Holds | Cap | Status |
|---|---|---|---|
| Admin record index | All admin RRsets and the zone table | 2 MiB (about 10× expected) | **v1** |
| Pinned extent arena and answer cache for hot names | Zone leaf extents, hot RRsets | 256 KiB / 2 MiB | Scale-up only (§9.7, D-15) |
| Rule index and decision cache (§10.4) | Compiled rules | 0 in v1 | Later, with the rules engine |

**Validity is generation-driven, not TTL-driven.** The index carries the commit generation it was built from; a commit produces a new generation and a new index. The TTL served to clients is the admin-configured TTL as stored (local data does not decay in a cache). If the dataset ever exceeds the cap, startup fails with a clear diagnostic rather than silently dropping records, and the scale-up path is the remedy.

`dnxtool cache {stat,flush,dump}` and the REST equivalents act on this index (`flush` forces a reload from the store). No persistent cache exists.

### 8.7 Local data (`core/local`)

Three sources, evaluated in this order:

1. **Hosts and address overrides** from config (`hosts_files`, `address` entries, `host_record`-style entries). Small by definition; held in a compact RAM table (cap 1 MiB, enforced at load).
2. **Admin zones and records** (about 100 zones × 10 records): served from the RAM admin record index (§8.6), loaded at startup from the store. Hosts files and `address` entries are merged into the same index at load. Authoritative-style answers (AA set, correct CNAME handling) for names that match; a miss is forwarded upstream unless the zone is flagged `authoritative` (D-22).
3. *(Deferred with the rules engine.)* Blocklists via the rewrite engine's large-set path (§10.4).

Reverse (PTR) synthesis for hosts entries is supported. `local_ttl` and `auth_ttl` follow conventional local-data semantics.

### 8.8 Startup order (`dnxpro`)

1. Parse and validate config; refuse to start on any unenforceable required limit.
2. Set up rings; probe capabilities; fail if Tier A is not met.
3. Verify filesystem: expected type `ubifs`, writable, free space above emergency threshold.
4. Bind listeners and control socket (setup-time syscalls).
5. Drop privileges (retain only `CAP_NET_BIND_SERVICE` if binding :53 after the fact is not feasible; otherwise bind then drop everything).
6. Open `src/storage` (`Storage::open`): start the storage worker, open the LSM through `IoUringRawFs`, verify database metadata, garbage-collect orphaned import-staging keys (§9.6) and publish the current generation; `core` proceeds only when storage reports ready.
7. Load hosts/address tables, compile rewrite hot index, start timers.
8. Arm all listeners; log "ready"; **from this point the syscall allowlist is enforced in test builds**.

Shutdown is the reverse, with a bounded drain.

---

## 9. `src/storage` — database and file operations

`src/storage` owns everything persistent: a **lean LSM database that holds only DNS records and their metadata**, plus every file operation the project performs on disk.

### 9.1 Content policy: what the database stores

| Namespace | Stored content |
|---:|---|
| `0x01` | Admin-managed RRsets (the DNS records); in the scale-up path (§9.7) only the edits over zone files |
| `0x02` | Zone metadata (class, serial, flags, apex) |
| `0x05` | Database metadata (format version, commit generation, rules generation, active domain-set versions) |
| `0x06` | Rewrite rules (policy metadata): **reserved, unused in v1** (rules engine later) |
| `0x08` | Domain sets (names only): **reserved, unused in v1** |

**Zone files** (`zones/*.dnxz`, §9.7) hold the base DNS records of local zones; they are immutable, never modified in place, and published by a commit. **Never stored in the database:** write-ahead or transaction logs; sequence numbers or transaction IDs; undo, audit or change history; query, response or access logs; statistics, counters and rule hit counts; resolver cache entries (positive or negative) and expiry indexes; upstream health; sessions or tokens; copies of configuration. Namespaces `0x03`, `0x04` and `0x07` are **retired and reserved**; they are never reused.

Enforcement: (1) `Storage` exposes only typed repositories; there is no raw `put`, and each repository writes only its own namespace. (2) A CI test runs a scripted workload and asserts that every key written belongs to the allowlist above and that the data directory contains only engine files (SSTs, manifest) and immutable zone files (`zones/*.dnxz`), with no `wal/` or log files. (3) Logs, counters and the query ring live in RAM or tmpfs only (§8.2, §17). Decision D-13 records that rules and sets could instead live in flat files if an even slimmer database is wanted.

### 9.2 Responsibilities, API and file operations

**Owns:** the Coordinode tree and its `IoUringRawFs` wiring; key encode/decode; typed repositories per namespace; the commit path (§9.6); compaction scheduling and orphan cleanup; the `FileOps` abstraction; UBIFS/UBI checks; backup export/import; flush/compaction byte accounting. **Does not own:** DNS semantics, rule evaluation, networking, logging or any HTTP/control-protocol concern.

**Public surface (`StorageApi`):** a small request/completion interface that never blocks the caller.

```text
submit(Request, deadline) -> Ticket          // bounded queue; Err(Busy) when full
poll_completions(&mut sink)                  // drained by core on the eventfd wake-up
Request: Get | MultiGet | AncestorGet | PrefixScan(cursor,limit)
       | Commit(batch of Put/Delete, expected_generation?) | Flush | Compact | Verify | Status | Export | Import
```

- A `Commit` is acknowledged only after its batch is durably flushed (§9.6); reads return data plus the current commit generation.
- Each request has a deadline and a byte budget; expired or over-budget requests complete with `DeadlineExceeded` / `ResourceExhausted` instead of queuing unbounded work.
- `StorageError` maps one-to-one to the control-protocol status codes (§11.1).
- `MemStorage` implements `StorageApi` in memory with identical key ordering and generation semantics; a parity test runs the same operation script against `MemStorage` and the real engine.

**File operations (`storage::fs`):**

- `FileOps` trait: `open`, `read_at`, `write_at`, `fsync`, `statx`, `close`. `IoUringFs` implements it over `src/io` ring file ops; `HostFs` (`std::fs`) exists only in host test/dev builds behind a cfg gate, so production cannot silently fall back. It serves backup export/import files and sysfs reads; engine data files go through the engine's `IoUringRawFs`. Both are ring-backed and covered by the same syscall-allowlist test.
- **UBIFS/UBI awareness** (`fs/ubifs.rs`): at startup verify the filesystem type with a single `statfs` (allowed startup syscall); at runtime read UBI free-eraseblock counters from sysfs through ring `openat`+`read`, combined with engine-tracked usage, to drive the stop-write threshold (§16.1). UBIFS has no cheap free-space query on the ring, so the threshold is conservative (D-12).
- All paths are canonicalized once at open; the module refuses paths outside the configured data directory.

**Runtime:** `worker.rs` runs on thread T1 (§5.2), owns Ring B and the engine, and talks to `core` only through bounded request/completion queues plus an `eventfd`. Commits, compaction and cleanup run in the same worker so write ordering stays serialized. (Shipped rev. 7: T1 owns the engine end-to-end — open reports completion back over a channel before reactors arm; every commit/flush/compaction/verify/export/import job executes there serially and publishes the resulting dataset snapshot before replying; the `Store` façade in `store.rs` serves reads from that snapshot and applies backpressure with `RESOURCE_EXHAUSTED` when the queue is full.)

**Constraints:** `#![forbid(unsafe_code)]` in this module; no `core`/`api`/`tool` imports; only this module depends on `coordinode-lsm-tree`.

### 9.3 Buffa schema

`proto/dnxpro/storage/v1/storage.proto`:

```protobuf
syntax = "proto3";
package dnxpro.storage.v1;

message RrsetValue {
  uint32 schema_version = 1;
  uint32 ttl_seconds = 2;
  repeated bytes canonical_rdata = 3;
  uint32 flags = 4;
  // Stored RRsets are persistent local data and never expire by TTL.
}

message ZoneMetadata {
  uint32 schema_version = 1;
  uint32 dns_class = 2;
  uint32 serial = 3;
  uint32 flags = 4;               // bit0 authoritative: a miss under this zone is answered NXDOMAIN/NODATA locally; unset (default): a miss is forwarded upstream (D-22)
  bytes canonical_apex_wire = 5;
}

message DomainSetState {
  uint64 set_id = 1;
  uint64 active_version = 2;      // keys of other versions are staging/orphans (§9.6)
  uint64 entry_count = 3;
}

message ZoneFileState {
  uint64 zone_id = 1;
  uint64 active_generation = 2;   // file zones/<zone_id>-<generation>.dnxz; other generations are orphans
  uint64 entry_count = 3;
}

message DatabaseMetadata {
  uint32 schema_version = 1;
  uint64 generation = 2;          // commit counter used as ETag/optimistic-concurrency token; NOT a log position
  uint64 rules_generation = 3;    // bumped by every committed rule change
  uint32 flags = 4;
  repeated DomainSetState sets = 5;
  repeated ZoneFileState zones = 6;
}
```

There are intentionally no WAL, transaction, sequence-number, expiry or counter messages. The rule message (`rules.proto`, §10.2) is the only other stored message type.

Rules: Buffa-generated types are the only schema mapping (no Serde); JSON generation stays disabled; never reuse removed field numbers; add fields compatibly; key-encoding changes require an explicit migration/version transition; validate message length, RDATA count, owner-name length and RRset size before accepting writes; use borrowed views on read paths.

### 9.4 Binary key format

```text
+---------------------+-------------------------------+
| Field               | Encoding                      |
+---------------------+-------------------------------+
| Namespace           | u8                            |
| View ID             | u32 big-endian                |
| DNS class           | u16 big-endian                |
| Reversed owner name | label-length + label bytes... |
| Name terminator     | 0x00                          |
| RR type             | u16 big-endian                |
+---------------------+-------------------------------+
```

Owner names are canonicalized to lower-case ASCII A-labels, labels reversed, each as one length byte plus bytes. `example.com` as a prefix matches descendants and not `notexample.com`.

| Namespace | Data |
|---:|---|
| `0x01` | Local/authoritative RRsets |
| `0x02` | Zone metadata/catalog |
| `0x03`, `0x04`, `0x07` | **Retired/reserved**: never used, never reassigned (former cache, expiry index, runtime upstream groups) |
| `0x05` | Database metadata |
| `0x06` | Rewrite rules (by rule ID, and by name-pattern index key); reserved, unused in v1 |
| `0x08` | Domain sets (blocklists/allowlists); key = set ID + version + reversed name, empty value; reserved, unused in v1 |

Do not put a zone ID before the reversed owner name in the primary key if suffix/zone scans must run before the containing zone is known.

### 9.5 LSM layout and memory policy

One Coordinode tree with namespace-prefixed keys (simpler accounting, compaction and key order). Use point reads for exact lookups, `multi_get` for the primary RRset plus CNAME fallback plus zone metadata, and a **batched ancestor multi_get** for rule/blocklist suffix matching (a name with *n* labels yields *n* ancestor keys fetched in one call). Prefix/range scans serve zone discovery and administrative enumeration. Never build an application-wide `HashMap` of records. Start with LSM compression disabled and UBIFS compression unchanged; keep default block checksums on; no per-block ECC or encryption on day one.

If the pinned Coordinode revision lacks a direct knob for a budget, do not invent one: add a bounded admission layer and a measured integration test. Phase 5 must record peak RSS and startup load time with the expected dataset (about 1,000 records) and the 10× envelope (10,000 records).

### 9.6 Durability and recovery (no WAL, no transaction log)

The database contains **current state only**. There is no log to replay and no history to trim; the engine's own manifest/version metadata is the only bookkeeping. The cost is that durability is bought at commit time with a synchronous flush, which is acceptable because the DNS query path writes nothing and management writes (records, zones, rules) are infrequent.

**Commit path** (single serialized writer — the storage worker thread T1, `src/storage/worker.rs`; bounded queue depth 32, full → `RESOURCE_EXHAUSTED`):

1. Validate the requested mutation against the current dataset (canonical names, existence/preconditions, key namespaces, `expected_generation` if supplied).
2. **Plan targeted, never clone-and-diff:** build the batch from the single requested mutation (only the affected RRset/zone keys), and maintain the record-count and estimated-byte caps by the affected entry's delta from a cached estimate. A single-record admin update must not copy or recount the whole dataset. The serialized writer still admits one commit at a time under the rate limiter; bulk import is the only whole-dataset path (it diffs the imported dataset and applies that diff as one batch).
3. Apply the batch to the memtable as one atomic engine batch together with the `DatabaseMetadata` update (generation, and `rules_generation` when a rule changed).
4. **Synchronously flush** the memtable to an SST and fsync, then persist the flush so the manifest names the new tables (`persist_flushes`), all before acknowledgment.
5. Apply the same targeted update to the in-memory dataset copy-on-write (`Arc::make_mut`: in place when uniquely owned), publish the new generation to readers, and rebuild/swap the RAM admin index.
6. Acknowledge the callers.

Crash outcomes: a batch that was not acknowledged may be lost entirely; an acknowledged batch is never lost; a partial batch is never visible. A rule change and its `rules_generation` bump are in the same batch and the same flush, so the in-RAM rule index, the cache invalidation key and durable state cannot disagree after recovery.

**Engine gate (Phase 1/5):** this design depends on the pinned engine making a memtable flush plus manifest update crash-atomic, and on batch visibility being atomic. Verify against the engine's invariants document and with fault injection at every flush boundary (before SST write, SST written but manifest not updated, manifest updated, directory sync). If the engine cannot provide this, decision D-8 is reopened before further storage work (fallback candidates: a dual-slot checksummed snapshot file; re-introducing a log would need its own decision record).

**NAND wear control:** each durable commit costs one small SST plus a manifest update, later merged by compaction. A commit rate limiter (`max_commits_per_minute`, default 12) coalesces or rejects excess writes with `RESOURCE_EXHAUSTED`. Write amplification is measured in Phase 11 and the defaults are revised with evidence.

**Bulk import without a log:** large lists are written in chunks (`import_chunk_bytes`, default 1 MiB, each flushed) under a **new set version** key range that no reader uses. One final atomic commit flips `DomainSetState.active_version`, bumps `generation` and, if a rule references the set, `rules_generation`. A crash mid-import leaves the active version untouched; staging keys of non-active versions are orphans and are deleted by the maintenance worker at the next start and after each successful import.

**Startup recovery:** open the engine (it recovers from its own manifest) → read and validate `DatabaseMetadata` (format version, readable generation) → garbage-collect orphan staging keys → publish the generation → accept traffic. No replay, no watermark, no sequence handling. Engine checksum failures fail closed with no automatic destructive repair; the operator restores from an export dump (`dnxtool storage export` / `import`), which is the supported backup path.

**Idempotency:** with no transaction IDs, mutating requests are idempotent by construction (PUT/DELETE of keys) and use `expected_generation` for optimistic concurrency.

**Shutdown:** drain pending commits, flush, then close the engine. After an orderly shutdown the memtable is empty.

### 9.7 Zone files and the io_uring read path

> **Status: scale-up path, not built in v1 (D-15).** With about 1,000 records the entire admin dataset sits in the RAM index (§8.6), loaded at startup, so steady-state lookups never read disk. This section is retained for datasets beyond the trigger (more than 10,000 records or a RAM index above 2 MiB); the prototype in `dnxpro-zone-readpath/` validates the format and the `READ_FIXED` read path in advance. The startup load in v1 still reads the store through the ring.

Local and authoritative RRsets are served from **flat, immutable, extent-mapped zone files** read with io_uring `READ_FIXED` into pinned per-ring buffers. A working prototype of the format, the builder and the reader lives in `dnxpro-zone-readpath/` (§9.7.7); the numbers below come from it.

#### 9.7.1 Scope and relationship to the LSM

| Data | Home |
|---|---|
| Local/authoritative RRsets (base data) | **Zone files** (`<data>/zones/<zone-id>-<generation>.dnxz`), immutable once published |
| Edits since the last zone build (puts and tombstones) | **Overlay**: namespace `0x01` in the LSM, mirrored in RAM (cap 1 MiB) |
| Zone metadata, active generation per zone, rules generation | LSM `0x02` / `0x05` (§9.2, §9.3) |
| Rewrite rules, domain sets | LSM `0x06` / `0x08` (unchanged; D-13, D-15) |

Lookup order for a local name: **overlay mirror (RAM) → admin answer cache (RAM, §8.6) → zone file read**. A zone rebuild merges the overlay into a new generation and clears it. When the overlay would exceed its cap, commits that grow it fail with `RESOURCE_EXHAUSTED` until a rebuild runs (auto-triggered at 75% of the cap, or `dnxtool zone rebuild`).

#### 9.7.2 What "extent-mapped" means here

UBIFS is not an extent-based filesystem and, as far as I know, exposes no `FIEMAP`; **verify on the target before relying on any filesystem extent information**. The extents are therefore **application-level**: the file is divided into fixed-size extents (default 4 KiB, one page and one UBIFS data node), and the file's own header and fence index map keys to extents. Aligning each extent to a 4 KiB file offset means one lookup touches one page-cache page and one UBIFS data node. The extent size is a power of two from 512 B to 32 KiB, recorded in the header.

```text
extent 0        header: magic "DNXZONE1", version, extent size, leaf count, entry count,
                data_off, fence_off, fence_len, generation, fence CRC-32C, header CRC-32C
extents 1..=n   leaves, sorted by key: n:u16 | rsvd:u16 | crc32c:u32 | offsets[n]:u16 ... entries
                (entries grow downward from the extent end: klen:u16 | vlen:u16 | key | value)
fence region    one first-key per leaf (u16 len + bytes), extent-aligned start, CRC-checked
```

Keys use the §9.4 encoding (reversed labels, `0x00` terminator, type big-endian), so a name sorts directly before its descendants. The **fence array is the only index in RAM**: measured 64 KiB for 200,000 entries in 2,636 leaves (about 0.3 byte per entry at this density). Every exact-match lookup is: binary search of the fence in RAM → at most one extent read → binary search inside the leaf.

Limits in format version 1: a key plus value must fit one extent (about 4 KiB at the default); larger RRsets are rejected at commit with `INVALID_ARGUMENT`. Version 2 adds overflow runs (contiguous extents read into a few wide slots); D-17.

#### 9.7.3 The read path (Tier A: kernel 5.10-class)

1. **Setup (startup):** one pinned arena **per core** (one per reactor ring; the single-core target has exactly one, and immutable files mean rings never coordinate): `read_slots` page-aligned slots of one extent each (default 64 × 4 KiB = 256 KiB on the Pico), registered once with `IORING_REGISTER_BUFFERS`; the zone fd is registered once with `IORING_REGISTER_FILES`. Kernel pins the pages once, so no per-read page pinning and no per-read file reference.
2. **Lookup (`submit`):** fence search → leaf number. If that leaf is **resident** in a slot, the answer is produced inline from the slot: **no syscall**. If a read for it is **pending**, the lookup joins its waiter list (coalescing). Otherwise a slot is taken (free list, then CLOCK eviction; pending slots are never evicted) and a `READ_FIXED` of exactly one extent is queued. If no slot is available the lookup is deferred and retried after completions (back-pressure instead of unbounded memory).
3. **Flush (`poll`):** queued reads go to the kernel with the reactor's single `io_uring_enter` per loop iteration (zone reads share the batch with network ops; in the daemon the reader borrows ring A through the reactor's op table, and the prototype uses a private ring only to measure in isolation).
4. **Completion:** a full-extent result is checked (CRC-32C of the leaf); on success the slot becomes resident and every waiter is answered; a short read, error or checksum mismatch frees the slot and answers waiters with an error. **Corrupt data is never served.**
5. **Buffer ownership:** a slot is owned by the kernel from queueing until its CQE is reaped; the value slice handed to the caller's sink is valid **only for the duration of the callback** (the caller copies into the response buffer). This extends the §7.2 ownership invariant to arena slots.

Only opcodes available on Tier A are used: `IORING_OP_READ_FIXED` (kernel 5.1, the registered-buffer form of `IORING_OP_READ`, kernel 5.6), registered files and buffers, `io_uring_enter`. `IORING_OP_READ` with an unregistered buffer is the fallback if buffer registration fails. Because the DNS pipeline treats a zone read as an asynchronous step with a deadline, a slow read cannot block the reactor.

Immutability gives the property the design relies on: files are never modified, so readers need no locks, concurrent rings (on a multi-core target) can read the same file independently, and a reader can be swapped by pointer when a new generation is published.

#### 9.7.4 Publishing a new generation (no rename, no log)

1. Build `zone-<id>-<gen>.dnxz` under a name nobody references, write it through `FileOps` on the ring, `fsync`.
2. **Commit** (§9.6) `active_generation` for the zone in `DatabaseMetadata` (and clear the overlay entries it absorbed) in **one atomic batch and one durable flush**. This commit is the publish; no `rename` is needed, which matters because `RENAME` is not a ring op on Tier A (D-2).
3. The reactor opens the new generation, swaps the reader pointer, drains reads still pending on the old reader, then closes it.
4. Old generations and files with no committed generation (crash between steps 1 and 2) are orphans, deleted by the maintenance worker at startup and after each publish. Tier A has no ring `UNLINKAT`, so this uses an allowlisted `unlinkat` in the maintenance path only (§3.3, D-2); Tier B uses the ring op.

#### 9.7.5 What pinned pages do and do not give you

- **They give:** stable physical pages, no per-read pinning, registered-file reads without a file-reference lookup, and a fixed, accounted memory budget. Registered buffers count against `RLIMIT_MEMLOCK` on older kernels, so the service needs `CAP_IPC_LOCK` or a raised limit (verify on the board; D-16).
- **They do not give:** residence in the CPU caches. Page pinning concerns the MMU, not L1/L2. The RV1106's A7 core has L1 and a small L2 and, as far as I know, **no L3**; the plan does not assume any cache size, and "hot data stays in cache" is a goal to engineer toward, not a guarantee. Locality measures: a small arena (default 256 KiB), LIFO slot reuse so recently freed slots are reused first, a compact fence array, one extent per lookup, and hot *answers* held in the value-level answer cache (§8.6) rather than as whole 4 KiB leaves.
- **Double caching:** UBIFS reads are buffered (no `O_DIRECT`; verify), so a hot extent can live in both the kernel page cache and an arena slot. Budget for it; `IORING_OP_FADVISE` (`DONTNEED`, kernel 5.6) is available on Tier A if measurement shows the page cache crowding out RAM that matters.
- **Blocking behavior:** buffered reads on a filesystem without non-blocking read support are executed by kernel `io-wq` worker threads, adding context switches on a single core. This is why the zone read is an asynchronous pipeline step and why the answer cache sits in front of it.

- **Acceptance metrics for the locality goal:** the requirement that hot data stays in L2/L3 is a design objective, not a guarantee. It is tracked with measurable proxies: arena hit rate on the admin hot set, hit/miss latency, and, if the board's PMU is exposed to `perf`, L2 miss counts during a steady hot-set run. If the PMU is not available, only hit rate and latency are reported.

#### 9.7.6 Measured behavior of the prototype (host, not the target)

200,000 entries, 2,636 leaves, 10.4 MiB file, 90% of lookups to a 2,000-key hot set spread across the zone, 10% uniform; 1 vCPU Xeon, kernel 6.18, file in the page cache; correctness check: every lookup found.

| Scenario | Slots | Depth | Lookups/s | p50 | p99 | Arena hit rate |
|---|---:|---:|---:|---:|---:|---:|
| Cold (almost no cache) | 8 | 1 | 77,000 | 12.4 µs | 25 µs | 0.4% |
| Partial (arena smaller than hot-leaf set) | 1,024 | 1 | 150,000 | 0.7 µs | 18 µs | 51% |
| Fully resident | 4,096 | 1 | 1,730,000 | 0.42 µs | 0.8 µs | 99.3% |
| Fully resident | 4,096 | 32 | 1,750,000 | 0.42 µs | 0.9 µs | 99.3% |
| Cold | 8 | 32 | 76,000 | 373 µs* | 473 µs* | 0% |

\*Queue-depth latency includes waiting behind other submissions; throughput did not rise because the read path and the reactor share one core.

What this says: a hit costs well under a microsecond with no syscall; a miss costs roughly 12 µs on this host (one `io_uring_enter` and a page-cache copy). The "partial" row is the important caution: hot DNS names are **scattered**, so 2,000 hot names occupy about 2,000 different leaves; a leaf-granular cache needs a slot per hot name and wastes most of each 4 KiB. Hence the arena is a **read buffer pool**, and the answer cache (§8.6), not the arena, is what keeps hot answers resident. These numbers are host figures; Phase 11 re-measures on the Cortex-A7 board with its kernel, page cache and UBIFS.

#### 9.7.7 Prototype and next steps

The prototype carries its own ~300-line raw ring so it could be measured in isolation. If the scale-up path is ever built, that ring is replaced by the `io-uring` crate wrapper in `src/io` (D-1).

The prototype implements: format v1, builder, CRC-checked reader, pinned arena with `READ_FIXED`, registered file, coalescing, CLOCK eviction, deferral under slot exhaustion, and 5 integration tests (round trip, absent keys, concurrent coalescing with eviction, corruption detection, builder validation). **Not yet implemented:** overflow runs, `seek`/prefix lookup (needed for NODATA vs NXDOMAIN and ancestor/wildcard probes: one extra leaf read when the name spans a leaf boundary), borrowing the reactor's ring instead of a private one, generation swap, overlay merge, startup reads through `FileOps`, and `IORING_OP_OPENAT`.

---

## 10. Rewrite engine (`core/rewrite`)

> **Status: deferred; developed later (D-21).** v1 ships only the PRE and POST hook points in the query pipeline (no-ops), the reserved `rules.proto` and namespaces `0x06`/`0x08`, and no rule requests in the control protocol or REST. This section is the retained design for that later work.

### 10.1 Purpose and model

The rewrite engine changes DNS behavior in two stages. Rules are data, versioned, ordered and auditable; the engine is the *only* place where answers are altered.

| Stage | When | Typical uses |
|---|---|---|
| **PRE** | After admission, before local lookup/upstream | Block, synthesize answer, override address, redirect to another name, choose upstream group, refuse |
| **POST** | After a reply is obtained (admin data or upstream reply) and before it is sent | Replace addresses, strip types, filter AAAA, clamp TTL, bogus-IP→NXDOMAIN, rebind protection, CNAME retarget, append/remove RRs |

### 10.2 Rule schema (`proto/dnxpro/rules/v1/rules.proto`)

```protobuf
syntax = "proto3";
package dnxpro.rules.v1;

message Match {
  // One of: exact name, suffix (name and all descendants), wildcard-subdomains-only.
  enum NameMode { NAME_ANY = 0; EXACT = 1; SUFFIX = 2; SUBDOMAINS_ONLY = 3; }
  NameMode name_mode = 1;
  bytes name_wire = 2;            // canonical lower-case wire name
  repeated uint32 qtypes = 3;     // empty = any
  repeated bytes client_cidrs = 4;// packed (family|prefixlen|addr); empty = any
  uint32 view_id = 5;
  uint32 qclass = 6;              // 0 = IN
}

message CidrMap { bytes from_cidr = 1; bytes to_addr = 2; } // A/AAAA replacement

message Action {
  enum Kind {
    KIND_UNSPECIFIED = 0;
    // PRE actions
    ANSWER = 1;            // synthesize rrsets from `records`
    NXDOMAIN = 2;
    NODATA = 3;
    REFUSE = 4;
    SERVFAIL = 5;
    DROP = 6;
    SINKHOLE = 7;          // A=0.0.0.0 / AAAA=:: with short TTL
    FORWARD_GROUP = 8;     // choose upstream group by name
    REDIRECT_CNAME = 9;    // answer CNAME to `target_name_wire`, resolve target
    // POST actions
    REPLACE_ADDR = 20;     // rewrite A/AAAA using `cidr_maps`
    CLAMP_TTL = 21;        // min_ttl / max_ttl
    STRIP_TYPES = 22;      // remove RR types listed in `types`
    FILTER_AAAA = 23;      // drop AAAA from answers (return NODATA if none left)
    BOGUS_TO_NXDOMAIN = 24;// if any answer addr in `cidr_list` -> NXDOMAIN
    REBIND_PROTECT = 25;   // drop private/loopback answers
    RETARGET_CNAME = 26;   // replace CNAME target
    APPEND_RR = 27;
    SET_RCODE = 28;
  }
  Kind kind = 1;
  repeated bytes records = 2;       // wire RRs for ANSWER / APPEND_RR
  repeated CidrMap cidr_maps = 3;
  repeated bytes cidr_list = 4;
  repeated uint32 types = 5;
  uint32 min_ttl = 6;
  uint32 max_ttl = 7;
  bytes target_name_wire = 8;
  string group = 9;
  uint32 rcode = 10;
  uint32 sinkhole_ttl = 11;
}

message Rule {
  uint32 schema_version = 1;
  uint64 id = 2;
  string name = 3;                 // human label, unique
  bool enabled = 4;
  int32 priority = 5;              // lower number runs first
  enum Stage { STAGE_UNSPECIFIED = 0; PRE = 1; POST = 2; }
  Stage stage = 6;
  Match match = 7;
  repeated Action actions = 8;
  bool stop = 9;                   // stop evaluating further rules at this stage
  string comment = 10;
  uint64 created_unix_seconds = 11;
  uint64 updated_unix_seconds = 12;
  string source = 13;              // "config" (immutable) | "api" | "tool" | "list:<id>"
}
```

Field-number rules are the same as for storage: never reused, compatible additions only.

### 10.3 Evaluation semantics

1. Candidate rules for a stage are collected by name (ancestor lookup) and filtered by qtype/client/view/class.
2. Order: ascending `priority`; ties broken by **specificity** (EXACT > longest SUFFIX > shorter SUFFIX > ANY), then lowest `id` (deterministic).
3. Actions run in rule order; a rule with `stop = true` ends that stage. PRE terminal actions (`ANSWER`, `NXDOMAIN`, `NODATA`, `REFUSE`, `SERVFAIL`, `DROP`, `SINKHOLE`) end the pipeline immediately (POST rules still run for `ANSWER`/`REDIRECT_CNAME` only if the rule sets `stop = false`).
4. **Loop and work limits:** CNAME redirect/retarget depth ≤ 8, total actions applied per query ≤ 32, appended records ≤ configured cap. Exceeding a limit returns SERVFAIL and increments a counter; it never loops.
5. **Re-serialization:** after POST actions, the message is rebuilt with fresh compression, counts and TC handling. Original `RA/RD/CD` semantics preserved; `AA` is set only on locally synthesized authoritative answers.
6. **DNSSEC interplay (v1 rule):** if a POST action changes any RRset, the engine removes RRSIG/NSEC/NSEC3 for the changed names and clears `AD`. If the client set DO and the answer was altered, the response is still returned, with `AD=0`, and the action is counted as `rewrite_dnssec_strip`. Documented behavior; operators needing validation integrity must not rewrite signed names.
7. Every applied rule increments a per-rule hit counter in **RAM only**; counters are never persisted (§9.1).

### 10.4 Two-tier rule index (bounded RAM)

- **Hot index** (cap 1 MiB): small/frequent rules compiled into a compact sorted array/trie keyed by reversed labels, built at startup and on rule change. Serves most queries without touching the LSM.
- **Cold sets** (namespace 0x08 and rules above the hot budget): consulted with the batched ancestor `multi_get`. A small decision cache (bounded LRU of `(name, qtype) → rule decision + generation`) absorbs repeats.
- Large blocklists import as **sets** (`source = "list:<id>"`): key = set ID + reversed name, value empty; one rule references the set and carries the action. A 200,000-domain list costs disk, not RAM.
- Config-defined rules (`source = "config"`) are immutable via API and re-applied from the TOML at reload; API/tool rules persist in the LSM.

### 10.5 Verification

Table-driven semantic tests (each rule kind, ordering, ties, stop, limits, DNSSEC strip), property tests (re-serialized messages always parse; counts consistent; compression valid), fuzzing of rule application on random messages, and an equivalence suite proving the built-in templates reproduce the legacy behaviours mapped in §13.2 (address overrides, bogus-answer filtering, rebind protection, TTL handling, AAAA filtering).

---

## 11. Control plane: unix socket protocol and `dnxtool`

### 11.1 Protocol

`proto/dnxpro/control/v1/control.proto` (binary Buffa, versioned; abbreviated here):

```protobuf
syntax = "proto3";
package dnxpro.control.v1;

message Request {
  uint32 protocol_version = 1;
  uint64 request_id = 2;
  oneof body {
    StatusRequest status = 10;
    StatsRequest stats = 11;
    QueryRequest query = 12;          // resolve a name through the full pipeline (diagnostics)
    CacheRequest cache = 13;          // flush / stat / dump (bounded)
    RecordRequest record = 14;        // put/get/delete/list RRsets in local data
    ZoneRequest zone = 15;
    RuleRequest rule = 16;            // RESERVED: rules engine later, v1 returns UNIMPLEMENTED; add/update/delete/list/enable/disable/import-list
    UpstreamRequest upstream = 17;    // list/health/set-mode
    ConfigRequest config = 18;        // reload, show effective (sanitized)
    StorageRequest storage = 19;      // flush, compact, status, verify, export, import
    LogRequest log = 20;              // level, ring-buffer fetch
    ShutdownRequest shutdown = 21;
  }
}

message Response {
  uint32 protocol_version = 1;
  uint64 request_id = 2;
  Status status = 3;                  // code + message; stable error codes
  bytes next_cursor = 4;              // pagination for list-style calls
  oneof body { /* typed response per request */ }
}
```

Rules: strict `protocol_version` negotiation (server answers `UNSUPPORTED_VERSION` with its supported range); stable numeric error codes (`OK`, `INVALID_ARGUMENT`, `NOT_FOUND`, `ALREADY_EXISTS`, `PERMISSION_DENIED`, `RESOURCE_EXHAUSTED`, `FAILED_PRECONDITION`, `UNAVAILABLE`, `INTERNAL`, `UNSUPPORTED_VERSION`); mutating calls carry an optional `expected_generation` for optimistic concurrency; list calls are cursor-paginated and bounded (default page 100, max 1000 items, response ≤ 256 KiB).

### 11.2 Server-side handling (`core/control`)

Handlers run on T0 for in-memory state (status, stats, cache, upstreams, logs) and are forwarded to the storage worker for durable operations (records, zones, rules, storage). A mutating call is acknowledged only after its durable flush (§9.6). Handlers validate everything the REST layer might have missed; the control server is the trust boundary, not the API.

### 11.3 `dnxtool` commands

Hand-written argv parser (no `clap`, saving ~hundreds of KiB). Global flags: `--socket PATH`, `--output {table,plain,pb-text}`, `--timeout`, `--quiet`.

| Command | Purpose |
|---|---|
| `dnxtool status` | Version, uptime, io_uring tier, listeners, upstream health, cache and DB summary, commit/flush status |
| `dnxtool stats [--watch N]` | Query/answer/rewrite/cache counters, latency histogram, RSS, fd count |
| `dnxtool query <name> [type] [--client IP] [--trace]` | Run a test resolution through the real pipeline and show which rules fired |
| `dnxtool cache {stat,flush [name\|--suffix s\|--all],dump [--limit N]}` | Inspect/invalidate the admin read cache |
| `dnxtool record {put,get,del,list}` | Manage local RRsets (`put example.lan A 300 192.168.1.10 ...`) |
| `dnxtool zone {add,show,del,list}` | Local zone catalog |
| `dnxtool rule {add,get,set,del,list,enable,disable,test}` | Manage rewrite rules; `rule test` evaluates a hypothetical query without answering **(deferred: rules engine later)** |
| `dnxtool rule import-list <file\|-> --set NAME --action sinkhole` | Stream a domain list into a cold set in bounded batches **(deferred: rules engine later)** |
| `dnxtool upstream {list,health,add,del,mode}` | Runtime upstream view/changes (persisted only if allowed by config) |
| `dnxtool config {show,reload,check <file>}` | Effective sanitized config; reload; offline validation |
| `dnxtool storage {status,flush,compact,verify,export,import}` | LSM state, forced flush, compaction trigger, integrity check, backup dump/restore |
| `dnxtool log {level,tail}` | Adjust level; fetch RAM log ring |
| `dnxtool shutdown` | Orderly stop (admin role) |

Exit codes: 0 success, 1 usage, 2 server-reported error (code printed), 3 connection/permission failure, 4 timeout. Output never prints secrets; record content is shown only to `read`-role users where policy allows.

---

## 12. `src/api` — `dnxapi` HTTP REST server

### 12.1 Role

`dnxapi` is a separate, optional, stateless process that translates HTTP/REST into control-protocol requests. It never opens the database, never binds :53, and can be absent from production images.

### 12.2 Server design

`dnxapi` serves HTTP with **hyper 1.x** (`http1` + `server` features) on the project's own io_uring reactor. There is **no tokio runtime**.

- **Execution:** each accepted connection runs hyper's `http1::Builder::serve_connection` as a task on the single-threaded executor in `src/io/exec.rs`, polled from the reactor loop. No threads beyond the reactor.
- **I/O adapter:** the connection handle implements `hyper::rt::Read` and `hyper::rt::Write`. A future can be dropped while a ring operation is in flight, so **buffers never live in the future**: each connection's read and write buffers and in-flight op ids live in a reactor slab. `poll_read` copies from the connection's read buffer or submits a `RECV` into it and returns `Pending`; `poll_write` copies into the write buffer and submits `SEND`. Dropping the handle submits `ASYNC_CANCEL`, and the slab entry is freed only when the last CQE is reaped (the §7.2 ownership rule).
- **Timers:** a `hyper::rt::Timer` implementation backed by ring `TIMEOUT` ops provides the header-read, idle and request deadlines.
- **Builder settings:** `http1` only; `keep_alive(true)`; `max_buf_size` 16 KiB; bounded `max_headers`; `header_read_timeout` 10 s; `half_close` off; no HTTP/2, no upgrades, no WebSocket.
- **Bodies:** request bodies are read through `http_body_util::Limited` (16 KiB; a future bulk-import endpoint gets a larger, still bounded cap) and require `Content-Length`; chunked request bodies are rejected with 411. Responses are `Full<Bytes>` with a 256 KiB cap.
- **Limits:** 16 concurrent connections (the accept path stops posting `ACCEPT` at the cap), 30 s idle timeout.
- **Router, auth and handlers** stay in `src/api`: a tiny path-template router, no HTTP framework. Handlers are `async fn`s that await control-protocol futures on the same executor and must be cancel-safe (kernel-owned buffers live in the slab, never on a future's stack).
- **What hyper replaces:** our own HTTP parsing, keep-alive handling, `Date`/`HEAD`/`Expect: 100-continue` behavior and the HTTP-parser fuzz target; HTTP parsing is fuzzed upstream, and our fuzz targets cover the router and the JSON codec.
- Binds by default to `127.0.0.1:8080`; remote deployments require an authenticated encrypted tunnel terminating on loopback.

### 12.3 Authentication and authorization

- `Authorization: Bearer <token>`; tokens stored as salted hashes in a root-owned file; constant-time comparison; per-token scope `read` or `admin`; per-token rate limit.
- Authentication failure delay is bounded and does not allocate per attempt.
- The API's own control-socket identity caps what any token can do (defense in depth: `dnxpro` still enforces roles).
- Token management through `dnxtool`-style offline helper (`dnxapi token {create,revoke,list}`) writing the token file; no tokens in config files or logs.

### 12.4 Resource model (`/api/v1`)

| Method & path | Maps to | Notes |
|---|---|---|
| `GET /status` | status | health + versions + tier |
| `GET /stats` | stats | counters, histograms |
| `GET /healthz` | local | liveness (does not need control socket) |
| `GET /readyz` | status | readiness (control socket up, server ready) |
| `POST /query` | query | diagnostic resolve; body: name, type, client |
| `GET /cache` · `DELETE /cache` · `DELETE /cache/{name}` | cache | flush by name or all |
| `GET /zones` · `POST /zones` · `GET/DELETE /zones/{name}` | zone | |
| `GET /records?zone=&name=&type=&cursor=` | record list | cursor pagination |
| `PUT /records/{name}/{type}` · `GET` · `DELETE` | record | RRset granularity |
| `GET /rules` · `POST /rules` | rule list/add | deferred with the rules engine |
| `GET/PUT/PATCH/DELETE /rules/{id}` | rule | deferred; `If-Match` ETag from rule generation |
| `POST /rules:test` | rule test | deferred; evaluate without answering |
| `POST /rulesets/{name}:import` | import-list | deferred; bounded body, `Content-Length` required |
| `GET /upstreams` · `GET /upstreams/{id}/health` | upstream | |
| `POST /config:reload` | config reload | admin |
| `POST /storage:flush` · `POST /storage:compact` · `GET /storage` | storage | admin |

Errors use **RFC 9457 `application/problem+json`** with the stable control-protocol code mapped to HTTP status (`INVALID_ARGUMENT`→400, `PERMISSION_DENIED`→403, `NOT_FOUND`→404, `ALREADY_EXISTS`/`FAILED_PRECONDITION`→409/412, `RESOURCE_EXHAUSTED`→429/507, `UNAVAILABLE`→503, `INTERNAL`→500). Mutations return the new ETag. `docs/openapi.yaml` is the contract; `tests/api_contract.rs` validates handlers against it.

### 12.5 Content types and the JSON decision

- `application/json` at the HTTP edge only, via **`serde-json-core`** (https://github.com/rust-embedded-community/serde-json-core) in `api/json.rs`, linked by feature `api` with request parsing behind `api-json` (decision D-3). Requests deserialize into typed DTOs with `from_slice_escaped` (the crate has no dynamic `Value` and no `deserialize_any`, so handlers define DTO structs per endpoint — a string-or-number field such as a query `type` is parsed by trying the string DTO then the numeric DTO); responses are typed `Serialize` DTOs serialized with `to_slice` into a growing, capped buffer. The full `serde_json` crate is not used. It never reaches storage, config or the control protocol.
- `application/x-protobuf` is also accepted/produced (same Buffa types as the control protocol) so tooling that wants zero JSON can have it. Building `dnxapi` without `api-json` yields a protobuf-only API for requests (problem documents and health endpoints remain JSON).
- JSON codec hardening (in `api/json.rs`, on top of `serde-json-core`, whose integers parse directly into the requested integer type so u64 counters survive without a float detour): nesting-depth limit (pre-scan, string-aware), string-token length limit, no floats into integer DTO fields, duplicate-key rejection (derived `Deserialize`), trailing-data rejection, fuzzed.

### 12.6 TLS and exposure

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:949fc6b916fec7dc03dfb0afd1125191ed8068a6d58a63aed6ea105a1b4823fe -->

The v1 API listens on loopback and does not provide TLS. Remote access requires an authenticated, encrypted tunnel terminating on the loopback listener. A TLS-terminating reverse proxy must connect to that listener. If TLS is later required, evaluate a rustls-based path against ARM32 size/CPU budgets and the io_uring-only rule (separate decision record).

<!-- /coderabbit-ai-generated:v1 -->

---

## 13. Configuration

### 13.1 Format and layering

`/etc/dnxpro.toml` (read-only rootfs is fine; no config writes by the daemon). Optional include directory `/etc/dnxpro.d/*.toml`. Dynamic state (local records, runtime rules, large sets) lives in the database. Config rules (`source = "config"`) are immutable via control/API. Validation is strict: unknown keys are errors; every required limit that cannot be enforced fails startup.

```toml
[server]
listen = ["0.0.0.0:53", "[::]:53"]      # udp+tcp
user = "dnxpro"
control_socket = "/run/dnxpro.sock"
max_inflight = 64
udp_recv_slots = 8
tcp_max_conns = 32
edns_udp_max = 1232
domain_needed = true
bogus_priv = true

[acl]
allow = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "::1/128"]

[forward]
mode = "failover"                 # failover | strict-order | all-servers
timeout_ms = 5000
resolv_file = ""                  # optional resolv.conf-style import
upstreams = ["1.1.1.1", "9.9.9.9#53"]
coalesce_inflight = false         # D-18: share one in-flight upstream reply between identical queries; retains nothing

[[forward.domain]]
suffix = "corp.example"
servers = ["10.0.0.1"]

[[forward.domain]]
suffix = "lan"
local_only = true                  # legacy local-only zone

[admin_index]                    # the entire admin dataset in RAM; upstream answers are never cached
ram_bytes = 2097152             # startup fails if the dataset exceeds this (scale-up path, D-15)
max_records = 10000

[local]
hosts_files = ["/etc/hosts"]
[[local.address]]
name = "router.lan"
addr = ["192.168.1.1"]

[[rule]]
name = "no-aaaa-for-legacy"
stage = "post"
suffix = "legacy.example"
action = "filter_aaaa"

[[rule]]
name = "bogus-isp-nx"
stage = "post"
action = "bogus_to_nxdomain"
cidr_list = ["203.0.113.7/32"]

[storage]
path = "/var/lib/dnxpro"
filesystem_backend = "io-uring-raw"
require_io_uring = true

[storage.memory]
block_cache_bytes = 1048576
memtable_target_bytes = 1048576
multi_get_metadata_budget_bytes = 1048576
file_descriptor_cache_entries = 16

[storage.io_uring]
queue_depth = 32
net_queue_depth = 128

[storage.compaction]
workers = 1
compression = "none"

[storage.commit]
group_window_ms = 250
max_batch_bytes = 262144
max_commits_per_minute = 12
import_chunk_bytes = 1048576

[storage.zones]
extent_bytes = 4096            # power of two, 512..32768; fixed per file at build time
read_slots = 64                # pinned arena slots per reactor ring (256 KiB)
overlay_max_bytes = 1048576
fadvise_dontneed = false       # measure before enabling (page-cache double caching)

[filesystem]
expected_type = "ubifs"
expected_ubi_device = "ubi0"       # discover from verified firmware config; do not assume

[log]
level = "info"
ring_bytes = 65536                  # RAM ring; no log files on NAND
```

This is a **dnxpro configuration contract**, not a claim the engine accepts these exact fields natively. Every field is mapped to code, and startup fails if a required limit cannot be enforced.

### 13.2 Legacy resolver compatibility map (`docs/legacy-compat.md`) — documentation only

This table is a **reference mapping for documentation and tests only**. Legacy option names appear here (and in `docs/legacy-compat.md`) solely so the correspondence can be reviewed; they are never reused as dnxpro config keys, variable names, protocol fields, or identifiers. dnxpro's own terms are the generic ones in the middle column.

| Legacy resolver option (reference only) | dnxpro | Status |
|---|---|---|
| `server=`, `server=/dom/ip` | `forward.upstreams`, `[[forward.domain]]` | Supported |
| `local=/dom/` | `local_only = true` | Supported |
| `address=/dom/ip` | `[[local.address]]` / PRE `ANSWER` rule | Supported |
| `strict-order`, `all-servers` | `forward.mode` | Supported |
| `no-resolv`, `resolv-file` | `forward.resolv_file` | Supported |
| `addn-hosts`, `no-hosts` | `local.hosts_files` | Supported |
| `cache-size` | `read_cache.ram_bytes` (admin records only; bytes, not entries) | Mapped with a different meaning: upstream answers are not cached |
| `min-cache-ttl`, `max-cache-ttl` | none; use a rewrite `CLAMP_TTL` rule to alter TTLs seen by clients | **Not supported** by design |
| `neg-ttl`, `no-negcache` | none (nothing from upstream is cached) | **Not supported** by design |
| `local-ttl`, `auth-ttl` | `local.*_ttl` | Supported |
| `bogus-nxdomain` | POST `BOGUS_TO_NXDOMAIN` | Supported |
| `stop-dns-rebind`, `rebind-domain-ok` | POST `REBIND_PROTECT` + exceptions | Supported |
| `filter-AAAA` (some builds only) | POST `FILTER_AAAA` | Supported |
| `domain-needed`, `bogus-priv` | `server.*` | Supported |
| `listen-address`, `interface`, `bind-interfaces` | `server.listen`, bind-device | Supported |
| `port`, `edns-packet-max` | `server.listen`, `edns_udp_max` | Supported |
| `dhcp-*`, `enable-ra`, `tftp-*` | — | **Not supported** (reported by importer) |
| `dnssec*`, `ipset=`, `nftset=`, `conntrack`, `ptr-record` variants | — | Not in v1; importer lists each line explicitly |
| `log-queries`, `log-facility` | `[log]` RAM ring | Different by design (NAND) |

There is no legacy-config importer in any binary: operators translate settings by hand using this mapping, and the daemon never parses legacy configuration.

---

## 14. UBIFS and UBI storage design

### 14.1 Objective

Place all usable non-boot SPI NAND under **one UBI device** so its physical-eraseblock wear-leveling pool spans system and data volumes. All writable filesystem data lives on UBIFS. Boot-critical raw regions stay unchanged. UBI manages eraseblocks, bad blocks and wear leveling; UBIFS provides the filesystem and journal/recovery. Multiple volumes on one UBI device share the physical wear-leveling domain, but their logical sizes are reserved separately.

### 14.2 Preferred logical layout

```text
SPI NAND MTD
|
+-- Raw boot-critical partitions (unchanged)
|
+-- One MTD partition for the remaining usable data area
    |
    +-- UBI device ubi0
        |
        +-- UBIFS volume: rootfs   (fixed, protected capacity)
        |
        +-- UBIFS volume: persist  (remaining capacity / autoresize)
            |
            +-- /oem
            +-- /userdata
                +-- /var/lib/dnxpro/
                    +-- lsm/        (engine files only; no wal/, no logs)
```

If vendor software requires `/oem` and `/userdata` mount points, create the directories on `persist` and bind-mount them after the volume mounts; verify against the actual vendor startup scripts and driver-loading order. If vendor tooling/OTA requires separate OEM and userdata volumes, a three-volume layout on the **same `ubi0`** is acceptable, but then each volume has its own fixed logical capacity: an empty OEM volume does not enlarge userdata. Use a single persistent data volume (or a deliberate resize policy) when OEM and DNS data must share free space.

UBI autoresize assigns otherwise-unallocated PEBs to a designated volume at first attach; it is not a capacity plan. Preserve UBI's internal reserve and leave enough free space for UBIFS housekeeping and LSM compaction.

**Never on UBIFS:** the control socket, query logs, HTTP/API access logs, PID files, temporary files. These live on tmpfs (`/run`, `/tmp`).

### 14.3 Partition migration safety (retained, mandatory)

Luckfox documents `RK_PARTITION_CMD_IN_ENV` in the board configuration and warns that boot-critical offsets (idblock, environment) must not be casually altered. Vendor examples vary by SDK and board.

1. Record the exact board config file and SDK commit.
2. On the device capture `cat /proc/mtd`, `dmesg`, `df -Th`, `mount`, `ubinfo -a`, `/proc/cmdline` and the NAND geometry/part ID.
3. Back up every MTD partition and the boot environment using the vendor-supported procedure; verify hashes; prove the restore path on a spare board **before** repartitioning.
4. Inspect the U-Boot environment, `mtdparts`, `ubi.mtd`, rootfs volume name, UBIFS mount scripts, image packager, `ubinize` config and factory-upgrade scripts.
5. Build a test image; validate boot and recovery on a spare/recoverable device.
6. Only then change to one non-boot UBI MTD partition and adapt image/boot scripts.
7. Keep an explicit rollback image and serial/USB recovery procedure.

Do not flash a partition string copied from this document. Never format or erase idblock, U-Boot or environment without the board-specific recovery procedure. The running `/proc/mtd` and the matching board config are authoritative. [Luckfox partition information](https://wiki.luckfox.com/Luckfox-Pico-Pro-Max/Linux-Base/)

### 14.4 Runtime verification

```text
/proc/mtd  -> boot partitions + one remaining UBI MTD partition
ubinfo -a  -> one UBI device; rootfs and persist volumes
mount      -> UBIFS for rootfs and persist
```

---

## 15. Build, packaging and deployment

### 15.1 Kernel and userspace

- Start from the exact Luckfox Pico Max SPI NAND Buildroot board configuration.
- Preserve camera/NPU/memory settings unless measured need and integration approval say otherwise.
- The stock firmware on this board class ships `CONFIG_IO_URING=y` with the §3.2 Tier A opcode subset working (§3.2); still verify the built `.config` for the exact image (MTD SPI NAND, UBI, UBIFS, UNIX, INET/IPV6) and record SDK/kernel identity in Phase 0 — never assume a different image matches.
- Development image includes MTD utilities (`ubinfo`, `ubiattach`, `ubidetach`, `ubimkvol`, `ubinize`, `mkfs.ubifs`, `nanddump`) plus `strace`; production may omit them.
- Deploy via the SDK's supported rootfs overlay; never hand-edit generated output directories.
- **Replace any vendor resolver service in the image**: disable/remove it if present; dnxpro takes over :53. Document rollback to the vendor resolver in the runbook. dnxpro never links, embeds, or invokes that vendor resolver (governing rule 8).

### 15.2 Rust target and ABI (resolved: static musl)

The target is **`armv7-unknown-linux-musleabihf`**, statically linked (musl), selected because this exact target/toolchain combination is proven in production on this board/kernel class:

- Toolchain: the pinned musl.cc ARMv7-A cross GCC (11.2.1 archive, SHA-256 verified in `scripts/bootstrap-arm-musl.sh`, installed under `~/opt/armv7l-linux-musleabihf-cross`); `.cargo/config.toml` sets it as the linker with `-C target-feature=+crt-static` (§4.2). No Buildroot-libc ABI matching is needed: the binaries carry no `INTERP` and no `NEEDED` entries.
- Build entry point: `scripts/arm-release.sh` (runs the io_uring ABI check, §3.2, then `cargo build --release --target armv7-unknown-linux-musleabihf`). No C/C++ database library and no target-side `liburing`. Protobuf codegen runs on the host; commit generated sources or pin the generator for reproducibility.
- Verification: `scripts/check-static-arm.sh` requires ELF32 ARM with no dynamic interpreter and no shared-library dependencies for every release binary, and records stripped sizes per release (reference class ≈1.1 MiB per binary). CI fails on a configurable growth threshold over the §3.4 budget. ARM test binaries also cross-compile (`scripts/arm-release.sh test --no-run --target armv7-unknown-linux-musleabihf`); running them needs an emulator or the board — host tests remain the CI default.
- Open item carried into Phase 1: the Coordinode `io-uring-raw` backend must cross-compile and run under this musl target (its raw ring layer gets the same ABI scrutiny as §3.2 if it touches kernel structs). If it cannot, that is a Phase 1 blocker to resolve by patching the backend — never by switching libc or adding a fallback filesystem.

### 15.3 Services and privilege

- `S51dnxpro`: starts after UBIFS `persist` is mounted and `/oem`,`/userdata` compatibility mounts exist; waits for `ready`.
- `S52dnxapi`: starts after `dnxpro` reports ready; restarts independently; disabled by default in minimal images.
- Users/groups: `dnxpro` (daemon), `dnxapi` (API service account), `dnxadmin` (control admin), `dnxread` (read-only).
- Supervisor policy: restart on non-zero exit with back-off; a crash loop beyond N restarts leaves the system on a documented safe state (e.g., fall back to the vendor resolver or a static forwarder config) rather than flapping.
- Hardening: drop to unprivileged user after binding; `no_new_privs`; seccomp allowlist enabled in production once the Phase 2 syscall profile is stable; resource limits (`RLIMIT_NOFILE`, `RLIMIT_AS` sanity cap).

### 15.4 Reproducibility and supply chain

Pinned Coordinode commit, `Cargo.lock`, Buffa generator version pair, `cargo vendor` or a verified registry mirror for release builds, `cargo deny` (licenses/advisories) and `cargo audit` in CI, SBOM in `docs/third-party-components.md`.

---

## 16. NAND health, write amplification and operational policy

### 16.1 Write-path discipline

- Single database writer; commits are coalesced within a short group window and rate-limited (§9.6).
- Every acknowledged commit is a durable flush; there is no WAL to retain or trim. Orderly shutdown drains and flushes.
- One compaction worker, capped I/O budget, scheduled away from peak query load where possible.
- Monitor compaction debt and free-space headroom; enforce a **stop-write threshold** (e.g. below configured free space, reject writes with `RESOURCE_EXHAUSTED` while continuing to serve reads).
- No atime updates (`noatime`) and no log-file churn in the data directory.
- **Never-on NAND writers:** cache, query logs, counters, audit trails and any log file are not written to flash at all (§9.1).
- Bulk imports (e.g. a later blocklist import) are chunked and staged under a new set version with one atomic activation commit, so they create bounded memtable pressure and no log (§9.6).

### 16.2 Measure physical writes

Measure LSM flush bytes (including per-commit small flushes), compaction bytes, manifest/metadata writes, filesystem writes where measurable, useful DNS data bytes accepted, and database write amplification = physical/storage bytes written ÷ useful bytes accepted. Use Coordinode `fs::CountingFs` and its write-budget facility if they compose with the raw io_uring filesystem without bypassing its behavior. The engine ledger does not include UBIFS/UBI internal amplification.

### 16.3 NAND endurance

Identify the NAND manufacturer and part number from boot logs or BOM; use that chip's datasheet for endurance. Establish a daily write budget from measured workloads. UBI wear leveling distributes erases but does not make NAND wear-free.

---

## 17. Observability and diagnostics

Surfaced through `dnxtool status|stats`, `GET /status|/stats`, and SIGUSR1 log dump:

- version, pinned engine commit, schema/database format version, uptime, build info;
- **io_uring**: tier, enabled opcodes, SQ/CQ depth, submissions, completions, errors by opcode, CQ overflow count, in-flight ops;
- **DNS**: queries by proto/type/rcode, admin read-cache hit/miss, zone arena hit/miss, upstream queries sent (one per forwarded query), coalesced queries (if enabled), timeout/failover per server, TC retries, dropped/refused/rate-limited, latency histogram (log-scaled buckets, fixed memory);
- **rewrite**: hits per rule (bounded table), actions by kind, DNSSEC-strip count, limit-exceeded count, rules generation;
- **storage**: SST count/size, memtable bytes, block cache bytes/hit rate, compaction debt, commit generation, commits/minute and rejected commits, last flush duration, recovery duration;
- **platform**: RSS/VmHWM, fd count, UBI/UBIFS free space, thread count;
- byte counters for flush/compaction (RAM only).

Never expose sensitive record content in diagnostics; use sanitized names or hashes where appropriate. Query logging is off by default and RAM-only.

---

## 18. Security model

| Threat | Control |
|---|---|
| Open resolver abuse / amplification | Default ACL = private ranges only; EDNS size cap 1232; response rate limiting; `ANY` handling policy (minimal response) |
| Cache poisoning | **Nothing from upstream is stored**, so a forged reply can affect only the single client query it matches; random txid + source port, 0x20 option, strict reply matching, bailiwick checks, RRset size caps |
| Malformed packets / parser bugs | Bounded parser, fuzzing in CI, differential testing, `panic = "abort"` with supervisor restart (and per-query work limits so one query cannot stall the loop) |
| Memory exhaustion | Slab-bounded queries, hard cache/rule-index caps, bounded queues, frame length checks before allocation |
| Control-socket abuse | Filesystem permissions + `SO_PEERCRED` roles, frame/size/rate limits, max connections |
| API abuse | Loopback default, bearer tokens (hashed), scopes, per-token rate limit, hard HTTP limits, no chunked bodies, fuzzed parser |
| Rewrite misuse | Immutable config-sourced rules, audit counters, `rule test` dry-run, loop/work limits |
| DNS rebinding of local services | Built-in rebind-protection action with allow-list exceptions |
| Local data tampering | Admin-role gating, engine checksums, no automatic destructive repair |
| Supply chain | Pinned commits/lockfile, `cargo audit/deny`, SBOM |
| Privilege | Bind then drop privileges, `no_new_privs`, seccomp allowlist |

The documented limit: without DNSSEC validation (v1), dnxpro does not defend end-clients against a compromised upstream; operators needing that must use a validating upstream or wait for D-6.

---

## 19. Verification and acceptance test matrix

| Area | Test | Pass condition |
|---|---|---|
| ARM32 | Cross-build raw backend and all three binaries (static musl) | Exact-target builds; `scripts/check-io-uring-abi.sh` passes for the pinned `io-uring` version and `scripts/check-static-arm.sh` verifies ELF32/no `INTERP`/`NEEDED`; `cargo tree` shows no LSM in tool/api |
| io_uring | Probe + setup/read/write/fsync + sockets on device | Tier A satisfied; all ops complete; no standard-FS fallback |
| io_uring-only | Syscall allowlist gate (§3.3) on host and device | Zero trapped syscalls after readiness, all three binaries |
| Buffer safety | Cancel storms, shutdown with in-flight ops | No use-after-free; buffers released only on CQE; clean ASan/Miri-style runs where applicable |
| Deadlock resistance | Static lock-order graph + DFS cycle check (`scripts/check-lock-order.py`); tracked-lock fault injection and watchdog concurrency tests (`tests/deadlock.rs`, `scripts/deadlock-watchdog.py`); see `docs/deadlock-testing.md` | No lock-order cycles or self-reacquisitions; synthetic opposite-order acquisition rejected with its cycle instead of hanging; pipeline reload-vs-resolve and store commit-vs-read workloads complete within the watchdog bound |
| Wire codec | Round-trip, differential vs `hickory-proto`, fuzz | No crashes, matching semantic parse, bounded work |
| Listeners | UDP/TCP v4/v6, EDNS sizes, TC→TCP | Correct responses; TC set per size rules; TCP pipelining bounded |
| Forwarder | Failover, strict-order, all-servers, per-domain, health demotion/recovery | Matches `docs/legacy-compat.md` behavior tests |
| Upstream hardening | Spoofed/late/mismatched replies | Dropped and counted; no client is answered with it |
| Admin read cache | Generation invalidation, byte cap, CLOCK eviction, negative results under admin zones; **forward N queries, then assert zero upstream-derived entries** in cache, arena and data directory | Cap never exceeded; stale generation never served; upstream data never retained |
| Rewrite | Every action, ordering, stop, limits, DNSSEC strip, equivalence with the legacy behaviours in §13.2 | Deterministic, documented outputs; always-valid messages |
| Storage API | `MemStorage` vs real engine parity script; deadline, budget and backpressure behavior | Identical results and ordering; `Busy`/`DeadlineExceeded` returned instead of unbounded queuing |
| File ops | `FileOps` on UBIFS via ring; segment reuse without rename/unlink; free-space reader and stop-write threshold | All ops through the ring; segments reused; writes rejected below threshold while reads continue |
| Zone read path (scale-up, D-15) | Round trip, absent keys, coalescing, eviction under slot exhaustion, corruption (leaf, fence, header), builder validation | Prototype suite green on host and target; corrupt data never served |
| Zone read path (scale-up, D-15) | `READ_FIXED`, registered buffers/files and `RLIMIT_MEMLOCK` behavior on the target kernel | Works at the configured arena size or fails startup with a clear diagnostic; syscall allowlist still green |
| Zone publish (scale-up, D-15) | Crash after file write before commit; crash after commit before old-file GC | Previous generation served; orphans removed at next start; no torn zone |
| Zone overlay (scale-up, D-15) | Edits over a zone, rebuild, tombstones, cap exceeded | Lookups consistent before/after rebuild; `RESOURCE_EXHAUSTED` at the cap |
| Key codec | Reversed-label prefix scan |
| Buffa | Encode/decode + old-schema fixtures | Compatible; JSON feature absent from storage/control builds |
| Commit | Crash before flush completes | Acknowledged writes present, unacknowledged absent, no partial batch |
| Commit | Crash mid-flush (SST written / manifest not yet or just updated / directory sync) | Either previous or new generation, never a torn state; no corruption |
| Import | Crash mid staged import | Active set version unchanged; orphan staging keys removed at next start |
| Content policy | Scripted workload key scan and data-dir listing | Only allowlisted namespaces; no `wal/` or log files; no cache or counter keys |
| Rule durability (deferred) | Crash between rule change and generation bump | Impossible (one atomic batch and one flush); verified by fault injection |
| Store and RAM index | Expected dataset (~1,000 records) and 10× envelope (10,000 records) | Entire dataset resident; RSS and startup load time within budget; commit swaps the index atomically |
| Query flow | Admin hit; miss under a non-authoritative zone → forwarded to a conventional upstream; unknown zone; `authoritative` zone miss | Matches the four-step flow; upstream replies returned unmodified and **not retained** |
| Blocklist (deferred) | 200k-domain set import and query | Import bounded; query latency and RSS within targets |
| Control protocol | Version negotiation, limits, pagination, role enforcement | Contract tests pass; malformed frames rejected before allocation |
| `dnxtool` | Every command against a live daemon; exit codes | Output/exit code contract met |
| `dnxapi` | OpenAPI contract, auth, limits, ETags, problem+json, fuzz | Contract tests pass; limits enforced |
| Compaction | Near-capacity data test | Behavior understood; safe free-space reserve kept |
| NAND | Write-amplification test | Physical/logical ratio reported and within budget |
| UBI | Bad-block/wear inspection | Attaches correctly; no raw writes from app |
| Power | Controlled power cuts | Filesystem and DB recover per documented durability policy |
| Soak | 72 h mixed query/update load, one core | No RSS growth beyond budget; no fd leaks; latency SLOs held |
| Firmware | Restore and rollback | Factory recovery path proven |

**Performance acceptance targets** (to be confirmed or revised by Phase 11 measurements; they are proposals): admin-record answer-cache hit p99 < 2 ms and ≥ 3,000 qps on one Cortex-A7 core; LSM-backed or zone-file lookup p99 < 15 ms on a cold arena; forwarding overhead (dnxpro's own added latency on top of the upstream RTT) < 3 ms; forwarded-query throughput is bounded by `max_inflight` ÷ upstream RTT (64 ÷ 20 ms ≈ 3,200 qps); no query ever blocked on the storage worker beyond its own deadline.

Power-cut tests run on a sacrificial or fully recoverable device only. Compatibility tests compare observable behaviour against reference resolvers on the same inputs (lab/CI only — never shipped, linked, or invoked by dnxpro).

---

## 20. Implementation phases and deliverables

Effort sizes are rough engineer-week estimates for a single experienced Rust/Linux engineer (S ≈ 1–2 wk, M ≈ 3–5 wk, L ≈ 6–10 wk) and exist for sequencing, not as commitments.

### Phase 0 — Board and firmware audit (S)

**Deliverables:** exact board/SoC/kernel/SDK/NAND identification; MTD map and current UBI map; **kernel version and io_uring opcode probe result** (decides Tier A vs B); core count and `MemAvailable`; full flash backup with tested restore; copies of board config and image scripts; proven USB/serial recovery.
**Exit:** no layout change before identity and recovery are documented and verified.

### Phase 1 — Repository scaffold and ARM32 proof of concept (M)

**Deliverables:** Cargo package with the three bins, feature gating, CI (host + cross), `src/{io,storage,core,tool,api}` skeletons (including the `core` module-name check and the import-direction CI check from §5.4); pinned Coordinode revision; musl toolchain bootstrap (`scripts/bootstrap-arm-musl.sh`) and static-ELF verification (`scripts/check-static-arm.sh`); cross-compilation of `std`, the `io-uring` crate on ARMv7 via the gated `io_uring_skip_arch_check` with `scripts/check-io-uring-abi.sh` passing for the pinned version, and `io-uring-raw` for the engine backend; a check of whether the engine can share the crate's ABI (D-24); a size and RSS probe of a minimal hyper http1 server on hand-written `hyper::rt` adapters and executor, built for ARMv7 and run on the board (D-23); minimal program that probes the ring (required opcodes + loopback `RECVMSG`/`SENDMSG`/`IP_PKTINFO` exchange + TCP accept/connect echo), performs UDP echo, TCP accept/echo, unix-socket echo and file create/read/write/fsync/reopen **on UBIFS**; proof that LSM file ops reach the ring; first version of the syscall-allowlist gate.
**Exit:** ARM32 static-musl builds pass (including the `io-uring` crate under the ABI-check gate, the engine's raw backend, and hyper's http1 server if D-23 proceeds); Tier A opcodes verified on target through the crate; all demos run through the ring; binary sizes recorded against §3.4; engine `Fs` sync-vs-async behavior documented (§5.2). If the raw backend fails, patch it before proceeding; never silently fall back. If the `io-uring` crate cannot be made to work on ARMv7, decision D-1 falls back to an own raw ring layer (a working one exists in the zone-read prototype) or, equivalently, vendored bindings — either replacement needs its own gate proof.

### Phase 2 — `src/io` layer (L)

**Deliverables:** ring wrapper over the `io-uring` crate, reactor, typed op wrappers, single-threaded task executor (`exec.rs`), buffer pools with the ownership invariant, timers, UDP/TCP, unix control server/client/framing, signal/eventfd handling, mock reactor, fault-injection tests, `docs/io-uring.md` with every `unsafe` block justified.
**Exit:** allowlist gate green for a demo daemon; cancel/shutdown storm tests pass; sustained echo load within CPU/RSS targets on device.

### Phase 3 — Wire codec (M)

**Deliverables:** `core/codec.rs` parser/serializer with compression and EDNS, limits, property/differential/fuzz suites with seed corpus.
**Exit:** fuzzers run clean for the agreed time budget in CI; differential test suite passes.

### Phase 4 — Forwarding resolver, admin read cache, local hosts (L)

**Deliverables:** listeners, admission/ACL, query slab and state machine, upstream pool with randomization and hardening, failover/health, TC→TCP, optional in-flight coalescing, type-enforced admin read cache (no upstream caching), hosts/address overrides, TOML config with validation and reload, legacy-equivalence behavior tests.
**Exit:** a forwarding/hosts resolver (without upstream caching) replacing any vendor resolver in a lab network, with the no-upstream-retention test green; RSS and latency targets met on device.

### Phase 5 — `src/storage`: schema, key codec, durable store, RAM admin index and file operations (M)

**Deliverables:** versioned protos (storage and control; `rules.proto` reserved), generated Buffa types with JSON disabled, key encoder/decoder, canonical name handling, the `StorageApi` request/completion interface with `MemStorage` and a parity test, `FileOps`/`IoUringFs`/UBIFS free-space reader, content-policy allowlist test, the durable store (LSM per D-20) with typed repositories for RRsets, zone metadata and database metadata, **startup load of the whole dataset into the RAM admin index through the ring, and atomic index rebuild/swap on each commit generation**, a spike comparing the LSM with a single immutable snapshot file (D-20). Zone-file reader, pinned arena and overlay are deferred (D-15; the prototype is kept).
**Exit:** the expected dataset and the 10× envelope load within RSS and startup-time budgets; prefix tests prove `example.com` vs `notexample.com`; storage requests never block T0; the D-20 spike result is recorded.

### Phase 6 — Durable commit path and crash recovery (M)

**Deliverables:** serialized writer, atomic batch apply with metadata update, synchronous durable flush with group window and commit rate limiter, staged bulk import with versioned activation, orphan GC, `export`/`import` backup, fault injection at every flush boundary, `docs/durability.md`.
**Exit:** every commit/flush/import boundary recovers consistently; no acknowledgment before the durable flush; engine crash-atomicity gate (§9.6) passed or D-8 reopened.

### Phase 7 — Rewrite engine (DEFERRED: developed later, D-21)

**Status:** deferred by decision. v1 ships only the pre/post hook points; the text below is the retained design for the later work.

**Deliverables:** rule model, hot index + cold sets, PRE/POST executors, re-serialization, DNSSEC-strip behavior, built-in templates matching the legacy behaviours in §13.2, rule changes committed atomically with `rules_generation`, `rule test` dry-run, semantic/property/fuzz suites, `docs/rewrite-rules.md`.
**Exit:** the equivalence suite passes; 200k-domain list within RSS/latency targets; rule changes visible atomically after acknowledgment and after recovery.

### Phase 8 — Control plane, `dnxtool`, `dnxapi` (L)

**Deliverables:** complete control protocol and server handlers with role enforcement; every `dnxtool` command; `dnxapi` on hyper (`http1` + `server`) with the io_uring `hyper::rt` adapters and timer, router, auth, handlers, optional JSON via `serde-json-core`, OpenAPI document and contract tests; init scripts and service accounts.
**Exit:** all commands and endpoints pass contract tests on device; `dnxapi` ≤ 8 MiB RSS under 16 connections (proposal); `cargo tree` isolation checks green.

### Phase 9 — UBIFS/UBI unification (M)

**Deliverables:** verified partition map and geometry; one UBI device for the non-boot data region; rootfs and persistent volume(s); `/oem` and `/userdata` compatibility; updated U-Boot env, kernel args, image packaging, update/restore scripts.
**Exit:** cold boot, warm reboot, power interruption, firmware update and factory recovery all work; `ubinfo -a` shows one intended UBI device; no boot-critical partition touched outside the verified migration.
*Can run in parallel with Phases 3–8 on a spare board once Phase 0 is complete; schedule risk is the migration, not the code.*

### Phase 10 — Iterative recursion (ON HOLD, blocked by D-19)

**Status:** not scheduled. Iterative recursion needs retained delegation data, which conflicts with the no-upstream-caching policy (§8.5). Scope and deliverables are defined only after D-19 is decided.
**Exit:** n/a while on hold.

### Phase 11 — Performance and NAND-wear qualification (M)

**Deliverables:** dataset generator exceeding RAM; qps/latency/hit-rate measurements on one core; I/O-depth tuning for both rings; flush/compaction byte ledger; wear-amplification report; RSS/fd audit; 72 h soak.
**Exit:** budgets respected at peak load; writes within the endurance budget from the actual NAND part; compaction completes with the required free-space reserve; performance targets in §19 confirmed or revised with evidence.

### Phase 12 — Production release (S)

**Deliverables:** versioned Buildroot image and matching binaries; reproducible lockfile and generator lock; release notes and schema/control-protocol compatibility policy; backup/restore and recovery runbooks; firmware rollback image; operator guide including legacy-resolver migration.
**Exit:** clean build from pinned sources is reproducible; board boots after upgrade; storage recovery tests pass; operators can inspect, back up and restore the database without formatting raw NAND.

### Dependency summary

```text
P0 ──> P1 ──> P2 ──> P3 ──> P4 ──────────────┐
                │                             ├──> P8 ──> P11 ──> P12   (P10 on hold)
                └──> P5 ──> P6 ──> P7 ────────┘
P0 ──────────────────> P9 (parallel, spare board) ─────────────^ (needed before P11/P12)
```

---

## 21. Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Luckfox kernel is 5.10-class: limited io_uring opcodes | Blocks "all the way" or forces slow paths | Tier A design (§3.2); probe in Phase 0; no multishot assumption; escalate to a newer kernel only with a separate decision record |
| ARM32 raw backend does not compile/run | Blocks selected I/O architecture | Phase 1 gate; patch and upstream before proceeding |
| The `io-uring` crate has no prebuilt ARMv7 bindings (prebuilt: 64-bit targets only) | Compile error, or silent ABI drift after a crate bump | `--cfg io_uring_skip_arch_check` only while `scripts/check-io-uring-abi.sh` passes for the pinned version (C asserts + bindgen comparison; version guard in the script); Phase 1 gate on the board; fallback: vendored bindings or own raw layer (D-1) |
| hyper needs an executor and an async I/O adapter in a runtime-free design; futures can be dropped with kernel operations in flight | Use-after-free or leaked slots | Buffers owned by the slab, never by futures; `ASYNC_CANCEL` on drop; slot freed only on CQE; cancel-storm tests; hyper confined to `dnxapi` |
| hyper pulls the `tokio` crate (`sync` feature) and needs a recent rustc | Larger dependency tree, possible MSRV pressure | Accept `tokio` with only `sync`; CI feature check forbids runtime features; `cargo deny`; MSRV is 1.99 (§4.2, pinned LSM requirement) |
| `dnxapi` binary size and RSS grow (hyper http1 plus the ring crate: about +176 KB measured on x86-64) | Image size and the 8 MiB RSS target | Measure on ARM32 in Phase 1; `opt-level = "z"`, LTO; `dnxapi` stays optional in the image |
| Engine `Fs` is synchronous or has its own constraints | Blocks reactor if misused | Dedicated storage thread (§5.2); T0 never touches the engine |
| Engine file create/delete/rename not available as ring ops on Tier A | Violates "all the way" for the SST lifecycle | D-2: verify `IoUringRawFs` behavior in Phase 1; otherwise a minimal allowlisted exception confined to `storage/engine.rs` |
| Single Cortex-A7 core | Latency under mixed load | Bounded work per loop iteration; storage thread priority tuning; measured SLOs; compaction throttling |
| RAM contention with camera/NPU carve-outs | OOM | Hard caps on every structure, measured RSS, `MemAvailable` check at startup, graceful shedding |
| Open-resolver misconfiguration | Abuse/amplification | Private-range default ACL; startup warning when ACL is widened |
| Reply rewriting breaks DNSSEC-signed answers | Client validation failures | Documented strip/AD=0 behavior; per-rule opt-out for signed zones; counters and `rule test` |
| Rewrite rule explosion / loops | CPU or memory exhaustion | Work and depth limits, two-tier index, config validation |
| Unsafe code in the ring layer | Memory-safety bugs | `unsafe` confined and documented, buffer-ownership invariant, tests, review checklist |
| UBI layout migration error | Device may not boot | Back up everything; preserve raw boot region; test on spare board |
| Vendor scripts expect separate OEM/userdata MTDs | Broken mount/upgrade flow | Audit scripts; bind mounts or multi-volume on same UBI |
| Compaction write amplification | NAND wear, latency | One worker, measured policy, ledger, headroom, stop-write threshold |
| UBIFS nearly full | Stalls, cannot compact/update | Reserve capacity; stop-write threshold; alerts through status/API |
| Coordinode API changes on `main` | Build breakage | Pin commit and lockfile; vendor if maintenance policy requires |
| Engine has no WAL; durability depends on flush/manifest atomicity | Lost or torn writes | Phase 1/5 gate with fault injection at each flush boundary; if unmet, reopen D-8 before continuing |
| Pinned buffers count against `RLIMIT_MEMLOCK` on the 5.10-class kernel | Registration fails at startup | Phase 2 gate; `CAP_IPC_LOCK` or raised limit in the service; fallback to unregistered `READ` (D-16) |
| Buffered UBIFS reads: page-cache double caching and `io-wq` punting | Extra RAM and context switches on one core | Async step with deadline, admin read cache in front, `FADVISE` option, Phase 11 measurement |
| Scattered hot names defeat a leaf-granular cache | Low arena hit rate (51% in the prototype) | Hot answers live in the value-level admin answer cache; arena is a read buffer pool |
| Filesystem extents (FIEMAP) and `O_DIRECT` likely unavailable on UBIFS | "Extent-mapped" cannot rely on the filesystem | Application-level extents; verify on the target in Phase 0/1 |
| JSON at API edge contradicts earlier "no JSON" rule | Scope creep into storage | D-3: `serde-json-core` behind `api-json`, edge-only, protobuf alternative; CI check that storage/control builds contain no JSON codepath (hyper/`serde-json-core` absent from `dnxpro`/`dnxtool` trees) |
| Over-engineering for about 1,000 records (LSM, compaction thread, zone files, pinned arena) | Complexity, binary size, RSS and failure modes with no benefit at this scale | v1 is a RAM index over a small durable store; zone files and arena are scale-up only (D-15); D-20 spike may remove the LSM |
| Scope breadth (server + rewrite + API; recursion on hold) | Schedule slip | Phases deliver a usable forwarder first (P4); API (P8) is separable |
| No upstream caching: every forwarded query pays the upstream RTT and loads the upstream | Higher latency and upstream load than a caching resolver; throughput capped by `max_inflight` ÷ RTT | Documented expectation; local data and `address` records for hot internal names; lowest-RTT upstream selection and `all-servers` mode; optional in-flight coalescing (D-18) |
| Silent corruption/repair | Wrong DNS answers | Checksums, validated recovery, no automatic destructive repair, backup/restore |

---

## 22. Open decisions for implementation kickoff

| ID | Decision | Default proposed | Decide by |
|---|---|---|---|
| D-0 | Exact board revision, NAND part number/geometry, SDK commit, flashed partition table, kernel version | Collect | Phase 0 |
| D-1 | Ring access in `src/io`: the `io-uring` crate vs an own raw layer | **Use the `io-uring` crate `=0.7.17`** on ARMv7 via `--cfg io_uring_skip_arch_check`, gated by `scripts/check-io-uring-abi.sh` for the pinned version (§3.2); vendored bindings or an own raw layer (the prototype's `ring.rs`) are fallbacks if the gate fails | Phase 1 |
| D-2 | Engine SST create/delete/rename on Tier A (no WAL files exist) | Verify `IoUringRawFs` handles it through the ring; else a minimal exception inside `engine.rs` only | Phase 1–2 |
| D-3 | JSON at the `dnxapi` HTTP edge | **`serde-json-core` 0.7** behind `api-json` (typed DTOs; no dynamic `Value`/`deserialize_any`; full `serde_json` forbidden), protobuf content type also offered | Kickoff (rev. 4: crate selection recorded) |
| D-4 | First production dataset: local zones, blocklists, or both (keep namespaces separate) | Local records + blocklists; no persistent caches | Phase 5 |
| D-5 | Whether OEM files remain a distinct mount or are bind-mounted from the shared persistent UBIFS volume | Bind mounts from `persist` | Phase 9 |
| D-6 | DNSSEC validation (later milestone) and whether v1 should at least validate-and-pass AD from a trusted upstream | Pass-through only in v1 | Post-P8 |
| D-7 | Exact Coordinode commit and Buffa runtime/codegen version pair | Pin after Phase 1 build proof | Phase 1 |
| D-8 | Commit durability policy for management updates (no WAL) | Ack only after durable flush; ≤ 250 ms group window; ≤ 12 commits/min | Phase 6 |
| D-10 | Whether `dnxapi` needs TLS in the first release | No (reverse proxy/VPN) | Phase 8 |
| D-11 | Whether per-query logging to flash is ever allowed | No; RAM ring only | Kickoff |
| D-12 | UBIFS free-space signal for the stop-write threshold (no cheap ring-based `statfs`) | UBI sysfs counters via ring reads plus engine-tracked usage, conservative threshold; startup-only `statfs` | Phase 5 |
| D-13 | Keep rules and domain sets in the database, or move them to flat files | Moot until the rules engine is built; revisit then | Phase 7 |
| D-14 | Error-type derive: allow `thiserror` outside `src/io` (compile-time only) vs hand-written everywhere | `thiserror` outside `src/io`, hand-written in `src/io` | Phase 1 |
| D-15 | Local-zone serving: RAM index over the store (v1) vs zone files + pinned arena + overlay (scale-up) | v1: RAM index over the store. Scale-up trigger: more than 10,000 records or an index above 2 MiB | Phase 5 |
| D-16 | Pinned-arena size and `RLIMIT_MEMLOCK`/`CAP_IPC_LOCK` policy on the 5.10-class kernel | 256 KiB, `CAP_IPC_LOCK` retained only until registration | Phase 2 |
| D-17 | Values larger than one extent: reject (v1) vs overflow runs with wide slots (v2) | Reject in v1; overflow in v2 if real zones need it | Phase 5 |
| D-18 | In-flight coalescing of identical upstream queries: a shared reply is not retained, but it is the nearest thing to a cache | Off by default; enable only by explicit config | Phase 4 |
| D-19 | Iterative recursion: stay forwarding-only, or allow a bounded delegation/NS cache as a documented exception to the no-upstream-caching rule | Forwarding-only; recursion stays on hold | Before Phase 10 |
| D-20 | Durable store for about 1,000 records: coordinode LSM (as specified) vs one immutable snapshot file committed by generation (no LSM, no compaction thread, one write per commit) | **Coordinode LSM is critical and shipped** (`coordinode-lsm-tree`, pinned rev 708fe5fd, `IoUringRawFs` backend, flush-before-ack per §9.6). An interim snapshot-file store was superseded in rev. 5; the snapshot format survives only as the backup export format. Do not remove or replace the engine without a new decision record | Phase 1–5 (resolved rev. 5) |
| D-21 | Rules engine: developed later; v1 ships hook points only | Hooks are no-ops; reserved `rules.proto`, namespaces `0x06`/`0x08`; no rule requests in control/REST | Phase 7 start |
| D-22 | A name under a registered admin zone with no matching record: forward upstream (as specified) vs answer NXDOMAIN/NODATA locally | Forward by default; per-zone `authoritative` flag opts in to local NXDOMAIN/NODATA | Phase 4 |
| D-23 | HTTP server for `dnxapi`: hyper 1.x (`http1` + `server`) on the in-house executor vs an own parser on `httparse` | **hyper**; accepts the executor and the owned-buffer I/O adapter for `dnxapi` only | Phase 1 (size/RSS probe) |
| D-24 | Engine ring ABI: let the coordinode engine use the `io-uring` crate (same gated ARMv7 bypass), or keep its `io-uring-raw` backend | Keep `io-uring-raw` until Phase 1 shows the crate path works on ARMv7 and under the musl target | Phase 1 |
| D-25 | MSRV | `rust-version = "1.99"` (required by the pinned `coordinode-lsm-tree` revision, rev. 5); raise deliberately only with a recorded reason | Kickoff (rev. 5) |
| D-26 | Lock scope and commit cost on the query/admin paths | **Snapshot-then-release:** queries clone index/forwarder/policy `Arc`s under a short read lock and resolve lock-free, so reloads never wait behind forwarding I/O (§5.3, §8.2). **Targeted commits:** each admin mutation plans its LSM batch from the single requested change with incremental size accounting and copy-on-write in-memory update — no whole-dataset clone/recount per mutation (§9.6) | Rev. 6 |

---

## 23. Engineering conventions

- **Commits:** Conventional Commits 1.0.0 (`feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `revert`); scope by directory: `io`, `core`, `tool`, `api`, `proto`, `build`, `docs`. Breaking changes marked with `!`/`BREAKING CHANGE:`; unrelated changes go in separate commits.
- **Lints:** the BeautifulRust `[lints]` block in `Cargo.toml` plus `clippy.toml` (`max-fn-params-bools = 0`), with project additions `indexing_slicing` and `arithmetic_side_effects` in codec/key/io code; `#![forbid(unsafe_code)]` (including all of `src/storage`) everywhere except `src/io/{ring,buf,socket,udp,peer}.rs`; `cargo clippy --all-targets --all-features -- -D warnings`; `rustfmt` check; `cargo doc --no-deps`; suppressions only via `#[expect(.., reason)]`. No `#![deny(warnings)]` in source.
- **Agent skills:** coding agents load `rust-best-practices` when writing Rust and `rust-review` when reviewing; `AGENTS.md` lists where dnxpro intentionally overrides the skill (single-package layering, no `anyhow`/`tracing`/async/allocator crates).
- **Docs-as-gates:** each phase's exit criteria are checked in a `docs/phase-N-report.md` with measurements from the target board, not from the host.
- **Decision records:** every D-n decision is recorded in `docs/decisions/` with context, options, outcome.

---

## 24. Reference links

### Luckfox and hardware

- [Luckfox Pico Pro/Max — Linux partition information](https://wiki.luckfox.com/Luckfox-Pico-Pro-Max/Linux-Base/)
- [Luckfox SDK and board configuration overview](https://wiki.luckfox.com/Luckfox-Pico-Pro-Max/SDK/)
- [Luckfox RV1106 memory and storage FAQ](https://wiki.luckfox.com/Luckfox-Pico-RV1106/FAQ/Memory-Storage/)

### Linux I/O and flash storage

- [Linux kernel UBIFS documentation](https://www.kernel.org/doc/html/latest/filesystems/ubifs.html)
- [Linux kernel UBI documentation](https://www.kernel.org/doc/html/latest/driver-api/mtd/ubi.html)
- [io_uring(7) and liburing documentation](https://man7.org/linux/man-pages/man7/io_uring.7.html) — consult for per-opcode minimum kernel versions and verify against the target with `IORING_REGISTER_PROBE`

### Storage engine and durability

- [coordinode-lsm-tree repository](https://github.com/structured-world/coordinode-lsm-tree)
- [coordinode-lsm-tree invariants](https://github.com/structured-world/coordinode-lsm-tree/blob/main/docs/INVARIANTS.md)

### Binary schema

- [Buffa repository](https://github.com/anthropics/buffa)
- [Buffa user guide](https://github.com/anthropics/buffa/blob/main/docs/guide.md)
- [Buffa build-time integration](https://docs.rs/buffa-build/latest/buffa_build/)
- [serde-json-core](https://github.com/rust-embedded-community/serde-json-core) — `no_std` JSON (de)serialization for the HTTP edge (feature `api-json`, D-3)

### DNS and HTTP specifications

- [RFC 1035 — Domain Names: Implementation and Specification](https://www.rfc-editor.org/rfc/rfc1035)
- [RFC 2181 — Clarifications to the DNS Specification](https://www.rfc-editor.org/rfc/rfc2181)
- [RFC 2308 — Negative Caching of DNS Queries](https://www.rfc-editor.org/rfc/rfc2308)
- [RFC 4034 — DNSSEC Resource Records](https://www.rfc-editor.org/rfc/rfc4034)
- [RFC 5452 — Measures for Making DNS More Resilient against Forged Answers](https://www.rfc-editor.org/rfc/rfc5452)
- [RFC 6891 — Extension Mechanisms for DNS (EDNS(0))](https://www.rfc-editor.org/rfc/rfc6891)
- [RFC 7766 — DNS Transport over TCP](https://www.rfc-editor.org/rfc/rfc7766)
- [RFC 9156 — DNS Query Name Minimisation](https://www.rfc-editor.org/rfc/rfc9156)
- [RFC 9457 — Problem Details for HTTP APIs](https://www.rfc-editor.org/rfc/rfc9457)
- [Legacy resolver manual](https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html) — behaviour reference only for §13.2; not integrated, linked, or copied

---

## 25. Definition of done

dnxpro is ready for first production deployment when:

- the exact board, NAND, kernel and io_uring tier are identified and recorded;
- the syscall-allowlist gate proves `dnxpro`, `dnxtool` and `dnxapi` perform all steady-state I/O through io_uring on ARM32/UBIFS, and LSM file operations are confirmed to use the raw ring backend;
- release binaries are static ELF32 ARM (musl) with no `INTERP`/`NEEDED` entries, sizes recorded against the §3.4 budget, and the io_uring ABI check passes for the pinned `io-uring` version;
- the forwarder, admin read cache, local data and rewrite engine meet their behavior suites, and no upstream answer is retained in RAM or on flash (test green); including the legacy-equivalence tests;
- the Coordinode revision and Buffa generator are pinned; storage and control protocol are binary protobuf with no JSON/BSON; JSON parsing exists only behind `api-json` at the HTTP edge, via `serde-json-core` linked by `api` (typed DTOs; the full `serde_json` crate is not used);
- the durable store and the RAM admin index are tested with the expected dataset (about 1,000 records) and the 10× envelope (10,000 records), with measured startup load time, atomic index swap and commit durability;
- memory, queue and fd limits are measured and enforced; `dnxpro` ≤ 32 MiB and `dnxapi` ≤ 8 MiB RSS at peak test load, or the budgets are revised with evidence;
- the database contains only DNS records and metadata (content-policy test green), commits are durable-before-acknowledgment, and recovery passes fault injection at every flush boundary, including rule-change atomicity;
- the unified UBI layout has passed boot, update, recovery and power-cut testing;
- NAND write amplification is measured and within the budget derived from the actual flash part;
- an operator can inspect, back up, restore and roll back the device, and migrate from a legacy resolver, without manually modifying raw NAND.

**The governing design rule:** preserve the boot chain, let UBI/UBIFS manage NAND, keep DNS data on disk, use bounded RAM only for performance, route every data-plane I/O through io_uring, let `dnxpro` alone own state, make every rewrite a deliberate auditable rule, and make every durability claim traceable to a tested flush-on-commit sequence.
