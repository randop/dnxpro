# dnxpro

A small, memory-bounded DNS server for resource-constrained Linux
devices. It does the DNS half of dnsmasq — forwarder with per-domain
upstreams (upstream answers are **never** cached), local records, hosts
files, address overrides, bogus-IP filtering — and routes **all** I/O
through `io_uring`. Design document: `dnxpro-project-plan.md`; agent
rules: `AGENTS.md`.

Status: v1 baseline implemented and green — 116 tests across 19 test
binaries pass on a 5.10-class kernel (the same Tier A the Luckfox Pico
target needs), including the syscall-allowlist gate that proves
steady-state I/O is ring-only, and the `cargo tree` gate that keeps the
LSM engine out of `dnxtool`/`dnxapi`. The plan's dependency set is in:
`coordinode-lsm-tree` (pinned git rev, `io-uring-raw` backend), Buffa
0.9.2 code generation for all three proto schemas, `httparse` at the
HTTP edge, `thiserror` outside `src/io`, and `hickory-proto` as the
dev-dependency differential oracle for the DNS codec. Rules engine,
iterative recursion and the zone-file read path are deferred by design
(plan D-21, D-19, D-15).

## Binaries (one Cargo package, feature-gated)

| Binary | Role | Build |
|---|---|---|
| `dnxpro` | DNS server; the only process that opens the store | `cargo build --release --features server --bin dnxpro` |
| `dnxtool` | CLI admin client of the unix control socket | `cargo build --release --features tool --bin dnxtool` |
| `dnxapi` | HTTP REST server (separate process, control-socket client) | `cargo build --release --features api --bin dnxapi` |

Layers and dependency direction (enforced by feature gating):

```text
src/io      io_uring ring/reactor, sockets, timers, file ops, unix ctl socket
src/storage store: engine, keys, repos, commit path, FileOps, MemStorage
src/core    DNS service: codec, listeners, forwarder, admin cache, config
src/tool    dnxtool CLI
src/api     dnxapi HTTP REST core
src/proto   Buffa-generated protobuf modules (no logic)
```

## Build and test

Requires Rust 1.99+ (the pinned LSM engine declares `rust-version` 1.99;
developed on 1.100.1), Linux with io_uring (kernel 5.10 or newer), and
`protoc` on `PATH` (or `PROTOC`) for the Buffa code generation in
`build.rs`. Direct dependencies: `coordinode-lsm-tree` (pinned git rev,
server only), `buffa`, `httparse` (api only), `thiserror`, `libc`;
dev-dependency `hickory-proto` for the codec oracle; build-time
`buffa-build`. `Cargo.lock` is committed.

```sh
cargo fmt --all -- --check
cargo test --features server,tool,api,test-util,host-fs   # 19 binaries, 116 tests
cargo build --release --features server --bin dnxpro
cargo build --release --features tool   --bin dnxtool
cargo build --release --features api    --bin dnxapi
cargo clippy --all-targets --all-features -- -D warnings   # pedantic set is loud; see docs
```

Kernel-dependent tests (`tests/io_ring_probe.rs`,
`tests/syscall_allowlist.rs`) skip with a clear message — never silently —
when io_uring is unavailable. The end-to-end smoke test needs the
`server`+`tool`+`api` features built first:

```sh
cargo build --features server,tool,api,api-json
python3 tests/smoke.py
```

## Quickstart

```sh
./target/debug/dnxpro dnxpro.toml        # config sample: buildroot/overlay/etc/dnxpro/
./target/debug/dnxtool status
./target/debug/dnxtool record put example.lan A 300 10.0.0.10
./target/debug/dnxtool query example.lan
./target/debug/dnxapi &                  # HTTP on 127.0.0.1:8080
curl -s http://127.0.0.1:8080/status
```

Default ACL is private ranges only — dnxpro never starts as an open
resolver.

## Hard rules (from AGENTS.md)

1. Every steady-state network, file, timer and control-socket operation
   goes through the ring; `tests/syscall_allowlist.rs` fails the build
   otherwise.
2. The store holds only DNS records and metadata — no WAL, no logs, no
   counters, no caches on flash.
3. Upstream answers are never stored in RAM or on flash; the admin
   read cache accepts only `AdminRrset`, a type only `src/storage` can
   construct. `tests/memory_bounds.rs` forwards queries and asserts
   zero upstream-derived entries.
4. Everything is bounded: in-flight queries, cache bytes, frame sizes,
   parser work. Check before allocating.
5. Rings and buffer arenas are per-thread and `!Send` by design.

## Docs

- `docs/architecture.md` — layering, query lifecycle, store
- `docs/io-uring.md` — tiers, `user_data` tagging, buffer ownership, unsafe inventory
- `docs/durability.md` — flush-on-commit, crash model, recovery
- `docs/schema.md` — keys, wire formats, on-disk layout
- `docs/control-protocol.md` — frames, codes, roles
- `docs/openapi.yaml` — REST contract
- `docs/dnsmasq-compat.md` — option map and differences
- `docs/recovery-runbook.md` — operator procedures
- `docs/third-party-components.md` — dependency policy
- `docs/decisions/` — decision records (the 0002/0003/0004 substitutions
  are historical: the plan's real dependencies are now in; see
  `docs/third-party-components.md`)

## Layout

```text
src/{io,storage,core,tool,api,proto}/   five layers, fixed dependency direction
src/bin/{dnxpro,dnxtool,dnxapi}.rs      ~30-line mains, no logic
proto/dnxpro/{storage,rules,control}/   .proto sources of truth
tests/                                  13 integration suites + smoke.py
fuzz/                                   cargo-fuzz targets (nightly)
tools/dataset_generator/                past-RAM dataset generator
buildroot/overlay/                      init scripts + sample configs
docs/                                   see index above
```

## Target

Luckfox Pico Max (RV1106, Cortex-A7, 256 MiB RAM, SPI NAND/UBIFS), ARMv7
hard-float cross-build after the Buildroot toolchain ABI is inspected
(plan §15.2). This baseline was built and tested on host x86-64 with a
5.10 kernel; the ARM32 cross gate is the next milestone (plan Phase 1).
