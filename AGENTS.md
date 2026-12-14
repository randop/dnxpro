# AGENTS.md — dnxpro

Instructions for AI coding agents and human contributors. Read this first. The full design is in `.project/plan.md` and `docs/`. When this file and the plan disagree, stop and ask.

## What this project is

dnxpro is a small, memory-bounded DNS server for constrained Linux devices (target: Luckfox Pico Max, 32-bit ARM Cortex-A7, 256 MiB RAM, SPI NAND with UBIFS).

- **Forwarding resolver** for an internal Kubernetes and company-WAN DNS. Query flow: (1) client queries dnxpro; (2) dnxpro answers from the admin read cache if the name matches an admin-managed record (about 100 zones × 10 records, ~1,000 records, entirely in RAM); (3) otherwise it forwards to the upstream DNS service (a dnsmasq-class resolver with its own caching) and returns the reply; (4) a rules engine that pre/post-processes and rewrites results is **developed later**. Iterative recursion is on hold (plan D-19).
- **Upstream (internet) DNS answers are never cached**: not in RAM, not on flash, not negative, not stale. Only admin-managed records are read-cached.
- **io_uring for all data-plane I/O.** No tokio, no mio, no epoll, no blocking file I/O after startup.
- Lean durable store that holds **only DNS records and their metadata**, loaded completely into a RAM index at startup (v1). Flat, immutable, extent-mapped zone files read through io_uring into pinned per-core buffers are the **scale-up path** (more than 10,000 records or an index above 2 MiB; plan §9.7, D-15), not part of v1.

Code classification (the BeautifulRust skills ask for this to be stated): the `dnxpro` library crate is **internal and unpublished**, so API-design rules apply as for application code (concrete types first, no speculative generality, `pub(crate)` by default). Error handling stays typed (see overrides below) because errors map to stable control-protocol codes.

Three binaries from one Cargo package:

| Binary | Entry | Role |
|---|---|---|
| `dnxpro` | `src/bin/dnxpro.rs` → `core::run()` | DNS server; the only process that opens the database |
| `dnxtool` | `src/bin/dnxtool.rs` → `tool::run()` | CLI admin client of the unix control socket |
| `dnxapi` | `src/bin/dnxapi.rs` → `api::run()` | HTTP REST server; client of the unix control socket |

## Source layout and dependency direction

```text
src/io       io_uring reactor, rings, pinned buffer arenas, sockets, timers, ring-level file ops, unix control socket
src/storage  database and file operations: LSM, keys, repos, commit path, immutable zone files + read path (storage/zone), FileOps, UBIFS checks
src/core     DNS service: codec.rs, listeners, forwarder, admin read cache, local data, rewrite, config, control handlers
src/tool     dnxtool CLI
src/api      dnxapi HTTP REST core
src/proto    generated Buffa code only (no logic)
src/bin      ~30-line mains only (no logic)
```

Allowed dependencies (enforced in CI, do not work around):

```text
io      -> proto
storage -> io, proto           (only module allowed to use coordinode-lsm-tree)
core    -> storage, io, proto
tool    -> io (ctl client), proto
api     -> io (ring, TCP, ctl client), proto
```

- `tool` and `api` must never link `storage`, `core` or the LSM engine. Check with `cargo tree -e normal --features tool` / `--features api`.
- `core` reaches the database only through `storage` (`StorageApi`, the zone read API) and the network/clock only through `io`.
- A crate-root module named `core` shadows the std `core` crate in `lib.rs`; write `::core::…` there.
- Features are additive and bare-named (`server`, `tool`, `api`, `api-json`, `test-util`); none removes or changes a public item.

## Commands

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo build --release --features server --bin dnxpro
cargo build --release --features tool   --bin dnxtool
cargo build --release --features api    --bin dnxapi
cargo doc --no-deps
cargo deny check && cargo audit && cargo tree --duplicates
cargo +nightly udeps --all-targets
cargo +nightly miri test -p dnxpro --lib io::    # unsafe-bearing modules, where Miri can run
```

Cross target (ARMv7) is chosen after inspecting the Buildroot toolchain ABI (`docs/buildroot.md`). Never assume a musl/glibc binary runs on the board's libc.

Tests that need a real kernel (`tests/io_ring_probe.rs`, `tests/syscall_allowlist.rs`, zone read-path tests) must skip with a clear message when io_uring is unavailable. They never silently pass.

## Hard rules (violations fail review)

Rules are numbered continuously so reviews can cite them.

### io_uring

1. After the process reports ready, every network, file, timer and control-socket operation goes through a ring. The only allowed non-ring syscalls are listed in plan §3.3. Do not add `std::net`, `std::fs`, `epoll`, `poll`, blocking `read/write` or `sleep` to production paths.
2. Assume **Tier A** (kernel 5.10-class): no multishot ops, no buffer rings, no `SOCKET`/`SHUTDOWN` ops. Tier B features are optional optimizations behind runtime probing; Tier A code stays correct and tested.
3. A buffer submitted to the kernel is owned by the ring until its CQE is reaped, **including after cancel**. Never free, move or reuse it earlier.
4. `user_data` encodes `(kind | generation | slot)`; always check the generation before acting on a completion.
5. Rings and buffer arenas are **per core**: one ring and one arena per reactor thread, never shared. They are `!Send` by design; never add `unsafe impl Send/Sync` to change that.
6. No threads beyond T0 (reactor), T1 (storage worker), T2 (engine compaction). The target is single-core; correctness must not depend on parallelism.

### Database content

7. The database stores only: admin RRsets (0x01), zone metadata (0x02) and database metadata (0x05). Namespaces 0x06 (rules) and 0x08 (domain sets) are reserved for the later rules engine and unused in v1; 0x03, 0x04, 0x07 are retired.
8. **Never store** in the database or on flash: WAL or transaction logs, sequence numbers, audit/change history, query or access logs, statistics, counters, rule hit counts, any cache, expiry indexes, tokens, copies of config. Logs and counters live in RAM or tmpfs.
9. Zone files (`zones/*.dnxz`) are immutable: never modify one in place, never rename; publish a new generation by committing it (plan §9.7.4). There is no WAL: a commit is acknowledged only after a synchronous durable flush (plan §9.6). Do not add a log, journal or temporary write-ahead file.
10. Repositories write only their own namespace; there is no raw `put`.

### Caching

11. **Never cache upstream answers.** No positive, negative, stale or prefetched entries; no persistence; no dnsmasq-style `cache-size`/`min-cache-ttl`/`neg-ttl`. Upstream TTLs pass through unchanged (only a rewrite `CLAMP_TTL` rule alters them).
12. Only admin-managed records are read-cached (in v1 the cache is the whole admin dataset in RAM, so there is no eviction and no disk read per query), and the cache `insert` accepts only `AdminRrset`, a type only `src/storage` can construct. Do not add a `From`/`Into` that lets a parsed upstream message become an `AdminRrset`.
13. Cache validity is generation-driven (zone generation, overlay generation, `rules_generation`), never TTL-driven. In-flight coalescing of upstream queries is off by default and retains nothing after the reply (plan D-18).

### Query flow and rules engine

- Admin lookup is a pure in-memory step: longest-suffix zone match, then exact `(name, type, class)`. A match is answered authoritatively; a miss is forwarded to the upstream unless the zone is flagged `authoritative` (plan D-22).
- The upstream's reply is returned and **not stored**. Internet-name caching is the upstream's job.
- Do **not** build the rules engine yet. Keep the PRE and POST hook points in the pipeline as no-ops, keep `rules.proto` and namespaces 0x06/0x08 reserved, and add no rule requests to the control protocol, `dnxtool` or REST (plan D-21).

### Zone read path (scale-up path, D-15; applies once built)

14. Reads use `IORING_OP_READ_FIXED` (the registered-buffer form of `IORING_OP_READ`) on the registered file and pinned arena (Tier A). If buffer registration fails, startup fails with a diagnostic, or falls back to plain `READ` only where plan D-16 allows.
15. A slot is owned by the kernel from queueing until its CQE is reaped. Slices from a slot are valid only inside the lookup callback: copy out, never store them.
16. Never serve a leaf that failed its CRC; a short read, error or checksum mismatch is an error to every waiter.
17. Zone reads are asynchronous pipeline steps with deadlines; the reactor never waits on one. Page pinning is **not** a CPU-cache guarantee: treat "hot data stays in L2/L3" as a measured goal (arena hit rate, latency, and `perf` L2 misses where available), never as an assumption in code or docs.

### Memory and bounds

18. Everything is bounded: connection counts, in-flight queries (slab), cache bytes, rule index, queue lengths, frame sizes, RRset sizes, work per query, work per loop iteration. Check lengths **before** allocating.
19. No unbounded `Vec`/`HashMap`/`String` growth from external input. No loading the dataset, key index or rule set into RAM beyond the stated caps.
20. Targets: `dnxpro` ≤ 32 MiB RSS (proposal), `dnxapi` ≤ 6 MiB RSS. Avoid per-query heap allocation on the hot path.

### Security

21. Default ACL is private ranges only; never create an open resolver by default.
22. Treat every packet, frame, HTTP request, zone-file byte and config value as hostile. Parsers are bounded, fuzzed and never panic on input.
23. Upstream queries use random txid and source port; reject replies that do not match `(txid, port, server, question)`.
24. No secrets in logs, config examples or test fixtures.

### JSON

25. JSON exists only in `src/api/json.rs` behind feature `api-json`. It never reaches storage, config or the control protocol. Internal data is binary Buffa protobuf; config is TOML.

## Rust skills and lints (BeautifulRust)

Rust code here follows the **BeautifulRust** agent skills (<https://github.com/morganlinton/BeautifulRust>, MIT), which distill the Google Rust Style Guide, the Rust API Guidelines, Effective Rust, Rust Design Patterns and Microsoft's Pragmatic Rust Guidelines.

Install once per agent (or copy `skills/*` from a local checkout into the agent's skills directory):

```sh
npx skills add morganlinton/BeautifulRust
# Claude Code plugin alternative:
claude plugin install beautiful-rust --marketplace morganlinton/BeautifulRust
```

| Task | Skill | Output |
|---|---|---|
| Write or change Rust | `rust-best-practices` | Code, plus a pass through the skill's final checklist |
| Review a file, diff or PR | `rust-review` | Report: **Must fix / Should fix / Consider / What's already good**; every finding cites `file:line`, the rule (API Guidelines code, Effective Rust item, Microsoft code, clippy lint) and a minimal code fix; state the library-or-application assumption first |
| Port dnsmasq/C/Python behavior | `rust-port` | Port the original tests first, then the code |

- **Lints:** `Cargo.toml` carries the `[lints]` block from the skill's `lints/lints.toml`; `clippy.toml` sets `max-fn-params-bools = 0`, `allow-unwrap-in-tests`, `allow-print-in-tests`. The package sets `rust-version = "1.81"` or later (required for `#[expect]`-based lints). CI runs clippy with `-D warnings`. Never put `#![deny(warnings)]` in source.
- Fix a lint rather than silence it. Silence only with `#[expect(clippy::name, reason = "...")]` on the narrowest item. `#[allow]` is permitted only in generated code (`src/proto`).
- Extra project lints in `[lints.clippy]`: `indexing_slicing = "warn"` outside tests (use `get()`/checked slicing on input-derived indexes); `arithmetic_side_effects = "warn"` in `core/codec.rs`, `storage/key/`, `storage/zone/` and `io/` (use `checked_*`/`saturating_*`).

**Where this project overrides the skill** (the hard rules above win on conflict):

| Skill default | dnxpro rule | Why |
|---|---|---|
| Small single-purpose crates in `crates/` | One package with `src/{io,storage,core,tool,api}` layers; boundaries enforced by features and the CI dependency-direction check | Project owner's layout decision |
| Application errors with `anyhow` | Typed error enums everywhere; `thiserror` allowed outside `src/io` (compile-time only); `src/io` hand-writes `Display`/`Error`; no `anyhow` | Size; stable control-protocol status mapping |
| `tracing`/`log` for events | Project log macros (`macro_rules!`) writing to a bounded RAM ring; no `println!`/`dbg!`; `print_stdout` only in `src/tool/render.rs` via `#[expect(.., reason)]` | NAND wear, memory bound, no log files |
| `async fn`, `Send` futures, `spawn_blocking` | Not applicable: no async runtime, no `async fn`; state machines over the custom io_uring reactor. Rings are deliberately `!Send` | io_uring-only, per-core design |
| `#[global_allocator]` such as `mimalloc` | Not allowed | Binary size and RSS budget |
| `[lib]` lints (`exhaustive_enums`, `print_*`) | Keep `missing_docs`, `unreachable_pub`, `missing_errors_doc`, `missing_panics_doc`; `exhaustive_enums` off | The lib is internal |
| `as_conversions`, `cast_*` warnings | Keep on; use `try_from`/`from`. Allow only with `#[expect(.., reason)]` in `core/codec.rs`, `storage/zone/format.rs` and `io/` for proven-width wire/ABI casts | DNS wire, zone format and kernel ABI code |
| Prefer concrete → generics → `dyn` | Generic over `Reactor`/`StorageApi` in `core`; `dyn` only for `FileOps`, wrapped in an owning struct | Testability without bloating ARM32 code |

## Rust style (what reviewers flag most)

Read `rust-best-practices` for the full rules.

- **Rust-shaped code.** `Result` for errors, ownership and `Drop` for resources, enums for state machines, `Option` for absence. No sentinels (`-1`, `""`), no `Manager`/`Service`/`Factory`/`Helper`/`Util` names. Make invalid states unrepresentable: newtypes for names, TTLs, generations, IDs, slots (`#[repr(transparent)]` where layout matters); fallible constructors (`parse`, `try_new`, `TryFrom`) validate once at the boundary and never offer an infallible `From` from the raw type. Data-carrying enums instead of "field X is meaningful only when Y".
- **Ownership.** Prefer unique ownership. Never `clone()` just to quiet the borrow checker: use `mem::take`/`mem::replace`/`Option::take`, extend a temporary with a named `let`, restructure borrows, or split the struct. Accept `&str`, `&[T]`, `&Path`, `Option<&T>`, `impl AsRef<..>` (parameters only); never `&String`, `&Vec<T>`, `&Box<T>`, `&Option<T>`. Take ownership by value only when storing or consuming. No `Rc`/`Arc`/`RefCell`/`Box` in public signatures. Freeze after setup (`let data = data;`). Lifetimes on types get descriptive names (`'src`, `'slot`).
- **API shape.** No `bool` parameters (two-variant enum or two methods). No `get_` prefix on getters. `as_` (free), `to_` (costly), `into_` (consumes). Constructors: `new`, `try_new`, `with_*`, `from_*`; builders only beyond two optional parameters; four or more loose arguments become a semantic struct. Named fields over tuples except single-field newtypes. Private by default, `pub(crate)` before `pub`. If you write `len()`, write `is_empty()`. Add `#[must_use]` to pure functions and to types whose discard is a bug.
- **Traits.** Derive `Debug` on every type (hand-write to redact secrets), plus `Clone`/`PartialEq`/`Eq`/`Hash`/`Default` where valid; `Display` for errors; `From`/`TryFrom`, never `Into`; if `Ord` is hand-written, so are `PartialEq`/`PartialOrd`/`Hash`; no trait bounds on struct definitions. Define a trait only for generic programming, never to organize code. Functions with a clear receiver are methods.
- **Errors and panics.** `Option` for normal absence, `Result` when the caller may act, `panic` only for violated invariants. One error enum per module or situation (`IoError`, `StorageError`, `CodecError`, `ZoneError`, `ConfigError`); never one crate-wide enum, never `String`/`Box<dyn Error>`/`()`. Errors implement `Error + Display + Send + Sync + 'static`, lowercase message with no trailing punctuation, `source()` for wrapped causes, verb-object-error names (`ParseNameError`), context (operation, key class, errno), never secrets. No `unwrap()` outside tests; `expect("invariant")` only for proven invariants, always with a reason. Every `assert!`/`panic!`/`expect` message carries the relevant values. Pattern-match instead of check-then-unwrap. Lock poisoning is fatal (`expect("lock poisoned")`). Destructors never fail, panic or block.
- **Determinism.** Never let `HashMap` iteration order reach control-protocol, REST or CLI output or tests; use `BTreeMap` or sort.
- **Idioms.** Short iterator pipelines over hand loops (explicit `for` when the body is big; `for x in it`, not `for_each`); `format!` with inline args, not `+`; explicit types on `.into()`/`.parse()`/`.collect()`; named drop guards (`let _guard`, never `let _ =`); magic numbers become documented `const`s with their source; imports: one `use` per module path, no globs (except `use super::*` in tests), free functions qualified by module (`mem::take`).
- **Modules.** A leaf module is named after its primary item; non-leaf modules hold only `mod` declarations and individual `pub use` re-exports. No preludes, no leaked third-party types, each public item at exactly one path. Group by use case, not by kind (`traits.rs`, `errors.rs`).
- **Unsafe.** `#![forbid(unsafe_code)]` everywhere except `src/io/{sys,ring,buf}.rs`; enable `unsafe_op_in_unsafe_fn`. Each `unsafe` block: one operation, a `// SAFETY:` comment naming the invariant, smallest scope, hidden behind a safe API; each `unsafe fn` has `# Safety` docs and is `unsafe` only if misuse is UB. A safe function that can cause UB is unsound and never acceptable. No `transmute` to dodge lifetimes, no `unsafe impl Send` to silence the compiler. New `unsafe` is logged in `docs/io-uring.md` and covered by Miri where it can run.
- **Docs.** `///` on every public item, `//!` on public modules; one-line summary (about 15 words), then `# Examples`, `# Errors`, `# Panics`, `# Safety` as applicable, units stated (bytes, ms, seconds). Examples use `?`, never `unwrap()`. Comments explain *why* (RFC section, invariant, workaround link). No design essays, no rule-compliance tables, no commented-out code, no `TODO` without an issue reference.
- **Dependencies.** Each crate costs build time, binary size and supply-chain risk on a 256 MiB NAND device. Justify it (size, license, ARM32 support); version ranges, never `*`; commit `Cargo.lock`. Prefer 50 lines of local code to a dependency tree.
- **Performance, in order.** Design first, measure, then optimize: `Vec::with_capacity`, caller-owned buffers in hot paths, `Box<[T]>`/`Box<str>` for long-lived immutable data, batch instead of per-item work, `std::hint::black_box` in benchmarks. Never at the cost of the bounded-memory rules.

### Refactoring existing code

- Fix every smell the request is about (borrow-checker clones, `&String`/`&Vec<T>` parameters, `unwrap` on fallible paths, `bool` parameters, `get_` getters, `+` concatenation), not just the cheap ones.
- Keep behavior identical unless changing it is the point; turning a panic into an `Err` is the change callers want. If a signature must change, show before and after and why.
- Preserve quirks you do not understand and flag them. When a module has no tests, pin current behavior with a few before touching it.

## Before you hand back code

```sh
cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo doc --no-deps
```

Then walk the skill's final checklist: no stray `unwrap()`, messages on every assert/expect/panic, no borrow-checker-only clones, no `bool` parameters, derives and `Error` impls in place, `// SAFETY:` on every unsafe block, docs with `# Errors`/`# Panics` where relevant. Application code stays simple; no speculative generality.

## Testing

- Unit tests in `#[cfg(test)] mod tests` next to the code (private internals); integration tests in `tests/` for anything reachable through the public API (prefer that location when either works). Assertions carry context (`assert_eq!(got, want, "input {input:?}")`). Test observable behavior and properties, not mirrored branches. Write the failing test before the fix.
- Anything doing I/O, time, randomness or network is mockable: `io::mock` (virtual time, scripted completions) and `storage::MemStorage`, both behind feature `test-util`, with a parity test proving `MemStorage` matches the real engine.
- Property tests for codec round-trips, key ordering, zone-file round-trips and rewrite output validity. Differential tests against `hickory-proto` (dev-dependency **only**). `cargo-fuzz` targets in `fuzz/` for the DNS codec, zone-file reader, rewrite engine, control frames, HTTP parser and JSON codec. Miri over `unsafe`.
- Every bug fix adds a regression test. Every new rule action, control request or REST endpoint adds a contract test. A test must exist proving **no upstream-derived entry** ever reaches the cache, arena or data directory.
- Fault-injection tests are mandatory for io (short reads/writes, resets, delayed CQEs), zone reads (short read, bit flip, slot exhaustion) and storage (crash at each flush boundary, mid-import, mid-publish).
- Performance- and memory-relevant changes include a measurement (qps, p99, arena hit rate, peak RSS, bytes written) from the target board, or an explicit note that it was not measured.

## Protocols and schema

- `.proto` files live in `proto/dnxpro/{storage,rules,control}/v1/`. Never reuse a removed field number; add fields compatibly; control protocol changes follow `docs/control-protocol.md`.
- Keys are binary: `namespace | view | class | reversed labels | 0x00 | rtype`. Any key-format or zone-file-format change needs a version transition and migration test.
- REST contract is `docs/openapi.yaml`; handlers must match it (`tests/api_contract.rs`). Errors are RFC 9457 problem+json mapped from control status codes.

## Commits, branches, PRs

- Conventional Commits 1.0.0: `<type>[scope][!]: <description>`; types `feat fix docs style refactor perf test build ci chore revert`; scopes `io core tool api storage proto build docs`. Subject is imperative, lowercase, no final period. Mark breaking changes with `!` and/or `BREAKING CHANGE:`.
- One logical change per commit; unrelated changes go in separate commits.
- AI-assisted commits end with a blank line and a trailer: `Assisted-by: <vendor> <model name> <version> <variant>` (omit unknown parts; never invent them).
- A PR states: what changed, which plan section it implements, how it was tested, measured memory/latency impact, and any new dependency or `unsafe`.

## Safety around hardware and flash

- Never run partition, MTD, UBI or flash commands against a device from automation. The plan's §14.3 migration procedure is human-executed, with backups and a verified recovery path.
- Do not write logs, caches, counters or temp files to UBIFS paths. Runtime files go under `/run` or `/tmp` (tmpfs).
- Do not copy partition strings or offsets from documentation into code or scripts.

## How to work in this repo

1. Find the plan section for your task (phases in plan §20) and its exit criteria.
2. Respect module boundaries first; if a change seems to need a cross-layer import, the design is wrong; ask.
3. Make the smallest change that satisfies the criteria; keep diffs reviewable.
4. Run fmt, clippy, tests and the dependency-direction check before proposing the change.
5. If a requirement is ambiguous or conflicts with a hard rule above, stop and ask instead of guessing.
