# dnxpro architecture

One Cargo package, one library crate, three binaries (plan §5, §6):

| Binary | Entry | Role |
|---|---|---|
| `dnxpro` | `src/bin/dnxpro.rs` → `core::run()` | DNS server; the only process that opens the store |
| `dnxtool` | `src/bin/dnxtool.rs` → `tool::run()` | CLI admin client of the unix control socket |
| `dnxapi` | `src/bin/dnxapi.rs` → `api::run()` | HTTP REST server; client of the control socket |

## Layering

```text
src/io      io_uring ring/reactor, sockets, timers, file ops, unix ctl socket
src/storage store: engine, keys, repos, commit path, FileOps, MemStorage
src/core    DNS service: codec, listeners, forwarder, admin cache, config, ctl handlers
src/tool    dnxtool CLI
src/api    dnxapi HTTP REST core
src/proto   protobuf wire codecs (no logic)
```

Dependency direction is fixed and enforced by feature gating (AGENTS.md):

```text
io      -> proto
storage -> io, proto           (only module allowed to own the engine)
core    -> storage, io, proto
tool    -> io (ctl client), proto
api     -> io (ring, TCP, ctl), proto
```

`dnxtool` and `dnxapi` never link `storage` or `core`; `cargo tree` per binary
confirms the engine is absent from them.

## Query lifecycle (`src/core`)

1. UDP `RECVMSG` completes on a listener; the packet header is parsed
   (`core::codec`) and validated. Malformed input is dropped or answered
   FORMERR per policy.
2. Admission: ACL (default: private ranges only), per-client token bucket,
   global in-flight cap. Over limit → REFUSED/drop plus a counter.
3. Normalize: lower-case the name for matching, preserve original case in
   the reply echo.
4. PRE hook: no-op in v1 (rules engine is deferred, plan D-21).
5. Admin lookup: longest-suffix zone match, then exact
   `(name, type, class)` in the RAM admin index (`core::cache`). A hit is
   answered authoritatively. A miss is forwarded, unless the zone is
   flagged `authoritative` (D-22), in which case NXDOMAIN/NODATA is answered
   locally.
6. Forward: fresh query to the selected upstream (`core::resolver`), timers
   via ring `TIMEOUT`/`LINK_TIMEOUT`. The reply is validated
   (txid/port/server/question) and returned; it is **not stored anywhere**.
7. POST hook: no-op in v1.
8. `SENDMSG` the response, bump counters, free the slab slot.

Nothing from an upstream resolver ever reaches the admin index, the arena
or the data directory; `tests/memory_bounds.rs` proves it by forwarding N
queries and asserting zero upstream-derived entries.

## Storage (`src/storage`)

The durable store (v1, `storage/engine.rs`) is the pinned
`coordinode-lsm-tree` LSM engine opened over the engine's `IoUringRawFs`
backend (raw-syscall io_uring; feature `io-uring-raw`):

```text
<data>/LOCK            advisory directory lock (single-writer)
<data>/v3              engine format marker
<data>/edits-N         engine manifest edit log (the only bookkeeping)
<data>/tables/<level>  immutable, block-checksummed LSM tables
```

A commit applies the batch as one atomic engine `WriteBatch` together with
the bumped `DatabaseMetadata`, publishes the batch seqno (atomic batch
visibility contract), then synchronously flushes the memtable to an SST
(`FlushDurability::Synced`: the flush syncs its tables and their
directories before returning). See `docs/durability.md`.

## Control plane

`dnxpro` listens on `/run/dnxpro/dnxpro.sock` (tmpfs, never UBIFS). Frames
are `u32` BE length + protobuf (`docs/control-protocol.md`). `dnxtool` and
`dnxapi` are stateless clients; the API is a separate process so the DNS
daemon never parses HTTP.

## What is deliberately absent in v1

- No caching of upstream answers (positive, negative, stale or prefetched).
- Rules engine: PRE/POST hooks are no-ops; `rules.proto` and namespaces
  0x06/0x08 are reserved (plan D-21).
- Iterative recursion (D-19). DNSSEC validation (D-6 pass-through only).
- TLS at `dnxapi` (D-10): loopback/LAN + reverse proxy documented instead.
