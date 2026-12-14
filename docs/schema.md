# Schema: keys, wire formats and on-disk layout

## Protobuf wire formats (`src/proto`)

The three schemas under `proto/dnxpro/{storage,rules,control}/v1` are
compiled by **Buffa** (`buffa` 0.9.2 runtime, `buffa-build` 0.9.2 in
`build.rs`, requires `protoc`) into generated Rust modules that emit and
parse **standard protobuf wire format**; any conformant protobuf runtime
interoperates. `src/proto` re-exports the generated types and adds thin
`encode`/`decode` adapters (`StorageMessage`, `ControlMessage`); no
hand-rolled wire codec remains. Generated modules:

| Module | Messages |
|---|---|
| `proto/storage.rs` | `RrsetValue`, `ZoneMetadata`, `DomainSetState`, `ZoneFileState`, `DatabaseMetadata` |
| `proto/rules.rs` | `Match`, `CidrMap`, `Action`, `Rule` (reserved; round-trips, unused in v1) |
| `proto/control.rs` | `Request`, `Response` envelopes and per-request bodies |

Schema rules (plan §9.3): never reuse a removed field number; additions
are compatible; validate message length, RDATA count, owner-name length
and RRset size before accepting writes; decoding fails closed on
oversized payloads and unknown enum values where the plan requires it
(`tests/schema_compat.rs`).

## Binary key format (`src/storage/key`)

```text
namespace | view_id:u32 BE | class:u16 BE | reversed owner labels
          | 0x00 terminator | rtype:u16 BE
```

Owner names are canonicalized to lower-case A-labels, labels written in
reverse order, each as one length byte + bytes. Byte-order lexicographic
comparison then makes `example.com` a *prefix* of `www.example.com` keys
and **not** of `notexample.com` (`tests/key_ordering.rs`).

| Namespace | Content | Status |
|---:|---|---|
| `0x01` | admin RRsets | v1 |
| `0x02` | zone metadata | v1 |
| `0x03`, `0x04`, `0x07` | retired/reserved | never reused |
| `0x05` | database metadata | v1 |
| `0x06` | rewrite rules | reserved, unused in v1 (D-21) |
| `0x08` | domain sets | reserved, unused in v1 |

## On-disk store format (engine-owned, `storage/engine.rs`)

The durable store is the pinned `coordinode-lsm-tree` LSM tree opened
over the engine's `IoUringRawFs` backend (raw-syscall io_uring):

```text
<data>/LOCK            engine directory lock (advisory, exclusive)
<data>/v3              format/metadata marker
<data>/edits-N         engine manifest edit log (the only bookkeeping)
<data>/tables/<level>  immutable LSM tables (engine block checksums)
```

There is no WAL, no `CURRENT`, no application manifest: recovery is the
engine's own (`Engine::open` → manifest replay; acknowledged commits are
durable because every commit ends in `flush_active_memtable` under
`FlushDurability::Synced`, plan §9.6). Namespaces 0x06/0x08 and zone-file
state (`ZoneFileState`, `DomainSetState`) are carried in `DatabaseMetadata`
so the later rules engine and zone-file read path slot in without a format
change.

## Admin record values

`RrsetValue { schema_version, ttl_seconds, canonical_rdata[], flags }` —
stored local data never expires by TTL; the admin-configured TTL is served
to clients as-is (`docs/durability.md` commit path for generation
semantics).

## Frame format (control socket)

`u32` BE length + protobuf message; request cap 64 KiB, response cap
256 KiB (`docs/control-protocol.md`).
