# Storage format

The durable store is a **Coordinode LSM tree** (`coordinode-lsm-tree`,
pinned git revision `708fe5fd62a5b5d36011ef031185c6f7860fc39d`, critical
dependency — see plan D-20) on the `IoUringRawFs` backend. It holds
**only** admin DNS data: RRsets (namespace `0x01`), zone metadata
(`0x02`) and database metadata/generation (`0x05`). Namespaces `0x06`
(rules) and `0x08` (domain sets) are reserved and unused in v1;
`0x03`/`0x04`/`0x07` are retired. No WAL, transaction log, query/access
logs, counters, caches, tokens or config copies are ever written (plan
section 9.1 content policy). Engine sequence numbers are internal to the
LSM and are not application-visible state beyond ordering its writes.

## Key encoding (plan section 9.4)

```text
namespace:u8 | view:u32 BE | class:u16 BE |
reversed labels (len:u8, bytes) ... | 0x00 | rtype:u16 BE
```

Owner names are canonical lower-case ASCII without a trailing dot (root is
"."), labels reversed, each prefixed with its length. Keys sort
lexicographically so a name sorts immediately before its descendants. A
subtree prefix is the same encoding **without** the `0x00` terminator and
rtype; it matches the apex and every descendant, but not a sibling such as
`notexample.lan` for the prefix of `example.lan` (proven in
`tests/store.rs::key_encoding_orders_apex_before_descendants_and_separates_siblings`).

## Values in the tree

| Key | Buffa value |
|---|---|
| RRset (`0x01`) | `dnxpro.storage.v1.RrsetValue` (schema version, TTL, canonical RDATA, flags) |
| Zone (`0x02`) | `dnxpro.storage.v1.ZoneMetadata` (schema version, class, serial, flags with authoritative bit 0, canonical apex wire name) |
| Database metadata (`0x05`, root name, type 0) | `dnxpro.storage.v1.DatabaseMetadata` (schema version, generation, rules generation) |

Engine configuration follows the plan section 9.5 memory policy: 1 MiB
block cache, 16-entry descriptor cache, one compaction worker, synced
flush durability. The whole dataset is additionally loaded into the RAM
admin index at open; steady-state queries never read the tree.

## Commits

Each mutation is planned from the requested change alone: existence and
precondition checks run against the current dataset, the record/byte
caps are adjusted by the affected entry's delta (never a whole-dataset
clone or recount), and only the affected keys plus the metadata
generation bump enter the batch. The batch is applied as **one atomic
`WriteBatch` at a single engine seqno**, the memtable is flushed
(`flush_active_memtable`) and the flush persisted (`persist_flushes`),
and only then is the same targeted update applied to the in-memory
dataset copy-on-write and the commit acknowledged. All of this executes
on the dedicated storage worker thread, which owns the engine and
publishes each new dataset snapshot before replying to the caller.
Import is the one bulk path (it diffs the imported dataset and applies
that diff). See `docs/durability.md`.

Limits enforced at commit: dataset byte cap and record-count cap
(`admin_index`), optional commit rate limit
(`storage.commit.max_commits_per_minute`, 0 disables in tests), and a
minimum-free-space floor in the daemon. The application generation
doubles as the optimistic-concurrency token (`expected_generation`) and
the REST ETag source (`"gen-N"`); it is distinct from engine seqnos.

## Export / import (backup format)

`dnxtool storage export <path>` writes the dataset as one immutable
backup snapshot file (`DNXSNAP1` header + CRC-32C + Buffa `Snapshot`
message, `src/storage/snapshot.rs`). Import decodes such a file and
applies it as a normal LSM commit under a new generation (diffed against
the current dataset). The snapshot file is a backup/restore format only;
it is not the live store.

## Scale-up path (not built in v1)

Beyond ~10,000 records or a 2 MiB RAM index (decision D-15), the plan's
immutable extent-mapped zone files (`zones/*.dnxz`, `READ_FIXED` into a
pinned arena, section 9.7) become the read path for base zone data, with
namespace `0x01` edits as the overlay. That format is not implemented in
v1; the LSM plus whole-dataset RAM index is the deliberate v1 design for
the ~1,000-record envelope.
