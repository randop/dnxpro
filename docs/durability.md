# Durability

Governing rule: **a mutation is acknowledged only after its durable flush
returns.** There is no write-ahead log and no replay; durability is bought
at commit time on the Coordinode LSM (plan section 9.6).

## Commit path

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:8209dcd56fd10d4e09ea54cf67593622a175fec08c1cf7173f07ef5976a6a32b -->

1. Validate the change (canonical name, record/zone shape, dataset caps,
   optional `expected_generation`).
2. Plan the commit from the requested mutation alone (`Mutation` in
   `src/storage/store.rs`): existence/precondition checks run against
   the current dataset, record-count and estimated-byte caps are adjusted
   by the single affected entry's delta (the cached estimate is never
   recounted per commit), and the `WriteBatch` contains only the
   affected RRset/zone keys. No whole-dataset clone is made (decision D-26). Import is
   the one bulk path: it diffs the imported dataset against the current
   one and applies that diff as a single batch. Before writing, the daemon
   builds the serving index from a view of the proposed dataset. If the index
   cannot be built, the worker rejects the change without applying the batch.

3. Apply the batch plus the `DatabaseMetadata` generation bump as **one
   atomic `WriteBatch` at a single engine seqno** (all-or-nothing
   visibility: the seqno is published only after the flush below
   succeeds).
4. `flush_active_memtable(0)` — under the default synced flush durability
   the memtable is written to SSTs and synced before this returns — then
   `persist_flushes()` writes the manifest naming the new tables.
5. Publish the seqno, apply the same targeted update to the in-memory
   dataset copy-on-write (`Arc::make_mut`: in place when uniquely owned,
   shared-map clone only while a reader still holds the previous Arc),
   publish the prepared index and dataset, update the on-disk byte
   accounting, and acknowledge the caller.

If applying or persisting a batch fails, the worker rejects further changes,
flushes and compaction until recovery. Reload retries persistence and scans
through the pending sequence number. It publishes the recovered dataset and
byte estimate only after confirming the pending generation. An installed
flush can survive a failed acknowledgment; check the generation before retrying.

<!-- /coderabbit-ai-generated:v1 -->

All steps above execute on the dedicated storage worker thread
(`src/storage/worker.rs`), which owns the engine for its whole lifetime.
Callers queue jobs on a bounded channel (depth 32; a full queue fails
fast with `RESOURCE_EXHAUSTED`) and wait for a reply on their own thread —
the network reactor and query workers never wait on storage. Startup is
gated the same way: the worker opens the tree, publishes the loaded
dataset, and reports completion back; daemon startup arms the reactors
only after that report arrives.

Crash outcomes (engine invariants, verified against the pinned engine):

| Crash point | Result |
|---|---|
| Before/during the batch apply or flush | The flush is left out by recovery; no acknowledged write is lost (none was acknowledged yet) and no partial batch is visible. |
| After flush+persist, before acknowledgment | The batch is durable and will be recovered; the caller simply did not learn of success (idempotent put/delete semantics make retry safe). |
| After acknowledgment | The generation is durable in the manifest and SSTs. |

## Recovery

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:862459cea10ba52ab2d29fcf3c98e53fa00190b68e2bde805e1e48e403757523 -->

Startup opens the tree with its directory lock: the engine recovers from
its own manifest (installing every complete synced flush, leaving out any
flush a power loss cut short), sequence numbers resume past the highest
persisted seqno, and the complete dataset is scanned from the
`0x01`/`0x02`/`0x05` key ranges into RAM. If committed state is corrupt,
startup fails. There is no automatic destructive repair.

1. Stop `dnxpro` and move the damaged directory aside intact.
2. Point `storage.path` at an empty writable directory and start `dnxpro`.
3. Wait for the control socket. Import requires a running daemon: run
   `dnxtool storage import <backup.snap>`, then `dnxtool storage verify`.

The kernel releases the directory lock when the process dies. Within
one process, call `Store::shutdown` to join the worker and release the
directory before reopening. Drop disconnects the queue without waiting.

<!-- /coderabbit-ai-generated:v1 -->

## Wear discipline

- Management writes are infrequent (record/zone edits); the DNS query path
  writes nothing to flash. No query logs, counters or caches on NAND.
- `storage.commit.max_commits_per_minute` (default 12) rate-limits commits
  with `RESOURCE_EXHAUSTED` instead of queueing unbounded writes.
- The daemon sets an 8 MiB minimum-free-space floor for commits.
- The engine writes SSTs plus manifest edits per commit and merges them
  with its single compaction worker; write amplification is measurable
  via the engine ledger (Phase 11 on the board).

## Idempotency and concurrency

Mutations are idempotent puts/deletes of keys. Callers may pass
`expected_generation` for optimistic concurrency; a mismatch returns
`FAILED_PRECONDITION` (REST: 412) and changes nothing. List responses
carry opaque byte cursors (the next encoded key) with bounded page sizes.

## Verification

- `tests/store.rs`: commit survives reopen; stale-generation writers are
  rejected; export/import round-trips; the data directory contains engine
  files and no snapshot generation files.
- `storage::store::tests::targeted_updates_track_estimated_bytes_and_caps`:
  incremental byte accounting across put/replace/delete, exact-cap fit,
  over-cap replacement rejected with the old value and generation intact.
- `tests/control_protocol.rs`: generation conflict reported end-to-end
  over the unix socket.
- Fault injection at every flush boundary (power-cut rig) remains a Phase 6
  board deliverable; the host tests above cover reopen/visibility
  boundaries that can be exercised without hardware.
