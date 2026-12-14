# D-26 — Runtime snapshots on the query path; targeted store commits

Context: review findings against the v1 implementation.

1. `Pipeline::resolve_message` held the runtime read lock for the whole
   query, including upstream network I/O in the forwarder. A reload
   needing the write lock therefore waited behind in-flight forwarding;
   under sustained traffic this delays configuration changes.
2. Each store commit cloned the entire in-memory dataset, applied one
   mutation, recounted size/records, and diffed old vs new to build the
   batch — O(dataset) copying and CPU for a single-record admin update,
   even though the durable write was incremental.

Decision:

- **Snapshot-then-release (query path):** a query clones `Arc<LocalIndex>`,
  `Arc<Forwarder>` and the `Policy` under a short read lock, releases the
  lock, and resolves against that snapshot. Reloads build outside the lock
  and swap under the write lock; no lock is held across network or disk
  I/O. In-flight queries see one consistent generation.
- **Targeted commits (admin path):** mutations are planned from the single
  requested change (`Mutation` in `src/storage/store.rs`): validation
  against the current dataset, a `WriteBatch` containing only affected
  keys plus the metadata bump, and record/byte caps maintained by
  single-entry deltas against a cached estimate. After the durable
  flush+persist, the same targeted update is applied to the in-memory
  `Dataset` via `Arc::make_mut` copy-on-write. Import keeps the
  whole-dataset diff as the bulk path.

Consequences: the generic closure-based `Store::commit` API is removed
(internal crate; `put_record`/`delete_record`/`add_zone`/`delete_zone`/
`import` signatures are unchanged). Regression coverage:
`targeted_updates_track_estimated_bytes_and_caps` pins the incremental
accounting and cap rejection; pipeline reload/forwarding suites cover the
snapshot semantics.
