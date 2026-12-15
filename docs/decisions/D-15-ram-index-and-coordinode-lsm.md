# D-15 / D-20 — RAM admin index over the Coordinode LSM (v1)

Context: the dataset is ~1,000 records (design envelope 10,000), held
entirely in RAM for serving. Plan decision D-20 originally allowed
comparing the Coordinode LSM against one immutable snapshot file; an
interim snapshot-file store was shipped first and **superseded in plan
rev. 5 at operator direction**: the Coordinode LSM is critical.

Decision (D-15): v1 serves from the whole-dataset RAM index; zone files
and the pinned arena are the scale-up path beyond 10,000 records / 2 MiB.
Decision (D-20): the durable store is the Coordinode LSM tree
(`coordinode-lsm-tree` pinned git revision `708fe5fd62a5b5d36011ef031185c6f7860fc39d`,
`IoUringRawFs` backend) — one atomic `WriteBatch` per commit (changed
keys plus the metadata generation bump), synced memtable flush and
manifest persist before acknowledgment, engine manifest recovery at
startup. The immutable snapshot file survives only as the backup
export/import format. Do not remove or replace the engine without a new
decision record superseding this one.
