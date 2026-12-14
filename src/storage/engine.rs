//! The durable store over `coordinode-lsm-tree` (plan sections 4.1, 9.2 and
//! 9.5, file `storage/engine.rs`).
//!
//! One LSM tree with namespace-prefixed keys (§9.5) opened over the
//! engine's [`IoUringRawFs`] backend (`io-uring-raw` feature: raw Linux
//! syscalls, one shared ring for the hot read/write/fsync path, plain
//! blocking syscalls for directory operations). The engine boundary the rest
//! of `src/storage` sees stays: [`Engine::open`]/[`Engine::get`]/
//! [`Engine::snapshot`]/[`Engine::commit`] plus [`Batch`].
//!
//! Commit protocol (flush-on-commit, plan section 9.6): apply the batch to
//! the memtable as one engine `WriteBatch` under a fresh sequence number,
//! publish the batch seqno to readers (atomic batch visibility contract of
//! `AbstractTree::apply_batch`), then synchronously flush the memtable to
//! an SST (`flush_active_memtable`, default `FlushDurability::Synced`: the
//! flush syncs its tables and their directories before it returns). No WAL,
//! no transaction log: the engine manifest is the only bookkeeping and
//! recovery is engine-driven (§9.6 "startup recovery").
//!
//! The `DatabaseMetadata` record (namespace 0x05) carries the commit
//! generation; every commit writes it inside the same batch, so the
//! generation and the data it covers are one atomic unit.
//!
//! `#![forbid(unsafe_code)]` in this module (plan §9.2); only this module
//! depends on `coordinode-lsm-tree`.

#![forbid(unsafe_code)]

use crate::proto::storage::{
    DatabaseMetadata, RrsetValue, StorageMessage, ZoneMetadata, SCHEMA_VERSION,
};
use crate::storage::fs::{EngineIoError, FileOps};
use crate::storage::key::{self, KeyError};
use lsm_tree::fs::IoUringRawFs;
use lsm_tree::Guard as _;
use lsm_tree::{AbstractTree, Config, SequenceNumberCounter, Tree, WriteBatch};
use std::convert::TryInto;
use std::path::{Path, PathBuf};

/// SQ depth for the engine's io_uring ring (plan section 3.4: storage ring).
const RING_ENTRIES: u32 = 32;

/// Storage-layer failures.
#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    /// Backend I/O failure.
    #[error("storage io: {0}")]
    Io(#[from] EngineIoError),
    /// Engine failure.
    #[error("lsm engine: {0}")]
    Engine(String),
    /// Structural corruption detected by the engine.
    #[error("corrupt: {0}")]
    Corrupt(String),
    /// A bound was exceeded.
    #[error("{what} size {size} over cap {cap}")]
    TooLarge {
        /// What was over the bound.
        what: &'static str,
        /// Observed size.
        size: usize,
        /// The bound.
        cap: usize,
    },
    /// Key codec failure.
    #[error("key: {0}")]
    Key(#[from] KeyError),
    /// A value failed to encode/decode.
    #[error("codec: {0}")]
    Codec(#[from] crate::proto::DecodeError),
    /// The store directory is unusable at startup.
    #[error("store unusable: {0}")]
    Unusable(String),
}

impl From<crate::io::IoError> for StorageError {
    fn from(e: crate::io::IoError) -> Self {
        StorageError::Io(EngineIoError::Io(e))
    }
}

impl StorageError {
    /// Wraps an io error (worker spawn path).
    #[must_use]
    pub fn from_io(e: crate::io::IoError) -> Self {
        StorageError::Io(EngineIoError::Io(e))
    }
}

/// The whole-dataset snapshot returned to the core.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    /// Commit generation of the snapshot.
    pub generation: u64,
    /// Zone metadata rows.
    pub zones: Vec<ZoneMetadata>,
    /// Admin RRsets: (name, rtype, class, value).
    pub rrsets: Vec<(String, u16, u16, RrsetValue)>,
}

/// The durable store over the pinned LSM engine. Single-owner; lives on the
/// storage worker thread (or directly in host tests).
///
/// `Engine` is `Send` but the underlying ring is single-use at a time: all
/// calls happen on the owning thread (T1) only.
pub struct Engine {
    dir: PathBuf,
    /// The LSM tree over `IoUringRawFs` (engine data files).
    tree: Tree,
    /// Write sequence-number source.
    seqno: SequenceNumberCounter,
    /// Read-visibility watermark (published after batch application).
    visible: SequenceNumberCounter,
    /// Ring-backed file ops for export/import files and sysfs reads
    /// (plan section 9.2); engine data files never go through this.
    io: Box<dyn FileOps>,
    /// Live-record cap for the whole dataset (plan section 3.4).
    record_cap: usize,
    /// Cached `DatabaseMetadata` (namespace 0x05).
    metadata: DatabaseMetadata,
    /// Bytes flushed since open (RAM ledger only, plan 9.1).
    pub bytes_flushed: u64,
    /// Commits since open.
    pub commits: u64,
}

impl core::fmt::Debug for Engine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Engine")
            .field("dir", &self.dir)
            .field("generation", &self.generation())
            .field("records", &self.records())
            .finish_non_exhaustive()
    }
}

impl Engine {
    /// Opens (or creates) the LSM tree at `dir` over `IoUringRawFs`,
    /// recovering from the engine manifest, and validates
    /// `DatabaseMetadata`.
    ///
    /// # Errors
    /// Returns a storage error when the ring or the tree cannot be opened,
    /// or the on-disk metadata is unreadable.
    pub fn open(dir: &Path, io: Box<dyn FileOps>, record_cap: usize) -> Result<Self, StorageError> {
        // The engine's Fs backend creates missing directories with plain
        // blocking syscalls (documented behavior of IoUringRawFs).
        let fs = IoUringRawFs::new(RING_ENTRIES)
            .map_err(|e| StorageError::Unusable(format!("IoUringRawFs setup: {e}")))?;
        let seqno = SequenceNumberCounter::default();
        let visible = SequenceNumberCounter::default();
        let tree = Config::new(dir, seqno.clone(), visible.clone())
            .with_fs(fs)
            .open()
            .map_err(|e| StorageError::Unusable(format!("tree open: {e}")))?
            .try_into()
            .map_err(|e: &'static str| {
                StorageError::Unusable(format!("expected a standard tree: {e}"))
            })?;
        let mut engine = Engine {
            dir: dir.to_path_buf(),
            tree,
            seqno,
            visible,
            io,
            record_cap,
            metadata: DatabaseMetadata::default(),
            bytes_flushed: 0,
            commits: 0,
        };
        // Recover the sequence-number watermark from the recovered tree
        // (there is no WAL: the engine manifest is the only bookkeeping, so
        // the highest seqno of recovered entries is the write frontier).
        engine.recover_watermark()?;
        engine.load_metadata()?;
        Ok(engine)
    }

    /// Re-arms the seqno/visible counters past every persisted entry, so
    /// reopened data is visible at the read watermark and new writes do not
    /// reuse old seqnos. With no WAL, the engine's own manifest is the
    /// bookkeeping and `get_highest_persisted_seqno` is the write frontier
    /// (every acknowledged commit was flushed with
    /// `FlushDurability::Synced`, plan 9.6).
    fn recover_watermark(&mut self) -> Result<(), StorageError> {
        if let Some(highest) = self.tree.get_highest_persisted_seqno() {
            // `visible = N` means "every record with seqno < N is committed"
            // (lowest-excluded watermark), so publish one past the frontier.
            self.visible.fetch_max(highest + 1);
            // The write counter hands out the value BEFORE incrementing:
            // arming it at `highest + 1` makes the next `next()` return
            // `highest + 1`, a fresh seqno above everything stored.
            self.seqno.set(highest + 1);
        }
        Ok(())
    }

    /// Current commit generation.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.metadata.generation
    }

    /// Live record count (namespace rows, not tombstones; the single
    /// database-metadata row is bookkeeping, not a user record).
    #[must_use]
    pub fn records(&self) -> usize {
        // `len` counts visible entries at the read watermark; the metadata
        // row is always present after open, so it is subtracted. It is an
        // estimate the engine computes by iteration, so the cap check uses
        // it only as a bound, never as a hard invariant.
        self.tree
            .len(self.visible.get(), None)
            .map(usize::from)
            .unwrap_or(0)
            .saturating_sub(1)
    }

    /// A point read at the visible watermark.
    ///
    /// # Errors
    /// Returns an engine error.
    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.tree
            .get(key, self.visible.get())
            .map(|value| value.map(|v| v.to_vec()))
            .map_err(|e| StorageError::Engine(e.to_string()))
    }

    /// Full-dataset snapshot for index builds (startup and cache reload).
    ///
    /// # Errors
    /// Returns a key or codec error for malformed stored keys/values.
    pub fn snapshot(&self) -> Result<Snapshot, StorageError> {
        let mut out = Snapshot {
            generation: self.metadata.generation,
            zones: Vec::new(),
            rrsets: Vec::new(),
        };
        let mut count = 0usize;
        for item in self.tree.range::<&[u8], _>(.., self.visible.get(), None) {
            let (key, value) = item
                .into_inner()
                .map_err(|e| StorageError::Engine(e.to_string()))?;
            let kind = key::decode(&key)?;
            if matches!(kind, key::KeyKind::Meta | key::KeyKind::Reserved { .. }) {
                continue;
            }
            count = count.saturating_add(1);
            if count > self.record_cap {
                return Err(StorageError::TooLarge {
                    what: "snapshot record count",
                    size: count,
                    cap: self.record_cap,
                });
            }
            match kind {
                key::KeyKind::Rrset { name, rtype, class } => {
                    out.rrsets
                        .push((name, rtype, class, RrsetValue::decode(&value)?));
                }
                key::KeyKind::Zone { zone } => {
                    let mut meta = ZoneMetadata::decode(&value)?;
                    // The zone name is re-stamped from the key so a legacy
                    // value with an empty apex field still round-trips.
                    if meta.canonical_apex_wire.is_empty() {
                        meta.canonical_apex_wire = key::name_to_wire(&zone)?;
                    }
                    out.zones.push(meta);
                }
                key::KeyKind::Meta => {}
                key::KeyKind::Reserved { .. } => {}
            }
        }
        Ok(out)
    }

    /// Applies a batch to the memtable as one atomic engine batch together
    /// with the bumped `DatabaseMetadata`, then durably flushes (plan
    /// section 9.6) and returns the new generation.
    ///
    /// # Errors
    /// Returns a storage error when a bound is exceeded or the flush
    /// fails. Once applied the batch and generation remain in memory even
    /// on error, and a later flush can make them durable.
    pub fn commit(&mut self, batch: &Batch) -> Result<u64, StorageError> {
        batch.validate_bounds(self.records(), self.record_cap, |key| {
            self.get(key).map(|v| v.is_some())
        })?;
        let next_gen = self.metadata.generation.saturating_add(1);
        let mut engine_batch = WriteBatch::new();
        for op in &batch.ops {
            match op {
                BatchOp::Put { key, value } => {
                    engine_batch.insert(key.as_slice(), value.as_slice());
                }
                BatchOp::Delete { key } => {
                    engine_batch.remove(key.as_slice());
                }
            }
        }
        // The generation bump travels in the same engine batch (plan 9.6
        // step 3): the data and its generation are one atomic unit.
        let mut metadata = self.metadata.clone();
        metadata.schema_version = SCHEMA_VERSION;
        metadata.generation = next_gen;
        let mut meta_value = Vec::with_capacity(64);
        metadata.encode(&mut meta_value)?;
        engine_batch.insert(key::meta_key().as_slice(), meta_value.as_slice());

        let seqno = self.seqno.next();
        self.tree
            .apply_batch(engine_batch, seqno)
            .map_err(|e| StorageError::Engine(e.to_string()))?;
        self.metadata = metadata;
        // Atomic batch visibility: publish only after apply_batch returned.
        self.visible.fetch_max(seqno + 1);
        // Synchronously flush to an SST and fsync (FlushDurability::Synced
        // is the engine default): the acknowledged commit is durable.
        self.tree
            .flush_active_memtable(0)
            .map_err(|e| StorageError::Engine(e.to_string()))?;
        self.bytes_flushed = self
            .bytes_flushed
            .saturating_add(batch.encoded_size() as u64);
        self.commits = self.commits.saturating_add(1);
        Ok(next_gen)
    }

    fn load_metadata(&mut self) -> Result<(), StorageError> {
        match self.get(&key::meta_key())? {
            Some(bytes) => {
                let metadata = DatabaseMetadata::decode(&bytes)?;
                if metadata.schema_version != SCHEMA_VERSION {
                    return Err(StorageError::Corrupt(format!(
                        "database schema version {} != {SCHEMA_VERSION}",
                        metadata.schema_version
                    )));
                }
                self.metadata = metadata;
            }
            None => {
                // Fresh store: generation 0, empty dataset; write the initial
                // metadata record durably (at generation 0, not a commit)
                // so the store is self-describing.
                self.metadata = DatabaseMetadata {
                    schema_version: SCHEMA_VERSION,
                    generation: 0,
                    rules_generation: 0,
                    flags: 0,
                    sets: Vec::new(),
                    zones: Vec::new(),
                    ..DatabaseMetadata::default()
                };
                let mut engine_batch = WriteBatch::new();
                let mut meta_value = Vec::with_capacity(64);
                self.metadata.encode(&mut meta_value)?;
                engine_batch.insert(key::meta_key().as_slice(), meta_value.as_slice());
                let seqno = self.seqno.next();
                self.tree
                    .apply_batch(engine_batch, seqno)
                    .map_err(|e| StorageError::Engine(e.to_string()))?;
                self.visible.fetch_max(seqno + 1);
                self.tree
                    .flush_active_memtable(0)
                    .map_err(|e| StorageError::Engine(e.to_string()))?;
            }
        }
        Ok(())
    }

    /// The engine tree handle (stats/maintenance surface).
    #[must_use]
    pub fn tree(&self) -> &Tree {
        &self.tree
    }

    /// Data-directory path.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The ring-backed file ops (export/import and sysfs reads, plan 9.2).
    #[must_use]
    pub fn io(&mut self) -> &mut dyn FileOps {
        self.io.as_mut()
    }
}

/// One batched write op.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchOp {
    /// Put.
    Put {
        /// Key bytes.
        key: Vec<u8>,
        /// Value bytes.
        value: Vec<u8>,
    },
    /// Delete.
    Delete {
        /// Key bytes.
        key: Vec<u8>,
    },
}

/// A batch of writes applied as one atomic commit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Batch {
    ops: Vec<BatchOp>,
}

impl Batch {
    /// A fresh, empty batch.
    #[must_use]
    pub fn new() -> Self {
        Batch { ops: Vec::new() }
    }

    /// Adds a put.
    pub fn put(&mut self, key: Vec<u8>, value: Vec<u8>) {
        self.ops.push(BatchOp::Put { key, value });
    }

    /// Adds a delete.
    pub fn delete(&mut self, key: Vec<u8>) {
        self.ops.push(BatchOp::Delete { key });
    }

    /// Number of ops.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ops.len()
    }

    /// Whether the batch is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// Encoded byte size (bounded by the commit cap).
    #[must_use]
    pub fn encoded_size(&self) -> usize {
        self.ops
            .iter()
            .map(|op| match op {
                BatchOp::Put { key, value } => key.len() + value.len(),
                BatchOp::Delete { key } => key.len(),
            })
            .sum()
    }

    /// The ops.
    #[must_use]
    pub fn ops(&self) -> &[BatchOp] {
        &self.ops
    }

    pub(crate) fn validate_bounds(
        &self,
        records: usize,
        cap: usize,
        exists: impl Fn(&[u8]) -> Result<bool, StorageError>,
    ) -> Result<(), StorageError> {
        let size = self.encoded_size();
        if size > 256 * 1024 {
            return Err(StorageError::TooLarge {
                what: "commit batch",
                size,
                cap: 256 * 1024,
            });
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut growth = 0usize;
        let mut zones = 0usize;
        let mut deleted = 0usize;
        for op in self.ops.iter().rev() {
            let (key, put) = match op {
                BatchOp::Put { key, .. } => (key, true),
                BatchOp::Delete { key } => (key, false),
            };
            if !seen.insert(key) {
                continue;
            }
            let kind = key::decode(key)?;
            if matches!(kind, key::KeyKind::Reserved { .. } | key::KeyKind::Meta) {
                continue;
            }
            match (put, exists(key)?) {
                (true, false) if matches!(kind, key::KeyKind::Zone { .. }) => {
                    zones = zones.saturating_add(1)
                }
                (true, false) => growth = growth.saturating_add(1),
                (false, true) => deleted = deleted.saturating_add(1),
                _ => {}
            }
        }
        let size = records
            .saturating_sub(deleted)
            .saturating_add(growth)
            .saturating_add(zones);
        if size > cap {
            return Err(StorageError::TooLarge {
                what: "live record count",
                size,
                cap,
            });
        }
        Ok(())
    }
    pub(crate) fn append(&mut self, other: Self) {
        self.ops.extend(other.ops);
    }
}

/// Rebuilds a [`RrsetValue`] with the same stored fields (test helper).
#[must_use]
pub fn restamp(value: &RrsetValue, _generation: u64) -> RrsetValue {
    value.clone()
}
