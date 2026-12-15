//! Durable LSM store (Coordinode engine, plan section 9.6).
//!
//! Admin RRsets, zone metadata and the database generation live in one
//! Coordinode LSM tree (`coordinode-lsm-tree`, pinned git revision) on the
//! raw-backed `IoUringRawFs` filesystem backend, keyed by the section 9.4
//! binary encoding. Every commit is one atomic `WriteBatch` (changed keys
//! plus the metadata generation bump) followed by a synced memtable flush
//! and a manifest persist; only then is the commit acknowledged and the
//! in-memory dataset published. All engine work runs on a dedicated
//! storage worker thread (`super::worker`): the façade below is a
//! cloneable-by-`Arc` handle whose reads serve the last published dataset
//! snapshot lock-free, while mutations are queued to the worker and
//! acknowledged only after it reports the durable commit. There is no
//! write-ahead log and no replay:
//! the engine's own manifest recovery is the startup path, and the complete
//! dataset is then loaded into RAM for serving. The immutable snapshot
//! file format (`super::snapshot`) remains only as the export/import
//! backup format.

use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use buffa::Message as _;
use lsm_tree::{
    AbstractTree, AnyTree, Config as LsmConfig, Guard as _, SeqNo, SequenceNumberCounter,
    WriteBatch,
};

use crate::proto::storage::{
    DatabaseMetadata as ProtoMetadata, RrsetValue as ProtoRrsetValue,
    ZoneMetadata as ProtoZoneMetadata,
};

use super::key::{self, NS_META, NS_RRSET, NS_ZONE};
use super::model::{Dataset, StoredRrset, StoredZone};
use super::snapshot;

/// Key of the `DatabaseMetadata` record (namespace 0x05, view 0, class 0,
/// root name, type 0).
const META_KEY: &[u8] = &[NS_META, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// Store construction options.
#[derive(Clone, Debug)]
pub struct StoreOptions {
    /// Directory holding the LSM tree files.
    pub dir: PathBuf,
    /// Resident dataset cap in bytes.
    pub max_dataset_bytes: u64,
    /// Maximum number of RRsets.
    pub max_records: u32,
    /// Commit rate limit; zero disables the limiter.
    pub max_commits_per_minute: u32,
    /// Reject commits when free space drops below this value (zero disables).
    pub min_free_bytes: u64,
}

/// Store lifecycle and operation failure.
#[derive(Debug)]
pub enum StoreError {
    /// Local I/O failure.
    Io(io::Error),
    Key(key::KeyError),
    /// Snapshot encoding/decoding failure (backup export/import format).
    Snapshot(snapshot::SnapshotError),
    /// LSM engine failure.
    Lsm(String),
    /// Invalid argument supplied by the caller.
    InvalidArgument(String),
    /// Optimistic concurrency token did not match.
    GenerationMismatch {
        /// Caller's expected generation.
        expected: u64,
        /// Current generation.
        actual: u64,
    },
    /// A resource limit would be exceeded.
    ResourceExhausted(String),
    /// An object was not found.
    NotFound(String),
    /// The operation conflicts with current state.
    FailedPrecondition(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Key(e) => e.fmt(f),
            Self::Io(err) => write!(f, "storage I/O: {err}"),
            Self::Snapshot(err) => write!(f, "{err}"),
            Self::Lsm(message) => write!(f, "lsm storage: {message}"),
            Self::InvalidArgument(message) => write!(f, "invalid argument: {message}"),
            Self::GenerationMismatch { expected, actual } => {
                write!(
                    f,
                    "generation mismatch: expected {expected}, current {actual}"
                )
            }
            Self::ResourceExhausted(message) => write!(f, "resource exhausted: {message}"),
            Self::NotFound(message) => write!(f, "not found: {message}"),
            Self::FailedPrecondition(message) => write!(f, "failed precondition: {message}"),
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Key(e) => Some(e),
            Self::Snapshot(err) => Some(err),
            Self::Lsm(_) => None,
            _ => None,
        }
    }
}

impl From<io::Error> for StoreError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<snapshot::SnapshotError> for StoreError {
    fn from(value: snapshot::SnapshotError) -> Self {
        Self::Snapshot(value)
    }
}

impl From<lsm_tree::Error> for StoreError {
    fn from(value: lsm_tree::Error) -> Self {
        Self::Lsm(value.to_string())
    }
}

/// Result of opening the store.
#[derive(Debug)]
pub struct OpenOutcome {
    /// The opened store.
    pub store: Store,
    /// Non-fatal conditions worth logging at startup.
    pub warnings: Vec<String>,
}

struct Inner {
    dataset: Arc<Dataset>,
    pending: Option<(SeqNo, u64)>,
    recent_commits: VecDeque<Instant>,
    storage_bytes: u64,
    /// Cached `Dataset::estimated_bytes()` for the current generation,
    /// maintained incrementally on each targeted commit so a
    /// single-record update never recounts the whole dataset.
    estimated_bytes: usize,
}

impl Inner {
    fn install(
        &mut self,
        tree: &AnyTree,
        batch: WriteBatch,
        seqno: SeqNo,
        generation: u64,
    ) -> Result<(), StoreError> {
        self.pending = Some((seqno, generation));
        if let Err(error) = tree.apply_batch(batch, seqno) {
            // The pinned engine checks all operations before appending any entry.
            self.pending = None;
            return Err(error.into());
        }
        Ok(())
    }
}

/// The LSM engine itself. Owned by the dedicated storage worker thread;
/// everything outside `src/storage` talks to the [`Store`] façade.
pub(crate) struct Engine {
    dir: PathBuf,
    options: StoreOptions,
    inner: Mutex<Inner>,
    tree: Option<AnyTree>,
    seqno: SequenceNumberCounter,
    visible_seqno: SequenceNumberCounter,
}

impl Engine {
    pub(crate) fn shutdown(mut self) {
        if let Some(tree) = self.tree.take() {
            tree.close().wait();
        }
    }
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("dir", &self.dir)
            .field("max_dataset_bytes", &self.options.max_dataset_bytes)
            .finish_non_exhaustive()
    }
}

/// One targeted store mutation. Variants carry exactly the data needed to
/// plan and apply the change; bulk replacement is reserved for import.
pub(crate) enum Mutation {
    PutRecord(StoredRrset),
    DeleteRecord {
        name: String,
        rtype: u16,
        class: u16,
    },
    AddZone(StoredZone),
    DeleteZone {
        apex: String,
        class: u16,
    },
    ReplaceAll(Box<Dataset>),
}

#[expect(
    clippy::expect_used,
    reason = "lock poisoning is fatal in this codebase"
)]
impl Engine {
    /// Open or create the LSM tree in the configured directory and load the
    /// complete dataset into memory.
    ///
    /// # Errors
    /// Returns [`StoreError`] for I/O or engine failures, when stored data
    /// is inconsistent, or when the dataset exceeds the configured caps.
    pub(crate) fn open(options: StoreOptions) -> Result<(Engine, Vec<String>), StoreError> {
        fs::create_dir_all(&options.dir)?;
        let dir = options.dir.canonicalize()?;
        let mut warnings = Vec::new();

        let seqno = SequenceNumberCounter::default();
        let visible_seqno = SequenceNumberCounter::default();
        let mut config = LsmConfig::new(&dir, seqno.clone(), visible_seqno.clone());
        // Plan section 9.5 memory policy: 1 MiB block cache, 16-entry file
        // descriptor cache, one compaction worker.
        config.cache = Arc::new(lsm_tree::Cache::with_capacity_bytes(1024 * 1024));
        config.descriptor_table = Some(Arc::new(lsm_tree::DescriptorTable::new(16)));
        config = config.compaction_threads(1);
        #[cfg(target_os = "linux")]
        {
            let fs = lsm_tree::fs::IoUringRawFs::new(32)
                .map_err(|err| StoreError::Lsm(err.to_string()))?;
            config = config.with_fs(fs);
        }
        let tree = config.open()?;

        // Resume sequence numbers past everything already persisted so new
        // batches never reuse a seqno the engine has already handed out.
        let highest = tree.get_highest_seqno().unwrap_or(0);
        let visible_at = highest.saturating_add(1).min(lsm_tree::MAX_SEQNO);
        seqno.fetch_max(visible_at);
        visible_seqno.fetch_max(visible_at);

        let dataset = load_dataset(&tree, visible_seqno.get(), &options)?;
        if dataset.estimated_bytes() as u64 > options.max_dataset_bytes {
            return Err(StoreError::ResourceExhausted(format!(
                "LSM dataset is {} bytes, above the configured cap of {}",
                dataset.estimated_bytes(),
                options.max_dataset_bytes
            )));
        }
        if dataset.record_count() > options.max_records as usize {
            return Err(StoreError::ResourceExhausted(format!(
                "LSM dataset has {} records, above the configured cap of {}",
                dataset.record_count(),
                options.max_records
            )));
        }
        if dataset.generation == 0 && dataset.records.is_empty() && dataset.zones.is_empty() {
            warnings.push("no LSM data found; starting with an empty admin dataset".to_owned());
        }
        let storage_bytes = tree
            .storage_stats()
            .map(|stats| stats.used_bytes)
            .unwrap_or(0);
        let estimated_bytes = dataset.estimated_bytes();

        Ok((
            Engine {
                dir,
                options,
                inner: Mutex::new(Inner {
                    dataset: Arc::new(dataset),
                    pending: None,
                    recent_commits: VecDeque::new(),
                    storage_bytes,
                    estimated_bytes,
                }),
                tree: Some(tree),
                seqno,
                visible_seqno,
            },
            warnings,
        ))
    }

    fn tree(&self) -> &AnyTree {
        self.tree
            .as_ref()
            .expect("tree present until Engine is dropped")
    }

    /// Current complete dataset. The returned handle is immutable.
    ///
    /// # Panics
    /// Panics only if a previous thread panicked while holding the store lock.
    #[must_use]
    pub(crate) fn dataset(&self) -> Arc<Dataset> {
        self.inner
            .lock()
            .expect("store lock poisoned")
            .dataset
            .clone()
    }

    /// Current on-disk size of the LSM tree in bytes (engine-reported).
    ///
    /// # Panics
    /// Panics only if a previous thread panicked while holding the store lock.
    #[must_use]
    pub(crate) fn snapshot_bytes(&self) -> u64 {
        self.inner
            .lock()
            .expect("store lock poisoned")
            .storage_bytes
    }

    /// Commit one targeted mutation: plan the durable batch from the
    /// mutation alone (no whole-dataset clone or recount), apply it as one
    /// atomic LSM batch, flush and persist, then apply the same targeted
    /// update to the in-memory dataset via copy-on-write. A failed write
    /// leaves the in-memory dataset untouched.
    ///
    /// # Errors
    /// Returns [`StoreError`] when the generation check, limits, mutation
    /// validation or durable write fails.
    pub(crate) fn commit_mutation(
        &self,
        shared: &SharedState,
        expected_generation: Option<u64>,
        mutation: Mutation,
    ) -> Result<Arc<Dataset>, StoreError> {
        // T1 is the sole writer. Release the engine lock before preparing the serving index.
        let (generation, planned, candidate) = {
            let mut inner = self.inner.lock().expect("store lock poisoned");
            if inner.pending.is_some() {
                return Err(recovery_required());
            }
            let current_generation = inner.dataset.generation;
            if let Some(expected) = expected_generation {
                if expected != current_generation {
                    return Err(StoreError::GenerationMismatch {
                        expected,
                        actual: current_generation,
                    });
                }
            }
            self.enforce_rate_limit(&mut inner)?;
            if self.options.min_free_bytes > 0 {
                let available = super::fs::available_bytes(&self.dir)?;
                if available < self.options.min_free_bytes {
                    return Err(StoreError::ResourceExhausted(format!(
                        "free space {available} below stop-write threshold {}",
                        self.options.min_free_bytes
                    )));
                }
            }
            let generation = current_generation
                .checked_add(1)
                .ok_or_else(|| StoreError::ResourceExhausted("generation exhausted".to_owned()))?;
            let planned =
                plan_mutation(&inner.dataset, inner.estimated_bytes, &mutation, generation)?;
            if planned.new_record_count > self.options.max_records as usize {
                return Err(StoreError::ResourceExhausted(format!(
                    "dataset would hold {} records, cap is {}",
                    planned.new_record_count, self.options.max_records
                )));
            }
            if planned.new_estimated_bytes as u64 > self.options.max_dataset_bytes {
                return Err(StoreError::ResourceExhausted(format!(
                    "dataset would be {} bytes, cap is {}",
                    planned.new_estimated_bytes, self.options.max_dataset_bytes
                )));
            }

            (
                generation,
                planned,
                shared
                    .prepare
                    .get()
                    .map(|prepare| (prepare, inner.dataset.clone())),
            )
        };
        let publish = if let Some((prepare, dataset)) = candidate {
            let candidate = Candidate {
                base: match &mutation {
                    Mutation::ReplaceAll(data) => data,
                    _ => &dataset,
                },
                change: Some((&planned.changed_key, &mutation)),
                generation,
            };
            Some(prepare(&candidate).map_err(StoreError::ResourceExhausted)?)
        } else {
            None
        };
        let mut inner = self.inner.lock().expect("store lock poisoned");
        let seqno = self.seqno.next();
        let tree = self.tree();
        inner.install(tree, planned.batch, seqno, generation)?;
        tree.flush_active_memtable(0)?;
        tree.persist_flushes()?;
        self.visible_seqno.fetch_max(seqno.saturating_add(1));

        // Targeted copy-on-write update: Arc::make_mut clones the dataset
        // only when a reader still holds the previous Arc; the common case
        // mutates the existing maps in place.
        let next = Arc::make_mut(&mut inner.dataset);
        apply_mutation(next, mutation, generation)?;
        inner.estimated_bytes = planned.new_estimated_bytes;
        inner.storage_bytes = tree
            .storage_stats()
            .map(|stats| stats.used_bytes)
            .unwrap_or(inner.storage_bytes);
        if self.options.max_commits_per_minute != 0 {
            inner.recent_commits.push_back(Instant::now());
        }
        inner.pending = None;
        let dataset = inner.dataset.clone();
        drop(inner);
        if let Some(publish) = publish {
            publish()
        }
        Ok(dataset)
    }

    /// Reload the dataset from the LSM tree (used after external edits).
    ///
    /// # Errors
    /// Returns a store error when the tree cannot be read or stored data is
    /// inconsistent.
    pub(crate) fn reload(&self) -> Result<Arc<Dataset>, StoreError> {
        let mut inner = self.inner.lock().expect("store lock poisoned");
        let visible = if let Some((seqno, _)) = inner.pending {
            self.tree().flush_active_memtable(0)?;
            self.tree().persist_flushes()?;
            seqno.saturating_add(1)
        } else {
            self.visible_seqno.get()
        };
        let dataset = load_dataset(self.tree(), visible, &self.options)?;
        if inner
            .pending
            .is_some_and(|(_, generation)| generation != dataset.generation)
        {
            return Err(recovery_required());
        }
        self.visible_seqno.fetch_max(visible);
        inner.pending = None;
        inner.estimated_bytes = dataset.estimated_bytes();
        inner.storage_bytes = self
            .tree()
            .storage_stats()
            .map(|stats| stats.used_bytes)
            .unwrap_or(inner.storage_bytes);
        inner.dataset = Arc::new(dataset);
        Ok(inner.dataset.clone())
    }

    /// Verify that the LSM tree contents match the in-memory dataset.
    ///
    /// # Errors
    /// Returns a store error when the tree cannot be read or its contents
    /// disagree with the in-memory generation.
    pub(crate) fn verify(&self) -> Result<String, StoreError> {
        let stored = load_dataset(self.tree(), self.visible_seqno.get(), &self.options)?;
        let current = self.dataset();
        if stored.generation != current.generation
            || stored.records != current.records
            || stored.zones != current.zones
        {
            return Err(StoreError::InvalidArgument(
                "LSM contents do not match the in-memory dataset".to_owned(),
            ));
        }
        Ok(format!(
            "generation {} verified ok: {} records, {} zones, {} bytes",
            stored.generation,
            stored.record_count(),
            stored.zone_count(),
            self.snapshot_bytes()
        ))
    }

    /// Export the current dataset to `path` in the immutable backup
    /// snapshot format (see [`super::snapshot`]).
    ///
    /// # Errors
    /// Returns a store error when the path cannot be written.
    pub(crate) fn export(&self, path: &Path) -> Result<u64, StoreError> {
        let dataset = self.dataset();
        let bytes = snapshot::encode(&dataset)?;
        crate::io::staging::replace(path, |file| file.write_all(&bytes))?;
        sync_dir(crate::io::staging::parent(path))?;
        Ok(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
    }

    /// Import a backup snapshot file, replacing the dataset with a new
    /// durable LSM generation.
    ///
    /// # Errors
    /// Returns a store error when the file is invalid or the write fails.
    pub(crate) fn import(
        &self,
        shared: &SharedState,
        path: &Path,
        expected_generation: Option<u64>,
    ) -> Result<Arc<Dataset>, StoreError> {
        use std::io::Read;
        let limit = self.options.max_dataset_bytes.saturating_add(128);
        let mut bytes = Vec::new();
        File::open(path)?
            .take(limit.saturating_add(1))
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            return Err(StoreError::ResourceExhausted(
                "snapshot file too large".into(),
            ));
        }
        let imported = snapshot::decode_bounded(
            &bytes,
            self.options.max_records,
            self.options.max_dataset_bytes,
        )?;
        self.commit_mutation(
            shared,
            expected_generation,
            Mutation::ReplaceAll(Box::new(imported)),
        )
    }

    /// Flush the active memtable and persist the flush manifest.
    ///
    /// # Errors
    /// Returns [`StoreError`] when the engine flush fails.
    pub(crate) fn flush(&self) -> Result<(), StoreError> {
        if self
            .inner
            .lock()
            .expect("store lock poisoned")
            .pending
            .is_some()
        {
            return Err(recovery_required());
        }
        let tree = self.tree();
        tree.flush_active_memtable(0)?;
        tree.persist_flushes()?;
        self.refresh_storage_bytes();
        Ok(())
    }

    /// Run a major compaction and persist the result.
    ///
    /// # Errors
    /// Returns [`StoreError`] when compaction fails.
    pub(crate) fn compact(&self) -> Result<(), StoreError> {
        if self
            .inner
            .lock()
            .expect("store lock poisoned")
            .pending
            .is_some()
        {
            return Err(recovery_required());
        }
        self.tree()
            .major_compact(u64::MAX, self.visible_seqno.get())?;
        self.refresh_storage_bytes();
        Ok(())
    }

    fn refresh_storage_bytes(&self) {
        if let Ok(stats) = self.tree().storage_stats() {
            self.inner
                .lock()
                .expect("store lock poisoned")
                .storage_bytes = stats.used_bytes;
        }
    }

    fn enforce_rate_limit(&self, inner: &mut Inner) -> Result<(), StoreError> {
        let limit = self.options.max_commits_per_minute;
        if limit == 0 {
            return Ok(());
        }
        let now = Instant::now();
        while inner
            .recent_commits
            .front()
            .is_some_and(|instant| now.duration_since(*instant) > Duration::from_secs(60))
        {
            inner.recent_commits.pop_front();
        }
        if inner.recent_commits.len() >= limit as usize {
            return Err(StoreError::ResourceExhausted(format!(
                "commit rate limit of {limit} commits/minute reached"
            )));
        }
        Ok(())
    }
}

/// Snapshot state shared between the façade and the storage worker.
/// Readers clone the current `Arc<Dataset>` under a short read lock; the
/// worker publishes each new generation here before replying to the
/// commit that produced it.
type Publish = Box<dyn FnOnce() + Send>;
type Prepare = Box<dyn Fn(&Candidate<'_>) -> Result<Publish, String> + Send + Sync>;
pub(crate) struct SharedState {
    prepare: std::sync::OnceLock<Prepare>,
    dataset: RwLock<Arc<Dataset>>,
    storage_bytes: AtomicU64,
    dir: PathBuf,
}

#[expect(
    clippy::expect_used,
    reason = "lock poisoning is fatal in this codebase"
)]
impl SharedState {
    fn new(dir: PathBuf) -> Self {
        Self {
            prepare: std::sync::OnceLock::new(),
            dataset: RwLock::new(Arc::new(Dataset::default())),
            storage_bytes: AtomicU64::new(0),
            dir,
        }
    }

    pub(crate) fn publish(&self, dataset: Arc<Dataset>, storage_bytes: u64) {
        *self.dataset.write().expect("shared dataset lock poisoned") = dataset;
        self.storage_bytes.store(storage_bytes, Ordering::Relaxed);
    }

    pub(crate) fn publish_bytes(&self, storage_bytes: u64) {
        self.storage_bytes.store(storage_bytes, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> Arc<Dataset> {
        self.dataset
            .read()
            .expect("shared dataset lock poisoned")
            .clone()
    }
}

/// Durable dataset handle shared by the daemon.
///
/// All engine work (open, commits, flush, compaction, verify,
/// export/import) runs on the dedicated storage worker thread
/// (`super::worker`, plan section 5.2 thread T1); this façade queues jobs
/// to it over a bounded channel and serves reads from the last published
/// dataset snapshot without touching the engine. Dropping the last
/// handle disconnects the queue, the worker closes the tree, and this
/// `shutdown` joins it. Drop only disconnects and detaches.
pub struct Store {
    shared: Arc<SharedState>,
    sender: Option<SyncSender<super::worker::Job>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Store {
    /// Disconnect the queue and wait for the worker to release the directory.
    pub fn shutdown(mut self) -> io::Result<()> {
        drop(self.sender.take());
        if let Some(handle) = self.handle.take() {
            handle
                .join()
                .map_err(|_| io::Error::other("storage worker panicked"))?;
        }
        Ok(())
    }
    pub(crate) fn prepare_index(
        &self,
        prepare: impl Fn(&Candidate<'_>) -> Result<Publish, String> + Send + Sync + 'static,
    ) {
        let _ = self.shared.prepare.set(Box::new(prepare));
    }
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("dir", &self.shared.dir)
            .finish_non_exhaustive()
    }
}

#[expect(
    clippy::expect_used,
    reason = "lock poisoning is fatal; sender present until Store is dropped"
)]
impl Store {
    /// Open the store: spawn the dedicated storage worker, which opens
    /// the LSM tree, loads the dataset and reports startup completion
    /// back over a channel. This call waits for that report, so no
    /// caller (the network reactor included) observes a half-opened
    /// store.
    ///
    /// # Errors
    /// Returns [`StoreError`] when the engine cannot be opened, the
    /// stored data is inconsistent, or the dataset exceeds the caps.
    pub fn open(options: StoreOptions) -> Result<OpenOutcome, StoreError> {
        let shared = Arc::new(SharedState::new(options.dir.clone()));
        let (sender, handle, report_rx) = super::worker::spawn(options, Arc::clone(&shared))?;
        match report_rx.recv() {
            Ok(Ok(report)) => Ok(OpenOutcome {
                store: Store {
                    shared,
                    sender: Some(sender),
                    handle: Some(handle),
                },
                warnings: report.warnings,
            }),
            Ok(Err(error)) => {
                drop(sender);
                let _ = handle.join();
                Err(error)
            }
            Err(_) => {
                drop(sender);
                let _ = handle.join();
                Err(StoreError::Lsm(
                    "storage worker exited during startup".to_owned(),
                ))
            }
        }
    }

    /// Current complete dataset. The returned handle is immutable.
    ///
    /// # Panics
    /// Panics only if a previous thread panicked while holding a lock.
    #[must_use]
    pub fn dataset(&self) -> Arc<Dataset> {
        self.shared.snapshot()
    }

    /// Current generation.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.shared.snapshot().generation
    }

    /// Directory containing the LSM tree files.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.shared.dir
    }

    /// Current on-disk size of the LSM tree in bytes (engine-reported).
    #[must_use]
    pub fn snapshot_bytes(&self) -> u64 {
        self.shared.storage_bytes.load(Ordering::Relaxed)
    }

    fn send_job(&self, job: super::worker::Job) -> Result<(), StoreError> {
        let sender = self
            .sender
            .as_ref()
            .expect("sender present until Store is dropped");
        match sender.try_send(job) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(StoreError::ResourceExhausted(
                "storage worker queue is full".to_owned(),
            )),
            Err(TrySendError::Disconnected(_)) => {
                Err(StoreError::Lsm("storage worker is not running".to_owned()))
            }
        }
    }

    /// Insert or replace one RRset.
    ///
    /// # Errors
    /// Returns [`StoreError`] for validation, limits or durable-write failure.
    pub fn put_record(
        &self,
        record: StoredRrset,
        expected_generation: Option<u64>,
    ) -> Result<Arc<Dataset>, StoreError> {
        validate_rrset(&record)?;
        let (reply_tx, reply_rx) = mpsc::channel();
        self.send_job(super::worker::Job::Commit {
            mutation: Mutation::PutRecord(record),
            expected_generation,
            reply: reply_tx,
        })?;
        reply_rx
            .recv()
            .map_err(|_| StoreError::Lsm("storage worker dropped the reply".to_owned()))?
    }

    /// Delete one RRset.
    ///
    /// # Errors
    /// Returns [`StoreError::NotFound`] when absent and otherwise propagates
    /// validation or I/O failures.
    pub fn delete_record(
        &self,
        name: &str,
        rtype: u16,
        class: u16,
        expected_generation: Option<u64>,
    ) -> Result<Arc<Dataset>, StoreError> {
        let canonical = key::canonical_name(name).map_err(StoreError::Key)?;
        let (reply_tx, reply_rx) = mpsc::channel();
        self.send_job(super::worker::Job::Commit {
            mutation: Mutation::DeleteRecord {
                name: canonical,
                rtype,
                class,
            },
            expected_generation,
            reply: reply_tx,
        })?;
        reply_rx
            .recv()
            .map_err(|_| StoreError::Lsm("storage worker dropped the reply".to_owned()))?
    }

    /// Add a zone, failing when it already exists.
    ///
    /// # Errors
    /// Returns [`StoreError::FailedPrecondition`] when the apex already
    /// exists, or another store failure.
    pub fn add_zone(
        &self,
        zone: StoredZone,
        expected_generation: Option<u64>,
    ) -> Result<Arc<Dataset>, StoreError> {
        if zone.apex.trim().is_empty() {
            return Err(StoreError::InvalidArgument("zone apex is empty".to_owned()));
        }
        let (reply_tx, reply_rx) = mpsc::channel();
        self.send_job(super::worker::Job::Commit {
            mutation: Mutation::AddZone(StoredZone {
                apex: key::canonical_name(&zone.apex).map_err(StoreError::Key)?,
                ..zone
            }),
            expected_generation,
            reply: reply_tx,
        })?;
        reply_rx
            .recv()
            .map_err(|_| StoreError::Lsm("storage worker dropped the reply".to_owned()))?
    }

    /// Delete a zone. Refuses when records remain under it.
    ///
    /// # Errors
    /// Returns [`StoreError::NotFound`] or
    /// [`StoreError::FailedPrecondition`] when records remain.
    pub fn delete_zone(
        &self,
        apex: &str,
        class: u16,
        expected_generation: Option<u64>,
    ) -> Result<Arc<Dataset>, StoreError> {
        let canonical = key::canonical_name(apex).map_err(StoreError::Key)?;
        let (reply_tx, reply_rx) = mpsc::channel();
        self.send_job(super::worker::Job::Commit {
            mutation: Mutation::DeleteZone {
                apex: canonical,
                class,
            },
            expected_generation,
            reply: reply_tx,
        })?;
        reply_rx
            .recv()
            .map_err(|_| StoreError::Lsm("storage worker dropped the reply".to_owned()))?
    }

    /// Look up one RRset from the current generation.
    ///
    /// # Errors
    /// Returns an invalid argument error for a malformed name.
    pub fn get_record(
        &self,
        name: &str,
        rtype: u16,
        class: u16,
    ) -> Result<Option<StoredRrset>, StoreError> {
        let canonical = key::canonical_name(name).map_err(StoreError::Key)?;
        let dataset = self.dataset();
        dataset
            .get(&canonical, rtype, class)
            .map(|record| record.cloned())
            .map_err(StoreError::Key)
    }

    /// List records, optionally restricted to a zone subtree.
    ///
    /// `cursor` is the opaque encoded key returned by a previous page.
    ///
    /// # Errors
    /// Returns [`StoreError`] for invalid zone names or malformed cursors.
    pub fn list_records(
        &self,
        zone: Option<&str>,
        cursor: Option<&[u8]>,
        limit: usize,
    ) -> Result<(Vec<StoredRrset>, Option<Vec<u8>>), StoreError> {
        Self::records_from(&self.dataset(), zone, cursor, limit)
    }
    pub(crate) fn records_from(
        dataset: &Dataset,
        zone: Option<&str>,
        cursor: Option<&[u8]>,
        limit: usize,
    ) -> Result<(Vec<StoredRrset>, Option<Vec<u8>>), StoreError> {
        let prefix = zone
            .filter(|z| !z.trim().is_empty())
            .map(|z| key::encode_prefix(NS_RRSET, 0, 1, z))
            .transpose()
            .map_err(StoreError::Key)?;
        let entries = dataset
            .records
            .iter()
            .filter(|(k, _)| prefix.as_ref().is_none_or(|p| k[7..].starts_with(&p[7..])));
        page(entries, NS_RRSET, cursor, limit)
    }
    /// List zones after an opaque zone key.
    pub fn list_zones(
        &self,
        cursor: Option<&[u8]>,
        limit: usize,
    ) -> Result<(Vec<StoredZone>, Option<Vec<u8>>), StoreError> {
        Self::zones_from(&self.dataset(), cursor, limit)
    }
    pub(crate) fn zones_from(
        dataset: &Dataset,
        cursor: Option<&[u8]>,
        limit: usize,
    ) -> Result<(Vec<StoredZone>, Option<Vec<u8>>), StoreError> {
        page(dataset.zones.iter(), NS_ZONE, cursor, limit)
    }

    /// Look up a zone.
    ///
    /// # Errors
    /// Returns an invalid argument error for a malformed apex.
    pub fn get_zone(&self, apex: &str, class: u16) -> Result<Option<StoredZone>, StoreError> {
        let canonical = key::canonical_name(apex).map_err(StoreError::Key)?;
        let dataset = self.dataset();
        dataset
            .get_zone(&canonical, class)
            .map(|zone| zone.cloned())
            .map_err(StoreError::Key)
    }

    /// Reload the dataset from the LSM tree (executed by the storage
    /// worker; the new snapshot is published before the reply).
    ///
    /// # Errors
    /// Returns a store error when the tree cannot be read or stored data
    /// is inconsistent.
    pub fn reload(&self) -> Result<Arc<Dataset>, StoreError> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.send_job(super::worker::Job::Reload { reply: reply_tx })?;
        reply_rx
            .recv()
            .map_err(|_| StoreError::Lsm("storage worker dropped the reply".to_owned()))?
    }

    /// Verify that the LSM tree contents match the in-memory dataset
    /// (executed by the storage worker).
    ///
    /// # Errors
    /// Returns a store error when the tree cannot be read or its contents
    /// disagree with the in-memory generation.
    pub fn verify(&self) -> Result<String, StoreError> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.send_job(super::worker::Job::Verify { reply: reply_tx })?;
        reply_rx
            .recv()
            .map_err(|_| StoreError::Lsm("storage worker dropped the reply".to_owned()))?
    }

    /// Export the current dataset to `path` in the immutable backup
    /// snapshot format (executed by the storage worker).
    ///
    /// # Errors
    /// Returns a store error when the path cannot be written.
    pub fn export(&self, path: &Path) -> Result<u64, StoreError> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.send_job(super::worker::Job::Export {
            path: path.to_path_buf(),
            reply: reply_tx,
        })?;
        reply_rx
            .recv()
            .map_err(|_| StoreError::Lsm("storage worker dropped the reply".to_owned()))?
    }

    /// Import a backup snapshot file, replacing the dataset with a new
    /// durable LSM generation (executed by the storage worker).
    ///
    /// # Errors
    /// Returns a store error when the file is invalid or the write fails.
    pub fn import(
        &self,
        path: &Path,
        expected_generation: Option<u64>,
    ) -> Result<Arc<Dataset>, StoreError> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.send_job(super::worker::Job::Import {
            path: path.to_path_buf(),
            expected_generation,
            reply: reply_tx,
        })?;
        reply_rx
            .recv()
            .map_err(|_| StoreError::Lsm("storage worker dropped the reply".to_owned()))?
    }

    /// Flush the active memtable and persist the flush manifest
    /// (executed by the storage worker).
    ///
    /// # Errors
    /// Returns [`StoreError`] when the engine flush fails.
    pub fn flush(&self) -> Result<(), StoreError> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.send_job(super::worker::Job::Flush { reply: reply_tx })?;
        reply_rx
            .recv()
            .map_err(|_| StoreError::Lsm("storage worker dropped the reply".to_owned()))?
    }

    /// Run a major compaction and persist the result (executed by the
    /// storage worker).
    ///
    /// # Errors
    /// Returns [`StoreError`] when compaction fails.
    pub fn compact(&self) -> Result<(), StoreError> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.send_job(super::worker::Job::Compact { reply: reply_tx })?;
        reply_rx
            .recv()
            .map_err(|_| StoreError::Lsm("storage worker dropped the reply".to_owned()))?
    }
}

fn page<'a, T: Clone + 'a>(
    entries: impl Iterator<Item = (&'a Vec<u8>, &'a T)>,
    namespace: u8,
    cursor: Option<&[u8]>,
    limit: usize,
) -> Result<(Vec<T>, Option<Vec<u8>>), StoreError> {
    if let Some(bytes) = cursor {
        let k = key::decode(bytes).map_err(StoreError::Key)?;
        if k.namespace != namespace || k.view != 0 || (namespace == NS_ZONE && k.rtype != 6) {
            return Err(invalid("invalid cursor"));
        }
    }
    let limit = limit.clamp(1, 1000);
    let mut result = Vec::new();
    let mut last: Option<&Vec<u8>> = None;
    for (k, v) in entries.filter(|(k, _)| cursor.is_none_or(|c| k.as_slice() > c)) {
        if result.len() == limit {
            return Ok((result, last.cloned()));
        }
        result.push(v.clone());
        last = Some(k);
    }
    Ok((result, None))
}
fn recovery_required() -> StoreError {
    StoreError::FailedPrecondition("pending commit requires reconciliation via reload".into())
}
fn invalid(message: impl Into<String>) -> StoreError {
    StoreError::InvalidArgument(message.into())
}

fn wire_name(name: &str) -> Vec<u8> {
    if name == "." {
        return vec![0];
    }
    let mut out = Vec::with_capacity(name.len() + 2);
    for label in name.split('.') {
        out.push(u8::try_from(label.len()).unwrap_or(0));
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn decode_wire_name(bytes: &[u8]) -> Result<String, String> {
    let mut labels: Vec<String> = Vec::new();
    let mut cursor = 0usize;
    loop {
        let len = usize::from(*bytes.get(cursor).ok_or("truncated wire name")?);
        cursor += 1;
        if len == 0 {
            break;
        }
        let end = cursor
            .checked_add(len)
            .ok_or_else(|| "wire name length overflow".to_owned())?;
        let label = bytes
            .get(cursor..end)
            .ok_or_else(|| "truncated wire label".to_owned())?;
        labels.push(
            std::str::from_utf8(label)
                .map_err(|_| "non-ASCII wire label".to_owned())?
                .to_owned(),
        );
        cursor = end;
    }
    if cursor != bytes.len() {
        return Err("trailing bytes after wire name".to_owned());
    }
    if labels.is_empty() {
        return Ok(".".to_owned());
    }
    Ok(labels.join("."))
}

fn encode_rrset_value(rrset: &StoredRrset) -> Vec<u8> {
    ProtoRrsetValue {
        schema_version: snapshot::SCHEMA_VERSION,
        ttl_seconds: rrset.ttl,
        canonical_rdata: rrset.rdatas.clone(),
        flags: rrset.flags,
        ..Default::default()
    }
    .encode_to_vec()
}

fn decode_rrset_value(bytes: &[u8]) -> Result<(u32, Vec<Vec<u8>>, u32), StoreError> {
    let value = ProtoRrsetValue::decode_from_slice(bytes)
        .map_err(|err| invalid(format!("stored RRset value: {err}")))?;
    if value.schema_version != snapshot::SCHEMA_VERSION {
        return Err(invalid(format!(
            "unsupported RRset schema version {}",
            value.schema_version
        )));
    }
    Ok((value.ttl_seconds, value.canonical_rdata, value.flags))
}

fn encode_zone_value(zone: &StoredZone) -> Vec<u8> {
    ProtoZoneMetadata {
        schema_version: snapshot::SCHEMA_VERSION,
        dns_class: u32::from(zone.class),
        serial: zone.serial,
        flags: (zone.flags & !1) | u32::from(zone.authoritative),
        canonical_apex_wire: wire_name(&zone.apex),
        ..Default::default()
    }
    .encode_to_vec()
}

fn decode_zone_value(bytes: &[u8]) -> Result<(String, u32, bool, u32), StoreError> {
    let value = ProtoZoneMetadata::decode_from_slice(bytes)
        .map_err(|err| invalid(format!("stored zone value: {err}")))?;
    if value.schema_version != snapshot::SCHEMA_VERSION {
        return Err(invalid(format!(
            "unsupported zone schema version {}",
            value.schema_version
        )));
    }
    let apex = decode_wire_name(&value.canonical_apex_wire).map_err(invalid)?;
    Ok((apex, value.serial, value.flags & 1 != 0, value.flags & !1))
}

fn encode_metadata(generation: u64, rules_generation: u64) -> Vec<u8> {
    ProtoMetadata {
        schema_version: snapshot::SCHEMA_VERSION,
        generation,
        rules_generation,
        flags: 0,
        ..Default::default()
    }
    .encode_to_vec()
}

fn decode_metadata(bytes: &[u8]) -> Result<(u64, u64), StoreError> {
    let value = ProtoMetadata::decode_from_slice(bytes)
        .map_err(|err| invalid(format!("stored database metadata: {err}")))?;
    if value.schema_version != snapshot::SCHEMA_VERSION {
        return Err(invalid(format!(
            "unsupported database schema version {}",
            value.schema_version
        )));
    }
    Ok((value.generation, value.rules_generation))
}

/// Borrow the unaffected rows while preparing the next serving index.
pub(crate) struct Candidate<'a> {
    base: &'a Dataset,
    change: Option<(&'a Vec<u8>, &'a Mutation)>,
    pub generation: u64,
}
impl<'a> Candidate<'a> {
    pub(crate) fn snapshot(base: &'a Dataset) -> Self {
        Self {
            base,
            change: None,
            generation: base.generation,
        }
    }
    pub(crate) fn records(&self) -> impl Iterator<Item = (&Vec<u8>, &StoredRrset)> {
        let added = match self.change {
            Some((key, Mutation::PutRecord(row))) => Some((key, row)),
            _ => None,
        };
        self.base
            .records
            .iter()
            .filter(|(k, _)| self.change.is_none_or(|(key, _)| key != *k))
            .chain(added)
    }
    pub(crate) fn zones(&self) -> impl Iterator<Item = (&Vec<u8>, &StoredZone)> {
        let added = match self.change {
            Some((key, Mutation::AddZone(row))) => Some((key, row)),
            _ => None,
        };
        self.base
            .zones
            .iter()
            .filter(|(k, _)| self.change.is_none_or(|(key, _)| key != *k))
            .chain(added)
    }
}
struct PlannedCommit {
    changed_key: Vec<u8>,
    batch: WriteBatch,
    new_record_count: usize,
    new_estimated_bytes: usize,
}

fn rrset_entry_bytes(stored_key: &[u8], rrset: &StoredRrset) -> usize {
    stored_key.len() + rrset.estimated_bytes()
}

fn zone_entry_bytes(stored_key: &[u8], zone: &StoredZone) -> usize {
    stored_key.len() + zone.apex.len() + 64
}

fn key_invalid(err: key::KeyError) -> StoreError {
    StoreError::Key(err)
}

/// Validate a mutation against the current dataset and build its durable
/// batch (plus the metadata bump) without cloning or recounting the
/// dataset: record counts and estimated bytes are adjusted by the single
/// affected entry's delta. `ReplaceAll` is the only whole-dataset path.
fn plan_mutation(
    current: &Dataset,
    current_estimated_bytes: usize,
    mutation: &Mutation,
    generation: u64,
) -> Result<PlannedCommit, StoreError> {
    let rules_generation = match mutation {
        Mutation::ReplaceAll(imported) => imported.rules_generation,
        _ => current.rules_generation,
    };
    let mut batch = WriteBatch::new();
    let mut new_record_count = current.record_count();
    let mut estimated: i128 = i128::try_from(current_estimated_bytes).unwrap_or(0);
    let changed_key;
    match mutation {
        Mutation::PutRecord(rrset) => {
            let stored_key = key::encode(NS_RRSET, 0, rrset.class, &rrset.name, rrset.rtype)
                .map_err(key_invalid)?;
            if let Some(old) = current.records.get(&stored_key) {
                estimated -= i128::try_from(rrset_entry_bytes(&stored_key, old)).unwrap_or(0);
            } else {
                new_record_count += 1;
            }
            estimated += i128::try_from(rrset_entry_bytes(&stored_key, rrset)).unwrap_or(0);
            changed_key = stored_key.clone();
            batch.insert(stored_key, encode_rrset_value(rrset));
        }
        Mutation::DeleteRecord { name, rtype, class } => {
            let stored_key = key::encode(NS_RRSET, 0, *class, name, *rtype).map_err(key_invalid)?;
            let Some(old) = current.records.get(&stored_key) else {
                return Err(StoreError::NotFound(format!(
                    "{name} type {rtype} class {class}"
                )));
            };
            new_record_count -= 1;
            estimated -= i128::try_from(rrset_entry_bytes(&stored_key, old)).unwrap_or(0);
            changed_key = stored_key.clone();
            batch.remove(stored_key);
        }
        Mutation::AddZone(zone) => {
            let stored_key =
                key::encode(NS_ZONE, 0, zone.class, &zone.apex, 6).map_err(key_invalid)?;
            if current.zones.contains_key(&stored_key) {
                return Err(StoreError::FailedPrecondition(format!(
                    "zone {} already exists",
                    zone.apex
                )));
            }
            estimated += i128::try_from(zone_entry_bytes(&stored_key, zone)).unwrap_or(0);
            changed_key = stored_key.clone();
            batch.insert(stored_key, encode_zone_value(zone));
        }
        Mutation::DeleteZone { apex, class } => {
            let stored_key = key::encode(NS_ZONE, 0, *class, apex, 6).map_err(key_invalid)?;
            let Some(old) = current.zones.get(&stored_key) else {
                return Err(StoreError::NotFound(format!("zone {apex}")));
            };
            let prefix = key::encode_prefix(NS_RRSET, 0, *class, apex).map_err(key_invalid)?;
            if current
                .records
                .range(prefix.clone()..)
                .next()
                .is_some_and(|(stored_key, _)| stored_key.starts_with(&prefix))
            {
                return Err(StoreError::FailedPrecondition(format!(
                    "zone {apex} still contains records"
                )));
            }
            estimated -= i128::try_from(zone_entry_bytes(&stored_key, old)).unwrap_or(0);
            changed_key = stored_key.clone();
            batch.remove(stored_key);
        }
        Mutation::ReplaceAll(imported) => {
            let mut replacement = (**imported).clone();
            replacement.generation = generation;
            let batch = build_batch(current, &replacement, generation, rules_generation)?;
            return Ok(PlannedCommit {
                changed_key: Vec::new(),
                batch,
                new_record_count: imported.record_count(),
                new_estimated_bytes: imported.estimated_bytes(),
            });
        }
    }
    batch.insert(
        META_KEY.to_vec(),
        encode_metadata(generation, rules_generation),
    );
    let new_estimated_bytes =
        usize::try_from(estimated).map_err(|_| invalid("estimated dataset size underflow"))?;
    Ok(PlannedCommit {
        changed_key,
        batch,
        new_record_count,
        new_estimated_bytes,
    })
}

/// Apply a prevalidated mutation to the in-memory dataset in place. Every
/// fallible step (key encoding, existence checks) already ran in
/// `plan_mutation`, so this cannot fail for a planned mutation.
fn apply_mutation(
    dataset: &mut Dataset,
    mutation: Mutation,
    generation: u64,
) -> Result<(), StoreError> {
    match mutation {
        Mutation::PutRecord(rrset) => {
            dataset.put(rrset).map_err(StoreError::Key)?;
        }
        Mutation::DeleteRecord { name, rtype, class } => {
            let removed = dataset
                .delete(&name, rtype, class)
                .map_err(StoreError::Key)?;
            if !removed {
                return Err(StoreError::NotFound(format!(
                    "{name} type {rtype} class {class}"
                )));
            }
        }
        Mutation::AddZone(zone) => {
            dataset.put_zone(zone).map_err(StoreError::Key)?;
        }
        Mutation::DeleteZone { apex, class } => {
            let removed = dataset.delete_zone(&apex, class).map_err(StoreError::Key)?;
            if !removed {
                return Err(StoreError::NotFound(format!("zone {apex}")));
            }
        }
        Mutation::ReplaceAll(imported) => {
            dataset.records = imported.records;
            dataset.zones = imported.zones;
            dataset.rules_generation = imported.rules_generation;
        }
    }
    dataset.generation = generation;
    Ok(())
}

/// Build the write batch that turns `old` into `new` (bulk replacement
/// only, used by import): changed RRsets and zones are inserted, vanished
/// keys removed, and the metadata generation bump rides in the same
/// atomic batch.
fn build_batch(
    old: &Dataset,
    new: &Dataset,
    generation: u64,
    rules_generation: u64,
) -> Result<WriteBatch, StoreError> {
    let mut batch = WriteBatch::new();
    for (stored_key, rrset) in &new.records {
        if old.records.get(stored_key) != Some(rrset) {
            batch.insert(stored_key.clone(), encode_rrset_value(rrset));
        }
    }
    for stored_key in old.records.keys() {
        if !new.records.contains_key(stored_key) {
            batch.remove(stored_key.clone());
        }
    }
    for (stored_key, zone) in &new.zones {
        if old.zones.get(stored_key) != Some(zone) {
            batch.insert(stored_key.clone(), encode_zone_value(zone));
        }
    }
    for stored_key in old.zones.keys() {
        if !new.zones.contains_key(stored_key) {
            batch.remove(stored_key.clone());
        }
    }
    batch.insert(
        META_KEY.to_vec(),
        encode_metadata(generation, rules_generation),
    );
    Ok(batch)
}

/// Load the complete dataset from the tree at `seqno`.
fn load_dataset(
    tree: &AnyTree,
    seqno: SeqNo,
    options: &StoreOptions,
) -> Result<Dataset, StoreError> {
    let mut left = options.max_dataset_bytes;
    let mut dataset = Dataset::default();
    if let Some(metadata) = tree.get(META_KEY, seqno)? {
        if metadata.len() as u64 > left {
            return Err(StoreError::ResourceExhausted(
                "LSM metadata byte limit".into(),
            ));
        }
        let (generation, rules_generation) = decode_metadata(&metadata)?;
        dataset.generation = generation;
        dataset.rules_generation = rules_generation;
    }
    for guard in tree.prefix([NS_RRSET], seqno, None) {
        if dataset.record_count() >= options.max_records as usize {
            return Err(StoreError::ResourceExhausted("LSM record limit".into()));
        }
        let (stored_key, value) = guard.into_inner()?;
        if (stored_key.len() + value.len()) as u64 > left {
            return Err(StoreError::ResourceExhausted("LSM byte limit".into()));
        }
        let decoded = key::decode(&stored_key)
            .map_err(|err| invalid(format!("stored RRset key is invalid: {}", err.0)))?;
        if decoded.namespace != NS_RRSET
            || decoded.view != 0
            || dataset.records.contains_key(stored_key.as_ref())
        {
            return Err(invalid("RRset scan returned a non-RRset key"));
        }
        let allocation = snapshot::rdata_cost(&value, 3)?;
        left = left
            .checked_sub((stored_key.len() + 96 + decoded.name.len()) as u64 + allocation)
            .ok_or_else(|| StoreError::ResourceExhausted("LSM RRset byte limit".into()))?;
        let (ttl, rdatas, flags) = decode_rrset_value(&value)?;
        let record = StoredRrset {
            name: decoded.name,
            rtype: decoded.rtype,
            class: decoded.class,
            ttl,
            rdatas,
            flags,
        };
        validate_rrset(&record)?;
        dataset.put(record).map_err(StoreError::Key)?;
    }
    for guard in tree.prefix([NS_ZONE], seqno, None) {
        let (stored_key, value) = guard.into_inner()?;
        if (stored_key.len() + value.len()) as u64 > left {
            return Err(StoreError::ResourceExhausted("LSM byte limit".into()));
        }
        let decoded = key::decode(&stored_key)
            .map_err(|err| invalid(format!("stored zone key is invalid: {}", err.0)))?;
        if decoded.namespace != NS_ZONE
            || decoded.view != 0
            || decoded.rtype != 6
            || dataset.zones.contains_key(stored_key.as_ref())
        {
            return Err(invalid("zone scan returned a non-zone key"));
        }
        left = left
            .checked_sub((stored_key.len() + 64 + decoded.name.len()) as u64)
            .ok_or_else(|| StoreError::ResourceExhausted("LSM zone byte limit".into()))?;
        let (apex, serial, authoritative, flags) = decode_zone_value(&value)?;
        if apex != decoded.name {
            return Err(invalid(format!(
                "zone key {key:?} and value apex {apex:?} disagree",
                key = decoded.name
            )));
        }
        dataset
            .put_zone(StoredZone {
                apex,
                class: decoded.class,
                serial,
                authoritative,
                flags,
            })
            .map_err(StoreError::Key)?;
    }
    if dataset.generation == 0 && (!dataset.records.is_empty() || !dataset.zones.is_empty()) {
        return Err(invalid(
            "LSM tree has records but no database metadata generation",
        ));
    }
    Ok(dataset)
}

pub(super) fn validate_rrset(record: &StoredRrset) -> Result<(), StoreError> {
    let canonical = key::canonical_name(&record.name).map_err(StoreError::Key)?;
    if canonical != record.name {
        return Err(StoreError::InvalidArgument(format!(
            "record name {} is not canonical ({canonical})",
            record.name
        )));
    }
    if record.rtype == 0 {
        return Err(StoreError::InvalidArgument("record type 0".to_owned()));
    }
    if record.class == 0 {
        return Err(StoreError::InvalidArgument("record class 0".to_owned()));
    }
    if record.rdatas.is_empty() {
        return Err(StoreError::InvalidArgument(
            "RRset must contain at least one RDATA value".to_owned(),
        ));
    }
    if record.rdatas.len() > 256 {
        return Err(StoreError::InvalidArgument(
            "RRset has more than 256 values".to_owned(),
        ));
    }
    for value in &record.rdatas {
        if value.len() > 65_535 {
            return Err(StoreError::InvalidArgument(
                "RDATA value exceeds 65535 bytes".to_owned(),
            ));
        }
    }
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<(), StoreError> {
    let file = File::open(dir)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(dir: &Path) -> StoreOptions {
        StoreOptions {
            dir: dir.to_path_buf(),
            max_dataset_bytes: 2 * 1024 * 1024,
            max_records: 10_000,
            max_commits_per_minute: 0,
            min_free_bytes: 0,
        }
    }

    fn rrset(name: &str) -> StoredRrset {
        StoredRrset {
            name: name.to_owned(),
            rtype: 1,
            class: 1,
            ttl: 300,
            rdatas: vec![vec![192, 0, 2, 1]],
            flags: 0,
        }
    }

    #[test]
    fn refused_batch_does_not_require_reconciliation() {
        let dir = tempfile::tempdir().expect("dir");
        let (engine, _) = Engine::open(options(dir.path())).expect("open");
        let shared = SharedState::new(dir.path().to_owned());
        let mut batch = WriteBatch::new();
        batch.insert("duplicate", "value");
        batch.remove("duplicate");
        assert!(engine
            .inner
            .lock()
            .expect("lock")
            .install(engine.tree(), batch, engine.seqno.next(), 1)
            .is_err());
        for name in ["a.example", "b.example"] {
            engine
                .commit_mutation(&shared, None, Mutation::PutRecord(rrset(name)))
                .expect("commit");
        }
        let restored = engine.reload().expect("reload");
        assert_eq!((restored.generation, restored.record_count()), (2, 2));
        engine.shutdown();
    }

    #[test]
    fn pending_installed_batch_requires_reconciliation() {
        let dir = tempfile::tempdir().expect("dir");
        let (engine, _) = Engine::open(options(dir.path())).expect("open");
        let shared = SharedState::new(dir.path().to_owned());
        let mutation = Mutation::PutRecord(rrset("pending.example"));
        let plan = plan_mutation(&engine.dataset(), 0, &mutation, 1).expect("plan");
        let seq = engine.seqno.next();
        engine.inner.lock().expect("lock").pending = Some((seq, 1));
        engine.tree().apply_batch(plan.batch, seq).expect("apply");
        engine.tree().flush_active_memtable(0).expect("install");
        assert!(engine.commit_mutation(&shared, None, mutation).is_err());
        assert!(engine.flush().is_err());
        assert!(engine.compact().is_err());
        assert_eq!(engine.dataset().generation, 0);
        let restored = engine.reload().expect("recover");
        assert_eq!(restored.generation, 1);
        assert_eq!(restored.record_count(), 1);
        assert_eq!(
            engine.inner.lock().expect("lock").estimated_bytes,
            restored.estimated_bytes()
        );
        engine.shutdown();
        let reopened = Store::open(options(dir.path())).expect("reopen").store;
        assert_eq!(reopened.generation(), 1);
        assert_eq!(reopened.dataset().record_count(), 1);
        reopened.shutdown().expect("shutdown");
    }

    #[test]
    fn commit_survives_reopen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(options(dir.path())).expect("open").store;
        store.put_record(rrset("a.example"), None).expect("put");
        store.put_record(rrset("b.example"), None).expect("put");
        assert_eq!(store.generation(), 2);
        store.shutdown().expect("shutdown");
        let reopened = Store::open(options(dir.path())).expect("reopen").store;
        assert_eq!(reopened.generation(), 2);
        assert_eq!(reopened.dataset().record_count(), 2);
        assert!(reopened
            .get_record("a.example", 1, 1)
            .expect("get")
            .is_some());
        let has_snapshot_file = fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(Result::ok)
            .any(|entry| entry.file_name().to_string_lossy().ends_with(".snap"));
        assert!(
            !has_snapshot_file,
            "LSM directory must not contain snapshot generation files"
        );
    }

    #[test]
    fn expectation_mismatch_is_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(options(dir.path())).expect("open").store;
        let error = store
            .put_record(rrset("a.example"), Some(9))
            .expect_err("must fail");
        assert!(matches!(
            error,
            StoreError::GenerationMismatch {
                expected: 9,
                actual: 0
            }
        ));
        assert_eq!(store.generation(), 0);
    }

    #[test]
    fn delete_zone_requires_empty() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(options(dir.path())).expect("open").store;
        store.put_record(rrset("x.example"), None).expect("put");
        store
            .add_zone(
                StoredZone {
                    apex: "example".to_owned(),
                    class: 1,
                    serial: 1,
                    authoritative: true,
                    flags: 0,
                },
                None,
            )
            .expect("zone");
        let error = store
            .delete_zone("example", 1, None)
            .expect_err("must refuse");
        assert!(matches!(error, StoreError::FailedPrecondition(_)));
    }

    #[test]
    fn export_import_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(options(dir.path())).expect("open").store;
        store.put_record(rrset("a.example"), None).expect("put");
        let export_dir = tempfile::tempdir().expect("export");
        let path = export_dir.path().join("backup.dnxs");
        store.export(&path).expect("export");
        let other_dir = tempfile::tempdir().expect("other");
        let other = Store::open(options(other_dir.path())).expect("open").store;
        other.import(&path, None).expect("import");
        assert_eq!(other.dataset().record_count(), 1);
    }

    #[test]
    fn rate_limit_is_enforced() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut opts = options(dir.path());
        opts.max_commits_per_minute = 1;
        let store = Store::open(opts).expect("open").store;
        store.put_record(rrset("a.example"), None).expect("first");
        let error = store
            .put_record(rrset("b.example"), None)
            .expect_err("second");
        assert!(matches!(error, StoreError::ResourceExhausted(_)));
    }

    #[test]
    fn concurrent_commits_are_serialized_by_the_worker() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(Store::open(options(dir.path())).expect("open").store);
        let mut handles = Vec::new();
        for thread_index in 0..4 {
            let store = Arc::clone(&store);
            handles.push(std::thread::spawn(move || {
                for i in 0..5 {
                    let name = format!("t{thread_index}-{i}.example");
                    store.put_record(rrset(&name), None).expect("put");
                }
            }));
        }
        for handle in handles {
            handle.join().expect("commit thread");
        }
        assert_eq!(store.generation(), 20);
        assert_eq!(store.dataset().record_count(), 20);
        Arc::try_unwrap(store)
            .expect("sole owner")
            .shutdown()
            .expect("shutdown");
        let reopened = Store::open(options(dir.path())).expect("reopen").store;
        assert_eq!(reopened.generation(), 20);
        assert_eq!(reopened.dataset().record_count(), 20);
    }

    #[test]
    fn targeted_updates_track_estimated_bytes_and_caps() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut sizing = Dataset::default();
        sizing.put(rrset("a.example")).expect("size one rrset");
        let cap = sizing.estimated_bytes();
        let mut opts = options(dir.path());
        opts.max_dataset_bytes = cap as u64;
        let store = Store::open(opts).expect("open").store;
        store
            .put_record(rrset("a.example"), None)
            .expect("fits exactly at the cap");
        assert_eq!(store.dataset().estimated_bytes(), cap);

        let bigger = StoredRrset {
            rdatas: vec![vec![192, 0, 2, 1], vec![192, 0, 2, 2]],
            ..rrset("a.example")
        };
        let error = store
            .put_record(bigger, None)
            .expect_err("replacement over the cap must fail");
        assert!(matches!(error, StoreError::ResourceExhausted(_)));
        assert_eq!(store.generation(), 1, "rejected update must not commit");
        assert_eq!(
            store
                .get_record("a.example", 1, 1)
                .expect("get")
                .expect("old value retained")
                .rdatas
                .len(),
            1
        );

        store
            .delete_record("a.example", 1, 1, None)
            .expect("delete fits");
        assert_eq!(store.dataset().estimated_bytes(), 0);
        store
            .put_record(rrset("a.example"), None)
            .expect("fits again after delete freed the estimate");
    }

    #[test]
    fn wrong_canonical_name_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(options(dir.path())).expect("open").store;
        assert!(store.put_record(rrset("UPPER.example"), None).is_err());
    }
    #[test]
    fn class_independent_subtree_and_zone_cursors() {
        let dir = tempfile::tempdir().expect("dir");
        let store = Store::open(options(dir.path())).expect("open").store;
        for class in [1, 3] {
            let mut record = rrset("x.lan");
            record.class = class;
            store.put_record(record, None).expect("record");
            store
                .add_zone(
                    StoredZone {
                        apex: "Lan.".into(),
                        class,
                        serial: 1,
                        authoritative: true,
                        flags: 0,
                    },
                    None,
                )
                .expect("zone");
        }
        let (rows, next) = store.list_records(Some("LAN"), None, 1).expect("list");
        assert_eq!(rows[0].class, 1);
        assert_eq!(
            store
                .list_records(Some("lan"), next.as_deref(), 1)
                .expect("next")
                .0[0]
                .class,
            3
        );
        let (_, cursor) = store.list_zones(None, 1).expect("zones");
        let (zones, end) = store.list_zones(cursor.as_deref(), 1).expect("next");
        assert_eq!(zones[0].apex, "lan");
        assert_eq!(zones[0].class, 3);
        assert!(end.is_none());
        assert!(store.list_zones(Some(b"bad"), 1).is_err());
        store.reload().expect("reload");
    }
}
