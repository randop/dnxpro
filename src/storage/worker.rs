//! Storage worker thread T1 (plan section 5.2, file `storage/worker.rs`).
//!
//! The worker owns the engine and its ring-backed `FileOps`; the reactor
//! (T0) never blocks on the LSM. Requests travel over a bounded queue
//! (Mutex + Condvar); completions travel back over a second bounded queue
//! and wake T0 by writing an eventfd — through the worker's own ring, so
//! even the wake-up is io_uring (plan section 5.2).
//!
//! The engine compaction worker (T2 in the plan) is folded into this
//! thread: this build's commit path writes one merged segment per
//! generation, so compaction is inherently serialized with commits and a
//! third thread would only add scheduling on the single-core target
//! (AGENTS.md rule 6 caps threads at T0/T1/T2; two are used).

use crate::proto::storage::RrsetValue;
use crate::storage::engine::{Batch, Engine, Snapshot, StorageError};
use crate::storage::fs::UringFs;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

/// Pending requests bound (backpressure, AGENTS.md rule 18).
pub const REQUEST_CAP: usize = 8;
/// Completion queue bound.
pub const COMPLETION_CAP: usize = 64;
/// Default live-record cap for the whole dataset (plan section 3.4).
pub const DEFAULT_RECORD_CAP: usize = 10_000;
/// Worker-thread stack size, in bytes.
///
/// The previous 256 KiB sized the pre-`coordinode-lsm-tree` local engine.
/// Opening the real engine (tree recovery plus the initial synced flush
/// in `load_metadata`) needs more than 320 KiB of stack in a debug build
/// and aborted the daemon with a stack overflow at startup. 2 MiB gives
/// the flush/commit/snapshot paths several times that headroom and
/// matches the stack the engine integration tests run on; only the pages
/// actually touched count toward RSS.
const WORKER_STACK_BYTES: usize = 2 * 1024 * 1024;

/// Requests from T0 to the worker.
#[derive(Debug)]
pub enum StorageRequest {
    /// Apply a batch and durably commit it.
    Commit(Batch),
    /// Re-read the whole store and return a snapshot (cache rebuild).
    Reload,
}

/// Completions from the worker to T0.
#[derive(Debug)]
pub enum StorageCompletion {
    /// The worker opened the store; the initial snapshot follows.
    Started {
        /// Snapshot read at startup.
        snapshot: Snapshot,
    },
    /// A commit finished; the new snapshot follows.
    Committed {
        /// New generation.
        generation: u64,
        /// Snapshot after the commit.
        snapshot: Snapshot,
    },
    /// A snapshot finished (startup or cache flush).
    Reloaded {
        /// Snapshot read.
        snapshot: Snapshot,
    },
    /// The current commit failed, independently of reload requests.
    CommitFailed {
        /// Worker diagnostic.
        reason: String,
    },
    /// Startup or reload failed.
    Failed {
        /// Error text.
        reason: String,
    },
}

/// Shared queues between T0 and the worker.
#[derive(Debug, Default)]
struct Channels {
    requests: Mutex<VecDeque<StorageRequest>>,
    requests_cv: Condvar,
    completions: Mutex<VecDeque<StorageCompletion>>,
}

impl Channels {
    fn push_request(&self, request: StorageRequest) -> Result<(), StorageError> {
        let mut guard = self.requests.lock().expect("storage queue lock poisoned");
        if guard.len() >= REQUEST_CAP
            || self
                .completions
                .lock()
                .expect("storage queue lock poisoned")
                .len()
                >= COMPLETION_CAP - REQUEST_CAP - 1
        {
            return Err(StorageError::Unusable("storage request queue full".into()));
        }
        guard.push_back(request);
        self.requests_cv.notify_one();
        Ok(())
    }

    fn pop_request(&self, timeout: Duration) -> Option<StorageRequest> {
        let mut guard = self.requests.lock().expect("storage queue lock poisoned");
        if let Some(front) = guard.pop_front() {
            return Some(front);
        }
        let (guard, _res) = self
            .requests_cv
            .wait_timeout_while(guard, timeout, |q| q.is_empty())
            .expect("storage queue lock poisoned");
        let mut guard = guard;
        guard.pop_front()
    }

    fn push_completion(&self, completion: StorageCompletion) {
        let mut guard = self
            .completions
            .lock()
            .expect("storage queue lock poisoned");
        guard.push_back(completion);
    }

    fn drain_completions(&self) -> Vec<StorageCompletion> {
        let mut guard = self
            .completions
            .lock()
            .expect("storage queue lock poisoned");
        guard.drain(..).collect()
    }
}

/// The T0-side handle to the storage worker.
#[derive(Debug, Clone)]
pub struct StorageHandle {
    inner: Arc<Channels>,
    stop: Arc<AtomicBool>,
    join: Arc<Mutex<Option<std::thread::JoinHandle<()>>>>,
}

impl StorageHandle {
    /// Queues a commit.
    ///
    /// # Errors
    /// Returns a storage error when the request queue is full.
    pub fn submit_commit(&self, batch: Batch) -> Result<(), StorageError> {
        self.inner.push_request(StorageRequest::Commit(batch))
    }

    /// Queues a reload.
    ///
    /// # Errors
    /// Returns a storage error when the request queue is full.
    pub fn submit_reload(&self) -> Result<(), StorageError> {
        self.inner.push_request(StorageRequest::Reload)
    }

    /// Drains completions (called when the eventfd fired).
    #[must_use]
    pub fn drain_completions(&self) -> Vec<StorageCompletion> {
        self.inner.drain_completions()
    }

    /// Asks the worker to stop.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        self.inner.requests_cv.notify_all();
        if let Some(worker) = self.join.lock().expect("worker join lock poisoned").take() {
            worker.join().expect("storage worker panicked");
        }
    }

    /// Blocks until a completion arrives; used only during startup.
    #[must_use]
    pub fn wait_completion(&self, deadline: Duration) -> Option<StorageCompletion> {
        let start = std::time::Instant::now();
        loop {
            let completions = self.drain_completions();
            if let Some(first) = completions.into_iter().next() {
                return Some(first);
            }
            if start.elapsed() > deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// Spawns the storage worker for `dir`; returns the T0 handle. The
/// snapshot needed at startup is fetched by sending a `Reload` and waiting
/// for the completion.
///
/// # Errors
/// Returns a storage error when the worker cannot open the store.
pub fn spawn(dir: PathBuf, record_cap: usize, wake_fd: i32) -> Result<StorageHandle, StorageError> {
    let channels = Arc::new(Channels::default());
    let stop = Arc::new(AtomicBool::new(false));

    let handle = StorageHandle {
        inner: Arc::clone(&channels),
        stop: Arc::clone(&stop),
        join: Arc::default(),
    };

    let worker_channels = Arc::clone(&channels);
    let worker_stop = Arc::clone(&stop);
    let worker = std::thread::Builder::new()
        .name("dnxpro-storage".into())
        .stack_size(WORKER_STACK_BYTES)
        .spawn(move || {
            // The ring and the engine are created on this thread: rings
            // are per-thread and !Send by design (AGENTS.md rule 5).
            // A second small ring signals the reactor when completions are
            // queued (the write crosses the ring, plan section 5.2).
            let wake = match crate::io::file::BlockingRing::new() {
                Ok(wake) => wake,
                Err(e) => {
                    worker_channels.push_completion(StorageCompletion::Failed {
                        reason: e.to_string(),
                    });
                    return;
                }
            };
            let io = match UringFs::new() {
                Ok(io) => io,
                Err(e) => {
                    worker_channels.push_completion(StorageCompletion::Failed {
                        reason: e.to_string(),
                    });
                    return;
                }
            };
            let engine = match Engine::open(&dir, Box::new(io), record_cap) {
                Ok(engine) => engine,
                Err(e) => {
                    worker_channels.push_completion(StorageCompletion::Failed {
                        reason: e.to_string(),
                    });
                    return;
                }
            };
            // Signal startup with the initial snapshot so the caller can
            // build its RAM index without a second round trip.
            match engine.snapshot() {
                Ok(snapshot) => {
                    worker_channels.push_completion(StorageCompletion::Started { snapshot })
                }
                Err(e) => worker_channels.push_completion(StorageCompletion::Failed {
                    reason: e.to_string(),
                }),
            };
            run_worker(engine, worker_channels, worker_stop, wake_fd, wake);
        })
        .map_err(|e| StorageError::Unusable(format!("spawn storage worker: {e}")))?;

    // The caller (daemon startup) waits for the Started/Failed completion
    // itself; spawn only wires the worker. Drain-once semantics in spawn
    // would swallow the caller's snapshot.
    *handle.join.lock().expect("worker join lock poisoned") = Some(worker);
    Ok(handle)
}

fn run_worker(
    mut engine: Engine,
    channels: Arc<Channels>,
    stop: Arc<AtomicBool>,
    wake_fd: i32,
    mut wake: crate::io::file::BlockingRing,
) {
    loop {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let Some(request) = channels.pop_request(Duration::from_millis(500)) else {
            continue;
        };
        let completion = match request {
            StorageRequest::Commit(batch) => match engine.commit(&batch) {
                Ok(generation) => match engine.snapshot() {
                    Ok(snapshot) => StorageCompletion::Committed {
                        generation,
                        snapshot,
                    },
                    Err(e) => StorageCompletion::CommitFailed {
                        reason: e.to_string(),
                    },
                },
                Err(e) => StorageCompletion::CommitFailed {
                    reason: e.to_string(),
                },
            },
            StorageRequest::Reload => match engine.snapshot() {
                Ok(snapshot) => StorageCompletion::Reloaded { snapshot },
                Err(e) => StorageCompletion::Failed {
                    reason: e.to_string(),
                },
            },
        };
        channels.push_completion(completion);
        // The completion is queued exactly once. Retry only its notification.
        while let Err(error) = wake.write_eventfd(wake_fd) {
            if stop.load(Ordering::Acquire) {
                break;
            }
            use std::io::Write as _;
            let _ = writeln!(std::io::stderr(), "storage notification failed: {error}");
            let _guard = channels
                .requests_cv
                .wait_timeout(
                    channels
                        .requests
                        .lock()
                        .expect("storage queue lock poisoned"),
                    Duration::from_millis(100),
                )
                .expect("storage queue lock poisoned");
        }
    }
}

/// Rebuilds a [`RrsetValue`] with the same stored fields (test helper; the
/// generation stamp no longer rides in the value — it lives in
/// `DatabaseMetadata`, plan 9.3).
#[must_use]
pub fn restamp(value: &RrsetValue, _generation: u64) -> RrsetValue {
    value.clone()
}
