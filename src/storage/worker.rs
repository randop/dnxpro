//! Dedicated storage worker thread (plan section 5.2, thread T1).
//!
//! The worker owns the Coordinode engine for its whole lifetime: it opens
//! the tree, reports startup completion back to the caller (which arms the
//! network reactors only after the report arrives), then executes every
//! commit, reload, verify, flush, compaction and export/import job from a
//! bounded queue, serially. Slow LSM flushes therefore never block the
//! network reactor or query workers; callers that mutate wait on a reply
//! channel from their own (control) thread.
//!
//! After each successful mutation the worker publishes the new dataset
//! into the shared snapshot slot *before* replying, so lock-free readers
//! (`Store::dataset`) observe the new generation without a queue hop.
//! Dropping the last `Store` handle disconnects the queue; the worker
//! then drops the engine (closing the tree) and exits, and `Store`'s
//! `Drop` joins it — a reopen of the same directory cannot race the
//! engine's directory lock.

use std::path::PathBuf;
use std::sync::mpsc::{channel, sync_channel, Receiver, SyncSender};
use std::sync::Arc;
use std::thread::JoinHandle;

use super::model::Dataset;
use super::store::{Engine, Mutation, SharedState, StoreError, StoreOptions};

/// Bounded job queue depth between the façade and the worker.
const QUEUE_CAPACITY: usize = 32;

/// Startup completion report sent back to the caller that opened the store.
pub(crate) struct StartupReport {
    /// Non-fatal conditions worth logging at startup. The loaded dataset
    /// itself was already published into the shared snapshot slot before
    /// this report was sent.
    pub warnings: Vec<String>,
}

/// One unit of storage work for the dedicated worker.
pub(crate) enum Job {
    /// Apply one targeted mutation durably and publish the new dataset.
    Commit {
        mutation: Mutation,
        expected_generation: Option<u64>,
        reply: std::sync::mpsc::Sender<Result<Arc<Dataset>, StoreError>>,
    },
    /// Re-read the dataset from the tree and publish it.
    Reload {
        reply: std::sync::mpsc::Sender<Result<Arc<Dataset>, StoreError>>,
    },
    /// Verify tree contents against the in-memory dataset.
    Verify {
        reply: std::sync::mpsc::Sender<Result<String, StoreError>>,
    },
    /// Flush the memtable and persist the flush manifest.
    Flush {
        reply: std::sync::mpsc::Sender<Result<(), StoreError>>,
    },
    /// Major compaction.
    Compact {
        reply: std::sync::mpsc::Sender<Result<(), StoreError>>,
    },
    /// Write a backup snapshot export file.
    Export {
        path: PathBuf,
        reply: std::sync::mpsc::Sender<Result<u64, StoreError>>,
    },
    /// Import a backup snapshot as a new durable generation.
    Import {
        path: PathBuf,
        expected_generation: Option<u64>,
        reply: std::sync::mpsc::Sender<Result<Arc<Dataset>, StoreError>>,
    },
}

/// Spawn the storage worker. Returns the job sender, the thread handle,
/// and the startup-report receiver (exactly one report is sent).
#[expect(
    clippy::expect_used,
    reason = "failing to spawn the storage worker is fatal at startup"
)]
pub(crate) fn spawn(
    options: StoreOptions,
    shared: Arc<SharedState>,
) -> (
    SyncSender<Job>,
    JoinHandle<()>,
    Receiver<Result<StartupReport, StoreError>>,
) {
    let (job_tx, job_rx) = sync_channel(QUEUE_CAPACITY);
    let (report_tx, report_rx) = channel();
    let handle = std::thread::Builder::new()
        .name("dnxpro-storage".to_owned())
        .spawn(move || run(options, shared, job_rx, report_tx))
        .expect("spawning the storage worker thread");
    (job_tx, handle, report_rx)
}

fn run(
    options: StoreOptions,
    shared: Arc<SharedState>,
    jobs: Receiver<Job>,
    report: std::sync::mpsc::Sender<Result<StartupReport, StoreError>>,
) {
    let (mut engine, warnings) = match Engine::open(options) {
        Ok(opened) => opened,
        Err(error) => {
            let _ = report.send(Err(error));
            return;
        }
    };
    shared.publish(engine.dataset(), engine.snapshot_bytes());
    let startup = StartupReport { warnings };
    if report.send(Ok(startup)).is_err() {
        return;
    }
    while let Ok(job) = jobs.recv() {
        execute(&mut engine, &shared, job);
    }
    // Queue disconnected (last Store handle dropped): engine drops here,
    // closing the tree and releasing its directory lock.
}

fn execute(engine: &mut Engine, shared: &SharedState, job: Job) {
    match job {
        Job::Commit {
            mutation,
            expected_generation,
            reply,
        } => {
            let result = engine.commit_mutation(expected_generation, mutation);
            if let Ok(dataset) = &result {
                shared.publish(Arc::clone(dataset), engine.snapshot_bytes());
            }
            let _ = reply.send(result);
        }
        Job::Reload { reply } => {
            let result = engine.reload();
            if let Ok(dataset) = &result {
                shared.publish(Arc::clone(dataset), engine.snapshot_bytes());
            }
            let _ = reply.send(result);
        }
        Job::Verify { reply } => {
            let _ = reply.send(engine.verify());
        }
        Job::Flush { reply } => {
            let result = engine.flush();
            if result.is_ok() {
                shared.publish_bytes(engine.snapshot_bytes());
            }
            let _ = reply.send(result);
        }
        Job::Compact { reply } => {
            let result = engine.compact();
            if result.is_ok() {
                shared.publish_bytes(engine.snapshot_bytes());
            }
            let _ = reply.send(result);
        }
        Job::Export { path, reply } => {
            let _ = reply.send(engine.export(&path));
        }
        Job::Import {
            path,
            expected_generation,
            reply,
        } => {
            let result = engine.import(&path, expected_generation);
            if let Ok(dataset) = &result {
                shared.publish(Arc::clone(dataset), engine.snapshot_bytes());
            }
            let _ = reply.send(result);
        }
    }
}
