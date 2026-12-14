//! Shared server state reachable from both the DNS pipeline and the
//! control plane (single-threaded on T0; `Rc<RefCell<Shared>>` is internal
//! wiring, not a public signature, per AGENTS.md).
//!
//! Mutation requests are accumulated into one pending batch flushed on
//! the group window (plan section 9.6) so several admin edits become one
//! durable commit instead of N full-dataset flushes.

use crate::core::cache::AdminCache;
use crate::core::config::{Config, ConfigError, LogLevel};
use crate::core::log::LogRing;
use crate::core::metrics::Metrics;
use crate::core::resolver::upstream::UpstreamTable;
use crate::log_error;
use crate::log_info;
use crate::proto::control::Code;
use crate::proto::storage::{RrsetValue, ZoneMetadata};
use crate::storage::{Batch, StorageHandle};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Group window for batching admin edits into one commit (plan 9.6).
pub const GROUP_WINDOW: Duration = Duration::from_millis(250);

/// Peer authorization roles (plan section 7.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Read-only.
    Read,
    /// Full control.
    Admin,
}

impl Role {
    /// Whether this role covers `need`.
    #[must_use]
    pub fn allows(&self, need: Role) -> bool {
        matches!((self, need), (Role::Admin, Role::Admin) | (_, Role::Read))
    }
}

/// Which deferred control reply a parked request is waiting for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParkedKind {
    /// A record put (RecordResponse with changed=true).
    RecordPut,
    /// A record delete.
    RecordDelete,
    /// A zone put (ZoneResponse with changed=true).
    ZonePut,
    /// A zone delete.
    ZoneDelete,
}

/// One parked control reply waiting for the durable commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParkedReply {
    /// Control connection fd to answer.
    pub conn_fd: i32,
    /// Unique for the lifetime of the originating connection.
    pub conn_id: u64,
    /// Request id to echo.
    pub request_id: u64,
    /// The deferred response shape.
    pub kind: ParkedKind,
}

/// The pending commit batch with its parked replies.
#[derive(Debug)]
pub struct PendingCommit {
    /// The batch under construction.
    pub batch: Batch,
    /// Replies deferred until the commit lands.
    pub parked: Vec<ParkedReply>,
    /// When the group window expires.
    pub deadline: Instant,
}

impl PendingCommit {
    /// A fresh pending commit starting its window.
    pub fn new() -> Self {
        PendingCommit {
            batch: Batch::new(),
            parked: Vec::new(),
            deadline: Instant::now() + GROUP_WINDOW,
        }
    }
}

impl Default for PendingCommit {
    fn default() -> Self {
        Self::new()
    }
}

/// Shared mutable state of the running server.
pub struct Shared {
    /// The admin read cache (whole dataset, plan 8.6).
    pub cache: AdminCache,
    /// Current configuration.
    pub config: Config,
    /// Counters.
    pub metrics: Metrics,
    /// Upstream health table.
    pub upstreams: UpstreamTable,
    /// Storage worker handle.
    pub storage: StorageHandle,
    /// Bounded RAM log ring.
    pub log: LogRing,
    /// Server start time.
    pub started: Instant,
    /// Config file path (reload source).
    pub config_path: Option<PathBuf>,
    /// Detected io_uring tier label.
    pub ring_tier: String,
    /// In-flight queries (updated by the server).
    pub in_flight: u32,
    /// Shutdown requested via control protocol.
    shutdown_requested: bool,
    /// Pending commit batch with parked replies (group window).
    pending: Option<PendingCommit>,
    submitted: Option<PendingCommit>,
    awaiting_publication: bool,
    unpublished: Option<crate::storage::Snapshot>,
    pub(crate) drained: bool,
}

impl Shared {
    /// Creates the shared state.
    #[must_use]
    pub fn new(
        cache: AdminCache,
        config: Config,
        storage: StorageHandle,
        log: LogRing,
        ring_tier: String,
    ) -> Self {
        let config_path = config_path_of(&config);
        Shared {
            cache,
            upstreams: UpstreamTable::from_config(&config),
            config,
            metrics: Metrics::default(),
            storage,
            log,
            started: Instant::now(),
            config_path,
            ring_tier,
            in_flight: 0,
            shutdown_requested: false,
            pending: None,
            submitted: None,
            unpublished: None,
            awaiting_publication: false,
            drained: false,
        }
    }

    /// Whether shutdown was requested.
    #[must_use]
    pub fn shutdown_requested(&self) -> bool {
        self.shutdown_requested
    }

    /// Requests shutdown (control protocol path).
    pub fn request_shutdown(&mut self) {
        self.shutdown_requested = true;
        log_info!(self.log, "shutdown requested via control protocol");
    }

    /// Reloads the configuration file (SIGHUP path; upstream and policy
    /// fields apply, listener bindings need a restart).
    ///
    /// # Errors
    /// Returns a config error when the file cannot be re-read or fails
    /// validation; the running config stays unchanged in that case.
    pub fn reload_config(&mut self) -> Result<(), ConfigError> {
        let Some(path) = self.config_path.clone() else {
            return Ok(());
        };
        let text = crate::io::file::read_text(&path)
            .map_err(|e| ConfigError::Invalid(format!("read {}: {e}", path.display())))?;
        let fresh = Config::parse(&text)?;
        let old = &self.config;
        if fresh.store_path != old.store_path
            || fresh.record_cap != old.record_cap
            || fresh.listeners != old.listeners
            || fresh.control_path != old.control_path
            || fresh.upstream_pool != old.upstream_pool
            || fresh.max_inflight != old.max_inflight
            || fresh.require_ubifs != old.require_ubifs
        {
            return Err(ConfigError::Invalid("store_path, record_cap, listeners, control path, pool, max_inflight and filesystem policy require restart".into()));
        }
        self.config = fresh.clone();
        self.upstreams = UpstreamTable::from_config(&fresh);
        log_info!(self.log, "config reloaded from {}", path.display());
        Ok(())
    }

    /// The pending commit, if a group window is open.
    #[must_use]
    pub fn pending(&self) -> Option<&PendingCommit> {
        self.pending.as_ref()
    }

    /// Whether the pending batch should flush now (window expired or
    /// batch full).
    #[must_use]
    pub fn pending_should_flush(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|pending| Instant::now() >= pending.deadline || pending.batch.len() >= 32)
    }

    /// Flushes the pending batch to the storage worker.
    ///
    /// # Errors
    /// Returns a storage error when the worker queue rejects the batch.
    pub fn flush_pending(&mut self) -> Result<(), crate::storage::StorageError> {
        if self.submitted.is_some() {
            return Ok(());
        }
        if let Some(pending) = self.pending.as_ref().filter(|p| !p.batch.is_empty()) {
            self.storage.submit_commit(pending.batch.clone())?;
            self.submitted = self.pending.take();
        }
        Ok(())
    }
    pub(crate) fn reject_pending(&mut self) -> Vec<ParkedReply> {
        self.pending.take().map(|p| p.parked).unwrap_or_default()
    }
    pub(crate) fn busy(&self) -> bool {
        self.submitted.is_some()
    }
    pub(crate) fn needs_publish(&self) -> bool {
        self.awaiting_publication
    }
    pub(crate) fn retry_publish(&mut self) -> (Vec<ParkedReply>, Code) {
        if !std::mem::take(&mut self.awaiting_publication) {
            return (vec![], Code::OK);
        }
        let Some(snapshot) = self.unpublished.take() else {
            return (vec![], Code::OK);
        };
        let code = if let Err(error) = self.swap_cache(&snapshot) {
            log_error!(
                self.log,
                "generation {} durable but not published: {error}",
                snapshot.generation
            );
            self.unpublished = Some(snapshot);
            Code::UNAVAILABLE
        } else {
            self.metrics.cache_rebuilds += 1;
            Code::OK
        };
        (self.take_parked(), code)
    }
    pub(crate) fn apply_completion(
        &mut self,
        completion: crate::storage::StorageCompletion,
    ) -> (Vec<ParkedReply>, Code) {
        use crate::storage::StorageCompletion as Completion;
        match completion {
            Completion::Committed { snapshot, .. } => {
                self.metrics.commits += 1;
                self.unpublished = None;
                if let Err(error) = self.swap_cache(&snapshot) {
                    log_error!(
                        self.log,
                        "committed generation {} awaiting publication: {error}",
                        snapshot.generation
                    );
                    self.unpublished = Some(snapshot);
                    self.awaiting_publication = true;
                } else {
                    self.metrics.cache_rebuilds += 1;
                    return (self.take_parked(), Code::OK);
                }
            }
            Completion::CommitFailed { reason } => {
                log_error!(self.log, "commit failed: {reason}");
                self.metrics.commit_rejected += 1;
                return (self.take_parked(), Code::INTERNAL);
            }
            Completion::Failed { reason } => {
                log_error!(self.log, "reload failed: {reason}");
            }
            Completion::Started { snapshot } | Completion::Reloaded { snapshot } => {
                if let Err(error) = self.swap_cache(&snapshot) {
                    log_error!(self.log, "reload rebuild failed: {error}");
                } else {
                    self.metrics.cache_rebuilds += 1;
                    if self
                        .unpublished
                        .as_ref()
                        .is_some_and(|s| s.generation <= self.cache.generation())
                    {
                        self.unpublished = None;
                        if std::mem::take(&mut self.awaiting_publication) {
                            return (self.take_parked(), Code::OK);
                        }
                    }
                }
            }
        }
        (vec![], Code::OK)
    }
    fn take_parked(&mut self) -> Vec<ParkedReply> {
        self.submitted.take().map(|p| p.parked).unwrap_or_default()
    }
    fn swap_cache(&mut self, snapshot: &crate::storage::Snapshot) -> Result<(), String> {
        let locals =
            crate::core::local::load_all(&self.config).map_err(|error| error.to_string())?;
        let rebuilt =
            AdminCache::from_snapshot(snapshot, locals).map_err(|error| error.to_string())?;
        self.cache = rebuilt;
        Ok(())
    }

    /// Submits a record put through the group window.
    ///
    /// # Errors
    /// Returns a control code for storage failures.
    pub fn submit_record_put(
        &mut self,
        zone: &str,
        name: &str,
        rtype: u16,
        class: u16,
        value: &RrsetValue,
    ) -> Result<ParkedKind, Code> {
        {
            let mut edit = Batch::new();
            crate::storage::repo::rrset::put(&mut edit, name, rtype, class, value)
                .map_err(|_| Code::INTERNAL)?;
            // Ensure the containing zone exists in the catalog (default
            // flags: a miss is forwarded, plan D-22).
            let apex =
                crate::storage::key::name_to_wire(zone).map_err(|_| Code::INVALID_ARGUMENT)?;
            let zone_default = ZoneMetadata {
                schema_version: crate::proto::storage::SCHEMA_VERSION,
                dns_class: 1,
                serial: 0,
                flags: 0,
                canonical_apex_wire: apex,
                ..ZoneMetadata::default()
            };
            let key = crate::storage::key::zone_key(zone).map_err(|_| Code::INVALID_ARGUMENT)?;
            let exists =
                self.pending
                    .iter()
                    .chain(self.submitted.iter())
                    .find_map(|p| {
                        p.batch.ops().iter().rev().find_map(|op| match op {
                            crate::storage::engine::BatchOp::Put { key: k, .. } if *k == key => {
                                Some(true)
                            }
                            crate::storage::engine::BatchOp::Delete { key: k } if *k == key => {
                                Some(false)
                            }
                            _ => None,
                        })
                    })
                    .unwrap_or_else(|| {
                        if let Some(snapshot) = &self.unpublished {
                            return snapshot.zones.iter().any(|z| {
                                z.canonical_apex_wire == zone_default.canonical_apex_wire
                            });
                        }
                        self.cache
                            .zone_table()
                            .iter()
                            .any(|z| z.zone.eq_ignore_ascii_case(zone.trim_end_matches('.')))
                    });
            if !exists {
                crate::storage::repo::zone::put(&mut edit, &zone_default)
                    .map_err(|_| Code::INTERNAL)?;
            }
            let size = self
                .pending
                .as_ref()
                .map_or(0, |p| p.batch.encoded_size())
                .saturating_add(edit.encoded_size());
            if size > 256 * 1024 {
                return Err(Code::RESOURCE_EXHAUSTED);
            }
            self.pending
                .get_or_insert_with(PendingCommit::new)
                .batch
                .append(edit);
        }
        Ok(ParkedKind::RecordPut)
    }

    /// Submits a record delete through the group window.
    ///
    /// # Errors
    /// Returns a control code for storage failures.
    pub fn submit_record_delete(
        &mut self,
        name: &str,
        rtype: u16,
        class: u16,
    ) -> Result<ParkedKind, Code> {
        {
            let pending = self.pending.get_or_insert_with(PendingCommit::new);
            crate::storage::repo::rrset::delete(&mut pending.batch, name, rtype, class)
                .map_err(|_| Code::INTERNAL)?;
        }
        Ok(ParkedKind::RecordDelete)
    }

    /// Submits a zone put through the group window.
    ///
    /// # Errors
    /// Returns a control code for storage failures.
    pub fn submit_zone_put(&mut self, metadata: &ZoneMetadata) -> Result<ParkedKind, Code> {
        {
            let pending = self.pending.get_or_insert_with(PendingCommit::new);
            crate::storage::repo::zone::put(&mut pending.batch, metadata)
                .map_err(|_| Code::INTERNAL)?;
        }
        Ok(ParkedKind::ZonePut)
    }

    /// Submits a zone delete through the group window.
    ///
    /// # Errors
    /// Returns a control code for storage failures.
    pub fn submit_zone_delete(&mut self, zone: &str) -> Result<ParkedKind, Code> {
        {
            let pending = self.pending.get_or_insert_with(PendingCommit::new);
            crate::storage::repo::zone::delete(&mut pending.batch, zone)
                .map_err(|_| Code::INTERNAL)?;
        }
        Ok(ParkedKind::ZoneDelete)
    }

    /// Records the parked reply for the commit path (called by the server
    /// after `dispatch` returned `Deferred`).
    pub fn park_reply(&mut self, park: ParkedReply) {
        let pending = self.pending.get_or_insert_with(PendingCommit::new);
        pending.parked.push(park);
    }

    /// Sets the runtime log level from a control `log` request.
    pub fn set_log_level(&mut self, level: LogLevel) {
        self.config.log_level = level;
        log_info!(self.log, "log level set to {level:?}");
    }
}

fn config_path_of(_config: &Config) -> Option<PathBuf> {
    // The daemon records its config path from argv at startup; Shared
    // receives it via `set_config_path`.
    None
}

impl Shared {
    /// Records the config file path for reloads.
    pub fn set_config_path(&mut self, path: &Path) {
        self.config_path = Some(path.to_path_buf());
    }
}
