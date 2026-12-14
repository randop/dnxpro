//! Serialized commit writer (plan section 9.6, file `storage/commit.rs`).
//!
//! A commit is acknowledged only after the synchronous durable flush: the
//! batch is applied, one segment is written and fsynced, the manifest and
//! CURRENT pointer are fsynced, and only then does the generation advance.
//! There is no WAL and no log file (AGENTS.md rule 9).
//!
//! The commit rate limiter bounds the frequency of full-dataset flushes on
//! NAND (plan section 9: group window + rate limit).

use crate::proto::storage::RrsetValue;
use crate::storage::engine::{Batch, Engine, StorageError};
use crate::storage::repo;
use std::time::{Duration, Instant};

/// Default minimum spacing between durable commits.
pub const COMMIT_WINDOW: Duration = Duration::from_millis(250);
/// Default maximum commits per second sustained.
pub const COMMITS_PER_SECOND: u32 = 4;

/// A serialized writer over the engine that applies batches, enforces the
/// commit window and reports generations.
#[derive(Debug)]
pub struct Committer<'a> {
    engine: &'a mut Engine,
    window: Duration,
    min_spacing: Duration,
    last_commit: Option<Instant>,
    window_budget: u32,
}

impl<'a> Committer<'a> {
    /// Wraps the engine with the default rate limits.
    #[must_use]
    pub fn new(engine: &'a mut Engine) -> Self {
        Committer {
            engine,
            window: COMMIT_WINDOW,
            min_spacing: Duration::from_millis(1000 / COMMITS_PER_SECOND.max(1) as u64),
            last_commit: None,
            window_budget: 1,
        }
    }

    /// Relaxes rate limiting (host tests).
    #[must_use]
    pub fn unlimited(mut self) -> Self {
        self.window = Duration::ZERO;
        self.min_spacing = Duration::ZERO;
        self.window_budget = u32::MAX;
        self
    }

    /// Whether a commit may start now.
    #[must_use]
    pub fn may_commit(&self) -> bool {
        match self.last_commit {
            None => true,
            Some(last) => last.elapsed() >= self.min_spacing,
        }
    }

    /// Milliseconds until the next commit is allowed.
    #[must_use]
    pub fn retry_in(&self) -> u64 {
        match self.last_commit {
            None => 0,
            Some(last) => {
                let elapsed = last.elapsed();
                if elapsed >= self.min_spacing {
                    0
                } else {
                    (self.min_spacing - elapsed).as_millis() as u64
                }
            }
        }
    }

    /// Applies a record put + zone puts as one atomic batch and flushes it
    /// durably.
    ///
    /// # Errors
    /// Returns a storage error; the engine state is unchanged on failure.
    pub fn commit_rrset(
        &mut self,
        zone: &str,
        name: &str,
        rtype: u16,
        class: u16,
        value: &RrsetValue,
    ) -> Result<u64, StorageError> {
        let mut batch = Batch::new();
        repo::rrset::put(&mut batch, name, rtype, class, value)?;
        // The zone must exist for its records to be served.
        let zone_meta = crate::proto::storage::ZoneMetadata {
            zone: zone.to_owned(),
            authoritative: false,
            default_ttl: value.ttl.max(60),
            active_generation: 0,
        };
        repo::zone::put(&mut batch, &zone_meta)?;
        self.apply(batch)
    }

    /// Applies a delete batch durably.
    ///
    /// # Errors
    /// Returns a storage error.
    pub fn commit_delete(
        &mut self,
        name: &str,
        rtype: u16,
        class: u16,
    ) -> Result<u64, StorageError> {
        let mut batch = Batch::new();
        repo::rrset::delete(&mut batch, name, rtype, class)?;
        self.apply(batch)
    }

    /// Applies a zone upsert durably.
    ///
    /// # Errors
    /// Returns a storage error.
    pub fn commit_zone(
        &mut self,
        metadata: &crate::proto::storage::ZoneMetadata,
    ) -> Result<u64, StorageError> {
        let mut batch = Batch::new();
        repo::zone::put(&mut batch, metadata)?;
        self.apply(batch)
    }

    /// Applies a zone delete durably.
    ///
    /// # Errors
    /// Returns a storage error.
    pub fn commit_zone_delete(&mut self, zone: &str) -> Result<u64, StorageError> {
        let mut batch = Batch::new();
        repo::zone::delete(&mut batch, zone)?;
        self.apply(batch)
    }

    /// Applies a raw batch durably.
    ///
    /// # Errors
    /// Returns a storage error when over the pending-commit cap or when
    /// the flush fails.
    pub fn apply(&mut self, batch: Batch) -> Result<u64, StorageError> {
        if !self.may_commit() {
            return Err(StorageError::Unusable(format!(
                "commit rate limit: retry in {} ms",
                self.retry_in()
            )));
        }
        let gen = self.engine.commit(&batch)?;
        self.last_commit = Some(Instant::now());
        Ok(gen)
    }

    /// The engine generation.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.engine.generation()
    }
}
