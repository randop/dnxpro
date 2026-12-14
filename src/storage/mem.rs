//! In-memory storage for core unit tests (plan section 9, `mem.rs`).
//!
//! `MemStorage` mirrors the worker's request/completion flow without any
//! thread or ring so `src/core` unit tests run deterministically; the
//! parity test in `tests/lsm_storage.rs` proves the real engine and the
//! memory view agree on snapshots for the same batch sequence.

use crate::proto::storage::{RrsetValue, StorageMessage, ZoneMetadata};
use crate::storage::engine::{Batch, Snapshot, StorageError};
use crate::storage::key;
use std::collections::BTreeMap;

/// The in-memory store.
#[derive(Debug, Default, Clone)]
pub struct MemStorage {
    data: BTreeMap<Vec<u8>, Vec<u8>>,
    generation: u64,
}

impl MemStorage {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Applies the batch and advances the generation.
    ///
    /// # Errors
    /// Returns a storage error on key/codec failure.
    pub fn commit(&mut self, batch: &Batch) -> Result<u64, StorageError> {
        self.generation = self.generation.saturating_add(1);
        for op in batch_ops(batch) {
            match op {
                Op::Put(key, value) => {
                    self.data.insert(key, value);
                }
                Op::Delete(key) => {
                    self.data.remove(&key);
                }
            }
        }
        Ok(self.generation)
    }

    /// A snapshot equivalent in shape to the engine's.
    ///
    /// # Errors
    /// Returns a storage error on codec failure.
    pub fn snapshot(&self) -> Result<Snapshot, StorageError> {
        let mut out = Snapshot {
            generation: self.generation,
            zones: Vec::new(),
            rrsets: Vec::new(),
        };
        for (key, value) in &self.data {
            match key::decode(key)? {
                key::KeyKind::Rrset { name, rtype, class } => {
                    out.rrsets
                        .push((name, rtype, class, RrsetValue::decode(value)?));
                }
                key::KeyKind::Zone { zone } => {
                    let mut meta = ZoneMetadata::decode(value)?;
                    if meta.canonical_apex_wire.is_empty() {
                        // Re-stamp the apex from the key so a value without
                        // it still round-trips.
                        meta.canonical_apex_wire = key::name_to_wire(&zone)?;
                    }
                    out.zones.push(meta);
                }
                _ => {}
            }
        }
        Ok(out)
    }

    /// Live record count.
    #[must_use]
    pub fn records(&self) -> usize {
        self.data.len()
    }
}

enum Op {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
}
fn batch_ops(batch: &Batch) -> Vec<Op> {
    batch
        .ops()
        .iter()
        .map(|op| match op {
            crate::storage::engine::BatchOp::Put { key, value } => {
                Op::Put(key.clone(), value.clone())
            }
            crate::storage::engine::BatchOp::Delete { key } => Op::Delete(key.clone()),
        })
        .collect()
}
