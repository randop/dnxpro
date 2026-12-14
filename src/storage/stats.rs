//! Flush/compaction byte ledger (plan section 9, `stats.rs`). RAM only:
//! never persisted to the store (AGENTS.md rule 8).

use crate::storage::engine::Engine;

/// Aggregate storage statistics.
#[derive(Debug, Clone, Copy, Default)]
pub struct StorageStats {
    /// Bytes written by durable flushes since open.
    pub bytes_flushed: u64,
    /// Commits since open.
    pub commits: u64,
    /// Live records.
    pub records: usize,
    /// Current generation.
    pub generation: u64,
}

/// Collects the ledger from an engine.
#[must_use]
pub fn collect(engine: &Engine) -> StorageStats {
    StorageStats {
        bytes_flushed: engine.bytes_flushed,
        commits: engine.commits,
        records: engine.records(),
        generation: engine.generation(),
    }
}
