//! `src/storage`: the database and file operations (plan section 9).
//!
//! Only this module depends on the engine (`coordinode-lsm-tree` in the
//! plan; the local `engine.rs` boundary in this build, see
//! `docs/third-party-components.md`), and it reaches the disk only through
//! the `FileOps` trait implemented over `src/io` ring file operations
//! (plan section 5.4). The database holds only DNS records and metadata;
//! every durability claim is traceable to the tested flush-on-commit
//! sequence in `engine.rs` and `tests/crash_recovery.rs`.

pub mod crc;
pub mod engine;
pub mod export;
pub mod fs;
pub mod key;
pub mod mem;
pub mod repo;
pub mod stats;
pub mod worker;

pub use engine::{Batch, BatchOp, Engine, Snapshot, StorageError};
pub use mem::MemStorage;
pub use worker::{spawn, StorageCompletion, StorageHandle, StorageRequest};

/// Version of the storage format as reported in `DatabaseMetadata`.
pub const FORMAT_VERSION: u32 = 1;
