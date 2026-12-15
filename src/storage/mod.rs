//! Durable storage: key encoding, dataset model, the Coordinode LSM
//! engine, its dedicated storage worker, and the snapshot backup codec.

pub mod fs;
pub mod key;
pub mod model;
pub mod snapshot;
pub mod store;
pub(crate) mod worker;

pub use model::{Dataset, StoredRrset, StoredZone};
pub use snapshot::SnapshotError;
pub use store::{OpenOutcome, Store, StoreError, StoreOptions};
