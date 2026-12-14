//! Database metadata repository (namespace 0x05): one record.

use crate::proto::storage::{DatabaseMetadata, StorageMessage};
use crate::storage::engine::{Batch, StorageError};
use crate::storage::key;

/// Encodes the metadata record into the batch.
///
/// # Errors
/// Returns a codec error surface.
pub fn put(batch: &mut Batch, metadata: &DatabaseMetadata) -> Result<(), StorageError> {
    let mut encoded = Vec::with_capacity(48);
    metadata.encode(&mut encoded)?;
    batch.put(key::meta_key(), encoded);
    Ok(())
}
