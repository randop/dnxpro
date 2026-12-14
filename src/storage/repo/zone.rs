//! Zone metadata repository (namespace 0x02).

use crate::proto::storage::{StorageMessage, ZoneMetadata};
use crate::storage::engine::{Batch, StorageError};
use crate::storage::key;

/// Adds a zone-metadata put to the batch.
///
/// # Errors
/// Returns a storage error when the zone name is malformed.
pub fn put(batch: &mut Batch, metadata: &ZoneMetadata) -> Result<(), StorageError> {
    let key = key::zone_key_from_wire(&metadata.canonical_apex_wire)?;
    let mut encoded = Vec::with_capacity(64);
    metadata.encode(&mut encoded)?;
    batch.put(key, encoded);
    Ok(())
}

/// Adds a zone delete to the batch.
///
/// # Errors
/// Returns a storage error when the zone name is malformed.
pub fn delete(batch: &mut Batch, zone: &str) -> Result<(), StorageError> {
    let key = key::zone_key(zone)?;
    batch.delete(key);
    Ok(())
}
