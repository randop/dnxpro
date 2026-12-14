//! RRset overlay repository (namespace 0x01).

use crate::proto::storage::{RrsetValue, StorageMessage, MAX_CANONICAL_RDATA, MAX_NAME};
use crate::storage::engine::{Batch, StorageError};
use crate::storage::key;

/// Adds an RRset put to the batch.
///
/// # Errors
/// Returns a storage error when the name is malformed or the value is too
/// large.
pub fn put(
    batch: &mut Batch,
    name: &str,
    rtype: u16,
    class: u16,
    value: &RrsetValue,
) -> Result<(), StorageError> {
    if name.len() > MAX_NAME {
        return Err(StorageError::TooLarge {
            what: "rrset name",
            size: name.len(),
            cap: MAX_NAME,
        });
    }
    // An RRset must fit the v1 DNS section record budget.
    const MAX_ENTRIES: usize = 128;
    if value.canonical_rdata.len() > MAX_ENTRIES {
        return Err(StorageError::TooLarge {
            what: "RRset entries",
            size: value.canonical_rdata.len(),
            cap: MAX_ENTRIES,
        });
    }
    for rdata in &value.canonical_rdata {
        if rdata.len() > MAX_CANONICAL_RDATA {
            return Err(StorageError::TooLarge {
                what: "rdata",
                size: rdata.len(),
                cap: MAX_CANONICAL_RDATA,
            });
        }
    }
    let key = key::rrset_key(name, rtype, class)?;
    let mut encoded = Vec::with_capacity(value.rdata_bytes() + 16);
    value.encode(&mut encoded)?;
    batch.put(key, encoded);
    Ok(())
}

/// Adds an RRset tombstone to the batch.
///
/// # Errors
/// Returns a storage error when the name is malformed.
pub fn delete(batch: &mut Batch, name: &str, rtype: u16, class: u16) -> Result<(), StorageError> {
    let key = key::rrset_key(name, rtype, class)?;
    batch.delete(key);
    Ok(())
}
