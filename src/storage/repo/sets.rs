//! Large domain-set repository (namespace 0x08). RESERVED for the later
//! rules engine (plan D-21): unused in v1, layout fixed here.

use crate::storage::engine::{Batch, StorageError};

/// Adds a domain-set member (reserved, unused in v1).
///
/// # Errors
/// Returns a storage error when the member is malformed.
pub fn put(batch: &mut Batch, set_id: u16, member: &str) -> Result<(), StorageError> {
    let mut key = Vec::with_capacity(member.len() + 8);
    key.push(0x08);
    key.extend_from_slice(&set_id.to_be_bytes());
    key.extend_from_slice(member.as_bytes());
    if key.len() > 261 {
        return Err(StorageError::TooLarge {
            what: "set member",
            size: member.len(),
            cap: 255,
        });
    }
    batch.put(key, Vec::new());
    Ok(())
}
