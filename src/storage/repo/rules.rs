//! Rewrite-rule repository (namespace 0x06). RESERVED for the later rules
//! engine (plan D-21): the functions exist so the namespace layout is fixed
//! and tested, but nothing calls them in v1.

use crate::proto::rules::Rule;
use crate::storage::engine::{Batch, StorageError};

/// Adds a rule put to a batch (reserved, unused in v1).
///
/// # Errors
/// Returns a storage error when the rule fails to encode.
pub fn put(batch: &mut Batch, rule: &Rule) -> Result<(), StorageError> {
    let mut key = Vec::with_capacity(16);
    key.push(0x06);
    key.extend_from_slice(&rule.id.to_be_bytes());
    let encoded = buffa::Message::encode_to_vec(rule);
    if encoded.len() > 64 * 1024 {
        return Err(StorageError::TooLarge {
            what: "rule",
            size: encoded.len(),
            cap: 64 * 1024,
        });
    }
    batch.put(key, encoded);
    Ok(())
}
