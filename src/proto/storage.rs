//! Storage v1 messages (Buffa-generated from
//! `proto/dnxpro/storage/v1/storage.proto`, plan section 9.3).
//!
//! Binary only: values are stored as protobuf wire format by the engine.
//! There are intentionally no WAL, transaction, sequence-number, expiry or
//! counter messages.

use super::gen::dnxpro::storage::v1 as gen;
use buffa::{DecodeError, Message};

pub use gen::{DatabaseMetadata, DomainSetState, RrsetValue, ZoneFileState, ZoneMetadata};

/// Default cap for one stored rdata blob (DNS rdata is at most 64 KiB; the
/// admin dataset is far smaller).
pub const MAX_RDATA: usize = 64 * 1024;
/// Default cap for a zone name (DNS full name limit).
pub const MAX_NAME: usize = 255;
/// Default cap for one canonical rdata element in an RRset.
pub const MAX_CANONICAL_RDATA: usize = 64 * 1024;

/// Default cap for a stored value (whole RRset).
pub const MAX_VALUE: usize = 64 * 1024;

/// `ZoneMetadata.flags` bit 0: a miss under this zone is answered locally
/// as NXDOMAIN/NODATA (plan D-22); unset means forward upstream.
pub const ZONE_FLAG_AUTHORITATIVE: u32 = 1;

/// `RrsetValue.flags` bit 0 (reserved, currently unused).
pub const RRSET_FLAG_RESERVED: u32 = 1;

/// Current storage schema version stamped into every message.
pub const SCHEMA_VERSION: u32 = 1;

/// Encode/decode adapters over the generated Buffa types, keeping the
/// `encode(&mut buf)` / `decode(&[u8])` shape used by the repositories.
pub trait StorageMessage: Message {
    /// Serializes into `buf` (protobuf wire format).
    ///
    /// # Errors
    /// Returns a [`DecodeError`] when the encoded size overflows the
    /// protobuf limit.
    fn encode(&self, buf: &mut Vec<u8>) -> Result<(), DecodeError>;

    /// Deserializes from `data`.
    ///
    /// # Errors
    /// Returns a [`DecodeError`] on malformed or oversized input.
    fn decode(data: &[u8]) -> Result<Self, DecodeError>
    where
        Self: Sized;
}

impl<T: Message> StorageMessage for T {
    fn encode(&self, buf: &mut Vec<u8>) -> Result<(), DecodeError> {
        let bytes = Message::encode_to_vec(self);
        if bytes.len() > MAX_VALUE {
            return Err(DecodeError::MessageTooLarge);
        }
        buf.extend_from_slice(&bytes);
        Ok(())
    }

    fn decode(data: &[u8]) -> Result<Self, DecodeError>
    where
        Self: Sized,
    {
        if data.len() > MAX_VALUE {
            return Err(DecodeError::MessageTooLarge);
        }
        <Self as Message>::decode_from_slice(data)
    }
}

impl RrsetValue {
    /// Total bytes of canonical rdata in the RRset.
    #[must_use]
    pub fn rdata_bytes(&self) -> usize {
        self.canonical_rdata.iter().map(Vec::len).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rrset_roundtrip_through_buffa() {
        let value = RrsetValue {
            schema_version: SCHEMA_VERSION,
            ttl_seconds: 300,
            canonical_rdata: vec![b"\x01\x02".to_vec(), b"\x03".to_vec()],
            flags: 0,
            ..RrsetValue::default()
        };
        let mut buf = Vec::new();
        StorageMessage::encode(&value, &mut buf).expect("encode");
        let back: RrsetValue = StorageMessage::decode(&buf).expect("decode");
        assert_eq!(back, value, "round trip mismatch");
    }

    #[test]
    fn zone_metadata_roundtrip() {
        let meta = ZoneMetadata {
            schema_version: SCHEMA_VERSION,
            dns_class: 1,
            serial: 7,
            flags: ZONE_FLAG_AUTHORITATIVE,
            canonical_apex_wire: b"\x07example\x03lan\x00".to_vec(),
            ..ZoneMetadata::default()
        };
        let mut buf = Vec::new();
        StorageMessage::encode(&meta, &mut buf).expect("encode");
        let back: ZoneMetadata = StorageMessage::decode(&buf).expect("decode");
        assert_eq!(back, meta, "round trip mismatch");
    }

    #[test]
    fn database_metadata_roundtrip() {
        let meta = DatabaseMetadata {
            schema_version: SCHEMA_VERSION,
            generation: 9,
            rules_generation: 0,
            flags: 0,
            sets: Vec::new(),
            zones: Vec::new(),
            ..DatabaseMetadata::default()
        };
        let mut buf = Vec::new();
        StorageMessage::encode(&meta, &mut buf).expect("encode");
        let back: DatabaseMetadata = StorageMessage::decode(&buf).expect("decode");
        assert_eq!(back, meta, "round trip mismatch");
    }
}
