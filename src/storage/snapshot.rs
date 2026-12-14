//! Immutable snapshot image encoding.
//!
//! File layout (all integers big-endian):
//!
//! ```text
//! magic:8 = "DNXSNAP1"
//! header_version:u32 = 1
//! generation:u64
//! payload_len:u32
//! payload_crc32c:u32
//! payload: Snapshot protobuf
//! ```
//!
//! The header is intentionally fixed-width and checksummed separately from
//! the protobuf payload. A torn or bit-flipped file is rejected as a whole;
//! there is no partial recovery and no automatic destructive repair.

use buffa::Message;

use crate::proto::storage::{
    Snapshot as ProtoSnapshot, StoredRecord as ProtoRecord, StoredZone as ProtoZone,
};

use super::key::NS_RRSET;
use super::model::{Dataset, StoredRrset, StoredZone};

const MAGIC: &[u8; 8] = b"DNXSNAP1";
const HEADER_VERSION: u32 = 1;
/// Protobuf schema version written by this build.
pub const SCHEMA_VERSION: u32 = 1;
const HEADER_LEN: usize = 8 + 4 + 8 + 4 + 4;

/// Snapshot codec failure.
#[derive(Debug)]
pub enum SnapshotError {
    Key(super::key::KeyError),
    Zone(super::model::ZoneError),
    /// File is shorter than the fixed header.
    Truncated,
    /// Magic bytes do not match.
    BadMagic,
    /// File header version is unsupported.
    UnsupportedVersion(u32),
    /// Payload length does not match the file.
    BadLength,
    /// CRC-32C mismatch.
    BadChecksum,
    /// Protobuf decode failure.
    Decode(String),
    /// Payload is semantically inconsistent.
    Invalid(String),
}

impl std::fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Key(e) => e.fmt(f),
            Self::Zone(e) => e.fmt(f),
            Self::Truncated => f.write_str("snapshot header truncated"),
            Self::BadMagic => f.write_str("snapshot magic mismatch"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported snapshot version {version}")
            }
            Self::BadLength => f.write_str("snapshot payload length mismatch"),
            Self::BadChecksum => f.write_str("snapshot CRC-32C mismatch"),
            Self::Decode(message) => write!(f, "snapshot protobuf decode: {message}"),
            Self::Invalid(message) => write!(f, "invalid snapshot: {message}"),
        }
    }
}

impl std::error::Error for SnapshotError {}

/// Encode a complete dataset into a snapshot image.
///
/// # Errors
/// Returns a snapshot error if the dataset cannot be represented in the
/// protobuf schema.
pub fn encode(dataset: &Dataset) -> Result<Vec<u8>, SnapshotError> {
    let mut records = Vec::with_capacity(dataset.records.len());
    for rrset in dataset.records.values() {
        records.push(ProtoRecord {
            name: rrset.name.clone(),
            rtype: u32::from(rrset.rtype),
            class: u32::from(rrset.class),
            ttl: rrset.ttl,
            rdata: rrset.rdatas.clone(),
            flags: rrset.flags,
            ..Default::default()
        });
    }
    records.sort_by(|a, b| (&a.name, a.rtype, a.class).cmp(&(&b.name, b.rtype, b.class)));
    let mut zones = Vec::with_capacity(dataset.zones.len());
    for zone in dataset.zones.values() {
        zones.push(zone.to_proto());
    }
    zones.sort_by(|a, b| (&a.apex, a.class).cmp(&(&b.apex, b.class)));
    let message = ProtoSnapshot {
        schema_version: SCHEMA_VERSION,
        generation: dataset.generation,
        rules_generation: dataset.rules_generation,
        records,
        zones,
        flags: 0,
        ..Default::default()
    };
    let payload = message.encode_to_vec();
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| SnapshotError::Invalid("payload too large".into()))?;
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&HEADER_VERSION.to_be_bytes());
    out.extend_from_slice(&dataset.generation.to_be_bytes());
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.extend_from_slice(&crc32c::crc32c(&payload).to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Decode and validate a snapshot image.
///
/// # Errors
/// Returns [`SnapshotError`] for any truncation, checksum, schema or
/// consistency failure.
pub fn decode(bytes: &[u8]) -> Result<Dataset, SnapshotError> {
    decode_bounded(bytes, 10_000, 2 * 1024 * 1024)
}
// Walk length-delimited fields without allocating Buffa repeated fields first.
fn fields(
    mut data: &[u8],
    scalars: &[u64],
    mut visit: impl FnMut(u64, &[u8]) -> Result<(), SnapshotError>,
) -> Result<(), SnapshotError> {
    fn varint(data: &mut &[u8]) -> Result<u64, SnapshotError> {
        buffa::encoding::decode_varint(data).map_err(|_| SnapshotError::BadLength)
    }
    while !data.is_empty() {
        let tag = varint(&mut data)?;
        match tag & 7 {
            0 if scalars.contains(&(tag >> 3)) => {
                varint(&mut data)?;
            }
            2 => {
                let n =
                    usize::try_from(varint(&mut data)?).map_err(|_| SnapshotError::BadLength)?;
                let (field, rest) = data.split_at_checked(n).ok_or(SnapshotError::BadLength)?;
                visit(tag >> 3, field)?;
                data = rest;
            }
            _ => return Err(SnapshotError::BadLength),
        }
    }
    Ok(())
}
pub(super) fn rdata_cost(data: &[u8], field: u64) -> Result<u64, SnapshotError> {
    let mut count = 0;
    let mut cost = 0;
    let scalars: &[u64] = if field == 3 {
        &[1, 2, 4]
    } else {
        &[2, 3, 4, 6]
    };
    fields(data, scalars, |id, item| {
        if id == field {
            count += 1;
            if count > 256 || item.len() > 65535 {
                return Err(SnapshotError::BadLength);
            }
            cost += (item.len() + size_of::<Vec<u8>>()) as u64;
        } else if field == 3 || id != 1 || item.len() > 254 {
            return Err(SnapshotError::BadLength);
        }
        Ok(())
    })?;
    Ok(cost)
}
pub(super) fn decode_bounded(
    bytes: &[u8],
    mut records: u32,
    mut budget: u64,
) -> Result<Dataset, SnapshotError> {
    if bytes.len() < HEADER_LEN {
        return Err(SnapshotError::Truncated);
    }
    if &bytes[..8] != MAGIC {
        return Err(SnapshotError::BadMagic);
    }
    let version = u32::from_be_bytes(
        bytes[8..12]
            .try_into()
            .map_err(|_| SnapshotError::Truncated)?,
    );
    if version != HEADER_VERSION {
        return Err(SnapshotError::UnsupportedVersion(version));
    }
    let generation = u64::from_be_bytes(
        bytes[12..20]
            .try_into()
            .map_err(|_| SnapshotError::Truncated)?,
    );
    let payload_len = usize::try_from(u32::from_be_bytes(
        bytes[20..24]
            .try_into()
            .map_err(|_| SnapshotError::Truncated)?,
    ))
    .map_err(|_| SnapshotError::BadLength)?;
    let checksum = u32::from_be_bytes(
        bytes[24..28]
            .try_into()
            .map_err(|_| SnapshotError::Truncated)?,
    );
    let expected_len = HEADER_LEN
        .checked_add(payload_len)
        .ok_or(SnapshotError::BadLength)?;
    let payload = bytes
        .get(HEADER_LEN..expected_len)
        .ok_or(SnapshotError::BadLength)?;
    if bytes.len() != expected_len {
        return Err(SnapshotError::BadLength);
    }
    if crc32c::crc32c(payload) != checksum {
        return Err(SnapshotError::BadChecksum);
    }
    fields(payload, &[1, 2, 3, 6], |id, row| {
        let mut name = 0;
        fields(
            row,
            if id == 4 { &[2, 3, 4, 6] } else { &[2, 3, 4] },
            |f, v| {
                if f == 1 && v.len() <= 254 {
                    name += v.len();
                } else if id != 4 || f != 5 {
                    return Err(SnapshotError::BadLength);
                }
                Ok(())
            },
        )?;
        let cost = match id {
            4 => {
                records = records.checked_sub(1).ok_or(SnapshotError::BadLength)?;
                107 + rdata_cost(row, 5)?
            }
            5 => 75,
            _ => return Err(SnapshotError::BadLength),
        };
        budget = budget
            .checked_sub(cost + 2 * name as u64)
            .ok_or(SnapshotError::BadLength)?;
        Ok(())
    })?;
    let message = ProtoSnapshot::decode_from_slice(payload)
        .map_err(|err| SnapshotError::Decode(err.to_string()))?;
    if message.schema_version != SCHEMA_VERSION {
        return Err(SnapshotError::UnsupportedVersion(message.schema_version));
    }
    if message.generation != generation {
        return Err(SnapshotError::Invalid(
            "header and payload generations disagree".to_owned(),
        ));
    }

    let mut dataset = Dataset {
        generation,
        rules_generation: message.rules_generation,
        ..Dataset::default()
    };
    for record in message.records {
        let rtype = u16::try_from(record.rtype)
            .map_err(|_| SnapshotError::Invalid("record type exceeds u16".to_owned()))?;
        let class = u16::try_from(record.class)
            .map_err(|_| SnapshotError::Invalid("record class exceeds u16".to_owned()))?;
        if record.rdata.is_empty() {
            return Err(SnapshotError::Invalid(
                "record has no RDATA values".to_owned(),
            ));
        }
        if record.rdata.len() > 256 {
            return Err(SnapshotError::Invalid(
                "record has too many RDATA values".to_owned(),
            ));
        }
        if record.rdata.iter().any(|value| value.len() > 65_535) {
            return Err(SnapshotError::Invalid(
                "RDATA value exceeds 65535 bytes".to_owned(),
            ));
        }
        let name = super::key::canonical_name(&record.name).map_err(SnapshotError::Key)?;
        let rrset = StoredRrset {
            name,
            rtype,
            class,
            ttl: record.ttl,
            rdatas: record.rdata,
            flags: record.flags,
        };
        super::store::validate_rrset(&rrset).map_err(|e| SnapshotError::Invalid(e.to_string()))?;
        let key = super::key::encode(NS_RRSET, 0, class, &rrset.name, rtype)
            .map_err(SnapshotError::Key)?;
        if dataset.records.insert(key, rrset).is_some() {
            return Err(SnapshotError::Invalid(
                "duplicate record key in snapshot".to_owned(),
            ));
        }
    }
    for zone in message.zones {
        let zone = StoredZone::from_proto(ProtoZone { ..zone }).map_err(SnapshotError::Zone)?;
        let key = super::key::encode(super::key::NS_ZONE, 0, zone.class, &zone.apex, 6)
            .map_err(SnapshotError::Key)?;
        if dataset.zones.insert(key, zone).is_some() {
            return Err(SnapshotError::Invalid(
                "duplicate zone key in snapshot".to_owned(),
            ));
        }
    }
    Ok(dataset)
}

/// Snapshot file name for a generation.
#[must_use]
pub fn file_name(generation: u64) -> String {
    format!("snap-{generation:020}.snap")
}

/// Parse a generation from a snapshot file name.
#[must_use]
pub fn generation_from_name(name: &str) -> Option<u64> {
    let rest = name.strip_prefix("snap-")?.strip_suffix(".snap")?;
    rest.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dataset() -> Dataset {
        let mut dataset = Dataset {
            generation: 7,
            ..Dataset::default()
        };
        dataset
            .put(StoredRrset {
                name: "www.example.com".to_owned(),
                rtype: 1,
                class: 1,
                ttl: 300,
                rdatas: vec![vec![192, 0, 2, 1]],
                flags: 0,
            })
            .expect("put");
        dataset
            .put_zone(StoredZone {
                apex: "example.com".to_owned(),
                class: 1,
                serial: 42,
                authoritative: true,
                flags: 0,
            })
            .expect("zone");
        dataset
    }

    #[test]
    fn snapshot_roundtrip() {
        let original = dataset();
        let bytes = encode(&original).expect("encode");
        let decoded = decode(&bytes).expect("decode");
        assert_eq!(decoded.generation, 7);
        assert_eq!(decoded.record_count(), 1);
        assert_eq!(decoded.zone_count(), 1);
        assert_eq!(decoded.records.values().next().expect("record").ttl, 300);
        assert!(decoded.zones.values().next().expect("zone").authoritative);
    }

    #[test]
    fn bit_flip_is_rejected() {
        let mut bytes = encode(&dataset()).expect("encode");
        let last = bytes.len() - 1;
        bytes[last] ^= 0x40;
        assert!(matches!(decode(&bytes), Err(SnapshotError::BadChecksum)));
    }

    #[test]
    fn truncation_is_rejected() {
        let bytes = encode(&dataset()).expect("encode");
        assert!(decode(&bytes[..bytes.len() - 1]).is_err());
        assert!(decode(&bytes[..10]).is_err());
    }

    #[test]
    fn names_are_canonicalised_on_load() {
        let mut original = dataset();
        original.records.clear();
        original.records.insert(
            crate::storage::key::encode(NS_RRSET, 0, 1, "UPPER.example", 1).expect("key"),
            StoredRrset {
                name: "UPPER.example".to_owned(),
                rtype: 1,
                class: 1,
                ttl: 1,
                rdatas: vec![vec![0; 4]],
                flags: 0,
            },
        );
        let bytes = encode(&original).expect("encode");
        let decoded = decode(&bytes).expect("decode");
        assert_eq!(
            decoded.records.values().next().expect("record").name,
            "upper.example"
        );
    }
    #[test]
    fn restore_limits_and_invalid_records() {
        let bytes = encode(&dataset()).expect("encode");
        assert!(decode_bounded(&bytes, 0, 4096).is_err());
        assert!(decode_bounded(&bytes, 1, 32).is_err());
        for (name, class, rtype) in [("..", 1, 1), ("test", 0, 1), ("test", 1, 0)] {
            let mut data = dataset();
            let rr = data.records.values_mut().next().expect("record");
            rr.name = name.into();
            rr.class = class;
            rr.rtype = rtype;
            assert!(decode(&encode(&data).expect("encode")).is_err());
        }
    }
}
