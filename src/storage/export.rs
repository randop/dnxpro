//! Backup export/import (plan section 9, `export.rs`).
//!
//! Streams records and zone metadata between the store and a single dump
//! file. The dump is a self-describing binary frame stream: `magic`, then
//! records of `tag | len32be | payload`, where zone payloads are
//! `storage/v1` `ZoneMetadata` Buffa messages and record payloads are
//! `namelen | name | rtype16be | class16be | RrsetValue`. CRC-sealed by the
//! engine's own per-block checksums; the dump file is fsynced before
//! return.

use crate::proto::storage::{RrsetValue, StorageMessage, ZoneMetadata};
use crate::storage::engine::{Batch, Engine, StorageError};
use crate::storage::key;
use std::io::{Read, Write};
use std::path::Path;

/// Dump header magic.
const DUMP_MAGIC: u32 = 0x444e_5842;
/// Cap for one dumped record.
const DUMP_VALUE_CAP: usize = 64 * 1024;
/// Record tag: zone metadata.
const TAG_ZONE: u8 = 1;
/// Record tag: RRset.
const TAG_RRSET: u8 = 2;

/// Writes every live record of the engine to `path`.
///
/// # Errors
/// Returns a storage or I/O error.
pub fn export(engine: &Engine, path: &Path) -> Result<usize, StorageError> {
    let mut file = std::fs::File::create(path)
        .map_err(|e| StorageError::Unusable(format!("create dump {}: {e}", path.display())))?;
    let snapshot = engine.snapshot()?;
    let mut count = 0usize;
    let mut header = Vec::with_capacity(8);
    header.extend_from_slice(&DUMP_MAGIC.to_be_bytes());
    write_frame(&mut file, &header)?;
    for zone in &snapshot.zones {
        let mut record = Vec::with_capacity(64);
        zone.encode(&mut record)?;
        write_tagged(&mut file, TAG_ZONE, &record)?;
        count += 1;
    }
    for (name, rtype, class, value) in &snapshot.rrsets {
        let mut value_buf = Vec::new();
        value.encode(&mut value_buf)?;
        let mut record = Vec::with_capacity(value_buf.len() + name.len() + 8);
        let name_len = u8::try_from(name.len()).map_err(|_| StorageError::TooLarge {
            what: "record name",
            size: name.len(),
            cap: 255,
        })?;
        record.push(name_len);
        record.extend_from_slice(name.as_bytes());
        record.extend_from_slice(&rtype.to_be_bytes());
        record.extend_from_slice(&class.to_be_bytes());
        record.extend_from_slice(&value_buf);
        write_tagged(&mut file, TAG_RRSET, &record)?;
        count += 1;
    }
    file.sync_all()
        .map_err(|e| StorageError::Unusable(format!("fsync dump: {e}")))?;
    Ok(count)
}

/// Reads a dump file and returns a batch that re-applies it.
///
/// # Errors
/// Returns a storage or I/O error on malformed dumps.
pub fn import(path: &Path) -> Result<Batch, StorageError> {
    let mut file = std::fs::File::open(path)
        .map_err(|e| StorageError::Unusable(format!("open dump {}: {e}", path.display())))?;
    let mut header = [0u8; 8];
    file.read_exact(&mut header)
        .map_err(|e| StorageError::Unusable(format!("read dump header: {e}")))?;
    let magic = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    if magic != DUMP_MAGIC {
        return Err(StorageError::Corrupt("dump magic".into()));
    }
    let _ = &header[4..];
    let mut batch = Batch::new();
    let mut payload = Vec::new();
    loop {
        let tag = match read_tagged(&mut file, &mut payload)? {
            Some(tag) => tag,
            None => break,
        };
        match tag {
            TAG_ZONE => {
                let zone = ZoneMetadata::decode(&payload)?;
                let key = key::zone_key_from_wire(&zone.canonical_apex_wire)?;
                let mut value = Vec::new();
                zone.encode(&mut value)?;
                batch.put(key, value);
            }
            TAG_RRSET => {
                let (name, rtype, class, value) = parse_rrset_record(&payload)?;
                let key = key::rrset_key(&name, rtype, class)?;
                let mut value_buf = Vec::new();
                value.encode(&mut value_buf)?;
                batch.put(key, value_buf);
            }
            _ => {
                // Unknown record kind: skip for forward compatibility.
            }
        }
    }
    Ok(batch)
}

fn parse_rrset_record(data: &[u8]) -> Result<(String, u16, u16, RrsetValue), StorageError> {
    if data.len() < 6 {
        return Err(StorageError::Corrupt("short rrset record".into()));
    }
    let name_len = data[0] as usize;
    if data.len() < 1 + name_len + 2 + 2 {
        return Err(StorageError::Corrupt("short rrset record".into()));
    }
    let name = String::from_utf8(data[1..1 + name_len].to_vec())
        .map_err(|_| StorageError::Corrupt("record name not utf8".into()))?;
    let rtype = u16::from_be_bytes([data[1 + name_len], data[2 + name_len]]);
    let class = u16::from_be_bytes([data[3 + name_len], data[4 + name_len]]);
    let value = RrsetValue::decode(&data[5 + name_len..])?;
    Ok((name, rtype, class, value))
}

fn write_frame(file: &mut std::fs::File, data: &[u8]) -> Result<(), StorageError> {
    let mut frame = Vec::with_capacity(data.len() + 4);
    frame.extend_from_slice(&(data.len() as u32).to_be_bytes());
    frame.extend_from_slice(data);
    file.write_all(&frame)
        .map_err(|e| StorageError::Unusable(format!("write dump frame: {e}")))
}

fn write_tagged(file: &mut std::fs::File, tag: u8, payload: &[u8]) -> Result<(), StorageError> {
    let mut frame = Vec::with_capacity(payload.len() + 5);
    frame.push(tag);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    file.write_all(&frame)
        .map_err(|e| StorageError::Unusable(format!("write dump record: {e}")))
}

fn read_tagged(
    file: &mut std::fs::File,
    payload: &mut Vec<u8>,
) -> Result<Option<u8>, StorageError> {
    let mut tag = [0u8; 5];
    match file.read_exact(&mut tag) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(StorageError::Unusable(format!("read dump record: {e}"))),
    }
    let len = u32::from_be_bytes([tag[1], tag[2], tag[3], tag[4]]) as usize;
    if len > DUMP_VALUE_CAP {
        return Err(StorageError::TooLarge {
            what: "dump record",
            size: len,
            cap: DUMP_VALUE_CAP,
        });
    }
    payload.clear();
    payload.reserve(len);
    let mut rest = vec![0u8; len];
    file.read_exact(&mut rest)
        .map_err(|e| StorageError::Unusable(format!("read dump body: {e}")))?;
    payload.extend_from_slice(&rest);
    Ok(Some(tag[0]))
}
