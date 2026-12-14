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
use crate::storage::fs::{FileOps, OpenMode};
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
pub fn export(engine: &mut Engine, path: &Path) -> Result<usize, StorageError> {
    let snapshot = engine.snapshot()?;
    with_file(engine.io(), path, OpenMode::WriteTrunc, |file| {
        write_snapshot(file, &snapshot)
    })
}
fn write_snapshot(
    file: &mut Dump<'_>,
    snapshot: &crate::storage::Snapshot,
) -> Result<usize, StorageError> {
    let mut count = 0usize;
    file.write_all(&DUMP_MAGIC.to_be_bytes())
        .map_err(|e| StorageError::Unusable(e.to_string()))?;
    for zone in &snapshot.zones {
        let mut record = Vec::with_capacity(64);
        zone.encode(&mut record)?;
        write_tagged(file, TAG_ZONE, &record)?;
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
        write_tagged(file, TAG_RRSET, &record)?;
        count += 1;
    }
    file.io.fsync(file.fd)?;
    Ok(count)
}

/// Reads a dump file and returns a batch that re-applies it.
///
/// # Errors
/// Returns a storage or I/O error on malformed dumps.
pub fn import(io: &mut dyn FileOps, path: &Path) -> Result<Batch, StorageError> {
    with_file(io, path, OpenMode::Read, read_dump)
}
fn read_dump(file: &mut Dump<'_>) -> Result<Batch, StorageError> {
    let mut header = [0; 4];
    file.read_exact(&mut header)
        .map_err(|e| StorageError::Unusable(format!("read dump header: {e}")))?;
    let magic = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    if magic != DUMP_MAGIC {
        return Err(StorageError::Corrupt("dump magic".into()));
    }

    let mut batch = Batch::new();
    let mut payload = Vec::new();
    loop {
        let tag = match read_tagged(file, &mut payload)? {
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

struct Dump<'a> {
    io: &'a mut dyn FileOps,
    fd: i32,
    offset: u64,
}
fn with_file<T>(
    io: &mut dyn FileOps,
    path: &Path,
    mode: OpenMode,
    run: impl FnOnce(&mut Dump<'_>) -> Result<T, StorageError>,
) -> Result<T, StorageError> {
    let fd = io.open(path, mode)?;
    let result = run(&mut Dump { io, fd, offset: 0 });
    let close = io.close(fd);
    let out = result?;
    close?;
    Ok(out)
}
impl Read for Dump<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self
            .io
            .read_at(self.fd, buf, self.offset)
            .map_err(std::io::Error::other)?;
        self.offset = self.offset.saturating_add(n as u64);
        Ok(n)
    }
}
impl Write for Dump<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self
            .io
            .write_at(self.fd, buf, self.offset)
            .map_err(std::io::Error::other)?;
        self.offset = self.offset.saturating_add(n as u64);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn write_tagged(file: &mut Dump<'_>, tag: u8, payload: &[u8]) -> Result<(), StorageError> {
    let mut frame = Vec::with_capacity(payload.len() + 5);
    frame.push(tag);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    file.write_all(&frame)
        .map_err(|e| StorageError::Unusable(format!("write dump record: {e}")))
}

fn read_tagged(file: &mut Dump<'_>, payload: &mut Vec<u8>) -> Result<Option<u8>, StorageError> {
    let mut tag = [0u8; 5];
    let (first, rest) = tag.split_at_mut(1);
    if file
        .read(first)
        .map_err(|e| StorageError::Unusable(e.to_string()))?
        == 0
    {
        return Ok(None);
    }
    file.read_exact(rest)
        .map_err(|_| StorageError::Corrupt("truncated dump record header".into()))?;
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

#[cfg(all(test, feature = "host-fs"))]
#[test]
fn dump_round_trip() {
    let dir = std::env::temp_dir().join(format!("dnx-dump-{}", std::process::id()));
    std::fs::create_dir(&dir).expect("create test directory");
    let path = dir.join("records");
    let mut engine = Engine::open(
        &dir.join("store"),
        Box::new(crate::storage::fs::HostFs::default()),
        1,
    )
    .expect("open");
    let mut edits = Batch::new();
    crate::storage::repo::rrset::put(
        &mut edits,
        "a.test",
        1,
        1,
        &RrsetValue {
            canonical_rdata: vec![vec![1, 2, 3, 4]],
            ..RrsetValue::default()
        },
    )
    .expect("record");
    engine.commit(&edits).expect("commit at exact cap");
    let snapshot = engine.snapshot().expect("read at exact cap");
    assert_eq!(export(&mut engine, &path).expect("export"), 1);
    let batch = import(engine.io(), &path).expect("import");
    with_file(engine.io(), &path, OpenMode::WriteTrunc, |file| {
        file.write_all(&DUMP_MAGIC.to_be_bytes()).expect("magic");
        file.write_all(&[TAG_RRSET]).expect("partial tag");
        Ok(())
    })
    .expect("truncate");
    assert!(matches!(
        import(engine.io(), &path),
        Err(StorageError::Corrupt(_))
    ));
    drop(engine);
    std::fs::remove_dir_all(dir).expect("remove test directory");
    let mut mem = crate::storage::mem::MemStorage::new();
    mem.commit(&batch).expect("commit");
    assert_eq!(mem.snapshot().expect("snapshot").rrsets, snapshot.rrsets);
}
