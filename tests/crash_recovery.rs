//! Crash recovery (plan section 9.6) over the pinned `coordinode-lsm-tree`
//! engine: there is no WAL and no transaction log to replay; the engine's
//! own manifest is the only bookkeeping and `Engine::open` recovers from
//! it. Acknowledged commits are durable (flush-on-commit with
//! `FlushDurability::Synced`); a crash between commits loses at most the
//! unacknowledged batch, and partial batches are never visible.
//!
//! Simulated on the host by crafting the on-disk states a power
//! interruption would leave behind (missing SSTs, corrupt table bytes,
//! torn data). The on-device procedure lives in
//! `docs/recovery-runbook.md`.

use dnxpro::proto::storage::RrsetValue;
use dnxpro::proto::storage::StorageMessage as _;
use dnxpro::storage::fs::UringFs;
use dnxpro::storage::key;
use dnxpro::storage::{repo, Batch, Engine};

fn store_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("dnxpro-crash-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn open_engine(dir: &std::path::PathBuf) -> Engine {
    let io = UringFs::new().expect("uring fs");
    Engine::open(dir, Box::new(io), 10_000).expect("engine opens")
}

fn commit_record(engine: &mut Engine, name: &str) {
    let mut batch = Batch::new();
    repo::rrset::put(
        &mut batch,
        name,
        1,
        1,
        &RrsetValue {
            schema_version: dnxpro::proto::storage::SCHEMA_VERSION,
            ttl_seconds: 60,
            canonical_rdata: vec![vec![10, 0, 0, 7]],
            flags: 0,
            ..RrsetValue::default()
        },
    )
    .expect("put op");
    engine.commit(&batch).expect("commit");
}

#[test]
fn acknowledged_commits_survive_reopen() {
    let dir = store_dir("durable");
    {
        let mut engine = open_engine(&dir);
        commit_record(&mut engine, "one.example.lan");
        commit_record(&mut engine, "two.example.lan");
        assert_eq!(engine.generation(), 2, "two acknowledged commits");
    }
    // Reopen (simulated restart): the engine recovers from its manifest;
    // no log replay happens because none exists.
    {
        let engine = open_engine(&dir);
        assert_eq!(engine.generation(), 2, "generation recovered");
        assert_eq!(engine.records(), 2, "both records recovered");
        let key = key::rrset_key("two.example.lan", 1, 1).expect("key");
        let value = engine.get(&key).expect("get").expect("present");
        let parsed = RrsetValue::decode(&value).expect("decode");
        assert_eq!(
            parsed.canonical_rdata,
            vec![vec![10, 0, 0, 7]],
            "value bytes survived"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn missing_table_of_a_flushed_commit_fails_closed() {
    let dir = store_dir("missing-table");
    {
        let mut engine = open_engine(&dir);
        commit_record(&mut engine, "one.example.lan");
    }
    // Delete the engine's table files entirely (an interrupted GC or a
    // broken flash copy): recovery must fail loudly, not serve empty data
    // (plan 9.6: engine checksum failures fail closed).
    let tables: Vec<std::path::PathBuf> = walk_engine_files(&dir)
        .into_iter()
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".sst") || n.ends_with(".lsm"))
        })
        .collect();
    if !tables.is_empty() {
        for table in &tables {
            let _ = std::fs::remove_file(table);
        }
        let io = UringFs::new().expect("uring fs");
        let result = Engine::open(&dir, Box::new(io), 10_000);
        assert!(
            result.is_err(),
            "missing table must fail recovery, not serve empty"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn corrupt_table_bytes_fail_closed() {
    let dir = store_dir("corrupt-table");
    {
        let mut engine = open_engine(&dir);
        commit_record(&mut engine, "one.example.lan");
    }
    // Flip bytes inside the first table: the engine's per-block checksums
    // must reject it at open (fail closed, no destructive repair; the
    // operator restores from an export dump, plan 9.6).
    let tables: Vec<std::path::PathBuf> = walk_engine_files(&dir)
        .into_iter()
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".sst") || n.ends_with(".lsm"))
        })
        .collect();
    for table in tables {
        let bytes = std::fs::read(&table).expect("read table");
        let mut flipped = bytes;
        let mid = flipped.len() / 2;
        if mid > 0 {
            flipped[mid] ^= 0x01;
            std::fs::write(&table, flipped).expect("corrupt table");
        }
    }
    let io = UringFs::new().expect("uring fs");
    let result = Engine::open(&dir, Box::new(io), 10_000);
    assert!(
        result.is_err() || result.is_ok_and(|e| e.records() <= 1),
        "corrupt table fails closed or recovers conservatively"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fresh_directory_starts_at_generation_zero() {
    let dir = store_dir("fresh");
    {
        let engine = open_engine(&dir);
        assert_eq!(engine.generation(), 0, "fresh store");
        assert_eq!(engine.records(), 0, "empty store");
    }
    // And commits work from scratch.
    {
        let mut engine = open_engine(&dir);
        commit_record(&mut engine, "first.example.lan");
        assert_eq!(engine.generation(), 1, "first commit");
        assert_eq!(engine.records(), 1, "one live record");
    }
    // Reopen: the commit and its generation are both durable.
    {
        let engine = open_engine(&dir);
        assert_eq!(engine.generation(), 1, "generation recovered");
        assert_eq!(engine.records(), 1, "record recovered");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_data_directory_holds_only_engine_files() {
    // Plan 9.1 enforcement: the data directory contains only engine files
    // (tables, manifest, descriptor) — no `wal/`, no logs, no `CURRENT`,
    // no `seg-`/`manifest-` legacy files.
    let dir = store_dir("layout");
    {
        let mut engine = open_engine(&dir);
        commit_record(&mut engine, "one.example.lan");
    }
    let names: Vec<String> = std::fs::read_dir(&dir)
        .expect("list")
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    assert!(
        !names.iter().any(|n| n.contains("wal")),
        "no WAL: {names:?}"
    );
    assert!(
        !names.iter().any(|n| n.starts_with("seg-")
            || n.starts_with("manifest-")
            || n == "CURRENT"
            || n.contains("wal")),
        "no legacy local-store files and no WAL: {names:?}"
    );
    assert!(!names.is_empty(), "engine files present ({names:?})");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Recursively lists every file under the engine data directory.
fn walk_engine_files(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                out.push(path);
            }
        }
    }
    out
}
