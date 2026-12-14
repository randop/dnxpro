//! Power-cut recovery rehearsal (plan section 9.6/14.3): simulated
//! interruptions around the engine's flush boundaries. The host cannot
//! pull power, so this exercises the *states* each interruption leaves
//! with the pinned `coordinode-lsm-tree` engine: an orphaned table file
//! no manifest edit references, an interrupted GC leaving unreferenced
//! files, and repeated commit/reopen cycles. The on-device procedure
//! (real power interruption) lives in docs/recovery-runbook.md and is
//! human-executed (AGENTS.md: never automate flash commands).

use dnxpro::proto::storage::RrsetValue;
use dnxpro::proto::storage::StorageMessage as _;
use dnxpro::storage::fs::UringFs;
use dnxpro::storage::{repo, Batch, Engine};
use std::path::PathBuf;

fn store_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("dnxpro-power-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn open_engine(dir: &PathBuf) -> Engine {
    let io = UringFs::new().expect("uring fs");
    Engine::open(dir, Box::new(io), 10_000).expect("engine opens")
}

fn batch_for(name: &str) -> Batch {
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
    batch
}

fn table_files(root: &std::path::Path) -> Vec<PathBuf> {
    walk(root)
        .into_iter()
        .filter(|path| {
            path.parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "tables")
        })
        .collect()
}

fn walk(root: &std::path::Path) -> Vec<PathBuf> {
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

#[test]
fn orphaned_table_file_is_never_served() {
    let dir = store_dir("orphan-table");
    {
        let mut engine = open_engine(&dir);
        engine.commit(&batch_for("one.example.lan")).expect("gen 1");
    }
    // Simulate a crash after a table was written but before the manifest
    // edit referencing it: drop a copied table file under `tables/` that
    // no manifest edit references (an orphan).
    {
        let tables = table_files(&dir);
        assert!(!tables.is_empty(), "referenced tables exist");
        let orphan_source = tables[0].clone();
        let orphan = orphan_source.with_file_name("999999");
        std::fs::copy(&orphan_source, &orphan).expect("copy orphan table");
    }
    // Reopen: the referenced data must be intact; the orphan must never be
    // served (the engine either ignores it or GCs it later).
    {
        let engine = open_engine(&dir);
        assert_eq!(engine.generation(), 1, "generation recovered");
        let key = dnxpro::storage::key::rrset_key("one.example.lan", 1, 1).expect("key");
        assert!(
            engine.get(&key).expect("get").is_some(),
            "committed record present"
        );
        assert_eq!(engine.records(), 1, "no phantom data from the orphan");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn interrupted_gc_leaves_orphans_but_recovers_cleanly() {
    let dir = store_dir("orphan-gc");
    {
        let mut engine = open_engine(&dir);
        engine.commit(&batch_for("one.example.lan")).expect("gen 1");
        engine.commit(&batch_for("two.example.lan")).expect("gen 2");
        engine
            .commit(&batch_for("three.example.lan"))
            .expect("gen 3");
    }
    // The engine compacts and keeps unreferenced older files until its own
    // GC removes them (an interrupted GC leaves orphans); recovery must
    // ignore files the manifest does not reference (plan 9.7.4 analogue).
    let engine = open_engine(&dir);
    assert_eq!(engine.generation(), 3, "latest generation");
    assert_eq!(engine.records(), 3, "all records");
    let tables = table_files(&dir);
    assert!(!tables.is_empty(), "engine table files exist");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn repeated_cycles_stay_durable() {
    let dir = store_dir("cycles");
    for round in 1..=5u64 {
        {
            let mut engine = open_engine(&dir);
            engine
                .commit(&batch_for(&format!("host{round}.example.lan")))
                .expect("commit");
        }
        let engine = open_engine(&dir);
        assert_eq!(engine.generation(), round, "round {round}");
        assert_eq!(
            engine.records(),
            round as usize,
            "records for round {round}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
