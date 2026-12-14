//! LSM-style storage behaviour (plan section 9): put/delete/get, durable
//! commits across reopen, MemStorage parity, and the pending-commit cap.
//! Runs the real engine over the ring-backed `UringFs` on the storage
//! worker's thread model (here, directly on the test thread).

use dnxpro::proto::storage::RrsetValue;
use dnxpro::proto::storage::StorageMessage as _;
use dnxpro::storage::fs::{FileOps, OpenMode, UringFs};
use dnxpro::storage::{engine, repo, Batch};
use dnxpro::storage::{Engine, MemStorage, StorageCompletion};
use std::path::PathBuf;
use std::time::Duration;

fn store_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("dnxpro-lsm-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn open_engine(dir: &PathBuf) -> Engine {
    let io = UringFs::new().expect("uring fs");
    Engine::open(dir, Box::new(io), 10_000).expect("engine opens")
}

fn sample_value(ip: [u8; 4], ttl: u32) -> RrsetValue {
    RrsetValue {
        schema_version: dnxpro::proto::storage::SCHEMA_VERSION,
        ttl_seconds: ttl,
        canonical_rdata: vec![ip.to_vec()],
        flags: 0,
        ..RrsetValue::default()
    }
}

fn put_record(engine: &mut Engine, name: &str, ip: [u8; 4]) {
    let mut batch = Batch::new();
    repo::rrset::put(&mut batch, name, 1, 1, &sample_value(ip, 300)).expect("put op");
    engine.commit(&batch).expect("commit");
}

#[test]
fn put_get_delete_and_reopen_recovers_committed_state() {
    let dir = store_dir("reopen");
    {
        let mut engine = open_engine(&dir);
        put_record(&mut engine, "www.example.lan", [192, 168, 1, 9]);
        put_record(&mut engine, "db.example.lan", [10, 0, 0, 5]);
        assert_eq!(engine.generation(), 2, "two commits");
        assert_eq!(engine.records(), 2, "two live records");
    }
    // Reopen: the durable state must recover without any log replay.
    {
        let mut engine = open_engine(&dir);
        assert_eq!(engine.generation(), 2, "generation recovered");
        let key = dnxpro::storage::key::rrset_key("www.example.lan", 1, 1).expect("key");
        let value = engine.get(&key).expect("get").expect("present");
        let parsed = RrsetValue::decode(&value).expect("decode");
        assert_eq!(
            parsed.canonical_rdata,
            vec![vec![192, 168, 1, 9]],
            "value round-trip"
        );
        // Delete and re-verify.
        let mut batch = Batch::new();
        repo::rrset::delete(&mut batch, "www.example.lan", 1, 1).expect("delete op");
        engine.commit(&batch).expect("commit delete");
        assert_eq!(engine.records(), 1, "one live record after delete");
    }
    {
        let engine = open_engine(&dir);
        assert_eq!(engine.records(), 1, "tombstone survives reopen");
        assert_eq!(engine.generation(), 3, "three generations total");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Regression: the daemon aborted at startup ("thread 'dnxpro-storage'
/// has overflowed its stack") because the worker thread's pre-engine
/// 256 KiB stack was too small to open the tree. The engine tests above
/// run on the harness's own threads and cannot see that, so drive the
/// real worker: spawn it, open a fresh store, and commit through it.
#[test]
fn storage_worker_opens_and_commits_on_its_own_stack() {
    let dir = store_dir("worker");
    // No eventfd: the wake write goes to a dummy fd and its failure is
    // ignored; the test polls completions with `wait_completion`.
    let handle =
        dnxpro::storage::worker::spawn(dir.clone(), 10_000, -1).expect("spawn storage worker");
    let started = handle
        .wait_completion(Duration::from_secs(15))
        .expect("worker startup completion");
    match started {
        StorageCompletion::Started { snapshot } => {
            assert_eq!(snapshot.generation, 0, "fresh store generation");
        }
        other => panic!("expected Started, got {other:?}"),
    }

    let mut batch = Batch::new();
    repo::rrset::put(
        &mut batch,
        "www.example.lan",
        1,
        1,
        &sample_value([192, 168, 1, 9], 300),
    )
    .expect("put op");
    handle.submit_commit(batch).expect("submit commit");
    let committed = handle
        .wait_completion(Duration::from_secs(15))
        .expect("worker commit completion");
    match committed {
        StorageCompletion::Committed {
            generation,
            snapshot,
        } => {
            assert_eq!(generation, 1, "generation after one commit");
            assert_eq!(snapshot.rrsets.len(), 1, "one live record after commit");
        }
        other => panic!("expected Committed, got {other:?}"),
    }
    handle.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mem_storage_parity_with_the_engine() {
    let dir = store_dir("parity");
    let mut engine = open_engine(&dir);
    let mut memory = MemStorage::new();
    let mutations: Vec<(&str, [u8; 4])> = vec![
        ("a.example.lan", [10, 0, 0, 1]),
        ("b.example.lan", [10, 0, 0, 2]),
        ("c.example.lan", [10, 0, 0, 3]),
    ];
    for (name, ip) in &mutations {
        let mut batch = Batch::new();
        repo::rrset::put(&mut batch, name, 1, 1, &sample_value(*ip, 60)).expect("put");
        engine.commit(&batch).expect("engine commit");
        memory.commit(&batch).expect("memory commit");
    }
    // A delete, then a further put.
    let mut batch = Batch::new();
    repo::rrset::delete(&mut batch, "b.example.lan", 1, 1).expect("delete");
    engine.commit(&batch).expect("engine delete");
    memory.commit(&batch).expect("memory delete");

    let engine_snapshot = engine.snapshot().expect("engine snapshot");
    let memory_snapshot = memory.snapshot().expect("memory snapshot");
    assert_eq!(
        engine_snapshot.rrsets.len(),
        memory_snapshot.rrsets.len(),
        "same live records"
    );
    assert_eq!(
        engine_snapshot.rrsets, memory_snapshot.rrsets,
        "identical rrsets"
    );
    assert_eq!(engine_snapshot.generation, memory_snapshot.generation);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pending_commit_cap_is_enforced() {
    let dir = store_dir("cap");
    let io = UringFs::new().expect("uring fs");
    let mut engine = Engine::open(&dir, Box::new(io), 8).expect("engine");
    let mut batch = Batch::new();
    for i in 0..16 {
        let name = format!("host{i}.example.lan");
        repo::rrset::put(&mut batch, &name, 1, 1, &sample_value([10, 0, 0, 9], 60)).expect("put");
    }
    let err = engine.commit(&batch).expect_err("over the record cap");
    assert!(
        matches!(err, dnxpro::storage::StorageError::TooLarge { .. }),
        "cap error, got {err:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn filesystem_backend_matches_fileops_trait() {
    // The engine reached the disk through the ring-backed FileOps only;
    // the trait surface must stay minimal (open/read_at/write_at/fsync/
    // close/size_of/read_all) per plan section 9.1.
    let dir = store_dir("fileops");
    let mut io = UringFs::new().expect("uring fs");
    let probe = dir.join("probe.bin");
    let fd = io.open(&probe, OpenMode::WriteNew).expect("open");
    io.write_at(fd, b"hello", 0).expect("write");
    io.fsync(fd).expect("fsync");
    io.close(fd).expect("close");
    assert_eq!(io.size_of(&probe).expect("size"), 5, "file size");
    let bytes = io.read_all(&probe, 1024).expect("read all");
    assert_eq!(bytes, b"hello", "content");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn table_files_are_checksum_sealed() {
    // Corrupting one byte of a persisted table must fail the reopen (the
    // engine's per-block checksums fail closed, plan 9.6), never serve
    // silently wrong data.
    let dir = store_dir("crc");
    {
        let mut engine = open_engine(&dir);
        put_record(&mut engine, "www.example.lan", [192, 168, 1, 9]);
    }
    let tables: Vec<std::path::PathBuf> = walk_engine_files(&dir)
        .into_iter()
        .filter(|path| {
            path.parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "tables")
        })
        .collect();
    assert!(!tables.is_empty(), "engine table files present");
    for table in &tables {
        let mut bytes = std::fs::read(table).expect("read table");
        if bytes.is_empty() {
            continue;
        }
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0x01;
        std::fs::write(table, bytes).expect("write corrupt table");
    }
    let io = UringFs::new().expect("uring fs");
    match Engine::open(&dir, Box::new(io), 10_000) {
        // Fail closed (digest/manifest verification), or
        Err(_) => {}
        // self-heal through the engine's per-block ECC: then the served
        // data must still be *correct*, never silently wrong (the engine
        // description's "self-healing per-block ECC").
        Ok(engine) => {
            let key = dnxpro::storage::key::rrset_key("www.example.lan", 1, 1).expect("key");
            match engine.get(&key).expect("get") {
                Some(value) => {
                    let parsed = RrsetValue::decode(&value).expect("decode");
                    assert_eq!(
                        parsed.canonical_rdata,
                        vec![vec![192, 168, 1, 9]],
                        "healed table serves the original value"
                    );
                }
                None => assert_eq!(engine.records(), 0, "no data served"),
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Recursively lists every file under the engine data directory (the
/// engine keeps tables under `tables/`, edit logs and bookkeeping at the
/// root).
pub(crate) fn walk_engine_files(root: &std::path::Path) -> Vec<std::path::PathBuf> {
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
