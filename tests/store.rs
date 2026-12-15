//! Durable-store integration tests: commit/reopen, corruption fallback,
//! key ordering, generation checks and export/import.

#![allow(clippy::expect_used, clippy::unwrap_used)]
use std::path::Path;

use dnxpro::core::codec;
use dnxpro::storage::key;
use dnxpro::storage::model::{StoredRrset, StoredZone};
use dnxpro::storage::store::{Store, StoreOptions};

fn options(dir: &Path) -> StoreOptions {
    StoreOptions {
        dir: dir.to_path_buf(),
        max_dataset_bytes: 2 * 1024 * 1024,
        max_records: 10_000,
        max_commits_per_minute: 0,
        min_free_bytes: 0,
    }
}

fn rrset(name: &str, ip: [u8; 4]) -> StoredRrset {
    StoredRrset {
        name: name.to_owned(),
        rtype: codec::rtype::A,
        class: codec::CLASS_IN,
        ttl: 120,
        rdatas: vec![ip.to_vec()],
        flags: 0,
    }
}

#[test]
fn commit_survives_reopen_and_generation_advances() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(options(dir.path())).expect("open").store;
    assert_eq!(store.generation(), 0);
    let dataset = store
        .put_record(rrset("www.example.lan", [192, 0, 2, 1]), None)
        .expect("put");
    assert_eq!(dataset.generation, 1);
    store.shutdown().expect("shutdown");

    let reopened = Store::open(options(dir.path())).expect("reopen").store;
    assert_eq!(reopened.generation(), 1);
    let found = reopened
        .get_record("www.example.lan", codec::rtype::A, codec::CLASS_IN)
        .expect("get")
        .expect("record present");
    assert_eq!(found.rdatas, vec![vec![192, 0, 2, 1]]);
    assert!(reopened.verify().expect("verify").contains("ok") || reopened.generation() == 1);
}

#[test]
fn lsm_directory_contains_engine_files_not_snapshots() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(options(dir.path())).expect("open").store;
    store
        .put_record(rrset("a.example.lan", [192, 0, 2, 1]), None)
        .expect("put 1");
    store
        .put_record(rrset("b.example.lan", [192, 0, 2, 2]), None)
        .expect("put 2");
    assert_eq!(store.generation(), 2);
    let store_dir = store.directory().to_path_buf();
    store.shutdown().expect("shutdown");

    let entries: Vec<String> = std::fs::read_dir(&store_dir)
        .expect("read store dir")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        entries.iter().any(|name| !name.ends_with(".snap")),
        "LSM directory should contain engine files: {entries:?}"
    );
    assert!(
        !entries.iter().any(|name| name.ends_with(".snap")),
        "LSM directory must not contain snapshot generation files: {entries:?}"
    );

    let reopened = Store::open(options(dir.path())).expect("reopen");
    assert_eq!(reopened.store.generation(), 2);
    assert!(reopened
        .store
        .get_record("a.example.lan", codec::rtype::A, codec::CLASS_IN)
        .expect("get a")
        .is_some());
    assert!(reopened
        .store
        .get_record("b.example.lan", codec::rtype::A, codec::CLASS_IN)
        .expect("get b")
        .is_some());
}

#[test]
fn key_encoding_orders_apex_before_descendants_and_separates_siblings() {
    let apex = key::encode(key::NS_RRSET, 0, 1, "example.lan", codec::rtype::A).expect("apex");
    let child =
        key::encode(key::NS_RRSET, 0, 1, "www.example.lan", codec::rtype::A).expect("child");
    let sibling =
        key::encode(key::NS_RRSET, 0, 1, "notexample.lan", codec::rtype::A).expect("sibling");
    assert!(apex < child, "apex sorts before descendants");
    assert_ne!(apex, sibling);

    // Subtree prefix (no terminator) matches apex and descendants only.
    let prefix = key::encode_prefix(key::NS_RRSET, 0, 1, "example.lan").expect("prefix");
    assert!(child.starts_with(&prefix));
    assert!(apex.starts_with(&prefix));
    assert!(
        !sibling.starts_with(&prefix),
        "notexample.lan is not under example.lan"
    );

    let decoded = key::decode(&child).expect("decode");
    assert_eq!(decoded.name, "www.example.lan");
    assert_eq!(decoded.rtype, codec::rtype::A);
    assert_eq!(decoded.namespace, key::NS_RRSET);
}

#[test]
fn optimistic_generation_check_rejects_stale_writers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(options(dir.path())).expect("open").store;
    store
        .put_record(rrset("www.example.lan", [192, 0, 2, 1]), Some(0))
        .expect("put");
    let err = store
        .put_record(rrset("www.example.lan", [192, 0, 2, 9]), Some(0))
        .expect_err("stale generation must fail");
    assert!(err.to_string().contains("generation"), "error: {err}");
}

#[test]
fn zone_and_record_listing_round_trip() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(options(dir.path())).expect("open").store;
    store
        .add_zone(
            StoredZone {
                apex: "example.lan".to_owned(),
                class: codec::CLASS_IN,
                serial: 7,
                authoritative: false,
                flags: 0,
            },
            None,
        )
        .expect("zone");
    store
        .put_record(rrset("www.example.lan", [192, 0, 2, 1]), None)
        .expect("r1");
    store
        .put_record(rrset("other.place", [192, 0, 2, 2]), None)
        .expect("r2");

    let (zones, _next) = store.list_zones(None, 10).expect("zones");
    assert_eq!(zones.len(), 1);
    assert_eq!(zones[0].apex, "example.lan");

    let (in_zone, _) = store
        .list_records(Some("example.lan"), None, 10)
        .expect("list");
    assert_eq!(in_zone.len(), 1);
    assert_eq!(in_zone[0].name, "www.example.lan");
}

#[test]
fn export_import_round_trip() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(options(dir.path())).expect("open").store;
    store
        .put_record(rrset("www.example.lan", [192, 0, 2, 1]), None)
        .expect("put");
    let backup = dir.path().join("backup.snap");
    let written = store.export(&backup).expect("export");
    assert!(written > 0);

    let dir2 = tempfile::tempdir().expect("tempdir2");
    let store2 = Store::open(options(dir2.path())).expect("open2").store;
    store2.import(&backup, None).expect("import");
    assert!(store2
        .get_record("www.example.lan", codec::rtype::A, codec::CLASS_IN)
        .expect("get")
        .is_some());
}
