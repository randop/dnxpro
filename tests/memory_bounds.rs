//! Memory bounds (plan section 3.4, AGENTS.md rules 18-20): the admin
//! index cap, the packet pool bound, the frame caps and the slot-table
//! bound — each with the documented number.

use dnxpro::core::cache::{AdminCache, CACHE_CAP};
use dnxpro::io::buf::{BufPool, BUF_SIZE};
use dnxpro::io::reactor::{MAX_SLOTS, TAG_SINK};
use dnxpro::io::uds::frame::{FrameDecoder, MAX_REQUEST, MAX_RESPONSE};
use dnxpro::proto::storage::{RrsetValue, ZoneMetadata};
use dnxpro::storage::Snapshot;

#[test]
fn admin_index_cap_is_2mib() {
    assert_eq!(CACHE_CAP, 2 * 1024 * 1024, "plan section 3.4");
}

#[test]
fn oversize_dataset_fails_startup_rather_than_dropping() {
    let mut snapshot = Snapshot::default();
    for i in 0..25_000 {
        snapshot.rrsets.push((
            format!("host{i}.example.lan"),
            1,
            1,
            RrsetValue {
                schema_version: dnxpro::proto::storage::SCHEMA_VERSION,
                ttl_seconds: 60,
                canonical_rdata: vec![vec![7u8; 100]],
                flags: 0,
                ..RrsetValue::default()
            },
        ));
    }
    let error = AdminCache::from_snapshot(&snapshot, Vec::new()).err();
    assert!(
        matches!(error, Some(dnxpro::core::cache::CacheError::OverCap { .. })),
        "startup fails with a diagnostic, got {error:?}"
    );
}

#[test]
fn packet_pool_bound_is_explicit() {
    let mut pool = BufPool::new(4);
    for _ in 0..4 {
        pool.alloc().expect("within cap");
    }
    let error = pool.alloc().expect_err("over cap");
    assert!(
        error.to_string().contains("exhausted"),
        "pool error text: {error}"
    );
    assert_eq!(pool.in_use(), 4);
    assert_eq!(BUF_SIZE, 4096, "4 KiB packet slots");
    pool.release();
    assert_eq!(pool.in_use(), 3, "guard release");
}

#[test]
fn frame_caps_match_the_plan() {
    assert_eq!(MAX_REQUEST, 64 * 1024, "requests capped at 64 KiB");
    assert_eq!(MAX_RESPONSE, 256 * 1024, "responses capped at 256 KiB");
    let mut decoder = FrameDecoder::new();
    let declared = (MAX_REQUEST as u32 + 1).to_be_bytes();
    assert!(
        decoder.feed(&declared, MAX_REQUEST).is_err(),
        "oversize frame rejected before allocation"
    );
}

#[test]
fn reactor_slot_table_is_bounded() {
    assert_eq!(MAX_SLOTS, 512, "bounded slot table");
    let _ = TAG_SINK;
}

#[test]
fn zone_table_and_record_set_are_bounded_by_the_dataset() {
    // The cache holds the whole dataset: zone count is bounded by the
    // byte cap since every zone contributes metadata bytes.
    let mut snapshot = Snapshot::default();
    for i in 0..3000 {
        snapshot.zones.push(ZoneMetadata {
            schema_version: dnxpro::proto::storage::SCHEMA_VERSION,
            dns_class: 1,
            serial: 0,
            flags: if false {
                dnxpro::proto::storage::ZONE_FLAG_AUTHORITATIVE
            } else {
                0
            },
            canonical_apex_wire: dnxpro::storage::key::name_to_wire(&format!(
                "zone{i}.example.lan"
            ))
            .expect("wire"),
            ..ZoneMetadata::default()
        });
    }
    // 3000 zones × ~40 bytes stays under the cap; a successful build
    // proves the accounting includes zone metadata, not just rrsets.
    let cache = AdminCache::from_snapshot(&snapshot, Vec::new()).expect("within cap");
    assert_eq!(cache.zones(), 3000);
    assert!(
        cache.bytes() > 3000 * 20,
        "zones counted in the byte budget"
    );
}
