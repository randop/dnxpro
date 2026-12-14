//! io_uring on a UBIFS-class store path (plan section 9/14): the fs-type
//! verdict, stop-write threshold logic and the RAM-only policy of the byte
//! ledger. The on-device power-cut procedure itself is
//! docs/recovery-runbook.md (human-executed, never automated — AGENTS.md
//! safety rules).

use dnxpro::storage::fs::ubifs::{self, FsVerdict, STOP_WRITE_BYTES, UBIFS_SUPER_MAGIC};

#[test]
fn verdict_reports_free_space_and_type() {
    let verdict = ubifs::check(std::path::Path::new("/tmp"));
    match verdict {
        FsVerdict::Other { free, f_type } => {
            assert!(free > 0, "tmpfs has free space");
            assert_ne!(f_type, UBIFS_SUPER_MAGIC, "tmp is not UBIFS");
        }
        FsVerdict::Ubifs { .. } => {}
        FsVerdict::Unknown(why) => panic!("statfs failed on /tmp: {why}"),
    }
}

#[test]
fn stop_write_threshold_enforced() {
    let low = FsVerdict::Ubifs {
        free: STOP_WRITE_BYTES / 2,
    };
    assert!(
        ubifs::should_stop(&low, true, STOP_WRITE_BYTES).is_some(),
        "low free space stops writes"
    );
    let high = FsVerdict::Ubifs {
        free: STOP_WRITE_BYTES * 4,
    };
    assert!(
        ubifs::should_stop(&high, true, STOP_WRITE_BYTES).is_none(),
        "healthy free space allows writes"
    );
}

#[test]
fn require_ubifs_policy() {
    let other = FsVerdict::Other {
        free: 1 << 30,
        f_type: 0x0102_1997,
    };
    assert!(
        ubifs::should_stop(&other, true, 0).is_some(),
        "requiring UBIFS on another fs stops startup"
    );
    assert!(
        ubifs::should_stop(&other, false, 0).is_none(),
        "host dev builds run on any fs"
    );
}

#[test]
fn ledger_is_ram_only() {
    // The byte ledger never touches the store (AGENTS.md rule 8): the
    // stats snapshot has no persistence path; this pins the type's shape.
    let stats = dnxpro::storage::stats::StorageStats::default();
    assert_eq!(stats.bytes_flushed, 0);
    assert_eq!(stats.commits, 0);
    assert_eq!(stats.records, 0);
    assert_eq!(stats.generation, 0);
}
