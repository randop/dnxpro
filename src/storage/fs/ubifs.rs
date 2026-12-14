//! UBIFS free-space watchdog (plan section 9, `fs/ubifs.rs`).
//!
//! At startup the store path is checked with `statfs`: the type must be
//! UBIFS when `require_ubifs` is set (target profile), and free space must
//! exceed the stop-write threshold. Periodic re-checks read the value
//! through ring file ops in the maintenance path (`/sys` and `/proc` are
//! not on UBIFS, so reading them never wears NAND).

/// UBIFS superblock magic (uapi `linux/magic.h` in the target SDK).
pub const UBIFS_SUPER_MAGIC: u64 = 0x2405_1905;
/// Default stop-write threshold for the store directory.
pub const STOP_WRITE_BYTES: u64 = 32 * 1024 * 1024;
/// Path to the UBI character device sysfs tree (target only).
pub const UBI_SYSFS: &str = "/sys/class/ubi";

/// Filesystem check verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsVerdict {
    /// The path is on UBIFS with the given free bytes.
    Ubifs {
        /// Free bytes reported by statfs.
        free: u64,
    },
    /// The path is on another filesystem with the given free bytes.
    Other {
        /// Free bytes.
        free: u64,
        /// The f_type value seen.
        f_type: u64,
    },
    /// statfs failed.
    Unknown(String),
}

/// Checks the store path with `statfs` (startup-time syscall, plan 3.3).
#[must_use]
pub fn check(path: &std::path::Path) -> FsVerdict {
    let cpath = path_to_c(path);
    let mut stat: libc::statvfs = unsafe { core::mem::zeroed() };
    let ret = unsafe {
        // SAFETY: `statvfs` writes into the caller-owned struct for the
        // given NUL-terminated path.
        libc::statvfs(cpath.as_ptr() as *const core::ffi::c_char, &mut stat)
    };
    if ret != 0 {
        return FsVerdict::Unknown(format!(
            "statvfs errno {}",
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
        ));
    }
    let free = u64::from(stat.f_bavail) * u64::from(stat.f_frsize);
    // statvfs does not expose f_type; use statfs for the magic.
    let mut sfs: libc::statfs = unsafe { core::mem::zeroed() };
    let ret2 = unsafe {
        // SAFETY: `statfs` writes into the caller-owned struct.
        libc::statfs(cpath.as_ptr() as *const core::ffi::c_char, &mut sfs)
    };
    if ret2 != 0 {
        return FsVerdict::Unknown("statfs failed".into());
    }
    let f_type = sfs.f_type as u64;
    if f_type == UBIFS_SUPER_MAGIC {
        FsVerdict::Ubifs { free }
    } else {
        FsVerdict::Other { free, f_type }
    }
}

/// Whether writing should stop given the verdict.
#[must_use]
pub fn should_stop(verdict: &FsVerdict, require_ubifs: bool, threshold: u64) -> Option<String> {
    let (fs_ok, free) = match verdict {
        FsVerdict::Ubifs { free } => (true, *free),
        FsVerdict::Other { free, .. } => (!require_ubifs, *free),
        FsVerdict::Unknown(_why) => (false, 0),
    };
    if !fs_ok {
        let reason = if require_ubifs {
            format!(
                "store path is not on UBIFS ({reason})",
                reason = why_detail(verdict)
            )
        } else {
            format!("store path unusable: {}", why_detail(verdict))
        };
        return Some(reason);
    }
    if free < threshold {
        return Some(format!(
            "free space {free} under stop-write threshold {threshold}"
        ));
    }
    None
}

fn why_detail(verdict: &FsVerdict) -> String {
    match verdict {
        FsVerdict::Unknown(why) => why.clone(),
        other => format!("{other:?}"),
    }
}

fn path_to_c(path: &std::path::Path) -> Vec<u8> {
    let mut out: Vec<u8> = path.as_os_str().as_encoded_bytes().to_vec();
    out.push(0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tmp_path_verdict_is_other_but_has_free_space() {
        let verdict = check(std::path::Path::new("/tmp"));
        match &verdict {
            FsVerdict::Other { free, .. } => assert!(*free > 0, "tmp has free space"),
            FsVerdict::Ubifs { free } => assert!(*free > 0, "ubifs free space"),
            FsVerdict::Unknown(why) => panic!("statfs failed on /tmp: {why}"),
        }
        // Not requiring UBIFS on a host dev build must not stop writes.
        assert!(
            should_stop(&verdict, false, 1024).is_none(),
            "host tmp verdict allows writes"
        );
        // Requiring UBIFS on a host must produce a diagnostic.
        assert!(
            should_stop(&verdict, true, 1024).is_some(),
            "required-ubifs verdict stops writes"
        );
    }
}
