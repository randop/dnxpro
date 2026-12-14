//! Filesystem checks used at startup and by the write-admission guard.
//!
//! The only unsafe code in the storage layer is the two `statfs` calls in
//! this file; both are reviewed and documented below.

#![allow(unsafe_code)]

use std::fs;
use std::io;
use std::path::Path;

/// Human-readable filesystem type for `path`, using one `statfs` call.
///
/// # Errors
/// Returns the underlying I/O error when `statfs` fails.
pub fn filesystem_type(path: &Path) -> io::Result<String> {
    let c_path = path_to_cstring(path)?;
    // SAFETY: `c_path` is a valid NUL-terminated path; `stat` is writable
    // storage for the kernel's result. The buffer is zeroed first so all
    // padding is initialised.
    let mut stat: libc::statfs = unsafe { core::mem::zeroed() };
    // SAFETY: valid pointers, no aliasing, kernel writes only into `stat`.
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &raw mut stat) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    #[allow(clippy::unnecessary_cast)]
    let magic = stat.f_type as u64;
    Ok(match magic {
        0x2405_1905 => "ubifs".to_owned(),
        0xef53 => "ext4".to_owned(),
        0x0102_1994 => "tmpfs".to_owned(),
        0x794c_7630 => "overlayfs".to_owned(),
        0x9123_683e => "btrfs".to_owned(),
        0x5846_5342 => "xfs".to_owned(),
        other => format!("unknown(0x{other:x})"),
    })
}

/// Verify that `path` is on the expected filesystem, when an expectation is
/// configured. Returns the actual type.
///
/// # Errors
/// Returns an error when `statfs` fails or the type does not match.
pub fn check_expected(path: &Path, expected: &str) -> Result<String, String> {
    let actual = filesystem_type(path).map_err(|err| format!("statfs {path:?}: {err}"))?;
    if expected.is_empty() || actual == expected {
        Ok(actual)
    } else {
        Err(format!(
            "filesystem for {path:?} is {actual}, expected {expected}"
        ))
    }
}

/// Free bytes available to an unprivileged writer.
///
/// # Errors
/// Returns the underlying I/O error when `statfs` fails.
pub fn available_bytes(path: &Path) -> io::Result<u64> {
    let c_path = path_to_cstring(path)?;
    // SAFETY: as in `filesystem_type`.
    let mut stat: libc::statfs = unsafe { core::mem::zeroed() };
    // SAFETY: as in `filesystem_type`.
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &raw mut stat) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let block_size = u64::try_from(stat.f_bsize).unwrap_or(0);
    let available = stat.f_bavail;
    Ok(block_size.saturating_mul(available))
}

/// Read a UBI free-eraseblock count from sysfs when present.
///
/// This is a diagnostic helper; the LSM store's primary guard uses
/// `available_bytes` because UBIFS free space is not directly exposed on the
/// kernel version targeted by the Pico.
#[must_use]
pub fn ubi_available_eraseblocks(device: &str) -> Option<u64> {
    let path = format!("/sys/class/ubi/{device}/avail_eraseblocks");
    fs::read_to_string(path)
        .ok()
        .and_then(|text| text.trim().parse().ok())
}

fn path_to_cstring(path: &Path) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tempdir_has_a_known_type() {
        let dir = tempfile::tempdir().expect("tempdir");
        let kind = filesystem_type(dir.path()).expect("statfs");
        assert!(!kind.is_empty());
        assert!(check_expected(dir.path(), "").is_ok());
    }

    #[test]
    fn space_is_positive() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(available_bytes(dir.path()).expect("space") > 0);
    }
}
