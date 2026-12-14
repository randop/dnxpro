//! Operating-system integration.
//!
//! This layer owns capability detection, raw syscall shapes and small socket
//! helpers. It deliberately has no DNS, HTTP or storage policy knowledge.
//!
//! The DNS UDP listener, its eventfd wake path and the capability probe are
//! built on the `io-uring` crate; LSM file I/O runs on the Coordinode
//! engine's raw io_uring backend (`IoUringRawFs`, reached only through
//! `src/storage`). TCP framing and the control socket use portable blocking
//! calls behind the same typed API; see `docs/io-uring.md` for the exact
//! boundary and the rationale.

pub mod control_client;
pub mod dns;
pub mod peer;
pub(crate) mod ring;
pub(crate) mod socket;
pub mod tcp;
pub mod udp;
pub mod uring;

use std::fmt;

/// Errors produced by the OS integration layer.
#[derive(Debug)]
pub enum IoError {
    /// A wrapped standard I/O error.
    Io(std::io::Error),
    /// The syscall is not available on this kernel or architecture.
    Unsupported(&'static str),
    /// `io_uring` setup or registration failed.
    Uring {
        /// Operation that failed.
        op: &'static str,
        /// Raw `errno` value (`-errno` as returned by the syscall).
        errno: i32,
    },
    /// A peer credential could not be read.
    PeerCredentials(std::io::Error),
}

impl fmt::Display for IoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "{err}"),
            Self::Unsupported(what) => write!(f, "unsupported on this platform: {what}"),
            Self::Uring { op, errno } => {
                write!(f, "io_uring {op} failed with errno {errno}")
            }
            Self::PeerCredentials(err) => write!(f, "reading peer credentials: {err}"),
        }
    }
}

impl std::error::Error for IoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) | Self::PeerCredentials(err) => Some(err),
            Self::Unsupported(_) | Self::Uring { .. } => None,
        }
    }
}

impl From<std::io::Error> for IoError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

pub(crate) fn read_text(path: &std::path::Path, limit: usize) -> std::io::Result<String> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(path)?
        .take((limit as u64).saturating_add(1))
        .read_to_string(&mut text)?;
    if text.len() > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "input exceeds byte limit",
        ));
    }
    Ok(text)
}

/// Staging file owned exclusively until publication.
#[cfg(any(feature = "server", feature = "api"))]
pub(crate) mod staging {
    use std::{
        fs::{self, File, OpenOptions},
        io,
        os::unix::fs::OpenOptionsExt,
        path::{Path, PathBuf},
    };
    pub(crate) fn parent(path: &Path) -> &Path {
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
    }
    pub(crate) fn lock_file(path: &Path) -> io::Result<File> {
        fs::create_dir_all(parent(path))?;
        let mut lock = path.as_os_str().to_owned();
        lock.push(".lock");
        OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(lock)
    }
    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            if !self.0.as_os_str().is_empty() {
                let _ = fs::remove_file(&self.0);
            }
        }
    }
    pub(crate) fn replace(
        path: &Path,
        write: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> io::Result<()> {
        let dir = parent(path);
        fs::create_dir_all(dir)?;
        let nonce = getrandom::u64().map_err(|_| io::Error::other("random source unavailable"))?;
        let tmp = dir.join(format!(".dnx-{nonce:016x}.tmp"));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        let mut guard = Temp(tmp);
        write(&mut file)?;
        file.sync_all()?;
        fs::rename(&guard.0, path)?;
        guard.0.clear();
        Ok(())
    }
}
