//! File backends for the engine (plan section 9.1, file `storage/fs/`).
//!
//! The engine reaches the disk **only** through the `FileOps` trait.
//! Production uses `UringFs` (every byte crosses Ring B inside the storage
//! worker); host tests may use `HostFs` behind the `host-fs` feature
//! (plan section 7.9). Policy (segment lifecycle, durability ordering)
//! lives in `engine.rs`, never here.

pub mod ubifs;

use crate::io::file::BlockingRing;
use crate::io::IoError;
use std::path::Path;

/// How a file is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenMode {
    /// Read only.
    Read,
    /// Write only, create or truncate.
    WriteTrunc,
    /// Write only, create new (fails if it exists).
    WriteNew,
}

/// Filesystem operations the engine needs.
pub trait FileOps {
    /// Opens a file; returns its raw fd.
    ///
    /// # Errors
    /// Returns the backend error.
    fn open(&mut self, path: &Path, mode: OpenMode) -> Result<i32, EngineIoError>;

    /// Positional read; returns the byte count.
    ///
    /// # Errors
    /// Returns the backend error.
    fn read_at(&mut self, fd: i32, buf: &mut [u8], offset: u64) -> Result<usize, EngineIoError>;

    /// Positional write; returns the byte count.
    ///
    /// # Errors
    /// Returns the backend error.
    fn write_at(&mut self, fd: i32, buf: &[u8], offset: u64) -> Result<usize, EngineIoError>;

    /// Durable flush.
    ///
    /// # Errors
    /// Returns the backend error.
    fn fsync(&mut self, fd: i32) -> Result<(), EngineIoError>;

    /// Close.
    ///
    /// # Errors
    /// Returns the backend error.
    fn close(&mut self, fd: i32) -> Result<(), EngineIoError>;

    /// Size of a file by path.
    ///
    /// # Errors
    /// Returns the backend error (including absent files).
    fn size_of(&mut self, path: &Path) -> Result<u64, EngineIoError>;

    /// Reads the whole file into memory (bounded by `cap`).
    ///
    /// # Errors
    /// Returns the backend error, or [`EngineIoError::TooLarge`] over the
    /// cap, [`EngineIoError::Missing`] when empty.
    fn read_all(&mut self, path: &Path, cap: usize) -> Result<Vec<u8>, EngineIoError>;
}

/// Backend errors normalized for the engine.
#[derive(Debug)]
pub enum EngineIoError {
    /// Underlying io failure.
    Io(IoError),
    /// Host filesystem failure.
    Host(std::io::Error),
    /// Size cap exceeded.
    TooLarge,
    /// File missing.
    Missing,
}

impl core::fmt::Display for EngineIoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            EngineIoError::Io(e) => write!(f, "uring io: {e}"),
            EngineIoError::Host(e) => write!(f, "host io: {e}"),
            EngineIoError::TooLarge => f.write_str("file over the size cap"),
            EngineIoError::Missing => f.write_str("file missing"),
        }
    }
}

impl std::error::Error for EngineIoError {}

impl From<IoError> for EngineIoError {
    fn from(e: IoError) -> Self {
        EngineIoError::Io(e)
    }
}

impl From<std::io::Error> for EngineIoError {
    fn from(e: std::io::Error) -> Self {
        EngineIoError::Host(e)
    }
}

/// Ring-backed backend: every operation is a submit-and-wait on Ring B of
/// the storage worker (plan section 5.2).
#[derive(Debug)]
pub struct UringFs {
    ring: BlockingRing,
}

impl UringFs {
    /// Creates the backend with its own ring (called on the storage worker
    /// thread).
    ///
    /// # Errors
    /// Returns the ring setup error.
    pub fn new() -> Result<Self, IoError> {
        Ok(UringFs {
            ring: BlockingRing::new()?,
        })
    }

    fn mode_flags(mode: OpenMode) -> u32 {
        match mode {
            OpenMode::Read => (libc::O_RDONLY | libc::O_CLOEXEC) as u32,
            OpenMode::WriteTrunc => {
                (libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC) as u32
            }
            OpenMode::WriteNew => {
                (libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC) as u32
            }
        }
    }
}

impl FileOps for UringFs {
    fn open(&mut self, path: &Path, mode: OpenMode) -> Result<i32, EngineIoError> {
        let fd = self
            .ring
            .open(path, Self::mode_flags(mode) as i32, 0o600)
            .map_err(EngineIoError::Io)?;
        Ok(fd)
    }

    fn read_at(&mut self, fd: i32, buf: &mut [u8], offset: u64) -> Result<usize, EngineIoError> {
        self.ring
            .read_at(fd, buf, offset)
            .map_err(EngineIoError::Io)
    }

    fn write_at(&mut self, fd: i32, buf: &[u8], offset: u64) -> Result<usize, EngineIoError> {
        self.ring
            .write_at(fd, buf, offset)
            .map_err(EngineIoError::Io)
    }

    fn fsync(&mut self, fd: i32) -> Result<(), EngineIoError> {
        self.ring.fsync(fd).map_err(EngineIoError::Io)
    }

    fn close(&mut self, fd: i32) -> Result<(), EngineIoError> {
        self.ring.close_fd(fd).map_err(EngineIoError::Io)
    }

    fn size_of(&mut self, path: &Path) -> Result<u64, EngineIoError> {
        let mut out = [0u8; 256];
        self.ring.statx(path, &mut out).map_err(EngineIoError::Io)?;
        Ok(crate::io::file::statx_size(&out))
    }

    fn read_all(&mut self, path: &Path, cap: usize) -> Result<Vec<u8>, EngineIoError> {
        let size = self.size_of(path)?;
        if size > cap as u64 {
            return Err(EngineIoError::TooLarge);
        }
        if size == 0 {
            return Err(EngineIoError::Missing);
        }
        let fd = self.open(path, OpenMode::Read)?;
        let mut buf = vec![0u8; size as usize];
        let result = (|| {
            let mut filled = 0;
            while let Some(rest) = buf.get_mut(filled..).filter(|s| !s.is_empty()) {
                let n = self.read_at(fd, rest, filled as u64)?;
                if n == 0 {
                    return Err(EngineIoError::Io(IoError::Ring("short read".into())));
                }
                filled = filled.saturating_add(n);
            }
            Ok(())
        })();
        let close = self.close(fd);
        result?;
        close?;
        Ok(buf)
    }
}

/// Host filesystem backend (`std::fs`), allowed only in host test/dev
/// builds behind the `host-fs` feature (plan section 7.9).
#[cfg(feature = "host-fs")]
#[derive(Debug, Default)]
pub struct HostFs {
    files: std::collections::BTreeMap<i32, std::fs::File>,
}

#[cfg(feature = "host-fs")]
impl FileOps for HostFs {
    fn open(&mut self, path: &Path, mode: OpenMode) -> Result<i32, EngineIoError> {
        use std::os::fd::AsRawFd;
        let file = match mode {
            OpenMode::Read => std::fs::OpenOptions::new().read(true).open(path)?,
            OpenMode::WriteTrunc => std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(path)?,
            OpenMode::WriteNew => std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)?,
        };
        let fd = file.as_raw_fd();
        self.files.insert(fd, file);
        Ok(fd)
    }

    fn read_at(&mut self, fd: i32, buf: &mut [u8], offset: u64) -> Result<usize, EngineIoError> {
        let file = self.files.get(&fd).ok_or(EngineIoError::Missing)?;
        let out = std::os::unix::fs::FileExt::read_at(file, buf, offset);
        out.map_err(EngineIoError::Host)
    }

    fn write_at(&mut self, fd: i32, buf: &[u8], offset: u64) -> Result<usize, EngineIoError> {
        let file = self.files.get(&fd).ok_or(EngineIoError::Missing)?;
        let out = std::os::unix::fs::FileExt::write_at(file, buf, offset);
        out.map_err(EngineIoError::Host)
    }

    fn fsync(&mut self, fd: i32) -> Result<(), EngineIoError> {
        let file = self.files.get(&fd).ok_or(EngineIoError::Missing)?;
        let out = file.sync_all();
        out.map_err(EngineIoError::Host)
    }

    fn close(&mut self, fd: i32) -> Result<(), EngineIoError> {
        self.files.remove(&fd).ok_or(EngineIoError::Missing)?;
        Ok(())
    }

    fn size_of(&mut self, path: &Path) -> Result<u64, EngineIoError> {
        std::fs::metadata(path)
            .map(|m| m.len())
            .map_err(|_| EngineIoError::Missing)
    }

    fn read_all(&mut self, path: &Path, cap: usize) -> Result<Vec<u8>, EngineIoError> {
        use std::io::Read;
        let limit = cap.checked_add(1).ok_or(EngineIoError::TooLarge)?;
        let mut buf = Vec::new();
        std::fs::File::open(path)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    EngineIoError::Missing
                } else {
                    EngineIoError::Host(e)
                }
            })?
            .take(limit as u64)
            .read_to_end(&mut buf)?;
        if buf.is_empty() {
            return Err(EngineIoError::Missing);
        }
        if buf.len() > cap {
            return Err(EngineIoError::TooLarge);
        }
        Ok(buf)
    }
}
