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
pub mod peer;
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
