//! Unix peer-credential lookup used by the control socket authorization.

#![allow(unsafe_code)] // Reviewed: one getsockopt call with POD output.

use std::io;
use std::mem::size_of;
use std::os::fd::AsRawFd;

/// Credentials of the process at the other end of a unix stream socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCredentials {
    /// Effective user id of the peer.
    pub uid: u32,
    /// Effective group id of the peer.
    pub gid: u32,
    /// Process id of the peer.
    pub pid: i32,
}

/// Read `SO_PEERCRED` once for an accepted unix connection.
///
/// # Errors
/// Returns [`super::IoError::PeerCredentials`] when the kernel rejects the
/// `getsockopt` call.
#[expect(clippy::expect_used, reason = "ucred size always fits socklen_t")]
pub fn peer_credentials(socket: &impl AsRawFd) -> Result<PeerCredentials, super::IoError> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len =
        libc::socklen_t::try_from(size_of::<libc::ucred>()).expect("ucred size fits socklen_t");
    // SAFETY: `cred` and `len` are valid writable storage of the sizes the
    // kernel expects for SO_PEERCRED; the fd is valid for the call duration.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::from_mut(&mut cred).cast(),
            &raw mut len,
        )
    };
    if rc == 0 {
        Ok(PeerCredentials {
            uid: cred.uid,
            gid: cred.gid,
            pid: cred.pid,
        })
    } else {
        Err(super::IoError::PeerCredentials(io::Error::last_os_error()))
    }
}
