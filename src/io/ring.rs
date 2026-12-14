//! Checked operating system calls.
#![allow(unsafe_code)]
use std::{io, path::Path};
#[cfg(feature = "server")]
pub(crate) fn statfs(path: &Path) -> io::Result<libc::statfs> {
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
    Ok(stat)
}
#[cfg(feature = "server")]
fn path_to_cstring(path: &Path) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))
}

use std::io::{Read, Write};
use std::{
    net::TcpStream,
    os::{fd::FromRawFd, unix::net::UnixStream},
    time::{Duration, Instant},
};
pub(crate) fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|t| !t.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}
#[cfg(feature = "server")]
pub(crate) fn ready<'a>(
    sockets: impl Iterator<Item = &'a std::net::UdpSocket>,
    deadline: Instant,
) -> io::Result<Vec<usize>> {
    use std::os::fd::AsRawFd;
    let mut fds: Vec<_> = sockets
        .map(|s| libc::pollfd {
            fd: s.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    loop {
        let wait = remaining(deadline)?.as_millis().clamp(1, i32::MAX as u128) as i32;
        // SAFETY: fds is writable for exactly the supplied count, and poll retains no pointers.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, wait) };
        if n >= 0 {
            return Ok(fds
                .iter()
                .enumerate()
                .filter_map(|(i, p)| (p.revents != 0).then_some(i))
                .collect());
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

pub(crate) fn connect_unix(
    path: &Path,
    deadline: Instant,
    stopped: &dyn Fn() -> bool,
) -> io::Result<UnixStream> {
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: all fields of sockaddr_un admit zero initialization.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as _;
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.len() >= addr.sun_path.len() || bytes.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for (dst, b) in addr.sun_path.iter_mut().zip(bytes) {
        *dst = *b as _;
    }
    loop {
        if stopped() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        remaining(deadline)?;
        // SAFETY: socket has no pointer arguments; failure is checked before ownership transfer.
        let raw = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: raw is a new, exclusively owned stream descriptor.
        let stream = unsafe { UnixStream::from_raw_fd(raw) };
        // SAFETY: addr is a fully initialized sockaddr_un and lives through connect.
        if unsafe { libc::connect(raw, (&raw const addr).cast(), size_of_val(&addr) as _) } == 0 {
            stream.set_nonblocking(false)?;
            return Ok(stream);
        }
        let e = io::Error::last_os_error();
        if !matches!(
            e.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        ) {
            return Err(e);
        }
        drop(stream);
        std::thread::sleep(remaining(deadline)?.min(Duration::from_millis(5)));
    }
}

pub(crate) struct Timed<S>(pub S, pub Instant);
macro_rules! timed {
    ($t:ty) => {
        impl Read for Timed<$t> {
            fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
                self.0.set_read_timeout(Some(remaining(self.1)?))?;
                let n = self.0.read(b)?;
                remaining(self.1)?;
                Ok(n)
            }
        }
        impl Write for Timed<$t> {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                self.0.set_write_timeout(Some(remaining(self.1)?))?;
                let n = self.0.write(b)?;
                remaining(self.1)?;
                Ok(n)
            }
            fn flush(&mut self) -> io::Result<()> {
                self.0.flush()
            }
        }
    };
}

timed!(TcpStream);
