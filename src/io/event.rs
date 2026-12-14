//! eventfd and signalfd waits through the ring (plan section 7.7).
//!
//! The eventfd wakes the reactor when the storage worker completes work
//! (`eventfd` at setup, an `IORING_OP_READ` armed on the reactor; the
//! worker writes it through its own ring). The signalfd turns SIGTERM,
//! SIGINT, SIGHUP and SIGUSR1 into completions; the signals are blocked on
//! the thread first so no default dispositions run.

use crate::io::op::Sqe;
use crate::io::reactor::{HandlerId, Reactor};
use crate::io::sys;
use crate::io::IoError;

/// The wake-up signal set for the daemon (plan section 7.7).
pub const SIGNAL_SET: [i32; 4] = [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGUSR1];

/// Tag for reactor completions of a signalfd read.
pub const TAG_SIGNAL: u8 = 200;
/// Tag for reactor completions of the storage worker eventfd read.
pub const TAG_EVENTFD: u8 = 201;

/// An eventfd armed on the reactor as a READ.
#[derive(Debug)]
pub struct EventWaiter {
    fd: i32,
    counter: Box<[u8; 8]>,
}

impl EventWaiter {
    /// Creates the eventfd (setup syscall).
    ///
    /// # Errors
    /// Returns the syscall error.
    pub fn new() -> Result<Self, IoError> {
        let fd = sys::eventfd(0).map_err(|errno| IoError::Syscall("eventfd", errno))?;
        Ok(EventWaiter {
            fd,
            counter: Box::new([0u8; 8]),
        })
    }

    /// The raw fd (the storage worker writes it).
    #[must_use]
    pub fn fd(&self) -> i32 {
        self.fd
    }

    /// Arms the read on the reactor; completions arrive as [`TAG_EVENTFD`].
    ///
    /// # Errors
    /// Returns the submit error.
    pub fn arm(&mut self, rt: &mut Reactor, owner: HandlerId) -> Result<(), IoError> {
        let sqe = Sqe::read_fixed_size(self.fd, self.counter.as_mut_ptr(), 8);
        rt.submit(sqe, TAG_EVENTFD, owner).map(|_| ())
    }

    /// The accumulated counter (after a completion; not resettable by the
    /// kernel side, callers read and re-arm).
    #[must_use]
    pub fn counter(&self) -> u64 {
        let mut tmp = [0u8; 8];
        tmp.copy_from_slice(&self.counter[..]);
        u64::from_le_bytes(tmp)
    }
}

impl Drop for EventWaiter {
    fn drop(&mut self) {
        // Destructors never fail; best-effort close (orderly shutdown also
        // closes the fd through the ring).
        let _ = sys::close(self.fd);
    }
}

/// A signalfd armed on the reactor as a READ (128-byte siginfo buffer).
#[derive(Debug)]
pub struct SignalWaiter {
    fd: i32,
    info: Box<[u8; 128]>,
}

impl SignalWaiter {
    /// Blocks [`SIGNAL_SET`] on this thread and opens the signalfd.
    ///
    /// # Errors
    /// Returns the syscall error.
    pub fn new() -> Result<Self, IoError> {
        let fd =
            sys::signalfd(&SIGNAL_SET).map_err(|errno| IoError::Syscall("signalfd4", errno))?;
        Ok(SignalWaiter {
            fd,
            info: Box::new([0u8; 128]),
        })
    }

    /// The raw fd.
    #[must_use]
    pub fn fd(&self) -> i32 {
        self.fd
    }

    /// Arms the read; completions arrive as [`TAG_SIGNAL`].
    ///
    /// # Errors
    /// Returns the submit error.
    pub fn arm(&mut self, rt: &mut Reactor, owner: HandlerId) -> Result<(), IoError> {
        let sqe = Sqe::read_fixed_size(self.fd, self.info.as_mut_ptr(), 128);
        rt.submit(sqe, TAG_SIGNAL, owner).map(|_| ())
    }

    /// The signalled number from the last completion (siginfo byte offset 0
    /// as s32; kernels write the signal number there).
    #[must_use]
    pub fn signo(&self) -> i32 {
        let mut tmp = [0u8; 4];
        tmp.copy_from_slice(&self.info[0..4]);
        i32::from_le_bytes(tmp)
    }
}

impl Drop for SignalWaiter {
    fn drop(&mut self) {
        let _ = sys::close(self.fd);
    }
}
