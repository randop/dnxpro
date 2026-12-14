//! Unix control socket client (plan section 7.5, file `uds/client.rs`).
//!
//! The client side is also io_uring-based and shared by `dnxtool` and
//! `dnxapi`:
//!
//! * `dnxtool` runs one short-lived exchange per invocation:
//!   `blocking_exchange` connects (setup syscall), writes the request
//!   frame and reads the response frame as submit-and-wait ring ops.
//! * `dnxapi` embeds [`CtlClientIo`] in its single handler and drives the
//!   exchange as reactor state (send completion, then receive completion,
//!   then frame decode).

use crate::io::net::{TcpRecvPost, TcpSendPost};
use crate::io::reactor::{HandlerId, Reactor, SlotId};
use crate::io::ring::Ring;
use crate::io::uds::frame::{encode_frame, FrameDecoder, MAX_REQUEST, MAX_RESPONSE};
use crate::io::IoError;
use std::path::{Path, PathBuf};

/// Client errors.
#[derive(Debug)]
pub enum CtlClientError {
    /// Setup or ring failure.
    Io(IoError),
    /// The socket path does not exist (server not running).
    NotRunning(PathBuf),
    /// The connection closed before the response arrived.
    Closed,
    /// The response frame violated the size cap.
    Oversize {
        /// Declared length.
        declared: u32,
    },
    /// The response could not be decoded.
    Decode(crate::proto::DecodeError),
    /// The deadline elapsed before the response arrived.
    Timeout,
}

impl core::fmt::Display for CtlClientError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CtlClientError::Io(e) => write!(f, "io: {e}"),
            CtlClientError::NotRunning(path) => write!(f, "not running at {}", path.display()),
            CtlClientError::Closed => f.write_str("control connection closed"),
            CtlClientError::Oversize { declared } => {
                write!(f, "response frame length {declared} over the cap")
            }
            CtlClientError::Decode(e) => write!(f, "decode: {e}"),
            CtlClientError::Timeout => f.write_str("request timed out"),
        }
    }
}

impl std::error::Error for CtlClientError {}

impl From<IoError> for CtlClientError {
    fn from(e: IoError) -> Self {
        CtlClientError::Io(e)
    }
}

/// Connects to the control socket with an ordinary setup syscall.
///
/// # Errors
/// Returns [`CtlClientError::NotRunning`] when the path is absent, the
/// syscall error otherwise.
pub fn connect(path: &Path) -> Result<i32, CtlClientError> {
    if !path.exists() {
        return Err(CtlClientError::NotRunning(path.to_path_buf()));
    }
    let addr = crate::io::sys::unix_addr(path)?;
    let fd = crate::io::sys::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
        .map_err(|errno| IoError::Syscall("socket(af_unix)", errno))?;
    let len = core::mem::size_of::<libc::sockaddr_un>() as u32;
    crate::io::sys::connect_unix(fd, &addr, len).map_err(|errno| {
        let _ = crate::io::sys::close(fd);
        IoError::Syscall("connect(ctl)", errno)
    })?;
    Ok(fd)
}

/// One submit-and-wait WRITE on a plain ring (the `dnxtool` one-shot path).
fn ring_write(ring: &mut Ring, fd: i32, data: &[u8]) -> Result<(), IoError> {
    let mut remaining = data;
    while !remaining.is_empty() {
        let len = u32::try_from(remaining.len())
            .map_err(|_| IoError::Ring("ctl write too large".into()))?;
        ring.push(
            &crate::io::Sqe::write(fd, remaining.as_ptr(), len, 0).with_user_data(0x5d5b_0001),
        )?;
        let cqe = ring.submit_wait_one()?;
        if cqe.user_data != 0x5d5b_0001 {
            return Err(IoError::Ring("ctl write marker mismatch".into()));
        }
        if cqe.res <= 0 {
            return Err(IoError::Syscall(
                "write(ctl)",
                if cqe.res == 0 { libc::EIO } else { -cqe.res },
            ));
        }
        remaining = remaining
            .get(usize::try_from(cqe.res).unwrap_or(usize::MAX)..)
            .ok_or_else(|| IoError::Ring("invalid write size".into()))?;
    }
    Ok(())
}

/// One submit-and-wait READ on a plain ring.
fn ring_read(ring: &mut Ring, fd: i32, buf: &mut [u8]) -> Result<usize, IoError> {
    let sqe = crate::io::op::Sqe::read(fd, buf.as_mut_ptr(), buf.len() as u32, 0)
        .with_user_data(0x5d5b_0002);
    ring.push(&sqe)?;
    match ring.submit_wait_one() {
        Ok(cqe) if cqe.user_data == 0x5d5b_0002 && cqe.res >= 0 => Ok(cqe.res as usize),
        Ok(cqe) if cqe.user_data == 0x5d5b_0002 => Err(IoError::Syscall("read(ctl)", -cqe.res)),
        Ok(_) => Err(IoError::Ring("ctl read marker mismatch".into())),
        Err(e) => Err(e),
    }
}

/// Runs one full request/response exchange: connect, write frame, read
/// until one response frame is complete. Used by `dnxtool`.
///
/// # Errors
/// Returns the client error on any failure.
pub fn blocking_exchange(path: &Path, request: &[u8]) -> Result<Vec<u8>, CtlClientError> {
    let fd = connect(path)?;
    let cleanup = |fd: i32| {
        let _ = crate::io::sys::close(fd);
    };
    let mut ring = Ring::new(8, Some(16))?;
    let mut wire = Vec::with_capacity(request.len() + 4);
    encode_frame(request, &mut wire);
    if ring_write(&mut ring, fd, &wire).is_err() {
        cleanup(fd);
        return Err(CtlClientError::Closed);
    }
    let mut decoder = FrameDecoder::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = match ring_read(&mut ring, fd, &mut chunk) {
            Ok(n) => n,
            Err(_) => {
                cleanup(fd);
                return Err(CtlClientError::Closed);
            }
        };
        if n == 0 {
            cleanup(fd);
            return Err(CtlClientError::Closed);
        }
        match decoder.feed(&chunk[..n], MAX_RESPONSE) {
            Ok(Some(frame)) => {
                cleanup(fd);
                return Ok(frame);
            }
            Ok(None) => {}
            Err(frame_err) => {
                cleanup(fd);
                return Err(CtlClientError::Oversize {
                    declared: match frame_err {
                        crate::io::uds::frame::FrameError::TooLarge { declared, .. } => declared,
                        crate::io::uds::frame::FrameError::Closed => 0,
                    },
                });
            }
        }
    }
}

/// Reactor-driven client machinery for `dnxapi`'s handler: framed send +
/// posted receive + decoder. The embedding handler supplies its own tags.
#[derive(Debug)]
pub struct CtlClientIo {
    fd: i32,
    decode: FrameDecoder,
    recv: TcpRecvPost,
    send: TcpSendPost,
    cleanup: Option<crate::io::reactor::CleanupQueue>,
    recv_slot: Option<SlotId>,
    send_slot: Option<SlotId>,
}

/// Outcome of feeding received bytes.
#[derive(Debug, PartialEq, Eq)]
pub enum ExchangeOutcome {
    /// No complete frame yet.
    Pending,
    /// A complete response frame.
    Frame(Vec<u8>),
    /// The frame violated the cap.
    Oversize,
}

impl CtlClientIo {
    /// Connects at setup time.
    ///
    /// # Errors
    /// Returns the connect error.
    pub fn connect(path: &Path) -> Result<Self, CtlClientError> {
        let fd = connect(path)?;
        Ok(CtlClientIo {
            fd,
            decode: FrameDecoder::new(),
            recv: TcpRecvPost::new(),
            send: TcpSendPost::new(),
            cleanup: None,
            recv_slot: None,
            send_slot: None,
        })
    }

    /// The raw fd.
    #[must_use]
    pub fn fd(&self) -> i32 {
        self.fd
    }

    /// The outstanding receive slot, if armed.
    #[must_use]
    pub fn recv_slot(&self) -> Option<SlotId> {
        self.recv_slot
    }

    /// Posts the receive.
    ///
    /// # Errors
    /// Returns the submit error.
    pub fn arm_recv(&mut self, rt: &mut Reactor, owner: HandlerId, tag: u8) -> Result<(), IoError> {
        self.cleanup = Some(rt.cleanup_queue());
        let slot = self.recv.arm(rt, self.fd, 4096, owner, tag)?;
        self.recv_slot = Some(slot);
        Ok(())
    }

    /// Sends one request frame.
    ///
    /// # Errors
    /// Returns the submit error.
    pub fn send_request(
        &mut self,
        rt: &mut Reactor,
        request: &[u8],
        owner: HandlerId,
        tag: u8,
    ) -> Result<(), IoError> {
        let mut wire = Vec::with_capacity(request.len().min(MAX_REQUEST) + 4);
        encode_frame(request, &mut wire);
        self.cleanup = Some(rt.cleanup_queue());
        self.send_slot = Some(self.send.send(rt, self.fd, &wire, owner, tag)?);
        Ok(())
    }

    #[cfg(feature = "api")]
    pub(crate) fn sent(&mut self, slot: SlotId) -> bool {
        if self.send_slot != Some(slot) {
            return false;
        }
        self.send_slot = None;
        true
    }
    #[cfg(feature = "api")]
    pub(crate) fn sending(&self) -> bool {
        self.send_slot.is_some()
    }
    /// Bytes received after a completion (empty on error).
    #[must_use]
    pub fn completed(&mut self, res: i32) -> Vec<u8> {
        self.recv_slot = None;
        if res <= 0 {
            return Vec::new();
        }
        self.recv.completed(res).to_vec()
    }

    /// Feeds completed receive bytes into the decoder.
    ///
    /// # Panics
    /// Never; oversized frames are reported as [`ExchangeOutcome::Oversize`].
    pub fn feed(&mut self, bytes: &[u8]) -> ExchangeOutcome {
        match self.decode.feed(bytes, MAX_RESPONSE) {
            Ok(Some(frame)) => ExchangeOutcome::Frame(frame),
            Ok(None) => ExchangeOutcome::Pending,
            Err(_) => ExchangeOutcome::Oversize,
        }
    }

    /// Re-arms the receive after a completion.
    ///
    /// # Errors
    /// Returns the submit error.
    pub fn rearm_recv(
        &mut self,
        rt: &mut Reactor,
        owner: HandlerId,
        tag: u8,
    ) -> Result<(), IoError> {
        self.arm_recv(rt, owner, tag)
    }
}

impl Drop for CtlClientIo {
    fn drop(&mut self) {
        // Destructors cannot block or re-enter a handler. The owning reactor
        // cancels and reaps both posts, retaining the fd until they finish.
        if let Some(queue) = self.cleanup.take() {
            if std::rc::Rc::strong_count(&queue) > 1
                && (self.recv_slot.is_some() || self.send_slot.is_some())
            {
                queue
                    .borrow_mut()
                    .push((self.fd, [self.recv_slot, self.send_slot]));
                return;
            }
        }
        let _ = crate::io::sys::close(self.fd);
    }
}
