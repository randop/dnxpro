//! DNS-over-TCP connections (plan section 7.4/8.2, `core/server`): each
//! connection is a state machine that reads the 2-byte length prefix and
//! the message with posted `RECVMSG`s, enforces an idle deadline with a
//! reactor timeout, and writes framed replies. Bounded by
/// `tcp_max_conns` (default 32 on the Pico).
use crate::core::codec::{CodecError, Message};
use crate::io::net::{TcpRecvPost, TcpSendPost};
use crate::io::reactor::{HandlerId, Reactor, SlotId};
use crate::io::IoError;
use std::net::SocketAddr;

/// Maximum concurrent TCP DNS connections.
#[expect(unreachable_pub, reason = "public API constant for controls")]
pub const MAX_CONNS: usize = 32;
/// Per-connection read buffer cap (one DNS message + prefix).
#[expect(unreachable_pub, reason = "public API constant for controls")]
pub const CONN_BUFFER_CAP: usize = 64 * 1024 + 2;

/// Op tags (shared with the server module).
#[expect(unreachable_pub, reason = "public API wire values for controls")]
pub const TAG_RECV: u8 = 46;
#[expect(unreachable_pub, reason = "public API wire values for controls")]
pub const TAG_SEND: u8 = 47;
#[expect(unreachable_pub, reason = "public API wire values for controls")]
pub const TAG_IDLE: u8 = 48;

/// One TCP DNS connection.
pub struct TcpDnsConn {
    /// Accepted socket.
    pub fd: i32,
    pub(super) generation: u64,
    pub(super) closing: bool,
    /// Peer address.
    pub peer: SocketAddr,
    /// Receive post + its slot.
    pub recv: TcpRecvPost,
    /// Receive slot.
    pub recv_slot: Option<SlotId>,
    /// Send post + its slot.
    pub send: TcpSendPost,
    /// Send slot.
    pub send_slot: Option<SlotId>,
    /// Idle deadline slot.
    pub idle_slot: Option<SlotId>,
    /// Framed byte stream being accumulated.
    pub read_buf: Vec<u8>,
    /// Whether a write is in flight.
    pub writing: bool,
    /// Queued response bytes.
    pub pending: std::collections::VecDeque<Vec<u8>>,
}

impl TcpDnsConn {
    /// A fresh connection record.
    #[must_use]
    pub fn new(fd: i32, peer: SocketAddr) -> Self {
        TcpDnsConn {
            fd,
            generation: 0,
            closing: false,
            peer,
            recv: TcpRecvPost::new(),
            recv_slot: None,
            send: TcpSendPost::new(),
            send_slot: None,
            idle_slot: None,
            read_buf: Vec::with_capacity(512),
            writing: false,
            pending: Default::default(),
        }
    }

    /// Arms the read and the idle deadline.
    ///
    /// # Errors
    /// Returns the submit error.
    pub fn arm(&mut self, rt: &mut Reactor, owner: HandlerId) -> Result<(), IoError> {
        let slot = self.recv.arm(rt, self.fd, 4096, owner, TAG_RECV)?;
        self.recv_slot = Some(slot);
        match rt.arm_timeout(crate::io::timer::CONN_IDLE, TAG_IDLE, owner) {
            Ok(slot) => self.idle_slot = Some(slot),
            Err(e) => {
                let _ = rt.cancel(slot);
                return Err(e);
            }
        }
        Ok(())
    }

    /// Feeds completed read bytes; returns one complete DNS message when
    /// available.
    ///
    /// # Errors
    /// Returns a codec error when the frame violates the length rules.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Option<Message>, CodecError> {
        self.read_buf.extend_from_slice(bytes);
        if self.read_buf.len() < 2 {
            return Ok(None);
        }
        let len = u16::from_be_bytes([self.read_buf[0], self.read_buf[1]]) as usize;
        if len == 0 {
            // Zero-length frames are protocol violations.
            return Err(CodecError::Malformed("zero-length tcp frame"));
        }
        if self.read_buf.len() < 2 + len {
            if self.read_buf.len() > CONN_BUFFER_CAP {
                return Err(CodecError::Malformed("tcp tail over cap"));
            }
            return Ok(None);
        }
        let message = Message::parse(&self.read_buf[2..2 + len])?;
        self.read_buf.drain(..2 + len);
        Ok(Some(message))
    }

    /// Queues a framed response for the connection.
    ///
    /// # Errors
    /// Returns a codec error when the message cannot be encoded.
    pub fn queue_reply(&mut self, message: &Message) -> Result<(), CodecError> {
        let mut body = Vec::with_capacity(512);
        if self.pending.len() >= 8 {
            return Err(CodecError::Malformed("reply queue full"));
        }
        let len = u16::try_from(message.encode(&mut body, usize::from(u16::MAX))?)
            .map_err(|_| CodecError::Malformed("frame too large"))?;
        let mut framed = Vec::with_capacity(usize::from(len) + 2);
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(&body);
        self.pending.push_back(framed);
        Ok(())
    }

    /// Whether the connection is done and should close.
    #[must_use]
    pub fn should_close(&self) -> bool {
        self.read_buf.is_empty() && self.pending.is_empty() && !self.writing
    }
}
