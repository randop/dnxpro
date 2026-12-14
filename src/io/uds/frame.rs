//! Length-prefixed frame codec for the unix control socket (plan section
//! 7.5, file `uds/frame.rs`).
//!
//! Frame = `u32` big-endian length followed by the payload. Requests are
//! capped at 64 KiB, responses at 256 KiB; both are rejected before any
//! allocation (AGENTS.md rules 18-19).

/// Maximum request payload.
pub const MAX_REQUEST: usize = 64 * 1024;
/// Maximum response payload.
pub const MAX_RESPONSE: usize = 256 * 1024;

/// Framing failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    /// The declared length exceeded the cap for its direction.
    TooLarge {
        /// Declared length.
        declared: u32,
        /// Cap that was violated.
        cap: u32,
    },
    /// The peer closed mid-frame.
    Closed,
}

impl core::fmt::Display for FrameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FrameError::TooLarge { declared, cap } => {
                write!(f, "frame length {declared} over cap {cap}")
            }
            FrameError::Closed => f.write_str("peer closed mid-frame"),
        }
    }
}

impl std::error::Error for FrameError {}

/// Incremental decoder for one direction of the stream.
#[derive(Debug)]
pub struct FrameDecoder {
    buf: Vec<u8>,
}

impl FrameDecoder {
    /// A decoder with no buffered bytes.
    #[must_use]
    pub fn new() -> Self {
        FrameDecoder {
            buf: Vec::with_capacity(512),
        }
    }

    /// Feeds `chunk` and returns one complete frame when available.
    ///
    /// # Errors
    /// Returns [`FrameError::TooLarge`] when the declared length exceeds
    /// `cap`; the decoder stays usable (the oversized frame is dropped).
    pub fn feed(&mut self, chunk: &[u8], cap: usize) -> Result<Option<Vec<u8>>, FrameError> {
        if !chunk.is_empty() {
            self.buf.extend_from_slice(chunk);
        }
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let declared = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]);
        if declared as usize > cap {
            self.buf.clear();
            return Err(FrameError::TooLarge {
                declared,
                cap: cap as u32,
            });
        }
        let total = 4 + declared as usize;
        if self.buf.len() < total {
            return Ok(None);
        }
        let payload = self.buf[4..total].to_vec();
        self.buf.drain(..total);
        Ok(Some(payload))
    }

    /// Bytes buffered so far.
    #[must_use]
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

/// Encodes one frame into `out`.
pub fn encode_frame(payload: &[u8], out: &mut Vec<u8>) {
    let len = payload.len() as u32;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_roundtrip_and_split() {
        let payload = b"hello-control-protocol";
        let mut wire = Vec::new();
        encode_frame(payload, &mut wire);
        let mut dec = FrameDecoder::new();
        assert_eq!(
            dec.feed(&wire[..3], MAX_REQUEST).expect("partial"),
            None,
            "first 3 bytes cannot complete a frame"
        );
        let frame = dec.feed(&wire[3..], MAX_REQUEST).expect("fed");
        assert_eq!(frame.as_deref(), Some(&payload[..]), "frame payload");
    }

    #[test]
    fn oversize_frame_rejected_before_allocation() {
        let mut dec = FrameDecoder::new();
        let declared = (MAX_REQUEST + 1) as u32;
        let header = declared.to_be_bytes();
        let err = dec.feed(&header, MAX_REQUEST).unwrap_err();
        assert!(
            matches!(err, FrameError::TooLarge { declared: d, .. } if d == declared),
            "oversize declared length reported, got {err:?}"
        );
    }
}
