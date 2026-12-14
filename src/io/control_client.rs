//! Control-protocol framing and client shared by `dnxtool` and `dnxapi`.
//!
//! The wire format is a `u32` big-endian length prefix followed by one Buffa
//! `Request`/`Response` message. Lengths are checked against fixed caps
//! before allocation. This lives in `src/io` so the tool and API binaries
//! can speak the protocol without linking the server-only `core` handlers.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use buffa::Message as _;

use crate::proto::control::{Request, Response};

/// Protocol version supported by this build.
pub const PROTOCOL_VERSION: u32 = 1;
/// Maximum request frame (64 KiB).
pub const MAX_REQUEST_FRAME: usize = 64 * 1024;
/// Maximum response frame (256 KiB).
pub const MAX_RESPONSE_FRAME: usize = 256 * 1024;

/// Read one length-prefixed frame.
///
/// # Errors
/// Returns an error for truncated frames, oversized lengths or I/O failures.
pub fn read_frame(stream: &mut impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header)?;
    let length = usize::try_from(u32::from_be_bytes(header))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame length overflow"))?;
    if length > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame length {length} exceeds limit {limit}"),
        ));
    }
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body)?;
    Ok(body)
}

/// Write one length-prefixed frame.
///
/// # Errors
/// Returns an error for oversized frames or I/O failures.
pub fn write_frame(stream: &mut impl Write, body: &[u8], limit: usize) -> io::Result<()> {
    if body.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "response frame too large",
        ));
    }
    let length = u32::try_from(body.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    stream.write_all(&length.to_be_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

/// Send one request to a running daemon and decode its response.
///
/// # Errors
/// Returns I/O failures (socket missing, timeout, truncated frame) or protobuf
/// decode failures.
pub fn call(path: &Path, request: &Request, timeout: Duration) -> io::Result<Response> {
    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let bytes = request.encode_to_vec();
    write_frame(&mut stream, &bytes, MAX_REQUEST_FRAME)?;
    let response = read_frame(&mut stream, MAX_RESPONSE_FRAME)?;
    Response::decode_from_slice(&response)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
}
