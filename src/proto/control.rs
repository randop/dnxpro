//! Control protocol v1 messages (Buffa-generated from
//! `proto/dnxpro/control/v1/control.proto`, plan section 11.1).
//!
//! The unix-socket protocol is framed (u32 big-endian length + one protobuf
//! message) and follows the generated request/response envelope: a typed
//! `oneof body` per request kind, `protocol_version` negotiation, stable
//! numeric [`Code`]s, and `next_cursor` pagination for list calls.
//!
//! This module re-exports the generated types flat and adds small
//! constructors (`ok`, `err`) so handlers build [`Response`] envelopes
//! without repeating the wiring.

use super::gen::dnxpro::control::v1 as gen;
use buffa::{DecodeError, Message};

pub use gen::{
    request, response, CacheRequest, CacheResponse, Code, ConfigRequest, ConfigResponse,
    LogRequest, LogResponse, QueryAnswer, QueryRequest, QueryResponse, RecordDelete, RecordInfo,
    RecordList, RecordPut, RecordRequest, RecordResponse, Request, Response, RuleRequest,
    RuleResponse, ShutdownRequest, ShutdownResponse, StatsRequest, StatsResponse, Status,
    StatusRequest, StatusResponse, StorageRequest, StorageResponse, UpstreamInfo, UpstreamRequest,
    UpstreamResponse, ZoneDelete, ZoneInfo, ZoneList, ZonePut, ZoneRequest, ZoneResponse, KV,
};

pub use gen::{cache_request, config_request, record_request, storage_request, zone_request};

/// Supported control protocol version (plan section 11.1: strict
/// negotiation; a mismatching peer receives UNSUPPORTED_VERSION).
pub const PROTOCOL_VERSION: u32 = 1;

/// Cap for a control payload (the framing layer caps frames; inner
/// payloads are far smaller).
pub const MAX_PAYLOAD: usize = 64 * 1024;
/// Cap for a name string field.
pub const MAX_NAME: usize = 255;
/// Cap for a single rdata blob in a control message.
pub const MAX_RDATA: usize = 64 * 1024;
/// Cap on `repeated` element counts.
pub const MAX_REPEATED: usize = 2048;

/// Builds an `OK` envelope around a typed body.
#[must_use]
pub fn ok<T: Into<response::Body>>(request_id: u64, body: T) -> Response {
    Response {
        protocol_version: PROTOCOL_VERSION,
        request_id,
        status: Status::ok().into(),
        next_cursor: Vec::new(),
        body: Some(body.into()),
        ..Response::default()
    }
}

/// Builds an error envelope with no body.
#[must_use]
pub fn err(request_id: u64, code: Code, message: &str) -> Response {
    Response {
        protocol_version: PROTOCOL_VERSION,
        request_id,
        status: Status {
            code: code.into(),
            message: message.to_owned(),
            ..Status::default()
        }
        .into(),
        next_cursor: Vec::new(),
        body: None,
        ..Response::default()
    }
}

impl Status {
    /// The `OK` status.
    #[must_use]
    pub fn ok() -> Self {
        Status {
            code: Code::OK.into(),
            message: String::new(),
            ..Status::default()
        }
    }

    /// An error status with a code and message.
    #[must_use]
    pub fn code(code: Code, message: &str) -> Self {
        Status {
            code: code.into(),
            message: message.to_owned(),
            ..Status::default()
        }
    }

    /// The numeric code as `u32` (stable wire value).
    #[must_use]
    pub fn to_code(&self) -> u32 {
        u32::try_from(self.code.to_i32()).unwrap_or(u32::MAX)
    }
}

/// Encode/decode adapters keeping the `encode(&mut buf)` / `decode(&[u8])`
/// shape used by the frame codec and clients.
pub trait ControlMessage: Message {
    /// Serializes into `buf` (protobuf wire format).
    ///
    /// # Errors
    /// Returns a [`DecodeError`] when the encoded size overflows the
    /// protobuf limit.
    fn encode(&self, buf: &mut Vec<u8>) -> Result<(), DecodeError>;

    /// Deserializes from `data`.
    ///
    /// # Errors
    /// Returns a [`DecodeError`] on malformed input.
    fn decode(data: &[u8]) -> Result<Self, DecodeError>
    where
        Self: Sized;
}

impl<T: Message> ControlMessage for T {
    fn encode(&self, buf: &mut Vec<u8>) -> Result<(), DecodeError> {
        if Message::encoded_len(self) as usize > MAX_PAYLOAD {
            return Err(DecodeError::MessageTooLarge);
        }
        buf.extend_from_slice(&Message::encode_to_vec(self));
        Ok(())
    }

    fn decode(data: &[u8]) -> Result<Self, DecodeError>
    where
        Self: Sized,
    {
        if data.len() > MAX_PAYLOAD {
            return Err(DecodeError::MessageTooLarge);
        }
        <Self as Message>::decode_from_slice(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_response_roundtrip() {
        let request = Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: 42,
            body: Some(
                RecordRequest {
                    op: Some(
                        RecordPut {
                            zone: "example.lan".into(),
                            name: "host".into(),
                            rtype: 1,
                            rclass: 1,
                            ttl: 300,
                            rdata: vec![vec![10, 0, 0, 1]],
                            expected_generation: 0,
                            ..RecordPut::default()
                        }
                        .into(),
                    ),
                    ..RecordRequest::default()
                }
                .into(),
            ),
            ..Request::default()
        };
        let mut buf = Vec::new();
        ControlMessage::encode(&request, &mut buf).expect("encode");
        let back: Request = ControlMessage::decode(&buf).expect("decode");
        assert_eq!(back, request, "round trip mismatch");

        let put = match &back.body {
            Some(request::Body::Record(rec)) => match &rec.op {
                Some(record_request::Op::Put(put)) => put,
                _ => unreachable!("expected put op"),
            },
            _ => unreachable!("expected record request"),
        };
        assert_eq!(put.rtype, 1, "put rtype");
        assert_eq!(put.rdata, vec![vec![10, 0, 0, 1]], "put rdata");
    }

    #[test]
    fn error_envelope_roundtrip() {
        let response = err(7, Code::NOT_FOUND, "zone does not exist");
        let mut buf = Vec::new();
        ControlMessage::encode(&response, &mut buf).expect("encode");
        let back: Response = ControlMessage::decode(&buf).expect("decode");
        assert_eq!(back.status.code, Code::NOT_FOUND, "status code");
        assert_eq!(back.request_id, 7, "request id echo");
    }
}
