//! Minimal, bounded DNS wire codec (RFC 1035, RFC 6891).
//!
//! The codec is intentionally self-contained: parsing is bounded by the
//! message size and explicit per-message limits, name compression is validated
//! against pointer loops and forward pointers, and serialization builds into a
//! caller-owned buffer with a configurable size ceiling. Unknown RR types are
//! carried as opaque RDATA; the well-known types that the local data path must
//! understand are typed.

use std::collections::HashMap;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Maximum DNS message size carried over TCP.
pub const MAX_MESSAGE_BYTES: usize = 65_535;
/// Maximum encoded domain name length including the root label.
pub const MAX_NAME_BYTES: usize = 255;
/// Maximum number of labels in a name.
pub const MAX_NAME_LABELS: usize = 128;
/// Maximum compression pointer jumps accepted while reading one name.
const MAX_POINTER_JUMPS: usize = 32;
/// Maximum records accepted in a single message, across all sections.
const MAX_TOTAL_RECORDS: usize = 2_048;
/// Default EDNS UDP payload cap used when none is configured.
pub const DEFAULT_EDNS_UDP: u16 = 1232;

pub use crate::io::dns::{rtype, type_from_str, type_to_str, CLASS_IN};
/// A DNS name as a sequence of labels (the implicit root label is omitted).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Name {
    labels: Vec<Vec<u8>>,
}

impl Name {
    /// The root name.
    #[must_use]
    pub fn root() -> Self {
        Self { labels: Vec::new() }
    }

    /// Parse a presentation-format ASCII name.
    ///
    /// A single trailing dot is accepted and ignored; the root is `"."`.
    /// Names are canonicalised to lower-case ASCII. Escapes, international
    /// characters and backslashes are rejected: admin configuration is ASCII
    /// (IDNs must be supplied in A-label form).
    ///
    /// # Errors
    /// Returns [`CodecError::InvalidName`] when a label is empty, too long, or
    /// contains a forbidden byte.
    pub fn from_ascii(input: &str) -> Result<Self, CodecError> {
        let trimmed = input.strip_suffix('.').unwrap_or(input);
        if trimmed.is_empty() || trimmed == "." {
            return Ok(Self::root());
        }
        if trimmed.len() > MAX_NAME_BYTES.saturating_sub(1) {
            return Err(CodecError::InvalidName("name exceeds 255 bytes"));
        }
        let mut labels = Vec::new();
        for label in trimmed.split('.') {
            if label.is_empty() {
                return Err(CodecError::InvalidName("empty label"));
            }
            if label.len() > 63 {
                return Err(CodecError::InvalidName("label exceeds 63 bytes"));
            }
            if labels.len() >= MAX_NAME_LABELS {
                return Err(CodecError::InvalidName("too many labels"));
            }
            let mut bytes = Vec::with_capacity(label.len());
            for byte in label.bytes() {
                if !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'*')) {
                    return Err(CodecError::InvalidName(
                        "label contains a non-hostname ASCII byte",
                    ));
                }
                bytes.push(byte.to_ascii_lowercase());
            }
            labels.push(bytes);
        }
        let name = Self { labels };
        if name.wire_len() > MAX_NAME_BYTES {
            return Err(CodecError::InvalidName("name exceeds 255 wire bytes"));
        }
        Ok(name)
    }

    /// Build a name from labels, validating the wire limits.
    ///
    /// # Errors
    /// Returns [`CodecError::InvalidName`] for empty or oversized labels.
    pub fn from_labels(labels: Vec<Vec<u8>>) -> Result<Self, CodecError> {
        if labels.len() > MAX_NAME_LABELS {
            return Err(CodecError::InvalidName("too many labels"));
        }
        let mut total = 1usize;
        for label in &labels {
            if label.is_empty() || label.len() > 63 {
                return Err(CodecError::InvalidName("invalid label length"));
            }
            total = total.saturating_add(1).saturating_add(label.len());
        }
        if total > MAX_NAME_BYTES {
            return Err(CodecError::InvalidName("name exceeds 255 wire bytes"));
        }
        Ok(Self { labels })
    }

    /// Labels in presentation order.
    #[must_use]
    pub fn labels(&self) -> &[Vec<u8>] {
        &self.labels
    }

    /// Whether this is the root name.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.labels.is_empty()
    }

    /// Number of labels excluding the root.
    #[must_use]
    pub fn label_count(&self) -> usize {
        self.labels.len()
    }

    /// Wire length including the root terminator.
    #[must_use]
    pub fn wire_len(&self) -> usize {
        1 + self.labels.iter().map(|l| 1 + l.len()).sum::<usize>()
    }

    /// Lower-case presentation form without a trailing dot (root is `.`).
    #[must_use]
    pub fn to_ascii(&self) -> String {
        if self.labels.is_empty() {
            return ".".to_owned();
        }
        let mut out = String::with_capacity(self.wire_len());
        for (index, label) in self.labels.iter().enumerate() {
            if index > 0 {
                out.push('.');
            }
            // Wire labels may contain arbitrary bytes; this is display text only.
            for &byte in label {
                out.push(char::from(byte));
            }
        }
        out
    }

    /// Canonical uncompressed wire encoding, including the root label.
    #[must_use]
    pub fn to_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.wire_len());
        for label in &self.labels {
            out.push(u8::try_from(label.len()).unwrap_or(63));
            out.extend_from_slice(label);
        }
        out.push(0);
        out
    }

    /// Whether `self` is `parent` or a descendant of it.
    #[must_use]
    pub fn is_subdomain_of(&self, parent: &Self) -> bool {
        if parent.labels.len() > self.labels.len() {
            return false;
        }
        self.labels
            .iter()
            .rev()
            .zip(parent.labels.iter().rev())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    /// The suffix consisting of the last `count` labels.
    #[must_use]
    pub fn suffix(&self, count: usize) -> Self {
        let start = self.labels.len().saturating_sub(count);
        Self {
            labels: self.labels[start..].to_vec(),
        }
    }

    /// Drop the first (left-most) label.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        if self.labels.is_empty() {
            None
        } else {
            Some(Self {
                labels: self.labels[1..].to_vec(),
            })
        }
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_ascii())
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Name({})", self.to_ascii())
    }
}

/// Parsed DNS header flags (the 16-bit flags field, decoded).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Header {
    pub id: u16,
    pub qr: bool,
    pub opcode: u8,
    pub aa: bool,
    pub tc: bool,
    pub rd: bool,
    pub ra: bool,
    pub z: bool,
    pub ad: bool,
    pub cd: bool,
    pub rcode: u8,
}

impl Header {
    fn flags(self) -> u16 {
        u16::from(self.qr) << 15
            | u16::from(self.opcode & 0x0f) << 11
            | u16::from(self.aa) << 10
            | u16::from(self.tc) << 9
            | u16::from(self.rd) << 8
            | u16::from(self.ra) << 7
            | u16::from(self.z) << 6
            | u16::from(self.ad) << 5
            | u16::from(self.cd) << 4
            | u16::from(self.rcode & 0x0f)
    }

    fn from_flags(id: u16, flags: u16) -> Self {
        Self {
            id,
            qr: flags & 0x8000 != 0,
            opcode: u8::try_from((flags >> 11) & 0x0f).unwrap_or(0),
            aa: flags & 0x0400 != 0,
            tc: flags & 0x0200 != 0,
            rd: flags & 0x0100 != 0,
            ra: flags & 0x0080 != 0,
            z: flags & 0x0040 != 0,
            ad: flags & 0x0020 != 0,
            cd: flags & 0x0010 != 0,
            rcode: u8::try_from(flags & 0x000f).unwrap_or(0),
        }
    }
}

/// A question section entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
}

/// EDNS(0) option carried inside an OPT record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdnsOption {
    pub code: u16,
    pub data: Vec<u8>,
}

/// Typed RDATA for the record types the resolver manipulates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rdata {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    /// CNAME, NS, PTR or DNAME target.
    Name(Name),
    Minfo(Name, Name),
    Mx {
        preference: u16,
        exchange: Name,
    },
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: Name,
    },
    Soa {
        mname: Name,
        rname: Name,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    Txt(Vec<Vec<u8>>),
    Opt(Vec<EdnsOption>),
    Raw(Vec<u8>),
}

/// A resource record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub name: Name,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub rdata: Rdata,
}

impl Record {
    /// The EDNS extended RCODE bits and flags live in the TTL of an OPT RR.
    #[must_use]
    pub fn edns_flags(&self) -> u16 {
        u16::try_from(self.ttl & 0xffff).unwrap_or(0)
    }

    /// Whether the EDNS DO bit is set.
    #[must_use]
    pub fn edns_do(&self) -> bool {
        self.edns_flags() & 0x8000 != 0
    }

    /// The advertised UDP payload size (OPT CLASS field).
    #[must_use]
    pub fn edns_payload_size(&self) -> u16 {
        self.class
    }
}

/// A complete DNS message.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Message {
    pub header: Header,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
}

impl Message {
    /// The first EDNS OPT record in the additional section, if any.
    #[must_use]
    pub fn opt(&self) -> Option<&Record> {
        self.additional
            .iter()
            .find(|record| record.rtype == rtype::OPT)
    }

    /// The client's EDNS UDP payload size, or the classic 512-byte default.
    #[must_use]
    pub fn udp_payload_size(&self) -> u16 {
        self.opt()
            .map(|opt| opt.edns_payload_size().max(512))
            .unwrap_or(512)
    }

    /// Whether the EDNS DO bit is set.
    #[must_use]
    pub fn dnssec_ok(&self) -> bool {
        self.opt().is_some_and(Record::edns_do)
    }

    /// Build a response skeleton that echoes the question and ID.
    #[must_use]
    pub fn response_for(query: &Self, rcode: u8) -> Self {
        Self {
            header: Header {
                id: query.header.id,
                qr: true,
                opcode: query.header.opcode,
                aa: false,
                tc: false,
                rd: query.header.rd,
                ra: true,
                z: false,
                ad: false,
                cd: query.header.cd,
                rcode: rcode & 0x0f,
            },
            questions: query.questions.clone(),
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
        }
    }

    /// Attach an OPT record derived from the query (if the query had EDNS).
    pub fn echo_opt(&mut self, query: &Self, payload_cap: u16) {
        let extended = self.opt().map_or(0, |rr| rr.ttl & 0xff00_0000);
        self.additional.retain(|rr| rr.rtype != rtype::OPT);
        if let Some(opt) = query.opt() {
            let payload = opt.edns_payload_size().min(payload_cap).max(512);
            self.additional.push(Record {
                name: Name::root(),
                rtype: rtype::OPT,
                class: payload,
                ttl: extended | (u32::from(opt.edns_do()) << 15),
                rdata: Rdata::Opt(Vec::new()),
            });
        }
    }
}

/// Errors returned by the DNS codec.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodecError {
    /// The message ended before a required field was read.
    Truncated,
    /// A length field pointed outside the message.
    LengthOutOfRange,
    /// A name contained a compression loop or forward pointer.
    BadCompression,
    /// A label was malformed or too long.
    InvalidLabel,
    /// The name exceeded 255 bytes.
    NameTooLong,
    /// A record count exceeded the bounded parser's limit.
    TooManyRecords,
    /// RDATA did not match the record type's fixed/expected length.
    InvalidRdata(&'static str),
    /// Presentation text could not be parsed.
    InvalidName(&'static str),
    /// A record type or class token was unknown.
    UnknownType(String),
    /// Serialized message exceeded the supplied ceiling.
    MessageTooLarge,
    /// A presentation RDATA field was malformed.
    InvalidText(&'static str),
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated DNS message"),
            Self::LengthOutOfRange => f.write_str("length field outside message"),
            Self::BadCompression => f.write_str("invalid DNS name compression"),
            Self::InvalidLabel => f.write_str("invalid DNS label"),
            Self::NameTooLong => f.write_str("DNS name exceeds 255 bytes"),
            Self::TooManyRecords => f.write_str("too many DNS records"),
            Self::InvalidRdata(what) => write!(f, "invalid RDATA: {what}"),
            Self::InvalidName(what) => write!(f, "invalid name: {what}"),
            Self::UnknownType(what) => write!(f, "unknown record type: {what}"),
            Self::MessageTooLarge => f.write_str("DNS message exceeds size ceiling"),
            Self::InvalidText(what) => write!(f, "invalid RDATA text: {what}"),
        }
    }
}

impl std::error::Error for CodecError {}

/// Parse a DNS message from wire bytes.
///
/// # Errors
/// Returns a [`CodecError`] for truncated messages, invalid compression,
/// malformed labels, oversized names and excessive record counts.
pub fn parse(bytes: &[u8]) -> Result<Message, CodecError> {
    if bytes.len() < 12 {
        return Err(CodecError::Truncated);
    }
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(CodecError::LengthOutOfRange);
    }
    let id = read_u16(bytes, 0)?;
    let flags = read_u16(bytes, 2)?;
    let qdcount = usize::from(read_u16(bytes, 4)?);
    let ancount = usize::from(read_u16(bytes, 6)?);
    let nscount = usize::from(read_u16(bytes, 8)?);
    let arcount = usize::from(read_u16(bytes, 10)?);
    let total = qdcount + ancount + nscount + arcount;
    if total > MAX_TOTAL_RECORDS {
        return Err(CodecError::TooManyRecords);
    }

    let mut cursor = 12usize;
    let mut questions = Vec::with_capacity(qdcount.min(16));
    for _ in 0..qdcount {
        let name = parse_name(bytes, &mut cursor)?;
        let qtype = read_u16(bytes, cursor)?;
        let qclass = read_u16(bytes, cursor + 2)?;
        cursor += 4;
        questions.push(Question {
            name,
            qtype,
            qclass,
        });
    }
    let answers = parse_records(bytes, &mut cursor, ancount)?;
    let authority = parse_records(bytes, &mut cursor, nscount)?;
    let additional = parse_records(bytes, &mut cursor, arcount)?;

    if cursor != bytes.len() {
        // Trailing bytes are not a protocol error for tolerant clients, but
        // accepting them would hide malformed padding. Reject them.
        return Err(CodecError::LengthOutOfRange);
    }

    Ok(Message {
        header: Header::from_flags(id, flags),
        questions,
        answers,
        authority,
        additional,
    })
}

fn parse_records(
    bytes: &[u8],
    cursor: &mut usize,
    count: usize,
) -> Result<Vec<Record>, CodecError> {
    let mut records = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        let name = parse_name(bytes, cursor)?;
        let rtype = read_u16(bytes, *cursor)?;
        let class = read_u16(bytes, *cursor + 2)?;
        let ttl = read_u32(bytes, *cursor + 4)?;
        let rdlength = usize::from(read_u16(bytes, *cursor + 8)?);
        *cursor += 10;
        let rdata_end = cursor
            .checked_add(rdlength)
            .ok_or(CodecError::LengthOutOfRange)?;
        if rdata_end > bytes.len() {
            return Err(CodecError::LengthOutOfRange);
        }
        let rdata = parse_rdata(rtype, bytes, *cursor, rdlength, true)?;
        *cursor = rdata_end;
        records.push(Record {
            name,
            rtype,
            class,
            ttl,
            rdata,
        });
    }
    Ok(records)
}

fn parse_rdata(
    rtype: u16,
    packet: &[u8],
    start: usize,
    rdlength: usize,
    compression: bool,
) -> Result<Rdata, CodecError> {
    let end = start
        .checked_add(rdlength)
        .ok_or(CodecError::LengthOutOfRange)?;
    let slice = packet.get(start..end).ok_or(CodecError::LengthOutOfRange)?;
    match rtype {
        rtype::A => {
            let octets: [u8; 4] = slice
                .try_into()
                .map_err(|_| CodecError::InvalidRdata("A must be 4 bytes"))?;
            Ok(Rdata::A(Ipv4Addr::from(octets)))
        }
        rtype::AAAA => {
            let octets: [u8; 16] = slice
                .try_into()
                .map_err(|_| CodecError::InvalidRdata("AAAA must be 16 bytes"))?;
            Ok(Rdata::Aaaa(Ipv6Addr::from(octets)))
        }
        3 | 4 | 7..=9 | rtype::CNAME | rtype::NS | rtype::PTR | rtype::DNAME => {
            let mut cursor = start;
            let name = read_name(packet, &mut cursor, compression)?;
            if cursor != end {
                return Err(CodecError::InvalidRdata("trailing bytes after name"));
            }
            Ok(Rdata::Name(name))
        }
        rtype::MX => {
            let preference = read_u16(packet, start)?;
            let mut cursor = start + 2;
            let exchange = read_name(packet, &mut cursor, compression)?;
            if cursor != end {
                return Err(CodecError::InvalidRdata("trailing bytes after MX"));
            }
            Ok(Rdata::Mx {
                preference,
                exchange,
            })
        }
        rtype::SRV => {
            let priority = read_u16(packet, start)?;
            let weight = read_u16(packet, start + 2)?;
            let port = read_u16(packet, start + 4)?;
            let mut cursor = start + 6;
            let target = read_name(packet, &mut cursor, compression)?;
            if cursor != end {
                return Err(CodecError::InvalidRdata("trailing bytes after SRV"));
            }
            Ok(Rdata::Srv {
                priority,
                weight,
                port,
                target,
            })
        }
        rtype::SOA => {
            let mut cursor = start;
            let mname = read_name(packet, &mut cursor, compression)?;
            let rname = read_name(packet, &mut cursor, compression)?;
            let serial = read_u32(packet, cursor)?;
            let refresh = read_u32(packet, cursor + 4)?;
            let retry = read_u32(packet, cursor + 8)?;
            let expire = read_u32(packet, cursor + 12)?;
            let minimum = read_u32(packet, cursor + 16)?;
            cursor += 20;
            if cursor != end {
                return Err(CodecError::InvalidRdata("trailing bytes after SOA"));
            }
            Ok(Rdata::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            })
        }
        rtype::TXT => {
            let mut cursor = 0usize;
            let mut strings = Vec::new();
            while cursor < slice.len() {
                let len = usize::from(slice[cursor]);
                cursor += 1;
                let end = cursor
                    .checked_add(len)
                    .ok_or(CodecError::LengthOutOfRange)?;
                let text = slice.get(cursor..end).ok_or(CodecError::LengthOutOfRange)?;
                strings.push(text.to_vec());
                cursor = end;
            }
            Ok(Rdata::Txt(strings))
        }
        rtype::OPT => {
            let mut cursor = 0usize;
            let mut options = Vec::new();
            while cursor < slice.len() {
                if cursor + 4 > slice.len() {
                    return Err(CodecError::InvalidRdata("truncated EDNS option"));
                }
                let code = u16::from_be_bytes([slice[cursor], slice[cursor + 1]]);
                let len = usize::from(u16::from_be_bytes([slice[cursor + 2], slice[cursor + 3]]));
                cursor += 4;
                let end = cursor
                    .checked_add(len)
                    .ok_or(CodecError::LengthOutOfRange)?;
                let data = slice.get(cursor..end).ok_or(CodecError::LengthOutOfRange)?;
                cursor = end;
                options.push(EdnsOption {
                    code,
                    data: data.to_vec(),
                });
            }
            Ok(Rdata::Opt(options))
        }
        14 => {
            // MINFO: RMAILBX, EMAILBX
            let mut cursor = start;
            let a = read_name(packet, &mut cursor, compression)?;
            let b = read_name(packet, &mut cursor, compression)?;
            if cursor != end {
                return Err(CodecError::InvalidRdata("trailing MINFO bytes"));
            }
            Ok(Rdata::Minfo(a, b))
        }
        _ => Ok(Rdata::Raw(slice.to_vec())),
    }
}

fn parse_name(packet: &[u8], cursor: &mut usize) -> Result<Name, CodecError> {
    read_name(packet, cursor, true)
}
fn read_name(packet: &[u8], cursor: &mut usize, compression: bool) -> Result<Name, CodecError> {
    let mut labels: Vec<Vec<u8>> = Vec::new();
    let mut position = *cursor;
    let mut jumps = 0usize;
    let mut end_after = None;
    let mut wire_len = 1usize;
    loop {
        let len = *packet.get(position).ok_or(CodecError::Truncated)?;
        match len & 0xc0 {
            0x00 => {
                position += 1;
                if len == 0 {
                    if end_after.is_none() {
                        end_after = Some(position);
                    }
                    break;
                }
                let label_len = usize::from(len);
                if label_len > 63 {
                    return Err(CodecError::InvalidLabel);
                }
                let label = packet
                    .get(position..position + label_len)
                    .ok_or(CodecError::Truncated)?;
                if labels.len() >= MAX_NAME_LABELS {
                    return Err(CodecError::NameTooLong);
                }
                wire_len = wire_len
                    .checked_add(1 + label_len)
                    .ok_or(CodecError::NameTooLong)?;
                if wire_len > MAX_NAME_BYTES {
                    return Err(CodecError::NameTooLong);
                }
                labels.push(label.to_vec());
                position += label_len;
            }
            0xc0 if compression => {
                if position + 1 >= packet.len() {
                    return Err(CodecError::Truncated);
                }
                let pointer = usize::from(u16::from_be_bytes([len & 0x3f, packet[position + 1]]));
                if pointer >= position {
                    return Err(CodecError::BadCompression);
                }
                if end_after.is_none() {
                    end_after = Some(position + 2);
                }
                jumps += 1;
                if jumps > MAX_POINTER_JUMPS {
                    return Err(CodecError::BadCompression);
                }
                position = pointer;
            }
            _ => return Err(CodecError::InvalidLabel),
        }
    }
    *cursor = end_after.unwrap_or(position);
    Ok(Name { labels })
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, CodecError> {
    let slice = bytes.get(offset..offset + 2).ok_or(CodecError::Truncated)?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, CodecError> {
    let slice = bytes.get(offset..offset + 4).ok_or(CodecError::Truncated)?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Serialize a message to bytes.
///
/// # Errors
/// Returns [`CodecError::MessageTooLarge`] when the encoding exceeds
/// [`MAX_MESSAGE_BYTES`] or the supplied `ceiling`.
pub fn serialize(message: &Message, ceiling: usize) -> Result<Vec<u8>, CodecError> {
    let ceiling = ceiling.min(MAX_MESSAGE_BYTES);
    let mut writer = Writer::new();
    writer.u16(message.header.id);
    writer.u16(message.header.flags());
    let qdcount = u16::try_from(message.questions.len()).map_err(|_| CodecError::TooManyRecords)?;
    let ancount = u16::try_from(message.answers.len()).map_err(|_| CodecError::TooManyRecords)?;
    let nscount = u16::try_from(message.authority.len()).map_err(|_| CodecError::TooManyRecords)?;
    let arcount =
        u16::try_from(message.additional.len()).map_err(|_| CodecError::TooManyRecords)?;
    writer.u16(qdcount);
    writer.u16(ancount);
    writer.u16(nscount);
    writer.u16(arcount);
    for question in &message.questions {
        writer.name(&question.name);
        writer.u16(question.qtype);
        writer.u16(question.qclass);
    }
    for record in &message.answers {
        writer.record(record)?;
    }
    for record in &message.authority {
        writer.record(record)?;
    }
    for record in &message.additional {
        writer.record(record)?;
    }
    let bytes = writer.finish();
    if bytes.len() > ceiling {
        return Err(CodecError::MessageTooLarge);
    }
    Ok(bytes)
}

/// Serialize for UDP, truncating and setting TC when necessary.
///
/// # Errors
/// Returns a codec error only when the question itself cannot fit in the
/// supplied ceiling.
pub fn serialize_udp(message: &Message, ceiling: usize) -> Result<Vec<u8>, CodecError> {
    if let Ok(encoded) = serialize(message, ceiling) {
        return Ok(encoded);
    }
    let mut truncated = message.clone();
    truncated.header.tc = true;
    truncated.answers.clear();
    truncated.authority.clear();
    truncated.additional.retain(|rr| rr.rtype == rtype::OPT);
    serialize(&truncated, ceiling)
}

struct Writer {
    bytes: Vec<u8>,
    compression: HashMap<Vec<u8>, u16>,
}

impl Writer {
    fn new() -> Self {
        Self {
            bytes: Vec::with_capacity(512),
            compression: HashMap::new(),
        }
    }

    fn finish(self) -> Vec<u8> {
        self.bytes
    }

    fn u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    fn u16(&mut self, value: u16) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    fn u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    fn raw(&mut self, value: &[u8]) {
        self.bytes.extend_from_slice(value);
    }

    fn name(&mut self, name: &Name) {
        // Find the longest suffix that has already been written, so the
        // pointer points backwards and covers the most labels. Suffixes are
        // compared in a stack buffer (a valid Name's wire form fits in
        // MAX_NAME_BYTES), so lookups never allocate; an owned copy is made
        // only when a new suffix is inserted.
        let labels = name.labels();
        let mut buffer = [0u8; MAX_NAME_BYTES + 1];
        let mut best: Option<(usize, u16)> = None;
        for index in 0..labels.len() {
            let len = encode_labels_into(&labels[index..], &mut buffer);
            if let Some(suffix) = buffer.get(..len) {
                if let Some(&offset) = self.compression.get(suffix) {
                    best = Some((index, offset));
                    break;
                }
            }
        }
        let split = best.map_or(labels.len(), |(index, _)| index);
        for index in 0..split {
            let offset = u16::try_from(self.bytes.len()).unwrap_or(0);
            if best.is_none() && offset < 0x4000 {
                let len = encode_labels_into(&labels[index..], &mut buffer);
                if let Some(suffix) = buffer.get(..len) {
                    self.compression.entry(suffix.to_vec()).or_insert(offset);
                }
            }
            let label = &labels[index];
            self.u8(u8::try_from(label.len()).unwrap_or(63));
            self.raw(label);
        }
        if let Some((_, pointer)) = best {
            self.u16(0xc000 | pointer);
        } else {
            self.u8(0);
        }
    }

    fn record(&mut self, record: &Record) -> Result<(), CodecError> {
        self.name(&record.name);
        self.u16(record.rtype);
        self.u16(record.class);
        self.u32(record.ttl);
        let start = self.bytes.len();
        self.u16(0); // placeholder rdlength
        match &record.rdata {
            Rdata::A(addr) => self.raw(&addr.octets()),
            Rdata::Aaaa(addr) => self.raw(&addr.octets()),
            Rdata::Name(target) if record.rtype == rtype::DNAME => self.raw(&target.to_wire()),
            Rdata::Name(target) => self.name(target),
            Rdata::Minfo(a, b) => {
                self.name(a);
                self.name(b);
            }
            Rdata::Mx {
                preference,
                exchange,
            } => {
                self.u16(*preference);
                self.name(exchange);
            }
            Rdata::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                self.u16(*priority);
                self.u16(*weight);
                self.u16(*port);
                self.raw(&target.to_wire());
            }
            Rdata::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => {
                self.name(mname);
                self.name(rname);
                self.u32(*serial);
                self.u32(*refresh);
                self.u32(*retry);
                self.u32(*expire);
                self.u32(*minimum);
            }
            Rdata::Txt(strings) => {
                for text in strings {
                    if text.len() > 255 {
                        return Err(CodecError::InvalidRdata("TXT string exceeds 255 bytes"));
                    }
                    self.u8(u8::try_from(text.len()).unwrap_or(255));
                    self.raw(text);
                }
            }
            Rdata::Opt(options) => {
                for option in options {
                    let len = u16::try_from(option.data.len())
                        .map_err(|_| CodecError::InvalidRdata("EDNS option too large"))?;
                    self.u16(option.code);
                    self.u16(len);
                    self.raw(&option.data);
                }
            }
            Rdata::Raw(bytes) => self.raw(bytes),
        }
        let rdlength = self.bytes.len().saturating_sub(start + 2);
        if rdlength > usize::from(u16::MAX) {
            return Err(CodecError::InvalidRdata("RDATA exceeds 65535 bytes"));
        }
        let rdlength = u16::try_from(rdlength).map_err(|_| CodecError::MessageTooLarge)?;
        let bytes = rdlength.to_be_bytes();
        if let Some(slot) = self.bytes.get_mut(start..start + 2) {
            slot.copy_from_slice(&bytes);
        }
        Ok(())
    }
}

/// Write the length-prefixed encoding of `labels` (with trailing zero)
/// into `out`, returning the encoded length. If the encoding does not fit
/// it is truncated and the returned length exceeds `out.len()`; callers
/// must check before slicing. All `Name` values fit in `MAX_NAME_BYTES`.
fn encode_labels_into(labels: &[Vec<u8>], out: &mut [u8]) -> usize {
    let mut pos = 0usize;
    for label in labels {
        if let Some(slot) = out.get_mut(pos) {
            *slot = u8::try_from(label.len()).unwrap_or(63);
        }
        pos = pos.saturating_add(1);
        for &byte in label {
            if let Some(slot) = out.get_mut(pos) {
                *slot = byte;
            }
            pos = pos.saturating_add(1);
        }
    }
    if let Some(slot) = out.get_mut(pos) {
        *slot = 0;
    }
    pos.saturating_add(1)
}

// ---------------------------------------------------------------------------
// Presentation helpers used by the admin API, CLI and storage backup format.
// ---------------------------------------------------------------------------

/// Parse a class token.
///
/// # Errors
/// Returns [`CodecError::UnknownType`] for an unrecognised class.
pub fn class_from_str(token: &str) -> Result<u16, CodecError> {
    match token.trim().to_ascii_uppercase().as_str() {
        "IN" => Ok(CLASS_IN),
        other => other
            .parse::<u16>()
            .map_err(|_| CodecError::UnknownType(token.to_owned())),
    }
}

/// Parse presentation-format RDATA into canonical uncompressed wire bytes.
///
/// Supported forms: A, AAAA, CNAME, NS, PTR, DNAME, MX, SRV, SOA, TXT and
/// RFC 3597 `\# <length> <hex>` for any type. Names are lower-cased.
///
/// # Errors
/// Returns [`CodecError::InvalidText`] or [`CodecError::InvalidName`] for
/// malformed input.
pub fn rdata_from_text(rtype_value: u16, text: &str) -> Result<Vec<u8>, CodecError> {
    let text = text.trim();
    if let Some(rest) = text.strip_prefix("\\#") {
        return parse_rfc3597(rest);
    }
    match rtype_value {
        rtype::A => {
            let addr: Ipv4Addr = text
                .parse()
                .map_err(|_| CodecError::InvalidText("expected dotted-quad IPv4"))?;
            Ok(addr.octets().to_vec())
        }
        rtype::AAAA => {
            let addr: Ipv6Addr = text
                .parse()
                .map_err(|_| CodecError::InvalidText("expected IPv6 address"))?;
            Ok(addr.octets().to_vec())
        }
        3 | 4 | 7..=9 | rtype::CNAME | rtype::NS | rtype::PTR | rtype::DNAME => {
            Ok(Name::from_ascii(text)?.to_wire())
        }
        rtype::MX => {
            let (preference, exchange) = split_once_whitespace(text).ok_or(
                CodecError::InvalidText("MX requires preference and exchange"),
            )?;
            let preference = preference
                .parse::<u16>()
                .map_err(|_| CodecError::InvalidText("MX preference"))?;
            let exchange = Name::from_ascii(exchange)?;
            let mut out = preference.to_be_bytes().to_vec();
            out.extend_from_slice(&exchange.to_wire());
            Ok(out)
        }
        rtype::SRV => {
            let mut parts = text.split_whitespace();
            let priority = parts
                .next()
                .ok_or(CodecError::InvalidText("SRV priority"))?
                .parse::<u16>()
                .map_err(|_| CodecError::InvalidText("SRV priority"))?;
            let weight = parts
                .next()
                .ok_or(CodecError::InvalidText("SRV weight"))?
                .parse::<u16>()
                .map_err(|_| CodecError::InvalidText("SRV weight"))?;
            let port = parts
                .next()
                .ok_or(CodecError::InvalidText("SRV port"))?
                .parse::<u16>()
                .map_err(|_| CodecError::InvalidText("SRV port"))?;
            let target = parts.next().ok_or(CodecError::InvalidText("SRV target"))?;
            if parts.next().is_some() {
                return Err(CodecError::InvalidText("trailing SRV fields"));
            }
            let target = Name::from_ascii(target)?;
            let mut out = Vec::new();
            out.extend_from_slice(&priority.to_be_bytes());
            out.extend_from_slice(&weight.to_be_bytes());
            out.extend_from_slice(&port.to_be_bytes());
            out.extend_from_slice(&target.to_wire());
            Ok(out)
        }
        rtype::SOA => {
            let mut parts = text.split_whitespace();
            let mname = Name::from_ascii(
                parts
                    .next()
                    .ok_or(CodecError::InvalidText("SOA mname required"))?,
            )?;
            let rname = Name::from_ascii(
                parts
                    .next()
                    .ok_or(CodecError::InvalidText("SOA rname required"))?,
            )?;
            let mut numbers = [0u32; 5];
            for (index, slot) in numbers.iter_mut().enumerate() {
                let token = parts.next().ok_or(CodecError::InvalidText(
                    "SOA requires serial refresh retry expire minimum",
                ))?;
                *slot = token
                    .parse::<u32>()
                    .map_err(|_| CodecError::InvalidText("SOA numeric field"))?;
                let _ = index;
            }
            if parts.next().is_some() {
                return Err(CodecError::InvalidText("trailing SOA fields"));
            }
            let mut out = mname.to_wire();
            out.extend_from_slice(&rname.to_wire());
            for number in numbers {
                out.extend_from_slice(&number.to_be_bytes());
            }
            Ok(out)
        }
        rtype::TXT => {
            let strings = parse_txt_strings(text)?;
            let mut out = Vec::new();
            for string in strings {
                if string.len() > 255 {
                    return Err(CodecError::InvalidText("TXT string exceeds 255 bytes"));
                }
                out.push(u8::try_from(string.len()).unwrap_or(255));
                out.extend_from_slice(&string);
            }
            Ok(out)
        }
        _ => Err(CodecError::InvalidText(
            "unsupported type; use RFC 3597 \\# syntax",
        )),
    }
}

/// Render canonical uncompressed RDATA as presentation text.
///
/// # Errors
/// Returns a codec error when the bytes are not valid for the type.
pub fn rdata_to_text(rtype_value: u16, bytes: &[u8]) -> Result<String, CodecError> {
    let rdata = parse_rdata_uncompressed(rtype_value, bytes)?;
    Ok(match rdata {
        Rdata::A(addr) => addr.to_string(),
        Rdata::Aaaa(addr) => addr.to_string(),
        Rdata::Minfo(_, _) => format!("\\# {} {}", bytes.len(), hex(bytes)),
        Rdata::Name(name) => name.to_ascii(),
        Rdata::Mx {
            preference,
            exchange,
        } => format!("{preference} {}", exchange.to_ascii()),
        Rdata::Srv {
            priority,
            weight,
            port,
            target,
        } => format!("{priority} {weight} {port} {}", target.to_ascii()),
        Rdata::Soa {
            mname,
            rname,
            serial,
            refresh,
            retry,
            expire,
            minimum,
        } => format!(
            "{} {} {serial} {refresh} {retry} {expire} {minimum}",
            mname.to_ascii(),
            rname.to_ascii()
        ),
        Rdata::Txt(strings) => strings
            .iter()
            .map(|text| format!("\"{}\"", escape_txt(text)))
            .collect::<Vec<_>>()
            .join(" "),
        Rdata::Opt(options) => options
            .iter()
            .map(|option| format!("code={} len={}", option.code, option.data.len()))
            .collect::<Vec<_>>()
            .join(" "),
        Rdata::Raw(raw) => format!("\\# {} {}", raw.len(), hex(&raw)),
    })
}

/// Parse canonical uncompressed RDATA bytes for a record type.
///
/// # Errors
/// Returns [`CodecError::InvalidRdata`] when the bytes are malformed.
/// Encode typed RDATA back to canonical uncompressed wire bytes.
///
/// This is the inverse of [`parse_rdata_uncompressed`] and is used when the
/// control plane has to exchange typed records with the storage layer.
///
/// # Errors
/// Returns a codec error when a TXT string or an EDNS option exceeds its
/// 255-byte or 65535-byte wire limit.
pub fn rdata_to_wire(rdata: &Rdata) -> Result<Vec<u8>, CodecError> {
    let mut out = Vec::new();
    match rdata {
        Rdata::A(address) => out.extend_from_slice(&address.octets()),
        Rdata::Aaaa(address) => out.extend_from_slice(&address.octets()),
        Rdata::Minfo(a, b) => {
            out.extend(a.to_wire());
            out.extend(b.to_wire());
        }
        Rdata::Name(name) => out.extend_from_slice(&name.to_wire()),
        Rdata::Mx {
            preference,
            exchange,
        } => {
            out.extend_from_slice(&preference.to_be_bytes());
            out.extend_from_slice(&exchange.to_wire());
        }
        Rdata::Srv {
            priority,
            weight,
            port,
            target,
        } => {
            out.extend_from_slice(&priority.to_be_bytes());
            out.extend_from_slice(&weight.to_be_bytes());
            out.extend_from_slice(&port.to_be_bytes());
            out.extend_from_slice(&target.to_wire());
        }
        Rdata::Soa {
            mname,
            rname,
            serial,
            refresh,
            retry,
            expire,
            minimum,
        } => {
            out.extend_from_slice(&mname.to_wire());
            out.extend_from_slice(&rname.to_wire());
            for value in [serial, refresh, retry, expire, minimum] {
                out.extend_from_slice(&value.to_be_bytes());
            }
        }
        Rdata::Txt(strings) => {
            for text in strings {
                if text.len() > 255 {
                    return Err(CodecError::InvalidRdata("TXT string exceeds 255 bytes"));
                }
                out.push(u8::try_from(text.len()).unwrap_or(255));
                out.extend_from_slice(text);
            }
        }
        Rdata::Opt(options) => {
            for option in options {
                let len = u16::try_from(option.data.len())
                    .map_err(|_| CodecError::InvalidRdata("EDNS option too large"))?;
                out.extend_from_slice(&option.code.to_be_bytes());
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(&option.data);
            }
        }
        Rdata::Raw(bytes) => out.extend_from_slice(bytes),
    }
    Ok(out)
}

pub fn parse_rdata_uncompressed(rtype_value: u16, bytes: &[u8]) -> Result<Rdata, CodecError> {
    parse_rdata(rtype_value, bytes, 0, bytes.len(), false)
}

/// Validate canonical uncompressed RDATA for a type.
///
/// # Errors
/// Returns a codec error when the bytes are malformed for the type.
pub fn validate_rdata(rtype_value: u16, bytes: &[u8]) -> Result<(), CodecError> {
    if bytes.len() > 65_535 {
        return Err(CodecError::InvalidRdata("RDATA exceeds 65535 bytes"));
    }
    if matches!(rtype_value, rtype::A | rtype::AAAA) {
        let _ = parse_rdata_uncompressed(rtype_value, bytes)?;
        return Ok(());
    }
    if matches!(
        rtype_value,
        3 | 4 | 7
            ..=9 | rtype::CNAME
                | rtype::NS
                | rtype::PTR
                | rtype::DNAME
                | rtype::MX
                | rtype::SRV
                | rtype::SOA
                | 14
    ) {
        let _ = parse_rdata_uncompressed(rtype_value, bytes)?;
        return Ok(());
    }
    if rtype_value == rtype::TXT {
        let _ = parse_rdata_uncompressed(rtype_value, bytes)?;
        return Ok(());
    }
    Ok(())
}

fn parse_rfc3597(rest: &str) -> Result<Vec<u8>, CodecError> {
    let mut parts = rest.split_whitespace();
    let length = parts
        .next()
        .ok_or(CodecError::InvalidText("RFC 3597 needs a length"))?
        .parse::<usize>()
        .map_err(|_| CodecError::InvalidText("RFC 3597 length"))?;
    let hex_text = parts.collect::<String>();
    if hex_text.len() % 2 != 0 {
        return Err(CodecError::InvalidText("odd-length hex"));
    }
    let mut out = Vec::with_capacity(hex_text.len() / 2);
    let bytes = hex_text.as_bytes();
    for index in (0..bytes.len()).step_by(2) {
        let high = hex_digit(bytes[index])?;
        let low = hex_digit(bytes[index + 1])?;
        out.push((high << 4) | low);
    }
    if out.len() != length {
        return Err(CodecError::InvalidText("RFC 3597 length mismatch"));
    }
    Ok(out)
}

fn hex_digit(byte: u8) -> Result<u8, CodecError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(CodecError::InvalidText("non-hex digit")),
    }
}

fn parse_txt_strings(text: &str) -> Result<Vec<Vec<u8>>, CodecError> {
    let mut strings = Vec::new();
    let bytes = text.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index].is_ascii_whitespace() {
            index += 1;
            continue;
        }
        if bytes[index] == b'"' {
            index += 1;
            let mut out = Vec::new();
            loop {
                let byte = *bytes
                    .get(index)
                    .ok_or(CodecError::InvalidText("unterminated TXT"))?;
                index += 1;
                match byte {
                    b'"' => break,
                    b'\\' => {
                        let escaped = *bytes
                            .get(index)
                            .ok_or(CodecError::InvalidText("unterminated TXT escape"))?;
                        index += 1;
                        if escaped.is_ascii_digit() {
                            let d1 = escaped - b'0';
                            let second = *bytes
                                .get(index)
                                .ok_or(CodecError::InvalidText("TXT escape"))?;
                            let third = *bytes
                                .get(index + 1)
                                .ok_or(CodecError::InvalidText("TXT escape"))?;
                            if !second.is_ascii_digit() || !third.is_ascii_digit() {
                                return Err(CodecError::InvalidText("TXT decimal escape"));
                            }
                            let d2 = second - b'0';
                            let d3 = third - b'0';
                            index += 2;
                            let value = u16::from(d1) * 100 + u16::from(d2) * 10 + u16::from(d3);
                            out.push(
                                u8::try_from(value)
                                    .map_err(|_| CodecError::InvalidText("TXT decimal escape"))?,
                            );
                        } else {
                            out.push(escaped);
                        }
                    }
                    other => out.push(other),
                }
            }
            strings.push(out);
        } else {
            let start = index;
            while index < bytes.len() && !bytes[index].is_ascii_whitespace() {
                index += 1;
            }
            strings.push(bytes[start..index].to_vec());
        }
    }
    if strings.is_empty() {
        strings.push(Vec::new());
    }
    Ok(strings)
}

fn split_once_whitespace(text: &str) -> Option<(&str, &str)> {
    let index = text.find(char::is_whitespace)?;
    let (left, right) = text.split_at(index);
    Some((left, right.trim_start()))
}

fn escape_txt(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &byte in bytes {
        match byte {
            b'"' | b'\\' => {
                out.push('\\');
                out.push(char::from(byte));
            }
            0x20..=0x7e => out.push(char::from(byte)),
            other => out.push_str(&format!("\\{other:03}")),
        }
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_query() -> Message {
        Message {
            header: Header {
                id: 0x1234,
                rd: true,
                ..Header::default()
            },
            questions: vec![Question {
                name: Name::from_ascii("Example.COM").expect("valid name"),
                qtype: rtype::A,
                qclass: CLASS_IN,
            }],
            ..Message::default()
        }
    }

    #[test]
    fn name_roundtrip_and_case() {
        let name = Name::from_ascii("ExAmPle.Com.").expect("valid");
        assert_eq!(name.to_ascii(), "example.com");
        assert_eq!(name.label_count(), 2);
        assert_eq!(name.to_wire(), b"\x07example\x03com\x00");
    }

    #[test]
    fn query_roundtrip() {
        let query = sample_query();
        let encoded = serialize(&query, MAX_MESSAGE_BYTES).expect("serialize");
        let parsed = parse(&encoded).expect("parse");
        assert_eq!(parsed.header.id, 0x1234);
        assert_eq!(parsed.questions.len(), 1);
        assert_eq!(parsed.questions[0].name.to_ascii(), "example.com");
    }

    #[test]
    fn response_uses_compression() {
        let query = sample_query();
        let mut response = Message::response_for(&query, 0);
        response.answers.push(Record {
            name: query.questions[0].name.clone(),
            rtype: rtype::A,
            class: CLASS_IN,
            ttl: 60,
            rdata: Rdata::A(Ipv4Addr::new(192, 0, 2, 1)),
        });
        let encoded = serialize(&response, MAX_MESSAGE_BYTES).expect("serialize");
        assert!(encoded.len() < 56);
        let parsed = parse(&encoded).expect("parse");
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(parsed.answers[0].name.to_ascii(), "example.com");
    }

    #[test]
    fn rejects_forward_pointer() {
        let mut bytes = vec![0u8; 12];
        bytes[4] = 0;
        bytes[5] = 1; // one question
        bytes.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        // Pointer points at itself (offset 12), which is not backwards.
        let error = parse(&bytes).expect_err("must reject");
        assert_eq!(error, CodecError::BadCompression);
    }

    #[test]
    fn rejects_pointer_loop() {
        // Header: one question. At offset 12: pointer to 14; at 14: pointer
        // back to 12 is a backwards pointer but still a loop. The parser
        // bounds jumps.
        let mut bytes = vec![0u8; 12];
        bytes[5] = 1;
        bytes.extend_from_slice(&[0xc0, 0x0e, 0xc0, 0x0c]);
        let error = parse(&bytes).expect_err("must reject");
        assert!(matches!(error, CodecError::BadCompression));
    }

    #[test]
    fn truncation_sets_tc() {
        let query = sample_query();
        let mut response = Message::response_for(&query, 0);
        for index in 0..64 {
            response.answers.push(Record {
                name: query.questions[0].name.clone(),
                rtype: rtype::TXT,
                class: CLASS_IN,
                ttl: 60,
                rdata: Rdata::Txt(vec![vec![b'x'; 100 + index]]),
            });
        }
        let encoded = serialize_udp(&response, 512).expect("serialize");
        assert!(encoded.len() <= 512);
        let parsed = parse(&encoded).expect("parse");
        assert!(parsed.header.tc);
        assert!(parsed.answers.is_empty());
    }

    #[test]
    fn rdata_text_roundtrip() {
        let cases = [
            (rtype::A, "192.0.2.9"),
            (rtype::AAAA, "2001:db8::1"),
            (rtype::CNAME, "Target.Example."),
            (rtype::MX, "10 mail.example"),
            (rtype::SRV, "1 2 443 svc.example"),
            (rtype::TXT, "\"hello world\""),
            (
                rtype::SOA,
                "ns1.example hostmaster.example 1 3600 600 86400 60",
            ),
        ];
        for (rtype_value, text) in cases {
            let wire = rdata_from_text(rtype_value, text).expect("encode");
            let rendered = rdata_to_text(rtype_value, &wire).expect("decode");
            let reparsed = rdata_from_text(rtype_value, &rendered).expect("re-encode");
            assert_eq!(wire, reparsed, "case {text}");
        }
    }

    #[test]
    fn name_suffix_matching() {
        let zone = Name::from_ascii("example.com").expect("zone");
        let child = Name::from_ascii("a.b.example.com").expect("child");
        let other = Name::from_ascii("notexample.com").expect("other");
        assert!(child.is_subdomain_of(&zone));
        assert!(zone.is_subdomain_of(&zone));
        assert!(!other.is_subdomain_of(&zone));
    }

    #[test]
    fn edns_opt_roundtrip() {
        let mut query = sample_query();
        query.additional.push(Record {
            name: Name::root(),
            rtype: rtype::OPT,
            class: 1232,
            ttl: 0x8000,
            rdata: Rdata::Opt(vec![EdnsOption {
                code: 12,
                data: vec![0, 0, 0, 0],
            }]),
        });
        let encoded = serialize(&query, 4096).expect("serialize");
        let parsed = parse(&encoded).expect("parse");
        assert_eq!(parsed.udp_payload_size(), 1232);
        assert!(parsed.dnssec_ok());
        assert_eq!(
            parsed.opt().expect("opt").rdata,
            Rdata::Opt(vec![EdnsOption {
                code: 12,
                data: vec![0, 0, 0, 0]
            }])
        );
    }

    #[test]
    fn canonical_names_and_txt_boundaries() {
        for (ty, prefix) in [(rtype::MX, 2), (rtype::SRV, 6)] {
            let mut data = vec![0; prefix];
            data.extend([0xc0, 0]);
            assert!(validate_rdata(ty, &data).is_err());
            data.truncate(prefix);
            data.push(0);
            assert!(validate_rdata(ty, &data).is_ok());
        }
        let mut soa = vec![0, 0xc0, 0];
        soa.extend([0; 20]);
        assert!(validate_rdata(rtype::SOA, &soa).is_err());
        assert!(validate_rdata(rtype::SOA, &[0; 22]).is_ok());
        assert_eq!(
            rdata_from_text(rtype::TXT, r#""\255""#).expect("byte"),
            [1, 255]
        );
        for text in [r#""\256""#, r#""\999""#] {
            assert!(matches!(
                rdata_from_text(rtype::TXT, text),
                Err(CodecError::InvalidText(_))
            ))
        }
        assert_eq!(type_from_str(&type_to_str(65000)).expect("type"), 65000);
        assert!(type_from_str("TYPE65536").is_err());
        let text = rdata_to_text(14, &[0, 0]).expect("MINFO");
        assert_eq!(
            rdata_from_text(14, &text).expect("MINFO round trip"),
            [0, 0]
        );
    }
    #[test]
    fn compressed_legacy_names_survive_relocation() {
        let packet = b"\x01a\0\xc0\0\xc0\0";
        for ty in [3, 4, 7, 8, 9, 14] {
            let size = if ty == 14 { 4 } else { 2 };
            let rr = parse_rdata(ty, packet, 3, size, true).expect("compressed");
            let canonical = rdata_to_wire(&rr).expect("wire");
            assert!(!canonical.contains(&0xc0));
            assert_eq!(
                parse_rdata_uncompressed(ty, &canonical).expect("canonical"),
                rr
            );
        }
    }
    #[test]
    fn long_suffix_series_stays_decodable() {
        let mut msg = sample_query();
        for n in 1..50 {
            msg.questions.push(Question {
                name: Name::from_ascii(&format!("{}example.com", "x.".repeat(n))).expect("name"),
                ..msg.questions[0].clone()
            });
        }
        let bytes = serialize(&msg, 65535).expect("encode");
        assert_eq!(parse(&bytes).expect("parse"), msg);
    }
}
