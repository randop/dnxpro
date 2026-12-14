//! DNS wire codec (plan section 8.1, file `core/codec.rs`).
//!
//! Own minimal RFC 1035 message codec: header flags, question, RR sections,
//! EDNS(0) OPT per RFC 6891, name compression on write, compression-pointer
//! loop and forward-pointer rejection on read, strict length checks, and a
//! parse-effort budget against decompression bombs. Unknown RR types are
//! carried as opaque rdata; only the types the admin cache and the
//! forwarding path must understand get typed handling.

use core::fmt;

/// Maximum name length in wire bytes.
pub const MAX_NAME: usize = 255;
/// Maximum label length.
pub const MAX_LABEL: usize = 63;
/// Maximum message size (TCP bound).
pub const MAX_MESSAGE: usize = 64 * 1024;
/// Default UDP payload cap (RFC 7766-era safe size).
pub const UDP_PAYLOAD_DEFAULT: u16 = 1232;
/// Parse-effort budget: label reads per message.
pub const PARSE_BUDGET: usize = 2048;
/// RR cap per section.
pub const MAX_RR_PER_SECTION: usize = 128;

/// Codec failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecError {
    /// Buffer ended before a complete element.
    Truncated {
        /// What was truncated.
        what: &'static str,
    },
    /// A label exceeded 63 bytes or a name exceeded 255 bytes.
    NameTooLong {
        /// What was over the limit.
        what: &'static str,
        /// Observed size.
        size: usize,
    },
    /// A compression pointer loop or forward pointer.
    BadPointer {
        /// The offending offset.
        offset: usize,
    },
    /// The parse budget was exhausted.
    Bomb,
    /// Counts or fixed fields disagree with the data.
    Malformed(&'static str),
    /// An rdata block did not match its type.
    BadRdata(&'static str),
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CodecError::Truncated { what } => write!(f, "truncated {what}"),
            CodecError::NameTooLong { what, size } => write!(f, "{what} too long: {size}"),
            CodecError::BadPointer { offset } => write!(f, "bad compression pointer {offset}"),
            CodecError::Bomb => f.write_str("parse budget exceeded (decompression bomb)"),
            CodecError::Malformed(what) => write!(f, "malformed {what}"),
            CodecError::BadRdata(what) => write!(f, "bad rdata for {what}"),
        }
    }
}

impl std::error::Error for CodecError {}

/// A domain name in uncompressed wire form (label-length prefixed).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Name {
    wire: Vec<u8>,
}

impl Default for Name {
    fn default() -> Self {
        Self::root()
    }
}
impl Name {
    /// A name from dotted text (`a.b.example`); lowercased.
    ///
    /// # Errors
    /// Returns a codec error when a label or the name is too long.
    pub fn from_dotted(text: &str) -> Result<Self, CodecError> {
        let lower = text.to_ascii_lowercase();
        let mut wire = Vec::with_capacity(lower.len() + 1);
        for label in lower.split('.').filter(|l| !l.is_empty()) {
            if label.len() > MAX_LABEL {
                return Err(CodecError::NameTooLong {
                    what: "label",
                    size: label.len(),
                });
            }
            wire.push(label.len() as u8);
            wire.extend_from_slice(label.as_bytes());
        }
        if wire.len() >= MAX_NAME {
            return Err(CodecError::NameTooLong {
                what: "name",
                size: wire.len(),
            });
        }
        wire.push(0);
        Ok(Name { wire })
    }

    /// The root name.
    #[must_use]
    pub fn root() -> Self {
        Name { wire: vec![0] }
    }

    /// The uncompressed wire form.
    #[must_use]
    pub fn wire(&self) -> &[u8] {
        &self.wire
    }

    /// Dotted, lowercased text form (empty for the root).
    #[must_use]
    pub fn dotted(&self) -> String {
        let mut out = String::with_capacity(self.wire.len());
        let mut pos = 0;
        while pos < self.wire.len() && self.wire[pos] != 0 {
            let len = self.wire[pos] as usize;
            let label = &self.wire[pos + 1..pos + 1 + len];
            for &byte in label {
                match byte {
                    b'.' | b'\\' | 0..=31 | 127..=255 => {
                        use std::fmt::Write;
                        let _ = write!(out, "\\{byte:03}");
                    }
                    _ => out.push(char::from(byte.to_ascii_lowercase())),
                }
            }
            out.push('.');
            pos += 1 + len;
        }
        out
    }

    /// Canonical lowercase dotted form **without** the root terminator
    /// dot (`www.example.lan`): the convention for owner names, zones
    /// and suffixes in the admin cache, config and the store (compare
    /// [`Name::dotted`], the wire presentation form, which keeps the
    /// trailing root dot).
    #[must_use]
    pub fn canonical_dotted(&self) -> String {
        let dotted = self.dotted();
        match dotted.strip_suffix('.') {
            Some(rootless) => rootless.to_owned(),
            None => dotted,
        }
    }

    /// Whether this name equals another, case-insensitively.
    #[must_use]
    pub fn eq_ignore_case(&self, other: &Name) -> bool {
        self.wire.eq_ignore_ascii_case(&other.wire)
    }

    /// The number of labels (root = 0).
    #[must_use]
    pub fn label_count(&self) -> usize {
        suffix_starts(&self.wire).len()
    }
}

/// RR type numbers this build treats specially.
pub mod rtype {
    /// A.
    pub const A: u16 = 1;
    /// NS.
    pub const NS: u16 = 2;
    /// CNAME.
    pub const CNAME: u16 = 5;
    /// SOA.
    pub const SOA: u16 = 6;
    /// PTR.
    pub const PTR: u16 = 12;
    /// MX.
    pub const MX: u16 = 15;
    /// TXT.
    pub const TXT: u16 = 16;
    /// AAAA.
    pub const AAAA: u16 = 28;
    /// SRV.
    pub const SRV: u16 = 33;
    /// OPT (EDNS).
    pub const OPT: u16 = 41;
}

/// Well-known DNS class values.
pub mod rclass {
    /// IN.
    pub const IN: u16 = 1;
    /// CH (chaos) is refused by policy, not the codec.
    pub const CH: u16 = 3;
    /// ANY (only in queries).
    pub const ANY: u16 = 255;
}

/// Response codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Rcode {
    /// NOERROR.
    #[default]
    NoError,
    /// FORMERR.
    FormErr,
    /// SERVFAIL.
    ServFail,
    /// NXDOMAIN.
    NxDomain,
    /// NOTIMP.
    NotImp,
    /// REFUSED.
    Refused,
    /// Other codes pass through.
    Other(u16),
}

impl Rcode {
    /// From a 4-bit (or 12-bit extended) value.
    #[must_use]
    pub fn from_u16(value: u16) -> Self {
        match value {
            0 => Rcode::NoError,
            1 => Rcode::FormErr,
            2 => Rcode::ServFail,
            3 => Rcode::NxDomain,
            4 => Rcode::NotImp,
            5 => Rcode::Refused,
            other => Rcode::Other(other),
        }
    }

    /// Numeric form.
    #[must_use]
    pub fn to_u16(self) -> u16 {
        match self {
            Rcode::NoError => 0,
            Rcode::FormErr => 1,
            Rcode::ServFail => 2,
            Rcode::NxDomain => 3,
            Rcode::NotImp => 4,
            Rcode::Refused => 5,
            Rcode::Other(v) => v,
        }
    }
}

/// The question section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// The queried name (original case preserved).
    pub name: Name,
    /// Queried type.
    pub qtype: u16,
    /// Queried class.
    pub qclass: u16,
}

/// Typed rdata for the records this build must understand; everything else
/// stays opaque.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RData {
    /// IPv4 address.
    A([u8; 4]),
    /// IPv6 address.
    Aaaa([u8; 16]),
    /// Canonical name.
    Cname(Name),
    /// Nameserver name.
    Ns(Name),
    /// Pointer name.
    Ptr(Name),
    /// Start of authority.
    Soa {
        /// Primary nameserver.
        mname: Name,
        /// Responsible mailbox.
        rname: Name,
        /// Serial.
        serial: u32,
        /// Refresh.
        refresh: u32,
        /// Retry.
        retry: u32,
        /// Expire.
        expire: u32,
        /// Minimum (negative TTL).
        minimum: u32,
    },
    /// Mail exchanger.
    Mx {
        /// Preference.
        preference: u16,
        /// Exchanger name.
        exchange: Name,
    },
    /// TXT strings.
    Txt(Vec<Vec<u8>>),
    /// Service record.
    Srv {
        /// Priority.
        priority: u16,
        /// Weight.
        weight: u16,
        /// Port.
        port: u16,
        /// Target.
        target: Name,
    },
    /// EDNS OPT.
    Opt {
        /// UDP payload size.
        payload: u16,
        /// Extended rcode + version + DO bit flags.
        ext: u32,
        /// Options (passthrough).
        options: Vec<u8>,
    },
    /// Unknown or passthrough type (uncompressed wire rdata).
    Opaque(Vec<u8>),
}

impl RData {
    /// Serializes the rdata into `out`; `compress` maps name suffixes.
    fn encode(&self, out: &mut Vec<u8>, compress: &mut CompressionMap) {
        match self {
            RData::A(ip) => out.extend_from_slice(ip),
            RData::Aaaa(ip) => out.extend_from_slice(ip),
            RData::Cname(n) | RData::Ns(n) | RData::Ptr(n) => {
                compress.encode_name(out, n);
            }
            RData::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => {
                compress.encode_name(out, mname);
                compress.encode_name(out, rname);
                out.extend_from_slice(&serial.to_be_bytes());
                out.extend_from_slice(&refresh.to_be_bytes());
                out.extend_from_slice(&retry.to_be_bytes());
                out.extend_from_slice(&expire.to_be_bytes());
                out.extend_from_slice(&minimum.to_be_bytes());
            }
            RData::Mx {
                preference,
                exchange,
            } => {
                out.extend_from_slice(&preference.to_be_bytes());
                compress.encode_name(out, exchange);
            }
            RData::Txt(parts) => {
                for part in parts {
                    let len = part.len().min(255);
                    out.push(len as u8);
                    out.extend_from_slice(&part[..len]);
                }
            }
            RData::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                out.extend_from_slice(&priority.to_be_bytes());
                out.extend_from_slice(&weight.to_be_bytes());
                out.extend_from_slice(&port.to_be_bytes());
                out.extend_from_slice(target.wire());
            }
            RData::Opt {
                payload: _,
                ext: _,
                options,
            } => out.extend_from_slice(options),
            RData::Opaque(raw) => out.extend_from_slice(raw),
        }
    }
}

/// One resource record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceRecord {
    /// Owner name (original case).
    pub name: Name,
    /// Type.
    pub rtype: u16,
    /// Class.
    pub rclass: u16,
    /// TTL seconds.
    pub ttl: u32,
    /// Data.
    pub rdata: RData,
}

/// The DNS header flags used by this build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Flags {
    /// QR: true for responses.
    pub is_response: bool,
    /// Opcode (0 = QUERY is the only one served).
    pub opcode: u8,
    /// AA: authoritative answer.
    pub authoritative: bool,
    /// TC: truncated.
    pub truncated: bool,
    /// RD: recursion desired.
    pub recursion_desired: bool,
    /// RA: recursion available (we forward, so true).
    pub recursion_available: bool,
}

/// A parsed DNS message.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Message {
    /// Transaction id.
    pub id: u16,
    /// Flags.
    pub flags: Flags,
    /// Response code.
    pub rcode: Rcode,
    /// The question (one per message in this build).
    pub question: Option<Question>,
    /// Answer section.
    pub answers: Vec<ResourceRecord>,
    /// Authority section.
    pub authorities: Vec<ResourceRecord>,
    /// Additional section (OPT travels here).
    pub additionals: Vec<ResourceRecord>,
}

impl Message {
    /// Builds a query message for `(name, rtype)`.
    ///
    /// # Errors
    /// Returns a codec error for malformed names.
    pub fn query(id: u16, name: &str, rtype: u16) -> Result<Self, CodecError> {
        Ok(Message {
            id,
            flags: Flags {
                recursion_desired: true,
                ..Flags::default()
            },
            question: Some(Question {
                name: Name::from_dotted(name)?,
                qtype: rtype,
                qclass: rclass::IN,
            }),
            ..Message::default()
        })
    }

    /// The EDNS payload size advertised by the query's OPT, if any.
    #[must_use]
    pub fn edns_payload(&self) -> Option<u16> {
        self.additionals
            .iter()
            .find(|rr| rr.rtype == rtype::OPT)
            .map(|rr| match &rr.rdata {
                RData::Opt { payload, .. } => *payload,
                _ => 0,
            })
    }

    /// Builds the wire form into `out` with name compression; returns the
    /// encoded length.
    ///
    /// # Errors
    /// Returns a codec error when the encoded size exceeds `cap`.
    pub fn encode(&self, out: &mut Vec<u8>, cap: usize) -> Result<usize, CodecError> {
        let mut body = Vec::with_capacity(128);
        let mut compress = CompressionMap::default();
        let an = u16::try_from(self.answers.len()).map_err(|_| CodecError::Malformed("ancount"))?;
        let ns =
            u16::try_from(self.authorities.len()).map_err(|_| CodecError::Malformed("nscount"))?;
        let ar =
            u16::try_from(self.additionals.len()).map_err(|_| CodecError::Malformed("addcount"))?;
        let flags_bits = header_flags_bits(self.flags, self.rcode.to_u16());
        body.extend_from_slice(&self.id.to_be_bytes());
        body.extend_from_slice(&flags_bits);
        body.extend_from_slice(
            &match self.question {
                Some(_) => 1u16,
                None => 0,
            }
            .to_be_bytes(),
        );
        body.extend_from_slice(&an.to_be_bytes());
        body.extend_from_slice(&ns.to_be_bytes());
        body.extend_from_slice(&ar.to_be_bytes());
        if let Some(ref q) = self.question {
            compress.encode_name(&mut body, &q.name);
            body.extend_from_slice(&q.qtype.to_be_bytes());
            body.extend_from_slice(&q.qclass.to_be_bytes());
        }
        for rr in self
            .answers
            .iter()
            .chain(&self.authorities)
            .chain(&self.additionals)
        {
            compress.encode_name(&mut body, &rr.name);
            body.extend_from_slice(&rr.rtype.to_be_bytes());
            body.extend_from_slice(&rr.rclass.to_be_bytes());
            let ttl = match &rr.rdata {
                RData::Opt { ext, .. } => {
                    (*ext & 0x00ff_ffff) | (u32::from(self.rcode.to_u16() >> 4) << 24)
                }
                _ => rr.ttl,
            };
            body.extend_from_slice(&ttl.to_be_bytes());
            let at = body.len();
            body.extend_from_slice(&[0, 0]);
            let start = body.len();
            rr.rdata.encode(&mut body, &mut compress);
            let len = u16::try_from(body.len().saturating_sub(start))
                .map_err(|_| CodecError::Malformed("rdata length"))?;
            body.get_mut(at..start)
                .expect("reserved RDLENGTH")
                .copy_from_slice(&len.to_be_bytes());
        }
        if body.len() > cap || body.len() > MAX_MESSAGE {
            return Err(CodecError::Truncated {
                what: "message over cap",
            });
        }
        out.clear();
        out.extend_from_slice(&body);
        Ok(body.len())
    }

    /// Parses one message from `buf`.
    ///
    /// # Errors
    /// Returns a codec error on any malformed input; never panics on
    /// attacker bytes (AGENTS.md rule 22).
    pub fn parse(buf: &[u8]) -> Result<Self, CodecError> {
        if buf.len() < 12 {
            return Err(CodecError::Truncated { what: "header" });
        }
        let mut parser = Parser {
            data: buf,
            pos: 12,
            budget: PARSE_BUDGET,
        };
        let id = u16::from_be_bytes([buf[0], buf[1]]);
        let flags = parse_flags(u16::from_be_bytes([buf[2], buf[3]]));
        let rcode = Rcode::from_u16(flags_rcode(u16::from_be_bytes([buf[2], buf[3]])));
        let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
        let ancount = u16::from_be_bytes([buf[6], buf[7]]);
        let nscount = u16::from_be_bytes([buf[8], buf[9]]);
        let addcount = u16::from_be_bytes([buf[10], buf[11]]);
        if qdcount > 1 {
            return Err(CodecError::Malformed("qdcount > 1"));
        }
        let mut out = Message {
            id,
            flags,
            rcode,
            ..Message::default()
        };
        if qdcount == 1 {
            let name = parser.read_name()?;
            let qtype = parser.read_u16("qtype")?;
            let qclass = parser.read_u16("qclass")?;
            out.question = Some(Question {
                name,
                qtype,
                qclass,
            });
        }
        let read_section = |parser: &mut Parser<'_>, count: u16, out: &mut Vec<ResourceRecord>| {
            for _ in 0..count {
                if out.len() >= MAX_RR_PER_SECTION {
                    return Err(CodecError::Malformed("too many records in section"));
                }
                let name = parser.read_name()?;
                let rtype = parser.read_u16("rtype")?;
                let rclass = parser.read_u16("rclass")?;
                let ttl = parser.read_u32("ttl")?;
                let rdlength = parser.read_u16("rdlength")? as usize;
                let mut rdata = parser.read_rdata(rtype, rdlength)?;
                if rtype == rtype::OPT {
                    // The OPT payload size travels in CLASS (RFC 6891);
                    // the reader cannot see it, so fix it up here.
                    if let RData::Opt { payload, ext, .. } = &mut rdata {
                        *ext = ttl;
                        *payload = rclass;
                    }
                }
                out.push(ResourceRecord {
                    name,
                    rtype,
                    rclass,
                    ttl,
                    rdata,
                });
            }
            Ok(())
        };
        read_section(&mut parser, ancount, &mut out.answers)?;
        read_section(&mut parser, nscount, &mut out.authorities)?;
        read_section(&mut parser, addcount, &mut out.additionals)?;
        if let Some(high) = out.additionals.iter().find_map(|rr| match rr.rdata {
            RData::Opt { ext, .. } => Some(ext.to_be_bytes()[0]),
            _ => None,
        }) {
            out.rcode = Rcode::from_u16((u16::from(high) << 4) | rcode.to_u16());
        }
        Ok(out)
    }
}

fn header_flags_bits(flags: Flags, rcode: u16) -> [u8; 2] {
    let mut bits: u16 = 0;
    if flags.is_response {
        bits |= 1 << 15;
    }
    bits |= u16::from(flags.opcode & 0x0f) << 11;
    if flags.authoritative {
        bits |= 1 << 10;
    }
    if flags.truncated {
        bits |= 1 << 9;
    }
    if flags.recursion_desired {
        bits |= 1 << 8;
    }
    if flags.recursion_available {
        bits |= 1 << 7;
    }
    bits |= rcode & 0x0f;
    bits.to_be_bytes()
}

fn parse_flags(bits: u16) -> Flags {
    Flags {
        is_response: bits & 0x8000 != 0,
        opcode: ((bits >> 11) & 0x0f) as u8,
        authoritative: bits & 0x0400 != 0,
        truncated: bits & 0x0200 != 0,
        recursion_desired: bits & 0x0100 != 0,
        recursion_available: bits & 0x0080 != 0,
    }
}

fn flags_rcode(bits: u16) -> u16 {
    bits & 0x000f
}

/// Byte cursor with the parse budget.
struct Parser<'a> {
    data: &'a [u8],
    pos: usize,
    budget: usize,
}

impl Parser<'_> {
    fn spend(&mut self, cost: usize) -> Result<(), CodecError> {
        if self.budget < cost {
            return Err(CodecError::Bomb);
        }
        self.budget -= cost;
        Ok(())
    }

    fn read_u16(&mut self, what: &'static str) -> Result<u16, CodecError> {
        if self.data.len() < self.pos + 2 {
            return Err(CodecError::Truncated { what });
        }
        let out = u16::from_be_bytes([self.data[self.pos], self.data[self.pos + 1]]);
        self.pos += 2;
        Ok(out)
    }

    fn read_u32(&mut self, what: &'static str) -> Result<u32, CodecError> {
        if self.data.len() < self.pos + 4 {
            return Err(CodecError::Truncated { what });
        }
        let out = u32::from_be_bytes([
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(out)
    }

    fn read_name(&mut self) -> Result<Name, CodecError> {
        let mut wire: Vec<u8> = Vec::with_capacity(32);
        let mut pos = self.pos;
        let mut jumped = false;
        let mut end_pos = self.pos;
        let mut jumps = 0usize;
        loop {
            if pos >= self.data.len() {
                return Err(CodecError::Truncated { what: "name" });
            }
            self.spend(1)?;
            let len = self.data[pos];
            if len == 0 {
                if !jumped {
                    end_pos = pos + 1;
                }
                break;
            }
            if len & 0xc0 == 0xc0 {
                // Compression pointer; must point strictly backwards.
                if pos + 1 >= self.data.len() {
                    return Err(CodecError::Truncated { what: "pointer" });
                }
                let offset = (usize::from(len & 0x3f) << 8) | usize::from(self.data[pos + 1]);
                if offset >= pos {
                    return Err(CodecError::BadPointer { offset });
                }
                jumps += 1;
                if jumps > 8 {
                    return Err(CodecError::BadPointer { offset });
                }
                if !jumped {
                    end_pos = pos + 2;
                }
                jumped = true;
                pos = offset;
                continue;
            }
            if len > 63 {
                return Err(CodecError::NameTooLong {
                    what: "label",
                    size: usize::from(len),
                });
            }
            let start = pos + 1;
            let stop = start + usize::from(len);
            if stop > self.data.len() {
                return Err(CodecError::Truncated { what: "label" });
            }
            wire.push(len);
            wire.extend_from_slice(&self.data[start..stop]);
            if wire.len() >= MAX_NAME {
                return Err(CodecError::NameTooLong {
                    what: "name",
                    size: wire.len(),
                });
            }
            pos = stop;
        }
        wire.push(0);
        self.pos = end_pos;
        Ok(Name { wire })
    }

    fn read_rdata(&mut self, rtype: u16, rdlength: usize) -> Result<RData, CodecError> {
        if self.data.len() < self.pos + rdlength {
            return Err(CodecError::Truncated { what: "rdata" });
        }
        let end = self.pos + rdlength;
        let out = match rtype {
            rtype::A if rdlength == 4 => {
                let mut ip = [0u8; 4];
                ip.copy_from_slice(&self.data[self.pos..end]);
                RData::A(ip)
            }
            rtype::AAAA if rdlength == 16 => {
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&self.data[self.pos..end]);
                RData::Aaaa(ip)
            }
            rtype::CNAME | rtype::NS | rtype::PTR if rdlength >= 1 => {
                let saved = self.pos;
                let name = self.read_name()?;
                if self.pos != end {
                    self.pos = saved;
                    return Err(CodecError::BadRdata("name rdata over rdlength"));
                }
                self.pos = end;
                match rtype {
                    rtype::CNAME => RData::Cname(name),
                    rtype::NS => RData::Ns(name),
                    _ => RData::Ptr(name),
                }
            }
            rtype::SOA if rdlength >= 8 => {
                let mname = self.read_name()?;
                let rname = self.read_name()?;
                let serial = self.read_u32("serial")?;
                let refresh = self.read_u32("refresh")?;
                let retry = self.read_u32("retry")?;
                let expire = self.read_u32("expire")?;
                let minimum = self.read_u32("minimum")?;
                if self.pos != end {
                    return Err(CodecError::BadRdata("soa"));
                }
                self.pos = end;
                RData::Soa {
                    mname,
                    rname,
                    serial,
                    refresh,
                    retry,
                    expire,
                    minimum,
                }
            }
            rtype::MX if rdlength >= 3 => {
                let preference = self.read_u16("mx pref")?;
                let exchange = self.read_name()?;
                if self.pos != end {
                    return Err(CodecError::BadRdata("mx"));
                }
                self.pos = end;
                RData::Mx {
                    preference,
                    exchange,
                }
            }
            rtype::TXT => {
                let mut parts = Vec::new();
                let mut pos = self.pos;
                while pos < end {
                    self.spend(1)?;
                    let len = self.data[pos] as usize;
                    pos += 1;
                    if pos + len > end {
                        return Err(CodecError::BadRdata("txt"));
                    }
                    parts.push(self.data[pos..pos + len].to_vec());
                    pos += len;
                }
                self.pos = end;
                RData::Txt(parts)
            }
            rtype::SRV if rdlength >= 7 => {
                let priority = self.read_u16("srv prio")?;
                let weight = self.read_u16("srv weight")?;
                let port = self.read_u16("srv port")?;
                let target = self.read_name()?;
                if self.pos != end {
                    return Err(CodecError::BadRdata("srv"));
                }
                self.pos = end;
                RData::Srv {
                    priority,
                    weight,
                    port,
                    target,
                }
            }
            rtype::OPT => RData::Opt {
                payload: 0,
                ext: 0,
                options: self.data[self.pos..end].to_vec(),
            },
            rtype::A
            | rtype::AAAA
            | rtype::CNAME
            | rtype::PTR
            | rtype::NS
            | rtype::SOA
            | rtype::MX
            | rtype::SRV => return Err(CodecError::BadRdata("invalid length")),
            _ => RData::Opaque(self.data[self.pos..end].to_vec()),
        };
        self.pos = end;
        Ok(out)
    }
}

/// Parses rdata of `rtype` from stored (uncompressed) wire bytes; used when
/// the server rebuilds typed records from the admin cache.
///
/// # Errors
/// Returns a codec error on malformed rdata.
#[must_use]
pub fn parse_rdata(rtype: u16, bytes: &[u8]) -> Result<RData, CodecError> {
    if bytes.len() > MAX_MESSAGE {
        return Err(CodecError::Malformed("rdata over cap"));
    }
    let mut owned = Vec::with_capacity(bytes.len() + 12);
    owned.extend_from_slice(bytes);
    let mut parser = Parser {
        data: &owned,
        pos: 0,
        budget: PARSE_BUDGET,
    };
    parser.read_rdata(rtype, bytes.len())
}

/// OPT records carry the payload size in the CLASS field; the parse path
/// keeps it as rclass, and this helper extracts it.
#[must_use]
pub fn opt_payload(rr: &ResourceRecord) -> u16 {
    if rr.rtype == rtype::OPT {
        rr.rclass
    } else {
        0
    }
}

/// Name-suffix compression map for the encoder.
#[derive(Debug, Default)]
struct CompressionMap {
    offsets: Vec<(Vec<u8>, u16)>,
}

impl CompressionMap {
    fn encode_name(&mut self, out: &mut Vec<u8>, name: &Name) {
        // Try to find a stored suffix match from the longest suffix.
        let wire = &name.wire;
        for start in suffix_starts(wire) {
            if let Some(offset) = self.lookup(&wire[start..]) {
                let cut = out.len();
                let _ = cut;
                out.extend_from_slice(&wire[..start]);
                let pointer = 0xc000 | offset;
                out.extend_from_slice(&pointer.to_be_bytes());
                return;
            }
        }
        let base = out.len();
        let fits = u16::try_from(base).map(|b| b < 0x4000).unwrap_or(false);
        out.extend_from_slice(wire);
        if fits && !wire.is_empty() && wire.as_slice() != [0u8] {
            let owned = wire.to_vec();
            self.offsets.push((owned, base as u16));
        }
    }

    fn lookup(&self, suffix: &[u8]) -> Option<u16> {
        for (candidate, offset) in self.offsets.iter().rev() {
            if candidate.as_slice() == suffix {
                return Some(*offset);
            }
        }
        None
    }
}

/// Offsets where suffixes of a wire name begin (label boundaries).
fn suffix_starts(wire: &[u8]) -> Vec<usize> {
    let mut out = Vec::with_capacity(8);
    let mut pos = 0usize;
    while pos < wire.len() && wire[pos] != 0 {
        out.push(pos);
        pos += 1 + usize::from(wire[pos]);
    }
    out.reverse();
    out
}

#[cfg(test)]
mod regressions {
    use super::*;
    #[test]
    fn name_limits_and_literal_dots() {
        assert_eq!(Name::default().wire(), &[0]);
        assert_eq!(Name::default().label_count(), 0);
        let name = format!(
            "{}{}",
            format!("{}.", "x".repeat(63)).repeat(3),
            "y".repeat(61)
        );
        let max = Name::from_dotted(&name).expect("255 bytes");
        assert_eq!(max.label_count(), 4);
        assert_eq!(max.wire().len(), 255);
        assert!(
            Name::from_dotted(&format!("{name}z")).is_err(),
            "256 bytes must fail"
        );
        let label = Name {
            wire: b"\x03a.b\x00".to_vec(),
        };
        assert_eq!(label.label_count(), 1);
        assert!(
            !label.canonical_dotted().contains('.'),
            "literal dot cannot start a suffix"
        );
    }
    #[test]
    fn compressed_names_and_extended_status_roundtrip() {
        let mut m = Message::query(42, "a.example", rtype::A).expect("query");
        let alias = Name::from_dotted("b.example").expect("alias");
        m.answers.push(ResourceRecord {
            name: m.question.clone().expect("question").name,
            rtype: rtype::CNAME,
            rclass: 1,
            ttl: 7,
            rdata: RData::Cname(alias.clone()),
        });
        m.answers.push(ResourceRecord {
            name: alias,
            rtype: rtype::A,
            rclass: 1,
            ttl: 11,
            rdata: RData::A([127, 0, 0, 1]),
        });
        m.rcode = Rcode::Other(35);
        m.additionals.push(ResourceRecord {
            name: Name::root(),
            rtype: rtype::OPT,
            rclass: 1232,
            ttl: 0,
            rdata: RData::Opt {
                payload: 1232,
                ext: 0x0001_8000,
                options: vec![],
            },
        });
        let mut bytes = vec![];
        m.encode(&mut bytes, 512).expect("encode");
        // An independent decoder must follow the pointer into CNAME RDATA.
        let reference =
            hickory_proto::op::Message::from_vec(&bytes).expect("Hickory parses compressed answer");
        assert_eq!(
            reference.answers.last().expect("address").name.to_ascii(),
            "b.example."
        );
        let decoded = Message::parse(&bytes).expect("parse compressed answer");
        assert_eq!(decoded.answers, m.answers);
        assert_eq!(decoded.rcode, m.rcode);
        assert_eq!(decoded.additionals.first().expect("OPT").ttl, 0x0201_8000);
        assert!(parse_rdata(rtype::A, &[1, 2, 3]).is_err(), "short address");
        assert!(
            parse_rdata(rtype::CNAME, &[0, 1]).is_err(),
            "trailing bytes"
        );
    }
}
