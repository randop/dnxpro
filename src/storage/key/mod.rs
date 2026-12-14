//! Binary key codec (plan section 9.4, file `storage/key/`).
//!
//! Key layout: `namespace | view | class | reversed labels | 0x00 | rtype`.
//! Names are canonical (lowercase) dotted labels stored reversed and
//! length-prefixed so that a zone and everything under it sorts
//! contiguously — the property `tests/key_ordering.rs` proves.
//!
//! Namespaces (AGENTS.md rule 7):
//! 0x01 RRset overlay, 0x02 zone metadata, 0x05 database metadata;
//! 0x06 (rules) and 0x08 (domain sets) are reserved for the later rules
//! engine and unused in v1.

use crate::proto::storage::{MAX_NAME, MAX_RDATA};

/// Length of the shared key prefix before the name labels.
pub const HEADER_LEN: usize = 4;

/// Creates a full key for one RRset.
///
/// # Errors
/// Returns a key error when the name is malformed or over the cap.
pub fn rrset_key(name: &str, rtype: u16, class: u16) -> Result<Vec<u8>, KeyError> {
    let mut out = Vec::with_capacity(MAX_NAME + HEADER_LEN + 2);
    out.push(0x01);
    out.push(0);
    out.extend_from_slice(&class.to_be_bytes());
    push_reversed_labels(&mut out, name)?;
    out.push(0);
    out.extend_from_slice(&rtype.to_be_bytes());
    Ok(out)
}

/// Creates the key prefix covering every RRset of `name` (any type).
///
/// # Errors
/// Returns a key error when the name is malformed.
pub fn rrset_name_prefix(name: &str) -> Result<Vec<u8>, KeyError> {
    let mut out = Vec::with_capacity(MAX_NAME + HEADER_LEN);
    out.push(0x01);
    out.push(0);
    out.extend_from_slice(&CLASS_IN_BE);
    push_reversed_labels(&mut out, name)?;
    out.push(0);
    Ok(out)
}

/// Creates the key for one zone's metadata.
///
/// # Errors
/// Returns a key error when the zone name is malformed.
pub fn zone_key(zone: &str) -> Result<Vec<u8>, KeyError> {
    let mut out = Vec::with_capacity(MAX_NAME + 2);
    out.push(0x02);
    push_reversed_labels(&mut out, zone)?;
    out.push(0);
    Ok(out)
}

/// Creates the key for one zone's metadata from its canonical wire name
/// (`canonical_apex_wire`: length-prefixed labels, `0x00` terminator).
///
/// # Errors
/// Returns a key error when the wire name is malformed.
pub fn zone_key_from_wire(wire: &[u8]) -> Result<Vec<u8>, KeyError> {
    let name = wire_to_name(wire)?;
    zone_key(&name)
}

/// Converts a canonical wire-format name (`len | label ... | 0x00`) into a
/// dotted lowercase name.
///
/// # Errors
/// Returns a key error when the wire name is malformed.
pub fn wire_to_name(wire: &[u8]) -> Result<String, KeyError> {
    let mut out = String::with_capacity(wire.len());
    let mut pos = 0;
    while pos < wire.len() {
        let len = wire[pos] as usize;
        if len == 0 {
            return Ok(out);
        }
        if pos + 1 + len > wire.len() || len > 63 {
            return Err(KeyError::BadLabel {
                label: "wire label".into(),
            });
        }
        if pos != 0 {
            out.push('.');
        }
        let raw = &wire[pos + 1..pos + 1 + len];
        out.push_str(&String::from_utf8_lossy(raw).to_ascii_lowercase());
        pos += 1 + len;
    }
    Err(KeyError::Truncated)
}

/// Converts a dotted name into canonical wire format
/// (`len | label ... | 0x00`).
///
/// # Errors
/// Returns a key error when a label is malformed.
pub fn name_to_wire(name: &str) -> Result<Vec<u8>, KeyError> {
    let canonical = checked_name(name)?;
    if canonical.is_empty() {
        return Ok(vec![0]);
    }
    let mut out = Vec::with_capacity(canonical.len() + 2);
    for label in canonical.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(KeyError::BadLabel {
                label: (*label).to_owned(),
            });
        }
        out.push(u8::try_from(label.len()).map_err(|_| KeyError::BadLabel {
            label: (*label).to_owned(),
        })?);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(out)
}

/// Creates the key for the single database-metadata record.
#[must_use]
pub fn meta_key() -> Vec<u8> {
    vec![0x05, b'm', b'e', b't', b'a']
}

/// In-class key (`class` = 1) in big-endian bytes.
const CLASS_IN_BE: [u8; 2] = [0, 1];

fn checked_name(name: &str) -> Result<String, KeyError> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let len = name.len().saturating_add(2);
    if len > MAX_NAME {
        return Err(KeyError::TooLong { name: len });
    }
    if !name.is_empty() && name.split('.').any(str::is_empty) {
        return Err(KeyError::BadLabel {
            label: String::new(),
        });
    }
    Ok(name.to_ascii_lowercase())
}
fn push_reversed_labels(out: &mut Vec<u8>, name: &str) -> Result<(), KeyError> {
    let canonical = checked_name(name)?;
    let labels: Vec<&str> = canonical.split('.').filter(|l| !l.is_empty()).collect();
    for label in labels.iter().rev() {
        let len = label.len();
        if len == 0 || len > 63 {
            return Err(KeyError::BadLabel {
                label: (*label).to_owned(),
            });
        }
        out.push(len as u8);
        out.extend_from_slice(label.as_bytes());
    }
    Ok(())
}

/// Decoded view of a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyKind {
    /// An RRset under namespace 0x01.
    Rrset {
        /// Owner name (canonical, dotted).
        name: String,
        /// RR type.
        rtype: u16,
        /// RR class.
        class: u16,
    },
    /// Zone metadata under namespace 0x02.
    Zone {
        /// Zone name.
        zone: String,
    },
    /// Database metadata under namespace 0x05.
    Meta,
    /// A reserved namespace (0x06, 0x08) or an unknown one.
    Reserved {
        /// The namespace byte.
        namespace: u8,
    },
}

/// Decodes a key into its parts.
///
/// # Errors
/// Returns a key error on malformed input.
pub fn decode(key: &[u8]) -> Result<KeyKind, KeyError> {
    let Some(&namespace) = key.first() else {
        return Err(KeyError::Truncated);
    };
    match namespace {
        0x01 => {
            if key.len() < HEADER_LEN + 2 {
                return Err(KeyError::Truncated);
            }
            let class = u16::from_be_bytes([key[2], key[3]]);
            let labels = parse_reversed_labels(&key[HEADER_LEN..])?;
            let name = labels;
            let rtype = u16::from_be_bytes(
                key.get(key.len() - 2..)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(KeyError::Truncated)?,
            );
            Ok(KeyKind::Rrset { name, rtype, class })
        }
        0x02 => {
            let labels = parse_reversed_labels(&key[1..])?;
            Ok(KeyKind::Zone { zone: labels })
        }
        0x05 => Ok(KeyKind::Meta),
        other => Ok(KeyKind::Reserved { namespace: other }),
    }
}

/// Parses reversed labels until the 0x00 terminator; returns the dotted name.
fn parse_reversed_labels(data: &[u8]) -> Result<String, KeyError> {
    let mut labels: Vec<Vec<u8>> = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let len = data[pos] as usize;
        if len == 0 {
            break;
        }
        if pos + 1 + len > data.len() {
            return Err(KeyError::Truncated);
        }
        labels.push(data[pos + 1..pos + 1 + len].to_vec());
        pos += 1 + len;
    }
    // Labels were stored reversed; reverse them back for the dotted name.
    let mut parts: Vec<String> = labels
        .iter()
        .rev()
        .map(|raw| String::from_utf8_lossy(raw).into_owned())
        .collect();
    if parts.is_empty() {
        return Ok(String::new());
    }
    if parts.iter().any(|p| p.is_empty()) {
        return Err(KeyError::BadLabel {
            label: String::new(),
        });
    }
    if parts.join(".").len() > MAX_NAME {
        return Err(KeyError::TooLong {
            name: parts.join(".").len(),
        });
    }
    parts.push(String::new()); // forces the trailing dot handling below
    parts.pop();
    Ok(parts.join("."))
}

/// Key codec failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyError {
    /// Key shorter than its declared structure.
    Truncated,
    /// Name over the DNS limit.
    TooLong {
        /// Length observed.
        name: usize,
    },
    /// A label was empty or over 63 bytes.
    BadLabel {
        /// The offending label.
        label: String,
    },
}

impl core::fmt::Display for KeyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            KeyError::Truncated => f.write_str("key truncated"),
            KeyError::TooLong { name } => write!(f, "name too long: {name}"),
            KeyError::BadLabel { label } => write!(f, "bad label: {label:?}"),
        }
    }
}

impl std::error::Error for KeyError {}

/// Upper bound for one stored value (rdata + metadata).
#[must_use]
pub fn value_cap() -> usize {
    MAX_RDATA + 64
}
