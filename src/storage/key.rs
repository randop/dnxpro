//! Binary key encoding.
//!
//! Keys sort lexicographically so that a name sorts immediately before its
//! descendants. Layout:
//!
//! ```text
//! namespace:u8 | view:u32 BE | class:u16 BE |
//! reversed labels (len:u8, bytes) ... | 0x00 | rtype:u16 BE
//! ```
//!
//! A name prefix (the bytes before `rtype`) is used for zone and suffix
//! scans. Names are canonical lower-case ASCII without a trailing dot.

use std::fmt;

/// Namespace for admin-managed RRsets.
pub const NS_RRSET: u8 = 0x01;
/// Namespace for zone metadata.
pub const NS_ZONE: u8 = 0x02;
/// Retired namespaces (never reused).
pub const RETIRED_NS: &[u8] = &[0x03, 0x04, 0x07];
/// Namespace for database metadata.
pub const NS_META: u8 = 0x05;
/// Namespace for rewrite rules (reserved; unused in v1).
pub const NS_RULES: u8 = 0x06;
/// Namespace for domain sets (reserved; unused in v1).
pub const NS_SETS: u8 = 0x08;

/// Namespaces that the content-policy test permits.
pub const ALLOWED_NS: &[u8] = &[NS_RRSET, NS_ZONE, NS_META, NS_RULES, NS_SETS];

/// A decoded storage key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedKey {
    /// Namespace byte.
    pub namespace: u8,
    /// View identifier.
    pub view: u32,
    /// DNS class.
    pub class: u16,
    /// Canonical lower-case owner name, without trailing dot (root is ".").
    pub name: String,
    /// Record type.
    pub rtype: u16,
}

/// Key encoding failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyError(pub &'static str);

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for KeyError {}

/// Canonicalise and validate a textual owner name.
///
/// # Errors
/// Returns [`KeyError`] for empty/oversized labels, non-ASCII bytes, or names
/// longer than 255 wire bytes.
pub fn canonical_name(input: &str) -> Result<String, KeyError> {
    let trimmed = input.strip_suffix('.').unwrap_or(input);
    if input == "." {
        return Ok(".".to_owned());
    }
    if trimmed.len() > 253 {
        return Err(KeyError("name exceeds 253 presentation bytes"));
    }
    let mut output = String::with_capacity(trimmed.len());
    let mut wire = 1usize;
    for (index, label) in trimmed.split('.').enumerate() {
        if label.is_empty() {
            return Err(KeyError("empty label"));
        }
        if label.len() > 63 {
            return Err(KeyError("label exceeds 63 bytes"));
        }
        if index > 0 {
            output.push('.');
        }
        for byte in label.bytes() {
            if !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'*')) {
                return Err(KeyError("label contains a non-hostname ASCII byte"));
            }
            output.push(char::from(byte.to_ascii_lowercase()));
        }
        wire = wire + 1 + label.len();
    }
    if wire > 255 {
        return Err(KeyError("name exceeds 255 wire bytes"));
    }
    Ok(output)
}

/// Encode a complete key.
///
/// # Errors
/// Returns [`KeyError`] for an invalid namespace or name.
pub fn encode(
    namespace: u8,
    view: u32,
    class: u16,
    name: &str,
    rtype: u16,
) -> Result<Vec<u8>, KeyError> {
    validate_namespace(namespace)?;
    let mut key = encode_prefix(namespace, view, class, name)?;
    key.push(0);
    key.extend_from_slice(&rtype.to_be_bytes());
    Ok(key)
}

/// Encode a subtree prefix: namespace, view, class and the reversed labels
/// **without** the name terminator.
///
/// Omitting the terminator is what makes the prefix match both the apex
/// (`...example` followed by `0x00 | type`) and every descendant
/// (`...example` followed by a non-zero label length). Including it would only
/// match the apex.
///
/// # Errors
/// Returns [`KeyError`] for an invalid namespace or name.
pub fn encode_prefix(
    namespace: u8,
    view: u32,
    class: u16,
    name: &str,
) -> Result<Vec<u8>, KeyError> {
    validate_namespace(namespace)?;
    let canonical = canonical_name(name)?;
    let mut key = Vec::with_capacity(1 + 4 + 2 + canonical.len());
    key.push(namespace);
    key.extend_from_slice(&view.to_be_bytes());
    key.extend_from_slice(&class.to_be_bytes());
    if canonical == "." {
        return Ok(key);
    }
    for label in canonical.rsplit('.') {
        key.push(u8::try_from(label.len()).map_err(|_| KeyError("label too long"))?);
        key.extend_from_slice(label.as_bytes());
    }
    Ok(key)
}

/// Decode a key produced by [`encode`].
///
/// # Errors
/// Returns [`KeyError`] when the key is truncated or malformed.
pub fn decode(key: &[u8]) -> Result<DecodedKey, KeyError> {
    if key.len() < 8 {
        return Err(KeyError("key too short"));
    }
    let namespace = key[0];
    validate_namespace(namespace)?;
    let view = u32::from_be_bytes([key[1], key[2], key[3], key[4]]);
    let class = u16::from_be_bytes([key[5], key[6]]);
    let mut cursor = 7usize;
    let mut labels: Vec<String> = Vec::new();
    loop {
        let len = *key.get(cursor).ok_or(KeyError("truncated name"))?;
        cursor += 1;
        if len == 0 {
            break;
        }
        let end = cursor
            .checked_add(usize::from(len))
            .ok_or(KeyError("name length overflow"))?;
        let label = key.get(cursor..end).ok_or(KeyError("truncated label"))?;
        let label = std::str::from_utf8(label).map_err(|_| KeyError("non-ASCII label"))?;
        if len > 63
            || end > 261
            || !label.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'*')
            })
        {
            return Err(KeyError("noncanonical label"));
        }
        labels.push(label.to_owned());
        cursor = end;
    }
    let type_slice = key
        .get(cursor..cursor + 2)
        .ok_or(KeyError("missing type"))?;
    let rtype = u16::from_be_bytes([type_slice[0], type_slice[1]]);
    if cursor + 2 != key.len() {
        return Err(KeyError("trailing key bytes"));
    }
    labels.reverse();
    let name = if labels.is_empty() {
        ".".to_owned()
    } else {
        labels.join(".")
    };
    Ok(DecodedKey {
        namespace,
        view,
        class,
        name,
        rtype,
    })
}

fn validate_namespace(namespace: u8) -> Result<(), KeyError> {
    if ALLOWED_NS.contains(&namespace) {
        Ok(())
    } else {
        Err(KeyError("namespace is not in the content allowlist"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descendants_sort_after_zone() {
        let apex = encode(NS_RRSET, 0, 1, "example.com", 1).expect("key");
        let child = encode(NS_RRSET, 0, 1, "a.example.com", 1).expect("key");
        let other = encode(NS_RRSET, 0, 1, "notexample.com", 1).expect("key");
        assert!(apex < child);
        assert!(child < other);
    }

    #[test]
    fn prefix_matches_subtree_only() {
        let prefix = encode_prefix(NS_RRSET, 0, 1, "example.com").expect("prefix");
        let child = encode(NS_RRSET, 0, 1, "x.example.com", 1).expect("key");
        let near = encode(NS_RRSET, 0, 1, "example.com.evil", 1).expect("key");
        assert!(child.starts_with(&prefix));
        assert!(!near.starts_with(&prefix));
    }

    #[test]
    fn roundtrip_decode() {
        let key = encode(NS_RRSET, 7, 1, "Www.Example.COM", 28).expect("key");
        let decoded = decode(&key).expect("decode");
        assert_eq!(decoded.namespace, NS_RRSET);
        assert_eq!(decoded.view, 7);
        assert_eq!(decoded.class, 1);
        assert_eq!(decoded.name, "www.example.com");
        assert_eq!(decoded.rtype, 28);
    }

    #[test]
    fn retired_namespaces_rejected() {
        for ns in RETIRED_NS {
            assert!(encode(*ns, 0, 1, "example.com", 1).is_err());
        }
    }

    #[test]
    fn labels_and_total_length_are_bounded() {
        let too_long = "a".repeat(64);
        assert!(canonical_name(&format!("{too_long}.example")).is_err());
        let many = vec!["a"; 130].join(".");
        assert!(canonical_name(&many).is_err());
    }
    #[test]
    fn canonical_storage_boundaries() {
        assert_eq!(canonical_name(".").expect("root"), ".");
        for name in ["", "..", "name..", "a..b"] {
            assert!(canonical_name(name).is_err())
        }
        for b in *b"A.@" {
            let mut k = encode(NS_RRSET, 0, 1, "a", 1).expect("key");
            k[8] = b;
            assert!(decode(&k).is_err());
        }
    }
}
