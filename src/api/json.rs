//! JSON codec for the HTTP edge, built on `serde-json-core`.
//!
//! JSON exists only here, behind feature `api-json`: the daemon, the storage
//! engine and the control protocol never see it. Parsing and serialization are
//! delegated to [`serde_json_core`] (the `no_std`, allocation-light
//! `serde-json` for constrained devices); this module adds the dnxpro bounds
//! on top (nesting depth, string/array/object limits, duplicate-key and
//! float rejection) and the small dynamic [`Value`] type the handlers build
//! responses with. `serde-json-core` has no dynamic `Value` and no
//! `deserialize_any`, so requests are parsed into typed DTOs with
//! [`from_slice`] and responses are built as `Value`s and serialized.
//!
//! A build without `api-json` compiles this module with parsing disabled and
//! a minimal manual encoder, so the protobuf-only API keeps working; the
//! server rejects JSON media types in that build before reaching this code.

use std::fmt;

/// Maximum nesting depth accepted by the parser.
pub const MAX_DEPTH: usize = 16;
/// Maximum decoded length of a single string, in bytes.
pub const MAX_STRING: usize = 4096;
/// Maximum number of digits in a number.
pub const MAX_NUMBER_DIGITS: usize = 20;
/// Maximum number of members in an object.
pub const MAX_OBJECT_MEMBERS: usize = 64;
/// Maximum number of items in an array.
pub const MAX_ARRAY_ITEMS: usize = 1024;
/// Largest serialized document this codec will produce, in bytes. Callers
/// (the HTTP server) enforce a tighter 256 KiB response cap on top.
#[cfg(feature = "api-json")]
const MAX_ENCODED: usize = 1024 * 1024;

/// A JSON value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A validated decimal integer.
    Number(String),
    /// A string with processed escapes.
    String(String),
    /// An ordered array.
    Array(Vec<Value>),
    /// Ordered object members. Duplicate keys never occur.
    Object(Vec<(String, Value)>),
}

impl Value {
    /// Construct an unsigned number.
    #[must_use]
    pub fn uint(value: u64) -> Self {
        Self::Number(value.to_string())
    }

    /// Construct a signed number.
    #[must_use]
    pub fn int(value: i64) -> Self {
        Self::Number(value.to_string())
    }

    /// Construct a string value.
    #[must_use]
    pub fn string(value: impl Into<String>) -> Self {
        Self::String(value.into())
    }

    /// Construct an array value.
    #[must_use]
    pub fn array(values: Vec<Self>) -> Self {
        Self::Array(values)
    }

    /// Construct an object value.
    #[must_use]
    pub fn object(values: Vec<(String, Self)>) -> Self {
        Self::Object(values)
    }

    /// Read a member of an object.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Object(members) => members
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    /// Borrow a string.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    /// Borrow a boolean.
    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// Read a non-negative integer.
    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(text) => text.parse().ok(),
            _ => None,
        }
    }

    /// Read a signed integer.
    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Number(text) => text.parse().ok(),
            _ => None,
        }
    }

    /// Borrow an array.
    #[must_use]
    pub fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(values) => Some(values),
            _ => None,
        }
    }

    /// Borrow object members.
    #[must_use]
    pub fn as_object(&self) -> Option<&[(String, Self)]> {
        match self {
            Self::Object(values) => Some(values),
            _ => None,
        }
    }

    /// JSON type name for diagnostics.
    #[must_use]
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "boolean",
            Self::Number(_) => "number",
            Self::String(_) => "string",
            Self::Array(_) => "array",
            Self::Object(_) => "object",
        }
    }
}

/// JSON syntax or limit error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonError {
    offset: usize,
    message: String,
}

impl JsonError {
    fn new(offset: usize, message: impl Into<String>) -> Self {
        Self {
            offset,
            message: message.into(),
        }
    }

    /// Byte offset at which the error was detected (0 when the underlying
    /// parser does not report one).
    #[must_use]
    pub fn offset(&self) -> usize {
        self.offset
    }
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.offset > 0 {
            write!(f, "{} at byte {}", self.message, self.offset)
        } else {
            f.write_str(&self.message)
        }
    }
}

impl std::error::Error for JsonError {}

/// Parse a complete JSON document into a typed DTO with `serde-json-core`.
///
/// Bounds enforced here (on top of the caller's body cap): nesting depth and
/// string-token length (pre-scan), plus the `serde-json-core` grammar itself
/// (no floats into integer fields, no leading zeroes, no trailing data).
/// Duplicate keys for known DTO fields are rejected by the derived
/// `Deserialize` impls.
///
/// # Errors
/// Returns [`JsonError`] for syntax errors and for every documented limit,
/// and always in builds without the `api-json` feature.
pub fn from_slice<T>(input: &[u8]) -> Result<T, JsonError>
where
    T: serde::de::DeserializeOwned,
{
    check_bounds(input)?;
    #[cfg(feature = "api-json")]
    {
        // `from_slice` borrows strings without unescaping; the escaped
        // variant copies decoded strings into a scratch buffer sized by the
        // (already bounded) input, which is what owned DTO fields need.
        let mut unescape_buffer = vec![0u8; input.len()];
        let (value, consumed) =
            serde_json_core::from_slice_escaped::<T>(input, &mut unescape_buffer)
                .map_err(|error| JsonError::new(0, error.to_string()))?;
        if input[consumed..]
            .iter()
            .any(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
        {
            return Err(JsonError::new(consumed, "trailing characters"));
        }
        Ok(value)
    }
    #[cfg(not(feature = "api-json"))]
    {
        let _ = input;
        Err(JsonError::new(0, "JSON is not enabled in this build"))
    }
}

/// Serialize a value to compact JSON. Values this module constructed are
/// always serializable; on the (unreachable) failure path `null` is returned
/// rather than panicking.
#[must_use]
pub fn encode(value: &Value) -> String {
    #[cfg(feature = "api-json")]
    {
        encode_core(value).unwrap_or_else(|| "null".to_owned())
    }
    #[cfg(not(feature = "api-json"))]
    {
        let mut out = String::new();
        encode_manual(value, &mut out);
        out
    }
}

/// Encode a JSON string literal, including the surrounding quotes.
pub fn encode_string(text: &str, out: &mut String) {
    #[cfg(feature = "api-json")]
    {
        match encode_core(&Value::String(text.to_owned())) {
            Some(encoded) => out.push_str(&encoded),
            None => encode_string_manual(text, out),
        }
    }
    #[cfg(not(feature = "api-json"))]
    {
        encode_string_manual(text, out)
    }
}

/// Reject documents nested deeper than [`MAX_DEPTH`] before the recursive
/// deserializer sees them. The scan is string-aware so brackets inside string
/// literals do not count.
fn check_bounds(input: &[u8]) -> Result<(), JsonError> {
    // The deserializer checks grammar; count tokens even in ignored fields.
    let mut stack: Vec<(u8, usize, bool)> = Vec::new();
    let mut i = 0;
    while i < input.len() {
        let b = input[i];
        i += 1;
        if b.is_ascii_whitespace() {
            continue;
        }
        if let Some((kind, n, start)) = stack.last_mut() {
            if b == b',' {
                *start = true;
                continue;
            }
            if *start && !matches!(b, b']' | b'}') {
                *start = false;
                *n += 1;
                let cap = if *kind == b'[' {
                    MAX_ARRAY_ITEMS
                } else {
                    MAX_OBJECT_MEMBERS
                };
                if *n > cap {
                    return Err(JsonError::new(i, "too many items"));
                }
            }
        }
        match b {
            b'[' | b'{' => {
                if stack.len() >= MAX_DEPTH {
                    return Err(JsonError::new(i, "nesting too deep"));
                }
                stack.push((b, 0, true));
            }
            b']' | b'}' => {
                stack.pop();
            }
            b'"' => {
                let mut len = 0;
                loop {
                    let c = *input
                        .get(i)
                        .ok_or_else(|| JsonError::new(i, "unterminated string"))?;
                    i += 1;
                    if c == b'"' {
                        break;
                    }
                    len += if c != b'\\' {
                        1
                    } else if input.get(i) == Some(&b'u') {
                        i += 1;
                        let unit = |at: usize| {
                            input
                                .get(at..at + 4)
                                .and_then(|s| std::str::from_utf8(s).ok())
                                .and_then(|s| u16::from_str_radix(s, 16).ok())
                                .ok_or_else(|| JsonError::new(at, "invalid Unicode escape"))
                        };
                        let n = unit(i)?;
                        i += 4;
                        if (0xd800..=0xdbff).contains(&n) {
                            if input.get(i..i + 2) != Some(b"\\u")
                                || !(0xdc00..=0xdfff).contains(&unit(i + 2)?)
                            {
                                return Err(JsonError::new(i, "invalid surrogate pair"));
                            }
                            i += 6;
                            4
                        } else {
                            char::from_u32(n.into())
                                .ok_or_else(|| JsonError::new(i, "invalid surrogate"))?
                                .len_utf8()
                        }
                    } else {
                        i += 1;
                        1
                    };
                    if len > MAX_STRING {
                        return Err(JsonError::new(i, "string too long"));
                    }
                }
            }
            b'-' | b'0'..=b'9' => {
                let start = i - 1;
                while input
                    .get(i)
                    .is_some_and(|c| matches!(c, b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-'))
                {
                    i += 1
                }
                if input[start..i]
                    .iter()
                    .filter(|c| c.is_ascii_digit())
                    .count()
                    > MAX_NUMBER_DIGITS
                {
                    return Err(JsonError::new(i, "too many digits"));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(feature = "api-json")]
fn encode_core(value: &Value) -> Option<String> {
    // serde-json-core serializes into a caller-provided slice; grow the
    // buffer until the document fits, bounded by MAX_ENCODED.
    let mut capacity = 512usize;
    loop {
        let mut buffer = vec![0u8; capacity];
        match serde_json_core::to_slice(value, &mut buffer) {
            Ok(length) => {
                return String::from_utf8(buffer[..length].to_vec()).ok();
            }
            Err(serde_json_core::ser::Error::BufferFull) if capacity < MAX_ENCODED => {
                capacity = (capacity * 8).min(MAX_ENCODED);
            }
            Err(_) => return None,
        }
    }
}

#[cfg(feature = "api-json")]
impl serde::Serialize for Value {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::{SerializeMap, SerializeSeq};
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(value) => serializer.serialize_bool(*value),
            Self::Number(text) => {
                if let Ok(value) = text.parse::<u64>() {
                    serializer.serialize_u64(value)
                } else if let Ok(value) = text.parse::<i64>() {
                    serializer.serialize_i64(value)
                } else {
                    // serde-json-core cannot emit i128; this branch is only
                    // reachable for hand-built out-of-range Number values.
                    serializer.serialize_str(text)
                }
            }
            Self::String(text) => serializer.serialize_str(text),
            Self::Array(values) => {
                let mut seq = serializer.serialize_seq(Some(values.len()))?;
                for value in values {
                    seq.serialize_element(value)?;
                }
                seq.end()
            }
            Self::Object(members) => {
                let mut map = serializer.serialize_map(Some(members.len()))?;
                for (key, value) in members {
                    map.serialize_entry(key, value)?;
                }
                map.end()
            }
        }
    }
}

// Manual encoder used only in builds without the `api-json` feature, and as
// the fallback for `encode_string` if the core serializer ever fails.
#[cfg(not(feature = "api-json"))]
fn encode_manual(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(text) => out.push_str(text),
        Value::String(text) => encode_string_manual(text, out),
        Value::Array(values) => {
            out.push('[');
            for (index, item) in values.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                encode_manual(item, out);
            }
            out.push(']');
        }
        Value::Object(members) => {
            out.push('{');
            for (index, (key, item)) in members.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                encode_string_manual(key, out);
                out.push(':');
                encode_manual(item, out);
            }
            out.push('}');
        }
    }
}

fn encode_string_manual(text: &str, out: &mut String) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            character if u32::from(character) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", u32::from(character));
            }
            character => out.push(character),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Default, serde::Deserialize, PartialEq)]
    struct Doc {
        a: Option<u64>,
        c: Option<String>,
    }

    #[derive(Debug, Default, serde::Deserialize, PartialEq)]
    #[cfg(feature = "api-json")]
    struct Numbers {
        big: Option<u64>,
        neg: Option<i64>,
    }

    #[cfg(feature = "api-json")]
    #[test]
    fn round_trips_documents() {
        let text = br#"{"a":1,"c":"x\n\u00e9"}"#;
        let doc: Doc = from_slice(text).expect("parse");
        assert_eq!(doc.a, Some(1));
        assert_eq!(doc.c.as_deref(), Some("x\n\u{e9}"));
        let value = Value::object(vec![
            ("a".to_owned(), Value::uint(1)),
            ("c".to_owned(), Value::string("x\n\u{e9}\u{1f600}")),
        ]);
        let encoded = encode(&value);
        let reparsed: Doc = from_slice(encoded.as_bytes()).expect("reparse");
        assert_eq!(reparsed.a, Some(1));
        assert_eq!(reparsed.c.as_deref(), Some("x\n\u{e9}\u{1f600}"));
    }

    #[cfg(feature = "api-json")]
    #[test]
    fn numbers_keep_full_u64_precision() {
        let value: Numbers =
            from_slice(br#"{"big":18446744073709551615,"neg":-42}"#).expect("parse");
        assert_eq!(value.big, Some(u64::MAX));
        assert_eq!(value.neg, Some(-42));
        let built = Value::object(vec![
            ("big".to_owned(), Value::uint(u64::MAX)),
            ("neg".to_owned(), Value::int(-42)),
        ]);
        assert_eq!(encode(&built), "{\"big\":18446744073709551615,\"neg\":-42}");
    }

    #[test]
    fn rejects_duplicate_keys() {
        let error = from_slice::<Doc>(br#"{"a":1,"a":2}"#).expect_err("duplicate");
        // serde-json-core maps the derive's duplicate-field error to a
        // generic format error; rejection is what matters here.
        assert!(
            !error.to_string().is_empty(),
            "duplicate keys rejected: {error}"
        );
    }

    #[cfg(feature = "api-json")]
    #[test]
    fn rejects_floats_and_leading_zeroes() {
        #[derive(Debug, Default, serde::Deserialize)]
        struct Num {
            a: Option<u64>,
        }
        assert!(
            from_slice::<Num>(br#"{"a":1.5}"#).is_err(),
            "floats rejected"
        );
        assert!(
            from_slice::<Num>(br#"{"a":01}"#).is_err(),
            "leading zero rejected"
        );
        assert!(
            from_slice::<Num>(br#"{"a":+1}"#).is_err(),
            "leading plus rejected"
        );
        assert!(
            from_slice::<Num>(br#"{"a":1e3}"#).is_err(),
            "exponents rejected"
        );
        let ok: Num = from_slice(br#"{"a":7}"#).expect("plain integer parses");
        assert_eq!(ok.a, Some(7));
    }

    #[cfg(feature = "api-json")]
    #[test]
    fn rejects_excessive_depth() {
        let text = format!(
            "{}0{}",
            "[".repeat(MAX_DEPTH + 1),
            "]".repeat(MAX_DEPTH + 1)
        );
        assert!(
            from_slice::<serde::de::IgnoredAny>(text.as_bytes()).is_err(),
            "depth limit must hold"
        );
        // Brackets inside strings do not count towards depth.
        let text = format!("\"{}\"", "[".repeat(MAX_DEPTH + 5));
        assert!(
            from_slice::<String>(text.as_bytes()).is_ok(),
            "string brackets ignored"
        );
    }

    #[test]
    fn rejects_excessive_strings() {
        let text = format!("\"{}\"", "a".repeat(MAX_STRING + 1));
        assert!(
            from_slice::<String>(text.as_bytes()).is_err(),
            "string limit must hold"
        );
    }

    #[test]
    fn rejects_lone_surrogates_and_bad_utf8() {
        assert!(
            from_slice::<String>(br#""\ud800""#).is_err(),
            "lone surrogate rejected"
        );
        assert!(
            from_slice::<String>(br#""\udc00""#).is_err(),
            "lone low surrogate rejected"
        );
        assert!(
            from_slice::<String>(b"\"\xff\"").is_err(),
            "invalid UTF-8 rejected"
        );
    }

    #[cfg(feature = "api-json")]
    #[test]
    fn rejects_trailing_characters() {
        assert!(
            from_slice::<Doc>(b"{} {}").is_err(),
            "trailing data rejected"
        );
        assert!(
            from_slice::<Doc>(b"{}   ").is_ok(),
            "trailing whitespace allowed"
        );
    }

    #[test]
    fn escapes_control_characters_on_output() {
        let value = Value::string("a\u{0}b\n");
        assert_eq!(encode(&value), "\"a\\u0000b\\n\"");
    }

    #[test]
    fn encode_string_escapes_quotes_and_backslashes() {
        let mut out = String::new();
        encode_string("say \"hi\" \\ done", &mut out);
        assert_eq!(out, "\"say \\\"hi\\\" \\\\ done\"");
        #[cfg(feature = "api-json")]
        assert_eq!(
            from_slice::<String>(out.as_bytes())
                .expect("parse")
                .as_str(),
            "say \"hi\" \\ done"
        );
    }

    #[test]
    fn value_accessors_read_constructed_values() {
        let value = Value::object(vec![
            ("name".to_owned(), Value::string("router.lan")),
            ("ttl".to_owned(), Value::uint(77)),
            ("on".to_owned(), Value::Bool(true)),
        ]);
        assert_eq!(
            value.get("name").and_then(Value::as_str),
            Some("router.lan")
        );
        assert_eq!(value.get("ttl").and_then(Value::as_u64), Some(77));
        assert_eq!(value.get("on").and_then(Value::as_bool), Some(true));
        assert_eq!(value.get("ttl").map(Value::type_name), Some("number"));
        assert_eq!(Value::Null.type_name(), "null");
    }

    #[cfg(not(feature = "api-json"))]
    #[test]
    fn disabled() {
        assert!(from_slice::<Doc>(b"{}").is_err());
    }
    #[test]
    fn boundaries() {
        for extra in 0..=1 {
            for text in [
                format!("[{}]", vec!["0"; 1024 + extra].join(",")),
                format!(
                    "{{{}}}",
                    (0..64 + extra)
                        .map(|i| format!("\"k{i}\":0"))
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                "1".repeat(20 + extra),
                format!("\"{}\"", r"\u0061".repeat(MAX_STRING + extra)),
            ] {
                assert_eq!(check_bounds(text.as_bytes()).is_ok(), extra == 0);
            }
        }
    }
}
