//! JSON codec for the HTTP edge, built on `serde-json-core`.
//!
//! The daemon, the storage engine and the control protocol never see JSON.
//! Parsing and serialization are delegated to [`serde_json_core`] (the
//! `no_std`, allocation-light `serde-json` for constrained devices); this
//! module adds the dnxpro bounds on top (nesting depth, string/array/object
//! limits, number digits) in a pre-scan. `serde-json-core` has no dynamic
//! `Value` and no `deserialize_any`, so requests are parsed into typed DTOs
//! with [`from_slice`] and responses are built as typed `Serialize` DTOs in
//! `server.rs` and serialized with [`encode`].
//!
//! Serialization is always available in `api` builds: error documents
//! (`problem.rs`) and the health endpoints are JSON even in protobuf-only
//! builds. Only request parsing — and with it `application/json` request
//! and response negotiation in `server.rs` — is gated by the `api-json`
//! feature; a build without it rejects JSON media types before reaching
//! the parser.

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
const MAX_ENCODED: usize = 1024 * 1024;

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
/// Bounds enforced here (on top of the caller's body cap): nesting depth,
/// string length, container sizes and number digits (pre-scan), plus the
/// `serde-json-core` grammar itself (no floats into integer fields, no
/// leading zeroes, no trailing data, valid escapes and surrogates).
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
    let _checked = check_bounds(input)?;
    #[cfg(feature = "api-json")]
    {
        let input = _checked.as_ref();
        // `from_slice` borrows strings without unescaping; the escaped
        // variant copies decoded strings into a scratch buffer sized by the
        // (already bounded) input, which is what owned DTO fields need.
        // Trailing non-whitespace is rejected by the crate's `end()` check.
        let mut unescape_buffer = vec![0u8; input.len()];
        let (value, _) = serde_json_core::from_slice_escaped::<T>(input, &mut unescape_buffer)
            .map_err(|error| JsonError::new(0, error.to_string()))?;
        Ok(value)
    }
    #[cfg(not(feature = "api-json"))]
    {
        Err(JsonError::new(0, "JSON is not enabled in this build"))
    }
}

/// Serialize a typed DTO to compact JSON. DTOs built by the handlers are
/// always serializable; on the (unreachable) failure path `null` is
/// returned rather than panicking.
#[must_use]
pub fn encode<T>(value: &T) -> String
where
    T: serde::Serialize + ?Sized,
{
    encode_core(value).unwrap_or_else(|| "null".to_owned())
}

fn encode_core<T: serde::Serialize + ?Sized>(value: &T) -> Option<String> {
    // serde-json-core serializes into a caller-provided slice; grow the
    // buffer until the document fits, bounded by MAX_ENCODED.
    let mut capacity = 512usize;
    loop {
        let mut buffer = vec![0u8; capacity];
        match serde_json_core::to_slice(value, &mut buffer) {
            Ok(length) => {
                buffer.truncate(length);
                return String::from_utf8(buffer).ok();
            }
            Err(serde_json_core::ser::Error::BufferFull) if capacity < MAX_ENCODED => {
                capacity = (capacity * 8).min(MAX_ENCODED);
            }
            Err(_) => return None,
        }
    }
}

fn unicode_unit(input: &[u8], i: usize) -> Result<u16, JsonError> {
    input
        .get(i..i + 4)
        .filter(|s| s.iter().all(u8::is_ascii_hexdigit))
        .and_then(|s| std::str::from_utf8(s).ok())
        .and_then(|s| u16::from_str_radix(s, 16).ok())
        .ok_or_else(|| JsonError::new(i, "invalid Unicode escape"))
}

// IgnoredAny in serde-json-core skips arbitrary bytes up to a delimiter.
// Check the complete scalar, including fraction and exponent syntax, first.
fn valid_scalar(mut s: &[u8]) -> bool {
    if matches!(s, b"true" | b"false" | b"null") {
        return true;
    }
    fn digits(s: &mut &[u8]) -> bool {
        let n = s.iter().take_while(|b| b.is_ascii_digit()).count();
        *s = &s[n..];
        n > 0
    }
    s = s.strip_prefix(b"-").unwrap_or(s);
    if let Some(rest) = s.strip_prefix(b"0") {
        s = rest;
    } else if !digits(&mut s) {
        return false;
    }
    if let Some(mut rest) = s.strip_prefix(b".") {
        if !digits(&mut rest) {
            return false;
        }
        s = rest;
    }
    if matches!(s.first(), Some(b'e' | b'E')) {
        s = &s[1..];
        if matches!(s.first(), Some(b'+' | b'-')) {
            s = &s[1..];
        }
        if !digits(&mut s) {
            return false;
        }
    }
    s.is_empty()
}

/// Check limits before typed decoding. Allocate a normalized copy only for
/// escaped surrogate pairs, which the codec cannot unescape as one scalar.
fn check_bounds(input: &[u8]) -> Result<std::borrow::Cow<'_, [u8]>, JsonError> {
    let mut normalized = Vec::new();
    let mut copied = 0;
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
                        let unit = unicode_unit(input, i)?;
                        let start = i - 2;
                        i += 4;
                        if (0xd800..=0xdbff).contains(&unit) {
                            if input.get(i..i + 2) != Some(b"\\u") {
                                return Err(JsonError::new(i, "missing low surrogate"));
                            }
                            let low = unicode_unit(input, i + 2)?;
                            let ch = char::decode_utf16([unit, low])
                                .next()
                                .and_then(Result::ok)
                                .ok_or_else(|| JsonError::new(i, "invalid surrogate pair"))?;
                            normalized.extend_from_slice(&input[copied..start]);
                            normalized.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
                            i += 6;
                            copied = i;
                            ch.len_utf8()
                        } else {
                            char::from_u32(u32::from(unit))
                                .ok_or_else(|| JsonError::new(i, "lone low surrogate"))?
                                .len_utf8()
                        }
                    } else if i < input.len() {
                        i += 1;
                        1
                    } else {
                        1
                    };
                    if len > MAX_STRING {
                        return Err(JsonError::new(i, "string too long"));
                    }
                }
            }
            b':' | b',' => {}
            _ => {
                let start = i - 1;
                while input
                    .get(i)
                    .is_some_and(|c| !matches!(c, b',' | b']' | b'}'))
                {
                    i += 1;
                }
                let token = input[start..i].trim_ascii_end();
                if !valid_scalar(token) {
                    return Err(JsonError::new(start, "invalid scalar"));
                }
                if token.iter().filter(|c| c.is_ascii_digit()).count() > MAX_NUMBER_DIGITS {
                    return Err(JsonError::new(i, "too many digits"));
                }
            }
        }
    }
    if copied == 0 {
        return Ok(std::borrow::Cow::Borrowed(input));
    }
    normalized.extend_from_slice(&input[copied..]);
    Ok(std::borrow::Cow::Owned(normalized))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Default, serde::Deserialize, PartialEq)]
    struct Doc {
        a: Option<u64>,
        c: Option<String>,
    }

    #[cfg(feature = "api-json")]
    #[derive(Debug, serde::Serialize, PartialEq)]
    struct DocOut<'a> {
        a: u64,
        c: &'a str,
    }

    #[derive(Debug, Default, serde::Deserialize, PartialEq)]
    #[cfg(feature = "api-json")]
    struct Numbers {
        big: Option<u64>,
        neg: Option<i64>,
    }

    #[cfg(feature = "api-json")]
    #[test]
    fn ignored_scalars_and_surrogate_pairs() {
        for bad in ["01", "-01", "1.", "1e+", "truex", "null null", "+1"] {
            assert!(
                from_slice::<Doc>(format!(r#"{{"extra":[{bad}]}}"#).as_bytes()).is_err(),
                "{bad}"
            );
        }
        let escaped: Doc =
            from_slice(br#"{"extra":[true,null,-1.25e+2],"c":"\ud83d\ude00"}"#).expect("pair");
        let literal: Doc = from_slice(r#"{"c":"😀"}"#.as_bytes()).expect("UTF-8");
        assert_eq!(escaped, literal);
        assert_eq!(literal.c.as_deref(), Some("😀"));
    }

    #[cfg(feature = "api-json")]
    #[test]
    fn round_trips_documents() {
        let text = br#"{"a":1,"c":"x\n\u00e9"}"#;
        let doc: Doc = from_slice(text).expect("parse");
        assert_eq!(doc.a, Some(1));
        assert_eq!(doc.c.as_deref(), Some("x\n\u{e9}"));
        let encoded = encode(&DocOut {
            a: 1,
            c: "x\n\u{e9}\u{1f600}",
        });
        let reparsed: Doc = from_slice(encoded.as_bytes()).expect("reparse");
        assert_eq!(reparsed.a, Some(1));
        assert_eq!(reparsed.c.as_deref(), Some("x\n\u{e9}\u{1f600}"));
    }

    #[test]
    fn encodes_typed_dtos() {
        #[derive(serde::Serialize)]
        struct Out {
            big: u64,
            neg: i64,
        }
        let built = Out {
            big: u64::MAX,
            neg: -42,
        };
        assert_eq!(encode(&built), "{\"big\":18446744073709551615,\"neg\":-42}");
    }

    #[cfg(feature = "api-json")]
    #[test]
    fn numbers_keep_full_u64_precision() {
        let value: Numbers =
            from_slice(br#"{"big":18446744073709551615,"neg":-42}"#).expect("parse");
        assert_eq!(value.big, Some(u64::MAX));
        assert_eq!(value.neg, Some(-42));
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
        assert_eq!(encode(&"a\u{0}b\n"), "\"a\\u0000b\\n\"");
    }

    #[test]
    fn escapes_quotes_and_backslashes_in_strings() {
        let encoded = encode(&"say \"hi\" \\ done");
        assert_eq!(encoded, "\"say \\\"hi\\\" \\\\ done\"");
        #[cfg(feature = "api-json")]
        assert_eq!(
            from_slice::<String>(encoded.as_bytes())
                .expect("parse")
                .as_str(),
            "say \"hi\" \\ done"
        );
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
                assert_eq!(
                    check_bounds(text.as_bytes()).is_ok(),
                    extra == 0,
                    "{text:.40}"
                );
            }
        }
    }
}
