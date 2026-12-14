//! Minimal JSON codec behind feature `api-json` (plan section 4.2: JSON
//! exists only at the HTTP edge, never in storage, config or the control
//! protocol — AGENTS.md rule 25). Both directions are bounded: depth,
//! string and number lengths are checked before allocation.

/// A parsed JSON value.
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    /// `null`.
    Null,
    /// True/false.
    Bool(bool),
    /// Number (f64 view of the text; integers stay exact below 2^53).
    Number(f64),
    /// String.
    String(String),
    /// Array.
    Array(Vec<Json>),
    /// Object (insertion order preserved).
    Object(Vec<(String, Json)>),
}

/// Decode errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonError {
    /// Syntax error at a byte offset.
    Syntax {
        /// 0-based offset where parsing stopped.
        offset: usize,
    },
    /// Depth over the cap.
    TooDeep,
    /// A length was over the cap.
    TooLarge,
}

impl core::fmt::Display for JsonError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            JsonError::Syntax { offset } => write!(f, "syntax error at byte {offset}"),
            JsonError::TooDeep => f.write_str("nesting over the depth cap"),
            JsonError::TooLarge => f.write_str("value over the size cap"),
        }
    }
}

impl std::error::Error for JsonError {}

/// Maximum nesting depth.
pub const MAX_DEPTH: usize = 16;
/// Maximum string length.
pub const MAX_STRING: usize = 16 * 1024;
/// Maximum number of object members.
pub const MAX_MEMBERS: usize = 64;

/// Parses one JSON document from `text`.
///
/// # Errors
/// Returns a decode error on malformed or oversized input.
pub fn parse(text: &str) -> Result<Json, JsonError> {
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    let value = parse_value(bytes, &mut pos, 0)?;
    skip_ws(bytes, &mut pos);
    if pos != bytes.len() {
        return Err(JsonError::Syntax { offset: pos });
    }
    Ok(value)
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\n' | b'\r') {
        *pos += 1;
    }
}

fn parse_value(bytes: &[u8], pos: &mut usize, depth: usize) -> Result<Json, JsonError> {
    if depth > MAX_DEPTH {
        return Err(JsonError::TooDeep);
    }
    skip_ws(bytes, pos);
    let Some(&first) = bytes.get(*pos) else {
        return Err(JsonError::Syntax { offset: *pos });
    };
    match first {
        b'{' => parse_object(bytes, pos, depth),
        b'[' => parse_array(bytes, pos, depth),
        b'"' => parse_string(bytes, pos).map(Json::String),
        b't' => expect(bytes, pos, b"true").map(|_| Json::Bool(true)),
        b'f' => expect(bytes, pos, b"false").map(|_| Json::Bool(false)),
        b'n' => expect(bytes, pos, b"null").map(|_| Json::Null),
        first if first == b'-' || first.is_ascii_digit() => parse_number(bytes, pos),
        _ => Err(JsonError::Syntax { offset: *pos }),
    }
}

fn expect(bytes: &[u8], pos: &mut usize, word: &[u8]) -> Result<(), JsonError> {
    if bytes.len() >= *pos + word.len() && &bytes[*pos..*pos + word.len()] == word {
        *pos += word.len();
        return Ok(());
    }
    Err(JsonError::Syntax { offset: *pos })
}

fn parse_object(bytes: &[u8], pos: &mut usize, depth: usize) -> Result<Json, JsonError> {
    *pos += 1; // '{'
    let mut members = Vec::new();
    skip_ws(bytes, pos);
    if bytes.get(*pos) == Some(&b'}') {
        *pos += 1;
        return Ok(Json::Object(members));
    }
    loop {
        skip_ws(bytes, pos);
        if bytes.get(*pos) != Some(&b'"') {
            return Err(JsonError::Syntax { offset: *pos });
        }
        let key = parse_string(bytes, pos)?;
        skip_ws(bytes, pos);
        if bytes.get(*pos) != Some(&b':') {
            return Err(JsonError::Syntax { offset: *pos });
        }
        *pos += 1;
        let value = parse_value(bytes, pos, depth + 1)?;
        if members.len() >= MAX_MEMBERS {
            return Err(JsonError::TooLarge);
        }
        members.push((key, value));
        skip_ws(bytes, pos);
        match bytes.get(*pos) {
            Some(&b',') => {
                *pos += 1;
            }
            Some(&b'}') => {
                *pos += 1;
                return Ok(Json::Object(members));
            }
            _ => return Err(JsonError::Syntax { offset: *pos }),
        }
    }
}

fn parse_array(bytes: &[u8], pos: &mut usize, depth: usize) -> Result<Json, JsonError> {
    *pos += 1; // '['
    let mut items = Vec::new();
    skip_ws(bytes, pos);
    if bytes.get(*pos) == Some(&b']') {
        *pos += 1;
        return Ok(Json::Array(items));
    }
    loop {
        let value = parse_value(bytes, pos, depth + 1)?;
        if items.len() >= MAX_MEMBERS {
            return Err(JsonError::TooLarge);
        }
        items.push(value);
        skip_ws(bytes, pos);
        match bytes.get(*pos) {
            Some(&b',') => {
                *pos += 1;
            }
            Some(&b']') => {
                *pos += 1;
                return Ok(Json::Array(items));
            }
            _ => return Err(JsonError::Syntax { offset: *pos }),
        }
    }
}

fn parse_string(bytes: &[u8], pos: &mut usize) -> Result<String, JsonError> {
    *pos += 1; // '"'
    let mut out = Vec::new();
    while *pos < bytes.len() {
        let byte = bytes[*pos];
        if byte == b'"' {
            *pos += 1;
            return String::from_utf8(out).map_err(|_| JsonError::Syntax { offset: *pos });
        }
        if out.len() > MAX_STRING {
            return Err(JsonError::TooLarge);
        }
        if byte == b'\\' {
            *pos += 1;
            let Some(&escaped) = bytes.get(*pos) else {
                return Err(JsonError::Syntax { offset: *pos });
            };
            match escaped {
                b'"' => out.push(b'"'),
                b'\\' => out.push(b'\\'),
                b'/' => out.push(b'/'),
                b'n' => out.push(b'\n'),
                b't' => out.push(b'\t'),
                b'r' => out.push(b'\r'),
                b'f' => out.push(0x0c),
                b'u' => {
                    let hex = bytes
                        .get(*pos + 1..*pos + 5)
                        .ok_or(JsonError::Syntax { offset: *pos })?;
                    let text = core::str::from_utf8(hex)
                        .map_err(|_| JsonError::Syntax { offset: *pos })?;
                    let code = u32::from_str_radix(text, 16)
                        .map_err(|_| JsonError::Syntax { offset: *pos })?;
                    *pos += 4;
                    let ch = char::from_u32(code).ok_or(JsonError::Syntax { offset: *pos })?;
                    let mut encoded = [0u8; 4];
                    let encoded = ch.encode_utf8(&mut encoded).as_bytes();
                    out.extend_from_slice(encoded);
                }
                _ => return Err(JsonError::Syntax { offset: *pos }),
            }
            *pos += 1;
            continue;
        }
        // Raw bytes (including multi-byte UTF-8 sequences) pass through
        // and are validated by from_utf8 at the closing quote.
        out.push(byte);
        *pos += 1;
    }
    Err(JsonError::Syntax { offset: *pos })
}

fn parse_number(bytes: &[u8], pos: &mut usize) -> Result<Json, JsonError> {
    let start = *pos;
    if bytes.get(*pos) == Some(&b'-') {
        *pos += 1;
    }
    while *pos < bytes.len()
        && (bytes[*pos].is_ascii_digit() || matches!(bytes[*pos], b'.' | b'e' | b'E' | b'+' | b'-'))
    {
        *pos += 1;
    }
    let text = core::str::from_utf8(&bytes[start..*pos])
        .map_err(|_| JsonError::Syntax { offset: start })?;
    let value: f64 = text
        .parse()
        .map_err(|_| JsonError::Syntax { offset: start })?;
    if !value.is_finite() {
        return Err(JsonError::Syntax { offset: start });
    }
    Ok(Json::Number(value))
}

/// Serializes a value into compact JSON.
#[must_use]
pub fn to_string(value: &Json) -> String {
    let mut out = String::with_capacity(128);
    write_value(&mut out, value);
    out
}

fn write_value(out: &mut String, value: &Json) {
    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(true) => out.push_str("true"),
        Json::Bool(false) => out.push_str("false"),
        Json::Number(number) => {
            if number.fract() == 0.0 && number.abs() < 1e15 {
                out.push_str(&format!("{}", *number as i64));
            } else {
                out.push_str(&number.to_string());
            }
        }
        Json::String(text) => write_string(out, text),
        Json::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_value(out, item);
            }
            out.push(']');
        }
        Json::Object(members) => {
            out.push('{');
            for (idx, (key, member)) in members.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_string(out, key);
                out.push(':');
                write_value(out, member);
            }
            out.push('}');
        }
    }
}

fn write_string(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if (control as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", control as u32));
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

/// Object-member access helper.
#[must_use]
pub fn member<'a>(value: &'a Json, key: &str) -> Option<&'a Json> {
    match value {
        Json::Object(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

/// Unsigned integer view of a number member.
#[must_use]
pub fn member_u64(value: &Json, key: &str) -> Option<u64> {
    match member(value, key) {
        Some(Json::Number(number)) if number.fract() == 0.0 && *number >= 0.0 => {
            Some(*number as u64)
        }
        _ => None,
    }
}

/// String member view.
#[must_use]
pub fn member_str<'a>(value: &'a Json, key: &str) -> Option<&'a str> {
    match member(value, key) {
        Some(Json::String(text)) => Some(text),
        _ => None,
    }
}

/// Boolean member view.
#[must_use]
pub fn member_bool(value: &Json, key: &str) -> Option<bool> {
    match member(value, key) {
        Some(Json::Bool(flag)) => Some(*flag),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_serializes_objects() {
        let value = parse(r#"{"name":"printer.example","ttl":300,"authoritative":true}"#)
            .expect("valid json");
        assert_eq!(member_str(&value, "name"), Some("printer.example"));
        assert_eq!(member_u64(&value, "ttl"), Some(300));
        assert_eq!(member_bool(&value, "authoritative"), Some(true));
        let text = to_string(&value);
        assert!(
            text.contains("\"name\":\"printer.example\""),
            "round trip: {text}"
        );
    }

    #[test]
    fn escapes_control_characters() {
        let value = Json::String("a\"b\nc".into());
        let text = to_string(&value);
        assert_eq!(text, "\"a\\\"b\\nc\"");
        let back = parse(&text).expect("parses escapes");
        assert_eq!(back, value);
    }

    #[test]
    fn rejects_bad_json_with_offset() {
        let err = parse("{\"a\": }").expect_err("missing value");
        assert!(
            matches!(err, JsonError::Syntax { offset, .. } if offset == 6),
            "syntax error carries an offset, got {err:?}"
        );
    }
}
