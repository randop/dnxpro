//! HTTP/1.1 request parsing and response building (plan section 12,
//! `api/http`): the [`httparse`] crate parses requests (plan section 4: pure
//! Rust, audited parser, no HTTP framework) with hard limits on line,
//! header and body sizes; keep-alive; response building stays local.

use httparse::{Header, Request as RawRequest, EMPTY_HEADER};

/// Request-line and header size caps.
pub const MAX_LINE: usize = 4 * 1024;
/// Total header-bytes cap.
pub const MAX_HEADERS: usize = 8 * 1024;
/// Maximum accepted request body.
pub const MAX_BODY: usize = 16 * 1024;
/// Maximum number of headers.
pub const MAX_HEADER_COUNT: usize = 32;

/// A parsed request.
#[derive(Debug, Clone, Default)]
pub struct Request {
    /// Method (GET/PUT/POST/DELETE).
    pub method: String,
    /// Request target (path with optional query).
    pub target: String,
    /// Headers, lowercased names.
    pub headers: Vec<(String, String)>,
    /// Body bytes.
    pub body: Vec<u8>,
}

/// Header lookup (case-insensitive).
impl Request {
    /// First value of a header.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(key, _)| *key == lower)
            .map(|(_, value)| value.as_str())
    }

    /// Path part of the target (query stripped).
    #[must_use]
    pub fn path(&self) -> &str {
        match self.target.split_once('?') {
            Some((path, _)) => path,
            None => self.target.as_str(),
        }
    }

    /// Query part of the target as raw text.
    #[must_use]
    pub fn query(&self) -> &str {
        match self.target.split_once('?') {
            Some((_, query)) => query,
            None => "",
        }
    }
}

/// Parse failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HttpError {
    /// The input ended before a complete request.
    #[error("incomplete request")]
    Incomplete,
    /// Syntax error at an offset.
    #[error("bad syntax at byte {offset}")]
    Bad {
        /// 0-based byte offset.
        offset: usize,
    },
    /// A cap was exceeded.
    #[error("request over a size cap")]
    TooLarge,
}

/// Incremental request parser over the raw byte stream, built on
/// [`httparse`].
#[derive(Debug, Default)]
pub struct RequestParser {
    buf: Vec<u8>,
}

impl RequestParser {
    /// Feeds bytes and returns a complete request when available.
    ///
    /// # Errors
    /// Returns [`HttpError`] on malformed or oversized input; the parser
    /// resets itself so the connection can be closed cleanly.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Option<Request>, HttpError> {
        self.buf.extend_from_slice(chunk);
        if self.buf.len() > MAX_LINE + MAX_HEADERS + MAX_BODY + 4 {
            self.buf.clear();
            return Err(HttpError::TooLarge);
        }
        if find_subsequence(&self.buf, b"\r\n\r\n").is_none()
            && self.buf.len() > MAX_LINE + MAX_HEADERS
        {
            self.buf.clear();
            return Err(HttpError::TooLarge);
        }
        let mut headers = [EMPTY_HEADER; MAX_HEADER_COUNT];
        let mut raw = RawRequest::new(&mut headers);
        let status = raw.parse(&self.buf).map_err(|e| match e {
            httparse::Error::TooManyHeaders => HttpError::TooLarge,
            other => HttpError::Bad {
                offset: other.to_string().len(),
            },
        })?;
        let head_len = match status {
            httparse::Status::Complete(len) => len,
            httparse::Status::Partial => return Ok(None),
        };
        if head_len > MAX_LINE + MAX_HEADERS {
            self.buf.clear();
            return Err(HttpError::TooLarge);
        }
        let method = raw.method.unwrap_or_default().to_owned();
        let target = raw.path.unwrap_or_default().to_owned();
        if !matches!(
            method.as_str(),
            "GET" | "PUT" | "POST" | "DELETE" | "HEAD" | "PATCH"
        ) {
            self.buf.clear();
            return Err(HttpError::Bad { offset: 0 });
        }
        let headers: Vec<(String, String)> = raw
            .headers
            .iter()
            .map(|Header { name, value }| {
                (
                    name.to_ascii_lowercase(),
                    String::from_utf8_lossy(value).into_owned(),
                )
            })
            .collect();
        for (name, value) in &headers {
            if name.len() + value.len() > 2048 {
                self.buf.clear();
                return Err(HttpError::TooLarge);
            }
        }
        let mut length = None;
        for (key, value) in &headers {
            if key == "content-length"
                && length.is_none()
                && !value.is_empty()
                && value.bytes().all(|b| b.is_ascii_digit())
            {
                length = value.parse::<usize>().ok();
                if length.is_some() {
                    continue;
                }
            }
            if key == "transfer-encoding" || key == "content-length" {
                self.buf.clear();
                return Err(HttpError::Bad { offset: 0 });
            }
        }
        let content_length = length.unwrap_or(0);
        if content_length > MAX_BODY {
            self.buf.clear();
            return Err(HttpError::TooLarge);
        }
        let total = head_len + content_length;
        if self.buf.len() < total {
            return Ok(None);
        }
        let body = self.buf[head_len..total].to_vec();
        self.buf.drain(..total);
        Ok(Some(Request {
            method,
            target,
            headers,
            body,
        }))
    }
}

/// Builds one response.
#[must_use]
pub fn response(
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    close: bool,
) -> Vec<u8> {
    let mut head = String::with_capacity(96);
    head.push_str("HTTP/1.1 ");
    head.push_str(&status.to_string());
    head.push(' ');
    head.push_str(reason);
    head.push_str("\r\nContent-Type: ");
    head.push_str(content_type);
    head.push_str("\r\nContent-Length: ");
    head.push_str(&body.len().to_string());
    head.push_str("\r\nServer: dnxapi");
    if close {
        head.push_str("\r\nConnection: close");
    } else {
        head.push_str("\r\nConnection: keep-alive");
    }
    head.push_str("\r\n\r\n");
    let mut out = Vec::with_capacity(head.len() + body.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_parses_in_chunks() {
        let mut parser = RequestParser::default();
        assert!(
            parser
                .feed(b"GET /status?de")
                .expect("no error yet")
                .is_none(),
            "partial head"
        );
        let request = parser
            .feed(b"tail=1 HTTP/1.1\r\nHost: x\r\n\r\n")
            .expect("complete")
            .expect("request");
        assert_eq!(request.method, "GET");
        assert_eq!(request.path(), "/status");
        assert_eq!(request.query(), "detail=1");
        assert_eq!(request.header("host"), Some("x"));
    }

    #[test]
    fn body_by_content_length() {
        let mut parser = RequestParser::default();
        let head = "PUT /zones/example HTTP/1.1\r\nContent-Length: 7\r\n\r\n";
        assert!(parser.feed(head.as_bytes()).expect("head").is_none());
        let request = parser
            .feed(b"{\"a\":1}")
            .expect("complete")
            .expect("request");
        assert_eq!(request.body, b"{\"a\":1}");
    }

    #[test]
    fn oversized_body_rejected() {
        let mut parser = RequestParser::default();
        let head = format!(
            "POST /x HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY + 1
        );
        let err = parser.feed(head.as_bytes()).expect_err("over cap");
        assert!(matches!(err, HttpError::TooLarge), "got {err:?}");
    }

    #[test]
    fn httparse_rejects_garbage() {
        let mut parser = RequestParser::default();
        let err = parser.feed(b"NOT A REQUEST\r\n\r\n");
        assert!(err.is_err(), "garbage must not parse");
    }
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[test]
fn rejects_ambiguous_framing_and_clears_input() {
    let mut parser = RequestParser::default();
    for header in [
        "Content-Length:",
        "Content-Length: +2",
        "Content-Length: 0\r\nContent-Length: 0",
        "Transfer-Encoding: chunked",
    ] {
        let input = format!("POST / HTTP/1.1\r\n{header}\r\n\r\n");
        assert!(
            matches!(parser.feed(input.as_bytes()), Err(HttpError::Bad { .. })),
            "{header}"
        );
        assert!(parser.buf.is_empty(), "bad framing left bytes");
    }
}
