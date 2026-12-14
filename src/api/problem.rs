//! RFC 9457 `application/problem+json` errors.
//!
//! Every error response is produced here so HTTP status selection, the stable
//! machine-readable code and the problem body shape stay consistent across
//! handlers. The control protocol's [`StatusCode`] is the single source of
//! truth; the API never invents a different error taxonomy.

use crate::proto::control::StatusCode;

/// An HTTP problem response.
#[derive(Clone, Debug)]
pub struct Problem {
    /// HTTP status code.
    pub status: u16,
    /// Stable machine-readable code (the control-protocol name).
    pub code: &'static str,
    /// Short human-readable title.
    pub title: &'static str,
    /// Human-readable detail; never contains secrets.
    pub detail: String,
}

impl Problem {
    /// Build a problem from explicit parts.
    #[must_use]
    pub fn new(
        status: u16,
        code: &'static str,
        title: &'static str,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            status,
            code,
            title,
            detail: detail.into(),
        }
    }

    /// Map a control-protocol status code to HTTP.
    #[must_use]
    pub fn from_control(code: StatusCode, detail: &str) -> Self {
        let (status, code, title) = match code {
            StatusCode::INVALID_ARGUMENT => (400, "INVALID_ARGUMENT", "Invalid Argument"),
            StatusCode::NOT_FOUND => (404, "NOT_FOUND", "Not Found"),
            StatusCode::ALREADY_EXISTS => (409, "ALREADY_EXISTS", "Already Exists"),
            StatusCode::PERMISSION_DENIED => (403, "PERMISSION_DENIED", "Permission Denied"),
            StatusCode::RESOURCE_EXHAUSTED => (429, "RESOURCE_EXHAUSTED", "Resource Exhausted"),
            StatusCode::FAILED_PRECONDITION => (412, "FAILED_PRECONDITION", "Failed Precondition"),
            StatusCode::UNAVAILABLE => (503, "UNAVAILABLE", "Unavailable"),
            StatusCode::UNSUPPORTED_VERSION => (426, "UNSUPPORTED_VERSION", "Unsupported Version"),
            StatusCode::UNIMPLEMENTED => (501, "UNIMPLEMENTED", "Unimplemented"),
            StatusCode::INTERNAL | StatusCode::STATUS_CODE_UNSPECIFIED => {
                (500, "INTERNAL", "Internal Error")
            }
            StatusCode::OK => (200, "OK", "OK"),
        };
        Self::new(status, code, title, detail)
    }

    /// 400 for malformed client input.
    #[must_use]
    pub fn bad_request(detail: impl Into<String>) -> Self {
        Self::new(400, "INVALID_ARGUMENT", "Invalid Argument", detail)
    }

    /// 401 for missing or invalid credentials.
    #[must_use]
    pub fn unauthorized(detail: impl Into<String>) -> Self {
        Self::new(401, "UNAUTHENTICATED", "Unauthenticated", detail)
    }

    /// 403 for a valid token with insufficient scope.
    #[must_use]
    pub fn forbidden(detail: impl Into<String>) -> Self {
        Self::new(403, "PERMISSION_DENIED", "Permission Denied", detail)
    }

    /// 404 for an unknown route or object.
    #[must_use]
    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::new(404, "NOT_FOUND", "Not Found", detail)
    }

    /// 405 for a known path with the wrong method.
    #[must_use]
    pub fn method_not_allowed(detail: impl Into<String>) -> Self {
        Self::new(405, "METHOD_NOT_ALLOWED", "Method Not Allowed", detail)
    }

    /// 406 when no acceptable representation exists.
    #[must_use]
    pub fn not_acceptable(detail: impl Into<String>) -> Self {
        Self::new(406, "NOT_ACCEPTABLE", "Not Acceptable", detail)
    }

    /// 411 when a request body lacks `Content-Length`.
    #[must_use]
    pub fn length_required(detail: impl Into<String>) -> Self {
        Self::new(411, "LENGTH_REQUIRED", "Length Required", detail)
    }

    /// 413 for a body over the endpoint cap.
    #[must_use]
    pub fn payload_too_large(detail: impl Into<String>) -> Self {
        Self::new(413, "PAYLOAD_TOO_LARGE", "Payload Too Large", detail)
    }

    /// 415 for an unsupported request content type.
    #[must_use]
    pub fn unsupported_media_type(detail: impl Into<String>) -> Self {
        Self::new(
            415,
            "UNSUPPORTED_MEDIA_TYPE",
            "Unsupported Media Type",
            detail,
        )
    }

    /// 429 for authentication or token rate limiting.
    #[must_use]
    pub fn too_many_requests(detail: impl Into<String>) -> Self {
        Self::new(429, "RESOURCE_EXHAUSTED", "Too Many Requests", detail)
    }

    /// 501 for deferred features.
    #[must_use]
    pub fn unimplemented(detail: impl Into<String>) -> Self {
        Self::new(501, "UNIMPLEMENTED", "Unimplemented", detail)
    }

    /// 503 when the control socket is unavailable.
    #[must_use]
    pub fn unavailable(detail: impl Into<String>) -> Self {
        Self::new(503, "UNAVAILABLE", "Unavailable", detail)
    }

    /// 500 for an internal invariant failure.
    #[must_use]
    pub fn internal(detail: impl Into<String>) -> Self {
        Self::new(500, "INTERNAL", "Internal Error", detail)
    }

    /// Serialize the problem document.
    #[must_use]
    pub fn body(&self) -> Vec<u8> {
        let mut out = String::with_capacity(128 + self.detail.len());
        out.push_str("{\"type\":\"https://dnxpro.dev/problems/");
        out.push_str(&self.code.to_ascii_lowercase().replace('_', "-"));
        out.push_str("\",\"title\":");
        escape_json(self.title, &mut out);
        out.push_str(",\"status\":");
        out.push_str(&self.status.to_string());
        out.push_str(",\"detail\":");
        escape_json(&self.detail, &mut out);
        out.push_str(",\"code\":");
        escape_json(self.code, &mut out);
        out.push('}');
        out.into_bytes()
    }
}

fn escape_json(text: &str, out: &mut String) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            character if u32::from(character) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", u32::from(character));
            }
            character => out.push(character),
        }
    }
    out.push('"');
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}: {}", self.status, self.code, self.detail)
    }
}

impl std::error::Error for Problem {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_control_codes() {
        assert_eq!(
            Problem::from_control(StatusCode::NOT_FOUND, "x").status,
            404
        );
        assert_eq!(
            Problem::from_control(StatusCode::RESOURCE_EXHAUSTED, "x").status,
            429
        );
        assert_eq!(
            Problem::from_control(StatusCode::FAILED_PRECONDITION, "x").status,
            412
        );
        assert_eq!(
            Problem::from_control(StatusCode::UNIMPLEMENTED, "x").status,
            501
        );
    }

    #[test]
    fn body_is_valid_problem_json() {
        let problem = Problem::not_found("no \"such\" record");
        let body = String::from_utf8(problem.body()).expect("utf8");
        assert!(body.contains("\"status\":404"));
        assert!(body.contains("\"code\":\"NOT_FOUND\""));
        assert!(body.contains("\\\"such\\\""));
        assert!(body.contains("https://dnxpro.dev/problems/not-found"));
    }
}
