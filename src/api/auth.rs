//! Bearer-token authentication with constant-time comparison (plan
//! section 12). Problem+json bodies live in `problem.rs`.

/// Reasons authentication can fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthVerdict {
    /// Token accepted with the given scope.
    Granted(Scope),
    /// No token presented and tokens are configured.
    Missing,
    /// The token is not one of the configured ones.
    Invalid,
}

/// Authorization scopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Read-only endpoints.
    Read,
    /// Mutations and shutdown.
    Admin,
}

impl Scope {
    /// Whether the scope covers `need`.
    #[must_use]
    pub fn allows(&self, need: Scope) -> bool {
        matches!(
            (self, need),
            (Scope::Admin, Scope::Admin) | (_, Scope::Read)
        )
    }
}

/// Configured tokens.
#[derive(Debug, Clone, Default)]
pub struct Tokens {
    /// Read-scope tokens.
    pub read: Vec<String>,
    /// Admin-scope tokens.
    pub admin: Vec<String>,
}

impl Tokens {
    /// Whether any token is configured.
    #[must_use]
    pub fn configured(&self) -> bool {
        !self.read.is_empty() || !self.admin.is_empty()
    }

    /// Evaluates the Authorization header.
    #[must_use]
    pub fn check(&self, header_value: Option<&str>) -> AuthVerdict {
        if !self.configured() {
            // No tokens configured: loopback trust model (plan 12.6).
            return AuthVerdict::Granted(Scope::Admin);
        }
        let Some(value) = header_value else {
            return AuthVerdict::Missing;
        };
        let Some(token) = value.strip_prefix("Bearer ") else {
            return AuthVerdict::Missing;
        };
        if self
            .admin
            .iter()
            .any(|candidate| constant_time_eq(candidate.as_bytes(), token.as_bytes()))
        {
            return AuthVerdict::Granted(Scope::Admin);
        }
        if self
            .read
            .iter()
            .any(|candidate| constant_time_eq(candidate.as_bytes(), token.as_bytes()))
        {
            return AuthVerdict::Granted(Scope::Read);
        }
        AuthVerdict::Invalid
    }
}

/// Constant-time equality (double-length comparison that cannot leak
/// which byte mismatched).
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_scopes_and_constant_time_compare() {
        let tokens = Tokens {
            read: vec!["read-token".into()],
            admin: vec!["admin-token".into()],
        };
        assert_eq!(
            tokens.check(Some("Bearer read-token")),
            AuthVerdict::Granted(Scope::Read)
        );
        assert_eq!(
            tokens.check(Some("Bearer admin-token")),
            AuthVerdict::Granted(Scope::Admin)
        );
        assert_eq!(tokens.check(Some("Bearer nope")), AuthVerdict::Invalid);
        assert_eq!(tokens.check(None), AuthVerdict::Missing);
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }

    #[test]
    fn problem_body_shape() {
        let body = String::from_utf8(crate::api::problem::problem(
            404,
            "Not Found",
            "no such zone",
            "/zones/x",
        ))
        .expect("utf8");
        assert!(body.contains("\"status\":404"), "{body}");
        assert!(body.contains("\"title\":\"Not Found\""), "{body}");
        assert!(body.contains("\"instance\":\"/zones/x\""), "{body}");
    }
}
