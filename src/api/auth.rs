//! Bearer-token authentication with constant-time comparison (plan
//! section 12). Problem+json bodies live in `problem.rs`.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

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

#[derive(Clone)]
struct Entry {
    salt: [u8; 16],
    digest: [u8; 32],
    scope: Scope,
}
/// Scoped salted digests. No bearer values survive startup.
#[derive(Clone, Default)]
pub struct Tokens(Vec<Entry>);
impl std::fmt::Debug for Tokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Tokens").field(&self.0.len()).finish()
    }
}
fn hash(salt: &[u8; 16], token: &str) -> [u8; 32] {
    Sha256::new()
        .chain_update(salt)
        .chain_update(token.as_bytes())
        .finalize()
        .into()
}
impl Tokens {
    /// Adds one bearer token under `scope`, storing only its salted digest.
    ///
    /// # Errors
    /// Returns an error for an empty token or when the 256-entry cap is hit.
    pub fn add(&mut self, scope: Scope, value: &str) -> Result<(), super::ApiError> {
        if value.is_empty() || self.0.len() >= 256 {
            return Err(super::ApiError(
                "empty token or token limit exceeded".into(),
            ));
        }
        let mut salt = [0; 16];
        crate::io::sys::getrandom(&mut salt)
            .map_err(|_| super::ApiError("token salt generation failed".into()))?;
        self.0.push(Entry {
            salt,
            digest: hash(&salt, value),
            scope,
        });
        Ok(())
    }
    /// Load one `scope:salt_hex:sha256_hex` entry (token-file format).
    ///
    /// # Errors
    /// Returns an error for a malformed entry or when the cap is hit.
    pub fn load_entry(&mut self, line: &str) -> Result<(), super::ApiError> {
        fn hex<const N: usize>(s: &str) -> Option<[u8; N]> {
            if s.len() != N * 2 {
                return None;
            }
            let mut out = [0; N];
            for (byte, pair) in out.iter_mut().zip(s.as_bytes().chunks_exact(2)) {
                *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
            }
            Some(out)
        }
        let bad = || super::ApiError("invalid token file entry".into());
        let mut fields = line.split(':');
        let scope = match fields.next() {
            Some("admin") => Scope::Admin,
            Some("read") => Scope::Read,
            _ => return Err(bad()),
        };
        let salt = fields.next().and_then(hex).ok_or_else(bad)?;
        let digest = fields.next().and_then(hex).ok_or_else(bad)?;
        if fields.next().is_some() || self.0.len() >= 256 {
            return Err(bad());
        }
        self.0.push(Entry {
            salt,
            digest,
            scope,
        });
        Ok(())
    }
    /// Whether access requires a token.
    pub fn configured(&self) -> bool {
        !self.0.is_empty()
    }
    /// Compare all candidates before selecting the highest granted scope.
    pub fn check(&self, header: Option<&str>) -> AuthVerdict {
        if !self.configured() {
            return AuthVerdict::Granted(Scope::Admin);
        }
        let Some(token) = header.and_then(|h| h.strip_prefix("Bearer ")) else {
            return AuthVerdict::Missing;
        };
        let mut mask = 0u8;
        for entry in &self.0 {
            let equal = entry.digest.ct_eq(&hash(&entry.salt, token));
            mask |= equal.unwrap_u8() << u8::from(entry.scope == Scope::Admin);
        }
        match mask {
            0 => AuthVerdict::Invalid,
            1 => AuthVerdict::Granted(Scope::Read),
            _ => AuthVerdict::Granted(Scope::Admin),
        }
    }
}
/// Compare equal-length byte slices in constant time.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_scopes_and_constant_time_compare() {
        let mut tokens = Tokens::default();
        tokens.add(Scope::Read, "read-token").expect("read scope");
        tokens
            .add(Scope::Admin, "admin-token")
            .expect("admin scope");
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
