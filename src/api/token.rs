//! Bearer-token authentication for the HTTP API.
//!
//! Tokens are never stored in clear text. The token file holds one line per
//! token with an id, scope, rate limit, display name, random salt and
//! SHA-256(salt || id || secret). Verification recomputes the digest and
//! compares it in constant time. The file must be owned by the effective user
//! (root in production) and must not be readable by group or others.
//!
//! Token text has the shape `dnx_<16 hex id>_<64 hex secret>`. Only the id is
//! used as a lookup key, so verification cost does not depend on the number of
//! configured tokens and a wrong token does no useful work beyond one hash.

use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
#[cfg(test)]
use std::os::unix::fs::PermissionsExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Token prefix.
pub const TOKEN_PREFIX: &str = "dnx_";
/// Maximum number of tokens accepted in one file.
pub const MAX_TOKENS: usize = 64;
/// Default requests per second per token.
pub const DEFAULT_RATE: u32 = 60;
/// Maximum accepted per-token rate.
pub const MAX_RATE: u32 = 10_000;

/// Token scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Status, statistics, queries and reads.
    Read,
    /// Mutations, reload and shutdown.
    Admin,
}

impl Scope {
    /// Parse a scope name.
    ///
    /// # Errors
    /// Returns a message for unknown scopes.
    pub fn parse(text: &str) -> Result<Self, String> {
        match text {
            "read" => Ok(Self::Read),
            "admin" => Ok(Self::Admin),
            other => Err(format!("unknown scope {other:?}; use read or admin")),
        }
    }

    /// Stable scope name used in the token file.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Admin => "admin",
        }
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Authentication result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    /// Token id (not secret).
    pub id: String,
    /// Token scope.
    pub scope: Scope,
    /// Display name.
    pub name: String,
}

/// Authentication failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthFailure {
    /// No `Authorization` header was supplied.
    Missing,
    /// The header or token was malformed, unknown or wrong.
    Invalid,
    /// The token exceeded its per-second request budget.
    RateLimited,
}

impl fmt::Display for AuthFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("missing bearer token"),
            Self::Invalid => f.write_str("invalid bearer token"),
            Self::RateLimited => f.write_str("token rate limit exceeded"),
        }
    }
}

/// Token store or management error.
#[derive(Debug)]
pub enum TokenError {
    /// Filesystem failure.
    Io(io::Error),
    Visible(io::Error),
    /// Malformed token file or arguments.
    Invalid(String),
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Visible(e)=>write!(f,"replacement visible; durability unconfirmed: {e}. List tokens; revoke and recreate any token whose secret was not received."),
            Self::Io(error) => write!(f, "token file: {error}"),
            Self::Invalid(message) => write!(f, "token file: {message}"),
        }
    }
}

impl std::error::Error for TokenError {}

impl From<io::Error> for TokenError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

struct Window {
    started: Instant,
    count: u32,
}

struct Entry {
    id: String,
    id_bytes: [u8; 8],
    scope: Scope,
    name: String,
    rate: u32,
    salt: [u8; 16],
    hash: [u8; 32],
    window: Mutex<Window>,
}

/// Loaded token file.
pub struct TokenStore {
    entries: Vec<Entry>,
    index: HashMap<[u8; 8], usize>,
}

impl fmt::Debug for TokenStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenStore")
            .field("tokens", &self.entries.len())
            .finish()
    }
}

impl TokenStore {
    /// Load and validate a token file.
    ///
    /// # Errors
    /// Returns [`TokenError`] for I/O failures, dangerous permissions, an
    /// unexpected owner, malformed lines, duplicate ids or too many tokens.
    pub fn load(path: &Path) -> Result<Self, TokenError> {
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(TokenError::Invalid(
                "token file must be a regular file".into(),
            ));
        }
        if metadata.mode() & 0o077 != 0 {
            return Err(TokenError::Invalid(format!(
                "{} must not be accessible by group or others (mode {:04o})",
                path.display(),
                metadata.mode() & 0o777
            )));
        }
        {
            let uid = current_uid()
                .ok_or_else(|| TokenError::Invalid("cannot determine effective uid".into()))?;
            if metadata.uid() != uid {
                return Err(TokenError::Invalid(format!(
                    "{} is owned by uid {}, expected uid {uid}",
                    path.display(),
                    metadata.uid()
                )));
            }
        }
        let mut text = String::new();
        file.take(65537).read_to_string(&mut text)?;
        if text.len() > 65536 {
            return Err(TokenError::Invalid("token file exceeds 64 KiB".into()));
        }
        Self::parse(&text)
    }

    /// Parse token-file text.
    ///
    /// # Errors
    /// Returns [`TokenError::Invalid`] for malformed or duplicate entries.
    pub fn parse(text: &str) -> Result<Self, TokenError> {
        let mut entries: Vec<Entry> = Vec::new();
        let mut index = HashMap::new();
        for (line_number, raw) in text.lines().enumerate() {
            let line = raw.trim_end_matches('\r');
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                continue;
            }
            let entry = parse_entry(line).map_err(|error| {
                TokenError::Invalid(format!("line {}: {error}", line_number + 1))
            })?;
            if index.contains_key(&entry.id_bytes) {
                return Err(TokenError::Invalid(format!(
                    "line {}: duplicate token id {}",
                    line_number + 1,
                    entry.id
                )));
            }
            if entries.len() >= MAX_TOKENS {
                return Err(TokenError::Invalid(format!(
                    "more than {MAX_TOKENS} tokens"
                )));
            }
            index.insert(entry.id_bytes, entries.len());
            entries.push(entry);
        }
        Ok(Self { entries, index })
    }

    /// Number of configured tokens.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no tokens are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Verify an `Authorization` header and consume one rate-limit unit.
    ///
    /// # Errors
    /// Returns [`AuthFailure`] for missing, malformed, unknown or rate-limited
    /// tokens.
    pub fn authenticate(&self, header: Option<&str>) -> Result<Identity, AuthFailure> {
        self.authenticate_at(header, Instant::now())
    }
    fn authenticate_at(&self, header: Option<&str>, now: Instant) -> Result<Identity, AuthFailure> {
        let header = header.ok_or(AuthFailure::Missing)?;
        let (scheme, token) = header.split_once(' ').ok_or(AuthFailure::Invalid)?;
        if !scheme.eq_ignore_ascii_case("bearer") {
            return Err(AuthFailure::Invalid);
        }
        let (id_bytes, secret) = parse_token(token.trim()).ok_or(AuthFailure::Invalid)?;
        let Some(&position) = self.index.get(&id_bytes) else {
            return Err(AuthFailure::Invalid);
        };
        let entry = self.entries.get(position).ok_or(AuthFailure::Invalid)?;
        let digest = digest(&entry.salt, &id_bytes, &secret);
        if digest.ct_eq(&entry.hash).unwrap_u8() != 1 {
            return Err(AuthFailure::Invalid);
        }
        if !allow(&entry.window, entry.rate, now) {
            return Err(AuthFailure::RateLimited);
        }
        Ok(Identity {
            id: entry.id.clone(),
            scope: entry.scope,
            name: entry.name.clone(),
        })
    }
}

#[expect(clippy::expect_used, reason = "poisoning is fatal")]
fn allow(window: &Mutex<Window>, rate: u32, now: Instant) -> bool {
    if rate == 0 {
        return true;
    }
    let mut window = window.lock().expect("lock poisoned");
    if now.duration_since(window.started) >= Duration::from_secs(1) {
        window.started = now;
        window.count = 0;
    }
    if window.count >= rate {
        return false;
    }
    window.count += 1;
    true
}

fn parse_entry(line: &str) -> Result<Entry, String> {
    let fields: Vec<&str> = line.split('\t').take(7).collect();
    if fields.len() != 6 {
        return Err("expected 6 tab-separated fields".to_owned());
    }
    let id = fields[0].trim();
    let id_bytes = decode_id(id).ok_or_else(|| format!("invalid token id {id:?}"))?;
    let scope = Scope::parse(fields[1].trim())?;
    let rate: u32 = fields[2]
        .trim()
        .parse()
        .map_err(|_| format!("invalid rate {:?}", fields[2]))?;
    if rate > MAX_RATE {
        return Err(format!("rate {rate} exceeds {MAX_RATE}"));
    }
    let name = fields[3].trim();
    validate_name(name)?;
    let salt = decode_hex_16(fields[4].trim()).ok_or_else(|| "invalid salt".to_owned())?;
    let hash = decode_hex_32(fields[5].trim()).ok_or_else(|| "invalid hash".to_owned())?;
    Ok(Entry {
        id: id.to_owned(),
        id_bytes,
        scope,
        name: name.to_owned(),
        rate,
        salt,
        hash,
        window: Mutex::new(Window {
            started: Instant::now(),
            count: 0,
        }),
    })
}

fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err("token name must be 1..=64 characters".to_owned());
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'@'))
    {
        return Err("token name may contain letters, digits, '.', '_', '-' and '@'".to_owned());
    }
    Ok(())
}

/// A persistent token record (hash only, never the secret).
struct Record {
    id: String,
    scope: Scope,
    rate: u32,
    name: String,
    salt: [u8; 16],
    hash: [u8; 32],
}

/// Result of creating a token.
pub struct CreatedToken {
    /// Token to hand to the client once.
    pub token: String,
    /// Token id for later revocation.
    pub id: String,
    /// Token name.
    pub name: String,
    /// Token scope.
    pub scope: Scope,
}

impl fmt::Debug for CreatedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedToken")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}
/// Create a token and atomically append it to the file.
///
/// # Errors
/// Returns [`TokenError`] for I/O, duplicates or invalid names.
pub fn create(
    path: &Path,
    name: &str,
    scope: Scope,
    rate: u32,
) -> Result<CreatedToken, TokenError> {
    validate_name(name).map_err(TokenError::Invalid)?;
    if rate > MAX_RATE {
        return Err(TokenError::Invalid(format!(
            "rate {rate} exceeds {MAX_RATE}"
        )));
    }
    let lock = crate::io::staging::lock_file(path)?;
    lock.lock()?;
    let mut records = load_records(path)?;
    if records.len() >= MAX_TOKENS {
        return Err(TokenError::Invalid(format!(
            "more than {MAX_TOKENS} tokens"
        )));
    }
    let mut id_bytes = [0u8; 8];
    let mut salt = [0u8; 16];
    let mut secret = [0u8; 32];
    for bytes in [&mut id_bytes[..], &mut salt[..], &mut secret[..]] {
        getrandom::fill(bytes)
            .map_err(|error| TokenError::Invalid(format!("randomness unavailable: {error}")))?;
    }
    let id = hex_encode(&id_bytes);
    if records.iter().any(|record| record.id == id) {
        return Err(TokenError::Invalid("generated duplicate id".to_owned()));
    }
    let hash = digest(&salt, &id_bytes, &secret);
    let token = format!("{TOKEN_PREFIX}{id}_{}", hex_encode(&secret));
    records.push(Record {
        id: id.clone(),
        scope,
        rate,
        name: name.to_owned(),
        salt,
        hash,
    });
    records.sort_by(|left, right| left.id.cmp(&right.id));
    write_records(path, &records)?;
    Ok(CreatedToken {
        token,
        id,
        name: name.to_owned(),
        scope,
    })
}

/// List configured tokens.
///
/// # Errors
/// Returns [`TokenError`] for I/O or malformed files.
pub fn list(path: &Path) -> Result<Vec<(String, Scope, u32, String)>, TokenError> {
    Ok(load_records(path)?
        .into_iter()
        .map(|record| (record.id, record.scope, record.rate, record.name))
        .collect())
}

/// Revoke a token by id or name.
///
/// # Errors
/// Returns [`TokenError`] when the token does not exist or the file cannot be
/// rewritten.
pub fn revoke(path: &Path, id_or_name: &str) -> Result<String, TokenError> {
    let lock = crate::io::staging::lock_file(path)?;
    lock.lock()?;
    let mut records = load_records(path)?;
    let before = records.len();
    records.retain(|record| record.id != id_or_name && record.name != id_or_name);
    if records.len() == before {
        return Err(TokenError::Invalid(format!(
            "no token with id or name {id_or_name:?}"
        )));
    }
    write_records(path, &records)?;
    Ok(format!("revoked {} token(s)", before - records.len()))
}

fn load_records(path: &Path) -> Result<Vec<Record>, TokenError> {
    if !path.try_exists()? {
        return Ok(Vec::new());
    }
    let store = TokenStore::load(path)?;
    Ok(store
        .entries
        .into_iter()
        .map(|entry| Record {
            id: entry.id,
            scope: entry.scope,
            rate: entry.rate,
            name: entry.name,
            salt: entry.salt,
            hash: entry.hash,
        })
        .collect())
}

fn write_records(path: &Path, records: &[Record]) -> Result<(), TokenError> {
    crate::io::staging::replace(path, |file| {
        file.write_all(
            b"# dnxpro api tokens v1: id, scope, rate, name, salt, hash (tab-separated)\n",
        )?;
        for record in records {
            writeln!(
                file,
                "{}\t{}\t{}\t{}\t{}\t{}",
                record.id,
                record.scope,
                record.rate,
                record.name,
                hex_encode(&record.salt),
                hex_encode(&record.hash)
            )?;
        }
        Ok(())
    })?;
    File::open(crate::io::staging::parent(path))
        .and_then(|f| f.sync_all())
        .map_err(TokenError::Visible)
}

fn digest(salt: &[u8; 16], id: &[u8; 8], secret: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update(id);
    hasher.update(secret);
    hasher.finalize().into()
}

fn parse_token(token: &str) -> Option<([u8; 8], [u8; 32])> {
    let rest = token.strip_prefix(TOKEN_PREFIX)?;
    let (id, secret) = rest.split_once('_')?;
    Some((decode_id(id)?, decode_hex_32(secret)?))
}

fn decode_id(text: &str) -> Option<[u8; 8]> {
    decode_hex_into(text)
}

fn decode_hex_16(text: &str) -> Option<[u8; 16]> {
    decode_hex_into(text)
}

fn decode_hex_32(text: &str) -> Option<[u8; 32]> {
    decode_hex_into(text)
}

fn decode_hex_into<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    let bytes = text.as_bytes();
    for (index, slot) in out.iter_mut().enumerate() {
        let pair = std::str::from_utf8(bytes.get(index * 2..index * 2 + 2)?).ok()?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn current_uid() -> Option<u32> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let effective = rest.split_whitespace().nth(1)?;
            return effective.parse().ok();
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Offline token management CLI
// ---------------------------------------------------------------------------

/// Default token file.
pub const DEFAULT_TOKEN_FILE: &str = "/etc/dnxapi.tokens";

/// Run `dnxapi token ...`, returning a process exit code.
#[must_use]
pub fn token_command(args: &[String]) -> i32 {
    match token_command_inner(args) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("dnxapi: {error}");
            1
        }
    }
}

fn token_command_inner(args: &[String]) -> Result<(), TokenError> {
    let mut file = PathBuf::from(DEFAULT_TOKEN_FILE);
    let mut name = "token".to_owned();
    let mut scope = Scope::Read;
    let mut rate = DEFAULT_RATE;
    let mut action: Option<&str> = None;
    let mut positional: Vec<String> = Vec::new();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--" => {
                positional.extend_from_slice(&args[index + 1..]);
                break;
            }
            "--tokens" | "--file" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| TokenError::Invalid("--tokens requires a path".to_owned()))?;
                file = PathBuf::from(value);
                index += 2;
            }
            "--name" => {
                name = args
                    .get(index + 1)
                    .cloned()
                    .ok_or_else(|| TokenError::Invalid("--name requires a value".to_owned()))?;
                index += 2;
            }
            "--scope" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| TokenError::Invalid("--scope requires a value".to_owned()))?;
                scope = Scope::parse(value).map_err(TokenError::Invalid)?;
                index += 2;
            }
            "--rate" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| TokenError::Invalid("--rate requires a number".to_owned()))?;
                rate = value
                    .parse()
                    .map_err(|_| TokenError::Invalid("--rate must be an integer".to_owned()))?;
                index += 2;
            }
            token if token.starts_with('-') => {
                return Err(TokenError::Invalid(format!(
                    "unknown token option {token:?}"
                )));
            }
            token => {
                if action.is_none() {
                    action = Some(token);
                } else {
                    positional.push(token.to_owned());
                }
                index += 1;
            }
        }
    }
    match action.unwrap_or("list") {
        "create" => {
            let created = create(&file, &name, scope, rate)?;
            println!("{}", created.token);
            eprintln!(
                "created token {} ({}, scope {}, {}/s) in {}",
                created.id,
                created.name,
                created.scope,
                rate,
                file.display()
            );
        }
        "list" => {
            println!("ID               SCOPE  RATE  NAME");
            for (id, scope, rate, name) in list(&file)? {
                println!("{id:<16} {scope:<6} {rate:<5} {name}");
            }
        }
        "revoke" => {
            let target = positional.first().ok_or_else(|| {
                TokenError::Invalid("token revoke requires an id or name".to_owned())
            })?;
            println!("{}", revoke(&file, target)?);
        }
        other => {
            return Err(TokenError::Invalid(format!(
                "unknown token action {other:?}; use create, list or revoke"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path) {
        fs::write(path, "# test\n").expect("write");
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("mode");
    }

    #[test]
    fn create_authenticate_and_revoke() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("api-tokens");
        write(&path);
        let created = create(&path, "ci", Scope::Admin, 100).expect("create");
        assert!(created.token.starts_with(TOKEN_PREFIX));
        let store = TokenStore::load(&path).expect("load");
        assert_eq!(store.len(), 1);
        let identity = store
            .authenticate(Some(&format!("Bearer {}", created.token)))
            .expect("auth");
        assert_eq!(identity.scope, Scope::Admin);
        assert_eq!(identity.name, "ci");
        assert_eq!(
            store.authenticate(Some("Bearer dnx_0000000000000000_00")),
            Err(AuthFailure::Invalid)
        );
        revoke(&path, &created.id).expect("revoke");
        let store = TokenStore::load(&path).expect("reload");
        assert!(store.is_empty());
    }

    #[test]
    fn rejects_non_regular_files() {
        let dir = tempfile::tempdir().expect("dir");
        assert!(matches!(
            TokenStore::load(dir.path()),
            Err(TokenError::Invalid(_))
        ));
    }

    #[test]
    fn rejects_insecure_permissions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("api-tokens");
        fs::write(&path, "# test\n").expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("mode");
        assert!(TokenStore::load(&path).is_err());
    }

    #[test]
    fn enforces_rate_limit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("api-tokens");
        write(&path);
        let created = create(&path, "limited", Scope::Read, 1).expect("create");
        let store = TokenStore::load(&path).expect("load");
        let header = format!("Bearer {}", created.token);
        let now = Instant::now();
        assert!(store.authenticate_at(Some(&header), now).is_ok());
        assert_eq!(
            store.authenticate_at(Some(&header), now),
            Err(AuthFailure::RateLimited)
        );
        assert!(store
            .authenticate_at(Some(&header), now + Duration::from_secs(2))
            .is_ok());
        assert!(!format!("{created:?}").contains(&created.token));
    }
}
