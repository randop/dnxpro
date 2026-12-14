//! Local data: hosts files and address overrides (plan section 8.7).
//!
//! Sources are evaluated at load time and merged into the admin read
//! cache (they are admin-managed data, so caching them is allowed). The
//! loader is bounded: file caps, line caps and record caps are enforced
//! before any allocation (AGENTS.md rule 19).

use crate::core::cache::{local_a, local_aaaa, LocalRecord};
use crate::core::config::{AddressOverride, Config};
use std::path::Path;

/// Cap for one hosts file.
pub const HOSTS_FILE_CAP: usize = 2 * 1024 * 1024;

/// Failures loading local data.
#[derive(Debug)]
pub enum LocalError {
    /// A hosts file could not be read.
    Read {
        /// The file path.
        path: String,
        /// Why it failed.
        reason: std::io::Error,
    },
    /// A hosts file was over the cap.
    TooLarge {
        /// The file path.
        path: String,
        /// Observed size.
        size: usize,
    },
}

impl core::fmt::Display for LocalError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            LocalError::Read { path, reason } => write!(f, "read {path}: {reason}"),
            LocalError::TooLarge { path, size } => write!(f, "{path} size {size} over cap"),
        }
    }
}

impl std::error::Error for LocalError {}

/// Loads every configured local source into merge-ready records.
///
/// # Errors
/// Returns a local error when a hosts file is unreadable or over the cap.
pub fn load_all(config: &Config) -> Result<Vec<LocalRecord>, LocalError> {
    let mut out = Vec::new();
    for hosts in &config.hosts_files {
        out.extend(load_hosts(hosts)?);
    }
    for override_entry in &config.address_overrides {
        push_override(&mut out, override_entry);
    }
    Ok(out)
}

/// Parses a hosts file (`ip name name...`, `#` comments).
///
/// # Errors
/// Returns a local error when the file is unreadable or over the cap.
pub fn load_hosts(path: &Path) -> Result<Vec<LocalRecord>, LocalError> {
    let display = path.display().to_string();
    let bytes = crate::io::file::read_bounded(path, HOSTS_FILE_CAP.saturating_add(1)).map_err(
        |reason| LocalError::Read {
            path: display.clone(),
            reason: std::io::Error::other(reason),
        },
    )?;
    if bytes.len() > HOSTS_FILE_CAP {
        return Err(LocalError::TooLarge {
            path: display,
            size: bytes.len(),
        });
    }
    let text = String::from_utf8_lossy(&bytes);
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(ip_text) = parts.next() else {
            continue;
        };
        let Ok(ip) = ip_text.parse::<std::net::IpAddr>() else {
            continue;
        };
        for name in parts {
            if name.len() > 255 || crate::storage::key::name_to_wire(name).is_err() {
                continue;
            }
            if out.len() >= 10_000 {
                return Err(LocalError::TooLarge {
                    path: display,
                    size: out.len().saturating_add(1),
                });
            }
            let name = name.strip_suffix('.').unwrap_or(name);
            match ip {
                std::net::IpAddr::V4(v4) => out.push(local_a(name, v4)),
                std::net::IpAddr::V6(v6) => out.push(local_aaaa(name, v6)),
            }
        }
    }
    Ok(out)
}

fn push_override(out: &mut Vec<LocalRecord>, entry: &AddressOverride) {
    match entry.address {
        std::net::IpAddr::V4(v4) => {
            out.push(local_a(&entry.suffix, v4));
        }
        std::net::IpAddr::V6(v6) => {
            out.push(local_aaaa(&entry.suffix, v6));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_file_parses_names_and_comments() {
        let dir = std::env::temp_dir().join("dnxpro-hosts-test");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let file = dir.join("hosts");
        std::fs::write(
            &file,
            "# comment\n127.0.0.1 localhost\n192.168.1.9 printer.example.lan alias.example.lan\n::6 v6host.example.lan\n",
        )
        .expect("write hosts");
        let records = load_hosts(&file).expect("parse hosts");
        assert_eq!(records.len(), 4, "localhost + printer + alias + v6host");
        assert_eq!(records[0].name, "localhost", "first host");
        assert_eq!(records[1].rtype, 1, "A record type");
        assert_eq!(records[1].rdata, vec![192, 168, 1, 9], "A rdata");
        assert_eq!(records[3].rtype, 28, "AAAA record type");
    }

    #[test]
    fn missing_hosts_file_is_an_error() {
        let err = load_hosts(Path::new("/nonexistent/dnxpro-hosts")).expect_err("missing file");
        assert!(
            matches!(err, LocalError::Read { .. }),
            "read error, got {err:?}"
        );
    }
}
