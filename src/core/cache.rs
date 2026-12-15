//! The admin read cache.
//!
//! In v1 the cache *is* the resident admin index: every admin RRset is
//! already in RAM, so there is no miss path and no eviction. This module only
//! summarizes and pages that index for the control plane. There is
//! deliberately no API that admits a parsed DNS message, which is what makes
//! "upstream answers are never cached" a type-level property rather than a
//! convention.

use crate::core::local::LocalIndex;
use crate::storage::model::StoredRrset;

/// Cache summary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    /// Approximate resident bytes.
    pub bytes: u64,
    /// Number of RRsets.
    pub records: u32,
    /// Number of zones.
    pub zones: u32,
    /// Generation the index was built from.
    pub generation: u64,
}

/// Summarize the current index.
#[must_use]
pub fn stats(index: &LocalIndex) -> CacheStats {
    CacheStats {
        bytes: u64::try_from(index.estimated_bytes()).unwrap_or(u64::MAX),
        records: u32::try_from(index.record_count()).unwrap_or(u32::MAX),
        zones: u32::try_from(index.zone_count()).unwrap_or(u32::MAX),
        generation: index.generation(),
    }
}

/// Page through indexed RRsets in key order, optionally filtered by an exact
/// or suffix name.
///
/// `name` filters `owner == name` or `owner` ending in `.name`; `None` returns
/// everything. A page is bounded to 1,000 entries.
#[must_use]
pub fn dump<'a>(index: &'a LocalIndex, name: Option<&str>, limit: usize) -> Vec<&'a StoredRrset> {
    let limit = limit.clamp(1, 1_000);
    let name = name
        .map(|s| s.trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    index
        .records()
        .filter(|record| match name.as_deref() {
            None => true,
            Some(filter) => {
                record.name == filter
                    || record
                        .name
                        .strip_suffix(filter)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
        })
        .take(limit)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::config::Config;
    use crate::storage::model::Dataset;

    fn index() -> LocalIndex {
        let config = Config::from_toml_str(
            r#"
[server]
listen = ["127.0.0.1:0"]
[storage]
path = "/tmp/dnxpro-cache-test"
"#,
        )
        .expect("config");
        let mut dataset = Dataset::default();
        for name in ["a.example.lan", "b.example.lan", "other.test"] {
            dataset
                .put(StoredRrset {
                    name: name.to_owned(),
                    rtype: 1,
                    class: 1,
                    ttl: 60,
                    rdatas: vec![vec![192, 0, 2, 1]],
                    flags: 0,
                })
                .expect("put");
        }
        LocalIndex::build(&dataset, &config).expect("index")
    }

    #[test]
    fn suffix_filter_is_bounded_by_label_boundary() {
        let index = index();
        assert_eq!(dump(&index, Some("..."), 2), dump(&index, None, 2));
        assert_eq!(dump(&index, Some("example.lan"), 100).len(), 2);
        assert_eq!(dump(&index, Some("ample.lan"), 100).len(), 0);
        assert_eq!(
            stats(&index),
            CacheStats {
                bytes: stats(&index).bytes,
                records: 3,
                zones: 0,
                generation: 0,
            }
        );
    }
}
