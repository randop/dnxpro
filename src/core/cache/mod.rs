//! Admin read cache (plan section 8.6, file `core/cache`).
//!
//! **Policy**: only admin-managed data is read-cached; upstream answers
//! are never stored (AGENTS.md rules 11-12). In v1 the cache *is* the whole
//! admin dataset: every RRset and the zone table live in RAM in a compact
//! sorted array plus a longest-suffix zone table, so steady-state lookups
//! never touch disk and there is no eviction and no miss path to storage.
//!
//! Validity is generation-driven, not TTL-driven: the index carries the
//! commit generation it was built from, and a commit produces a new
//! generation and a new index (plan section 8.6). Local data does not
//! decay; the served TTL is the admin-configured TTL as stored.
//!
//! The constructor accepts only whole snapshots from `src/storage` (and
//! the merged hosts/address overrides): there is no conversion from a
//! parsed DNS message, so the forwarding path cannot reach this type
//! (AGENTS.md rule 12; `tests` assert the property).

use std::net::{Ipv4Addr, Ipv6Addr};

/// Hard cap on the RAM index (plan section 3.4: 2 MiB).
pub const CACHE_CAP: usize = 2 * 1024 * 1024;

/// An admin-managed RRset in the index.
///
/// Constructed only by [`AdminCache::from_snapshot`] and the local-data
/// merge below; there is no `From`/`Into` from parsed DNS messages
/// (AGENTS.md rule 12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminRrset {
    /// Owner name (canonical lowercase dotted).
    name: String,
    /// RR type.
    pub rtype: u16,
    /// RR class.
    pub class: u16,
    /// TTL seconds as stored.
    pub ttl: u32,
    /// Wire-format rdata (uncompressed).
    pub rdata: Vec<u8>,
}

impl AdminRrset {
    /// Owner name (lowercase dotted).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// One zone table entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneEntry {
    /// Zone name (lowercase dotted, no trailing dot).
    pub zone: String,
    /// D-22: misses answered locally as NXDOMAIN.
    pub authoritative: bool,
}

/// The whole-dataset RAM index.
#[derive(Debug, Clone, Default)]
pub struct AdminCache {
    zones: Vec<ZoneEntry>,
    records: Vec<AdminRrset>,
    generation: u64,
    bytes: usize,
}

/// Failure building the cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheError {
    /// The dataset exceeded the RAM cap.
    OverCap {
        /// Observed size.
        size: usize,
        /// Cap.
        cap: usize,
    },
}

impl core::fmt::Display for CacheError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CacheError::OverCap { size, cap } => {
                write!(f, "admin index {size} bytes over cap {cap}")
            }
        }
    }
}

impl std::error::Error for CacheError {}

impl AdminCache {
    /// Builds the index from a storage snapshot plus local-data additions.
    /// This is the only constructor (AGENTS.md rule 12).
    ///
    /// # Errors
    /// Returns [`CacheError::OverCap`] when the dataset exceeds the cap;
    /// startup then fails with a clear diagnostic rather than silently
    /// dropping records (plan section 8.6).
    pub fn from_snapshot(
        snapshot: &crate::storage::Snapshot,
        locals: Vec<LocalRecord>,
    ) -> Result<Self, CacheError> {
        let mut rows = locals.len();
        let mut bytes = 0usize;
        for z in &snapshot.zones {
            bytes = bytes
                .saturating_add(size_of::<ZoneEntry>())
                .saturating_add(z.canonical_apex_wire.len());
        }
        // The replacement clones these byte slices at their logical lengths;
        // moved local buffers below retain their original spare capacity.
        for (name, _, _, value) in &snapshot.rrsets {
            for data in &value.canonical_rdata {
                rows = rows.saturating_add(1);
                bytes = bytes.saturating_add(name.len()).saturating_add(data.len());
            }
        }
        for local in &locals {
            bytes = bytes
                .saturating_add(local.name.capacity())
                .saturating_add(local.rdata.capacity());
        }
        bytes = bytes.saturating_add(rows.saturating_mul(size_of::<AdminRrset>()));
        if bytes > CACHE_CAP {
            return Err(CacheError::OverCap {
                size: bytes,
                cap: CACHE_CAP,
            });
        }
        let mut zones: Vec<ZoneEntry> = snapshot
            .zones
            .iter()
            .map(|z| {
                let zone = crate::storage::key::wire_to_name(&z.canonical_apex_wire)
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                ZoneEntry {
                    authoritative: z.flags & crate::proto::storage::ZONE_FLAG_AUTHORITATIVE != 0,
                    zone,
                }
            })
            .collect();
        // Longest-suffix first: sort by label count descending.
        zones.sort_by(|a, b| {
            label_count(&b.zone)
                .cmp(&label_count(&a.zone))
                .then_with(|| a.zone.cmp(&b.zone))
        });

        let mut records: Vec<AdminRrset> = Vec::with_capacity(rows);
        for (name, rtype, class, value) in &snapshot.rrsets {
            // A stored RRset carries N canonical rdata elements (plan 9.3);
            // each becomes one index row — one DNS RR per rdata.
            if value.canonical_rdata.is_empty() {
                continue;
            }
            for rdata in &value.canonical_rdata {
                records.push(AdminRrset {
                    name: name.to_ascii_lowercase(),
                    rtype: *rtype,
                    class: *class,
                    ttl: value.ttl_seconds,
                    rdata: rdata.clone(),
                });
            }
        }
        for local in locals {
            records.push(AdminRrset {
                name: local.name,
                rtype: local.rtype,
                class: crate::core::codec::rclass::IN,
                ttl: local.ttl,
                rdata: local.rdata,
            });
        }
        records.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then(a.rtype.cmp(&b.rtype))
                .then(a.class.cmp(&b.class))
        });

        Ok(AdminCache {
            zones,
            records,
            generation: snapshot.generation,
            bytes,
        })
    }

    /// Longest-suffix zone match for a (lowercase dotted) name.
    #[must_use]
    pub fn zone_for(&self, name: &str) -> Option<&ZoneEntry> {
        let lower = name.to_ascii_lowercase();
        self.zones.iter().find(|z| is_suffix_of(&z.zone, &lower))
    }

    /// Exact `(name, rtype, class)` lookup.
    #[must_use]
    pub fn lookup(&self, name: &str, rtype: u16, class: u16) -> Option<&AdminRrset> {
        let lower = name.to_ascii_lowercase();
        self.records
            .binary_search_by(|probe| {
                probe
                    .name
                    .cmp(&lower)
                    .then_with(|| probe.rtype.cmp(&rtype))
                    .then_with(|| probe.class.cmp(&class))
            })
            .ok()
            .map(|index| &self.records[index])
    }

    /// All records whose owner name is exactly `name` (any type).
    #[must_use]
    pub fn lookup_all(&self, name: &str) -> Vec<&AdminRrset> {
        let lower = name.to_ascii_lowercase();
        let range = self
            .records
            .partition_point(|r| r.name.as_str() < lower.as_str());
        let mut out = Vec::new();
        for record in &self.records[range..] {
            if record.name != lower {
                break;
            }
            out.push(record);
        }
        out
    }

    /// Zone count.
    #[must_use]
    pub fn zones(&self) -> usize {
        self.zones.len()
    }

    /// Record count.
    #[must_use]
    pub fn records(&self) -> usize {
        self.records.len()
    }

    /// Approximate bytes held.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Generation the index was built from.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Zone table for listing.
    #[must_use]
    pub fn zone_table(&self) -> &[ZoneEntry] {
        &self.zones
    }

    /// Records for listing (sorted).
    #[must_use]
    pub fn record_set(&self) -> &[AdminRrset] {
        &self.records
    }
}

/// A local-data record (hosts file or address override) merged into the
/// index at load (plan section 8.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalRecord {
    /// Owner name (lowercase dotted).
    pub name: String,
    /// RR type (A/AAAA).
    pub rtype: u16,
    /// TTL seconds.
    pub ttl: u32,
    /// Wire rdata.
    pub rdata: Vec<u8>,
}

/// Builds an A-record local entry.
#[must_use]
pub fn local_a(name: &str, ip: Ipv4Addr) -> LocalRecord {
    LocalRecord {
        name: name.to_ascii_lowercase(),
        rtype: crate::core::codec::rtype::A,
        ttl: 0,
        rdata: ip.octets().to_vec(),
    }
}

/// Builds an AAAA-record local entry.
#[must_use]
pub fn local_aaaa(name: &str, ip: Ipv6Addr) -> LocalRecord {
    LocalRecord {
        name: name.to_ascii_lowercase(),
        rtype: crate::core::codec::rtype::AAAA,
        ttl: 0,
        rdata: ip.octets().to_vec(),
    }
}

fn is_suffix_of(zone: &str, name: &str) -> bool {
    if zone.is_empty() {
        return true;
    }
    if name == zone {
        return true;
    }
    name.ends_with(zone) && name.as_bytes().get(name.len() - zone.len() - 1) == Some(&b'.')
}

fn label_count(name: &str) -> usize {
    name.split('.').filter(|p| !p.is_empty()).count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::storage::{RrsetValue, ZoneMetadata};
    use crate::storage::Snapshot;

    fn sample_snapshot() -> Snapshot {
        let mut snapshot = Snapshot::default();
        snapshot.zones.push(ZoneMetadata {
            schema_version: crate::proto::storage::SCHEMA_VERSION,
            dns_class: 1,
            serial: 0,
            flags: 0,
            canonical_apex_wire: crate::storage::key::name_to_wire("example.lan").expect("wire"),
            ..ZoneMetadata::default()
        });
        snapshot.rrsets.push((
            "www.example.lan".into(),
            1,
            1,
            RrsetValue {
                schema_version: crate::proto::storage::SCHEMA_VERSION,
                ttl_seconds: 300,
                canonical_rdata: vec![vec![192, 168, 1, 9]],
                flags: 0,
                ..RrsetValue::default()
            },
        ));
        snapshot
    }

    #[test]
    fn whole_dataset_is_resident_and_lookupable() {
        let cache =
            AdminCache::from_snapshot(&sample_snapshot(), Vec::new()).expect("builds within cap");
        assert_eq!(cache.zones(), 1, "one zone");
        assert_eq!(cache.records(), 1, "one record");
        let found = cache
            .lookup("www.EXAMPLE.lan", 1, 1)
            .expect("case-insensitive hit");
        assert_eq!(found.rdata, vec![192, 168, 1, 9], "stored rdata");
        assert!(
            cache.lookup("missing.example.lan", 1, 1).is_none(),
            "miss returns None"
        );
    }

    #[test]
    fn longest_suffix_zone_match() {
        let mut snapshot = sample_snapshot();
        snapshot.zones.push(ZoneMetadata {
            schema_version: crate::proto::storage::SCHEMA_VERSION,
            dns_class: 1,
            serial: 0,
            flags: crate::proto::storage::ZONE_FLAG_AUTHORITATIVE,
            canonical_apex_wire: crate::storage::key::name_to_wire("sub.example.lan")
                .expect("wire"),
            ..ZoneMetadata::default()
        });
        let cache = AdminCache::from_snapshot(&snapshot, Vec::new()).expect("builds within cap");
        let zone = cache
            .zone_for("host.sub.example.lan")
            .expect("longest suffix wins");
        assert_eq!(zone.zone, "sub.example.lan", "deeper zone matched");
        assert!(zone.authoritative, "D-22 flag carried");
        let zone = cache
            .zone_for("www.example.lan")
            .expect("base zone matched");
        assert_eq!(zone.zone, "example.lan", "base zone matched");
    }

    #[test]
    fn cap_is_enforced() {
        // 20k records with 100-byte rdata push the index past the 2 MiB
        // cap (~2.6 MiB counted).
        let mut snapshot = sample_snapshot();
        for i in 0..20_000 {
            snapshot.rrsets.push((
                format!("host{i}.example.lan"),
                1,
                1,
                RrsetValue {
                    schema_version: crate::proto::storage::SCHEMA_VERSION,
                    ttl_seconds: 300,
                    canonical_rdata: vec![vec![7u8; 100]],
                    flags: 0,
                    ..RrsetValue::default()
                },
            ));
        }
        let size = snapshot
            .rrsets
            .iter()
            .map(|(name, _, _, value)| name.len() + value.rdata_bytes() + 32)
            .sum::<usize>();
        assert!(
            size > CACHE_CAP,
            "test dataset must exceed the cap, counted {size}"
        );
        let err = AdminCache::from_snapshot(&snapshot, Vec::new()).err();
        assert!(
            matches!(err, Some(CacheError::OverCap { .. })),
            "cap error expected"
        );
    }
}
