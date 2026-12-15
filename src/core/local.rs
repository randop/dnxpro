//! Local data: admin RRsets, the zone catalog, hosts files and address overrides
//! address overrides.
//!
//! The whole admin dataset is resident (about 100 zones x 10 records in the
//! design envelope). A rebuild creates a new immutable index; queries see
//! either the old or the new generation, never a partially updated table.
//! Upstream answers cannot enter this type: every constructor takes the
//! durable dataset or startup configuration, never a parsed DNS message.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Bound;

use crate::core::codec::{self, Name, Rdata, Record};
use crate::core::config::{AddressConfig, Config};
use crate::storage::key::{self, NS_RRSET};
use crate::storage::model::Dataset;

/// One locally answered query.
#[derive(Clone, Debug)]
pub struct LocalAnswer {
    pub soa: Option<Record>,
    /// Answer records.
    pub records: Vec<Record>,
    /// Response code (0 = NOERROR, 3 = NXDOMAIN).
    pub rcode: u8,
    /// Authoritative-answer bit for the response.
    pub authoritative: bool,
    /// Human-readable answer source for diagnostics.
    pub source: &'static str,
    /// Longest matching zone, when one was involved.
    pub zone: Option<String>,
}

/// Result of a local-data lookup.
#[derive(Clone, Debug)]
pub enum LocalLookup {
    /// The local data answers the query (possibly negatively).
    Answer(LocalAnswer),
    /// The query must be forwarded.
    Forward,
}

#[derive(Clone, Debug)]
struct ZoneRule {
    apex: Name,
    apex_text: String,
    authoritative: bool,
}

#[derive(Clone, Debug)]
struct Override {
    name: Name,
    addresses: Vec<IpAddr>,
    ttl: u32,
}

/// Immutable local-data index.
#[derive(Debug)]
pub struct LocalIndex {
    generation: u64,
    /// Encoded storage keys (namespace 0x01) to stored RRsets.
    records: BTreeMap<Vec<u8>, crate::storage::model::StoredRrset>,
    zones: Vec<ZoneRule>,
    hosts: BTreeMap<Vec<u8>, Vec<IpAddr>>,
    reverse: BTreeMap<IpAddr, Vec<String>>,
    overrides: Vec<Override>,
    local_ttl: u32,
    estimated_bytes: usize,
    record_count: usize,
    zone_count: usize,
}

impl LocalIndex {
    /// Build an index from the durable dataset and startup configuration.
    ///
    /// # Errors
    /// Returns a message when the configured RAM cap would be exceeded or a
    /// hosts/address entry is invalid.
    pub fn build(dataset: &Dataset, config: &Config) -> Result<Self, String> {
        Self::build_candidate(&crate::storage::store::Candidate::snapshot(dataset), config)
    }
    pub(super) fn build_candidate(
        dataset: &crate::storage::store::Candidate<'_>,
        config: &Config,
    ) -> Result<Self, String> {
        let mut estimated_bytes = dataset
            .records()
            .filter(|(_, r)| r.class == codec::CLASS_IN)
            .map(|(key, r)| key.len() + r.estimated_bytes())
            .chain(
                dataset
                    .zones()
                    .map(|(key, z)| key.len() + z.apex.len() + 64),
            )
            .fold(0usize, usize::saturating_add);
        if estimated_bytes as u64 > config.admin_index.ram_bytes {
            return Err(format!(
                "local index needs {estimated_bytes} bytes, cap is {}",
                config.admin_index.ram_bytes
            ));
        }
        let mut records = BTreeMap::new();
        for (key, record) in dataset.records() {
            if record.class != codec::CLASS_IN {
                continue;
            }
            for bytes in &record.rdatas {
                codec::validate_rdata(record.rtype, bytes).map_err(|e| e.to_string())?;
            }
            records.insert(key.clone(), record.clone());
        }

        let mut zones = Vec::new();
        for (_, zone) in dataset.zones() {
            if zone.class != codec::CLASS_IN {
                continue;
            }
            let apex = Name::from_ascii(&zone.apex).map_err(|err| err.to_string())?;
            zones.push(ZoneRule {
                apex,
                apex_text: zone.apex.clone(),
                authoritative: zone.authoritative,
            });
        }
        zones.sort_by(|left, right| {
            right
                .apex
                .label_count()
                .cmp(&left.apex.label_count())
                .then_with(|| left.apex.cmp(&right.apex))
        });

        let mut hosts: BTreeMap<Vec<u8>, Vec<IpAddr>> = BTreeMap::new();
        let mut reverse: BTreeMap<IpAddr, Vec<String>> = BTreeMap::new();
        let mut overrides = Vec::with_capacity(config.local.addresses.len());
        for AddressConfig { name, addr } in &config.local.addresses {
            let trimmed = name.trim().trim_start_matches('.');
            let name = Name::from_ascii(trimmed).map_err(|err| err.to_string())?;
            let mut addresses = Vec::with_capacity(addr.len());
            for text in addr {
                addresses.push(
                    text.parse::<IpAddr>()
                        .map_err(|_| format!("invalid override address {text:?}"))?,
                );
            }
            if !addresses.is_empty() {
                overrides.push(Override {
                    name,
                    addresses,
                    ttl: config.local.local_ttl,
                });
            }
        }
        overrides.sort_by(|left, right| {
            right
                .name
                .label_count()
                .cmp(&left.name.label_count())
                .then_with(|| left.name.cmp(&right.name))
        });

        estimated_bytes += overrides
            .iter()
            .map(|entry| entry.name.to_ascii().len() + 32 + entry.addresses.len() * 24)
            .sum::<usize>();
        for path in &config.local.hosts_files {
            let text = crate::io::read_text(path.as_ref(), 1024 * 1024)
                .map_err(|err| format!("reading hosts file {path}: {err}"))?;
            parse_hosts(
                &text,
                &mut hosts,
                &mut reverse,
                &mut estimated_bytes,
                config.admin_index.ram_bytes,
            )?;
        }

        if estimated_bytes as u64 > config.admin_index.ram_bytes {
            return Err(format!(
                "local index needs {estimated_bytes} bytes, cap is {}; raise admin_index.ram_bytes or reduce data",
                config.admin_index.ram_bytes
            ));
        }
        let record_count = records.len();
        let zone_count = zones.len();
        Ok(Self {
            generation: dataset.generation,
            records,
            zones,
            hosts,
            reverse,
            overrides,
            local_ttl: config.local.local_ttl,
            estimated_bytes,
            record_count,
            zone_count,
        })
    }

    /// Commit generation this index was built from.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Approximate resident bytes.
    #[must_use]
    pub fn estimated_bytes(&self) -> usize {
        self.estimated_bytes
    }

    /// Number of indexed RRsets.
    #[must_use]
    pub fn record_count(&self) -> usize {
        self.record_count
    }

    /// Number of zones.
    #[must_use]
    pub fn zone_count(&self) -> usize {
        self.zone_count
    }

    /// All indexed RRsets for diagnostics.
    pub fn records(&self) -> impl Iterator<Item = &crate::storage::model::StoredRrset> {
        self.records.values()
    }

    /// Look up a name and type.
    #[must_use]
    pub fn lookup(&self, name: &Name, qtype: u16) -> LocalLookup {
        let text = owner_key(name);
        // 1. Hosts entries.
        if qtype == codec::rtype::A || qtype == codec::rtype::AAAA || qtype == codec::rtype::ANY {
            if let Some(addresses) = self.hosts.get(&text) {
                let records = addresses
                    .iter()
                    .filter(|addr| {
                        qtype == codec::rtype::ANY
                            || (qtype == codec::rtype::A && addr.is_ipv4())
                            || (qtype == codec::rtype::AAAA && addr.is_ipv6())
                    })
                    .filter_map(|addr| address_record(name, *addr, self.local_ttl))
                    .collect::<Vec<_>>();
                if !records.is_empty() {
                    return LocalLookup::Answer(LocalAnswer {
                        soa: None,
                        records,
                        rcode: 0,
                        authoritative: true,
                        source: "hosts",
                        zone: None,
                    });
                }
            }
        }

        // 2. Reverse synthesis for hosts entries.
        if qtype == codec::rtype::PTR || qtype == codec::rtype::ANY {
            if let Some(address) = reverse_address(name) {
                if let Some(names) = self.reverse.get(&address) {
                    let records = names
                        .iter()
                        .filter_map(|target| {
                            Name::from_ascii(target).ok().map(|target| Record {
                                name: name.clone(),
                                rtype: codec::rtype::PTR,
                                class: codec::CLASS_IN,
                                ttl: self.local_ttl,
                                rdata: Rdata::Name(target),
                            })
                        })
                        .collect::<Vec<_>>();
                    if !records.is_empty() {
                        return LocalLookup::Answer(LocalAnswer {
                            soa: None,
                            records,
                            rcode: 0,
                            authoritative: true,
                            source: "hosts-ptr",
                            zone: None,
                        });
                    }
                }
            }
        }

        // 3. Admin RRsets, including a bounded local CNAME chain.
        let zone_rule = self.matching_zone(name);
        let admin = self.admin_answer(name, qtype);
        if !admin.is_empty() {
            let zone = zone_rule.map(|rule| rule.apex_text.clone());
            return LocalLookup::Answer(LocalAnswer {
                soa: None,
                records: admin,
                rcode: 0,
                authoritative: true,
                source: "admin",
                zone,
            });
        }

        // 4. Address overrides for a name or suffix.
        let address_override = self
            .overrides
            .iter()
            .find(|entry| name.is_subdomain_of(&entry.name));
        if qtype == codec::rtype::A || qtype == codec::rtype::AAAA || qtype == codec::rtype::ANY {
            if let Some(entry) = address_override {
                let records = entry
                    .addresses
                    .iter()
                    .filter(|addr| {
                        qtype == codec::rtype::ANY
                            || (qtype == codec::rtype::A && addr.is_ipv4())
                            || (qtype == codec::rtype::AAAA && addr.is_ipv6())
                    })
                    .filter_map(|addr| address_record(name, *addr, entry.ttl))
                    .collect::<Vec<_>>();
                if !records.is_empty() || zone_rule.is_none() {
                    return LocalLookup::Answer(LocalAnswer {
                        soa: None,
                        records,
                        rcode: 0,
                        authoritative: true,
                        source: "address",
                        zone: None,
                    });
                }
            }
        }

        // 5. Zone policy for a miss.
        if let Some(zone) = zone_rule {
            if !zone.authoritative {
                return LocalLookup::Forward;
            }
            let prefix = owner_prefix(name);
            let exists = address_override.is_some()
                || zone.apex.label_count() == name.label_count()
                || self
                    .records
                    .range::<Vec<u8>, _>((Bound::Included(&prefix), Bound::Unbounded))
                    .next()
                    .is_some_and(|(k, _)| k.starts_with(&prefix))
                || self
                    .hosts
                    .range::<Vec<u8>, _>((Bound::Included(&text), Bound::Unbounded))
                    .next()
                    .is_some_and(|(k, _)| k.starts_with(&text));
            let mut soa = self
                .admin_answer(&zone.apex, codec::rtype::SOA)
                .into_iter()
                .find(|r| r.rtype == codec::rtype::SOA && r.name == zone.apex);
            if let Some(Record {
                ttl,
                rdata: Rdata::Soa { minimum, .. },
                ..
            }) = &mut soa
            {
                *ttl = (*ttl).min(*minimum);
            }
            return LocalLookup::Answer(LocalAnswer {
                records: vec![],
                soa,
                rcode: if exists { 0 } else { 3 },
                authoritative: true,
                source: "zone",
                zone: Some(zone.apex_text.clone()),
            });
        }
        LocalLookup::Forward
    }

    fn admin_answer(&self, name: &Name, qtype: u16) -> Vec<Record> {
        let mut records = Vec::new();
        // Borrowed until a CNAME actually redirects the chain.
        let mut current = Cow::Borrowed(name);
        let mut seen = BTreeSet::new();
        for _ in 0..8 {
            let mut prefix = owner_prefix(&current);
            prefix.push(0);
            if seen.contains(&prefix) {
                break;
            }
            seen.insert(prefix.clone());
            let at_node = self
                .records
                .range::<Vec<u8>, _>((Bound::Included(&prefix), Bound::Unbounded))
                .take_while(|(k, _)| k.starts_with(&prefix))
                .map(|(_, rr)| rr)
                .collect::<Vec<_>>();
            if at_node.is_empty() {
                break;
            }
            let mut added = false;
            if qtype == codec::rtype::ANY {
                for record in &at_node {
                    for rdata in &record.rdatas {
                        if let Some(rr) = stored_record(&current, record, rdata) {
                            records.push(rr);
                            added = true;
                        }
                    }
                }
                if added {
                    break;
                }
            } else {
                for record in &at_node {
                    if record.rtype == qtype {
                        for rdata in &record.rdatas {
                            if let Some(rr) = stored_record(&current, record, rdata) {
                                records.push(rr);
                                added = true;
                            }
                        }
                    }
                }
                if added {
                    break;
                }
            }
            // Follow a local CNAME (never across forwarders).
            let Some(cname) = at_node
                .iter()
                .find(|record| record.rtype == codec::rtype::CNAME)
            else {
                break;
            };
            let Some(rdata) = cname.rdatas.first() else {
                break;
            };
            let Ok(parsed) = codec::parse_rdata_uncompressed(codec::rtype::CNAME, rdata) else {
                break;
            };
            let Rdata::Name(target) = parsed else {
                break;
            };
            if let Some(record) = stored_record(&current, cname, rdata) {
                records.push(record);
            }
            current = Cow::Owned(target);
        }
        records
    }

    fn matching_zone(&self, name: &Name) -> Option<&ZoneRule> {
        self.zones
            .iter()
            .find(|zone| name.is_subdomain_of(&zone.apex))
    }
}

fn stored_record(
    owner: &Name,
    record: &crate::storage::model::StoredRrset,
    rdata: &[u8],
) -> Option<Record> {
    let rtype = record.rtype;
    let class = record.class;
    let parsed = codec::parse_rdata_uncompressed(rtype, rdata).ok()?;
    Some(Record {
        name: owner.clone(),
        rtype,
        class,
        ttl: record.ttl,
        rdata: parsed,
    })
}

fn address_record(name: &Name, address: IpAddr, ttl: u32) -> Option<Record> {
    let rdata = match address {
        IpAddr::V4(addr) => Rdata::A(addr),
        IpAddr::V6(addr) => Rdata::Aaaa(addr),
    };
    Some(Record {
        name: name.clone(),
        rtype: match address {
            IpAddr::V4(_) => codec::rtype::A,
            IpAddr::V6(_) => codec::rtype::AAAA,
        },
        class: codec::CLASS_IN,
        ttl,
        rdata,
    })
}

fn owner_key(name: &Name) -> Vec<u8> {
    let mut key = Vec::with_capacity(name.wire_len());
    for label in name.labels().iter().rev() {
        key.push(label.len() as u8);
        key.extend(label.iter().map(u8::to_ascii_lowercase));
    }
    key
}
fn owner_prefix(name: &Name) -> Vec<u8> {
    let mut key = vec![NS_RRSET, 0, 0, 0, 0, 0, 1];
    key.extend(owner_key(name));
    key
}
pub(super) fn reverse_address(name: &Name) -> Option<IpAddr> {
    if name.labels().iter().any(|l| l.contains(&b'.')) {
        return None;
    }
    reverse_name_to_ip(&name.to_ascii())
}
fn parse_hosts(
    text: &str,
    hosts: &mut BTreeMap<Vec<u8>, Vec<IpAddr>>,
    reverse: &mut BTreeMap<IpAddr, Vec<String>>,
    used: &mut usize,
    cap: u64,
) -> Result<(), String> {
    for (line_number, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(address_text) = fields.next() else {
            continue;
        };
        let address: IpAddr = address_text.parse().map_err(|_| {
            format!(
                "hosts line {}: invalid address {address_text:?}",
                line_number + 1
            )
        })?;
        for name in fields {
            let Ok(name) = Name::from_ascii(name) else {
                return Err(format!(
                    "hosts line {}: invalid name {name:?}",
                    line_number + 1
                ));
            };
            let cost = name.wire_len() * 2 + 128;
            let next = used.checked_add(cost).ok_or("hosts size overflow")?;
            if next as u64 > cap {
                return Err("hosts exceed local index RAM cap".into());
            }
            *used = next;
            let text = name.to_ascii();
            hosts.entry(owner_key(&name)).or_default().push(address);
            reverse.entry(address).or_default().push(text);
        }
    }
    Ok(())
}

/// Parse a reverse name into an address, for PTR synthesis and `bogus-priv`.
#[must_use]
pub fn reverse_name_to_ip(name: &str) -> Option<IpAddr> {
    let lower = name.trim_end_matches('.').to_ascii_lowercase();
    if let Some(rest) = lower.strip_suffix(".in-addr.arpa") {
        let mut octets = [0u8; 4];
        let labels: Vec<&str> = rest.split('.').collect();
        if labels.len() != 4 {
            return None;
        }
        for (index, label) in labels.iter().rev().enumerate() {
            octets[index] = label.parse::<u8>().ok()?;
        }
        return Some(IpAddr::V4(Ipv4Addr::from(octets)));
    }
    if let Some(rest) = lower.strip_suffix(".ip6.arpa") {
        let labels: Vec<&str> = rest.split('.').collect();
        if labels.len() != 32 {
            return None;
        }
        let mut octets = [0u8; 16];
        // The first label is the least significant nibble, so the byte
        // index runs from the end of the address back to the start.
        for (index, label) in labels.iter().enumerate() {
            let nibble = u8::from_str_radix(label, 16).ok()?;
            if nibble > 0x0f {
                return None;
            }
            let byte = 15 - index / 2;
            if index % 2 == 0 {
                octets[byte] |= nibble;
            } else {
                octets[byte] |= nibble << 4;
            }
        }
        return Some(IpAddr::V6(Ipv6Addr::from(octets)));
    }
    None
}

/// Build the reverse name for an address (used by tests and PTR-synthesis
/// diagnostics).
#[must_use]
pub fn ip_to_reverse_name(address: IpAddr) -> String {
    match address {
        IpAddr::V4(addr) => {
            let [a, b, c, d] = addr.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(addr) => {
            let mut output = String::with_capacity(72);
            for byte in addr.octets().iter().rev() {
                let _ = write!(output, "{:x}.{:x}.", byte & 0x0f, byte >> 4);
            }
            output.push_str("ip6.arpa");
            output
        }
    }
}

/// Encode a stored RRset into control-protocol records.
#[must_use]
pub fn rrset_to_proto(
    record: &crate::storage::model::StoredRrset,
) -> Vec<crate::proto::control::Record> {
    record
        .rdatas
        .iter()
        .map(|rdata| crate::proto::control::Record {
            name: record.name.clone(),
            rtype: u32::from(record.rtype),
            class: u32::from(record.class),
            ttl: record.ttl,
            rdata: vec![codec::rdata_to_text(record.rtype, rdata)
                .unwrap_or_else(|_| format!("\\# {} {}", rdata.len(), hex(rdata)))],
            ..Default::default()
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Namespace used by admin records (re-exported for callers).
pub const ADMIN_NAMESPACE: u8 = NS_RRSET;

/// Encode an admin record key.
///
/// # Errors
/// Returns a key error for invalid names or classes.
pub fn admin_key(name: &str, rtype: u16, class: u16) -> Result<Vec<u8>, key::KeyError> {
    key::encode(NS_RRSET, 0, class, name, rtype)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::model::{StoredRrset, StoredZone};

    fn config() -> Config {
        Config::from_toml_str(
            r#"
[server]
listen = ["127.0.0.1:0"]
[storage]
path = "/tmp/dnxpro-local-test"
[local]
local_ttl = 60
"#,
        )
        .expect("config")
    }

    fn dataset() -> Dataset {
        let mut dataset = Dataset::default();
        dataset
            .put(StoredRrset {
                name: "www.example.lan".to_owned(),
                rtype: 1,
                class: 1,
                ttl: 120,
                rdatas: vec![vec![192, 168, 1, 10]],
                flags: 0,
            })
            .expect("put");
        dataset
            .put(StoredRrset {
                name: "alias.example.lan".to_owned(),
                rtype: 5,
                class: 1,
                ttl: 120,
                rdatas: vec![Name::from_ascii("www.example.lan").expect("name").to_wire()],
                flags: 0,
            })
            .expect("put");
        dataset
            .put_zone(StoredZone {
                apex: "example.lan".to_owned(),
                class: 1,
                serial: 1,
                authoritative: true,
                flags: 0,
            })
            .expect("zone");
        dataset
    }

    #[test]
    fn admin_answer_and_cname_chain() {
        let index = LocalIndex::build(&dataset(), &config()).expect("index");
        let name = Name::from_ascii("alias.example.lan").expect("name");
        let LocalLookup::Answer(answer) = index.lookup(&name, codec::rtype::A) else {
            panic!("expected local answer");
        };
        assert_eq!(answer.records.len(), 2);
        assert_eq!(answer.records[0].rtype, codec::rtype::CNAME);
        assert_eq!(answer.records[1].rtype, codec::rtype::A);
    }

    #[test]
    fn authoritative_zone_answers_nxdomain() {
        let index = LocalIndex::build(&dataset(), &config()).expect("index");
        let name = Name::from_ascii("missing.example.lan").expect("name");
        let LocalLookup::Answer(answer) = index.lookup(&name, codec::rtype::A) else {
            panic!("expected local answer");
        };
        assert_eq!(answer.rcode, 3);
        assert!(answer.authoritative);
    }

    #[test]
    fn non_authoritative_zone_forwards_misses() {
        let mut dataset = dataset();
        for zone in dataset.zones.values_mut() {
            zone.authoritative = false;
        }
        let index = LocalIndex::build(&dataset, &config()).expect("index");
        let name = Name::from_ascii("missing.example.lan").expect("name");
        assert!(matches!(
            index.lookup(&name, codec::rtype::A),
            LocalLookup::Forward
        ));
    }

    #[test]
    fn hosts_and_reverse_synthesis() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hosts_path = dir.path().join("hosts");
        std::fs::write(
            &hosts_path,
            "10.0.0.5 printer.lan printer\n10.0.0.6 scanner.lan\n",
        )
        .expect("write");
        let mut config = config();
        config.local.hosts_files = vec![hosts_path.to_string_lossy().into_owned()];
        let index = LocalIndex::build(&dataset(), &config).expect("index");
        let name = Name::from_ascii("printer").expect("name");
        let LocalLookup::Answer(answer) = index.lookup(&name, codec::rtype::A) else {
            panic!("expected hosts answer");
        };
        assert_eq!(answer.records.len(), 1);
        let reverse = Name::from_ascii("5.0.0.10.in-addr.arpa").expect("reverse");
        let LocalLookup::Answer(answer) = index.lookup(&reverse, codec::rtype::PTR) else {
            panic!("expected PTR answer");
        };
        assert_eq!(
            answer.records[0].rdata,
            Rdata::Name(Name::from_ascii("printer.lan").expect("n"))
        );
    }

    #[test]
    fn override_misses_follow_zone_policy() {
        let mut cfg = config();
        cfg.local.addresses.push(AddressConfig {
            name: "local.example.lan".into(),
            addr: vec!["127.0.0.1".into()],
        });
        let mut data = dataset();
        let owner = Name::from_ascii("local.example.lan").expect("owner");
        for authoritative in [true, false] {
            for zone in data.zones.values_mut() {
                zone.authoritative = authoritative;
            }
            let index = LocalIndex::build(&data, &cfg).expect("index");
            for qtype in [codec::rtype::AAAA, codec::rtype::TXT] {
                match index.lookup(&owner, qtype) {
                    LocalLookup::Forward => assert!(!authoritative),
                    LocalLookup::Answer(answer) => {
                        assert!(authoritative && answer.records.is_empty() && answer.rcode == 0)
                    }
                }
            }
        }
    }

    #[test]
    fn address_override_covers_subdomains() {
        let mut config = config();
        config.local.addresses = vec![AddressConfig {
            name: "blocked.example".to_owned(),
            addr: vec!["0.0.0.0".to_owned()],
        }];
        let index = LocalIndex::build(&Dataset::default(), &config).expect("index");
        let name = Name::from_ascii("x.blocked.example").expect("name");
        let LocalLookup::Answer(answer) = index.lookup(&name, codec::rtype::A) else {
            panic!("expected override answer");
        };
        assert_eq!(answer.records[0].rdata, Rdata::A(Ipv4Addr::UNSPECIFIED));
    }

    #[test]
    fn ram_cap_is_enforced() {
        let mut config = config();
        config.admin_index.ram_bytes = 1;
        assert!(LocalIndex::build(&dataset(), &config).is_err());
    }

    #[test]
    fn reverse_name_roundtrip() {
        for address in [
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
            "2001:db8::1".parse::<IpAddr>().expect("ip"),
        ] {
            let name = ip_to_reverse_name(address);
            assert_eq!(reverse_name_to_ip(&name), Some(address));
        }
        assert_eq!(reverse_name_to_ip("example.com"), None);
    }
}
