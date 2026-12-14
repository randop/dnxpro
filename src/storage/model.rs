//! Stored data model. This layer deliberately knows nothing about DNS wire
//! layout: owner names are canonical strings and RDATA is opaque canonical
//! uncompressed bytes validated by the caller.

use std::collections::BTreeMap;
use std::mem::size_of;

use super::key::{self, NS_RRSET, NS_ZONE};

/// An admin-managed RRset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredRrset {
    /// Canonical lower-case owner name (root is ".").
    pub name: String,
    /// Record type.
    pub rtype: u16,
    /// DNS class.
    pub class: u16,
    /// Controlled TTL in seconds.
    pub ttl: u32,
    /// Canonical uncompressed RDATA values; each is one record of the RRset.
    pub rdatas: Vec<Vec<u8>>,
    /// Reserved flags (bit 0: synthesize AA).
    pub flags: u32,
}

impl StoredRrset {
    /// Approximate resident size of the record, used to enforce the RAM cap.
    #[must_use]
    pub fn estimated_bytes(&self) -> usize {
        96 + self.name.len()
            + self
                .rdatas
                .iter()
                .map(|rdata| rdata.len() + size_of::<Vec<u8>>())
                .sum::<usize>()
    }
}

/// Zone catalog entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredZone {
    /// Canonical apex name.
    pub apex: String,
    /// DNS class.
    pub class: u16,
    /// Zone serial (informational; records are independently keyed).
    pub serial: u32,
    /// When true a miss under this zone is answered locally as
    /// NXDOMAIN/NODATA. When false the query is forwarded (D-22).
    pub authoritative: bool,
    /// Reserved flags.
    pub flags: u32,
}

impl StoredZone {
    pub(crate) fn to_proto(&self) -> crate::proto::storage::StoredZone {
        crate::proto::storage::StoredZone {
            apex: self.apex.clone(),
            class: u32::from(self.class),
            serial: self.serial,
            flags: if self.authoritative {
                self.flags | 1
            } else {
                self.flags & !1
            },
            ..Default::default()
        }
    }

    pub(crate) fn from_proto(value: crate::proto::storage::StoredZone) -> Result<Self, String> {
        let class =
            u16::try_from(value.class).map_err(|_| "zone class does not fit u16".to_owned())?;
        let apex = key::canonical_name(&value.apex).map_err(|err| err.to_string())?;
        Ok(Self {
            apex,
            class,
            serial: value.serial,
            authoritative: value.flags & 1 != 0,
            flags: value.flags & !1,
        })
    }
}

/// The complete admin dataset held in memory and stored in the LSM tree.
#[derive(Clone, Debug, Default)]
pub struct Dataset {
    /// Records indexed by encoded key (namespace 0x01).
    pub records: BTreeMap<Vec<u8>, StoredRrset>,
    /// Zones indexed by encoded key (namespace 0x02).
    pub zones: BTreeMap<Vec<u8>, StoredZone>,
    /// Commit generation this dataset belongs to.
    pub generation: u64,
    /// Rules generation (always 0 in v1).
    pub rules_generation: u64,
}

impl Dataset {
    /// Number of RRsets.
    #[must_use]
    pub fn record_count(&self) -> usize {
        self.records.len()
    }

    /// Number of zones.
    #[must_use]
    pub fn zone_count(&self) -> usize {
        self.zones.len()
    }

    /// Approximate resident bytes.
    #[must_use]
    pub fn estimated_bytes(&self) -> usize {
        self.records
            .iter()
            .map(|(key, value)| key.len() + value.estimated_bytes())
            .sum::<usize>()
            + self
                .zones
                .iter()
                .map(|(key, value)| key.len() + value.apex.len() + 64)
                .sum::<usize>()
    }

    /// Insert or replace an RRset.
    ///
    /// # Errors
    /// Returns a string when the key cannot be encoded.
    pub fn put(&mut self, rrset: StoredRrset) -> Result<(), String> {
        let encoded = key::encode(NS_RRSET, 0, rrset.class, &rrset.name, rrset.rtype)
            .map_err(|err| err.to_string())?;
        self.records.insert(encoded, rrset);
        Ok(())
    }

    /// Remove an RRset.
    ///
    /// # Errors
    /// Returns a string when the key cannot be encoded.
    pub fn delete(&mut self, name: &str, rtype: u16, class: u16) -> Result<bool, String> {
        let encoded =
            key::encode(NS_RRSET, 0, class, name, rtype).map_err(|err| err.to_string())?;
        Ok(self.records.remove(&encoded).is_some())
    }

    /// Look up one RRset.
    ///
    /// # Errors
    /// Returns a string when the key cannot be encoded.
    pub fn get(&self, name: &str, rtype: u16, class: u16) -> Result<Option<&StoredRrset>, String> {
        let encoded =
            key::encode(NS_RRSET, 0, class, name, rtype).map_err(|err| err.to_string())?;
        Ok(self.records.get(&encoded))
    }

    /// Insert or replace zone metadata.
    ///
    /// # Errors
    /// Returns a string when the key cannot be encoded.
    pub fn put_zone(&mut self, zone: StoredZone) -> Result<(), String> {
        let encoded =
            key::encode(NS_ZONE, 0, zone.class, &zone.apex, 6).map_err(|err| err.to_string())?;
        self.zones.insert(encoded, zone);
        Ok(())
    }

    /// Remove zone metadata.
    ///
    /// # Errors
    /// Returns a string when the key cannot be encoded.
    pub fn delete_zone(&mut self, apex: &str, class: u16) -> Result<bool, String> {
        let encoded = key::encode(NS_ZONE, 0, class, apex, 6).map_err(|err| err.to_string())?;
        Ok(self.zones.remove(&encoded).is_some())
    }

    /// Find a zone by apex.
    ///
    /// # Errors
    /// Returns a string when the key cannot be encoded.
    pub fn get_zone(&self, apex: &str, class: u16) -> Result<Option<&StoredZone>, String> {
        let encoded = key::encode(NS_ZONE, 0, class, apex, 6).map_err(|err| err.to_string())?;
        Ok(self.zones.get(&encoded))
    }
}
