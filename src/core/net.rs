//! Small network value types shared by configuration, ACLs and metrics.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

/// An IPv4 or IPv6 network (address plus prefix length).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    /// Parse `addr/prefix` or a bare address (host prefix).
    ///
    /// # Errors
    /// Returns [`NetError`] for malformed addresses or out-of-range prefixes.
    pub fn parse(text: &str) -> Result<Self, NetError> {
        let (addr_text, prefix_text) = match text.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (text, None),
        };
        let addr: IpAddr = addr_text
            .parse()
            .map_err(|_| NetError::InvalidAddress(text.to_owned()))?;
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix = match prefix_text {
            Some(prefix) => prefix
                .parse::<u8>()
                .map_err(|_| NetError::InvalidPrefix(text.to_owned()))?,
            None => max,
        };
        if prefix > max {
            return Err(NetError::InvalidPrefix(text.to_owned()));
        }
        Ok(Self { addr, prefix })
    }

    /// Whether `candidate` is inside this network.
    #[must_use]
    pub fn contains(&self, candidate: IpAddr) -> bool {
        match (self.addr, candidate) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            // Treat IPv4-mapped IPv6 clients as IPv4 for ACL matching.
            (IpAddr::V4(net), IpAddr::V6(ip)) => ip.to_ipv4_mapped().is_some_and(|mapped| {
                Self {
                    addr: IpAddr::V4(net),
                    prefix: self.prefix,
                }
                .contains(IpAddr::V4(mapped))
            }),
            (IpAddr::V6(_), IpAddr::V4(_)) => false,
        }
    }

    /// Whether this network covers every address of the given family
    /// (a `/0`).
    #[must_use]
    pub fn is_default_route(&self) -> bool {
        self.prefix == 0
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl FromStr for IpNet {
    type Err = NetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Errors from network value parsing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetError {
    /// Address could not be parsed.
    InvalidAddress(String),
    /// Prefix length is invalid for the family.
    InvalidPrefix(String),
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAddress(value) => write!(f, "invalid IP address: {value}"),
            Self::InvalidPrefix(value) => write!(f, "invalid prefix length: {value}"),
        }
    }
}

impl std::error::Error for NetError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acl_matching() {
        let net = IpNet::parse("10.0.0.0/8").expect("parse");
        assert!(net.contains("10.4.5.6".parse().expect("ip")));
        assert!(!net.contains("11.4.5.6".parse().expect("ip")));
        assert!(IpNet::parse("::1/128")
            .expect("parse")
            .contains("::1".parse().expect("ip")));
    }

    #[test]
    fn mapped_v4() {
        let net = IpNet::parse("127.0.0.0/8").expect("parse");
        assert!(net.contains("::ffff:127.0.0.1".parse().expect("ip")));
    }
}
