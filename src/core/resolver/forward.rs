//! Forwarding decisions and query policy (plan section 8.3, file
//! `core/resolver/forward.rs`). Pure logic: the reactor-driven machinery
//! in `core/server` consumes these decisions, so the semantics are unit
//! tested without a kernel.

use crate::core::cache::AdminCache;
use crate::core::config::{Config, UpstreamMode};
use std::net::IpAddr;

/// What the pipeline decided for one query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Routing {
    /// Answer locally (admin zone hit or policy).
    Local,
    /// Never forward (dnsmasq `local=`; a miss is answered NXDOMAIN when
    /// the zone is authoritative, plan D-22).
    LocalOnly,
    /// Refuse only after a local miss.
    NoUpstream,
    /// Forward through these upstream addresses, in attempt order.
    Forward(Vec<std::net::SocketAddr>),
    /// Refuse the query outright.
    Refuse(&'static str),
}

/// Decides the routing for `(name, rtype, class)` under `config` and the
/// current admin zones.
#[must_use]
pub fn route_query(
    name: &str,
    rclass: u16,
    cache: &AdminCache,
    config: &Config,
    healthy: &dyn Fn(&std::net::SocketAddr) -> bool,
) -> Routing {
    if rclass != crate::core::codec::rclass::IN {
        return Routing::Refuse("non-IN class");
    }
    let lower = name.to_ascii_lowercase();
    if config.domain_needed && !lower.contains('.') {
        return Routing::Refuse("unqualified name (domain-needed)");
    }
    if config.bogus_priv && is_private_reverse(&lower) {
        // dnsmasq `bogus-priv`: reverse lookups of private ranges are not
        // forwarded.
        return Routing::Local;
    }
    if let Some(zone) = cache.zone_for(&lower) {
        // A registered admin zone: the admin lookup happens in the RAM
        // index regardless of routing; only authoritative zones (D-22)
        // answer misses locally as NXDOMAIN — a miss in a normal zone is
        // forwarded (plan section 5.3 step 5).
        if zone.authoritative {
            return Routing::LocalOnly;
        }
    }
    // Per-domain rules: longest suffix wins (plan section 8.3).
    let mut best: Option<(&str, &[std::net::SocketAddr])> = None;
    for rule in &config.domain_rules {
        if is_suffix(rule.suffix.as_str(), &lower) {
            match best {
                Some((have, _)) if label_count(have) >= label_count(&rule.suffix) => {}
                _ => best = Some((rule.suffix.as_str(), rule.servers.as_slice())),
            }
        }
    }
    match best {
        Some((_suffix, servers)) if servers.is_empty() => Routing::LocalOnly,
        Some((_suffix, servers)) => {
            Routing::Forward(ordered(servers, config.upstream_mode, healthy))
        }
        None if config.upstream_servers.is_empty() => Routing::NoUpstream,
        None => Routing::Forward(ordered(
            config.upstream_servers.as_slice(),
            config.upstream_mode,
            healthy,
        )),
    }
}

fn ordered(
    servers: &[std::net::SocketAddr],
    mode: UpstreamMode,
    healthy: &dyn Fn(&std::net::SocketAddr) -> bool,
) -> Vec<std::net::SocketAddr> {
    let live: Vec<std::net::SocketAddr> = servers
        .iter()
        .filter(|addr| healthy(addr))
        .copied()
        .collect();
    if live.is_empty() {
        // All demoted: include the first server anyway so a cold cache can
        // still be probed (the "probe is a real query" rule).
        return servers.first().copied().into_iter().collect();
    }
    match mode {
        UpstreamMode::StrictOrder | UpstreamMode::Failover => live,
        UpstreamMode::AllServers => live,
    }
}

/// Whether `name` is an in-addr.arpa or ip6.arpa reverse name whose
/// forward address is private.
#[must_use]
pub fn is_private_reverse(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if let Some(prefix) = lower.strip_suffix(".in-addr.arpa") {
        let mut octets: Vec<u8> = prefix
            .split('.')
            .filter(|p| !p.is_empty())
            .rev()
            .map(|p| p.parse::<u8>().ok())
            .flatten()
            .collect();
        octets.resize(4, 0);
        let ip = IpAddr::from([octets[0], octets[1], octets[2], octets[3]]);
        return is_private(&ip);
    }
    if let Some(prefix) = lower.strip_suffix(".ip6.arpa") {
        let mut addr = 0u128;
        let mut labels = prefix.split('.').rev();
        for _ in 0..32 {
            let Some(label) = labels.next() else {
                return false;
            };
            if label.len() != 1 {
                return false;
            }
            let Ok(n) = u128::from_str_radix(label, 16) else {
                return false;
            };
            addr = (addr << 4) | n;
        }
        return labels.next().is_none() && is_private(&IpAddr::V6(addr.into()));
    }
    false
}

/// RFC 1918/4193/loopback/link-local privacy test (dnsmasq's set).
#[must_use]
pub fn is_private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 127
                || o[0] == 10
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 169 && o[1] == 254)
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || o[0] == 0
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            seg[0] & 0xfe00 == 0xfc00 // fc00::/7 ULA
                || seg[0] & 0xffc0 == 0xfe80 // link-local
                || (seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0
                    && seg[5] == 0 && seg[6] == 0 && seg[7] == 1) // ::1
                || v6.is_loopback()
        }
    }
}

fn is_suffix(zone: &str, name: &str) -> bool {
    if zone.is_empty() {
        return true;
    }
    name == zone
        || (name.ends_with(zone) && name.as_bytes().get(name.len() - zone.len() - 1) == Some(&b'.'))
}

fn label_count(name: &str) -> usize {
    name.split('.').filter(|p| !p.is_empty()).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_ranges_recognized() {
        for text in [
            "127.0.0.1",
            "10.1.2.3",
            "172.20.1.1",
            "192.168.0.9",
            "169.254.0.4",
        ] {
            let ip: IpAddr = text.parse().expect("ip");
            assert!(is_private(&ip), "{text} is private");
        }
        for text in ["8.8.8.8", "1.1.1.1", "172.32.0.1"] {
            let ip: IpAddr = text.parse().expect("ip");
            assert!(!is_private(&ip), "{text} is public");
        }
    }

    #[test]
    fn reverse_names_map_to_private_addresses() {
        for (ip, private) in [
            ("fc00::1", true),
            ("fe90::1", true),
            ("fec0::1", false),
            ("2001:db8::1", false),
        ] {
            let addr = ip.parse::<std::net::Ipv6Addr>().expect("address");
            let mut reverse = String::new();
            for digit in format!("{:032x}", u128::from(addr)).chars().rev() {
                reverse.push(digit);
                reverse.push('.');
            }
            reverse.push_str("ip6.arpa");
            assert_eq!(is_private_reverse(&reverse), private, "{ip}");
        }
        assert!(
            is_private_reverse("3.2.1.168.192.in-addr.arpa"),
            "192.168.1.2 reverse is private"
        );
        assert!(
            !is_private_reverse("8.8.4.4.in-addr.arpa"),
            "8.4.4.8 reverse is public"
        );
    }
}
