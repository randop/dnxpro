//! Resolver failover semantics (plan section 8.3): upstream selection,
//! per-domain routing, local-only domains, bogus-priv and refusal rules —
//! pure logic tests over the routing function, plus health demotion.

use dnxpro::core::cache::AdminCache;
use dnxpro::core::config::Config;
use dnxpro::core::resolver::forward::{route_query, Routing};
use dnxpro::core::resolver::upstream::UpstreamState;
use dnxpro::proto::storage::ZoneMetadata;
use dnxpro::storage::Snapshot;
use std::net::SocketAddr;

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("socket addr")
}

fn test_config() -> Config {
    Config::parse(
        r#"
[server]
listeners = ["udp://127.0.0.1:10530"]

[upstream]
servers = ["127.0.0.1:15353", "127.0.0.1:15354"]
per_domain = ["/corp.example/127.0.0.1:15355", "/internal.lan/"]
"#,
    )
    .expect("config")
}

fn cache_with_zones(zones: &[(&str, bool)]) -> AdminCache {
    let mut snapshot = Snapshot::default();
    for (zone, authoritative) in zones {
        snapshot.zones.push(ZoneMetadata {
            schema_version: dnxpro::proto::storage::SCHEMA_VERSION,
            dns_class: 1,
            serial: 0,
            flags: if *authoritative {
                dnxpro::proto::storage::ZONE_FLAG_AUTHORITATIVE
            } else {
                0
            },
            canonical_apex_wire: dnxpro::storage::key::name_to_wire(zone).expect("wire"),
            ..ZoneMetadata::default()
        });
    }
    AdminCache::from_snapshot(&snapshot, Vec::new()).expect("cache")
}

#[test]
fn global_forward_order_followed() {
    let config = test_config();
    let cache = cache_with_zones(&[]);
    let routing = route_query("www.example.com", 1, &cache, &config, &|_| true);
    let Routing::Forward(route) = routing else {
        panic!("expected forward routing, got {routing:?}")
    };
    assert_eq!(route.len(), 2, "two global upstreams");
    assert_eq!(route[0], addr("127.0.0.1:15353"), "ordered failover");
    assert_eq!(route[1], addr("127.0.0.1:15354"));
}

#[test]
fn demoted_upstreams_are_skipped() {
    let config = test_config();
    let cache = cache_with_zones(&[]);
    let routing = route_query("www.example.com", 1, &cache, &config, &|candidate| {
        candidate == &addr("127.0.0.1:15353")
    });
    let Routing::Forward(route) = routing else {
        panic!("expected forward routing, got {routing:?}")
    };
    assert_eq!(route.len(), 1, "only the healthy upstream");
    assert_eq!(route[0], addr("127.0.0.1:15353"));
}

#[test]
fn all_demoted_still_probes_one() {
    let config = test_config();
    let cache = cache_with_zones(&[]);
    let routing = route_query("www.example.com", 1, &cache, &config, &|_| false);
    let Routing::Forward(route) = routing else {
        panic!("expected forward routing, got {routing:?}")
    };
    assert_eq!(route.len(), 1, "cold cache probes the first upstream");
}

#[test]
fn per_domain_longest_suffix_wins() {
    let config = test_config();
    let cache = cache_with_zones(&[]);
    let routing = route_query("host.corp.example", 1, &cache, &config, &|_| true);
    let Routing::Forward(route) = routing else {
        panic!("expected forward routing, got {routing:?}")
    };
    assert_eq!(
        route,
        vec![addr("127.0.0.1:15355")],
        "domain-scoped upstream"
    );
}

#[test]
fn local_only_domains_never_forward() {
    let config = test_config();
    let cache = cache_with_zones(&[]);
    let routing = route_query("host.internal.lan", 1, &cache, &config, &|_| true);
    assert!(
        matches!(routing, Routing::LocalOnly),
        "local-only domain answered locally, got {routing:?}"
    );
}

#[test]
fn authoritative_zone_misses_answer_locally() {
    let config = test_config();
    let cache = cache_with_zones(&[("auth.example.lan", true)]);
    let routing = route_query("missing.auth.example.lan", 1, &cache, &config, &|_| true);
    assert!(
        matches!(routing, Routing::LocalOnly),
        "D-22: authoritative zone misses are NXDOMAIN, got {routing:?}"
    );
    // A non-authoritative zone falls through to forwarding on a miss.
    let cache = cache_with_zones(&[("plain.example.lan", false)]);
    let routing = route_query("missing.plain.example.lan", 1, &cache, &config, &|_| true);
    assert!(
        matches!(routing, Routing::Forward(_)),
        "non-authoritative miss forwards, got {routing:?}"
    );
}

#[test]
fn non_in_class_refused() {
    let config = test_config();
    let cache = cache_with_zones(&[]);
    let routing = route_query("www.example.com", 3, &cache, &config, &|_| true);
    assert!(
        matches!(routing, Routing::Refuse(_)),
        "CH class refused, got {routing:?}"
    );
}

#[test]
fn domain_needed_refuses_unqualified_names() {
    let mut config = test_config();
    config.domain_needed = true;
    let cache = cache_with_zones(&[]);
    let routing = route_query("printer", 1, &cache, &config, &|_| true);
    assert!(
        matches!(routing, Routing::Refuse(_)),
        "unqualified name refused"
    );
}

#[test]
fn bogus_priv_keeps_private_reverse_local() {
    let config = test_config();
    let cache = cache_with_zones(&[]);
    let routing = route_query(
        "9.1.168.192.in-addr.arpa",
        dnxpro::core::codec::rclass::IN,
        &cache,
        &config,
        &|_| true,
    );
    assert!(
        matches!(routing, Routing::Local),
        "private reverse stays local (bogus-priv), got {routing:?}"
    );
    let routing = route_query(
        "8.8.4.4.in-addr.arpa",
        dnxpro::core::codec::rclass::IN,
        &cache,
        &config,
        &|_| true,
    );
    assert!(
        matches!(routing, Routing::Forward(_)),
        "public reverse forwards"
    );
}

#[test]
fn health_demotes_after_three_failures() {
    let mut upstream = UpstreamState::new(addr("127.0.0.1:15353"));
    upstream.record_failure(std::time::Instant::now());
    upstream.record_failure(std::time::Instant::now());
    assert!(
        upstream.healthy(std::time::Instant::now()),
        "two failures do not demote"
    );
    upstream.record_failure(std::time::Instant::now());
    assert!(
        !upstream.healthy(std::time::Instant::now()),
        "three consecutive failures demote"
    );
    // A success resets the streak.
    let mut upstream = UpstreamState::new(addr("127.0.0.1:15353"));
    upstream.record_failure(std::time::Instant::now());
    upstream.record_failure(std::time::Instant::now());
    upstream.record_success();
    upstream.record_failure(std::time::Instant::now());
    assert!(
        upstream.healthy(std::time::Instant::now()),
        "scattered failures do not demote"
    );
}
