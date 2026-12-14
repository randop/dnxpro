//! HTTP DTO <-> control-protocol mapping (plan section 12, `api/dto.rs`):
//! request bodies are parsed into control messages, responses are mapped
//! into JSON.

use crate::api::json::{self, Json};
use crate::proto::control as ctl;

/// Status as JSON.
#[must_use]
pub fn status_to_json(body: &ctl::StatusResponse) -> String {
    json::to_string(&Json::Object(vec![
        ("version".into(), Json::String(body.version.clone())),
        ("uptime_ms".into(), Json::Number(body.uptime_ms as f64)),
        ("generation".into(), Json::Number(body.generation as f64)),
        ("zones".into(), Json::Number(f64::from(body.zones))),
        ("records".into(), Json::Number(f64::from(body.records))),
        ("ring_tier".into(), Json::String(body.ring_tier.clone())),
        ("in_flight".into(), Json::Number(f64::from(body.in_flight))),
    ]))
}

/// Stats as JSON.
#[must_use]
pub fn stats_to_json(body: &ctl::StatsResponse) -> String {
    json::to_string(&Json::Array(
        body.counters
            .iter()
            .map(|kv| {
                Json::Object(vec![
                    ("key".into(), Json::String(kv.key.clone())),
                    ("value".into(), Json::Number(kv.value as f64)),
                ])
            })
            .collect(),
    ))
}

/// CacheStat as JSON.
#[must_use]
pub fn cache_stat_to_json(body: &ctl::CacheResponse) -> String {
    json::to_string(&Json::Object(vec![
        ("zones".into(), Json::Number(f64::from(body.zones))),
        ("records".into(), Json::Number(f64::from(body.records))),
        ("bytes".into(), Json::Number(body.total_bytes as f64)),
        ("generation".into(), Json::Number(body.generation as f64)),
    ]))
}

/// ZoneList as JSON.
#[must_use]
pub fn zones_to_json(body: &ctl::ZoneResponse) -> String {
    json::to_string(&Json::Array(
        body.zones
            .iter()
            .map(|zone| {
                Json::Object(vec![
                    ("zone".into(), Json::String(zone.zone.clone())),
                    ("authoritative".into(), Json::Bool(zone.authoritative)),
                    ("records".into(), Json::Number(f64::from(zone.records))),
                ])
            })
            .collect(),
    ))
}

/// RecordList as JSON.
#[must_use]
pub fn records_to_json(body: &ctl::RecordResponse) -> String {
    json::to_string(&Json::Array(
        body.records
            .iter()
            .map(|record| {
                Json::Object(vec![
                    ("name".into(), Json::String(record.name.clone())),
                    ("type".into(), Json::Number(f64::from(record.rtype))),
                    ("class".into(), Json::Number(f64::from(record.rclass))),
                    ("ttl".into(), Json::Number(f64::from(record.ttl))),
                    (
                        "rdata".into(),
                        Json::String(
                            record
                                .rdata
                                .iter()
                                .map(|raw| rdata_hex(raw))
                                .collect::<Vec<_>>()
                                .join(","),
                        ),
                    ),
                ])
            })
            .collect(),
    ))
}

/// UpstreamList as JSON.
#[must_use]
pub fn upstreams_to_json(body: &ctl::UpstreamResponse) -> String {
    json::to_string(&Json::Array(
        body.upstreams
            .iter()
            .map(|info| {
                Json::Object(vec![
                    ("address".into(), Json::String(info.address.clone())),
                    ("domain".into(), Json::String(info.domain.clone())),
                    ("healthy".into(), Json::Bool(info.healthy)),
                    ("failures".into(), Json::Number(f64::from(info.failures))),
                ])
            })
            .collect(),
    ))
}

/// Query response as JSON.
#[must_use]
pub fn query_to_json(body: &ctl::QueryResponse) -> String {
    json::to_string(&Json::Object(vec![
        ("rcode".into(), Json::Number(f64::from(body.rcode))),
        (
            "answers".into(),
            Json::Array(
                body.answers
                    .iter()
                    .map(|answer| {
                        Json::Object(vec![
                            ("name".into(), Json::String(answer.name.clone())),
                            ("type".into(), Json::Number(f64::from(answer.rtype))),
                            ("ttl".into(), Json::Number(f64::from(answer.ttl))),
                            ("rdata".into(), Json::String(rdata_hex(&answer.rdata))),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("from_local".into(), Json::Bool(body.from_local)),
        ("elapsed_us".into(), Json::Number(body.elapsed_us as f64)),
    ]))
}

/// ConfigReload as JSON.
#[must_use]
pub fn config_to_json(body: &ctl::ConfigResponse) -> String {
    json::to_string(&Json::Object(vec![
        ("reloaded".into(), Json::Bool(body.reloaded)),
        ("error".into(), Json::String(body.error.clone())),
        ("effective".into(), Json::String(body.effective.clone())),
    ]))
}

/// Encodes rdata as hex.
#[must_use]
pub fn rdata_hex(rdata: &[u8]) -> String {
    let mut out = String::with_capacity(rdata.len() * 2);
    for byte in rdata {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}
