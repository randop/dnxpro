//! Control-protocol request handlers (plan section 11, `core/control`).
//!
//! The dispatcher receives framed, protobuf-encoded [`Request`] messages
//! from the control plane in `core/server/ctl.rs`, negotiates
//! `protocol_version`, authorizes by peer credentials, and produces a
//! [`Response`] with the typed body for that request kind. Mutation
//! requests are submitted to the storage worker; their control replies are
//! parked until the durable commit completes (flush-on-commit, plan section
//! 9.6).

use crate::core::codec::{Message, RData, Rcode};
use crate::core::shared::{ParkedKind, Role, Shared};
use crate::proto::control as ctl;
use crate::proto::control::{
    request, response, CacheRequest, Code, ConfigRequest, QueryRequest, RecordDelete, RecordList,
    RecordPut, RecordRequest, Request, Response, StorageRequest, ZoneDelete, ZonePut, ZoneRequest,
};
use std::time::Instant;

/// What to do with a dispatched request.
#[derive(Debug)]
pub enum DispatchOutcome {
    /// A response is ready now.
    Immediate(Response),
    /// The request was queued; the response follows on the storage
    /// completion path.
    Deferred {
        /// The request id to answer later.
        request_id: u64,
        /// What the deferred response should carry.
        kind: ParkedKind,
    },
}

/// Handles one decoded request.
///
/// # Errors
/// Returns a `Code` for protocol-level failures (bad payload, permission,
/// unsupported version).
pub fn dispatch(
    shared: &mut Shared,
    request: &Request,
    peer_role: Role,
) -> Result<DispatchOutcome, Code> {
    if request.protocol_version != ctl::PROTOCOL_VERSION {
        return Err(Code::UNSUPPORTED_VERSION);
    }
    let role_ok = |need: Role| peer_role.allows(need);
    let Some(body) = &request.body else {
        return Err(Code::INVALID_ARGUMENT);
    };
    match body {
        request::Body::Status(_) => Ok(DispatchOutcome::Immediate(status_response(shared))),
        request::Body::Stats(_) => Ok(DispatchOutcome::Immediate(stats_response(shared))),
        request::Body::Cache(req) => match req.op.as_known() {
            Some(ctl::cache_request::Op::STAT) | None => {
                Ok(DispatchOutcome::Immediate(cache_stat_response(shared)))
            }
            Some(ctl::cache_request::Op::FLUSH) => {
                if !role_ok(Role::Admin) {
                    return Err(Code::PERMISSION_DENIED);
                }
                Ok(DispatchOutcome::Immediate(cache_flush(shared)))
            }
        },
        request::Body::Zone(req) => match &req.op {
            None => Err(Code::INVALID_ARGUMENT),
            Some(ctl::zone_request::Op::List(_)) => {
                Ok(DispatchOutcome::Immediate(zone_list_response(shared)))
            }
            Some(ctl::zone_request::Op::Put(put)) => {
                if !role_ok(Role::Admin) {
                    return Err(Code::PERMISSION_DENIED);
                }
                zone_put(shared, request.request_id, put)
            }
            Some(ctl::zone_request::Op::Delete(del)) => {
                if !role_ok(Role::Admin) {
                    return Err(Code::PERMISSION_DENIED);
                }
                zone_delete(shared, request.request_id, del)
            }
        },
        request::Body::Upstream(_) => {
            Ok(DispatchOutcome::Immediate(upstream_list_response(shared)))
        }
        request::Body::Query(query) => Ok(DispatchOutcome::Immediate(query_response(
            shared,
            request.request_id,
            query,
        ))),
        request::Body::Record(req) => match &req.op {
            None => Err(Code::INVALID_ARGUMENT),
            Some(ctl::record_request::Op::List(list)) => Ok(DispatchOutcome::Immediate(
                record_list_response(shared, request.request_id, list),
            )),
            Some(ctl::record_request::Op::Put(put)) => {
                if !role_ok(Role::Admin) {
                    return Err(Code::PERMISSION_DENIED);
                }
                record_put(shared, request.request_id, put)
            }
            Some(ctl::record_request::Op::Delete(del)) => {
                if !role_ok(Role::Admin) {
                    return Err(Code::PERMISSION_DENIED);
                }
                record_delete(shared, request.request_id, del)
            }
        },
        request::Body::Config(req) => {
            if req.op.as_known() == Some(ctl::config_request::Op::RELOAD) {
                if !role_ok(Role::Admin) {
                    return Err(Code::PERMISSION_DENIED);
                }
                Ok(DispatchOutcome::Immediate(config_reload(
                    shared,
                    request.request_id,
                )))
            } else {
                Ok(DispatchOutcome::Immediate(config_show(
                    shared,
                    request.request_id,
                )))
            }
        }
        request::Body::Storage(_req) => {
            if !role_ok(Role::Admin) {
                return Err(Code::PERMISSION_DENIED);
            }
            // The storage requests that matter (flush) ride the commit path;
            // status is answered from RAM counters.
            Ok(DispatchOutcome::Immediate(storage_status(
                shared,
                request.request_id,
            )))
        }
        request::Body::Log(req) => {
            if !role_ok(if req.level.is_empty() {
                Role::Read
            } else {
                Role::Admin
            }) {
                return Err(Code::PERMISSION_DENIED);
            }
            Ok(DispatchOutcome::Immediate(log_response(
                shared,
                request.request_id,
                req,
            )))
        }
        request::Body::Rule(_) => {
            // RESERVED: rules engine later (D-21); the schema is fixed, the
            // answer is not implementable yet.
            Err(Code::FAILED_PRECONDITION)
        }
        request::Body::Shutdown(_) => {
            if !role_ok(Role::Admin) {
                return Err(Code::PERMISSION_DENIED);
            }
            shared.request_shutdown();
            Ok(DispatchOutcome::Immediate(ctl::ok(
                request.request_id,
                ctl::ShutdownResponse::default(),
            )))
        }
    }
}

fn status_response(shared: &mut Shared) -> Response {
    ctl::ok(
        0,
        ctl::StatusResponse {
            version: crate::VERSION.to_owned(),
            uptime_ms: shared.started.elapsed().as_millis() as u64,
            generation: shared.cache.generation(),
            zones: u32::try_from(shared.cache.zones()).unwrap_or(u32::MAX),
            records: u32::try_from(shared.cache.records()).unwrap_or(u32::MAX),
            ring_tier: shared.ring_tier.clone(),
            in_flight: shared.in_flight,
            ..ctl::StatusResponse::default()
        },
    )
}

fn stats_response(shared: &mut Shared) -> Response {
    ctl::ok(
        0,
        ctl::StatsResponse {
            counters: shared
                .metrics
                .to_map()
                .into_iter()
                .map(|(key, value)| ctl::KV {
                    key: key.to_owned(),
                    value,
                    ..ctl::KV::default()
                })
                .collect(),
            ..ctl::StatsResponse::default()
        },
    )
}

fn cache_stat_response(shared: &mut Shared) -> Response {
    ctl::ok(
        0,
        ctl::CacheResponse {
            zones: u32::try_from(shared.cache.zones()).unwrap_or(u32::MAX),
            records: u32::try_from(shared.cache.records()).unwrap_or(u32::MAX),
            total_bytes: shared.cache.bytes() as u64,
            generation: shared.cache.generation(),
            ..ctl::CacheResponse::default()
        },
    )
}

fn cache_flush(shared: &mut Shared) -> Response {
    if shared.storage.submit_reload().is_err() {
        return ctl::err(0, Code::UNAVAILABLE, "storage queue full");
    }
    // The reload reply itself is immediate; the new index lands on the
    // storage completion path.
    ctl::ok(
        0,
        ctl::CacheResponse {
            zones: u32::try_from(shared.cache.zones()).unwrap_or(u32::MAX),
            records: u32::try_from(shared.cache.records()).unwrap_or(u32::MAX),
            total_bytes: shared.cache.bytes() as u64,
            generation: shared.cache.generation(),
            flushed: true,
            ..ctl::CacheResponse::default()
        },
    )
}

fn zone_list_response(shared: &mut Shared) -> Response {
    let mut counts: std::collections::BTreeMap<&str, u32> = shared
        .cache
        .zone_table()
        .iter()
        .map(|z| (z.zone.as_str(), 0))
        .collect();
    for record in shared.cache.record_set() {
        let mut name = record.name();
        loop {
            if let Some(n) = counts.get_mut(name) {
                *n = n.saturating_add(1);
            }
            let Some((_, tail)) = name.split_once('.') else {
                break;
            };
            name = tail;
        }
    }

    ctl::ok(
        0,
        ctl::ZoneResponse {
            zones: shared
                .cache
                .zone_table()
                .iter()
                .map(|zone| ctl::ZoneInfo {
                    zone: zone.zone.clone(),
                    authoritative: zone.authoritative,
                    records: counts.get(zone.zone.as_str()).copied().unwrap_or_default(),
                    ..ctl::ZoneInfo::default()
                })
                .collect(),
            ..ctl::ZoneResponse::default()
        },
    )
}

fn upstream_list_response(shared: &mut Shared) -> Response {
    ctl::ok(
        0,
        ctl::UpstreamResponse {
            upstreams: shared
                .upstreams
                .health_all()
                .into_iter()
                .map(|health| ctl::UpstreamInfo {
                    address: health.addr.to_string(),
                    domain: health.domain().unwrap_or_default().to_owned(),
                    healthy: health.healthy,
                    failures: health.failures,
                    ..ctl::UpstreamInfo::default()
                })
                .collect(),
            ..ctl::UpstreamResponse::default()
        },
    )
}

fn query_response(shared: &mut Shared, request_id: u64, query: &QueryRequest) -> Response {
    let start = Instant::now();
    // Admin-data queries are answered from the RAM index (plan section
    // 8.6: steady-state lookups never touch disk).
    let owner = shared.cache.lookup_all(&query.name);
    let exists = !owner.is_empty();
    let found: Vec<ctl::QueryAnswer> = owner
        .into_iter()
        .filter(|rr| query.rtype == 0 || u32::from(rr.rtype) == query.rtype)
        .map(|rr| ctl::QueryAnswer {
            name: rr.name().to_owned(),
            rtype: u32::from(rr.rtype),
            ttl: rr.ttl,
            rdata: rr.rdata.clone(),
            ..ctl::QueryAnswer::default()
        })
        .collect();
    let rcode = if !exists {
        match shared.cache.zone_for(&query.name) {
            Some(zone) if zone.authoritative => 3u32, // NXDOMAIN (D-22)
            _ => 0u32,
        }
    } else {
        0u32
    };
    ctl::ok(
        request_id,
        ctl::QueryResponse {
            rcode,
            answers: found,
            from_local: true,
            elapsed_us: start.elapsed().as_micros() as u64,
            ..ctl::QueryResponse::default()
        },
    )
}

fn zone_put(shared: &mut Shared, request_id: u64, put: &ZonePut) -> Result<DispatchOutcome, Code> {
    if put.zone.is_empty() || put.zone.len() > 255 {
        return Err(Code::INVALID_ARGUMENT);
    }
    let apex = crate::storage::key::name_to_wire(&put.zone.to_ascii_lowercase())
        .map_err(|_| Code::INVALID_ARGUMENT)?;
    let metadata = crate::proto::storage::ZoneMetadata {
        schema_version: crate::proto::storage::SCHEMA_VERSION,
        dns_class: 1,
        serial: 0,
        flags: if put.authoritative {
            crate::proto::storage::ZONE_FLAG_AUTHORITATIVE
        } else {
            0
        },
        canonical_apex_wire: apex,
        ..crate::proto::storage::ZoneMetadata::default()
    };
    shared.submit_zone_put(&metadata)?;
    Ok(DispatchOutcome::Deferred {
        request_id,
        kind: ParkedKind::ZonePut,
    })
}

fn zone_delete(
    shared: &mut Shared,
    request_id: u64,
    del: &ZoneDelete,
) -> Result<DispatchOutcome, Code> {
    shared.submit_zone_delete(&del.zone.to_ascii_lowercase())?;
    Ok(DispatchOutcome::Deferred {
        request_id,
        kind: ParkedKind::ZoneDelete,
    })
}

fn record_put(
    shared: &mut Shared,
    request_id: u64,
    record: &RecordPut,
) -> Result<DispatchOutcome, Code> {
    let rtype = u16::try_from(record.rtype).map_err(|_| Code::INVALID_ARGUMENT)?;
    let class = u16::try_from(record.rclass).map_err(|_| Code::INVALID_ARGUMENT)?;
    for label in [&record.zone, &record.name] {
        crate::storage::key::name_to_wire(label).map_err(|_| Code::INVALID_ARGUMENT)?;
    }
    let name = qualify(&record.zone, &record.name);
    crate::storage::key::name_to_wire(&name).map_err(|_| Code::INVALID_ARGUMENT)?;
    if name.is_empty() || name.len() > 255 {
        return Err(Code::INVALID_ARGUMENT);
    }
    if record.rdata.is_empty() {
        return Err(Code::INVALID_ARGUMENT);
    }
    for rdata in &record.rdata {
        let len = rdata.len();
        if len == 0 || len > 64 * 1024 {
            return Err(Code::INVALID_ARGUMENT);
        }
        crate::core::codec::parse_rdata(rtype, rdata).map_err(|_| Code::INVALID_ARGUMENT)?;
    }
    let value = crate::proto::storage::RrsetValue {
        schema_version: crate::proto::storage::SCHEMA_VERSION,
        ttl_seconds: record.ttl,
        canonical_rdata: record.rdata.clone(),
        flags: 0,
        ..crate::proto::storage::RrsetValue::default()
    };
    shared.submit_record_put(
        &record.zone.to_ascii_lowercase(),
        &name,
        rtype,
        class,
        &value,
    )?;
    Ok(DispatchOutcome::Deferred {
        request_id,
        kind: ParkedKind::RecordPut,
    })
}

fn record_delete(
    shared: &mut Shared,
    request_id: u64,
    record: &RecordDelete,
) -> Result<DispatchOutcome, Code> {
    let rtype = u16::try_from(record.rtype).map_err(|_| Code::INVALID_ARGUMENT)?;
    let class = u16::try_from(record.rclass).map_err(|_| Code::INVALID_ARGUMENT)?;
    for label in [&record.zone, &record.name] {
        crate::storage::key::name_to_wire(label).map_err(|_| Code::INVALID_ARGUMENT)?;
    }
    let name = qualify(&record.zone, &record.name);
    crate::storage::key::name_to_wire(&name).map_err(|_| Code::INVALID_ARGUMENT)?;
    shared.submit_record_delete(&name, rtype, class)?;
    Ok(DispatchOutcome::Deferred {
        request_id,
        kind: ParkedKind::RecordDelete,
    })
}

fn record_list_response(shared: &mut Shared, request_id: u64, list: &RecordList) -> Response {
    let zone_filter = list.zone.to_ascii_lowercase();
    // The index holds one row per rdata element; group consecutive rows of
    // the same (name, rtype, class) into one RRset record with all rdata.
    let rows: Vec<&crate::core::cache::AdminRrset> = shared
        .cache
        .record_set()
        .iter()
        .filter(|rr| zone_filter.is_empty() || zone_matches(&zone_filter, rr.name()))
        .collect();
    let mut records: Vec<ctl::RecordInfo> = Vec::new();
    for row in rows {
        match records.last_mut() {
            Some(entry)
                if entry.name == row.name()
                    && entry.rtype == u32::from(row.rtype)
                    && entry.rclass == u32::from(row.class)
                    && entry.ttl == row.ttl =>
            {
                entry.rdata.push(row.rdata.clone());
            }
            _ => records.push(ctl::RecordInfo {
                name: row.name().to_owned(),
                rtype: u32::from(row.rtype),
                rclass: u32::from(row.class),
                ttl: row.ttl,
                rdata: vec![row.rdata.clone()],
                ..ctl::RecordInfo::default()
            }),
        }
    }
    let reply = ctl::ok(
        request_id,
        ctl::RecordResponse {
            records,
            ..ctl::RecordResponse::default()
        },
    );
    if buffa::Message::encoded_len(&reply) as usize > ctl::MAX_PAYLOAD {
        ctl::err(
            request_id,
            Code::RESOURCE_EXHAUSTED,
            "record list exceeds response limit",
        )
    } else {
        reply
    }
}

fn config_reload(shared: &mut Shared, request_id: u64) -> Response {
    let body = shared.reload_config();
    ctl::ok(
        request_id,
        ctl::ConfigResponse {
            reloaded: body.is_ok(),
            error: body.err().map(|e| e.to_string()).unwrap_or_default(),
            ..ctl::ConfigResponse::default()
        },
    )
}

fn config_show(shared: &mut Shared, request_id: u64) -> Response {
    ctl::ok(
        request_id,
        ctl::ConfigResponse {
            effective: effective_config(&shared.config),
            ..ctl::ConfigResponse::default()
        },
    )
}

/// A sanitized, secret-free rendering of the effective configuration
/// (plan section 11: `config show` returns the effective config, sanitized).
fn effective_config(config: &crate::core::config::Config) -> String {
    let mut out = String::with_capacity(256);
    for listener in &config.listeners {
        out.push_str(&format!(
            "listener {} {}\n",
            listener.addr,
            listener.proto_label()
        ));
    }
    out.push_str(&format!(
        "upstreams {} mode {}\n",
        config.upstream_servers.len(),
        config.upstream_mode.label()
    ));
    out.push_str(&format!(
        "store {} records-cap {}\n",
        config.store_path.display(),
        config.record_cap
    ));
    out.push_str(&format!("log-level {}\n", config.log_level.label()));
    out
}

fn storage_status(shared: &mut Shared, request_id: u64) -> Response {
    ctl::ok(
        request_id,
        ctl::StorageResponse {
            status: format!(
                "generation {} zones {} records {} commits {}",
                shared.cache.generation(),
                shared.cache.zones(),
                shared.cache.records(),
                shared.metrics.commits
            ),
            ..ctl::StorageResponse::default()
        },
    )
}

fn log_response(shared: &mut Shared, request_id: u64, req: &ctl::LogRequest) -> Response {
    if !req.level.is_empty() {
        let parsed = match req.level.to_ascii_lowercase().as_str() {
            "error" => Some(crate::core::config::LogLevel::Error),
            "warn" | "warning" => Some(crate::core::config::LogLevel::Warn),
            "info" => Some(crate::core::config::LogLevel::Info),
            "debug" => Some(crate::core::config::LogLevel::Debug),
            _ => None,
        };
        match parsed {
            Some(level) => shared.set_log_level(level),
            None => {
                return ctl::err(request_id, Code::INVALID_ARGUMENT, "unknown log level");
            }
        }
    }
    let level = shared.config.log_level.label().to_owned();
    let lines = shared
        .log
        .snapshot()
        .into_iter()
        .rev()
        .take(req.tail as usize)
        .rev()
        .map(|line| format!("{} {} {}", line.since_start_ms, line.level, line.message))
        .collect();
    ctl::ok(
        request_id,
        ctl::LogResponse {
            level,
            lines,
            ..ctl::LogResponse::default()
        },
    )
}

/// Builds the deferred reply for a parked request (commit completion path).
#[must_use]
pub fn parked_reply(request_id: u64, kind: ParkedKind) -> Response {
    let body: response::Body = match kind {
        ParkedKind::RecordPut | ParkedKind::RecordDelete => ctl::RecordResponse {
            changed: true,
            ..ctl::RecordResponse::default()
        }
        .into(),
        ParkedKind::ZonePut | ParkedKind::ZoneDelete => ctl::ZoneResponse {
            changed: true,
            ..ctl::ZoneResponse::default()
        }
        .into(),
    };
    ctl::ok(request_id, body)
}

fn zone_matches(zone: &str, name: &str) -> bool {
    let zone = zone.to_ascii_lowercase();
    let name = name.to_ascii_lowercase();
    name == zone
        || (name.ends_with(&zone)
            && name.as_bytes().get(name.len() - zone.len() - 1) == Some(&b'.'))
}

/// Turns `(zone, name)` into a fully-qualified lowercase owner name.
fn qualify(zone: &str, name: &str) -> String {
    let zone = zone.trim_end_matches('.').to_ascii_lowercase();
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() {
        return zone;
    }
    if name.ends_with(&zone) && zone.is_empty() {
        return name;
    }
    if !zone.is_empty() && zone_matches(&zone, &name) {
        return name;
    }
    if !zone.is_empty() {
        format!("{name}.{zone}")
    } else {
        name
    }
}

/// Encodes a `Message` reply from a `dnxtool query` answer set (host dev
/// helper; unused on the wire path).
#[expect(dead_code, reason = "unused helper fn encode_debug_reply")]
fn encode_debug_reply(message: &Message) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = message.encode(&mut out, 64 * 1024);
    out
}

const _KEEP: Option<Rcode> = None;
const _KEEP_RDATA: Option<RData> = None;

/// Keeps generated imports referenced for doc alignment.
const _KEEP_REQ: Option<CacheRequest> = None;
const _KEEP_CONF: Option<ConfigRequest> = None;
const _KEEP_STOR: Option<StorageRequest> = None;
const _KEEP_REQ2: Option<RecordRequest> = None;
const _KEEP_ZONE: Option<ZoneRequest> = None;
const _KEEP_RESP: Option<response::Body> = None;
