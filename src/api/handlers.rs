//! Route dispatch: HTTP method+path -> control request (plan section 12,
//! `api/handlers.rs`). The handlers build the typed control message; the
//! app in `api/mod.rs` performs the exchange and maps the reply to JSON.

use crate::api::auth::{AuthVerdict, Scope};
use crate::api::http::Request as HttpRequest;
use crate::api::json;
use crate::proto::control as ctl;
use crate::proto::control::{
    request, CacheRequest, QueryRequest, RecordDelete, RecordList, RecordPut, RecordRequest,
    Request, ShutdownRequest, StatsRequest, StatusRequest, ZoneDelete, ZonePut, ZoneRequest,
};

/// What one route decided.
#[derive(Debug)]
pub enum Route {
    /// Serve a static response directly (auth problems, 405s).
    Static {
        /// HTTP status.
        status: u16,
        /// Reason phrase.
        reason: &'static str,
        /// Body (problem+json or empty).
        body: Vec<u8>,
    },
    /// Exchange one control request; the response kind selects the JSON
    /// rendering in `dto.rs`.
    Control {
        /// The typed control request.
        request: Request,
        /// How to render the reply.
        render: Render,
    },
}

/// Reply rendering selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Render {
    /// `ctl::StatusResponse`.
    Status,
    /// `ctl::StatsResponse`.
    Stats,
    /// `ctl::CacheResponse` (stat or flush).
    Cache,
    /// `ctl::ZoneResponse`.
    ZoneList,
    /// `ctl::RecordResponse`.
    RecordList,
    /// `ctl::UpstreamResponse`.
    UpstreamList,
    /// `ctl::QueryResponse`.
    Query,
    /// `ctl::ConfigResponse`.
    Config,
    /// Empty body (204-style).
    Empty,
}

/// Authorize and route one request.
#[must_use]
pub fn route(request: &HttpRequest, auth: &AuthVerdict) -> Route {
    if denied(auth, Scope::Read) {
        return auth_denied(auth);
    }
    let path = percent_decode(request.path());
    let method = request.method.as_str();
    match (method, path.as_str()) {
        ("GET", "/status") => read_route(auth, StatusRequest::default().into(), Render::Status),
        ("GET", "/stats") => read_route(auth, StatsRequest::default().into(), Render::Stats),
        ("GET", "/cache") => read_route(
            auth,
            CacheRequest {
                op: ctl::cache_request::Op::STAT.into(),
                ..CacheRequest::default()
            }
            .into(),
            Render::Cache,
        ),
        ("POST", "/cache/flush") => admin_route(
            auth,
            CacheRequest {
                op: ctl::cache_request::Op::FLUSH.into(),
                ..CacheRequest::default()
            }
            .into(),
            Render::Cache,
        ),
        ("GET", "/zones") => read_route(
            auth,
            ZoneRequest {
                op: Some(ctl::ZoneList::default().into()),
                ..ZoneRequest::default()
            }
            .into(),
            Render::ZoneList,
        ),
        ("GET", "/upstreams") => read_route(
            auth,
            ctl::UpstreamRequest::default().into(),
            Render::UpstreamList,
        ),
        ("POST", "/config/reload") => admin_route(
            auth,
            ctl::ConfigRequest {
                op: ctl::config_request::Op::RELOAD.into(),
                ..ctl::ConfigRequest::default()
            }
            .into(),
            Render::Config,
        ),
        ("POST", "/shutdown") => {
            admin_route(auth, ShutdownRequest::default().into(), Render::Empty)
        }
        ("GET", "/query") => query_route(request, auth),
        _ => {
            let segments: Vec<_> = path.split('/').collect();
            match (method, segments.as_slice()) {
                (_, ["", "zones", "", ..]) | (_, ["", "zones", _, "records", ""]) => {
                    bad_request("zone and record name required")
                }
                ("PUT", ["", "zones", zone]) => zone_put(request, zone, auth),
                ("DELETE", ["", "zones", zone]) => zone_delete(zone, auth),
                ("GET", ["", "zones", zone, "records"]) => records_list(zone, auth),
                ("PUT", ["", "zones", zone, "records", name]) => {
                    record_put(request, zone, name, auth)
                }
                ("DELETE", ["", "zones", zone, "records", name]) => {
                    record_delete(request, zone, name, auth)
                }
                _ => Route::Static {
                    status: 404,
                    reason: "Not Found",
                    body: crate::api::problem::problem(
                        404,
                        "Not Found",
                        "unknown route; see docs/openapi.yaml",
                        &path,
                    ),
                },
            }
        }
    }
}

fn ctl_request(body: request::Body) -> Request {
    Request {
        protocol_version: ctl::PROTOCOL_VERSION,
        request_id: 0,
        body: Some(body),
        ..Request::default()
    }
}

fn read_route(auth: &AuthVerdict, body: request::Body, render: Render) -> Route {
    if denied(auth, Scope::Read) {
        return auth_denied(auth);
    }
    Route::Control {
        request: ctl_request(body),
        render,
    }
}

fn admin_route(auth: &AuthVerdict, body: request::Body, render: Render) -> Route {
    if denied(auth, Scope::Admin) {
        return auth_denied(auth);
    }
    Route::Control {
        request: ctl_request(body),
        render,
    }
}

fn denied(auth: &AuthVerdict, need: Scope) -> bool {
    match auth {
        AuthVerdict::Granted(scope) => !scope.allows(need),
        _ => true,
    }
}

fn auth_denied(auth: &AuthVerdict) -> Route {
    let (status, detail) = match auth {
        AuthVerdict::Missing => (401, "Authorization header required"),
        AuthVerdict::Invalid => (401, "invalid bearer token"),
        AuthVerdict::Granted(_) => (403, "token scope insufficient"),
    };
    Route::Static {
        status,
        reason: "Unauthorized",
        body: crate::api::problem::problem(status, "Unauthorized", detail, ""),
    }
}

fn query_route(request: &HttpRequest, auth: &AuthVerdict) -> Route {
    if denied(auth, Scope::Read) {
        return auth_denied(auth);
    }
    let query = request.query();
    let mut name = String::new();
    let mut rtype = 1u32;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        match key {
            "name" => name = percent_decode(value),
            "type" => {
                let Some(number) = type_number(&percent_decode(value)) else {
                    return bad_request("invalid type");
                };
                rtype = number;
            }
            _ => {}
        }
    }
    if name.is_empty() || name.len() > 255 {
        return Route::Static {
            status: 400,
            reason: "Bad Request",
            body: crate::api::problem::problem(
                400,
                "Bad Request",
                "query requires name and optional type",
                "/query",
            ),
        };
    }
    let body = QueryRequest {
        name,
        rtype,
        ..QueryRequest::default()
    };
    Route::Control {
        request: ctl_request(body.into()),
        render: Render::Query,
    }
}

fn zone_put(request: &HttpRequest, zone: &str, auth: &AuthVerdict) -> Route {
    if denied(auth, Scope::Admin) {
        return auth_denied(auth);
    }
    let zone = zone.to_owned();
    if zone.is_empty() {
        return bad_request("zone name required");
    }
    let body = match json::parse(&String::from_utf8_lossy(&request.body)) {
        Ok(value) => value,
        Err(_) => return bad_request("invalid JSON body"),
    };
    let zone_put = ZonePut {
        zone,
        authoritative: json::member_bool(&body, "authoritative").unwrap_or(false),
        expected_generation: 0,
        ..ZonePut::default()
    };
    admin_route(
        auth,
        ZoneRequest {
            op: Some(zone_put.into()),
            ..ZoneRequest::default()
        }
        .into(),
        Render::Empty,
    )
}

fn zone_delete(zone: &str, auth: &AuthVerdict) -> Route {
    if denied(auth, Scope::Admin) {
        return auth_denied(auth);
    }
    let zone = zone.to_owned();
    if zone.is_empty() {
        return bad_request("zone name required");
    }
    let zone_delete = ZoneDelete {
        zone,
        expected_generation: 0,
        ..ZoneDelete::default()
    };
    admin_route(
        auth,
        ZoneRequest {
            op: Some(zone_delete.into()),
            ..ZoneRequest::default()
        }
        .into(),
        Render::Empty,
    )
}

fn records_list(zone: &str, auth: &AuthVerdict) -> Route {
    let list = RecordList {
        zone: zone.to_owned(),
        ..RecordList::default()
    };
    read_route(
        auth,
        RecordRequest {
            op: Some(list.into()),
            ..RecordRequest::default()
        }
        .into(),
        Render::RecordList,
    )
}

fn record_put(request: &HttpRequest, zone: &str, name: &str, auth: &AuthVerdict) -> Route {
    if denied(auth, Scope::Admin) {
        return auth_denied(auth);
    }
    let body = match json::parse(&String::from_utf8_lossy(&request.body)) {
        Ok(value) => value,
        Err(_) => return bad_request("invalid JSON body"),
    };
    let Some(rtype) = json::member_u64(&body, "type") else {
        return bad_request("record body requires type");
    };
    let Some(rdata) = json::member_str(&body, "rdata") else {
        return bad_request("record body requires rdata (hex)");
    };
    let rdata = match hex_decode(rdata) {
        Some(bytes) => bytes,
        None => return bad_request("rdata must be hex"),
    };
    if rdata.is_empty() || rdata.len() > 64 * 1024 {
        return bad_request("rdata length out of range");
    }
    let Ok(rtype) = u16::try_from(rtype) else {
        return bad_request("invalid type");
    };
    let ttl = if json::member(&body, "ttl").is_none() {
        300
    } else {
        let Some(ttl) = json::member_u64(&body, "ttl").and_then(|n| u32::try_from(n).ok()) else {
            return bad_request("invalid ttl");
        };
        ttl
    };
    let record = RecordPut {
        zone: zone.to_owned(),
        name: name.to_owned(),
        rtype: u32::from(rtype),
        rclass: 1,
        ttl,
        rdata: vec![rdata],
        expected_generation: 0,
        ..RecordPut::default()
    };
    admin_route(
        auth,
        RecordRequest {
            op: Some(record.into()),
            ..RecordRequest::default()
        }
        .into(),
        Render::Empty,
    )
}

fn record_delete(request: &HttpRequest, zone: &str, name: &str, auth: &AuthVerdict) -> Route {
    if denied(auth, Scope::Admin) {
        return auth_denied(auth);
    }
    let mut rtype = 1u32;
    for pair in request.query().split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key == "type" {
            let Some(number) = type_number(&percent_decode(value)) else {
                return bad_request("invalid type");
            };
            rtype = number;
        }
    }
    let record = RecordDelete {
        zone: zone.to_owned(),
        name: name.to_owned(),
        rtype,
        rclass: 1,
        expected_generation: 0,
        ..RecordDelete::default()
    };
    admin_route(
        auth,
        RecordRequest {
            op: Some(record.into()),
            ..RecordRequest::default()
        }
        .into(),
        Render::Empty,
    )
}

fn bad_request(detail: &str) -> Route {
    Route::Static {
        status: 400,
        reason: "Bad Request",
        body: crate::api::problem::problem(400, "Bad Request", detail, ""),
    }
}

fn type_number(text: &str) -> Option<u32> {
    match text.to_ascii_uppercase().as_str() {
        "A" => Some(1),
        "NS" => Some(2),
        "CNAME" => Some(5),
        "PTR" => Some(12),
        "MX" => Some(15),
        "TXT" => Some(16),
        "AAAA" => Some(28),
        "SRV" => Some(33),
        "ANY" => Some(255),
        other => other.parse::<u16>().ok().map(u32::from),
    }
}

fn percent_decode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch == '%' {
            let hex: String = chars.by_ref().take(2).collect();
            if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                out.push(byte as char);
                continue;
            }
        }
        out.push(ch);
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let hex: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if hex.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().chunks(2) {
        let byte = u8::from_str_radix(core::str::from_utf8(pair).ok()?, 16).ok()?;
        out.push(byte);
    }
    Some(out)
}

#[test]
fn authorize_before_body_validation_and_reject_invalid_targets() {
    let read = AuthVerdict::Granted(Scope::Read);
    let admin = AuthVerdict::Granted(Scope::Admin);
    for (method, target, auth, expected) in [
        ("GET", "/query", AuthVerdict::Missing, 401),
        ("PUT", "/zones/example", read, 403),
        ("PUT", "/zones/example/records/www", read, 403),
        ("POST", "/cache/flush", read, 403),
        ("GET", "/zones//records", admin, 400),
        ("GET", "/zones/x/records-extra", admin, 404),
        ("DELETE", "/zones/x/records/name?type=bad", admin, 400),
        ("GET", "/query?name=x&type=65536", admin, 400),
    ] {
        let request = HttpRequest {
            method: method.into(),
            target: target.into(),
            body: b"{".to_vec(),
            ..HttpRequest::default()
        };
        assert!(
            matches!(route(&request,&auth),Route::Static{status,..} if status==expected),
            "{method} {target} expected {expected}"
        );
    }
}
