//! Route dispatch: HTTP method+path -> control request (plan section 12,
//! `api/handlers.rs`). The handlers build the typed control message; the
//! app in `api/mod.rs` performs the exchange and maps the reply to JSON.
//!
//! The router is deliberately hyper-agnostic: it sees a borrowed
//! [`RequestView`] view (method, path, query, body) that `api/http.rs`
//! fills from hyper's request parts, so the routing rules stay unit
//! testable without sockets.

use crate::api::auth::{AuthVerdict, Scope};
use crate::api::json;
use crate::proto::control as ctl;
use crate::proto::control::{
    request, CacheRequest, QueryRequest, RecordDelete, RecordList, RecordPut, RecordRequest,
    Request, ShutdownRequest, StatsRequest, StatusRequest, ZoneDelete, ZonePut, ZoneRequest,
};
use hyper::http::StatusCode;

/// One HTTP request as the router sees it (borrowed hyper parts).
#[derive(Debug, Clone, Copy)]
pub struct RequestView<'a> {
    /// HTTP method text (`GET`, `PUT`, ...).
    pub method: &'a str,
    /// Request target path (query stripped, still percent-encoded).
    pub target_path: &'a str,
    /// Raw query string (empty when absent).
    pub query: &'a str,
    /// Collected request body bytes.
    pub body: &'a [u8],
}

/// What one route decided.
#[derive(Debug)]
pub enum Route {
    /// Serve a static response directly (auth problems, 405s).
    Static {
        /// HTTP status.
        status: StatusCode,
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
pub fn route(request: &RequestView<'_>, auth: &AuthVerdict) -> Route {
    if denied(auth, Scope::Read) {
        return auth_denied(auth);
    }
    let path = percent_decode(request.target_path);
    let method = request.method;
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
                ("PUT", ["", "zones", zone]) => zone_put(request.body, zone, auth),
                ("DELETE", ["", "zones", zone]) => zone_delete(zone, auth),
                ("GET", ["", "zones", zone, "records"]) => records_list(zone, auth),
                ("PUT", ["", "zones", zone, "records", name]) => {
                    record_put(request.body, zone, name, auth)
                }
                ("DELETE", ["", "zones", zone, "records", name]) => {
                    record_delete(request.query, zone, name, auth)
                }
                _ => problem_route(
                    StatusCode::NOT_FOUND,
                    "unknown route; see docs/openapi.yaml",
                    &path,
                ),
            }
        }
    }
}

fn problem_route(status: StatusCode, detail: &str, instance: &str) -> Route {
    Route::Static {
        status,
        body: crate::api::problem::problem(
            status.as_u16(),
            status.canonical_reason().unwrap_or("Error"),
            detail,
            instance,
        ),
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
        AuthVerdict::Missing => (StatusCode::UNAUTHORIZED, "Authorization header required"),
        AuthVerdict::Invalid => (StatusCode::UNAUTHORIZED, "invalid bearer token"),
        AuthVerdict::Granted(_) => (StatusCode::FORBIDDEN, "token scope insufficient"),
    };
    problem_route(status, detail, "")
}

fn query_route(request: &RequestView<'_>, auth: &AuthVerdict) -> Route {
    if denied(auth, Scope::Read) {
        return auth_denied(auth);
    }
    let mut name = String::new();
    let mut rtype = 1u32;
    for pair in request.query.split('&') {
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
        return problem_route(
            StatusCode::BAD_REQUEST,
            "query requires name and optional type",
            "/query",
        );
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

fn zone_put(body_bytes: &[u8], zone: &str, auth: &AuthVerdict) -> Route {
    if denied(auth, Scope::Admin) {
        return auth_denied(auth);
    }
    let zone = zone.to_owned();
    if zone.is_empty() {
        return bad_request("zone name required");
    }
    let body = match json::parse(&String::from_utf8_lossy(body_bytes)) {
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

fn record_put(body_bytes: &[u8], zone: &str, name: &str, auth: &AuthVerdict) -> Route {
    if denied(auth, Scope::Admin) {
        return auth_denied(auth);
    }
    let body = match json::parse(&String::from_utf8_lossy(body_bytes)) {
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

fn record_delete(query: &str, zone: &str, name: &str, auth: &AuthVerdict) -> Route {
    if denied(auth, Scope::Admin) {
        return auth_denied(auth);
    }
    let mut rtype = 1u32;
    for pair in query.split('&') {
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
    problem_route(StatusCode::BAD_REQUEST, detail, "")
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

#[cfg(test)]
mod tests {
    use super::*;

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
            let (path, query) = match target.split_once('?') {
                Some((path, query)) => (path, query),
                None => (target, ""),
            };
            let request = RequestView {
                method,
                target_path: path,
                query,
                body: b"{",
            };
            assert!(
                matches!(route(&request, &auth), Route::Static { status, .. } if status.as_u16() == expected),
                "{method} {target} expected {expected}"
            );
        }
    }
}
