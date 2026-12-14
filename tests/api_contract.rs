//! HTTP and JSON contract tests (plan section 12, `tests/api_contract.rs`):
//! the parser, router, auth, DTO mapping and problem+json shapes.

use dnxpro::api::auth::{AuthVerdict, Scope, Tokens};
use dnxpro::api::handlers::{route, Render, Route};
use dnxpro::api::http::RequestParser;
use dnxpro::api::json::{self, Json};
use dnxpro::api::problem::problem;
use dnxpro::proto::control::request;
use dnxpro::proto::control::{ControlMessage as _, Request};

fn http_request(method: &str, target: &str, body: &[u8]) -> dnxpro::api::http::Request {
    let raw = format!(
        "{method} {target} HTTP/1.1\r\nHost: api\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut parser = RequestParser::default();
    let mut fed = raw.into_bytes();
    fed.extend_from_slice(body);
    parser.feed(&fed).expect("parse").expect("request")
}

#[test]
fn read_routes_reject_missing_tokens() {
    let tokens = Tokens {
        read: vec!["r".into()],
        admin: vec!["a".into()],
    };
    let request = http_request("GET", "/status", b"");
    let verdict = tokens.check(request.header("authorization"));
    assert_eq!(verdict, AuthVerdict::Missing);
    match route(&request, &verdict) {
        Route::Static { status, .. } => assert_eq!(status, 401, "unauthorized without token"),
        other => panic!("expected static route, got {other:?}"),
    }
}

#[test]
fn read_token_cannot_mutate() {
    let tokens = Tokens {
        read: vec!["r".into()],
        admin: vec![],
    };
    let request = http_request("PUT", "/zones/example.lan", br#"{"authoritative":true}"#);
    let verdict = tokens.check(Some("Bearer r"));
    assert_eq!(verdict, AuthVerdict::Granted(Scope::Read));
    match route(&request, &verdict) {
        Route::Static { status, .. } => assert_eq!(status, 403, "scope insufficient"),
        other => panic!("expected static route, got {other:?}"),
    }
}

#[test]
fn admin_token_can_put_zones_and_records() {
    let tokens = Tokens {
        read: vec![],
        admin: vec!["a".into()],
    };
    let request = http_request("PUT", "/zones/example.lan", b"{\"authoritative\":true}");
    let verdict = tokens.check(Some("Bearer a"));
    assert_eq!(verdict, AuthVerdict::Granted(Scope::Admin));
    match route(&request, &verdict) {
        Route::Control { request, render } => {
            let body = zone_put_of(&request).expect("zone put body");
            assert_eq!(render, Render::Empty);
            assert_eq!(body.zone, "example.lan");
            assert!(body.authoritative, "authoritative parsed from JSON");
        }
        other => panic!("expected control route, got {other:?}"),
    }

    let request = http_request(
        "PUT",
        "/zones/example.lan/records/www.example.lan",
        b"{\"type\":1,\"ttl\":600,\"rdata\":\"c0a80109\"}",
    );
    match route(&request, &verdict) {
        Route::Control { request, .. } => {
            let body = record_put_of(&request).expect("record put body");
            assert_eq!(body.name, "www.example.lan");
            assert_eq!(
                body.rdata,
                vec![vec![0xc0, 0xa8, 1, 9]],
                "hex rdata decoded"
            );
        }
        other => panic!("expected control route, got {other:?}"),
    }
}

fn zone_put_of(request: &Request) -> Option<dnxpro::proto::control::ZonePut> {
    match &request.body {
        Some(request::Body::Zone(zone)) => match &zone.op {
            Some(dnxpro::proto::control::zone_request::Op::Put(put)) => Some((**put).clone()),
            _ => None,
        },
        _ => None,
    }
}

fn record_put_of(request: &Request) -> Option<dnxpro::proto::control::RecordPut> {
    match &request.body {
        Some(request::Body::Record(record)) => match &record.op {
            Some(dnxpro::proto::control::record_request::Op::Put(put)) => Some((**put).clone()),
            _ => None,
        },
        _ => None,
    }
}

fn query_of(request: &Request) -> Option<dnxpro::proto::control::QueryRequest> {
    match &request.body {
        Some(request::Body::Query(query)) => Some((**query).clone()),
        _ => None,
    }
}

#[test]
fn query_route_builds_control_request() {
    let request = http_request("GET", "/query?name=www.example.lan&type=A", b"");
    match route(&request, &AuthVerdict::Granted(Scope::Read)) {
        Route::Control { request, render } => {
            assert_eq!(render, Render::Query);
            let body = query_of(&request).expect("query body");
            assert_eq!(body.name, "www.example.lan");
            assert_eq!(body.rtype, 1);
        }
        other => panic!("expected control route, got {other:?}"),
    }
}

#[test]
fn unknown_routes_return_problem_json() {
    let request = http_request("GET", "/nope", b"");
    match route(&request, &AuthVerdict::Granted(Scope::Read)) {
        Route::Static { status, body, .. } => {
            assert_eq!(status, 404);
            let text = String::from_utf8(body).expect("utf8");
            assert!(text.contains("\"title\":\"Not Found\""), "{text}");
        }
        other => panic!("expected static route, got {other:?}"),
    }
}

#[test]
fn bad_json_body_returns_400() {
    let request = http_request("PUT", "/zones/example.lan", b"{not-json");
    match route(&request, &AuthVerdict::Granted(Scope::Admin)) {
        Route::Static { status, .. } => assert_eq!(status, 400),
        other => panic!("expected static route, got {other:?}"),
    }
}

#[test]
fn json_codec_roundtrips_edge_values() {
    for text in [
        r#"{}"#,
        r#"{"a":[]}"#,
        r#"[1,2,3]"#,
        r#"{"x":"with \"escapes\" and unicode é"}"#,
        "0",
        "true",
    ] {
        let value = json::parse(text).expect("parse");
        let encoded = json::to_string(&value);
        let reparsed = json::parse(&encoded).expect("reparse");
        assert_eq!(reparsed, value, "text {text} encoded {encoded}");
    }
    // Depth cap.
    let deep = "[".repeat(40) + &"]".repeat(40);
    assert!(json::parse(&deep).is_err(), "depth over the cap rejected");
}

#[test]
fn problem_json_is_rfc9457_shaped() {
    let body = problem(429, "Too Many Requests", "slow down", "/stats");
    let parsed = json::parse(&String::from_utf8_lossy(&body)).expect("parse");
    assert_eq!(json::member_u64(&parsed, "status"), Some(429));
    assert_eq!(
        json::member_str(&parsed, "title"),
        Some("Too Many Requests")
    );
    assert_eq!(json::member_str(&parsed, "type"), Some("about:blank"));
    assert_eq!(json::member_str(&parsed, "instance"), Some("/stats"));
}

#[test]
fn http_parser_rejects_oversized_headers() {
    let mut parser = RequestParser::default();
    let big = format!("GET / HTTP/1.1\r\nX-Big: {}\r\n\r\n", "a".repeat(9000));
    let error = parser.feed(&big.into_bytes()).expect_err("over cap");
    assert!(
        matches!(error, dnxpro::api::http::HttpError::TooLarge),
        "got {error:?}"
    );
}

#[test]
fn keepalive_responses_carry_content_length() {
    let response = dnxpro::api::http::response(200, "OK", "application/json", b"{}", false);
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 200 OK"));
    assert!(text.contains("Content-Length: 2"), "{text}");
    assert!(text.contains("keep-alive"), "{text}");
}
