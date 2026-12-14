//! Control-plane integration tests over a real unix socket: status, record
//! mutation through peer-credential authorization, generation conflicts and
//! the deferred rules surface.

#![allow(clippy::expect_used, clippy::unwrap_used)]
use std::path::{Path, PathBuf};
use std::time::Duration;

use dnxpro::core::config::Config;
use dnxpro::core::control::{call, PROTOCOL_VERSION};
use dnxpro::core::server::Server;
use dnxpro::proto::control::{self as pb, request, response, RecordRequest, Request};

fn effective_gid() -> u32 {
    let status = std::fs::read_to_string("/proc/self/status").expect("proc status");
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Gid:") {
            if let Some(gid) = rest.split_whitespace().nth(1) {
                return gid.parse().expect("gid number");
            }
        }
    }
    panic!("Gid line missing");
}

fn start(dir: &Path) -> (Server, PathBuf) {
    let gid = effective_gid();
    let socket = dir.join("control.sock");
    let toml = format!(
        r#"
[server]
listen = ["127.0.0.1:0"]
control_socket = "{socket}"
workers = 2
max_inflight = 16
udp_recv_slots = 4
domain_needed = false
bogus_priv = false

[acl]
allow = ["127.0.0.0/8"]

[storage]
path = "{store}"

[storage.commit]
max_commits_per_minute = 0

[local]
hosts_files = []

[control]
admin_gids = [{gid}]
"#,
        socket = socket.display(),
        store = dir.join("store").display(),
    );
    let config = Config::from_toml_str(&toml).expect("config");
    let server = Server::start(config, dir.join("dnxpro.toml")).expect("server");
    (server, socket)
}

fn rpc(socket: &Path, body: request::Body) -> pb::Response {
    let request = Request {
        protocol_version: PROTOCOL_VERSION,
        request_id: 7,
        body: Some(body),
        ..Default::default()
    };
    call(socket, &request, Duration::from_secs(5)).expect("control call")
}

fn record_request(action: pb::record_request::Action, record: pb::Record) -> request::Body {
    request::Body::Record(Box::new(RecordRequest {
        action: Some(action.into()),
        record: Some(record).into(),
        ..Default::default()
    }))
}

fn sample_record(name: &str, rdata: &str) -> pb::Record {
    pb::Record {
        name: name.to_owned(),
        rtype: 1,
        class: 1,
        ttl: 120,
        rdata: vec![rdata.to_owned()],
        ..Default::default()
    }
}

#[test]
fn status_round_trip_reports_ready_and_tier() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (server, socket) = start(dir.path());
    let response = rpc(&socket, request::Body::Status(Box::default()));
    assert_eq!(response.status.code, pb::StatusCode::OK);
    let Some(response::Body::StatusResponse(body)) = response.body else {
        panic!("expected status body");
    };
    assert!(body.ready);
    assert!(!body.io_uring_tier.is_empty());
    assert_eq!(body.listeners.len(), 1);
    server.stop().expect("stop");
}

#[test]
fn record_mutation_round_trip_and_generation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (server, socket) = start(dir.path());

    let put = rpc(
        &socket,
        record_request(
            pb::record_request::Action::Put,
            sample_record("www.example.lan", "192.0.2.5"),
        ),
    );
    assert_eq!(put.status.code, pb::StatusCode::OK);

    let get = rpc(
        &socket,
        record_request(
            pb::record_request::Action::Get,
            sample_record("www.example.lan", ""),
        ),
    );
    let Some(response::Body::Record(body)) = get.body else {
        panic!("expected record body");
    };
    assert_eq!(body.records.len(), 1);
    assert_eq!(body.records[0].rdata[0], "192.0.2.5");
    assert_eq!(body.generation, 1);

    // Stale expected generation must be a precondition failure (412-class).
    let stale = Request {
        protocol_version: PROTOCOL_VERSION,
        request_id: 8,
        body: Some(request::Body::Record(Box::new(RecordRequest {
            action: Some(pb::record_request::Action::Put.into()),
            record: Some(sample_record("www.example.lan", "192.0.2.9")).into(),
            expected_generation: None,
            ..Default::default()
        }))),
        ..Default::default()
    };
    // Explicit zero must conflict once the generation advances.
    let mut stale_body = stale.body.expect("body");
    if let request::Body::Record(inner) = &mut stale_body {
        inner.expected_generation = Some(0);
    }
    let stale_request = Request {
        body: Some(stale_body),
        ..stale
    };
    let conflict = call(&socket, &stale_request, Duration::from_secs(5)).expect("conflict call");
    assert_eq!(conflict.status.code, pb::StatusCode::FAILED_PRECONDITION);

    let delete = rpc(
        &socket,
        record_request(
            pb::record_request::Action::Delete,
            sample_record("www.example.lan", ""),
        ),
    );
    assert_eq!(delete.status.code, pb::StatusCode::OK);
    server.stop().expect("stop");
}

#[test]
fn rules_are_explicitly_unimplemented() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (server, socket) = start(dir.path());
    let response = rpc(&socket, request::Body::Rule(Box::default()));
    assert_eq!(response.status.code, pb::StatusCode::UNIMPLEMENTED);
    server.stop().expect("stop");
}

#[test]
fn protocol_version_mismatch_is_reported() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (server, socket) = start(dir.path());
    let request = Request {
        protocol_version: 99,
        request_id: 1,
        body: Some(request::Body::Status(Box::default())),
        ..Default::default()
    };
    let response = call(&socket, &request, Duration::from_secs(5)).expect("call");
    assert_eq!(response.status.code, pb::StatusCode::UNSUPPORTED_VERSION);
    server.stop().expect("stop");
}
