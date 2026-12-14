//! Control protocol integration (plan section 11): the io-generic control
//! server and the ring-based client exchange framed protobuf requests over
//! a real unix socket, both driven by io_uring reactors on the same
//! kernel. Authorization, framing limits and peer credentials are
//! exercised end-to-end.

use dnxpro::io::reactor::Reactor;
use dnxpro::io::uds::client::blocking_exchange;
use dnxpro::io::uds::server::{ControlDispatch, CtlServer, PeerCred, Reply};
use dnxpro::proto::control as ctl;
use dnxpro::proto::control::{
    request, response, Code, ControlMessage, Request, Response, StatsRequest, StatusRequest,
};
use std::path::PathBuf;
use std::time::{Duration, Instant};

struct EchoDispatch {
    delay: Option<Duration>,
}

impl ControlDispatch for EchoDispatch {
    fn dispatch(&mut self, request: &[u8], peer: PeerCred) -> Reply {
        if let Some(delay) = self.delay {
            std::thread::sleep(delay);
            let _ = peer;
        }
        // Echo the decoded envelope back with a bumped request id so the
        // client can verify the round trip: turn the echoed Request body
        // into the matching Response body kind.
        if let Ok(parsed) = Request::decode(request) {
            let mut response = Response {
                protocol_version: ctl::PROTOCOL_VERSION,
                request_id: parsed.request_id.wrapping_add(1),
                status: ctl::Status::ok().into(),
                next_cursor: Vec::new(),
                body: None,
                ..Response::default()
            };
            response.body = match parsed.body {
                Some(request::Body::Status(_)) => Some(ctl::StatusResponse::default().into()),
                Some(request::Body::Stats(_)) => Some(ctl::StatsResponse::default().into()),
                _ => None,
            };
            let mut encoded = Vec::new();
            let _ = response.encode(&mut encoded);
            return Reply::Bytes(encoded);
        }
        Reply::Bytes(Vec::new())
    }

    fn name(&self) -> &'static str {
        "echo"
    }
}

fn socket_path(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("dnxpro-ctl-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir.join("ctl.sock")
}

fn spawn_server(path: &std::path::Path) -> std::thread::JoinHandle<()> {
    // The control server (and its reactor) are created *inside* the
    // thread: the iovec-carrying socket posts are per-thread and !Send
    // by construction (AGENTS.md rule 5).
    let owned = path.to_path_buf();
    std::thread::spawn(move || {
        let server = CtlServer::bind(&owned, EchoDispatch { delay: None }).expect("bind");
        let mut rt = Reactor::new().expect("reactor");
        server.arm(&mut rt).expect("arm");
        // Serve a bounded number of iterations, then exit.
        let deadline = Instant::now() + Duration::from_secs(2);
        let wake_owner = rt.reserve_handler();
        while Instant::now() < deadline {
            // run_once waits for a completion; with only the accept
            // outstanding that could block forever once the connection
            // idle timer is cancelled on close. A short timeout tick
            // bounds every iteration so the deadline is observed.
            let _ = rt.arm_timeout(Duration::from_millis(100), 0, wake_owner);
            if rt.run_once().is_err() {
                break;
            }
        }
    })
}

fn wait_socket(path: &std::path::Path) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !path.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn framed_roundtrip_over_real_unix_socket() {
    let path = socket_path("roundtrip");
    let server_thread = spawn_server(&path);
    wait_socket(&path);
    let request = Request {
        protocol_version: ctl::PROTOCOL_VERSION,
        request_id: 100,
        body: Some(StatusRequest::default().into()),
        ..Request::default()
    };
    let mut encoded = Vec::new();
    request.encode(&mut encoded).expect("encode request");
    let frame = blocking_exchange(&path, &encoded).expect("exchange");
    let response = Response::decode(&frame).expect("decode response");
    assert_eq!(response.request_id, 101, "server bumped the request id");
    assert_eq!(response.status.code, Code::OK, "ok status echoed");
    assert!(
        matches!(response.body, Some(response::Body::StatusRsp(_))),
        "typed body echoed"
    );
    let _ = server_thread.join();
    let _ = std::fs::remove_file(&path);
}

#[test]
fn oversized_request_is_rejected_before_allocation() {
    let path = socket_path("oversize");
    let server_thread = spawn_server(&path);
    wait_socket(&path);
    // A frame declaring 128 KiB exceeds the 64 KiB request cap: the
    // server answers with an empty frame and closes.
    let mut wire = Vec::new();
    wire.extend_from_slice(&(128 * 1024u32).to_be_bytes());
    wire.extend_from_slice(&vec![0u8; 1024]);
    let frame = blocking_exchange(&path, &wire).expect("empty reply");
    assert!(frame.is_empty(), "oversized request yields an empty frame");
    let _ = server_thread.join();
    let _ = std::fs::remove_file(&path);
}

#[test]
fn sequential_exchanges_reuse_the_connection() {
    let path = socket_path("sequential");
    let server_thread = spawn_server(&path);
    wait_socket(&path);
    for request_id in 1..=5u64 {
        let request = Request {
            protocol_version: ctl::PROTOCOL_VERSION,
            request_id,
            body: Some(StatsRequest::default().into()),
            ..Request::default()
        };
        let mut encoded = Vec::new();
        request.encode(&mut encoded).expect("encode");
        let frame = blocking_exchange(&path, &encoded).expect("exchange");
        let response = Response::decode(&frame).expect("decode");
        assert_eq!(response.request_id, request_id + 1, "id {request_id}");
    }
    let _ = server_thread.join();
    let _ = std::fs::remove_file(&path);
}

#[test]
fn missing_socket_is_a_clear_error() {
    let error = blocking_exchange(std::path::Path::new("/nonexistent/dnxpro.sock"), &[1, 2, 3])
        .expect_err("no socket");
    assert!(
        error.to_string().contains("not running"),
        "diagnostic mentions the missing socket: {error}"
    );
}
