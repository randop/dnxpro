//! End-to-end hyper tests (plan section 12, `tests/api_http.rs`): a real
//! `dnxapi` reactor serving hyper HTTP/1.1 on loopback, backed by a fake
//! control-socket server that answers with typed proto responses.
//! Covers what hyper now owns: parsing, keep-alive, the automatic
//! `Date` header, header/body caps and malformed-input rejection.

use dnxpro::api::auth::Tokens;
use dnxpro::api::{ApiApp, ApiConfig};
use dnxpro::io::reactor::Reactor;
use dnxpro::io::uds::frame::encode_frame;
use dnxpro::proto::control::{self, request, ControlMessage as _, Request, Response};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind probe")
        .local_addr()
        .expect("probe addr")
        .port()
}

fn ctl_path_for(port: u16) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "dnxpro-api-http-test-{}-{port}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    path
}

fn fake_reply(request: &Request) -> Response {
    let body = match &request.body {
        Some(request::Body::Status(_)) => Some(control::response::Body::StatusRsp(Box::new(
            control::StatusResponse {
                version: "9.9-test".into(),
                uptime_ms: 42,
                generation: 3,
                zones: 1,
                records: 2,
                ring_tier: "A".into(),
                in_flight: 0,
                ..control::StatusResponse::default()
            },
        ))),
        Some(request::Body::Cache(_)) => Some(control::response::Body::Cache(Box::new(
            control::CacheResponse {
                zones: 1,
                records: 2,
                total_bytes: 128,
                generation: 3,
                ..control::CacheResponse::default()
            },
        ))),
        Some(request::Body::Zone(_)) => Some(control::response::Body::Zone(Box::new(
            control::ZoneResponse {
                zones: vec![control::ZoneInfo {
                    zone: "example.lan".into(),
                    authoritative: true,
                    records: 2,
                    ..control::ZoneInfo::default()
                }],
                ..control::ZoneResponse::default()
            },
        ))),
        Some(request::Body::Query(query)) => Some(control::response::Body::Query(Box::new(
            control::QueryResponse {
                rcode: 0,
                answers: vec![control::QueryAnswer {
                    name: query.name.clone(),
                    rtype: query.rtype,
                    ttl: 60,
                    rdata: vec![192, 0, 2, 1],
                    ..control::QueryAnswer::default()
                }],
                from_local: true,
                elapsed_us: 5,
                ..control::QueryResponse::default()
            },
        ))),
        Some(request::Body::Record(_)) => Some(control::response::Body::Record(Box::new(
            control::RecordResponse {
                records: vec![control::RecordInfo {
                    name: "www.example.lan".into(),
                    rtype: 1,
                    rclass: 1,
                    ttl: 60,
                    rdata: vec![vec![192, 168, 1, 9]],
                    ..control::RecordInfo::default()
                }],
                changed: true,
                ..control::RecordResponse::default()
            },
        ))),
        Some(request::Body::Stats(_)) => Some(control::response::Body::Stats(Box::new(
            control::StatsResponse {
                counters: vec![control::KV {
                    key: "forwarded".into(),
                    value: 3,
                    ..control::KV::default()
                }],
                ..control::StatsResponse::default()
            },
        ))),
        Some(request::Body::Upstream(_)) => Some(control::response::Body::Upstream(Box::new(
            control::UpstreamResponse::default(),
        ))),
        Some(request::Body::Config(_)) => Some(control::response::Body::Config(Box::new(
            control::ConfigResponse {
                reloaded: true,
                ..control::ConfigResponse::default()
            },
        ))),
        _ => None,
    };
    Response {
        protocol_version: control::PROTOCOL_VERSION,
        request_id: request.request_id,
        body,
        ..Response::default()
    }
}

fn spawn_fake_ctl(path: PathBuf) {
    let listener = UnixListener::bind(&path).expect("bind fake ctl socket");
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        loop {
            let mut len_buf = [0u8; 4];
            if stream.read_exact(&mut len_buf).is_err() {
                return;
            }
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut payload = vec![0u8; len];
            if stream.read_exact(&mut payload).is_err() {
                return;
            }
            let Ok(request) = Request::decode(&payload) else {
                return;
            };
            let response = fake_reply(&request);
            let mut wire = Vec::new();
            let _ = response.encode(&mut wire);
            let mut frame = Vec::new();
            encode_frame(&wire, &mut frame);
            if stream.write_all(&frame).is_err() {
                return;
            }
        }
    });
}

fn spawn_fake_ctl_silent(path: PathBuf) {
    let listener = UnixListener::bind(&path).expect("bind silent ctl socket");
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        // Accept and hold: never reply, so the exchange deadline fires.
        let mut sink = [0u8; 4096];
        while stream.read(&mut sink).is_ok_and(|n| n > 0) {}
    });
}

fn spawn_api(port: u16, ctl_path: PathBuf, tokens: Tokens) {
    std::thread::spawn(move || {
        let mut rt = Reactor::new().expect("ring setup on host kernel");
        let config = ApiConfig {
            listen: SocketAddr::from(([127, 0, 0, 1], port)),
            control_path: ctl_path,
            tokens,
            debug: false,
        };
        ApiApp::new(&mut rt, config).expect("dnxapi startup");
        loop {
            rt.run_once().expect("reactor iteration");
        }
    });
}

fn start(tokens: Tokens) -> u16 {
    start_mode(tokens, false)
}

fn start_mode(tokens: Tokens, silent_ctl: bool) -> u16 {
    let port = free_port();
    let ctl_path = ctl_path_for(port);
    if silent_ctl {
        spawn_fake_ctl_silent(ctl_path.clone());
    } else {
        spawn_fake_ctl(ctl_path.clone());
    }
    spawn_api(port, ctl_path, tokens);
    // Wait until the listener accepts.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return port;
        }
        assert!(Instant::now() < deadline, "dnxapi did not start listening");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn response_complete(buf: &[u8]) -> bool {
    let text = String::from_utf8_lossy(buf);
    let Some(head_end) = text.find("\r\n\r\n") else {
        return false;
    };
    let head = &text[..head_end];
    let Some(len) = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.eq_ignore_ascii_case("content-length") {
            value.trim().parse::<usize>().ok()
        } else {
            None
        }
    }) else {
        return false;
    };
    buf.len() >= head_end + 4 + len
}

fn read_response(stream: &mut TcpStream) -> Vec<u8> {
    stream
        .set_read_timeout(Some(Duration::from_millis(300)))
        .expect("set read timeout");
    let mut buf = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mut chunk = [0u8; 4096];
        match stream.read(&mut chunk) {
            Ok(0) => break, // closed
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if response_complete(&buf) {
                    break;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if response_complete(&buf) || Instant::now() >= deadline {
                    break;
                }
            }
            Err(_) => break,
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    buf
}

fn status_of(buf: &[u8]) -> Option<u16> {
    let text = String::from_utf8_lossy(buf);
    text.lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
}

fn request(port: u16, raw: &str) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to dnxapi");
    stream.write_all(raw.as_bytes()).expect("write request");
    read_response(&mut stream)
}

#[test]
fn hyper_serves_status_zones_query_and_keepalive() {
    let port = start(Tokens::default());
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to dnxapi");

    stream
        .write_all(b"GET /status HTTP/1.1\r\nHost: api\r\n\r\n")
        .expect("write status request");
    let first = read_response(&mut stream);
    let text = String::from_utf8_lossy(&first).into_owned();
    assert_eq!(status_of(&first), Some(200), "response: {text}");
    assert!(text.contains("\"version\":\"9.9-test\""), "{text}");
    assert!(
        text.to_lowercase().contains("\ndate:"),
        "hyper adds Date: {text}"
    );
    assert!(
        text.to_lowercase().contains("server: dnxapi"),
        "server header: {text}"
    );
    assert!(
        text.to_lowercase().contains("content-length:"),
        "framed response: {text}"
    );

    // Keep-alive: a second request on the same connection.
    stream
        .write_all(b"GET /zones HTTP/1.1\r\nHost: api\r\n\r\n")
        .expect("write zones request");
    let second = read_response(&mut stream);
    let text = String::from_utf8_lossy(&second).into_owned();
    assert_eq!(status_of(&second), Some(200), "response: {text}");
    assert!(text.contains("example.lan"), "{text}");

    // And a control-backed query.
    let third = request(
        port,
        "GET /query?name=www.example.lan&type=A HTTP/1.1\r\nHost: api\r\n\r\n",
    );
    let text = String::from_utf8_lossy(&third).into_owned();
    assert_eq!(status_of(&third), Some(200), "response: {text}");
    assert!(text.contains("\"rcode\":0"), "{text}");
}

#[test]
fn hyper_unknown_route_is_problem_json() {
    let port = start(Tokens::default());
    let response = request(port, "GET /nope HTTP/1.1\r\nHost: api\r\n\r\n");
    let text = String::from_utf8_lossy(&response).into_owned();
    assert_eq!(status_of(&response), Some(404), "response: {text}");
    assert!(text.contains("\"title\":\"Not Found\""), "{text}");
    assert!(
        text.to_lowercase().contains("application/problem+json"),
        "{text}"
    );
}

#[test]
fn hyper_enforces_bearer_tokens() {
    let mut tokens = Tokens::default();
    tokens
        .add(dnxpro::api::auth::Scope::Read, "r-token")
        .expect("read token");
    tokens
        .add(dnxpro::api::auth::Scope::Admin, "a-token")
        .expect("admin token");
    let port = start(tokens);

    let no_token = request(port, "GET /status HTTP/1.1\r\nHost: api\r\n\r\n");
    assert_eq!(status_of(&no_token), Some(401), "missing token rejected");

    let read_ok = request(
        port,
        "GET /status HTTP/1.1\r\nHost: api\r\nAuthorization: Bearer r-token\r\n\r\n",
    );
    assert_eq!(status_of(&read_ok), Some(200), "read token accepted");

    let read_put = request(
        port,
        "PUT /zones/example.lan HTTP/1.1\r\nHost: api\r\nAuthorization: Bearer r-token\r\nContent-Length: 2\r\n\r\n{}",
    );
    assert_eq!(status_of(&read_put), Some(403), "read token cannot mutate");
}

#[test]
fn hyper_rejects_oversized_headers() {
    let port = start(Tokens::default());
    let big = "a".repeat(9000);
    let response = request(
        port,
        &format!("GET /status HTTP/1.1\r\nHost: api\r\nX-Big: {big}\r\n\r\n"),
    );
    // Hyper answers 431 and closes; a bare close is also acceptable
    // wire behaviour for an over-cap header block, but never a 200.
    assert_ne!(status_of(&response), Some(200), "oversized headers served");
    assert!(
        response.is_empty() || status_of(&response) == Some(431),
        "expected 431 or close, got: {}",
        String::from_utf8_lossy(&response)
    );
}

#[test]
fn hyper_rejects_oversized_body() {
    let port = start(Tokens::default());
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to dnxapi");
    let head = "PUT /zones/example.lan HTTP/1.1\r\nHost: api\r\nContent-Length: 20000\r\n\r\n";
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&vec![b'x'; 20000]);
    let response = read_response(&mut stream);
    assert_eq!(
        status_of(&response),
        Some(413),
        "response: {}",
        String::from_utf8_lossy(&response)
    );
}

#[test]
fn hyper_rejects_garbage() {
    let port = start(Tokens::default());
    let response = request(port, "NOT A REQUEST\r\n\r\n");
    assert_ne!(status_of(&response), Some(200), "garbage served");
}

#[test]
fn hyper_rejects_chunked_and_duplicate_length() {
    let port = start(Tokens::default());
    let chunked = request(
        port,
        "POST /zones/example.lan HTTP/1.1\r\nHost: api\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
    );
    assert_eq!(
        status_of(&chunked),
        Some(400),
        "chunked rejected: {}",
        String::from_utf8_lossy(&chunked)
    );

    let duplicate = request(
        port,
        "GET /status HTTP/1.1\r\nHost: api\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\n{}",
    );
    // Differing duplicate lengths are ambiguous: our framing guard or
    // hyper's parser must reject it (400 or a bare close), never serve.
    assert_ne!(status_of(&duplicate), Some(200), "duplicate length served");
    assert!(
        duplicate.is_empty() || status_of(&duplicate) == Some(400),
        "expected 400 or close: {}",
        String::from_utf8_lossy(&duplicate)
    );
}

#[test]
fn hyper_ctl_deadline_is_504() {
    let port = start_mode(Tokens::default(), true);
    let response = request(port, "GET /status HTTP/1.1\r\nHost: api\r\n\r\n");
    let text = String::from_utf8_lossy(&response).into_owned();
    assert_eq!(status_of(&response), Some(504), "response: {text}");
    assert!(text.contains("Gateway Timeout"), "{text}");
}
