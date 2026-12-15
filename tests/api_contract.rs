//! `dnxapi` contract tests against `docs/openapi.yaml`: health/readiness,
//! bearer auth + scopes, JSON request/response DTOs (serde-json-core),
//! ETag generation handling, problem+json errors and the deferred rules
//! surface. Runs the real `dnxpro` server and the real hyper edge.

#![allow(clippy::expect_used, clippy::unwrap_used)]
use std::io::Write;
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use dnxpro::api::server::{serve_on, ApiConfig};
use dnxpro::api::token::{self, Scope};
use dnxpro::core::config::Config;
use dnxpro::core::server::Server;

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

struct Fixture {
    _server: Server,
    api_addr: std::net::SocketAddr,
    admin_token: String,
    read_token: String,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

async fn start_fixture(dir: &Path) -> Fixture {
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

[[local.address]]
name = "router.lan"
addr = ["192.168.1.1"]

[control]
admin_gids = [{gid}]
"#,
        socket = socket.display(),
        store = dir.join("store").display(),
    );
    let config = Config::from_toml_str(&toml).expect("config");
    let server = Server::start(config, dir.join("dnxpro.toml")).expect("dnxpro server");

    let tokens_file: PathBuf = dir.join("api-tokens");
    std::fs::write(&tokens_file, "# test tokens\n").expect("token placeholder");
    std::fs::set_permissions(&tokens_file, std::fs::Permissions::from_mode(0o600))
        .expect("token mode");
    let admin =
        token::create(&tokens_file, "test-admin", Scope::Admin, 10_000).expect("admin token");
    let read = token::create(&tokens_file, "test-read", Scope::Read, 10_000).expect("read token");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("api bind");
    let api_addr = listener.local_addr().expect("api addr");
    let api_config = ApiConfig {
        listen: api_addr,
        control_socket: socket,
        tokens_file,
        allow_remote: false,
        max_connections: 4,
        control_timeout: Duration::from_secs(5),
    };
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(serve_on(listener, api_config, shutdown_rx));
    // Give the accept loop a moment to start (it is already bound, so the
    // kernel queues connections regardless).
    tokio::time::sleep(Duration::from_millis(50)).await;

    Fixture {
        _server: server,
        api_addr,
        admin_token: admin.token,
        read_token: read.token,
        shutdown: Some(shutdown_tx),
        task: Some(task),
    }
}

struct HttpReply {
    status: u16,
    headers: String,
    body: String,
}

async fn http(addr: std::net::SocketAddr, request: String) -> HttpReply {
    tokio::task::spawn_blocking(move || {
        use std::io::{BufRead as _, Read as _};
        let mut stream = TcpStream::connect(addr).expect("connect api");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("read timeout");
        stream.write_all(request.as_bytes()).expect("write request");
        stream.flush().expect("flush");
        // Read by Content-Length rather than half-closing: hyper may drop a
        // connection whose read side hits EOF before the response is written.
        let mut reader = std::io::BufReader::new(stream);
        let mut head = String::new();
        loop {
            let mut line = String::new();
            let read = reader.read_line(&mut line).expect("read header line");
            assert!(read > 0, "connection closed before response headers");
            if line == "\r\n" {
                break;
            }
            head.push_str(&line);
        }
        let status: u16 = head
            .lines()
            .next()
            .expect("status line")
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse()
            .expect("status number");
        let content_length: usize = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse().ok())
                    .flatten()
            })
            .unwrap_or(0);
        let mut body_bytes = vec![0u8; content_length];
        reader.read_exact(&mut body_bytes).expect("read body");
        HttpReply {
            status,
            headers: head.to_ascii_lowercase(),
            body: String::from_utf8(body_bytes).expect("utf8 body"),
        }
    })
    .await
    .expect("http task")
}

fn get(path: &str, token: Option<&str>) -> String {
    let auth = token.map_or_else(String::new, |token| {
        format!("Authorization: Bearer {token}\r\n")
    });
    format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}Connection: close\r\n\r\n")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn healthz_needs_no_auth_and_status_requires_a_token() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = start_fixture(dir.path()).await;

    let health = http(fixture.api_addr, get("/healthz", None)).await;
    assert_eq!(health.status, 200, "healthz body: {}", health.body);
    assert!(health.body.contains("\"ok\""), "body: {}", health.body);

    let unauthenticated = http(fixture.api_addr, get("/api/v1/status", None)).await;
    assert_eq!(
        unauthenticated.status, 401,
        "body: {}",
        unauthenticated.body
    );
    assert!(
        unauthenticated.headers.contains("application/problem+json"),
        "headers: {}",
        unauthenticated.headers
    );
    assert!(
        unauthenticated.body.contains("UNAUTHENTICATED"),
        "body: {}",
        unauthenticated.body
    );

    let status = http(
        fixture.api_addr,
        get("/api/v1/status", Some(&fixture.admin_token)),
    )
    .await;
    assert_eq!(status.status, 200, "body: {}", status.body);
    assert!(
        status.body.contains("\"ready\":true"),
        "body: {}",
        status.body
    );
    assert!(status.body.contains("io_uring"), "body: {}", status.body);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn query_put_get_and_etag_flow() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = start_fixture(dir.path()).await;

    // JSON query through serde-json-core DTOs: router.lan is a local address.
    let query_body = "{\"name\":\"router.lan\",\"type\":\"A\"}";
    let query_request = format!(
        "POST /api/v1/query HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        fixture.read_token,
        query_body.len(),
        query_body
    );
    let reply = http(fixture.api_addr, query_request).await;
    assert_eq!(reply.status, 200, "body: {}", reply.body);
    assert!(reply.body.contains("192.168.1.1"), "body: {}", reply.body);
    assert!(reply.body.contains("\"rcode\":0"), "body: {}", reply.body);

    // PUT a record (admin token), expect an ETag with the new generation.
    let put_body = "{\"ttl\":120,\"rdata\":[\"192.0.2.9\"]}";
    let put_request = format!(
        "PUT /api/v1/records/www.example.lan/A HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        fixture.admin_token,
        put_body.len(),
        put_body
    );
    let put = http(fixture.api_addr, put_request.clone()).await;
    assert_eq!(put.status, 200, "body: {}", put.body);
    assert!(put.headers.contains("etag:"), "headers: {}", put.headers);
    assert!(put.headers.contains("gen-"), "headers: {}", put.headers);

    // Read it back.
    let get_reply = http(
        fixture.api_addr,
        get(
            "/api/v1/records/www.example.lan/A",
            Some(&fixture.read_token),
        ),
    )
    .await;
    assert_eq!(get_reply.status, 200, "body: {}", get_reply.body);
    assert!(
        get_reply.body.contains("192.0.2.9"),
        "body: {}",
        get_reply.body
    );

    let tag = put
        .headers
        .lines()
        .find_map(|h| h.strip_prefix("etag:"))
        .expect("etag")
        .trim();
    let get_record = get(
        "/api/v1/records/www.example.lan/A",
        Some(&fixture.read_token),
    );
    let conditional = get_record.replace("Host:", &format!("If-None-Match: {tag}\r\nHost:"));
    assert_eq!(http(fixture.api_addr, conditional).await.status, 304);
    let update = put_request
        .replace("192.0.2.9", "192.0.2.8")
        .replace("Host:", &format!("If-Match: {tag}\r\nHost:"));
    assert_eq!(http(fixture.api_addr, update).await.status, 200);
    let stale = put_request.replace("Host:", &format!("If-Match: {tag}\r\nHost:"));
    assert_eq!(http(fixture.api_addr, stale).await.status, 412);
    assert!(http(fixture.api_addr, get_record)
        .await
        .body
        .contains("192.0.2.8"));
    // A read token must not mutate.
    let forbidden_body = "{\"ttl\":60,\"rdata\":[\"192.0.2.10\"]}";
    let forbidden_request = format!(
        "PUT /api/v1/records/www.example.lan/A HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        fixture.read_token,
        forbidden_body.len(),
        forbidden_body
    );
    let forbidden = http(fixture.api_addr, forbidden_request).await;
    assert_eq!(forbidden.status, 403, "body: {}", forbidden.body);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsupported_if_match_is_rejected_before_dispatch() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = start_fixture(dir.path()).await;
    for (method, path) in [
        ("DELETE", "cache"),
        ("DELETE", "cache/example.lan"),
        ("POST", "storage:flush"),
        ("POST", "storage:compact"),
        ("POST", "config:reload"),
    ] {
        let request = format!("{method} /api/v1/{path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nIf-Match: \"gen-1\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",fixture.admin_token);
        let reply = http(fixture.api_addr, request).await;
        assert_eq!(reply.status, 412, "{path}: {}", reply.body);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rules_surface_is_deferred_and_unknown_routes_404() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = start_fixture(dir.path()).await;

    let rules = http(
        fixture.api_addr,
        get("/api/v1/rules", Some(&fixture.admin_token)),
    )
    .await;
    assert_eq!(rules.status, 501, "body: {}", rules.body);
    assert!(rules.body.contains("UNIMPLEMENTED"), "body: {}", rules.body);

    let missing = http(
        fixture.api_addr,
        get("/api/v1/no-such-resource", Some(&fixture.admin_token)),
    )
    .await;
    assert_eq!(missing.status, 404, "body: {}", missing.body);
    assert!(
        missing.body.contains("\"status\":404"),
        "body: {}",
        missing.body
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_json_is_a_problem_document() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = start_fixture(dir.path()).await;
    let bad_body = "{\"name\":}";
    let request = format!(
        "POST /api/v1/query HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        fixture.admin_token,
        bad_body.len(),
        bad_body
    );
    let reply = http(fixture.api_addr, request).await;
    assert_eq!(reply.status, 400, "body: {}", reply.body);
    assert!(
        reply.headers.contains("application/problem+json"),
        "headers: {}",
        reply.headers
    );
}
