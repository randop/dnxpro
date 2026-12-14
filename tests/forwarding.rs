//! Forwarder integration tests through a real `Server`: local-first answers,
//! upstream mocking, failover from a blackhole upstream, and ACL denial.

#![allow(clippy::expect_used, clippy::unwrap_used)]
use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use dnxpro::core::codec::{self, Header, Message, Name, Question, Rdata, Record, CLASS_IN};
use dnxpro::core::config::Config;
use dnxpro::core::server::Server;

fn query_bytes(id: u16, name: &str) -> Vec<u8> {
    codec::serialize(
        &Message {
            header: Header {
                id,
                rd: true,
                ..Header::default()
            },
            questions: vec![Question {
                name: Name::from_ascii(name).expect("name"),
                qtype: codec::rtype::A,
                qclass: CLASS_IN,
            }],
            ..Message::default()
        },
        512,
    )
    .expect("serialize query")
}

fn parse(bytes: &[u8]) -> Message {
    codec::parse(bytes).expect("parse response")
}

/// Start a mock upstream that answers every A query with `203.0.113.7`.
fn start_mock_upstream() -> (
    SocketAddr,
    Arc<AtomicBool>,
    std::thread::JoinHandle<io::Result<()>>,
) {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("mock bind");
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .expect("timeout");
    let address = socket.local_addr().expect("addr");
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        let mut buffer = [0u8; 2048];
        while !thread_stop.load(Ordering::SeqCst) {
            let Ok((length, peer)) = socket.recv_from(&mut buffer) else {
                continue;
            };
            let Ok(mut response) = codec::parse(&buffer[..length]).map(|query| {
                let mut msg = Message::response_for(&query, 0);
                msg.header.ra = true;
                if let Some(question) = query.questions.first() {
                    msg.answers.push(Record {
                        name: question.name.clone(),
                        rtype: codec::rtype::A,
                        class: CLASS_IN,
                        ttl: 60,
                        rdata: Rdata::A(Ipv4Addr::new(203, 0, 113, 7)),
                    });
                }
                msg
            }) else {
                continue;
            };
            let bytes = codec::serialize(&response, 1232).expect("serialize mock");
            let _ = socket.send_to(&bytes, peer);
            let _ = &mut response;
        }
        Ok(())
    });
    (address, stop, handle)
}

fn start_server(dir: &Path, toml: &str) -> Server {
    let config = Config::from_toml_str(toml).expect("config parse");
    let config_path: PathBuf = dir.join("dnxpro.toml");
    Server::start(config, config_path).expect("server start")
}

fn base_toml(dir: &Path, forward_extra: &str, local_extra: &str) -> String {
    format!(
        r#"
[server]
listen = ["127.0.0.1:0"]
control_socket = "{control}"
workers = 2
max_inflight = 16
udp_recv_slots = 4
domain_needed = false
bogus_priv = false
tcp_idle_seconds = 5

[acl]
allow = ["127.0.0.0/8"]

[forward]
mode = "failover"
timeout_ms = 300
coalesce_inflight = false
{forward_extra}

[storage]
path = "{store}"

[storage.commit]
max_commits_per_minute = 0

[local]
hosts_files = []
{local_extra}
"#,
        control = dir.join("control.sock").display(),
        store = dir.join("store").display(),
    )
}

fn udp_query(server: &Server, bytes: &[u8]) -> Message {
    let target = server.udp_addresses()[0];
    let socket = UdpSocket::bind("127.0.0.1:0").expect("client bind");
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    socket.send_to(bytes, target).expect("send");
    let mut buffer = [0u8; 4096];
    // Signals delivered to the test process can interrupt the blocking recv;
    // retry EINTR until the read timeout instead of failing spuriously.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let length = loop {
        match socket.recv_from(&mut buffer) {
            Ok((length, _)) => break length,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "recv kept being interrupted"
                );
                continue;
            }
            Err(error) => panic!("recv response: {error}"),
        }
    };
    parse(&buffer[..length])
}

#[test]
fn local_address_override_answers_without_upstream() {
    let dir = tempfile::tempdir().expect("tempdir");
    let toml = base_toml(
        dir.path(),
        "",
        r#"
[[local.address]]
name = "router.lan"
addr = ["192.168.1.1"]
"#,
    );
    // No upstreams configured: a local hit must still answer; a miss would
    // SERVFAIL, which we do not send here.
    let server = start_server(dir.path(), &toml);
    let response = udp_query(&server, &query_bytes(0x1111, "router.lan"));
    assert_eq!(response.header.id, 0x1111);
    assert_eq!(response.header.rcode, 0);
    assert_eq!(response.answers.len(), 1);
    match &response.answers[0].rdata {
        Rdata::A(addr) => assert_eq!(*addr, Ipv4Addr::new(192, 168, 1, 1)),
        other => panic!("unexpected {other:?}"),
    }
    server.stop().expect("stop");
}

#[test]
fn forwarded_query_uses_mock_upstream() {
    let (upstream, stop, handle) = start_mock_upstream();
    let dir = tempfile::tempdir().expect("tempdir");
    let toml = base_toml(dir.path(), &format!(r#"upstreams = ["{upstream}"]"#), "");
    let server = start_server(dir.path(), &toml);
    let response = udp_query(&server, &query_bytes(0x2222, "example.com"));
    assert_eq!(response.header.rcode, 0);
    assert_eq!(response.answers.len(), 1);
    match &response.answers[0].rdata {
        Rdata::A(addr) => assert_eq!(*addr, Ipv4Addr::new(203, 0, 113, 7)),
        other => panic!("unexpected {other:?}"),
    }
    server.stop().expect("stop");
    stop.store(true, Ordering::SeqCst);
    let _ = handle.join();
}

#[test]
fn failover_skips_blackhole_upstream() {
    let (good, stop, handle) = start_mock_upstream();
    // Blackhole: bound but silent.
    let blackhole = UdpSocket::bind("127.0.0.1:0").expect("blackhole bind");
    let blackhole_addr = blackhole.local_addr().expect("blackhole addr");

    let dir = tempfile::tempdir().expect("tempdir");
    let toml = base_toml(
        dir.path(),
        &format!(r#"upstreams = ["{blackhole_addr}", "{good}"]"#),
        "",
    );
    let server = start_server(dir.path(), &toml);
    let response = udp_query(&server, &query_bytes(0x3333, "example.com"));
    assert_eq!(
        response.header.rcode, 0,
        "failover must reach the good upstream"
    );
    assert_eq!(response.answers.len(), 1);
    server.stop().expect("stop");
    blackhole.set_nonblocking(true).expect("nonblocking");
    let mut buf = [0; 4096];
    let n = blackhole.recv(&mut buf).expect("first attempt");
    let q = codec::parse(&buf[..n]).expect("question");
    assert_eq!(
        q.questions,
        codec::parse(&query_bytes(0x3333, "example.com"))
            .expect("query")
            .questions
    );
    drop(blackhole);
    stop.store(true, Ordering::SeqCst);
    let _ = handle.join();
}
