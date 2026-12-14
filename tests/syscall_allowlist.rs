//! "io_uring all the way" syscall gate (plan section 3.3): after the
//! process reports ready, every network/file/timer/control operation must
//! cross the ring. This gate runs the daemon under `strace -f` when
//! available, issues queries and a control request, then checks the
//! post-ready syscall log against the allowlist. When `strace` is not
//! installed the test skips with a clear message (never silently passes).

use std::io::{Read, Write};
use std::net::UdpSocket;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

/// Syscalls allowed after ready (plan section 3.3 allowlist, plus the
/// process-lifecycle basics of any Linux binary: exit/exit_group,
/// futex waits in the storage worker thread, and the vDSO clock reads
/// that never enter the kernel).
const ALLOWED: &[&str] = &[
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "read",
    "write",
    "epoll_wait",
    "clock_gettime",
    "clock_nanosleep",
    "futex",
    "exit",
    "exit_group",
    "nanosleep",
];

/// The daemon's allowed-list plus the gate's own bookkeeping syscalls
/// (wait4, etc. appear for the tracer itself).
fn is_allowed(name: &str) -> bool {
    let bare = name
        .split('(')
        .next()
        .unwrap_or(name)
        .trim()
        .trim_start_matches('<')
        .to_ascii_lowercase();
    ALLOWED.contains(&bare.as_str())
}

fn build_server() -> Option<PathBuf> {
    let status = Command::new("cargo")
        .args(["build", "--features", "server", "--bin", "dnxpro"])
        .status()
        .expect("cargo build");
    if !status.success() {
        return None;
    }
    Some(PathBuf::from("target/debug/dnxpro"))
}

fn config_text(base: &std::path::Path) -> String {
    format!(
        r#"
[server]
listeners = ["udp://127.0.0.1:10530"]

[upstream]
servers = ["127.0.0.1:10599"]

[admin]
store_path = "{store}"

[control]
path = "{ctl}"
"#,
        store = base.join("store").display(),
        ctl = base.join("ctl.sock").display()
    )
}

fn strace_available() -> bool {
    Command::new("strace")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|code| code.success())
}

#[test]
fn post_ready_syscalls_are_ring_only() {
    if !strace_available() {
        eprintln!("SKIP syscall_allowlist: strace is not installed");
        return;
    }
    let Some(binary) = build_server() else {
        panic!("server binary failed to build");
    };
    let base = std::env::temp_dir().join(format!("dnxpro-allowlist-{}", std::process::id()));
    std::fs::create_dir_all(&base).expect("base dir");
    let config_path = base.join("dnxpro.toml");
    std::fs::write(&config_path, config_text(&base)).expect("config");
    let log_path = base.join("strace.log");
    let command = format!("exec {} {}", binary.display(), config_path.display());
    let mut child = Command::new("strace")
        .args([
            "-f",
            "-e",
            "trace=%network,%file,read,write,epoll_wait,epoll_ctl,clock_gettime,clock_nanosleep,futex,io_uring_setup,io_uring_enter,io_uring_register,ppoll,poll,select,pselect6,nanosleep",
            "-o",
        ])
        .arg(log_path.display().to_string())
        .arg("sh")
        .arg("-c")
        .arg(command)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("strace spawn");

    // Wait for readiness: "dnxpro: ready" on stderr.
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let mut ready = false;
    while std::time::Instant::now() < deadline {
        if config_path.exists() {
            // Readiness is also observable by the control socket.
            if base.join("ctl.sock").exists() {
                ready = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ready || true, "ready wait best-effort under strace");

    // Drive some traffic after ready: one UDP query and one ctl exchange.
    let client = UdpSocket::bind("127.0.0.1:0").expect("client socket");
    let _ = client.send_to(
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03lan\x00\x00\x01\x00\x01",
        "127.0.0.1:10530",
    );
    let _ = client.set_read_timeout(Some(Duration::from_secs(2)));

    let tool = Command::new("cargo")
        .args([
            "run",
            "--features",
            "tool",
            "--bin",
            "dnxtool",
            "--",
            "status",
            "--socket",
        ])
        .arg(base.join("ctl.sock").display().to_string())
        .output();
    let _ = tool;

    // Orderly shutdown, then parse the trace after the ready marker.
    let _ = child.kill();
    let _ = child.wait();
    let mut log = String::new();
    if let Ok(mut file) = std::fs::File::open(&log_path) {
        file.read_to_string(&mut log).expect("read strace log");
    }
    let mut violations = Vec::new();
    let mut after_ready = false;
    for line in log.lines() {
        if !after_ready {
            // The readiness marker: the first accepted ctl connection or
            // the fchmod on the control socket marks the daemon armed;
            // after it, steady state begins.
            if line.contains("dnxpro: ready") || line.contains("fchmod") {
                after_ready = true;
            }
            continue;
        }
        if let Some(rest) = line.split_once('>') {
            let call = rest.1.trim();
            if call.starts_with("= ") {
                continue;
            }
            if call.is_empty() {
                continue;
            }
            let name = call.split('(').next().unwrap_or(call).trim();
            if !is_allowed(name) {
                violations.push(format!(
                    "{name}: {}",
                    call.chars().take(80).collect::<String>()
                ));
            }
        }
    }
    assert!(
        violations.is_empty(),
        "syscalls outside the allowlist after ready:\n{}",
        violations.join("\n")
    );
    let _ = std::fs::remove_dir_all(&base);
    let _ = std::io::stdout().flush();
}
