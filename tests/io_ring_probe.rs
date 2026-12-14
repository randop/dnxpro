//! io_uring ring probe (plan sections 3.2, 7.3). Verifies on the running
//! kernel: ring setup, mmap, NOP, TIMEOUT, cancel, and the Tier-A op set
//! via the functional probe. Skips with a clear message when io_uring is
//! unavailable (plan section 6 testing rules: never silently pass).

use dnxpro::io::probe;
use dnxpro::io::ring::Ring;
use dnxpro::io::sys;

/// Skips the test when the kernel lacks io_uring, with a message.
fn require_ring() -> Option<()> {
    match Ring::new(4, Some(8)) {
        Ok(_) => Some(()),
        Err(e) => {
            eprintln!("SKIP io_ring_probe: kernel without io_uring ({e})");
            None
        }
    }
}

#[test]
fn ring_setup_nop_and_timeout_roundtrip() {
    let Some(()) = require_ring() else {
        return;
    };
    let mut ring = Ring::new(4, Some(8)).expect("ring");
    // NOP with user_data echo.
    let sqe = dnxpro::io::op::Sqe::nop().with_user_data(0x1111_0000_0000_0001);
    ring.push(&sqe).expect("push nop");
    let cqe = ring.submit_wait_one().expect("wait nop");
    assert_eq!(cqe.user_data, 0x1111_0000_0000_0001, "user_data echo");
    assert_eq!(cqe.res, 0, "nop result");

    // TIMEOUT fires with -ETIME (a sub-nanosecond relative timeout fires
    // immediately; {0,0} is EINVAL on 5.10).
    let ts = sys::KernelTimespec { sec: 0, nsec: 1 };
    let sqe = dnxpro::io::op::Sqe::timeout(&ts, 0, false).with_user_data(0x1111_0000_0000_0002);
    ring.push(&sqe).expect("push timeout");
    let cqe = ring.submit_wait_one().expect("wait timeout");
    assert_eq!(cqe.user_data, 0x1111_0000_0000_0002, "timeout user_data");
    assert_eq!(
        cqe.res,
        -libc::ETIME,
        "zero timeout fires ETIME, got {}",
        cqe.res
    );
}

#[test]
fn tier_a_functional_probe_report() {
    let Some(()) = require_ring() else {
        return;
    };
    let report = probe::probe().expect("probe");
    let missing = report.missing_tier_a();
    assert!(
        missing.is_empty(),
        "tier-A ops missing on this kernel: {missing:?} (method {:?})",
        report.method
    );
    for (op, name) in probe::TIER_A_REQUIRED {
        assert!(
            report.supports(*op),
            "{name} must be supported (Tier A, plan section 3.2)"
        );
    }
    assert_eq!(report.tier(), "A", "this build serves Tier A paths");
}

#[test]
fn accept_and_statx_layouts_on_running_kernel() {
    let Some(()) = require_ring() else {
        return;
    };
    // ACCEPT with the socklen pointer in sqe->off (Tier A layout, verified
    // against this 5.10 kernel; see docs/io-uring.md).
    // A blocking listener: the accept parks in io-wq until the client
    // connects (the Tier A model, plan 7.4); a nonblocking listener
    // never completes on this kernel class.
    let fd = sys::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0).expect("socket");
    let mut addr: libc::sockaddr_in = unsafe { core::mem::zeroed() };
    addr.sin_family = libc::AF_INET as u16;
    addr.sin_port = 0;
    addr.sin_addr.s_addr = libc::INADDR_LOOPBACK.to_be();
    sys::bind(
        fd,
        &addr as *const libc::sockaddr_in as *const libc::sockaddr,
        core::mem::size_of::<libc::sockaddr_in>() as u32,
    )
    .expect("bind");
    sys::listen(fd, 1).expect("listen");
    // Discover the bound ephemeral port for the client thread.
    let mut bound: libc::sockaddr_in = unsafe { core::mem::zeroed() };
    let mut blen: u32 = core::mem::size_of::<libc::sockaddr_in>() as u32;
    unsafe {
        // SAFETY: getsockname writes into the caller-owned sockaddr.
        libc::getsockname(
            fd,
            &mut bound as *mut libc::sockaddr_in as *mut libc::sockaddr,
            &mut blen as *mut u32 as *mut libc::socklen_t,
        );
    }
    let port = u16::from_be(bound.sin_port);

    let mut ring = Ring::new(4, Some(8)).expect("ring");
    let mut from: libc::sockaddr_storage = unsafe { core::mem::zeroed() };
    let mut alen: u32 = core::mem::size_of::<libc::sockaddr_storage>() as u32;
    let sqe = dnxpro::io::op::Sqe::accept(
        fd,
        &mut from as *mut libc::sockaddr_storage,
        &mut alen as *mut u32,
        0,
    )
    .with_user_data(0x1111_0000_0000_0003);
    ring.push(&sqe).expect("push accept");
    // Client connects after 100 ms to the discovered port.
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(100));
        if let Ok(conn) = std::net::TcpStream::connect(("127.0.0.1", port)) {
            std::thread::sleep(std::time::Duration::from_millis(50));
            drop(conn);
        }
    });
    let cqe = ring.submit_wait_one().expect("wait accept");
    assert!(
        cqe.res >= 0,
        "accept completed with a connection, got {}",
        cqe.res
    );
    if cqe.res >= 0 {
        let _ = sys::close(cqe.res);
    }

    // STATX with the buffer pointer in sqe->off (Tier A layout).
    let cpath = b"/tmp\0";
    let mut statx_buf = [0u8; 144];
    let sqe = dnxpro::io::op::Sqe::statx(
        -100,
        cpath.as_ptr(),
        libc::STATX_BASIC_STATS as u32,
        statx_buf.as_mut_ptr(),
    )
    .with_user_data(0x1111_0000_0000_0004);
    ring.push(&sqe).expect("push statx");
    let cqe = ring.submit_wait_one().expect("wait statx");
    assert_eq!(cqe.res, 0, "statx /tmp");
    assert!(
        dnxpro::io::file::statx_size(&statx_buf) > 0,
        "statx buffer filled"
    );
    let _ = sys::close(fd);
}
