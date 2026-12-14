//! Bounded DNS-over-TCP listener.
//!
//! TCP is a low-volume fallback for truncated UDP answers. This module keeps a
//! bounded connection count and a bounded thread pool; each accepted
//! connection parses length-prefixed DNS frames with explicit deadlines and
//! hands them to the same pipeline as UDP. Accepted sockets are set
//! non-blocking only for the accept loop; per-connection reads use timeouts.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Maximum DNS message accepted over TCP.
pub const MAX_FRAME: usize = 65_535;

/// Handler invoked for each framed DNS query. It must be thread-safe; the
/// listener calls it from worker threads.
pub trait TcpHandler: Send + Sync + 'static {
    /// Resolve one request and return the response bytes, or `None` to close
    /// the connection.
    fn handle(&self, request: &[u8], peer: std::net::SocketAddr) -> Option<Vec<u8>>;
}

/// TCP listener limits.
#[derive(Clone, Debug)]
pub struct TcpOptions {
    /// Maximum simultaneous connections.
    pub max_connections: usize,
    /// Per-read and per-write timeout.
    pub io_timeout: Duration,
    /// Idle timeout between requests.
    pub idle_timeout: Duration,
}

impl Default for TcpOptions {
    fn default() -> Self {
        Self {
            max_connections: 32,
            io_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(30),
        }
    }
}

/// Bind a TCP listener with an explicit IPv6 dual-stack policy.
///
/// # Errors
/// Returns the socket, option, bind or listen error.
pub fn bind(addr: std::net::SocketAddr, v6only: bool) -> io::Result<TcpListener> {
    super::socket::bind_tcp(addr, v6only, 128)
}

/// Run the listener until `stopped` is set. Returns after the accept loop
/// observes the flag; active connections finish or hit their timeouts.
///
/// # Errors
/// Returns accept-loop setup errors. Individual connection errors are
/// reflected in the returned counter only.
pub fn run(
    listener: TcpListener,
    handler: Arc<dyn TcpHandler>,
    options: TcpOptions,
    stopped: Arc<AtomicBool>,
) -> io::Result<u64> {
    listener.set_nonblocking(true)?;
    let active = Arc::new(AtomicUsize::new(0));
    let mut handled = 0u64;
    while !stopped.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, peer)) => {
                let current = active.load(Ordering::SeqCst);
                if current >= options.max_connections {
                    // Shed the connection immediately; this is the bounded
                    // admission decision, not a queue.
                    drop(stream);
                    continue;
                }
                active.fetch_add(1, Ordering::SeqCst);
                let handler = Arc::clone(&handler);
                let active = Arc::clone(&active);
                let options = options.clone();
                std::thread::Builder::new()
                    .name("dnxpro-tcp".to_owned())
                    .spawn(move || {
                        if serve_connection(stream, peer, handler.as_ref(), &options).is_ok() {
                            // Counted only for diagnostics.
                        }
                        active.fetch_sub(1, Ordering::SeqCst);
                    })?;
                handled = handled.saturating_add(1);
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok(handled)
}

fn serve_connection(
    mut stream: TcpStream,
    peer: std::net::SocketAddr,
    handler: &dyn TcpHandler,
    options: &TcpOptions,
) -> io::Result<()> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(options.idle_timeout))?;
    stream.set_write_timeout(Some(options.io_timeout))?;
    loop {
        let mut length_bytes = [0u8; 2];
        match stream.read_exact(&mut length_bytes) {
            Ok(()) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::ConnectionReset
                ) =>
            {
                return Ok(());
            }
            Err(err) => return Err(err),
        }
        let length = usize::from(u16::from_be_bytes(length_bytes));
        if length < 12 {
            return Ok(());
        }
        stream.set_read_timeout(Some(options.io_timeout))?;
        let mut body = vec![0u8; length];
        stream.read_exact(&mut body)?;
        let Some(response) = handler.handle(&body, peer) else {
            return Ok(());
        };
        if response.len() > MAX_FRAME {
            return Ok(());
        }
        let mut frame = Vec::with_capacity(response.len() + 2);
        frame.extend_from_slice(&(u16::try_from(response.len()).unwrap_or(0)).to_be_bytes());
        frame.extend_from_slice(&response);
        stream.write_all(&frame)?;
        stream.flush()?;
        // Restore the generous idle timeout between frames.
        stream.set_read_timeout(Some(options.idle_timeout))?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Reverser;

    impl TcpHandler for Reverser {
        fn handle(&self, request: &[u8], _peer: std::net::SocketAddr) -> Option<Vec<u8>> {
            let mut response = request.to_vec();
            response.reverse();
            Some(response)
        }
    }

    #[test]
    fn frames_are_length_prefixed() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("addr");
        let stopped = Arc::new(AtomicBool::new(false));
        let handle = {
            let stopped = Arc::clone(&stopped);
            std::thread::spawn(move || {
                run(listener, Arc::new(Reverser), TcpOptions::default(), stopped)
            })
        };
        let mut client = TcpStream::connect(address).expect("connect");
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        let request = b"hello world!!";
        let mut frame = Vec::new();
        frame.extend_from_slice(&(request.len() as u16).to_be_bytes());
        frame.extend_from_slice(request);
        client.write_all(&frame).expect("write");
        let mut length = [0u8; 2];
        client.read_exact(&mut length).expect("length");
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(length))];
        client.read_exact(&mut body).expect("body");
        assert_eq!(&body, b"!!dlrow olleh");
        stopped.store(true, Ordering::SeqCst);
        handle.join().expect("join").expect("run");
    }
}
