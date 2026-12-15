//! Daemon lifecycle: listeners, admission, worker pool and orderly shutdown.
//!
//! The data plane is deliberately small. Each UDP listener owns one
//! `io_uring` reactor thread; a bounded pool of worker threads resolves
//! queries; a bounded TCP accept loop serves stream fallbacks; the control
//! socket is a separate bounded accept loop. Admission is enforced before a
//! query reaches a worker: an ACL check, a global in-flight permit, and a
//! bounded job queue. There is no unbounded queue anywhere on the query path.

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::core::config::{self, Config};
use crate::core::control::{ControlContext, ControlServer};
use crate::core::metrics::Metrics;
use crate::core::net::IpNet;
use crate::core::pipeline::{Pipeline, Transport};
use crate::io::tcp::{self, TcpHandler, TcpOptions};
use crate::io::udp::{self, Dispatcher, Reply, UdpReactor, Waker};
use crate::io::uring;
use crate::storage::store::{Store, StoreError, StoreOptions};

/// Emergency free-space floor for commits.
const MIN_FREE_BYTES: u64 = 8 * 1024 * 1024;

/// Server startup or lifecycle failure.
#[derive(Debug)]
pub enum ServerError {
    /// Configuration could not be loaded or validated.
    Config(String),
    /// The io_uring baseline is unavailable.
    Uring(String),
    /// Storage could not be opened.
    Store(StoreError),
    /// The local index or forwarder could not be built.
    Pipeline(String),
    /// A listener or control socket failed.
    Io(io::Error),
}

impl std::fmt::Display for ServerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(message) => write!(f, "configuration: {message}"),
            Self::Uring(message) => write!(f, "io_uring: {message}"),
            Self::Store(error) => write!(f, "storage: {error}"),
            Self::Pipeline(message) => write!(f, "pipeline: {message}"),
            Self::Io(error) => write!(f, "I/O: {error}"),
        }
    }
}

impl ServerError {
    /// Only a concurrent publication makes this reload transient.
    #[must_use]
    pub fn publication_busy(&self) -> bool {
        matches!(self, Self::Pipeline(message) if message == super::pipeline::PUBLICATION_BUSY)
    }
}

impl std::error::Error for ServerError {}

impl From<io::Error> for ServerError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<StoreError> for ServerError {
    fn from(value: StoreError) -> Self {
        Self::Store(value)
    }
}

/// Global in-flight admission.
struct Admission {
    limit: usize,
    active: AtomicUsize,
}

impl Admission {
    fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit: limit.clamp(1, 256),
            active: AtomicUsize::new(0),
        })
    }

    fn try_acquire(self: &Arc<Self>) -> Option<Permit> {
        let mut current = self.active.load(Ordering::Relaxed);
        loop {
            if current >= self.limit {
                return None;
            }
            match self.active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Some(Permit {
                        admission: Arc::clone(self),
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }

    fn active(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }
}

/// RAII in-flight slot. Dropping it admits another query.
struct Permit {
    admission: Arc<Admission>,
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.admission.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Client ACL.
#[derive(Debug)]
pub(super) struct Acl {
    allow: Vec<IpNet>,
}

impl Acl {
    pub(super) fn new(config: &Config) -> Result<Self, ServerError> {
        let mut allow = Vec::with_capacity(config.acl.allow.len());
        for text in &config.acl.allow {
            allow
                .push(IpNet::parse(text).map_err(|error| {
                    ServerError::Config(format!("acl.allow {text:?}: {error}"))
                })?);
        }
        if allow.is_empty() {
            return Err(ServerError::Config(
                "acl.allow is empty; refusing to start as an open resolver".to_owned(),
            ));
        }
        Ok(Self { allow })
    }

    pub(super) fn allows(&self, address: std::net::IpAddr) -> bool {
        self.allow.iter().any(|network| network.contains(address))
    }
}

struct Job {
    request: Vec<u8>,
    peer: SocketAddr,
    reply: Reply,
    _permit: Permit,
}

struct WorkerPool {
    sender: Option<SyncSender<Job>>,
    handles: Vec<JoinHandle<()>>,
}

impl WorkerPool {
    fn start(workers: usize, capacity: usize, pipeline: Arc<Pipeline>) -> io::Result<Self> {
        let (sender, receiver) = mpsc::sync_channel::<Job>(capacity.max(1));
        let receiver = Arc::new(Mutex::new(receiver));
        let mut handles = Vec::with_capacity(workers);
        for index in 0..workers {
            let receiver = Arc::clone(&receiver);
            let pipeline = Arc::clone(&pipeline);
            let handle = std::thread::Builder::new()
                .name(format!("dnxpro-worker-{index}"))
                .spawn(move || worker_loop(&receiver, &pipeline))?;
            handles.push(handle);
        }
        Ok(Self {
            sender: Some(sender),
            handles,
        })
    }

    fn shutdown(mut self) {
        drop(self.sender.take());
        for handle in self.handles.drain(..) {
            if handle.join().is_err() {
                log::error!("a query worker panicked during shutdown");
            }
        }
    }
}

#[expect(
    clippy::expect_used,
    reason = "lock poisoning is fatal in this codebase"
)]
fn worker_loop(receiver: &Mutex<Receiver<Job>>, pipeline: &Pipeline) {
    loop {
        let job = {
            let receiver = receiver.lock().expect("worker receiver lock");
            receiver.recv()
        };
        let Ok(job) = job else {
            return;
        };
        if let Some(bytes) = pipeline.handle(&job.request, job.peer.ip(), Transport::Udp) {
            job.reply.send(bytes);
        }
    }
}

struct UdpDispatcher {
    pipeline: Arc<Pipeline>,
    sender: SyncSender<Job>,
    admission: Arc<Admission>,

    metrics: Arc<Metrics>,
}

impl Dispatcher for UdpDispatcher {
    fn dispatch(&self, request: &[u8], peer: SocketAddr, reply: Reply) {
        if !self.pipeline.allows(peer.ip()) {
            self.metrics.acl_denied();
            return;
        }
        let Some(permit) = self.admission.try_acquire() else {
            self.metrics.dropped();
            if let Some(bytes) = refused_response(request) {
                reply.send(bytes);
            }
            return;
        };
        let job = Job {
            request: request.to_vec(),
            peer,
            reply,
            _permit: permit,
        };
        match self.sender.try_send(job) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.metrics.dropped();
            }
        }
    }
}

struct DnsTcpHandler {
    pipeline: Arc<Pipeline>,
    admission: Arc<Admission>,

    metrics: Arc<Metrics>,
}

impl TcpHandler for DnsTcpHandler {
    fn handle(&self, request: &[u8], peer: SocketAddr) -> Option<Vec<u8>> {
        if !self.pipeline.allows(peer.ip()) {
            self.metrics.acl_denied();
            return None;
        }
        let Some(_permit) = self.admission.try_acquire() else {
            self.metrics.dropped();
            return refused_response(request);
        };
        self.pipeline.handle(request, peer.ip(), Transport::Tcp)
    }
}

/// Minimal REFUSED header for shed and over-limit queries.
fn refused_response(request: &[u8]) -> Option<Vec<u8>> {
    if request.len() < 12 || request[2] & 0x80 != 0 {
        return None;
    }
    let mut response = request[..12].to_vec();
    // Preserve opcode and RD, set QR and clear AA/TC/RA.
    response[2] = (response[2] & 0x79) | 0x80;
    response[3] = 0x05; // RA=0, Z=0, RCODE=REFUSED
    response[4..12].fill(0);
    Some(response)
}

/// A running daemon.
pub struct Server {
    config_path: PathBuf,
    pipeline: Arc<Pipeline>,
    store: Arc<Store>,
    metrics: Arc<Metrics>,
    admission: Arc<Admission>,
    stop: Arc<AtomicBool>,
    reloaded: Arc<AtomicBool>,
    udp_wakers: Vec<Waker>,
    udp_threads: Vec<JoinHandle<io::Result<()>>>,
    tcp_threads: Vec<JoinHandle<io::Result<u64>>>,
    workers: WorkerPool,
    control: Option<ControlServer>,
    udp_addresses: Vec<SocketAddr>,
    tcp_addresses: Vec<SocketAddr>,
    listeners: Vec<String>,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server")
            .field("listeners", &self.listeners)
            .finish_non_exhaustive()
    }
}

#[expect(
    clippy::expect_used,
    reason = "worker sender exists until shutdown; lock poisoning is fatal"
)]
impl Server {
    /// Start the daemon: bind listeners, open storage, build the pipeline,
    /// start the worker pool and the control socket.
    ///
    /// # Errors
    /// Returns a startup error; no listener remains bound on failure.
    pub fn start(config: Config, config_path: PathBuf) -> Result<Self, ServerError> {
        config
            .validate()
            .map_err(|error| ServerError::Config(error.to_string()))?;
        if config.server.listen.is_empty() {
            return Err(ServerError::Config("server.listen is empty".to_owned()));
        }

        let capabilities = uring::probe().map_err(|error| ServerError::Uring(error.to_string()))?;
        if capabilities.tier.is_none() {
            return Err(ServerError::Uring(format!(
                "baseline opcodes missing: {}",
                capabilities.missing.join(", ")
            )));
        }

        // Bind first so a port conflict fails before storage is touched.
        let mut udp_sockets = Vec::new();
        let mut tcp_listeners = Vec::new();
        let mut udp_addresses = Vec::new();
        let mut tcp_addresses = Vec::new();
        let mut listeners = Vec::new();
        for text in &config.server.listen {
            let address = config::parse_listener(text)
                .map_err(|error| ServerError::Config(error.to_string()))?;
            let socket = udp::bind(address, 0)?;
            let bound = socket.local_addr()?;
            let listener = tcp::bind(bound, true)?;
            let tcp_bound = listener.local_addr()?;
            udp_addresses.push(bound);
            tcp_addresses.push(tcp_bound);
            listeners.push(if bound.port() == tcp_bound.port() {
                format!("{bound}/udp+tcp")
            } else {
                format!("{bound}/udp,{tcp_bound}/tcp")
            });
            udp_sockets.push(socket);
            tcp_listeners.push(listener);
        }

        let store = Arc::new(
            Store::open(StoreOptions {
                dir: PathBuf::from(&config.storage.path),
                max_dataset_bytes: config.admin_index.ram_bytes,
                max_records: config.admin_index.max_records,
                max_commits_per_minute: config.storage.commit.max_commits_per_minute,
                min_free_bytes: MIN_FREE_BYTES,
            })?
            .store,
        );
        let pipeline = Arc::new(
            Pipeline::new(
                config.clone(),
                &store.dataset(),
                capabilities,
                listeners.clone(),
            )
            .map_err(ServerError::Pipeline)?,
        );
        let metrics = pipeline.metrics();
        let admission = Admission::new(config.server.max_inflight as usize);

        let worker_count = config.server.workers.clamp(1, 64) as usize;
        let workers = WorkerPool::start(
            worker_count,
            usize::try_from(config.server.max_inflight).unwrap_or(64),
            Arc::clone(&pipeline),
        )?;

        let stop = Arc::new(AtomicBool::new(false));
        let reloaded = Arc::new(AtomicBool::new(false));

        struct Startup {
            stop: Arc<AtomicBool>,
            wakers: Vec<Waker>,
            udp: Vec<JoinHandle<io::Result<()>>>,
            tcp: Vec<JoinHandle<io::Result<u64>>>,
            workers: Option<WorkerPool>,
        }
        impl Drop for Startup {
            fn drop(&mut self) {
                if let Some(pool) = self.workers.take() {
                    self.stop.store(true, Ordering::SeqCst);
                    for w in &self.wakers {
                        w.stop()
                    }
                    for h in self.udp.drain(..) {
                        let _ = h.join();
                    }
                    for h in self.tcp.drain(..) {
                        let _ = h.join();
                    }
                    pool.shutdown();
                }
            }
        }
        let mut guard = Startup {
            stop: stop.clone(),
            wakers: vec![],
            udp: vec![],
            tcp: vec![],
            workers: Some(workers),
        };
        for socket in udp_sockets {
            let dispatcher = Arc::new(UdpDispatcher {
                sender: guard
                    .workers
                    .as_ref()
                    .expect("startup pool")
                    .sender
                    .as_ref()
                    .expect("worker sender exists until shutdown")
                    .clone(),
                admission: Arc::clone(&admission),
                pipeline: Arc::clone(&pipeline),
                metrics: Arc::clone(&metrics),
            });
            let (reactor, waker) =
                UdpReactor::new(socket, config.server.udp_recv_slots as usize, dispatcher)?;
            let handle = std::thread::Builder::new()
                .name("dnxpro-udp".to_owned())
                .spawn(move || reactor.run())?;
            guard.wakers.push(waker);
            guard.udp.push(handle);
        }

        let tcp_handler: Arc<dyn TcpHandler> = Arc::new(DnsTcpHandler {
            pipeline: Arc::clone(&pipeline),
            admission: Arc::clone(&admission),

            metrics: Arc::clone(&metrics),
        });
        let tcp_options = TcpOptions {
            max_connections: config.server.tcp_max_conns as usize,
            io_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(config.server.tcp_idle_seconds.max(1)),
        };

        for listener in tcp_listeners {
            let handler = Arc::clone(&tcp_handler);
            let options = tcp_options.clone();
            let stopped = Arc::clone(&stop);
            let handle = std::thread::Builder::new()
                .name("dnxpro-tcp-accept".to_owned())
                .spawn(move || tcp::run(listener, handler, options, stopped))?;
            guard.tcp.push(handle);
        }

        let context = Arc::new(ControlContext::new(
            Arc::clone(&pipeline),
            Arc::clone(&store),
            Arc::clone(&metrics),
            config_path.clone(),
            Arc::clone(&stop),
            Arc::clone(&reloaded),
        ));
        let control = ControlServer::start(
            PathBuf::from(&config.server.control_socket),
            context,
            config.control.max_connections as usize,
        )?;

        log::info!(
            "dnxpro {} ready: {} listener(s), {} worker(s), {}, {}",
            env!("CARGO_PKG_VERSION"),
            listeners.len(),
            worker_count,
            uring::describe(pipeline.capabilities()),
            config.forward.mode.as_str()
        );
        Ok(Self {
            config_path,
            pipeline,
            store,
            metrics,
            admission,
            stop,
            reloaded,
            udp_wakers: std::mem::take(&mut guard.wakers),
            udp_threads: std::mem::take(&mut guard.udp),
            tcp_threads: std::mem::take(&mut guard.tcp),
            workers: guard.workers.take().expect("transfer startup pool"),
            control: Some(control),
            udp_addresses,
            tcp_addresses,
            listeners,
        })
    }

    pub fn listener_exited(&self) -> bool {
        self.tcp_threads.iter().any(JoinHandle::is_finished)
            || self.udp_threads.iter().any(JoinHandle::is_finished)
    }
    /// Flag shared with signal handlers and the control plane.
    #[must_use]
    pub fn stop_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop)
    }

    /// Listener descriptions for status output.
    #[must_use]
    pub fn listeners(&self) -> &[String] {
        &self.listeners
    }

    /// Bound UDP addresses (useful in tests with port 0).
    #[must_use]
    pub fn udp_addresses(&self) -> &[SocketAddr] {
        &self.udp_addresses
    }

    /// Bound TCP addresses (useful in tests with port 0).
    #[must_use]
    pub fn tcp_addresses(&self) -> &[SocketAddr] {
        &self.tcp_addresses
    }

    /// Effective pipeline, for diagnostics.
    #[must_use]
    pub fn pipeline(&self) -> &Arc<Pipeline> {
        &self.pipeline
    }

    /// Current in-flight query count.
    #[must_use]
    pub fn inflight(&self) -> usize {
        self.admission.active()
    }

    /// Reload configuration from disk.
    ///
    /// Listener bindings, worker counts and control-socket limits are
    /// startup-only in v1; everything else (ACLs, forwarding, local data,
    /// hosts, overrides, query policy) is swapped atomically.
    ///
    /// # Errors
    /// Returns a configuration, storage or pipeline error. On failure the old
    /// runtime remains active.
    pub fn reload(&self) -> Result<Vec<String>, ServerError> {
        let config = Config::load(&self.config_path)
            .map_err(|error| ServerError::Config(error.to_string()))?;
        let warnings = config
            .validate()
            .map_err(|error| ServerError::Config(error.to_string()))?;
        let dataset = self.store.dataset();
        self.pipeline
            .reload(config, &dataset)
            .map_err(ServerError::Pipeline)?;
        log::info!("configuration reloaded from {:?}", self.config_path);
        Ok(warnings)
    }

    /// Whether a control-plane reload has been applied since the last check.
    #[must_use]
    pub fn take_reload_notice(&self) -> bool {
        self.reloaded.swap(false, Ordering::SeqCst)
    }

    /// Ask every listener and the control socket to stop.
    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        for waker in &self.udp_wakers {
            waker.stop();
        }
    }

    /// Orderly shutdown: stop accepting, wake the ring threads, drain the
    /// worker pool and remove the control socket.
    ///
    /// # Errors
    /// Returns the first listener or ring error observed during shutdown.
    pub fn stop(mut self) -> io::Result<()> {
        self.request_stop();
        let mut first_error = None;
        if let Some(control) = self.control.take() {
            if let Err(error) = control.stop() {
                first_error = Some(error);
            }
        }
        for handle in self.udp_threads.drain(..) {
            match handle.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    first_error.get_or_insert(error);
                }
                Err(_) => {
                    first_error
                        .get_or_insert_with(|| io::Error::other("a UDP reactor thread panicked"));
                }
            }
        }
        for handle in self.tcp_threads.drain(..) {
            match handle.join() {
                Ok(Ok(_)) => {}
                Ok(Err(error)) => {
                    first_error.get_or_insert(error);
                }
                Err(_) => {
                    first_error
                        .get_or_insert_with(|| io::Error::other("a TCP accept thread panicked"));
                }
            }
        }
        // Workers finish their current bounded query before exiting.
        self.workers.shutdown();
        if let Ok(store) = Arc::try_unwrap(self.store) {
            if let Err(error) = store.shutdown() {
                first_error.get_or_insert(error);
            }
        } else {
            return Err(io::Error::other("store still in use during shutdown"));
        }
        log::info!(
            "dnxpro stopped: {} total queries, {} forwarded",
            self.metrics
                .counters
                .snapshot()
                .iter()
                .find(|(name, _)| name == "queries")
                .map_or(0, |(_, value)| *value),
            self.metrics
                .counters
                .snapshot()
                .iter()
                .find(|(name, _)| name == "answers_forwarded")
                .map_or(0, |(_, value)| *value)
        );
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::codec::{self, Header, Message, Name, Question};
    use crate::core::config::Config;
    use std::io::{Read, Write};

    fn config(dir: &std::path::Path, hosts: &std::path::Path) -> Config {
        Config::from_toml_str(&format!(
            r#"
[server]
listen = ["127.0.0.1:0"]
control_socket = "{}"
workers = 2
max_inflight = 8
udp_recv_slots = 4
domain_needed = false
[storage]
path = "{}"
[local]
hosts_files = ["{}"]
"#,
            dir.join("control.sock").display(),
            dir.join("store").display(),
            hosts.display()
        ))
        .expect("config")
    }

    fn query(name: &str) -> Vec<u8> {
        codec::serialize(
            &Message {
                header: Header {
                    id: 0x1234,
                    rd: true,
                    ..Header::default()
                },
                questions: vec![Question {
                    name: Name::from_ascii(name).expect("name"),
                    qtype: codec::rtype::A,
                    qclass: codec::CLASS_IN,
                }],
                ..Message::default()
            },
            512,
        )
        .expect("serialize")
    }

    #[test]
    fn udp_and_tcp_answer_local_hosts() {
        if !uring::probe().is_ok_and(|caps| caps.tier.is_some()) {
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let hosts = dir.path().join("hosts");
        std::fs::write(&hosts, "192.0.2.44 nas.lan\n").expect("hosts");
        let config = config(dir.path(), &hosts);
        let server = Server::start(config, dir.path().join("dnxpro.toml")).expect("server");
        let udp_address = server.udp_addresses()[0];
        let tcp_address = server.tcp_addresses()[0];

        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("udp");
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        socket
            .send_to(&query("nas.lan"), udp_address)
            .expect("send");
        let mut buffer = [0u8; 512];
        let (length, _) = socket.recv_from(&mut buffer).expect("recv");
        let response = codec::parse(&buffer[..length]).expect("parse");
        assert_eq!(response.header.rcode, 0);
        assert_eq!(response.answers.len(), 1);

        let mut stream = std::net::TcpStream::connect(tcp_address).expect("tcp");
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        let request = query("nas.lan");
        let length = u16::try_from(request.len()).expect("length");
        stream.write_all(&length.to_be_bytes()).expect("write");
        stream.write_all(&request).expect("write");
        let mut header = [0u8; 2];
        stream.read_exact(&mut header).expect("read");
        let mut response = vec![0u8; usize::from(u16::from_be_bytes(header))];
        stream.read_exact(&mut response).expect("read");
        let response = codec::parse(&response).expect("parse");
        assert_eq!(response.answers.len(), 1);

        server.stop().expect("stop");
    }

    #[test]
    fn refused_header_is_well_formed() {
        let request = query("example.com");
        let response = refused_response(&request).expect("refused");
        let parsed = codec::parse(&response).expect("parse");
        assert!(parsed.header.qr);
        assert_eq!(parsed.header.rcode, 5);
        assert_eq!(parsed.header.id, 0x1234);
    }
}
