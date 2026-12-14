//! Unix control plane: framing, authorization and handlers.
//!
//! The control socket is the trust boundary for both `dnxtool` and `dnxapi`.
//! Requests are length-prefixed binary protobuf messages; mutations are
//! acknowledged only after the durable commit returns. Peer credentials are
//! read once per connection with `SO_PEERCRED`; root and the configured admin
//! groups may mutate, everyone able to open the socket may read.

use std::collections::VecDeque;
use std::io;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use buffa::Message as _;

use crate::core::cache;
use crate::core::codec::{self, Name};
use crate::core::config::Config;
use crate::core::local;
use crate::core::metrics::Metrics;
use crate::core::pipeline::{log_entry, Pipeline};
use crate::io::peer::{self, PeerCredentials};
use crate::proto::control::{
    self, request, response, CacheRequest, CacheResponse, ConfigRequest, ConfigResponse, Counter,
    LatencyBucket, LogRequest, LogResponse, QueryRequest, QueryResponse, RecordRequest,
    RecordResponse, Request, Response, RuleRequest, ShutdownRequest, ShutdownResponse,
    StatsResponse, Status, StatusCode, StorageRequest, StorageResponse, UpstreamInfo,
    UpstreamRequest, UpstreamResponse, ZoneRequest, ZoneResponse,
};
use crate::storage::key::{self, NS_RRSET};
use crate::storage::model::{StoredRrset, StoredZone};
use crate::storage::store::{Store, StoreError};

pub use crate::io::control_client::{
    call, read_frame, write_frame, MAX_REQUEST_FRAME, MAX_RESPONSE_FRAME, PROTOCOL_VERSION,
};

/// Effective role of a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Status, stats, queries, reads.
    Read,
    /// Mutations, reload, shutdown.
    Admin,
}

/// Dependencies shared by control handlers and the server lifecycle.
pub struct ControlContext {
    /// Query pipeline.
    pub pipeline: Arc<Pipeline>,
    /// Durable store.
    pub store: Arc<Store>,
    /// Metrics.
    pub metrics: Arc<Metrics>,
    /// Path to the active configuration file.
    pub config_path: PathBuf,
    /// Process start time.
    pub started: Instant,
    /// Set to request shutdown.
    pub shutdown: Arc<AtomicBool>,
    /// Set when a reload succeeded so the main loop can log it.
    pub reloaded: Arc<AtomicBool>,

    /// Recent log lines (bounded RAM).
    pub log_lines: Mutex<VecDeque<String>>,
    /// Admin GIDs from configuration.
    pub admin_gids: Vec<u32>,
    /// Read GIDs from configuration.
    pub read_gids: Vec<u32>,
}

impl ControlContext {
    /// Build a context.
    #[must_use]
    pub fn new(
        pipeline: Arc<Pipeline>,
        store: Arc<Store>,
        metrics: Arc<Metrics>,
        config_path: PathBuf,
        shutdown: Arc<AtomicBool>,
        reloaded: Arc<AtomicBool>,
    ) -> Self {
        let config = pipeline.config();
        let target = pipeline.clone();
        store.prepare_index(move |data| target.prepare(data));
        Self {
            pipeline,
            store,
            metrics,
            config_path,
            started: Instant::now(),
            shutdown,
            reloaded,

            log_lines: Mutex::new(VecDeque::with_capacity(256)),
            admin_gids: config.control.admin_gids.clone(),
            read_gids: config.control.read_gids.clone(),
        }
    }

    fn role(&self, credentials: PeerCredentials) -> Role {
        if credentials.uid == 0 {
            return Role::Admin;
        }
        if self.admin_gids.contains(&credentials.gid) {
            return Role::Admin;
        }
        Role::Read
    }

    #[expect(
        clippy::expect_used,
        reason = "lock poisoning is fatal in this codebase"
    )]
    fn log(&self, line: String) {
        let mut lines = self.log_lines.lock().expect("log lines lock");
        if lines.len() == 256 {
            lines.pop_front();
        }
        lines.push_back(line);
    }
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

struct Endpoint {
    path: PathBuf,
    _owner: std::fs::File,
    identity: (u64, u64),
}
impl Drop for Endpoint {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt;
        if std::fs::symlink_metadata(&self.path).is_ok_and(|m| (m.dev(), m.ino()) == self.identity)
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}
/// A running control socket.
pub struct ControlServer {
    path: PathBuf,
    stopped: Arc<AtomicBool>,
    connections: Arc<AtomicUsize>,
    handle: std::thread::JoinHandle<io::Result<()>>,
}

impl std::fmt::Debug for ControlServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlServer")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl ControlServer {
    /// Start serving on `path`.
    ///
    /// # Errors
    /// Returns bind, directory-creation or permission errors.
    pub fn start(
        path: PathBuf,
        context: Arc<ControlContext>,
        max_connections: usize,
    ) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let owner = crate::io::staging::lock_file(&path)?;
        owner.try_lock()?;
        if let Ok(m) = std::fs::symlink_metadata(&path) {
            if !m.file_type().is_socket() {
                return Err(io::Error::other("control path is not a socket"));
            }
            match UnixStream::connect(&path) {
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(&path)?
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "control socket in use",
                    ))
                }
            }
        }
        let listener = UnixListener::bind(&path)?;
        let m = std::fs::symlink_metadata(&path)?;
        let endpoint = Endpoint {
            path: path.clone(),
            _owner: owner,
            identity: (m.dev(), m.ino()),
        };
        listener.set_nonblocking(true)?;
        // 0660: owner and group can connect; the directory restricts others.
        {
            use std::os::unix::fs::PermissionsExt;
            let permissions = std::fs::Permissions::from_mode(0o660);
            std::fs::set_permissions(&path, permissions)?;
        }
        let stopped = Arc::new(AtomicBool::new(false));
        let connections = Arc::new(AtomicUsize::new(0));
        let handle = {
            let path = path.clone();
            let stopped = Arc::clone(&stopped);
            let connections = Arc::clone(&connections);
            std::thread::Builder::new()
                .name("dnxpro-control".to_owned())
                .spawn(move || {
                    let _endpoint = endpoint;
                    serve(
                        listener,
                        context,
                        max_connections.max(1),
                        stopped,
                        connections,
                        path,
                    )
                })?
        };
        Ok(Self {
            path,
            stopped,
            connections,
            handle,
        })
    }

    /// Stop accepting, wait for the accept thread, and unlink the socket.
    ///
    /// # Errors
    /// Returns the accept thread's error.
    pub fn stop(self) -> io::Result<()> {
        self.stopped.store(true, Ordering::SeqCst);
        let result = self
            .handle
            .join()
            .map_err(|_| io::Error::other("control accept thread panicked"))?;
        // Wait briefly for connection threads to observe shutdown.
        for _ in 0..50 {
            if self.connections.load(Ordering::SeqCst) == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        result
    }
}

fn serve(
    listener: UnixListener,
    context: Arc<ControlContext>,
    max_connections: usize,
    stopped: Arc<AtomicBool>,
    connections: Arc<AtomicUsize>,
    path: PathBuf,
) -> io::Result<()> {
    while !stopped.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                if connections.load(Ordering::SeqCst) >= max_connections {
                    // Hard limit: shed the connection rather than queue it.
                    drop(stream);
                    continue;
                }
                connections.fetch_add(1, Ordering::SeqCst);
                let context = Arc::clone(&context);
                let connections = Arc::clone(&connections);
                let stopped = Arc::clone(&stopped);
                let reserved = Arc::clone(&connections);
                if let Err(err) = std::thread::Builder::new()
                    .name("dnxpro-control-conn".to_owned())
                    .spawn(move || {
                        if let Err(error) = serve_connection(&stream, &context, &stopped) {
                            log::debug!("control connection ended: {error}");
                        }
                        reserved.fetch_sub(1, Ordering::SeqCst);
                    })
                {
                    connections.fetch_sub(1, Ordering::SeqCst);
                    log::warn!("control spawn: {err}");
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => {
                log::error!("control accept failed on {path:?}: {error}");
                return Err(error);
            }
        }
    }
    Ok(())
}

fn serve_connection(
    stream: &UnixStream,
    context: &ControlContext,
    stopped: &AtomicBool,
) -> io::Result<()> {
    let credentials = peer::peer_credentials(stream)
        .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))?;
    let role = context.role(credentials);
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut reader = stream.try_clone()?;
    let mut writer = stream.try_clone()?;
    while !stopped.load(Ordering::SeqCst) {
        let frame = match read_frame(&mut reader, MAX_REQUEST_FRAME) {
            Ok(frame) => frame,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::ConnectionReset
                ) =>
            {
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let request = match Request::decode_from_slice(&frame) {
            Ok(request) => request,
            Err(_) => {
                let response =
                    error_response(0, 0, StatusCode::INVALID_ARGUMENT, "malformed request");
                let bytes = response.encode_to_vec();
                let _ = write_frame(&mut writer, &bytes, MAX_RESPONSE_FRAME);
                return Ok(());
            }
        };
        let response = handle(request, role, context);
        let bytes = response.encode_to_vec();
        if bytes.len() > MAX_RESPONSE_FRAME {
            let response = error_response(
                response.protocol_version,
                response.request_id,
                StatusCode::RESOURCE_EXHAUSTED,
                "response too large",
            );
            write_frame(&mut writer, &response.encode_to_vec(), MAX_RESPONSE_FRAME)?;
        } else {
            write_frame(&mut writer, &bytes, MAX_RESPONSE_FRAME)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Handler dispatch
// ---------------------------------------------------------------------------

/// Handle one decoded request. Public so tests and the API can share the
/// exact semantics without a socket.
#[must_use]
pub fn handle(request: Request, role: Role, context: &ControlContext) -> Response {
    let request_id = request.request_id;
    if request.protocol_version != PROTOCOL_VERSION {
        return error_response(
            PROTOCOL_VERSION,
            request_id,
            StatusCode::UNSUPPORTED_VERSION,
            "control protocol version 1 is required",
        );
    }
    let Some(body) = request.body else {
        return error_response(
            PROTOCOL_VERSION,
            request_id,
            StatusCode::INVALID_ARGUMENT,
            "request body is missing",
        );
    };
    let response = match body {
        request::Body::Status(_) => ok(
            request_id,
            response::Body::StatusResponse(Box::new(status(context))),
        ),
        request::Body::Stats(_) => ok(request_id, response::Body::Stats(Box::new(stats(context)))),
        request::Body::Query(query) => query_handler(&query, request_id, context),
        request::Body::Cache(cache_request) => {
            cache_handler(&cache_request, request_id, role, context)
        }
        request::Body::Record(record) => record_handler(&record, request_id, role, context),
        request::Body::Zone(zone) => zone_handler(&zone, request_id, role, context),
        request::Body::Rule(rule) => rule_handler(&rule, request_id),
        request::Body::Upstream(upstream) => upstream_handler(&upstream, request_id, context),
        request::Body::Config(config) => config_handler(&config, request_id, role, context),
        request::Body::Storage(storage) => storage_handler(&storage, request_id, role, context),
        request::Body::Log(log) => log_handler(&log, request_id, role, context),
        request::Body::Shutdown(shutdown) => shutdown_handler(&shutdown, request_id, role, context),
    };
    if matches!(&response.body, Some(response::Body::Shutdown(_))) {
        context.shutdown.store(true, Ordering::SeqCst);
    }
    response
}

fn ok(request_id: u64, body: response::Body) -> Response {
    Response {
        protocol_version: PROTOCOL_VERSION,
        request_id,
        status: Status {
            code: StatusCode::OK.into(),
            message: String::new(),
            ..Default::default()
        }
        .into(),
        next_cursor: Vec::new(),
        body: Some(body),
        ..Default::default()
    }
}

fn error_response(
    protocol_version: u32,
    request_id: u64,
    code: StatusCode,
    message: &str,
) -> Response {
    Response {
        protocol_version,
        request_id,
        status: Status {
            code: code.into(),
            message: message.to_owned(),
            ..Default::default()
        }
        .into(),
        next_cursor: Vec::new(),
        body: None,
        ..Default::default()
    }
}

fn store_error(error: StoreError) -> (StatusCode, String) {
    match error {
        StoreError::Key(e) => (StatusCode::INVALID_ARGUMENT, e.to_string()),
        StoreError::InvalidArgument(message) => (StatusCode::INVALID_ARGUMENT, message),
        StoreError::NotFound(message) => (StatusCode::NOT_FOUND, message),
        StoreError::GenerationMismatch { expected, actual } => (
            StatusCode::FAILED_PRECONDITION,
            format!("generation mismatch: expected {expected}, current {actual}"),
        ),
        StoreError::ResourceExhausted(message) => (StatusCode::RESOURCE_EXHAUSTED, message),
        StoreError::FailedPrecondition(message) => (StatusCode::FAILED_PRECONDITION, message),
        StoreError::Snapshot(error) => (StatusCode::FAILED_PRECONDITION, error.to_string()),
        StoreError::Lsm(message) => (StatusCode::INTERNAL, message),
        StoreError::Io(error) => (StatusCode::INTERNAL, error.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Status and stats
// ---------------------------------------------------------------------------

fn status(context: &ControlContext) -> control::StatusResponse {
    let dataset = context.store.dataset();
    let index = context.pipeline.index();
    let forwarder = context.pipeline.forwarder();
    let upstreams = forwarder
        .upstreams()
        .iter()
        .map(|upstream| {
            let health = upstream.health();
            UpstreamInfo {
                address: upstream.address().to_owned(),
                healthy: health.healthy,
                consecutive_failures: health.consecutive_failures,
                queries: health.queries,
                timeouts: health.timeouts,
                failures: health.failures,
                ..Default::default()
            }
        })
        .collect();
    control::StatusResponse {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        engine: "coordinode-lsm".to_owned(),
        io_uring_tier: context.pipeline.capabilities().tier_label().to_owned(),
        ready: true,
        uptime_seconds: context.started.elapsed().as_secs(),
        storage_generation: dataset.generation,
        record_count: u32::try_from(dataset.record_count()).unwrap_or(u32::MAX),
        zone_count: u32::try_from(dataset.zone_count()).unwrap_or(u32::MAX),
        listeners: context.pipeline.listeners().to_vec(),
        upstreams,
        index_bytes: u64::try_from(index.estimated_bytes()).unwrap_or(u64::MAX),
        forward_mode: context.pipeline.forward_mode().as_str().to_owned(),
        ..Default::default()
    }
}

fn stats(context: &ControlContext) -> StatsResponse {
    StatsResponse {
        counters: context
            .metrics
            .counters
            .snapshot()
            .into_iter()
            .map(|(name, value)| Counter {
                name,
                value,
                ..Default::default()
            })
            .collect(),
        latency: context
            .metrics
            .latency()
            .into_iter()
            .map(|(upper_micros, count)| LatencyBucket {
                upper_micros,
                count,
                ..Default::default()
            })
            .collect(),
        rss_bytes: context.metrics.rss_bytes(),
        open_fds: context.metrics.open_fds(),
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// Query
// ---------------------------------------------------------------------------

fn query_handler(request: &QueryRequest, request_id: u64, context: &ControlContext) -> Response {
    if request.name.trim().is_empty() {
        return error_response(
            PROTOCOL_VERSION,
            request_id,
            StatusCode::INVALID_ARGUMENT,
            "query name is required",
        );
    }
    let name = match Name::from_ascii(&request.name) {
        Ok(name) => name,
        Err(error) => {
            return error_response(
                PROTOCOL_VERSION,
                request_id,
                StatusCode::INVALID_ARGUMENT,
                &error.to_string(),
            );
        }
    };
    let qtype = if request.rtype == 0 {
        codec::rtype::A
    } else {
        match u16::try_from(request.rtype) {
            Ok(value) => value,
            Err(_) => {
                return error_response(
                    PROTOCOL_VERSION,
                    request_id,
                    StatusCode::INVALID_ARGUMENT,
                    "record type exceeds 65535",
                );
            }
        }
    };
    let client: std::net::IpAddr = if request.client.trim().is_empty() {
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    } else {
        match request.client.parse() {
            Ok(value) => value,
            Err(_) => {
                return error_response(
                    PROTOCOL_VERSION,
                    request_id,
                    StatusCode::INVALID_ARGUMENT,
                    "client address is invalid",
                );
            }
        }
    };
    let query = codec::Message {
        header: codec::Header {
            id: 0,
            rd: true,
            ..Default::default()
        },
        questions: vec![codec::Question {
            name,
            qtype,
            qclass: codec::CLASS_IN,
        }],
        ..Default::default()
    };
    let resolution = context
        .pipeline
        .resolve_message(&query, client, request.trace);
    let response = QueryResponse {
        rcode: u32::from(resolution.response.header.rcode),
        answers: resolution
            .response
            .answers
            .iter()
            .map(dns_record_to_proto)
            .collect(),
        authority: resolution
            .response
            .authority
            .iter()
            .map(dns_record_to_proto)
            .collect(),
        additional: resolution
            .response
            .additional
            .iter()
            .map(dns_record_to_proto)
            .collect(),
        source: resolution.source.to_owned(),
        elapsed_micros: u64::try_from(resolution.elapsed.as_micros()).unwrap_or(u64::MAX),
        trace: resolution.trace.clone(),
        ..Default::default()
    };
    if context.pipeline.config().server.query_log {
        context
            .metrics
            .log_query(log_entry(&query, client, &resolution));
    }
    ok(request_id, response::Body::Query(Box::new(response)))
}

fn dns_record_to_proto(record: &codec::Record) -> control::Record {
    let rdata = match codec::rdata_to_wire(&record.rdata) {
        Ok(bytes) => codec::rdata_to_text(record.rtype, &bytes)
            .unwrap_or_else(|_| format!("\\# {} {}", bytes.len(), hex(&bytes))),
        Err(_) => "\\# 0 ".to_owned(),
    };
    control::Record {
        name: record.name.to_ascii(),
        rtype: u32::from(record.rtype),
        class: u32::from(record.class),
        ttl: record.ttl,
        rdata: vec![rdata],
        ..Default::default()
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

// ---------------------------------------------------------------------------
// Cache
// ---------------------------------------------------------------------------

fn cache_handler(
    request: &CacheRequest,
    request_id: u64,
    role: Role,
    context: &ControlContext,
) -> Response {
    let Some(action) = request.action.as_known() else {
        return error_response(
            PROTOCOL_VERSION,
            request_id,
            StatusCode::INVALID_ARGUMENT,
            "unknown cache action",
        );
    };
    if action != control::cache_request::Action::Stat && role != Role::Admin {
        return error_response(
            PROTOCOL_VERSION,
            request_id,
            StatusCode::PERMISSION_DENIED,
            "cache mutation requires the admin role",
        );
    }
    match action {
        control::cache_request::Action::Stat => {
            let stats = cache::stats(&context.pipeline.index());
            ok(
                request_id,
                response::Body::Cache(Box::new(CacheResponse {
                    bytes: stats.bytes,
                    records: stats.records,
                    zones: stats.zones,
                    generation: stats.generation,
                    entries: Vec::new(),
                    ..Default::default()
                })),
            )
        }
        control::cache_request::Action::FlushAll => {
            let dataset = match context.store.reload() {
                Ok(dataset) => dataset,
                Err(error) => {
                    let (code, message) = store_error(error);
                    return error_response(PROTOCOL_VERSION, request_id, code, &message);
                }
            };
            if let Err(error) = context.pipeline.rebuild_index(&dataset) {
                return error_response(
                    PROTOCOL_VERSION,
                    request_id,
                    StatusCode::RESOURCE_EXHAUSTED,
                    &error,
                );
            }
            let stats = cache::stats(&context.pipeline.index());
            context.log(format!("cache flushed: generation {}", stats.generation));
            ok(
                request_id,
                response::Body::Cache(Box::new(CacheResponse {
                    bytes: stats.bytes,
                    records: stats.records,
                    zones: stats.zones,
                    generation: stats.generation,
                    entries: Vec::new(),
                    ..Default::default()
                })),
            )
        }
        control::cache_request::Action::FlushName => {
            // The resident index is derived from the durable LSM dataset; a
            // name-scoped invalidation cannot change durable data, so rebuild
            // the whole index instead of pretending to evict one key.
            let dataset = match context.store.reload() {
                Ok(dataset) => dataset,
                Err(error) => {
                    let (code, message) = store_error(error);
                    return error_response(PROTOCOL_VERSION, request_id, code, &message);
                }
            };
            if let Err(error) = context.pipeline.rebuild_index(&dataset) {
                return error_response(
                    PROTOCOL_VERSION,
                    request_id,
                    StatusCode::RESOURCE_EXHAUSTED,
                    &error,
                );
            }
            let stats = cache::stats(&context.pipeline.index());
            ok(
                request_id,
                response::Body::Cache(Box::new(CacheResponse {
                    bytes: stats.bytes,
                    records: stats.records,
                    zones: stats.zones,
                    generation: stats.generation,
                    entries: Vec::new(),
                    ..Default::default()
                })),
            )
        }
        control::cache_request::Action::Dump => {
            let limit = if request.limit == 0 {
                100
            } else {
                request.limit
            };
            let entries = cache::dump(
                &context.pipeline.index(),
                if request.name.trim().is_empty() {
                    None
                } else {
                    Some(&request.name)
                },
                limit as usize,
            )
            .into_iter()
            .flat_map(local::rrset_to_proto)
            .collect::<Vec<_>>();
            let stats = cache::stats(&context.pipeline.index());
            ok(
                request_id,
                response::Body::Cache(Box::new(CacheResponse {
                    bytes: stats.bytes,
                    records: stats.records,
                    zones: stats.zones,
                    entries,
                    generation: stats.generation,
                    ..Default::default()
                })),
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Records and zones
// ---------------------------------------------------------------------------

fn record_handler(
    request: &RecordRequest,
    request_id: u64,
    role: Role,
    context: &ControlContext,
) -> Response {
    let Some(action) = request.action.and_then(|a| a.as_known()) else {
        return error_response(
            PROTOCOL_VERSION,
            request_id,
            StatusCode::INVALID_ARGUMENT,
            "unknown record action",
        );
    };
    if action != control::record_request::Action::Get
        && action != control::record_request::Action::List
        && role != Role::Admin
    {
        return error_response(
            PROTOCOL_VERSION,
            request_id,
            StatusCode::PERMISSION_DENIED,
            "record mutation requires the admin role",
        );
    }
    let expected = request.expected_generation;
    let snapshot = context.store.dataset();
    match action {
        control::record_request::Action::Put => {
            let Some(record) = request.record.as_option() else {
                return error_response(
                    PROTOCOL_VERSION,
                    request_id,
                    StatusCode::INVALID_ARGUMENT,
                    "record body is required",
                );
            };
            let rrset = match proto_to_rrset(record) {
                Ok(rrset) => rrset,
                Err(message) => {
                    return error_response(
                        PROTOCOL_VERSION,
                        request_id,
                        StatusCode::INVALID_ARGUMENT,
                        &message,
                    );
                }
            };
            let stored = match context.store.put_record(rrset.clone(), expected) {
                Ok(dataset) => dataset,
                Err(error) => {
                    let (code, message) = store_error(error);
                    return error_response(PROTOCOL_VERSION, request_id, code, &message);
                }
            };
            context.metrics.commits();
            ok(
                request_id,
                response::Body::Record(Box::new(RecordResponse {
                    records: local::rrset_to_proto(&rrset),
                    next_cursor: Vec::new(),
                    generation: stored.generation,
                    ..Default::default()
                })),
            )
        }
        control::record_request::Action::Get => {
            let Some(record) = request.record.as_option() else {
                return error_response(
                    PROTOCOL_VERSION,
                    request_id,
                    StatusCode::INVALID_ARGUMENT,
                    "record body is required",
                );
            };
            let class = if record.class == 0 { 1 } else { record.class };
            let Ok(class) = u16::try_from(class) else {
                return error_response(
                    PROTOCOL_VERSION,
                    request_id,
                    StatusCode::INVALID_ARGUMENT,
                    "class exceeds 65535",
                );
            };
            let rtype = match u16::try_from(record.rtype) {
                Ok(value) => value,
                Err(_) => {
                    return error_response(
                        PROTOCOL_VERSION,
                        request_id,
                        StatusCode::INVALID_ARGUMENT,
                        "record type exceeds 65535",
                    );
                }
            };
            match snapshot
                .get(&record.name, rtype, class)
                .map_err(StoreError::Key)
            {
                Ok(Some(rrset)) => ok(
                    request_id,
                    response::Body::Record(Box::new(RecordResponse {
                        records: local::rrset_to_proto(rrset),
                        generation: snapshot.generation,
                        ..Default::default()
                    })),
                ),
                Ok(None) => error_response(
                    PROTOCOL_VERSION,
                    request_id,
                    StatusCode::NOT_FOUND,
                    "record not found",
                ),
                Err(error) => {
                    let (code, message) = store_error(error);
                    error_response(PROTOCOL_VERSION, request_id, code, &message)
                }
            }
        }
        control::record_request::Action::Delete => {
            let Some(record) = request.record.as_option() else {
                return error_response(
                    PROTOCOL_VERSION,
                    request_id,
                    StatusCode::INVALID_ARGUMENT,
                    "record body is required",
                );
            };
            let class = if record.class == 0 { 1 } else { record.class };
            let Ok(class) = u16::try_from(class) else {
                return error_response(
                    PROTOCOL_VERSION,
                    request_id,
                    StatusCode::INVALID_ARGUMENT,
                    "class exceeds 65535",
                );
            };
            let rtype = match u16::try_from(record.rtype) {
                Ok(value) => value,
                Err(_) => {
                    return error_response(
                        PROTOCOL_VERSION,
                        request_id,
                        StatusCode::INVALID_ARGUMENT,
                        "record type exceeds 65535",
                    );
                }
            };
            match context
                .store
                .delete_record(&record.name, rtype, class, expected)
            {
                Ok(dataset) => {
                    context.metrics.commits();
                    ok(
                        request_id,
                        response::Body::Record(Box::new(RecordResponse {
                            generation: dataset.generation,
                            ..Default::default()
                        })),
                    )
                }
                Err(error) => {
                    let (code, message) = store_error(error);
                    error_response(PROTOCOL_VERSION, request_id, code, &message)
                }
            }
        }
        control::record_request::Action::List => {
            let limit = if request.limit == 0 {
                100
            } else {
                request.limit.min(1000)
            };
            match Store::records_from(
                &snapshot,
                if request.zone.trim().is_empty() {
                    None
                } else {
                    Some(&request.zone)
                },
                if request.cursor.is_empty() {
                    None
                } else {
                    Some(&request.cursor)
                },
                limit as usize,
            ) {
                Ok((records, next)) => {
                    // Both envelopes include the cursor (hex in JSON), generation and framing.
                    let mut wire = 1024;
                    let mut json = 1024;
                    let mut page = RecordResponse {
                        generation: snapshot.generation,
                        next_cursor: next.unwrap_or_default(),
                        ..Default::default()
                    };
                    let mut last = None;
                    for rr in records {
                        let chunk = local::rrset_to_proto(&rr);
                        for record in &chunk {
                            wire += record.encode_to_vec().len() + 6;
                            // Upper bound for record_value's field names, decimal fields, type mnemonic,
                            // separators and quotes. Count escaped RDATA in encoded bytes.
                            json += 128
                                + record.name.len()
                                + record
                                    .rdata
                                    .iter()
                                    .flat_map(|s| s.bytes())
                                    .map(|b| match b {
                                        b'"' | b'\\' => 2,
                                        0..=31 => 6,
                                        _ => 1,
                                    })
                                    .sum::<usize>();
                        }
                        if wire > MAX_RESPONSE_FRAME || json > MAX_RESPONSE_FRAME {
                            let Some(cursor) = last else {
                                return error_response(
                                    PROTOCOL_VERSION,
                                    request_id,
                                    StatusCode::RESOURCE_EXHAUSTED,
                                    "single RRset exceeds page budget",
                                );
                            };
                            page.next_cursor = cursor;
                            break;
                        }
                        last = local::admin_key(&rr.name, rr.rtype, rr.class).ok();
                        page.records.extend(chunk);
                    }
                    ok(request_id, response::Body::Record(Box::new(page)))
                }
                Err(error) => {
                    let (code, message) = store_error(error);
                    error_response(PROTOCOL_VERSION, request_id, code, &message)
                }
            }
        }
    }
}

fn proto_to_rrset(record: &control::Record) -> Result<StoredRrset, String> {
    if record.name.trim().is_empty() {
        return Err("record name is required".to_owned());
    }
    let name = key::canonical_name(&record.name).map_err(|err| err.to_string())?;
    let rtype = u16::try_from(record.rtype).map_err(|_| "record type exceeds 65535".to_owned())?;
    let class = if record.class == 0 {
        1
    } else {
        u16::try_from(record.class).map_err(|_| "record class exceeds 65535".to_owned())?
    };
    if record.rdata.is_empty() {
        return Err("record needs at least one RDATA value".to_owned());
    }
    if record.rdata.len() > 256 {
        return Err("record has more than 256 RDATA values".to_owned());
    }
    let mut rdatas = Vec::with_capacity(record.rdata.len());
    for text in &record.rdata {
        let bytes = codec::rdata_from_text(rtype, text)
            .map_err(|error| format!("RDATA {text:?}: {error}"))?;
        rdatas.push(bytes);
    }
    Ok(StoredRrset {
        name,
        rtype,
        class,
        ttl: record.ttl,
        rdatas,
        flags: 0,
    })
}

fn zone_handler(
    request: &ZoneRequest,
    request_id: u64,
    role: Role,
    context: &ControlContext,
) -> Response {
    let Some(action) = request.action.and_then(|a| a.as_known()) else {
        return error_response(
            PROTOCOL_VERSION,
            request_id,
            StatusCode::INVALID_ARGUMENT,
            "unknown zone action",
        );
    };
    if action != control::zone_request::Action::Show
        && action != control::zone_request::Action::List
        && role != Role::Admin
    {
        return error_response(
            PROTOCOL_VERSION,
            request_id,
            StatusCode::PERMISSION_DENIED,
            "zone mutation requires the admin role",
        );
    }
    let expected = request.expected_generation;
    let snapshot = context.store.dataset();
    match action {
        control::zone_request::Action::Add => {
            let Some(zone) = request.zone.as_option() else {
                return error_response(
                    PROTOCOL_VERSION,
                    request_id,
                    StatusCode::INVALID_ARGUMENT,
                    "zone body is required",
                );
            };
            let apex = match key::canonical_name(&zone.apex) {
                Ok(apex) => apex,
                Err(error) => {
                    return error_response(
                        PROTOCOL_VERSION,
                        request_id,
                        StatusCode::INVALID_ARGUMENT,
                        &error.to_string(),
                    );
                }
            };
            let class = if zone.class == 0 {
                1
            } else {
                match u16::try_from(zone.class) {
                    Ok(class) => class,
                    Err(_) => {
                        return error_response(
                            PROTOCOL_VERSION,
                            request_id,
                            StatusCode::INVALID_ARGUMENT,
                            "zone class exceeds 65535",
                        );
                    }
                }
            };
            let stored = StoredZone {
                apex,
                class,
                serial: zone.serial,
                authoritative: zone.authoritative,
                flags: 0,
            };
            match context.store.add_zone(stored.clone(), expected) {
                Ok(dataset) => {
                    context.metrics.commits();
                    ok(
                        request_id,
                        response::Body::Zone(Box::new(ZoneResponse {
                            zones: vec![stored_zone_to_proto(&stored.clone(), 0)],
                            next_cursor: Vec::new(),
                            generation: dataset.generation,
                            ..Default::default()
                        })),
                    )
                }
                Err(error) => {
                    let duplicate = matches!(error, StoreError::FailedPrecondition(_));
                    let (mut code, message) = store_error(error);
                    if duplicate {
                        code = StatusCode::ALREADY_EXISTS;
                    }
                    error_response(PROTOCOL_VERSION, request_id, code, &message)
                }
            }
        }
        control::zone_request::Action::Show => {
            let Some(zone) = request.zone.as_option() else {
                return error_response(
                    PROTOCOL_VERSION,
                    request_id,
                    StatusCode::INVALID_ARGUMENT,
                    "zone body is required",
                );
            };
            let class = if zone.class == 0 { 1 } else { zone.class };
            let Ok(class) = u16::try_from(class) else {
                return error_response(
                    PROTOCOL_VERSION,
                    request_id,
                    StatusCode::INVALID_ARGUMENT,
                    "class exceeds 65535",
                );
            };
            match snapshot
                .get_zone(&zone.apex, class)
                .map_err(StoreError::Key)
            {
                Ok(Some(found)) => {
                    let count = count_records(&snapshot, &found.apex, found.class);
                    ok(
                        request_id,
                        response::Body::Zone(Box::new(ZoneResponse {
                            zones: vec![stored_zone_to_proto(found, count)],
                            generation: snapshot.generation,
                            ..Default::default()
                        })),
                    )
                }
                Ok(None) => error_response(
                    PROTOCOL_VERSION,
                    request_id,
                    StatusCode::NOT_FOUND,
                    "zone not found",
                ),
                Err(error) => {
                    let (code, message) = store_error(error);
                    error_response(PROTOCOL_VERSION, request_id, code, &message)
                }
            }
        }
        control::zone_request::Action::Delete => {
            let Some(zone) = request.zone.as_option() else {
                return error_response(
                    PROTOCOL_VERSION,
                    request_id,
                    StatusCode::INVALID_ARGUMENT,
                    "zone body is required",
                );
            };
            let class = if zone.class == 0 { 1 } else { zone.class };
            let Ok(class) = u16::try_from(class) else {
                return error_response(
                    PROTOCOL_VERSION,
                    request_id,
                    StatusCode::INVALID_ARGUMENT,
                    "class exceeds 65535",
                );
            };
            match context.store.delete_zone(&zone.apex, class, expected) {
                Ok(dataset) => {
                    context.metrics.commits();
                    ok(
                        request_id,
                        response::Body::Zone(Box::new(ZoneResponse {
                            generation: dataset.generation,
                            ..Default::default()
                        })),
                    )
                }
                Err(error) => {
                    let (code, message) = store_error(error);
                    error_response(PROTOCOL_VERSION, request_id, code, &message)
                }
            }
        }
        control::zone_request::Action::List => {
            let limit = if request.limit == 0 {
                100
            } else {
                request.limit.min(1000)
            };
            match Store::zones_from(
                &snapshot,
                (!request.cursor.is_empty()).then_some(request.cursor.as_slice()),
                limit as usize,
            ) {
                Ok((zones, next)) => ok(
                    request_id,
                    response::Body::Zone(Box::new(ZoneResponse {
                        zones: zones
                            .iter()
                            .map(|zone| {
                                stored_zone_to_proto(
                                    zone,
                                    count_records(&snapshot, &zone.apex, zone.class),
                                )
                            })
                            .collect(),
                        next_cursor: next.unwrap_or_default(),
                        generation: snapshot.generation,
                        ..Default::default()
                    })),
                ),
                Err(error) => {
                    let (code, message) = store_error(error);
                    error_response(PROTOCOL_VERSION, request_id, code, &message)
                }
            }
        }
    }
}

fn count_records(dataset: &crate::storage::model::Dataset, apex: &str, class: u16) -> u64 {
    let Ok(prefix) = key::encode_prefix(NS_RRSET, 0, class, apex) else {
        return 0;
    };
    u64::try_from(
        dataset
            .records
            .keys()
            .filter(|key| key.starts_with(&prefix))
            .count(),
    )
    .unwrap_or(u64::MAX)
}

fn stored_zone_to_proto(zone: &StoredZone, record_count: u64) -> control::Zone {
    control::Zone {
        apex: zone.apex.clone(),
        class: u32::from(zone.class),
        serial: zone.serial,
        authoritative: zone.authoritative,
        record_count,
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// Rules, upstreams, config, storage, log, shutdown
// ---------------------------------------------------------------------------

fn rule_handler(_request: &RuleRequest, request_id: u64) -> Response {
    error_response(
        PROTOCOL_VERSION,
        request_id,
        StatusCode::UNIMPLEMENTED,
        "the rewrite rules engine is deferred; no rule endpoints are available in v1",
    )
}

fn upstream_handler(
    request: &UpstreamRequest,
    request_id: u64,
    context: &ControlContext,
) -> Response {
    let forwarder = context.pipeline.forwarder();
    let all = forwarder
        .upstreams()
        .iter()
        .map(|upstream| {
            let health = upstream.health();
            UpstreamInfo {
                address: upstream.address().to_owned(),
                healthy: health.healthy,
                consecutive_failures: health.consecutive_failures,
                queries: health.queries,
                timeouts: health.timeouts,
                failures: health.failures,
                ..Default::default()
            }
        })
        .collect::<Vec<_>>();
    let upstreams = match request.action.as_known() {
        Some(control::upstream_request::Action::Health) if !request.id.trim().is_empty() => all
            .into_iter()
            .filter(|info| info.address == request.id)
            .collect(),
        None => {
            return error_response(
                PROTOCOL_VERSION,
                request_id,
                StatusCode::INVALID_ARGUMENT,
                "unknown upstream action",
            )
        }
        Some(_) => all,
    };
    ok(
        request_id,
        response::Body::Upstream(Box::new(UpstreamResponse {
            upstreams,
            mode: forwarder.mode().as_str().to_owned(),
            ..Default::default()
        })),
    )
}

fn config_handler(
    request: &ConfigRequest,
    request_id: u64,
    role: Role,
    context: &ControlContext,
) -> Response {
    let Some(action) = request.action.as_known() else {
        return error_response(
            PROTOCOL_VERSION,
            request_id,
            StatusCode::INVALID_ARGUMENT,
            "unknown config action",
        );
    };
    if action != control::config_request::Action::Show
        && action != control::config_request::Action::Check
        && role != Role::Admin
    {
        return error_response(
            PROTOCOL_VERSION,
            request_id,
            StatusCode::PERMISSION_DENIED,
            "configuration changes require the admin role",
        );
    }
    match action {
        control::config_request::Action::Show => match context.pipeline.config().to_toml() {
            Ok(toml) => ok(
                request_id,
                response::Body::Config(Box::new(ConfigResponse {
                    toml,
                    warnings: Vec::new(),
                    ..Default::default()
                })),
            ),
            Err(error) => error_response(
                PROTOCOL_VERSION,
                request_id,
                StatusCode::INTERNAL,
                &error.to_string(),
            ),
        },
        control::config_request::Action::Check => match Config::from_toml_str(&request.toml) {
            Ok(config) => match config.validate() {
                Ok(warnings) => ok(
                    request_id,
                    response::Body::Config(Box::new(ConfigResponse {
                        toml: String::new(),
                        warnings,
                        ..Default::default()
                    })),
                ),
                Err(error) => error_response(
                    PROTOCOL_VERSION,
                    request_id,
                    StatusCode::INVALID_ARGUMENT,
                    &error.to_string(),
                ),
            },
            Err(error) => error_response(
                PROTOCOL_VERSION,
                request_id,
                StatusCode::INVALID_ARGUMENT,
                &error.to_string(),
            ),
        },
        control::config_request::Action::Reload => {
            let config = match Config::load(&context.config_path) {
                Ok(config) => config,
                Err(error) => {
                    return error_response(
                        PROTOCOL_VERSION,
                        request_id,
                        StatusCode::INVALID_ARGUMENT,
                        &error.to_string(),
                    );
                }
            };
            let dataset = context.store.dataset();
            match context.pipeline.reload(config.clone(), &dataset) {
                Ok(warnings) => {
                    context.reloaded.store(true, Ordering::SeqCst);
                    context.log("configuration reloaded".to_owned());
                    ok(
                        request_id,
                        response::Body::Config(Box::new(ConfigResponse {
                            toml: config.to_toml().unwrap_or_default(),
                            warnings,
                            ..Default::default()
                        })),
                    )
                }
                Err(error) => error_response(
                    PROTOCOL_VERSION,
                    request_id,
                    StatusCode::INVALID_ARGUMENT,
                    &error,
                ),
            }
        }
    }
}

fn storage_handler(
    request: &StorageRequest,
    request_id: u64,
    role: Role,
    context: &ControlContext,
) -> Response {
    if role != Role::Admin {
        return error_response(
            PROTOCOL_VERSION,
            request_id,
            StatusCode::PERMISSION_DENIED,
            "storage operations require the admin role",
        );
    }
    let dataset = context.store.dataset();
    let base = StorageResponse {
        generation: dataset.generation,
        records: u64::try_from(dataset.record_count()).unwrap_or(u64::MAX),
        zones: u64::try_from(dataset.zone_count()).unwrap_or(u64::MAX),
        snapshot_bytes: context.store.snapshot_bytes(),
        message: String::new(),
        ..Default::default()
    };
    let Some(action) = request.action.as_known() else {
        return error_response(
            PROTOCOL_VERSION,
            request_id,
            StatusCode::INVALID_ARGUMENT,
            "unknown storage action",
        );
    };
    match action {
        control::storage_request::Action::Status => {
            ok(request_id, response::Body::Storage(Box::new(base)))
        }
        control::storage_request::Action::Flush => match context.store.flush() {
            Ok(()) => {
                context.metrics.commits();
                ok(
                    request_id,
                    response::Body::Storage(Box::new(StorageResponse {
                        snapshot_bytes: context.store.snapshot_bytes(),
                        message: "LSM memtable flushed and persisted".to_owned(),
                        ..base
                    })),
                )
            }
            Err(error) => {
                let (code, message) = store_error(error);
                error_response(PROTOCOL_VERSION, request_id, code, &message)
            }
        },
        control::storage_request::Action::Compact => match context.store.compact() {
            Ok(()) => ok(
                request_id,
                response::Body::Storage(Box::new(StorageResponse {
                    snapshot_bytes: context.store.snapshot_bytes(),
                    message: "LSM major compaction completed".to_owned(),
                    ..base
                })),
            ),
            Err(error) => {
                let (code, message) = store_error(error);
                error_response(PROTOCOL_VERSION, request_id, code, &message)
            }
        },
        control::storage_request::Action::Verify => match context.store.verify() {
            Ok(message) => ok(
                request_id,
                response::Body::Storage(Box::new(StorageResponse { message, ..base })),
            ),
            Err(error) => {
                let (code, message) = store_error(error);
                error_response(PROTOCOL_VERSION, request_id, code, &message)
            }
        },
        control::storage_request::Action::Export => {
            if request.path.trim().is_empty() {
                return error_response(
                    PROTOCOL_VERSION,
                    request_id,
                    StatusCode::INVALID_ARGUMENT,
                    "export path is required",
                );
            }
            match context.store.export(Path::new(&request.path)) {
                Ok(bytes) => ok(
                    request_id,
                    response::Body::Storage(Box::new(StorageResponse {
                        message: format!("exported {bytes} bytes to {}", request.path),
                        ..base
                    })),
                ),
                Err(error) => {
                    let (code, message) = store_error(error);
                    error_response(PROTOCOL_VERSION, request_id, code, &message)
                }
            }
        }
        control::storage_request::Action::Import => {
            if request.path.trim().is_empty() {
                return error_response(
                    PROTOCOL_VERSION,
                    request_id,
                    StatusCode::INVALID_ARGUMENT,
                    "import path is required",
                );
            }
            match context
                .store
                .import(Path::new(&request.path), request.expected_generation)
            {
                Ok(dataset) => {
                    context.metrics.commits();
                    ok(
                        request_id,
                        response::Body::Storage(Box::new(StorageResponse {
                            generation: dataset.generation,
                            records: u64::try_from(dataset.record_count()).unwrap_or(u64::MAX),
                            zones: u64::try_from(dataset.zone_count()).unwrap_or(u64::MAX),
                            snapshot_bytes: context.store.snapshot_bytes(),
                            message: format!("imported {}", request.path),
                            ..Default::default()
                        })),
                    )
                }
                Err(error) => {
                    let (code, message) = store_error(error);
                    error_response(PROTOCOL_VERSION, request_id, code, &message)
                }
            }
        }
    }
}

#[expect(clippy::expect_used, reason = "log lock poisoning is fatal")]
fn log_handler(
    request: &LogRequest,
    request_id: u64,
    role: Role,
    context: &ControlContext,
) -> Response {
    let Some(action) = request.action.and_then(|a| a.as_known()) else {
        return error_response(
            PROTOCOL_VERSION,
            request_id,
            StatusCode::INVALID_ARGUMENT,
            "unknown log action",
        );
    };
    match action {
        control::log_request::Action::SetLevel => {
            if role != Role::Admin {
                return error_response(
                    PROTOCOL_VERSION,
                    request_id,
                    StatusCode::PERMISSION_DENIED,
                    "changing the log level requires the admin role",
                );
            }
            let level = request.level.to_ascii_lowercase();
            if !matches!(
                level.as_str(),
                "error" | "warn" | "info" | "debug" | "trace"
            ) {
                return error_response(
                    PROTOCOL_VERSION,
                    request_id,
                    StatusCode::INVALID_ARGUMENT,
                    "level must be error, warn, info, debug or trace",
                );
            }
            log::set_max_level(super::config::level_from(&level));
            ok(
                request_id,
                response::Body::Log(Box::new(LogResponse {
                    level,
                    lines: Vec::new(),
                    ..Default::default()
                })),
            )
        }
        control::log_request::Action::Tail => {
            let limit = if request.limit == 0 {
                100
            } else {
                request.limit.min(1000)
            };
            let lines = context
                .log_lines
                .lock()
                .expect("log lines lock")
                .iter()
                .rev()
                .take(limit as usize)
                .cloned()
                .collect::<Vec<_>>();
            ok(
                request_id,
                response::Body::Log(Box::new(LogResponse {
                    level: log::max_level().to_string().to_ascii_lowercase(),
                    lines,
                    ..Default::default()
                })),
            )
        }
    }
}

fn shutdown_handler(
    request: &ShutdownRequest,
    request_id: u64,
    role: Role,
    context: &ControlContext,
) -> Response {
    if role != Role::Admin {
        return error_response(
            PROTOCOL_VERSION,
            request_id,
            StatusCode::PERMISSION_DENIED,
            "shutdown requires the admin role",
        );
    }
    context.log(if request.force {
        "forced shutdown requested".to_owned()
    } else {
        "orderly shutdown requested".to_owned()
    });
    ok(
        request_id,
        response::Body::Shutdown(Box::new(ShutdownResponse {
            message: "shutdown initiated".to_owned(),
            ..Default::default()
        })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::config::Config;
    use crate::core::pipeline::Pipeline;
    use crate::io::uring::{Capabilities, REQUIRED_OPCODES};
    use crate::storage::store::StoreOptions;

    fn capabilities() -> Capabilities {
        Capabilities {
            tier: Some('A'),
            missing: Vec::new(),
            present: REQUIRED_OPCODES.iter().map(|(_, name)| *name).collect(),
            opcodes: REQUIRED_OPCODES.iter().map(|(code, _)| *code).collect(),
            no_drop: true,
        }
    }

    fn context(dir: &Path) -> Arc<ControlContext> {
        let config = Config::from_toml_str(&format!(
            r#"
[server]
listen = ["127.0.0.1:0"]
control_socket = "{}/control.sock"
[storage]
path = "{}"
"#,
            dir.display(),
            dir.display()
        ))
        .expect("config");
        let store = Arc::new(
            Store::open(StoreOptions {
                dir: dir.join("store"),
                max_dataset_bytes: 2 * 1024 * 1024,
                max_records: 10_000,
                max_commits_per_minute: 0,
                min_free_bytes: 0,
            })
            .expect("store")
            .store,
        );
        let pipeline = Arc::new(
            Pipeline::new(
                config,
                &store.dataset(),
                capabilities(),
                vec!["127.0.0.1:0".to_owned()],
            )
            .expect("pipeline"),
        );
        Arc::new(ControlContext::new(
            pipeline,
            store,
            Arc::new(Metrics::new(0)),
            dir.join("dnxpro.toml"),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        ))
    }

    fn request(body: request::Body) -> Request {
        Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: 9,
            body: Some(body),
            ..Default::default()
        }
    }

    fn record(name: &str, rdata: &str) -> control::Record {
        control::Record {
            name: name.to_owned(),
            rtype: 1,
            class: 1,
            ttl: 120,
            rdata: vec![rdata.to_owned()],
            ..Default::default()
        }
    }

    #[test]
    fn version_mismatch_is_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let context = context(dir.path());
        let mut request = request(request::Body::Status(Box::default()));
        request.protocol_version = 99;
        let response = handle(request, Role::Admin, &context);
        assert_eq!(response.status.code, StatusCode::UNSUPPORTED_VERSION);
    }

    #[test]
    fn put_get_list_delete_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let context = context(dir.path());
        let put = request(request::Body::Record(Box::new(RecordRequest {
            action: Some(control::record_request::Action::Put.into()),
            record: Some(record("www.example.lan", "192.0.2.5")).into(),
            ..Default::default()
        })));
        let response = handle(put, Role::Admin, &context);
        assert_eq!(response.status.code, StatusCode::OK);
        assert_eq!(context.store.generation(), 1);

        let get = request(request::Body::Record(Box::new(RecordRequest {
            action: Some(control::record_request::Action::Get.into()),
            record: Some(record("www.example.lan", "")).into(),
            ..Default::default()
        })));
        let response = handle(get, Role::Read, &context);
        let Some(response::Body::Record(body)) = response.body else {
            panic!("expected record body");
        };
        assert_eq!(body.records.len(), 1);
        assert_eq!(body.records[0].rdata[0], "192.0.2.5");

        let list = request(request::Body::Record(Box::new(RecordRequest {
            action: Some(control::record_request::Action::List.into()),
            limit: 10,
            ..Default::default()
        })));
        let response = handle(list, Role::Read, &context);
        let Some(response::Body::Record(body)) = response.body else {
            panic!("expected record body");
        };
        assert_eq!(body.records.len(), 1);

        let delete = request(request::Body::Record(Box::new(RecordRequest {
            action: Some(control::record_request::Action::Delete.into()),
            record: Some(record("www.example.lan", "")).into(),
            ..Default::default()
        })));
        let response = handle(delete, Role::Admin, &context);
        assert_eq!(response.status.code, StatusCode::OK);
        assert_eq!(context.store.generation(), 2);
    }

    #[test]
    fn read_role_cannot_mutate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let context = context(dir.path());
        let put = request(request::Body::Record(Box::new(RecordRequest {
            action: Some(control::record_request::Action::Put.into()),
            record: Some(record("www.example.lan", "192.0.2.5")).into(),
            ..Default::default()
        })));
        let response = handle(put, Role::Read, &context);
        assert_eq!(response.status.code, StatusCode::PERMISSION_DENIED);
        assert_eq!(context.store.generation(), 0);
    }

    #[test]
    fn rule_requests_are_unimplemented() {
        let dir = tempfile::tempdir().expect("tempdir");
        let context = context(dir.path());
        let response = handle(
            request(request::Body::Rule(Box::default())),
            Role::Admin,
            &context,
        );
        assert_eq!(response.status.code, StatusCode::UNIMPLEMENTED);
    }

    #[test]
    fn status_reports_store_and_pipeline() {
        let dir = tempfile::tempdir().expect("tempdir");
        let context = context(dir.path());
        let response = handle(
            request(request::Body::Status(Box::default())),
            Role::Read,
            &context,
        );
        let Some(response::Body::StatusResponse(body)) = response.body else {
            panic!("expected status body");
        };
        assert!(body.ready);
        assert_eq!(body.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(body.storage_generation, 0);
    }

    #[test]
    fn generation_conflict_is_reported() {
        let dir = tempfile::tempdir().expect("tempdir");
        let context = context(dir.path());
        let put = request(request::Body::Record(Box::new(RecordRequest {
            action: Some(control::record_request::Action::Put.into()),
            record: Some(record("www.example.lan", "192.0.2.5")).into(),
            expected_generation: Some(7),
            ..Default::default()
        })));
        let response = handle(put, Role::Admin, &context);
        assert_eq!(response.status.code, StatusCode::FAILED_PRECONDITION);
    }

    #[test]
    fn omitted_mutation_actions_are_rejected() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path());
        for body in [
            request::Body::Record(Box::new(RecordRequest {
                record: Some(record("x.lan", "192.0.2.1")).into(),
                ..Default::default()
            })),
            request::Body::Zone(Box::default()),
            request::Body::Log(Box::new(LogRequest {
                level: "debug".into(),
                ..Default::default()
            })),
        ] {
            assert_eq!(
                handle(request(body), Role::Admin, &ctx).status.code,
                StatusCode::INVALID_ARGUMENT
            );
        }
        assert_eq!(ctx.store.generation(), 0);
    }
    #[test]
    fn competing_control_server_leaves_original_socket_live() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path());
        let path = dir.path().join("control.sock");
        let first = ControlServer::start(path.clone(), ctx.clone(), 2).expect("start");
        assert!(ControlServer::start(path.clone(), ctx, 2).is_err());
        let _client = UnixStream::connect(&path).expect("original socket");
        first.stop().expect("stop");
        assert!(!path.exists());
    }
    #[test]
    fn failed_index_build_prevents_durable_mutation() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path());
        let bad = StoredRrset {
            name: "bad.lan".into(),
            rtype: 1,
            class: 1,
            ttl: 1,
            rdatas: vec![vec![1]],
            flags: 0,
        };
        assert!(ctx.store.put_record(bad, None).is_err());
        assert_eq!(ctx.store.reload().expect("rescan").generation, 0);
        assert_eq!(ctx.pipeline.index().generation(), 0);
    }
}
