//! Hyper-based HTTP/1.1 edge for the control protocol.
//!
//! `dnxapi` is stateless: every handler translates one HTTP request into one
//! length-prefixed control request and translates the reply back. It never
//! opens storage and never binds the DNS port. The server enforces connection,
//! header, body and response limits before any control call is made.
//!
//! # Deliberate scope
//! - HTTP/1.1 only, `Content-Length` bodies only; chunked requests are
//!   rejected with `411 Length Required`.
//! - 16 concurrent connections, 16 KiB request body cap, 256 KiB response cap.
//! - Bearer tokens with per-token scopes and a fixed one-second rate window.
//! - RFC 9457 problem documents for every error, including authentication.
//!
//! The HTTP connection itself is served by hyper on tokio. This is the
//! documented exception to the io_uring-only steady-state rule: the control
//! client and the daemon's data plane remain ring/portable as documented in
//! `docs/io-uring.md`.

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use buffa::Message as _;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{
    ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, ETAG, IF_MATCH,
    IF_NONE_MATCH, RETRY_AFTER, TRANSFER_ENCODING, WWW_AUTHENTICATE,
};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode as HttpStatus, Uri};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Semaphore};
use tokio::task::JoinSet;

use crate::api::json;
use crate::api::problem::Problem;
use crate::api::token::{AuthFailure, Identity, Scope, TokenStore};
use crate::io::control_client::{self as control, PROTOCOL_VERSION};
use crate::io::dns as codec;
use crate::proto::control::{
    self as pb, request, response, CacheRequest, ConfigRequest, QueryRequest, RecordRequest,
    StorageRequest, UpstreamRequest, ZoneRequest,
};

/// Default bind address.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:8080";
/// Default control socket.
pub const DEFAULT_CONTROL_SOCKET: &str = "/run/dnxpro.sock";
/// Default token file.
pub const DEFAULT_TOKENS: &str = "/etc/dnxapi.tokens";
/// Hard connection cap.
pub const MAX_CONNECTIONS: usize = 16;
/// Per-request body cap (bytes).
pub const MAX_REQUEST_BODY: usize = 16 * 1024;
/// Response body cap (bytes).
pub const MAX_RESPONSE_BODY: usize = 256 * 1024;
/// Header cap (bytes).
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Header/idle deadline.
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// Body deadline.
pub const BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum query-string length.
const MAX_QUERY_STRING: usize = 4096;
/// Maximum query parameters.
const MAX_QUERY_PARAMS: usize = 32;

/// API process configuration.
#[derive(Clone, Debug)]
pub struct ApiConfig {
    /// HTTP bind address.
    pub listen: SocketAddr,
    /// Control socket path.
    pub control_socket: PathBuf,
    /// Bearer-token file.
    pub tokens_file: PathBuf,
    /// Acknowledge remote use through a tunnel terminating on loopback.
    pub allow_remote: bool,
    /// Maximum concurrent HTTP connections.
    pub max_connections: usize,
    /// Control-call timeout.
    pub control_timeout: Duration,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            listen: DEFAULT_LISTEN
                .parse()
                .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 8080))),
            control_socket: PathBuf::from(DEFAULT_CONTROL_SOCKET),
            tokens_file: PathBuf::from(DEFAULT_TOKENS),
            allow_remote: false,
            max_connections: MAX_CONNECTIONS,
            control_timeout: Duration::from_secs(5),
        }
    }
}

impl ApiConfig {
    /// Validate the configuration before binding.
    ///
    /// # Errors
    /// Returns a message for out-of-range limits or an unapproved public bind.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_connections == 0 || self.max_connections > MAX_CONNECTIONS {
            return Err(format!("max_connections must be 1..={MAX_CONNECTIONS}"));
        }
        if self.control_timeout < Duration::from_secs(1)
            || self.control_timeout > Duration::from_secs(60)
        {
            return Err("control timeout must be 1..=60 seconds".to_owned());
        }
        if !self.listen.ip().is_loopback() {
            return Err(
                "bind to loopback and terminate an authenticated encrypted tunnel there".into(),
            );
        }
        Ok(())
    }
}

struct State {
    config: ApiConfig,
    tokens: TokenStore,
    control_permits: Arc<Semaphore>,
    request_id: AtomicU64,
    started: std::time::Instant,
}

/// Serve until `shutdown` resolves.
///
/// # Errors
/// Returns configuration, token-file or listener errors.
pub async fn serve(config: ApiConfig, shutdown: oneshot::Receiver<()>) -> io::Result<()> {
    config
        .validate()
        .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
    let listener = TcpListener::bind(config.listen).await?;
    serve_on(listener, config, shutdown).await
}

/// Serve on an already bound listener (used by tests and socket-activation
/// setups). Validation and token loading are the same as [`serve`].
///
/// # Errors
/// Returns configuration, token-file or listener errors.
pub async fn serve_on(
    listener: TcpListener,
    config: ApiConfig,
    shutdown: oneshot::Receiver<()>,
) -> io::Result<()> {
    config
        .validate()
        .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
    let tokens = TokenStore::load(&config.tokens_file).map_err(|error| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("loading {}: {error}", config.tokens_file.display()),
        )
    })?;
    if tokens.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{} contains no tokens; create one with `dnxapi token create --name admin --scope admin`",
                config.tokens_file.display()
            ),
        ));
    }
    let bound = listener.local_addr()?;
    if !bound.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "only loopback listeners are supported; use an encrypted tunnel",
        ));
    }
    let connection_limit = config.max_connections.clamp(1, MAX_CONNECTIONS);
    let state = Arc::new(State {
        config,
        tokens,
        control_permits: Arc::new(Semaphore::new(connection_limit)),
        request_id: AtomicU64::new(1),
        started: std::time::Instant::now(),
    });
    log::info!(
        "dnxapi {} listening on {bound} ({} token(s), control {})",
        env!("CARGO_PKG_VERSION"),
        state.tokens.len(),
        state.config.control_socket.display()
    );

    let permits = Arc::new(Semaphore::new(connection_limit));
    let mut shutdown = shutdown;
    let mut tasks: JoinSet<()> = JoinSet::new();
    loop {
        let permit = tokio::select! {
            biased;
            _ = &mut shutdown => break,
            permit = Arc::clone(&permits).acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };
        let accepted = tokio::select! {
            biased;
            _ = &mut shutdown => {
                drop(permit);
                break;
            }
            accepted = listener.accept() => accepted,
        };
        match accepted {
            Ok((stream, peer)) => {
                let state = Arc::clone(&state);
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = connection(state, stream, peer).await {
                        log::debug!("http connection from {peer} closed: {error}");
                    }
                });
            }
            Err(error) => {
                log::warn!("accept failed: {error}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        while tasks.try_join_next().is_some() {}
    }

    state.control_permits.close();
    drop(listener);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !tasks.is_empty() {
        match tokio::time::timeout_at(deadline, tasks.join_next()).await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => {
                log::warn!("http shutdown deadline reached; aborting idle connections");
                tasks.abort_all();
                break;
            }
        }
    }
    log::info!(
        "dnxapi stopped after {}s",
        state.started.elapsed().as_secs()
    );
    Ok(())
}

async fn connection(
    state: Arc<State>,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
) -> Result<(), hyper::Error> {
    let io = TokioIo::new(stream);
    let service = service_fn(move |request: Request<Incoming>| {
        let state = Arc::clone(&state);
        async move { Ok::<_, std::convert::Infallible>(handle(state, request, peer).await) }
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .keep_alive(true)
        .max_buf_size(MAX_HEADER_BYTES)
        .max_header_size(MAX_HEADER_BYTES)
        .max_headers(64)
        .header_read_timeout(HEADER_TIMEOUT)
        .timer(TokioTimer::new());
    builder.serve_connection(io, service).await
}

struct Meta {
    method: Method,
    segments: Vec<String>,
    query: Vec<(String, String)>,
    accept: Option<String>,
    authorization: Option<String>,
    content_type: Option<String>,
    content_length: Option<u64>,
    chunked: bool,
    if_match: Option<String>,
    if_none_match: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Representation {
    Json,
    Protobuf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyKind {
    Empty,
    Json,
    Protobuf,
}

struct Reply {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
    etag: Option<String>,
}

impl Reply {
    fn json<T: serde::Serialize + ?Sized>(status: u16, value: &T) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: json::encode(value).into_bytes(),
            etag: None,
        }
    }

    fn proto(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type: "application/x-protobuf",
            body,
            etag: None,
        }
    }

    fn with_etag(mut self, generation: u64) -> Self {
        if generation > 0 {
            let suffix = if self.content_type == "application/x-protobuf" {
                "-proto"
            } else {
                ""
            };
            self.etag = Some(format!("\"gen-{generation}{suffix}\""));
        }
        self
    }
}

async fn handle(
    state: Arc<State>,
    request: Request<Incoming>,
    peer: SocketAddr,
) -> Response<Full<Bytes>> {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    match handle_inner(&state, request, peer).await {
        Ok(reply) => {
            log::debug!("{peer} {} {} -> {}", method, path, reply.status);
            into_http(reply)
        }
        Err(problem) => {
            log::debug!(
                "{peer} {} {} -> {} {}",
                method,
                path,
                problem.status,
                problem.code
            );
            problem_http(problem)
        }
    }
}

async fn handle_inner(
    state: &Arc<State>,
    request: Request<Incoming>,
    _peer: SocketAddr,
) -> Result<Reply, Problem> {
    let meta = meta(&request)?;

    if meta.chunked {
        return Err(Problem::length_required(
            "chunked request bodies are not supported; send Content-Length",
        ));
    }
    if let Some(length) = meta.content_length {
        if length > MAX_REQUEST_BODY as u64 {
            return Err(Problem::payload_too_large(format!(
                "request body exceeds {MAX_REQUEST_BODY} bytes"
            )));
        }
    }
    if meta.path_is(&["healthz"]) && meta.method == Method::GET {
        return Ok(Reply::json(
            200,
            &HealthResponseBody {
                status: "ok",
                version: env!("CARGO_PKG_VERSION"),
            },
        ));
    }
    if meta.path_is(&["readyz"]) && meta.method == Method::GET {
        let ready = match control_call(state, request::Body::Status(Box::default())).await {
            Ok(response) => status_ready(&response),
            Err(_) => false,
        };
        return Ok(Reply::json(
            if ready { 200 } else { 503 },
            &ReadyResponseBody { ready },
        ));
    }

    let scope = required_scope(&meta.method, &meta.segments);
    let identity = match state.tokens.authenticate(meta.authorization.as_deref()) {
        Ok(identity) => identity,
        Err(AuthFailure::Missing) => {
            return Err(Problem::unauthorized(
                "missing Authorization: Bearer <token>",
            ));
        }
        Err(AuthFailure::Invalid) => {
            tokio::time::sleep(Duration::from_millis(50)).await;
            return Err(Problem::unauthorized("invalid bearer token"));
        }
        Err(AuthFailure::RateLimited) => {
            return Err(Problem::too_many_requests(
                "per-token request rate exceeded",
            ));
        }
    };
    if scope == Scope::Admin && identity.scope != Scope::Admin {
        return Err(Problem::forbidden("this operation requires an admin token"));
    }

    if meta.method != Method::GET && meta.if_none_match.is_some() {
        return Err(Problem::from_control(
            pb::StatusCode::FAILED_PRECONDITION,
            "mutation If-None-Match is unsupported",
        ));
    }
    let representation = representation(&meta)?;
    let body_kind = body_kind(&meta)?;
    let body = read_body(request, meta.content_length).await?;

    let reply = dispatch(state, &meta, &identity, representation, body_kind, &body).await?;
    if reply.body.len() > MAX_RESPONSE_BODY {
        return Err(Problem::internal(
            "response exceeds the configured response cap",
        ));
    }
    Ok(conditional_reply(reply, meta.if_none_match.as_deref()))
}

fn conditional_reply(mut reply: Reply, header: Option<&str>) -> Reply {
    if matches!(reply.status, 200 | 201 | 204)
        && header
            .zip(reply.etag.as_deref())
            .is_some_and(|(h, tag)| etag_matches(h, tag))
    {
        reply.status = 304;
        reply.body.clear();
    }
    reply
}

impl Meta {
    fn path_is(&self, expected: &[&str]) -> bool {
        self.segments.len() == expected.len()
            && self
                .segments
                .iter()
                .zip(expected)
                .all(|(actual, expected)| actual == expected)
    }
}

fn meta(request: &Request<Incoming>) -> Result<Meta, Problem> {
    let path = request.uri().path();
    let segments = match path {
        "/healthz" | "/readyz" => vec![path[1..].to_owned()],
        _ => {
            let rest = path
                .strip_prefix("/api/v1/")
                .ok_or_else(|| Problem::not_found("unknown route"))?;
            let parts = rest
                .trim_end_matches('/')
                .split('/')
                .map(decode_segment)
                .collect::<Result<Vec<_>, _>>()?;
            if matches!(parts.as_slice(), [probe] if matches!(probe.as_str(), "healthz" | "readyz"))
            {
                return Err(Problem::not_found("unknown route"));
            }
            parts
        }
    };
    let query = parse_query(request.uri())?;
    let header = |name: &hyper::header::HeaderName| {
        request
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let joined = |name: &hyper::header::HeaderName| -> Result<Option<String>, Problem> {
        let mut values = request.headers().get_all(name).iter();
        let Some(first) = values.next() else {
            return Ok(None);
        };
        let invalid = |_| Problem::bad_request("invalid request header");
        let mut text = first.to_str().map_err(invalid)?.to_owned();
        for value in values {
            text.push(',');
            text.push_str(value.to_str().map_err(invalid)?);
        }
        Ok(Some(text))
    };
    let content_length = match header(&CONTENT_LENGTH) {
        Some(text) => Some(
            text.trim()
                .parse::<u64>()
                .map_err(|_| Problem::bad_request("invalid Content-Length"))?,
        ),
        None => None,
    };
    Ok(Meta {
        method: request.method().clone(),
        segments,
        query,
        accept: joined(&ACCEPT)?,
        authorization: header(&AUTHORIZATION),
        content_type: header(&CONTENT_TYPE),
        content_length,
        chunked: request.headers().contains_key(TRANSFER_ENCODING),
        if_match: joined(&IF_MATCH)?,
        if_none_match: joined(&IF_NONE_MATCH)?,
    })
}

fn decode_segment(text: &str) -> Result<String, Problem> {
    if text.len() > 512 {
        return Err(Problem::bad_request("path segment too long"));
    }
    percent_decode(text).map_err(Problem::bad_request)
}

fn parse_query(uri: &Uri) -> Result<Vec<(String, String)>, Problem> {
    let Some(text) = uri.query() else {
        return Ok(Vec::new());
    };
    if text.len() > MAX_QUERY_STRING {
        return Err(Problem::bad_request("query string too long"));
    }
    let mut pairs = Vec::new();
    for part in text.split('&') {
        if part.is_empty() {
            continue;
        }
        if pairs.len() >= MAX_QUERY_PARAMS {
            return Err(Problem::bad_request("too many query parameters"));
        }
        let (key, value) = part.split_once('=').unwrap_or((part, ""));
        pairs.push((
            percent_decode(&key.replace('+', " ")).map_err(Problem::bad_request)?,
            percent_decode(&value.replace('+', " ")).map_err(Problem::bad_request)?,
        ));
    }
    Ok(pairs)
}

fn percent_decode(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                let high = *bytes.get(index + 1).ok_or("truncated percent escape")?;
                let low = *bytes.get(index + 2).ok_or("truncated percent escape")?;
                let high = hex_digit(high).ok_or("invalid percent escape")?;
                let low = hex_digit(low).ok_or("invalid percent escape")?;
                out.push((high << 4) | low);
                index += 3;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "percent escape is not UTF-8".to_owned())
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn query_get<'a>(query: &'a [(String, String)], key: &str) -> Option<&'a str> {
    query
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

fn representation(meta: &Meta) -> Result<Representation, Problem> {
    select_representation(meta.accept.as_deref().unwrap_or("*/*"))
}

fn select_representation(accept: &str) -> Result<Representation, Problem> {
    let mut scores = [(0, 0u16); 2];
    let mut advertised_proto = None;
    for range in accept.split(',') {
        let mut pieces = range.split(';');
        let media = pieces.next().unwrap_or("").trim().to_ascii_lowercase();
        let mut q = 1000;
        for param in pieces {
            if let Some((_, value)) = param
                .split_once('=')
                .filter(|(k, _)| k.trim().eq_ignore_ascii_case("q"))
            {
                q = value
                    .trim()
                    .parse::<f64>()
                    .ok()
                    .filter(|v| (0.0..=1.0).contains(v))
                    .map_or(0, |v| (v * 1000.0).round() as u16);
            }
        }
        if media == "application/x-protobuf" {
            advertised_proto = Some(advertised_proto.unwrap_or(0).max(q));
        }
        for (index, score) in scores.iter_mut().enumerate() {
            let specificity = match media.as_str() {
                "*/*" => 1,
                "application/*" => 2,
                "application/json" if index == 0 => 3,
                "application/x-protobuf" | "application/protobuf" | "application/octet-stream"
                    if index == 1 =>
                {
                    3
                }
                _ => continue,
            };
            *score = (*score).max((specificity, q));
        }
    }
    let json = if cfg!(feature = "api-json") {
        scores[0].1
    } else {
        0
    };
    let proto = advertised_proto.unwrap_or(scores[1].1);
    if proto > json || (proto > 0 && proto == json && scores[1].0 > scores[0].0) {
        return Ok(Representation::Protobuf);
    }
    if json > 0 {
        return Ok(Representation::Json);
    }
    Err(Problem::not_acceptable(
        "supported representations are application/json and application/x-protobuf",
    ))
}

fn body_kind(meta: &Meta) -> Result<BodyKind, Problem> {
    if meta.content_length.unwrap_or(0) == 0 {
        return Ok(BodyKind::Empty);
    }
    let content_type = meta
        .content_type
        .as_deref()
        .unwrap_or("application/json")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match content_type.as_str() {
        "application/json" if cfg!(feature = "api-json") => Ok(BodyKind::Json),
        "application/json" => Err(Problem::unsupported_media_type(
            "this dnxapi build has no JSON codec; use application/x-protobuf",
        )),
        "application/x-protobuf" | "application/protobuf" | "application/octet-stream" => {
            Ok(BodyKind::Protobuf)
        }
        other => Err(Problem::unsupported_media_type(format!(
            "unsupported Content-Type {other:?}"
        ))),
    }
}

async fn read_body(request: Request<Incoming>, length: Option<u64>) -> Result<Bytes, Problem> {
    let Some(length) = length else {
        return Ok(Bytes::new());
    };
    if length == 0 {
        return Ok(Bytes::new());
    }
    let limited = Limited::new(request.into_body(), MAX_REQUEST_BODY);
    match tokio::time::timeout(BODY_TIMEOUT, limited.collect()).await {
        Ok(Ok(collected)) => Ok(collected.to_bytes()),
        Ok(Err(error)) => Err(Problem::bad_request(format!(
            "reading request body: {error}"
        ))),
        Err(_) => Err(Problem::new(
            408,
            "REQUEST_TIMEOUT",
            "Request Timeout",
            "request body deadline exceeded",
        )),
    }
}

fn required_scope(method: &Method, segments: &[String]) -> Scope {
    if *method == Method::GET {
        return Scope::Read;
    }
    if *method == Method::POST && segments.len() == 1 && segments[0] == "query" {
        return Scope::Read;
    }
    Scope::Admin
}

fn status_ready(response: &pb::Response) -> bool {
    matches!(
        &response.body,
        Some(response::Body::StatusResponse(body)) if body.ready
    )
}

async fn control_call(state: &State, body: request::Body) -> Result<pb::Response, Problem> {
    let request = pb::Request {
        protocol_version: PROTOCOL_VERSION,
        request_id: state.request_id.fetch_add(1, Ordering::Relaxed),
        body: Some(body),
        ..Default::default()
    };
    let path = state.config.control_socket.clone();
    let deadline = std::time::Instant::now() + state.config.control_timeout;
    let shutdown = state.control_permits.clone();
    let _permit = state
        .control_permits
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| Problem::unavailable("control client is shutting down"))?;
    let response = tokio::task::spawn_blocking(move || {
        let _held = _permit;
        control::call_until(&path, &request, deadline, &|| shutdown.is_closed())
    })
    .await
    .map_err(|_| Problem::internal("control client task failed"))?
    .map_err(|error| Problem::unavailable(format!("control plane unavailable: {error}")))?;
    let status = response.status.as_option();
    let code = status
        .and_then(|status| status.code.as_known())
        .unwrap_or(pb::StatusCode::STATUS_CODE_UNSPECIFIED);
    if code != pb::StatusCode::OK {
        let message = status.map_or_else(String::new, |status| status.message.clone());
        return Err(Problem::from_control(
            code,
            if message.is_empty() {
                "control request failed"
            } else {
                &message
            },
        ));
    }
    Ok(response)
}

fn expected_generation(header: Option<&str>) -> Result<Option<u64>, Problem> {
    let Some(text) = header else { return Ok(None) };
    let text = text.trim();
    if text.contains(',') || text.starts_with("W/") || text == "*" {
        return Err(Problem::from_control(
            pb::StatusCode::FAILED_PRECONDITION,
            "one strong generation tag required",
        ));
    }
    let tag = text
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(text);
    let tag = tag
        .strip_prefix("gen-")
        .map_or(tag, |n| n.strip_suffix("-proto").unwrap_or(n));
    tag.parse()
        .map(Some)
        .map_err(|_| Problem::bad_request("invalid If-Match"))
}

fn etag_matches(header: &str, etag: &str) -> bool {
    header.split(',').any(|candidate| {
        let candidate = candidate.trim();
        candidate == "*" || candidate == etag || candidate.strip_prefix("W/") == Some(etag)
    })
}

// ---------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------

async fn dispatch(
    state: &State,
    meta: &Meta,
    identity: &Identity,
    representation: Representation,
    body_kind: BodyKind,
    body: &[u8],
) -> Result<Reply, Problem> {
    let _ = identity;
    let path: Vec<&str> = meta.segments.iter().map(String::as_str).collect();
    if meta.if_match.is_some()
        && matches!(
            (meta.method.as_str(), path.as_slice()),
            ("DELETE", ["cache"] | ["cache", _])
                | (
                    "POST",
                    ["config:reload" | "storage:flush" | "storage:compact"]
                )
        )
    {
        return Err(Problem::from_control(
            pb::StatusCode::FAILED_PRECONDITION,
            "this operation cannot enforce If-Match",
        ));
    }
    match (meta.method.as_str(), path.as_slice()) {
        ("GET", ["status"]) => status_reply(state, representation).await,
        ("GET", ["stats"]) => stats_reply(state, representation).await,
        ("POST", ["query"]) => query_reply(state, representation, body_kind, body).await,
        ("GET", ["cache"]) => cache_reply(state, representation, meta, CacheOp::Stat).await,
        ("DELETE", ["cache"]) => cache_reply(state, representation, meta, CacheOp::FlushAll).await,
        ("DELETE", ["cache", name]) => {
            cache_reply(state, representation, meta, CacheOp::FlushName(name)).await
        }
        ("GET", ["zones"]) => zones_reply(state, representation, meta, None).await,
        ("POST", ["zones"]) => zone_add(state, representation, meta, body_kind, body).await,
        ("GET", ["zones", name]) => zones_reply(state, representation, meta, Some(*name)).await,
        ("DELETE", ["zones", name]) => zone_delete(state, representation, meta, name).await,
        ("GET", ["records"]) => records_list(state, representation, meta).await,
        ("GET", ["records", name, rtype]) => {
            record_reply(state, representation, meta, name, rtype, RecordOp::Get).await
        }
        ("PUT", ["records", name, rtype]) => {
            record_reply(
                state,
                representation,
                meta,
                name,
                rtype,
                RecordOp::Put(body_kind, body),
            )
            .await
        }
        ("DELETE", ["records", name, rtype]) => {
            record_reply(state, representation, meta, name, rtype, RecordOp::Delete).await
        }
        ("GET", ["rules"]) | ("POST", ["rules"]) | ("POST", ["rules:test"]) => {
            Err(Problem::unimplemented(
                "the rules engine is deferred in v1; rule operations are not available",
            ))
        }
        ("GET" | "PUT" | "PATCH" | "DELETE", ["rules", _]) => Err(Problem::unimplemented(
            "the rules engine is deferred in v1; rule operations are not available",
        )),
        ("POST", ["rulesets", _]) => Err(Problem::unimplemented(
            "the rules engine is deferred in v1; ruleset import is not available",
        )),
        ("GET", ["upstreams"]) => upstreams_reply(state, representation, None).await,
        ("GET", ["upstreams", id, "health"]) => {
            upstreams_reply(state, representation, Some(*id)).await
        }
        ("POST", ["config:reload"]) => config_reload(state, representation).await,
        ("GET", ["storage"]) => {
            storage_reply(state, representation, pb::storage_request::Action::Status).await
        }
        ("POST", ["storage:flush"]) => {
            storage_reply(state, representation, pb::storage_request::Action::Flush).await
        }
        ("POST", ["storage:compact"]) => {
            storage_reply(state, representation, pb::storage_request::Action::Compact).await
        }
        (
            method,
            ["storage" | "status" | "stats" | "query" | "cache" | "zones" | "records" | "rules"
            | "upstreams" | "config:reload" | "storage:flush" | "storage:compact"],
        ) => Err(Problem::method_not_allowed(format!(
            "{method} is not allowed on this path"
        ))),
        _ => Err(Problem::not_found("no such API route")),
    }
}

async fn status_reply(state: &State, representation: Representation) -> Result<Reply, Problem> {
    let response = control_call(state, request::Body::Status(Box::default())).await?;
    reply_from(response, representation, |body| match body {
        response::Body::StatusResponse(status) => Ok(StatusResponseBody::from_status(&status)),
        _ => Err(Problem::internal(
            "control plane returned an unexpected status body",
        )),
    })
}

async fn stats_reply(state: &State, representation: Representation) -> Result<Reply, Problem> {
    let response = control_call(state, request::Body::Stats(Box::default())).await?;
    reply_from(response, representation, |body| match body {
        response::Body::Stats(stats) => Ok(StatsResponseBody {
            rss_bytes: stats.rss_bytes,
            open_fds: stats.open_fds,
            counters: stats
                .counters
                .iter()
                .map(|counter| CounterResponseBody {
                    name: counter.name.clone(),
                    value: counter.value,
                })
                .collect(),
            latency: stats
                .latency
                .iter()
                .map(|bucket| LatencyBucketResponseBody {
                    upper_micros: bucket.upper_micros,
                    count: bucket.count,
                })
                .collect(),
        }),
        _ => Err(Problem::internal(
            "control plane returned an unexpected stats body",
        )),
    })
}

async fn query_reply(
    state: &State,
    representation: Representation,
    body_kind: BodyKind,
    body: &[u8],
) -> Result<Reply, Problem> {
    let query: QueryRequest = match body_kind {
        BodyKind::Empty => return Err(Problem::bad_request("a request body is required")),
        BodyKind::Json => parse_query_body(body)?,
        BodyKind::Protobuf => decode_proto::<QueryRequest>(body)?,
    };
    if query.name.trim().is_empty() {
        return Err(Problem::bad_request("name must not be empty"));
    }
    let response = control_call(state, request::Body::Query(Box::new(query))).await?;
    reply_from(response, representation, |body| match body {
        response::Body::Query(query) => Ok(QueryResponseBody {
            rcode: query.rcode,
            answers: query.answers.iter().map(record_body).collect(),
            authority: query.authority.iter().map(record_body).collect(),
            additional: query.additional.iter().map(record_body).collect(),
            source: query.source.clone(),
            elapsed_micros: query.elapsed_micros,
            trace: query.trace.clone(),
        }),
        _ => Err(Problem::internal(
            "control plane returned an unexpected query body",
        )),
    })
}

enum CacheOp<'a> {
    Stat,
    FlushAll,
    FlushName(&'a str),
}
async fn cache_reply(
    state: &State,
    representation: Representation,
    meta: &Meta,
    op: CacheOp<'_>,
) -> Result<Reply, Problem> {
    use pb::cache_request::Action;
    let (action, name) = match op {
        CacheOp::Stat => (Action::Stat, String::new()),
        CacheOp::FlushAll => (Action::FlushAll, String::new()),
        CacheOp::FlushName(n) => (Action::FlushName, n.to_owned()),
    };
    let limit = query_get(&meta.query, "limit")
        .map(str::parse::<u32>)
        .transpose()
        .map_err(|_| Problem::bad_request("invalid limit"))?
        .unwrap_or(100)
        .clamp(1, 1000);
    let request = CacheRequest {
        action: action.into(),
        name,
        limit,
        ..Default::default()
    };
    let response = control_call(state, request::Body::Cache(Box::new(request))).await?;
    reply_from_generation(response, representation, |body| match body {
        response::Body::Cache(cache) => Ok((
            cache.generation,
            CacheResponseBody {
                bytes: cache.bytes,
                records: cache.records,
                zones: cache.zones,
                generation: cache.generation,
                entries: cache.entries.iter().map(record_body).collect(),
            },
        )),
        _ => Err(Problem::internal(
            "control plane returned an unexpected cache body",
        )),
    })
}

async fn zones_reply(
    state: &State,
    representation: Representation,
    meta: &Meta,
    apex: Option<&str>,
) -> Result<Reply, Problem> {
    let request = if let Some(apex) = apex {
        ZoneRequest {
            action: Some(pb::zone_request::Action::Show.into()),
            zone: Some(pb::Zone {
                apex: apex.to_owned(),
                class: u32::from(codec::CLASS_IN),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        }
    } else {
        let limit = query_get(&meta.query, "limit")
            .map(str::parse::<u32>)
            .transpose()
            .map_err(|_| Problem::bad_request("invalid limit"))?
            .unwrap_or(100)
            .clamp(1, 1000);
        let cursor = query_get(&meta.query, "cursor")
            .map(decode_hex)
            .transpose()
            .map_err(Problem::bad_request)?
            .unwrap_or_default();
        ZoneRequest {
            action: Some(pb::zone_request::Action::List.into()),
            cursor,
            limit,
            ..Default::default()
        }
    };
    let response = control_call(state, request::Body::Zone(Box::new(request))).await?;
    reply_from_generation(response, representation, |body| match body {
        response::Body::Zone(zone) => {
            let generation = zone.generation;
            if apex.is_some() {
                let first = zone
                    .zones
                    .first()
                    .ok_or_else(|| Problem::not_found("zone not found"))?;
                return Ok((
                    generation,
                    ZoneReplyBody::Single(ZoneResponseBody::from_zone(first)),
                ));
            }
            Ok((
                generation,
                ZoneReplyBody::List(ZoneListResponseBody {
                    zones: zone.zones.iter().map(ZoneResponseBody::from_zone).collect(),
                    next_cursor: hex_encode(&zone.next_cursor),
                    generation,
                }),
            ))
        }
        _ => Err(Problem::internal(
            "control plane returned an unexpected zone body",
        )),
    })
}

fn require_in(class: u32) -> Result<(), Problem> {
    if class == 0 || class == u32::from(codec::CLASS_IN) {
        Ok(())
    } else {
        Err(Problem::bad_request("REST endpoints support only class IN"))
    }
}

async fn zone_add(
    state: &State,
    representation: Representation,
    meta: &Meta,
    body_kind: BodyKind,
    body: &[u8],
) -> Result<Reply, Problem> {
    let zone = match body_kind {
        BodyKind::Empty => return Err(Problem::bad_request("a request body is required")),
        BodyKind::Json => {
            let dto = parse_json::<ZoneBody>(body)?;
            let apex = dto
                .apex
                .filter(|apex| !apex.trim().is_empty())
                .ok_or_else(|| Problem::bad_request("apex must be a non-empty string"))?;
            pb::Zone {
                apex,
                class: u32::try_from(dto.class.unwrap_or(u64::from(codec::CLASS_IN)))
                    .map_err(|_| Problem::bad_request("class exceeds 65535"))?,
                serial: dto.serial.unwrap_or(1),
                authoritative: dto.authoritative.unwrap_or(true),
                ..Default::default()
            }
        }
        BodyKind::Protobuf => decode_proto::<pb::Zone>(body)?,
    };
    require_in(zone.class)?;
    let request = ZoneRequest {
        action: Some(pb::zone_request::Action::Add.into()),
        zone: Some(zone).into(),
        expected_generation: expected_generation(meta.if_match.as_deref())?,
        ..Default::default()
    };
    let response = control_call(state, request::Body::Zone(Box::new(request))).await?;
    reply_from_generation(response, representation, |body| match body {
        response::Body::Zone(zone) => Ok((
            zone.generation,
            ZoneAddResponseBody {
                zones: zone.zones.iter().map(ZoneResponseBody::from_zone).collect(),
                generation: zone.generation,
            },
        )),
        _ => Err(Problem::internal(
            "control plane returned an unexpected zone body",
        )),
    })
}

async fn zone_delete(
    state: &State,
    representation: Representation,
    meta: &Meta,
    apex: &str,
) -> Result<Reply, Problem> {
    let request = ZoneRequest {
        action: Some(pb::zone_request::Action::Delete.into()),
        zone: Some(pb::Zone {
            apex: apex.to_owned(),
            class: u32::from(codec::CLASS_IN),
            ..Default::default()
        })
        .into(),
        expected_generation: expected_generation(meta.if_match.as_deref())?,
        ..Default::default()
    };
    let response = control_call(state, request::Body::Zone(Box::new(request))).await?;
    reply_from_generation(response, representation, |body| match body {
        response::Body::Zone(zone) => Ok((
            zone.generation,
            GenerationResponseBody {
                generation: zone.generation,
            },
        )),
        _ => Err(Problem::internal(
            "control plane returned an unexpected zone body",
        )),
    })
}

async fn records_list(
    state: &State,
    representation: Representation,
    meta: &Meta,
) -> Result<Reply, Problem> {
    let name = query_get(&meta.query, "name");
    let rtype = query_get(&meta.query, "type");
    if name.is_some() != rtype.is_some() {
        return Err(Problem::bad_request(
            "name and type must be supplied together",
        ));
    }
    if let (Some(name), Some(rtype)) = (name, rtype) {
        return record_reply(state, representation, meta, name, rtype, RecordOp::Get).await;
    }
    let limit = query_get(&meta.query, "limit")
        .map(str::parse::<u32>)
        .transpose()
        .map_err(|_| Problem::bad_request("invalid limit"))?
        .unwrap_or(100)
        .clamp(1, 1000);
    let cursor = query_get(&meta.query, "cursor")
        .map(decode_hex)
        .transpose()
        .map_err(Problem::bad_request)?
        .unwrap_or_default();
    let request = RecordRequest {
        action: Some(pb::record_request::Action::List.into()),
        zone: query_get(&meta.query, "zone")
            .unwrap_or_default()
            .to_owned(),
        cursor,
        limit,
        ..Default::default()
    };
    let response = control_call(state, request::Body::Record(Box::new(request))).await?;
    reply_from_generation(response, representation, |body| match body {
        response::Body::Record(records) => Ok((
            records.generation,
            RecordsResponseBody {
                records: records.records.iter().map(record_body).collect(),
                next_cursor: hex_encode(&records.next_cursor),
                generation: records.generation,
            },
        )),
        _ => Err(Problem::internal(
            "control plane returned an unexpected record body",
        )),
    })
}

enum RecordOp<'a> {
    Get,
    Put(BodyKind, &'a [u8]),
    Delete,
}

async fn record_reply(
    state: &State,
    representation: Representation,
    meta: &Meta,
    name: &str,
    rtype: &str,
    operation: RecordOp<'_>,
) -> Result<Reply, Problem> {
    let rtype = codec::type_from_str(rtype)
        .map_err(|error| Problem::bad_request(format!("invalid record type: {error}")))?;
    let class = u32::from(codec::CLASS_IN);
    let request = match operation {
        RecordOp::Get => RecordRequest {
            action: Some(pb::record_request::Action::Get.into()),
            record: Some(pb::Record {
                name: name.to_owned(),
                rtype: u32::from(rtype),
                class,
                ..Default::default()
            })
            .into(),
            ..Default::default()
        },
        RecordOp::Delete => RecordRequest {
            action: Some(pb::record_request::Action::Delete.into()),
            record: Some(pb::Record {
                name: name.to_owned(),
                rtype: u32::from(rtype),
                class,
                ..Default::default()
            })
            .into(),
            expected_generation: expected_generation(meta.if_match.as_deref())?,
            ..Default::default()
        },
        RecordOp::Put(body_kind, body) => {
            let record = match body_kind {
                BodyKind::Empty => {
                    return Err(Problem::bad_request("a request body is required"));
                }
                BodyKind::Json => {
                    let dto = parse_json::<RecordBody>(body)?;
                    let ttl = dto.ttl.ok_or_else(|| {
                        Problem::bad_request("ttl must be a non-negative integer")
                    })?;
                    let rdata = dto.rdata.filter(|rdata| !rdata.is_empty()).ok_or_else(|| {
                        Problem::bad_request("rdata must be a non-empty array of strings")
                    })?;
                    if rdata.len() > 128 {
                        return Err(Problem::bad_request("rdata has too many values (max 128)"));
                    }
                    pb::Record {
                        name: name.to_owned(),
                        rtype: u32::from(rtype),
                        class: u32::try_from(dto.class.unwrap_or(u64::from(codec::CLASS_IN)))
                            .map_err(|_| Problem::bad_request("class exceeds 65535"))?,
                        ttl,
                        rdata,
                        ..Default::default()
                    }
                }
                BodyKind::Protobuf => {
                    let mut record = decode_proto::<pb::Record>(body)?;
                    record.name = name.to_owned();
                    record.rtype = u32::from(rtype);
                    if record.class == 0 {
                        record.class = class;
                    }
                    record
                }
            };
            require_in(record.class)?;
            RecordRequest {
                action: Some(pb::record_request::Action::Put.into()),
                record: Some(record).into(),
                expected_generation: expected_generation(meta.if_match.as_deref())?,
                ..Default::default()
            }
        }
    };
    let response = control_call(state, request::Body::Record(Box::new(request))).await?;
    reply_from_generation(response, representation, |body| match body {
        response::Body::Record(records) => {
            let generation = records.generation;
            let etag = format!("\"gen-{generation}\"");
            match operation_name(meta) {
                "GET" => {
                    let record = records
                        .records
                        .first()
                        .ok_or_else(|| Problem::not_found("record not found"))?;
                    Ok((generation, RecordReplyBody::Single(record_body(record))))
                }
                "PUT" => Ok((
                    generation,
                    RecordReplyBody::Put(RecordPutResponseBody {
                        records: records.records.iter().map(record_body).collect(),
                        generation,
                        etag,
                    }),
                )),
                _ => Ok((
                    generation,
                    RecordReplyBody::Generation(GenerationResponseBody { generation }),
                )),
            }
        }
        _ => Err(Problem::internal(
            "control plane returned an unexpected record body",
        )),
    })
}

fn operation_name(meta: &Meta) -> &'static str {
    match meta.method.as_str() {
        "GET" => "GET",
        "PUT" => "PUT",
        _ => "DELETE",
    }
}

async fn upstreams_reply(
    state: &State,
    representation: Representation,
    id: Option<&str>,
) -> Result<Reply, Problem> {
    let request = if let Some(id) = id {
        UpstreamRequest {
            action: pb::upstream_request::Action::Health.into(),
            id: id.to_owned(),
            ..Default::default()
        }
    } else {
        UpstreamRequest {
            action: pb::upstream_request::Action::List.into(),
            ..Default::default()
        }
    };
    let response = control_call(state, request::Body::Upstream(Box::new(request))).await?;
    reply_from(response, representation, |body| match body {
        response::Body::Upstream(upstreams) => {
            if let Some(id) = id {
                let upstream = upstreams
                    .upstreams
                    .iter()
                    .find(|upstream| upstream.address == id)
                    .ok_or_else(|| Problem::not_found("upstream not found"))?;
                return Ok(UpstreamReplyBody::Single(upstream_body(upstream)));
            }
            Ok(UpstreamReplyBody::List(UpstreamsResponseBody {
                mode: upstreams.mode.clone(),
                upstreams: upstreams.upstreams.iter().map(upstream_body).collect(),
            }))
        }
        _ => Err(Problem::internal(
            "control plane returned an unexpected upstream body",
        )),
    })
}

async fn config_reload(state: &State, representation: Representation) -> Result<Reply, Problem> {
    let response = control_call(
        state,
        request::Body::Config(Box::new(ConfigRequest {
            action: pb::config_request::Action::Reload.into(),
            ..Default::default()
        })),
    )
    .await?;
    reply_from(response, representation, |body| match body {
        response::Body::Config(config) => Ok(ConfigResponseBody {
            warnings: config.warnings.clone(),
            toml: config.toml.clone(),
        }),
        _ => Err(Problem::internal(
            "control plane returned an unexpected config body",
        )),
    })
}

async fn storage_reply(
    state: &State,
    representation: Representation,
    action: pb::storage_request::Action,
) -> Result<Reply, Problem> {
    let response = control_call(
        state,
        request::Body::Storage(Box::new(StorageRequest {
            action: action.into(),
            ..Default::default()
        })),
    )
    .await?;
    reply_from_generation(response, representation, |body| match body {
        response::Body::Storage(storage) => Ok((
            storage.generation,
            StorageResponseBody {
                generation: storage.generation,
                records: storage.records,
                zones: storage.zones,
                snapshot_bytes: storage.snapshot_bytes,
                message: storage.message.clone(),
            },
        )),
        _ => Err(Problem::internal(
            "control plane returned an unexpected storage body",
        )),
    })
}

// ---------------------------------------------------------------------------
// DTOs and conversion
// ---------------------------------------------------------------------------

/// Response DTOs, serialized by `json::encode`. Field order is the wire
/// order; field names match the OpenAPI contract.

#[derive(Debug, serde::Serialize)]
struct HealthResponseBody {
    status: &'static str,
    version: &'static str,
}

#[derive(Debug, serde::Serialize)]
struct ReadyResponseBody {
    ready: bool,
}

#[derive(Debug, serde::Serialize)]
struct CounterResponseBody {
    name: String,
    value: u64,
}

#[derive(Debug, serde::Serialize)]
struct LatencyBucketResponseBody {
    upper_micros: u64,
    count: u64,
}

#[derive(Debug, serde::Serialize)]
struct StatsResponseBody {
    rss_bytes: u64,
    open_fds: u32,
    counters: Vec<CounterResponseBody>,
    latency: Vec<LatencyBucketResponseBody>,
}

#[derive(Debug, serde::Serialize)]
struct RecordResponseBody {
    name: String,
    #[serde(rename = "type")]
    rtype: u32,
    type_name: String,
    class: u32,
    ttl: u32,
    rdata: Vec<String>,
}

fn record_body(record: &pb::Record) -> RecordResponseBody {
    let qtype = u16::try_from(record.rtype).unwrap_or(0);
    RecordResponseBody {
        name: record.name.clone(),
        rtype: record.rtype,
        type_name: codec::type_to_str(qtype),
        class: record.class,
        ttl: record.ttl,
        rdata: record.rdata.clone(),
    }
}

#[derive(Debug, serde::Serialize)]
struct QueryResponseBody {
    rcode: u32,
    answers: Vec<RecordResponseBody>,
    authority: Vec<RecordResponseBody>,
    additional: Vec<RecordResponseBody>,
    source: String,
    elapsed_micros: u64,
    trace: Vec<String>,
}

#[derive(Debug, serde::Serialize)]
struct CacheResponseBody {
    bytes: u64,
    records: u32,
    zones: u32,
    generation: u64,
    entries: Vec<RecordResponseBody>,
}

#[derive(Debug, serde::Serialize)]
struct ZoneResponseBody {
    apex: String,
    class: u32,
    serial: u32,
    authoritative: bool,
    record_count: u64,
}

impl ZoneResponseBody {
    fn from_zone(zone: &pb::Zone) -> Self {
        Self {
            apex: zone.apex.clone(),
            class: zone.class,
            serial: zone.serial,
            authoritative: zone.authoritative,
            record_count: zone.record_count,
        }
    }
}

#[derive(Debug, serde::Serialize)]
struct ZoneListResponseBody {
    zones: Vec<ZoneResponseBody>,
    next_cursor: String,
    generation: u64,
}

#[derive(Debug, serde::Serialize)]
struct ZoneAddResponseBody {
    zones: Vec<ZoneResponseBody>,
    generation: u64,
}

/// Zone show (single zone) and zone list have different shapes.
#[derive(Debug)]
enum ZoneReplyBody {
    Single(ZoneResponseBody),
    List(ZoneListResponseBody),
}

impl serde::Serialize for ZoneReplyBody {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Single(body) => body.serialize(serializer),
            Self::List(body) => body.serialize(serializer),
        }
    }
}

#[derive(Debug, serde::Serialize)]
struct GenerationResponseBody {
    generation: u64,
}

#[derive(Debug, serde::Serialize)]
struct RecordsResponseBody {
    records: Vec<RecordResponseBody>,
    next_cursor: String,
    generation: u64,
}

#[derive(Debug, serde::Serialize)]
struct RecordPutResponseBody {
    records: Vec<RecordResponseBody>,
    generation: u64,
    etag: String,
}

/// Record get, put and delete have different response shapes.
#[derive(Debug)]
enum RecordReplyBody {
    Single(RecordResponseBody),
    Put(RecordPutResponseBody),
    Generation(GenerationResponseBody),
}

impl serde::Serialize for RecordReplyBody {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Single(body) => body.serialize(serializer),
            Self::Put(body) => body.serialize(serializer),
            Self::Generation(body) => body.serialize(serializer),
        }
    }
}

#[derive(Debug, serde::Serialize)]
struct UpstreamResponseBody {
    address: String,
    healthy: bool,
    consecutive_failures: u32,
    queries: u64,
    timeouts: u64,
    failures: u64,
}

fn upstream_body(upstream: &pb::UpstreamInfo) -> UpstreamResponseBody {
    UpstreamResponseBody {
        address: upstream.address.clone(),
        healthy: upstream.healthy,
        consecutive_failures: upstream.consecutive_failures,
        queries: upstream.queries,
        timeouts: upstream.timeouts,
        failures: upstream.failures,
    }
}

#[derive(Debug, serde::Serialize)]
struct UpstreamsResponseBody {
    mode: String,
    upstreams: Vec<UpstreamResponseBody>,
}

/// Upstream health (single upstream) and list have different shapes.
#[derive(Debug)]
enum UpstreamReplyBody {
    Single(UpstreamResponseBody),
    List(UpstreamsResponseBody),
}

impl serde::Serialize for UpstreamReplyBody {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Single(body) => body.serialize(serializer),
            Self::List(body) => body.serialize(serializer),
        }
    }
}

#[derive(Debug, serde::Serialize)]
struct ConfigResponseBody {
    warnings: Vec<String>,
    toml: String,
}

#[derive(Debug, serde::Serialize)]
struct StorageResponseBody {
    generation: u64,
    records: u64,
    zones: u64,
    snapshot_bytes: u64,
    message: String,
}

#[derive(Debug, serde::Serialize)]
struct StatusResponseBody {
    version: String,
    engine: String,
    io_uring_tier: String,
    ready: bool,
    uptime_seconds: u64,
    storage_generation: u64,
    record_count: u32,
    zone_count: u32,
    listeners: Vec<String>,
    upstreams: Vec<UpstreamResponseBody>,
    index_bytes: u64,
    forward_mode: String,
}

impl StatusResponseBody {
    fn from_status(status: &pb::StatusResponse) -> Self {
        Self {
            version: status.version.clone(),
            engine: status.engine.clone(),
            io_uring_tier: status.io_uring_tier.clone(),
            ready: status.ready,
            uptime_seconds: status.uptime_seconds,
            storage_generation: status.storage_generation,
            record_count: status.record_count,
            zone_count: status.zone_count,
            listeners: status.listeners.clone(),
            upstreams: status.upstreams.iter().map(upstream_body).collect(),
            index_bytes: status.index_bytes,
            forward_mode: status.forward_mode.clone(),
        }
    }
}

fn reply_from<T: serde::Serialize>(
    response: pb::Response,
    representation: Representation,
    json_body: impl FnOnce(response::Body) -> Result<T, Problem>,
) -> Result<Reply, Problem> {
    if representation == Representation::Protobuf {
        return Ok(Reply::proto(200, response.encode_to_vec()));
    }
    let body = response
        .body
        .ok_or_else(|| Problem::internal("control plane returned no body"))?;
    let value = json_body(body)?;
    Ok(Reply::json(200, &value))
}

fn reply_from_generation<T: serde::Serialize>(
    response: pb::Response,
    representation: Representation,
    json_body: impl FnOnce(response::Body) -> Result<(u64, T), Problem>,
) -> Result<Reply, Problem> {
    if representation == Representation::Protobuf {
        let generation = match response.body.as_ref() {
            Some(response::Body::Cache(r)) => r.generation,
            Some(response::Body::Record(r)) => r.generation,
            Some(response::Body::Zone(r)) => r.generation,
            Some(response::Body::Storage(r)) => r.generation,
            _ => return Err(Problem::internal("control response missing generation")),
        };
        return Ok(Reply::proto(200, response.encode_to_vec()).with_etag(generation));
    }
    let body = response
        .body
        .ok_or_else(|| Problem::internal("control plane returned no body"))?;
    let (generation, value) = json_body(body)?;
    Ok(Reply::json(200, &value).with_etag(generation))
}

fn decode_proto<T: buffa::Message + Default>(body: &[u8]) -> Result<T, Problem> {
    T::decode_from_slice(body)
        .map_err(|error| Problem::bad_request(format!("invalid protobuf request: {error}")))
}

fn parse_json<T>(body: &[u8]) -> Result<T, Problem>
where
    T: serde::de::DeserializeOwned,
{
    json::from_slice(body).map_err(|error| Problem::bad_request(format!("invalid JSON: {error}")))
}

/// Request body for `POST /query` with a string `type`.
#[derive(Debug, Default, serde::Deserialize)]
struct QueryBodyText {
    name: Option<String>,
    #[serde(rename = "type", default)]
    type_name: Option<String>,
    #[serde(default)]
    client: Option<String>,
    #[serde(default)]
    trace: Option<bool>,
}

/// Request body for `POST /query` with a numeric `type`.
#[derive(Debug, Default, serde::Deserialize)]
struct QueryBodyNumber {
    name: Option<String>,
    #[serde(rename = "type", default)]
    type_number: Option<u64>,
    #[serde(default)]
    client: Option<String>,
    #[serde(default)]
    trace: Option<bool>,
}

fn parse_query_body(body: &[u8]) -> Result<QueryRequest, Problem> {
    // serde-json-core has no dynamic value or deserialize_any, so the
    // string-or-number `type` field is tried as a string first and then as a
    // number. A type mismatch in the first attempt is not an error by itself.
    let (name, rtype, client, trace) = match parse_json::<QueryBodyText>(body) {
        Ok(dto) => {
            let rtype = match dto.type_name.as_deref() {
                None => u32::from(codec::rtype::A),
                Some(text) => u32::from(
                    codec::type_from_str(text)
                        .map_err(|error| Problem::bad_request(format!("invalid type: {error}")))?,
                ),
            };
            (
                dto.name.unwrap_or_default(),
                rtype,
                dto.client.unwrap_or_default(),
                dto.trace.unwrap_or(false),
            )
        }
        Err(first_error) => {
            let dto = parse_json::<QueryBodyNumber>(body).map_err(|_| first_error)?;
            let rtype = match dto.type_number {
                None => u32::from(codec::rtype::A),
                Some(raw) => u32::try_from(raw)
                    .ok()
                    .filter(|raw| *raw <= u32::from(u16::MAX))
                    .ok_or_else(|| Problem::bad_request("type must fit in 16 bits"))?,
            };
            (
                dto.name.unwrap_or_default(),
                rtype,
                dto.client.unwrap_or_default(),
                dto.trace.unwrap_or(false),
            )
        }
    };
    Ok(QueryRequest {
        name,
        rtype,
        client,
        trace,
        ..Default::default()
    })
}

/// Request body for `POST /zones`.
#[derive(Debug, Default, serde::Deserialize)]
struct ZoneBody {
    apex: Option<String>,
    #[serde(default)]
    class: Option<u64>,
    #[serde(default)]
    serial: Option<u32>,
    #[serde(default)]
    authoritative: Option<bool>,
}

/// Request body for `PUT /records/{name}/{type}`.
#[derive(Debug, Default, serde::Deserialize)]
struct RecordBody {
    ttl: Option<u32>,
    #[serde(default)]
    class: Option<u64>,
    rdata: Option<Vec<String>>,
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2) {
        return Err("odd number of hex digits".to_owned());
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let high = hex_digit(bytes[index]).ok_or_else(|| "invalid hex".to_owned())?;
        let low = hex_digit(bytes[index + 1]).ok_or_else(|| "invalid hex".to_owned())?;
        out.push((high << 4) | low);
        index += 2;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// HTTP conversion
// ---------------------------------------------------------------------------

fn into_http(reply: Reply) -> Response<Full<Bytes>> {
    let status = HttpStatus::from_u16(reply.status).unwrap_or(HttpStatus::INTERNAL_SERVER_ERROR);
    let mut builder = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, reply.content_type)
        .header(CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff");
    if let Some(etag) = &reply.etag {
        builder = builder.header(ETAG, etag);
    }
    builder
        .body(Full::new(Bytes::from(reply.body)))
        .unwrap_or_else(|_| fallback_response())
}

fn problem_http(problem: Problem) -> Response<Full<Bytes>> {
    let status = HttpStatus::from_u16(problem.status).unwrap_or(HttpStatus::INTERNAL_SERVER_ERROR);
    let mut builder = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/problem+json")
        .header(CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff");
    if problem.status == 401 {
        builder = builder.header(WWW_AUTHENTICATE, "Bearer");
    }
    if problem.status == 429 {
        builder = builder.header(RETRY_AFTER, "1");
    }
    builder
        .body(Full::new(Bytes::from(problem.body())))
        .unwrap_or_else(|_| fallback_response())
}

fn fallback_response() -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from_static(
        b"{\"type\":\"about:blank\",\"title\":\"Internal Error\",\"status\":500}",
    )));
    *response.status_mut() = HttpStatus::INTERNAL_SERVER_ERROR;
    response.headers_mut().insert(
        CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/problem+json"),
    );
    response
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiState")
            .field("listen", &self.config.listen)
            .field("tokens", &self.tokens.len())
            .finish_non_exhaustive()
    }
}

/// Small helper used by the CLI to print configured limits without opening a
/// socket.
#[must_use]
pub fn describe(config: &ApiConfig) -> String {
    format!(
        "listen={} control={} tokens={} max_connections={}",
        config.listen,
        config.control_socket.display(),
        config.tokens_file.display(),
        config.max_connections
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_query_strings() {
        let uri: Uri = "/api/v1/records?zone=lan&cursor=00ff&name=a+b"
            .parse()
            .expect("uri");
        let query = parse_query(&uri).expect("query");
        assert_eq!(query_get(&query, "zone"), Some("lan"));
        assert_eq!(query_get(&query, "cursor"), Some("00ff"));
        assert_eq!(query_get(&query, "name"), Some("a b"));
    }

    #[test]
    fn rejects_bad_percent_escapes() {
        assert!(percent_decode("%zz").is_err());
        assert!(percent_decode("%2").is_err());
        assert_eq!(percent_decode("a%2Fb").expect("decoded"), "a/b");
    }

    #[test]
    fn binary_alias_cannot_override_exclusion() {
        assert!(
            select_representation("application/x-protobuf;q=0, application/octet-stream").is_err()
        );
        assert_eq!(
            select_representation("application/protobuf").expect("alias"),
            Representation::Protobuf
        );
    }

    #[test]
    fn conditional_reads_are_representation_specific() {
        let json = Reply::json(200, &7).with_etag(7);
        let tag = json.etag.clone();
        assert_eq!(conditional_reply(json, tag.as_deref()).status, 304);
        let binary = conditional_reply(Reply::proto(200, vec![7]).with_etag(7), tag.as_deref());
        assert_eq!(binary.status, 200);
        assert_eq!(binary.content_type, "application/x-protobuf");
        assert_eq!(binary.body, [7]);
        let binary_tag = binary.etag.clone();
        assert_eq!(conditional_reply(binary, binary_tag.as_deref()).status, 304);
    }

    #[test]
    fn proto_etag() {
        let r = pb::Response {
            body: Some(response::Body::Record(Box::new(pb::RecordResponse {
                generation: 7,
                ..Default::default()
            }))),
            ..Default::default()
        };
        let reply = reply_from_generation::<()>(r, Representation::Protobuf, |_| unreachable!())
            .expect("reply");
        assert_eq!(into_http(reply).headers()["etag"], "\"gen-7-proto\"");
        assert_eq!(
            expected_generation(Some("\"gen-7-proto\"")).expect("tag"),
            Some(7)
        );
    }
    #[test]
    fn etag_parsing_round_trips() {
        assert_eq!(expected_generation(None).expect("none"), None);
        assert_eq!(
            expected_generation(Some("\"gen-42\"")).expect("tag"),
            Some(42)
        );
        assert_eq!(expected_generation(Some("42")).expect("plain"), Some(42));
        assert!(expected_generation(Some("nope")).is_err());
        assert!(etag_matches("\"gen-7\", \"other\"", "\"gen-7\""));
        assert!(!etag_matches("\"gen-8\"", "\"gen-7\""));
    }

    #[test]
    fn config_rejects_public_bind_without_opt_in() {
        let mut config = ApiConfig::default();
        assert!(config.validate().is_ok());
        config.listen = "0.0.0.0:8080".parse().expect("addr");
        let diagnostic = config.validate().expect_err("wildcard");
        config.allow_remote = true;
        assert_eq!(config.validate().expect_err("wildcard"), diagnostic);
    }
}
