//! `dnxtool` administration client.
//!
//! The argv parser is hand-written to keep the deployment image small. Every
//! command translates to exactly one control-protocol request, so the CLI and
//! the HTTP API share one semantics layer. Human output is a stable, quiet
//! summary; `--output pb-text` prints the raw protobuf response for scripts.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::io::control_client::{call, PROTOCOL_VERSION};
use crate::io::dns as codec;
use crate::proto::control::{
    self as pb, request, response, CacheRequest, ConfigRequest, LogRequest, QueryRequest,
    RecordRequest, Request, Response, RuleRequest, ShutdownRequest, StatusCode, StorageRequest,
    UpstreamRequest, ZoneRequest,
};

/// Default control socket path.
pub const DEFAULT_SOCKET: &str = "/run/dnxpro/dnxpro.sock";

/// Exit code for a usage error.
pub const EXIT_USAGE: i32 = 1;
/// Exit code for a server-reported error.
pub const EXIT_SERVER: i32 = 2;
/// Exit code for a connection or permission failure.
pub const EXIT_CONNECTION: i32 = 3;
/// Exit code for a timeout.
pub const EXIT_TIMEOUT: i32 = 4;

/// A CLI failure carrying the process exit code.
#[derive(Debug)]
pub struct ToolError {
    code: i32,
    message: String,
}

impl ToolError {
    fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn usage(message: impl Into<String>) -> Self {
        Self::new(EXIT_USAGE, message)
    }

    fn connection(message: impl Into<String>) -> Self {
        Self::new(EXIT_CONNECTION, message)
    }

    fn server(message: impl Into<String>) -> Self {
        Self::new(EXIT_SERVER, message)
    }

    /// Process exit code.
    #[must_use]
    pub fn code(&self) -> i32 {
        self.code
    }
}

impl std::fmt::Display for ToolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ToolError {}

/// Output format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Output {
    Table,
    Plain,
    PbText,
}

struct Globals {
    socket: PathBuf,
    timeout: Duration,
    output: Output,
    quiet: bool,
}

static REQUEST_ID: AtomicU64 = AtomicU64::new(1);

/// Run the CLI and return the process exit code.
#[must_use]
pub fn main(args: &[String]) -> i32 {
    match run(args) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("dnxtool: {error}");
            error.code()
        }
    }
}

fn run(args: &[String]) -> Result<(), ToolError> {
    let (globals, command) = parse_globals(args)?;
    let Some(name) = command.first().map(String::as_str) else {
        print_usage();
        return Err(ToolError::usage("a command is required"));
    };
    let rest = &command[1..];
    match name {
        "status" => status(&globals),
        "stats" => stats(&globals, rest),
        "query" => query(&globals, rest),
        "cache" => cache(&globals, rest),
        "record" => record(&globals, rest),
        "zone" => zone(&globals, rest),
        "rule" => rule(&globals, rest),
        "upstream" => upstream(&globals, rest),
        "config" => config(&globals, rest),
        "storage" => storage(&globals, rest),
        "log" => log_command(&globals, rest),
        "shutdown" => shutdown(&globals, rest),
        "help" | "--help" | "-h" => {
            print_usage();
            Ok(())
        }
        other => Err(ToolError::usage(format!("unknown command {other:?}"))),
    }
}

fn parse_globals(args: &[String]) -> Result<(Globals, Vec<String>), ToolError> {
    let mut globals = Globals {
        socket: std::env::var("DNXPRO_SOCKET")
            .map_or_else(|_| PathBuf::from(DEFAULT_SOCKET), PathBuf::from),
        timeout: Duration::from_secs(5),
        output: Output::Table,
        quiet: false,
    };
    let mut rest = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let token = &args[index];
        match token.as_str() {
            "--socket" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| ToolError::usage("--socket requires a path"))?;
                globals.socket = PathBuf::from(value);
                index += 2;
            }
            "--timeout" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| ToolError::usage("--timeout requires seconds"))?;
                let seconds = value
                    .parse::<u64>()
                    .map_err(|_| ToolError::usage("--timeout must be an integer"))?;
                globals.timeout = Duration::from_secs(seconds.max(1));
                index += 2;
            }
            "--output" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| ToolError::usage("--output requires a format"))?;
                globals.output = match value.as_str() {
                    "table" => Output::Table,
                    "plain" => Output::Plain,
                    "pb-text" => Output::PbText,
                    other => {
                        return Err(ToolError::usage(format!(
                            "unknown output format {other:?}; use table, plain or pb-text"
                        )));
                    }
                };
                index += 2;
            }
            "--quiet" | "-q" => {
                globals.quiet = true;
                index += 1;
            }
            other => {
                rest.push(other.to_owned());
                index += 1;
            }
        }
    }
    Ok((globals, rest))
}

fn print_usage() {
    println!(
        "dnxtool {} — dnxpro control client\n\
         \n\
         Usage: dnxtool [GLOBAL] COMMAND [ARGS]\n\
         \n\
         Global: --socket PATH  --timeout SECONDS  --output table|plain|pb-text  --quiet\n\
         \n\
         Commands:\n\
           status\n\
           stats [--watch N]\n\
           query NAME [TYPE] [--client IP] [--trace]\n\
           cache stat | flush [NAME|--all] | dump [--limit N] [--name FILTER]\n\
           record put NAME TYPE TTL RDATA... [--generation N] | get NAME [TYPE] | del NAME [TYPE] [--generation N]\n\
                  list [--zone ZONE] [--limit N] [--cursor HEX]\n\
           zone add APEX [SERIAL] [--not-authoritative] | show APEX | del APEX | list [LIMIT] [--cursor HEX]\n\
           rule list|add|set|del|test|import-list   (deferred; reports UNIMPLEMENTED)\n\
           upstream list | health [ID]\n\
           config show | reload | check FILE\n\
           storage status|flush|compact|verify|export PATH|import PATH\n\
           log level LEVEL | tail [--limit N]\n\
           shutdown [--force]\n",
        env!("CARGO_PKG_VERSION")
    );
}

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

fn request(globals: &Globals, body: request::Body) -> Result<Response, ToolError> {
    let request = Request {
        protocol_version: PROTOCOL_VERSION,
        request_id: REQUEST_ID.fetch_add(1, Ordering::Relaxed),
        body: Some(body),
        ..Default::default()
    };
    let response = call(&globals.socket, &request, globals.timeout).map_err(|error| {
        if matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ) {
            ToolError::new(EXIT_TIMEOUT, format!("control request timed out: {error}"))
        } else {
            ToolError::connection(format!(
                "connecting to {}: {error}",
                globals.socket.display()
            ))
        }
    })?;
    if globals.output == Output::PbText {
        println!("{}", buffa::text::encode_to_string_pretty(&response));
    }
    let status = response.status.as_option();
    let code = status
        .and_then(|status| status.code.as_known())
        .unwrap_or(StatusCode::STATUS_CODE_UNSPECIFIED);
    if code != StatusCode::OK {
        let message = status
            .map(|status| status.message.clone())
            .unwrap_or_default();
        return Err(ToolError::server(format!("{code:?}: {message}")));
    }
    Ok(response)
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

fn status(globals: &Globals) -> Result<(), ToolError> {
    let response = request(globals, request::Body::Status(Box::default()))?;
    if globals.output == Output::PbText {
        return Ok(());
    }
    let Some(response::Body::StatusResponse(body)) = response.body else {
        return Err(ToolError::server("server returned an unexpected body"));
    };
    if !globals.quiet {
        println!("version:           {}", body.version);
        println!("engine:            {}", body.engine);
        println!("ready:             {}", body.ready);
        println!("uptime:            {}s", body.uptime_seconds);
        println!("io_uring:          {}", body.io_uring_tier);
        println!("storage generation:{}", body.storage_generation);
        println!("records:           {}", body.record_count);
        println!("zones:             {}", body.zone_count);
        println!("index bytes:       {}", body.index_bytes);
        println!("forward mode:      {}", body.forward_mode);
        println!("listeners:         {}", body.listeners.join(", "));
        for upstream in &body.upstreams {
            println!(
                "upstream {}: healthy={} failures={} timeouts={} queries={}",
                upstream.address,
                upstream.healthy,
                upstream.consecutive_failures,
                upstream.timeouts,
                upstream.queries
            );
        }
    }
    Ok(())
}

fn stats(globals: &Globals, args: &[String]) -> Result<(), ToolError> {
    let mut watch = 1u64;
    let mut index = 0;
    while index < args.len() {
        if args[index] == "--watch" {
            watch = args
                .get(index + 1)
                .ok_or_else(|| ToolError::usage("--watch requires a count"))?
                .parse()
                .map_err(|_| ToolError::usage("--watch must be an integer"))?;
            index += 2;
        } else {
            return Err(ToolError::usage(format!(
                "unexpected argument {:?}",
                args[index]
            )));
        }
    }
    for iteration in 0..watch.max(1) {
        if iteration > 0 {
            std::thread::sleep(Duration::from_secs(1));
        }
        let response = request(globals, request::Body::Stats(Box::default()))?;
        if globals.output == Output::PbText {
            continue;
        }
        let Some(response::Body::Stats(body)) = response.body else {
            return Err(ToolError::server("server returned an unexpected body"));
        };
        println!("rss={} bytes fds={}", body.rss_bytes, body.open_fds);
        for counter in &body.counters {
            println!("{}={}", counter.name, counter.value);
        }
        print!("latency(us):");
        for bucket in &body.latency {
            print!(" <= {}\u{00d7}{}", bucket.upper_micros, bucket.count);
        }
        println!();
    }
    Ok(())
}

fn query(globals: &Globals, args: &[String]) -> Result<(), ToolError> {
    let mut rest = args.to_vec();
    let name = rest
        .first()
        .cloned()
        .ok_or_else(|| ToolError::usage("query requires a name"))?;
    rest.remove(0);
    let mut qtype = codec::rtype::A;
    if rest.first().is_some_and(|token| !token.starts_with("--")) {
        let token = rest.remove(0);
        qtype = codec::type_from_str(&token)
            .map_err(|error| ToolError::usage(format!("invalid type {token:?}: {error}")))?;
    }
    let mut client = String::new();
    let mut trace = false;
    let mut index = 0;
    while index < rest.len() {
        match rest[index].as_str() {
            "--client" => {
                client = rest
                    .get(index + 1)
                    .cloned()
                    .ok_or_else(|| ToolError::usage("--client requires an address"))?;
                index += 2;
            }
            "--trace" => {
                trace = true;
                index += 1;
            }
            other => return Err(ToolError::usage(format!("unexpected argument {other:?}"))),
        }
    }
    let response = request(
        globals,
        request::Body::Query(Box::new(QueryRequest {
            name,
            rtype: u32::from(qtype),
            client,
            trace,
            ..Default::default()
        })),
    )?;
    if globals.output == Output::PbText {
        return Ok(());
    }
    let Some(response::Body::Query(body)) = response.body else {
        return Err(ToolError::server("server returned an unexpected body"));
    };
    println!(
        "rcode={} source={} elapsed={}us",
        body.rcode, body.source, body.elapsed_micros
    );
    for record in &body.answers {
        println!(
            "{} {} {} {}",
            record.name,
            codec::type_to_str(u16::try_from(record.rtype).unwrap_or(0)),
            record.ttl,
            record.rdata.join(" ")
        );
    }
    for step in &body.trace {
        println!("trace: {step}");
    }
    Ok(())
}

fn cache(globals: &Globals, args: &[String]) -> Result<(), ToolError> {
    let action = args
        .first()
        .map(String::as_str)
        .ok_or_else(|| ToolError::usage("cache requires stat, flush or dump"))?;
    let mut rest = args[1..].to_vec();
    let mut name = String::new();
    let mut limit = 100u32;
    let mut all = false;
    let mut index = 0;
    while index < rest.len() {
        match rest[index].as_str() {
            "--all" => {
                all = true;
                index += 1;
            }
            "--limit" => {
                limit = rest
                    .get(index + 1)
                    .ok_or_else(|| ToolError::usage("--limit requires a number"))?
                    .parse()
                    .map_err(|_| ToolError::usage("--limit must be an integer"))?;
                index += 2;
            }
            "--name" => {
                name = rest
                    .get(index + 1)
                    .cloned()
                    .ok_or_else(|| ToolError::usage("--name requires a value"))?;
                index += 2;
            }
            token if !token.starts_with("--") => {
                name = rest.remove(index);
            }
            other => return Err(ToolError::usage(format!("unexpected argument {other:?}"))),
        }
    }
    let (action, name) = match action {
        "stat" => (pb::cache_request::Action::Stat, String::new()),
        "dump" => (pb::cache_request::Action::Dump, name),
        "flush" if all || name.is_empty() => (pb::cache_request::Action::FlushAll, String::new()),
        "flush" => (pb::cache_request::Action::FlushName, name),
        other => {
            return Err(ToolError::usage(format!(
                "unknown cache action {other:?}; use stat, flush or dump"
            )));
        }
    };
    let response = request(
        globals,
        request::Body::Cache(Box::new(CacheRequest {
            action: action.into(),
            name,
            limit,
            ..Default::default()
        })),
    )?;
    if globals.output == Output::PbText {
        return Ok(());
    }
    let Some(response::Body::Cache(body)) = response.body else {
        return Err(ToolError::server("server returned an unexpected body"));
    };
    println!(
        "generation={} records={} zones={} bytes={}",
        body.generation, body.records, body.zones, body.bytes
    );
    for record in &body.entries {
        println!(
            "{} {} {} {}",
            record.name,
            codec::type_to_str(u16::try_from(record.rtype).unwrap_or(0)),
            record.ttl,
            record.rdata.join(" ")
        );
    }
    Ok(())
}

fn record(globals: &Globals, args: &[String]) -> Result<(), ToolError> {
    let action = args
        .first()
        .map(String::as_str)
        .ok_or_else(|| ToolError::usage("record requires put, get, del or list"))?;
    let (generation, positionals) = generation_flag(&args[1..])?;
    let rest = positionals.as_slice();
    let (body_action, record_payload) = match action {
        "put" => {
            let name = rest
                .first()
                .cloned()
                .ok_or_else(|| ToolError::usage("record put requires a name"))?;
            let rtype_text = rest
                .get(1)
                .ok_or_else(|| ToolError::usage("record put requires a type"))?;
            let ttl_text = rest
                .get(2)
                .ok_or_else(|| ToolError::usage("record put requires a TTL"))?;
            let rtype = codec::type_from_str(rtype_text)
                .map_err(|error| ToolError::usage(format!("invalid type: {error}")))?;
            let ttl = ttl_text
                .parse::<u32>()
                .map_err(|_| ToolError::usage("TTL must be an integer"))?;
            let rdata: Vec<String> = rest.iter().skip(3).cloned().collect();
            if rdata.is_empty() {
                return Err(ToolError::usage(
                    "record put requires at least one RDATA value",
                ));
            }
            (
                pb::record_request::Action::Put,
                RecordRequest {
                    record: Some(pb::Record {
                        name,
                        rtype: u32::from(rtype),
                        class: u32::from(codec::CLASS_IN),
                        ttl,
                        rdata,
                        ..Default::default()
                    })
                    .into(),
                    expected_generation: generation,
                    ..Default::default()
                },
            )
        }
        "get" => {
            let name = rest
                .first()
                .cloned()
                .ok_or_else(|| ToolError::usage("record get requires a name"))?;
            let rtype = rest
                .get(1)
                .map_or(Ok(codec::rtype::A), |text| codec::type_from_str(text))
                .map_err(|error| ToolError::usage(format!("invalid type: {error}")))?;
            (
                pb::record_request::Action::Get,
                RecordRequest {
                    record: Some(pb::Record {
                        name,
                        rtype: u32::from(rtype),
                        class: u32::from(codec::CLASS_IN),
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                },
            )
        }
        "del" | "delete" => {
            let name = rest
                .first()
                .cloned()
                .ok_or_else(|| ToolError::usage("record del requires a name"))?;
            let rtype = rest
                .get(1)
                .map_or(Ok(codec::rtype::A), |text| codec::type_from_str(text))
                .map_err(|error| ToolError::usage(format!("invalid type: {error}")))?;
            (
                pb::record_request::Action::Delete,
                RecordRequest {
                    record: Some(pb::Record {
                        name,
                        rtype: u32::from(rtype),
                        class: u32::from(codec::CLASS_IN),
                        ..Default::default()
                    })
                    .into(),
                    expected_generation: generation,
                    ..Default::default()
                },
            )
        }
        "list" => {
            let mut zone = String::new();
            let mut limit = 100u32;
            let mut cursor = Vec::new();
            let mut index = 0;
            while index < rest.len() {
                match rest[index].as_str() {
                    "--zone" => {
                        zone = rest
                            .get(index + 1)
                            .cloned()
                            .ok_or_else(|| ToolError::usage("--zone requires a value"))?;
                        index += 2;
                    }
                    "--limit" => {
                        limit = rest
                            .get(index + 1)
                            .ok_or_else(|| ToolError::usage("--limit requires a number"))?
                            .parse()
                            .map_err(|_| ToolError::usage("--limit must be an integer"))?;
                        index += 2;
                    }
                    "--cursor" => {
                        let value = rest
                            .get(index + 1)
                            .ok_or_else(|| ToolError::usage("--cursor requires hex"))?;
                        cursor = decode_hex(value).map_err(|error| {
                            ToolError::usage(format!("invalid cursor: {error}"))
                        })?;
                        index += 2;
                    }
                    other => {
                        return Err(ToolError::usage(format!("unexpected argument {other:?}")));
                    }
                }
            }
            (
                pb::record_request::Action::List,
                RecordRequest {
                    zone,
                    cursor,
                    limit,
                    ..Default::default()
                },
            )
        }
        other => {
            return Err(ToolError::usage(format!(
                "unknown record action {other:?}; use put, get, del or list"
            )));
        }
    };
    let response = request(
        globals,
        request::Body::Record(Box::new(RecordRequest {
            action: Some(body_action.into()),
            ..record_payload
        })),
    )?;
    if globals.output == Output::PbText {
        return Ok(());
    }
    let Some(response::Body::Record(body)) = response.body else {
        return Err(ToolError::server("server returned an unexpected body"));
    };
    for record in &body.records {
        println!(
            "{} {} {} {}",
            record.name,
            codec::type_to_str(u16::try_from(record.rtype).unwrap_or(0)),
            record.ttl,
            record.rdata.join(" ")
        );
    }
    if !body.next_cursor.is_empty() {
        println!("next-cursor={}", encode_hex(&body.next_cursor));
    }
    println!("generation={}", body.generation);
    Ok(())
}

fn zone(globals: &Globals, args: &[String]) -> Result<(), ToolError> {
    let action = args
        .first()
        .map(String::as_str)
        .ok_or_else(|| ToolError::usage("zone requires add, show, del or list"))?;
    let (generation, positionals) = generation_flag(&args[1..])?;
    let rest = positionals.as_slice();
    let payload = match action {
        "add" => {
            let apex = rest
                .first()
                .cloned()
                .ok_or_else(|| ToolError::usage("zone add requires an apex"))?;
            let serial = rest
                .get(1)
                .and_then(|value| value.parse::<u32>().ok())
                .unwrap_or(1);
            ZoneRequest {
                action: Some(pb::zone_request::Action::Add.into()),
                zone: Some(pb::Zone {
                    apex,
                    class: u32::from(codec::CLASS_IN),
                    serial,
                    authoritative: !rest.iter().any(|value| value == "--not-authoritative"),
                    ..Default::default()
                })
                .into(),
                expected_generation: generation,
                ..Default::default()
            }
        }
        "show" => {
            let apex = rest
                .first()
                .cloned()
                .ok_or_else(|| ToolError::usage("zone show requires an apex"))?;
            ZoneRequest {
                action: Some(pb::zone_request::Action::Show.into()),
                zone: Some(pb::Zone {
                    apex,
                    class: u32::from(codec::CLASS_IN),
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            }
        }
        "del" | "delete" => {
            let apex = rest
                .first()
                .cloned()
                .ok_or_else(|| ToolError::usage("zone del requires an apex"))?;
            ZoneRequest {
                action: Some(pb::zone_request::Action::Delete.into()),
                zone: Some(pb::Zone {
                    apex,
                    class: u32::from(codec::CLASS_IN),
                    ..Default::default()
                })
                .into(),
                expected_generation: generation,
                ..Default::default()
            }
        }
        "list" => ZoneRequest {
            action: Some(pb::zone_request::Action::List.into()),
            cursor: rest
                .iter()
                .position(|s| s == "--cursor")
                .map(|i| {
                    decode_hex(
                        rest.get(i + 1)
                            .ok_or_else(|| ToolError::usage("missing cursor"))?,
                    )
                    .map_err(ToolError::usage)
                })
                .transpose()?
                .unwrap_or_default(),
            limit: rest
                .first()
                .and_then(|value| value.parse::<u32>().ok())
                .unwrap_or(100),
            ..Default::default()
        },
        other => {
            return Err(ToolError::usage(format!(
                "unknown zone action {other:?}; use add, show, del or list"
            )));
        }
    };
    let response = request(globals, request::Body::Zone(Box::new(payload)))?;
    if globals.output == Output::PbText {
        return Ok(());
    }
    let Some(response::Body::Zone(body)) = response.body else {
        return Err(ToolError::server("server returned an unexpected body"));
    };
    if !body.next_cursor.is_empty() {
        println!("next-cursor={}", encode_hex(&body.next_cursor));
    }
    for zone in &body.zones {
        println!(
            "{} class={} serial={} authoritative={} records={}",
            zone.apex, zone.class, zone.serial, zone.authoritative, zone.record_count
        );
    }
    println!("generation={}", body.generation);
    Ok(())
}

fn rule(globals: &Globals, args: &[String]) -> Result<(), ToolError> {
    let action = args
        .first()
        .map(String::as_str)
        .ok_or_else(|| ToolError::usage("rule requires an action"))?;
    let action = match action {
        "list" => pb::rule_request::Action::List,
        "add" => pb::rule_request::Action::Add,
        "update" | "set" => pb::rule_request::Action::Update,
        "del" | "delete" => pb::rule_request::Action::Delete,
        "test" => pb::rule_request::Action::Test,
        "import-list" => pb::rule_request::Action::ImportList,
        other => return Err(ToolError::usage(format!("unknown rule action {other:?}"))),
    };
    let id = args
        .get(1)
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    let _ = request(
        globals,
        request::Body::Rule(Box::new(RuleRequest {
            action: action.into(),
            id,
            ..Default::default()
        })),
    )?;
    Ok(())
}

fn upstream(globals: &Globals, args: &[String]) -> Result<(), ToolError> {
    let action = args.first().map(String::as_str).unwrap_or("list");
    let payload = match action {
        "list" => UpstreamRequest {
            action: pb::upstream_request::Action::List.into(),
            ..Default::default()
        },
        "health" => UpstreamRequest {
            action: pb::upstream_request::Action::Health.into(),
            id: args.get(1).cloned().unwrap_or_default(),
            ..Default::default()
        },
        other => {
            return Err(ToolError::usage(format!(
                "unknown upstream action {other:?}; use list or health"
            )));
        }
    };
    let response = request(globals, request::Body::Upstream(Box::new(payload)))?;
    if globals.output == Output::PbText {
        return Ok(());
    }
    let Some(response::Body::Upstream(body)) = response.body else {
        return Err(ToolError::server("server returned an unexpected body"));
    };
    println!("mode={}", body.mode);
    for upstream in &body.upstreams {
        println!(
            "{} healthy={} failures={} timeouts={} queries={}",
            upstream.address,
            upstream.healthy,
            upstream.consecutive_failures,
            upstream.timeouts,
            upstream.queries
        );
    }
    Ok(())
}

fn config(globals: &Globals, args: &[String]) -> Result<(), ToolError> {
    let action = args.first().map(String::as_str).unwrap_or("show");
    let payload = match action {
        "show" => ConfigRequest {
            action: pb::config_request::Action::Show.into(),
            ..Default::default()
        },
        "reload" => ConfigRequest {
            action: pb::config_request::Action::Reload.into(),
            ..Default::default()
        },
        "check" => {
            let path = args
                .get(1)
                .ok_or_else(|| ToolError::usage("config check requires a file"))?;
            let text = crate::io::read_text(
                std::path::Path::new(path),
                crate::io::control_client::MAX_REQUEST_FRAME,
            )
            .map_err(|error| ToolError::usage(format!("reading {path}: {error}")))?;
            ConfigRequest {
                action: pb::config_request::Action::Check.into(),
                toml: text,
                ..Default::default()
            }
        }
        other => {
            return Err(ToolError::usage(format!(
                "unknown config action {other:?}; use show, reload or check"
            )));
        }
    };
    let response = request(globals, request::Body::Config(Box::new(payload)))?;
    if globals.output == Output::PbText {
        return Ok(());
    }
    let Some(response::Body::Config(body)) = response.body else {
        return Err(ToolError::server("server returned an unexpected body"));
    };
    if !body.toml.is_empty() {
        print!("{}", body.toml);
    }
    for warning in &body.warnings {
        eprintln!("warning: {warning}");
    }
    Ok(())
}

fn storage(globals: &Globals, args: &[String]) -> Result<(), ToolError> {
    let action = args.first().map(String::as_str).unwrap_or("status");
    let payload = match action {
        "status" => StorageRequest {
            action: pb::storage_request::Action::Status.into(),
            ..Default::default()
        },
        "flush" => StorageRequest {
            action: pb::storage_request::Action::Flush.into(),
            ..Default::default()
        },
        "compact" => StorageRequest {
            action: pb::storage_request::Action::Compact.into(),
            ..Default::default()
        },
        "verify" => StorageRequest {
            action: pb::storage_request::Action::Verify.into(),
            ..Default::default()
        },
        "export" | "import" => {
            let path = args
                .get(1)
                .ok_or_else(|| ToolError::usage(format!("storage {action} requires a path")))?;
            StorageRequest {
                action: if action == "export" {
                    pb::storage_request::Action::Export.into()
                } else {
                    pb::storage_request::Action::Import.into()
                },
                path: path.clone(),
                expected_generation: generation_flag(&args[2..])?.0,
                ..Default::default()
            }
        }
        other => {
            return Err(ToolError::usage(format!(
                "unknown storage action {other:?}"
            )));
        }
    };
    let response = request(globals, request::Body::Storage(Box::new(payload)))?;
    if globals.output == Output::PbText {
        return Ok(());
    }
    let Some(response::Body::Storage(body)) = response.body else {
        return Err(ToolError::server("server returned an unexpected body"));
    };
    println!(
        "generation={} records={} zones={} snapshot_bytes={}",
        body.generation, body.records, body.zones, body.snapshot_bytes
    );
    if !body.message.is_empty() {
        println!("{}", body.message);
    }
    Ok(())
}

fn log_command(globals: &Globals, args: &[String]) -> Result<(), ToolError> {
    let action = args.first().map(String::as_str).unwrap_or("tail");
    let payload = match action {
        "level" => LogRequest {
            action: Some(pb::log_request::Action::SetLevel.into()),
            level: args
                .get(1)
                .cloned()
                .ok_or_else(|| ToolError::usage("log level requires a level"))?,
            ..Default::default()
        },
        "tail" => {
            let limit = args
                .iter()
                .position(|token| token == "--limit")
                .and_then(|index| args.get(index + 1))
                .and_then(|value| value.parse::<u32>().ok())
                .unwrap_or(100);
            LogRequest {
                action: Some(pb::log_request::Action::Tail.into()),
                limit,
                ..Default::default()
            }
        }
        other => {
            return Err(ToolError::usage(format!(
                "unknown log action {other:?}; use level or tail"
            )));
        }
    };
    let response = request(globals, request::Body::Log(Box::new(payload)))?;
    if globals.output == Output::PbText {
        return Ok(());
    }
    let Some(response::Body::Log(body)) = response.body else {
        return Err(ToolError::server("server returned an unexpected body"));
    };
    println!("level={}", body.level);
    for line in body.lines.iter().rev() {
        println!("{line}");
    }
    Ok(())
}

fn shutdown(globals: &Globals, args: &[String]) -> Result<(), ToolError> {
    let force = args.iter().any(|token| token == "--force");
    let response = request(
        globals,
        request::Body::Shutdown(Box::new(ShutdownRequest {
            force,
            ..Default::default()
        })),
    )?;
    if globals.output != Output::PbText {
        if let Some(response::Body::Shutdown(body)) = response.body {
            println!("{}", body.message);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn generation_flag(args: &[String]) -> Result<(Option<u64>, Vec<String>), ToolError> {
    let mut positional = Vec::new();
    let mut generation = None;
    let mut iter = args.iter();
    while let Some(token) = iter.next() {
        if token == "--generation" {
            if generation.is_some() {
                return Err(ToolError::usage("duplicate --generation"));
            }
            generation = Some(
                iter.next()
                    .and_then(|v| v.parse().ok())
                    .ok_or_else(|| ToolError::usage("--generation requires a u64"))?,
            );
        } else if token.starts_with("--generation=") {
            return Err(ToolError::usage("use --generation N"));
        } else {
            positional.push(token.clone());
        }
    }
    Ok((generation, positional))
}

fn encode_hex(bytes: &[u8]) -> String {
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
    for index in (0..bytes.len()).step_by(2) {
        let pair =
            std::str::from_utf8(&bytes[index..index + 2]).map_err(|_| "invalid hex".to_owned())?;
        out.push(u8::from_str_radix(pair, 16).map_err(|_| "invalid hex".to_owned())?);
    }
    Ok(out)
}
