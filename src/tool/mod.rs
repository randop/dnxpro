//! dnxtool: the CLI admin client of the unix control socket (plan section
//! 11). Commands map one-to-one onto control-protocol request kinds;
//! mutations block until the durable commit lands (flush-on-commit, plan
//! 9.6).

pub mod args;
pub mod import_dnsmasq;
pub mod render;

use crate::io::uds::client::blocking_exchange;
use crate::proto::control as ctl;
use crate::proto::control::{
    request, response, Code, ControlMessage, RecordDelete, RecordList, RecordPut, RecordRequest,
    Request, Response, ShutdownRequest, StatsRequest, StatusRequest, ZoneDelete, ZonePut,
    ZoneRequest,
};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

/// Tool errors.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ToolError(pub String);

/// Runs the CLI.
///
/// # Errors
/// Returns a tool error with a human-readable diagnostic.
pub fn run() -> Result<(), ToolError> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let cmdline = crate::tool::args::parse(&argv).map_err(ToolError)?;
    let socket = socket_path(&cmdline);
    let command = cmdline.command.as_str();
    let sub = cmdline.subcommand.clone().unwrap_or_default();
    match (command, sub.as_str()) {
        ("status", "") => cmd_status(&socket),
        ("stats", "") => cmd_stats(&socket),
        ("cache", "stat" | "") => cmd_cache_stat(&socket),
        ("cache", "flush") => cmd_cache_flush(&socket),
        ("zone", "list" | "") => cmd_zone_list(&socket),
        ("zone", "put" | "add") => cmd_zone_put(&cmdline, &socket),
        ("zone", "delete" | "del") => cmd_zone_delete(&cmdline, &socket),
        ("record", "list" | "") => cmd_record_list(&cmdline, &socket),
        ("record", "put" | "add") => cmd_record_put(&cmdline, &socket),
        ("record", "delete" | "del") => cmd_record_delete(&cmdline, &socket),
        ("upstream", "list" | "") => cmd_upstream_list(&socket),
        ("query", _) => cmd_query(&cmdline, &socket),
        ("config", "show" | "") => cmd_config_show(&socket),
        ("config", "reload") => cmd_config_reload(&socket),
        ("log", "tail" | "") => cmd_log_tail(&socket),
        ("log", "level") => cmd_log_level(&cmdline, &socket),
        ("shutdown", "") => cmd_shutdown(&socket),
        ("import-dnsmasq", "") => cmd_import_dnsmasq(&cmdline),
        _ => Err(ToolError(format!(
            "unknown command {command:?} {} (see docs/control-protocol.md)",
            if sub.is_empty() {
                String::new()
            } else {
                format!("/{sub}")
            }
        ))),
    }
}

fn socket_path(args: &crate::tool::args::Args) -> PathBuf {
    args.flags
        .get("socket")
        .cloned()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/dnxpro/dnxpro.sock"))
}

/// One request/response exchange.
///
/// # Errors
/// Returns a tool error for transport or protocol failures.
pub fn exchange(socket: &Path, request: Request) -> Result<Response, ToolError> {
    let mut encoded = Vec::new();
    request
        .encode(&mut encoded)
        .map_err(|e| ToolError(format!("encode request: {e}")))?;
    let frame = blocking_exchange(socket, &encoded)
        .map_err(|e| ToolError(format!("control socket {}: {e}", socket.display())))?;
    let response =
        Response::decode(&frame).map_err(|e| ToolError(format!("decode response: {e}")))?;
    if response.status.code != Code::OK {
        return Err(ToolError(format!(
            "server status {}: {} ({})",
            response.status.to_code(),
            response.status.message,
            hint_of(response.status.code.as_known()),
        )));
    }
    Ok(response)
}

fn hint_of(code: Option<Code>) -> &'static str {
    match code {
        Some(Code::OK) | None => "ok",
        Some(Code::INVALID_ARGUMENT) => "malformed request",
        Some(Code::NOT_FOUND) => "entity missing",
        Some(Code::ALREADY_EXISTS) => "entity exists",
        Some(Code::PERMISSION_DENIED) => "not authorized (peer uid or token)",
        Some(Code::RESOURCE_EXHAUSTED) => "a bound was exceeded",
        Some(Code::FAILED_PRECONDITION) => "wrong state or reserved feature",
        Some(Code::UNAVAILABLE) => "busy, retry",
        Some(Code::INTERNAL) => "storage io failure",
        Some(Code::UNSUPPORTED_VERSION) => "protocol version mismatch",
    }
}

fn ctl_request(body: request::Body) -> Request {
    Request {
        protocol_version: ctl::PROTOCOL_VERSION,
        request_id: 0,
        body: Some(body),
        ..Request::default()
    }
}

fn cmd_status(socket: &Path) -> Result<(), ToolError> {
    let response = exchange(socket, ctl_request(StatusRequest::default().into()))?;
    match response.body {
        Some(response::Body::StatusRsp(body)) => crate::tool::render::fields(&[
            ("version", body.version.clone()),
            ("uptime_ms", body.uptime_ms.to_string()),
            ("generation", body.generation.to_string()),
            ("zones", body.zones.to_string()),
            ("records", body.records.to_string()),
            ("ring_tier", body.ring_tier.clone()),
            ("in_flight", body.in_flight.to_string()),
        ])
        .map_err(|e| ToolError(e.to_string())),
        _ => Err(ToolError("unexpected response body".into())),
    }
}

fn cmd_stats(socket: &Path) -> Result<(), ToolError> {
    let response = exchange(socket, ctl_request(StatsRequest::default().into()))?;
    match response.body {
        Some(response::Body::Stats(body)) => {
            let pairs: Vec<(&str, String)> = body
                .counters
                .iter()
                .map(|kv| (kv.key.as_str(), kv.value.to_string()))
                .collect();
            crate::tool::render::fields(&pairs).map_err(|e| ToolError(e.to_string()))
        }
        _ => Err(ToolError("unexpected response body".into())),
    }
}

fn cmd_cache_stat(socket: &Path) -> Result<(), ToolError> {
    let response = exchange(
        socket,
        ctl_request(
            ctl::CacheRequest {
                op: ctl::cache_request::Op::STAT.into(),
                ..ctl::CacheRequest::default()
            }
            .into(),
        ),
    )?;
    match response.body {
        Some(response::Body::Cache(body)) => crate::tool::render::fields(&[
            ("zones", body.zones.to_string()),
            ("records", body.records.to_string()),
            ("bytes", body.total_bytes.to_string()),
            ("generation", body.generation.to_string()),
        ])
        .map_err(|e| ToolError(e.to_string())),
        _ => Err(ToolError("unexpected response body".into())),
    }
}

fn cmd_cache_flush(socket: &Path) -> Result<(), ToolError> {
    let response = exchange(
        socket,
        ctl_request(
            ctl::CacheRequest {
                op: ctl::cache_request::Op::FLUSH.into(),
                ..ctl::CacheRequest::default()
            }
            .into(),
        ),
    )?;
    match response.body {
        Some(response::Body::Cache(body)) => {
            crate::tool::render::line(&format!("cache flushed at generation {}", body.generation))
                .map_err(|e| ToolError(e.to_string()))
        }
        _ => Err(ToolError("unexpected response body".into())),
    }
}

fn cmd_zone_list(socket: &Path) -> Result<(), ToolError> {
    let response = exchange(
        socket,
        ctl_request(
            ZoneRequest {
                op: Some(ctl::ZoneList::default().into()),
                ..ZoneRequest::default()
            }
            .into(),
        ),
    )?;
    match response.body {
        Some(response::Body::Zone(body)) => {
            let rows: Vec<Vec<String>> = body
                .zones
                .iter()
                .map(|z| {
                    vec![
                        z.zone.clone(),
                        u32::from(z.authoritative).to_string(),
                        z.records.to_string(),
                    ]
                })
                .collect();
            crate::tool::render::table(&["zone", "auth", "records"], &rows)
                .map_err(|e| ToolError(e.to_string()))
        }
        _ => Err(ToolError("unexpected response body".into())),
    }
}

fn cmd_zone_put(args: &crate::tool::args::Args, socket: &Path) -> Result<(), ToolError> {
    let zone = positional(args, 0, "zone")?;
    let authoritative = args.bare_flags.contains(&"authoritative".to_owned());
    let request = ctl_request(
        ZoneRequest {
            op: Some(
                ZonePut {
                    zone,
                    authoritative,
                    expected_generation: 0,
                    ..ZonePut::default()
                }
                .into(),
            ),
            ..ZoneRequest::default()
        }
        .into(),
    );
    let response = exchange(socket, request)?;
    let _ = response;
    crate::tool::render::line("zone committed").map_err(|e| ToolError(e.to_string()))
}

fn cmd_zone_delete(args: &crate::tool::args::Args, socket: &Path) -> Result<(), ToolError> {
    let zone = positional(args, 0, "zone")?;
    let request = ctl_request(
        ZoneRequest {
            op: Some(
                ZoneDelete {
                    zone,
                    expected_generation: 0,
                    ..ZoneDelete::default()
                }
                .into(),
            ),
            ..ZoneRequest::default()
        }
        .into(),
    );
    let response = exchange(socket, request)?;
    let _ = response;
    crate::tool::render::line("zone deleted").map_err(|e| ToolError(e.to_string()))
}

fn cmd_record_list(args: &crate::tool::args::Args, socket: &Path) -> Result<(), ToolError> {
    let zone = positional(args, 0, "zone").unwrap_or_default();
    let request = ctl_request(
        RecordRequest {
            op: Some(
                RecordList {
                    zone,
                    cursor: Vec::new(),
                    limit: 0,
                    ..RecordList::default()
                }
                .into(),
            ),
            ..RecordRequest::default()
        }
        .into(),
    );
    let response = exchange(socket, request)?;
    match response.body {
        Some(response::Body::Record(body)) => {
            let rows: Vec<Vec<String>> = body
                .records
                .iter()
                .map(|r| {
                    vec![
                        r.name.clone(),
                        crate::tool::render::rtype_name(r.rtype).to_owned(),
                        r.ttl.to_string(),
                        r.rdata
                            .iter()
                            .map(|raw| crate::tool::render::render_rdata(r.rtype, raw))
                            .collect::<Vec<_>>()
                            .join(","),
                    ]
                })
                .collect();
            crate::tool::render::table(&["name", "type", "ttl", "rdata"], &rows)
                .map_err(|e| ToolError(e.to_string()))
        }
        _ => Err(ToolError("unexpected response body".into())),
    }
}

fn cmd_record_put(args: &crate::tool::args::Args, socket: &Path) -> Result<(), ToolError> {
    let zone = positional(args, 0, "zone")?;
    let name = positional(args, 1, "name")?;
    let type_text = positional(args, 2, "type (A|AAAA|...)")?;
    let rtype = parse_rtype(&type_text)?;
    let value = positional(args, 3, "value")?;
    let ttl: u32 = args
        .flags
        .get("ttl")
        .map(|t| t.parse())
        .transpose()
        .map_err(|_| ToolError("invalid --ttl".into()))?
        .unwrap_or(300);
    let rdata = encode_address(&type_text, &value)?;
    let request = ctl_request(
        RecordRequest {
            op: Some(
                RecordPut {
                    zone,
                    name,
                    rtype,
                    rclass: 1,
                    ttl,
                    rdata: vec![rdata],
                    expected_generation: 0,
                    ..RecordPut::default()
                }
                .into(),
            ),
            ..RecordRequest::default()
        }
        .into(),
    );
    let response = exchange(socket, request)?;
    let _ = response;
    crate::tool::render::line("record committed").map_err(|e| ToolError(e.to_string()))
}

fn cmd_record_delete(args: &crate::tool::args::Args, socket: &Path) -> Result<(), ToolError> {
    let zone = positional(args, 0, "zone")?;
    let name = positional(args, 1, "name")?;
    let type_text = positional(args, 2, "type")?;
    let rtype = parse_rtype(&type_text)?;
    let request = ctl_request(
        RecordRequest {
            op: Some(
                RecordDelete {
                    zone,
                    name,
                    rtype,
                    rclass: 1,
                    expected_generation: 0,
                    ..RecordDelete::default()
                }
                .into(),
            ),
            ..RecordRequest::default()
        }
        .into(),
    );
    let response = exchange(socket, request)?;
    let _ = response;
    crate::tool::render::line("record deleted").map_err(|e| ToolError(e.to_string()))
}

fn cmd_upstream_list(socket: &Path) -> Result<(), ToolError> {
    let response = exchange(socket, ctl_request(ctl::UpstreamRequest::default().into()))?;
    match response.body {
        Some(response::Body::Upstream(body)) => {
            let rows: Vec<Vec<String>> = body
                .upstreams
                .iter()
                .map(|u| {
                    vec![
                        u.address.clone(),
                        if u.domain.is_empty() {
                            "(global)".to_owned()
                        } else {
                            u.domain.clone()
                        },
                        u32::from(u.healthy).to_string(),
                        u.failures.to_string(),
                    ]
                })
                .collect();
            crate::tool::render::table(&["address", "domain", "healthy", "failures"], &rows)
                .map_err(|e| ToolError(e.to_string()))
        }
        _ => Err(ToolError("unexpected response body".into())),
    }
}

fn cmd_query(args: &crate::tool::args::Args, socket: &Path) -> Result<(), ToolError> {
    let name = positional(args, 0, "name")?;
    let type_text = positional(args, 1, "type").unwrap_or("A".to_owned());
    let rtype = parse_rtype(&type_text)?;
    let request = ctl_request(
        ctl::QueryRequest {
            name,
            rtype,
            client: String::new(),
            trace: false,
            ..ctl::QueryRequest::default()
        }
        .into(),
    );
    let response = exchange(socket, request)?;
    match response.body {
        Some(response::Body::Query(body)) => {
            crate::tool::render::fields(&[
                ("rcode", body.rcode.to_string()),
                (
                    "source",
                    if body.from_local { "local" } else { "upstream" }.to_owned(),
                ),
                ("elapsed_us", body.elapsed_us.to_string()),
            ])
            .map_err(|e| ToolError(e.to_string()))?;
            for answer in &body.answers {
                crate::tool::render::line(&format!(
                    "  {} {} {}",
                    answer.name,
                    crate::tool::render::rtype_name(answer.rtype),
                    crate::tool::render::render_rdata(answer.rtype, &answer.rdata)
                ))
                .map_err(|e| ToolError(e.to_string()))?;
            }
            Ok(())
        }
        _ => Err(ToolError("unexpected response body".into())),
    }
}

fn cmd_config_show(socket: &Path) -> Result<(), ToolError> {
    let response = exchange(
        socket,
        ctl_request(
            ctl::ConfigRequest {
                op: ctl::config_request::Op::SHOW.into(),
                ..ctl::ConfigRequest::default()
            }
            .into(),
        ),
    )?;
    match response.body {
        Some(response::Body::Config(body)) => {
            crate::tool::render::line(&body.effective).map_err(|e| ToolError(e.to_string()))
        }
        _ => Err(ToolError("unexpected response body".into())),
    }
}

fn cmd_config_reload(socket: &Path) -> Result<(), ToolError> {
    let response = exchange(
        socket,
        ctl_request(
            ctl::ConfigRequest {
                op: ctl::config_request::Op::RELOAD.into(),
                ..ctl::ConfigRequest::default()
            }
            .into(),
        ),
    )?;
    match response.body {
        Some(response::Body::Config(body)) => {
            if body.reloaded {
                crate::tool::render::line("config reloaded").map_err(|e| ToolError(e.to_string()))
            } else {
                Err(ToolError(format!("reload failed: {}", body.error)))
            }
        }
        _ => Err(ToolError("unexpected response body".into())),
    }
}

fn cmd_log_tail(socket: &Path) -> Result<(), ToolError> {
    let response = exchange(
        socket,
        ctl_request(
            ctl::LogRequest {
                level: String::new(),
                tail: 40,
                ..ctl::LogRequest::default()
            }
            .into(),
        ),
    )?;
    match response.body {
        Some(response::Body::Log(body)) => {
            for line in &body.lines {
                println!("{line}");
            }
            Ok(())
        }
        _ => Err(ToolError("unexpected response body".into())),
    }
}

fn cmd_log_level(args: &crate::tool::args::Args, socket: &Path) -> Result<(), ToolError> {
    let level = positional(args, 0, "level (error|warn|info|debug)")?;
    let response = exchange(
        socket,
        ctl_request(
            ctl::LogRequest {
                level,
                tail: 0,
                ..ctl::LogRequest::default()
            }
            .into(),
        ),
    )?;
    match response.body {
        Some(response::Body::Log(body)) => {
            crate::tool::render::line(&format!("log level: {}", body.level))
                .map_err(|e| ToolError(e.to_string()))
        }
        _ => Err(ToolError("unexpected response body".into())),
    }
}

fn cmd_shutdown(socket: &Path) -> Result<(), ToolError> {
    let response = exchange(socket, ctl_request(ShutdownRequest::default().into()))?;
    let _ = response;
    crate::tool::render::line("shutdown requested").map_err(|e| ToolError(e.to_string()))
}

fn cmd_import_dnsmasq(args: &crate::tool::args::Args) -> Result<(), ToolError> {
    let input = positional(args, 0, "dnsmasq.conf path")?;
    let output = args
        .flags
        .get("out")
        .cloned()
        .unwrap_or_else(|| "dnxpro.toml".to_owned());
    let text =
        std::fs::read_to_string(&input).map_err(|e| ToolError(format!("read {}: {e}", input)))?;
    let (converted, unsupported) = crate::tool::import_dnsmasq::convert(&text)
        .map_err(|e| ToolError(format!("dnsmasq import: {e}")))?;
    if !unsupported.is_empty() && !args.bare_flags.iter().any(|f| f == "lenient") {
        return Err(ToolError(format!(
            "unsupported dnsmasq directives: {}",
            unsupported.join(", ")
        )));
    }
    std::fs::write(&output, converted).map_err(|e| ToolError(format!("write {}: {e}", output)))?;
    crate::tool::render::line(&format!("wrote {output}")).map_err(|e| ToolError(e.to_string()))
}

fn positional(
    args: &crate::tool::args::Args,
    index: usize,
    what: &str,
) -> Result<String, ToolError> {
    args.positionals
        .get(index)
        .cloned()
        .ok_or_else(|| ToolError(format!("missing {what} argument")))
}

fn parse_rtype(text: &str) -> Result<u32, ToolError> {
    let upper = text.to_ascii_uppercase();
    let known = [
        ("A", 1u32),
        ("NS", 2),
        ("CNAME", 5),
        ("SOA", 6),
        ("PTR", 12),
        ("MX", 15),
        ("TXT", 16),
        ("AAAA", 28),
        ("SRV", 33),
        ("ANY", 255),
    ];
    for (name, number) in known {
        if upper == name {
            return Ok(number);
        }
    }
    upper
        .parse()
        .map_err(|_| ToolError(format!("unknown record type {text:?}")))
}

fn encode_address(type_text: &str, value: &str) -> Result<Vec<u8>, ToolError> {
    let upper = type_text.to_ascii_uppercase();
    if upper == "A" {
        let ip: Ipv4Addr = value
            .parse()
            .map_err(|_| ToolError(format!("invalid IPv4 {value:?}")))?;
        return Ok(ip.octets().to_vec());
    }
    if upper == "AAAA" {
        let ip: Ipv6Addr = value
            .parse()
            .map_err(|_| ToolError(format!("invalid IPv6 {value:?}")))?;
        return Ok(ip.octets().to_vec());
    }
    // Other types: raw hex pairs.
    let hex = value.replace([' ', ':', '-'], "");
    if hex.len() % 2 != 0 {
        return Err(ToolError("hex rdata needs whole bytes".into()));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for pair in bytes.chunks(2) {
        let text = core::str::from_utf8(pair).map_err(|_| ToolError("bad hex".into()))?;
        out.push(u8::from_str_radix(text, 16).map_err(|_| ToolError(format!("bad hex {text:?}")))?);
    }
    Ok(out)
}
