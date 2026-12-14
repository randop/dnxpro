//! Configuration model and validation (plan section 8, `core/config`).
//!
//! Config is TOML parsed once at startup and on reload; no JSON config
//! (AGENTS.md rule 25). The parser accepts the subset this build needs
//! (sections, string/int/bool/array-of-strings values, one-line-per-value).

use std::net::{IpAddr, SocketAddr};

pub use crate::settings as toml;
pub use toml::{ConfigError, Value};

use std::path::PathBuf;
pub use toml::Row;

/// Transport protocol of a listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    /// UDP.
    Udp,
    /// TCP.
    Tcp,
}

impl Proto {
    /// Stable label for status output.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Proto::Udp => "udp",
            Proto::Tcp => "tcp",
        }
    }
}

impl UpstreamMode {
    /// Stable label for status output.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            UpstreamMode::Failover => "failover",
            UpstreamMode::AllServers => "all-servers",
            UpstreamMode::StrictOrder => "strict-order",
        }
    }
}

impl LogLevel {
    /// Stable label for status output.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            LogLevel::Error => "error",
            LogLevel::Warn => "warn",
            LogLevel::Info => "info",
            LogLevel::Debug => "debug",
        }
    }
}

impl Listener {
    /// Stable label for status output.
    #[must_use]
    pub fn proto_label(&self) -> &'static str {
        self.proto.label()
    }
}

/// One listening binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listener {
    /// Address and port.
    pub addr: SocketAddr,
    /// Transport.
    pub proto: Proto,
}

/// Upstream selection mode (plan section 8.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UpstreamMode {
    /// Try in order with failover (default).
    #[default]
    Failover,
    /// Query all, first valid wins.
    AllServers,
    /// Never reorder.
    StrictOrder,
}

/// One per-domain upstream rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainRule {
    /// Domain suffix (canonical lowercase, no leading dot).
    pub suffix: String,
    /// Upstream addresses (empty = local-only, never forward).
    pub servers: Vec<SocketAddr>,
}

/// An address override (`address=` style, plan section 8.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressOverride {
    /// Domain suffix the override applies to.
    pub suffix: String,
    /// Synthesized address.
    pub address: IpAddr,
}

/// The whole configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// UDP/TCP listeners.
    pub listeners: Vec<Listener>,
    /// Source CIDRs allowed to query (default: private ranges only,
    /// AGENTS.md rule 21).
    pub acl_allow: Vec<Cidr>,
    /// Global and per-domain upstreams.
    pub upstream_mode: UpstreamMode,
    /// Fallback upstream DNS servers (address:port).
    pub upstream_servers: Vec<SocketAddr>,
    /// Per-domain upstream override rules.
    pub domain_rules: Vec<DomainRule>,
    /// Hosts files merged into the admin index at load.
    pub hosts_files: Vec<PathBuf>,
    /// Address overrides.
    pub address_overrides: Vec<AddressOverride>,
    /// Control socket path (tmpfs).
    pub control_path: PathBuf,
    /// Store directory.
    pub store_path: PathBuf,
    /// Live record cap.
    pub record_cap: usize,
    /// Maximum in-flight queries.
    pub max_inflight: usize,
    /// Maximum advertised UDP response size.
    pub edns_udp_max: u16,
    /// Per-query deadline in seconds.
    pub query_deadline_secs: u64,
    /// Refuse unqualified names (dnsmasq `domain-needed`).
    pub domain_needed: bool,
    /// Do not forward reverse lookups of private ranges (dnsmasq
    /// `bogus-priv`).
    pub bogus_priv: bool,
    /// Optional resolv.conf import (change detection by statx mtime).
    pub resolv_file: Option<PathBuf>,
    /// Fail startup unless the store is on UBIFS (device profile).
    pub require_ubifs: bool,
    /// Upstream UDP socket pool size.
    pub upstream_pool: usize,
    /// Log level.
    pub log_level: LogLevel,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            listeners: vec![Listener {
                addr: SocketAddr::new(IpAddr::from([0, 0, 0, 0]), 53),
                proto: Proto::Udp,
            }],
            acl_allow: default_private_acl(),
            upstream_mode: UpstreamMode::Failover,
            upstream_servers: Vec::new(),
            domain_rules: Vec::new(),
            hosts_files: Vec::new(),
            address_overrides: Vec::new(),
            control_path: PathBuf::from("/run/dnxpro/dnxpro.sock"),
            store_path: PathBuf::from("/var/lib/dnxpro"),
            record_cap: 10_000,
            max_inflight: 64,
            edns_udp_max: 1232,
            query_deadline_secs: 5,
            domain_needed: false,
            bogus_priv: true,
            resolv_file: None,
            require_ubifs: false,
            upstream_pool: 8,
            log_level: LogLevel::Info,
        }
    }
}

/// Log levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogLevel {
    /// Errors only.
    Error,
    /// Errors and warnings.
    Warn,
    /// Informational.
    #[default]
    Info,
    /// Debug detail (host dev builds).
    Debug,
}

/// One CIDR entry of the ACL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cidr {
    /// Network address.
    pub net: IpAddr,
    /// Prefix length.
    pub bits: u8,
}

impl Cidr {
    /// Whether `addr` falls inside this CIDR.
    #[must_use]
    pub fn contains(&self, addr: IpAddr) -> bool {
        match (self.net, addr) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let n = u32::from(net);
                let a = u32::from(ip);
                let mask = if self.bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(self.bits))
                };
                (n & mask) == (a & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let n = u128::from(net);
                let a = u128::from(ip);
                let mask = if self.bits == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(self.bits))
                };
                (n & mask) == (a & mask)
            }
            _ => false,
        }
    }
}

/// The default ACL: private and loopback ranges only (never an open
/// resolver by default, AGENTS.md rule 21).
#[must_use]
pub fn default_private_acl() -> Vec<Cidr> {
    [
        ("127.0.0.0", 8),
        ("10.0.0.0", 8),
        ("172.16.0.0", 12),
        ("192.168.0.0", 16),
        ("169.254.0.0", 16),
        ("100.64.0.0", 10),
        ("::1", 128),
        ("fe80::", 10),
        ("fc00::", 7),
    ]
    .into_iter()
    .filter_map(|(net, bits)| {
        let ip = net.parse::<IpAddr>().ok()?;
        Some(Cidr { net: ip, bits })
    })
    .collect()
}

impl Config {
    /// Parses and validates a config from TOML text.
    ///
    /// # Errors
    /// Returns a config error on syntax or validation failure.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let rows = crate::core::config::toml::parse(text)?;
        let raw = crate::core::config::toml::into_sections(&rows);
        let mut config = Config::default();
        apply(&mut config, &raw)?;
        config.validate()?;
        Ok(config)
    }

    /// Whether a client address passes the ACL.
    #[must_use]
    pub fn acl_allows(&self, addr: IpAddr) -> bool {
        self.acl_allow.iter().any(|cidr| cidr.contains(addr))
    }

    /// Validation.
    ///
    /// # Errors
    /// Returns a config error listing the first problem found.
    fn validate(&self) -> Result<(), ConfigError> {
        if self.listeners.is_empty() {
            return Err(ConfigError::Invalid(
                "at least one listener required".into(),
            ));
        }
        for server in self
            .upstream_servers
            .iter()
            .chain(self.domain_rules.iter().flat_map(|rule| &rule.servers))
        {
            for listener in &self.listeners {
                if listener.proto == Proto::Udp
                    && listener.addr.port() == server.port()
                    && (listener.addr.ip() == server.ip()
                        || (listener.addr.ip().is_unspecified()
                            && listener.addr.is_ipv4() == server.is_ipv4()
                            && crate::io::sys::is_local(server.ip())))
                {
                    return Err(ConfigError::Invalid(format!(
                        "upstream {server} equals a local listener (self-forward loop)"
                    )));
                }
            }
        }
        if self.record_cap == 0 || self.record_cap > 100_000 {
            return Err(ConfigError::Invalid(
                "admin.record_cap must be within 1..=100000".into(),
            ));
        }
        if self.max_inflight == 0 || self.max_inflight > 256 {
            return Err(ConfigError::Invalid(
                "server.max_inflight must be within 1..=256".into(),
            ));
        }
        Ok(())
    }
}

fn apply(
    config: &mut Config,
    raw: &[(String, crate::core::config::toml::Table)],
) -> Result<(), ConfigError> {
    for (section, table) in raw {
        if !matches!(
            section.as_str(),
            "server"
                | "upstream"
                | "forward"
                | "admin"
                | "admin_index"
                | "acl"
                | "control"
                | "logging"
        ) {
            return Err(ConfigError::Invalid(format!("unknown section {section}")));
        }
        for (key, value) in table {
            let field = format!("{section}.{key}");
            let invalid = |what: &str| ConfigError::Invalid(format!("{field}: expected {what}"));
            let list = || match value {
                Value::StrList(v) => Ok(v),
                _ => Err(invalid("array of strings")),
            };
            let text = || match value {
                Value::Str(v) => Ok(v.as_str()),
                _ => Err(invalid("string")),
            };
            let boolean = || match value {
                Value::Bool(b) => Ok(*b),
                _ => Err(invalid("boolean")),
            };
            let limit = |low: i64, high: i64| match value {
                Value::Int(n) if (low..=high).contains(n) => {
                    usize::try_from(*n).map_err(|_| invalid("representable integer"))
                }
                _ => Err(invalid(&format!("integer in {low}..={high}"))),
            };
            match field.as_str() {
                "server.listeners" | "server.listen" => {
                    config.listeners.clear();
                    for entry in list()? {
                        let listener = parse_listener(entry)?;
                        let addr = listener.addr;
                        config.listeners.push(listener);
                        if key == "listen" && !entry.contains("://") {
                            config.listeners.push(Listener {
                                addr,
                                proto: Proto::Tcp,
                            });
                        }
                    }
                }
                "server.max_inflight" => config.max_inflight = limit(1, 256)?,
                "server.edns_udp_max" => {
                    config.edns_udp_max =
                        u16::try_from(limit(512, 4096)?).map_err(|_| invalid("UDP size"))?
                }
                "server.query_deadline_secs" => {
                    config.query_deadline_secs = limit(1, i64::MAX)? as u64
                }
                "server.domain_needed" => config.domain_needed = boolean()?,
                "server.bogus_priv" => config.bogus_priv = boolean()?,
                "acl.allow" => {
                    config.acl_allow = list()?
                        .iter()
                        .map(|v| parse_cidr(v))
                        .collect::<Result<_, _>>()?
                }
                "upstream.mode" | "forward.mode" => {
                    config.upstream_mode = match text()? {
                        "failover" => UpstreamMode::Failover,
                        "all_servers" | "all-servers" => UpstreamMode::AllServers,
                        "strict_order" | "strict-order" => UpstreamMode::StrictOrder,
                        _ => return Err(invalid("forwarding mode")),
                    }
                }
                "upstream.servers" | "forward.upstreams" => {
                    config.upstream_servers = list()?
                        .iter()
                        .map(|s| parse_upstream(s))
                        .collect::<Result<_, _>>()?
                }
                "upstream.per_domain" | "forward.per_domain" => {
                    config.domain_rules = list()?
                        .iter()
                        .map(|s| parse_domain_rule(s))
                        .collect::<Result<_, _>>()?
                }
                "upstream.resolv_file" | "forward.resolv_file" => {
                    config.resolv_file = Some(text()?.into())
                }
                "upstream.pool" | "forward.pool" => config.upstream_pool = limit(2, 32)?,
                "admin.store_path" => config.store_path = text()?.into(),
                "admin.record_cap" | "admin_index.max_records" => {
                    config.record_cap = limit(1, 100_000)?
                }
                "admin.require_ubifs" => config.require_ubifs = boolean()?,
                "admin.hosts_files" => {
                    config.hosts_files = list()?.iter().map(PathBuf::from).collect()
                }
                "admin.address" => {
                    config.address_overrides = list()?
                        .iter()
                        .map(|s| parse_address_override(s))
                        .collect::<Result<_, _>>()?
                }
                "server.control_socket" | "control.path" => config.control_path = text()?.into(),
                "logging.level" => {
                    config.log_level = match text()? {
                        "error" => LogLevel::Error,
                        "warn" => LogLevel::Warn,
                        "info" => LogLevel::Info,
                        "debug" => LogLevel::Debug,
                        _ => return Err(invalid("log level")),
                    }
                }
                _ => return Err(ConfigError::Invalid(format!("unknown setting {field}"))),
            }
        }
    }
    Ok(())
}

fn parse_listener(text: &str) -> Result<Listener, ConfigError> {
    // Accepted forms: "udp://0.0.0.0:53", "tcp://[::]:53", "0.0.0.0:53"
    // (default udp).
    let (proto, rest) = match text.split_once("://") {
        Some(("udp", rest)) => (Proto::Udp, rest),
        Some(("tcp", rest)) => (Proto::Tcp, rest),
        Some((other, _)) => {
            return Err(ConfigError::Invalid(format!(
                "listener protocol {other:?} not supported"
            )))
        }
        None => (Proto::Udp, text),
    };
    let addr: SocketAddr = rest
        .parse()
        .map_err(|_| ConfigError::Invalid(format!("listener address {text:?} invalid")))?;
    Ok(Listener { addr, proto })
}

fn parse_cidr(text: &str) -> Result<Cidr, ConfigError> {
    let (net, bits) = match text.split_once('/') {
        Some((net, bits)) => (net, bits),
        None => (text, "128"),
    };
    let net: IpAddr = net
        .parse()
        .map_err(|_| ConfigError::Invalid(format!("ACL entry {text:?} invalid")))?;
    let bits: u8 = bits
        .parse()
        .map_err(|_| ConfigError::Invalid(format!("ACL prefix {text:?} invalid")))?;
    let max_bits = u8::from(net.is_ipv6()) * 96 + 32;
    if bits > max_bits {
        return Err(ConfigError::Invalid(format!(
            "ACL prefix {text:?} exceeds family width"
        )));
    }
    Ok(Cidr { net, bits })
}

fn parse_upstream(text: &str) -> Result<SocketAddr, ConfigError> {
    // dnsmasq-style `ip#port` plus standard `ip:port` forms.
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    if let Some((addr, port)) = text.split_once('#') {
        if let (Ok(ip), Ok(port)) = (addr.parse::<IpAddr>(), port.parse::<u16>()) {
            return Ok(SocketAddr::new(ip, port));
        }
    }
    text.replace('#', ":")
        .parse()
        .map_err(|_| ConfigError::Invalid(format!("upstream {text:?} invalid")))
}

fn normalize_suffix(name: &str) -> Result<String, ConfigError> {
    crate::storage::key::name_to_wire(name)
        .map_err(|_| ConfigError::Invalid(format!("invalid suffix {name}")))?;
    Ok(name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase())
}
fn parse_domain_rule(text: &str) -> Result<DomainRule, ConfigError> {
    // Forms: "/domain/ip[,ip...]" (forward) and "/domain/" or "/domain/"
    // without servers (local-only, dnsmasq `local=`).
    let body = text
        .strip_prefix('/')
        .ok_or_else(|| ConfigError::Invalid(format!("domain rule {text:?} must start with /")))?;
    let body = body.strip_suffix('/').unwrap_or(body).to_ascii_lowercase();
    let (suffix, rest) = body
        .split_once('/')
        .map(|(suffix, rest)| (suffix.to_owned(), rest.to_owned()))
        .unwrap_or((body, String::new()));
    let suffix = normalize_suffix(suffix.as_ref())?;
    if suffix.is_empty() {
        return Err(ConfigError::Invalid(format!(
            "domain rule {text:?} has an empty domain"
        )));
    }
    let servers = rest
        .strip_suffix('/')
        .unwrap_or(&rest)
        .split(',')
        .filter(|s| !s.is_empty())
        .map(parse_upstream)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(DomainRule { suffix, servers })
}

fn parse_address_override(text: &str) -> Result<AddressOverride, ConfigError> {
    // Form: "/suffix/ip" (dnsmasq `address=`).
    let body = text
        .strip_prefix('/')
        .ok_or_else(|| ConfigError::Invalid(format!("address entry {text:?} must be /name/ip")))?;
    let body = body.strip_suffix('/').unwrap_or(body);
    let (suffix, address) = body
        .rsplit_once('/')
        .ok_or_else(|| ConfigError::Invalid(format!("address entry {text:?} needs /name/ip")))?;
    let suffix = normalize_suffix(suffix.as_ref())?;
    if suffix.is_empty() {
        return Err(ConfigError::Invalid(format!(
            "address entry {text:?} has an empty name"
        )));
    }
    let address: IpAddr = address
        .parse()
        .map_err(|_| ConfigError::Invalid(format!("address {text:?} invalid")))?;
    Ok(AddressOverride { suffix, address })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_parses_and_validates() {
        let text = "";
        let config = Config::parse(text).expect("empty text yields defaults");
        assert!(
            config.acl_allows("10.1.2.3".parse::<IpAddr>().expect("ip")),
            "private v4 allowed by default ACL"
        );
        assert!(
            !config.acl_allows("8.8.8.8".parse::<IpAddr>().expect("ip")),
            "public v4 refused by default ACL"
        );
    }

    #[test]
    fn full_config_roundtrip() {
        let text = r#"
[server]
listeners = ["udp://127.0.0.1:1053", "tcp://127.0.0.1:1053"]
max_inflight = 32

[upstream]
mode = "failover"
servers = ["127.0.0.1:15353"]
per_domain = ["/corp.example/127.0.0.1:15354", "/internal.lan/"]

[admin]
store_path = "/tmp/dnxpro-test-store"
hosts_files = ["/tmp/dnxpro-test-hosts"]
address = ["/printer.example/192.168.1.9"]

[control]
path = "/tmp/dnxpro-test.sock"
"#;
        let config = Config::parse(text).expect("config parses");
        assert_eq!(config.listeners.len(), 2, "two listeners configured");
        assert_eq!(
            config.upstream_servers,
            vec!["127.0.0.1:15353".parse::<SocketAddr>().expect("addr")]
        );
        assert_eq!(config.domain_rules.len(), 2, "two domain rules");
        assert!(
            config.domain_rules[1].servers.is_empty(),
            "local-only domain rule"
        );
        assert_eq!(config.address_overrides.len(), 1, "one address override");
    }

    #[test]
    fn self_forward_detected() {
        let text = r#"
[server]
listeners = ["udp://127.0.0.1:1053"]
[upstream]
servers = ["127.0.0.1:1053"]
"#;
        let err = Config::parse(text).expect_err("self-forward rejected");
        assert!(
            err.to_string().contains("self-forward"),
            "diagnostic mentions the loop, got {err}"
        );
    }
}

#[test]
fn documented_config() {
    let cfg = Config::parse(
        r#"[server]
listen = ["0.0.0.0:53", "[::]:53"]
max_inflight = 32
[forward]
mode = "strict-order"
upstreams = ["1.1.1.1", "9.9.9.9#53"]
per_domain = ["/corp.example./10.0.0.1,10.0.0.2"]
[admin_index]
max_records = 9999"#,
    )
    .expect("plan settings");
    assert_eq!(cfg.listeners.len(), 4);
    assert_eq!(cfg.upstream_servers[1].port(), 53);
    assert_eq!(cfg.record_cap, 9999);
    assert_eq!(cfg.upstream_mode, UpstreamMode::StrictOrder);
    assert_eq!(cfg.domain_rules[0].servers.len(), 2);
    assert_eq!(cfg.domain_rules[0].suffix, "corp.example");
}

#[test]
fn rejects_invalid_settings_before_startup() {
    for text in [
        "[server]\nmax_inflight=\"32\"",
        "[server]\nmax_inflight=4294967328",
        "[acl]\nallow=true",
        "[typo]",
        "[server]\nlistenr=[]",
        "[server]\n[server]",
        "[server]\nmax_inflight=1\nmax_inflight=2",
        "[forward]\nupstreams=[,\"1.1.1.1\"]",
        "[forward]\nmode=\"failover\"x",
        "[forward]\nper_domain=[\"/lan/127.0.0.1\"]",
    ] {
        assert!(Config::parse(text).is_err(), "accepted {text:?}");
    }
}
