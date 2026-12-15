//! TOML configuration: parsing, defaults, include-directory merging and
//! strict validation.
//!
//! Unknown keys are rejected. Every limit that the runtime cannot enforce is
//! either validated here or refused at startup; configuration is never
//! written by the daemon.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::codec::{self, Name};

/// Complete daemon configuration.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub acl: AclConfig,
    #[serde(default)]
    pub forward: ForwardConfig,
    #[serde(default)]
    pub admin_index: AdminIndexConfig,
    #[serde(default)]
    pub local: LocalConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub filesystem: FilesystemConfig,
    #[serde(default)]
    pub log: LogConfig,
    #[serde(default)]
    pub control: ControlConfig,
    #[serde(default, rename = "rule")]
    pub reserved_rules: Vec<toml::Value>,
}

/// DNS listener and process settings.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_listen")]
    pub listen: Vec<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default = "default_control_socket")]
    pub control_socket: String,
    #[serde(default = "default_max_inflight")]
    pub max_inflight: u32,
    #[serde(default = "default_udp_recv_slots")]
    pub udp_recv_slots: u32,
    #[serde(default = "default_tcp_max_conns")]
    pub tcp_max_conns: u32,
    #[serde(default = "default_edns_udp_max")]
    pub edns_udp_max: u16,
    #[serde(default = "default_true")]
    pub domain_needed: bool,
    #[serde(default = "default_true")]
    pub bogus_priv: bool,
    #[serde(default = "default_workers")]
    pub workers: u32,
    #[serde(default = "default_tcp_idle_seconds")]
    pub tcp_idle_seconds: u64,
    #[serde(default)]
    pub query_log: bool,
    #[serde(default = "default_query_log_entries")]
    pub query_log_entries: u32,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            user: None,
            control_socket: default_control_socket(),
            max_inflight: default_max_inflight(),
            udp_recv_slots: default_udp_recv_slots(),
            tcp_max_conns: default_tcp_max_conns(),
            edns_udp_max: default_edns_udp_max(),
            domain_needed: true,
            bogus_priv: true,
            workers: default_workers(),
            tcp_idle_seconds: default_tcp_idle_seconds(),
            query_log: false,
            query_log_entries: default_query_log_entries(),
        }
    }
}

/// Client admission policy. The default is deliberately closed: private and
/// loopback ranges only, so an unconfigured daemon is never an open resolver.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AclConfig {
    #[serde(default = "default_allow")]
    pub allow: Vec<String>,

    #[serde(default = "default_bucket_burst")]
    pub burst: u32,
}

impl Default for AclConfig {
    fn default() -> Self {
        Self {
            allow: default_allow(),

            burst: default_bucket_burst(),
        }
    }
}

/// Forwarding behavior. Upstream answers are never cached.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardConfig {
    #[serde(default)]
    pub mode: ForwardMode,
    #[serde(default = "default_forward_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub resolv_file: String,
    #[serde(default)]
    pub upstreams: Vec<String>,
    #[serde(default)]
    pub coalesce_inflight: bool,
    #[serde(default = "default_true")]
    pub tcp_fallback: bool,
    #[serde(default, rename = "domain")]
    pub domains: Vec<DomainConfig>,
}

impl ForwardConfig {
    pub(super) fn remaining_endpoints(&self) -> Result<usize, ConfigError> {
        const MAX_ENDPOINTS: usize = 64;
        let configured =
            self.upstreams.len() + self.domains.iter().map(|d| d.servers.len()).sum::<usize>();
        MAX_ENDPOINTS
            .checked_sub(configured)
            .ok_or_else(|| ConfigError::Invalid("too many upstream endpoints".into()))
    }
}

impl Default for ForwardConfig {
    fn default() -> Self {
        Self {
            mode: ForwardMode::Failover,
            timeout_ms: default_forward_timeout_ms(),
            resolv_file: String::new(),
            upstreams: Vec::new(),
            coalesce_inflight: false,
            tcp_fallback: true,
            domains: Vec::new(),
        }
    }
}

/// Upstream selection mode, matching the conventional forwarding-resolver names.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ForwardMode {
    /// Try upstreams in order, skipping demoted ones.
    #[default]
    Failover,
    /// Try upstreams in configured order, never reorder by health.
    StrictOrder,
    /// Send to all eligible upstreams and accept the first valid reply.
    AllServers,
}

impl ForwardMode {
    /// Stable label used in status output.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Failover => "failover",
            Self::StrictOrder => "strict-order",
            Self::AllServers => "all-servers",
        }
    }
}

/// Per-suffix forwarding policy.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DomainConfig {
    pub suffix: String,
    #[serde(default)]
    pub servers: Vec<String>,
    #[serde(default)]
    pub local_only: bool,
}

/// Resident admin index limits.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdminIndexConfig {
    #[serde(default = "default_admin_ram")]
    pub ram_bytes: u64,
    #[serde(default = "default_admin_records")]
    pub max_records: u32,
}

impl Default for AdminIndexConfig {
    fn default() -> Self {
        Self {
            ram_bytes: default_admin_ram(),
            max_records: default_admin_records(),
        }
    }
}

/// Hosts files, address overrides and local TTLs.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LocalConfig {
    #[serde(default)]
    pub hosts_files: Vec<String>,
    #[serde(default, rename = "address")]
    pub addresses: Vec<AddressConfig>,
    #[serde(default = "default_local_ttl")]
    pub local_ttl: u32,
    #[serde(default = "default_local_ttl")]
    pub auth_ttl: u32,
}

impl Default for LocalConfig {
    fn default() -> Self {
        Self {
            hosts_files: Vec::new(),
            addresses: Vec::new(),
            local_ttl: default_local_ttl(),
            auth_ttl: default_local_ttl(),
        }
    }
}

/// An address override for a name or suffix.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AddressConfig {
    pub name: String,
    #[serde(default)]
    pub addr: Vec<String>,
}

/// Durable LSM store settings.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    #[serde(default = "default_storage_path")]
    pub path: String,
    #[serde(default = "default_filesystem_backend")]
    pub filesystem_backend: String,
    #[serde(default)]
    pub require_io_uring: bool,
    #[serde(default)]
    pub memory: StorageMemory,
    #[serde(default)]
    pub io_uring: StorageIoUring,
    #[serde(default)]
    pub compaction: StorageCompaction,
    #[serde(default)]
    pub commit: StorageCommit,
    #[serde(default)]
    pub zones: StorageZones,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            path: default_storage_path(),
            filesystem_backend: default_filesystem_backend(),
            require_io_uring: false,
            memory: StorageMemory::default(),
            io_uring: StorageIoUring::default(),
            compaction: StorageCompaction::default(),
            commit: StorageCommit::default(),
            zones: StorageZones::default(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageMemory {
    #[serde(default = "default_block_cache")]
    pub block_cache_bytes: u64,
    #[serde(default = "default_block_cache")]
    pub memtable_target_bytes: u64,
    #[serde(default = "default_multi_get_budget")]
    pub multi_get_metadata_budget_bytes: u64,
    #[serde(default = "default_fd_cache")]
    pub file_descriptor_cache_entries: u32,
}

impl Default for StorageMemory {
    fn default() -> Self {
        Self {
            block_cache_bytes: default_block_cache(),
            memtable_target_bytes: default_block_cache(),
            multi_get_metadata_budget_bytes: default_multi_get_budget(),
            file_descriptor_cache_entries: default_fd_cache(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageIoUring {
    #[serde(default = "default_storage_queue_depth")]
    pub queue_depth: u32,
    #[serde(default = "default_net_queue_depth")]
    pub net_queue_depth: u32,
}

impl Default for StorageIoUring {
    fn default() -> Self {
        Self {
            queue_depth: default_storage_queue_depth(),
            net_queue_depth: default_net_queue_depth(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageCompaction {
    #[serde(default = "default_one")]
    pub workers: u32,
    #[serde(default = "default_compression")]
    pub compression: String,
}

impl Default for StorageCompaction {
    fn default() -> Self {
        Self {
            workers: 1,
            compression: default_compression(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageCommit {
    #[serde(default = "default_group_window")]
    pub group_window_ms: u32,
    #[serde(default = "default_batch_bytes")]
    pub max_batch_bytes: u64,
    #[serde(default = "default_commits_per_minute")]
    pub max_commits_per_minute: u32,
    #[serde(default = "default_import_chunk")]
    pub import_chunk_bytes: u64,
}

impl Default for StorageCommit {
    fn default() -> Self {
        Self {
            group_window_ms: default_group_window(),
            max_batch_bytes: default_batch_bytes(),
            max_commits_per_minute: default_commits_per_minute(),
            import_chunk_bytes: default_import_chunk(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageZones {
    #[serde(default = "default_extent_bytes")]
    pub extent_bytes: u32,
    #[serde(default = "default_read_slots")]
    pub read_slots: u32,
    #[serde(default = "default_overlay_bytes")]
    pub overlay_max_bytes: u64,
    #[serde(default)]
    pub fadvise_dontneed: bool,
}

impl Default for StorageZones {
    fn default() -> Self {
        Self {
            extent_bytes: default_extent_bytes(),
            read_slots: default_read_slots(),
            overlay_max_bytes: default_overlay_bytes(),
            fadvise_dontneed: false,
        }
    }
}

/// Filesystem expectations checked once at startup.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemConfig {
    #[serde(default = "default_fs_type")]
    pub expected_type: String,
    #[serde(default = "default_ubi_device")]
    pub expected_ubi_device: String,
}

impl Default for FilesystemConfig {
    fn default() -> Self {
        Self {
            expected_type: default_fs_type(),
            expected_ubi_device: default_ubi_device(),
        }
    }
}

/// Logging is RAM-only by design.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LogConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
    #[serde(default = "default_log_ring")]
    pub ring_bytes: u64,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            ring_bytes: default_log_ring(),
        }
    }
}

/// Unix control socket limits and role policy.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ControlConfig {
    #[serde(default = "default_control_conns")]
    pub max_connections: u32,
    #[serde(default = "default_control_idle")]
    pub idle_timeout_seconds: u64,
    #[serde(default = "default_control_request_timeout")]
    pub request_timeout_seconds: u64,
    #[serde(default)]
    pub admin_gids: Vec<u32>,
    #[serde(default)]
    pub read_gids: Vec<u32>,
}

impl Default for ControlConfig {
    fn default() -> Self {
        Self {
            max_connections: default_control_conns(),
            idle_timeout_seconds: default_control_idle(),
            request_timeout_seconds: default_control_request_timeout(),
            admin_gids: Vec::new(),
            read_gids: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Loading and validation
// ---------------------------------------------------------------------------

/// Configuration load or validation failure.
#[derive(Debug)]
pub enum ConfigError {
    /// File system error.
    Io(std::io::Error),
    /// TOML syntax or shape error.
    Toml(toml::de::Error),
    /// Semantic validation failure.
    Invalid(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(err) => write!(f, "reading configuration: {err}"),
            Self::Toml(err) => write!(f, "parsing configuration: {err}"),
            Self::Invalid(message) => write!(f, "invalid configuration: {message}"),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Toml(err) => Some(err),
            Self::Invalid(_) => None,
        }
    }
}

impl From<std::io::Error> for ConfigError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<toml::de::Error> for ConfigError {
    fn from(value: toml::de::Error) -> Self {
        Self::Toml(value)
    }
}

const MAX_CONFIG_BYTES: usize = 65536;
const MAX_INCLUDES: usize = 64;
fn read_config(path: &Path, left: &mut usize) -> Result<String, ConfigError> {
    let text = crate::io::read_text(path, *left)?;
    *left -= text.len();
    Ok(text)
}
impl Config {
    /// Load a TOML file and merge `<stem>.d/*.toml` from its directory
    /// (for the default `/etc/dnxpro.toml` that is `/etc/dnxpro.d/*.toml`).
    ///
    /// # Errors
    /// Returns [`ConfigError`] on I/O, syntax or validation failure.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let mut left = MAX_CONFIG_BYTES;
        let text = read_config(path, &mut left)?;
        let mut value: toml::Value = toml::from_str(&text)?;
        if let Some(conf_dir) = include_dir(path) {
            if conf_dir.is_dir() {
                let mut entries: Vec<PathBuf> = fs::read_dir(&conf_dir)?
                    .map(|entry| entry.map(|e| e.path()))
                    .filter(|r| {
                        r.as_ref()
                            .map_or(true, |p| p.extension().is_some_and(|e| e == "toml"))
                    })
                    .take(MAX_INCLUDES + 1)
                    .collect::<Result<_, _>>()?;
                if entries.len() > MAX_INCLUDES {
                    return Err(ConfigError::Invalid("too many includes".into()));
                }
                entries.sort();
                for entry in entries {
                    let overlay_text = read_config(&entry, &mut left)?;
                    let overlay: toml::Value = toml::from_str(&overlay_text)?;
                    merge_values(&mut value, overlay);
                }
            }
        }
        let config: Self = value.try_into()?;
        config.validate()?;
        Ok(config)
    }

    /// Validate the configuration and return non-fatal operator warnings.
    ///
    /// # Errors
    /// Returns [`ConfigError::Invalid`] with a specific message.
    pub fn validate(&self) -> Result<Vec<String>, ConfigError> {
        let mut warnings = Vec::new();
        if self.server.listen.is_empty() {
            return Err(ConfigError::Invalid("server.listen is empty".to_owned()));
        }
        for listener in &self.server.listen {
            listener.parse::<SocketAddr>().map_err(|_| {
                ConfigError::Invalid(format!(
                    "server.listen entry {listener:?} is not a numeric socket address"
                ))
            })?;
        }
        if self.server.control_socket.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "server.control_socket is empty".to_owned(),
            ));
        }
        if !(1..=256).contains(&self.server.max_inflight) {
            return Err(ConfigError::Invalid(
                "server.max_inflight must be between 1 and 256".to_owned(),
            ));
        }
        if !(1..=64).contains(&self.server.workers) {
            return Err(ConfigError::Invalid(
                "server.workers must be between 1 and 64".to_owned(),
            ));
        }
        if !(1..=128).contains(&self.server.tcp_max_conns) {
            return Err(ConfigError::Invalid(
                "server.tcp_max_conns must be between 1 and 128".to_owned(),
            ));
        }
        if !(512..=4096).contains(&self.server.edns_udp_max) {
            return Err(ConfigError::Invalid(
                "server.edns_udp_max must be between 512 and 4096".to_owned(),
            ));
        }
        if !(1..=4096).contains(&self.server.udp_recv_slots) {
            return Err(ConfigError::Invalid(
                "server.udp_recv_slots must be between 1 and 4096".to_owned(),
            ));
        }
        if self.server.query_log_entries > 65_536 {
            return Err(ConfigError::Invalid(
                "server.query_log_entries must be at most 65536".to_owned(),
            ));
        }
        if self.acl.allow.is_empty() {
            return Err(ConfigError::Invalid("acl.allow is empty".into()));
        }
        for entry in &self.acl.allow {
            let net = entry
                .parse::<crate::core::net::IpNet>()
                .map_err(|err| ConfigError::Invalid(format!("acl.allow entry {entry:?}: {err}")))?;
            if net.is_default_route() {
                warnings.push(
                    "acl.allow contains a /0 default route; this makes dnxpro an open resolver"
                        .to_owned(),
                );
            }
        }
        if self.forward.timeout_ms < 100 || self.forward.timeout_ms > 60_000 {
            return Err(ConfigError::Invalid(
                "forward.timeout_ms must be between 100 and 60000".to_owned(),
            ));
        }
        self.forward.remaining_endpoints()?;
        for upstream in &self.forward.upstreams {
            parse_upstream(upstream)?;
        }
        for domain in &self.forward.domains {
            Name::from_ascii(&domain.suffix)
                .map_err(|err| ConfigError::Invalid(format!("forward.domain suffix: {err}")))?;
            if domain.servers.is_empty() && !domain.local_only {
                return Err(ConfigError::Invalid(format!(
                    "forward.domain {:?} has no servers and is not local_only",
                    domain.suffix
                )));
            }
            for server in &domain.servers {
                parse_upstream(server)?;
            }
        }
        if !self.forward.resolv_file.trim().is_empty() {
            warnings.push(
                "forward.resolv_file is read at startup/reload in this build; changes require SIGHUP"
                    .to_owned(),
            );
        }
        if self.admin_index.ram_bytes < 65_536 {
            return Err(ConfigError::Invalid(
                "admin_index.ram_bytes must be at least 65536".to_owned(),
            ));
        }
        if self.admin_index.max_records == 0 {
            return Err(ConfigError::Invalid(
                "admin_index.max_records must be positive".to_owned(),
            ));
        }
        for address in &self.local.addresses {
            Name::from_ascii(&address.name).map_err(|err| {
                ConfigError::Invalid(format!("local.address name {:?}: {err}", address.name))
            })?;
            for addr in &address.addr {
                addr.parse::<std::net::IpAddr>().map_err(|_| {
                    ConfigError::Invalid(format!("local.address addr {addr:?} is not an IP"))
                })?;
            }
        }
        if self.storage.path.trim().is_empty() {
            return Err(ConfigError::Invalid("storage.path is empty".to_owned()));
        }
        if self.storage.commit.max_commits_per_minute > 3_600 {
            return Err(ConfigError::Invalid(
                "storage.commit.max_commits_per_minute is unreasonably large".to_owned(),
            ));
        }
        if self.storage.commit.max_batch_bytes < 4_096 {
            return Err(ConfigError::Invalid(
                "storage.commit.max_batch_bytes must be at least 4096".to_owned(),
            ));
        }
        if !matches!(self.storage.compaction.workers, 0 | 1) {
            return Err(ConfigError::Invalid(
                "storage.compaction.workers must be 0 or 1".to_owned(),
            ));
        }
        let extent = self.storage.zones.extent_bytes;
        if !(512..=32_768).contains(&extent) || !extent.is_power_of_two() {
            return Err(ConfigError::Invalid(
                "storage.zones.extent_bytes must be a power of two from 512..=32768".to_owned(),
            ));
        }
        if self.filesystem.expected_type != "ubifs" && !self.filesystem.expected_type.is_empty() {
            return Err(ConfigError::Invalid(
                "filesystem.expected_type must be \"ubifs\" or empty".to_owned(),
            ));
        }
        if !matches!(
            self.log.level.as_str(),
            "error" | "warn" | "info" | "debug" | "trace"
        ) {
            return Err(ConfigError::Invalid(
                "log.level must be error, warn, info, debug or trace".to_owned(),
            ));
        }
        if self.control.max_connections == 0 || self.control.max_connections > 64 {
            return Err(ConfigError::Invalid(
                "control.max_connections must be between 1 and 64".to_owned(),
            ));
        }
        if !self.reserved_rules.is_empty() {
            warnings.push(
                "[[rule]] entries are reserved: the rules engine is deferred (D-21) and the entries are ignored"
                    .to_owned(),
            );
        }
        if !self.forward.coalesce_inflight {
            // Explicitly documented default, no warning.
        } else {
            warnings.push(
                "forward.coalesce_inflight is enabled; replies are shared only while in flight and never retained"
                    .to_owned(),
            );
        }
        Ok(warnings)
    }

    /// Render the effective configuration as TOML.
    ///
    /// # Errors
    /// Returns a TOML serialization error (configuration values are plain
    /// data, so this is not expected in practice).
    pub fn to_toml(&self) -> Result<String, ConfigError> {
        toml::to_string_pretty(self)
            .map_err(|err| ConfigError::Invalid(format!("serializing configuration: {err}")))
    }

    /// Parse and validate configuration text without touching disk.
    ///
    /// # Errors
    /// Returns [`ConfigError`] on syntax or validation failure.
    pub fn from_toml_str(text: &str) -> Result<Self, ConfigError> {
        if text.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError::Invalid("configuration too large".into()));
        }
        let config: Self = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }
}

fn merge_values(base: &mut toml::Value, overlay: toml::Value) {
    match (base, overlay) {
        (toml::Value::Table(base_table), toml::Value::Table(overlay_table)) => {
            for (key, value) in overlay_table {
                match base_table.get_mut(&key) {
                    Some(existing) => merge_values(existing, value),
                    None => {
                        base_table.insert(key, value);
                    }
                }
            }
        }
        (base_slot, overlay_value) => *base_slot = overlay_value,
    }
}

/// Drop-in include directory for `path`: `<stem>.d` next to the file, so
/// the default config `/etc/dnxpro.toml` merges `/etc/dnxpro.d/*.toml`
/// instead of a shared `/etc/conf.d/`.
fn include_dir(path: &Path) -> Option<PathBuf> {
    let mut dir_name = path.file_stem()?.to_os_string();
    dir_name.push(".d");
    Some(path.parent()?.join(dir_name))
}

/// A parsed upstream endpoint (`host`, `host#port`, `ip:port`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamSpec {
    /// Host name or address literal.
    pub host: String,
    /// Port, defaulting to 53.
    pub port: u16,
}

impl std::fmt::Display for UpstreamSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]#{}", self.host, self.port)
        } else {
            write!(f, "{}#{}", self.host, self.port)
        }
    }
}

/// Parse `ip`, `ip#port`, `[v6]#port`, or `host:port` upstream specs.
///
/// # Errors
/// Returns [`ConfigError::Invalid`] for an empty host or invalid port.
pub fn parse_upstream(text: &str) -> Result<UpstreamSpec, ConfigError> {
    let text = text.trim();
    if text.is_empty() {
        return Err(ConfigError::Invalid("empty upstream".to_owned()));
    }
    let (host, port) = if let Some((host, port)) = text.rsplit_once('#') {
        (host.trim(), port)
    } else if let Some(rest) = text.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return Err(ConfigError::Invalid(format!(
                "unterminated IPv6 upstream: {text}"
            )));
        };
        if let Some(port) = tail.strip_prefix(':') {
            (host, port)
        } else if tail.is_empty() {
            (host, "53")
        } else {
            return Err(ConfigError::Invalid(format!(
                "invalid IPv6 upstream: {text}"
            )));
        }
    } else if text.matches(':').count() == 1 {
        let (host, port) = text
            .rsplit_once(':')
            .ok_or_else(|| ConfigError::Invalid(format!("invalid upstream: {text}")))?;
        (host, port)
    } else {
        (text, "53")
    };
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return Err(ConfigError::Invalid(format!("empty upstream host: {text}")));
    }
    let port = port
        .parse::<u16>()
        .map_err(|_| ConfigError::Invalid(format!("invalid upstream port: {text}")))?;
    if port == 0 {
        return Err(ConfigError::Invalid(
            "upstream port 0 is not usable".to_owned(),
        ));
    }
    Ok(UpstreamSpec {
        host: host.to_owned(),
        port,
    })
}

/// Parse an address string such as `1.2.3.4` or `2001:db8::1`, used by
/// diagnostics and override validation.
///
/// # Errors
/// Returns [`ConfigError::Invalid`] when the address is invalid.
pub fn parse_ip(text: &str) -> Result<std::net::IpAddr, ConfigError> {
    text.parse()
        .map_err(|_| ConfigError::Invalid(format!("invalid IP address: {text}")))
}

/// Validate a listener string and return its parsed form.
///
/// # Errors
/// Returns [`ConfigError::Invalid`] for non-numeric listeners.
pub fn parse_listener(text: &str) -> Result<SocketAddr, ConfigError> {
    text.parse()
        .map_err(|_| ConfigError::Invalid(format!("invalid listener address: {text}")))
}

// Defaults ------------------------------------------------------------------

fn default_listen() -> Vec<String> {
    vec!["0.0.0.0:53".to_owned(), "[::]:53".to_owned()]
}
fn default_control_socket() -> String {
    "/run/dnxpro.sock".to_owned()
}
fn default_max_inflight() -> u32 {
    64
}
fn default_udp_recv_slots() -> u32 {
    8
}
fn default_tcp_max_conns() -> u32 {
    32
}
fn default_edns_udp_max() -> u16 {
    codec::DEFAULT_EDNS_UDP
}
fn default_workers() -> u32 {
    4
}
fn default_tcp_idle_seconds() -> u64 {
    30
}
fn default_query_log_entries() -> u32 {
    256
}
fn default_allow() -> Vec<String> {
    vec![
        "127.0.0.0/8".to_owned(),
        "10.0.0.0/8".to_owned(),
        "172.16.0.0/12".to_owned(),
        "192.168.0.0/16".to_owned(),
        "fc00::/7".to_owned(),
        "::1/128".to_owned(),
    ]
}
fn default_bucket_burst() -> u32 {
    100
}
fn default_forward_timeout_ms() -> u32 {
    5_000
}
fn default_admin_ram() -> u64 {
    2 * 1024 * 1024
}
fn default_admin_records() -> u32 {
    10_000
}
fn default_local_ttl() -> u32 {
    60
}
fn default_storage_path() -> String {
    "/var/lib/dnxpro".to_owned()
}
fn default_filesystem_backend() -> String {
    "io-uring-raw".to_owned()
}
fn default_block_cache() -> u64 {
    1024 * 1024
}
fn default_multi_get_budget() -> u64 {
    1024 * 1024
}
fn default_fd_cache() -> u32 {
    16
}
fn default_storage_queue_depth() -> u32 {
    32
}
fn default_net_queue_depth() -> u32 {
    128
}
fn default_compression() -> String {
    "none".to_owned()
}
fn default_group_window() -> u32 {
    250
}
fn default_batch_bytes() -> u64 {
    262_144
}
fn default_commits_per_minute() -> u32 {
    12
}
fn default_import_chunk() -> u64 {
    1024 * 1024
}
fn default_extent_bytes() -> u32 {
    4096
}
fn default_read_slots() -> u32 {
    64
}
fn default_overlay_bytes() -> u64 {
    1024 * 1024
}
fn default_fs_type() -> String {
    String::new()
}
fn default_ubi_device() -> String {
    "ubi0".to_owned()
}
pub fn level_from(text: &str) -> log::LevelFilter {
    text.parse().unwrap_or(log::LevelFilter::Info)
}
fn default_log_level() -> String {
    "info".to_owned()
}
fn default_log_ring() -> u64 {
    65_536
}
fn default_control_conns() -> u32 {
    8
}
fn default_control_idle() -> u64 {
    30
}
fn default_control_request_timeout() -> u64 {
    5
}
fn default_true() -> bool {
    true
}
fn default_one() -> u32 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
[server]
listen = ["127.0.0.1:0"]
control_socket = "/tmp/dnxpro-test.sock"
[storage]
path = "/tmp/dnxpro-test-store"
"#;

    #[test]
    fn minimal_config_parses() {
        let config = Config::from_toml_str(MINIMAL).expect("config");
        assert_eq!(config.server.max_inflight, 64);
        assert_eq!(config.forward.mode, ForwardMode::Failover);
        assert!(config.local.hosts_files.is_empty());
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let text = MINIMAL.replace("[server]", "[server]\nnot_a_key = 1");
        assert!(Config::from_toml_str(&text).is_err());
    }

    #[test]
    fn endpoint_limit_is_checked_before_startup() {
        let mut config = Config::from_toml_str(MINIMAL).expect("config");
        config.forward.upstreams = vec!["127.0.0.1".into(); 65];
        assert!(config.validate().is_err());
    }

    #[test]
    fn upstream_forms() {
        assert_eq!(
            parse_upstream("1.1.1.1#5353").expect("parse"),
            UpstreamSpec {
                host: "1.1.1.1".to_owned(),
                port: 5353
            }
        );
        assert_eq!(
            parse_upstream("[2001:db8::1]#53").expect("parse"),
            UpstreamSpec {
                host: "2001:db8::1".to_owned(),
                port: 53
            }
        );
        assert_eq!(
            parse_upstream("dns.example").expect("parse"),
            UpstreamSpec {
                host: "dns.example".to_owned(),
                port: 53
            }
        );
    }

    #[test]
    fn reserved_rules_warn_but_parse() {
        let text = format!("{MINIMAL}\n[[rule]]\nname = \"x\"\naction = \"filter_aaaa\"\n");
        let config = Config::from_toml_str(&text).expect("config");
        assert_eq!(config.reserved_rules.len(), 1);
        assert!(config
            .validate()
            .expect("validate")
            .iter()
            .any(|warning| warning.contains("deferred")));
    }

    #[test]
    fn simplified_path_defaults() {
        let config = Config::default();
        assert_eq!(
            config.server.control_socket, "/run/dnxpro.sock",
            "default control socket"
        );
        assert_eq!(
            config.storage.path, "/var/lib/dnxpro",
            "default storage path"
        );
    }

    #[test]
    fn include_dir_follows_config_stem() {
        assert_eq!(
            include_dir(Path::new("/etc/dnxpro.toml")),
            Some(PathBuf::from("/etc/dnxpro.d")),
            "include dir for the default config path"
        );
        assert_eq!(
            include_dir(Path::new("dnxpro.toml")),
            Some(PathBuf::from("dnxpro.d")),
            "include dir for a bare relative config path"
        );
    }

    #[test]
    fn load_merges_stem_d_includes_not_sibling_conf_d() {
        let dir =
            std::env::temp_dir().join(format!("dnxpro-config-include-test-{}", std::process::id()));
        let store = dir.join("store");
        let result = std::panic::catch_unwind(|| {
            fs::create_dir_all(dir.join("dnxpro.d")).expect("include dir");
            fs::create_dir_all(dir.join("conf.d")).expect("conf.d");
            fs::create_dir_all(&store).expect("store dir");
            fs::write(
                dir.join("dnxpro.toml"),
                format!(
                    "[server]\nlisten = [\"127.0.0.1:0\"]\nmax_inflight = 1\n\
                     [storage]\npath = \"{}\"\n",
                    store.display()
                ),
            )
            .expect("base config");
            fs::write(
                dir.join("dnxpro.d").join("extra.toml"),
                "[server]\nmax_inflight = 7\n",
            )
            .expect("include config");
            fs::write(
                dir.join("conf.d").join("ignored.toml"),
                "[server]\nmax_inflight = 9\n",
            )
            .expect("conf.d config");
            Config::load(dir.join("dnxpro.toml")).expect("config load")
        });
        fs::remove_dir_all(&dir).expect("cleanup include test dir");
        let config = result.expect("include merge test");
        assert_eq!(
            config.server.max_inflight, 7,
            "dnxpro.d/*.toml merges over the base config; sibling conf.d is ignored"
        );
    }

    #[test]
    fn bad_listener_rejected() {
        let text = MINIMAL.replace("127.0.0.1:0", "not-an-address");
        assert!(Config::from_toml_str(&text).is_err());
    }
}
