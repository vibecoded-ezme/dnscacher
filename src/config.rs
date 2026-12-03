//! Configuration parsing and validation.
//!
//! The configuration format is described by `example-config.toml`.  Upstreams
//! live below `[dns]` as numbered tables (`[dns.1]`, `[dns.2]`, ...).  Every
//! upstream table may contain one or more transports: plain IPv4/IPv6, DNS
//! over HTTPS, DNS over TLS and DNS over QUIC.

use std::{
    collections::BTreeMap,
    io::Read,
    net::IpAddr,
    path::{Path, PathBuf},
    str::FromStr,
    time::Duration,
};

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use url::Url;

const DEFAULT_DNS_PORT: u16 = 53;
const DEFAULT_DOT_PORT: u16 = 853;
const DEFAULT_DOQ_PORT: u16 = 853;
const DEFAULT_DOH_PORT: u16 = 443;
const DEFAULT_TIMEOUT_SECS: u64 = 5;
const DEFAULT_MAX_CONNECTIONS_PER_IP: usize = 64;
const DEFAULT_RATE_LIMIT_MAX_CLIENTS: usize = 65_536;
const DEFAULT_RATE_LIMIT_QPS: u32 = 50;
const MAX_ALL_ENDPOINTS: usize = 32;
const DEFAULT_MAX_UPSTREAM_GLOBAL: usize = 1_024;
const DEFAULT_MAX_UPSTREAM_PER_CLIENT: usize = 64;
const DEFAULT_DOH_MAX_CONCURRENT_STREAMS: u32 = 100;
const DEFAULT_DOH_REQUEST_TIMEOUT_SECS: u64 = 10;
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// Open the configuration as a regular file without blocking on a planted
/// FIFO, then enforce the size cap while reading.
fn open_config_file(path: &Path) -> Result<std::fs::File> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path);

    let file = file.with_context(|| format!("failed to open config file {}", path.display()))?;
    if !file
        .metadata()
        .with_context(|| format!("failed to stat config file {}", path.display()))?
        .is_file()
    {
        bail!("config file {} is not a regular file", path.display());
    }
    Ok(file)
}
const DEFAULT_DOH_CONNECTION_TIMEOUT_SECS: u64 = 300;
const DEFAULT_MAX_QUERIES: usize = 1;
const DEFAULT_MAX_ANSWERS: usize = 1_024;
const DEFAULT_MAX_AUTHORITIES: usize = 256;
const DEFAULT_MAX_ADDITIONALS: usize = 256;
pub const DEFAULT_MAX_RECORDS: usize = 2_048;
const DEFAULT_MAX_REWRITE_DEPTH: usize = 8;
pub const DEFAULT_CACHE_MAX_BYTES: usize = 256 * 1024 * 1024;
pub const DEFAULT_CACHE_MAX_ENTRY_BYTES: usize = 65_535;

/// Domains that are allowed to resolve to private addresses even when DNS
/// rebinding protection is enabled.  These are the conventional private-use
/// names and the reverse zones for RFC 1918/4193 space.
pub const DEFAULT_REBINDING_EXCEPTIONS: &[&str] = &[
    "home.arpa",
    "local",
    "localhost",
    "0.in-addr.arpa",
    "10.in-addr.arpa",
    "127.in-addr.arpa",
    "168.192.in-addr.arpa",
    "254.169.in-addr.arpa",
    "255.in-addr.arpa",
    "16.172.in-addr.arpa",
    "17.172.in-addr.arpa",
    "18.172.in-addr.arpa",
    "19.172.in-addr.arpa",
    "20.172.in-addr.arpa",
    "21.172.in-addr.arpa",
    "22.172.in-addr.arpa",
    "23.172.in-addr.arpa",
    "24.172.in-addr.arpa",
    "25.172.in-addr.arpa",
    "26.172.in-addr.arpa",
    "27.172.in-addr.arpa",
    "28.172.in-addr.arpa",
    "29.172.in-addr.arpa",
    "30.172.in-addr.arpa",
    "31.172.in-addr.arpa",
    "d.f.ip6.arpa",
    "8.e.f.ip6.arpa",
    "9.e.f.ip6.arpa",
    "a.e.f.ip6.arpa",
    "b.e.f.ip6.arpa",
];

/// Transport preference applied to every table unless it sets `order`.
pub const DEFAULT_TRANSPORT_ORDER: [TransportKind; 6] = [
    TransportKind::Doq,
    TransportKind::Doh3,
    TransportKind::Dot,
    TransportKind::Doh,
    TransportKind::Ipv6,
    TransportKind::Ipv4,
];

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub cache: CacheConfig,
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub dns: DnsConfig,
}

impl Config {
    /// Parse a configuration document.  Exposed for fuzzing.
    pub fn parse(text: &str) -> Result<Self> {
        toml::from_str(text).context("failed to parse configuration")
    }

    pub fn load(path: &Path) -> Result<Self> {
        let file = open_config_file(path)?;
        if file
            .metadata()
            .with_context(|| format!("failed to stat config file {}", path.display()))?
            .len()
            > MAX_CONFIG_BYTES
        {
            bail!("config file {} is too large", path.display());
        }
        let mut text = String::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_string(&mut text)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        if text.len() as u64 > MAX_CONFIG_BYTES {
            bail!("config file {} grew beyond the size limit", path.display());
        }
        let config = Self::parse(&text)
            .with_context(|| format!("failed to parse config file {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        if self.server.address.is_empty() {
            bail!("[server] address must contain at least one address");
        }
        if self.cache.ttl == 0 {
            bail!("[cache] ttl must be greater than zero");
        }
        if self.cache.nx == 0 {
            bail!("[cache] nx must be greater than zero");
        }
        if self.cache.max_bytes == 0 || self.cache.max_entry_bytes == 0 {
            bail!("[cache] max_bytes and max_entry_bytes must be greater than zero");
        }
        if self.cache.max_entry_bytes > self.cache.max_bytes {
            bail!("[cache] max_entry_bytes must not exceed max_bytes");
        }
        if self.dns.timeout == 0 || self.dns.timeout > 60 {
            bail!("[dns] timeout must be between 1 and 60 seconds");
        }
        if self.server.rate_limit.qps > 0 && self.server.rate_limit.effective_burst() == 0 {
            bail!("[server.rate_limit] burst must be at least 1 when qps is set");
        }
        if self.server.rate_limit.qps == 0 && self.server.rate_limit.burst > 0 {
            bail!("[server.rate_limit] burst requires a non-zero qps");
        }
        if self.server.rate_limit.max_clients == 0 {
            bail!("[server.rate_limit] max_clients must be greater than zero");
        }
        if self.server.rate_limit.qps == 0
            && (self.server.rate_limit.global_qps > 0 || self.server.rate_limit.global_burst > 0)
        {
            bail!("[server.rate_limit] global_qps/global_burst require a non-zero qps");
        }
        if self.server.limits.max_queries == 0
            || self.server.limits.max_records == 0
            || self.server.limits.max_rewrite_depth == 0
        {
            bail!("[server.limits] max_queries, max_records and max_rewrite_depth must be greater than zero");
        }
        if let Some(doh) = &self.server.doh {
            if doh.request_timeout == 0 || doh.connection_timeout == 0 {
                bail!(
                    "[server.doh] request_timeout and connection_timeout must be greater than zero"
                );
            }
        }
        if self.dns.max_upstream_global > 0 && self.dns.max_upstream_per_client == 0 {
            bail!("[dns] max_upstream_per_client must be greater than zero when max_upstream_global is set");
        }
        if self
            .server
            .query_log
            .client_prefix_v4
            .is_some_and(|prefix| prefix > 32)
        {
            bail!("[server.query_log] client_prefix_v4 must be between 0 and 32");
        }
        if self
            .server
            .query_log
            .client_prefix_v6
            .is_some_and(|prefix| prefix > 128)
        {
            bail!("[server.query_log] client_prefix_v6 must be between 0 and 128");
        }
        for domain in &self.dns.rebinding_exceptions {
            normalize_domain(domain)
                .with_context(|| format!("invalid [dns] rebinding_exceptions entry {domain:?}"))?;
        }
        if let DenyMode::Ip {
            ipv4: None,
            ipv6: None,
        } = self.dns.deny
        {
            bail!("[dns] deny.ip must specify ipv4, ipv6, or both");
        }

        if let Some(dot) = &self.server.dot {
            validate_tls_listener("dot", dot.port, &dot.cert, &dot.key)?;
        }
        if let Some(doq) = &self.server.doq {
            validate_tls_listener("doq", doq.port, &doq.cert, &doq.key)?;
            crate::tls::load_quic_server_config(&doq.cert, &doq.key)
                .context("invalid [server.doq] QUIC configuration")?;
        }
        if let Some(doh) = &self.server.doh {
            validate_http_path("doh", &doh.path)?;
            validate_tls_listener("doh", doh.port, &doh.cert, &doh.key)?;
        }
        if let Some(doh3) = &self.server.doh3 {
            if doh3.request_timeout == 0 || doh3.connection_timeout == 0 {
                bail!("[server.doh3] request_timeout and connection_timeout must be greater than zero");
            }
            validate_http_path("doh3", &doh3.path)?;
            validate_tls_listener("doh3", doh3.port, &doh3.cert, &doh3.key)?;
            crate::tls::load_h3_server_config(&doh3.cert, &doh3.key, doh3.max_concurrent_streams)
                .context("invalid [server.doh3] QUIC configuration")?;
        }

        // Building the upstreams validates every table and domain pattern.
        let upstreams = self.dns.build_upstreams()?;
        if upstreams.is_empty() && self.dns.hosts.is_empty() {
            bail!("no upstream DNS servers and no hosts files configured");
        }
        if self.dns.priority == Priority::All {
            if upstreams.len() > MAX_ALL_ENDPOINTS {
                bail!(
                    "[dns] priority = \"all\" supports at most {MAX_ALL_ENDPOINTS} upstream endpoints (found {})",
                    upstreams.len()
                );
            }
            if self.dns.max_upstream_global == 0 || self.dns.max_upstream_per_client == 0 {
                bail!(
                    "[dns] priority = \"all\" requires non-zero max_upstream_global and max_upstream_per_client"
                );
            }
        }

        Ok(())
    }

    pub fn summary(&self) -> String {
        let upstreams = self.dns.build_upstreams().unwrap_or_default();
        let mut out = String::new();
        out.push_str(&format!(
            "server: {:?}:{} control={:?} rate_limit={}qps/{}burst rrl={}qps/{}burst max_connections_per_ip={} access_allow={} access_deny={}\n",
            self.server.address,
            self.server.port,
            self.server.control,
            self.server.rate_limit.qps,
            self.server.rate_limit.effective_burst(),
            self.server.rate_limit.rrl_qps,
            self.server.rate_limit.effective_rrl_burst(),
            self.server.max_connections_per_ip,
            self.server.access.allow.len(),
            self.server.access.deny.len()
        ));
        if let Some(dot) = &self.server.dot {
            out.push_str(&format!(
                "dot: {:?}:{}\n",
                dot.listen_addresses(&self.server),
                dot.port
            ));
        }
        if let Some(doq) = &self.server.doq {
            out.push_str(&format!(
                "doq: {:?}:{}\n",
                doq.listen_addresses(&self.server),
                doq.port
            ));
        }
        if let Some(doh) = &self.server.doh {
            out.push_str(&format!(
                "doh: {:?}:{}{}\n",
                doh.listen_addresses(&self.server),
                doh.port,
                doh.path
            ));
        }
        if let Some(doh3) = &self.server.doh3 {
            out.push_str(&format!(
                "doh3: {:?}:{}{}\n",
                doh3.listen_addresses(&self.server),
                doh3.port,
                doh3.path
            ));
        }
        out.push_str(&format!(
            "cache: ttl={}s nx={}s persistent={:?} temporary={:?}\n",
            self.cache.ttl, self.cache.nx, self.cache.persistent, self.cache.temporary
        ));
        out.push_str(&format!(
            "dns: priority={:?} dnssec={:?} deny={:?} timeout={}s hosts={:?} rules={:?} rebinding={} upstream_global={} upstream_per_client={}\n",
            self.dns.priority,
            self.dns.dnssec,
            self.dns.deny,
            self.dns.timeout,
            self.dns.hosts,
            self.dns.rules,
            self.dns.rebinding,
            self.dns.max_upstream_global,
            self.dns.max_upstream_per_client
        ));
        for (idx, upstream) in upstreams.iter().enumerate() {
            out.push_str(&format!(
                "upstream #{}: {:?} domains={:?}\n",
                idx + 1,
                upstream.transport,
                upstream.domains
            ));
        }
        out
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CacheConfig {
    /// Fixed number of seconds a positive answer is cached, overriding the
    /// TTL returned by the upstream.
    pub ttl: u32,
    /// Fixed number of seconds a negative answer is cached, overriding the
    /// upstream SOA MINIMUM.
    pub nx: u32,
    /// Long-lived cache snapshot, loaded at startup and written periodically.
    pub persistent: Option<PathBuf>,
    /// Short-lived crash-recovery snapshot, written more frequently.
    pub temporary: Option<PathBuf>,
    /// Approximate maximum total size of cached DNS messages, in bytes.
    pub max_bytes: usize,
    /// Maximum size of one cached DNS message, in bytes.
    pub max_entry_bytes: usize,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            ttl: 86_400,
            nx: 3_600,
            persistent: None,
            temporary: None,
            max_bytes: DEFAULT_CACHE_MAX_BYTES,
            max_entry_bytes: DEFAULT_CACHE_MAX_ENTRY_BYTES,
        }
    }
}

impl CacheConfig {
    /// Snapshot files in write order, without duplicates.
    pub fn snapshot_paths(&self) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        for path in [&self.persistent, &self.temporary].into_iter().flatten() {
            if !paths.contains(path) {
                paths.push(path.clone());
            }
        }
        paths
    }
}

/// One IPv4 or IPv6 network in CIDR form.  A bare address is treated as a
/// single-host network (`/32` or `/128`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpNet {
    network: IpAddr,
    prefix: u8,
}

impl IpNet {
    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.network, address) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(self.prefix))
                };
                (u32::from(network) & mask) == (u32::from(address) & mask)
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(self.prefix))
                };
                (u128::from(network) & mask) == (u128::from(address) & mask)
            }
            _ => false,
        }
    }
}

impl FromStr for IpNet {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let value = value.trim();
        let (address, prefix) = match value.split_once('/') {
            Some((address, prefix)) => (
                address,
                Some(prefix.parse::<u8>().context("invalid CIDR prefix length")?),
            ),
            None => (value, None),
        };
        let network: IpAddr = address
            .parse()
            .with_context(|| format!("invalid IP address in CIDR {value:?}"))?;
        let prefix = prefix.unwrap_or(if network.is_ipv4() { 32 } else { 128 });
        let maximum = if network.is_ipv4() { 32 } else { 128 };
        if prefix > maximum {
            bail!("CIDR prefix /{prefix} is too long for {network}");
        }
        Ok(Self { network, prefix })
    }
}

impl<'de> Deserialize<'de> for IpNet {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(serde::de::Error::custom)
    }
}

/// `[server.access]` — client address filtering.  `deny` wins over `allow`;
/// an empty `allow` list permits every address that is not denied.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AccessConfig {
    pub allow: Vec<IpNet>,
    pub deny: Vec<IpNet>,
}

impl AccessConfig {
    pub fn allows(&self, address: IpAddr) -> bool {
        // Dual-stack listeners report IPv4 peers as IPv4-mapped IPv6
        // addresses; match those against IPv4 CIDRs as the user expects.
        let address = address.to_canonical();
        if self.deny.iter().any(|network| network.contains(address)) {
            return false;
        }
        self.allow.is_empty() || self.allow.iter().any(|network| network.contains(address))
    }
}

/// `[server.limits]` — bounds applied while parsing and processing DNS
/// messages.  They limit work per message rather than total memory.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsConfig {
    pub max_queries: usize,
    pub max_answers: usize,
    pub max_authorities: usize,
    pub max_additionals: usize,
    pub max_records: usize,
    pub max_rewrite_depth: usize,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_queries: DEFAULT_MAX_QUERIES,
            max_answers: DEFAULT_MAX_ANSWERS,
            max_authorities: DEFAULT_MAX_AUTHORITIES,
            max_additionals: DEFAULT_MAX_ADDITIONALS,
            max_records: DEFAULT_MAX_RECORDS,
            max_rewrite_depth: DEFAULT_MAX_REWRITE_DEPTH,
        }
    }
}

impl LimitsConfig {
    /// True when every section of `message` is within the configured bounds.
    pub fn accepts(&self, message: &hickory_proto::op::Message) -> bool {
        message.queries.len() <= self.max_queries
            && message.answers.len() <= self.max_answers
            && message.authorities.len() <= self.max_authorities
            && message.additionals.len() <= self.max_additionals
            && message.queries.len()
                + message.answers.len()
                + message.authorities.len()
                + message.additionals.len()
                <= self.max_records
    }
}

/// `[server.query_log]` — privacy controls for per-query log lines.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct QueryLogConfig {
    /// Set to true to enable per-query log lines.  Disabled by default so
    /// query names and client addresses are not logged unless requested.
    pub enabled: bool,
    /// Set to false to replace client addresses with `<redacted>`.
    pub client_ips: bool,
    /// Set to false to replace query names with `<redacted>`.
    pub query_names: bool,
    /// Optional IPv4 prefix length for logging, for example 24 to log the
    /// client network instead of the full address.
    pub client_prefix_v4: Option<u8>,
    /// Optional IPv6 prefix length for logging, for example 56.
    pub client_prefix_v6: Option<u8>,
}

impl Default for QueryLogConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            client_ips: true,
            query_names: true,
            client_prefix_v4: None,
            client_prefix_v6: None,
        }
    }
}

impl QueryLogConfig {
    pub fn client(&self, peer: std::net::SocketAddr) -> String {
        if !self.enabled || !self.client_ips {
            return "<redacted>".to_string();
        }
        let prefix = match peer.ip() {
            std::net::IpAddr::V4(_) => self.client_prefix_v4,
            std::net::IpAddr::V6(_) => self.client_prefix_v6,
        };
        match prefix {
            Some(prefix) => mask_ip(peer.ip(), prefix).to_string(),
            None => peer.to_string(),
        }
    }

    pub fn name<'a>(&self, name: &'a str) -> &'a str {
        if self.enabled && self.query_names {
            name
        } else {
            "<redacted>"
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    pub address: Vec<IpAddr>,
    pub port: u16,
    /// Unix socket used by `--purge-cache` / `--purge-cache-all`.
    pub control: Option<PathBuf>,
    /// Per-client query rate limiting.
    pub rate_limit: RateLimitConfig,
    /// Maximum simultaneous TCP/DoT/DoH/DoQ connections per client IP.
    /// Zero disables the per-IP limit.
    pub max_connections_per_ip: usize,
    /// Client address allowlist/denylist.
    pub access: AccessConfig,
    /// DNS message complexity limits.
    pub limits: LimitsConfig,
    /// Per-query logging privacy controls.
    pub query_log: QueryLogConfig,
    /// Optional DNS-over-TLS listener (RFC 7858).
    pub dot: Option<DotConfig>,
    /// Optional DNS-over-QUIC listener (RFC 9250).
    pub doq: Option<DoqConfig>,
    /// Optional DNS-over-HTTPS listener (RFC 8484).
    pub doh: Option<DohConfig>,
    /// Optional DNS-over-HTTPS/3 listener (RFC 9114).
    pub doh3: Option<Doh3Config>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            address: vec![
                IpAddr::from_str("127.0.0.1").expect("valid IPv4"),
                IpAddr::from_str("::1").expect("valid IPv6"),
            ],
            port: 53,
            control: None,
            rate_limit: RateLimitConfig::default(),
            max_connections_per_ip: DEFAULT_MAX_CONNECTIONS_PER_IP,
            access: AccessConfig::default(),
            limits: LimitsConfig::default(),
            query_log: QueryLogConfig::default(),
            dot: None,
            doq: None,
            doh: None,
            doh3: None,
        }
    }
}

/// `[server.rate_limit]` — token bucket applied to each client IP.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimitConfig {
    /// Sustained queries per second allowed per client IP.  Zero disables
    /// rate limiting.
    pub qps: u32,
    /// Maximum burst size.  Zero means "same as `qps`".
    pub burst: u32,
    /// Maximum number of per-client buckets retained.  New clients beyond
    /// this bound use the shared global fallback bucket.
    pub max_clients: usize,
    /// Rate for the shared fallback bucket.  Zero reuses `qps`.
    pub global_qps: u32,
    /// Burst for the shared fallback bucket.  Zero reuses its qps value.
    pub global_burst: u32,
    /// Apply response rate limiting to UDP answers.
    pub rrl: bool,
    /// Sustained identical UDP responses per client network and question.
    /// Zero disables RRL.
    pub rrl_qps: u32,
    /// UDP RRL burst size.  Zero means "same as `rrl_qps`".
    pub rrl_burst: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            qps: DEFAULT_RATE_LIMIT_QPS,
            // Zero means "same as qps" (50 by default).
            burst: 0,
            max_clients: DEFAULT_RATE_LIMIT_MAX_CLIENTS,
            global_qps: 0,
            global_burst: 0,
            rrl: true,
            rrl_qps: 20,
            rrl_burst: 40,
        }
    }
}

impl RateLimitConfig {
    pub fn enabled(&self) -> bool {
        self.qps > 0
    }

    pub fn effective_burst(&self) -> u32 {
        if self.burst == 0 {
            self.qps
        } else {
            self.burst
        }
    }

    pub fn effective_global_qps(&self) -> u32 {
        if self.global_qps == 0 {
            self.qps
        } else {
            self.global_qps
        }
    }

    pub fn effective_global_burst(&self) -> u32 {
        if self.global_burst == 0 {
            self.effective_global_qps()
        } else {
            self.global_burst
        }
    }

    pub fn rrl_enabled(&self) -> bool {
        self.rrl && self.rrl_qps > 0
    }

    pub fn effective_rrl_burst(&self) -> u32 {
        if self.rrl_burst == 0 {
            self.rrl_qps
        } else {
            self.rrl_burst
        }
    }
}

/// `[server.dot]` — DNS over TLS.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DotConfig {
    /// Addresses to listen on; defaults to `[server] address`.
    pub address: Vec<IpAddr>,
    pub port: u16,
    /// PEM certificate chain, leaf certificate first.
    pub cert: PathBuf,
    /// PEM private key (PKCS#8, PKCS#1 or SEC1).
    pub key: PathBuf,
}

impl Default for DotConfig {
    fn default() -> Self {
        Self {
            address: Vec::new(),
            port: DEFAULT_DOT_PORT,
            cert: PathBuf::new(),
            key: PathBuf::new(),
        }
    }
}

impl DotConfig {
    pub fn listen_addresses<'a>(&'a self, server: &'a ServerConfig) -> &'a [IpAddr] {
        if self.address.is_empty() {
            &server.address
        } else {
            &self.address
        }
    }
}

/// `[server.doq]` — DNS over QUIC.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DoqConfig {
    /// Addresses to listen on; defaults to `[server] address`.
    pub address: Vec<IpAddr>,
    pub port: u16,
    /// PEM certificate chain, leaf certificate first.
    pub cert: PathBuf,
    /// PEM private key (PKCS#8, PKCS#1 or SEC1).
    pub key: PathBuf,
}

impl Default for DoqConfig {
    fn default() -> Self {
        Self {
            address: Vec::new(),
            port: DEFAULT_DOQ_PORT,
            cert: PathBuf::new(),
            key: PathBuf::new(),
        }
    }
}

impl DoqConfig {
    pub fn listen_addresses<'a>(&'a self, server: &'a ServerConfig) -> &'a [IpAddr] {
        if self.address.is_empty() {
            &server.address
        } else {
            &self.address
        }
    }
}

/// `[server.doh]` — DNS over HTTPS.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DohConfig {
    /// Addresses to listen on; defaults to `[server] address`.
    pub address: Vec<IpAddr>,
    pub port: u16,
    /// URL path answered with DNS messages, for example `/dns-query`.
    pub path: String,
    /// PEM certificate chain, leaf certificate first.
    pub cert: PathBuf,
    /// PEM private key (PKCS#8, PKCS#1 or SEC1).
    pub key: PathBuf,
    /// Maximum concurrent HTTP/2 streams per connection.  Zero leaves the
    /// protocol default and is not recommended for public listeners.
    pub max_concurrent_streams: u32,
    /// Maximum time, in seconds, to read and answer one HTTP request.
    pub request_timeout: u64,
    /// Maximum lifetime, in seconds, of one DoH connection.
    pub connection_timeout: u64,
}

impl Default for DohConfig {
    fn default() -> Self {
        Self {
            address: Vec::new(),
            port: DEFAULT_DOH_PORT,
            path: "/dns-query".to_string(),
            cert: PathBuf::new(),
            key: PathBuf::new(),
            max_concurrent_streams: DEFAULT_DOH_MAX_CONCURRENT_STREAMS,
            request_timeout: DEFAULT_DOH_REQUEST_TIMEOUT_SECS,
            connection_timeout: DEFAULT_DOH_CONNECTION_TIMEOUT_SECS,
        }
    }
}

impl DohConfig {
    pub fn listen_addresses<'a>(&'a self, server: &'a ServerConfig) -> &'a [IpAddr] {
        if self.address.is_empty() {
            &server.address
        } else {
            &self.address
        }
    }
}

/// `[server.doh3]` — DNS over HTTPS/3 (HTTP/3 over QUIC).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Doh3Config {
    /// Addresses to listen on; defaults to `[server] address`.
    pub address: Vec<IpAddr>,
    pub port: u16,
    /// URL path answered with DNS messages, for example `/dns-query`.
    pub path: String,
    /// PEM certificate chain, leaf certificate first.
    pub cert: PathBuf,
    /// PEM private key (PKCS#8, PKCS#1 or SEC1).
    pub key: PathBuf,
    /// Maximum concurrent bidirectional QUIC streams per connection.  Zero
    /// keeps the QUIC default.
    pub max_concurrent_streams: u32,
    /// Maximum time, in seconds, to read and answer one HTTP/3 request.
    pub request_timeout: u64,
    /// Maximum lifetime, in seconds, of one HTTP/3 connection.
    pub connection_timeout: u64,
}

impl Default for Doh3Config {
    fn default() -> Self {
        Self {
            address: Vec::new(),
            port: DEFAULT_DOH_PORT,
            path: "/dns-query".to_string(),
            cert: PathBuf::new(),
            key: PathBuf::new(),
            max_concurrent_streams: DEFAULT_DOH_MAX_CONCURRENT_STREAMS,
            request_timeout: DEFAULT_DOH_REQUEST_TIMEOUT_SECS,
            connection_timeout: DEFAULT_DOH_CONNECTION_TIMEOUT_SECS,
        }
    }
}

impl Doh3Config {
    pub fn listen_addresses<'a>(&'a self, server: &'a ServerConfig) -> &'a [IpAddr] {
        if self.address.is_empty() {
            &server.address
        } else {
            &self.address
        }
    }
}

fn mask_ip(address: std::net::IpAddr, prefix: u8) -> std::net::IpAddr {
    match address {
        std::net::IpAddr::V4(address) => {
            let prefix = prefix.min(32);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            std::net::IpAddr::V4(std::net::Ipv4Addr::from(u32::from(address) & mask))
        }
        std::net::IpAddr::V6(address) => {
            let prefix = prefix.min(128);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(u128::from(address) & mask))
        }
    }
}

fn validate_http_path(name: &str, path: &str) -> Result<()> {
    if !path.starts_with('/') {
        bail!("[server.{name}] path must start with '/'");
    }
    if path.contains(['?', '#']) || path.chars().any(char::is_whitespace) {
        bail!("[server.{name}] path must not contain whitespace, '?' or '#'");
    }
    Ok(())
}

fn validate_tls_listener(name: &str, port: u16, cert: &Path, key: &Path) -> Result<()> {
    if port == 0 {
        bail!("[server.{name}] port must not be zero");
    }
    if cert.as_os_str().is_empty() {
        bail!("[server.{name}] cert is required");
    }
    if key.as_os_str().is_empty() {
        bail!("[server.{name}] key is required");
    }
    crate::tls::load_server_config(cert, key, &[])
        .with_context(|| format!("invalid [server.{name}] TLS configuration"))?;
    Ok(())
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    pub priority: Priority,
    pub dnssec: DnssecMode,
    pub hosts: Vec<PathBuf>,
    /// AdGuard-style `$dnsrewrite` rule files.
    pub rules: Vec<PathBuf>,
    pub deny: DenyMode,
    /// Timeout for a single upstream attempt, in seconds.
    pub timeout: u64,
    /// Maximum number of simultaneous upstream resolutions across all clients.
    /// Zero disables the global limit.
    pub max_upstream_global: usize,
    /// Maximum number of simultaneous upstream resolutions per client IP.
    /// Zero disables the per-client limit.
    pub max_upstream_per_client: usize,
    /// Reject upstream answers that point public names at private addresses.
    pub rebinding: bool,
    /// Names (and their subdomains) that may resolve to private addresses.
    pub rebinding_exceptions: Vec<String>,
    /// Optional PEM CA bundle used to verify DoT, DoQ, DoH and DoH3 upstreams.
    pub tls_ca_file: Option<PathBuf>,
    /// Cache answers from a non-primary upstream during failover.
    pub cache_fallback_answers: bool,

    /// `[dns.1]`, `[dns.2]`, ... tables.
    #[serde(flatten)]
    pub upstreams: BTreeMap<String, UpstreamConfig>,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            priority: Priority::Order,
            dnssec: DnssecMode::Enforce,
            hosts: Vec::new(),
            rules: Vec::new(),
            deny: DenyMode::Nx,
            timeout: DEFAULT_TIMEOUT_SECS,
            max_upstream_global: DEFAULT_MAX_UPSTREAM_GLOBAL,
            max_upstream_per_client: DEFAULT_MAX_UPSTREAM_PER_CLIENT,
            rebinding: true,
            rebinding_exceptions: DEFAULT_REBINDING_EXCEPTIONS
                .iter()
                .map(|domain| (*domain).to_string())
                .collect(),
            tls_ca_file: None,
            cache_fallback_answers: false,
            upstreams: BTreeMap::new(),
        }
    }
}

impl DnsConfig {
    pub fn timeout_duration(&self) -> Duration {
        Duration::from_secs(self.timeout)
    }

    /// Turn the numbered TOML tables into a flat, ordered endpoint list.
    pub fn build_upstreams(&self) -> Result<Vec<Upstream>> {
        let mut tables: Vec<(&String, &UpstreamConfig)> = self.upstreams.iter().collect();
        tables.sort_by(|(a, _), (b, _)| {
            let an = a.parse::<u64>().ok();
            let bn = b.parse::<u64>().ok();
            match (an, bn) {
                (Some(a), Some(b)) => a.cmp(&b),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => a.cmp(b),
            }
        });

        let mut result = Vec::new();
        for (name, upstream) in tables {
            let domains = upstream
                .domains
                .iter()
                .map(|domain| normalize_domain(domain))
                .collect::<Result<Vec<_>>>()
                .with_context(|| format!("invalid domain list in [dns.{name}]"))?;

            let mut endpoints = TableEndpoints::default();
            if let Some(spec) = &upstream.ipv4 {
                let (addresses, port) = spec.parts(upstream.port, DEFAULT_DNS_PORT);
                for address in addresses {
                    if !address.is_ipv4() {
                        bail!("[dns.{name}] ipv4 contains the IPv6 address {address}");
                    }
                    endpoints.ipv4.push(address);
                }
                endpoints.ipv4_port = port;
            }
            if let Some(spec) = &upstream.ipv6 {
                let (addresses, port) = spec.parts(upstream.port, DEFAULT_DNS_PORT);
                for address in addresses {
                    if !address.is_ipv6() {
                        bail!("[dns.{name}] ipv6 contains the IPv4 address {address}");
                    }
                    endpoints.ipv6.push(address);
                }
                endpoints.ipv6_port = port;
            }
            if let Some(spec) = &upstream.dot {
                let (host, port) = spec.parts(upstream.port, DEFAULT_DOT_PORT);
                let host = normalize_dot_host(&host);
                if host.is_empty() {
                    bail!("[dns.{name}] dot host is empty");
                }
                endpoints.dot = Some((host, port));
            }
            if let Some(spec) = &upstream.doq {
                let (host, port) = spec.parts(upstream.port, DEFAULT_DOQ_PORT);
                let host = normalize_dot_host(&host);
                if host.is_empty() {
                    bail!("[dns.{name}] doq host is empty");
                }
                endpoints.doq = Some((host, port));
            }
            if let Some(spec) = &upstream.doh {
                endpoints.doh = Some(spec.url_with_port(upstream.port)?);
            }
            if let Some(spec) = &upstream.doh3 {
                let url = spec.url_with_port(upstream.port)?;
                if url.scheme() != "https" {
                    bail!("[dns.{name}] doh3 URL must use https");
                }
                endpoints.doh3 = Some(url);
            }

            if endpoints.is_empty() {
                bail!("[dns.{name}] has no ipv4, ipv6, dot, doq or doh endpoint");
            }

            let order = transport_order(upstream.order.as_deref(), name)?;
            let hints = endpoint_hints(&endpoints, &order);

            for kind in order {
                match kind {
                    TransportKind::Ipv4 => {
                        for address in &endpoints.ipv4 {
                            result.push(Upstream {
                                transport: Transport::Udp {
                                    address: std::net::SocketAddr::new(
                                        *address,
                                        endpoints.ipv4_port,
                                    ),
                                },
                                domains: domains.clone(),
                                table: name.clone(),
                            });
                        }
                    }
                    TransportKind::Ipv6 => {
                        for address in &endpoints.ipv6 {
                            result.push(Upstream {
                                transport: Transport::Udp {
                                    address: std::net::SocketAddr::new(
                                        *address,
                                        endpoints.ipv6_port,
                                    ),
                                },
                                domains: domains.clone(),
                                table: name.clone(),
                            });
                        }
                    }
                    TransportKind::Dot => {
                        if let Some((host, port)) = &endpoints.dot {
                            result.push(Upstream {
                                transport: Transport::Dot {
                                    host: host.clone(),
                                    port: *port,
                                    hints: hints.clone(),
                                },
                                domains: domains.clone(),
                                table: name.clone(),
                            });
                        }
                    }
                    TransportKind::Doq => {
                        if let Some((host, port)) = &endpoints.doq {
                            result.push(Upstream {
                                transport: Transport::Doq {
                                    host: host.clone(),
                                    port: *port,
                                    hints: hints.clone(),
                                },
                                domains: domains.clone(),
                                table: name.clone(),
                            });
                        }
                    }
                    TransportKind::Doh => {
                        if let Some(url) = &endpoints.doh {
                            result.push(Upstream {
                                transport: Transport::Doh {
                                    url: url.clone(),
                                    hints: hints.clone(),
                                },
                                domains: domains.clone(),
                                table: name.clone(),
                            });
                        }
                    }
                    TransportKind::Doh3 => {
                        if let Some(url) = &endpoints.doh3 {
                            result.push(Upstream {
                                transport: Transport::Doh3 {
                                    url: url.clone(),
                                    hints: hints.clone(),
                                },
                                domains: domains.clone(),
                                table: name.clone(),
                            });
                        }
                    }
                }
            }
        }

        Ok(result)
    }
}

#[derive(Default)]
struct TableEndpoints {
    ipv4: Vec<IpAddr>,
    ipv4_port: u16,
    ipv6: Vec<IpAddr>,
    ipv6_port: u16,
    dot: Option<(String, u16)>,
    doq: Option<(String, u16)>,
    doh: Option<Url>,
    doh3: Option<Url>,
}

impl TableEndpoints {
    fn is_empty(&self) -> bool {
        self.ipv4.is_empty()
            && self.ipv6.is_empty()
            && self.dot.is_none()
            && self.doq.is_none()
            && self.doh.is_none()
            && self.doh3.is_none()
    }
}

/// Resolve the per-table transport order, appending any transports the user did
/// not mention in the default order.
fn transport_order(order: Option<&[TransportKind]>, name: &str) -> Result<Vec<TransportKind>> {
    let mut resolved: Vec<TransportKind> = Vec::new();

    if let Some(order) = order {
        if order.is_empty() {
            bail!("[dns.{name}] order must not be empty");
        }
        for kind in order {
            if resolved.contains(kind) {
                bail!("[dns.{name}] order lists {kind} more than once");
            }
            resolved.push(*kind);
        }
    }

    for kind in DEFAULT_TRANSPORT_ORDER {
        if !resolved.contains(&kind) {
            resolved.push(kind);
        }
    }

    Ok(resolved)
}

/// Addresses a DoT/DoQ/DoH hostname should be resolved to, taken from the plain
/// IPv4/IPv6 endpoints of the same table.
fn endpoint_hints(endpoints: &TableEndpoints, order: &[TransportKind]) -> Vec<IpAddr> {
    let mut hints = Vec::new();
    for kind in order {
        match kind {
            TransportKind::Ipv4 => hints.extend(endpoints.ipv4.iter().copied()),
            TransportKind::Ipv6 => hints.extend(endpoints.ipv6.iter().copied()),
            _ => {}
        }
    }
    hints
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Priority {
    /// Try upstreams in configuration order.
    Order,
    /// Rotate the starting upstream for every query.
    RoundRobin,
    /// Shuffle upstreams for every query.
    Random,
    /// Query every matching upstream concurrently and use the first good answer.
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnssecMode {
    /// Do not request DNSSEC records; strip them from responses.
    Off,
    /// Request DNSSEC when the client asks for it and pass the records through,
    /// but do not assert the upstream's AD bit because no local validation was
    /// performed.
    Allow,
    /// Always request DNSSEC and validate answers locally.  A client can
    /// bypass local validation by setting the CD bit.
    Enforce,
    /// Like `enforce`, but the client CD bit never bypasses validation.
    Strict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyMode {
    /// Answer NXDOMAIN.
    Nx,
    /// Answer 0.0.0.0 / ::.
    Zero,
    /// Answer 127.0.0.1 / ::1.
    Loopback,
    /// Answer the configured address.  A missing family produces NODATA.
    Ip {
        ipv4: Option<std::net::Ipv4Addr>,
        ipv6: Option<std::net::Ipv6Addr>,
    },
    /// Legacy bare `"ip"`: answer the address supplied by the deny entry,
    /// falling back to 0.0.0.0 / ::.
    IpEntry,
}

/// Addresses chosen by `deny = { ip = { ipv4 = "...", ipv6 = "..." } }`.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenyAddresses {
    #[serde(default)]
    pub ipv4: Option<std::net::Ipv4Addr>,
    #[serde(default)]
    pub ipv6: Option<std::net::Ipv6Addr>,
}

impl<'de> Deserialize<'de> for DenyMode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged, deny_unknown_fields)]
        enum Raw {
            /// `deny = "nx"`, `"zero"`, `"loopback"`, `"ip"`.
            Name(String),
            /// `deny = { ip = { ipv4 = "...", ipv6 = "..." } }`.
            Ip { ip: DenyAddresses },
        }

        match Raw::deserialize(deserializer)? {
            Raw::Name(name) => match name.to_ascii_lowercase().as_str() {
                "nx" | "nxdomain" => Ok(DenyMode::Nx),
                "zero" => Ok(DenyMode::Zero),
                "loopback" | "loop" => Ok(DenyMode::Loopback),
                "ip" => Ok(DenyMode::IpEntry),
                other => Err(serde::de::Error::custom(format!(
                    "unknown deny mode {other:?}; expected nx, zero, loopback or ip"
                ))),
            },
            Raw::Ip { ip } => Ok(DenyMode::Ip {
                ipv4: ip.ipv4,
                ipv6: ip.ipv6,
            }),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    #[serde(default)]
    pub ipv4: Option<IpSpec>,
    #[serde(default)]
    pub ipv6: Option<IpSpec>,
    #[serde(default)]
    pub dot: Option<DotSpec>,
    #[serde(default)]
    pub doq: Option<DotSpec>,
    #[serde(default)]
    pub doh: Option<DohSpec>,
    #[serde(default)]
    pub doh3: Option<DohSpec>,
    /// Transport preference for this table, e.g. `[ "doq", "dot", "doh", "ipv6", "ipv4" ]`.
    /// Transports that are configured but not listed are appended afterwards.
    #[serde(default)]
    pub order: Option<Vec<TransportKind>>,
    /// If set, this upstream is only used for these domains (and their subdomains).
    #[serde(default)]
    pub domains: Vec<String>,
    /// Default port for transports in this table.
    #[serde(default)]
    pub port: Option<u16>,
}

/// One kind of upstream transport, as used by the per-table `order` list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
    Ipv4,
    Ipv6,
    Dot,
    Doq,
    Doh,
    Doh3,
}

impl std::fmt::Display for TransportKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            TransportKind::Ipv4 => "ipv4",
            TransportKind::Ipv6 => "ipv6",
            TransportKind::Dot => "dot",
            TransportKind::Doq => "doq",
            TransportKind::Doh => "doh",
            TransportKind::Doh3 => "doh3",
        };
        f.write_str(name)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum IpSpec {
    List(Vec<IpAddr>),
    Detailed {
        #[serde(alias = "ips", alias = "list")]
        addresses: Vec<IpAddr>,
        #[serde(default)]
        port: Option<u16>,
    },
}

impl IpSpec {
    fn parts(&self, table_port: Option<u16>, default_port: u16) -> (Vec<IpAddr>, u16) {
        match self {
            IpSpec::List(addresses) => (addresses.clone(), table_port.unwrap_or(default_port)),
            IpSpec::Detailed { addresses, port } => (
                addresses.clone(),
                port.or(table_port).unwrap_or(default_port),
            ),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum DotSpec {
    /// `dot = "dns.example.com"` / `doq = "dns.example.com"`, optionally with
    /// an explicit port.
    Host(String),
    Detailed {
        #[serde(alias = "name", alias = "address")]
        host: String,
        #[serde(default)]
        port: Option<u16>,
    },
}

impl DotSpec {
    fn parts(&self, table_port: Option<u16>, default_port: u16) -> (String, u16) {
        let (raw_host, explicit_port) = match self {
            DotSpec::Host(value) => (value.clone(), None),
            DotSpec::Detailed { host, port } => (host.clone(), *port),
        };

        let (host, embedded_port) = split_host_port(&raw_host);
        let port = explicit_port
            .or(embedded_port)
            .or(table_port)
            .unwrap_or(default_port);
        (host, port)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum DohSpec {
    /// `doh = "https://cloudflare-dns.com/dns-query"`.
    Url(String),
    Detailed {
        #[serde(alias = "address")]
        url: String,
        #[serde(default)]
        port: Option<u16>,
    },
}

impl DohSpec {
    fn url_with_port(&self, table_port: Option<u16>) -> Result<Url> {
        let (raw, port) = match self {
            DohSpec::Url(raw) => (raw, None),
            DohSpec::Detailed { url, port } => (url, *port),
        };

        let mut url = Url::parse(raw).with_context(|| format!("invalid DoH URL {raw:?}"))?;
        if url.scheme() != "https" {
            bail!("DoH URL {raw:?} must use https");
        }
        if url.has_host() {
            // Keep an explicit port from the URL, otherwise apply the configured
            // port.  443 is already the default for https and needs no change.
            if url.port().is_none() {
                if let Some(port) = port.or(table_port) {
                    if url.scheme() != "https" || port != DEFAULT_DOH_PORT {
                        url.set_port(Some(port))
                            .map_err(|_| anyhow::anyhow!("cannot set port on DoH URL"))?;
                    }
                }
            }
        } else {
            bail!("DoH URL {raw:?} has no host");
        }

        Ok(url)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Upstream {
    pub transport: Transport,
    /// Empty means this upstream handles every domain.
    pub domains: Vec<String>,
    /// The `[dns.N]` table this endpoint came from (for logging).
    pub table: String,
}

impl Upstream {
    pub fn applies_to(&self, name: &str) -> bool {
        self.domains.is_empty()
            || self
                .domains
                .iter()
                .any(|domain| domain_matches(domain, name))
    }

    pub fn is_domain_specific(&self) -> bool {
        !self.domains.is_empty()
    }
}

#[derive(Clone, PartialEq)]
pub enum Transport {
    /// Plain DNS over UDP, with a TCP retry when the response is truncated.
    Udp { address: std::net::SocketAddr },
    /// DNS over TLS.  `hints` are the plain addresses of the same table, used
    /// before falling back to system resolution of `host`.
    Dot {
        host: String,
        port: u16,
        hints: Vec<IpAddr>,
    },
    /// DNS over QUIC (RFC 9250).  `hints` follow the same rules as DoT.
    Doq {
        host: String,
        port: u16,
        hints: Vec<IpAddr>,
    },
    /// DNS over HTTPS (RFC 8484), POST with `application/dns-message`.
    Doh { url: Url, hints: Vec<IpAddr> },
    /// DNS over HTTPS/3 (RFC 9114), POST with `application/dns-message`.
    Doh3 { url: Url, hints: Vec<IpAddr> },
}

impl std::fmt::Debug for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Transport::Udp { address } => f.debug_struct("Udp").field("address", address).finish(),
            Transport::Dot { host, port, hints } => f
                .debug_struct("Dot")
                .field("host", host)
                .field("port", port)
                .field("hints", hints)
                .finish(),
            Transport::Doq { host, port, hints } => f
                .debug_struct("Doq")
                .field("host", host)
                .field("port", port)
                .field("hints", hints)
                .finish(),
            Transport::Doh { url, hints } => f
                .debug_struct("Doh")
                .field("url", &url.as_str())
                .field("hints", hints)
                .finish(),
            Transport::Doh3 { url, hints } => f
                .debug_struct("Doh3")
                .field("url", &url.as_str())
                .field("hints", hints)
                .finish(),
        }
    }
}

/// Lower-case a domain pattern and remove one trailing dot.
pub fn normalize_domain(domain: &str) -> Result<String> {
    let mut domain = domain.trim().to_ascii_lowercase();
    while domain.ends_with('.') {
        domain.pop();
    }
    if domain.is_empty() {
        bail!("empty domain pattern");
    }

    let bare = domain.strip_prefix("*.").unwrap_or(&domain);
    let bare = bare.strip_prefix('.').unwrap_or(bare);
    if bare.is_empty()
        || bare.len() > 253
        || bare.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
    {
        bail!("invalid domain pattern {domain:?}");
    }

    Ok(domain)
}

/// Match `pattern` against a query name.  A bare pattern matches itself and
/// every subdomain; `*.example.com` requires at least one extra label.
pub fn domain_matches(pattern: &str, name: &str) -> bool {
    let name = name.trim_end_matches('.');
    let pattern = pattern.trim_end_matches('.');

    if let Some(suffix) = pattern.strip_prefix("*.") {
        return name.len() > suffix.len()
            && name.ends_with(suffix)
            && name.as_bytes()[name.len() - suffix.len() - 1] == b'.';
    }

    let pattern = pattern.strip_prefix('.').unwrap_or(pattern);
    name == pattern
        || (name.len() > pattern.len()
            && name.ends_with(pattern)
            && name.as_bytes()[name.len() - pattern.len() - 1] == b'.')
}

fn split_host_port(value: &str) -> (String, Option<u16>) {
    if let Ok(address) = value.parse::<std::net::SocketAddr>() {
        return (address.ip().to_string(), Some(address.port()));
    }
    if let Ok(address) = value.parse::<IpAddr>() {
        return (address.to_string(), None);
    }

    // Bracketed IPv6 literal, with or without a port.
    if let Some(rest) = value.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|port| port.parse::<u16>().ok());
            return (host.to_string(), port);
        }
    }

    // A single colon separates host and port; more than one means a bare IPv6
    // literal without a port.
    if value.matches(':').count() == 1 {
        if let Some((host, port)) = value.rsplit_once(':') {
            if let Ok(port) = port.parse::<u16>() {
                return (host.to_string(), Some(port));
            }
        }
    }

    (value.to_string(), None)
}

fn normalize_dot_host(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> DnsConfig {
        toml::from_str(text).unwrap()
    }

    fn describe(upstreams: &[Upstream]) -> Vec<String> {
        upstreams
            .iter()
            .map(|upstream| match &upstream.transport {
                Transport::Udp { address } if address.is_ipv4() => format!("ipv4:{address}"),
                Transport::Udp { address } => format!("ipv6:{address}"),
                Transport::Dot { host, port, .. } => format!("dot:{host}:{port}"),
                Transport::Doq { host, port, .. } => format!("doq:{host}:{port}"),
                Transport::Doh { url, .. } => format!("doh:{url}"),
                Transport::Doh3 { url, .. } => format!("doh3:{url}"),
            })
            .collect()
    }

    const TABLE: &str = r#"
["2"]
ipv4 = [ "1.1.1.1", "1.0.0.1" ]
ipv6 = [ "2606:4700:4700::1111", "2606:4700:4700::1001" ]
dot = "cloudflare-dns.com"
doh = "https://cloudflare-dns.com/dns-query"
"#;

    #[test]
    fn defaults_to_secure_transports_first() {
        let upstreams = parse(TABLE).build_upstreams().unwrap();
        assert_eq!(
            describe(&upstreams),
            vec![
                "dot:cloudflare-dns.com:853".to_string(),
                "doh:https://cloudflare-dns.com/dns-query".to_string(),
                "ipv6:[2606:4700:4700::1111]:53".to_string(),
                "ipv6:[2606:4700:4700::1001]:53".to_string(),
                "ipv4:1.1.1.1:53".to_string(),
                "ipv4:1.0.0.1:53".to_string(),
            ]
        );
    }

    #[test]
    fn secure_transports_use_same_table_addresses_as_hints() {
        let upstreams = parse(TABLE).build_upstreams().unwrap();

        let Transport::Dot { hints, .. } = &upstreams[0].transport else {
            panic!("first endpoint should be DoT");
        };
        assert_eq!(
            hints,
            &vec![
                "2606:4700:4700::1111".parse::<IpAddr>().unwrap(),
                "2606:4700:4700::1001".parse::<IpAddr>().unwrap(),
                "1.1.1.1".parse::<IpAddr>().unwrap(),
                "1.0.0.1".parse::<IpAddr>().unwrap(),
            ]
        );

        let Transport::Doh { hints, .. } = &upstreams[1].transport else {
            panic!("second endpoint should be DoH");
        };
        assert_eq!(hints.len(), 4);
    }

    #[test]
    fn honours_explicit_order_and_appends_the_rest() {
        let upstreams = parse(
            r#"
["2"]
order = [ "ipv4", "doh" ]
ipv4 = [ "1.1.1.1" ]
ipv6 = [ "2606:4700:4700::1111" ]
dot = "cloudflare-dns.com"
doh = "https://cloudflare-dns.com/dns-query"
"#,
        )
        .build_upstreams()
        .unwrap();

        assert_eq!(
            describe(&upstreams),
            vec![
                "ipv4:1.1.1.1:53".to_string(),
                "doh:https://cloudflare-dns.com/dns-query".to_string(),
                "dot:cloudflare-dns.com:853".to_string(),
                "ipv6:[2606:4700:4700::1111]:53".to_string(),
            ]
        );

        let Transport::Dot { hints, .. } = &upstreams[2].transport else {
            panic!("third endpoint should be DoT");
        };
        assert_eq!(
            hints,
            &vec![
                "1.1.1.1".parse::<IpAddr>().unwrap(),
                "2606:4700:4700::1111".parse::<IpAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn parses_doq_upstreams() {
        let upstreams = parse(
            r#"
["2"]
order = [ "doq" ]
ipv4 = [ "1.1.1.1" ]
doq = "cloudflare-dns.com"
"#,
        )
        .build_upstreams()
        .unwrap();

        assert_eq!(
            describe(&upstreams),
            vec![
                "doq:cloudflare-dns.com:853".to_string(),
                "ipv4:1.1.1.1:53".to_string(),
            ]
        );
        let Transport::Doq { port, hints, .. } = &upstreams[0].transport else {
            panic!("first endpoint should be DoQ");
        };
        assert_eq!(*port, DEFAULT_DOQ_PORT);
        assert_eq!(hints, &vec!["1.1.1.1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn rejects_duplicate_order_entries() {
        let config = parse(
            r#"
["2"]
order = [ "doh", "doh" ]
ipv4 = [ "1.1.1.1" ]
doh = "https://cloudflare-dns.com/dns-query"
"#,
        );
        let error = config.build_upstreams().unwrap_err().to_string();
        assert!(error.contains("more than once"), "{error}");
    }

    #[test]
    fn rejects_empty_order() {
        let config = parse(
            r#"
["2"]
order = []
ipv4 = [ "1.1.1.1" ]
"#,
        );
        let error = config.build_upstreams().unwrap_err().to_string();
        assert!(error.contains("must not be empty"), "{error}");
    }

    #[derive(Deserialize)]
    struct DenyHolder {
        deny: DenyMode,
    }

    fn deny_mode(text: &str) -> DenyMode {
        toml::from_str::<DenyHolder>(text).unwrap().deny
    }

    #[test]
    fn parses_deny_policies() {
        assert_eq!(deny_mode("deny = 'nx'"), DenyMode::Nx);
        assert_eq!(deny_mode("deny = 'nxdomain'"), DenyMode::Nx);
        assert_eq!(deny_mode("deny = 'zero'"), DenyMode::Zero);
        assert_eq!(deny_mode("deny = 'loopback'"), DenyMode::Loopback);
        assert_eq!(deny_mode("deny = 'loop'"), DenyMode::Loopback);
        assert_eq!(deny_mode("deny = 'ip'"), DenyMode::IpEntry);
        assert_eq!(
            deny_mode("deny = { ip = { ipv4 = '10.0.0.1', ipv6 = 'fd00::1' } }"),
            DenyMode::Ip {
                ipv4: Some("10.0.0.1".parse().unwrap()),
                ipv6: Some("fd00::1".parse().unwrap()),
            }
        );
        assert_eq!(
            deny_mode("deny = { ip = { ipv4 = '10.0.0.1' } }"),
            DenyMode::Ip {
                ipv4: Some("10.0.0.1".parse().unwrap()),
                ipv6: None,
            }
        );
    }

    #[test]
    fn rejects_unknown_deny_mode() {
        assert!(toml::from_str::<DenyHolder>("deny = 'nope'").is_err());
    }

    #[test]
    fn rejects_empty_ip_deny() {
        let config: Config = toml::from_str(
            r#"
[dns]
deny = { ip = {} }

[dns.1]
ipv4 = [ "1.1.1.1" ]
"#,
        )
        .unwrap();
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("deny.ip must specify"), "{error}");
    }

    #[test]
    fn dot_and_doh_default_to_the_server_addresses() {
        let server: ServerConfig = toml::from_str(
            r#"
address = [ "192.0.2.1", "2001:db8::1" ]
port = 5353

[dot]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"

[doq]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"

[doh]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"
"#,
        )
        .unwrap();

        let dot = server.dot.as_ref().unwrap();
        assert_eq!(dot.port, DEFAULT_DOT_PORT);
        assert_eq!(dot.listen_addresses(&server), &server.address);

        let doq = server.doq.as_ref().unwrap();
        assert_eq!(doq.port, DEFAULT_DOQ_PORT);
        assert_eq!(doq.listen_addresses(&server), &server.address);
        assert_eq!(
            server.max_connections_per_ip,
            DEFAULT_MAX_CONNECTIONS_PER_IP
        );

        let doh = server.doh.as_ref().unwrap();
        assert_eq!(doh.port, DEFAULT_DOH_PORT);
        assert_eq!(doh.path, "/dns-query");
        assert_eq!(doh.listen_addresses(&server), &server.address);
    }

    #[test]
    fn dot_and_doh_can_override_the_addresses() {
        let server: ServerConfig = toml::from_str(
            r#"
address = [ "127.0.0.1" ]

[dot]
address = [ "10.0.0.1" ]
port = 8853
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"

[doh]
address = [ "10.0.0.2" ]
port = 8443
path = "/custom"
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"
"#,
        )
        .unwrap();

        let dot = server.dot.as_ref().unwrap();
        assert_eq!(dot.port, 8853);
        assert_eq!(dot.listen_addresses(&server)[0].to_string(), "10.0.0.1");

        let doh = server.doh.as_ref().unwrap();
        assert_eq!(doh.port, 8443);
        assert_eq!(doh.path, "/custom");
        assert_eq!(doh.listen_addresses(&server)[0].to_string(), "10.0.0.2");
    }

    #[test]
    fn rejects_a_relative_doh_path() {
        let config: Config = toml::from_str(
            r#"
[server.doh]
path = "dns-query"
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"

[dns.1]
ipv4 = [ "1.1.1.1" ]
"#,
        )
        .unwrap();
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("path must start with '/'"), "{error}");
    }

    #[test]
    fn requires_tls_files_for_enabled_listeners() {
        let config: Config = toml::from_str(
            r#"
[server.dot]
port = 8853

[dns.1]
ipv4 = [ "1.1.1.1" ]
"#,
        )
        .unwrap();
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("cert is required"), "{error}");
    }

    #[test]
    fn reports_missing_tls_certificates() {
        let config: Config = toml::from_str(
            r#"
[server.doh]
cert = "/nonexistent/dnscacher-cert.pem"
key = "/nonexistent/dnscacher-key.pem"

[dns.1]
ipv4 = [ "1.1.1.1" ]
"#,
        )
        .unwrap();
        let error = config.validate().unwrap_err().to_string();
        assert!(
            error.contains("invalid [server.doh] TLS configuration"),
            "{error}"
        );
    }

    #[test]
    fn validates_rate_limit_settings() {
        let config: Config = toml::from_str(
            r#"
[server.rate_limit]
qps = 10

[dns.1]
ipv4 = [ "1.1.1.1" ]
"#,
        )
        .unwrap();
        assert!(config.validate().is_ok());
        assert_eq!(config.server.rate_limit.effective_burst(), 10);

        let config: Config = toml::from_str(
            r#"
[server.rate_limit]
qps = 10
burst = 25

[dns.1]
ipv4 = [ "1.1.1.1" ]
"#,
        )
        .unwrap();
        assert!(config.validate().is_ok());
        assert_eq!(config.server.rate_limit.effective_burst(), 25);

        let config: Config = toml::from_str(
            r#"
[server.rate_limit]
qps = 0
burst = 25

[dns.1]
ipv4 = [ "1.1.1.1" ]
"#,
        )
        .unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn parses_and_matches_cidr_networks() {
        let v4: IpNet = "192.0.2.0/24".parse().unwrap();
        assert!(v4.contains("192.0.2.1".parse().unwrap()));
        assert!(!v4.contains("192.0.3.1".parse().unwrap()));
        assert!(
            (!"192.0.2.1"
                .parse::<IpNet>()
                .unwrap()
                .contains("192.0.2.2".parse().unwrap()))
        );

        let v6: IpNet = "2001:db8::/32".parse().unwrap();
        assert!(v6.contains("2001:db8::1".parse().unwrap()));
        assert!(!v6.contains("2001:db9::1".parse().unwrap()));
        assert!("10.0.0.0/33".parse::<IpNet>().is_err());
        assert!("2001:db8::/129".parse::<IpNet>().is_err());
    }

    #[test]
    fn access_lists_deny_before_allow() {
        let config: AccessConfig = toml::from_str(
            r#"
allow = [ "10.0.0.0/8", "2001:db8::/32", "127.0.0.1" ]
deny = [ "10.9.0.0/16" ]
"#,
        )
        .unwrap();

        assert!(config.allows("10.1.2.3".parse().unwrap()));
        assert!(!config.allows("10.9.2.3".parse().unwrap()));
        assert!(config.allows("2001:db8::1".parse().unwrap()));
        assert!(!config.allows("2001:db9::1".parse().unwrap()));
        assert!(config.allows("127.0.0.1".parse().unwrap()));
        // IPv4-mapped IPv6 peers match IPv4 entries.
        assert!(config.allows("::ffff:10.1.2.3".parse().unwrap()));

        let open: AccessConfig = toml::from_str("deny = [ \"192.0.2.0/24\" ]").unwrap();
        assert!(open.allows("198.51.100.1".parse().unwrap()));
        assert!(!open.allows("192.0.2.5".parse().unwrap()));
    }

    #[test]
    fn parses_strict_dnssec_and_rebinding_defaults() {
        let config: Config = toml::from_str(
            r#"
[dns]
dnssec = "strict"

[dns.1]
ipv4 = [ "1.1.1.1" ]
"#,
        )
        .unwrap();
        assert_eq!(config.dns.dnssec, DnssecMode::Strict);
        assert!(config.dns.rebinding);
        assert!(config
            .dns
            .rebinding_exceptions
            .iter()
            .any(|domain| domain == "home.arpa"));
        assert!(config.validate().is_ok());

        let config: Config = toml::from_str(
            r#"
[dns]
rebinding = true
rebinding_exceptions = [ "corp.example" ]

[dns.1]
ipv4 = [ "1.1.1.1" ]
"#,
        )
        .unwrap();
        assert_eq!(config.dns.rebinding_exceptions, vec!["corp.example"]);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn validates_global_rate_limit_and_upstream_limits() {
        let config: Config = toml::from_str(
            r#"
[server.rate_limit]
qps = 10
global_qps = 1
global_burst = 2
max_clients = 128

[dns]
max_upstream_global = 10
max_upstream_per_client = 2

[dns.1]
ipv4 = [ "1.1.1.1" ]
"#,
        )
        .unwrap();
        assert!(config.validate().is_ok());
        assert_eq!(config.server.rate_limit.effective_global_qps(), 1);
        assert_eq!(config.server.rate_limit.effective_global_burst(), 2);

        let config: Config = toml::from_str(
            r#"
[server.rate_limit]
qps = 0
global_qps = 10

[dns.1]
ipv4 = [ "1.1.1.1" ]
"#,
        )
        .unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn query_log_privacy_controls_redact_fields() {
        let peer = "192.0.2.1:5300".parse().unwrap();
        let full = QueryLogConfig {
            enabled: true,
            ..QueryLogConfig::default()
        };
        assert_eq!(full.client(peer), "192.0.2.1:5300");
        assert_eq!(full.name("example.com."), "example.com.");

        let redacted = QueryLogConfig {
            enabled: true,
            client_ips: false,
            query_names: false,
            ..QueryLogConfig::default()
        };
        assert_eq!(redacted.client(peer), "<redacted>");
        assert_eq!(redacted.name("example.com."), "<redacted>");

        let prefixed = QueryLogConfig {
            enabled: true,
            client_prefix_v4: Some(24),
            client_prefix_v6: Some(56),
            ..QueryLogConfig::default()
        };
        assert_eq!(prefixed.client(peer), "192.0.2.0");
        assert_eq!(
            prefixed.client("[2001:db8:abcd:1234::1]:5300".parse().unwrap()),
            "2001:db8:abcd:1200::"
        );

        // Disabled by default: sensitive fields are redacted.
        let disabled = QueryLogConfig::default();
        assert_eq!(disabled.client(peer), "<redacted>");
        assert_eq!(disabled.name("example.com."), "<redacted>");
    }

    #[test]
    fn parses_doh3_upstreams() {
        let upstreams = parse(
            r#"
["1"]
doh3 = "https://dns.google/dns-query"
ipv4 = [ "8.8.8.8" ]
"#,
        )
        .build_upstreams()
        .unwrap();
        assert_eq!(
            describe(&upstreams),
            vec![
                "doh3:https://dns.google/dns-query".to_string(),
                "ipv4:8.8.8.8:53".to_string(),
            ]
        );

        let dns = parse(
            r#"
["1"]
doh3 = "http://dns.google/dns-query"
"#,
        );
        assert!(dns.build_upstreams().is_err());
    }

    #[test]
    fn parses_doh3_listener_defaults() {
        let config: Config = toml::from_str(
            r#"
[server.doh3]
cert = "/tmp/cert.pem"
key = "/tmp/key.pem"

[dns.1]
ipv4 = [ "1.1.1.1" ]
"#,
        )
        .unwrap();
        let doh3 = config.server.doh3.as_ref().unwrap();
        assert_eq!(doh3.port, DEFAULT_DOH_PORT);
        assert_eq!(doh3.path, "/dns-query");
        assert_eq!(
            doh3.max_concurrent_streams,
            DEFAULT_DOH_MAX_CONCURRENT_STREAMS
        );
        assert_eq!(doh3.request_timeout, DEFAULT_DOH_REQUEST_TIMEOUT_SECS);
        assert_eq!(doh3.connection_timeout, DEFAULT_DOH_CONNECTION_TIMEOUT_SECS);
    }

    #[test]
    fn rejects_plaintext_doh_urls() {
        let dns = parse(
            r#"
["1"]
doh = "http://dns.google/dns-query"
"#,
        );
        assert!(dns.build_upstreams().is_err());
    }

    #[test]
    fn secure_defaults_are_enforced() {
        let config: Config = toml::from_str(
            r#"
[dns.1]
ipv4 = [ "1.1.1.1" ]
"#,
        )
        .unwrap();
        assert_eq!(config.dns.dnssec, DnssecMode::Enforce);
        assert!(config.dns.rebinding);
        assert_eq!(config.cache.max_bytes, DEFAULT_CACHE_MAX_BYTES);
    }
}
