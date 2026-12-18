//! UDP/TCP DNS front-end and request processing.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use base64::{
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use bytes::{Buf, Bytes};
use hickory_proto::{
    dnssec::rdata::DNSSECRData,
    op::{Edns, Message, OpCode, ResponseCode},
    rr::{
        rdata::{A, AAAA, CNAME, PTR, SOA},
        DNSClass, Name, RData, Record, RecordType,
    },
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::Incoming,
    header::{ALLOW, CONTENT_TYPE},
    service::service_fn,
    Method, Request, Response, StatusCode,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder as HttpBuilder,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    sync::{watch, Semaphore},
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, trace, warn};

use crate::{
    cache::{now_unix, CacheKey, DnsCache},
    config::{
        DenyMode, DnssecMode, LimitsConfig, QueryLogConfig, RateLimitConfig,
        ServerConfig as ServerSettings,
    },
    hosts::{Addresses, HostsStore},
    rules::{Rewrite, RulesStore},
    upstream::{ResolvedAnswer, Resolver},
};

const HOSTS_TTL: u32 = 60;
const DENY_TTL: u32 = 60;
const REWRITE_TTL: u32 = 60;
const SERVER_EDNS_PAYLOAD: u16 = 1232;
const MAX_UDP_PAYLOAD: u16 = 1232;
const MAX_UDP_IN_FLIGHT: usize = 1024;
const MAX_DOQ_IN_FLIGHT: usize = 1024;
const MAX_DOH3_IN_FLIGHT: usize = 1024;
const MAX_TCP_CONNECTIONS: usize = 1024;
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const DOT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const DOQ_STREAM_TIMEOUT: Duration = Duration::from_secs(30);
const DOQ_NO_ERROR: u32 = 0;
const DOQ_INTERNAL_ERROR: u32 = 1;
const DOQ_PROTOCOL_ERROR: u32 = 2;
const DOQ_EXCESSIVE_LOAD: u32 = 4;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DOH_MAX_BODY: usize = u16::MAX as usize;
const DOH_MAX_URI_BYTES: usize = 8 * 1024;
const DOH_MAX_ENCODED_DNS: usize = (DOH_MAX_BODY / 3 + 1) * 4 + 4;
const DOH_MAX_HEADER_BYTES: usize = 16 * 1024;
const DOH_DEFAULT_MAX_CONCURRENT_STREAMS: u32 = 100;
const DNS_MESSAGE_MEDIA_TYPE: &str = "application/dns-message";

macro_rules! query_debug {
    ($state:expr, $($arg:tt)*) => {
        if $state.query_log.enabled {
            debug!($($arg)*);
        }
    };
}

pub struct AppState {
    pub cache: Arc<DnsCache>,
    pub resolver: Resolver,
    pub hosts: HostsStore,
    pub rules: RulesStore,
    pub dnssec: DnssecMode,
    pub deny: DenyMode,
    pub rate_limit: RateLimiter,
    pub rrl: ResponseRateLimiter,
    pub client_connections: ClientConnections,
    pub upstream_limits: UpstreamLimits,
    pub access: crate::config::AccessConfig,
    pub limits: LimitsConfig,
    pub query_log: QueryLogConfig,
    pub rebinding: bool,
    pub rebinding_exceptions: Vec<String>,
}

/// Caps simultaneous stream-oriented connections per client IP.  A single
/// address cannot occupy every TCP/DoT/DoH/DoQ slot.
pub struct ClientConnections {
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    limit: usize,
}

pub struct ClientConnectionGuard {
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
    tracked: bool,
}

impl ClientConnections {
    pub fn new(limit: usize) -> Self {
        Self {
            counts: Arc::new(Mutex::new(HashMap::new())),
            limit,
        }
    }

    pub fn try_acquire(&self, ip: IpAddr) -> Option<ClientConnectionGuard> {
        let ip = ip.to_canonical();
        let counts = self.counts.clone();
        if self.limit == 0 {
            return Some(ClientConnectionGuard {
                counts,
                ip,
                tracked: false,
            });
        }

        let mut counts = counts.lock().unwrap_or_else(|p| p.into_inner());
        let active = counts.entry(ip).or_insert(0);
        if *active >= self.limit {
            return None;
        }
        *active += 1;
        Some(ClientConnectionGuard {
            counts: self.counts.clone(),
            ip,
            tracked: true,
        })
    }
}

impl Drop for ClientConnectionGuard {
    fn drop(&mut self) {
        if !self.tracked {
            return;
        }
        let mut counts = self.counts.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(active) = counts.get_mut(&self.ip) {
            *active -= 1;
            if *active == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

const RATE_BUCKET_IDLE: Duration = Duration::from_secs(300);
const RATE_CLEANUP_INTERVAL: Duration = Duration::from_secs(60);

struct RateBucket {
    tokens: f64,
    updated: Instant,
}

struct RateState {
    buckets: HashMap<IpAddr, RateBucket>,
    global: RateBucket,
    last_cleanup: Instant,
}

/// Token-bucket limiter applied independently to every client IP.  When the
/// per-client table is full, new clients share a global fallback bucket
/// instead of resetting everyone's allowance.
pub struct RateLimiter {
    state: Mutex<RateState>,
    qps: f64,
    burst: f64,
    global_qps: f64,
    global_burst: f64,
    max_clients: usize,
    enabled: bool,
}

impl RateLimiter {
    pub fn new(config: &RateLimitConfig) -> Self {
        let now = Instant::now();
        let global_burst = f64::from(config.effective_global_burst());
        Self {
            state: Mutex::new(RateState {
                buckets: HashMap::new(),
                global: RateBucket {
                    tokens: global_burst,
                    updated: now,
                },
                last_cleanup: now,
            }),
            qps: f64::from(config.qps),
            burst: f64::from(config.effective_burst()),
            global_qps: f64::from(config.effective_global_qps()),
            global_burst,
            max_clients: config.max_clients.max(1),
            enabled: config.enabled(),
        }
    }

    /// Consume one token for `client`.  Returns false when the client has
    /// exceeded its sustained rate and burst allowance.
    pub fn allow(&self, client: IpAddr) -> bool {
        if !self.enabled {
            return true;
        }
        let client = client.to_canonical();

        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());

        if now.duration_since(state.last_cleanup) >= RATE_CLEANUP_INTERVAL
            || state.buckets.len() >= self.max_clients
        {
            state
                .buckets
                .retain(|_, bucket| now.duration_since(bucket.updated) < RATE_BUCKET_IDLE);
            state.last_cleanup = now;
        }

        if let Some(bucket) = state.buckets.get_mut(&client) {
            return consume(bucket, self.qps, self.burst, now);
        }

        if state.buckets.len() < self.max_clients {
            let mut bucket = RateBucket {
                tokens: self.burst,
                updated: now,
            };
            let allowed = consume(&mut bucket, self.qps, self.burst, now);
            state.buckets.insert(client, bucket);
            return allowed;
        }

        // The per-client table is full of active entries.  Keep those
        // buckets and apply a shared fallback limit rather than clearing the
        // map (which would reset every client's allowance).
        consume(&mut state.global, self.global_qps, self.global_burst, now)
    }
}

fn consume(bucket: &mut RateBucket, qps: f64, burst: f64, now: Instant) -> bool {
    let elapsed = now.duration_since(bucket.updated).as_secs_f64();
    bucket.tokens = (bucket.tokens + elapsed * qps).min(burst);
    bucket.updated = now;
    if bucket.tokens >= 1.0 {
        bucket.tokens -= 1.0;
        true
    } else {
        false
    }
}

const RRL_MAX_BUCKETS: usize = 65_536;

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct RrlKey {
    network: IpAddr,
    name: String,
    query_type: u16,
}

struct RrlState {
    buckets: HashMap<RrlKey, RateBucket>,
    global: RateBucket,
    last_cleanup: Instant,
}

/// Response rate limiter for UDP answers.  Keys combine the client network,
/// query name and type, so spoofed-source amplification is limited while a
/// client can still retry over TCP for the full answer.
pub struct ResponseRateLimiter {
    state: Mutex<RrlState>,
    qps: f64,
    burst: f64,
    enabled: bool,
}

impl ResponseRateLimiter {
    pub fn new(config: &RateLimitConfig) -> Self {
        let burst = f64::from(config.effective_rrl_burst());
        let now = Instant::now();
        Self {
            state: Mutex::new(RrlState {
                buckets: HashMap::new(),
                global: RateBucket {
                    tokens: burst,
                    updated: now,
                },
                last_cleanup: now,
            }),
            qps: f64::from(config.rrl_qps),
            burst,
            enabled: config.rrl_enabled(),
        }
    }

    pub fn allow(&self, client: IpAddr, name: &str, query_type: u16) -> bool {
        if !self.enabled {
            return true;
        }
        let client = client.to_canonical();
        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());

        if now.duration_since(state.last_cleanup) >= RATE_CLEANUP_INTERVAL
            || state.buckets.len() >= RRL_MAX_BUCKETS
        {
            state
                .buckets
                .retain(|_, bucket| now.duration_since(bucket.updated) < RATE_BUCKET_IDLE);
            // If eviction of idle buckets was not enough, make room by dropping
            // a slice of the entries.  Unlike a single shared global bucket,
            // this keeps new clients on their own buckets and prevents one
            // spoofed-source flood from throttling everyone.
            if state.buckets.len() >= RRL_MAX_BUCKETS {
                let target = RRL_MAX_BUCKETS.saturating_mul(7) / 8;
                let victims: Vec<RrlKey> = state
                    .buckets
                    .keys()
                    .take(state.buckets.len().saturating_sub(target).max(1))
                    .cloned()
                    .collect();
                for victim in victims {
                    state.buckets.remove(&victim);
                }
            }
            state.last_cleanup = now;
        }

        let key = RrlKey {
            network: rrl_network(client),
            name: name.to_ascii_lowercase(),
            query_type,
        };
        if let Some(bucket) = state.buckets.get_mut(&key) {
            return consume(bucket, self.qps, self.burst, now);
        }
        if state.buckets.len() < RRL_MAX_BUCKETS {
            let mut bucket = RateBucket {
                tokens: self.burst,
                updated: now,
            };
            let allowed = consume(&mut bucket, self.qps, self.burst, now);
            state.buckets.insert(key, bucket);
            return allowed;
        }
        consume(&mut state.global, self.qps, self.burst, now)
    }
}

fn rrl_network(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(address) => IpAddr::V4(Ipv4Addr::from(u32::from(address) & !0xff)),
        IpAddr::V6(address) => {
            // /56: keep the top 56 bits.
            IpAddr::V6(Ipv6Addr::from(u128::from(address) & !((1u128 << 72) - 1)))
        }
    }
}

/// Caps simultaneous upstream resolutions globally and per client.  A permit
/// is held for one client query, covering every upstream attempt and any
/// DNSSEC validation lookups it triggers.
type ClientCounts = Arc<Mutex<HashMap<IpAddr, usize>>>;

pub struct UpstreamLimits {
    global: Option<Arc<Semaphore>>,
    per_client: ClientCounts,
    per_client_limit: usize,
}

pub struct UpstreamGuard {
    _global: Option<tokio::sync::OwnedSemaphorePermit>,
    per_client: Option<(ClientCounts, IpAddr)>,
}

impl UpstreamLimits {
    pub fn new(global_limit: usize, per_client_limit: usize) -> Self {
        Self {
            global: (global_limit > 0).then(|| Arc::new(Semaphore::new(global_limit))),
            per_client: Arc::new(Mutex::new(HashMap::new())),
            per_client_limit,
        }
    }

    pub fn try_acquire(&self, client: IpAddr) -> Option<UpstreamGuard> {
        let client = client.to_canonical();
        let global = match &self.global {
            Some(semaphore) => Some(semaphore.clone().try_acquire_owned().ok()?),
            None => None,
        };

        if self.per_client_limit == 0 {
            return Some(UpstreamGuard {
                _global: global,
                per_client: None,
            });
        }

        let mut counts = self.per_client.lock().unwrap_or_else(|p| p.into_inner());
        let active = counts.entry(client).or_insert(0);
        if *active >= self.per_client_limit {
            return None;
        }
        *active += 1;
        Some(UpstreamGuard {
            _global: global,
            per_client: Some((self.per_client.clone(), client)),
        })
    }
}

impl Drop for UpstreamGuard {
    fn drop(&mut self) {
        let Some((counts, client)) = self.per_client.take() else {
            return;
        };
        let mut counts = counts.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(active) = counts.get_mut(&client) {
            *active -= 1;
            if *active == 0 {
                counts.remove(&client);
            }
        }
    }
}

/// Bind every configured address and start serving.  Returns the tasks so the
/// caller can abort them during shutdown.
pub async fn start(
    state: Arc<AppState>,
    settings: &ServerSettings,
    shutdown: watch::Receiver<bool>,
) -> Result<Vec<JoinHandle<()>>> {
    let mut all_addresses: Vec<IpAddr> = settings.address.clone();
    for addresses in [
        settings
            .dot
            .as_ref()
            .map(|dot| dot.listen_addresses(settings)),
        settings
            .doq
            .as_ref()
            .map(|doq| doq.listen_addresses(settings)),
        settings
            .doh
            .as_ref()
            .map(|doh| doh.listen_addresses(settings)),
        settings
            .doh3
            .as_ref()
            .map(|doh3| doh3.listen_addresses(settings)),
    ]
    .into_iter()
    .flatten()
    {
        all_addresses.extend(addresses.iter().copied());
    }
    let public_listener = all_addresses.iter().any(|address| !address.is_loopback());
    if public_listener && !settings.rate_limit.enabled() {
        warn!(
            "rate limiting is disabled on a non-loopback listener; enable [server.rate_limit] for public deployments"
        );
    }
    if public_listener && settings.access.allow.is_empty() && settings.access.deny.is_empty() {
        warn!(
            "no [server.access] filter is configured on a non-loopback listener; use a firewall or an allowlist for public deployments"
        );
    }
    if public_listener && state.dnssec == DnssecMode::Allow {
        warn!(
            "dnssec=allow does not validate locally; use enforce or strict for a public validating resolver"
        );
    }
    if state.rebinding && deny_mode_uses_private_address(state.deny) {
        warn!(
            "rebinding protection is enabled; upstream null answers will not be rewritten to the configured private/loopback deny address"
        );
    }

    let mut handles = Vec::new();
    let mut bound_plain = false;

    for address in &settings.address {
        let socket_address = SocketAddr::new(*address, settings.port);

        match UdpSocket::bind(socket_address).await {
            Ok(socket) => {
                bound_plain = true;
                info!(%socket_address, "listening on UDP");
                handles.push(tokio::spawn(udp_loop(
                    state.clone(),
                    Arc::new(socket),
                    shutdown.clone(),
                )));
            }
            Err(error) => {
                warn!(%socket_address, %error, "failed to bind UDP socket");
            }
        }

        match TcpListener::bind(socket_address).await {
            Ok(listener) => {
                bound_plain = true;
                info!(%socket_address, "listening on TCP");
                handles.push(tokio::spawn(tcp_loop(
                    state.clone(),
                    listener,
                    shutdown.clone(),
                )));
            }
            Err(error) => {
                warn!(%socket_address, %error, "failed to bind TCP listener");
            }
        }
    }

    if !bound_plain {
        bail!(
            "failed to bind any server address on port {} (are you root? try --port 5353)",
            settings.port
        );
    }

    if let Some(dot) = &settings.dot {
        let acceptor = TlsAcceptor::from(crate::tls::load_server_config(&dot.cert, &dot.key, &[])?);
        let mut bound_dot = false;
        for address in dot.listen_addresses(settings) {
            let socket_address = SocketAddr::new(*address, dot.port);
            match TcpListener::bind(socket_address).await {
                Ok(listener) => {
                    bound_dot = true;
                    info!(%socket_address, "listening on DNS over TLS");
                    handles.push(tokio::spawn(dot_loop(
                        state.clone(),
                        listener,
                        acceptor.clone(),
                        shutdown.clone(),
                    )));
                }
                Err(error) => {
                    warn!(%socket_address, %error, "failed to bind DoT listener");
                }
            }
        }
        if !bound_dot {
            bail!("failed to bind any DoT listener on port {}", dot.port);
        }
    }

    if let Some(doq) = &settings.doq {
        let config = crate::tls::load_quic_server_config(&doq.cert, &doq.key)?;
        let mut bound_doq = false;
        for address in doq.listen_addresses(settings) {
            let socket_address = SocketAddr::new(*address, doq.port);
            match quinn::Endpoint::server(config.clone(), socket_address) {
                Ok(endpoint) => {
                    bound_doq = true;
                    info!(%socket_address, "listening on DNS over QUIC");
                    handles.push(tokio::spawn(doq_loop(
                        state.clone(),
                        endpoint,
                        shutdown.clone(),
                    )));
                }
                Err(error) => {
                    warn!(%socket_address, %error, "failed to bind DoQ listener");
                }
            }
        }
        if !bound_doq {
            bail!("failed to bind any DoQ listener on port {}", doq.port);
        }
    }

    if let Some(doh) = &settings.doh {
        let acceptor = TlsAcceptor::from(crate::tls::load_server_config(
            &doh.cert,
            &doh.key,
            &[b"h2", b"http/1.1"],
        )?);
        let path = Arc::<str>::from(doh.path.as_str());
        let mut bound_doh = false;
        for address in doh.listen_addresses(settings) {
            let socket_address = SocketAddr::new(*address, doh.port);
            match TcpListener::bind(socket_address).await {
                Ok(listener) => {
                    bound_doh = true;
                    info!(%socket_address, path = %path, "listening on DNS over HTTPS");
                    handles.push(tokio::spawn(doh_loop(
                        state.clone(),
                        listener,
                        acceptor.clone(),
                        DohSettings {
                            path: path.clone(),
                            max_concurrent_streams: doh.max_concurrent_streams,
                            request_timeout: Duration::from_secs(doh.request_timeout),
                            connection_timeout: Duration::from_secs(doh.connection_timeout),
                        },
                        shutdown.clone(),
                    )));
                }
                Err(error) => {
                    warn!(%socket_address, %error, "failed to bind DoH listener");
                }
            }
        }
        if !bound_doh {
            bail!("failed to bind any DoH listener on port {}", doh.port);
        }
    }

    if let Some(doh3) = &settings.doh3 {
        let config =
            crate::tls::load_h3_server_config(&doh3.cert, &doh3.key, doh3.max_concurrent_streams)?;
        let path = Arc::<str>::from(doh3.path.as_str());
        let mut bound_doh3 = false;
        for address in doh3.listen_addresses(settings) {
            let socket_address = SocketAddr::new(*address, doh3.port);
            match quinn::Endpoint::server(config.clone(), socket_address) {
                Ok(endpoint) => {
                    bound_doh3 = true;
                    info!(%socket_address, path = %path, "listening on DNS over HTTPS/3");
                    handles.push(tokio::spawn(doh3_loop(
                        state.clone(),
                        endpoint,
                        path.clone(),
                        Duration::from_secs(doh3.request_timeout),
                        Duration::from_secs(doh3.connection_timeout),
                        shutdown.clone(),
                    )));
                }
                Err(error) => {
                    warn!(%socket_address, %error, "failed to bind DoH3 listener");
                }
            }
        }
        if !bound_doh3 {
            bail!("failed to bind any DoH3 listener on port {}", doh3.port);
        }
    }

    Ok(handles)
}

async fn udp_loop(
    state: Arc<AppState>,
    socket: Arc<UdpSocket>,
    mut shutdown: watch::Receiver<bool>,
) {
    let in_flight = Arc::new(Semaphore::new(MAX_UDP_IN_FLIGHT));
    let mut buffer = vec![0u8; usize::from(u16::MAX)];

    loop {
        tokio::select! {
            _ = shutdown_requested(&mut shutdown) => break,
            result = socket.recv_from(&mut buffer) => {
                let (length, peer) = match result {
                    Ok(value) => value,
                    Err(error) => {
                        warn!(%error, "UDP receive failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };

                if !state.access.allows(peer.ip()) {
                    query_debug!(state, peer = %state.query_log.client(peer), "dropping UDP query: client address is not allowed");
                    continue;
                }

                let permit = match in_flight.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        warn!(peer = %state.query_log.client(peer), "dropping UDP query: too many in-flight queries");
                        continue;
                    }
                };

                if !state.rate_limit.allow(peer.ip()) {
                    query_debug!(state, peer = %state.query_log.client(peer), "dropping UDP query: per-client rate limit exceeded");
                    continue;
                }

                let query = buffer[..length].to_vec();
                let state = state.clone();
                let socket = socket.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Some(response) = handle(&state, &query, peer, true).await {
                        if let Err(error) = socket.send_to(&response, peer).await {
                            debug!(peer = %state.query_log.client(peer), %error, "failed to send UDP response");
                        }
                    }
                });
            }
        }
    }
}

async fn tcp_loop(
    state: Arc<AppState>,
    listener: TcpListener,
    mut shutdown: watch::Receiver<bool>,
) {
    let connections = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));

    loop {
        tokio::select! {
            _ = shutdown_requested(&mut shutdown) => break,
            result = listener.accept() => {
                let (stream, peer) = match result {
                    Ok(value) => value,
                    Err(error) => {
                        warn!(%error, "TCP accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };

                if !state.access.allows(peer.ip()) {
                    debug!(peer = %state.query_log.client(peer), "dropping TCP connection: client address is not allowed");
                    continue;
                }

                let permit = match connections.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        warn!(peer = %state.query_log.client(peer), "dropping TCP connection: too many connections");
                        continue;
                    }
                };

                let Some(connection_guard) = state.client_connections.try_acquire(peer.ip()) else {
                    warn!(peer = %state.query_log.client(peer), "dropping TCP connection: per-client connection limit exceeded");
                    continue;
                };

                let state = state.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _connection_guard = connection_guard;
                    stream.set_nodelay(true).ok();
                    handle_tcp_connection(state, stream, peer, TCP_IDLE_TIMEOUT).await;
                });
            }
        }
    }
}

async fn dot_loop(
    state: Arc<AppState>,
    listener: TcpListener,
    acceptor: TlsAcceptor,
    mut shutdown: watch::Receiver<bool>,
) {
    let connections = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));

    loop {
        tokio::select! {
            _ = shutdown_requested(&mut shutdown) => break,
            result = listener.accept() => {
                let (stream, peer) = match result {
                    Ok(value) => value,
                    Err(error) => {
                        warn!(%error, "DoT accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };

                if !state.access.allows(peer.ip()) {
                    debug!(peer = %state.query_log.client(peer), "dropping DoT connection: client address is not allowed");
                    continue;
                }

                let permit = match connections.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        warn!(peer = %state.query_log.client(peer), "dropping DoT connection: too many connections");
                        continue;
                    }
                };

                let Some(connection_guard) = state.client_connections.try_acquire(peer.ip()) else {
                    warn!(peer = %state.query_log.client(peer), "dropping DoT connection: per-client connection limit exceeded");
                    continue;
                };

                let state = state.clone();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _connection_guard = connection_guard;
                    stream.set_nodelay(true).ok();
                    match timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                        Ok(Ok(stream)) => {
                            handle_tcp_connection(state, stream, peer, DOT_IDLE_TIMEOUT).await;
                        }
                        Ok(Err(error)) => debug!(peer = %state.query_log.client(peer), %error, "DoT handshake failed"),
                        Err(_) => debug!(peer = %state.query_log.client(peer), "DoT handshake timed out"),
                    }
                });
            }
        }
    }
}

async fn doq_loop(
    state: Arc<AppState>,
    endpoint: quinn::Endpoint,
    mut shutdown: watch::Receiver<bool>,
) {
    let connections = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));
    let in_flight = Arc::new(Semaphore::new(MAX_DOQ_IN_FLIGHT));

    loop {
        tokio::select! {
            _ = shutdown_requested(&mut shutdown) => break,
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else {
                    break;
                };
                let peer = incoming.remote_address();

                if !state.access.allows(peer.ip()) {
                    debug!(peer = %state.query_log.client(peer), "dropping DoQ connection: client address is not allowed");
                    incoming.refuse();
                    continue;
                }

                let permit = match connections.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        warn!(peer = %state.query_log.client(peer), "dropping DoQ connection: too many connections");
                        incoming.refuse();
                        continue;
                    }
                };

                let Some(connection_guard) = state.client_connections.try_acquire(peer.ip()) else {
                    warn!(peer = %state.query_log.client(peer), "dropping DoQ connection: per-client connection limit exceeded");
                    continue;
                };

                let state = state.clone();
                let in_flight = in_flight.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _connection_guard = connection_guard;
                    match timeout(TLS_HANDSHAKE_TIMEOUT, incoming).await {
                        Ok(Ok(connection)) => {
                            if !is_doq_connection(&connection) {
                                debug!(peer = %state.query_log.client(peer), "DoQ handshake did not negotiate the doq ALPN");
                                connection.close(
                                    quinn::VarInt::from_u32(DOQ_PROTOCOL_ERROR),
                                    b"doq ALPN required",
                                );
                                return;
                            }
                            handle_doq_connection(state, connection, peer, in_flight).await;
                        }
                        Ok(Err(error)) => debug!(peer = %state.query_log.client(peer), %error, "DoQ handshake failed"),
                        Err(_) => debug!(peer = %state.query_log.client(peer), "DoQ handshake timed out"),
                    }
                });
            }
        }
    }

    endpoint.close(quinn::VarInt::from_u32(DOQ_NO_ERROR), b"shutdown");
}

fn is_doq_connection(connection: &quinn::Connection) -> bool {
    has_alpn(connection, b"doq")
}

fn is_h3_connection(connection: &quinn::Connection) -> bool {
    has_alpn(connection, b"h3")
}

fn has_alpn(connection: &quinn::Connection, expected: &[u8]) -> bool {
    connection
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|data| data.protocol)
        .map(|protocol| protocol == expected)
        .unwrap_or(false)
}

async fn handle_doq_connection(
    state: Arc<AppState>,
    connection: quinn::Connection,
    peer: SocketAddr,
    in_flight: Arc<Semaphore>,
) {
    trace!(peer = %state.query_log.client(peer), "DoQ connection opened");

    loop {
        match connection.accept_bi().await {
            Ok((mut send, recv)) => {
                let permit = match in_flight.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        query_debug!(state, peer = %state.query_log.client(peer), "rejecting DoQ stream: too many in-flight queries");
                        let _ = send.reset(quinn::VarInt::from_u32(DOQ_EXCESSIVE_LOAD));
                        continue;
                    }
                };

                let state = state.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_doq_stream(state, send, recv, peer).await;
                });
            }
            Err(error) => {
                debug!(peer = %state.query_log.client(peer), %error, "DoQ connection closed");
                break;
            }
        }
    }

    trace!(peer = %state.query_log.client(peer), "DoQ connection closed");
}

async fn handle_doq_stream(
    state: Arc<AppState>,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    peer: SocketAddr,
) {
    let frame = match timeout(DOQ_STREAM_TIMEOUT, read_tcp_message(&mut recv)).await {
        Ok(Ok(Some(frame))) => frame,
        Ok(Ok(None)) => {
            let _ = send.reset(quinn::VarInt::from_u32(DOQ_PROTOCOL_ERROR));
            return;
        }
        Ok(Err(error)) => {
            query_debug!(state, peer = %state.query_log.client(peer), %error, "failed to read DoQ query");
            let _ = send.reset(quinn::VarInt::from_u32(DOQ_PROTOCOL_ERROR));
            return;
        }
        Err(_) => {
            query_debug!(state, peer = %state.query_log.client(peer), "DoQ stream timed out");
            let _ = send.reset(quinn::VarInt::from_u32(DOQ_PROTOCOL_ERROR));
            return;
        }
    };

    if !state.rate_limit.allow(peer.ip()) {
        query_debug!(state, peer = %state.query_log.client(peer), "rate limit exceeded; refusing DoQ query");
        match refused_response(&frame) {
            Some(refusal) => {
                if let Ok(Ok(())) =
                    timeout(DOQ_STREAM_TIMEOUT, write_tcp_message(&mut send, &refusal)).await
                {
                    let _ = send.finish();
                }
            }
            None => {
                let _ = send.reset(quinn::VarInt::from_u32(DOQ_EXCESSIVE_LOAD));
            }
        }
        return;
    }

    let Some(response) = handle(&state, &frame, peer, false).await else {
        let _ = send.reset(quinn::VarInt::from_u32(DOQ_PROTOCOL_ERROR));
        return;
    };
    if response.len() > usize::from(u16::MAX) {
        warn!(peer = %state.query_log.client(peer), "response too large for DoQ");
        let _ = send.reset(quinn::VarInt::from_u32(DOQ_INTERNAL_ERROR));
        return;
    }

    match timeout(DOQ_STREAM_TIMEOUT, write_tcp_message(&mut send, &response)).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            debug!(peer = %state.query_log.client(peer), %error, "failed to write DoQ response");
            return;
        }
        Err(_) => {
            query_debug!(state, peer = %state.query_log.client(peer), "DoQ response write timed out");
            return;
        }
    }
    let _ = send.finish();
}

struct DohSettings {
    path: Arc<str>,
    max_concurrent_streams: u32,
    request_timeout: Duration,
    connection_timeout: Duration,
}

async fn doh3_loop(
    state: Arc<AppState>,
    endpoint: quinn::Endpoint,
    path: Arc<str>,
    request_timeout: Duration,
    connection_timeout: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let connections = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));
    let in_flight = Arc::new(Semaphore::new(MAX_DOH3_IN_FLIGHT));

    loop {
        tokio::select! {
            _ = shutdown_requested(&mut shutdown) => break,
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else {
                    break;
                };
                let peer = incoming.remote_address();

                if !state.access.allows(peer.ip()) {
                    debug!(peer = %state.query_log.client(peer), "dropping DoH3 connection: client address is not allowed");
                    incoming.refuse();
                    continue;
                }

                let permit = match connections.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        warn!(peer = %state.query_log.client(peer), "dropping DoH3 connection: too many connections");
                        incoming.refuse();
                        continue;
                    }
                };

                let Some(connection_guard) = state.client_connections.try_acquire(peer.ip()) else {
                    warn!(peer = %state.query_log.client(peer), "dropping DoH3 connection: per-client connection limit exceeded");
                    incoming.refuse();
                    continue;
                };

                let state = state.clone();
                let path = path.clone();
                let in_flight = in_flight.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _connection_guard = connection_guard;
                    match timeout(TLS_HANDSHAKE_TIMEOUT, incoming).await {
                        Ok(Ok(connection)) => {
                            if !is_h3_connection(&connection) {
                                debug!(peer = %state.query_log.client(peer), "DoH3 handshake did not negotiate the h3 ALPN");
                                connection.close(
                                    quinn::VarInt::from_u32(DOQ_PROTOCOL_ERROR),
                                    b"h3 ALPN required",
                                );
                                return;
                            }
                            handle_doh3_connection(
                                state,
                                connection,
                                peer,
                                path,
                                request_timeout,
                                connection_timeout,
                                in_flight,
                            )
                            .await;
                        }
                        Ok(Err(error)) => debug!(peer = %state.query_log.client(peer), %error, "DoH3 handshake failed"),
                        Err(_) => debug!(peer = %state.query_log.client(peer), "DoH3 handshake timed out"),
                    }
                });
            }
        }
    }

    endpoint.close(quinn::VarInt::from_u32(DOQ_NO_ERROR), b"shutdown");
}

async fn handle_doh3_connection(
    state: Arc<AppState>,
    connection: quinn::Connection,
    peer: SocketAddr,
    path: Arc<str>,
    request_timeout: Duration,
    connection_timeout: Duration,
    in_flight: Arc<Semaphore>,
) {
    let mut h3_builder = h3::server::builder();
    h3_builder.max_field_section_size(DOH_MAX_HEADER_BYTES as u64);
    let mut h3_connection = match h3_builder
        .build(h3_quinn::Connection::new(connection.clone()))
        .await
    {
        Ok(connection) => connection,
        Err(error) => {
            debug!(peer = %state.query_log.client(peer), %error, "failed to establish HTTP/3 connection");
            connection.close(quinn::VarInt::from_u32(DOQ_PROTOCOL_ERROR), b"h3 error");
            return;
        }
    };

    let loop_result = timeout(connection_timeout, async {
        loop {
            match h3_connection.accept().await {
                Ok(Some(resolver)) => {
                    let permit = match in_flight.clone().try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => {
                            query_debug!(state, peer = %state.query_log.client(peer), "rejecting DoH3 request: too many in-flight requests");
                            tokio::spawn(async move {
                                if let Ok(Ok((_request, mut stream))) =
                                    timeout(request_timeout, resolver.resolve_request()).await
                                {
                                    let _ = send_h3_response(
                                        &mut stream,
                                        StatusCode::TOO_MANY_REQUESTS,
                                        "text/plain; charset=utf-8",
                                        b"too many in-flight requests\n",
                                    )
                                    .await;
                                }
                            });
                            continue;
                        }
                    };

                    let state = state.clone();
                    let path = path.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        match timeout(
                            request_timeout,
                            handle_doh3_request(&state, peer, &path, resolver),
                        )
                        .await
                        {
                            Ok(Ok(())) => {}
                            Ok(Err(error)) => debug!(peer = %state.query_log.client(peer), %error, "DoH3 request failed"),
                            Err(_) => query_debug!(state, peer = %state.query_log.client(peer), "DoH3 request timed out"),
                        }
                    });
                }
                Ok(None) => break,
                Err(error) => {
                    debug!(peer = %state.query_log.client(peer), %error, "DoH3 connection closed");
                    break;
                }
            }
        }
    })
    .await;

    if loop_result.is_err() {
        debug!(peer = %state.query_log.client(peer), "DoH3 connection timed out");
    }
    connection.close(quinn::VarInt::from_u32(DOQ_NO_ERROR), b"closed");
}

async fn handle_doh3_request<C>(
    state: &AppState,
    peer: SocketAddr,
    path: &str,
    resolver: h3::server::RequestResolver<C, Bytes>,
) -> Result<()>
where
    C: h3::quic::Connection<Bytes>,
    C::BidiStream: h3::quic::SendStream<Bytes> + h3::quic::RecvStream,
{
    let (request, mut stream) = resolver
        .resolve_request()
        .await
        .context("failed to read DoH3 request")?;
    let method = request.method().clone();
    let uri = request.uri().clone();
    let has_dns_content_type = request
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(|value| value.trim().eq_ignore_ascii_case(DNS_MESSAGE_MEDIA_TYPE))
        .unwrap_or(false);

    if uri.to_string().len() > DOH_MAX_URI_BYTES {
        return send_h3_response(
            &mut stream,
            StatusCode::URI_TOO_LONG,
            "text/plain; charset=utf-8",
            b"request URI is too long\n",
        )
        .await;
    }

    if uri.path() != path {
        return send_h3_response(
            &mut stream,
            StatusCode::NOT_FOUND,
            "text/plain; charset=utf-8",
            b"not found\n",
        )
        .await;
    }

    if !state.rate_limit.allow(peer.ip()) {
        query_debug!(state, peer = %state.query_log.client(peer), "rate limit exceeded; refusing DoH3 request");
        return send_h3_response(
            &mut stream,
            StatusCode::TOO_MANY_REQUESTS,
            "text/plain; charset=utf-8",
            b"rate limit exceeded\n",
        )
        .await;
    }

    let wire = match method {
        Method::POST => {
            if !has_dns_content_type {
                return send_h3_response(
                    &mut stream,
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "text/plain; charset=utf-8",
                    b"expected Content-Type: application/dns-message\n",
                )
                .await;
            }

            let mut body = Vec::new();
            while let Some(mut chunk) = stream
                .recv_data()
                .await
                .context("failed to read DoH3 request body")?
            {
                if body.len() + chunk.remaining() > DOH_MAX_BODY {
                    return send_h3_response(
                        &mut stream,
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "text/plain; charset=utf-8",
                        b"DNS message too large\n",
                    )
                    .await;
                }
                while chunk.has_remaining() {
                    let bytes = chunk.chunk();
                    body.extend_from_slice(bytes);
                    let length = bytes.len();
                    chunk.advance(length);
                }
            }
            body
        }
        Method::GET => {
            let Some(encoded) = query_parameter(&uri, "dns") else {
                return send_h3_response(
                    &mut stream,
                    StatusCode::BAD_REQUEST,
                    "text/plain; charset=utf-8",
                    b"missing dns query parameter\n",
                )
                .await;
            };
            match decode_dns_parameter(&encoded) {
                Some(wire) => wire,
                None => {
                    return send_h3_response(
                        &mut stream,
                        StatusCode::BAD_REQUEST,
                        "text/plain; charset=utf-8",
                        b"invalid dns query parameter\n",
                    )
                    .await;
                }
            }
        }
        _ => {
            return send_h3_response(
                &mut stream,
                StatusCode::METHOD_NOT_ALLOWED,
                "text/plain; charset=utf-8",
                b"method not allowed\n",
            )
            .await;
        }
    };

    if wire.is_empty() {
        return send_h3_response(
            &mut stream,
            StatusCode::BAD_REQUEST,
            "text/plain; charset=utf-8",
            b"empty DNS message\n",
        )
        .await;
    }

    match handle(state, &wire, peer, false).await {
        Some(response) => {
            send_h3_response(
                &mut stream,
                StatusCode::OK,
                DNS_MESSAGE_MEDIA_TYPE,
                &response,
            )
            .await
        }
        None => {
            send_h3_response(
                &mut stream,
                StatusCode::BAD_REQUEST,
                "text/plain; charset=utf-8",
                b"not a DNS query\n",
            )
            .await
        }
    }
}

async fn send_h3_response<S>(
    stream: &mut h3::server::RequestStream<S, Bytes>,
    status: StatusCode,
    content_type: &str,
    body: &[u8],
) -> Result<()>
where
    S: h3::quic::SendStream<Bytes>,
{
    let response = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, content_type)
        .body(())
        .context("failed to build DoH3 response")?;
    stream
        .send_response(response)
        .await
        .context("failed to send DoH3 response headers")?;
    if !body.is_empty() {
        stream
            .send_data(Bytes::copy_from_slice(body))
            .await
            .context("failed to send DoH3 response body")?;
    }
    stream
        .finish()
        .await
        .context("failed to finish DoH3 response stream")
}

async fn doh_loop(
    state: Arc<AppState>,
    listener: TcpListener,
    acceptor: TlsAcceptor,
    settings: DohSettings,
    mut shutdown: watch::Receiver<bool>,
) {
    let connections = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));
    let DohSettings {
        path,
        max_concurrent_streams,
        request_timeout,
        connection_timeout,
    } = settings;

    loop {
        tokio::select! {
            _ = shutdown_requested(&mut shutdown) => break,
            result = listener.accept() => {
                let (stream, peer) = match result {
                    Ok(value) => value,
                    Err(error) => {
                        warn!(%error, "DoH accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };

                if !state.access.allows(peer.ip()) {
                    debug!(peer = %state.query_log.client(peer), "dropping DoH connection: client address is not allowed");
                    continue;
                }

                let permit = match connections.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        warn!(peer = %state.query_log.client(peer), "dropping DoH connection: too many connections");
                        continue;
                    }
                };

                let Some(connection_guard) = state.client_connections.try_acquire(peer.ip()) else {
                    warn!(peer = %state.query_log.client(peer), "dropping DoH connection: per-client connection limit exceeded");
                    continue;
                };

                let state = state.clone();
                let acceptor = acceptor.clone();
                let path = path.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _connection_guard = connection_guard;
                    stream.set_nodelay(true).ok();
                    let stream = match timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(error)) => {
                            debug!(peer = %state.query_log.client(peer), %error, "DoH handshake failed");
                            return;
                        }
                        Err(_) => {
                            debug!(peer = %state.query_log.client(peer), "DoH handshake timed out");
                            return;
                        }
                    };

                    let peer_label = state.query_log.client(peer);
                    let service = service_fn(move |request: Request<Incoming>| {
                        let state = state.clone();
                        let path = path.clone();
                        async move {
                            let response = match timeout(
                                request_timeout,
                                doh_request(&state, peer, &path, request),
                            )
                            .await
                            {
                                Ok(response) => response,
                                Err(_) => {
                                    query_debug!(state, peer = %state.query_log.client(peer), "DoH request timed out");
                                    http_text(StatusCode::REQUEST_TIMEOUT, "request timed out")
                                }
                            };
                            Ok::<_, std::convert::Infallible>(response)
                        }
                    });

                    let mut builder = HttpBuilder::new(TokioExecutor::new());
                    builder
                        .http1()
                        .timer(TokioTimer::new())
                        .max_buf_size(DOH_MAX_HEADER_BYTES)
                        .header_read_timeout(Some(request_timeout));
                    builder
                        .http2()
                        .timer(TokioTimer::new())
                        .max_header_list_size(DOH_MAX_HEADER_BYTES as u32)
                        .keep_alive_timeout(connection_timeout)
                        .max_concurrent_streams(Some(if max_concurrent_streams == 0 {
                            DOH_DEFAULT_MAX_CONCURRENT_STREAMS
                        } else {
                            max_concurrent_streams
                        }));

                    match timeout(
                        connection_timeout,
                        builder.serve_connection(TokioIo::new(stream), service),
                    )
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => debug!(peer = %peer_label, %error, "DoH connection failed"),
                        Err(_) => debug!(peer = %peer_label, "DoH connection timed out"),
                    }
                });
            }
        }
    }
}

async fn doh_request(
    state: &AppState,
    peer: SocketAddr,
    path: &str,
    request: Request<Incoming>,
) -> Response<Full<Bytes>> {
    if request.uri().to_string().len() > DOH_MAX_URI_BYTES {
        return http_text(StatusCode::URI_TOO_LONG, "request URI is too long");
    }
    if request.uri().path() != path {
        return http_text(StatusCode::NOT_FOUND, "not found");
    }

    if !state.rate_limit.allow(peer.ip()) {
        query_debug!(state, peer = %state.query_log.client(peer), "rate limit exceeded; refusing DoH request");
        return http_text(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
    }

    let wire = match *request.method() {
        Method::POST => {
            if !is_dns_message_content_type(&request) {
                return http_text(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "expected Content-Type: application/dns-message",
                );
            }
            let body = request.into_body();
            match Limited::new(body, DOH_MAX_BODY).collect().await {
                Ok(collected) => collected.to_bytes().to_vec(),
                Err(error) if error.is::<http_body_util::LengthLimitError>() => {
                    return http_text(StatusCode::PAYLOAD_TOO_LARGE, "DNS message too large");
                }
                Err(error) => {
                    debug!(peer = %state.query_log.client(peer), %error, "failed to read DoH request body");
                    return http_text(StatusCode::BAD_REQUEST, "failed to read request body");
                }
            }
        }
        Method::GET => {
            let Some(encoded) = query_parameter(request.uri(), "dns") else {
                return http_text(StatusCode::BAD_REQUEST, "missing dns query parameter");
            };
            match decode_dns_parameter(&encoded) {
                Some(wire) => wire,
                None => return http_text(StatusCode::BAD_REQUEST, "invalid dns query parameter"),
            }
        }
        _ => {
            return Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .header(ALLOW, "GET, POST")
                .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(Full::new(Bytes::from_static(b"method not allowed\n")))
                .expect("valid response");
        }
    };

    if wire.is_empty() {
        return http_text(StatusCode::BAD_REQUEST, "empty DNS message");
    }

    match handle(state, &wire, peer, false).await {
        Some(response) => Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, DNS_MESSAGE_MEDIA_TYPE)
            .body(Full::new(Bytes::from(response)))
            .expect("valid response"),
        None => http_text(StatusCode::BAD_REQUEST, "not a DNS query"),
    }
}

fn http_text(status: StatusCode, message: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(format!("{message}\n"))))
        .expect("valid response")
}

fn is_dns_message_content_type(request: &Request<Incoming>) -> bool {
    request
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(|value| value.trim().eq_ignore_ascii_case(DNS_MESSAGE_MEDIA_TYPE))
        .unwrap_or(false)
}

fn query_parameter(uri: &hyper::Uri, name: &str) -> Option<String> {
    for pair in uri.query()?.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key == name {
            return Some(percent_decode(value));
        }
    }
    None
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let high = (bytes[index + 1] as char).to_digit(16);
            let low = (bytes[index + 2] as char).to_digit(16);
            if let (Some(high), Some(low)) = (high, low) {
                decoded.push((high * 16 + low) as u8);
                index += 3;
                continue;
            }
        }
        decoded.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

fn decode_dns_parameter(value: &str) -> Option<Vec<u8>> {
    if value.len() > DOH_MAX_ENCODED_DNS {
        return None;
    }
    URL_SAFE_NO_PAD
        .decode(value)
        .or_else(|_| URL_SAFE.decode(value))
        .ok()
}

/// Decode the `dns=` value of a DoH GET request (percent decoding followed by
/// unpadded base64url).  Exposed for fuzzing.
pub fn decode_doh_get_query(value: &str) -> Option<Vec<u8>> {
    if value.len() > DOH_MAX_ENCODED_DNS * 3 {
        return None;
    }
    decode_dns_parameter(&percent_decode(value))
}

async fn handle_tcp_connection<S>(
    state: Arc<AppState>,
    mut stream: S,
    peer: SocketAddr,
    idle: Duration,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    trace!(peer = %state.query_log.client(peer), "TCP connection opened");

    loop {
        let frame = match timeout(idle, read_tcp_message(&mut stream)).await {
            Ok(Ok(Some(frame))) => frame,
            Ok(Ok(None)) => break,
            Ok(Err(error)) => {
                query_debug!(state, peer = %state.query_log.client(peer), %error, "failed to read TCP query");
                break;
            }
            Err(_) => {
                debug!(peer = %state.query_log.client(peer), "closing idle TCP connection");
                break;
            }
        };

        if !state.rate_limit.allow(peer.ip()) {
            query_debug!(state, peer = %state.query_log.client(peer), "rate limit exceeded; refusing TCP query");
            if let Some(refusal) = refused_response(&frame) {
                match timeout(idle, write_tcp_message(&mut stream, &refusal)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        query_debug!(state, peer = %state.query_log.client(peer), %error, "failed to write TCP refusal");
                        break;
                    }
                    Err(_) => {
                        query_debug!(state, peer = %state.query_log.client(peer), "TCP refusal write timed out");
                        break;
                    }
                }
            }
            continue;
        }

        let Some(response) = handle(&state, &frame, peer, false).await else {
            break;
        };
        if response.len() > usize::from(u16::MAX) {
            warn!(peer = %state.query_log.client(peer), "response too large for TCP");
            break;
        }

        if let Err(error) = write_tcp_message(&mut stream, &response).await {
            debug!(peer = %state.query_log.client(peer), %error, "failed to write TCP response");
            break;
        }
    }

    trace!(peer = %state.query_log.client(peer), "TCP connection closed");
}

async fn read_tcp_message<S>(stream: &mut S) -> std::io::Result<Option<Vec<u8>>>
where
    S: AsyncRead + Unpin,
{
    let mut length = [0u8; 2];
    match stream.read_exact(&mut length).await {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }

    let length = usize::from(u16::from_be_bytes(length));
    if length == 0 {
        return Ok(None);
    }

    let mut frame = vec![0u8; length];
    stream.read_exact(&mut frame).await?;
    Ok(Some(frame))
}

async fn write_tcp_message<S>(stream: &mut S, response: &[u8]) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    stream
        .write_all(&(response.len() as u16).to_be_bytes())
        .await?;
    stream.write_all(response).await?;
    stream.flush().await
}

/// Process a raw DNS message.  Returns the encoded response, or `None` when
/// the input is not a query and should be ignored.
async fn handle(state: &AppState, wire: &[u8], peer: SocketAddr, udp: bool) -> Option<Vec<u8>> {
    let log_client = state.query_log.client(peer);
    let request = match Message::from_vec(wire) {
        Ok(request) => request,
        Err(error) => {
            query_debug!(state, peer = %log_client, %error, "dropping malformed DNS message");
            // Do not answer malformed UDP packets: echoing an ID back to a
            // spoofed source is an unnecessary reflection vector.
            return if udp { None } else { form_error(wire) };
        }
    };

    if request.metadata.message_type != hickory_proto::op::MessageType::Query {
        trace!(peer = %log_client, "ignoring non-query message");
        return None;
    }

    if !state.limits.accepts(&request) {
        debug!(peer = %log_client, "dropping DNS message that exceeds complexity limits");
        return if udp { None } else { form_error(wire) };
    }

    let mut response = process(state, &request, peer).await;
    if udp {
        if let Some(query) = request.queries.first() {
            let name = query.name.to_ascii().to_ascii_lowercase();
            if !state
                .rrl
                .allow(peer.ip(), &name, u16::from(query.query_type))
            {
                query_debug!(state, peer = %log_client, name = %state.query_log.name(&name), "UDP response rate limit exceeded; truncating");
                response = response.truncate();
            }
        }
    }
    if !state.limits.accepts(&response) {
        warn!(peer = %log_client, "response exceeds configured complexity limits");
        return error_response(&request, ResponseCode::ServFail)
            .to_vec()
            .ok();
    }
    let client_edns = request.edns.clone();
    let byte_limit = if udp {
        client_edns
            .as_ref()
            .map(|edns| edns.max_payload())
            .unwrap_or(512)
            .clamp(512, MAX_UDP_PAYLOAD)
    } else {
        u16::MAX
    };

    let mut encoded = match response.to_vec() {
        Ok(encoded) => encoded,
        Err(error) => {
            warn!(peer = %log_client, %error, "failed to encode DNS response");
            return None;
        }
    };

    if encoded.len() > usize::from(byte_limit) {
        let truncated = response.truncate();
        encoded = match truncated.to_vec() {
            Ok(encoded) => encoded,
            Err(error) => {
                warn!(peer = %log_client, %error, "failed to encode truncated DNS response");
                return None;
            }
        };
        if encoded.len() > usize::from(byte_limit) {
            warn!(peer = %log_client, bytes = encoded.len(), limit = byte_limit, "truncated response still exceeds client payload limit");
        }
    }

    Some(encoded)
}

fn resolve_timeout(state: &AppState) -> Duration {
    state
        .resolver
        .timeout()
        .saturating_mul(8)
        .min(Duration::from_secs(30))
}

async fn process(state: &AppState, request: &Message, peer: SocketAddr) -> Message {
    if request.metadata.op_code != OpCode::Query {
        return error_response(request, ResponseCode::NotImp);
    }
    if request.queries.len() != 1 {
        return error_response(request, ResponseCode::FormErr);
    }

    let query = &request.queries[0];
    let query_name = query.name.to_lowercase().to_ascii();
    let query_type = query.query_type;
    let log_client = state.query_log.client(peer);
    let log_name = state.query_log.name(&query_name);
    let client_dnssec_ok = request
        .edns
        .as_ref()
        .map(|edns| edns.flags().dnssec_ok)
        .unwrap_or(false);

    if query.query_class != DNSClass::IN {
        return error_response(request, ResponseCode::NotImp);
    }

    // Local hosts records always win over rewrites, the cache and upstreams.
    let hosts = state.hosts.get();
    if let Some(addresses) = hosts.lookup(&query_name) {
        query_debug!(state, peer = %log_client, name = %log_name, ?query_type, "answered from hosts file");
        return local_address_response(request, &addresses, query_type);
    }

    if query_type == RecordType::PTR {
        if let Some(hostname) = hosts.lookup_ptr(&query_name) {
            query_debug!(state, peer = %log_client, name = %log_name, "answered reverse lookup from hosts file");
            return ptr_response(request, &hostname);
        }
    }

    let dnssec_ok = match state.dnssec {
        DnssecMode::Off => false,
        DnssecMode::Allow => client_dnssec_ok,
        DnssecMode::Enforce | DnssecMode::Strict => true,
    };

    let Some(cache_key) = CacheKey::from_query(request, dnssec_ok) else {
        return error_response(request, ResponseCode::FormErr);
    };

    // Rewrite rules are explicit user policy, so they outrank deny entries.
    let rules = state.rules.get();
    if let Some(rewrite) = rules.rewrite(&query_name, query_type) {
        return rewritten_response(state, request, peer, rewrite, &cache_key, client_dnssec_ok)
            .await;
    }

    if let Some(address) = hosts.denied(&query_name) {
        query_debug!(state, peer = %log_client, name = %log_name, "domain matched deny list");
        return deny_response(request, state.deny, query_type, address);
    }

    if let Some(entry) = state.cache.get(&cache_key).await {
        let age = now_unix().saturating_sub(entry.stored_at);
        let age = u32::try_from(age).unwrap_or(u32::MAX);
        let mut response = entry.message;
        decrement_ttls(&mut response, age);
        let removed = sanitize_bailiwick(&query_name, &mut response);
        if removed > 0 {
            query_debug!(state,
                peer = %log_client,
                name = %log_name,
                removed,
                "filtered out-of-bailiwick cached records"
            );
        }
        finalize_response(request, &mut response, state.dnssec);
        query_debug!(state,
            peer = %log_client,
            name = %log_name,
            ?query_type,
            age,
            negative = entry.negative,
            "cache hit"
        );
        return response;
    }

    let Some(_upstream_guard) = state.upstream_limits.try_acquire(peer.ip()) else {
        warn!(peer = %log_client, "upstream concurrency limit exceeded");
        return error_response(request, ResponseCode::ServFail);
    };

    let cache_generation = state.cache.generation();
    let resolve_timeout = resolve_timeout(state);
    match tokio::time::timeout(
        resolve_timeout,
        state.resolver.resolve(request, client_dnssec_ok),
    )
    .await
    {
        Ok(Ok(answer)) => {
            let ResolvedAnswer {
                mut response,
                upstream,
                authenticated,
            } = answer;
            let upstream_table = upstream
                .as_ref()
                .map(|upstream| upstream.table.as_str())
                .unwrap_or("dnssec");

            let removed = sanitize_bailiwick(&query_name, &mut response);
            if removed > 0 {
                query_debug!(state,
                    peer = %log_client,
                    name = %log_name,
                    ?query_type,
                    upstream_table,
                    removed,
                    "filtered out-of-bailiwick upstream records"
                );
            }

            let null_rewrite_allowed =
                !(state.rebinding && deny_mode_uses_private_address(state.deny));
            let locally_rewritten = null_rewrite_allowed
                && apply_null_answer_policy(request, &mut response, state.deny);
            if locally_rewritten {
                query_debug!(state,
                    peer = %log_client,
                    name = %log_name,
                    ?query_type,
                    deny = ?state.deny,
                    upstream_table,
                    "rewrote null upstream answer using deny policy"
                );
            }

            if !locally_rewritten && blocks_rebinding(state, &query_name, &response) {
                warn!(
                    peer = %log_client,
                    name = %log_name,
                    ?query_type,
                    upstream_table,
                    "blocked upstream answer that maps a public name to a private address"
                );
                return error_response(request, ResponseCode::NXDomain);
            }

            if !state.limits.accepts(&response) {
                warn!(
                    peer = %log_client,
                    name = %log_name,
                    ?query_type,
                    upstream_table,
                    "upstream answer exceeds complexity limits"
                );
                return error_response(request, ResponseCode::ServFail);
            }

            let ttl =
                if state
                    .resolver
                    .should_cache_answer(upstream.as_ref(), &query_name, authenticated)
                {
                    state
                        .cache
                        .insert_if_generation(cache_key, &mut response, cache_generation)
                        .await
                } else {
                    query_debug!(state,
                        peer = %log_client,
                        name = %log_name,
                        upstream_table,
                        "not caching a fallback upstream answer"
                    );
                    None
                };
            query_debug!(state,
                peer = %log_client,
                name = %log_name,
                ?query_type,
                upstream_table,
                transport = ?upstream.as_ref().map(|upstream| &upstream.transport),
                rcode = ?response.metadata.response_code,
                ttl = ttl.unwrap_or(0),
                cached = ttl.is_some(),
                "upstream response"
            );
            finalize_response(request, &mut response, state.dnssec);
            response
        }
        Ok(Err(error)) => {
            warn!(
                peer = %log_client,
                name = %log_name,
                ?query_type,
                %error,
                "upstream resolution failed"
            );
            error_response(request, ResponseCode::ServFail)
        }
        Err(_) => {
            warn!(
                peer = %log_client,
                name = %log_name,
                ?query_type,
                "upstream resolution timed out"
            );
            error_response(request, ResponseCode::ServFail)
        }
    }
}
enum DirectRewrite {
    Rcode(ResponseCode),
    Records(Vec<RData>),
}

/// Answer a query that matched one or more `$dnsrewrite` rules.  A CNAME
/// rewrite follows the local rule chain and then resolves the final target
/// through the normal upstream selection, so clients see the complete chain.
async fn rewritten_response(
    state: &AppState,
    request: &Message,
    peer: SocketAddr,
    initial: Rewrite,
    cache_key: &CacheKey,
    client_dnssec_ok: bool,
) -> Message {
    let query_type = request.queries[0].query_type;
    let log_client = state.query_log.client(peer);
    let log_name_owned = request.queries[0].name.to_lowercase().to_ascii();
    let log_name = state.query_log.name(&log_name_owned);

    if initial.cname.is_none() {
        query_debug!(state,
            peer = %log_client,
            name = %log_name,
            ?query_type,
            "answered from rewrite rule"
        );
        let direct = match initial.rcode {
            Some(code) => DirectRewrite::Rcode(code),
            None => DirectRewrite::Records(initial.records),
        };
        return direct_rewrite_response(request, &[], direct);
    }

    // A rewritten answer is cacheable like an upstream answer, using the
    // original query name as the key.
    if let Some(entry) = state.cache.get(cache_key).await {
        let age = now_unix().saturating_sub(entry.stored_at);
        let age = u32::try_from(age).unwrap_or(u32::MAX);
        let mut response = entry.message;
        decrement_ttls(&mut response, age);
        let cached_name = request.queries[0].name.to_lowercase().to_ascii();
        let removed = sanitize_bailiwick(&cached_name, &mut response);
        if removed > 0 {
            query_debug!(state,
                peer = %log_client,
                name = %log_name,
                removed,
                "filtered out-of-bailiwick cached rewrite records"
            );
        }
        finalize_response(request, &mut response, state.dnssec);
        query_debug!(state,
            peer = %log_client,
            name = %log_name,
            ?query_type,
            age,
            negative = entry.negative,
            "cache hit for rewritten name"
        );
        return response;
    }

    let rules = state.rules.get();
    let mut chain: Vec<(Name, Name)> = Vec::new();
    let mut current = request.queries[0].name.clone();
    let mut next = Some(initial);
    let mut direct = None;
    let mut visited = HashSet::new();
    let mut depth = 0usize;

    loop {
        depth += 1;
        if depth > state.limits.max_rewrite_depth {
            warn!(
                peer = %log_client,
                name = %log_name,
                "rewrite chain is too deep"
            );
            return error_response(request, ResponseCode::ServFail);
        }

        let Some(rewrite) = next.take() else {
            break;
        };
        if let Some(code) = rewrite.rcode {
            direct = Some(DirectRewrite::Rcode(code));
            break;
        }
        if let Some(target) = rewrite.cname {
            let label = current.to_ascii().to_ascii_lowercase();
            if !visited.insert(label) {
                warn!(
                    peer = %log_client,
                    name = %log_name,
                    loop_at = %current,
                    "rewrite rule loop detected"
                );
                return error_response(request, ResponseCode::ServFail);
            }
            chain.push((current.clone(), target.clone()));
            current = target;
            let name = current.to_ascii().to_ascii_lowercase();
            next = rules.rewrite(&name, query_type);
            continue;
        }
        direct = Some(DirectRewrite::Records(rewrite.records));
        break;
    }

    if let Some(direct) = direct {
        query_debug!(state,
            peer = %log_client,
            name = %log_name,
            ?query_type,
            hops = chain.len(),
            "answered from rewrite rule chain"
        );
        return direct_rewrite_response(request, &chain, direct);
    }

    let mut target_request = request.clone();
    target_request.queries[0].name = current.clone();

    let Some(_upstream_guard) = state.upstream_limits.try_acquire(peer.ip()) else {
        warn!(peer = %log_client, "upstream concurrency limit exceeded");
        return error_response(request, ResponseCode::ServFail);
    };

    let cache_generation = state.cache.generation();
    match tokio::time::timeout(
        resolve_timeout(state),
        state.resolver.resolve(&target_request, client_dnssec_ok),
    )
    .await
    {
        Ok(Ok(ResolvedAnswer {
            mut response,
            upstream,
            authenticated,
        })) => {
            let upstream_table = upstream
                .as_ref()
                .map(|upstream| upstream.table.as_str())
                .unwrap_or("dnssec");

            let mut answers = Vec::with_capacity(chain.len() + response.answers.len());
            for (from, to) in &chain {
                answers.push(Record::from_rdata(
                    from.clone(),
                    REWRITE_TTL,
                    RData::CNAME(CNAME(to.clone())),
                ));
            }
            answers.append(&mut response.answers);
            response.answers = answers;
            // The synthesized CNAME hops are unsigned.
            response.metadata.authentic_data = false;

            let removed = sanitize_bailiwick(&log_name_owned, &mut response);
            if removed > 0 {
                query_debug!(state,
                    peer = %log_client,
                    name = %log_name,
                    target = %current,
                    removed,
                    "filtered out-of-bailiwick rewrite-target records"
                );
            }

            let null_rewrite_allowed =
                !(state.rebinding && deny_mode_uses_private_address(state.deny));
            let locally_rewritten = null_rewrite_allowed
                && apply_null_answer_policy(request, &mut response, state.deny);
            if locally_rewritten {
                query_debug!(state,
                    peer = %log_client,
                    name = %log_name,
                    target = %current,
                    deny = ?state.deny,
                    "rewrote null rewrite-target answer using deny policy"
                );
            }

            let target_name = current.to_ascii().to_ascii_lowercase();
            if !locally_rewritten && blocks_rebinding(state, &target_name, &response) {
                warn!(
                    peer = %log_client,
                    name = %log_name,
                    target = %current,
                    "blocked rewrite-target answer that maps a public name to a private address"
                );
                return error_response(request, ResponseCode::NXDomain);
            }

            if !state.limits.accepts(&response) {
                warn!(
                    peer = %log_client,
                    name = %log_name,
                    target = %current,
                    "rewrite-target answer exceeds complexity limits"
                );
                return error_response(request, ResponseCode::ServFail);
            }

            let ttl = if state.resolver.should_cache_answer(
                upstream.as_ref(),
                &target_name,
                authenticated,
            ) {
                state
                    .cache
                    .insert_if_generation(cache_key.clone(), &mut response, cache_generation)
                    .await
            } else {
                query_debug!(state,
                    peer = %log_client,
                    name = %log_name,
                    target = %current,
                    "not caching a fallback rewrite-target answer"
                );
                None
            };
            query_debug!(state,
                peer = %log_client,
                name = %log_name,
                ?query_type,
                target = %current,
                hops = chain.len(),
                upstream_table,
                transport = ?upstream.as_ref().map(|upstream| &upstream.transport),
                rcode = ?response.metadata.response_code,
                ttl = ttl.unwrap_or(0),
                cached = ttl.is_some(),
                "upstream response for rewritten name"
            );
            finalize_response(request, &mut response, state.dnssec);
            response
        }
        Ok(Err(error)) => {
            warn!(
                peer = %log_client,
                name = %log_name,
                target = %current,
                %error,
                "rewrite target resolution failed"
            );
            error_response(request, ResponseCode::ServFail)
        }
        Err(_) => {
            warn!(
                peer = %log_client,
                name = %log_name,
                target = %current,
                "rewrite target resolution timed out"
            );
            error_response(request, ResponseCode::ServFail)
        }
    }
}

fn direct_rewrite_response(
    client: &Message,
    chain: &[(Name, Name)],
    direct: DirectRewrite,
) -> Message {
    let mut response = base_response(client);
    response.metadata.authoritative = true;
    response.metadata.authentic_data = false;

    let terminal = chain
        .last()
        .map(|(_, target)| target.clone())
        .unwrap_or_else(|| client.queries[0].name.clone());

    for (from, target) in chain {
        response.add_answer(Record::from_rdata(
            from.clone(),
            REWRITE_TTL,
            RData::CNAME(CNAME(target.clone())),
        ));
    }
    let chain_answers = response.answers.len();

    match direct {
        DirectRewrite::Rcode(code) => {
            response.metadata.response_code = code;
            if matches!(code, ResponseCode::NXDomain | ResponseCode::NoError) {
                add_negative_soa(&mut response, REWRITE_TTL);
            }
        }
        DirectRewrite::Records(records) => {
            for value in records {
                response.add_answer(Record::from_rdata(terminal.clone(), REWRITE_TTL, value));
            }
            if response.answers.len() == chain_answers {
                add_negative_soa(&mut response, REWRITE_TTL);
            }
        }
    }

    response
}

fn finalize_response(client: &Message, response: &mut Message, dnssec: DnssecMode) {
    response.metadata.id = client.metadata.id;
    response.metadata.message_type = hickory_proto::op::MessageType::Response;
    response.metadata.op_code = client.metadata.op_code;
    response.metadata.recursion_desired = client.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.metadata.checking_disabled = client.metadata.checking_disabled;
    response.queries = client.queries.clone();

    let client_dnssec_ok = client
        .edns
        .as_ref()
        .map(|edns| edns.flags().dnssec_ok)
        .unwrap_or(false);

    // Responses without the DO bit must not contain DNSSEC records they did
    // not ask for.  This also removes validation material from cached answers
    // for plain clients.
    if dnssec == DnssecMode::Off || !client_dnssec_ok {
        *response = response.clone().maybe_strip_dnssec_records(false);
    }
    if matches!(dnssec, DnssecMode::Off | DnssecMode::Allow) {
        // `allow` forwards DNSSEC records but does not validate them, so it
        // must not assert the upstream's AD bit to the client.
        response.metadata.authentic_data = false;
    }

    let response_rcode_high = response
        .edns
        .as_ref()
        .map(|edns| edns.rcode_high())
        .unwrap_or(0);

    response.edns = client.edns.as_ref().map(|client_edns| {
        let mut edns = Edns::new();
        edns.set_max_payload(SERVER_EDNS_PAYLOAD);
        edns.set_dnssec_ok(client_edns.flags().dnssec_ok);
        edns.set_rcode_high(response_rcode_high);
        edns
    });
}

fn base_response(client: &Message) -> Message {
    let mut response = Message::response(client.metadata.id, client.metadata.op_code);
    response.metadata.recursion_desired = client.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.metadata.checking_disabled = client.metadata.checking_disabled;
    response.queries = client.queries.clone();
    response.edns = client.edns.as_ref().map(|client_edns| {
        let mut edns = Edns::new();
        edns.set_max_payload(SERVER_EDNS_PAYLOAD);
        edns.set_dnssec_ok(client_edns.flags().dnssec_ok);
        edns
    });
    response
}

fn error_response(client: &Message, response_code: ResponseCode) -> Message {
    let mut response = base_response(client);
    response.metadata.response_code = response_code;
    response
}

fn form_error(wire: &[u8]) -> Option<Vec<u8>> {
    if wire.len() < 2 {
        return None;
    }
    let id = u16::from_be_bytes([wire[0], wire[1]]);
    Message::error_msg(id, OpCode::Query, ResponseCode::FormErr)
        .to_vec()
        .ok()
}

fn refused_response(wire: &[u8]) -> Option<Vec<u8>> {
    let request = Message::from_vec(wire).ok()?;
    error_response(&request, ResponseCode::Refused)
        .to_vec()
        .ok()
}

fn local_address_response(
    client: &Message,
    addresses: &Addresses,
    query_type: RecordType,
) -> Message {
    let mut response = base_response(client);
    response.metadata.authoritative = true;
    let name = client.queries[0].name.clone();

    match query_type {
        RecordType::A => {
            for address in &addresses.v4 {
                response.add_answer(Record::from_rdata(
                    name.clone(),
                    HOSTS_TTL,
                    RData::A(A(*address)),
                ));
            }
        }
        RecordType::AAAA => {
            for address in &addresses.v6 {
                response.add_answer(Record::from_rdata(
                    name.clone(),
                    HOSTS_TTL,
                    RData::AAAA(AAAA(*address)),
                ));
            }
        }
        RecordType::ANY => {
            for address in &addresses.v4 {
                response.add_answer(Record::from_rdata(
                    name.clone(),
                    HOSTS_TTL,
                    RData::A(A(*address)),
                ));
            }
            for address in &addresses.v6 {
                response.add_answer(Record::from_rdata(
                    name.clone(),
                    HOSTS_TTL,
                    RData::AAAA(AAAA(*address)),
                ));
            }
        }
        _ => {}
    }

    if response.answers.is_empty() {
        add_negative_soa(&mut response, HOSTS_TTL);
    }
    response
}

fn ptr_response(client: &Message, hostname: &str) -> Message {
    let mut response = base_response(client);
    response.metadata.authoritative = true;
    let name = client.queries[0].name.clone();
    match Name::from_ascii(hostname) {
        Ok(target) => {
            response.add_answer(Record::from_rdata(name, HOSTS_TTL, RData::PTR(PTR(target))));
        }
        Err(_) => {
            response.metadata.response_code = ResponseCode::ServFail;
        }
    }
    response
}

fn deny_response(
    client: &Message,
    mode: DenyMode,
    query_type: RecordType,
    entry_address: Option<IpAddr>,
) -> Message {
    let mut response = base_response(client);
    response.metadata.authoritative = true;
    let name = client.queries[0].name.clone();

    if mode == DenyMode::Nx {
        response.metadata.response_code = ResponseCode::NXDomain;
        add_negative_soa(&mut response, DENY_TTL);
        return response;
    }

    let (v4, v6) = match mode {
        DenyMode::Zero => (
            Some(std::net::Ipv4Addr::UNSPECIFIED),
            Some(std::net::Ipv6Addr::UNSPECIFIED),
        ),
        DenyMode::Loopback => (
            Some(std::net::Ipv4Addr::LOCALHOST),
            Some(std::net::Ipv6Addr::LOCALHOST),
        ),
        DenyMode::Ip { ipv4, ipv6 } => (ipv4, ipv6),
        DenyMode::IpEntry => match entry_address {
            Some(IpAddr::V4(address)) if !address.is_unspecified() => (Some(address), None),
            Some(IpAddr::V6(address)) if !address.is_unspecified() => (None, Some(address)),
            _ => (
                Some(std::net::Ipv4Addr::UNSPECIFIED),
                Some(std::net::Ipv6Addr::UNSPECIFIED),
            ),
        },
        DenyMode::Nx => unreachable!(),
    };

    if matches!(query_type, RecordType::A | RecordType::ANY) {
        if let Some(address) = v4 {
            response.add_answer(Record::from_rdata(
                name.clone(),
                DENY_TTL,
                RData::A(A(address)),
            ));
        }
    }
    if matches!(query_type, RecordType::AAAA | RecordType::ANY) {
        if let Some(address) = v6 {
            response.add_answer(Record::from_rdata(
                name,
                DENY_TTL,
                RData::AAAA(AAAA(address)),
            ));
        }
    }

    if response.answers.is_empty() {
        add_negative_soa(&mut response, DENY_TTL);
    }
    response
}

/// Remove answer and additional records that are outside the query's
/// bailiwick.  A malicious upstream could otherwise inject unrelated records
/// that are then cached and served to other clients.
pub fn sanitize_bailiwick(query_name: &str, response: &mut Message) -> usize {
    let qname = query_name.trim_end_matches('.').to_ascii_lowercase();
    let mut allowed: HashSet<String> = HashSet::new();
    allowed.insert(qname.clone());

    loop {
        let before = allowed.len();
        for record in &response.answers {
            let owner = record.name.to_ascii().to_ascii_lowercase();
            let owner = owner.trim_end_matches('.');
            if !allowed.contains(owner) {
                continue;
            }
            if let RData::CNAME(target) = &record.data {
                let target = target.0.to_ascii().to_ascii_lowercase();
                allowed.insert(target.trim_end_matches('.').to_string());
            }
        }
        if allowed.len() == before {
            break;
        }
    }

    let answers_before = response.answers.len();
    response.answers.retain(|record| {
        if record.record_type() == RecordType::OPT {
            return true;
        }
        let owner = record.name.to_ascii().to_ascii_lowercase();
        let owner = owner.trim_end_matches('.');
        allowed.contains(owner)
            || (record.record_type() == RecordType::DNAME && is_parent_domain(&qname, owner))
    });
    // Infer the zone apex(es) relevant to this response so NSEC/NSEC3 proof
    // records for sibling names stay, while proof records for unrelated zones
    // are dropped.  A CNAME chain can span more than one zone.
    let mut apexes: HashSet<String> = HashSet::new();
    for record in &response.authorities {
        if !matches!(record.record_type(), RecordType::SOA | RecordType::NS) {
            continue;
        }
        let owner = record.name.to_ascii().to_ascii_lowercase();
        let owner = owner.trim_end_matches('.');
        if allowed
            .iter()
            .any(|name| name == owner || is_parent_domain(name, owner))
        {
            apexes.insert(owner.to_string());
        }
    }
    // RRSIG signer names reveal the zone apex even for positive wildcard or
    // NSEC3 proofs where no SOA/NS appears in the authority section.
    for record in response.answers.iter().chain(response.authorities.iter()) {
        let RData::DNSSEC(DNSSECRData::RRSIG(sig)) = &record.data else {
            continue;
        };
        let signer = sig.input().signer_name.to_ascii().to_ascii_lowercase();
        let signer = signer.trim_end_matches('.');
        if allowed
            .iter()
            .any(|name| name == signer || is_parent_domain(name, signer))
        {
            apexes.insert(signer.to_string());
        }
    }

    let authorities_before = response.authorities.len();
    response.authorities.retain(|record| {
        let owner = record.name.to_ascii().to_ascii_lowercase();
        let owner = owner.trim_end_matches('.');
        let relevant = allowed
            .iter()
            .any(|name| name == owner || is_parent_domain(name, owner));
        if relevant {
            return true;
        }
        // Signed proof records are valid for sibling names in the same zone,
        // and for wildcard owners below one of the answer's zones.
        if matches!(
            record.record_type(),
            RecordType::NSEC | RecordType::NSEC3 | RecordType::RRSIG
        ) {
            let within_zone = apexes
                .iter()
                .any(|apex| owner == apex || is_parent_domain(owner, apex));
            let wildcard = owner.strip_prefix("*.").is_some_and(|base| {
                allowed
                    .iter()
                    .any(|name| name == base || is_parent_domain(name, base))
            });
            return within_zone || wildcard;
        }
        false
    });
    let additionals_before = response.additionals.len();
    response.additionals.retain(|record| {
        if record.record_type() == RecordType::OPT {
            return true;
        }
        let owner = record.name.to_ascii().to_ascii_lowercase();
        let owner = owner.trim_end_matches('.');
        allowed.contains(owner)
            || owner == qname
            || (owner.len() > qname.len()
                && owner.ends_with(&qname)
                && owner.as_bytes()[owner.len() - qname.len() - 1] == b'.')
    });

    let removed = (answers_before - response.answers.len())
        + (authorities_before - response.authorities.len())
        + (additionals_before - response.additionals.len());
    if removed > 0 {
        response.metadata.authentic_data = false;
    }
    removed
}

fn is_parent_domain(name: &str, parent: &str) -> bool {
    name.len() > parent.len()
        && name.ends_with(parent)
        && name.as_bytes()[name.len() - parent.len() - 1] == b'.'
}

fn blocks_rebinding(state: &AppState, name: &str, response: &Message) -> bool {
    rebinding_blocks(state.rebinding, &state.rebinding_exceptions, name, response)
}

/// Policy check shared with snapshot loading.
pub fn rebinding_blocks(
    rebinding: bool,
    exceptions: &[String],
    name: &str,
    response: &Message,
) -> bool {
    if !rebinding {
        return false;
    }
    if exceptions
        .iter()
        .any(|pattern| crate::config::domain_matches(pattern, name))
    {
        return false;
    }
    response.answers.iter().any(|record| match &record.data {
        RData::A(address) => is_rebinding_address(IpAddr::V4(address.0)),
        RData::AAAA(address) => is_rebinding_address(IpAddr::V6(address.0)),
        _ => false,
    })
}

fn is_rebinding_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            // 0.0.0.0 is handled by the null-answer policy instead.
            !address.is_unspecified() && is_special_ipv4(address)
        }
        IpAddr::V6(address) => {
            if address.is_unspecified() {
                return false;
            }
            if is_special_ipv6(address) {
                return true;
            }
            // IPv4-mapped and NAT64 forms borrow the IPv4 classification.
            embedded_ipv4(address)
                .map(|mapped| is_rebinding_address(IpAddr::V4(mapped)))
                .unwrap_or(false)
        }
    }
}

/// IANA IPv4 special-purpose address registry.  Anything that is not global
/// unicast is treated as unsafe for a public name.
fn is_special_ipv4(address: std::net::Ipv4Addr) -> bool {
    let octets = address.octets();
    address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_multicast()
        || octets[0] == 0 // 0.0.0.0/8 "this network"
        || (octets[0] == 100 && (64..=127).contains(&octets[1])) // 100.64.0.0/10
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0) // 192.0.0.0/24
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2) // 192.0.2.0/24
        || (octets[0] == 198 && matches!(octets[1], 18 | 19)) // 198.18.0.0/15
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100) // 198.51.100.0/24
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113) // 203.0.113.0/24
        || octets[0] >= 240 // 240.0.0.0/4 reserved and broadcast
}

/// IANA IPv6 special-purpose registry, plus the deprecated transition blocks.
/// IPv4-embedding forms are classified through their embedded IPv4 address.
fn is_special_ipv6(address: std::net::Ipv6Addr) -> bool {
    let segments = address.segments();
    address.is_loopback()
        || address.is_unique_local() // fc00::/7
        || address.is_unicast_link_local() // fe80::/10
        || address.is_multicast() // ff00::/8
        || (segments[0] == 0x0100 && segments[1] == 0 && segments[2] == 0 && segments[3] == 0) // 100::/64
        || (segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 1) // 64:ff9b:1::/48
        || (segments[0] == 0x2001 && segments[1] <= 0x01ff) // 2001::/23
        || (segments[0] == 0x2001 && segments[1] == 0x0db8) // 2001:db8::/32
        || segments[0] == 0x2002 // 2002::/16 6to4
        || (segments[0] == 0x3fff && segments[1] <= 0x0fff) // 3fff::/20 documentation
        || segments[0] == 0x5f00 // 5f00::/16 SRv6 SIDs
}

/// True when the deny policy would synthesize a private, loopback or otherwise
/// rebinding-sensitive address.  Such rewrites are skipped for upstream null
/// answers while rebinding protection is enabled.
fn deny_mode_uses_private_address(mode: DenyMode) -> bool {
    match mode {
        DenyMode::Loopback => true,
        DenyMode::Ip { ipv4, ipv6 } => {
            ipv4.is_some_and(|address| is_locally_sensitive_address(IpAddr::V4(address)))
                || ipv6.is_some_and(|address| is_locally_sensitive_address(IpAddr::V6(address)))
        }
        _ => false,
    }
}

/// Addresses that would let an upstream-controlled name reach a local or
/// private host.  Documentation and multicast ranges are excluded here because
/// they are not rebinding targets for a deny sinkhole.
fn is_locally_sensitive_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            !address.is_unspecified()
                && (address.is_private()
                    || address.is_loopback()
                    || address.is_link_local()
                    || (address.octets()[0] == 100 && (64..=127).contains(&address.octets()[1])))
        }
        IpAddr::V6(address) => {
            if address.is_unspecified() {
                return false;
            }
            if address.is_loopback() || address.is_unique_local() || address.is_unicast_link_local()
            {
                return true;
            }
            embedded_ipv4(address)
                .map(|mapped| is_locally_sensitive_address(IpAddr::V4(mapped)))
                .unwrap_or(false)
        }
    }
}

/// Extract an IPv4 address embedded in common IPv6 transition forms.  These
/// can otherwise bypass rebinding checks by hiding 127.0.0.1 or 10.0.0.0/8.
fn embedded_ipv4(address: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return Some(mapped);
    }
    let segments = address.segments();
    let octets = address.octets();
    // 6to4: 2002:AABB:CCDD::/48 carries the IPv4 address in bits 16..48.
    if segments[0] == 0x2002 {
        return Some(std::net::Ipv4Addr::new(
            octets[2], octets[3], octets[4], octets[5],
        ));
    }
    // Teredo: 2001:0000::/32 stores the client IPv4 in the last 32 bits,
    // bitwise inverted.
    if segments[0] == 0x2001 && segments[1] == 0 {
        let last = u32::from_be_bytes([octets[12], octets[13], octets[14], octets[15]]);
        return Some(std::net::Ipv4Addr::from(!last));
    }
    // NAT64: 64:ff9b::/96 carries the IPv4 address in the last 32 bits.
    if segments[0] == 0x0064
        && segments[1] == 0xff9b
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0
    {
        return Some(std::net::Ipv4Addr::new(
            octets[12], octets[13], octets[14], octets[15],
        ));
    }
    None
}

/// Detect answers that resolve only to `0.0.0.0` / `::` and replace them with
/// the configured deny response.  Mixed or concrete answers pass through.
/// Returns true when the response was transformed.
fn apply_null_answer_policy(client: &Message, response: &mut Message, mode: DenyMode) -> bool {
    let query_type = client.queries[0].query_type;
    if !is_null_answer(response, query_type) {
        return false;
    }

    *response = deny_response(client, mode, query_type, None);
    // The synthesized answer is not covered by the upstream's signatures.
    response.metadata.authentic_data = false;
    true
}

fn is_null_answer(response: &Message, query_type: RecordType) -> bool {
    let mut saw_address = false;
    for record in &response.answers {
        let unspecified = match (&record.data, query_type) {
            (RData::A(address), RecordType::A | RecordType::ANY) => address.0.is_unspecified(),
            (RData::AAAA(address), RecordType::AAAA | RecordType::ANY) => {
                // Also catch IPv4-mapped and transition forms that embed
                // 0.0.0.0 (for example ::ffff:0.0.0.0).
                address.0.is_unspecified()
                    || embedded_ipv4(address.0).is_some_and(|mapped| mapped.is_unspecified())
            }
            _ => continue,
        };
        if !unspecified {
            return false;
        }
        saw_address = true;
    }
    saw_address
}

fn add_negative_soa(response: &mut Message, ttl: u32) {
    let soa = SOA::new(Name::root(), Name::root(), 0, 0, 0, 0, ttl);
    response.add_authority(Record::from_rdata(Name::root(), ttl, RData::SOA(soa)));
}

fn decrement_ttls(message: &mut Message, age: u32) {
    for record in message
        .answers
        .iter_mut()
        .chain(message.authorities.iter_mut())
        .chain(message.additionals.iter_mut())
    {
        if record.record_type() != RecordType::OPT {
            record.ttl = record.ttl.saturating_sub(age);
        }
    }
}

async fn shutdown_requested(receiver: &mut watch::Receiver<bool>) {
    if *receiver.borrow() {
        return;
    }
    let _ = receiver.changed().await;
}

#[cfg(test)]
mod tests {
    use hickory_proto::{
        dnssec::rdata::{DNSSECRData, NSEC},
        op::{Message, OpCode, Query, ResponseCode},
        rr::{
            rdata::{A, AAAA, CNAME},
            Name, RData, Record, RecordType,
        },
    };

    use super::*;
    use crate::cache::{CacheKey, DnsCache};

    fn query(name: &str, query_type: RecordType) -> Message {
        let mut message = Message::query();
        message.add_query(Query::query(Name::from_ascii(name).unwrap(), query_type));
        message
    }

    fn response(client: &Message, records: Vec<RData>) -> Message {
        let mut response = Message::response(client.metadata.id, OpCode::Query);
        response.metadata.recursion_available = true;
        response.queries = client.queries.clone();
        let name = client.queries[0].name.clone();
        for rdata in records {
            response.add_answer(Record::from_rdata(name.clone(), 300, rdata));
        }
        response
    }

    fn null_a() -> RData {
        RData::A(A::new(0, 0, 0, 0))
    }

    fn null_aaaa() -> RData {
        RData::AAAA(AAAA::new(0, 0, 0, 0, 0, 0, 0, 0))
    }

    fn concrete_a() -> RData {
        RData::A(A::new(192, 0, 2, 1))
    }

    fn has_soa(response: &Message) -> bool {
        response
            .authorities
            .iter()
            .any(|record| record.record_type() == RecordType::SOA)
    }

    #[test]
    fn treats_ipv4_mapped_zero_aaaa_as_null() {
        let client = query("ads.example.", RecordType::AAAA);
        let message = response(
            &client,
            vec![RData::AAAA(AAAA::new(0, 0, 0, 0, 0, 0xffff, 0, 0))],
        );
        assert!(is_null_answer(&message, RecordType::AAAA));
    }

    #[test]
    fn rewrites_null_a_answers() {
        let client = query("ads.example.", RecordType::A);

        let mut message = response(&client, vec![null_a()]);
        assert!(apply_null_answer_policy(
            &client,
            &mut message,
            DenyMode::Nx
        ));
        assert_eq!(message.metadata.response_code, ResponseCode::NXDomain);
        assert!(message.answers.is_empty());
        assert!(has_soa(&message));

        let mut message = response(&client, vec![null_a()]);
        assert!(apply_null_answer_policy(
            &client,
            &mut message,
            DenyMode::Zero
        ));
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert!(
            matches!(&message.answers[0].data, RData::A(address) if address.0.is_unspecified())
        );

        let mut message = response(&client, vec![null_a()]);
        assert!(apply_null_answer_policy(
            &client,
            &mut message,
            DenyMode::Loopback
        ));
        assert!(matches!(&message.answers[0].data, RData::A(address) if address.0.is_loopback()));

        let mode = DenyMode::Ip {
            ipv4: Some("10.0.0.1".parse().unwrap()),
            ipv6: None,
        };
        let mut message = response(&client, vec![null_a()]);
        assert!(apply_null_answer_policy(&client, &mut message, mode));
        assert!(
            matches!(&message.answers[0].data, RData::A(address) if address.0.to_string() == "10.0.0.1")
        );
    }

    #[test]
    fn rewrites_null_aaaa_answers() {
        let client = query("ads.example.", RecordType::AAAA);

        let mut message = response(&client, vec![null_aaaa()]);
        assert!(apply_null_answer_policy(
            &client,
            &mut message,
            DenyMode::Loopback
        ));
        assert!(
            matches!(&message.answers[0].data, RData::AAAA(address) if address.0.is_loopback())
        );
    }

    #[test]
    fn missing_ip_family_yields_nodata() {
        let client = query("ads.example.", RecordType::AAAA);
        let mode = DenyMode::Ip {
            ipv4: Some("10.0.0.1".parse().unwrap()),
            ipv6: None,
        };

        let mut message = response(&client, vec![null_aaaa()]);
        assert!(apply_null_answer_policy(&client, &mut message, mode));
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert!(message.answers.is_empty());
        assert!(has_soa(&message));
    }

    #[test]
    fn concrete_and_mixed_answers_pass_through() {
        let client = query("example.com.", RecordType::A);

        let mut message = response(&client, vec![concrete_a()]);
        assert!(!apply_null_answer_policy(
            &client,
            &mut message,
            DenyMode::Nx
        ));
        assert_eq!(message.answers.len(), 1);

        let mut message = response(&client, vec![null_a(), concrete_a()]);
        assert!(!apply_null_answer_policy(
            &client,
            &mut message,
            DenyMode::Nx
        ));
        assert_eq!(message.answers.len(), 2);
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
    }

    #[test]
    fn follows_a_cname_to_a_null_address() {
        let client = query("ads.example.", RecordType::A);
        let cname = RData::CNAME(CNAME(Name::from_ascii("blocked.example.").unwrap()));

        let mut message = response(&client, vec![cname, null_a()]);
        assert!(apply_null_answer_policy(
            &client,
            &mut message,
            DenyMode::Nx
        ));
        assert_eq!(message.metadata.response_code, ResponseCode::NXDomain);
        assert!(message.answers.is_empty());
        assert!(has_soa(&message));
    }

    #[test]
    fn existing_nxdomain_is_not_rewritten_again() {
        let client = query("missing.example.", RecordType::A);
        let mut message = response(&client, vec![]);
        message.metadata.response_code = ResponseCode::NXDomain;
        add_negative_soa(&mut message, 60);
        let authorities = message.authorities.len();

        assert!(!apply_null_answer_policy(
            &client,
            &mut message,
            DenyMode::Nx
        ));
        assert_eq!(message.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(message.authorities.len(), authorities);
    }

    #[test]
    fn legacy_ip_mode_still_uses_the_deny_entry_address() {
        let client = query("ads.example.", RecordType::A);
        let address = Some("10.9.8.7".parse().unwrap());
        let message = deny_response(&client, DenyMode::IpEntry, RecordType::A, address);
        assert!(matches!(&message.answers[0].data, RData::A(a) if a.0.to_string() == "10.9.8.7"));
    }

    #[test]
    fn direct_rewrite_includes_the_cname_chain() {
        let client = query("gamespy.com.", RecordType::A);
        let target = Name::from_ascii("openspy.net.").unwrap();
        let chain = vec![(client.queries[0].name.clone(), target.clone())];
        let direct = DirectRewrite::Records(vec![RData::A(A::new(1, 2, 3, 4))]);

        let message = direct_rewrite_response(&client, &chain, direct);
        assert!(message.metadata.authoritative);
        assert_eq!(message.answers.len(), 2);
        assert!(matches!(&message.answers[0].data, RData::CNAME(_)));
        assert_eq!(&message.answers[1].name, &target);
    }

    #[test]
    fn rewrite_without_a_matching_record_is_nodata() {
        let client = query("v4.test.", RecordType::AAAA);
        let message = direct_rewrite_response(&client, &[], DirectRewrite::Records(Vec::new()));
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert!(message.answers.is_empty());
        assert!(has_soa(&message));
    }

    #[tokio::test]
    async fn caches_the_rewritten_answer() {
        let client = query("ads.example.", RecordType::A);
        let mut message = response(&client, vec![null_a()]);
        assert!(apply_null_answer_policy(
            &client,
            &mut message,
            DenyMode::Nx
        ));

        let cache = DnsCache::new(86_400, 3_600);
        let key = CacheKey::from_query(&client, false).unwrap();
        assert_eq!(cache.insert(key.clone(), &mut message).await, Some(3_600));

        let entry = cache.get(&key).await.unwrap();
        assert!(entry.negative);
        assert_eq!(entry.message.metadata.response_code, ResponseCode::NXDomain);
        assert!(entry.message.answers.is_empty());
        assert!(has_soa(&entry.message));
    }

    #[test]
    fn reads_the_doh_dns_query_parameter() {
        let uri: hyper::Uri = "/dns-query?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB"
            .parse()
            .unwrap();
        let value = query_parameter(&uri, "dns").unwrap();
        let wire = decode_dns_parameter(&value).unwrap();
        assert_eq!(&wire, b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03com\x00\x00\x01\x00\x01");

        assert_eq!(percent_decode("AA%3D%3D"), "AA==");
        assert_eq!(
            decode_dns_parameter(&percent_decode("AA%3D%3D")).unwrap(),
            vec![0u8]
        );
    }

    #[test]
    fn rejects_invalid_doh_parameters() {
        let uri: hyper::Uri = "/dns-query?dns=***".parse().unwrap();
        assert!(decode_dns_parameter(&query_parameter(&uri, "dns").unwrap()).is_none());

        let uri: hyper::Uri = "/dns-query".parse().unwrap();
        assert!(query_parameter(&uri, "dns").is_none());
    }

    #[test]
    fn rate_limiter_is_enabled_by_default() {
        let limiter = RateLimiter::new(&crate::config::RateLimitConfig::default());
        let client: IpAddr = "192.0.2.1".parse().unwrap();
        let mut allowed = 0usize;
        for _ in 0..10_000 {
            if limiter.allow(client) {
                allowed += 1;
            }
        }
        assert!(allowed > 0);
        assert!(
            allowed < 10_000,
            "default rate limit should reject some queries"
        );
    }

    #[test]
    fn rate_limiter_enforces_burst_and_separates_clients() {
        let limiter = RateLimiter::new(&crate::config::RateLimitConfig {
            qps: 1_000,
            burst: 2,
            ..crate::config::RateLimitConfig::default()
        });
        let first: IpAddr = "192.0.2.1".parse().unwrap();
        let second: IpAddr = "192.0.2.2".parse().unwrap();

        assert!(limiter.allow(first));
        assert!(limiter.allow(first));
        assert!(!limiter.allow(first));

        // A different client has its own bucket.
        assert!(limiter.allow(second));
        assert!(limiter.allow(second));
        assert!(!limiter.allow(second));

        std::thread::sleep(Duration::from_millis(5));
        assert!(limiter.allow(first));
    }

    #[test]
    fn connection_limiter_caps_each_client_and_releases_slots() {
        let limiter = ClientConnections::new(2);
        let first: IpAddr = "192.0.2.1".parse().unwrap();
        let second: IpAddr = "192.0.2.2".parse().unwrap();

        let one = limiter.try_acquire(first).unwrap();
        let two = limiter.try_acquire(first).unwrap();
        assert!(limiter.try_acquire(first).is_none());

        // Another client is unaffected.
        let other = limiter.try_acquire(second).unwrap();

        drop(one);
        assert!(limiter.try_acquire(first).is_some());
        drop(two);
        drop(other);
    }

    #[test]
    fn connection_limiter_can_be_disabled() {
        let limiter = ClientConnections::new(0);
        let client: IpAddr = "192.0.2.1".parse().unwrap();
        for _ in 0..10_000 {
            assert!(limiter.try_acquire(client).is_some());
        }
    }

    #[test]
    fn rate_limiter_uses_global_fallback_without_clearing_buckets() {
        let limiter = RateLimiter::new(&crate::config::RateLimitConfig {
            qps: 1,
            burst: 1,
            max_clients: 2,
            global_qps: 1,
            global_burst: 1,
            ..crate::config::RateLimitConfig::default()
        });
        let first: IpAddr = "192.0.2.1".parse().unwrap();
        let second: IpAddr = "192.0.2.2".parse().unwrap();
        let third: IpAddr = "192.0.2.3".parse().unwrap();

        assert!(limiter.allow(first));
        assert!(limiter.allow(second));
        // The per-client table is full, so the new client uses the global
        // fallback bucket instead of evicting existing clients.
        assert!(limiter.allow(third));
        assert!(!limiter.allow(first));
        assert!(!limiter.allow(third));
    }

    #[test]
    fn rebinding_addresses_are_classified() {
        for private in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "192.0.0.9",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "0.1.2.3",
            "100::1",
            "2001:2::1",
            "2001:db8::1",
            "2001:20::1",
            "2002:0808:0808::",
            "3fff::1",
            "5f00::1",
            "64:ff9b:1::1",
            "fc00::1",
            "ff02::1",
            "fe80::1",
            "::1",
            "::ffff:192.168.1.1",
        ] {
            assert!(
                is_rebinding_address(private.parse().unwrap()),
                "{private} should be private"
            );
        }
        for public in [
            "0.0.0.0",
            "::",
            "1.1.1.1",
            "8.8.8.8",
            "192.31.196.1",
            "192.52.193.1",
            "192.88.99.1",
            "192.175.48.1",
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
        ] {
            assert!(
                !is_rebinding_address(public.parse().unwrap()),
                "{public} should not be private"
            );
        }
    }

    #[test]
    fn private_deny_targets_are_recognized() {
        assert!(deny_mode_uses_private_address(DenyMode::Loopback));
        assert!(deny_mode_uses_private_address(DenyMode::Ip {
            ipv4: Some(std::net::Ipv4Addr::new(192, 168, 1, 1)),
            ipv6: None,
        }));
        assert!(!deny_mode_uses_private_address(DenyMode::Ip {
            ipv4: Some(std::net::Ipv4Addr::new(93, 184, 216, 34)),
            ipv6: None,
        }));
        assert!(!deny_mode_uses_private_address(DenyMode::Zero));
        assert!(!deny_mode_uses_private_address(DenyMode::Nx));
    }

    #[test]
    fn message_limits_bound_each_section() {
        let limits = LimitsConfig::default();
        let mut message = query("example.com.", RecordType::A);
        assert!(limits.accepts(&message));

        let strict = LimitsConfig {
            max_answers: 0,
            ..LimitsConfig::default()
        };
        message.add_answer(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            60,
            concrete_a(),
        ));
        assert!(!strict.accepts(&message));

        let strict = LimitsConfig {
            max_queries: 0,
            ..LimitsConfig::default()
        };
        assert!(!strict.accepts(&query("example.com.", RecordType::A)));
    }

    #[tokio::test]
    async fn malformed_tcp_dot_and_doq_frames_are_rejected() {
        use tokio::io::AsyncWriteExt;

        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer.write_all(&[0, 0]).await.unwrap();
        assert!(read_tcp_message(&mut reader).await.unwrap().is_none());

        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer.write_all(&[0]).await.unwrap();
        drop(writer);
        assert!(read_tcp_message(&mut reader).await.unwrap().is_none());

        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer.write_all(&[0, 4, 1, 2]).await.unwrap();
        drop(writer);
        assert!(read_tcp_message(&mut reader).await.is_err());
    }

    #[tokio::test]
    async fn length_prefixed_tcp_dot_and_doq_frames_roundtrip() {
        use tokio::io::AsyncWriteExt;

        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer.write_all(&[0, 3, 1, 2, 3]).await.unwrap();
        drop(writer);
        assert_eq!(
            read_tcp_message(&mut reader).await.unwrap(),
            Some(vec![1, 2, 3])
        );
    }

    #[test]
    fn malformed_udp_messages_get_formerr_or_are_ignored() {
        assert!(form_error(&[]).is_none());
        assert!(form_error(&[0]).is_none());

        let error = form_error(&[0x12, 0x34]).expect("an ID is enough to answer");
        let message = Message::from_vec(&error).unwrap();
        assert_eq!(message.metadata.id, 0x1234);
        assert_eq!(message.metadata.response_code, ResponseCode::FormErr);

        assert!(Message::from_vec(&[0u8; 3]).is_err());
    }

    #[test]
    fn malformed_doh_parameters_are_rejected() {
        assert_eq!(decode_doh_get_query(""), Some(Vec::new()));
        assert!(decode_doh_get_query("***").is_none());
        assert!(decode_doh_get_query("%%%").is_none());
        assert!(decode_doh_get_query("AA").is_some());
        assert!(percent_decode("%zz").contains('%'));
    }

    #[test]
    fn upstream_limits_are_global_and_per_client() {
        let limits = UpstreamLimits::new(2, 1);
        let first: IpAddr = "192.0.2.1".parse().unwrap();
        let second: IpAddr = "192.0.2.2".parse().unwrap();

        let first_guard = limits.try_acquire(first).unwrap();
        assert!(limits.try_acquire(first).is_none());
        let second_guard = limits.try_acquire(second).unwrap();
        // Global limit of two is now exhausted.
        assert!(limits.try_acquire("192.0.2.3".parse().unwrap()).is_none());

        drop(first_guard);
        assert!(limits.try_acquire(first).is_some());
        drop(second_guard);

        let disabled = UpstreamLimits::new(0, 0);
        let client: IpAddr = "192.0.2.1".parse().unwrap();
        for _ in 0..1_000 {
            assert!(disabled.try_acquire(client).is_some());
        }
    }

    #[test]
    fn filters_out_of_bailiwick_answers_and_additionals() {
        let client = query("example.com.", RecordType::A);
        let mut message = response(&client, vec![concrete_a()]);
        message.add_answer(Record::from_rdata(
            Name::from_ascii("attacker.example.").unwrap(),
            300,
            RData::A(A::new(203, 0, 113, 9)),
        ));
        message.add_additional(Record::from_rdata(
            Name::from_ascii("evil.example.").unwrap(),
            300,
            RData::A(A::new(203, 0, 113, 10)),
        ));

        let removed = sanitize_bailiwick("example.com.", &mut message);
        assert_eq!(removed, 2);
        assert_eq!(message.answers.len(), 1);
        assert_eq!(
            message.answers[0].name,
            Name::from_ascii("example.com.").unwrap()
        );
        assert!(message.additionals.is_empty());
        assert!(!message.metadata.authentic_data);
    }

    #[test]
    fn keeps_cname_chain_and_in_bailiwick_glue() {
        let client = query("www.example.com.", RecordType::A);
        let target = Name::from_ascii("edge.example.com.").unwrap();
        let mut message = response(&client, vec![concrete_a()]);
        message.answers[0].name = Name::from_ascii("www.example.com.").unwrap();
        message.add_answer(Record::from_rdata(
            Name::from_ascii("www.example.com.").unwrap(),
            300,
            RData::CNAME(CNAME(target.clone())),
        ));
        message.add_answer(Record::from_rdata(
            target.clone(),
            300,
            RData::A(A::new(192, 0, 2, 2)),
        ));
        message.add_additional(Record::from_rdata(
            target,
            300,
            RData::A(A::new(192, 0, 2, 3)),
        ));

        assert_eq!(sanitize_bailiwick("www.example.com.", &mut message), 0);
        assert_eq!(message.answers.len(), 3);
        assert_eq!(message.additionals.len(), 1);
    }

    #[test]
    fn filters_out_of_zone_authority_proofs() {
        let client = query("example.com.", RecordType::A);
        let mut message = response(&client, vec![concrete_a()]);
        let soa = SOA::new(
            Name::from_ascii("ns.example.com.").unwrap(),
            Name::from_ascii("hostmaster.example.com.").unwrap(),
            1,
            3600,
            600,
            86400,
            60,
        );
        message.add_authority(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            300,
            RData::SOA(soa),
        ));
        message.add_authority(Record::from_rdata(
            Name::from_ascii("sibling.example.com.").unwrap(),
            300,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                Name::from_ascii("next.example.com.").unwrap(),
                [RecordType::A],
            ))),
        ));
        message.add_authority(Record::from_rdata(
            Name::from_ascii("*.example.com.").unwrap(),
            300,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                Name::from_ascii("next.example.com.").unwrap(),
                [RecordType::A],
            ))),
        ));
        message.add_authority(Record::from_rdata(
            Name::from_ascii("unrelated.net.").unwrap(),
            300,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                Name::from_ascii("next.unrelated.net.").unwrap(),
                [RecordType::A],
            ))),
        ));
        message.add_authority(Record::from_rdata(
            Name::from_ascii("other.net.").unwrap(),
            300,
            RData::SOA(SOA::new(
                Name::from_ascii("ns.other.net.").unwrap(),
                Name::from_ascii("hostmaster.other.net.").unwrap(),
                1,
                3600,
                600,
                86400,
                60,
            )),
        ));

        assert_eq!(sanitize_bailiwick("example.com.", &mut message), 2);
        assert_eq!(message.authorities.len(), 3);
        assert!(message.authorities.iter().any(|record| {
            record.record_type() == RecordType::NSEC
                && record.name == Name::from_ascii("sibling.example.com.").unwrap()
        }));
        assert!(message.authorities.iter().any(|record| {
            record.record_type() == RecordType::NSEC
                && record.name == Name::from_ascii("*.example.com.").unwrap()
        }));
    }

    #[test]
    fn rejects_ipv6_transition_rebinding_addresses() {
        for address in [
            "2002:7f00:0001::",
            "2002:0a00:0001::",
            "64:ff9b::7f00:1",
            "240.0.0.1",
            "198.18.0.1",
        ] {
            assert!(
                is_rebinding_address(address.parse().unwrap()),
                "{address} should be treated as private"
            );
        }
    }

    #[test]
    fn rrl_keys_on_client_network_and_question() {
        let limiter = ResponseRateLimiter::new(&crate::config::RateLimitConfig {
            rrl: true,
            rrl_qps: 1,
            rrl_burst: 1,
            ..crate::config::RateLimitConfig::default()
        });
        let first: IpAddr = "192.0.2.1".parse().unwrap();
        let same_network: IpAddr = "192.0.2.99".parse().unwrap();
        let other_network: IpAddr = "192.0.3.1".parse().unwrap();

        assert!(limiter.allow(first, "example.com.", 1));
        assert!(!limiter.allow(same_network, "example.com.", 1));
        assert!(limiter.allow(other_network, "example.com.", 1));
        assert!(limiter.allow(first, "other.example.", 1));
    }

    #[test]
    fn rrl_can_be_disabled() {
        let limiter = ResponseRateLimiter::new(&crate::config::RateLimitConfig {
            rrl: false,
            ..crate::config::RateLimitConfig::default()
        });
        for _ in 0..1_000 {
            assert!(limiter.allow("192.0.2.1".parse().unwrap(), "example.com.", 1));
        }
    }
}
