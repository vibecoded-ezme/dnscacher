//! Upstream transports and failover logic.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use bytes::{Buf, Bytes};
use futures_util::{
    stream::{self, Stream},
    StreamExt,
};
use hickory_net::{
    dnssec::DnssecDnsHandle, runtime::TokioRuntimeProvider, xfer::DnsHandle, NetError,
};
use hickory_proto::{
    op::{DnsRequest, DnsRequestOptions, DnsResponse, Edns, Message, MessageType, ResponseCode},
    rr::RecordType,
};
use rand::seq::SliceRandom;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{lookup_host, TcpStream, UdpSocket},
    sync::Semaphore,
    task::JoinSet,
};
use tokio_rustls::{
    rustls::{
        pki_types::{pem::PemObject, CertificateDer, ServerName},
        ClientConfig, RootCertStore,
    },
    TlsConnector,
};
use tracing::{debug, info, warn};
use url::Url;

use crate::config::{Config, DnssecMode, Priority, Transport, Upstream};

const UPSTREAM_EDNS_PAYLOAD: u16 = 1232;
const MAX_DNS_MESSAGE: usize = u16::MAX as usize;
const MAX_H3_HEADER_BYTES: u64 = 16 * 1024;

type Validators = Arc<Mutex<Vec<(Upstream, Arc<DnssecDnsHandle<ForwardHandle>>)>>>;

pub struct Resolver {
    exchanger: Exchanger,
    dnssec: DnssecMode,
    cache_fallback_answers: bool,
    validators: Validators,
}

/// Everything needed to exchange a prepared query with the configured
/// upstreams.  It is separate from [`Resolver`] so the DNSSEC validation
/// handle can hold a clone without creating a reference cycle.
#[derive(Clone)]
struct Exchanger {
    upstreams: Arc<Vec<Upstream>>,
    priority: Priority,
    timeout: Duration,
    doh: DohClients,
    doq: DoqClients,
    h3: H3Clients,
    tls: TlsConnector,
    exchange_permits: Option<Arc<Semaphore>>,
    health: Arc<Mutex<HashMap<String, TableHealth>>>,
    round_robin: Arc<AtomicUsize>,
    address_health: Arc<Mutex<AddressHealth>>,
}

#[derive(Default)]
struct TableHealth {
    successes: u64,
    failures: u64,
    consecutive_failures: u32,
    down: bool,
}

const HEALTH_FAILURE_THRESHOLD: u32 = 3;

/// [`DnsHandle`] adapter used by hickory's DNSSEC validator.  Every DNSKEY,
/// DS and NSEC lookup it performs is forwarded to one pinned upstream with the
/// DO bit set.  Pinning is what lets a validation failure fall back to another
/// transport without mixing chain data from different servers.
#[derive(Clone)]
struct ForwardHandle {
    exchanger: Exchanger,
    upstream: Upstream,
}

impl DnsHandle for ForwardHandle {
    type Response = Pin<Box<dyn Stream<Item = Result<DnsResponse, NetError>> + Send>>;
    type Runtime = TokioRuntimeProvider;

    fn send(&self, request: DnsRequest) -> Self::Response {
        let (mut message, _options) = request.into_parts();
        message.metadata.authentic_data = false;
        // Ask for unvalidated data with signatures included.  If the upstream
        // resolver has already validated the answer this is harmless, and it
        // prevents a validating upstream from turning bogus data into SERVFAIL
        // before we get a chance to inspect the signatures ourselves.
        message.metadata.checking_disabled = true;
        message
            .edns
            .get_or_insert_with(Edns::new)
            .set_dnssec_ok(true);

        let exchanger = self.exchanger.clone();
        let upstream = self.upstream.clone();
        Box::pin(stream::once(async move {
            let answer = exchanger
                .exchange_one(&upstream, &message)
                .await
                .map_err(|error| NetError::Msg(format!("{error:#}")))?;
            let wire = answer.to_vec().map_err(NetError::Proto)?;
            DnsResponse::from_buffer(wire).map_err(NetError::Proto)
        }))
    }
}

/// Run hickory's DNSSEC validation with every lookup pinned to `upstream`.
/// The returned message has AD set only when all answer and authority RRsets
/// are provably secure.
async fn validate_once(
    validator: &Arc<DnssecDnsHandle<ForwardHandle>>,
    query: Message,
) -> Result<Message> {
    let mut options = DnsRequestOptions::default();
    options.use_edns = true;
    options.edns_set_dnssec_ok = true;
    options.recursion_desired = true;

    let request = DnsRequest::new(query, options);
    let mut responses = validator.send(request);
    let response = responses
        .next()
        .await
        .ok_or_else(|| anyhow::anyhow!("DNSSEC validator returned no response"))?
        .map_err(|error| anyhow::anyhow!("{error}"))?;

    let mut message = response.into_message();
    let records = || {
        message
            .answers
            .iter()
            .chain(message.authorities.iter())
            .filter(|record| !matches!(record.record_type(), RecordType::OPT | RecordType::RRSIG))
    };
    // hickory marks each RRset with its proof.  It can still return a response
    // whose records are Bogus, so reject those explicitly.
    let bogus: Vec<String> = message
        .answers
        .iter()
        .chain(message.authorities.iter())
        .filter(|record| record.record_type() != RecordType::OPT && record.proof.is_bogus())
        .map(|record| format!("{} {:?}", record.name, record.record_type()))
        .collect();
    if !bogus.is_empty() {
        bail!("bogus records: {}", bogus.join(", "));
    }
    // Insecure (unsigned) zones are accepted but not advertised as authentic.
    let secure = records().all(|record| record.proof.is_secure());
    message.metadata.authentic_data = secure;
    Ok(message)
}

/// Reqwest clients used for DoH.  Tables that list plain addresses next to a
/// DoH hostname get a client that resolves that hostname to those addresses;
/// `fallback` uses the system resolver when the hints do not work.
#[derive(Clone)]
struct DohClients {
    fallback: reqwest::Client,
    hinted: HashMap<String, reqwest::Client>,
}

fn http_client(timeout: Duration, ca: &[reqwest::Certificate]) -> reqwest::ClientBuilder {
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .pool_max_idle_per_host(8)
        .user_agent(concat!("dnscacher/", env!("CARGO_PKG_VERSION")));
    for certificate in ca {
        builder = builder.add_root_certificate(certificate.clone());
    }
    builder
}

pub(crate) fn load_ca_bundle(path: &std::path::Path) -> Result<Vec<CertificateDer<'static>>> {
    let bytes = crate::tls::read_pem_file(path)
        .with_context(|| format!("failed to read upstream CA bundle {}", path.display()))?;
    let certificates = CertificateDer::pem_slice_iter(&bytes)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("failed to parse upstream CA bundle {}", path.display()))?;
    if certificates.is_empty() {
        bail!(
            "upstream CA bundle {} contains no certificates",
            path.display()
        );
    }
    Ok(certificates)
}

fn doh_key(host: &str, hints: &[IpAddr]) -> String {
    let mut key = host.to_ascii_lowercase();
    for hint in hints {
        key.push('|');
        key.push_str(&hint.to_string());
    }
    key
}

/// How long an address that failed a connection attempt is skipped.  A single
/// unreachable address (commonly a black-holed IPv6 route) otherwise costs a
/// timeout on every DNSKEY/DS/NSEC lookup in a validation chain.
const ADDRESS_FAILURE_COOLDOWN: Duration = Duration::from_secs(30);

/// How long a successful address remains preferred before normal ordering (or
/// fresh health) applies again.
const ADDRESS_PREFERRED_TTL: Duration = Duration::from_secs(600);

/// Remembers which address last worked and which addresses recently failed.
/// The working address is tried first; failed addresses are skipped briefly.
/// When every address is in cooldown the configured order is used again, so a
/// recovered address is never permanently excluded.
#[derive(Default)]
struct AddressHealth {
    preferred: HashMap<(String, u16), (SocketAddr, Instant)>,
    failed: HashMap<DoqKey, Instant>,
}

impl AddressHealth {
    fn order(&mut self, host: &str, port: u16, addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
        self.order_at(host, port, addresses, Instant::now())
    }

    fn order_at(
        &mut self,
        host: &str,
        port: u16,
        addresses: Vec<SocketAddr>,
        now: Instant,
    ) -> Vec<SocketAddr> {
        if addresses.len() < 2 {
            return addresses;
        }
        self.failed.retain(|_, failed_at| {
            now.saturating_duration_since(*failed_at) < ADDRESS_FAILURE_COOLDOWN
        });

        let host = host.to_ascii_lowercase();
        let preferred_key = (host.clone(), port);
        let preferred = self
            .preferred
            .get(&preferred_key)
            .copied()
            .filter(|(_, selected_at)| {
                now.saturating_duration_since(*selected_at) < ADDRESS_PREFERRED_TTL
            })
            .map(|(address, _)| address);
        if preferred.is_none() {
            self.preferred.remove(&preferred_key);
        }
        let mut ordered = Vec::with_capacity(addresses.len());
        if let Some(address) = preferred {
            if addresses.contains(&address) && !self.failed.contains_key(&(host.clone(), address)) {
                ordered.push(address);
            }
        }
        for address in &addresses {
            if Some(*address) == preferred || self.failed.contains_key(&(host.clone(), *address)) {
                continue;
            }
            ordered.push(*address);
        }
        if ordered.is_empty() {
            // Every address failed recently.  Probe them again in the
            // configured order instead of refusing to connect.
            return addresses;
        }
        ordered
    }

    fn succeeded(&mut self, host: &str, address: SocketAddr) {
        let host = host.to_ascii_lowercase();
        self.failed.remove(&(host.clone(), address));
        self.preferred
            .insert((host, address.port()), (address, Instant::now()));
    }

    fn failed(&mut self, host: &str, address: SocketAddr) {
        let now = Instant::now();
        self.failed.retain(|_, failed_at| {
            now.saturating_duration_since(*failed_at) < ADDRESS_FAILURE_COOLDOWN
        });
        let host = host.to_ascii_lowercase();
        self.failed.insert((host.clone(), address), now);
        let key = (host, address.port());
        if self
            .preferred
            .get(&key)
            .is_some_and(|(preferred, _)| *preferred == address)
        {
            self.preferred.remove(&key);
        }
    }
}

/// Shared QUIC endpoints and pooled DoQ connections (RFC 9250).  Connections
/// are created lazily and reused for later queries to the same server.
#[derive(Clone)]
struct DoqClients {
    config: Arc<quinn::ClientConfig>,
    state: Arc<Mutex<DoqState>>,
    health: Arc<Mutex<AddressHealth>>,
}

#[derive(Default)]
struct DoqState {
    ipv4: Option<quinn::Endpoint>,
    ipv6: Option<quinn::Endpoint>,
    connections: HashMap<(String, SocketAddr), quinn::Connection>,
}

type DoqKey = (String, SocketAddr);

type H3Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

struct H3Connection {
    sender: H3Sender,
    driver: tokio::task::JoinHandle<()>,
    connection: quinn::Connection,
}

impl Drop for H3Connection {
    fn drop(&mut self) {
        self.driver.abort();
        self.connection
            .close(quinn::VarInt::from_u32(0), b"connection closed");
    }
}

/// Shared QUIC endpoints and pooled HTTP/3 connections used for DoH3.
#[derive(Clone)]
struct H3Clients {
    config: Arc<quinn::ClientConfig>,
    state: Arc<Mutex<H3State>>,
    health: Arc<Mutex<AddressHealth>>,
}

#[derive(Default)]
struct H3State {
    ipv4: Option<quinn::Endpoint>,
    ipv6: Option<quinn::Endpoint>,
    connections: HashMap<(String, SocketAddr), H3Connection>,
}

impl H3Clients {
    fn new(config: quinn::ClientConfig) -> Self {
        Self {
            config: Arc::new(config),
            state: Arc::new(Mutex::new(H3State::default())),
            health: Arc::new(Mutex::new(AddressHealth::default())),
        }
    }

    fn health(&self) -> std::sync::MutexGuard<'_, AddressHealth> {
        self.health
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn state(&self) -> std::sync::MutexGuard<'_, H3State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn endpoint_for(&self, address: SocketAddr) -> Result<quinn::Endpoint> {
        let mut state = self.state();
        let slot = if address.is_ipv6() {
            &mut state.ipv6
        } else {
            &mut state.ipv4
        };
        if let Some(endpoint) = slot {
            return Ok(endpoint.clone());
        }

        let bind_address = if address.is_ipv6() {
            SocketAddr::new(IpAddr::from([0u16; 8]), 0)
        } else {
            SocketAddr::new(IpAddr::from([0u8; 4]), 0)
        };
        let mut endpoint =
            quinn::Endpoint::client(bind_address).context("failed to bind DoH3 client socket")?;
        endpoint.set_default_client_config((*self.config).clone());
        *slot = Some(endpoint.clone());
        Ok(endpoint)
    }

    fn cached(&self, key: &(String, SocketAddr)) -> Option<H3Sender> {
        let mut state = self.state();
        if let Some(existing) = state.connections.get(key) {
            if existing.connection.close_reason().is_none() && !existing.driver.is_finished() {
                return Some(existing.sender.clone());
            }
        }
        state.connections.remove(key);
        None
    }

    fn invalidate(&self, key: &(String, SocketAddr)) {
        self.state().connections.remove(key);
    }

    async fn connect(
        &self,
        key: (String, SocketAddr),
        host: &str,
        address: SocketAddr,
    ) -> Result<H3Sender> {
        let endpoint = self.endpoint_for(address)?;
        let connecting = endpoint
            .connect(address, host)
            .with_context(|| format!("failed to start DoH3 connection to {host} ({address})"))?;
        let connection = connecting
            .await
            .with_context(|| format!("DoH3 handshake with {host} ({address}) failed"))?;
        let mut h3_builder = h3::client::builder();
        h3_builder.max_field_section_size(MAX_H3_HEADER_BYTES);
        let (mut driver, sender): (
            h3::client::Connection<h3_quinn::Connection, Bytes>,
            H3Sender,
        ) = h3_builder
            .build(h3_quinn::Connection::new(connection.clone()))
            .await
            .with_context(|| format!("HTTP/3 setup with {host} ({address}) failed"))?;
        let driver = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let entry = H3Connection {
            sender: sender.clone(),
            driver,
            connection,
        };
        let mut state = self.state();
        if let Some(existing) = state.connections.get(&key) {
            if existing.connection.close_reason().is_none() && !existing.driver.is_finished() {
                return Ok(existing.sender.clone());
            }
        }
        state.connections.insert(key, entry);
        Ok(sender)
    }
}

impl DoqClients {
    fn new(config: quinn::ClientConfig) -> Self {
        Self {
            config: Arc::new(config),
            state: Arc::new(Mutex::new(DoqState::default())),
            health: Arc::new(Mutex::new(AddressHealth::default())),
        }
    }

    fn health(&self) -> std::sync::MutexGuard<'_, AddressHealth> {
        self.health
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn state(&self) -> std::sync::MutexGuard<'_, DoqState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn endpoint_for(&self, address: SocketAddr) -> Result<quinn::Endpoint> {
        let mut state = self.state();
        let slot = if address.is_ipv6() {
            &mut state.ipv6
        } else {
            &mut state.ipv4
        };
        if let Some(endpoint) = slot {
            return Ok(endpoint.clone());
        }

        let bind_address = if address.is_ipv6() {
            SocketAddr::new(IpAddr::from([0u16; 8]), 0)
        } else {
            SocketAddr::new(IpAddr::from([0u8; 4]), 0)
        };
        let mut endpoint =
            quinn::Endpoint::client(bind_address).context("failed to bind DoQ client socket")?;
        endpoint.set_default_client_config((*self.config).clone());
        *slot = Some(endpoint.clone());
        Ok(endpoint)
    }

    fn cached(&self, key: &DoqKey) -> Option<quinn::Connection> {
        let mut state = self.state();
        match state.connections.get(key) {
            Some(connection) if connection.close_reason().is_none() => Some(connection.clone()),
            Some(_) => {
                state.connections.remove(key);
                None
            }
            None => None,
        }
    }

    fn store(&self, key: DoqKey, connection: quinn::Connection) -> quinn::Connection {
        let mut state = self.state();
        if let Some(existing) = state.connections.get(&key) {
            if existing.close_reason().is_none() {
                return existing.clone();
            }
        }
        state.connections.insert(key, connection.clone());
        connection
    }

    fn invalidate(&self, key: &DoqKey) {
        self.state().connections.remove(key);
    }
}

/// A successful upstream exchange together with the endpoint that produced it.
/// `upstream` is absent when the answer came from the local DNSSEC validator.
#[derive(Debug, Clone)]
pub struct ResolvedAnswer {
    pub response: Message,
    pub upstream: Option<Upstream>,
    /// True when every answer and authority RRset passed local DNSSEC
    /// validation, i.e. the data is safe to cache regardless of which
    /// upstream supplied it.
    pub authenticated: bool,
}

impl Resolver {
    pub fn new(config: &Config) -> Result<Self> {
        let upstreams = config.dns.build_upstreams()?;
        let timeout = config.dns.timeout_duration();

        let mut warned_hosts = HashSet::new();
        for upstream in &upstreams {
            let (host, hints) = match &upstream.transport {
                Transport::Dot { host, hints, .. } | Transport::Doq { host, hints, .. } => {
                    (Some(host.as_str()), hints)
                }
                Transport::Doh { url, hints } | Transport::Doh3 { url, hints } => {
                    (url.host_str(), hints)
                }
                Transport::Udp { .. } => continue,
            };
            let Some(host) = host else { continue };
            if hints.is_empty()
                && host.parse::<IpAddr>().is_err()
                && warned_hosts.insert(host.to_ascii_lowercase())
            {
                warn!(
                    host = %host,
                    "encrypted upstream has no ipv4/ipv6 hints; using the system resolver"
                );
            }
        }
        let ca_certificates = match &config.dns.tls_ca_file {
            Some(path) => load_ca_bundle(path)?,
            None => Vec::new(),
        };
        let reqwest_ca = ca_certificates
            .iter()
            .map(|certificate| {
                reqwest::Certificate::from_der(certificate.as_ref())
                    .context("failed to parse upstream CA certificate")
            })
            .collect::<Result<Vec<_>>>()?;

        let fallback = http_client(timeout, &reqwest_ca)
            .build()
            .context("failed to create HTTP client")?;

        let mut hinted = HashMap::new();
        for upstream in &upstreams {
            let Transport::Doh { url, hints } = &upstream.transport else {
                continue;
            };
            if hints.is_empty() {
                continue;
            }
            let Some(host) = url.host_str() else {
                continue;
            };
            // An IP literal needs no mapping; reqwest connects to it directly.
            if host.parse::<IpAddr>().is_ok() {
                continue;
            }

            let key = doh_key(host, hints);
            if hinted.contains_key(&key) {
                continue;
            }

            let port = url.port_or_known_default().unwrap_or(443);
            let addresses: Vec<SocketAddr> = hints
                .iter()
                .map(|address| SocketAddr::new(*address, port))
                .collect();
            let client = http_client(timeout, &reqwest_ca)
                .resolve_to_addrs(host, &addresses)
                .build()
                .with_context(|| format!("failed to create HTTP client for {host}"))?;
            hinted.insert(key, client);
        }

        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for certificate in &ca_certificates {
            roots
                .add(certificate.clone())
                .context("failed to add upstream CA certificate to TLS roots")?;
        }
        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let tls_config = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .context("failed to configure TLS")?
            .with_root_certificates(roots)
            .with_no_client_auth();

        let mut quic_roots = RootCertStore::empty();
        quic_roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for certificate in &ca_certificates {
            quic_roots
                .add(certificate.clone())
                .context("failed to add upstream CA certificate to QUIC roots")?;
        }
        let mut quic_tls = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .context("failed to configure DoQ TLS")?
            .with_root_certificates(quic_roots)
            .with_no_client_auth();
        quic_tls.alpn_protocols = vec![b"doq".to_vec()];
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(quic_tls)
            .context("failed to configure DoQ client TLS")?;
        let mut doq_config = quinn::ClientConfig::new(Arc::new(quic_crypto));
        let mut doq_transport = quinn::TransportConfig::default();
        doq_transport.max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(timeout.max(Duration::from_secs(30)))
                .context("invalid DoQ idle timeout")?,
        ));
        doq_transport.keep_alive_interval(Some(Duration::from_secs(15)));
        doq_config.transport_config(Arc::new(doq_transport));

        let mut h3_roots = RootCertStore::empty();
        h3_roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for certificate in &ca_certificates {
            h3_roots
                .add(certificate.clone())
                .context("failed to add upstream CA certificate to HTTP/3 roots")?;
        }
        let mut h3_tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .context("failed to configure DoH3 TLS")?
            .with_root_certificates(h3_roots)
            .with_no_client_auth();
        h3_tls.alpn_protocols = vec![b"h3".to_vec()];
        let h3_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(h3_tls)
            .context("failed to configure DoH3 client TLS")?;
        let mut h3_config = quinn::ClientConfig::new(Arc::new(h3_crypto));
        let mut h3_transport = quinn::TransportConfig::default();
        h3_transport.max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(timeout.max(Duration::from_secs(30)))
                .context("invalid DoH3 idle timeout")?,
        ));
        h3_transport.keep_alive_interval(Some(Duration::from_secs(15)));
        h3_config.transport_config(Arc::new(h3_transport));

        let exchanger = Exchanger {
            upstreams: Arc::new(upstreams),
            priority: config.dns.priority,
            timeout,
            doh: DohClients { fallback, hinted },
            doq: DoqClients::new(doq_config),
            h3: H3Clients::new(h3_config),
            tls: TlsConnector::from(Arc::new(tls_config)),
            exchange_permits: (config.dns.max_upstream_global > 0)
                .then(|| Arc::new(Semaphore::new(config.dns.max_upstream_global))),
            health: Arc::new(Mutex::new(HashMap::new())),
            round_robin: Arc::new(AtomicUsize::new(0)),
            address_health: Arc::new(Mutex::new(AddressHealth::default())),
        };

        Ok(Self {
            exchanger,
            dnssec: config.dns.dnssec,
            cache_fallback_answers: config.dns.cache_fallback_answers,
            validators: Arc::new(Mutex::new(Vec::new())),
        })
    }

    /// Reuse one DNSSEC validator per upstream so hickory's validation cache
    /// (DNSKEY/DS/NSEC proofs) survives across queries.
    fn validator_for(&self, upstream: &Upstream) -> Arc<DnssecDnsHandle<ForwardHandle>> {
        let mut validators = self.validators.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((_, validator)) = validators
            .iter()
            .find(|(candidate, _)| candidate == upstream)
        {
            return validator.clone();
        }
        let forward = ForwardHandle {
            exchanger: self.exchanger.clone(),
            upstream: upstream.clone(),
        };
        let validator = Arc::new(DnssecDnsHandle::new(forward));
        validators.push((upstream.clone(), validator.clone()));
        validator
    }

    pub fn timeout(&self) -> Duration {
        self.exchanger.timeout
    }

    /// Forward a client query upstream according to the configured priority
    /// and domain rules.  In `enforce` mode the answer is validated locally
    /// unless the client set CD; `strict` mode ignores CD and always
    /// validates.
    pub async fn resolve(
        &self,
        client_query: &Message,
        client_dnssec_ok: bool,
    ) -> Result<ResolvedAnswer> {
        let query = upstream_query(client_query, self.dnssec, client_dnssec_ok);
        if should_validate(self.dnssec, client_query.metadata.checking_disabled) {
            return self.resolve_validated(query).await;
        }
        self.exchanger.resolve_message(query).await
    }

    /// Whether an answer should be inserted into the shared cache.  In
    /// `order` mode, answers from a non-primary upstream are served but not
    /// cached unless `cache_fallback_answers` is enabled, so a compromised
    /// fallback cannot poison the cache.
    pub fn should_cache_answer(
        &self,
        upstream: Option<&Upstream>,
        name: &str,
        authenticated: bool,
    ) -> bool {
        if self.cache_fallback_answers {
            return true;
        }
        match upstream {
            Some(upstream) => self.exchanger.is_primary(upstream, name) || authenticated,
            // Unknown origin: a secure DNSSEC answer is still safe to cache;
            // otherwise order mode must assume it came from a fallback.
            None => authenticated || self.exchanger.priority != Priority::Order,
        }
    }

    /// Validate a prepared query with hickory's DNSSEC chain-of-trust code.
    /// Every validation lookup is pinned to one upstream.  If that upstream
    /// cannot produce a valid chain (for example because its encrypted
    /// endpoint returns empty NS responses), the next configured transport is
    /// tried instead of failing the whole query.
    async fn resolve_validated(&self, mut query: Message) -> Result<ResolvedAnswer> {
        let name = query
            .queries
            .first()
            .map(|query| query.name.to_lowercase().to_ascii())
            .unwrap_or_default();
        let candidates = self.exchanger.candidate_upstreams(&name);
        if candidates.is_empty() {
            bail!("no upstream is configured for {name}");
        }

        // Suppress filtering by a validating forwarder: local validation needs
        // the original RRSIG and NSEC records even when the answer is bogus.
        query.metadata.checking_disabled = true;
        query.edns.get_or_insert_with(Edns::new).set_dnssec_ok(true);

        if self.exchanger.priority == Priority::All {
            return self.resolve_validated_all(query, candidates).await;
        }

        let mut failures = Vec::new();
        for upstream in candidates {
            let validator = self.validator_for(&upstream);
            match validate_once(&validator, query.clone()).await {
                Ok(message) => {
                    let authenticated = message.metadata.authentic_data;
                    return Ok(ResolvedAnswer {
                        response: message,
                        upstream: Some(upstream),
                        authenticated,
                    });
                }
                Err(error) => {
                    debug!(
                        upstream = %upstream.table,
                        transport = ?upstream.transport,
                        %error,
                        "DNSSEC validation failed, trying next upstream"
                    );
                    failures.push(format!(
                        "{} {:?}: {error:#}",
                        upstream.table, upstream.transport
                    ));
                }
            }
        }

        bail!(
            "DNSSEC validation failed on all upstreams: {}",
            failures.join("; ")
        )
    }

    /// `priority = "all"` keeps its fan-out during validation: run pinned
    /// validation attempts concurrently and return the first valid answer.
    async fn resolve_validated_all(
        &self,
        query: Message,
        candidates: Vec<Upstream>,
    ) -> Result<ResolvedAnswer> {
        let mut remaining = candidates.into_iter();
        let mut tasks: JoinSet<(Upstream, Result<Message>)> = JoinSet::new();
        let mut failures = Vec::new();

        for _ in 0..MAX_PARALLEL_UPSTREAMS {
            let Some(upstream) = remaining.next() else {
                break;
            };
            spawn_validation(
                &mut tasks,
                self.exchanger.clone(),
                self.validators.clone(),
                &query,
                upstream,
            );
        }

        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok((upstream, Ok(message))) => {
                    tasks.abort_all();
                    let authenticated = message.metadata.authentic_data;
                    return Ok(ResolvedAnswer {
                        response: message,
                        upstream: Some(upstream),
                        authenticated,
                    });
                }
                Ok((upstream, Err(error))) => {
                    debug!(
                        upstream = %upstream.table,
                        transport = ?upstream.transport,
                        %error,
                        "DNSSEC validation failed for upstream"
                    );
                    failures.push(format!(
                        "{} {:?}: {error:#}",
                        upstream.table, upstream.transport
                    ));
                }
                Err(error) => failures.push(format!("validation task failed: {error}")),
            }

            if let Some(upstream) = remaining.next() {
                spawn_validation(
                    &mut tasks,
                    self.exchanger.clone(),
                    self.validators.clone(),
                    &query,
                    upstream,
                );
            }
        }

        bail!(
            "DNSSEC validation failed on all upstreams: {}",
            failures.join("; ")
        )
    }
}

/// Maximum number of endpoints queried concurrently by `priority = "all"`.
const MAX_PARALLEL_UPSTREAMS: usize = 8;

fn spawn_validation(
    tasks: &mut JoinSet<(Upstream, Result<Message>)>,
    exchanger: Exchanger,
    validators: Validators,
    query: &Message,
    upstream: Upstream,
) {
    let query = query.clone();
    tasks.spawn(async move {
        let validator = {
            let mut guard = validators.lock().unwrap_or_else(|p| p.into_inner());
            if let Some((_, v)) = guard.iter().find(|(c, _)| c == &upstream) {
                v.clone()
            } else {
                let forward = ForwardHandle {
                    exchanger: exchanger.clone(),
                    upstream: upstream.clone(),
                };
                let v = Arc::new(DnssecDnsHandle::new(forward));
                guard.push((upstream.clone(), v.clone()));
                v
            }
        };
        let result = validate_once(&validator, query).await;
        (upstream, result)
    });
}

fn spawn_exchange(
    tasks: &mut JoinSet<(Upstream, Result<Message>)>,
    exchanger: &Exchanger,
    query: &Message,
    upstream: &Upstream,
) {
    let upstream = upstream.clone();
    let query = query.clone();
    let exchanger = exchanger.clone();
    tasks.spawn(async move {
        let response = exchanger.exchange_one(&upstream, &query).await;
        (upstream, response)
    });
}

impl Exchanger {
    async fn exchange_one(&self, upstream: &Upstream, query: &Message) -> Result<Message> {
        let _permit = match &self.exchange_permits {
            Some(permits) => Some(
                permits
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| anyhow::anyhow!("upstream exchange limiter closed"))?,
            ),
            None => None,
        };
        let result = exchange(
            upstream,
            query,
            self.timeout,
            &self.doh,
            &self.doq,
            &self.h3,
            &self.tls,
            &self.address_health,
        )
        .await;
        self.record_health(&upstream.table, result.is_ok());
        result
    }

    fn record_health(&self, table: &str, success: bool) {
        let mut health = self.health.lock().unwrap_or_else(|p| p.into_inner());
        let entry = health.entry(table.to_string()).or_default();
        if success {
            entry.successes = entry.successes.saturating_add(1);
            entry.consecutive_failures = 0;
            if entry.down {
                entry.down = false;
                info!(
                    upstream = %table,
                    successes = entry.successes,
                    failures = entry.failures,
                    "upstream recovered"
                );
            }
        } else {
            entry.failures = entry.failures.saturating_add(1);
            entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
            if !entry.down && entry.consecutive_failures >= HEALTH_FAILURE_THRESHOLD {
                entry.down = true;
                warn!(
                    upstream = %table,
                    consecutive_failures = entry.consecutive_failures,
                    successes = entry.successes,
                    failures = entry.failures,
                    "upstream marked unhealthy"
                );
            }
        }
    }

    fn candidates(&self, name: &str) -> Vec<&Upstream> {
        let specific: Vec<&Upstream> = self
            .upstreams
            .iter()
            .filter(|upstream| upstream.is_domain_specific() && upstream.applies_to(name))
            .collect();

        if specific.is_empty() {
            self.upstreams
                .iter()
                .filter(|upstream| !upstream.is_domain_specific())
                .collect()
        } else {
            specific
        }
    }

    /// Owned candidate list in the order this resolver would try them.  Used
    /// by DNSSEC validation so a failure can move on to the next transport.
    fn candidate_upstreams(&self, name: &str) -> Vec<Upstream> {
        let mut candidates: Vec<Upstream> = self.candidates(name).into_iter().cloned().collect();
        match self.priority {
            Priority::RoundRobin if !candidates.is_empty() => {
                let start = self.round_robin.fetch_add(1, Ordering::Relaxed);
                let length = candidates.len();
                candidates.rotate_left(start % length);
            }
            Priority::Random => candidates.shuffle(&mut rand::thread_rng()),
            _ => {}
        }
        candidates
    }

    fn is_primary(&self, upstream: &Upstream, name: &str) -> bool {
        if self.priority != Priority::Order {
            return true;
        }
        self.candidates(name)
            .first()
            .is_some_and(|candidate| candidate.table == upstream.table)
    }

    /// Select upstreams for a prepared query and exchange it.
    async fn resolve_message(&self, query: Message) -> Result<ResolvedAnswer> {
        let name = query
            .queries
            .first()
            .map(|query| query.name.to_lowercase().to_ascii())
            .unwrap_or_default();

        let candidates = self.candidates(&name);

        if candidates.is_empty() {
            bail!("no upstream is configured for {name}");
        }

        match self.priority {
            Priority::All => self.resolve_all(&query, candidates).await,
            Priority::Order => self.resolve_sequential(&query, candidates).await,
            Priority::RoundRobin => {
                let start = self.round_robin.fetch_add(1, Ordering::Relaxed);
                let mut rotated = candidates;
                if !rotated.is_empty() {
                    let length = rotated.len();
                    rotated.rotate_left(start % length);
                }
                self.resolve_sequential(&query, rotated).await
            }
            Priority::Random => {
                let mut shuffled = candidates;
                shuffled.shuffle(&mut rand::thread_rng());
                self.resolve_sequential(&query, shuffled).await
            }
        }
    }

    async fn resolve_sequential(
        &self,
        query: &Message,
        candidates: Vec<&Upstream>,
    ) -> Result<ResolvedAnswer> {
        let mut errors = Vec::new();
        let mut last_retryable = None;

        for upstream in candidates {
            match self.exchange_one(upstream, query).await {
                Ok(response) => {
                    if retryable_response(&response) {
                        warn!(
                            upstream = %upstream.table,
                            response = ?response.metadata.response_code,
                            "upstream returned a retryable response"
                        );
                        last_retryable = Some((response, upstream.clone()));
                    } else {
                        return Ok(ResolvedAnswer {
                            response,
                            upstream: Some(upstream.clone()),
                            authenticated: false,
                        });
                    }
                }
                Err(error) => {
                    debug!(
                        upstream = %upstream.table,
                        transport = ?upstream.transport,
                        %error,
                        "upstream attempt failed"
                    );
                    errors.push(format!("{}: {error:#}", upstream.table));
                }
            }
        }

        if let Some((response, upstream)) = last_retryable {
            return Ok(ResolvedAnswer {
                response,
                upstream: Some(upstream),
                authenticated: false,
            });
        }

        bail!("all upstream attempts failed: {}", errors.join("; "))
    }

    /// Query up to `MAX_PARALLEL_UPSTREAMS` candidates at a time.  Bounding
    /// the fan-out keeps one `all`-mode query from monopolising the global
    /// upstream exchange permits.
    async fn resolve_all(
        &self,
        query: &Message,
        candidates: Vec<&Upstream>,
    ) -> Result<ResolvedAnswer> {
        let mut remaining = candidates.into_iter();
        let mut tasks: JoinSet<(Upstream, Result<Message>)> = JoinSet::new();
        let mut errors = Vec::new();
        let mut last_retryable = None;

        for _ in 0..MAX_PARALLEL_UPSTREAMS {
            let Some(upstream) = remaining.next() else {
                break;
            };
            spawn_exchange(&mut tasks, self, query, upstream);
        }

        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok((upstream, Ok(response))) => {
                    if retryable_response(&response) {
                        warn!(
                            upstream = %upstream.table,
                            response = ?response.metadata.response_code,
                            "upstream returned a retryable response"
                        );
                        last_retryable = Some((response, upstream));
                    } else {
                        tasks.abort_all();
                        return Ok(ResolvedAnswer {
                            response,
                            upstream: Some(upstream),
                            authenticated: false,
                        });
                    }
                }
                Ok((upstream, Err(error))) => {
                    debug!(
                        upstream = %upstream.table,
                        transport = ?upstream.transport,
                        %error,
                        "upstream attempt failed"
                    );
                    errors.push(format!("{}: {error:#}", upstream.table));
                }
                Err(error) => errors.push(format!("upstream task failed: {error}")),
            }

            if let Some(upstream) = remaining.next() {
                spawn_exchange(&mut tasks, self, query, upstream);
            }
        }

        if let Some((response, upstream)) = last_retryable {
            return Ok(ResolvedAnswer {
                response,
                upstream: Some(upstream),
                authenticated: false,
            });
        }

        bail!("all upstream attempts failed: {}", errors.join("; "))
    }
}

#[allow(clippy::too_many_arguments)]
async fn exchange(
    upstream: &Upstream,
    query: &Message,
    timeout: Duration,
    doh: &DohClients,
    doq: &DoqClients,
    h3: &H3Clients,
    tls: &TlsConnector,
    address_health: &Arc<Mutex<AddressHealth>>,
) -> Result<Message> {
    // RFC 9250 requires the DNS message ID to be zero on DoQ streams.
    let mut query = query.clone();
    if matches!(&upstream.transport, Transport::Doq { .. }) {
        query.metadata.id = 0;
    }

    let wire = query.to_vec().context("failed to encode upstream query")?;
    if wire.len() > MAX_DNS_MESSAGE {
        bail!("upstream query is too large");
    }

    let raw = tokio::time::timeout(timeout, async {
        match &upstream.transport {
            Transport::Udp { address } => exchange_udp(*address, &wire).await,
            Transport::Dot { host, port, hints } => {
                exchange_dot(tls, address_health, host, *port, hints, &wire, timeout).await
            }
            Transport::Doq { host, port, hints } => {
                exchange_doq(doq, host, *port, hints, &wire, timeout).await
            }
            Transport::Doh { url, hints } => exchange_doh(doh, url, hints, &wire).await,
            Transport::Doh3 { url, hints } => exchange_doh3(h3, url, hints, &wire, timeout).await,
        }
    })
    .await
    .context("upstream attempt timed out")??;

    if raw.len() > MAX_DNS_MESSAGE {
        bail!("upstream response is too large");
    }

    let response =
        Message::from_vec(&raw).context("upstream returned an unparsable DNS message")?;
    validate_response(&query, &response)?;
    Ok(response)
}

async fn exchange_udp(address: SocketAddr, wire: &[u8]) -> Result<Vec<u8>> {
    let bind_address = match address {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::from([0, 0, 0, 0]), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::from([0u16; 8]), 0),
    };
    let socket = UdpSocket::bind(bind_address)
        .await
        .context("failed to bind UDP socket")?;
    socket
        .connect(address)
        .await
        .context("failed to connect UDP socket")?;
    socket
        .send(wire)
        .await
        .context("failed to send UDP query")?;

    let mut buffer = vec![0u8; MAX_DNS_MESSAGE];
    let read = socket
        .recv(&mut buffer)
        .await
        .context("failed to receive UDP response")?;
    buffer.truncate(read);

    // A truncated UDP response must be retried over TCP.
    let truncated = Message::from_vec(&buffer)
        .map(|message| message.metadata.truncation)
        .unwrap_or(false);
    if truncated {
        return exchange_tcp(address, wire).await;
    }

    Ok(buffer)
}

async fn exchange_tcp(address: SocketAddr, wire: &[u8]) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect(address)
        .await
        .with_context(|| format!("failed to connect to {address}"))?;
    stream.set_nodelay(true).ok();
    write_frame(&mut stream, wire).await?;
    read_frame(&mut stream).await
}

async fn exchange_dot(
    connector: &TlsConnector,
    address_health: &Arc<Mutex<AddressHealth>>,
    host: &str,
    port: u16,
    hints: &[IpAddr],
    wire: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let literal = host.parse::<IpAddr>().ok();
    let mut attempts: Vec<SocketAddr> = Vec::new();

    if let Some(address) = literal {
        attempts.push(SocketAddr::new(address, port));
    } else {
        // The plain addresses in this table are the expected addresses of the
        // DoT hostname; try them before asking the system resolver.
        for hint in hints {
            let address = SocketAddr::new(*hint, port);
            if !attempts.contains(&address) {
                attempts.push(address);
            }
        }
    }

    let attempts = address_health
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .order(host, port, attempts);
    let mut last_error = None;
    for (index, address) in attempts.iter().enumerate() {
        match attempt_dot(
            connector,
            host,
            *address,
            wire,
            deadline,
            attempts.len() - index,
        )
        .await
        {
            Ok(raw) => {
                address_health
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .succeeded(host, *address);
                return Ok(raw);
            }
            Err(error) => {
                if is_transport_failure(&error) {
                    address_health
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .failed(host, *address);
                }
                debug!(host = %host, %address, %error, "DoT address failed");
                last_error = Some(error);
            }
        }
    }

    if literal.is_some() {
        return Err(last_error.unwrap_or_else(|| anyhow::anyhow!("DoT host {host} is unusable")));
    }

    debug!(
        host = %host,
        error = ?last_error,
        "hinted DoT addresses failed, falling back to system resolution"
    );

    // Fall back to the system resolver, for example when the plain addresses
    // in the same table belong to a different provider.  Resolution results
    // are collected first so each address gets a share of the remaining
    // timeout; otherwise an unreachable IPv6 address can consume the whole
    // budget and prevent the working IPv4 address from being tried.
    let resolved: Vec<SocketAddr> = lookup_host((host, port))
        .await
        .with_context(|| format!("failed to resolve DoT host {host}"))?
        .filter(|address| !attempts.contains(address))
        .collect();
    let resolved = address_health
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .order(host, port, resolved);
    for (index, address) in resolved.iter().enumerate() {
        match attempt_dot(
            connector,
            host,
            *address,
            wire,
            deadline,
            resolved.len() - index,
        )
        .await
        {
            Ok(raw) => {
                address_health
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .succeeded(host, *address);
                return Ok(raw);
            }
            Err(error) => {
                if is_transport_failure(&error) {
                    address_health
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .failed(host, *address);
                }
                debug!(host = %host, %address, %error, "DoT address failed");
                last_error = Some(error);
            }
        }
    }

    if let Some(error) = last_error {
        return Err(error);
    }
    bail!("DoT host {host} has no address")
}

/// Distinguish transport failures from application-level DNS responses.  Only
/// the former indicate that the address itself is unusable.
fn is_transport_failure(error: &anyhow::Error) -> bool {
    for cause in error.chain() {
        if cause.is::<tokio::time::error::Elapsed>() || cause.is::<quinn::ConnectionError>() {
            return true;
        }
        if let Some(io_error) = cause.downcast_ref::<std::io::Error>() {
            match io_error.kind() {
                std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::NotConnected
                | std::io::ErrorKind::NetworkUnreachable
                | std::io::ErrorKind::HostUnreachable
                | std::io::ErrorKind::AddrInUse
                | std::io::ErrorKind::AddrNotAvailable => return true,
                _ => {}
            }
        }
        let message = cause.to_string().to_lowercase();
        if message.contains("timed out")
            || message.contains("handshake")
            || message.contains("connect")
            || message.contains("resolve")
            || message.contains("bind")
            || message.contains("network")
            || message.contains("no address")
        {
            return true;
        }
    }
    false
}

/// Runs one address attempt with a share of the remaining exchange budget.
/// A hostname can resolve to several IPv4 and IPv6 addresses; without this a
/// single black-holed address (commonly an unreachable IPv6 route) would use
/// the entire timeout and failover would never reach a working address.
fn attempt_timeout(deadline: Instant, attempts_left: usize) -> Option<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return None;
    }
    Some((left / attempts_left.max(1) as u32).max(Duration::from_millis(250)))
}

async fn attempt_dot(
    connector: &TlsConnector,
    host: &str,
    address: SocketAddr,
    wire: &[u8],
    deadline: Instant,
    attempts_left: usize,
) -> Result<Vec<u8>> {
    let Some(per_attempt) = attempt_timeout(deadline, attempts_left) else {
        bail!("DoT exchange deadline exceeded");
    };
    tokio::time::timeout(per_attempt, exchange_dot_at(connector, host, address, wire))
        .await
        .with_context(|| format!("DoT attempt to {host} ({address}) timed out"))?
}

async fn exchange_dot_at(
    connector: &TlsConnector,
    host: &str,
    address: SocketAddr,
    wire: &[u8],
) -> Result<Vec<u8>> {
    let stream = TcpStream::connect(address)
        .await
        .with_context(|| format!("failed to connect to DoT server {address}"))?;
    stream.set_nodelay(true).ok();

    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| anyhow::anyhow!("invalid DoT server name {host:?}"))?;
    let mut stream = connector
        .connect(server_name, stream)
        .await
        .with_context(|| format!("DoT handshake with {host} ({address}) failed"))?;

    write_frame(&mut stream, wire).await?;
    read_frame(&mut stream).await
}

async fn exchange_doq(
    clients: &DoqClients,
    host: &str,
    port: u16,
    hints: &[IpAddr],
    wire: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let literal = host.parse::<IpAddr>().ok();
    let mut attempts: Vec<SocketAddr> = Vec::new();

    if let Some(address) = literal {
        attempts.push(SocketAddr::new(address, port));
    } else {
        for hint in hints {
            let address = SocketAddr::new(*hint, port);
            if !attempts.contains(&address) {
                attempts.push(address);
            }
        }
    }

    let attempts = clients.health().order(host, port, attempts);
    let mut last_error = None;
    for (index, address) in attempts.iter().enumerate() {
        match attempt_doq(
            clients,
            host,
            *address,
            wire,
            deadline,
            attempts.len() - index,
        )
        .await
        {
            Ok(raw) => {
                clients.health().succeeded(host, *address);
                return Ok(raw);
            }
            Err(error) => {
                if is_transport_failure(&error) {
                    clients.health().failed(host, *address);
                }
                debug!(host = %host, %address, %error, "DoQ address failed");
                last_error = Some(error);
            }
        }
    }

    if literal.is_some() {
        return Err(last_error.unwrap_or_else(|| anyhow::anyhow!("DoQ host {host} is unusable")));
    }

    debug!(
        host = %host,
        error = ?last_error,
        "hinted DoQ addresses failed, falling back to system resolution"
    );

    // Collect the resolution results before trying them so that every address
    // gets a share of the remaining timeout.  This matters for hosts whose
    // AAAA records are listed first but are unreachable from the current
    // network; previously the first QUIC handshake could consume the entire
    // budget and the IPv4 addresses were never attempted.
    let resolved: Vec<SocketAddr> = lookup_host((host, port))
        .await
        .with_context(|| format!("failed to resolve DoQ host {host}"))?
        .filter(|address| !attempts.contains(address))
        .collect();
    let resolved = clients.health().order(host, port, resolved);
    for (index, address) in resolved.iter().enumerate() {
        match attempt_doq(
            clients,
            host,
            *address,
            wire,
            deadline,
            resolved.len() - index,
        )
        .await
        {
            Ok(raw) => {
                clients.health().succeeded(host, *address);
                return Ok(raw);
            }
            Err(error) => {
                if is_transport_failure(&error) {
                    clients.health().failed(host, *address);
                }
                debug!(host = %host, %address, %error, "DoQ address failed");
                last_error = Some(error);
            }
        }
    }

    if let Some(error) = last_error {
        return Err(error);
    }
    bail!("DoQ host {host} has no address")
}

async fn attempt_doq(
    clients: &DoqClients,
    host: &str,
    address: SocketAddr,
    wire: &[u8],
    deadline: Instant,
    attempts_left: usize,
) -> Result<Vec<u8>> {
    let Some(per_attempt) = attempt_timeout(deadline, attempts_left) else {
        bail!("DoQ exchange deadline exceeded");
    };
    tokio::time::timeout(per_attempt, exchange_doq_at(clients, host, address, wire))
        .await
        .with_context(|| format!("DoQ attempt to {host} ({address}) timed out"))?
}

async fn exchange_doq_at(
    clients: &DoqClients,
    host: &str,
    address: SocketAddr,
    wire: &[u8],
) -> Result<Vec<u8>> {
    let key: DoqKey = (host.to_ascii_lowercase(), address);
    let mut last_error = None;

    for attempt in 0..2 {
        let connection = match clients.cached(&key) {
            Some(connection) => connection,
            None => {
                let endpoint = clients.endpoint_for(address)?;
                let connecting = endpoint.connect(address, host).with_context(|| {
                    format!("failed to start DoQ connection to {host} ({address})")
                })?;
                let connection = connecting
                    .await
                    .with_context(|| format!("DoQ handshake with {host} ({address}) failed"))?;
                clients.store(key.clone(), connection)
            }
        };

        match doq_query(&connection, wire).await {
            Ok(raw) => return Ok(raw),
            Err(error) => {
                debug!(host = %host, %address, %error, "DoQ query failed");
                clients.invalidate(&key);
                last_error = Some(error);
                if attempt == 1 {
                    break;
                }
            }
        }
    }

    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("DoQ query to {host} failed")))
}

async fn doq_query(connection: &quinn::Connection, wire: &[u8]) -> Result<Vec<u8>> {
    let (mut send, mut recv) = connection
        .open_bi()
        .await
        .context("failed to open DoQ stream")?;
    write_frame(&mut send, wire).await?;
    send.finish().context("failed to finish DoQ stream")?;
    let raw = read_frame(&mut recv).await?;
    if raw.is_empty() {
        bail!("DoQ server returned an empty response");
    }
    Ok(raw)
}

async fn exchange_doh3(
    clients: &H3Clients,
    url: &Url,
    hints: &[IpAddr],
    wire: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("DoH3 URL has no host"))?;
    let port = url.port_or_known_default().unwrap_or(443);
    let deadline = Instant::now() + timeout;
    let literal = host.parse::<IpAddr>().ok();
    let mut attempts: Vec<SocketAddr> = Vec::new();

    if let Some(address) = literal {
        attempts.push(SocketAddr::new(address, port));
    } else {
        for hint in hints {
            let address = SocketAddr::new(*hint, port);
            if !attempts.contains(&address) {
                attempts.push(address);
            }
        }
    }

    let attempts = clients.health().order(host, port, attempts);
    let mut last_error = None;
    for (index, address) in attempts.iter().enumerate() {
        match attempt_doh3(
            clients,
            host,
            url,
            *address,
            wire,
            deadline,
            attempts.len() - index,
        )
        .await
        {
            Ok(raw) => {
                clients.health().succeeded(host, *address);
                return Ok(raw);
            }
            Err(error) => {
                if is_transport_failure(&error) {
                    clients.health().failed(host, *address);
                }
                debug!(host = %host, %address, %error, "DoH3 address failed");
                last_error = Some(error);
            }
        }
    }

    if literal.is_some() {
        return Err(last_error.unwrap_or_else(|| anyhow::anyhow!("DoH3 host {host} is unusable")));
    }

    debug!(
        host = %host,
        error = ?last_error,
        "hinted DoH3 addresses failed, falling back to system resolution"
    );

    let resolved: Vec<SocketAddr> = lookup_host((host, port))
        .await
        .with_context(|| format!("failed to resolve DoH3 host {host}"))?
        .filter(|address| !attempts.contains(address))
        .collect();
    let resolved = clients.health().order(host, port, resolved);
    for (index, address) in resolved.iter().enumerate() {
        match attempt_doh3(
            clients,
            host,
            url,
            *address,
            wire,
            deadline,
            resolved.len() - index,
        )
        .await
        {
            Ok(raw) => {
                clients.health().succeeded(host, *address);
                return Ok(raw);
            }
            Err(error) => {
                if is_transport_failure(&error) {
                    clients.health().failed(host, *address);
                }
                debug!(host = %host, %address, %error, "DoH3 address failed");
                last_error = Some(error);
            }
        }
    }

    if let Some(error) = last_error {
        return Err(error);
    }
    bail!("DoH3 host {host} has no address")
}

async fn attempt_doh3(
    clients: &H3Clients,
    host: &str,
    url: &Url,
    address: SocketAddr,
    wire: &[u8],
    deadline: Instant,
    attempts_left: usize,
) -> Result<Vec<u8>> {
    let Some(per_attempt) = attempt_timeout(deadline, attempts_left) else {
        bail!("DoH3 exchange deadline exceeded");
    };
    tokio::time::timeout(
        per_attempt,
        exchange_doh3_at(clients, host, url, address, wire),
    )
    .await
    .with_context(|| format!("DoH3 attempt to {host} ({address}) timed out"))?
}

async fn exchange_doh3_at(
    clients: &H3Clients,
    host: &str,
    url: &Url,
    address: SocketAddr,
    wire: &[u8],
) -> Result<Vec<u8>> {
    let key = (host.to_ascii_lowercase(), address);
    let mut last_error = None;

    for attempt in 0..2 {
        let mut sender = match clients.cached(&key) {
            Some(sender) => sender,
            None => match clients.connect(key.clone(), host, address).await {
                Ok(sender) => sender,
                Err(error) => {
                    debug!(host = %host, %address, %error, "DoH3 connection failed");
                    last_error = Some(error);
                    continue;
                }
            },
        };

        match h3_request(&mut sender, url, wire).await {
            Ok(raw) => return Ok(raw),
            Err(error) => {
                debug!(host = %host, %address, %error, "DoH3 query failed");
                clients.invalidate(&key);
                last_error = Some(error);
                if attempt == 1 {
                    break;
                }
            }
        }
    }

    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("DoH3 query to {host} failed")))
}

async fn h3_request(sender: &mut H3Sender, url: &Url, wire: &[u8]) -> Result<Vec<u8>> {
    let uri: http::Uri = url
        .as_str()
        .parse()
        .with_context(|| format!("invalid DoH3 URL {url}"))?;
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header(http::header::CONTENT_TYPE, "application/dns-message")
        .header(http::header::ACCEPT, "application/dns-message")
        .header(http::header::CONTENT_LENGTH, wire.len().to_string())
        .body(())
        .context("failed to build DoH3 request")?;

    let mut stream = sender
        .send_request(request)
        .await
        .context("failed to open DoH3 request stream")?;
    stream
        .send_data(Bytes::copy_from_slice(wire))
        .await
        .context("failed to send DoH3 request body")?;
    stream
        .finish()
        .await
        .context("failed to finish DoH3 request stream")?;

    let response = stream
        .recv_response()
        .await
        .context("failed to read DoH3 response headers")?;
    if response.status() != http::StatusCode::OK {
        bail!("DoH3 server returned HTTP {}", response.status());
    }
    if !is_dns_message_content_type(response.headers()) {
        bail!("DoH3 server returned a non-DNS content type");
    }

    let mut body = Vec::new();
    while let Some(mut chunk) = stream
        .recv_data()
        .await
        .context("failed to read DoH3 response body")?
    {
        if body.len() + chunk.remaining() > MAX_DNS_MESSAGE {
            bail!("DoH3 response exceeds the DNS message size limit");
        }
        while chunk.has_remaining() {
            let bytes = chunk.chunk();
            body.extend_from_slice(bytes);
            let length = bytes.len();
            chunk.advance(length);
        }
    }
    if body.is_empty() {
        bail!("DoH3 server returned an empty DNS response");
    }
    Ok(body)
}

fn is_dns_message_content_type(headers: &http::HeaderMap) -> bool {
    headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(|value| value.trim().eq_ignore_ascii_case("application/dns-message"))
        .unwrap_or(false)
}

async fn exchange_doh(
    clients: &DohClients,
    url: &Url,
    hints: &[IpAddr],
    wire: &[u8],
) -> Result<Vec<u8>> {
    if !hints.is_empty() {
        if let Some(host) = url.host_str() {
            if host.parse::<IpAddr>().is_err() {
                if let Some(client) = clients.hinted.get(&doh_key(host, hints)) {
                    match doh_request(client, url, wire).await {
                        Ok(raw) => return Ok(raw),
                        Err(error) => debug!(
                            host = %host,
                            %error,
                            "hinted DoH addresses failed, falling back to system resolution"
                        ),
                    }
                }
            }
        }
    }

    doh_request(&clients.fallback, url, wire).await
}

async fn doh_request(http: &reqwest::Client, url: &Url, wire: &[u8]) -> Result<Vec<u8>> {
    let response = http
        .post(url.clone())
        .header(reqwest::header::CONTENT_TYPE, "application/dns-message")
        .header(reqwest::header::ACCEPT, "application/dns-message")
        .body(wire.to_vec())
        .send()
        .await
        .with_context(|| format!("DoH request to {url} failed"))?;

    let status = response.status();
    if !status.is_success() {
        bail!("DoH server {url} returned HTTP {status}");
    }
    if !is_dns_message_content_type(response.headers()) {
        bail!("DoH server {url} returned a non-DNS content type");
    }

    // Never buffer an arbitrary amount of data from a remote server: enforce
    // the DNS message limit while the body is still streaming.
    if let Some(length) = response.content_length() {
        if length > MAX_DNS_MESSAGE as u64 {
            bail!("DoH response from {url} is too large");
        }
    }

    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.with_context(|| format!("failed to read DoH response from {url}"))?;
        if body.len().saturating_add(chunk.len()) > MAX_DNS_MESSAGE {
            bail!("DoH response from {url} is too large");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn write_frame<W>(writer: &mut W, wire: &[u8]) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    if wire.len() > MAX_DNS_MESSAGE {
        bail!("DNS message is too large for length-prefixed framing");
    }
    writer
        .write_all(&(wire.len() as u16).to_be_bytes())
        .await
        .context("failed to write DNS frame length")?;
    writer
        .write_all(wire)
        .await
        .context("failed to write DNS frame")?;
    writer.flush().await.context("failed to flush DNS frame")?;
    Ok(())
}

async fn read_frame<R>(reader: &mut R) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut length = [0u8; 2];
    reader
        .read_exact(&mut length)
        .await
        .context("failed to read DNS frame length")?;
    let length = u16::from_be_bytes(length) as usize;
    if length == 0 {
        bail!("received an empty DNS frame");
    }

    let mut buffer = vec![0u8; length];
    reader
        .read_exact(&mut buffer)
        .await
        .context("failed to read DNS frame")?;
    Ok(buffer)
}

fn should_validate(dnssec: DnssecMode, checking_disabled: bool) -> bool {
    match dnssec {
        DnssecMode::Strict => true,
        DnssecMode::Enforce => !checking_disabled,
        DnssecMode::Allow | DnssecMode::Off => false,
    }
}

fn upstream_query(client_query: &Message, dnssec: DnssecMode, client_dnssec_ok: bool) -> Message {
    let mut query = client_query.clone();
    query.metadata.id = rand::random();
    query.metadata.message_type = MessageType::Query;
    query.metadata.authoritative = false;
    query.metadata.truncation = false;
    query.metadata.recursion_available = false;
    query.metadata.recursion_desired = true;
    query.metadata.authentic_data = false;
    query.answers.clear();
    query.authorities.clear();
    query.additionals.clear();

    let dnssec_ok = match dnssec {
        DnssecMode::Off => false,
        DnssecMode::Allow => client_dnssec_ok,
        DnssecMode::Enforce | DnssecMode::Strict => true,
    };

    // Client EDNS options are intentionally not forwarded; a fresh OPT record
    // avoids leaking client-specific options into a shared cache.
    let mut edns = Edns::new();
    edns.set_max_payload(UPSTREAM_EDNS_PAYLOAD);
    edns.set_dnssec_ok(dnssec_ok);
    query.set_edns(edns);

    query
}

fn validate_response(query: &Message, response: &Message) -> Result<()> {
    if response.metadata.id != query.metadata.id {
        bail!(
            "upstream response ID mismatch ({} != {})",
            response.metadata.id,
            query.metadata.id
        );
    }
    if response.metadata.message_type != MessageType::Response {
        bail!("upstream message is not a response");
    }
    if response.metadata.op_code != query.metadata.op_code {
        bail!("upstream response opcode mismatch");
    }
    if response.queries.len() != query.queries.len() {
        bail!("upstream response question count mismatch");
    }

    for (got, expected) in response.queries.iter().zip(query.queries.iter()) {
        if got.name != expected.name
            || got.query_type != expected.query_type
            || got.query_class != expected.query_class
        {
            bail!("upstream response question mismatch");
        }
    }

    Ok(())
}

fn retryable_response(response: &Message) -> bool {
    matches!(
        response.metadata.response_code,
        ResponseCode::ServFail
            | ResponseCode::Refused
            | ResponseCode::NotImp
            | ResponseCode::FormErr
    )
}

#[cfg(test)]
mod tests {
    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query},
        rr::{rdata::A, Name, RData, Record, RecordType},
    };

    use super::*;

    fn query() -> Message {
        let mut message = Message::new(0x1234, MessageType::Query, OpCode::Query);
        message.metadata.recursion_desired = true;
        message.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
        ));
        message
    }

    fn response_for(query: &Message) -> Message {
        let mut response = Message::response(query.metadata.id, OpCode::Query);
        response.metadata.recursion_available = true;
        response.queries = query.queries.clone();
        response
    }

    #[test]
    fn accepts_a_matching_response() {
        let query = query();
        let response = response_for(&query);
        assert!(validate_response(&query, &response).is_ok());
    }

    #[test]
    fn fallback_answers_are_not_cached_but_secure_unknown_origin_is() {
        let config = Config::parse(
            r#"
            [server]
            address = ["127.0.0.1"]
            [dns]
            priority = "order"
            cache_fallback_answers = false
            [dns.1]
            ipv4 = ["192.0.2.1"]
            domains = ["example.net"]
            [dns.2]
            ipv4 = ["192.0.2.2"]
            "#,
        )
        .expect("test config");
        let resolver = Resolver::new(&config).expect("resolver");
        let fallback = Upstream {
            transport: Transport::Udp {
                address: "192.0.2.2:53".parse().unwrap(),
            },
            domains: Vec::new(),
            table: "2".to_string(),
        };

        // Table 2 is primary for example.com, but only a fallback for
        // example.net.
        assert!(resolver.should_cache_answer(Some(&fallback), "example.com.", false));
        assert!(!resolver.should_cache_answer(Some(&fallback), "example.net.", false));
        // Unknown origin: insecure answers stay uncached in order mode, but a
        // DNSSEC-secure answer is safe to cache.
        assert!(!resolver.should_cache_answer(None, "example.net.", false));
        assert!(resolver.should_cache_answer(None, "example.net.", true));
    }

    #[test]
    fn address_health_prefers_successful_and_skips_failed() {
        let v6: SocketAddr = "[2a07:a8c0::4e:8b34]:853".parse().unwrap();
        let v4a: SocketAddr = "45.90.28.97:853".parse().unwrap();
        let v4b: SocketAddr = "45.90.30.97:853".parse().unwrap();
        let addresses = vec![v6, v4a, v4b];
        let now = Instant::now();
        let mut health = AddressHealth::default();

        assert_eq!(
            health.order_at("dns.example", 853, addresses.clone(), now),
            addresses
        );

        health.failed("dns.example", v6);
        assert_eq!(
            health.order_at(
                "dns.example",
                853,
                addresses.clone(),
                now + Duration::from_secs(1)
            ),
            vec![v4a, v4b]
        );

        health.succeeded("dns.example", v4b);
        assert_eq!(
            health.order_at(
                "dns.example",
                853,
                addresses.clone(),
                now + Duration::from_secs(2)
            ),
            vec![v4b, v4a]
        );

        health.failed("dns.example", v4a);
        health.failed("dns.example", v4b);
        // Every address is cooling down: probe in the configured order.
        assert_eq!(
            health.order_at(
                "dns.example",
                853,
                addresses.clone(),
                now + Duration::from_secs(3)
            ),
            addresses
        );
        assert_eq!(
            health.order_at(
                "dns.example",
                853,
                addresses.clone(),
                now + ADDRESS_FAILURE_COOLDOWN + Duration::from_secs(1)
            ),
            addresses
        );
    }

    #[test]
    fn validation_candidates_follow_configured_transport_order() {
        let config = Config::parse(
            r#"
            [server]
            address = ["127.0.0.1"]
            [dns]
            priority = "order"
            [dns.1]
            ipv4 = ["192.0.2.1", "192.0.2.2"]
            [dns.2]
            ipv4 = ["198.51.100.1"]
            "#,
        )
        .expect("test config");
        let resolver = Resolver::new(&config).expect("resolver");
        let candidates = resolver.exchanger.candidate_upstreams("example.com.");

        assert_eq!(candidates.len(), 3);
        assert_eq!(candidates[0].table, "1");
        assert_eq!(
            candidates[0].transport,
            Transport::Udp {
                address: "192.0.2.1:53".parse().unwrap()
            }
        );
        assert_eq!(candidates[2].table, "2");
    }

    #[tokio::test]
    async fn udp_exchange_ignores_spoofed_source() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let query = query();
        let wire = query.to_vec().unwrap();

        let handle = tokio::spawn(async move { exchange_udp(upstream_addr, &wire).await });
        let mut buffer = [0u8; 1024];
        let (_, client) = upstream.recv_from(&mut buffer).await.unwrap();

        let mut spoofed = response_for(&query);
        spoofed.add_answer(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            60,
            RData::A(A::new(6, 6, 6, 6)),
        ));
        attacker
            .send_to(&spoofed.to_vec().unwrap(), client)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        let mut real = response_for(&query);
        real.add_answer(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            60,
            RData::A(A::new(1, 2, 3, 4)),
        ));
        upstream
            .send_to(&real.to_vec().unwrap(), client)
            .await
            .unwrap();

        let raw = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("exchange timed out")
            .expect("exchange task")
            .expect("exchange result");
        let message = Message::from_vec(&raw).unwrap();
        assert_eq!(message.answers.len(), 1);
        match &message.answers[0].data {
            RData::A(address) => assert_eq!(address.0.to_string(), "1.2.3.4"),
            other => panic!("unexpected answer {other:?}"),
        }
    }

    #[test]
    fn rejects_poisoned_response_ids_and_questions() {
        let query = query();

        let mut response = response_for(&query);
        response.metadata.id = query.metadata.id.wrapping_add(1);
        assert!(validate_response(&query, &response).is_err());

        let mut response = response_for(&query);
        response.metadata.message_type = MessageType::Query;
        assert!(validate_response(&query, &response).is_err());

        let mut response = response_for(&query);
        response.metadata.op_code = OpCode::Update;
        assert!(validate_response(&query, &response).is_err());

        let mut response = response_for(&query);
        response.queries.clear();
        assert!(validate_response(&query, &response).is_err());

        let mut response = response_for(&query);
        response.queries[0].name = Name::from_ascii("attacker.example.").unwrap();
        assert!(validate_response(&query, &response).is_err());

        let mut response = response_for(&query);
        response.queries[0].query_type = RecordType::AAAA;
        assert!(validate_response(&query, &response).is_err());

        let mut response = response_for(&query);
        response.queries[0].query_class = hickory_proto::rr::DNSClass::CH;
        assert!(validate_response(&query, &response).is_err());

        let mut response = response_for(&query);
        response.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
        ));
        assert!(validate_response(&query, &response).is_err());
    }

    #[test]
    fn strict_dnssec_ignores_the_client_cd_bit() {
        assert!(should_validate(DnssecMode::Strict, false));
        assert!(should_validate(DnssecMode::Strict, true));
        assert!(should_validate(DnssecMode::Enforce, false));
        assert!(!should_validate(DnssecMode::Enforce, true));
        assert!(!should_validate(DnssecMode::Allow, false));
        assert!(!should_validate(DnssecMode::Off, false));

        let query = query();
        let prepared = upstream_query(&query, DnssecMode::Strict, false);
        let edns = prepared.edns.as_ref().expect("EDNS is always set");
        assert!(edns.flags().dnssec_ok);
    }

    #[test]
    fn attempt_timeout_is_shared_between_addresses() {
        let deadline = Instant::now() + Duration::from_secs(4);

        // Four remaining addresses each get roughly a quarter of the budget.
        let shared = attempt_timeout(deadline, 4).unwrap();
        assert!(shared >= Duration::from_millis(900));
        assert!(shared <= Duration::from_secs(1));

        // The last address may use everything that is left.
        let last = attempt_timeout(deadline, 1).unwrap();
        assert!(last > Duration::from_secs(3));

        // An expired budget yields no attempt at all.
        assert!(attempt_timeout(Instant::now() - Duration::from_secs(1), 1).is_none());
    }
}
