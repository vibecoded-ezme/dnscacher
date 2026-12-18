//! TLS material loading for the inbound DoT, DoQ and DoH listeners.

use std::{io::Read, path::Path, sync::Arc, time::Duration};

use anyhow::{bail, Context, Result};
use tokio_rustls::rustls::{
    pki_types::{
        pem::{PemObject, SectionKind},
        CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    },
    ServerConfig,
};
use tracing::warn;

/// Load a PEM certificate chain and private key into a rustls server config.
///
/// `alpn` lists the protocols to advertise, in preference order.  DoT clients
/// do not send ALPN, so an empty list is fine for the DoT listener.
pub fn load_server_config(
    cert: &Path,
    key_path: &Path,
    alpn: &[&[u8]],
) -> Result<Arc<ServerConfig>> {
    let cert_bytes = read_pem_file(cert)
        .with_context(|| format!("failed to read TLS certificate {}", cert.display()))?;
    let certificates = CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("failed to parse TLS certificate {}", cert.display()))?;
    if certificates.is_empty() {
        bail!(
            "TLS certificate {} contains no CERTIFICATE block",
            cert.display()
        );
    }

    let key = load_private_key(key_path)?;
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed to configure TLS protocol versions")?
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .with_context(|| {
            format!(
                "TLS certificate {} and key {} do not form a valid pair",
                cert.display(),
                key_path.display()
            )
        })?;
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    // Do not accept QUIC/TLS 0-RTT data: replayed DNS requests would be
    // indistinguishable from fresh ones.
    config.max_early_data_size = 0;
    Ok(Arc::new(config))
}

/// Build a QUIC server configuration for the DoQ listener (RFC 9250).
pub fn load_quic_server_config(cert: &Path, key: &Path) -> Result<quinn::ServerConfig> {
    load_quic_server_config_with(cert, key, &[b"doq"], 64)
}

/// Build a QUIC server configuration for a DNS-over-HTTPS/3 listener.
/// `max_concurrent_streams` is applied as the QUIC bidirectional stream limit;
/// zero keeps the QUIC default.
pub fn load_h3_server_config(
    cert: &Path,
    key: &Path,
    max_concurrent_streams: u32,
) -> Result<quinn::ServerConfig> {
    load_quic_server_config_with(cert, key, &[b"h3"], max_concurrent_streams)
}

fn load_quic_server_config_with(
    cert: &Path,
    key: &Path,
    alpn: &[&[u8]],
    max_concurrent_streams: u32,
) -> Result<quinn::ServerConfig> {
    let tls = load_server_config(cert, key, alpn)?;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .context("QUIC needs a TLS 1.3 cipher suite supported by the ring provider")?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    // Do not accept QUIC connection migration: ACLs and per-client limits are
    // evaluated once, using the address that opened the connection.
    config.migration(false);

    let mut transport = quinn::TransportConfig::default();
    if max_concurrent_streams > 0 {
        transport.max_concurrent_bidi_streams(max_concurrent_streams.into());
    }
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(300))
            .context("invalid QUIC idle timeout")?,
    ));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = std::fs::metadata(path) {
            if metadata.permissions().mode() & 0o007 != 0 {
                warn!(
                    path = %path.display(),
                    "TLS private key is world-readable; restrict it to the service account"
                );
            }
        }
    }

    let key_bytes = read_pem_file(path)
        .with_context(|| format!("failed to read TLS private key {}", path.display()))?;
    let sections = <(SectionKind, Vec<u8>)>::pem_slice_iter(&key_bytes);

    for section in sections {
        let (kind, der) = section
            .with_context(|| format!("failed to parse TLS private key {}", path.display()))?;
        let key = match kind {
            SectionKind::PrivateKey => PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)),
            SectionKind::RsaPrivateKey => PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der)),
            SectionKind::EcPrivateKey => PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der)),
            _ => continue,
        };
        return Ok(key);
    }

    bail!(
        "TLS private key {} contains no PRIVATE KEY, RSA PRIVATE KEY, or EC PRIVATE KEY block",
        path.display()
    )
}

const MAX_PEM_BYTES: u64 = 4 * 1024 * 1024;

/// Read a PEM file with a hard size limit.  Certificates, keys and CA bundles
/// are configuration, but an accidental or hostile huge file should not be
/// able to consume unbounded memory.
pub(crate) fn read_pem_file(path: &Path) -> Result<Vec<u8>> {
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
    let file = file.with_context(|| format!("failed to open {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("failed to stat {}", path.display()))?;
    if !metadata.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    if metadata.len() > MAX_PEM_BYTES {
        bail!("{} is too large", path.display());
    }
    let mut bytes = Vec::new();
    file.take(MAX_PEM_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read {}", path.display()))?;
    if bytes.len() as u64 > MAX_PEM_BYTES {
        bail!("{} grew beyond the size limit", path.display());
    }
    Ok(bytes)
}
