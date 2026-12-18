//! Local Unix-socket control channel used by the cache purge CLI.
//!
//! The running server owns the in-memory cache, so a purge must reach the
//! process rather than only editing the snapshot files.  The socket accepts one
//! newline-terminated command and replies with one line:
//!
//! ```text
//! PURGE example.com   ->  OK 12
//! PURGE-ALL           ->  OK 340
//! ```
//!
//! A purge that succeeded in memory but could not write the snapshots replies
//! `OK <count> warning: ...` so the client can report both facts.

use std::{
    io::ErrorKind,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{bail, Context, Result};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::{watch, Semaphore},
    task::JoinHandle,
    time::timeout,
};
use tracing::{debug, info, warn};

use crate::{
    cache::{normalize_purge_domain, DnsCache},
    config::CacheConfig,
};

const MAX_COMMAND_BYTES: usize = 1024;
const MAX_RESPONSE_BYTES: usize = 4096;
const MAX_CONTROL_CONNECTIONS: usize = 16;
const CONTROL_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Bind the control socket, replacing a stale socket file at the same path.
pub fn bind(path: &Path) -> Result<UnixListener> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
            let metadata = std::fs::metadata(parent)
                .with_context(|| format!("failed to stat {}", parent.display()))?;
            if metadata.permissions().mode() & 0o022 != 0 {
                bail!(
                    "control socket directory {} must not be group- or world-writable",
                    parent.display()
                );
            }
            // A directory owned by another user can be swapped or replaced
            // between the checks below and the bind.  Only accept a directory
            // owned by the service account.
            let euid = unsafe { libc::geteuid() };
            if metadata.uid() != euid {
                bail!(
                    "control socket directory {} must be owned by the service user (uid {euid})",
                    parent.display()
                );
            }
        }
    }

    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            std::fs::remove_file(path)
                .with_context(|| format!("failed to remove stale socket {}", path.display()))?;
        }
        Ok(_) => bail!(
            "control socket path {} exists and is not a socket",
            path.display()
        ),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect {}", path.display()));
        }
    }

    // Bind under a temporary name first, restrict it, then rename into place.
    // This avoids exposing the configured path with the process umask before
    // the mode is tightened.
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("control socket path has no file name"))?;
    let mut temporary_name = std::ffi::OsString::from(".");
    temporary_name.push(file_name);
    temporary_name.push(format!(".tmp.{}", std::process::id()));
    let temporary = path.with_file_name(temporary_name);

    match std::fs::symlink_metadata(&temporary) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            std::fs::remove_file(&temporary).with_context(|| {
                format!(
                    "failed to remove stale control socket {}",
                    temporary.display()
                )
            })?;
        }
        Ok(_) => bail!(
            "control socket temporary path {} exists and is not a socket",
            temporary.display()
        ),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to inspect {}", temporary.display()));
        }
    }

    let listener = UnixListener::bind(&temporary)
        .with_context(|| format!("failed to bind control socket {}", temporary.display()))?;
    let result = (|| -> Result<()> {
        std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600)).with_context(
            || format!("failed to restrict permissions on {}", temporary.display()),
        )?;
        std::fs::rename(&temporary, path)
            .with_context(|| format!("failed to install control socket {}", path.display()))?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = std::fs::remove_file(&temporary);
        return Err(error);
    }
    Ok(listener)
}

/// Serve purge requests until shutdown, removing the socket file on exit.
pub fn serve(
    listener: UnixListener,
    path: PathBuf,
    cache: Arc<DnsCache>,
    config: CacheConfig,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        info!(path = %path.display(), "cache control socket listening");
        let connections = Arc::new(Semaphore::new(MAX_CONTROL_CONNECTIONS));

        loop {
            tokio::select! {
                _ = shutdown_requested(&mut shutdown) => break,
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            let permit = match connections.clone().try_acquire_owned() {
                                Ok(permit) => permit,
                                Err(_) => {
                                    warn!("too many control socket connections");
                                    continue;
                                }
                            };
                            let cache = cache.clone();
                            let config = config.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                if let Err(error) = handle(stream, cache, config).await {
                                    debug!(%error, "cache control request failed");
                                }
                            });
                        }
                        Err(error) => warn!(%error, "cache control socket accept failed"),
                    }
                }
            }
        }

        drop(listener);
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                debug!(path = %path.display(), %error, "failed to remove control socket");
            }
        }
    })
}

/// Send one command to a running server.
pub async fn request(path: &Path, command: &str) -> Result<String> {
    let mut stream = UnixStream::connect(path)
        .await
        .with_context(|| format!("failed to connect to control socket {}", path.display()))?;
    stream
        .write_all(command.as_bytes())
        .await
        .context("failed to send control command")?;
    stream
        .write_all(b"\n")
        .await
        .context("failed to send control command")?;
    stream
        .flush()
        .await
        .context("failed to send control command")?;

    let mut response = String::new();
    BufReader::new(stream)
        .take(MAX_RESPONSE_BYTES as u64)
        .read_line(&mut response)
        .await
        .context("failed to read control response")?;
    if !response.ends_with('\n') && response.len() >= MAX_RESPONSE_BYTES {
        bail!("control socket response is too long");
    }
    if response.is_empty() {
        bail!(
            "control socket {} closed without a response",
            path.display()
        );
    }
    Ok(response.trim_end().to_string())
}

/// True when the failure means no server is listening on the socket.
pub fn socket_unavailable(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(|error| {
            matches!(
                error.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused
            )
        })
}

async fn handle(stream: UnixStream, cache: Arc<DnsCache>, config: CacheConfig) -> Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut line = Vec::new();
    let read = timeout(CONTROL_IO_TIMEOUT, async {
        BufReader::new(reader)
            .take(MAX_COMMAND_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)
            .await
    })
    .await
    .context("control command timed out")?
    .context("failed to read control command")?;
    if read > MAX_COMMAND_BYTES {
        bail!("control command is too long");
    }
    let line = String::from_utf8(line).context("control command is not valid UTF-8")?;
    let command = line.trim();
    let response = if command == "PURGE-ALL" {
        let removed = cache.purge_all().await;
        match cache.save_to_config(&config).await {
            Ok(()) => {
                info!(removed, "purged the whole cache");
                format!("OK {removed}")
            }
            Err(error) => {
                let warning = format!("failed to save cache snapshots: {error:#}");
                warn!(removed, %warning, "purged the whole cache in memory");
                format!(
                    "OK {removed} warning: {}",
                    warning.replace(['\n', '\r'], " ")
                )
            }
        }
    } else if let Some(raw_domain) = command.strip_prefix("PURGE ") {
        match normalize_purge_domain(raw_domain) {
            Ok(domain) => {
                let removed = cache.purge_domain(&domain).await;
                match cache.save_to_config(&config).await {
                    Ok(()) => {
                        info!(%domain, removed, "purged cached domain");
                        format!("OK {removed}")
                    }
                    Err(error) => {
                        let warning = format!("failed to save cache snapshots: {error:#}");
                        warn!(%domain, removed, %warning, "purged cached domain in memory");
                        format!(
                            "OK {removed} warning: {}",
                            warning.replace(['\n', '\r'], " ")
                        )
                    }
                }
            }
            Err(error) => format!("ERR {error}"),
        }
    } else {
        "ERR unknown command".to_string()
    };

    timeout(CONTROL_IO_TIMEOUT, async {
        writer
            .write_all(response.as_bytes())
            .await
            .context("failed to send control response")?;
        writer
            .write_all(b"\n")
            .await
            .context("failed to send control response")?;
        writer.flush().await.context("failed to flush response")
    })
    .await
    .context("control response timed out")??;
    Ok(())
}

async fn shutdown_requested(receiver: &mut watch::Receiver<bool>) {
    if *receiver.borrow() {
        return;
    }
    let _ = receiver.changed().await;
}
