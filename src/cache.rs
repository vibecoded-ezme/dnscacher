//! In-memory answer cache plus a compact on-disk snapshot format.
//!
//! Responses are stored as DNS wire messages together with their insertion
//! time.  When a cached answer is served, all record TTLs are decreased by the
//! time it has spent in the cache.  The configured `ttl`/`nx` values are fixed
//! lifetimes: they override the TTLs returned by the upstream and rewrite the
//! stored records to count down from that value.  Signed responses (those with
//! RRSIGs) keep an upstream-derived TTL capped by the configured value so
//! signatures are never served past their validity.  Only successful answers
//! (NOERROR) and NXDOMAIN/NODATA responses are cached; SERVFAIL and friends are
//! not.

use std::{
    io::{Read, Write},
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(not(unix))]
use std::fs::OpenOptions;
#[cfg(unix)]
use std::{
    ffi::{CString, OsStr, OsString},
    fs::File,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::PermissionsExt},
    },
};

use anyhow::{bail, Context, Result};
use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{RData, RecordType},
};
use moka::future::Cache;
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};

use crate::config::{
    domain_matches, CacheConfig, DEFAULT_CACHE_MAX_BYTES, DEFAULT_CACHE_MAX_ENTRY_BYTES,
    DEFAULT_MAX_RECORDS,
};

const CACHE_VERSION: u32 = 2;
const MAX_SNAPSHOT_BYTES: u64 = 384 * 1024 * 1024;
const MAX_SNAPSHOT_ENTRY_BYTES: usize = 65_535;
const MAX_SNAPSHOT_ENTRIES: usize = 500_000;

static SNAPSHOT_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheKey {
    /// Lower-case, fully qualified query name.
    pub name: String,
    pub query_type: u16,
    pub query_class: u16,
    /// Effective DNSSEC-OK state of the upstream query.
    pub dnssec_ok: bool,
    /// CD responses can contain unvalidated data, so keep them separate.
    pub checking_disabled: bool,
}

impl CacheKey {
    pub fn from_query(message: &Message, dnssec_ok: bool) -> Option<Self> {
        let query = message.queries.first()?;
        if message.queries.len() != 1 {
            return None;
        }
        Some(Self {
            name: query.name.to_lowercase().to_ascii(),
            query_type: u16::from(query.query_type),
            query_class: u16::from(query.query_class),
            dnssec_ok,
            checking_disabled: message.metadata.checking_disabled,
        })
    }
}

#[derive(Debug, Clone)]
pub struct CacheEntry {
    pub message: Message,
    pub stored_at: u64,
    pub expires_at: u64,
    pub negative: bool,
    /// Serialized DNS message size, used by the cache weigher.
    size: usize,
}

pub struct DnsCache {
    inner: Cache<CacheKey, CacheEntry>,
    ttl: u32,
    negative_ttl: u32,
    max_entry_bytes: usize,
    max_records: usize,
    /// Serializes snapshot writes so a save that started before a purge cannot
    /// land after the purge's save and resurrect the removed entries.
    save_lock: tokio::sync::Mutex<()>,
    /// Incremented by purges so a query that started before a purge cannot
    /// insert its answer after the purge completed.
    purge_generation: AtomicU64,
    purge_lock: tokio::sync::RwLock<()>,
}

impl DnsCache {
    pub fn new(ttl: u32, negative_ttl: u32) -> Self {
        Self::with_limits(
            ttl,
            negative_ttl,
            DEFAULT_CACHE_MAX_BYTES,
            DEFAULT_CACHE_MAX_ENTRY_BYTES,
            DEFAULT_MAX_RECORDS,
        )
    }

    pub fn with_limits(
        ttl: u32,
        negative_ttl: u32,
        max_bytes: usize,
        max_entry_bytes: usize,
        max_records: usize,
    ) -> Self {
        let inner = Cache::builder()
            .max_capacity(max_bytes as u64)
            // Count a small minimum per entry so a flood of tiny entries is
            // still bounded by memory, not by an unbounded key count.
            .weigher(|key: &CacheKey, entry: &CacheEntry| {
                // Include the key so a snapshot full of long names cannot
                // bypass the byte budget.
                (entry.size + key.name.len() + 16).clamp(512, u32::MAX as usize) as u32
            })
            .build();
        Self {
            inner,
            ttl,
            negative_ttl,
            max_entry_bytes,
            max_records,
            save_lock: tokio::sync::Mutex::new(()),
            purge_generation: AtomicU64::new(0),
            purge_lock: tokio::sync::RwLock::new(()),
        }
    }

    pub async fn get(&self, key: &CacheKey) -> Option<CacheEntry> {
        let entry = self.inner.get(key).await?;
        if entry.expires_at <= now_unix() {
            self.inner.invalidate(key).await;
            return None;
        }
        Some(entry)
    }

    /// Remove every entry whose name is `domain` or a subdomain of it.
    /// Returns the number of entries removed.
    pub async fn purge_domain(&self, domain: &str) -> usize {
        let _purge = self.purge_lock.write().await;
        self.purge_generation.fetch_add(1, Ordering::AcqRel);
        self.inner.run_pending_tasks().await;
        let keys: Vec<CacheKey> = self
            .inner
            .iter()
            .filter(|(key, _)| domain_matches(domain, &key.name))
            .map(|(key, _)| (*key).clone())
            .collect();

        for key in &keys {
            self.inner.invalidate(key).await;
        }
        self.inner.run_pending_tasks().await;
        keys.len()
    }

    /// Remove every cached entry.  Returns the number of entries removed.
    pub async fn purge_all(&self) -> usize {
        let _purge = self.purge_lock.write().await;
        self.purge_generation.fetch_add(1, Ordering::AcqRel);
        self.inner.run_pending_tasks().await;
        let removed = self.inner.entry_count() as usize;
        self.inner.invalidate_all();
        self.inner.run_pending_tasks().await;
        removed
    }

    /// Write every configured snapshot path, ignoring duplicates.
    pub async fn save_to_config(&self, config: &CacheConfig) -> Result<()> {
        for path in config.snapshot_paths() {
            self.save_to(&path)
                .await
                .with_context(|| format!("failed to save {}", path.display()))?;
        }
        Ok(())
    }

    /// Insert a response if it is cacheable, rewriting its record TTLs to the
    /// configured lifetime.  Returns the effective TTL on success.
    pub async fn insert(&self, key: CacheKey, response: &mut Message) -> Option<u32> {
        if response.queries.len()
            + response.answers.len()
            + response.authorities.len()
            + response.additionals.len()
            > self.max_records
        {
            return None;
        }
        let (ttl, negative, rewrite_ttls) = self.cache_ttl(response)?;
        let now = now_unix();

        if rewrite_ttls {
            override_ttls(response, ttl);
        }
        let size = response.to_vec().ok()?.len();
        if size > self.max_entry_bytes {
            debug!(
                query_type = key.query_type,
                size,
                limit = self.max_entry_bytes,
                "response is too large to cache"
            );
            return None;
        }
        let message = response.clone();

        let entry = CacheEntry {
            message,
            stored_at: now,
            expires_at: now.saturating_add(u64::from(ttl)),
            negative,
            size,
        };

        debug!(
            query_type = key.query_type,
            ttl, negative, "caching response"
        );
        self.inner.insert(key, entry).await;
        Some(ttl)
    }

    /// Snapshot id of the current purge generation.  Capture this before a
    /// slow upstream lookup and pass it to [`Self::insert_if_generation`] so a
    /// purge that completes during the lookup is not undone by the late answer.
    pub fn generation(&self) -> u64 {
        self.purge_generation.load(Ordering::Acquire)
    }

    /// Like [`Self::insert`], but skip the insertion if any purge happened
    /// since `generation` was captured.
    pub async fn insert_if_generation(
        &self,
        key: CacheKey,
        response: &mut Message,
        generation: u64,
    ) -> Option<u32> {
        let _purge = self.purge_lock.read().await;
        if self.generation() != generation {
            return None;
        }
        self.insert(key, response).await
    }

    /// Returns `(lifetime, negative, rewrite_ttls)`.
    fn cache_ttl(&self, response: &Message) -> Option<(u32, bool, bool)> {
        if response.metadata.truncation {
            return None;
        }
        if !matches!(
            response.metadata.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        ) {
            return None;
        }

        let negative = response.metadata.response_code == ResponseCode::NXDomain
            || response.answers.is_empty();

        // Explicit zero TTLs still mean "do not cache", even though the
        // configured lifetime overrides the server's actual TTL.
        if negative {
            // RFC 2308: negative caching TTL is the SOA MINIMUM field, further
            // limited by the SOA record's own TTL.
            let soa_ttl = response
                .authorities
                .iter()
                .chain(response.additionals.iter())
                .find_map(|record| match &record.data {
                    RData::SOA(soa) => Some(soa.minimum.min(record.ttl)),
                    _ => None,
                });
            if soa_ttl == Some(0) {
                return None;
            }

            if signed(response) {
                // Do not outlive signatures in DNSSEC negative proofs.
                let ttl = soa_ttl.unwrap_or(self.negative_ttl).min(self.negative_ttl);
                (ttl > 0).then_some((ttl, true, false))
            } else {
                (self.negative_ttl > 0).then_some((self.negative_ttl, true, true))
            }
        } else {
            let min_record_ttl = response
                .all_sections()
                .filter(|record| record.record_type() != RecordType::OPT)
                .map(|record| record.ttl)
                .min()?;
            if min_record_ttl == 0 {
                return None;
            }

            if signed(response) {
                // Rewriting TTLs upward would make RRSIGs outlive their
                // validity, so signed answers keep the upstream-derived TTL.
                let ttl = min_record_ttl.min(self.ttl);
                (ttl > 0).then_some((ttl, false, false))
            } else {
                (self.ttl > 0).then_some((self.ttl, false, true))
            }
        }
    }

    /// Snapshot every unexpired entry for persistence.
    pub fn snapshot(&self) -> Vec<(CacheKey, CacheEntry)> {
        let now = now_unix();
        self.inner
            .iter()
            .filter(|(_, entry)| entry.expires_at > now)
            .map(|(key, entry)| ((*key).clone(), entry))
            .collect()
    }

    pub async fn save_to(&self, path: &Path) -> Result<()> {
        let _guard = self.save_lock.lock().await;
        let entries = self.snapshot();
        let path = path.to_path_buf();
        tokio::task::spawn_blocking(move || write_snapshot(&path, entries))
            .await
            .context("cache snapshot task panicked")??;
        Ok(())
    }

    pub async fn load_from_config<F>(&self, config: &CacheConfig, keep: F) -> Result<()>
    where
        F: Fn(&CacheKey, &Message) -> bool,
    {
        let mut loaded = 0usize;
        for path in config.snapshot_paths() {
            let path_for_task = path.clone();
            match tokio::task::spawn_blocking(move || read_snapshot(&path_for_task)).await {
                Ok(Ok(entries)) => {
                    let mut count = 0usize;
                    for (key, entry) in entries {
                        if entry.size > self.max_entry_bytes {
                            warn!(
                                path = %path.display(),
                                size = entry.size,
                                limit = self.max_entry_bytes,
                                "skipping oversized cache snapshot entry"
                            );
                            continue;
                        }
                        let records = entry.message.queries.len()
                            + entry.message.answers.len()
                            + entry.message.authorities.len()
                            + entry.message.additionals.len();
                        if records > self.max_records {
                            warn!(
                                path = %path.display(),
                                records,
                                limit = self.max_records,
                                "skipping oversized cache snapshot entry"
                            );
                            continue;
                        }
                        if !keep(&key, &entry.message) {
                            warn!(
                                path = %path.display(),
                                "skipping snapshot entry that violates the current policy"
                            );
                            continue;
                        }
                        self.inner.insert(key, entry).await;
                        count += 1;
                    }
                    loaded += count;
                    info!(path = %path.display(), entries = count, "loaded cache snapshot");
                }
                Ok(Err(error)) if is_not_found(&error) => {
                    debug!(path = %path.display(), "cache snapshot does not exist");
                }
                Ok(Err(error)) => {
                    warn!(path = %path.display(), %error, "failed to load cache snapshot");
                }
                Err(error) => {
                    warn!(path = %path.display(), %error, "cache load task failed");
                }
            }
        }

        if loaded > 0 {
            info!(entries = loaded, "cache warm");
        }
        Ok(())
    }
}

/// Responses carrying RRSIGs must not have their TTLs extended, otherwise
/// signatures could be served past their validity.
fn signed(response: &Message) -> bool {
    response
        .all_sections()
        .any(|record| record.record_type() == RecordType::RRSIG)
}

/// Rewrite every non-OPT record TTL to the cache lifetime, so clients see the
/// configured override and count down from it.
fn override_ttls(message: &mut Message, ttl: u32) {
    for record in message
        .answers
        .iter_mut()
        .chain(message.authorities.iter_mut())
        .chain(message.additionals.iter_mut())
    {
        if record.record_type() != RecordType::OPT {
            record.ttl = ttl;
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct DiskCache {
    version: u32,
    entries: Vec<DiskEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct DiskEntry {
    key: CacheKey,
    wire: Vec<u8>,
    stored_at: u64,
    expires_at: u64,
    negative: bool,
}

fn write_snapshot(path: &Path, entries: Vec<(CacheKey, CacheEntry)>) -> Result<()> {
    let mut disk_entries = Vec::with_capacity(entries.len());
    for (key, entry) in entries {
        let wire = match entry.message.to_vec() {
            Ok(wire) => wire,
            Err(error) => {
                warn!(query_type = key.query_type, %error, "skipping unserializable cache entry");
                continue;
            }
        };
        disk_entries.push(DiskEntry {
            key,
            wire,
            stored_at: entry.stored_at,
            expires_at: entry.expires_at,
            negative: entry.negative,
        });
    }

    write_disk(
        path,
        &DiskCache {
            version: CACHE_VERSION,
            entries: disk_entries,
        },
    )
}

#[cfg(unix)]
fn write_disk(path: &Path, disk: &DiskCache) -> Result<()> {
    let bytes = postcard::to_stdvec(disk).context("failed to encode cache snapshot")?;
    let (directory, name) = open_parent(path)?;

    let mut temporary = name.clone();
    temporary.push(format!(
        ".tmp.{}.{}",
        std::process::id(),
        SNAPSHOT_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));

    let result = (|| -> Result<()> {
        // Everything is relative to a pinned directory descriptor.  Replacing
        // the configured path or its parent after this point cannot redirect
        // the write to another directory or follow a planted symlink.
        let mut file = openat(
            &directory,
            &temporary,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
        .with_context(|| format!("failed to create {}", path.display()))?;
        file.write_all(&bytes)
            .with_context(|| format!("failed to write {}", path.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to sync {}", path.display()))?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to set permissions on {}", path.display()))?;
        drop(file);

        renameat(&directory, &temporary, &name)
            .with_context(|| format!("failed to replace {}", path.display()))?;
        directory
            .sync_all()
            .with_context(|| format!("failed to sync {}", path.display()))?;
        Ok(())
    })();

    if result.is_err() {
        let _ = unlinkat(&directory, &temporary);
    }
    result?;

    debug!(
        path = %path.display(),
        entries = disk.entries.len(),
        bytes = bytes.len(),
        "saved cache snapshot"
    );
    Ok(())
}

#[cfg(unix)]
fn read_disk(path: &Path) -> Result<DiskCache> {
    let (directory, name) = open_parent(path)?;
    let file = openat(
        &directory,
        &name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        0,
    )
    .with_context(|| format!("failed to open {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("failed to stat {}", path.display()))?;
    if !metadata.is_file() {
        bail!("cache snapshot {} is not a regular file", path.display());
    }
    if metadata.len() > MAX_SNAPSHOT_BYTES {
        bail!(
            "cache snapshot {} is too large ({} bytes)",
            path.display(),
            metadata.len()
        );
    }

    // Do not trust the metadata size: read at most one byte beyond the limit
    // in case the file grows between stat and read.
    let mut bytes = Vec::new();
    file.take(MAX_SNAPSHOT_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read {}", path.display()))?;
    if bytes.len() as u64 > MAX_SNAPSHOT_BYTES {
        bail!(
            "cache snapshot {} grew beyond the {} byte limit",
            path.display(),
            MAX_SNAPSHOT_BYTES
        );
    }

    decode_snapshot(&bytes).with_context(|| format!("failed to decode {}", path.display()))
}

#[cfg(unix)]
fn open_parent(path: &Path) -> Result<(File, OsString)> {
    let name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("snapshot path {} has no file name", path.display()))?
        .to_os_string();
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("failed to create {}", parent.display()))?;

    // systemd's DynamicUser StateDirectory exposes the state directory as a
    // symlink.  If that link is dangling (for example while the service is
    // stopped), create its target instead of failing with "File exists".
    if parent.is_symlink() && !parent.is_dir() {
        if let Ok(target) = std::fs::read_link(parent) {
            let target = if target.is_absolute() {
                target
            } else {
                parent
                    .parent()
                    .unwrap_or_else(|| std::path::Path::new("."))
                    .join(target)
            };
            std::fs::create_dir_all(&target)
                .with_context(|| format!("failed to create {}", target.display()))?;
        }
    }

    // Resolve the configured directory before pinning it.  Parent directories
    // may legitimately be symlinks: systemd's DynamicUser StateDirectory exposes
    // /var/lib/dnscacher as a link to /var/lib/private/dnscacher.  Resolution
    // happens once, and the resulting path is still opened without following
    // any further symlinks, so the final snapshot file cannot be redirected.
    let resolved = std::fs::canonicalize(parent)
        .with_context(|| format!("failed to resolve {}", parent.display()))?;
    let parent_c = CString::new(resolved.as_os_str().as_bytes())
        .with_context(|| format!("snapshot path {:?} contains a NUL byte", parent))?;
    let fd = open_directory(&parent_c)
        .with_context(|| format!("failed to open {}", parent.display()))?;
    Ok((unsafe { File::from_raw_fd(fd) }, name))
}

#[cfg(unix)]
fn open_directory(path: &CString) -> std::io::Result<libc::c_int> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

    #[cfg(target_os = "linux")]
    {
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags = flags as u64;
        how.resolve = libc::RESOLVE_NO_SYMLINKS;
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                libc::AT_FDCWD,
                path.as_ptr(),
                &how,
                std::mem::size_of::<libc::open_how>(),
            )
        };
        if fd >= 0 {
            return Ok(fd as libc::c_int);
        }
        let error = std::io::Error::last_os_error();
        // Older kernels and some sandboxes do not implement openat2.  Fall
        // back to openat with O_NOFOLLOW, which still refuses a symlinked
        // final component but cannot reject symlinks earlier in the path.
        if !matches!(
            error.raw_os_error(),
            Some(libc::ENOSYS) | Some(libc::EINVAL)
        ) {
            return Err(error);
        }
    }

    // Fallback for kernels without openat2: walk each component with
    // O_NOFOLLOW so no path component can be a symlink.
    open_directory_walk(path)
}

#[cfg(unix)]
fn open_directory_walk(path: &CString) -> std::io::Result<libc::c_int> {
    let bytes = path.to_bytes();
    let mut fd = unsafe {
        if bytes.first() == Some(&b'/') {
            let root = CString::new("/").expect("static path");
            libc::open(
                root.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        } else {
            let dot = CString::new(".").expect("static path");
            libc::open(
                dot.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        }
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }

    for component in bytes.split(|byte| *byte == b'/') {
        if component.is_empty() || component == b"." {
            continue;
        }
        let name = match CString::new(component.to_vec()) {
            Ok(name) => name,
            Err(_) => {
                unsafe { libc::close(fd) };
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "NUL in path component",
                ));
            }
        };
        let next = unsafe {
            libc::openat(
                fd,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        let error = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        if next < 0 {
            return Err(error);
        }
        fd = next;
    }

    Ok(fd)
}

#[cfg(unix)]
fn openat(directory: &File, name: &OsStr, flags: i32, mode: u32) -> std::io::Result<File> {
    let name = CString::new(name.as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in file name"))?;
    let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags, mode) };
    if fd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

#[cfg(unix)]
fn renameat(directory: &File, from: &OsStr, to: &OsStr) -> std::io::Result<()> {
    let from = CString::new(from.as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in file name"))?;
    let to = CString::new(to.as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in file name"))?;
    let result = unsafe {
        libc::renameat(
            directory.as_raw_fd(),
            from.as_ptr(),
            directory.as_raw_fd(),
            to.as_ptr(),
        )
    };
    if result < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(unix)]
fn unlinkat(directory: &File, name: &OsStr) -> std::io::Result<()> {
    let name = CString::new(name.as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in file name"))?;
    let result = unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) };
    if result < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(unix))]
fn write_disk(path: &Path, disk: &DiskCache) -> Result<()> {
    let bytes = postcard::to_stdvec(disk).context("failed to encode cache snapshot")?;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
    }

    let mut temporary = path.as_os_str().to_os_string();
    temporary.push(format!(
        ".tmp.{}.{}",
        std::process::id(),
        SNAPSHOT_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let temporary = PathBuf::from(temporary);

    let result = (|| -> Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        let mut file = options
            .open(&temporary)
            .with_context(|| format!("failed to create {}", temporary.display()))?;
        file.write_all(&bytes)
            .with_context(|| format!("failed to write {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to sync {}", temporary.display()))?;
        drop(file);
        std::fs::rename(&temporary, path)
            .with_context(|| format!("failed to replace {}", path.display()))?;
        Ok(())
    })();

    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result?;
    Ok(())
}

#[cfg(not(unix))]
fn read_disk(path: &Path) -> Result<DiskCache> {
    let mut options = OpenOptions::new();
    options.read(true);
    let file = options
        .open(path)
        .with_context(|| format!("failed to open {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("failed to stat {}", path.display()))?;
    if !metadata.is_file() {
        bail!("cache snapshot {} is not a regular file", path.display());
    }
    if metadata.len() > MAX_SNAPSHOT_BYTES {
        bail!(
            "cache snapshot {} is too large ({} bytes)",
            path.display(),
            metadata.len()
        );
    }
    let mut bytes = Vec::new();
    file.take(MAX_SNAPSHOT_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read {}", path.display()))?;
    if bytes.len() as u64 > MAX_SNAPSHOT_BYTES {
        bail!(
            "cache snapshot {} grew beyond the {} byte limit",
            path.display(),
            MAX_SNAPSHOT_BYTES
        );
    }
    decode_snapshot(&bytes).with_context(|| format!("failed to decode {}", path.display()))
}

/// Decode and validate a snapshot from memory.  Shared by file loading and
/// the fuzz target, so both enforce the same limits and DNS message syntax.
fn decode_snapshot(bytes: &[u8]) -> Result<DiskCache> {
    let (disk, remainder): (DiskCache, &[u8]) =
        postcard::take_from_bytes(bytes).context("failed to decode cache snapshot")?;
    if !remainder.is_empty() {
        bail!("cache snapshot has {} trailing bytes", remainder.len());
    }
    if disk.version != CACHE_VERSION {
        bail!(
            "unsupported cache version {} (expected {})",
            disk.version,
            CACHE_VERSION
        );
    }
    if disk.entries.len() > MAX_SNAPSHOT_ENTRIES {
        bail!("cache snapshot has too many entries");
    }
    for entry in &disk.entries {
        if entry.wire.len() > MAX_SNAPSHOT_ENTRY_BYTES {
            bail!("cache snapshot contains an oversized DNS message");
        }
        Message::from_vec(&entry.wire).context("cache snapshot contains an invalid DNS message")?;
    }
    Ok(disk)
}

/// Decode and validate an in-memory snapshot.  This is the same parser used
/// for files and is exposed for fuzzing.
pub fn validate_snapshot(bytes: &[u8]) -> Result<()> {
    decode_snapshot(bytes)?;
    Ok(())
}

fn is_not_found(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    })
}

fn read_snapshot(path: &Path) -> Result<Vec<(CacheKey, CacheEntry)>> {
    let disk = read_disk(path)?;
    let now = now_unix();
    let mut entries = Vec::with_capacity(disk.entries.len());
    for entry in disk.entries {
        if entry.expires_at <= now {
            continue;
        }
        let message = match Message::from_vec(&entry.wire) {
            Ok(message) => message,
            Err(error) => {
                warn!(%error, "skipping corrupt cache entry");
                continue;
            }
        };
        entries.push((
            entry.key,
            CacheEntry {
                message,
                stored_at: entry.stored_at,
                expires_at: entry.expires_at,
                negative: entry.negative,
                size: entry.wire.len(),
            },
        ));
    }

    Ok(entries)
}

/// Remove entries matching `domain` (or every entry when `domain` is None) from
/// a snapshot file without loading the DNS messages.  Returns the number of
/// entries removed; a missing file counts as zero.
pub fn purge_snapshot_file(path: &Path, domain: Option<&str>) -> Result<usize> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => bail!("cache snapshot {} is not a regular file", path.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to stat {}", path.display()));
        }
    }

    let mut disk = read_disk(path)?;
    let before = disk.entries.len();
    match domain {
        Some(domain) => disk
            .entries
            .retain(|entry| !domain_matches(domain, &entry.key.name)),
        None => disk.entries.clear(),
    }
    let removed = before - disk.entries.len();
    write_disk(path, &disk)?;
    debug!(
        path = %path.display(),
        removed,
        remaining = disk.entries.len(),
        "purged cache snapshot"
    );
    Ok(removed)
}

/// Normalize a CLI purge target and reject names that cannot appear as a
/// cache key.  Wildcards are not accepted.
pub fn normalize_purge_domain(value: &str) -> Result<String> {
    let domain = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        bail!("domain must not be empty");
    }
    if domain.len() > 253
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
    {
        bail!("invalid domain {value:?}");
    }
    Ok(domain)
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query, ResponseCode},
        rr::{
            rdata::{A, NULL, SOA},
            Name, RData, Record, RecordType,
        },
    };

    use super::*;

    fn positive_response(ttl: u32) -> Message {
        let mut message = Message::new(1, MessageType::Response, OpCode::Query);
        message.metadata.recursion_available = true;
        message.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
        ));
        message.add_answer(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            ttl,
            RData::A(A::new(192, 0, 2, 1)),
        ));
        message
    }

    #[tokio::test]
    async fn overrides_upstream_ttl() {
        let cache = DnsCache::new(300, 60);
        let mut query = Message::query();
        query.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
        ));
        let key = CacheKey::from_query(&query, false).unwrap();
        // The upstream says 120 seconds, but the configured lifetime wins.
        let mut response = positive_response(120);
        assert_eq!(cache.insert(key.clone(), &mut response).await, Some(300));
        assert_eq!(response.answers[0].ttl, 300);
        let entry = cache.get(&key).await.unwrap();
        assert_eq!(entry.message.answers[0].ttl, 300);
    }

    #[tokio::test]
    async fn signed_answers_keep_upstream_ttl() {
        let cache = DnsCache::new(300, 60);
        let mut query = Message::query();
        query.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
        ));
        let key = CacheKey::from_query(&query, false).unwrap();
        let mut response = positive_response(120);
        // An RRSIG-typed record marks the answer as signed.
        response.add_answer(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            120,
            RData::Unknown {
                code: RecordType::RRSIG,
                rdata: NULL::with(vec![0]),
            },
        ));
        assert_eq!(cache.insert(key.clone(), &mut response).await, Some(120));
        let entry = cache.get(&key).await.unwrap();
        assert_eq!(entry.message.answers[0].ttl, 120);
    }

    #[tokio::test]
    async fn negative_answers_use_configured_nx() {
        let cache = DnsCache::new(300, 600);
        let key = CacheKey {
            name: "example.com.".into(),
            query_type: 1,
            query_class: 1,
            dnssec_ok: false,
            checking_disabled: false,
        };
        // The SOA says 60 seconds, but the configured nx value wins.
        let mut response = negative_response(60, 3600);
        assert_eq!(cache.insert(key.clone(), &mut response).await, Some(600));
        let entry = cache.get(&key).await.unwrap();
        let soa_ttl = entry
            .message
            .authorities
            .iter()
            .find_map(|record| match &record.data {
                RData::SOA(_) => Some(record.ttl),
                _ => None,
            });
        assert_eq!(soa_ttl, Some(600));
    }

    #[tokio::test]
    async fn does_not_cache_zero_ttl() {
        let cache = DnsCache::new(300, 60);
        let key = CacheKey {
            name: "example.com.".into(),
            query_type: 1,
            query_class: 1,
            dnssec_ok: false,
            checking_disabled: false,
        };
        let mut response = positive_response(0);
        assert_eq!(cache.insert(key.clone(), &mut response).await, None);
        assert!(cache.get(&key).await.is_none());
    }

    #[tokio::test]
    async fn does_not_cache_zero_soa_minimum() {
        let cache = DnsCache::new(300, 60);
        let key = CacheKey {
            name: "example.com.".into(),
            query_type: 1,
            query_class: 1,
            dnssec_ok: false,
            checking_disabled: false,
        };
        let mut response = negative_response(0, 3600);
        assert_eq!(cache.insert(key.clone(), &mut response).await, None);
        assert!(cache.get(&key).await.is_none());
    }

    fn cache_key(name: &str) -> CacheKey {
        CacheKey {
            name: name.into(),
            query_type: 1,
            query_class: 1,
            dnssec_ok: false,
            checking_disabled: false,
        }
    }

    #[tokio::test]
    async fn purges_a_domain_subtree() {
        let cache = DnsCache::new(300, 60);
        for name in [
            "example.com.",
            "www.example.com.",
            "deep.www.example.com.",
            "notexample.com.",
            "other.test.",
        ] {
            let mut response = positive_response(120);
            cache.insert(cache_key(name), &mut response).await.unwrap();
        }

        assert_eq!(cache.purge_domain("example.com").await, 3);
        assert!(cache.get(&cache_key("example.com.")).await.is_none());
        assert!(cache.get(&cache_key("www.example.com.")).await.is_none());
        assert!(cache.get(&cache_key("notexample.com.")).await.is_some());

        assert_eq!(cache.purge_all().await, 2);
        assert!(cache.get(&cache_key("other.test.")).await.is_none());
    }

    #[tokio::test]
    async fn stale_generation_insert_is_skipped_after_purge() {
        let cache = DnsCache::new(300, 60);
        let generation = cache.generation();
        let mut response = positive_response(120);
        assert_eq!(
            cache
                .insert_if_generation(cache_key("example.com."), &mut response, generation)
                .await,
            Some(300)
        );

        // A query that started at the old generation must not repopulate the
        // cache after a purge completed.
        let stale = generation;
        cache.purge_all().await;
        let mut late = positive_response(120);
        assert_eq!(
            cache
                .insert_if_generation(cache_key("late.example."), &mut late, stale)
                .await,
            None
        );
        assert!(cache.get(&cache_key("late.example.")).await.is_none());

        // A query using the current generation can still insert.
        let current = cache.generation();
        let mut fresh = positive_response(120);
        assert_eq!(
            cache
                .insert_if_generation(cache_key("fresh.example."), &mut fresh, current)
                .await,
            Some(300)
        );
        assert!(cache.get(&cache_key("fresh.example.")).await.is_some());
    }

    #[tokio::test]
    async fn purges_snapshot_files() {
        let dir = std::env::temp_dir().join(format!(
            "dnscacher-purge-{}-{}",
            std::process::id(),
            SNAPSHOT_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cache.bin");

        let cache = DnsCache::new(300, 60);
        for name in ["one.example.com.", "two.example.com.", "other.test."] {
            let mut response = positive_response(120);
            cache.insert(cache_key(name), &mut response).await.unwrap();
        }
        cache.save_to(&path).await.unwrap();

        assert_eq!(purge_snapshot_file(&path, Some("example.com")).unwrap(), 2);
        let remaining = read_snapshot(&path).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].0.name, "other.test.");

        assert_eq!(purge_snapshot_file(&path, None).unwrap(), 1);
        assert!(read_snapshot(&path).unwrap().is_empty());

        std::fs::remove_file(&path).unwrap();
        assert_eq!(purge_snapshot_file(&path, None).unwrap(), 0);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn snapshot_files_are_private_and_reject_symlinks() {
        let dir = std::env::temp_dir().join(format!(
            "dnscacher-harden-{}-{}",
            std::process::id(),
            SNAPSHOT_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cache.bin");

        let cache = DnsCache::new(300, 60);
        let mut response = positive_response(120);
        cache
            .insert(cache_key("example.com."), &mut response)
            .await
            .unwrap();
        cache.save_to(&path).await.unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);

            let link = dir.join("link.bin");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(read_snapshot(&link).is_err());

            let directory = dir.join("directory.bin");
            std::fs::create_dir(&directory).unwrap();
            assert!(read_snapshot(&directory).is_err());

            // Symlinked parent directories must work: systemd's DynamicUser
            // StateDirectory provides /var/lib/dnscacher as a symlink.
            let linked_dir = dir.join("linked-dir");
            std::os::unix::fs::symlink(&dir, &linked_dir).unwrap();
            assert_eq!(
                read_snapshot(&linked_dir.join("cache.bin")).unwrap().len(),
                1
            );
            cache.save_to(&linked_dir.join("cache.bin")).await.unwrap();

            // Relative symlinks are used by systemd as well.
            let relative_dir = dir.join("relative-dir");
            std::os::unix::fs::symlink("linked-dir", &relative_dir).unwrap();
            assert_eq!(
                read_snapshot(&relative_dir.join("cache.bin"))
                    .unwrap()
                    .len(),
                1
            );
        }

        #[cfg(unix)]
        {
            // Replacing a symlink must replace the link itself and never write
            // through it to the target.
            let victim = dir.join("victim.txt");
            std::fs::write(&victim, b"do not clobber").unwrap();
            let link = dir.join("cache-link.bin");
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            cache.save_to(&link).await.unwrap();
            assert_eq!(std::fs::read(&victim).unwrap(), b"do not clobber");
            assert!(!std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink());
        }

        let bytes = std::fs::read(&path).unwrap();
        assert!(validate_snapshot(&bytes).is_ok());

        let mut trailing = bytes;
        trailing.push(0);
        assert!(validate_snapshot(&trailing).is_err());
        assert!(validate_snapshot(b"not a snapshot").is_err());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn normalizes_purge_domains() {
        assert_eq!(
            normalize_purge_domain(" Example.COM. ").unwrap(),
            "example.com"
        );
        assert!(normalize_purge_domain("").is_err());
        assert!(normalize_purge_domain("*.example.com").is_err());
        assert!(normalize_purge_domain("bad name").is_err());
    }

    fn negative_response(soa_minimum: u32, soa_ttl: u32) -> Message {
        let mut message = Message::new(1, MessageType::Response, OpCode::Query);
        message.metadata.response_code = ResponseCode::NXDomain;
        message.metadata.recursion_available = true;
        message.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
        ));
        message.add_authority(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            soa_ttl,
            RData::SOA(SOA::new(
                Name::from_ascii("ns.example.com.").unwrap(),
                Name::from_ascii("hostmaster.example.com.").unwrap(),
                1,
                3600,
                600,
                86400,
                soa_minimum,
            )),
        ));
        message
    }

    #[tokio::test]
    async fn rejects_oversized_entries() {
        let cache = DnsCache::with_limits(300, 60, 4096, 16, DEFAULT_MAX_RECORDS);
        let key = CacheKey {
            name: "example.com.".into(),
            query_type: 1,
            query_class: 1,
            dnssec_ok: false,
            checking_disabled: false,
        };
        let mut response = positive_response(120);
        assert_eq!(cache.insert(key, &mut response).await, None);
    }
}

#[cfg(test)]
mod postcard_roundtrip_tests {
    use super::*;

    #[test]
    fn disk_cache_roundtrips() {
        let disk = DiskCache {
            version: CACHE_VERSION,
            entries: vec![DiskEntry {
                key: CacheKey {
                    name: "example.com.".into(),
                    query_type: 1,
                    query_class: 1,
                    dnssec_ok: false,
                    checking_disabled: false,
                },
                wire: vec![0, 1, 2, 3],
                stored_at: 1,
                expires_at: 2,
                negative: false,
            }],
        };
        let bytes = postcard::to_stdvec(&disk).unwrap();
        let (decoded, remainder): (DiskCache, &[u8]) = postcard::take_from_bytes(&bytes).unwrap();
        assert!(remainder.is_empty());
        assert_eq!(decoded.version, disk.version);
        assert_eq!(decoded.entries.len(), 1);
    }
}
