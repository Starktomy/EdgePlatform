//! Optional persistent cache files. Every operation goes through an opened
//! private directory and rejects symlinks, unsafe modes and unknown entries.
pub mod media;
use crate::cache::{Key, MAX_BODY, MAX_HEADER_BYTES};
use bytes::Bytes;
use http::{HeaderName, HeaderValue, StatusCode};
use lru::LruCache;
use pingora::http::ResponseHeader;
use rustix::fs::{
    self as rfs, AtFlags, FileType, Mode, OFlags, fstat, fsync, openat, renameat, unlinkat,
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(test)]
use std::os::unix::fs::PermissionsExt;
#[cfg(test)]
use std::path::PathBuf;

const MAGIC: &[u8; 8] = b"EDGEC001";
const SUFFIX: &str = ".cache";
const FIXED: usize = 8 + 32 + 8 * 3 + 2 + 2 + 4;
const CHECKSUM: usize = 32;
const MAX_FILE_BYTES: usize = FIXED + MAX_HEADER_BYTES + MAX_BODY + CHECKSUM;

#[derive(Debug, Clone)]
pub(crate) struct Stored {
    pub header: ResponseHeader,
    pub body: Bytes,
    pub age: u64,
    pub limit: u64,
}

struct Entry {
    span: Option<Box<media::Span>>,
    size: u64,
}

struct State {
    media: media::Media,
    evictions: u64,
    entries: LruCache<Key, Arc<Entry>>,
    bytes: u64,
    max_bytes: u64,
    max_entries: usize,
}

pub(crate) struct DiskCache {
    writes: AtomicU64,
    errors: AtomicU64,
    micros: AtomicU64,
    dir: File,
    seq: AtomicU64,
    state: Mutex<State>,
    writer: Mutex<()>,
}

enum FileResult {
    Hit(Stored),
    Expired,
    Invalid,
    Missing,
    Io,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn permission_bits(mode: u32) -> u32 {
    mode & 0o777
}

fn owned_private(mode: u32, uid: u32, want_dir: bool) -> bool {
    let kind = FileType::from_raw_mode(mode);
    kind.is_dir() == want_dir
        && (want_dir || kind.is_file())
        && owned(uid)
        && permission_bits(mode) == if want_dir { 0o700 } else { 0o600 }
}

fn owned(uid: u32) -> bool {
    uid == rustix::process::geteuid().as_raw()
}

fn rerr(error: rustix::io::Errno) -> io::Error {
    io::Error::from_raw_os_error(error.raw_os_error())
}

fn open_private_dir(path: &Path) -> io::Result<File> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let pm = fs::symlink_metadata(parent)?;
    if !pm.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cache parent is not a directory",
        ));
    }
    // A writable non-sticky parent lets another user replace our path.
    if pm.mode() & 0o022 != 0 && pm.mode() & 0o1000 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cache parent is world-writable without sticky bit",
        ));
    }

    let existing = match fs::symlink_metadata(path) {
        Ok(meta) => Some(meta),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(err),
    };
    if existing
        .as_ref()
        .is_some_and(|meta| meta.file_type().is_symlink())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cache directory must not be a symlink",
        ));
    };
    let created = existing.is_none();
    if created {
        fs::DirBuilder::new().mode(0o700).create(path)?;
    }

    let fd = openat(
        rfs::CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(rerr)?;
    let dir = File::from(fd);
    let mut stat = fstat(&dir).map_err(rerr)?;
    if created {
        rfs::fchmod(&dir, Mode::RUSR | Mode::WUSR | Mode::XUSR).map_err(rerr)?;
        stat = fstat(&dir).map_err(rerr)?;
    }
    if !owned_private(stat.st_mode, stat.st_uid, true) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cache directory must be owned by this user and mode 0700",
        ));
    }
    dir.try_lock().map_err(|_| {
        io::Error::new(
            io::ErrorKind::WouldBlock,
            "cache directory is already in use",
        )
    })?;
    Ok(dir)
}

// Check the actual cache mount, including on Alpine diskless installations.
// Pending files may already occupy some of their reservation. Counting the
// entire reservation again is deliberately conservative on a shared volume.
fn room_for_fill(fs: &rfs::StatVfs, bytes: u64) -> bool {
    let unit = fs.f_frsize.max(1);
    let total = fs.f_blocks.saturating_mul(unit);
    let reserve = (total / 50).clamp(1 << 20, 256 << 20);
    let needed = bytes.div_ceil(unit).saturating_mul(unit);
    fs.f_bavail.saturating_mul(unit) >= needed.saturating_add(reserve)
        && (fs.f_files == 0 || fs.f_favail > 32)
}

fn check_space(dir: &File, bytes: u64) -> io::Result<()> {
    let stats = rfs::fstatvfs(dir).map_err(rerr)?;
    if !room_for_fill(&stats, bytes) {
        return Err(io::Error::new(
            io::ErrorKind::StorageFull,
            "cache filesystem reserve",
        ));
    }
    Ok(())
}

fn valid_name(name: &str) -> Option<Key> {
    let stem = name.strip_suffix(SUFFIX)?;
    if stem.len() != 64
        || !stem
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    let raw = hex::decode(stem).ok()?;
    raw.try_into().ok()
}

fn name_for(key: &Key) -> String {
    format!("{}{}", hex::encode(key), SUFFIX)
}

fn unlink_name(dir: &File, name: &str) -> io::Result<()> {
    match unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) => Ok(()),
        Err(error) if error == rustix::io::Errno::NOENT => Ok(()),
        Err(error) => Err(rerr(error)),
    }
}

fn requalify_dir(dir: &File) -> io::Result<()> {
    fsync(dir).map_err(rerr)
}

fn open_data(dir: &File, name: &str) -> io::Result<File> {
    let fd = openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(rerr)?;
    let stat = fstat(&fd).map_err(rerr)?;
    if !owned_private(stat.st_mode, stat.st_uid, false) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cache entry must be an owned regular file with mode 0600",
        ));
    }
    Ok(File::from(fd))
}

fn read_fd(dir: &File, name: &str) -> io::Result<File> {
    let fd = open_data(dir, name)?;
    let stat = fstat(&fd).map_err(rerr)?;
    let size = u64::try_from(stat.st_size)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative cache file size"))?;
    if size > MAX_FILE_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "cache entry exceeds the object bound",
        ));
    }
    Ok(fd)
}

fn u16_at(data: &[u8], pos: &mut usize) -> Result<u16, &'static str> {
    let end = pos.checked_add(2).ok_or("length overflow")?;
    let bytes: [u8; 2] = data
        .get(*pos..end)
        .ok_or("truncated header")?
        .try_into()
        .map_err(|_| "truncated header")?;
    *pos = end;
    Ok(u16::from_be_bytes(bytes))
}

fn u32_at(data: &[u8], pos: &mut usize) -> Result<u32, &'static str> {
    let end = pos.checked_add(4).ok_or("length overflow")?;
    let bytes: [u8; 4] = data
        .get(*pos..end)
        .ok_or("truncated header")?
        .try_into()
        .map_err(|_| "truncated header")?;
    *pos = end;
    Ok(u32::from_be_bytes(bytes))
}

fn u64_at(data: &[u8], pos: &mut usize) -> Result<u64, &'static str> {
    let end = pos.checked_add(8).ok_or("length overflow")?;
    let bytes: [u8; 8] = data
        .get(*pos..end)
        .ok_or("truncated header")?
        .try_into()
        .map_err(|_| "truncated header")?;
    *pos = end;
    Ok(u64::from_be_bytes(bytes))
}

fn decode(
    data: &[u8],
    expected_key: Option<&Key>,
    now: u64,
) -> Result<Result<Stored, &'static str>, &'static str> {
    if data.len() < FIXED + CHECKSUM || &data[..8] != MAGIC {
        return Err("bad cache file magic");
    }
    let payload = &data[..data.len() - CHECKSUM];
    let digest: [u8; CHECKSUM] = Sha256::digest(payload).into();
    if digest.as_slice() != &data[data.len() - CHECKSUM..] {
        return Err("cache file checksum mismatch");
    }
    let mut pos = 8;
    let key: Key = payload
        .get(pos..pos + 32)
        .ok_or("truncated key")?
        .try_into()
        .map_err(|_| "truncated key")?;
    pos += 32;
    if expected_key.is_some_and(|expected| expected != &key) {
        return Err("cache file key mismatch");
    }
    let stored_at = u64_at(payload, &mut pos)?;
    let initial_age = u64_at(payload, &mut pos)?;
    let limit = u64_at(payload, &mut pos)?;
    let status = u16_at(payload, &mut pos)?;
    let header_count = usize::from(u16_at(payload, &mut pos)?);
    let body_len = u32_at(payload, &mut pos)? as usize;
    if status != StatusCode::OK.as_u16()
        || stored_at == 0
        || limit == 0
        || initial_age >= limit
        || body_len == 0
        || body_len > MAX_BODY
        || header_count > 512
    {
        return Err("invalid cache metadata");
    }
    let mut header = ResponseHeader::build(StatusCode::OK, Some(header_count))
        .map_err(|_| "bad response header")?;
    let mut header_bytes = 0usize;
    for _ in 0..header_count {
        let name_len = usize::from(u16_at(payload, &mut pos)?);
        let value_len = u32_at(payload, &mut pos)? as usize;
        header_bytes = header_bytes
            .saturating_add(name_len)
            .saturating_add(value_len)
            .saturating_add(32);
        if header_bytes > MAX_HEADER_BYTES {
            return Err("cache headers exceed the bound");
        }
        let name_end = pos.checked_add(name_len).ok_or("header length overflow")?;
        let name = payload.get(pos..name_end).ok_or("truncated header name")?;
        pos = name_end;
        let value_end = pos.checked_add(value_len).ok_or("header length overflow")?;
        let value = payload
            .get(pos..value_end)
            .ok_or("truncated header value")?;
        pos = value_end;
        let name = HeaderName::from_bytes(name).map_err(|_| "invalid stored header name")?;
        let value = HeaderValue::from_bytes(value).map_err(|_| "invalid stored header value")?;
        header
            .append_header(name, value)
            .map_err(|_| "invalid stored header")?;
    }
    let body_end = pos.checked_add(body_len).ok_or("body length overflow")?;
    let body = payload.get(pos..body_end).ok_or("truncated body")?;
    if body_end != payload.len() {
        return Err("trailing bytes in cache file");
    }
    let content_length = header
        .headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if content_length != Some(body_len) {
        return Err("cache content length mismatch");
    }
    let expiry = stored_at
        .checked_add(
            (limit - initial_age)
                .checked_mul(1000)
                .ok_or("cache expiry overflow")?,
        )
        .ok_or("cache expiry overflow")?;
    if now < stored_at || now >= expiry {
        return Ok(Err("cache object expired"));
    }
    let age = initial_age + (now - stored_at) / 1000;
    if age >= limit {
        return Ok(Err("cache object expired"));
    }
    Ok(Ok(Stored {
        header,
        body: Bytes::copy_from_slice(body),
        age,
        limit,
    }))
}

fn read_file(dir: &File, key: &Key, entry_size: u64) -> FileResult {
    let name = name_for(key);
    let file = match read_fd(dir, &name) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return FileResult::Missing,
        Err(err) if err.kind() == io::ErrorKind::InvalidData => return FileResult::Invalid,
        Err(_) => return FileResult::Io,
    };
    let stat = match fstat(&file) {
        Ok(stat) => stat,
        Err(_) => return FileResult::Io,
    };
    if stat.st_size < 0 || stat.st_size as u64 != entry_size {
        return FileResult::Invalid;
    }
    let mut bytes = Vec::new();
    if file
        .take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return FileResult::Io;
    }
    if bytes.len() > MAX_FILE_BYTES || bytes.len() as u64 != entry_size {
        return FileResult::Invalid;
    }
    match decode(&bytes, Some(key), now_ms()) {
        Ok(Ok(stored)) => FileResult::Hit(stored),
        Ok(Err(_)) => FileResult::Expired,
        Err(_) => FileResult::Invalid,
    }
}

fn mtime(stat: &rfs::Stat) -> u64 {
    let seconds = u64::try_from(stat.st_mtime)
        .unwrap_or(0)
        .saturating_mul(1000);
    let nanos = stat.st_mtime_nsec / 1_000_000;
    seconds.saturating_add(nanos)
}

fn write_temp(dir: &File, seq: &AtomicU64, data: &[u8]) -> io::Result<String> {
    for _ in 0..8 {
        let seq = seq.fetch_add(1, Ordering::Relaxed);
        let name = format!(".tmp-{}-{seq}", std::process::id());
        let fd = match openat(
            dir,
            &name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        ) {
            Ok(fd) => fd,
            Err(error) if error == rustix::io::Errno::EXIST => continue,
            Err(error) => return Err(rerr(error)),
        };
        let mut file = File::from(fd);
        if let Err(error) = rfs::fchmod(&file, Mode::RUSR | Mode::WUSR)
            .map_err(rerr)
            .and_then(|_| file.write_all(data))
            .and_then(|_| file.sync_all())
        {
            let _ = unlinkat(dir, &name, AtFlags::empty());
            return Err(error);
        }
        return Ok(name);
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a cache temporary file",
    ))
}

fn encode(
    key: &Key,
    header: &ResponseHeader,
    body: &[u8],
    age: u64,
    limit: u64,
) -> Result<Vec<u8>, &'static str> {
    if header.status != StatusCode::OK || body.is_empty() || body.len() > MAX_BODY || age >= limit {
        return Err("response is not cacheable");
    }
    let count = header.headers.iter().count();
    if count > u16::MAX as usize {
        return Err("too many headers");
    }
    let header_bytes: usize = header
        .headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.as_bytes().len() + 32)
        .sum();
    if header_bytes > MAX_HEADER_BYTES {
        return Err("headers exceed the cache bound");
    }
    let mut out = Vec::with_capacity(FIXED + header_bytes + body.len() + CHECKSUM);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(key);
    out.extend_from_slice(&now_ms().to_be_bytes());
    out.extend_from_slice(&age.to_be_bytes());
    out.extend_from_slice(&limit.to_be_bytes());
    out.extend_from_slice(&header.status.as_u16().to_be_bytes());
    out.extend_from_slice(&(count as u16).to_be_bytes());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    for (name, value) in &header.headers {
        let name = name.as_str().as_bytes();
        let value = value.as_bytes();
        if name.len() > u16::MAX as usize || value.len() > u32::MAX as usize {
            return Err("header is too large");
        }
        out.extend_from_slice(&(name.len() as u16).to_be_bytes());
        out.extend_from_slice(&(value.len() as u32).to_be_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(value);
    }
    out.extend_from_slice(body);
    let sum = Sha256::digest(&out);
    out.extend_from_slice(&sum);
    if out.len() > MAX_FILE_BYTES {
        return Err("cache entry exceeds the bound");
    }
    Ok(out)
}

impl DiskCache {
    pub(crate) fn open(path: &Path, max_bytes: u64, max_entries: usize) -> io::Result<Self> {
        if max_bytes == 0 || max_entries == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cache limits must be positive",
            ));
        }
        let dir = open_private_dir(path)?;
        #[cfg(target_os = "linux")]
        if max_bytes > 1
            && rfs::fstatfs(&dir)
                .is_ok_and(|s| matches!(s.f_type as u32, 0x0102_1994 | 0x8584_58f6))
        {
            eprintln!("disk cache is on tmpfs or ramfs and will consume memory");
        }
        let mut loaded: Vec<(u64, Key, Entry)> = Vec::new();
        for item in fs::read_dir(path)? {
            let item = item?;
            let name = item.file_name();
            let Some(name) = name.to_str() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "cache directory contains a non-UTF-8 entry",
                ));
            };
            if name.starts_with(".tmp-") {
                unlink_name(&dir, name)?;
                continue;
            }
            let Some(key) = valid_name(name) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "cache directory contains an unexpected entry",
                ));
            };
            let file = match open_data(&dir, name) {
                Ok(file) => file,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) if err.kind() == io::ErrorKind::InvalidData => {
                    unlink_name(&dir, name)?;
                    continue;
                }
                Err(err) => return Err(err),
            };
            let stat = fstat(&file).map_err(rerr)?;
            let size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
            match media::restore(&file, &key, size) {
                Ok(Some(entry)) => {
                    loaded.push((mtime(&stat), key, entry));
                    continue;
                }
                Ok(None) => {}
                Err(_) => {
                    unlink_name(&dir, name)?;
                    continue;
                }
            }
            let mut bytes = Vec::new();
            if size > MAX_FILE_BYTES as u64
                || file
                    .take(MAX_FILE_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
                    .is_err()
                || bytes.len() as u64 != size
            {
                unlink_name(&dir, name)?;
                continue;
            }
            match decode(&bytes, Some(&key), now_ms()) {
                Ok(Ok(_)) => loaded.push((mtime(&stat), key, Entry { size, span: None })),
                Ok(Err(_)) | Err(_) => unlink_name(&dir, name)?,
            }
        }
        loaded.sort_by_key(|(at, _, _)| *at);
        let mut state = State {
            media: Default::default(),
            evictions: 0,
            entries: LruCache::unbounded(),
            bytes: 0,
            max_bytes,
            max_entries,
        };
        for (_, key, entry) in loaded {
            if entry.size > max_bytes {
                unlink_name(&dir, &name_for(&key))?;
                continue;
            }
            while state.bytes.saturating_add(entry.size) > max_bytes
                || state.entries.len() >= max_entries
            {
                let Some((old_key, old)) = state.entries.pop_lru() else {
                    break;
                };
                unlink_name(&dir, &name_for(&old_key))?;
                state.media.forget(&old_key, &old);
                state.bytes = state.bytes.saturating_sub(old.size);
            }
            let span = entry.span.as_deref();
            state.retire(&dir, span.map_or(&key, |s| &s.base), span)?;
            state.install(&dir, key, entry)?;
        }
        Ok(Self {
            dir,
            seq: AtomicU64::new(0),
            writes: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            micros: AtomicU64::new(0),
            state: Mutex::new(state),
            writer: Mutex::new(()),
        })
    }

    pub(crate) fn max_entries_for(bytes: u64) -> usize {
        (bytes / 4096).clamp(1, 262144) as usize
    }

    fn make_room(&self, state: &mut State, bytes: u64, count: usize) -> io::Result<()> {
        while state.bytes > bytes || state.entries.len() > count {
            let Some((key, entry)) = state.entries.peek_lru() else {
                break;
            };
            unlink_name(&self.dir, &name_for(key))?;
            state.media.forget(key, entry);
            state.bytes -= entry.size;
            state.entries.pop_lru();
            state.evictions += 1;
        }
        Ok(())
    }

    pub(crate) fn resize(&self, bytes: u64) -> io::Result<()> {
        let _writer = self
            .writer
            .lock()
            .map_err(|_| io::Error::other("cache writer poisoned"))?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("cache lock poisoned"))?;
        let count = Self::max_entries_for(bytes);
        if bytes < state.max_bytes {
            state.media.cancel(&self.dir)?;
        }
        self.make_room(&mut state, bytes, count)?;
        state.max_bytes = bytes;
        state.max_entries = count;
        Ok(())
    }

    pub(crate) fn stats(&self, stats: &mut crate::pb::CdnCacheStats) {
        if let Ok(s) = self.state.lock() {
            stats.disk_limit = s.max_bytes;
            stats.disk_pending_bytes = s.media.reserved();
            stats.disk_bytes = s.bytes;
            stats.disk_evictions = s.evictions;
        }
        stats.disk_writes = self.writes.load(Ordering::Relaxed);
        stats.disk_write_errors = self.errors.load(Ordering::Relaxed);
        stats.disk_write_micros = self.micros.load(Ordering::Relaxed);
    }

    fn write_result(&self, elapsed: std::time::Duration, success: bool) {
        if success {
            self.micros
                .fetch_add(elapsed.as_micros() as u64, Ordering::Relaxed);
            self.writes.fetch_add(1, Ordering::Relaxed);
        } else {
            self.errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn store(
        &self,
        key: &Key,
        header: &ResponseHeader,
        body: &[u8],
        age: u64,
        limit: u64,
    ) -> io::Result<()> {
        let started = std::time::Instant::now();
        let result = self.write_object(key, header, body, age, limit);
        if !matches!(result, Ok(false)) {
            self.write_result(started.elapsed(), result.is_ok());
        }
        result.map(|_| ())
    }

    fn write_object(
        &self,
        key: &Key,
        header: &ResponseHeader,
        body: &[u8],
        age: u64,
        limit: u64,
    ) -> io::Result<bool> {
        let data = encode(key, header, body, age, limit)
            .map_err(|why| io::Error::new(io::ErrorKind::InvalidInput, why))?;
        let new_size = data.len() as u64;
        // Serialize reservations, not reads. Charge the entire temporary file
        // before creating it, including when replacing an existing object.
        let _writer = self
            .writer
            .lock()
            .map_err(|_| io::Error::other("cache writer poisoned"))?;
        {
            let mut state = self
                .state
                .lock()
                .map_err(|_| io::Error::other("cache lock poisoned"))?;
            if new_size + state.media.reserved() > state.max_bytes
                || state.max_entries <= state.media.count()
            {
                let _ = state.retire(&self.dir, key, None);
                if state.entries.contains(key)
                    && unlink_name(&self.dir, &name_for(key)).is_ok()
                    && let Some(entry) = state.entries.pop(key)
                {
                    state.bytes = state.bytes.saturating_sub(entry.size);
                    drop(state);
                    let _ = requalify_dir(&self.dir);
                }
                return Ok(false);
            }
            let available = state.max_bytes - new_size - state.media.reserved();
            let count =
                state.max_entries - state.media.count() - usize::from(!state.entries.contains(key));
            self.make_room(&mut state, available, count)?;
            check_space(&self.dir, new_size + state.media.reserved())?;
        }
        let temp = write_temp(&self.dir, &self.seq, &data)?;
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(_) => {
                let _ = unlink_name(&self.dir, &temp);
                return Err(io::Error::other("cache lock poisoned"));
            }
        };
        let state = &mut *guard;
        if let Err(e) = state.retire(&self.dir, key, None) {
            let _ = unlink_name(&self.dir, &temp);
            return Err(e);
        }
        if let Err(error) = renameat(&self.dir, &temp, &self.dir, name_for(key)) {
            let _ = unlink_name(&self.dir, &temp);
            return Err(rerr(error));
        }
        let retained = state
            .entries
            .put(
                *key,
                Arc::new(Entry {
                    size: new_size,
                    span: None,
                }),
            )
            .map_or(0, |e| e.size);
        state.bytes = state
            .bytes
            .saturating_sub(retained)
            .saturating_add(new_size);
        drop(guard);
        requalify_dir(&self.dir).map(|_| true)
    }

    pub(crate) fn evict(&self, key: &Key) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let _ = state.retire(&self.dir, key, None);
        if unlink_name(&self.dir, &name_for(key)).is_ok()
            && let Some(entry) = state.entries.pop(key)
        {
            state.bytes = state.bytes.saturating_sub(entry.size);
            drop(state);
            let _ = requalify_dir(&self.dir);
        }
    }

    pub(crate) fn may_contain(&self, key: &Key) -> bool {
        match self.state.try_lock() {
            Ok(s) => s.entries.contains(key),
            Err(_) => true,
        }
    }

    pub(crate) fn lookup(&self, key: &Key) -> Option<Stored> {
        let entry = self.state.lock().ok()?.entries.get(key)?.clone();
        if entry.span.is_some() {
            return None;
        }
        let result = read_file(&self.dir, key, entry.size);
        self.finish_lookup(key, &entry, result)
    }

    fn finish_lookup(&self, key: &Key, entry: &Arc<Entry>, result: FileResult) -> Option<Stored> {
        let mut state = self.state.lock().ok()?;
        // A slow read may describe an unlinked inode, even if its size and
        // name match the replacement. Its result cannot mutate the new entry.
        if !Arc::ptr_eq(state.entries.peek(key)?, entry) {
            return None;
        }
        match result {
            FileResult::Hit(stored) => Some(stored),
            FileResult::Expired | FileResult::Invalid => {
                if unlink_name(&self.dir, &name_for(key)).is_ok()
                    && let Some(cur) = state.entries.pop(key)
                {
                    state.bytes = state.bytes.saturating_sub(cur.size);
                }
                None
            }
            FileResult::Missing => {
                if let Some(cur) = state.entries.pop(key) {
                    state.bytes = state.bytes.saturating_sub(cur.size);
                }
                None
            }
            FileResult::Io => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static NEXT: AtomicU64 = AtomicU64::new(1);

    struct Temp(PathBuf);
    impl Temp {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "edge-cdn-disk-{tag}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            Self(path)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn response() -> ResponseHeader {
        let mut h = ResponseHeader::build(200, None).unwrap();
        h.insert_header("Cache-Control", "public,max-age=90")
            .unwrap();
        h.insert_header("Date", httpdate::fmt_http_date(SystemTime::now()))
            .unwrap();
        h.insert_header("Content-Length", "4").unwrap();
        h
    }

    #[test]
    fn reserve_space_for_the_host_and_decline_inode_exhaustion() {
        let root = tempfile::tempdir().unwrap();
        let mut stats = rfs::fstatvfs(File::open(root.path()).unwrap()).unwrap();
        stats.f_frsize = 4096;
        stats.f_blocks = 25600; // 100 MiB, preserve 2 MiB
        stats.f_bavail = 768;
        stats.f_files = 10000;
        stats.f_favail = 33;
        assert!(room_for_fill(&stats, 1 << 20));
        assert!(!room_for_fill(&stats, (1 << 20) + 1));
        stats.f_favail = 32;
        assert!(!room_for_fill(&stats, 1));
        stats.f_files = 0;
        assert!(room_for_fill(&stats, 1));
        stats.f_bavail = 0;
        assert!(!room_for_fill(&stats, 1));
    }

    #[test]
    fn creates_private_directory_and_rejects_unsafe_directories() {
        let tmp = Temp::new("private");
        let cache = DiskCache::open(&tmp.0, 1 << 20, 32).unwrap();
        assert_eq!(fs::metadata(&tmp.0).unwrap().mode() & 0o777, 0o700);
        let key = [3; 32];
        cache.store(&key, &response(), b"test", 0, 90).unwrap();
        assert_eq!(
            fs::metadata(tmp.0.join(name_for(&key))).unwrap().mode() & 0o777,
            0o600
        );
        drop(cache);

        fs::set_permissions(&tmp.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(DiskCache::open(&tmp.0, 1 << 20, 32).is_err());

        let link = Temp::new("link");
        std::os::unix::fs::symlink(&tmp.0, &link.0).unwrap();
        assert!(DiskCache::open(&link.0, 1 << 20, 32).is_err());
    }

    #[test]
    fn restores_after_restart_rejects_corruption_and_expiry() {
        let tmp = Temp::new("restart");
        let key = [4; 32];
        {
            let cache = DiskCache::open(&tmp.0, 1 << 20, 32).unwrap();
            cache.store(&key, &response(), b"test", 1, 90).unwrap();
            assert_eq!(cache.lookup(&key).unwrap().body, b"test"[..]);
        }
        {
            let cache = DiskCache::open(&tmp.0, 1 << 20, 32).unwrap();
            let hit = cache.lookup(&key).unwrap();
            assert_eq!(hit.body, b"test"[..]);
            assert!(hit.age >= 1);
            let file = fs::read(tmp.0.join(name_for(&key))).unwrap();
            fs::write(tmp.0.join(name_for(&key)), &file[..file.len() - 1]).unwrap();
            assert!(cache.lookup(&key).is_none());
            assert!(!tmp.0.join(name_for(&key)).exists());
        }
        let now = now_ms();
        let data = encode(&key, &response(), b"test", 89, 90).unwrap();
        // Rewrite the stored timestamp to two seconds ago and refresh its checksum.
        let mut payload = data[..data.len() - CHECKSUM].to_vec();
        payload[40..48].copy_from_slice(&(now - 2000).to_be_bytes());
        let sum = Sha256::digest(&payload);
        let mut expired = payload;
        expired.extend_from_slice(&sum);
        let cache = DiskCache::open(&tmp.0, 1 << 20, 32).unwrap();
        cache.store(&key, &response(), b"test", 0, 90).unwrap();
        fs::write(tmp.0.join(name_for(&key)), expired).unwrap();
        assert!(cache.lookup(&key).is_none());
    }

    #[test]
    fn evicts_least_recently_used_and_enforces_bounds() {
        let tmp = Temp::new("lru");
        let cache = DiskCache::open(&tmp.0, 1000, 2).unwrap();
        let a = [1; 32];
        let b = [2; 32];
        let c = [3; 32];
        cache.store(&a, &response(), b"aaaa", 0, 90).unwrap();
        cache.store(&b, &response(), b"bbbb", 0, 90).unwrap();
        assert!(cache.lookup(&a).is_some());
        cache.store(&c, &response(), b"cccc", 0, 90).unwrap();
        assert!(cache.lookup(&a).is_some());
        assert!(cache.lookup(&b).is_none());
        assert!(cache.lookup(&c).is_some());
        let total: u64 = fs::read_dir(&tmp.0)
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|entry| entry.metadata().ok())
            .filter(|meta| meta.is_file())
            .map(|meta| meta.len())
            .sum();
        assert!(total <= 1000);
    }

    #[test]
    fn stale_read_results_cannot_remove_or_return_a_replaced_object() {
        let tmp = Temp::new("replaced");
        let cache = DiskCache::open(&tmp.0, 64 * 1024, 2).unwrap();
        let key = [21; 32];
        cache.store(&key, &response(), b"old!", 0, 90).unwrap();
        let old = cache
            .state
            .lock()
            .unwrap()
            .entries
            .peek(&key)
            .unwrap()
            .clone();
        let late_hit = read_file(&cache.dir, &key, old.size);
        cache.store(&key, &response(), b"new!", 0, 90).unwrap();
        assert!(cache.finish_lookup(&key, &old, late_hit).is_none());
        assert_eq!(cache.lookup(&key).unwrap().body, b"new!"[..]);
        cache.evict(&key);
        assert!(
            cache
                .finish_lookup(&key, &old, FileResult::Missing)
                .is_none()
        );
        let mut header = response();
        header.insert_header("Content-Length", "9").unwrap();
        cache.store(&key, &header, b"different", 0, 90).unwrap();
        for stale in [
            FileResult::Invalid,
            FileResult::Expired,
            FileResult::Missing,
        ] {
            assert!(cache.finish_lookup(&key, &old, stale).is_none());
            assert_eq!(cache.lookup(&key).unwrap().body, b"different"[..]);
        }
        let size = fs::metadata(tmp.0.join(name_for(&key))).unwrap().len();
        assert_eq!(cache.state.lock().unwrap().bytes, size);
        drop(cache);
        let reopened = DiskCache::open(&tmp.0, 64 * 1024, 2).unwrap();
        assert_eq!(reopened.lookup(&key).unwrap().body, b"different"[..]);
    }

    #[test]
    fn shrink_an_open_cache_and_bound_replacements() {
        let tmp = Temp::new("shrink");
        let cache = DiskCache::open(&tmp.0, 1 << 20, 32).unwrap();
        let mut h = response();
        h.insert_header("content-length", "8192").unwrap();
        for i in 0..8 {
            cache.store(&[i; 32], &h, &[i; 8192], 0, 90).unwrap();
        }
        let size = fs::metadata(tmp.0.join(name_for(&[7; 32]))).unwrap().len();
        cache.resize(2 * size).unwrap();
        assert_eq!(cache.state.lock().unwrap().bytes, 2 * size);
        assert!(cache.lookup(&[6; 32]).is_some());
        cache.store(&[6; 32], &h, &[1; 8192], 0, 90).unwrap();
        assert!(cache.lookup(&[7; 32]).is_none());
        assert_eq!(cache.state.lock().unwrap().bytes, size);
        cache.resize(0).unwrap();
        cache.store(&[2; 32], &h, &[1; 8192], 0, 90).unwrap();
        assert_eq!(fs::read_dir(&tmp.0).unwrap().count(), 0);
    }

    #[test]
    fn concurrent_readers_writers_remain_isolated() {
        let tmp = Temp::new("concurrent");
        let cache = Arc::new(DiskCache::open(&tmp.0, 64 * 1024, 64).unwrap());
        let mut workers = Vec::new();
        for n in 0..6u8 {
            let cache = cache.clone();
            workers.push(std::thread::spawn(move || {
                let key = [n; 32];
                for _ in 0..50 {
                    let body = [b'a' + n; 16];
                    cache.store(&key, &response(), &body, 0, 90).unwrap();
                    if let Some(hit) = cache.lookup(&key) {
                        assert_eq!(hit.body.as_ref(), &body);
                    }
                }
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
    }

    #[test]
    fn never_follows_entry_symlinks_or_unsafe_modes() {
        let tmp = Temp::new("entry-safety");
        let external = Temp::new("external");
        fs::create_dir(&external.0).unwrap();
        let secret = external.0.join("secret");
        fs::write(&secret, b"outside").unwrap();
        let cache = DiskCache::open(&tmp.0, 1 << 20, 32).unwrap();
        let key = [8; 32];
        cache.store(&key, &response(), b"test", 0, 90).unwrap();
        let path = tmp.0.join(name_for(&key));
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&secret, &path).unwrap();
        assert!(cache.lookup(&key).is_none());
        assert_eq!(fs::read(&secret).unwrap(), b"outside");
        drop(cache);
        assert!(DiskCache::open(&tmp.0, 1 << 20, 32).is_err());

        let modes = Temp::new("entry-mode");
        let cache = DiskCache::open(&modes.0, 1 << 20, 32).unwrap();
        cache.store(&key, &response(), b"test", 0, 90).unwrap();
        let path = modes.0.join(name_for(&key));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(cache.lookup(&key).is_none());
        drop(cache);
        assert!(DiskCache::open(&modes.0, 1 << 20, 32).is_err());
    }

    #[test]
    fn rejected_small_write_retires_stale_disk_entry() {
        let tmp = Temp::new("retire-stale");
        let cache = DiskCache::open(&tmp.0, 1 << 20, 4).unwrap();
        let key = [19; 32];
        cache.store(&key, &response(), b"old1", 0, 90).unwrap();
        assert!(cache.lookup(&key).is_some());
        // Force write_object to return Ok(false) by setting max_entries == media.count().
        {
            let mut s = cache.state.lock().unwrap();
            s.max_entries = 0;
        }
        cache.store(&key, &response(), b"new2", 0, 90).unwrap();
        assert!(cache.lookup(&key).is_none());
    }
}
