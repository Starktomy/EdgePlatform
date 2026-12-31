//! Small, bounded public-object cache. A missing or ambiguous cache directive
//! always opts out. Never publish partially transferred objects.
pub mod flight;
pub mod freshness;
pub mod key;
pub mod range;
use crate::disk::{DiskCache, Stored};
use bytes::Bytes;
use lru::LruCache;
#[cfg(test)]
use pingora::http::RequestHeader;
use pingora::http::ResponseHeader;
use std::{
    collections::HashMap,
    io,
    path::Path,
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};

pub type Key = [u8; 32];
pub(crate) const MAX_BODY: usize = 64 * 1024;
pub(crate) const MAX_HEADER_BYTES: usize = 8 * 1024;
pub const DEFAULT_MEMORY_BYTES: u64 = 32 << 20;
pub const MAX_MEMORY_BYTES: u64 = 4 << 30;
const MAX_MEMORY_ENTRIES: usize = 65536;
pub const MIN_DISK_BYTES: u64 = 1 << 20;
pub const DEFAULT_DISK_BYTES: u64 = 256 << 20;
pub const MAX_DISK_BYTES: u64 = 16 << 30;
const STALE_GRACE_SECS: u64 = 86_400;
// Only users of the same cache key wait for its pending disk commit. Live
// fills and inspected hits retain their original counter even across LRU churn.
type Generations = HashMap<Key, Weak<AsyncMutex<Generation>>>;
#[derive(Default)]
struct Generation {
    issued: u64,
    published: u64,
    media: Option<(Key, u64)>,
}
impl Generation {
    fn next(&mut self) -> u64 {
        self.issued += 1;
        self.issued
    }
}
#[derive(Clone)]
struct Version {
    key: Key,
    current: Arc<AsyncMutex<Generation>>,
    number: u64,
}

pub(crate) struct MediaTicket {
    version: Version,
    memory: Arc<Mutex<Memory>>,
}
impl MediaTicket {
    // Called only by the blocking writer after fsync. Compatible ranges can
    // complete out of order, but a slow previous version cannot replace a
    // newer representation or resurrect a former memory entry.
    pub(crate) fn publish(
        self,
        identity: Option<(Key, u64)>,
        commit: impl FnOnce() -> io::Result<bool>,
    ) -> io::Result<bool> {
        let v = self.version;
        let mut current = v.current.blocking_lock();
        if current.published > v.number && (identity.is_none() || current.media != identity) {
            return Ok(false);
        }
        if !commit()? {
            return Ok(false);
        }
        current.published = current.published.max(v.number);
        current.media = identity;
        if let Ok(mut memory) = self.memory.lock() {
            memory.remove(&v.key);
        }
        Ok(true)
    }
}

#[derive(Clone)]
pub struct Object {
    pub from_disk: bool,
    version: Version,
    pub header: ResponseHeader,
    pub body: Bytes,
    created: Instant,
    age: u64,
    limit: u64,
}
impl Object {
    pub fn age(&self) -> u64 {
        self.age + self.created.elapsed().as_secs()
    }
    pub fn can_revalidate(&self) -> bool {
        self.header.headers.contains_key("etag")
            || self.header.headers.contains_key("last-modified")
    }
}

pub enum LookupResult {
    Fresh(Object),
    Stale(Object),
    Miss,
}
// Account for stored bodies, header names/values and a metadata allowance.
// This budget does not cover live requests, TLS state or allocator overhead.
struct Memory {
    entries: LruCache<Key, (Object, u64)>,
    evictions: u64,
    bytes: u64,
    limit: u64,
}
impl Memory {
    fn remove(&mut self, key: &Key) {
        if let Some((_, cost)) = self.entries.pop(key) {
            self.bytes -= cost;
        }
    }
    fn trim(&mut self) {
        while self.bytes > self.limit || self.entries.len() > MAX_MEMORY_ENTRIES {
            let Some((_, (_, cost))) = self.entries.pop_lru() else {
                break;
            };
            self.bytes -= cost;
            self.evictions += 1;
        }
    }
    fn insert(&mut self, key: Key, obj: Object) {
        self.remove(&key);
        let cost = 512 + obj.body.len() as u64 + header_cost(&obj.header) as u64;
        if cost <= self.limit {
            self.bytes += cost;
            self.entries.put(key, (obj, cost));
            self.trim();
        }
    }
}
fn header_cost(header: &ResponseHeader) -> usize {
    header
        .headers
        .iter()
        .map(|(h, v)| h.as_str().len() + v.as_bytes().len() + 32)
        .sum()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    memory: u64,
    disk: u64,
}
impl Limits {
    pub fn resolve(
        cfg: &crate::Config,
        requested: Option<&crate::artifact::CdnCacheLimits>,
    ) -> anyhow::Result<Self> {
        let local_memory = cfg.memory_bytes.unwrap_or(DEFAULT_MEMORY_BYTES);
        let local_disk = cfg.cache_bytes.unwrap_or(if cfg.cache_dir.is_some() {
            DEFAULT_DISK_BYTES
        } else {
            0
        });
        let Some(l) = requested else {
            return Ok(Self {
                memory: local_memory,
                disk: local_disk,
            });
        };
        let memory = u64::from(l.memory_mib) << 20;
        let disk = u64::from(l.disk_mib) << 20;
        anyhow::ensure!(
            memory <= cfg.memory_bytes.unwrap_or(MAX_MEMORY_BYTES)
                && disk <= cfg.cache_bytes.unwrap_or(MAX_DISK_BYTES),
            "cache budget exceeds machine ceiling"
        );
        Ok(Self { memory, disk })
    }
}

#[derive(Default)]
struct Counters {
    memory_hits: AtomicU64,
    disk_hits: AtomicU64,
    misses: AtomicU64,
    bypasses: AtomicU64,
    coalesced: AtomicU64,
}

#[derive(Clone)]
pub struct Cache {
    pub flights: Arc<flight::Flights>,
    counters: Arc<Counters>,
    entries: Arc<Mutex<Memory>>,
    generations: Arc<Mutex<Generations>>,
    fills: Arc<Semaphore>,
    streams: Arc<Semaphore>,
    lookups: Arc<Semaphore>,
    disk: Arc<OnceLock<Arc<DiskCache>>>,
    disk_enabled: Arc<AtomicBool>,
    memory_enabled: Arc<AtomicBool>,
}
pub struct Fill {
    version: Version,
    header: ResponseHeader,
    body: Vec<u8>,
    expected: Option<usize>,
    created: Instant,
    age: u64,
    limit: u64,
    _permit: OwnedSemaphorePermit,
}
impl Fill {
    pub fn push(&mut self, data: &[u8]) -> bool {
        let limit = self.expected.unwrap_or(MAX_BODY);
        if data.len() > limit.saturating_sub(self.body.len()) {
            return false;
        }
        self.body.extend_from_slice(data);
        true
    }
}

#[cfg(test)]
pub fn key(req: &RequestHeader, namespace: Key, host: &str) -> Option<Key> {
    key::admit_request(req, namespace, host, false).ok()
}

#[cfg(test)]
pub fn variant(req: &RequestHeader, namespace: Key, host: &str) -> Option<Key> {
    key::admit_request(req, namespace, host, true).ok()
}
impl Cache {
    pub fn new() -> Self {
        Self {
            counters: Arc::default(),
            flights: Arc::default(),
            entries: Arc::new(Mutex::new(Memory {
                entries: LruCache::unbounded(),
                evictions: 0,
                bytes: 0,
                limit: DEFAULT_MEMORY_BYTES,
            })),
            generations: Arc::new(Mutex::new(HashMap::new())),
            fills: Arc::new(Semaphore::new(64)),
            streams: Arc::new(Semaphore::new(16)),
            lookups: Arc::new(Semaphore::new(64)),
            disk: Arc::new(OnceLock::new()),
            disk_enabled: Arc::new(AtomicBool::new(false)),
            memory_enabled: Arc::new(AtomicBool::new(true)),
        }
    }

    pub fn configure(
        &self,
        cfg: &crate::Config,
        requested: Option<&crate::artifact::CdnCacheLimits>,
    ) -> anyhow::Result<()> {
        let limits = Limits::resolve(cfg, requested)?;
        let path = cfg
            .cache_dir
            .clone()
            .unwrap_or_else(|| cfg.dir.join("cache"));
        if requested.is_none()
            && cfg.cache_bytes.is_none()
            && cfg.cache_dir.is_none()
            && self.disk.get().is_none()
        {
            // No local opt-in or published disk policy. Leave existing files alone.
            return Ok(self.resize_memory(limits.memory)?);
        }
        if let Err(err) = self.resize(&path, limits) {
            if requested.is_some() || self.disk.get().is_some() {
                return Err(err.into());
            }
            eprintln!("disk cache unavailable, using memory cache");
            self.resize_memory(limits.memory)?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn with_disk(path: &Path, max_bytes: u64) -> io::Result<Self> {
        let cache = Self::new();
        cache.resize(
            path,
            Limits {
                memory: DEFAULT_MEMORY_BYTES,
                disk: max_bytes,
            },
        )?;
        Ok(cache)
    }

    // Only startup and the serialized, blocking snapshot applier resize the
    // shared cache. A late fill must obey the limits at insertion time.
    pub fn resize(&self, path: &Path, limits: Limits) -> io::Result<()> {
        if limits.memory > MAX_MEMORY_BYTES
            || (limits.disk != 0 && !(MIN_DISK_BYTES..=MAX_DISK_BYTES).contains(&limits.disk))
        {
            return Err(io::Error::other("invalid cache budget"));
        }
        if self.disk.get().is_none() && (limits.disk > 0 || path.try_exists()?) {
            let disk = DiskCache::open(
                path,
                limits.disk.max(1),
                DiskCache::max_entries_for(limits.disk),
            )?;
            self.disk
                .set(Arc::new(disk))
                .map_err(|_| io::Error::other("concurrent disk open"))?;
        }
        if let Some(disk) = self.disk.get() {
            disk.resize(limits.disk)?;
        }
        self.disk_enabled.store(limits.disk > 0, Ordering::Release);
        self.resize_memory(limits.memory)
    }
    fn resize_memory(&self, limit: u64) -> io::Result<()> {
        let mut memory = self
            .entries
            .lock()
            .map_err(|_| io::Error::other("memory cache lock poisoned"))?;
        memory.limit = limit;
        memory.trim();
        self.memory_enabled.store(limit > 0, Ordering::Release);
        Ok(())
    }

    pub fn record(&self, outcome: crate::access::CacheStatus, disk: bool, joined: bool) {
        use crate::access::CacheStatus;
        let counter = match outcome {
            CacheStatus::Hit if disk => &self.counters.disk_hits,
            CacheStatus::Hit => &self.counters.memory_hits,
            CacheStatus::Miss => &self.counters.misses,
            CacheStatus::Bypass => &self.counters.bypasses,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        if joined && outcome == CacheStatus::Hit {
            self.counters.coalesced.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn stats(&self) -> crate::pb::CdnCacheStats {
        let c = &self.counters;
        let mut sample = crate::pb::CdnCacheStats {
            memory_hits: c.memory_hits.load(Ordering::Relaxed),
            disk_hits: c.disk_hits.load(Ordering::Relaxed),
            misses: c.misses.load(Ordering::Relaxed),
            bypasses: c.bypasses.load(Ordering::Relaxed),
            coalesced: c.coalesced.load(Ordering::Relaxed),
            ..Default::default()
        };
        if let Ok(memory) = self.entries.lock() {
            sample.memory_bytes = memory.bytes;
            sample.memory_limit = memory.limit;
            sample.memory_evictions = memory.evictions;
        }
        if let Some(disk) = self.disk.get() {
            disk.stats(&mut sample);
        }
        sample
    }

    pub fn memory_enabled(&self) -> bool {
        self.memory_enabled.load(Ordering::Acquire)
    }
    pub fn disk_enabled(&self) -> bool {
        self.disk_enabled.load(Ordering::Acquire)
    }
    pub fn enabled(&self) -> bool {
        self.memory_enabled() || self.disk_enabled()
    }
    pub(crate) fn disk(&self) -> Option<Arc<DiskCache>> {
        self.disk.get().filter(|_| self.disk_enabled()).cloned()
    }

    fn counter(&self, key: Key) -> Option<Arc<AsyncMutex<Generation>>> {
        let mut counters = self.generations.lock().ok()?;
        if let Some(current) = counters.get(&key).and_then(Weak::upgrade) {
            return Some(current);
        }
        if counters.len() >= MAX_MEMORY_ENTRIES + 8192 {
            counters.retain(|_, value| value.strong_count() != 0);
            if counters.len() >= MAX_MEMORY_ENTRIES + 8192 {
                return None;
            }
        }
        let current = Arc::new(AsyncMutex::new(Generation::default()));
        counters.insert(key, Arc::downgrade(&current));
        Some(current)
    }

    fn lookup_memory_entry(&self, key: &Key) -> LookupResult {
        let Ok(mut guard) = self.entries.lock() else {
            return LookupResult::Miss;
        };
        let Some(entry) = guard.entries.get(key) else {
            return LookupResult::Miss;
        };
        let mut obj = entry.0.clone();
        obj.from_disk = false;
        let age = obj.age();
        if age < obj.limit {
            return LookupResult::Fresh(obj);
        }
        if obj.can_revalidate() && age < obj.limit.saturating_add(STALE_GRACE_SECS) {
            return LookupResult::Stale(obj);
        }
        guard.remove(key);
        LookupResult::Miss
    }

    fn lookup_memory(&self, key: &Key) -> Option<Object> {
        match self.lookup_memory_entry(key) {
            LookupResult::Fresh(obj) => Some(obj),
            LookupResult::Stale(_) | LookupResult::Miss => None,
        }
    }

    pub async fn lookup_with_stale(&self, key: &Key) -> LookupResult {
        match self.lookup_memory_entry(key) {
            LookupResult::Fresh(obj) => return LookupResult::Fresh(obj),
            LookupResult::Stale(obj) => return LookupResult::Stale(obj),
            LookupResult::Miss => {}
        }
        let Some(disk) = self.disk() else {
            return LookupResult::Miss;
        };
        if !disk.may_contain(key) {
            return LookupResult::Miss;
        }
        let key = *key;
        match self.lookup_disk(key, move || disk.lookup(&key)).await {
            Some(obj) => LookupResult::Fresh(obj),
            None => LookupResult::Miss,
        }
    }

    fn insert_memory(&self, key: Key, object: Object) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.insert(key, object);
        }
    }

    fn restore(&self, version: Version, stored: Stored) -> Object {
        let key = version.key;
        let object = Object {
            from_disk: true,
            version,
            header: stored.header,
            body: stored.body,
            created: Instant::now(),
            age: stored.age,
            limit: stored.limit,
        };
        self.insert_memory(key, object.clone());
        object
    }

    // A WAF verdict applies only to the object that was inspected.
    pub async fn evict(&self, hit: &Object) {
        let key = hit.version.key;
        let mut current = hit.version.current.clone().lock_owned().await;
        if current.published != hit.version.number {
            return;
        }
        current.published = current.next();
        current.media = None;
        if let Ok(mut entries) = self.entries.lock() {
            entries.remove(&key);
        }
        if let Some(disk) = self.disk() {
            let _ = tokio::task::spawn_blocking(move || {
                let _guard = current;
                disk.evict(&key);
            })
            .await;
        }
    }

    pub async fn lookup_async(&self, key: &Key) -> Option<Object> {
        if let Some(hit) = self.lookup_memory(key) {
            return Some(hit);
        }
        let disk = self.disk()?;
        if !disk.may_contain(key) {
            return None;
        }
        let key = *key;
        self.lookup_disk(key, move || disk.lookup(&key)).await
    }

    async fn lookup_disk(
        &self,
        key: Key,
        read: impl FnOnce() -> Option<Stored> + Send + 'static,
    ) -> Option<Object> {
        let permit = self.lookups.clone().try_acquire_owned().ok()?;
        let current = self.counter(key)?;
        tokio::time::timeout(Duration::from_millis(500), async {
            let guard = current.lock().await;
            if let Some(hit) = self.lookup_memory(&key) {
                return Some(hit);
            }
            let stored = tokio::task::spawn_blocking(move || {
                // A timed-out or cancelled waiter cannot stop blocking I/O.
                let _permit = permit;
                read()
            })
            .await
            .ok()??;
            let version = Version {
                key,
                current: current.clone(),
                number: guard.published,
            };
            Some(self.restore(version, stored))
        })
        .await
        .ok()?
    }

    pub async fn begin_media(
        &self,
        key: Key,
        range: range::Slice,
        h: &ResponseHeader,
        ttl: u32,
    ) -> Option<crate::disk::media::Writer> {
        let disk = self.disk()?;
        let plan = crate::disk::media::Plan::new(key, range, h, ttl)?;
        let slot = self.streams.clone().try_acquire_owned().ok()?;
        let current = self.counter(key)?;
        let number = current.try_lock().ok()?.next();
        let ticket = MediaTicket {
            version: Version {
                key,
                current,
                number,
            },
            memory: self.entries.clone(),
        };
        crate::disk::media::Writer::start(disk, plan, slot, ticket).await
    }
    pub async fn media(&self, key: Key, range: range::Slice) -> Option<crate::disk::media::Reader> {
        let disk = self.disk()?;
        crate::disk::media::Reader::open(disk, key, range, self.lookups.clone()).await
    }

    #[cfg(test)]
    pub fn begin(&self, key: Key, header: &ResponseHeader, ttl: u32) -> Option<Fill> {
        self.begin_checked(key, header, ttl).ok()
    }

    pub fn begin_checked(
        &self,
        key: Key,
        header: &ResponseHeader,
        ttl: u32,
    ) -> Result<Fill, key::BypassReason> {
        if !self.enabled() {
            return Err(key::BypassReason::Disabled);
        }
        if header.status != 200 {
            return Err(key::BypassReason::Status);
        }
        if header_cost(header) > MAX_HEADER_BYTES {
            return Err(key::BypassReason::Oversize);
        }
        let (age, limit) = freshness::freshness_checked(&header.headers, ttl)?;
        let expected = match header.headers.get("content-length") {
            Some(v) => {
                let len = v
                    .to_str()
                    .ok()
                    .and_then(|s| s.parse::<usize>().ok())
                    .ok_or(key::BypassReason::Oversize)?;
                if !(1..=MAX_BODY).contains(&len) {
                    return Err(key::BypassReason::Oversize);
                }
                Some(len)
            }
            None => None,
        };
        let permit = self
            .fills
            .clone()
            .try_acquire_owned()
            .map_err(|_| key::BypassReason::Capacity)?;
        let mut header = header.clone();
        for h in [
            "connection",
            "keep-alive",
            "proxy-connection",
            "transfer-encoding",
            "x-edge-cache",
            "x-edge-cache-reason",
            "alt-svc",
        ] {
            header.remove_header(h);
        }
        let current = self.counter(key).ok_or(key::BypassReason::Capacity)?;
        let number = current
            .try_lock()
            .map_err(|_| key::BypassReason::Capacity)?
            .next();
        Ok(Fill {
            version: Version {
                key,
                current,
                number,
            },
            header,
            body: Vec::with_capacity(expected.unwrap_or(0).min(MAX_BODY)),
            expected,
            created: Instant::now(),
            age,
            limit,
            _permit: permit,
        })
    }

    /// Publish a complete object only if no fill or eviction superseded it.
    /// Keep the per-key guard inside the blocking task even on cancellation.
    pub async fn finish_async(&self, mut fill: Fill) {
        if fill.body.is_empty() || fill.expected.is_some_and(|exp| exp != fill.body.len()) {
            return;
        }
        if fill.expected.is_none() {
            if fill
                .header
                .insert_header("Content-Length", fill.body.len().to_string())
                .is_err()
            {
                return;
            }
            fill.header.remove_header("transfer-encoding");
        }
        let version = fill.version;
        let mut current = version.current.clone().lock_owned().await;
        if current.published > version.number
            || fill.age.saturating_add(fill.created.elapsed().as_secs()) >= fill.limit
        {
            return;
        }
        current.published = version.number;
        current.media = None;
        let key = version.key;
        let object = Object {
            from_disk: false,
            version,
            header: fill.header,
            body: Bytes::from(fill.body),
            created: fill.created,
            age: fill.age,
            limit: fill.limit,
        };
        let Some(disk) = self.disk() else {
            self.insert_memory(key, object);
            return;
        };
        self.insert_memory(key, object.clone());
        let permit = fill._permit;
        let _ = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _guard = current;
            if disk
                .store(
                    &key,
                    &object.header,
                    &object.body,
                    object.age(),
                    object.limit,
                )
                .is_err()
            {
                // A failed refresh must not expose a previous body on restart.
                disk.evict(&key);
            }
        })
        .await;
    }

    pub async fn refresh_revalidated(
        &self,
        stale: &Object,
        validation: &ResponseHeader,
        site_limit: u32,
    ) -> Option<Object> {
        if validation.status != 304
            || validation.headers.contains_key("set-cookie")
            || validation.headers.get_all("etag").iter().count() > 1
            || validation
                .headers
                .get("etag")
                .is_some_and(|tag| stale.header.headers.get("etag") != Some(tag))
        {
            return None;
        }
        let mut merged = stale.header.clone();
        // Age and Date in the old response describe the original fill.
        // Without a new Date the time of successful validation is used.
        merged.remove_header("age");
        if !validation.headers.contains_key("date") {
            merged
                .insert_header(
                    "Date",
                    httpdate::fmt_http_date(std::time::SystemTime::now()),
                )
                .ok()?;
        }
        for name in [
            "cache-control",
            "etag",
            "last-modified",
            "expires",
            "date",
            "age",
            "vary",
        ] {
            if validation.headers.contains_key(name) {
                merged.remove_header(name);
                for v in validation.headers.get_all(name) {
                    merged.append_header(name, v).ok()?;
                }
            }
        }
        merged
            .insert_header("Content-Length", stale.body.len().to_string())
            .ok()?;
        let (age, limit) = freshness::freshness_checked(&merged.headers, site_limit).ok()?;
        let mut current = stale.version.current.clone().lock_owned().await;
        if current.published != stale.version.number || header_cost(&merged) > MAX_HEADER_BYTES {
            return None;
        }
        let number = current.next();
        current.published = number;
        current.media = None;
        let key = stale.version.key;
        let object = Object {
            from_disk: false,
            version: Version {
                key,
                current: stale.version.current.clone(),
                number,
            },
            header: merged,
            body: stale.body.clone(),
            created: Instant::now(),
            age,
            limit,
        };
        self.insert_memory(key, object.clone());
        if let Some(disk) = self.disk() {
            let disk_obj = object.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _guard = current;
                if disk
                    .store(
                        &key,
                        &disk_obj.header,
                        &disk_obj.body,
                        disk_obj.age(),
                        disk_obj.limit,
                    )
                    .is_err()
                {
                    disk.evict(&key);
                }
            })
            .await;
        }
        Some(object)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
        time::SystemTime,
    };

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);

    struct TempDirectory(PathBuf);

    impl TempDirectory {
        fn new(tag: &str) -> Self {
            Self(std::env::temp_dir().join(format!(
                "edge-cdn-cache-{tag}-{}-{}",
                std::process::id(),
                NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
            )))
        }
    }

    impl Drop for TempDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn public() -> ResponseHeader {
        let mut h = ResponseHeader::build(200, None).unwrap();
        h.insert_header("Cache-Control", "public,max-age=90")
            .unwrap();
        h.insert_header("Date", httpdate::fmt_http_date(SystemTime::now()))
            .unwrap();
        h.insert_header("Content-Length", "4").unwrap();
        h
    }
    #[test]
    fn partition_public_objects_and_bypass_private_requests() {
        let mut req = RequestHeader::build("GET", b"/object?a=1&b=2", None).unwrap();
        let id = key(&req, [1; 32], "a.test").unwrap();
        assert_ne!(Some(id), key(&req, [2; 32], "a.test"));
        assert_ne!(Some(id), key(&req, [1; 32], "b.test"));
        req.insert_header("accept-encoding", "gzip").unwrap();
        assert_ne!(Some(id), key(&req, [1; 32], "a.test"));
        for name in ["range", "authorization", "if-match", "cookie"] {
            req.insert_header(name, "x").unwrap();
            assert!(key(&req, [1; 32], "a.test").is_none());
            req.remove_header(name);
        }
    }
    #[test]
    fn browser_headers_share_key_and_canonical_paths_normalize() {
        let mut req = RequestHeader::build("GET", b"/asset%2ej%73?v=1", None).unwrap();
        req.insert_header("host", "a.test:18443").unwrap();
        let base = key(&req, [1; 32], "a.test").unwrap();
        let mut normal = RequestHeader::build("GET", b"/asset.js?v=1", None).unwrap();
        normal.insert_header("user-agent", "Mozilla/5.0").unwrap();
        normal.insert_header("sec-fetch-mode", "cors").unwrap();
        normal.insert_header("x-requested-with", "fetch").unwrap();
        assert_eq!(Some(base), key(&normal, [1; 32], "a.test"));

        normal.insert_header("host", "a.test:18443").unwrap();
        for referer in [
            "https://a.test:18443/page",
            "https://a.test:18443/page2",
            "https://a.test:18443/page?q=1",
            "https://a.test:18443/#part",
            "https://a.test/",
            "http://a.test:18443/",
            "https://x@a.test:18443/",
            "https://other.test:18443/",
        ] {
            normal.insert_header("referer", referer).unwrap();
            assert_eq!(Some(base), key(&normal, [1; 32], "a.test"), "{referer}");
        }
        normal
            .append_header("referer", "https://a.test:18443/page")
            .unwrap();
        assert_eq!(Some(base), key(&normal, [1; 32], "a.test"));
        // %2F must stay distinct from `/` and dot/empty segments must be rejected.
        let slash = RequestHeader::build("GET", b"/a/b", None).unwrap();
        let encoded_slash = RequestHeader::build("GET", b"/a%2fb", None).unwrap();
        assert_ne!(
            key(&slash, [1; 32], "a.test"),
            key(&encoded_slash, [1; 32], "a.test")
        );
        for bad in [
            b"/a/../b".as_slice(),
            b"/a//b".as_slice(),
            b"/a/./b".as_slice(),
        ] {
            let bad_req = RequestHeader::build("GET", bad, None).unwrap();
            assert_eq!(
                key::admit_request(&bad_req, [1; 32], "a.test", false),
                Err(key::BypassReason::InvalidPath)
            );
        }
    }
    #[test]
    fn canonical_accept_encoding_is_bounded_and_conditionals_bypass() {
        let mut keys = std::collections::HashSet::new();
        for values in [
            &[][..],
            &[""],
            &["br"],
            &["br,gzip"],
            &["br,gzip;q=0"],
            &["br;q=0.5,gzip"],
            &["*"],
            &["*;q=0"],
            &["br", "gzip"],
            &["gzip", "br"],
            &["zstd, br;q=0.9, gzip;q=0.8"],
            &["deflate, unknown-1, unknown-2"],
        ] {
            let mut req = RequestHeader::build("GET", b"/asset", None).unwrap();
            for coding in values {
                req.append_header("Accept-Encoding", *coding).unwrap();
            }
            keys.insert(key(&req, [1; 32], "a.test").unwrap());
        }
        assert!(
            keys.len() <= 4,
            "unbounded encoding variants: {}",
            keys.len()
        );
        let mut zstd_req = RequestHeader::build("GET", b"/asset", None).unwrap();
        zstd_req
            .insert_header("Accept-Encoding", "zstd, br;q=0.8")
            .unwrap();
        assert_eq!(key::canonical_accept_encoding(&zstd_req), "zstd");
        let mut excluded_req = RequestHeader::build("GET", b"/asset", None).unwrap();
        excluded_req
            .insert_header("Accept-Encoding", "br;q=0, gzip;q=0.5")
            .unwrap();
        assert_eq!(key::canonical_accept_encoding(&excluded_req), "gzip");
        let mut star_req = RequestHeader::build("GET", b"/asset", None).unwrap();
        star_req
            .insert_header("Accept-Encoding", "zstd;q=0, *;q=0.5")
            .unwrap();
        assert_eq!(key::canonical_accept_encoding(&star_req), "br");
        for name in ["if-none-match", "if-modified-since"] {
            let mut req = RequestHeader::build("GET", b"/asset", None).unwrap();
            req.insert_header(name, "condition").unwrap();
            assert!(key(&req, [1; 32], "a.test").is_none());
        }
    }

    #[tokio::test]
    async fn rfc9111_freshness_chunked_and_revalidation() {
        let cache = Cache::new();
        let k = [7; 32];
        for (name, val) in [
            ("Vary", "Cookie"),
            ("Set-Cookie", "a=1"),
            ("Content-Range", "bytes 0-1/4"),
        ] {
            let mut h = public();
            h.insert_header(name, val).unwrap();
            assert!(cache.begin(k, &h, 60).is_none(), "{name}");
        }
        for policy in [
            "public, no-cache, max-age=60",
            "private",
            "public,max-age=20,no-store",
            "public,max-age=0",
        ] {
            let mut h = public();
            h.insert_header("cache-control", policy).unwrap();
            assert!(cache.begin(k, &h, 60).is_none(), "{policy}");
        }
        // Vary: Accept-Encoding and max-age without literal `public` are cacheable.
        let mut modern = ResponseHeader::build(200, None).unwrap();
        modern
            .insert_header("Cache-Control", "max-age=60, s-maxage=120, must-revalidate")
            .unwrap();
        modern.insert_header("Vary", "Accept-Encoding").unwrap();
        modern.insert_header("Age", "10").unwrap();
        modern.insert_header("ETag", "\"v1\"").unwrap();
        let mut fill = cache.begin(k, &modern, 90).unwrap();
        assert!(fill.push(b"abcd"));
        cache.finish_async(fill).await;
        let hit = cache.lookup_async(&k).await.unwrap();
        assert_eq!(hit.body, b"abcd"[..]);
        assert_eq!(
            hit.header
                .headers
                .get("content-length")
                .unwrap()
                .to_str()
                .unwrap(),
            "4"
        );

        // Partial Content-Length fill must not publish.
        let mut f = cache.begin([8; 32], &public(), 60).unwrap();
        assert!(f.push(b"ab"));
        cache.finish_async(f).await;
        assert!(cache.lookup_async(&[8; 32]).await.is_none());

        // 304 revalidation refreshes stale entry with new TTL.
        let mut stale_obj = hit.clone();
        stale_obj.limit = 0;
        let mut val = ResponseHeader::build(304, None).unwrap();
        val.insert_header("Cache-Control", "max-age=120").unwrap();
        val.insert_header("ETag", "\"v2\"").unwrap();
        assert!(
            cache
                .refresh_revalidated(&stale_obj, &val, 120)
                .await
                .is_none()
        );
        val.insert_header("ETag", "\"v1\"").unwrap();
        let refreshed = cache
            .refresh_revalidated(&stale_obj, &val, 120)
            .await
            .unwrap();
        assert_eq!(refreshed.body, b"abcd"[..]);
        assert_eq!(
            refreshed
                .header
                .headers
                .get("etag")
                .unwrap()
                .to_str()
                .unwrap(),
            "\"v1\""
        );
    }

    #[tokio::test]
    async fn machine_budgets_shrink_promote_and_disable_independently() {
        let dir = TempDirectory::new("budgets");
        let cache = Cache::new();
        let resize = |memory, disk| cache.resize(&dir.0, Limits { memory, disk }).unwrap();
        let write = |key, data: &[u8]| {
            let mut fill = cache.begin([key; 32], &public(), 60).unwrap();
            assert!(fill.push(data));
            fill
        };
        resize(2048, MIN_DISK_BYTES);
        cache.finish_async(write(1, b"aaaa")).await;
        cache.finish_async(write(2, b"bbbb")).await;
        let exact = cache.entries.lock().unwrap().bytes / 2;
        assert!(exact > 4);
        assert!(cache.lookup_memory(&[1; 32]).is_some());
        resize(exact, MIN_DISK_BYTES);
        assert!(cache.lookup_memory(&[2; 32]).is_none());
        assert!(cache.lookup_memory(&[1; 32]).is_some());
        assert_eq!(
            cache.lookup_async(&[2; 32]).await.unwrap().body,
            b"bbbb"[..]
        );
        assert!(cache.lookup_memory(&[1; 32]).is_none());
        assert!(cache.lookup_memory(&[2; 32]).is_some());
        cache.finish_async(write(2, b"new!")).await;
        assert_eq!(cache.entries.lock().unwrap().bytes, exact);
        resize(0, MIN_DISK_BYTES);
        assert_eq!(cache.entries.lock().unwrap().bytes, 0);
        assert_eq!(
            cache.lookup_async(&[2; 32]).await.unwrap().body,
            b"new!"[..]
        );
        assert!(cache.lookup_memory(&[2; 32]).is_none());
        let late = write(3, b"late");
        resize(0, 0);
        cache.finish_async(late).await;
        assert!(cache.begin([1; 32], &public(), 60).is_none());
        assert!(cache.lookup_async(&[2; 32]).await.is_none());
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
        resize(exact - 1, 0);
        cache.finish_async(write(1, b"aaaa")).await;
        assert!(cache.lookup_memory(&[1; 32]).is_none());
        resize(exact, 0);
        cache.finish_async(write(1, b"aaaa")).await;
        assert!(cache.lookup_memory(&[1; 32]).is_some());
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn disk_layer_survives_restart_and_keeps_keys_separate() {
        let dir = TempDirectory::new("restart");
        let first = [9; 32];
        let second = [10; 32];
        {
            let cache = Cache::with_disk(&dir.0, MIN_DISK_BYTES).unwrap();
            let mut fill = cache.begin(first, &public(), 60).unwrap();
            assert!(fill.push(b"disk"));
            cache.finish_async(fill).await;
            assert!(cache.lookup_async(&second).await.is_none());
        }
        assert_eq!(
            fs::metadata(&dir.0).unwrap().permissions().mode() & 0o777,
            0o700
        );
        for entry in fs::read_dir(&dir.0).unwrap() {
            let entry = entry.unwrap();
            assert_eq!(
                entry.metadata().unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let reopened = Cache::with_disk(&dir.0, MIN_DISK_BYTES).unwrap();
        let hit = reopened.lookup_async(&first).await.unwrap();
        assert_eq!(hit.body, b"disk"[..]);
        assert_eq!(hit.header.headers.get("content-length").unwrap(), "4");
        assert!(reopened.lookup_async(&second).await.is_none());
    }

    #[tokio::test]
    async fn abandoned_disk_reads_hold_capacity_and_cannot_restore_memory() {
        for cancel in [false, true] {
            let mut cache = Cache::new();
            cache.lookups = Arc::new(Semaphore::new(1));
            let key = [14; 32];
            let (started, running) = tokio::sync::oneshot::channel();
            let (release, wait) = std::sync::mpsc::channel();
            let reader = cache.clone();
            let task = tokio::spawn(async move {
                reader
                    .lookup_disk(key, move || {
                        started.send(()).unwrap();
                        wait.recv_timeout(Duration::from_secs(5)).unwrap();
                        Some(Stored {
                            header: public(),
                            body: Bytes::from_static(b"late"),
                            age: 0,
                            limit: 90,
                        })
                    })
                    .await
            });
            running.await.unwrap();
            if cancel {
                task.abort();
                assert!(task.await.is_err_and(|err| err.is_cancelled()));
            } else {
                assert!(task.await.unwrap().is_none());
            }
            assert_eq!(cache.lookups.available_permits(), 0);
            assert!(
                cache
                    .lookup_disk([15; 32], || panic!("over budget"))
                    .await
                    .is_none()
            );
            release.send(()).unwrap();
            let _slot = tokio::time::timeout(Duration::from_secs(2), cache.lookups.acquire())
                .await
                .unwrap()
                .unwrap();
            assert!(cache.lookup_memory(&key).is_none());
        }
    }

    #[tokio::test]
    async fn late_publications_and_old_waf_verdicts_preserve_same_key_replacements() {
        let dir = TempDirectory::new("version");
        let key = [23; 32];
        let cache = Cache::with_disk(&dir.0, MIN_DISK_BYTES).unwrap();
        let fill = |body: &[u8]| {
            let mut f = cache.begin(key, &public(), 60).unwrap();
            assert!(f.push(body));
            f
        };
        cache.finish_async(fill(b"old!")).await;
        let stale = cache.lookup_async(&key).await.unwrap();
        let pending = fill(b"late");
        cache.evict(&stale).await;
        for id in 0u64..8300 {
            let mut other = [0; 32];
            other[..8].copy_from_slice(&id.to_be_bytes());
            cache.counter(other).unwrap();
        }
        let validation = ResponseHeader::build(304, None).unwrap();
        assert!(
            cache
                .refresh_revalidated(&stale, &validation, 60)
                .await
                .is_none()
        );
        cache.finish_async(pending).await;
        assert!(cache.lookup_async(&key).await.is_none());
        let delayed = fill(b"lost");
        cache.finish_async(fill(b"new!")).await;
        cache.finish_async(delayed).await;
        assert!(
            cache
                .refresh_revalidated(&stale, &validation, 60)
                .await
                .is_none()
        );
        cache.evict(&stale).await;
        assert_eq!(cache.lookup_async(&key).await.unwrap().body, b"new!"[..]);
        drop(cache);
        let reopened = Cache::with_disk(&dir.0, MIN_DISK_BYTES).unwrap();
        assert_eq!(reopened.lookup_async(&key).await.unwrap().body, b"new!"[..]);
    }

    #[tokio::test]
    async fn async_lookup_and_finish_use_the_disk_layer() {
        let dir = TempDirectory::new("async");
        let key = [11; 32];
        {
            let cache = Cache::with_disk(&dir.0, MIN_DISK_BYTES).unwrap();
            let mut fill = cache.begin(key, &public(), 60).unwrap();
            assert!(fill.push(b"sync"));
            cache.finish_async(fill).await;
        }
        let cache = Cache::with_disk(&dir.0, MIN_DISK_BYTES).unwrap();
        let hit = cache.lookup_async(&key).await.unwrap();
        assert_eq!(hit.body, b"sync"[..]);
        cache.evict(&hit).await;
        assert!(cache.lookup_async(&key).await.is_none());
        drop(cache);
        let reopened = Cache::with_disk(&dir.0, MIN_DISK_BYTES).unwrap();
        assert!(reopened.lookup_async(&key).await.is_none());
    }

    #[test]
    fn connection_nominated_headers_bypass_cache() {
        let ns = [9; 32];
        let mut req = RequestHeader::build("GET", b"/asset.js", None).unwrap();
        req.insert_header("Host", "a.test").unwrap();
        req.insert_header("Accept-Encoding", "gzip").unwrap();
        req.insert_header("Connection", "keep-alive").unwrap();
        assert!(variant(&req, ns, "a.test").is_some());

        req.insert_header("Connection", "accept-encoding").unwrap();
        assert!(variant(&req, ns, "a.test").is_none());

        req.insert_header("Connection", "close, user-agent")
            .unwrap();
        assert!(variant(&req, ns, "a.test").is_none());
    }

    #[test]
    fn disk_directory_rejects_shared_and_unsafe_modes() {
        let dir = TempDirectory::new("mode");
        fs::create_dir(&dir.0).unwrap();
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Cache::with_disk(&dir.0, MIN_DISK_BYTES).is_err());

        let safe = TempDirectory::new("shared");
        let _owner = Cache::with_disk(&safe.0, MIN_DISK_BYTES).unwrap();
        assert!(Cache::with_disk(&safe.0, MIN_DISK_BYTES).is_err());
    }
}
