//! Small, bounded public-object cache. A missing or ambiguous cache directive
//! always opts out. Never publish partially transferred objects.
use crate::disk::{DiskCache, Stored};
use bytes::Bytes;
use http::{HeaderMap, Method};
use lru::LruCache;
use pingora::http::{RequestHeader, ResponseHeader};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io,
    path::Path,
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant, SystemTime},
};
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};

pub type Key = [u8; 32];
pub(crate) const MAX_BODY: usize = 64 * 1024;
pub(crate) const MAX_HEADER_BYTES: usize = 8 * 1024;
pub const MIN_DISK_BYTES: u64 = 1 << 20;
pub const DEFAULT_DISK_BYTES: u64 = 256 << 20;
pub const MAX_DISK_BYTES: u64 = 16 << 30;
// Only users of the same cache key wait for its pending disk commit. Live
// fills and inspected hits retain their original counter even across LRU churn.
type Generations = HashMap<Key, Weak<AsyncMutex<u64>>>;
#[derive(Clone)]
struct Version {
    key: Key,
    current: Arc<AsyncMutex<u64>>,
    number: u64,
}

#[derive(Clone)]
pub struct Object {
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
}
#[derive(Clone)]
pub struct Cache {
    entries: Arc<Mutex<LruCache<Key, Object>>>,
    generations: Arc<Mutex<Generations>>,
    fills: Arc<Semaphore>,
    lookups: Arc<Semaphore>,
    disk: Option<Arc<DiskCache>>,
}
pub struct Fill {
    version: Version,
    header: ResponseHeader,
    body: Vec<u8>,
    expected: usize,
    created: Instant,
    age: u64,
    limit: u64,
    _permit: OwnedSemaphorePermit,
}
impl Fill {
    pub fn push(&mut self, data: &[u8]) -> bool {
        if data.len() > self.expected - self.body.len() {
            return false;
        }
        self.body.extend_from_slice(data);
        true
    }
}

pub fn key(req: &RequestHeader, namespace: Key, host: &str) -> Option<Key> {
    if req.method != Method::GET || req.raw_path().len() > 8192 {
        return None;
    }
    // Sites opt in to caching. Bypass requests with credentials, conditionals,
    // bodies, range/upgrade, cache directives or undeclared variant headers.
    let mut h = Sha256::new();
    h.update(namespace);
    for raw in [host.as_bytes(), req.raw_path()] {
        h.update((raw.len() as u64).to_be_bytes());
        h.update(raw);
    }
    for name in ["accept", "accept-encoding", "accept-language", "user-agent"] {
        for value in req.headers.get_all(name) {
            h.update(name);
            h.update([0]);
            h.update((value.as_bytes().len() as u64).to_be_bytes());
            h.update(value);
        }
    }
    for (name, _) in &req.headers {
        match name.as_str() {
            "host" | "connection" | "accept" | "accept-encoding" | "accept-language"
            | "user-agent" => {}
            _ => return None,
        }
    }
    Some(h.finalize().into())
}

fn freshness(headers: &HeaderMap, site_limit: u32) -> Option<(u64, u64)> {
    if [
        "set-cookie",
        "content-range",
        "vary",
        "transfer-encoding",
        "upgrade",
        "trailer",
        "pragma",
        "age",
    ]
    .iter()
    .any(|name| headers.contains_key(*name))
    {
        return None;
    }
    let mut public = false;
    let mut max_age = None;
    for header in headers.get_all("cache-control") {
        for token in header.to_str().ok()?.split(',') {
            let token = token.trim().to_ascii_lowercase();
            match token.as_str() {
                "public" => public = true,
                "immutable" => {}
                _ if token.starts_with("max-age=") && max_age.is_none() => {
                    max_age = Some(token[8..].parse::<u64>().ok()?)
                }
                _ => return None,
            }
        }
    }
    let limit = max_age?.min(site_limit as u64);
    if headers.get_all("date").iter().count() != 1
        || headers.get_all("content-length").iter().count() != 1
    {
        return None;
    }
    let date = httpdate::parse_http_date(headers.get("date")?.to_str().ok()?).ok()?;
    let age = SystemTime::now()
        .duration_since(date)
        .unwrap_or_default()
        .as_secs();
    (public && age < limit).then_some((age, limit))
}
impl Cache {
    pub fn new() -> Self {
        Self {
            entries: Arc::new(Mutex::new(LruCache::new(512.try_into().unwrap()))),
            generations: Arc::new(Mutex::new(HashMap::new())),
            fills: Arc::new(Semaphore::new(64)),
            lookups: Arc::new(Semaphore::new(64)),
            disk: None,
        }
    }

    /// Enable the bounded persistent layer. The caller owns the dedicated
    /// directory; an unsafe existing directory is rejected instead of reused.
    pub fn with_disk(path: &Path, max_bytes: u64) -> io::Result<Self> {
        if !(MIN_DISK_BYTES..=MAX_DISK_BYTES).contains(&max_bytes) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "disk cache must be between 1 MiB and 16 GiB",
            ));
        }
        let disk = DiskCache::open(path, max_bytes, DiskCache::max_entries_for(max_bytes))?;
        Ok(Self {
            entries: Arc::new(Mutex::new(LruCache::new(512.try_into().unwrap()))),
            generations: Arc::new(Mutex::new(HashMap::new())),
            fills: Arc::new(Semaphore::new(64)),
            lookups: Arc::new(Semaphore::new(64)),
            disk: Some(Arc::new(disk)),
        })
    }

    fn counter(&self, key: Key) -> Option<Arc<AsyncMutex<u64>>> {
        let mut counters = self.generations.lock().ok()?;
        if let Some(current) = counters.get(&key).and_then(Weak::upgrade) {
            return Some(current);
        }
        if counters.len() >= 8192 {
            counters.retain(|_, value| value.strong_count() != 0);
            if counters.len() >= 8192 {
                return None;
            }
        }
        let current = Arc::new(AsyncMutex::new(0));
        counters.insert(key, Arc::downgrade(&current));
        Some(current)
    }

    fn lookup_memory(&self, key: &Key) -> Option<Object> {
        let mut guard = self.entries.lock().ok()?;
        let obj = guard.get(key)?;
        if obj.age() < obj.limit {
            return Some(obj.clone());
        }
        guard.pop(key);
        None
    }

    fn insert_memory(&self, key: Key, object: Object) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.put(key, object);
        }
    }

    fn restore(&self, version: Version, stored: Stored) -> Object {
        let key = version.key;
        let object = Object {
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
        if *current != hit.version.number {
            return;
        }
        *current += 1;
        if let Ok(mut entries) = self.entries.lock() {
            entries.pop(&key);
        }
        if let Some(disk) = self.disk.clone() {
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
        let disk = self.disk.clone()?;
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
                number: *guard,
            };
            Some(self.restore(version, stored))
        })
        .await
        .ok()?
    }

    pub fn begin(&self, key: Key, header: &ResponseHeader, ttl: u32) -> Option<Fill> {
        if header.status != 200
            || header
                .headers
                .iter()
                .map(|(h, v)| h.as_str().len() + v.as_bytes().len() + 32)
                .sum::<usize>()
                > MAX_HEADER_BYTES
        {
            return None;
        }
        let (age, limit) = freshness(&header.headers, ttl)?;
        let expected = header
            .headers
            .get("content-length")?
            .to_str()
            .ok()?
            .parse()
            .ok()?;
        if !(1..=MAX_BODY).contains(&expected) {
            return None;
        }
        let permit = self.fills.clone().try_acquire_owned().ok()?;
        let mut header = header.clone();
        for h in [
            "connection",
            "keep-alive",
            "proxy-connection",
            "x-edge-cache",
            "alt-svc",
        ] {
            header.remove_header(h);
        }
        let current = self.counter(key)?;
        let number = *current.try_lock().ok()?;
        Some(Fill {
            version: Version {
                key,
                current,
                number,
            },
            header,
            body: Vec::with_capacity(expected),
            expected,
            created: Instant::now(),
            age,
            limit,
            _permit: permit,
        })
    }
    /// Publish a complete object only if no fill or eviction superseded it.
    /// Keep the per-key guard inside the blocking task even on cancellation.
    pub async fn finish_async(&self, fill: Fill) {
        if fill.expected != fill.body.len() {
            return;
        }
        let mut version = fill.version;
        let mut current = version.current.clone().lock_owned().await;
        if *current != version.number
            || fill.age.saturating_add(fill.created.elapsed().as_secs()) >= fill.limit
        {
            return;
        }
        *current += 1;
        version.number = *current;
        let key = version.key;
        let object = Object {
            version,
            header: fill.header,
            body: Bytes::from(fill.body),
            created: fill.created,
            age: fill.age,
            limit: fill.limit,
        };
        let Some(disk) = self.disk.clone() else {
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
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
        for name in ["range", "authorization", "if-match", "x-private", "cookie"] {
            req.insert_header(name, "x").unwrap();
            assert!(key(&req, [1; 32], "a.test").is_none());
            req.remove_header(name);
        }
    }
    #[tokio::test]
    async fn only_complete_public_objects() {
        let cache = Cache::new();
        let key = [7; 32];
        for name in ["Vary", "Set-Cookie", "Age", "Content-Range"] {
            let mut h = public();
            h.insert_header(name, "x").unwrap();
            assert!(cache.begin(key, &h, 60).is_none());
        }
        for policy in [
            "public, no-cache, max-age=60",
            "private",
            "public,max-age=20,no-store",
            "public,max-age=0",
            "max-age=60",
        ] {
            let mut h = public();
            h.insert_header("cache-control", policy).unwrap();
            assert!(cache.begin(key, &h, 60).is_none());
        }
        let mut f = cache.begin(key, &public(), 60).unwrap();
        assert!(f.push(b"ab"));
        cache.finish_async(f).await;
        assert!(cache.lookup_async(&key).await.is_none());
        let mut f = cache.begin(key, &public(), 60).unwrap();
        assert!(f.push(b"abcd"));
        cache.finish_async(f).await;
        assert_eq!(cache.lookup_async(&key).await.unwrap().body, b"abcd"[..]);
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
        cache.finish_async(pending).await;
        assert!(cache.lookup_async(&key).await.is_none());
        let delayed = fill(b"lost");
        cache.finish_async(fill(b"new!")).await;
        cache.finish_async(delayed).await;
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
