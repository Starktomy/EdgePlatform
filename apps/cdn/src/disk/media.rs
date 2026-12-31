// Persistent, seekable representations. Each response is one atomic file
// with a checksummed descriptor and independently verifiable data blocks.
use super::*;
use crate::cache::{MediaTicket, range::Slice};
use std::{
    collections::HashMap,
    os::unix::fs::FileExt,
    time::{Duration, Instant},
};
use tokio::sync::{OwnedSemaphorePermit, mpsc};

const TAG: &[u8; 8] = b"EDGEM001";
const BLOCK: usize = 65536;
const PREFIX: usize = 8 + 32 + 8 * 3 + 4;
const MAX_PARTS: usize = 512;
const MAX_OPEN: usize = 32;
fn bad() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid media entry")
}
fn file_len(head: u64, len: u64) -> Option<u64> {
    head.checked_add(len)?
        .checked_add(len.div_ceil(BLOCK as u64).checked_mul(32)?)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Span {
    pub(super) base: Key,
    start: u64,
    end: u64,
    total: u64,
    validator: Option<Key>,
    expires: u64,
    offset: u64,
    digest: Key,
}
impl Span {
    fn full(&self) -> bool {
        self.start == 0 && self.end == self.total
    }
    fn id(&self) -> Key {
        let mut hash = Sha256::new();
        hash.update(b"edge-media-1");
        hash.update(self.base);
        hash.update(self.start.to_be_bytes());
        hash.update(self.end.to_be_bytes());
        hash.finalize().into()
    }
    fn compatible(&self, other: &Self) -> bool {
        self.total == other.total && self.validator.is_some() && self.validator == other.validator
    }
}

fn validator(h: &ResponseHeader) -> Option<Key> {
    if h.headers.get_all("etag").iter().count() != 1 {
        return None;
    }
    let tag = h.headers.get("etag")?.as_bytes();
    let inner = tag.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    if inner.iter().any(|c| *c < 0x21 || *c == 0x22 || *c == 0x7f) {
        return None;
    }
    let mut hash = Sha256::new();
    hash.update(tag);
    for name in ["content-type", "content-language", "content-disposition"] {
        hash.update([0]);
        for v in h.headers.get_all(name) {
            hash.update(v.as_bytes());
            hash.update([0]);
        }
    }
    Some(hash.finalize().into())
}

pub struct Plan {
    span: Span,
    prefix: Vec<u8>,
    size: u64,
}
fn descriptor(file: &File, key: &Key, size: u64) -> io::Result<(Span, Stored)> {
    let mut front = [0; PREFIX];
    file.read_exact_at(&mut front, 0)?;
    if &front[..8] != TAG {
        return Err(bad());
    }
    let mut p = 40;
    let base = front[8..40].try_into().unwrap();
    let start = u64_at(&front, &mut p).map_err(|_| bad())?;
    let end = u64_at(&front, &mut p).map_err(|_| bad())?;
    let total = u64_at(&front, &mut p).map_err(|_| bad())?;
    let n = u32_at(&front, &mut p).map_err(|_| bad())? as usize;
    let offset = (PREFIX + n + 32) as u64;
    if n > MAX_FILE_BYTES
        || start >= end
        || end > total
        || file_len(offset, end - start) != Some(size)
        || file.metadata()?.len() != size
    {
        return Err(bad());
    }
    let mut info = vec![0; n + 32];
    file.read_exact_at(&mut info, PREFIX as u64)?;
    let mut hasher = Sha256::new();
    hasher.update(front);
    hasher.update(&info[..n]);
    let digest: Key = hasher.finalize().into();
    if digest != info[n..] {
        return Err(bad());
    }
    let now = now_ms();
    let obj = decode(&info[..n], Some(&base), now)
        .map_err(|_| bad())?
        .map_err(|_| bad())?;
    let mut p = 40;
    let stored = u64_at(&info, &mut p).map_err(|_| bad())?;
    let age = u64_at(&info, &mut p).map_err(|_| bad())?;
    let expires = stored + (obj.limit - age) * 1000;
    let span = Span {
        base,
        start,
        end,
        total,
        validator: validator(&obj.header),
        expires,
        offset,
        digest,
    };
    if span.id() != *key || (!span.full() && span.validator.is_none()) {
        return Err(bad());
    }
    Ok((span, obj))
}

impl Plan {
    pub fn new(base: Key, range: Slice, head: &ResponseHeader, ttl: u32) -> Option<Self> {
        let mut h = head.clone();
        let len = h
            .headers
            .get("content-length")?
            .to_str()
            .ok()?
            .parse::<u64>()
            .ok()?;
        if len == 0
            || len > crate::cache::MAX_DISK_BYTES
            || h.headers.contains_key("content-encoding")
            || h.headers.get_all("etag").iter().count() > 1
        {
            return None;
        }
        let validator = validator(head);
        let (start, end, total) = match head.status.as_u16() {
            200 if len > MAX_BODY as u64 || range != Slice::Full => (0, len, len),
            206 if validator.is_some() => {
                let bounds = range.validate(&h.headers, len)?;
                for name in ["content-range", "content-digest", "content-md5", "digest"] {
                    h.remove_header(name);
                }
                bounds
            }
            _ => return None,
        };
        let (age, limit) = crate::cache::freshness::freshness_checked(&h.headers, ttl).ok()?;
        // Reuse the small-object header codec with a one-byte sentinel.
        // The actual lengths live in the authenticated span descriptor.
        h.set_status(200).ok()?;
        h.insert_header("content-length", "1").ok()?;
        for name in [
            "alt-svc",
            "connection",
            "proxy-connection",
            "keep-alive",
            "x-edge-cache",
        ] {
            h.remove_header(name);
        }
        let encoded = encode(&base, &h, &[0], age, limit).ok()?;
        let mut prefix = Vec::with_capacity(PREFIX + encoded.len() + 32);
        prefix.extend_from_slice(TAG);
        prefix.extend_from_slice(&base);
        for v in [start, end, total] {
            prefix.extend_from_slice(&v.to_be_bytes())
        }
        prefix.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
        prefix.extend_from_slice(&encoded);
        let digest: Key = Sha256::digest(&prefix).into();
        prefix.extend_from_slice(&digest);
        let mut p = 40;
        let expires = u64_at(&encoded, &mut p).ok()? + (limit - age) * 1000;
        let offset = prefix.len() as u64;
        let span = Span {
            base,
            start,
            end,
            total,
            validator,
            expires,
            offset,
            digest,
        };
        Some(Self {
            span,
            prefix,
            size: file_len(offset, len)?,
        })
    }
}

type Files = HashMap<Key, Vec<Key>>;
type Temp = Arc<Mutex<Option<File>>>;
#[derive(Default)]
pub(super) struct Media {
    parts: Files,
    pending: HashMap<String, (u64, Temp)>,
}
impl Media {
    pub(super) fn forget(&mut self, id: &Key, entry: &Entry) {
        let Some(span) = &entry.span else { return };
        if let Some(v) = self.parts.get_mut(&span.base) {
            v.retain(|other| other != id);
            if v.is_empty() {
                self.parts.remove(&span.base);
            }
        }
    }
    pub(super) fn reserved(&self) -> u64 {
        self.pending.values().map(|(v, _)| *v).sum()
    }
    pub(super) fn count(&self) -> usize {
        self.pending.len()
    }
    pub(super) fn cancel(&mut self, dir: &File) -> io::Result<()> {
        for (name, (_, temp)) in &self.pending {
            unlink_name(dir, name)?;
            temp.lock().map_err(|_| bad())?.take();
        }
        self.pending.clear();
        Ok(())
    }
}
pub(super) fn restore(file: &File, key: &Key, size: u64) -> io::Result<Option<Entry>> {
    let mut tag = [0; 8];
    file.read_exact_at(&mut tag, 0)?;
    if &tag != TAG {
        return Ok(None);
    }
    let (span, _) = descriptor(file, key, size)?;
    Ok(Some(Entry {
        size,
        span: Some(Box::new(span)),
    }))
}

impl State {
    fn remove_entry(&mut self, dir: &File, id: &Key) -> io::Result<()> {
        unlink_name(dir, &name_for(id))?;
        if let Some(entry) = self.entries.pop(id) {
            self.bytes -= entry.size;
            self.media.forget(id, &entry);
        }
        Ok(())
    }
    // Older versions cannot be stitched into a new response or become
    // visible again once the newer representation is evicted.
    pub(super) fn retire(&mut self, dir: &File, base: &Key, keep: Option<&Span>) -> io::Result<()> {
        if keep.is_some() && self.entries.contains(base) {
            self.remove_entry(dir, base)?;
        }
        if let Some(ids) = self.media.parts.get(base).cloned() {
            for id in ids {
                let retain = keep.is_some_and(|new| {
                    !new.full()
                        && self
                            .entries
                            .peek(&id)
                            .and_then(|e| e.span.as_ref())
                            .is_some_and(|s| new.compatible(s))
                });
                if !retain {
                    self.remove_entry(dir, &id)?;
                }
            }
        }
        Ok(())
    }
    pub(super) fn install(&mut self, dir: &File, key: Key, entry: Entry) -> io::Result<()> {
        if let Some(span) = entry.span.as_ref() {
            let base = span.base;
            if let Some(ids) = self.media.parts.get(&base)
                && ids.len() >= MAX_PARTS
                && !ids.contains(&key)
            {
                let oldest = ids[0];
                self.remove_entry(dir, &oldest)?;
                self.evictions += 1;
            }
            let ids = self.media.parts.entry(base).or_default();
            if !ids.contains(&key) {
                ids.push(key);
            }
        }
        self.bytes += entry.size;
        if let Some(old) = self.entries.put(key, Arc::new(entry)) {
            self.bytes -= old.size;
        }
        Ok(())
    }
}

fn checksum(span: &Span, idx: u64, data: &[u8]) -> Key {
    let mut h = Sha256::new();
    h.update(span.digest);
    h.update(idx.to_be_bytes());
    h.update(data);
    h.finalize().into()
}

struct Reservation {
    disk: Arc<DiskCache>,
    name: String,
    file: Temp,
    plan: Plan,
    elapsed: Duration,
}
impl Drop for Reservation {
    fn drop(&mut self) {
        if let Ok(mut s) = self.disk.state.lock()
            && s.media.pending.remove(&self.name).is_some()
        {
            let _ = unlink_name(&self.disk.dir, &self.name);
        }
    }
}
impl Reservation {
    fn reserve(disk: Arc<DiskCache>, plan: Plan) -> io::Result<Option<Self>> {
        let begin = Instant::now();
        let name = format!(
            ".tmp-media-{}-{}",
            std::process::id(),
            disk.seq.fetch_add(1, Ordering::Relaxed)
        );
        let file = {
            let _guard = disk.writer.lock().map_err(|_| bad())?;
            let mut state = disk.state.lock().map_err(|_| bad())?;
            let Some(bytes) = state
                .max_bytes
                .checked_sub(state.media.reserved() + plan.size)
            else {
                return Ok(None);
            };
            let Some(count) = state.max_entries.checked_sub(state.media.count() + 1) else {
                return Ok(None);
            };
            disk.make_room(&mut state, bytes, count)?;
            let _reservation = disk
                .volume
                .reserve(&disk.dir, plan.size + state.media.reserved())?;
            let fd = openat(
                &disk.dir,
                &name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(rerr)?;
            let file = File::from(fd);
            rfs::fchmod(&file, Mode::RUSR | Mode::WUSR).map_err(rerr)?;
            let file = Arc::new(Mutex::new(Some(file)));
            state
                .media
                .pending
                .insert(name.clone(), (plan.size, file.clone()));
            file
        };
        let result = Self {
            disk,
            name,
            file,
            plan,
            elapsed: begin.elapsed(),
        };
        result
            .file
            .lock()
            .map_err(|_| bad())?
            .as_mut()
            .ok_or_else(bad)?
            .write_all(&result.plan.prefix)?;
        Ok(Some(result))
    }
    fn consume(
        &mut self,
        mut rx: mpsc::Receiver<Message>,
        ticket: MediaTicket,
    ) -> io::Result<bool> {
        let span = &self.plan.span;
        let mut remaining = span.end - span.start;
        let mut i = 0;
        loop {
            match rx.blocking_recv() {
                Some(Message::Block(bytes)) => {
                    let t = Instant::now();
                    if bytes.len() as u64 != remaining.min(BLOCK as u64) || bytes.is_empty() {
                        return Err(bad());
                    }
                    let mut guard = self.file.lock().map_err(|_| bad())?;
                    let Some(file) = guard.as_mut() else {
                        return Ok(false);
                    };
                    file.write_all(&bytes)?;
                    file.write_all(&checksum(span, i, &bytes))?;
                    self.elapsed += t.elapsed();
                    remaining -= bytes.len() as u64;
                    i += 1;
                }
                Some(Message::Commit) if remaining == 0 => break,
                _ => return Ok(false),
            }
        }
        let t = Instant::now();
        {
            let mut guard = self.file.lock().map_err(|_| bad())?;
            let Some(file) = guard.take() else {
                return Ok(false);
            };
            file.sync_all()?;
            if file.metadata()?.len() != self.plan.size {
                return Err(bad());
            }
        }
        let committed =
            ticket.publish(span.validator.map(|v| (v, span.total)), || self.publish())?;
        if committed {
            requalify_dir(&self.disk.dir)?;
            self.elapsed += t.elapsed();
        }
        Ok(committed)
    }

    fn publish(&self) -> io::Result<bool> {
        let disk = &self.disk;
        let span = &self.plan.span;
        let _writer = disk.writer.lock().map_err(|_| bad())?;
        let mut state = disk.state.lock().map_err(|_| bad())?;
        if !state.media.pending.contains_key(&self.name) || span.expires <= now_ms() {
            return Ok(false);
        }
        let id = span.id();
        state.retire(&disk.dir, &span.base, Some(span))?;
        renameat(&disk.dir, &self.name, &disk.dir, name_for(&id)).map_err(rerr)?;
        state.media.pending.remove(&self.name);
        // The old full representation has already been retired above.
        if let Err(e) = state.install(
            &disk.dir,
            id,
            Entry {
                size: self.plan.size,
                span: Some(Box::new(span.clone())),
            },
        ) {
            let _ = unlink_name(&disk.dir, &name_for(&id));
            return Err(e);
        }
        Ok(true)
    }
}
enum Message {
    Block(Vec<u8>),
    Commit,
}
pub struct Writer {
    tx: mpsc::Sender<Message>,
    task: tokio::task::JoinHandle<bool>,
    tail: Vec<u8>,
    remaining: u64,
}
impl Writer {
    pub async fn start(
        disk: Arc<DiskCache>,
        plan: Plan,
        slot: OwnedSemaphorePermit,
        ticket: MediaTicket,
    ) -> Option<Self> {
        let remaining = plan.span.end - plan.span.start;
        let (ready, wait) = tokio::sync::oneshot::channel();
        let (tx, rx) = mpsc::channel(16);
        let task = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let mut reservation = match Reservation::reserve(disk.clone(), plan) {
                Ok(Some(r)) => r,
                Ok(None) => return false,
                Err(_) => {
                    disk.write_result(Duration::ZERO, false);
                    return false;
                }
            };
            if ready.send(()).is_err() {
                return false;
            }
            match reservation.consume(rx, ticket) {
                Ok(true) => {
                    disk.write_result(reservation.elapsed, true);
                    true
                }
                Ok(false) => false,
                Err(_) => {
                    disk.write_result(Duration::ZERO, false);
                    false
                }
            }
        });
        tokio::time::timeout(Duration::from_millis(500), wait)
            .await
            .ok()?
            .ok()?;
        Some(Self {
            tx,
            task,
            tail: Vec::new(),
            remaining,
        })
    }
    // Pingora's synchronous body callback must not block a network thread.
    // A stalled cache drops this fill, never the downstream response.
    pub fn push(&mut self, mut data: &[u8]) -> bool {
        if data.len() as u64 > self.remaining {
            return false;
        }
        self.remaining -= data.len() as u64;
        while !data.is_empty() {
            let n = data.len().min(BLOCK - self.tail.len());
            self.tail.extend_from_slice(&data[..n]);
            data = &data[n..];
            if self.tail.len() == BLOCK
                && self
                    .tx
                    .try_send(Message::Block(std::mem::take(&mut self.tail)))
                    .is_err()
            {
                return false;
            }
        }
        true
    }
    pub fn backpressure(&self) -> Option<Duration> {
        (self.tx.capacity() < 8).then_some(Duration::from_millis(3))
    }
    pub async fn finish(self) -> bool {
        if self.remaining != 0 {
            return false;
        }
        if !self.tail.is_empty() && self.tx.send(Message::Block(self.tail)).await.is_err() {
            return false;
        }
        self.tx.send(Message::Commit).await.is_ok() && self.task.await.unwrap_or(false)
    }
}

struct Part {
    file: File,
    id: Key,
    entry: Arc<Entry>,
    at: u64,
    until: u64,
}
pub struct Reader {
    pub header: ResponseHeader,
    parts: std::collections::VecDeque<Part>,
    disk: Arc<DiskCache>,
    lookups: Arc<tokio::sync::Semaphore>,
}

impl Reader {
    pub async fn open(
        disk: Arc<DiskCache>,
        base: Key,
        range: Slice,
        lookups: Arc<tokio::sync::Semaphore>,
    ) -> Option<Self> {
        if let Ok(state) = disk.state.try_lock()
            && !state.media.parts.contains_key(&base)
        {
            return None;
        }
        let permit = lookups.clone().try_acquire_owned().ok()?;
        let readers = lookups.clone();
        tokio::time::timeout(
            Duration::from_millis(500),
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let mut s = disk.state.lock().ok()?;
                let ids = s.media.parts.get(&base)?.clone();
                let now = now_ms();
                let mut spans = ids
                    .iter()
                    .filter_map(|id| {
                        let e = s.entries.peek(id)?;
                        let span = e.span.as_ref()?;
                        (span.expires > now).then_some((*id, span.start, span.end, span.total))
                    })
                    .collect::<Vec<_>>();
                spans.sort_by_key(|v| v.1);
                let total = spans.first()?.3;
                let (start, end) = range.bounds(total)?;
                let mut at = start;
                let mut selected = vec![];
                while at < end {
                    if selected.len() >= MAX_OPEN {
                        return None;
                    }
                    let (id, _, last, _) = spans
                        .iter()
                        .filter(|v| v.1 <= at && v.2 > at)
                        .max_by_key(|v| v.2)?;
                    let entry = s.entries.get(id)?.clone();
                    selected.push((*id, entry, at, end.min(*last)));
                    at = *last;
                }
                drop(s);
                let mut parts = std::collections::VecDeque::new();
                let mut head = None;
                let mut age = 0;
                for (id, entry, at, until) in selected {
                    let file = open_data(&disk.dir, &name_for(&id)).ok()?;
                    let (span, stored) = descriptor(&file, &id, entry.size).ok()?;
                    if entry.span.as_deref() != Some(&span) {
                        return None;
                    }
                    age = age.max(stored.age);
                    head.get_or_insert(stored.header);
                    parts.push_back(Part {
                        file,
                        id,
                        entry,
                        at,
                        until,
                    });
                }
                let mut header = head?;
                range.response(&mut header, total)?;
                header.insert_header("Age", age.to_string()).ok()?;
                Some(Self {
                    header,
                    parts,
                    disk,
                    lookups: readers,
                })
            }),
        )
        .await
        .ok()?
        .ok()?
    }
    pub fn read(&mut self) -> io::Result<Option<Bytes>> {
        let Some(part) = self.parts.front_mut() else {
            return Ok(None);
        };
        let span = part.entry.span.as_deref().ok_or_else(bad)?;
        let idx = (part.at - span.start) / BLOCK as u64;
        let origin = span.start + idx * BLOCK as u64;
        let len = (span.end - origin).min(BLOCK as u64) as usize;
        let mut data = vec![0; len + 32];
        let pos = span.offset + idx * (BLOCK + 32) as u64;
        if part.file.read_exact_at(&mut data, pos).is_err()
            || checksum(span, idx, &data[..len]) != data[len..]
        {
            if let Ok(mut s) = self.disk.state.lock()
                && s.entries
                    .peek(&part.id)
                    .is_some_and(|e| Arc::ptr_eq(e, &part.entry))
            {
                let _ = s.remove_entry(&self.disk.dir, &part.id);
            }
            return Err(bad());
        }
        let from = (part.at - origin) as usize;
        let to = (part.until - origin).min(len as u64) as usize;
        part.at = origin + to as u64;
        if part.at == part.until {
            self.parts.pop_front();
        }
        Ok(Some(Bytes::from(data).slice(from..to)))
    }
    pub fn done(&self) -> bool {
        self.parts.is_empty()
    }
    pub async fn next(mut self) -> io::Result<(Self, Bytes)> {
        let permit = tokio::time::timeout(
            Duration::from_millis(500),
            self.lookups.clone().acquire_owned(),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "disk lookup busy"))?
        .map_err(io::Error::other)?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let data = self.read()?.ok_or_else(bad)?;
            Ok((self, data))
        })
        .await
        .map_err(io::Error::other)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::{Cache, MIN_DISK_BYTES};
    const KEY: Key = [73; 32];

    fn head(size: u64) -> ResponseHeader {
        let mut h = ResponseHeader::build(200, None).unwrap();
        h.insert_header("Content-Length", size.to_string()).unwrap();
        h.insert_header("Date", httpdate::fmt_http_date(SystemTime::now()))
            .unwrap();
        h.insert_header("Cache-Control", "public,max-age=120")
            .unwrap();
        h
    }
    fn partial(a: u64, b: u64, v: &str) -> ResponseHeader {
        let mut h = head(b - a + 1);
        h.set_status(206).unwrap();
        h.insert_header("Content-Range", format!("bytes {a}-{b}/200000"))
            .unwrap();
        h.insert_header("ETag", v).unwrap();
        h
    }
    #[tokio::test]
    async fn partial_writes_never_publish_or_escape_a_shrink() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("objects");
        let cache = Cache::with_disk(&path, MIN_DISK_BYTES).unwrap();
        let h = head(700000);
        let mut w = cache.begin_media(KEY, Slice::Full, &h, 90).await.unwrap();
        assert!(cache.stats().disk_pending_bytes > 700000);
        assert!(
            cache
                .begin_media([1; 32], Slice::Full, &h, 90)
                .await
                .is_none()
        );
        assert!(w.push(&[0; 90000]));
        assert!(cache.media(KEY, Slice::Full).await.is_none());
        assert!(!w.finish().await);
        for _ in 0..100 {
            if cache.stats().disk_pending_bytes == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await
        }
        assert_eq!(fs::read_dir(&path).unwrap().count(), 0);
        let mut w = cache.begin_media(KEY, Slice::Full, &h, 90).await.unwrap();
        assert!(w.push(&vec![1; 700000]));
        cache.disk().unwrap().resize(0).unwrap();
        assert!(!w.finish().await);
        assert_eq!(cache.stats().disk_bytes, 0);
        assert_eq!(cache.stats().disk_pending_bytes, 0);
        assert_eq!(fs::read_dir(&path).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn concurrent_fills_keep_compatible_parts_and_retire_older_representations() {
        let root = tempfile::tempdir().unwrap();
        let cache = Cache::with_disk(&root.path().join("objects"), MIN_DISK_BYTES).unwrap();
        let start = |a: u64, v: &'static str| {
            let cache = cache.clone();
            async move {
                let b = a + 99999;
                let mut w = cache
                    .begin_media(KEY, Slice::From(a, Some(b)), &partial(a, b, v), 60)
                    .await
                    .unwrap();
                assert!(w.push(&vec![v.as_bytes()[1]; 100000]));
                w
            }
        };
        let old = start(0, "\"a\"").await;
        let first = start(0, "\"b\"").await;
        let last = start(100000, "\"b\"").await;
        assert!(last.finish().await);
        assert!(first.finish().await);
        assert!(!old.finish().await);
        assert!(cache.media(KEY, Slice::Full).await.is_some());
        let late = start(0, "\"c\"").await;
        let mut small = cache.begin(KEY, &head(4), 60).unwrap();
        assert!(small.push(b"tiny"));
        cache.finish_async(small).await;
        assert!(!late.finish().await);
        assert!(cache.media(KEY, Slice::Full).await.is_none());
        assert_eq!(cache.lookup_async(&KEY).await.unwrap().body, b"tiny"[..]);
        let newer = start(0, "\"d\"").await;
        assert!(newer.finish().await);
        assert!(cache.lookup_async(&KEY).await.is_none());
    }

    #[tokio::test]
    async fn ranges_need_exact_lengths_and_an_identical_strong_etag() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("objects");
        let cache = Cache::with_disk(&path, MIN_DISK_BYTES).unwrap();
        let part = Slice::From(0, Some(99999));
        assert!(Plan::new(KEY, part, &partial(0, 99999, "W/\"a\""), 60).is_none());
        assert!(Plan::new(KEY, part, &partial(0, 99998, "\"a\""), 60).is_none());
        for (start, tag) in [(0, "\"a\""), (100000, "\"b\""), (0, "\"b\"")] {
            let end = start + 99999;
            let mut w = cache
                .begin_media(
                    KEY,
                    Slice::From(start, Some(end)),
                    &partial(start, end, tag),
                    60,
                )
                .await
                .unwrap();
            assert!(w.push(&vec![tag.as_bytes()[1]; 100000]));
            assert!(w.finish().await);
            if start == 100000 {
                assert!(cache.media(KEY, Slice::Full).await.is_none());
                assert!(cache.media(KEY, part).await.is_none());
            }
        }
        drop(cache);
        let cache = Cache::with_disk(&path, MIN_DISK_BYTES).unwrap();
        let mut body = cache.media(KEY, Slice::Full).await.unwrap();
        assert_eq!(body.header.status, 200);
        let mut all = Vec::new();
        while let Some(bytes) = body.read().unwrap() {
            all.extend_from_slice(&bytes)
        }
        assert_eq!(all, vec![b'b'; 200000]);
        let mut read = cache.media(KEY, Slice::Suffix(4096)).await.unwrap();
        let p = read.parts.front().unwrap();
        let file = fs::OpenOptions::new()
            .write(true)
            .open(path.join(name_for(&p.id)))
            .unwrap();
        file.write_all_at(&[0xff], p.entry.size - 100).unwrap();
        assert!(read.read().is_err());
        assert!(cache.media(KEY, Slice::Full).await.is_none());
    }
}
