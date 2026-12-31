use crate::pb;
use anyhow::{Context, Result, anyhow, ensure};
use async_trait::async_trait;
use hyper_util::rt::TokioIo;
use pingora::{server::ShutdownWatch, services::background::BackgroundService};
use prost::Message;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::net::UnixStream;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

const FLUSH_INTERVAL: Duration = Duration::from_secs(2);
const FLUSH_LINES: usize = 512;
const MAX_PENDING_LINES: usize = 16_384;
const MAX_PENDING_BATCHES: usize = 2_048;
const MAX_BATCH_BYTES: usize = 4 << 20;
const MAX_CONTEXTS: usize = 4096;
const MAX_PATH_BYTES: usize = 2048;
const MAX_METHOD_BYTES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub struct AccessContext {
    pub assignment: [u8; 16],
    pub site: [u8; 16],
    pub policy_revision: u64,
}

impl AccessContext {
    fn sequence_key(self) -> [u8; 32] {
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(&self.assignment);
        key[16..].copy_from_slice(&self.site);
        key
    }

    fn valid(self) -> bool {
        self.assignment != [0; 16] && self.site != [0; 16] && self.policy_revision != 0
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CacheStatus {
    Hit,
    Miss,
    #[default]
    Bypass,
}

impl CacheStatus {
    fn wire(self) -> i32 {
        match self {
            Self::Hit => pb::cdn_access_line::CacheStatus::Hit as i32,
            Self::Miss => pb::cdn_access_line::CacheStatus::Miss as i32,
            Self::Bypass => pb::cdn_access_line::CacheStatus::Bypass as i32,
        }
    }
}

#[derive(Clone, Debug)]
pub struct AccessRecord {
    pub sampled_at_ms: i64,
    pub status: u16,
    pub method: String,
    pub path: String,
    pub delivered_bytes: u64,
    pub cache: CacheStatus,
    pub duration_ms: u32,
    pub waf_hits: Vec<pb::WafHit>,
}

#[derive(Default)]
struct Buffer {
    pending: BTreeMap<AccessContext, Vec<pb::CdnAccessLine>>,
    pending_lines: usize,
}
struct State {
    pending: BTreeMap<AccessContext, Vec<pb::CdnAccessLine>>,
    spool_batches: usize,
    next_sequence: HashMap<[u8; 32], u64>,
    dirty: bool,
}

pub struct AccessLogger {
    dir: PathBuf,
    buffer: Mutex<Buffer>,
    state: Mutex<State>,
    notify: tokio::sync::Notify,
}

pub struct AccessLoggerService {
    pub logger: Arc<AccessLogger>,
}

impl AccessLogger {
    pub fn open(worker_dir: &Path) -> Result<Arc<Self>> {
        let dir = worker_dir.join("access");
        prepare_private_directory(&dir)?;
        let quarantine = dir.join("quarantine");
        prepare_private_directory(&quarantine)?;

        let mut next_sequence = load_sequences(&dir)?;
        let pending = pending_paths(&dir)?;
        let mut spool_batches = 0usize;
        let mut seen = HashSet::new();
        let mut recovered = false;
        for path in pending {
            let Ok(batch) = read_batch(&path) else {
                quarantine_corrupt_path(&dir, &path);
                continue;
            };
            let Ok(key) = batch_sequence_key(&batch) else {
                quarantine_corrupt_path(&dir, &path);
                continue;
            };
            if !seen.insert((key, batch.sequence)) {
                quarantine_corrupt_path(&dir, &path);
                continue;
            }
            spool_batches += 1;
            let slot = next_sequence.entry(key).or_insert(0);
            if batch.sequence > *slot {
                *slot = batch.sequence;
                recovered = true;
            }
        }
        // A crash can leave a durable batch without its checkpoint. The
        // uploader must not remove that last copy before recovery is synced.
        if recovered {
            save_sequences(&dir, &next_sequence)?;
        }
        ensure!(
            next_sequence.len() <= MAX_CONTEXTS,
            "too many access log contexts"
        );
        Ok(Arc::new(Self {
            dir,
            notify: tokio::sync::Notify::new(),
            buffer: Mutex::default(),
            state: Mutex::new(State {
                pending: BTreeMap::new(),
                spool_batches,
                next_sequence,
                dirty: false,
            }),
        }))
    }

    /// A full buffer wakes the writer. No filesystem operation holds the
    /// request-path lock. The line limit includes the writer's retry buffer.
    pub fn record(&self, context: AccessContext, observation: AccessRecord) {
        if !context.valid()
            || !(100..=599).contains(&observation.status)
            || !observation.path.starts_with('/')
            || observation.path.contains(['\0', '\r', '\n'])
            || observation.method.is_empty()
        {
            return;
        }
        let mut request_id = [0u8; 16];
        if openssl::rand::rand_bytes(&mut request_id).is_err() {
            eprintln!("CDN access log request id unavailable");
            return;
        }
        let method = &observation.method;
        let path = &observation.path;
        if method.is_empty()
            || method.len() > MAX_METHOD_BYTES
            || !method.bytes().all(valid_method_byte)
            || !valid_path(path)
        {
            return;
        }
        let line = pb::CdnAccessLine {
            request_id: request_id.to_vec(),
            sampled_at_unix_ms: observation.sampled_at_ms.clamp(1, i64::MAX - 1),
            status: u32::from(observation.status),
            method: method.clone(),
            path: if subscription_path(path) {
                "/s/[redacted]".into()
            } else {
                path.clone()
            },
            delivered_bytes: observation.delivered_bytes,
            cache: observation.cache.wire(),
            duration_ms: observation.duration_ms,
            waf_hits: observation.waf_hits,
        };
        let flush_due = {
            let Ok(mut state) = self.buffer.lock() else {
                return;
            };
            if state.pending_lines >= MAX_PENDING_LINES {
                eprintln!("CDN access log memory limit reached; retaining disk spool only");
                return;
            }
            let lines = state.pending.entry(context).or_default();
            lines.push(line);
            state.pending_lines += 1;
            state.pending_lines >= FLUSH_LINES
        };
        if flush_due {
            self.notify.notify_one();
        }
    }

    pub fn flush(&self) -> Result<usize> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow!("access log state poisoned"))?;
        if state.dirty {
            save_sequences(&self.dir, &state.next_sequence)?;
            state.dirty = false;
        }
        let previous = self.flush_buffer(&mut state)?;
        {
            let mut buffer = self
                .buffer
                .lock()
                .map_err(|_| anyhow!("access buffer poisoned"))?;
            std::mem::swap(&mut state.pending, &mut buffer.pending);
        }
        Ok(previous + self.flush_buffer(&mut state)?)
    }
    fn flush_buffer(&self, state: &mut State) -> Result<usize> {
        let contexts: Vec<AccessContext> = state.pending.keys().copied().collect();
        let mut written = 0usize;
        for context in contexts {
            loop {
                if state.spool_batches >= MAX_PENDING_BATCHES {
                    return Err(anyhow!("access log disk spool is full"));
                }
                let (lines, remaining) = {
                    let Some(pending) = state.pending.get_mut(&context) else {
                        break;
                    };
                    let count = pending.len().min(FLUSH_LINES);
                    (pending[..count].to_vec(), pending.len() - count)
                };
                if lines.is_empty() {
                    break;
                }
                let key = context.sequence_key();
                if !state.next_sequence.contains_key(&key)
                    && state.next_sequence.len() >= MAX_CONTEXTS
                {
                    let active_keys: HashSet<[u8; 32]> =
                        state.pending.keys().map(|c| c.sequence_key()).collect();
                    let evict_keys: Vec<[u8; 32]> = state
                        .next_sequence
                        .keys()
                        .copied()
                        .filter(|k| !active_keys.contains(k))
                        .take(state.next_sequence.len() - MAX_CONTEXTS + 1)
                        .collect();
                    for k in evict_keys {
                        state.next_sequence.remove(&k);
                    }
                }
                let sequence = state
                    .next_sequence
                    .get(&key)
                    .copied()
                    .unwrap_or(0)
                    .checked_add(1)
                    .ok_or_else(|| anyhow!("access log sequence exhausted"))?;
                let batch = build_batch(context, sequence, lines.clone())?;
                persist_batch(&self.dir, &batch)?;
                state.spool_batches += 1;

                // The renamed file is the source of truth. Advance and remove
                // memory before checkpointing so a retry cannot duplicate it.
                state.next_sequence.insert(key, sequence);
                state.dirty = true;
                {
                    let mut buffer = self
                        .buffer
                        .lock()
                        .map_err(|_| anyhow!("access buffer poisoned"))?;
                    buffer.pending_lines = buffer.pending_lines.saturating_sub(lines.len());
                }
                if remaining == 0 {
                    state.pending.remove(&context);
                } else if let Some(pending) = state.pending.get_mut(&context) {
                    pending.drain(..lines.len());
                }
                save_sequences(&self.dir, &state.next_sequence)?;
                state.dirty = false;
                written += 1;
            }
        }
        Ok(written)
    }

    async fn upload_pending(&self) {
        let batches = {
            // A flush holds this lock from the durable rename through its
            // sequence checkpoint. Scanning beneath it prevents an uploader
            // from removing a new batch before that checkpoint is durable.
            let Ok(state) = self.state.lock() else {
                eprintln!("CDN access log state unavailable");
                return;
            };
            if state.dirty {
                return;
            }
            match pending_paths(&self.dir) {
                Ok(batches) => batches,
                Err(error) => {
                    eprintln!("CDN access log scan unavailable: {error}");
                    return;
                }
            }
        };
        for path in batches {
            let batch = match read_batch(&path) {
                Ok(batch) => batch,
                Err(error) => {
                    eprintln!("CDN access log batch unavailable: {error}");
                    continue;
                }
            };
            let socket = self.dir.parent().unwrap_or(&self.dir).join("ingest.sock");
            let Ok(result) =
                tokio::time::timeout(Duration::from_secs(5), submit(&socket, batch.clone())).await
            else {
                break;
            };
            match result {
                Ok(pb::Disposition::Stored | pb::Disposition::Duplicate) => {
                    if let Err(error) = fs::remove_file(batch_path(&self.dir, &batch.batch_id))
                        && error.kind() != ErrorKind::NotFound
                    {
                        eprintln!("CDN access log acknowledgement failed: {error}");
                    } else {
                        self.removed_from_spool();
                    }
                }
                Ok(pb::Disposition::Quarantine | pb::Disposition::Superseded) => {
                    if quarantine_batch(&self.dir, &batch) {
                        self.removed_from_spool();
                    }
                }
                Ok(pb::Disposition::Retry | pb::Disposition::Unspecified) => break,
                Err(_) => break,
            }
        }
    }

    fn removed_from_spool(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.spool_batches = state.spool_batches.saturating_sub(1);
        }
    }
}

fn prepare_private_directory(path: &Path) -> Result<()> {
    match path.symlink_metadata() {
        Ok(metadata) => ensure!(
            metadata.is_dir()
                && metadata.permissions().mode() & 0o777 == 0o700
                && metadata.uid() == rustix::process::geteuid().as_raw(),
            "unsafe access log directory"
        ),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            fs::create_dir(path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

#[async_trait]
impl BackgroundService for AccessLoggerService {
    async fn start(&self, mut stop: ShutdownWatch) {
        let mut ticker = tokio::time::interval(FLUSH_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut upload_tick = tokio::time::interval(FLUSH_INTERVAL);
        upload_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut uploader = std::pin::pin!(async {
            loop {
                self.logger.upload_pending().await;
                upload_tick.tick().await;
            }
        });
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                _ = &mut uploader => {}
                _ = ticker.tick() => {
                    let logger = self.logger.clone();
                    match tokio::task::spawn_blocking(move || logger.flush()).await {
                        Ok(Err(error)) => eprintln!("CDN access log batch failed: {error}"),
                        Err(error) => eprintln!("CDN access log flush join failed: {error}"),
                        Ok(Ok(_)) => {}
                    }
                }
                _ = self.logger.notify.notified() => {
                    let logger = self.logger.clone();
                    match tokio::task::spawn_blocking(move || logger.flush()).await {
                        Ok(Err(error)) => eprintln!("CDN access log batch failed: {error}"),
                        Err(error) => eprintln!("CDN access log flush join failed: {error}"),
                        Ok(Ok(_)) => {}
                    }
                }
            }
        }
        let logger = self.logger.clone();
        if let Ok(Err(error)) = tokio::task::spawn_blocking(move || logger.flush()).await {
            eprintln!("CDN access log final batch failed: {error}");
        }
        self.logger.upload_pending().await;
    }
}

fn build_batch(
    context: AccessContext,
    sequence: u64,
    lines: Vec<pb::CdnAccessLine>,
) -> Result<pb::CdnAccessBatch> {
    ensure!(
        !lines.is_empty() && lines.len() <= FLUSH_LINES,
        "invalid access log line count"
    );
    let response = pb::CdnAccessLines { lines };
    let payload = response.encode_to_vec();
    let payload_len = payload.len();
    let payload_sha256: [u8; 32] = Sha256::digest(&payload).into();
    let from = response
        .lines
        .iter()
        .map(|line| line.sampled_at_unix_ms)
        .min()
        .context("empty access log batch")?;
    let to = response
        .lines
        .iter()
        .map(|line| line.sampled_at_unix_ms)
        .max()
        .context("empty access log batch")?
        .max(from.saturating_add(1));
    let mut batch_id = [0u8; 16];
    openssl::rand::rand_bytes(&mut batch_id)?;
    let batch = pb::CdnAccessBatch {
        batch_id: batch_id.to_vec(),
        assignment_id: context.assignment.to_vec(),
        site_id: context.site.to_vec(),
        sequence,
        from_unix_ms: from.max(1),
        to_unix_ms: to,
        payload,
        payload_sha256: payload_sha256.to_vec(),
        policy_revision: context.policy_revision,
    };
    ensure!(payload_len <= MAX_BATCH_BYTES, "access log batch too large");
    ensure!(valid_batch(&batch), "invalid access log batch");
    Ok(batch)
}

fn valid_batch(batch: &pb::CdnAccessBatch) -> bool {
    if batch.batch_id.len() != 16
        || batch.assignment_id.len() != 16
        || batch.site_id.len() != 16
        || batch.sequence == 0
        || batch.policy_revision == 0
        || batch.from_unix_ms <= 0
        || batch.to_unix_ms <= batch.from_unix_ms
        || batch.payload.is_empty()
        || batch.payload.len() > MAX_BATCH_BYTES
        || batch.payload_sha256.len() != 32
        || batch.payload_sha256.as_slice() != Sha256::digest(&batch.payload).as_slice()
    {
        return false;
    }
    let Ok(lines) = pb::CdnAccessLines::decode(batch.payload.as_slice()) else {
        return false;
    };
    !lines.lines.is_empty()
        && lines.lines.len() <= FLUSH_LINES
        && lines.lines.iter().all(|line| {
            line.request_id.len() == 16
                && (100..=599).contains(&line.status)
                && !line.method.is_empty()
                && line.method.len() <= MAX_METHOD_BYTES
                && line.method.bytes().all(valid_method_byte)
                && valid_path(&line.path)
                && line.path.len() <= MAX_PATH_BYTES
                && line.sampled_at_unix_ms >= batch.from_unix_ms
                && line.sampled_at_unix_ms <= batch.to_unix_ms
                && pb::cdn_access_line::CacheStatus::try_from(line.cache)
                    .is_ok_and(|state| state != pb::cdn_access_line::CacheStatus::Unspecified)
        })
        && lines
            .lines
            .iter()
            .map(|line| line.request_id.as_slice())
            .collect::<HashSet<_>>()
            .len()
            == lines.lines.len()
}

// Recognize the same root route after URI decoding and slash/dot normalization
// that an upstream reverse proxy can apply. Never store the decoded path.
fn subscription_path(path: &str) -> bool {
    let decoded = percent_encoding::percent_decode_str(path).decode_utf8_lossy();
    let mut depth = 0usize;
    for part in decoded.split('/') {
        match part {
            "" | "." => {}
            ".." => depth = depth.saturating_sub(1),
            "s" if depth == 0 => return true,
            _ => depth += 1,
        }
    }
    false
}

fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains(['?', '#'])
        && !path
            .chars()
            .any(|character| character < '\u{20}' || character == '\u{7f}')
        && path.len() <= MAX_PATH_BYTES
        && path.is_char_boundary(path.len())
}

fn valid_method_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn batch_sequence_key(batch: &pb::CdnAccessBatch) -> Result<[u8; 32]> {
    ensure!(
        batch.assignment_id.len() == 16 && batch.site_id.len() == 16,
        "invalid access log context"
    );
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(&batch.assignment_id);
    key[16..].copy_from_slice(&batch.site_id);
    Ok(key)
}

fn batch_path(dir: &Path, id: &[u8]) -> PathBuf {
    dir.join(file_name(id))
}

fn file_name(id: &[u8]) -> String {
    format!("{}.batch", hex::encode(id))
}

fn quarantine_corrupt_path(dir: &Path, source: &Path) {
    let quarantine_dir = dir.join("quarantine");
    if prepare_private_directory(&quarantine_dir).is_err() {
        return;
    }
    cap_quarantine(&quarantine_dir, 255);
    if let Some(name) = source.file_name() {
        let _ = fs::rename(source, quarantine_dir.join(name));
    }
}

fn cap_quarantine(quarantine_dir: &Path, keep: usize) {
    let Ok(entries) = fs::read_dir(quarantine_dir) else {
        return;
    };
    let mut files: Vec<(std::time::SystemTime, PathBuf)> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let meta = e.metadata().ok()?;
            meta.is_file()
                .then(|| (meta.modified().unwrap_or(std::time::UNIX_EPOCH), e.path()))
        })
        .collect();
    if files.len() <= keep {
        return;
    }
    files.sort_by_key(|(t, _)| *t);
    for (_, path) in files.iter().take(files.len() - keep) {
        let _ = fs::remove_file(path);
    }
}

fn quarantine_batch(dir: &Path, batch: &pb::CdnAccessBatch) -> bool {
    let source = batch_path(dir, &batch.batch_id);
    let quarantine_dir = dir.join("quarantine");
    let target = quarantine_dir.join(file_name(&batch.batch_id));
    if let Err(error) = prepare_private_directory(&quarantine_dir) {
        eprintln!("CDN access log quarantine failed: {error}");
        false
    } else {
        cap_quarantine(&quarantine_dir, 255);
        if let Err(error) = fs::rename(source, target) {
            eprintln!("CDN access log quarantine failed: {error}");
            false
        } else {
            true
        }
    }
}

const SEQUENCE_MAGIC: &[u8; 8] = b"EDGEACC1";

fn sequence_path(dir: &Path) -> PathBuf {
    dir.join("sequences.bin")
}

fn load_sequences(dir: &Path) -> Result<HashMap<[u8; 32], u64>> {
    let path = sequence_path(dir);
    if !path.exists() {
        return Ok(HashMap::new());
    }
    let metadata = path.symlink_metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.permissions().mode() & 0o777 == 0o600
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.len() >= 42
            && metadata.len() <= (10 + MAX_CONTEXTS * 40 + 32) as u64,
        "unsafe access log sequence state"
    );
    let raw = fs::read(path)?;
    let (payload, digest) = raw.split_at(raw.len() - 32);
    let actual: [u8; 32] = Sha256::digest(payload).into();
    ensure!(
        actual == digest && &payload[..8] == SEQUENCE_MAGIC,
        "invalid access log sequence state"
    );
    let count = usize::from(u16::from_be_bytes([payload[8], payload[9]]));
    ensure!(
        count <= MAX_CONTEXTS && payload.len() == 10 + count * 40,
        "invalid access log sequence length"
    );
    let mut sequences = HashMap::with_capacity(count);
    for index in 0..count {
        let start = 10 + index * 40;
        let key: [u8; 32] = payload[start..start + 32].try_into()?;
        let sequence = u64::from_be_bytes(payload[start + 32..start + 40].try_into()?);
        ensure!(sequence > 0, "invalid access log sequence");
        sequences.insert(key, sequence);
    }
    Ok(sequences)
}

fn save_sequences(dir: &Path, sequences: &HashMap<[u8; 32], u64>) -> Result<()> {
    ensure!(
        sequences.len() <= MAX_CONTEXTS,
        "too many access log contexts"
    );
    let mut entries: Vec<_> = sequences.iter().collect();
    entries.sort_unstable_by_key(|(key, _)| **key);
    let mut payload = Vec::with_capacity(10 + entries.len() * 40);
    payload.extend_from_slice(SEQUENCE_MAGIC);
    payload.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    for (key, sequence) in entries {
        payload.extend_from_slice(key);
        payload.extend_from_slice(&sequence.to_be_bytes());
    }
    let digest: [u8; 32] = Sha256::digest(&payload).into();
    payload.extend_from_slice(&digest);
    let temporary = dir.join(".sequences.tmp");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(&payload)?;
    file.sync_all()?;
    drop(file);
    fs::rename(temporary, sequence_path(dir))?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn persist_batch(dir: &Path, batch: &pb::CdnAccessBatch) -> Result<()> {
    let raw = batch.encode_to_vec();
    ensure!(raw.len() <= MAX_BATCH_BYTES, "access log batch too large");
    let temporary = dir.join(format!(".{}.tmp", hex::encode(&batch.batch_id)));
    let target = batch_path(dir, &batch.batch_id);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(&raw)?;
    file.sync_all()?;
    drop(file);
    // The sequence checkpoint syncs both directory changes. A successful
    // rename must never leave these same lines in the in-memory retry buffer.
    fs::rename(&temporary, &target)?;
    Ok(())
}

// Keep the directory snapshot small even when the node has been offline.
// Payloads are read outside the request-path mutex, one file at a time.
fn pending_paths(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() || !entry.file_name().to_string_lossy().ends_with(".batch")
        {
            continue;
        }
        paths.push(entry.path());
        ensure!(
            paths.len() <= MAX_PENDING_BATCHES,
            "too many pending access log batches"
        );
    }
    paths.sort_unstable();
    Ok(paths)
}

fn read_batch(path: &Path) -> Result<pb::CdnAccessBatch> {
    let metadata = path.symlink_metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.permissions().mode() & 0o777 == 0o600
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.len() > 0
            && metadata.len() <= MAX_BATCH_BYTES as u64,
        "unsafe access log batch"
    );
    let batch = pb::CdnAccessBatch::decode(fs::read(path)?.as_slice())
        .context("decode access log batch")?;
    ensure!(
        valid_batch(&batch)
            && path.file_name().and_then(|name| name.to_str())
                == Some(file_name(&batch.batch_id).as_str()),
        "invalid access log batch"
    );
    Ok(batch)
}

#[cfg(test)]
fn pending_batches(dir: &Path) -> Result<Vec<pb::CdnAccessBatch>> {
    pending_paths(dir)?
        .iter()
        .map(|path| read_batch(path))
        .collect()
}

async fn submit(path: &Path, batch: pb::CdnAccessBatch) -> Result<pb::Disposition> {
    crate::verify_ingest_socket(path)?;
    let socket = path.to_path_buf();
    let expected_batch = batch.batch_id.clone();
    let channel: Channel = Endpoint::try_from("http://[::]:50051")?
        .connect_with_connector(service_fn(move |_: Uri| {
            let socket = socket.clone();
            async move {
                let stream = UnixStream::connect(socket).await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await?;
    let mut grpc = tonic::client::Grpc::new(channel);
    grpc.ready()
        .await
        .map_err(|error| anyhow!("node ingest unavailable: {error}"))?;
    let codec = tonic_prost::ProstCodec::<pb::CdnAccessBatch, pb::CdnAccessAck>::new();
    let ack = grpc
        .unary(
            tonic::Request::new(batch),
            http::uri::PathAndQuery::from_static("/edge.local.v1.AgentIngest/SubmitCDNAccess"),
            codec,
        )
        .await?
        .into_inner();
    ensure!(
        ack.batch_id == expected_batch,
        "access log acknowledgement batch mismatch"
    );
    pb::Disposition::try_from(ack.disposition)
        .map_err(|_| anyhow!("unknown access log disposition"))
}

#[cfg(test)]
fn now_ms() -> i64 {
    crate::snapshot::now_ms()
}

#[cfg(test)]
mod tests {
    #[test]
    fn subscription_paths_are_redacted_before_spooling() {
        for path in [
            "/s/example",
            "//s/example",
            "/%73%2fexample",
            "/a/../s/example",
        ] {
            assert!(super::subscription_path(path));
        }
        for path in ["/styles/example", "/assets/s/image.png", "/sitemap.xml"] {
            assert!(!super::subscription_path(path));
        }
    }

    use super::*;
    use std::thread;

    fn private_root(tag: &str) -> PathBuf {
        let mut random = [0u8; 16];
        openssl::rand::rand_bytes(&mut random).unwrap();
        let root = std::env::temp_dir().join(format!(
            "edge-access-{tag}-{}-{}",
            std::process::id(),
            hex::encode(random)
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        root
    }

    fn context(revision: u64) -> AccessContext {
        AccessContext {
            assignment: [1; 16],
            site: [2; 16],
            policy_revision: revision,
        }
    }

    fn observation(path: &str, bytes: u64) -> AccessRecord {
        AccessRecord {
            sampled_at_ms: now_ms(),
            status: 200,
            method: "GET".into(),
            path: path.into(),
            delivered_bytes: bytes,
            cache: CacheStatus::Miss,
            duration_ms: 4,
            waf_hits: Vec::new(),
        }
    }

    #[test]
    fn writer_does_not_block_recording_and_subscription_tokens_stay_private() {
        let root = tempfile::tempdir().unwrap();
        let logger = AccessLogger::open(root.path()).unwrap();
        let io = logger.state.lock().unwrap();
        logger.record(context(1), observation("/s/sample-token", 7));
        drop(io);
        assert_eq!(logger.flush().unwrap(), 1);
        let batch = pending_batches(&logger.dir).unwrap().remove(0);
        let lines = pb::CdnAccessLines::decode(batch.payload.as_slice()).unwrap();
        assert_eq!(lines.lines[0].path, "/s/[redacted]");
    }
    #[test]
    fn batches_are_durable_bounded_and_recover_their_sequence() {
        let root = private_root("durable");
        let logger = AccessLogger::open(&root).unwrap();
        for index in 0..520 {
            logger.record(context(7), observation(&format!("/asset/{index}"), index));
        }
        logger.flush().unwrap();
        let batches = pending_batches(&logger.dir).unwrap();
        assert_eq!(batches.len(), 2);
        assert!(batches.iter().all(valid_batch));
        assert!(
            batches
                .iter()
                .all(|batch| batch.sequence == 1 || batch.sequence == 2)
        );
        let lines: usize = batches
            .iter()
            .map(|batch| {
                pb::CdnAccessLines::decode(batch.payload.as_slice())
                    .unwrap()
                    .lines
                    .len()
            })
            .sum();
        assert_eq!(lines, 520);
        for batch in &batches {
            fs::remove_file(batch_path(&logger.dir, &batch.batch_id)).unwrap();
        }
        drop(logger);

        let reopened = AccessLogger::open(&root).unwrap();
        reopened.record(context(8), observation("/after-restart", 10));
        reopened.flush().unwrap();
        assert_eq!(pending_batches(&reopened.dir).unwrap()[0].sequence, 3);
    }

    #[test]
    fn concurrent_recording_does_not_lose_or_duplicate_requests() {
        let root = private_root("concurrent");
        let logger = AccessLogger::open(&root).unwrap();
        let threads: Vec<_> = (0..8)
            .map(|worker| {
                let logger = logger.clone();
                thread::spawn(move || {
                    for index in 0..130 {
                        logger.record(
                            context(9),
                            observation(&format!("/{worker}/{index}"), index),
                        );
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        logger.flush().unwrap();
        let seen = pending_batches(&logger.dir)
            .unwrap()
            .into_iter()
            .flat_map(|batch| {
                pb::CdnAccessLines::decode(batch.payload.as_slice())
                    .unwrap()
                    .lines
            })
            .collect::<Vec<_>>();
        assert_eq!(seen.len(), 1_040);
        let ids = seen
            .iter()
            .map(|line| line.request_id.clone())
            .collect::<HashSet<_>>();
        assert_eq!(ids.len(), seen.len());
    }

    #[test]
    fn ingest_accepts_only_a_private_unix_socket() {
        let root = private_root("socket");
        let path = root.join("ingest.sock");
        fs::write(&path, []).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(crate::verify_ingest_socket(&path).is_err());
        fs::remove_file(&path).unwrap();
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        crate::verify_ingest_socket(&path).unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(crate::verify_ingest_socket(&link).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
        assert!(crate::verify_ingest_socket(&path).is_err());
    }

    #[test]
    fn recovered_checkpoint_survives_upload_and_a_second_restart() {
        let root = private_root("checkpoint");
        let logger = AccessLogger::open(&root).unwrap();
        logger.record(context(1), observation("/asset", 1));
        logger.flush().unwrap();
        fs::remove_file(sequence_path(&logger.dir)).unwrap();
        drop(logger);
        let recovered = AccessLogger::open(&root).unwrap();
        let path = pending_paths(&recovered.dir).unwrap().remove(0);
        fs::remove_file(path).unwrap();
        drop(recovered);
        let reopened = AccessLogger::open(&root).unwrap();
        reopened.record(context(2), observation("/asset", 2));
        reopened.flush().unwrap();
        assert_eq!(pending_batches(&reopened.dir).unwrap()[0].sequence, 2);
    }

    #[test]
    fn unsafe_or_corrupt_spool_is_rejected() {
        let root = private_root("corrupt");
        let logger = AccessLogger::open(&root).unwrap();
        logger.record(context(1), observation("/index.html", 1));
        logger.flush().unwrap();
        let batch = pending_batches(&logger.dir).unwrap().remove(0);
        let path = batch_path(&logger.dir, &batch.batch_id);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(pending_batches(&logger.dir).is_err());
    }

    #[test]
    fn oversized_paths_are_not_recorded_as_truncated_requests() {
        let root = private_root("path-limit");
        let logger = AccessLogger::open(&root).unwrap();
        logger.record(
            context(2),
            observation(&format!("/{}", "x".repeat(MAX_PATH_BYTES * 2)), 1),
        );
        logger.record(context(2), observation("/valid", 2));
        logger.flush().unwrap();
        let batches = pending_batches(&logger.dir).unwrap();
        let lines = pb::CdnAccessLines::decode(batches[0].payload.as_slice()).unwrap();
        assert_eq!(lines.lines.len(), 1);
        assert_eq!(lines.lines[0].path, "/valid");
    }

    #[test]
    fn a_full_disk_spool_keeps_pending_lines_for_a_later_retry() {
        let root = private_root("spool-limit");
        let logger = AccessLogger::open(&root).unwrap();
        logger.state.lock().unwrap().spool_batches = MAX_PENDING_BATCHES;
        logger.record(context(3), observation("/queued", 1));
        assert!(logger.flush().is_err());
        assert_eq!(logger.buffer.lock().unwrap().pending_lines, 1);
        logger.state.lock().unwrap().spool_batches = 0;
        logger.flush().unwrap();
        assert_eq!(pending_batches(&logger.dir).unwrap().len(), 1);
    }
}
