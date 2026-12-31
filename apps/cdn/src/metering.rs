use crate::pb;
use anyhow::{Context, Result, anyhow, ensure};
use async_trait::async_trait;
use hyper_util::rt::TokioIo;
use pingora::{server::ShutdownWatch, services::background::BackgroundService};
use prost::Message;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs,
    io::{ErrorKind, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::net::UnixStream;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

const FLUSH_INTERVAL: Duration = Duration::from_secs(5);
// Watermarks limit new writes, never prevent draining an existing spool.
const MAX_PENDING: usize = 16_384;
const MAX_SPOOL_BYTES: u64 = 1 << 30;
const PAGE_BATCHES: usize = 64;
const PAGE_BYTES: u64 = 8 << 20;
const SUBMIT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub struct MeterContext {
    pub assignment: [u8; 16],
    pub meter_epoch: [u8; 16],
    pub policy_revision: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Ord, PartialOrd)]
struct Key {
    context: MeterContext,
    entitlement: [u8; 16],
    resource: [u8; 16],
}

#[derive(Clone, Copy, Debug, Default)]
struct Counts {
    first_ms: i64,
    last_ms: i64,
    requests: u64,
    delivered: u64,
    second: i64,
    second_bytes: u64,
    peak_bytes: u64,
}

impl Counts {
    fn record(&mut self, now_ms: i64, request: bool, bytes: u64) {
        if self.first_ms == 0 || now_ms < self.first_ms {
            self.first_ms = now_ms;
        }
        self.last_ms = self.last_ms.max(now_ms);
        if request {
            self.requests = self.requests.saturating_add(1);
        }
        self.delivered = self.delivered.saturating_add(bytes);
        let second = now_ms.div_euclid(1000);
        if self.second != second {
            self.second = second;
            self.second_bytes = 0;
        }
        self.second_bytes = self.second_bytes.saturating_add(bytes);
        self.peak_bytes = self.peak_bytes.max(self.second_bytes);
    }
}

// Keep the open second across periodic flushes. Compaction happens after
// a whole second, so concurrent downloads share one bandwidth sample.
#[derive(Default)]
struct Buffer {
    current: HashMap<Key, Counts>,
    closed: HashMap<Key, Counts>,
}
impl Buffer {
    fn seal(&mut self, key: Key, complete: Counts) {
        let dst = self.closed.entry(key).or_default();
        if dst.first_ms == 0 {
            dst.first_ms = complete.first_ms;
        }
        dst.first_ms = dst.first_ms.min(complete.first_ms);
        dst.last_ms = dst.last_ms.max(complete.last_ms);
        dst.requests = dst.requests.saturating_add(complete.requests);
        dst.delivered = dst.delivered.saturating_add(complete.delivered);
        dst.peak_bytes = dst.peak_bytes.max(complete.peak_bytes);
    }
    fn record(&mut self, key: Key, now: i64, request: bool, bytes: u64) {
        let entry = self.current.entry(key).or_default();
        if entry.first_ms != 0 && entry.second != now.div_euclid(1000) {
            let old = std::mem::take(entry);
            entry.record(now, request, bytes);
            self.seal(key, old);
        } else {
            entry.record(now, request, bytes);
        }
    }
    fn take(&mut self, before_second: i64) -> HashMap<Key, Counts> {
        let mut retained = HashMap::new();
        for (key, value) in std::mem::take(&mut self.current) {
            if value.second < before_second {
                self.seal(key, value);
            } else {
                retained.insert(key, value);
            }
        }
        self.current = retained;
        std::mem::take(&mut self.closed)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Ord, PartialOrd)]
struct Pending {
    from_ms: i64,
    epoch: [u8; 16],
    sequence: u64,
    id: [u8; 16],
    size: u64,
}

impl Pending {
    fn of(batch: &pb::UsageBatch) -> Self {
        Self {
            from_ms: batch.from_unix_ms,
            sequence: batch.sequence,
            epoch: batch
                .meter_epoch
                .as_slice()
                .try_into()
                .expect("validated epoch"),
            id: batch
                .batch_id
                .as_slice()
                .try_into()
                .expect("validated batch ID"),
            size: batch.encoded_len() as u64,
        }
    }
}

#[derive(Default)]
struct State {
    pending: BTreeSet<Pending>,
    spool_bytes: u64,
    counters: HashMap<Key, Counts>,
    next_sequence: HashMap<[u8; 16], u64>,
    dirty: bool,
}

pub struct Metering {
    dir: PathBuf,
    buffer: Mutex<Buffer>,
    state: Mutex<State>,
}

pub struct MeteringService {
    pub meter: Arc<Metering>,
}

impl Metering {
    pub fn open(worker_dir: &Path) -> Result<Arc<Self>> {
        let dir = worker_dir.join("usage");
        let uid = rustix::process::geteuid().as_raw();
        if let Ok(metadata) = dir.symlink_metadata() {
            ensure!(
                metadata.is_dir()
                    && metadata.permissions().mode() & 0o777 == 0o700
                    && metadata.uid() == uid,
                "unsafe usage directory"
            );
        }
        fs::create_dir_all(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        let quarantine = dir.join("quarantine");
        if let Ok(metadata) = quarantine.symlink_metadata() {
            ensure!(
                metadata.is_dir()
                    && metadata.permissions().mode() & 0o777 == 0o700
                    && metadata.uid() == uid,
                "unsafe usage quarantine directory"
            );
        }
        fs::create_dir_all(&quarantine)?;
        fs::set_permissions(&quarantine, fs::Permissions::from_mode(0o700))?;
        let persisted = load_sequences(&dir)?;
        let mut state = State {
            next_sequence: persisted.clone(),
            dirty: false,
            ..State::default()
        };
        // Stream recovery one file at a time. The sorted index holds only
        // fixed-size metadata, never the payloads for a whole outage.
        for entry in fs::read_dir(&dir)? {
            let path = entry?.path();
            if path.extension().is_none_or(|ext| ext != "batch") {
                continue;
            }
            match read_batch(&path) {
                Ok(batch) => {
                    let pending = Pending::of(&batch);
                    state.remember(pending);
                }
                Err(error) => quarantine_path(&dir, &path, &error)?,
            }
        }
        if state.next_sequence != persisted {
            state.dirty = true;
        }
        Ok(Arc::new(Self {
            dir,
            buffer: Mutex::default(),
            state: Mutex::new(state),
        }))
    }

    pub fn record(
        &self,
        context: MeterContext,
        entitlement: [u8; 16],
        resource: [u8; 16],
        request: bool,
        delivered_bytes: u64,
    ) {
        if context.assignment == [0; 16]
            || context.meter_epoch == [0; 16]
            || context.policy_revision == 0
        {
            return;
        }
        if let Ok(mut buffer) = self.buffer.lock() {
            buffer.record(
                Key {
                    context,
                    entitlement,
                    resource,
                },
                now_ms(),
                request,
                delivered_bytes,
            );
        }
    }

    fn flush_before(&self, before_second: i64) -> Result<usize> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow!("metering state poisoned"))?;
        if state.dirty {
            save_sequences(&self.dir, &state.next_sequence)?;
            state.dirty = false;
        }
        // Retry unrenamed counters first, then swap out a new closed window.
        let previous = self.flush_buffer(&mut state)?;
        state.counters = self
            .buffer
            .lock()
            .map_err(|_| anyhow!("meter buffer poisoned"))?
            .take(before_second);
        Ok(previous + self.flush_buffer(&mut state)?)
    }
    fn flush(&self) -> Result<usize> {
        self.flush_before(i64::MAX)
    }
    fn flush_buffer(&self, state: &mut State) -> Result<usize> {
        let mut grouped = BTreeMap::<MeterContext, Vec<(Key, Counts)>>::new();
        for (key, counts) in &state.counters {
            grouped
                .entry(key.context)
                .or_default()
                .push((*key, *counts));
        }
        let mut written = 0;
        for (context, entries) in grouped {
            // Each site contributes at most three usage lines.
            for chunk in entries.chunks(4096 / 3) {
                ensure!(
                    state.next_sequence.contains_key(&context.meter_epoch)
                        || state.next_sequence.len() < MAX_SEQUENCES,
                    "usage epoch checkpoint full"
                );
                let sequence = state
                    .next_sequence
                    .get(&context.meter_epoch)
                    .copied()
                    .unwrap_or(0)
                    .checked_add(1)
                    .ok_or_else(|| anyhow!("usage sequence exhausted"))?;
                let batch = build_batch(context, sequence, chunk.to_vec())
                    .context("build immutable CDN usage batch")?;
                let pending = Pending::of(&batch);
                ensure!(
                    state.pending.len() < MAX_PENDING
                        && state.spool_bytes.saturating_add(pending.size) <= MAX_SPOOL_BYTES,
                    "CDN usage spool high water mark: {} batches / {} bytes",
                    state.pending.len(),
                    state.spool_bytes
                );
                let fs = rustix::fs::statvfs(&self.dir)?;
                ensure!(
                    fs.f_bavail.saturating_mul(fs.f_frsize.max(1)) >= pending.size + (64 << 20)
                        && (fs.f_files == 0 || fs.f_favail > 32),
                    "CDN usage filesystem reserve reached"
                );
                persist_batch(&self.dir, &batch)?;
                // A renamed batch is the source of truth even if checkpointing
                // fails. Never turn the same counters into another batch.
                state.remember(pending);
                state.dirty = true;
                for (key, _) in chunk {
                    state.counters.remove(key);
                }
                save_sequences(&self.dir, &state.next_sequence)?;
                state.dirty = false;
                written += 1;
            }
        }
        Ok(written)
    }

    fn page(&self) -> Result<Vec<pb::UsageBatch>> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow!("metering state poisoned"))?;
        if state.dirty {
            return Ok(Vec::new());
        }
        let mut page = Vec::new();
        let mut bytes = 0;
        let candidates: Vec<_> = state.pending.iter().take(PAGE_BATCHES).copied().collect();
        if let Some(oldest) = candidates.first()
            && (state.pending.len() >= MAX_PENDING * 3 / 4
                || now_ms().saturating_sub(oldest.from_ms) > 300_000)
        {
            eprintln!(
                "CDN usage backlog: {} batches, {} bytes, oldest {}s",
                state.pending.len(),
                state.spool_bytes,
                now_ms().saturating_sub(oldest.from_ms) / 1000
            );
        }
        for item in candidates {
            if bytes + item.size > PAGE_BYTES {
                break;
            }
            let path = batch_path(&self.dir, &item.id);
            let result = read_batch(&path).and_then(|batch| {
                ensure!(
                    Pending::of(&batch) == item,
                    "usage batch changed after sealing"
                );
                Ok(batch)
            });
            match result {
                Ok(batch) => {
                    bytes += item.size;
                    page.push(batch);
                }
                Err(error) => {
                    eprintln!(
                        "CDN usage sequence gap: epoch={} sequence={}",
                        hex::encode(item.epoch),
                        item.sequence
                    );
                    quarantine_path(&self.dir, &path, &error)?;
                    state.forget(item);
                }
            }
        }
        Ok(page)
    }

    fn acknowledge(&self, item: Pending, rejected: bool) -> Result<()> {
        let path = batch_path(&self.dir, &item.id);
        if rejected {
            eprintln!(
                "CDN usage rejected: epoch={} sequence={}",
                hex::encode(item.epoch),
                item.sequence
            );
            quarantine_path(&self.dir, &path, &anyhow!("node disposition"))?;
        } else if let Err(error) = fs::remove_file(path)
            && error.kind() != ErrorKind::NotFound
        {
            return Err(error.into());
        }
        self.state
            .lock()
            .map_err(|_| anyhow!("metering state poisoned"))?
            .forget(item);
        Ok(())
    }

    async fn upload_pending(self: &Arc<Self>) -> Result<usize> {
        let meter = self.clone();
        let batches = tokio::task::spawn_blocking(move || meter.page()).await??;
        let socket = self.dir.parent().unwrap_or(&self.dir).join("ingest.sock");
        let count = batches.len();
        for batch in batches {
            let item = Pending::of(&batch);
            let rejected =
                match tokio::time::timeout(SUBMIT_TIMEOUT, submit(&socket, batch)).await?? {
                    pb::Disposition::Stored | pb::Disposition::Duplicate => false,
                    pb::Disposition::Quarantine | pb::Disposition::Superseded => true,
                    pb::Disposition::Retry | pb::Disposition::Unspecified => {
                        return Err(anyhow!("node ingest deferred"));
                    }
                };
            let meter = self.clone();
            tokio::task::spawn_blocking(move || meter.acknowledge(item, rejected)).await??;
        }
        Ok(count)
    }

    async fn upload_loop(self: Arc<Self>) {
        let mut delay = Duration::from_secs(1);
        loop {
            match self.upload_pending().await {
                Ok(n) => {
                    delay = Duration::from_secs(1);
                    if n == 0 {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
                Err(error) => {
                    eprintln!(
                        "CDN usage upload deferred for {}s: {error}",
                        delay.as_secs()
                    );
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(60));
                }
            }
        }
    }
}

impl State {
    fn remember(&mut self, pending: Pending) {
        let slot = self.next_sequence.entry(pending.epoch).or_default();
        *slot = (*slot).max(pending.sequence);
        if self.pending.insert(pending) {
            self.spool_bytes += pending.size;
        }
    }
    fn forget(&mut self, pending: Pending) {
        if self.pending.remove(&pending) {
            self.spool_bytes = self.spool_bytes.saturating_sub(pending.size);
        }
    }
}

#[async_trait]
impl BackgroundService for MeteringService {
    async fn start(&self, mut stop: ShutdownWatch) {
        let mut ticker = tokio::time::interval(FLUSH_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // A slow Unix socket must not delay the durable flush timer.
        let uploader = self.meter.clone().upload_loop();
        tokio::pin!(uploader);
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                _ = &mut uploader => break,
                _ = ticker.tick() => {}
            }
            let meter = self.meter.clone();
            match tokio::task::spawn_blocking(move || meter.flush_before(now_ms().div_euclid(1000)))
                .await
            {
                Ok(Err(error)) => eprintln!("CDN usage batch failed: {error}"),
                Err(error) => eprintln!("CDN usage flush join failed: {error}"),
                Ok(Ok(_)) => {}
            }
        }
        let meter = self.meter.clone();
        match tokio::task::spawn_blocking(move || meter.flush()).await {
            Ok(Ok(_)) => {
                let _ = tokio::time::timeout(SUBMIT_TIMEOUT, self.meter.upload_pending()).await;
            }
            Ok(Err(error)) => eprintln!("CDN usage final flush failed: {error}"),
            Err(error) => eprintln!("CDN usage flush join failed: {error}"),
        }
    }
}

fn build_batch(
    context: MeterContext,
    sequence: u64,
    entries: Vec<(Key, Counts)>,
) -> Result<pb::UsageBatch> {
    let from = entries
        .iter()
        .map(|(_, counts)| counts.first_ms)
        .min()
        .unwrap_or(1);
    let to = entries
        .iter()
        .map(|(_, counts)| counts.last_ms)
        .max()
        .unwrap_or(from + 1)
        .max(from + 1);
    let mut lines = Vec::with_capacity(entries.len() * 3);
    for (key, counts) in entries {
        if counts.requests > 0 {
            lines.push(pb::UsageLine {
                entitlement_id: key.entitlement.to_vec(),
                resource_id: key.resource.to_vec(),
                metric: "cdn_request".into(),
                quantity: counts.requests,
                ..Default::default()
            });
        }
        if counts.delivered > 0 {
            lines.push(pb::UsageLine {
                entitlement_id: key.entitlement.to_vec(),
                resource_id: key.resource.to_vec(),
                metric: "cdn_delivery".into(),
                download_bytes: counts.delivered,
                quantity: counts.delivered,
                ..Default::default()
            });
        }
        if counts.peak_bytes > 0 {
            lines.push(pb::UsageLine {
                entitlement_id: key.entitlement.to_vec(),
                resource_id: key.resource.to_vec(),
                metric: "cdn_bandwidth_sample".into(),
                download_bytes: counts.peak_bytes,
                quantity: counts.peak_bytes,
                ..Default::default()
            });
        }
    }
    ensure!(
        !lines.is_empty() && lines.len() <= 4096,
        "invalid CDN usage line count"
    );
    let payload = pb::UsageLines {
        lines,
        ..Default::default()
    }
    .encode_to_vec();
    ensure!(
        !payload.is_empty() && payload.len() <= 4 << 20,
        "invalid CDN usage payload"
    );
    let payload_sha256: [u8; 32] = Sha256::digest(&payload).into();
    let mut batch_id = [0_u8; 16];
    openssl::rand::rand_bytes(&mut batch_id)?;
    Ok(pb::UsageBatch {
        batch_id: batch_id.to_vec(),
        assignment_id: context.assignment.to_vec(),
        meter_epoch: context.meter_epoch.to_vec(),
        sequence,
        from_unix_ms: from.max(1),
        to_unix_ms: to,
        payload,
        payload_sha256: payload_sha256.to_vec(),
        policy_revision: context.policy_revision,
    })
}

fn batch_path(dir: &Path, id: &[u8]) -> PathBuf {
    dir.join(file_name(id))
}

fn file_name(id: &[u8]) -> String {
    format!("{}.batch", hex::encode(id))
}

const SEQUENCE_MAGIC: &[u8; 8] = b"EDGEUSE1";
// The on-disk count is u16. Never evict an arbitrary live epoch and
// silently reuse its sequence, even if a long outage spans many releases.
const MAX_SEQUENCES: usize = u16::MAX as usize;

fn sequence_path(dir: &Path) -> PathBuf {
    dir.join("sequences.bin")
}

fn load_sequences(dir: &Path) -> Result<HashMap<[u8; 16], u64>> {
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
            && metadata.len() <= (10 + MAX_SEQUENCES * 24 + 32) as u64,
        "unsafe usage sequence state"
    );
    let raw = fs::read(path)?;
    let (payload, digest) = raw.split_at(raw.len() - 32);
    let actual: [u8; 32] = Sha256::digest(payload).into();
    ensure!(
        actual == digest && &payload[..8] == SEQUENCE_MAGIC,
        "invalid usage sequence state"
    );
    let count = usize::from(u16::from_be_bytes([payload[8], payload[9]]));
    ensure!(
        payload.len() == 10 + count * 24,
        "invalid usage sequence length"
    );
    let mut sequences = HashMap::new();
    for index in 0..count {
        let start = 10 + index * 24;
        let epoch: [u8; 16] = payload[start..start + 16].try_into()?;
        let sequence = u64::from_be_bytes(payload[start + 16..start + 24].try_into()?);
        ensure!(sequence > 0, "invalid usage sequence");
        sequences.insert(epoch, sequence);
    }
    Ok(sequences)
}

fn save_sequences(dir: &Path, sequences: &HashMap<[u8; 16], u64>) -> Result<()> {
    ensure!(sequences.len() <= MAX_SEQUENCES, "too many usage epochs");
    let mut entries: Vec<_> = sequences.iter().collect();
    entries.sort_unstable_by_key(|(_, sequence)| **sequence);
    let mut payload = Vec::with_capacity(10 + entries.len() * 24);
    payload.extend_from_slice(SEQUENCE_MAGIC);
    payload.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    for (epoch, sequence) in entries {
        payload.extend_from_slice(epoch);
        payload.extend_from_slice(&sequence.to_be_bytes());
    }
    let digest: [u8; 32] = Sha256::digest(&payload).into();
    payload.extend_from_slice(&digest);
    crate::snapshot::write_private_atomic(dir, "sequences.bin", &payload)?;
    Ok(())
}

fn quarantine_path(dir: &Path, path: &Path, error: &anyhow::Error) -> Result<()> {
    eprintln!("CDN usage batch {:?} isolated: {error}", path.file_name());
    let quarantine = dir.join("quarantine");
    let mut target = quarantine.join(
        path.file_name()
            .ok_or_else(|| anyhow!("missing usage filename"))?,
    );
    if target.try_exists()? {
        let mut nonce = [0; 16];
        openssl::rand::rand_bytes(&mut nonce)?;
        target = quarantine.join(format!("{}.batch", hex::encode(nonce)));
    }
    if let Err(error) = fs::rename(path, target)
        && error.kind() != ErrorKind::NotFound
    {
        return Err(error.into());
    }
    Ok(())
}

fn read_batch(path: &Path) -> Result<pb::UsageBatch> {
    let metadata = path.symlink_metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.permissions().mode() & 0o777 == 0o600
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.len() > 0
            && metadata.len() <= 4 << 20,
        "unsafe usage batch"
    );
    let batch =
        pb::UsageBatch::decode(crate::snapshot::read_private_exact(path, 4 << 20)?.as_slice())?;
    ensure!(
        batch.batch_id.len() == 16
            && batch.meter_epoch.len() == 16
            && batch.sequence > 0
            && batch.payload_sha256 == Sha256::digest(&batch.payload).as_slice()
            && path.file_name().and_then(|v| v.to_str())
                == Some(file_name(&batch.batch_id).as_str()),
        "invalid usage batch"
    );
    Ok(batch)
}

fn persist_batch(dir: &Path, batch: &pb::UsageBatch) -> Result<()> {
    let raw = batch.encode_to_vec();
    ensure!(raw.len() <= 4 << 20, "usage batch too large");
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(&raw)?;
    file.as_file().sync_all()?;
    // save_sequences syncs the directory for both renames before upload.
    file.persist_noclobber(batch_path(dir, &batch.batch_id))?;
    Ok(())
}

#[cfg(test)]
fn pending_batches(dir: &Path) -> Result<Vec<pb::UsageBatch>> {
    let mut batches = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "batch") {
            batches.push(read_batch(&path)?);
        }
    }
    batches.sort_by_key(|b| b.sequence);
    Ok(batches)
}

async fn submit(path: &Path, batch: pb::UsageBatch) -> Result<pb::Disposition> {
    crate::verify_ingest_socket(path)?;
    let expected_batch = batch.batch_id.clone();
    let socket = path.to_path_buf();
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
    let codec = tonic_prost::ProstCodec::<pb::UsageBatch, pb::UsageAck>::new();
    let ack = grpc
        .unary(
            tonic::Request::new(batch),
            http::uri::PathAndQuery::from_static("/edge.local.v1.AgentIngest/SubmitUsage"),
            codec,
        )
        .await?
        .into_inner();
    ensure!(
        ack.batch_id == expected_batch,
        "usage acknowledgement batch mismatch"
    );
    pb::Disposition::try_from(ack.disposition).map_err(|_| anyhow!("unknown usage disposition"))
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_millis() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_key() -> Key {
        Key {
            context: MeterContext {
                assignment: [1; 16],
                meter_epoch: [2; 16],
                policy_revision: 1,
            },
            entitlement: [3; 16],
            resource: [4; 16],
        }
    }

    #[test]
    fn delivery_samples_span_flush_boundaries_and_count_only_sent_bytes() {
        let mut buffer = Buffer::default();
        let key = sample_key();
        for i in 1..=60 {
            buffer.record(key, i * 1000, false, 512 * 1024);
            if i == 1 {
                assert!(buffer.take(1).is_empty());
            }
            buffer.record(key, i * 1000 + 600, false, 512 * 1024);
        }
        buffer.record(key, 60_900, true, 0);
        let closed = buffer.take(61);
        let counts = closed[&key];
        assert_eq!(
            (counts.requests, counts.delivered, counts.peak_bytes),
            (1, 60 * 1024 * 1024, 1024 * 1024)
        );
        // Two simultaneous transfers, one interrupted.
        buffer.record(key, 61_000, false, 80);
        buffer.record(key, 61_050, true, 40);
        buffer.record(key, 62_000, true, 2);
        let counts = buffer.take(63)[&key];
        assert_eq!(
            (counts.requests, counts.delivered, counts.peak_bytes),
            (2, 122, 120)
        );
    }

    #[test]
    fn spool_watermark_drains_and_isolates_corruption_without_blocking_recording() {
        let root = tempfile::tempdir().unwrap();
        let key = sample_key();
        let initial = Metering::open(root.path()).unwrap();
        for i in 1..=MAX_PENDING + 1 {
            let mut counts = Counts::default();
            counts.record(1_700_000_000_000 + 5000 * i as i64, true, 1024);
            let batch = build_batch(key.context, i as u64, vec![(key, counts)]).unwrap();
            persist_batch(&initial.dir, &batch).unwrap();
        }
        drop(initial);
        let meter = Metering::open(root.path()).unwrap();
        let io = meter.state.lock().unwrap();
        // Holding the slow writer lock cannot stop a request from recording.
        meter.record(key.context, key.entitlement, key.resource, true, 10);
        drop(io);
        assert!(meter.flush().is_err());
        let first = meter.page().unwrap();
        assert_eq!(first.len(), PAGE_BATCHES);
        assert_eq!(first[0].sequence, 1);
        fs::write(batch_path(&meter.dir, &first[1].batch_id), b"damaged").unwrap();
        let page = meter.page().unwrap();
        assert_eq!(page.len(), PAGE_BATCHES - 1);
        assert_eq!(page[1].sequence, 3);
        assert_eq!(
            fs::read_dir(meter.dir.join("quarantine")).unwrap().count(),
            1
        );
        for batch in page {
            meter.acknowledge(Pending::of(&batch), false).unwrap();
        }
        assert_eq!(meter.flush().unwrap(), 1);
        assert_eq!(meter.page().unwrap()[0].sequence, PAGE_BATCHES as u64 + 1);
        assert_eq!(
            load_sequences(&meter.dir).unwrap()[&key.context.meter_epoch],
            MAX_PENDING as u64 + 2
        );
    }

    #[test]
    fn records_bounded_metrics_and_persists_immutable_batch() {
        let root = std::env::temp_dir().join(format!("edge-metering-{}", {
            let mut b = [0_u8; 16];
            openssl::rand::rand_bytes(&mut b).unwrap();
            hex::encode(b)
        }));
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let meter = Metering::open(&root).unwrap();
        let context = MeterContext {
            assignment: [1; 16],
            meter_epoch: [2; 16],
            policy_revision: 7,
        };
        meter.record(context, [3; 16], [4; 16], true, 100);
        meter.record(context, [3; 16], [4; 16], true, 200);
        assert_eq!(meter.flush().unwrap(), 1);
        let batches = pending_batches(&meter.dir).unwrap();
        assert_eq!(batches.len(), 1);
        let lines = pb::UsageLines::decode(batches[0].payload.as_slice()).unwrap();
        assert_eq!(lines.lines.len(), 3);
        assert!(
            lines
                .lines
                .iter()
                .any(|line| line.metric == "cdn_request" && line.quantity == 2)
        );
        assert!(
            lines
                .lines
                .iter()
                .any(|line| line.metric == "cdn_delivery" && line.quantity == 300)
        );
        fs::remove_file(batch_path(&meter.dir, &batches[0].batch_id)).unwrap();
        drop(meter);
        let reopened = Metering::open(&root).unwrap();
        reopened.record(context, [3; 16], [4; 16], true, 10);
        assert_eq!(reopened.flush().unwrap(), 1);
        assert_eq!(pending_batches(&reopened.dir).unwrap()[0].sequence, 2);
        // An error after the first group must not duplicate persisted traffic.
        let other = MeterContext {
            policy_revision: 8,
            ..context
        };
        reopened.record(context, [3; 16], [4; 16], true, 25);
        reopened.record(other, [3; 16], [4; 16], true, 30);
        // Fail the sequence rename, not the earlier batch write. Removing
        // directory write permission changes which operation fails by UID.
        let checkpoint = sequence_path(&reopened.dir);
        fs::remove_file(&checkpoint).unwrap();
        fs::create_dir(&checkpoint).unwrap();
        assert!(reopened.flush().is_err());
        let pending = pending_batches(&reopened.dir).unwrap();
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[1].sequence, 3);
        fs::remove_dir(&checkpoint).unwrap();
        assert_eq!(reopened.flush().unwrap(), 1);
        let batches = pending_batches(&reopened.dir).unwrap();
        assert_eq!(
            batches.iter().map(|b| b.sequence).collect::<Vec<_>>(),
            vec![2, 3, 4]
        );
        assert_eq!(batches[2].policy_revision, 8);
        let clean = Metering::open(&root).unwrap();
        assert!(!clean.state.lock().unwrap().dirty);
        let older = Pending {
            from_ms: 100,
            epoch: [9; 16],
            sequence: 99,
            id: [1; 16],
            size: 10,
        };
        let newer = Pending {
            from_ms: 200,
            epoch: [1; 16],
            sequence: 1,
            id: [2; 16],
            size: 10,
        };
        assert!(older < newer);
        fs::remove_dir_all(root).unwrap();
    }
}
