use crate::pb;
use anyhow::{Context, Result, anyhow, ensure};
use async_trait::async_trait;
use hyper_util::rt::TokioIo;
use pingora::{server::ShutdownWatch, services::background::BackgroundService};
use prost::Message;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, OpenOptions},
    io::{ErrorKind, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::net::UnixStream;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

const FLUSH_INTERVAL: Duration = Duration::from_secs(5);
const MAX_PENDING: usize = 16_384;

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

struct State {
    counters: HashMap<Key, Counts>,
    next_sequence: HashMap<[u8; 16], u64>,
    dirty: bool,
}

pub struct Metering {
    dir: PathBuf,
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
        let mut next_sequence = load_sequences(&dir)?;
        for batch in pending_batches_recover(&dir) {
            if let Ok(token) = <[u8; 16]>::try_from(batch.meter_epoch.as_slice()) {
                let slot = next_sequence.entry(token).or_insert(0);
                *slot = (*slot).max(batch.sequence);
            }
        }
        Ok(Arc::new(Self {
            dir,
            state: Mutex::new(State {
                counters: HashMap::new(),
                next_sequence,
                dirty: true,
            }),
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
        let now = now_ms();
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        state
            .counters
            .entry(Key {
                context,
                entitlement,
                resource,
            })
            .or_default()
            .record(now, request, delivered_bytes);
    }

    pub fn flush(&self) -> Result<usize> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow!("metering state poisoned"))?;
        // Acknowledged files may be removed only after their high-water mark
        // survives a restart, including files recovered by open().
        if state.dirty {
            save_sequences(&self.dir, &state.next_sequence)?;
            state.dirty = false;
        }
        if state.counters.is_empty() {
            return Ok(0);
        }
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
                if !state.next_sequence.contains_key(&context.meter_epoch)
                    && state.next_sequence.len() >= MAX_SEQUENCES
                {
                    let evict_keys: Vec<[u8; 16]> = state
                        .next_sequence
                        .keys()
                        .copied()
                        .filter(|k| *k != context.meter_epoch)
                        .take(state.next_sequence.len() - MAX_SEQUENCES + 1)
                        .collect();
                    for k in evict_keys {
                        state.next_sequence.remove(&k);
                    }
                }
                let sequence = state
                    .next_sequence
                    .get(&context.meter_epoch)
                    .copied()
                    .unwrap_or(0)
                    .checked_add(1)
                    .ok_or_else(|| anyhow!("usage sequence exhausted"))?;
                let batch = build_batch(context, sequence, chunk.to_vec())
                    .context("build immutable CDN usage batch")?;
                persist_batch(&self.dir, &batch)?;
                // A renamed batch is the source of truth even if checkpointing
                // fails. Never turn the same counters into another batch.
                state.next_sequence.insert(context.meter_epoch, sequence);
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

    async fn upload_pending(&self) {
        let batches = match pending_batches(&self.dir) {
            Ok(batches) => batches,
            Err(error) => {
                eprintln!("CDN usage scan unavailable: {error}");
                return;
            }
        };
        for batch in batches {
            let socket = self.dir.parent().unwrap_or(&self.dir).join("ingest.sock");
            let result = submit(&socket, batch.clone()).await;
            match result {
                Ok(pb::Disposition::Stored | pb::Disposition::Duplicate) => {
                    let path = batch_path(&self.dir, &batch.batch_id);
                    if let Err(error) = fs::remove_file(path)
                        && error.kind() != ErrorKind::NotFound
                    {
                        eprintln!("CDN usage acknowledgement failed: {error}");
                    }
                }
                Ok(pb::Disposition::Quarantine) => {
                    let source = batch_path(&self.dir, &batch.batch_id);
                    let target = self.dir.join("quarantine").join(file_name(&batch.batch_id));
                    if let Err(error) = fs::create_dir_all(target.parent().unwrap()) {
                        eprintln!("CDN usage quarantine failed: {error}");
                    } else if let Err(error) = fs::rename(source, target) {
                        eprintln!("CDN usage quarantine failed: {error}");
                    }
                }
                Ok(pb::Disposition::Retry) | Ok(pb::Disposition::Unspecified) => {}
                Ok(pb::Disposition::Superseded) => {
                    let source = batch_path(&self.dir, &batch.batch_id);
                    let target = self.dir.join("quarantine").join(file_name(&batch.batch_id));
                    if let Err(error) = fs::create_dir_all(target.parent().unwrap()) {
                        eprintln!("CDN usage quarantine failed: {error}");
                    } else if let Err(error) = fs::rename(source, target) {
                        eprintln!("CDN usage quarantine failed: {error}");
                    }
                }
                Err(error) => {
                    let _ = error;
                    break;
                }
            }
        }
    }
}

#[async_trait]
impl BackgroundService for MeteringService {
    async fn start(&self, mut stop: ShutdownWatch) {
        let mut ticker = tokio::time::interval(FLUSH_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                _ = ticker.tick() => {}
            }
            let meter = self.meter.clone();
            match tokio::task::spawn_blocking(move || meter.flush()).await {
                Ok(Err(error)) => {
                    eprintln!("CDN usage batch failed: {error}");
                    continue;
                }
                Err(error) => {
                    eprintln!("CDN usage flush join failed: {error}");
                    continue;
                }
                Ok(Ok(_)) => {}
            }
            self.meter.upload_pending().await;
        }
        let meter = self.meter.clone();
        if matches!(
            tokio::task::spawn_blocking(move || meter.flush()).await,
            Ok(Ok(_))
        ) {
            self.meter.upload_pending().await;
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
const MAX_SEQUENCES: usize = 256;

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

fn pending_batches_recover(dir: &Path) -> Vec<pb::UsageBatch> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "batch"))
        .collect();
    paths.sort();
    let mut out = Vec::new();
    let quarantine = dir.join("quarantine");
    for path in paths {
        if let Ok(raw) = fs::read(&path)
            && let Ok(batch) = pb::UsageBatch::decode(raw.as_slice())
        {
            out.push(batch);
        } else if let Some(name) = path.file_name() {
            let _ = fs::rename(&path, quarantine.join(name));
        }
    }
    out
}

fn persist_batch(dir: &Path, batch: &pb::UsageBatch) -> Result<()> {
    let raw = batch.encode_to_vec();
    ensure!(raw.len() <= 4 << 20, "usage batch too large");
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
    // save_sequences syncs the directory for both renames before upload.
    fs::rename(&temporary, &target)?;
    Ok(())
}

fn pending_batches(dir: &Path) -> Result<Vec<pb::UsageBatch>> {
    let mut batches = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() || !entry.file_name().to_string_lossy().ends_with(".batch")
        {
            continue;
        }
        let metadata = entry.metadata()?;
        ensure!(
            metadata.permissions().mode() & 0o777 == 0o600
                && metadata.len() > 0
                && metadata.len() <= 4 << 20,
            "unsafe usage batch"
        );
        let batch = pb::UsageBatch::decode(fs::read(entry.path())?.as_slice())?;
        ensure!(
            batch.batch_id.len() == 16
                && batch.meter_epoch.len() == 16
                && batch.sequence > 0
                && batch.payload_sha256 == Sha256::digest(&batch.payload).as_slice()
                && entry.file_name().to_string_lossy() == file_name(&batch.batch_id),
            "invalid usage batch name"
        );
        batches.push(batch);
        ensure!(
            batches.len() <= MAX_PENDING,
            "too many pending usage batches"
        );
    }
    batches.sort_by_key(|batch| batch.sequence);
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
        fs::remove_dir_all(root).unwrap();
    }
}
