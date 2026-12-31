use crate::{
    Config,
    artifact::{self, manifest::Payload, site::Backend},
    local, pb,
};
use anyhow::{Context, Result, bail, ensure};
use arc_swap::ArcSwapOption;
use openssl::{
    asn1::Asn1Time,
    hash::MessageDigest,
    pkey::{PKey, Private},
    x509::X509,
};
use prost::Message;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    net::{IpAddr, SocketAddr},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub type Id = [u8; 16];
pub const SCHEMA: u32 = 1;
const MAX_MANIFEST: u64 = 4 << 20;
const MAX_NAMESPACES: usize = 128;
const MAX_NAMESPACE_FILE: u64 = 16 << 10;
const NAMESPACE_MAGIC: &[u8; 8] = b"EDGEN001";
const NAMESPACE_FIXED: usize = 8 + 32 + 16 + 16 + 16 + 8 + 32 + 32 + 2;
const NAMESPACE_ENTRY: usize = 16 + 32 + 32;
const DIGEST: usize = 32;
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |t| t.as_millis() as i64)
}
pub fn private_dir(path: &Path) -> Result<()> {
    let m = path.symlink_metadata()?;
    ensure!(
        m.is_dir() && m.uid() == rustix::process::geteuid().as_raw() && m.mode() & 0o777 == 0o700,
        "expected a private 0700 directory"
    );
    Ok(())
}
fn read_private(path: &Path, max: u64) -> Result<Vec<u8>> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    let m = f.metadata()?;
    ensure!(
        m.is_file()
            && m.uid() == rustix::process::geteuid().as_raw()
            && m.mode() & 0o077 == 0
            && m.len() <= max,
        "unsafe input file"
    );
    let mut data = Vec::new();
    f.take(max + 1).read_to_end(&mut data)?;
    ensure!(data.len() as u64 <= max, "input too large");
    Ok(data)
}

pub(crate) fn read_private_exact(path: &Path, max: u64) -> Result<Vec<u8>> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    let m = f.metadata()?;
    ensure!(
        m.is_file()
            && m.uid() == rustix::process::geteuid().as_raw()
            && m.mode() & 0o777 == 0o600
            && m.len() <= max,
        "unsafe namespace metadata"
    );
    let mut data = Vec::new();
    f.take(max + 1).read_to_end(&mut data)?;
    ensure!(data.len() as u64 <= max, "namespace metadata too large");
    Ok(data)
}

pub(crate) fn write_private_atomic(dir: &Path, name: &str, data: &[u8]) -> Result<()> {
    private_dir(dir)?;
    let mut temp = None;
    for _ in 0..8 {
        let mut marker = [0u8; 8];
        openssl::rand::rand_bytes(&mut marker)?;
        let path = dir.join(format!(".tmp-{}", hex::encode(marker)));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&path)
        {
            Ok(file) => {
                temp = Some((path, file));
                break;
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
    let Some((path, mut file)) = temp else {
        bail!("could not allocate private state temporary file")
    };
    let written = file
        .set_permissions(fs::Permissions::from_mode(0o600))
        .and_then(|_| file.write_all(data))
        .and_then(|_| file.sync_all());
    drop(file);
    if let Err(error) = written {
        let _ = fs::remove_file(&path);
        return Err(error.into());
    }
    if let Err(error) = fs::rename(&path, dir.join(name)) {
        let _ = fs::remove_file(&path);
        return Err(error.into());
    }
    File::open(dir)?.sync_all()?;
    Ok(())
}

#[derive(Default)]
struct NamespaceMap {
    routes: HashMap<[u8; 16], ([u8; 32], [u8; 32])>,
}

impl NamespaceMap {
    fn lookup(&self, site: &[u8; 16], content_identity: &[u8; 32]) -> Option<[u8; 32]> {
        self.routes
            .get(site)
            .filter(|(identity, _)| identity == content_identity)
            .map(|(_, namespace)| *namespace)
    }
}
pub fn dns_name(host: &str) -> bool {
    host.len() <= 253
        && host.parse::<IpAddr>().is_err()
        && host.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
pub fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains(['\\', '#', '?', '%', ';'])
        && !path.contains("//")
        && !path.split('/').any(|s| s == "." || s == "..")
}
fn listener_matches(bound: SocketAddr, published: SocketAddr) -> bool {
    if bound == published {
        return true;
    }
    if bound.port() != published.port() || !bound.ip().is_unspecified() {
        return false;
    }
    match bound.ip() {
        IpAddr::V4(_) => published.is_ipv4(),
        IpAddr::V6(_) => true,
    }
}

// One machine snapshot is authorized on the entire allocated listener set.
// Reject subsets, duplicates and implicit wildcard expansion before TLS loads.
fn validate_listeners(cfg: &Config, published: &[artifact::Listener]) -> Result<()> {
    ensure!(
        !published.is_empty() && published.len() == cfg.listeners.len() && published.len() <= 8,
        "listener count mismatch"
    );
    let mut seen = HashSet::new();
    for listener in published {
        let ap = addr(&listener.address, listener.port)?;
        ensure!(
            listener.transport == artifact::listener::Transport::Tcp as i32
                && !listener.ipv6_only
                && seen.insert(ap)
                && cfg
                    .listeners
                    .iter()
                    .any(|bound| listener_matches(*bound, ap)),
            "unallocated listener"
        );
    }
    Ok(())
}

fn addr(raw: &[u8], port: u32) -> Result<SocketAddr> {
    let ip = match raw.len() {
        4 => IpAddr::from(<[u8; 4]>::try_from(raw)?),
        16 => IpAddr::from(<[u8; 16]>::try_from(raw)?),
        _ => bail!("bad address"),
    };
    ensure!(port > 0, "bad port");
    Ok(SocketAddr::new(ip, port.try_into()?))
}
#[derive(Clone, PartialEq, Eq)]
pub struct Binding {
    pub project: Id,
    pub site: Id,
    pub entitlement: Id,
}
#[derive(Clone)]
pub struct PurgeRule {
    pub generation: u64,
    pub path: String,
    pub prefix: bool,
}

#[derive(Clone)]
pub struct PrefetchRule {
    pub job_id: Vec<u8>,
    pub paths: Vec<String>,
    pub deadline_unix_ms: i64,
}

#[derive(Clone)]
pub struct OriginRoute {
    pub quic: Option<Arc<crate::proxy::upstream_h3::Pool>>,
    pub address: SocketAddr,
    pub host: String,
    pub tls_name: String,
    pub weight: u32,
}

pub struct OriginHealth {
    failures: AtomicU32,
    open_until_ms: AtomicU64,
}

impl Default for OriginHealth {
    fn default() -> Self {
        Self {
            failures: AtomicU32::new(0),
            open_until_ms: AtomicU64::new(0),
        }
    }
}

impl OriginHealth {
    pub fn available(&self, now_ms: u64) -> bool {
        self.open_until_ms.load(Ordering::Acquire) <= now_ms
    }

    pub fn mark_failure(&self, now_ms: u64) {
        let failures = self
            .failures
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        let shift = failures.min(5);
        let cooldown_ms = 1_000_u64.saturating_mul(1_u64 << shift);
        let retry_at = now_ms.saturating_add(cooldown_ms.min(30_000));
        self.open_until_ms.fetch_max(retry_at, Ordering::AcqRel);
    }

    pub fn mark_success(&self) {
        self.failures.store(0, Ordering::Release);
        self.open_until_ms.store(0, Ordering::Release);
    }
}

pub struct Route {
    pub binding: Binding,
    pub chain: Vec<X509>,
    pub key: PKey<Private>,
    pub origins: Vec<OriginRoute>,
    pub origin_health: Vec<OriginHealth>,
    pub next_origin: AtomicUsize,
    pub group: u64,
    pub ttl: u32,
    pub content_identity: [u8; 32],
    pub namespace: [u8; 32],
    pub denied: Vec<String>,
    pub purges: Vec<PurgeRule>,
    pub prefetches: Vec<PrefetchRule>,
    pub waf: Option<crate::waf::Policy>,
    pub fingerprint: Vec<u8>,
    pub expires: i64,
}
impl Route {
    pub fn choose_origin(&self, excluded: &[usize], now_ms: u64) -> Option<(usize, &OriginRoute)> {
        choose_origin(
            &self.origins,
            &self.origin_health,
            &self.next_origin,
            excluded,
            now_ms,
        )
    }

    pub fn mark_origin_failure(&self, index: usize, now_ms: u64) {
        if let Some(health) = self.origin_health.get(index) {
            health.mark_failure(now_ms);
        }
    }

    pub fn mark_origin_success(&self, index: usize) {
        if let Some(health) = self.origin_health.get(index) {
            health.mark_success();
        }
    }

    pub fn namespace_for_path(&self, path: &str) -> [u8; 32] {
        purge_namespace(self.namespace, &self.purges, path)
    }
}

fn purge_namespace(namespace: [u8; 32], rules: &[PurgeRule], path: &str) -> [u8; 32] {
    let generation = rules
        .iter()
        .filter(|rule| {
            if rule.prefix {
                path.starts_with(&rule.path)
            } else {
                path == rule.path
            }
        })
        .map(|rule| rule.generation)
        .max();
    match generation {
        Some(generation) => {
            let mut hash = Sha256::new();
            hash.update(b"edge-cdn-purge-v1");
            hash.update(namespace);
            hash.update(generation.to_be_bytes());
            hash.finalize().into()
        }
        None => namespace,
    }
}

fn choose_origin<'a>(
    origins: &'a [OriginRoute],
    health: &[OriginHealth],
    next: &AtomicUsize,
    excluded: &[usize],
    now_ms: u64,
) -> Option<(usize, &'a OriginRoute)> {
    let candidates: Vec<usize> = (0..origins.len())
        .filter(|index| !excluded.contains(index) && origin_available(health, *index, now_ms))
        .collect();
    let candidates = if candidates.is_empty() {
        // When every origin is cooling down, permit one probe through instead
        // of turning a transient full outage into a permanent one.
        (0..origins.len())
            .filter(|index| !excluded.contains(index))
            .collect::<Vec<_>>()
    } else {
        candidates
    };
    if candidates.is_empty() {
        return None;
    }
    let pool = candidates;
    let total: usize = pool
        .iter()
        .map(|index| origins[*index].weight as usize)
        .sum();
    if total == 0 {
        return None;
    }
    let mut cursor = next.fetch_add(1, Ordering::Relaxed) % total;
    for index in pool {
        let weight = origins[index].weight as usize;
        if cursor < weight {
            return Some((index, &origins[index]));
        }
        cursor -= weight;
    }
    None
}

fn origin_available(health: &[OriginHealth], index: usize, now_ms: u64) -> bool {
    health
        .get(index)
        .is_none_or(|state| state.available(now_ms))
}

pub struct Snapshot {
    pub quic: Option<Arc<quinn::ServerConfig>>,
    pub limits: Option<artifact::CdnCacheLimits>,
    pub version: pb::Version,
    pub routes: HashMap<String, Arc<Route>>,
    pub degraded: bool,
    pub expiry: i64,
    pub deadline: Instant,
}
impl Snapshot {
    pub fn meter_context(&self) -> Option<crate::metering::MeterContext> {
        let target = self.version.target.as_ref()?;
        let assignment: [u8; 16] = target.assignment_id.as_slice().try_into().ok()?;
        Some(crate::metering::MeterContext {
            assignment,
            meter_epoch: assignment,
            policy_revision: self.version.revision,
        })
    }

    pub fn live(&self) -> bool {
        now_ms() < self.expiry && Instant::now() < self.deadline
    }
    pub fn route(&self, host: &str) -> Option<Arc<Route>> {
        self.routes
            .get(host)
            .filter(|r| self.live() && now_ms() < r.expires)
            .cloned()
    }
}

fn bytes_at<'a>(data: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = pos.checked_add(len).context("invalid namespace metadata")?;
    let value = data.get(*pos..end).context("invalid namespace metadata")?;
    *pos = end;
    Ok(value)
}

fn array_at<const N: usize>(data: &[u8], pos: &mut usize) -> Result<[u8; N]> {
    bytes_at(data, pos, N)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid namespace metadata"))
}

fn u16_at(data: &[u8], pos: &mut usize) -> Result<u16> {
    Ok(u16::from_be_bytes(array_at(data, pos)?))
}

fn u64_at(data: &[u8], pos: &mut usize) -> Result<u64> {
    Ok(u64::from_be_bytes(array_at(data, pos)?))
}

fn encode_namespaces(
    checkpoint: &[u8; DIGEST],
    machine: &[u8],
    r: &local::ExecuteRequest,
    snapshot: &Snapshot,
) -> Result<Vec<u8>> {
    let i = r.instruction.as_ref().context("missing instruction")?;
    let v = &snapshot.version;
    ensure!(
        i.desired.as_ref() == Some(v),
        "snapshot does not match instruction"
    );
    let t = v.target.as_ref().context("missing snapshot target")?;
    ensure!(
        machine.len() == 16
            && t.assignment_id.len() == 16
            && t.resource_id.len() == 16
            && v.content_sha256.len() == DIGEST
            && i.artifact_sha256.len() == DIGEST,
        "invalid namespace binding"
    );
    let mut sites = BTreeMap::<[u8; 16], ([u8; 32], [u8; 32])>::new();
    for route in snapshot.routes.values() {
        let namespace = (route.content_identity, route.namespace);
        ensure!(namespace.1.iter().any(|byte| *byte != 0), "empty namespace");
        if let Some(previous) = sites.insert(route.binding.site, namespace) {
            ensure!(previous == namespace, "conflicting site namespaces");
        }
    }
    ensure!(sites.len() <= MAX_NAMESPACES, "too many namespaces");
    let mut out = Vec::with_capacity(NAMESPACE_FIXED + sites.len() * NAMESPACE_ENTRY + DIGEST);
    out.extend_from_slice(NAMESPACE_MAGIC);
    out.extend_from_slice(checkpoint);
    out.extend_from_slice(machine);
    out.extend_from_slice(&t.assignment_id);
    out.extend_from_slice(&t.resource_id);
    out.extend_from_slice(&v.revision.to_be_bytes());
    out.extend_from_slice(&v.content_sha256);
    out.extend_from_slice(&i.artifact_sha256);
    out.extend_from_slice(&(sites.len() as u16).to_be_bytes());
    for (site, (identity, namespace)) in sites {
        out.extend_from_slice(&site);
        out.extend_from_slice(&identity);
        out.extend_from_slice(&namespace);
    }
    let digest: [u8; DIGEST] = Sha256::digest(&out).into();
    out.extend_from_slice(&digest);
    Ok(out)
}

fn decode_namespaces(
    data: &[u8],
    checkpoint: &[u8; DIGEST],
    machine: &[u8],
    r: &local::ExecuteRequest,
) -> Result<NamespaceMap> {
    ensure!(
        data.len() >= NAMESPACE_FIXED + DIGEST && data.len() <= MAX_NAMESPACE_FILE as usize,
        "invalid namespace metadata size"
    );
    let payload = &data[..data.len() - DIGEST];
    let digest: [u8; DIGEST] = Sha256::digest(payload).into();
    ensure!(
        digest.as_slice() == &data[data.len() - DIGEST..],
        "namespace metadata checksum"
    );
    let mut pos = 0;
    ensure!(
        &array_at::<8>(payload, &mut pos)? == NAMESPACE_MAGIC,
        "invalid namespace metadata magic"
    );
    ensure!(
        &array_at::<DIGEST>(payload, &mut pos)? == checkpoint,
        "namespace metadata checkpoint mismatch"
    );
    ensure!(
        bytes_at(payload, &mut pos, 16)? == machine,
        "namespace metadata machine mismatch"
    );
    let assignment = array_at::<16>(payload, &mut pos)?;
    let resource = array_at::<16>(payload, &mut pos)?;
    let revision = u64_at(payload, &mut pos)?;
    let content = array_at::<DIGEST>(payload, &mut pos)?;
    let artifact = array_at::<DIGEST>(payload, &mut pos)?;
    let count = usize::from(u16_at(payload, &mut pos)?);
    ensure!(count <= MAX_NAMESPACES, "too many namespaces");
    ensure!(
        payload.len() == NAMESPACE_FIXED + count * NAMESPACE_ENTRY,
        "namespace metadata length"
    );
    let i = r.instruction.as_ref().context("missing instruction")?;
    let v = i.desired.as_ref().context("missing version")?;
    let t = v.target.as_ref().context("missing target")?;
    ensure!(
        t.module == pb::Module::Cdn as i32
            && machine.len() == 16
            && assignment.as_slice() == t.assignment_id
            && resource.as_slice() == t.resource_id
            && revision == v.revision
            && content.as_slice() == v.content_sha256
            && artifact.as_slice() == i.artifact_sha256,
        "namespace metadata binding mismatch"
    );
    let mut routes = HashMap::with_capacity(count);
    for _ in 0..count {
        let site = array_at::<16>(payload, &mut pos)?;
        let identity = array_at::<DIGEST>(payload, &mut pos)?;
        let namespace = array_at::<DIGEST>(payload, &mut pos)?;
        ensure!(namespace.iter().any(|byte| *byte != 0), "empty namespace");
        ensure!(
            routes.insert(site, (identity, namespace)).is_none(),
            "duplicate site namespace"
        );
    }
    ensure!(pos == payload.len(), "trailing namespace metadata");
    Ok(NamespaceMap { routes })
}

fn load_namespaces(
    cfg: &Config,
    checkpoint: &[u8],
    request: &local::ExecuteRequest,
) -> Result<NamespaceMap> {
    let data = read_private_exact(&cfg.dir.join("namespaces.bin"), MAX_NAMESPACE_FILE)?;
    let digest: [u8; DIGEST] = Sha256::digest(checkpoint).into();
    decode_namespaces(&data, &digest, &cfg.machine, request)
}

fn random_namespace() -> Result<[u8; 32]> {
    loop {
        let mut namespace = [0u8; 32];
        openssl::rand::rand_bytes(&mut namespace)?;
        if namespace.iter().any(|byte| *byte != 0) {
            return Ok(namespace);
        }
    }
}
pub struct Runtime {
    pub h3_listeners: AtomicUsize,
    pub probed_revision: AtomicU64,
    pub cache: crate::cache::Cache,
    pub cfg: Config,
    pub current: ArcSwapOption<Snapshot>,
    pub last: Mutex<Option<local::ExecuteRequest>>,
    pub receipt: ArcSwapOption<pb::Result>,
    pub draining: AtomicBool,
    pub inflight: AtomicU64,
    prefetch_token: [u8; 32],
}

fn load_route(
    cfg: &Config,
    local: &HashSet<IpAddr>,
    s: &artifact::Site,
    previous: Option<&Snapshot>,
    recovered: Option<&NamespaceMap>,
) -> Result<Route> {
    let binding = Binding {
        project: s.project_id.as_slice().try_into()?,
        site: s.id.as_slice().try_into()?,
        entitlement: s.entitlement_id.as_slice().try_into()?,
    };
    ensure!(
        s.revision > 0
            && s.certificate_sha256.len() == 32
            && s.cache_namespace.len() == 16
            && s.public_cache_ttl_seconds <= 3600,
        "bad site identity"
    );
    ensure!(
        s.origins_ref.is_empty() && s.rules_ref.is_empty(),
        "unsupported resource"
    );
    ensure!(s.waf_ref.len() <= 256 << 10, "WAF policy too large");
    ensure!(
        s.sealed_certificate_ref.len() <= 512 << 10,
        "certificate material too large"
    );
    let waf = if s.waf_ref.is_empty() {
        None
    } else {
        let policy = crate::waf::Policy::decode(&s.waf_ref)?;
        policy.validate_geo(&cfg.geo)?;
        Some(policy)
    };
    ensure!(
        !s.verified_hosts.is_empty()
            && s.verified_hosts.len() <= 16
            && s.denied_paths.len() <= 64
            && s.denied_paths
                .iter()
                .all(|p| p.len() <= 1024 && valid_path(p)),
        "invalid policy"
    );
    let mut purges = Vec::with_capacity(s.purges.len());
    ensure!(s.purges.len() <= 256, "too many purge rules");
    for rule in &s.purges {
        ensure!(
            rule.generation > 0
                && rule.path.starts_with('/')
                && rule.path.len() <= 1024
                && !rule.path.contains('*')
                && valid_path(&rule.path),
            "invalid purge rule"
        );
        purges.push(PurgeRule {
            generation: rule.generation,
            path: rule.path.clone(),
            prefix: rule.prefix,
        });
    }
    let mut prefetches = Vec::with_capacity(s.prefetches.len());
    let mut prefetch_paths = 0usize;
    ensure!(s.prefetches.len() <= 16, "too many prefetch rules");
    for rule in &s.prefetches {
        ensure!(
            rule.job_id.len() == 16
                && rule.generation > 0
                && rule.deadline_unix_ms > 0
                && !rule.paths.is_empty(),
            "invalid prefetch rule"
        );
        prefetch_paths = prefetch_paths.saturating_add(rule.paths.len());
        ensure!(prefetch_paths <= 512, "too many prefetch paths");
        for path in &rule.paths {
            ensure!(
                path.starts_with('/')
                    && path.len() <= 2048
                    && !path.contains('*')
                    && !path.chars().any(|c| c.is_whitespace() || c.is_control())
                    && valid_path(path),
                "invalid prefetch path"
            );
        }
        prefetches.push(PrefetchRule {
            job_id: rule.job_id.clone(),
            paths: rule.paths.clone(),
            deadline_unix_ms: rule.deadline_unix_ms,
        });
    }
    let raw_origins: Vec<&artifact::CdnOrigin> = if s.origins.is_empty() {
        match s.backend.as_ref() {
            Some(Backend::HttpOrigin(origin)) => vec![origin],
            None => Vec::new(),
        }
    } else {
        if let Some(Backend::HttpOrigin(legacy)) = &s.backend {
            ensure!(legacy == &s.origins[0], "conflicting primary origin");
        }
        s.origins.iter().collect()
    };
    ensure!(
        !raw_origins.is_empty() && raw_origins.len() <= 8,
        "invalid origin count"
    );
    let mut origins = Vec::with_capacity(raw_origins.len());
    for o in &raw_origins {
        let address = addr(&o.address, o.port)?;
        ensure!(
            (cfg.origins.is_empty() || cfg.origins.contains(&address))
                && cfg
                    .listeners
                    .iter()
                    .all(|l| crate::origin::allowed(address, *l, local))
                && crate::origin::valid_name(&o.host)
                && (!o.http3 || !o.tls_name.is_empty())
                && (o.tls_name.is_empty() || crate::origin::valid_name(&o.tls_name))
                && o.weight <= 1000,
            "origin not allowed"
        );
        origins.push(OriginRoute {
            quic: o.http3.then(Arc::default),
            address,
            host: o.host.clone(),
            tls_name: o.tls_name.clone(),
            weight: o.weight.max(1),
        });
    }
    let directory = cfg.dir.join("certs");
    private_dir(&directory)?;
    let id = hex::encode(&s.certificate_sha256);
    let chain = X509::stack_from_pem(&read_private(
        &directory.join(format!("{id}.crt")),
        128 << 10,
    )?)?;
    let leaf = chain.first().context("missing leaf")?;
    let key = PKey::private_key_from_pem(&read_private(
        &directory.join(format!("{id}.key")),
        32 << 10,
    )?)?;
    let now_unix = now_ms() / 1000;
    let now = Asn1Time::from_unix(now_unix)?;
    ensure!(
        leaf.digest(MessageDigest::sha256())?.as_ref() == s.certificate_sha256
            && leaf.public_key()?.public_eq(&key)
            && leaf.not_before() <= now
            && leaf.not_after() > now,
        "invalid certificate"
    );
    for pair in chain.windows(2) {
        let issuer = pair[1].public_key()?;
        ensure!(
            pair[0].verify(&issuer)? && pair[1].not_before() <= now && pair[1].not_after() > now,
            "broken certificate chain"
        );
    }
    let names = leaf.subject_alt_names().context("missing DNS SAN")?;
    for name in &s.verified_hosts {
        ensure!(
            dns_name(name)
                && names
                    .iter()
                    .filter_map(|x| x.dnsname())
                    .any(|san| san.eq_ignore_ascii_case(name)),
            "certificate name mismatch"
        );
    }
    let mut end = leaf.not_after();
    for cert in &chain[1..] {
        if cert.not_after() < end {
            end = cert.not_after();
        }
    }
    let delta = now.diff(end)?;
    let certificate_end = (now_unix + i64::from(delta.days) * 86400 + i64::from(delta.secs)) * 1000;
    let expires = match s.serve_until_ms {
        0 => certificate_end,
        until if until > now_ms() => until.min(certificate_end),
        _ => bail!("expired site authorization"),
    };
    // All content-affecting inputs plus the operator's explicit purge generation.
    let mut hash = Sha256::new();
    hash.update(binding.project);
    hash.update(binding.site);
    hash.update(binding.entitlement);
    hash.update(&s.cache_namespace);
    for origin in &raw_origins {
        hash.update(origin.encode_to_vec());
    }
    hash.update(s.public_cache_ttl_seconds.to_be_bytes());
    for path in &s.denied_paths {
        hash.update((path.len() as u64).to_be_bytes());
        hash.update(path);
    }
    // Purges affect only the matching path's derived namespace. Including
    // them in this identity would invalidate every object on the site.
    hash.update((s.waf_ref.len() as u64).to_be_bytes());
    hash.update(&s.waf_ref);
    for host in &s.verified_hosts {
        hash.update((host.len() as u64).to_be_bytes());
        hash.update(host);
    }
    let content_identity: [u8; 32] = hash.finalize().into();
    // Reuse only across consecutive compatible releases or a verified copy
    // of the committed snapshot. Replaying an older namespace after a purge
    // must never make its retired entries readable.
    let namespace = if let Some(active) = previous
        .and_then(|snapshot| snapshot.route(&s.verified_hosts[0]))
        .filter(|old| old.content_identity == content_identity)
    {
        active.namespace
    } else if let Some(namespace) =
        recovered.and_then(|map| map.lookup(&binding.site, &content_identity))
    {
        namespace
    } else {
        random_namespace()?
    };
    Ok(Route {
        binding,
        chain,
        key,
        origin_health: (0..origins.len())
            .map(|_| OriginHealth::default())
            .collect(),
        origins,
        next_origin: AtomicUsize::new(0),
        group: u64::from_be_bytes(namespace[..8].try_into()?),
        ttl: s.public_cache_ttl_seconds,
        content_identity,
        namespace,
        denied: s.denied_paths.clone(),
        purges,
        prefetches,
        waf,
        fingerprint: s.certificate_sha256.clone(),
        expires,
    })
}

fn decode_receipt(checkpoint: &[u8], raw: &[u8]) -> Option<pb::Result> {
    let (digest, data) = raw.split_at_checked(DIGEST)?;
    if digest
        != Sha256::new()
            .chain_update(checkpoint)
            .chain_update(data)
            .finalize()
            .as_slice()
    {
        return None;
    }
    let result = pb::Result::decode(data).ok()?;
    let req = local::ExecuteRequest::decode(checkpoint).ok()?;
    let instruction = req.instruction?;
    (result.state == pb::ResultState::Verified as i32
        && result.receipt_id.len() == 16
        && result.operation_id == instruction.operation_id
        && result.requested == instruction.desired
        && result.active == result.requested
        && result.executed_under_epoch == req.session_epoch
        && result.coordinator_epoch == instruction.coordinator_epoch
        && result.evidence_sha256 == result.requested.as_ref()?.content_sha256)
        .then_some(result)
}

impl Runtime {
    pub fn h3_ready(&self) -> bool {
        self.h3_listeners.load(Ordering::Acquire) == self.cfg.listeners.len()
    }

    pub fn open(cfg: Config) -> Result<Self> {
        let mut active = None;
        let mut last = None;
        let mut receipt = None;
        let path = cfg.dir.join("current.pb");
        if path.try_exists()? {
            let checkpoint = read_private(&path, 8192)?;
            let r = local::ExecuteRequest::decode(checkpoint.as_slice())?;
            let i = r.instruction.as_ref().context("bad checkpoint")?;
            ensure!(
                i.desired.as_ref().and_then(|v| v.target.as_ref()).is_some(),
                "bad checkpoint"
            );
            let recovered = match fs::symlink_metadata(cfg.dir.join("namespaces.bin")) {
                Ok(_) => match load_namespaces(&cfg, &checkpoint, &r) {
                    Ok(map) => map,
                    Err(_) => {
                        eprintln!("stored CDN cache namespaces unavailable");
                        NamespaceMap::default()
                    }
                },
                Err(error) if error.kind() == ErrorKind::NotFound => NamespaceMap::default(),
                Err(_) => {
                    eprintln!("stored CDN cache namespaces unavailable");
                    NamespaceMap::default()
                }
            };
            // An expired or unavailable certificate must not block a new deployment.
            match Self::load_with(&cfg, &r, true, None, Some(&recovered)) {
                Ok(snapshot) => active = Some(Arc::new(snapshot)),
                Err(_) => eprintln!("stored CDN version unavailable, waiting for a valid release"),
            }
            if let Ok(raw) = read_private_exact(&cfg.dir.join("receipt.pb"), 128 << 10) {
                receipt = decode_receipt(&checkpoint, &raw).map(Arc::new);
            }
            last = Some(r);
        }
        let cache = crate::cache::Cache::new();
        let limits = active.as_ref().and_then(|s| s.limits.as_ref());
        if cache.configure(&cfg, limits).is_err() {
            eprintln!("stored CDN cache limits unavailable, waiting for a valid release");
            active = None;
        }
        let mut prefetch_token = [0u8; 32];
        openssl::rand::rand_bytes(&mut prefetch_token)?;
        Ok(Self {
            cfg,
            cache,
            h3_listeners: AtomicUsize::new(0),
            probed_revision: AtomicU64::new(0),
            current: ArcSwapOption::from(active),
            last: Mutex::new(last),
            receipt: ArcSwapOption::from(receipt),
            draining: AtomicBool::new(false),
            inflight: AtomicU64::new(0),
            prefetch_token,
        })
    }

    pub fn prefetch_token(&self) -> String {
        hex::encode(self.prefetch_token)
    }

    pub fn matches_prefetch_token(&self, value: &str) -> bool {
        let Some(candidate) = hex::decode(value)
            .ok()
            .filter(|v| v.len() == self.prefetch_token.len())
        else {
            return false;
        };
        candidate
            .iter()
            .zip(self.prefetch_token)
            .fold(0u8, |difference, (left, right)| difference | (left ^ right))
            == 0
    }

    pub fn load(
        cfg: &Config,
        req: &local::ExecuteRequest,
        recover: bool,
        previous: Option<&Snapshot>,
    ) -> Result<Snapshot> {
        Self::load_with(cfg, req, recover, previous, None)
    }

    fn load_with(
        cfg: &Config,
        req: &local::ExecuteRequest,
        recover: bool,
        previous: Option<&Snapshot>,
        recovered: Option<&NamespaceMap>,
    ) -> Result<Snapshot> {
        let i = req.instruction.as_ref().context("missing instruction")?;
        let v = i.desired.as_ref().context("missing version")?;
        let t = v.target.as_ref().context("missing target")?;
        ensure!(
            t.module == pb::Module::Cdn as i32
                && t.assignment_id.len() == 16
                && t.resource_id.len() == 16
                && req.schema_version == SCHEMA
                && req.session_epoch > 0
                && i.operation_id.len() == 16
                && i.job_id.len() == 16
                && i.coordinator_epoch > 0
                && i.artifact_id.len() == 16
                && i.phase == pb::Phase::Apply as i32
                && i.full_snapshot
                && i.base_revision == 0
                && i.routing.is_none()
                && v.revision > 0
                && i.artifact_sha256.len() == 32
                && req.local_handle == i.artifact_sha256,
            "invalid instruction"
        );
        let dir = cfg.dir.join("artifacts");
        private_dir(&dir)?;
        let raw = read_private(&dir.join(hex::encode(&req.local_handle)), MAX_MANIFEST)?;
        ensure!(
            Sha256::digest(&raw)[..] == req.local_handle,
            "artifact mismatch"
        );
        let m = artifact::Manifest::decode(raw.as_slice())?;
        // v1 only admits the pinned Go producer's strict field ordering. Comparing the
        // wire form rejects unknown fields/oneof variants discarded by prost.
        ensure!(
            m.encode_to_vec() == raw
                && m.desired.as_ref() == Some(v)
                && m.machine_id == cfg.machine
                && m.schema_version == SCHEMA,
            "manifest mismatch"
        );
        let ms = now_ms();
        ensure!(
            m.expires_at_ms > ms && (recover || i.execute_before_unix > ms / 1000),
            "expired"
        );
        let Some(Payload::Cdn(plan)) = m.payload else {
            bail!("incorrect payload")
        };
        ensure!(
            Sha256::digest(plan.encode_to_vec())[..] == v.content_sha256
                && plan.removed_site_ids.is_empty()
                && plan.platform_baseline_ref.is_empty(),
            "unsupported plan"
        );
        validate_listeners(cfg, &plan.listeners)?;
        ensure!(plan.sites.len() <= 128, "too many sites");
        let mut seen = HashSet::new();
        let mut names = HashSet::new();
        let mut routes = HashMap::new();
        let mut degraded = false;
        let local = crate::origin::local_addresses()?;
        for s in &plan.sites {
            // Check ownership across the entire manifest, even for sites that
            // will be unavailable after a cold restart.
            ensure!(seen.insert(&s.id), "duplicate site");
            for host in &s.verified_hosts {
                ensure!(
                    names.len() < 256 && names.insert(host),
                    "duplicate host or limit exceeded"
                );
            }
            let route = match load_route(cfg, &local, s, previous, recovered) {
                Ok(route) => Arc::new(route),
                Err(_) if recover => {
                    degraded = true;
                    eprintln!("stored CDN site {} unavailable", hex::encode(&s.id));
                    continue;
                }
                Err(err) => return Err(err),
            };
            for host in &s.verified_hosts {
                routes.insert(host.clone(), route.clone());
            }
        }
        let deadline = Instant::now()
            .checked_add(Duration::from_millis((m.expires_at_ms - ms) as u64))
            .context("invalid lifetime")?;
        let quic = cfg
            .http3
            .then(|| crate::http3::config(&routes))
            .transpose()?
            .map(Arc::new);
        Ok(Snapshot {
            quic,
            limits: plan.cache_limits,
            version: v.clone(),
            routes,
            degraded,
            expiry: m.expires_at_ms,
            deadline,
        })
    }
    pub fn persist_verified(
        &self,
        r: &local::ExecuteRequest,
        snapshot: &Snapshot,
        result: &pb::Result,
    ) -> Result<()> {
        let checkpoint = r.encode_to_vec();
        let data = result.encode_to_vec();
        let mut raw = Sha256::new()
            .chain_update(&checkpoint)
            .chain_update(&data)
            .finalize()
            .to_vec();
        raw.extend(data);
        ensure!(
            raw.len() <= 128 << 10 && decode_receipt(&checkpoint, &raw).is_some(),
            "invalid CDN receipt"
        );
        // Publish the sidecar first, then commit current.pb. Recovery never
        // reports an uncommitted response against another instruction.
        write_private_atomic(&self.cfg.dir, "receipt.pb", &raw)?;
        self.persist(r, snapshot)?;
        self.receipt.store(Some(Arc::new(result.clone())));
        Ok(())
    }
    pub fn persist(&self, r: &local::ExecuteRequest, snapshot: &Snapshot) -> Result<()> {
        let checkpoint = r.encode_to_vec();
        let digest: [u8; DIGEST] = Sha256::digest(&checkpoint).into();
        let namespaces = encode_namespaces(&digest, &self.cfg.machine, r, snapshot)?;
        // Leave the committed checkpoint unchanged if either write fails. A
        // namespace file ahead of the checkpoint cannot match it and is ignored.
        write_private_atomic(&self.cfg.dir, "namespaces.bin", &namespaces)?;
        write_private_atomic(&self.cfg.dir, "current.pb", &checkpoint)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::{
        bn::BigNum,
        ec::{EcGroup, EcKey},
        nid::Nid,
        x509::{X509NameBuilder, extension::SubjectAlternativeName},
    };
    use std::{
        os::unix::fs::{DirBuilderExt, MetadataExt},
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);
    const MACHINE: [u8; 16] = [0x11; 16];
    const SITE: [u8; 16] = [0x21; 16];
    const PROJECT: [u8; 16] = [0x31; 16];
    const ENTITLEMENT: [u8; 16] = [0x41; 16];

    struct TempState(PathBuf);
    impl TempState {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "edge-cdn-snapshot-{tag}-{}-{}",
                std::process::id(),
                NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            fs::DirBuilder::new()
                .mode(0o700)
                .create(path.join("certs"))
                .unwrap();
            fs::set_permissions(path.join("certs"), fs::Permissions::from_mode(0o700)).unwrap();
            fs::DirBuilder::new()
                .mode(0o700)
                .create(path.join("artifacts"))
                .unwrap();
            fs::set_permissions(path.join("artifacts"), fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
    }
    impl Drop for TempState {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_private(path: &Path, data: &[u8]) {
        fs::write(path, data).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn explicit_resource_limits_fence_machine_policy() {
        let mut cfg = config(&TempState::new("limits"));
        cfg.cache_bytes = Some(0);
        cfg.memory_bytes = Some(1 << 20);
        let mut policy = artifact::CdnCacheLimits {
            memory_mib: 1,
            disk_mib: 0,
        };
        assert!(crate::cache::Limits::resolve(&cfg, Some(&policy)).is_ok());
        policy.memory_mib = 2;
        assert!(crate::cache::Limits::resolve(&cfg, Some(&policy)).is_err());
        policy.memory_mib = 0;
        policy.disk_mib = 1;
        assert!(crate::cache::Limits::resolve(&cfg, Some(&policy)).is_err());
    }

    fn config(state: &TempState) -> Config {
        Config {
            dir: state.0.clone(),
            machine: MACHINE.to_vec(),
            listen: "127.0.0.1:18443".parse().unwrap(),
            listeners: vec!["127.0.0.1:18443".parse().unwrap()],
            origins: ["93.184.216.2:18092", "93.184.216.2:18093"]
                .into_iter()
                .map(|origin| origin.parse().unwrap())
                .collect(),
            access_log: false,
            http3: false,
            geo: Default::default(),
            cache_dir: None,
            memory_bytes: None,
            cache_bytes: None,
        }
    }

    fn certificate(state: &TempState) -> [u8; 32] {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec = EcKey::generate(&group).unwrap();
        let key = PKey::from_ec_key(ec).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "a.test").unwrap();
        let name = name.build();
        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
        builder.set_serial_number(&serial).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        let now = now_ms() / 1000;
        builder
            .set_not_before(&Asn1Time::from_unix(now - 60).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::from_unix(now + 3600).unwrap())
            .unwrap();
        let san = SubjectAlternativeName::new()
            .dns("a.test")
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(san).unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        let cert = builder.build();
        let fingerprint: [u8; 32] = cert
            .digest(MessageDigest::sha256())
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let id = hex::encode(fingerprint);
        write_private(
            &state.0.join("certs").join(format!("{id}.crt")),
            &cert.to_pem().unwrap(),
        );
        write_private(
            &state.0.join("certs").join(format!("{id}.key")),
            &key.private_key_to_pem_pkcs8().unwrap(),
        );
        fingerprint
    }

    fn identifier(tag: u8, revision: u64) -> Vec<u8> {
        let mut value = vec![tag; 16];
        value[8..].copy_from_slice(&revision.to_be_bytes());
        value
    }

    fn request(
        state: &TempState,
        fingerprint: &[u8; 32],
        revision: u64,
        cache_namespace: [u8; 16],
        origin_port: u32,
    ) -> local::ExecuteRequest {
        let listener = artifact::Listener {
            address: vec![127, 0, 0, 1],
            port: 18443,
            transport: artifact::listener::Transport::Tcp as i32,
            ipv6_only: false,
        };
        let site = artifact::Site {
            id: SITE.to_vec(),
            revision,
            verified_hosts: vec!["a.test".to_owned()],
            entitlement_id: ENTITLEMENT.to_vec(),
            cache_namespace: cache_namespace.to_vec(),
            project_id: PROJECT.to_vec(),
            backend: Some(artifact::site::Backend::HttpOrigin(artifact::CdnOrigin {
                address: vec![93, 184, 216, 2],
                port: origin_port,
                host: "origin.test".to_owned(),
                tls_name: String::new(),
                http3: false,
                weight: 1,
            })),
            certificate_sha256: fingerprint.to_vec(),
            public_cache_ttl_seconds: 60,
            ..Default::default()
        };
        let plan = artifact::CdnPlan {
            listeners: vec![listener],
            sites: vec![site],
            ..Default::default()
        };
        let content: [u8; 32] = Sha256::digest(plan.encode_to_vec()).into();
        let version = pb::Version {
            target: Some(pb::Target {
                module: pb::Module::Cdn as i32,
                resource_id: identifier(0x51, 0),
                assignment_id: identifier(0x61, 0),
            }),
            revision,
            content_sha256: content.to_vec(),
        };
        let now = now_ms();
        let manifest = artifact::Manifest {
            machine_id: MACHINE.to_vec(),
            desired: Some(version.clone()),
            schema_version: SCHEMA,
            expires_at_ms: now + 600_000,
            payload: Some(artifact::manifest::Payload::Cdn(plan)),
        };
        let raw = manifest.encode_to_vec();
        let encoded: [u8; 32] = Sha256::digest(&raw).into();
        write_private(&state.0.join("artifacts").join(hex::encode(encoded)), &raw);
        local::ExecuteRequest {
            instruction: Some(pb::Instruction {
                job_id: identifier(0x71, revision),
                coordinator_epoch: 1,
                phase: pb::Phase::Apply as i32,
                desired: Some(version),
                base_revision: 0,
                artifact_id: identifier(0x81, revision),
                artifact_sha256: encoded.to_vec(),
                execute_before_unix: now / 1000 + 600,
                full_snapshot: true,
                operation_id: identifier(0x91, revision),
                routing: None,
            }),
            session_epoch: 1,
            local_handle: encoded.to_vec(),
            schema_version: SCHEMA,
        }
    }

    fn namespace(runtime: &Runtime) -> [u8; 32] {
        runtime
            .current
            .load_full()
            .expect("active snapshot")
            .route("a.test")
            .expect("active route")
            .namespace
    }

    fn apply_and_persist(
        runtime: &Runtime,
        state: &TempState,
        fingerprint: &[u8; 32],
        revision: u64,
        cache_namespace: [u8; 16],
        origin_port: u32,
    ) -> [u8; 32] {
        let request = request(state, fingerprint, revision, cache_namespace, origin_port);
        let snapshot = Runtime::load(
            &runtime.cfg,
            &request,
            false,
            runtime.current.load_full().as_deref(),
        )
        .unwrap();
        let root = snapshot.route("a.test").unwrap().namespace;
        runtime.persist(&request, &snapshot).unwrap();
        root
    }

    #[test]
    fn receipt_recovery_is_bound_to_the_durable_request() {
        let state = TempState::new("receipt");
        let fingerprint = certificate(&state);
        let request = request(&state, &fingerprint, 1, [0xac; 16], 18092);
        let runtime = Runtime::open(config(&state)).unwrap();
        let snapshot = Runtime::load(&runtime.cfg, &request, false, None).unwrap();
        let instruction = request.instruction.as_ref().unwrap();
        let result = pb::Result {
            receipt_id: vec![8; 16],
            operation_id: instruction.operation_id.clone(),
            requested: instruction.desired.clone(),
            active: instruction.desired.clone(),
            state: pb::ResultState::Verified as i32,
            evidence_sha256: snapshot.version.content_sha256.clone(),
            executed_under_epoch: request.session_epoch,
            coordinator_epoch: instruction.coordinator_epoch,
            ..Default::default()
        };
        runtime
            .persist_verified(&request, &snapshot, &result)
            .unwrap();
        let reopened = Runtime::open(config(&state)).unwrap();
        assert_eq!(reopened.receipt.load_full().as_deref(), Some(&result));
        let mut different = request.clone();
        different.session_epoch += 1;
        let raw = fs::read(state.0.join("receipt.pb")).unwrap();
        assert!(decode_receipt(&different.encode_to_vec(), &raw).is_none());
        let mut damaged = raw;
        damaged[DIGEST] ^= 1;
        assert!(decode_receipt(&request.encode_to_vec(), &damaged).is_none());
    }

    #[tokio::test]
    async fn http3_checks_the_leaf_and_revalidates_live_routes_on_every_stream() {
        let state = TempState::new("http3");
        let mut cfg = config(&state);
        cfg.http3 = true;
        let r = request(&state, &certificate(&state), 1, [0xac; 16], 18092);
        let runtime = Arc::new(Runtime::open(cfg).unwrap());
        let snap = Runtime::load(&runtime.cfg, &r, false, None).unwrap();
        runtime.current.store(Some(Arc::new(snap)));
        tokio::time::timeout(Duration::from_secs(8), crate::http3::exercise(runtime))
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn site_authority_cannot_outlive_its_contract_or_certificate() {
        let state = TempState::new("site-expiry");
        let fingerprint = certificate(&state);
        let cfg = config(&state);
        let r = request(&state, &fingerprint, 1, [0xac; 16], 18092);
        let raw = fs::read(state.0.join("artifacts").join(hex::encode(r.local_handle))).unwrap();
        let manifest = artifact::Manifest::decode(raw.as_slice()).unwrap();
        let Some(artifact::manifest::Payload::Cdn(mut plan)) = manifest.payload else {
            panic!("missing CDN plan")
        };
        let site = &mut plan.sites[0];
        let certificate_end = load_route(&cfg, &HashSet::new(), site, None, None)
            .unwrap()
            .expires;
        site.serve_until_ms = now_ms() + 15000;
        assert_eq!(
            load_route(&cfg, &HashSet::new(), site, None, None)
                .unwrap()
                .expires,
            site.serve_until_ms
        );
        site.serve_until_ms = certificate_end + 10000;
        assert_eq!(
            load_route(&cfg, &HashSet::new(), site, None, None)
                .unwrap()
                .expires,
            certificate_end
        );
        site.serve_until_ms = now_ms() - 1;
        assert!(load_route(&cfg, &HashSet::new(), site, None, None).is_err());
    }

    #[test]
    fn multi_listener_requires_exact_authorized_set() {
        let state = TempState::new("listener-allocation");
        let mut cfg = config(&state);
        cfg.listeners.push("[::1]:18443".parse().unwrap());
        let tcp = artifact::listener::Transport::Tcp as i32;
        let a = artifact::Listener {
            address: vec![127, 0, 0, 1],
            port: 18443,
            transport: tcp,
            ipv6_only: false,
        };
        let b = artifact::Listener {
            address: std::net::Ipv6Addr::LOCALHOST.octets().to_vec(),
            ..a.clone()
        };
        assert!(validate_listeners(&cfg, std::slice::from_ref(&a)).is_err());
        assert!(validate_listeners(&cfg, &[a.clone(), a.clone()]).is_err());
        assert!(validate_listeners(&cfg, &[b, a]).is_ok());
    }

    #[test]
    fn wildcard_listener_matches_published_port_and_family() {
        let v4_pub: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let v6_pub: SocketAddr = "[2001:db8::10]:443".parse().unwrap();
        let wrong_port: SocketAddr = "198.51.100.10:8443".parse().unwrap();
        let v4_wild: SocketAddr = "0.0.0.0:443".parse().unwrap();
        let v6_wild: SocketAddr = "[::]:443".parse().unwrap();
        assert!(listener_matches(v4_wild, v4_pub));
        assert!(!listener_matches(v4_wild, v6_pub));
        assert!(!listener_matches(v4_wild, wrong_port));
        assert!(listener_matches(v6_wild, v4_pub));
        assert!(listener_matches(v6_wild, v6_pub));
        assert!(!listener_matches(v6_wild, wrong_port));
    }

    #[test]
    fn cold_restart_reuses_only_the_committed_namespace() {
        let state = TempState::new("restart");
        let fingerprint = certificate(&state);
        let runtime = Runtime::open(config(&state)).unwrap();
        let committed = apply_and_persist(&runtime, &state, &fingerprint, 1, [0xac; 16], 18092);
        drop(runtime);

        let reopened = Runtime::open(config(&state)).unwrap();
        assert_eq!(namespace(&reopened), committed);
        assert!(!reopened.current.load_full().unwrap().degraded);
        assert_eq!(
            fs::metadata(state.0.join("namespaces.bin")).unwrap().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(state.0.join("current.pb")).unwrap().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn restart_and_rollback_never_revive_a_retired_namespace() {
        let state = TempState::new("rollback");
        let fingerprint = certificate(&state);
        let runtime = Runtime::open(config(&state)).unwrap();
        let first = apply_and_persist(&runtime, &state, &fingerprint, 1, [0xac; 16], 18092);
        drop(runtime);

        let second_runtime = Runtime::open(config(&state)).unwrap();
        assert_eq!(namespace(&second_runtime), first);
        let changed = request(&state, &fingerprint, 2, [0xcd; 16], 18093);
        let second_snapshot = Runtime::load(
            &second_runtime.cfg,
            &changed,
            false,
            second_runtime.current.load_full().as_deref(),
        )
        .unwrap();
        let second = second_snapshot.route("a.test").unwrap().namespace;
        assert_ne!(second, first);
        second_runtime.persist(&changed, &second_snapshot).unwrap();
        drop(second_runtime);

        let second_restart = Runtime::open(config(&state)).unwrap();
        assert_eq!(namespace(&second_restart), second);
        let rollback_request = request(&state, &fingerprint, 3, [0xac; 16], 18092);
        let rollback_snapshot = Runtime::load(
            &second_restart.cfg,
            &rollback_request,
            false,
            second_restart.current.load_full().as_deref(),
        )
        .unwrap();
        let retired = rollback_snapshot.route("a.test").unwrap().namespace;
        assert_ne!(retired, first);
        assert_ne!(retired, second);
        second_restart
            .persist(&rollback_request, &rollback_snapshot)
            .unwrap();
        drop(second_restart);

        let rollback_restart = Runtime::open(config(&state)).unwrap();
        assert_eq!(namespace(&rollback_restart), retired);
        assert_ne!(namespace(&rollback_restart), first);
    }

    #[test]
    fn missing_corrupt_or_unsafe_namespace_metadata_fails_closed() {
        let state = TempState::new("metadata");
        let fingerprint = certificate(&state);
        let runtime = Runtime::open(config(&state)).unwrap();
        let committed = apply_and_persist(&runtime, &state, &fingerprint, 1, [0xac; 16], 18092);
        drop(runtime);
        let path = state.0.join("namespaces.bin");
        let valid = fs::read(&path).unwrap();

        fs::remove_file(&path).unwrap();
        let missing = Runtime::open(config(&state)).unwrap();
        assert_ne!(namespace(&missing), committed);
        drop(missing);
        write_private(&path, &valid);

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let unsafe_mode = Runtime::open(config(&state)).unwrap();
        assert_ne!(namespace(&unsafe_mode), committed);
        drop(unsafe_mode);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        let mut corrupt = valid.clone();
        corrupt[20] ^= 1;
        fs::write(&path, &corrupt).unwrap();
        let corrupted = Runtime::open(config(&state)).unwrap();
        assert_ne!(namespace(&corrupted), committed);
        drop(corrupted);

        let outside = state.0.join("outside");
        write_private(&outside, &valid);
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&outside, &path).unwrap();
        let linked = Runtime::open(config(&state)).unwrap();
        assert_ne!(namespace(&linked), committed);
    }

    #[test]
    fn purge_generation_invalidates_only_the_selected_cache_identity() {
        let namespace = [0x7a; 32];
        let rules = vec![
            PurgeRule {
                generation: 1,
                path: "/assets/".into(),
                prefix: true,
            },
            PurgeRule {
                generation: 2,
                path: "/index.html".into(),
                prefix: false,
            },
        ];
        let asset = purge_namespace(namespace, &rules, "/assets/app.js");
        let index = purge_namespace(namespace, &rules, "/index.html");
        assert_ne!(asset, namespace);
        assert_ne!(index, namespace);
        assert_ne!(asset, index);
        assert_eq!(
            purge_namespace(namespace, &rules, "/unrelated.txt"),
            namespace
        );
        assert_eq!(
            purge_namespace(namespace, &rules, "/assets/app.js?fresh=1"),
            asset
        );
        assert_eq!(purge_namespace(namespace, &rules, "/assets"), namespace);
    }

    #[test]
    fn weighted_origin_selection_skips_cooling_and_retries_through_outage() {
        let origins = vec![
            OriginRoute {
                quic: None,
                address: "127.0.0.1:18092".parse().unwrap(),
                host: "one.test".into(),
                tls_name: String::new(),
                weight: 1,
            },
            OriginRoute {
                quic: None,
                address: "127.0.0.1:18093".parse().unwrap(),
                host: "two.test".into(),
                tls_name: String::new(),
                weight: 2,
            },
        ];
        let health = vec![OriginHealth::default(), OriginHealth::default()];
        let next = AtomicUsize::new(0);
        let mut counts = [0; 2];
        for _ in 0..300 {
            let (index, _) = choose_origin(&origins, &health, &next, &[], 10).unwrap();
            counts[index] += 1;
        }
        assert_eq!(counts, [100, 200]);
        health[1].mark_failure(10);
        for _ in 0..20 {
            assert_eq!(
                choose_origin(&origins, &health, &next, &[], 11).unwrap().0,
                0
            );
        }
        assert_eq!(
            choose_origin(&origins, &health, &next, &[0], 11).unwrap().0,
            1
        );
        health[0].mark_failure(11);
        health[1].mark_failure(11);
        assert!(choose_origin(&origins, &health, &next, &[], 12).is_some());
        health[1].mark_success();
        assert!(health[1].available(12));
        assert_eq!(
            choose_origin(&origins, &health, &next, &[0], 12).unwrap().0,
            1
        );
    }

    #[test]
    fn stale_well_formed_namespace_metadata_fails_closed() {
        let state = TempState::new("stale-metadata");
        let fingerprint = certificate(&state);
        let runtime = Runtime::open(config(&state)).unwrap();
        let first = apply_and_persist(&runtime, &state, &fingerprint, 1, [0xac; 16], 18092);
        drop(runtime);
        let old_mapping = fs::read(state.0.join("namespaces.bin")).unwrap();

        let changed_runtime = Runtime::open(config(&state)).unwrap();
        let changed = request(&state, &fingerprint, 2, [0xcd; 16], 18093);
        let changed_snapshot = Runtime::load(
            &changed_runtime.cfg,
            &changed,
            false,
            changed_runtime.current.load_full().as_deref(),
        )
        .unwrap();
        let second = changed_snapshot.route("a.test").unwrap().namespace;
        changed_runtime
            .persist(&changed, &changed_snapshot)
            .unwrap();
        drop(changed_runtime);

        write_private(&state.0.join("namespaces.bin"), &old_mapping);
        let reopened = Runtime::open(config(&state)).unwrap();
        assert_ne!(namespace(&reopened), first);
        assert_ne!(namespace(&reopened), second);
    }
    #[test]
    fn prefetch_rules_are_bounded_and_bound_to_a_job() {
        let state = TempState::new("prefetch-validation");
        let fingerprint = certificate(&state);
        let cfg = config(&state);
        let r = request(&state, &fingerprint, 1, [0xac; 16], 18092);
        let raw = fs::read(state.0.join("artifacts").join(hex::encode(r.local_handle))).unwrap();
        let manifest = artifact::Manifest::decode(raw.as_slice()).unwrap();
        let Some(artifact::manifest::Payload::Cdn(mut plan)) = manifest.payload else {
            panic!("missing CDN plan")
        };
        let site = &mut plan.sites[0];
        site.prefetches = vec![artifact::PrefetchRule {
            job_id: vec![0x31; 16],
            generation: 1,
            paths: vec!["/index.html".into()],
            deadline_unix_ms: now_ms() + 60_000,
        }];
        let route = load_route(&cfg, &HashSet::new(), site, None, None).unwrap();
        assert_eq!(route.prefetches.len(), 1);
        assert_eq!(route.prefetches[0].paths, ["/index.html"]);
        site.prefetches[0].paths = vec!["/assets/*".into()];
        assert!(load_route(&cfg, &HashSet::new(), site, None, None).is_err());
    }

    #[test]
    fn empty_origin_allowlist_permits_public_and_blocks_private_origins() {
        let state = TempState::new("empty-origin-allowlist");
        let fingerprint = certificate(&state);
        let mut cfg = config(&state);
        cfg.listen = "0.0.0.0:443".parse().unwrap();
        cfg.origins.clear();
        let r = request(&state, &fingerprint, 1, [0xac; 16], 18092);
        let raw = fs::read(state.0.join("artifacts").join(hex::encode(r.local_handle))).unwrap();
        let manifest = artifact::Manifest::decode(raw.as_slice()).unwrap();
        let Some(artifact::manifest::Payload::Cdn(mut plan)) = manifest.payload else {
            panic!("missing CDN plan")
        };
        let site = &mut plan.sites[0];
        let local = HashSet::from(["93.184.216.3".parse().unwrap()]);
        assert!(load_route(&cfg, &local, site, None, None).is_ok());

        let set_origin_addr = |site: &mut artifact::Site, addr: &str| {
            if let Some(Backend::HttpOrigin(origin)) = site.backend.as_mut() {
                origin.address = addr.into();
            }
            for origin in &mut site.origins {
                origin.address = addr.into();
            }
        };

        for blocked in ["127.0.0.1", "10.0.0.1", "169.254.169.254", "93.184.216.3"] {
            set_origin_addr(site, blocked);
            assert!(
                load_route(&cfg, &local, site, None, None).is_err(),
                "{blocked}"
            );
        }

        cfg.origins.insert("93.184.216.99:443".parse().unwrap());
        set_origin_addr(site, "93.184.216.2");
        assert!(load_route(&cfg, &local, site, None, None).is_err());
    }
}
