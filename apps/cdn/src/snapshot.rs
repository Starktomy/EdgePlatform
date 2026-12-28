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
    collections::{HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::{IpAddr, SocketAddr},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub type Id = [u8; 16];
pub const SCHEMA: u32 = 1;
const MAX_MANIFEST: u64 = 4 << 20;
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
pub struct Route {
    pub binding: Binding,
    pub chain: Vec<X509>,
    pub key: PKey<Private>,
    pub origin: SocketAddr,
    pub host: String,
    pub tls_name: String,
    pub group: u64,
    pub ttl: u32,
    pub content_identity: [u8; 32],
    pub namespace: [u8; 32],
    pub denied: Vec<String>,
    pub fingerprint: Vec<u8>,
    pub expires: i64,
}
pub struct Snapshot {
    pub version: pb::Version,
    pub routes: HashMap<String, Arc<Route>>,
    pub degraded: bool,
    pub expiry: i64,
    pub deadline: Instant,
}
impl Snapshot {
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
pub struct Runtime {
    pub cfg: Config,
    pub current: ArcSwapOption<Snapshot>,
    pub last: Mutex<Option<local::ExecuteRequest>>,
    pub draining: AtomicBool,
    pub inflight: AtomicU64,
}

fn load_route(cfg: &Config, s: &artifact::Site, previous: Option<&Snapshot>) -> Result<Route> {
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
        s.origins_ref.is_empty()
            && s.rules_ref.is_empty()
            && s.waf_ref.is_empty()
            && s.sealed_certificate_ref.is_empty(),
        "unsupported resource"
    );
    ensure!(
        !s.verified_hosts.is_empty()
            && s.verified_hosts.len() <= 16
            && s.denied_paths.len() <= 64
            && s.denied_paths
                .iter()
                .all(|p| p.len() <= 1024 && valid_path(p)),
        "invalid policy"
    );
    let Some(Backend::HttpOrigin(o)) = &s.backend else {
        bail!("missing HTTP origin")
    };
    let origin = addr(&o.address, o.port)?;
    ensure!(
        cfg.origins.contains(&origin)
            && dns_name(&o.host)
            && (o.tls_name.is_empty() || dns_name(&o.tls_name)),
        "origin not allowed"
    );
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
    let expires = (now_unix + i64::from(delta.days) * 86400 + i64::from(delta.secs)) * 1000;
    // All content-affecting inputs plus the operator's explicit purge generation.
    let mut hash = Sha256::new();
    hash.update(binding.project);
    hash.update(binding.site);
    hash.update(binding.entitlement);
    hash.update(&s.cache_namespace);
    hash.update(o.encode_to_vec());
    hash.update(s.public_cache_ttl_seconds.to_be_bytes());
    for path in &s.denied_paths {
        hash.update((path.len() as u64).to_be_bytes());
        hash.update(path);
    }
    for host in &s.verified_hosts {
        hash.update((host.len() as u64).to_be_bytes());
        hash.update(host);
    }
    let content_identity: [u8; 32] = hash.finalize().into();
    // Reuse only across consecutive compatible releases. Replaying an older
    // namespace after a purge must never make its retired entries readable.
    let mut namespace = [0; 32];
    if let Some(active) = previous
        .and_then(|snapshot| snapshot.route(&s.verified_hosts[0]))
        .filter(|old| old.content_identity == content_identity)
    {
        namespace = active.namespace;
    } else {
        openssl::rand::rand_bytes(&mut namespace)?;
    }
    Ok(Route {
        binding,
        chain,
        key,
        origin,
        host: o.host.clone(),
        tls_name: o.tls_name.clone(),
        group: u64::from_be_bytes(namespace[..8].try_into()?),
        ttl: s.public_cache_ttl_seconds,
        content_identity,
        namespace,
        denied: s.denied_paths.clone(),
        fingerprint: s.certificate_sha256.clone(),
        expires,
    })
}

impl Runtime {
    pub fn open(cfg: Config) -> Result<Self> {
        let mut active = None;
        let mut last = None;
        let path = cfg.dir.join("current.pb");
        if path.try_exists()? {
            let r = local::ExecuteRequest::decode(read_private(&path, 8192)?.as_slice())?;
            let i = r.instruction.as_ref().context("bad checkpoint")?;
            ensure!(
                i.desired.as_ref().and_then(|v| v.target.as_ref()).is_some(),
                "bad checkpoint"
            );
            // An expired or unavailable certificate must not block a new deployment.
            match Self::load(&cfg, &r, true, None) {
                Ok(snapshot) => active = Some(Arc::new(snapshot)),
                Err(_) => eprintln!("stored CDN version unavailable, waiting for a valid release"),
            }
            last = Some(r);
        }
        Ok(Self {
            cfg,
            current: ArcSwapOption::from(active),
            last: Mutex::new(last),
            draining: AtomicBool::new(false),
            inflight: AtomicU64::new(0),
        })
    }

    pub fn load(
        cfg: &Config,
        req: &local::ExecuteRequest,
        recover: bool,
        previous: Option<&Snapshot>,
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
        let [l] = plan.listeners.as_slice() else {
            bail!("expected one listener")
        };
        ensure!(
            l.transport == artifact::listener::Transport::Tcp as i32
                && !l.ipv6_only
                && addr(&l.address, l.port)? == cfg.listen
                && plan.sites.len() <= 128,
            "unallocated listener"
        );
        let mut seen = HashSet::new();
        let mut names = HashSet::new();
        let mut routes = HashMap::new();
        let mut degraded = false;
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
            let route = match load_route(cfg, s, previous) {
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
        Ok(Snapshot {
            version: v.clone(),
            routes,
            degraded,
            expiry: m.expires_at_ms,
            deadline,
        })
    }
    pub fn persist(&self, r: &local::ExecuteRequest) -> Result<()> {
        let tmp = self.cfg.dir.join("next.pb");
        if tmp.try_exists()? {
            fs::remove_file(&tmp)?;
        }
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&r.encode_to_vec())?;
        f.sync_all()?;
        fs::rename(tmp, self.cfg.dir.join("current.pb"))?;
        File::open(&self.cfg.dir)?.sync_all()?;
        Ok(())
    }
}
