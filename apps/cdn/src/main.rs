#![forbid(unsafe_code)]

mod access;
mod cache;
mod control;
mod disk;
mod health;
mod http3;
mod metering;
mod origin;
mod proxy;
mod security;
mod snapshot;
mod waf;

#[allow(dead_code, clippy::all)]
mod wire {
    pub mod access {
        pub mod v1 {
            tonic::include_proto!("edge.access.v1");
        }
    }
    pub mod artifact {
        pub mod v1 {
            tonic::include_proto!("edge.artifact.v1");
        }
    }
    pub mod control {
        pub mod v1 {
            tonic::include_proto!("edge.control.v1");
        }
    }
    pub mod local {
        pub mod v1 {
            tonic::include_proto!("edge.local.v1");
        }
    }
}
use anyhow::{Context, Result, bail, ensure};
use openssl::ssl::{Ssl, SslOptions, SslSessionCacheMode};
use pingora::{
    listeners::tls::TlsSettings,
    server::{Server, configuration::ServerConf},
    services::background::background_service,
};
use std::{
    collections::HashSet,
    env,
    fs::{self, File},
    net::SocketAddr,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::PathBuf,
    sync::Arc,
};
use wire::{artifact::v1 as artifact, control::v1 as pb, local::v1 as local};

fn verify_ingest_socket(path: &std::path::Path) -> Result<()> {
    let metadata = path.symlink_metadata()?;
    ensure!(
        metadata.file_type().is_socket()
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.permissions().mode() & 0o777 == 0o600,
        "unsafe ingest socket"
    );
    Ok(())
}

struct Config {
    dir: PathBuf,
    machine: Vec<u8>,
    listen: SocketAddr,
    origins: HashSet<SocketAddr>,
    access_log: bool,
    http3: bool,
    geo: waf::geo::Databases,
    cache_dir: Option<PathBuf>,
    memory_bytes: Option<u64>,
    cache_bytes: Option<u64>,
}

fn config() -> Result<Config> {
    let mut args = env::args().skip(1);
    let (mut dir, mut machine, mut listen) = (None, None, None);
    let mut origins = HashSet::new();
    let mut access_log = false;
    let mut http3 = false;
    let (mut geo, mut asn) = (None, None);
    let mut cache_dir = None;
    let mut memory_bytes = None;
    let mut cache_bytes = None;
    while let Some(flag) = args.next() {
        if flag == "--http3" && !http3 {
            http3 = true;
            continue;
        }
        if flag == "--access-log" && !access_log {
            access_log = true;
            continue;
        }
        let value = args.next().context(
            "expected --state DIR --machine HEX --listen IP:PORT --allow-origin IP:PORT ...",
        )?;
        match flag.as_str() {
            "--geo-mmdb" if geo.is_none() => geo = Some(PathBuf::from(value)),
            "--asn-mmdb" if asn.is_none() => asn = Some(PathBuf::from(value)),
            "--state" if dir.is_none() => dir = Some(PathBuf::from(value)),
            "--machine" if machine.is_none() => machine = Some(hex::decode(value)?),
            "--listen" if listen.is_none() => listen = Some(value.parse::<SocketAddr>()?),
            "--cache-dir" if cache_dir.is_none() => cache_dir = Some(PathBuf::from(value)),
            "--memory-cache-bytes" if memory_bytes.is_none() => {
                memory_bytes = Some(
                    value
                        .parse::<u64>()
                        .context("invalid --memory-cache-bytes")?,
                )
            }
            "--disk-cache-bytes" | "--cache-bytes" if cache_bytes.is_none() => {
                cache_bytes = Some(value.parse::<u64>().context("invalid --cache-bytes")?)
            }
            "--allow-origin" => {
                origins.insert(value.parse::<SocketAddr>()?);
            }
            _ => bail!("invalid or duplicate option"),
        }
    }
    let listen = listen.context("missing --listen")?;
    let machine = machine.context("missing --machine")?;
    ensure!(
        machine.len() == 16
            && listen.port() > 0
            && !listen.ip().is_unspecified()
            && !listen.ip().is_multicast(),
        "invalid machine or listener"
    );
    let local = origin::local_addresses()?;
    ensure!(
        !origins.is_empty() && origins.iter().all(|a| origin::allowed(*a, listen, &local)),
        "provide an explicit allowlist of non-local public origin IPs and ports"
    );
    ensure!(
        memory_bytes.is_none_or(|n| n <= cache::MAX_MEMORY_BYTES),
        "memory cache must be between 0 and 4 GiB"
    );
    ensure!(
        cache_bytes
            .is_none_or(|n| n == 0 || (cache::MIN_DISK_BYTES..=cache::MAX_DISK_BYTES).contains(&n)),
        "disk cache must be zero or between 1 MiB and 16 GiB"
    );
    Ok(Config {
        dir: dir.context("missing --state")?,
        machine,
        listen,
        origins,
        access_log,
        http3,
        geo: waf::geo::Databases::load(geo, asn)?,
        cache_dir,
        memory_bytes,
        cache_bytes,
    })
}

fn main() -> Result<()> {
    let _ = rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);
    let cfg = config()?;
    snapshot::private_dir(&cfg.dir)?;
    let _lock = File::open(&cfg.dir)?;
    _lock.try_lock().context("worker state busy")?;
    let path = cfg.dir.join("worker.sock");
    if let Ok(m) = path.symlink_metadata() {
        ensure!(
            m.file_type().is_socket() && m.uid() == rustix::process::geteuid().as_raw(),
            "unsafe socket path"
        );
        fs::remove_file(&path)?;
    }
    let socket = std::os::unix::net::UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    socket.set_nonblocking(true)?;
    let listen = cfg.listen.to_string();
    let meter = metering::Metering::open(&cfg.dir)?;
    let state = Arc::new(snapshot::Runtime::open(cfg)?);
    let access = access::AccessLogger::open(&state.cfg.dir)?;
    let mut srv = Server::new_with_opt_and_conf(
        None,
        ServerConf {
            threads: std::thread::available_parallelism().map_or(1, |n| n.get().min(8)),
            grace_period_seconds: Some(1),
            graceful_shutdown_timeout_seconds: Some(5),
            ..Default::default()
        },
    );
    srv.bootstrap();
    let mut tls = TlsSettings::with_callbacks(Box::new(proxy::Certificates {
        state: state.clone(),
        index: Ssl::new_ex_index()?,
    }))?;
    tls.set_options(SslOptions::NO_TICKET | SslOptions::NO_RENEGOTIATION);
    tls.set_session_cache_mode(SslSessionCacheMode::OFF);
    tls.enable_h2();
    let guard = security::Guard::new(state.cfg.dir.clone(), hex::encode(&state.cfg.machine));
    srv.add_service(background_service(
        "security-filter",
        security::Watch(guard.clone()),
    ));
    let cdn = proxy::Cdn::new(
        state.clone(),
        state.cache.clone(),
        meter.clone(),
        access.clone(),
        guard.clone(),
    );
    if state.cfg.http3 {
        let socket =
            std::net::UdpSocket::bind(state.cfg.listen).context("bind HTTP/3 UDP listener")?;
        socket.set_nonblocking(true)?;
        srv.add_service(background_service(
            "edge-cdn-http3",
            http3::Service {
                socket,
                state: state.clone(),
                proxy: Arc::new(pingora::proxy::http_proxy(&srv.configuration, cdn.clone())),
                guard,
            },
        ));
    }
    let mut http = pingora::proxy::http_proxy_service(&srv.configuration, cdn);
    http.add_tls_with_settings(&listen, None, tls);
    srv.add_service(http);
    srv.add_service(background_service(
        "edge-cdn-control",
        control::Control {
            state: state.clone(),
            socket,
        },
    ));
    srv.add_service(background_service(
        "edge-cdn-origin-health",
        health::OriginProbes {
            state: state.clone(),
        },
    ));
    srv.add_service(background_service(
        "edge-cdn-metering",
        metering::MeteringService { meter },
    ));
    srv.add_service(background_service(
        "edge-cdn-access-log",
        access::AccessLoggerService { logger: access },
    ));
    srv.run_forever()
}
