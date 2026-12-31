use crate::{
    local::{
        self,
        workload_server::{Workload, WorkloadServer},
    },
    pb,
    snapshot::{Route, Runtime, SCHEMA, Snapshot, now_ms},
};
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use openssl::{
    hash::MessageDigest,
    ssl::{SslConnector, SslMethod},
    x509::verify::X509VerifyFlags,
};
use pingora::{server::ShutdownWatch, services::background::BackgroundService};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{
    Request, Response, Status,
    transport::{Server, server::UdsConnectInfo},
};

pub struct Control {
    pub state: Arc<Runtime>,
    pub socket: std::os::unix::net::UnixListener,
}
#[async_trait]
impl BackgroundService for Control {
    async fn start(&self, mut stop: ShutdownWatch) {
        // A cold checkpoint verifies the artifact, not this process's
        // listeners. Hold readiness until every allocated socket is live.
        if let Some(snap) = self.state.current.load_full() {
            let state = self.state.clone();
            let mut shutdown = stop.clone();
            tokio::spawn(async move {
                loop {
                    let worker = state.clone();
                    let candidate = snap.clone();
                    let verified =
                        tokio::task::spawn_blocking(move || check_tls(&worker, &candidate)).await;
                    if !state
                        .current
                        .load()
                        .as_ref()
                        .is_some_and(|current| Arc::ptr_eq(current, &snap))
                    {
                        return;
                    }
                    if matches!(verified, Ok(Ok(()))) {
                        state
                            .probed_revision
                            .fetch_max(snap.version.revision, Ordering::Release);
                        return;
                    }
                    tokio::select! {_=shutdown.changed()=>return,_=tokio::time::sleep(Duration::from_secs(2))=>{}}
                }
            });
        }
        let socket =
            tokio::net::UnixListener::from_std(self.socket.try_clone().expect("control listener"))
                .expect("tokio listener");
        let worker = WorkloadServer::new(self.state.clone()).max_decoding_message_size(8192);
        if Server::builder()
            .concurrency_limit_per_connection(8)
            .add_service(worker)
            .serve_with_incoming_shutdown(UnixListenerStream::new(socket), async move {
                let _ = stop.changed().await;
            })
            .await
            .is_err()
        {
            eprintln!("edge-cdn control server stopped");
            std::process::exit(1);
        }
    }
}

fn local_request<T>(r: Request<T>) -> Result<T, Status> {
    let uid = r
        .extensions()
        .get::<UdsConnectInfo>()
        .and_then(|c| c.peer_cred.as_ref())
        .map(|peer| peer.uid());
    if uid != Some(rustix::process::geteuid().as_raw()) {
        return Err(Status::permission_denied("untrusted local peer"));
    }
    Ok(r.into_inner())
}

// Pin every host to the exact provisioned leaf. No request is forwarded to
// the origin by a control probe, and the probe cannot dial a remote address.
fn check_tls(state: &Runtime, snap: &Snapshot) -> Result<()> {
    let until = Instant::now() + Duration::from_secs(10);
    for listener in &state.cfg.listeners {
        for (name, route) in &snap.routes {
            ensure!(Instant::now() < until, "probe deadline");
            let timeout = Duration::from_secs(2);
            let tcp = TcpStream::connect_timeout(listener, timeout)?;
            tcp.set_read_timeout(Some(timeout))?;
            tcp.set_write_timeout(Some(timeout))?;
            let mut ctx = SslConnector::builder(SslMethod::tls())?;
            ctx.cert_store_mut().add_cert(route.chain[0].clone())?;
            ctx.cert_store_mut()
                .set_flags(X509VerifyFlags::PARTIAL_CHAIN)?;
            ctx.set_alpn_protos(b"\x02h2")?;
            let stream = ctx.build().connect(name, tcp)?;
            ensure!(
                stream.ssl().selected_alpn_protocol() == Some(&b"h2"[..]),
                "HTTP/2 ALPN unavailable"
            );
            let cert = stream
                .ssl()
                .peer_certificate()
                .ok_or_else(|| anyhow::anyhow!("no leaf"))?;
            ensure!(
                cert.digest(MessageDigest::sha256())?.as_ref() == route.fingerprint,
                "unexpected certificate"
            );
        }
        if state.cfg.http3 && !snap.routes.is_empty() {
            ensure!(state.h3_ready(), "HTTP/3 listener not ready");
            // All callers run check_tls on a Tokio blocking worker. Keep the
            // same deadline across TCP and UDP, including all configured names.
            tokio::runtime::Handle::try_current()?.block_on(async {
                tokio::time::timeout_at(until.into(), crate::http3::check(*listener, snap)).await
            })??;
        }
    }
    Ok(())
}

fn prefetch_response(state: &Runtime, route: &Route, host: &str, path: &str) -> Result<bool> {
    let timeout = Duration::from_secs(2);
    let tcp = TcpStream::connect_timeout(&state.cfg.listen, timeout)?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    let mut ctx = SslConnector::builder(SslMethod::tls())?;
    ctx.cert_store_mut().add_cert(route.chain[0].clone())?;
    ctx.cert_store_mut()
        .set_flags(X509VerifyFlags::PARTIAL_CHAIN)?;
    let mut stream = ctx.build().connect(host, tcp)?;
    let token = state.prefetch_token();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nAccept: */*\r\nX-Edge-Internal-Prefetch: {token}\r\n\r\n"
    )?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut status = String::new();
    ensure!(
        reader.read_line(&mut status)? > 0 && status.len() <= 128,
        "missing response status"
    );
    let mut fields = status.split_ascii_whitespace();
    ensure!(
        fields
            .next()
            .is_some_and(|value| value.starts_with("HTTP/")),
        "invalid response status"
    );
    let code: u16 = fields.next().context("missing response status")?.parse()?;
    ensure!(
        (200..300).contains(&code),
        "prefetch received non-success status"
    );
    let mut headers = 0usize;
    let mut cache_hit = false;
    let mut length = None;
    loop {
        let mut line = String::new();
        ensure!(
            reader.read_line(&mut line)? > 0,
            "truncated response headers"
        );
        headers += line.len();
        ensure!(headers <= 64 << 10, "response headers too large");
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("x-edge-cache") {
                cache_hit = value.trim() == "HIT";
            } else if name.eq_ignore_ascii_case("content-length") {
                ensure!(length.is_none(), "ambiguous prefetch length");
                length = Some(value.trim().parse::<usize>()?);
            }
        }
    }
    // Only complete fixed-length responses are cacheable. A TLS peer may
    // finish the HTTP message without closing the underlying socket.
    let mut remaining = length.context("missing prefetch content length")?;
    ensure!(remaining <= 256 << 20, "prefetch response too large");
    let mut buffer = [0u8; 16 << 10];
    while remaining > 0 {
        let count = remaining.min(buffer.len());
        reader.read_exact(&mut buffer[..count])?;
        remaining -= count;
    }
    Ok(cache_hit)
}

fn prefetch_request(state: &Runtime, route: &Route, host: &str, path: &str) -> Result<()> {
    prefetch_response(state, route, host, path)?;
    ensure!(
        prefetch_response(state, route, host, path)?,
        "prefetch response was not cached"
    );
    Ok(())
}

fn prefetch(state: &Runtime, snapshot: &Snapshot) -> Vec<pb::PrefetchResult> {
    let mut sites = BTreeMap::<[u8; 16], (Vec<&str>, &Route)>::new();
    for (host, route) in &snapshot.routes {
        sites
            .entry(route.binding.site)
            .or_insert_with(|| (Vec::new(), route.as_ref()))
            .0
            .push(host);
    }
    let started = Instant::now();
    let mut results = Vec::new();
    for (_, (mut hosts, route)) in sites {
        hosts.sort_unstable();
        for rule in &route.prefetches {
            let mut completed = now_ms() < rule.deadline_unix_ms;
            'hosts: for host in &hosts {
                for path in &rule.paths {
                    if !completed
                        || now_ms() >= rule.deadline_unix_ms
                        || started.elapsed() >= Duration::from_secs(30)
                    {
                        completed = false;
                        break 'hosts;
                    }
                    if let Err(error) = prefetch_request(state, route, host, path) {
                        eprintln!("CDN prefetch failed: {error}");
                        completed = false;
                        break 'hosts;
                    }
                }
            }
            results.push(pb::PrefetchResult {
                job_id: rule.job_id.clone(),
                completed,
                error_code: if completed {
                    String::new()
                } else if now_ms() >= rule.deadline_unix_ms
                    || started.elapsed() >= Duration::from_secs(30)
                {
                    "prefetch_timeout".into()
                } else {
                    "prefetch_failed".into()
                },
            });
        }
    }
    results
}

impl Runtime {
    fn apply(
        &self,
        r: local::ExecuteRequest,
        receipt: Vec<u8>,
    ) -> Result<pb::Result, &'static str> {
        let mut guard = self.last.lock().map_err(|_| "state_unavailable")?;
        let i = r.instruction.as_ref().ok_or("missing_instruction")?;
        let v = i.desired.as_ref().ok_or("missing_version")?;
        if let Some(previous) = guard.as_ref() {
            let old = previous.instruction.as_ref().ok_or("bad_checkpoint")?;
            let prior = old.desired.as_ref().ok_or("bad_checkpoint")?;
            if r.session_epoch < previous.session_epoch
                || v.target != prior.target
                || v.revision < prior.revision
                || (v.revision == prior.revision
                    && (v != prior || i.artifact_sha256 != old.artifact_sha256))
                || (i.operation_id == old.operation_id && i != old)
            {
                return Err("stale_or_conflicting_version");
            }
        }
        let next = Arc::new(
            Self::load(&self.cfg, &r, false, self.current.load_full().as_deref()).map_err(
                |error| {
                    eprintln!("invalid CDN snapshot: {error:#}");
                    "invalid_cdn_snapshot"
                },
            )?,
        );
        if now_ms() / 1000 >= i.execute_before_unix || !next.live() {
            return Err("expired_snapshot");
        }
        self.cache
            .configure(&self.cfg, next.limits.as_ref())
            .map_err(|_| "cache_limits_unavailable")?;
        let previous = self.current.swap(Some(next.clone()));
        let draining = self.draining.swap(false, Ordering::AcqRel);
        let outcome = check_tls(self, &next)
            .map_err(|_| "tls_probe_failed")
            .and_then(|_| {
                if now_ms() / 1000 >= i.execute_before_unix || !next.live() {
                    return Err("expired_snapshot");
                }
                let results = prefetch(self, &next);
                if now_ms() / 1000 >= i.execute_before_unix || !next.live() {
                    return Err("expired_snapshot");
                }
                let result = pb::Result {
                    receipt_id: receipt,
                    operation_id: i.operation_id.clone(),
                    requested: i.desired.clone(),
                    active: Some(next.version.clone()),
                    executed_under_epoch: r.session_epoch,
                    coordinator_epoch: i.coordinator_epoch,
                    state: pb::ResultState::Verified as i32,
                    evidence_sha256: next.version.content_sha256.clone(),
                    prefetches: results,
                    ..Default::default()
                };
                self.persist_verified(&r, &next, &result)
                    .map_err(|_| "checkpoint_failed")?;
                Ok(result)
            });
        if outcome.is_err() {
            let prior = previous.as_ref().and_then(|s| s.limits.as_ref());
            if self.cache.configure(&self.cfg, prior).is_err() {
                self.draining.store(true, Ordering::Release);
                self.current.store(previous);
                return Err("cache_restore_failed");
            }
            self.current.store(previous);
            self.draining.store(draining, Ordering::Release);
        } else {
            self.probed_revision
                .store(next.version.revision, Ordering::Release);
            *guard = Some(r);
        }
        outcome
    }
    fn health(&self) -> pb::Health {
        let snapshot = self.current.load_full();
        let ready = snapshot.as_ref().is_some_and(|s| {
            self.probed_revision.load(Ordering::Acquire) == s.version.revision
                && !s.degraded
                && s.live()
                && !s.routes.is_empty()
                && s.routes.values().all(|r| r.expires > now_ms())
        }) && !self.draining.load(Ordering::Acquire)
            && (!self.cfg.http3 || self.h3_ready());
        pb::Health {
            cdn_cache: Some(self.cache.stats()),
            active: snapshot.map(|s| s.version.clone()),
            ready,
            reason_code: if ready {
                String::new()
            } else {
                "not_serving".into()
            },
            last_probe_unix_ms: 0,
            ..Default::default()
        }
    }
}

#[tonic::async_trait]
impl Workload for Arc<Runtime> {
    async fn describe(
        &self,
        r: Request<local::DescribeRequest>,
    ) -> Result<Response<local::Capabilities>, Status> {
        local_request(r)?;
        let mut features = vec![
            "cdn_https_v1".into(),
            "http2".into(),
            "tls".into(),
            "origin_http3".into(),
        ];
        for addr in &self.cfg.listeners {
            features.push(format!("cdn_bind_{addr}"));
        }
        if self.cfg.listeners.len() > 1 {
            features.push("cdn_multi_listener".into())
        }
        if self.h3_ready() {
            features.push("http3".into())
        }
        if self.cache.memory_enabled() {
            features.push("cache_memory".into())
        }
        if self.cache.disk_enabled() {
            features.push("cache_disk".into())
        }
        Ok(Response::new(local::Capabilities {
            module: pb::Module::Cdn as i32,
            build_id: env!("CARGO_PKG_VERSION").into(),
            features,
            schema_versions: vec![SCHEMA],
        }))
    }
    async fn execute(
        &self,
        r: Request<local::ExecuteRequest>,
    ) -> Result<Response<pb::Result>, Status> {
        let r = local_request(r)?;
        let i = r
            .instruction
            .clone()
            .ok_or_else(|| Status::invalid_argument("missing instruction"))?;
        let mut receipt = vec![0; 16];
        openssl::rand::rand_bytes(&mut receipt)
            .map_err(|_| Status::internal("receipt generation failed"))?;
        let epoch = r.session_epoch;
        let state = self.clone();
        let success_receipt = receipt.clone();
        let outcome = tokio::task::spawn_blocking(move || state.apply(r, success_receipt))
            .await
            .map_err(|_| Status::internal("apply failed"))?;
        let result = outcome.unwrap_or_else(|code| pb::Result {
            receipt_id: receipt,
            operation_id: i.operation_id,
            requested: i.desired,
            active: self.health().active,
            executed_under_epoch: epoch,
            coordinator_epoch: i.coordinator_epoch,
            state: pb::ResultState::Failed as i32,
            error_code: code.to_owned(),
            ..Default::default()
        });
        Ok(Response::new(result))
    }
    async fn status(
        &self,
        r: Request<local::StatusRequest>,
    ) -> Result<Response<local::StatusResponse>, Status> {
        let r = local_request(r)?;
        let health = self.health();
        if health.active.as_ref().is_some_and(|a| a.target != r.target) {
            return Err(Status::not_found("target"));
        }
        let recovery_results = self
            .receipt
            .load_full()
            .filter(|receipt| {
                receipt
                    .active
                    .as_ref()
                    .is_some_and(|active| active.target == r.target)
                    && receipt.active == health.active
            })
            .map(|receipt| vec![(*receipt).clone()])
            .unwrap_or_default();
        Ok(Response::new(local::StatusResponse {
            recovery_results,
            health: Some(health),
            active_connections: self.inflight.load(Ordering::Relaxed),
            ..Default::default()
        }))
    }
    async fn probe(
        &self,
        r: Request<local::ProbeRequest>,
    ) -> Result<Response<local::ProbeResult>, Status> {
        let r = local_request(r)?;
        let mut health = self.health();
        let snap = self
            .current
            .load_full()
            .filter(|s| Some(&s.version) == r.expected.as_ref())
            .ok_or_else(|| Status::failed_precondition("version mismatch"))?;
        let state = self.clone();
        let probe = snap.clone();
        if !health.ready
            || tokio::task::spawn_blocking(move || check_tls(&state, &probe))
                .await
                .map_err(|_| Status::internal("probe failed"))?
                .is_err()
        {
            return Err(Status::unavailable("listener not ready"));
        }
        health.last_probe_unix_ms = now_ms();
        Ok(Response::new(local::ProbeResult {
            health: Some(health),
            evidence_sha256: snap.version.content_sha256.clone(),
            ..Default::default()
        }))
    }
    async fn drain(
        &self,
        r: Request<local::DrainRequest>,
    ) -> Result<Response<local::DrainState>, Status> {
        let r = local_request(r)?;
        let state = self.clone();
        tokio::task::spawn_blocking(move || {
            let _lock = state
                .last
                .lock()
                .map_err(|_| Status::internal("state unavailable"))?;
            if r.operation_id.len() != 16
                || !state
                    .current
                    .load()
                    .as_ref()
                    .is_some_and(|s| s.version.target == r.target)
            {
                return Err(Status::invalid_argument("unknown target"));
            }
            state.draining.store(true, Ordering::Release);
            Ok(Response::new(local::DrainState {
                accepting: false,
                remaining_connections: state.inflight.load(Ordering::Relaxed),
                usage_flushed: false,
            }))
        })
        .await
        .map_err(|_| Status::internal("drain failed"))?
    }
}
