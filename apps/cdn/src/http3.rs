//! QUIC is a second downstream transport for the same Pingora application.
//! Every TLS handshake uses exactly one snapshot. The resulting identity
//! must still own the requested authority on each subsequent stream.
mod probe;
mod session;

pub(crate) use probe::check;

use crate::{
    proxy::{Cdn, Identity},
    snapshot::{Route, Runtime, Snapshot},
};
use anyhow::{Result, ensure};
use async_trait::async_trait;
use bytes::Bytes;
use pingora::{
    apps::HttpServerApp, protocols::http::ServerSession, proxy::HttpProxy, server::ShutdownWatch,
    services::background::BackgroundService,
};
use quinn::{
    Endpoint, ServerConfig,
    crypto::rustls::{HandshakeData, QuicServerConfig},
};
use rustls::{
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    server::ResolvesServerCertUsingSni,
    sign::CertifiedKey,
};
use std::{
    collections::HashMap,
    net::UdpSocket,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::{sync::Semaphore, task::JoinSet, time::timeout};

const HANDSHAKE: Duration = Duration::from_secs(5);
const HEADERS: Duration = Duration::from_secs(10);
static CONNECTIONS: Semaphore = Semaphore::const_new(512);
static STREAMS: Semaphore = Semaphore::const_new(1024);

#[derive(Debug)]
struct Certificates {
    keys: ResolvesServerCertUsingSni,
    expires: HashMap<String, i64>,
}
impl rustls::server::ResolvesServerCert for Certificates {
    fn resolve(&self, hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = hello.server_name()?.to_ascii_lowercase();
        if crate::snapshot::now_ms() >= *self.expires.get(&host)? {
            return None;
        }
        self.keys.resolve(hello)
    }
}

pub fn config(routes: &HashMap<String, Arc<Route>>) -> Result<ServerConfig> {
    let builder = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?;
    let mut names = Certificates {
        keys: ResolvesServerCertUsingSni::new(),
        expires: HashMap::new(),
    };
    for (host, route) in routes {
        let chain = route
            .chain
            .iter()
            .map(|c| c.to_der().map(CertificateDer::from))
            .collect::<Result<Vec<_>, _>>()?;
        let key = PrivatePkcs8KeyDer::from(route.key.private_key_to_pkcs8()?);
        let certified = CertifiedKey::from_der(chain, key.into(), builder.crypto_provider())?;
        names.keys.add(host, certified)?;
        names.expires.insert(host.clone(), route.expires);
    }
    let mut tls = builder
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(names));
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.send_tls13_tickets = 0;
    tls.max_early_data_size = 0;
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(64u32.into())
        .max_concurrent_uni_streams(8u32.into())
        .stream_receive_window((128u32 << 10).into())
        .receive_window((1u32 << 20).into())
        .send_window(2 << 20)
        .max_idle_timeout(Some(Duration::from_secs(30).try_into()?))
        .datagram_receive_buffer_size(None);
    let mut cfg = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    cfg.transport_config(Arc::new(transport))
        .migration(false)
        .max_incoming(128);
    Ok(cfg)
}

pub struct Service {
    pub socket: UdpSocket,
    pub state: Arc<Runtime>,
    pub proxy: Arc<HttpProxy<Cdn>>,
    pub guard: Arc<crate::security::Guard>,
}
#[async_trait]
impl BackgroundService for Service {
    async fn start(&self, mut stop: ShutdownWatch) {
        if let Err(e) = self.run(&mut stop).await {
            eprintln!("HTTP/3 listener failed: {e}");
            std::process::exit(1);
        }
    }
}

impl Service {
    async fn run(&self, stop: &mut ShutdownWatch) -> Result<()> {
        // No certificate is installed on the fallback configuration. A new
        // connection must pass the live snapshot check to enter accept_with.
        let endpoint = Endpoint::new(
            Default::default(),
            Some(config(&HashMap::new())?),
            self.socket.try_clone()?,
            Arc::new(quinn::TokioRuntime),
        )?;
        self.state.h3_ready.store(true, Ordering::Release);
        let mut tasks = JoinSet::new();
        loop {
            let incoming = tokio::select! {
                _ = stop.changed() => break,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
                incoming = endpoint.accept() => incoming.ok_or_else(|| anyhow::anyhow!("endpoint stopped"))?,
            };
            let Some(snapshot) = self.state.current.load_full().filter(|s| {
                s.live() && !s.routes.is_empty() && !self.state.draining.load(Ordering::Acquire)
            }) else {
                incoming.ignore();
                continue;
            };
            if self.guard.blocked(incoming.remote_address().ip()) {
                incoming.ignore();
                continue;
            }
            if !incoming.remote_address_validated() {
                let _ = incoming.retry();
                continue;
            }
            let Ok(slot) = CONNECTIONS.try_acquire() else {
                incoming.refuse();
                continue;
            };
            let proxy = self.proxy.clone();
            let guard = self.guard.clone();
            let local = self.state.cfg.listen;
            let watch = stop.clone();
            tasks.spawn(async move {
                let _slot = slot;
                let _ = serve(incoming, snapshot, proxy, guard, local, watch).await;
            });
        }
        self.state.h3_ready.store(false, Ordering::Release);
        let _ = timeout(Duration::from_secs(4), async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        endpoint.close(0u32.into(), b"shutdown");
        Ok(())
    }
}

async fn serve(
    incoming: quinn::Incoming,
    snapshot: Arc<Snapshot>,
    proxy: Arc<HttpProxy<Cdn>>,
    guard: Arc<crate::security::Guard>,
    local: std::net::SocketAddr,
    mut stop: ShutdownWatch,
) -> Result<()> {
    let cfg = snapshot
        .quic
        .clone()
        .ok_or_else(|| anyhow::anyhow!("HTTP/3 not configured"))?;
    let connection = timeout(HANDSHAKE, incoming.accept_with(cfg)?).await??;
    let handshake = connection
        .handshake_data()
        .and_then(|v| v.downcast::<HandshakeData>().ok())
        .ok_or_else(|| anyhow::anyhow!("missing TLS identity"))?;
    ensure!(
        handshake.protocol.as_deref() == Some(b"h3"),
        "unexpected ALPN"
    );
    let host = handshake
        .server_name
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("missing SNI"))?
        .to_ascii_lowercase();
    let binding = snapshot
        .route(&host)
        .ok_or_else(|| anyhow::anyhow!("expired SNI"))?
        .binding
        .clone();
    drop(snapshot);
    let identity = Identity { host, binding };
    let remote = connection.remote_address();
    let mut h3 = h3::server::builder()
        // Some clients lose the end-of-stream event when a reserved frame
        // follows the final headers or data on the first request.
        .send_grease(false)
        .max_field_section_size(32 * 1024)
        .build::<_, Bytes>(h3_quinn::Connection::new(connection.clone()))
        .await?;
    let mut requests = JoinSet::new();
    loop {
        let resolver = tokio::select! {
            _ = stop.changed() => {
                let _ = h3.shutdown(0).await;
                while requests.join_next().await.is_some() {}
                break;
            }
            Some(_) = requests.join_next(), if !requests.is_empty() => continue,
            resolver = h3.accept() => resolver,
        };
        let Ok(Some(resolver)) = resolver else { break };
        if guard.blocked(remote.ip()) {
            connection.close(0u32.into(), b"blocked");
            break;
        }
        let Ok(slot) = STREAMS.try_acquire() else {
            connection.close(
                h3::error::Code::H3_EXCESSIVE_LOAD.value().try_into()?,
                b"busy",
            );
            break;
        };
        let proxy = proxy.clone();
        let identity = identity.clone();
        let watch = stop.clone();
        requests.spawn(async move {
            let _slot = slot;
            let Ok(Ok((req, stream))) = timeout(HEADERS, resolver.resolve_request()).await else {
                return;
            };
            if let Some(session) =
                session::Downstream::open(req, stream, identity, remote, local).await
            {
                proxy
                    .process_new_http(ServerSession::new_custom(Box::new(session)), &watch)
                    .await;
            }
        });
    }
    // A client closing immediately after FIN must not cancel the last
    // stream's usage and log records. Bound the wait for stalled origins.
    let _ = timeout(Duration::from_secs(1), async {
        while requests.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

#[cfg(test)]
pub(crate) async fn exercise(state: Arc<Runtime>) -> Result<()> {
    use crate::{access::AccessLogger, metering::Metering, security::Guard};
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.set_nonblocking(true)?;
    let addr = socket.local_addr()?;
    let guard = Guard::new(state.cfg.dir.clone(), hex::encode(&state.cfg.machine));
    let cdn = Cdn::new(
        state.clone(),
        state.cache.clone(),
        Metering::open(&state.cfg.dir)?,
        AccessLogger::open(&state.cfg.dir)?,
        guard.clone(),
    );
    let service = Service {
        socket,
        state: state.clone(),
        proxy: Arc::new(pingora::proxy::http_proxy(&Default::default(), cdn)),
        guard,
    };
    let (stop, mut watch) = tokio::sync::watch::channel(false);
    let server = tokio::spawn(async move { service.run(&mut watch).await });
    while !state.h3_ready.load(Ordering::Acquire) {
        tokio::task::yield_now().await;
    }
    let snapshot = state.current.load_full().unwrap();
    check(addr, &snapshot).await?;
    let route = snapshot.route("a.test").unwrap();
    let endpoint = Endpoint::client("127.0.0.1:0".parse()?)?;
    let wrong = probe::client(vec![0; 32].into(), route.expires)?;
    ensure!(endpoint.connect_with(wrong, addr, "a.test")?.await.is_err());
    let cfg = probe::client(route.chain[0].to_der()?.into(), route.expires)?;
    let conn = endpoint.connect_with(cfg, addr, "a.test")?.await?;
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn)).await?;
    let driver = tokio::spawn(async move { driver.wait_idle().await });
    for (host, status) in [("wrong.test", 421), ("a.test", 405), ("a.test", 503)] {
        if status == 503 {
            state.current.store(None);
        }
        let req = http::Request::builder()
            .method("TRACE")
            .uri(format!("https://{host}/"))
            .body(())?;
        let mut stream = sender.send_request(req).await?;
        stream.finish().await?;
        assert_eq!(stream.recv_response().await?.status(), status);
        while stream.recv_data().await?.is_some() {}
    }
    drop(sender);
    driver.await?;
    stop.send(true)?;
    server.await??;
    ensure!(!state.h3_ready.load(Ordering::Acquire));
    Ok(())
}
