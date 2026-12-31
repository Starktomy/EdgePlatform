//! An explicit, authenticated upstream transport. A pool belongs to one
//! immutable origin in one site, never to an authority supplied by a client.
use super::{Cdn, MAX_RESPONSE, Request, inspect_response, reject};
use crate::snapshot::OriginRoute;
use anyhow::{Context, Result, ensure};
use bytes::{Buf, Bytes};
use h3::error::Code;
use http::{Method, Version};
use pingora::{
    Error, ErrorType,
    http::ResponseHeader,
    proxy::{ProxyHttp, Session},
};
use quinn::{
    ClientConfig, Endpoint,
    crypto::rustls::{HandshakeData, QuicClientConfig},
};
use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{sync::Mutex, time::timeout};

type Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
type Stream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
const IO: Duration = Duration::from_secs(30);
const HOP: [&str; 9] = [
    "connection",
    "proxy-connection",
    "transfer-encoding",
    "keep-alive",
    "upgrade",
    "te",
    "trailer",
    "proxy-authenticate",
    "proxy-authorization",
];
fn config() -> Result<ClientConfig> {
    static CONFIG: OnceLock<ClientConfig> = OnceLock::new();
    if let Some(config) = CONFIG.get() {
        return Ok(config.clone());
    }
    let file = std::env::var_os("SSL_CERT_FILE")
        .unwrap_or_else(|| "/etc/ssl/certs/ca-certificates.crt".into());
    let mut roots = rustls::RootCertStore::empty();
    for cert in openssl::x509::X509::stack_from_pem(&std::fs::read(file)?)? {
        let _ = roots.add(cert.to_der()?.into());
    }
    ensure!(!roots.is_empty(), "empty trust store");
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.enable_early_data = false;
    let mut cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_idle_timeout(Some(IO.try_into()?))
        .max_concurrent_bidi_streams(0u32.into())
        .max_concurrent_uni_streams(8u32.into())
        .datagram_receive_buffer_size(None)
        .stream_receive_window((256u32 << 10).into())
        .receive_window((4u32 << 20).into())
        .send_window(2 << 20);
    cfg.transport_config(Arc::new(transport));
    let _ = CONFIG.set(cfg.clone());
    Ok(cfg)
}

struct Peer {
    _endpoint: Endpoint,
    connection: quinn::Connection,
    sender: Sender,
}
#[derive(Default)]
pub struct Pool(Mutex<Option<Peer>>);

struct UpstreamStream {
    inner: Stream,
    send_finished: bool,
    recv_finished: bool,
}

impl UpstreamStream {
    fn new(inner: Stream) -> Self {
        Self {
            inner,
            send_finished: false,
            recv_finished: false,
        }
    }
}

impl Drop for UpstreamStream {
    fn drop(&mut self) {
        if !self.send_finished {
            self.inner.stop_stream(Code::H3_REQUEST_CANCELLED);
        }
        if !self.recv_finished {
            self.inner.stop_sending(Code::H3_REQUEST_CANCELLED);
        }
    }
}

async fn evict_peer(pool: &Option<Arc<Pool>>, failed_id: usize) {
    let Some(pool) = pool else { return };
    // Retire only this pool entry. Closing the connection here also resets
    // unrelated downloads multiplexed on the same QUIC connection.
    let mut guard = pool.0.lock().await;
    if guard
        .as_ref()
        .is_some_and(|peer| peer.connection.stable_id() == failed_id)
    {
        guard.take();
    }
}

async fn sender(o: &OriginRoute) -> Result<(Sender, usize)> {
    let pool = o.quic.as_ref().context("not an HTTP/3 origin")?;
    // A cold origin needs one handshake, even when many requests arrive
    // together. The caller bounds the entire wait, including this lock.
    let mut guard = pool.0.lock().await;
    if let Some(peer) = guard.as_ref()
        && peer.connection.close_reason().is_none()
    {
        return Ok((peer.sender.clone(), peer.connection.stable_id()));
    }
    let cfg = tokio::task::spawn_blocking(config).await??;
    let bind = if o.address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let endpoint = Endpoint::client(bind.parse()?)?;
    let connection = endpoint.connect_with(cfg, o.address, &o.tls_name)?.await?;
    let alpn_ok = connection
        .handshake_data()
        .and_then(|v| v.downcast::<HandshakeData>().ok())
        .is_some_and(|h| h.protocol.as_deref() == Some(b"h3"));
    if !alpn_ok {
        connection.close(0u32.into(), b"alpn");
        anyhow::bail!("unexpected ALPN from HTTP/3 origin");
    }
    let (mut driver, tx) = h3::client::builder()
        .send_grease(false)
        .max_field_section_size(64 * 1024)
        .build::<_, _, Bytes>(h3_quinn::Connection::new(connection.clone()))
        .await?;
    tokio::spawn(async move {
        driver.wait_idle().await;
    });
    let id = connection.stable_id();
    *guard = Some(Peer {
        _endpoint: endpoint,
        connection,
        sender: tx.clone(),
    });
    Ok((tx, id))
}
pub async fn healthy(o: &OriginRoute) -> bool {
    let run = async {
        let (mut tx, id) = sender(o).await?;
        let req = http::Request::get(format!("https://{}/", o.host))
            .header("user-agent", "edge-cdn-health/1")
            .header("accept", "*/*")
            .body(())?;
        let res = async {
            let mut stream = UpstreamStream::new(tx.send_request(req).await?);
            stream.inner.finish().await?;
            stream.send_finished = true;
            let response = stream.inner.recv_response().await?;
            // Only headers were consumed. Drop cancels any response body.
            Ok::<_, anyhow::Error>((200..500).contains(&response.status().as_u16()))
        }
        .await;
        if res.is_err() {
            evict_peer(&o.quic, id).await;
        }
        res
    };
    matches!(timeout(Duration::from_secs(4), run).await, Ok(Ok(true)))
}
fn length(h: &http::HeaderMap) -> Result<Option<u64>> {
    let mut values = h.get_all("content-length").iter();
    let Some(raw) = values.next() else {
        return Ok(None);
    };
    ensure!(values.next().is_none() && raw.as_bytes().iter().all(u8::is_ascii_digit));
    Ok(Some(raw.to_str()?.parse()?))
}
fn upstream_error() -> Box<Error> {
    Error::new_up(ErrorType::ReadError)
}
impl Cdn {
    pub(super) async fn dispatch_h3(
        &self,
        s: &mut Session,
        c: &mut Request,
    ) -> pingora::Result<bool> {
        let route = c.route.clone().ok_or_else(upstream_error)?;
        loop {
            let now = crate::snapshot::now_ms().max(0) as u64;
            let Some((i, origin)) = route.choose_origin(&c.excluded_origins, now) else {
                return reject(s, 502).await;
            };
            if origin.quic.is_none() {
                c.selected_tcp = Some(i);
                return Ok(false);
            }
            c.origin_index = Some(i);
            c.origin = Some(origin.clone());
            // A failed handshake has not sent any request. It is always safe
            // to choose another configured peer at this point.
            let Ok(Ok((mut tx, peer_id))) = timeout(Duration::from_secs(5), sender(origin)).await
            else {
                route.mark_origin_failure(i, now);
                c.excluded_origins.push(i);
                continue;
            };
            let mut req = s.req_header().clone();
            let target = req
                .uri
                .path_and_query()
                .map_or("/", |v| v.as_str())
                .to_owned();
            let mut nominated = Vec::new();
            for value in req.headers.get_all("connection") {
                let Ok(raw) = value.to_str() else {
                    return reject(s, 400).await;
                };
                nominated.extend(
                    raw.split(',')
                        .map(|v| v.trim().to_owned())
                        .filter(|v| !v.is_empty()),
                );
            }
            if nominated.iter().any(|k| {
                matches!(
                    k.to_ascii_lowercase().as_str(),
                    "content-length" | "transfer-encoding"
                )
            }) {
                return reject(s, 400).await;
            }
            for name in nominated {
                req.remove_header(name.as_str());
            }
            for name in HOP {
                req.remove_header(name);
            }
            self.upstream_request_filter(s, &mut req, c).await?;
            req.remove_header("host");
            if req.headers.contains_key("expect") {
                return reject(s, 417).await;
            }
            let Ok(expected) = length(&req.headers) else {
                return reject(s, 400).await;
            };
            let mut parts = req.as_owned_parts();
            parts.uri = http::Uri::builder()
                .scheme("https")
                .authority(origin.host.as_str())
                .path_and_query(target)
                .build()
                .map_err(|_| upstream_error())?;
            parts.version = Version::HTTP_3;
            let request = http::Request::from_parts(parts, ());
            let result = timeout(IO, tx.send_request(request)).await;
            let Ok(Ok(raw_stream)) = result else {
                route.mark_origin_failure(i, now);
                evict_peer(&origin.quic, peer_id).await;
                if s.req_header().method.is_safe() && s.is_body_empty() {
                    c.excluded_origins.push(i);
                    continue;
                }
                return reject(s, 502).await;
            };
            let mut stream = UpstreamStream::new(raw_stream);
            let mut sent = 0u64;
            let mut buffered = s.as_ref().get_retry_buffer();
            loop {
                let next = if buffered.is_some() {
                    buffered.take()
                } else if s.is_body_done() {
                    None
                } else {
                    s.read_request_body().await?
                };
                let Some(chunk) = next else { break };
                sent = sent.saturating_add(chunk.len() as u64);
                if expected.is_some_and(|n| sent > n) {
                    return reject(s, 400).await;
                }
                if !matches!(timeout(IO, stream.inner.send_data(chunk)).await, Ok(Ok(()))) {
                    return reject(s, 502).await;
                }
            }
            if expected.is_some_and(|n| sent != n) {
                return reject(s, 400).await;
            }
            let receive = async {
                stream.inner.finish().await?;
                stream.send_finished = true;
                let response = stream.inner.recv_response().await?;
                ensure!(!response.status().is_informational());
                let headers = response.headers();
                ensure!(!HOP.iter().any(|k| headers.contains_key(*k)));
                let length = length(headers)?;
                Ok::<_, anyhow::Error>((response, length))
            };
            let Ok(Ok((response, len))) = timeout(IO, receive).await else {
                route.mark_origin_failure(i, now);
                evict_peer(&origin.quic, peer_id).await;
                if sent == 0 && s.req_header().method.is_safe() {
                    c.excluded_origins.push(i);
                    continue;
                }
                return reject(s, 502).await;
            };
            let mut head = ResponseHeader::from(response.into_parts().0);
            head.set_version(Version::HTTP_11);
            if head.status.as_u16() == 204 {
                head.remove_header("content-length");
            }
            if head.status == 304 && c.revalidate.is_some() {
                if self.serve_revalidated(s, c, &head).await? {
                    return Ok(true);
                }
                continue;
            }
            let no_body =
                s.req_header().method == Method::HEAD || matches!(head.status.as_u16(), 204 | 304);
            let strict = c.crs.as_ref().is_some_and(|tx| tx.profile.strict());
            if strict {
                let result = timeout(IO, collect(&mut stream.inner, len, no_body)).await;
                let body = match result {
                    Ok(Ok(data)) => {
                        stream.recv_finished = true;
                        data
                    }
                    Ok(Err(413)) => {
                        if let Some(tx) = c.crs.take() {
                            tx.profile.outcome(&mut c.waf_hits, 413);
                        }
                        return reject(s, 413).await;
                    }
                    _ => return reject(s, 502).await,
                };
                if let Some(code) = inspect_response(c, &head, body.clone()).await {
                    return reject(s, code).await;
                }
                if !no_body {
                    head.insert_header("Content-Length", body.len().to_string())?;
                }
                self.response_filter(s, &mut head, c).await?;
                if let Some(fill) = c.fill.as_mut()
                    && !fill.push(&body)
                {
                    c.fill = None
                }
                s.write_response_header(Box::new(head), body.is_empty())
                    .await?;
                if !body.is_empty() {
                    s.write_response_body(Some(body), true).await?;
                }
                return Ok(true);
            }
            if len.is_none() && !no_body && s.req_header().version == Version::HTTP_11 {
                head.insert_header("Transfer-Encoding", "chunked")?;
            }
            self.response_filter(s, &mut head, c).await?;
            s.write_response_header(Box::new(head), no_body).await?;
            if no_body {
                // Do not leave a non-conforming origin streaming unused data.
                return Ok(true);
            }
            let mut received = 0u64;
            loop {
                let Ok(Ok(data)) = timeout(IO, stream.inner.recv_data()).await else {
                    return Err(upstream_error());
                };
                let Some(mut data) = data else { break };
                let n = data.remaining();
                received = received.saturating_add(n as u64);
                if len.is_some_and(|v| received > v) {
                    return Err(upstream_error());
                }
                let mut chunk = Some(data.copy_to_bytes(n));
                if let Some(delay) = self.response_body_filter(s, &mut chunk, false, c)? {
                    tokio::time::sleep(delay).await;
                }
                s.write_response_body(chunk, false).await?;
                self.record_delivery(s, c, false);
            }
            if len.is_some_and(|v| v != received)
                || !matches!(
                    timeout(IO, stream.inner.recv_trailers()).await,
                    Ok(Ok(None))
                )
            {
                return Err(upstream_error());
            }
            stream.recv_finished = true;
            s.write_response_body(None, true).await?;
            return Ok(true);
        }
    }
}

async fn collect(stream: &mut Stream, len: Option<u64>, empty: bool) -> Result<Bytes, u16> {
    if !empty && len.is_some_and(|v| v > MAX_RESPONSE as u64) {
        return Err(413);
    }
    let mut bytes = Vec::new();
    while let Some(mut data) = stream.recv_data().await.map_err(|_| 502u16)? {
        let n = data.remaining();
        if n > MAX_RESPONSE - bytes.len() {
            return Err(413);
        }
        bytes.extend_from_slice(&data.copy_to_bytes(n));
    }
    if (empty && !bytes.is_empty())
        || (!empty && len.is_some_and(|v| v != bytes.len() as u64))
        || stream.recv_trailers().await.map_err(|_| 502u16)?.is_some()
    {
        return Err(502);
    }
    Ok(Bytes::from(bytes))
}
