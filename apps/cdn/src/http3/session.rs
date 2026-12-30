//! Adapter between one HTTP/3 stream and one Pingora downstream session.
//! Only a bounded retry prefix is retained for WAF inspection and retries.
use super::Identity;
use async_trait::async_trait;
use bytes::{Buf, Bytes, BytesMut};
use h3::{error::Code, server::RequestStream};
use http::{HeaderMap, Request, Response, Version};
use pingora::{
    Error, ErrorType, Result,
    http::{RequestHeader, ResponseHeader},
    protocols::{
        Digest,
        http::{
            HttpTask,
            custom::{CustomMessageWrite, server::Session},
        },
        l4::socket::SocketAddr,
    },
};
use std::{
    future::{Future, pending},
    time::Duration,
};
use tokio::time::timeout;
use tokio_stream::Stream;

type H3Stream = RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
type Messages = Box<dyn Stream<Item = Result<Bytes>> + Unpin + Send + Sync + 'static>;
const RETRY_LIMIT: usize = 64 << 10;
const IO: Duration = Duration::from_secs(30);
const HOP: [&str; 7] = [
    "connection",
    "proxy-connection",
    "keep-alive",
    "transfer-encoding",
    "upgrade",
    "te",
    "trailer",
];

pub(super) struct Downstream {
    stream: H3Stream,
    request: RequestHeader,
    response: Option<ResponseHeader>,
    client: SocketAddr,
    server: SocketAddr,
    length: Option<usize>,
    first: Option<Bytes>,
    read: usize,
    sent: usize,
    eof: bool,
    ended: bool,
    retry: Option<BytesMut>,
    truncated: bool,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    drain_timeout: Option<Duration>,
}
fn validate(req: &Request<()>) -> std::result::Result<Option<usize>, u16> {
    let h = req.headers();
    if req.uri().scheme_str() != Some("https")
        || req.uri().authority().is_none()
        || req
            .uri()
            .path_and_query()
            .is_none_or(|p| p.as_str().len() > 8192)
        || req
            .uri()
            .authority()
            .is_some_and(|a| a.as_str().contains('@'))
        || h.len() > 128
        || HOP.iter().any(|&k| h.contains_key(k))
    {
        return Err(400);
    }
    if h.contains_key("expect") {
        return Err(417);
    }
    let mut lengths = h.get_all("content-length").iter();
    let Some(raw) = lengths.next() else {
        return Ok(None);
    };
    if lengths.next().is_some() || !raw.as_bytes().iter().all(u8::is_ascii_digit) {
        return Err(400);
    }
    raw.to_str()
        .ok()
        .and_then(|v| v.parse().ok())
        .map(Some)
        .ok_or(400)
}

fn sanitize(h: &mut HeaderMap) {
    let remove: Vec<_> = h
        .get_all("connection")
        .iter()
        .flat_map(|v| {
            String::from_utf8_lossy(v.as_bytes())
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        })
        .collect();
    for k in remove {
        h.remove(k);
    }
    for k in HOP {
        h.remove(k);
    }
}

async fn write<F: Future<Output = std::result::Result<(), h3::error::StreamError>>>(
    limit: Option<Duration>,
    f: F,
) -> Result<()> {
    timeout(limit.unwrap_or(IO), f)
        .await
        .map_err(|_| Error::new_down(ErrorType::WriteTimedout))?
        .map_err(|_| Error::new_down(ErrorType::WriteError))
}

impl Downstream {
    pub(super) async fn open(
        req: Request<()>,
        mut stream: H3Stream,
        identity: Identity,
        client: std::net::SocketAddr,
        server: std::net::SocketAddr,
    ) -> Option<Self> {
        let length = match validate(&req) {
            Ok(n) => n,
            Err(status) => {
                let resp = Response::builder().status(status).body(()).ok()?;
                let _ = write(Some(super::HANDSHAKE), stream.send_response(resp)).await;
                let _ = write(Some(super::HANDSHAKE), stream.finish()).await;
                stream.stop_sending(Code::H3_REQUEST_CANCELLED);
                return None;
            }
        };
        let (mut parts, _) = req.into_parts();
        parts.version = Version::HTTP_3;
        parts.extensions.insert(identity);
        let mut s = Self {
            stream,
            request: parts.into(),
            response: None,
            client: SocketAddr::Inet(client),
            server: SocketAddr::Inet(server),
            length,
            first: None,
            read: 0,
            sent: 0,
            eof: false,
            ended: false,
            retry: None,
            truncated: false,
            read_timeout: Some(super::HEADERS),
            write_timeout: Some(IO),
            drain_timeout: Some(super::HANDSHAKE),
        };
        // A missing Content-Length does not imply that a QUIC stream is
        // empty. Peek for DATA or FIN before cache admission or WAF checks.
        if length.unwrap_or(0) == 0 {
            match s.receive().await {
                Ok(frame) => s.first = frame,
                Err(_) => {
                    s.reset();
                    return None;
                }
            }
        }
        Some(s)
    }

    async fn receive(&mut self) -> Result<Option<Bytes>> {
        if self.eof {
            return Ok(None);
        }
        timeout(self.read_timeout.unwrap_or(IO), async {
            loop {
                let data = self
                    .stream
                    .recv_data()
                    .await
                    .map_err(|_| Error::new_down(ErrorType::ReadError))?;
                if let Some(mut buf) = data {
                    let n = buf.remaining();
                    if n == 0 {
                        continue;
                    }
                    if self.length.is_some_and(|v| self.read.saturating_add(n) > v) {
                        return Error::err_down(ErrorType::ReadError);
                    }
                    return Ok(Some(buf.copy_to_bytes(n)));
                }
                // Never pass uninspected request trailers to an origin.
                if self.length.is_some_and(|v| self.read != v)
                    || self
                        .stream
                        .recv_trailers()
                        .await
                        .map_err(|_| Error::new_down(ErrorType::ReadError))?
                        .is_some()
                {
                    return Error::err_down(ErrorType::ReadError);
                }
                self.eof = true;
                return Ok(None);
            }
        })
        .await
        .map_err(|_| Error::new_down(ErrorType::ReadTimedout))?
    }
    fn reset(&mut self) {
        if !self.ended {
            self.stream.stop_stream(Code::H3_INTERNAL_ERROR);
            self.ended = true;
        }
        if !self.eof {
            self.stream.stop_sending(Code::H3_REQUEST_CANCELLED);
            self.eof = true;
        }
    }
}
impl Drop for Downstream {
    fn drop(&mut self) {
        // Never signal a clean FIN for a cancelled or incomplete response.
        self.reset();
    }
}

#[async_trait]
impl Session for Downstream {
    fn req_header(&self) -> &RequestHeader {
        &self.request
    }
    fn req_header_mut(&mut self) -> &mut RequestHeader {
        &mut self.request
    }
    async fn read_body_bytes(&mut self) -> Result<Option<Bytes>> {
        let data = if let Some(first) = self.first.take() {
            Some(first)
        } else {
            self.receive().await?
        };
        if let Some(data) = &data {
            self.read += data.len();
            if let Some(buf) = self.retry.as_mut() {
                if self.read > RETRY_LIMIT {
                    self.retry = None;
                    self.truncated = true;
                } else {
                    buf.extend_from_slice(data);
                }
            }
        }
        Ok(data)
    }
    async fn drain_request_body(&mut self) -> Result<()> {
        if !self.eof {
            self.stream.stop_sending(Code::H3_REQUEST_CANCELLED);
            self.eof = true;
        }
        Ok(())
    }
    async fn read_body_or_idle(&mut self, no_body_expected: bool) -> Result<Option<Bytes>> {
        if no_body_expected || self.eof {
            pending().await
        } else {
            self.read_body_bytes().await
        }
    }
    async fn write_response_header(
        &mut self,
        mut resp: Box<ResponseHeader>,
        end: bool,
    ) -> Result<()> {
        if self.ended || self.response.is_some() || resp.status == 101 {
            return Error::err_down(ErrorType::WriteError);
        }
        resp.set_version(Version::HTTP_3);
        let mut wire = Response::from_parts(resp.as_owned_parts(), ());
        sanitize(wire.headers_mut());
        write(self.write_timeout, self.stream.send_response(wire)).await?;
        if !resp.status.is_informational() {
            self.response = Some(*resp)
        }
        if end {
            self.finish().await?;
        }
        Ok(())
    }
    async fn write_response_header_ref(&mut self, resp: &ResponseHeader, end: bool) -> Result<()> {
        self.write_response_header(Box::new(resp.clone()), end)
            .await
    }
    async fn write_body(&mut self, data: Bytes, end: bool) -> Result<()> {
        if !data.is_empty() {
            if self.ended || self.response.is_none() {
                return Error::err_down(ErrorType::WriteError);
            }
            let len = data.len();
            write(self.write_timeout, self.stream.send_data(data)).await?;
            self.sent += len;
        }
        if end {
            self.finish().await?
        }
        Ok(())
    }
    async fn write_trailers(&mut self, mut trailers: HeaderMap) -> Result<()> {
        if self.ended || self.response.is_none() {
            return Ok(());
        }
        sanitize(&mut trailers);
        for name in ["content-length", "host", "alt-svc"] {
            trailers.remove(name);
        }
        if !trailers.is_empty() {
            write(self.write_timeout, self.stream.send_trailers(trailers)).await?;
        }
        self.finish().await
    }
    async fn response_duplex_vec(&mut self, tasks: Vec<HttpTask>) -> Result<bool> {
        for task in tasks {
            match task {
                HttpTask::Header(header, end) => self.write_response_header(header, end).await?,
                HttpTask::Body(data, end) => self.write_body(data.unwrap_or_default(), end).await?,
                HttpTask::Trailer(Some(trailers)) => self.write_trailers(*trailers).await?,
                HttpTask::Done | HttpTask::Trailer(None) => self.finish().await?,
                HttpTask::Failed(e) => {
                    self.reset();
                    return Err(e);
                }
                HttpTask::UpgradedBody(..) => {
                    self.reset();
                    return Error::err_down(ErrorType::WriteError);
                }
            }
        }
        Ok(self.ended)
    }
    fn set_read_timeout(&mut self, v: Option<Duration>) {
        self.read_timeout = v
    }
    fn get_read_timeout(&self) -> Option<Duration> {
        self.read_timeout
    }
    fn set_write_timeout(&mut self, v: Option<Duration>) {
        self.write_timeout = v
    }
    fn get_write_timeout(&self) -> Option<Duration> {
        self.write_timeout
    }
    fn set_total_drain_timeout(&mut self, v: Option<Duration>) {
        self.drain_timeout = v
    }
    fn get_total_drain_timeout(&self) -> Option<Duration> {
        self.drain_timeout
    }
    fn request_summary(&self) -> String {
        format!("{} HTTP/3", self.request.method)
    }
    fn response_written(&self) -> Option<&ResponseHeader> {
        self.response.as_ref()
    }
    async fn shutdown(&mut self, _: u32, _: &str) {
        self.reset()
    }
    fn is_body_done(&mut self) -> bool {
        self.eof
    }
    async fn finish(&mut self) -> Result<()> {
        if !self.ended {
            if self.response.is_none() {
                return Error::err_down(ErrorType::WriteError);
            }
            write(self.write_timeout, self.stream.finish()).await?;
            self.ended = true;
        }
        Ok(())
    }
    fn is_body_empty(&mut self) -> bool {
        self.eof && self.read == 0
    }
    fn body_bytes_sent(&self) -> usize {
        self.sent
    }
    fn body_bytes_read(&self) -> usize {
        self.read
    }
    fn digest(&self) -> Option<&Digest> {
        None
    }
    fn digest_mut(&mut self) -> Option<&mut Digest> {
        None
    }
    fn client_addr(&self) -> Option<&SocketAddr> {
        Some(&self.client)
    }
    fn server_addr(&self) -> Option<&SocketAddr> {
        Some(&self.server)
    }
    fn pseudo_raw_h1_request_header(&self) -> Bytes {
        let mut raw = Vec::new();
        raw.extend_from_slice(self.request.method.as_str().as_bytes());
        raw.push(b' ');
        raw.extend_from_slice(self.request.raw_path());
        raw.extend_from_slice(b" HTTP/1.1\r\n");
        for (k, v) in &self.request.headers {
            raw.extend_from_slice(k.as_str().as_bytes());
            raw.extend_from_slice(b": ");
            raw.extend_from_slice(v.as_bytes());
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(b"\r\n");
        raw.into()
    }
    fn enable_retry_buffering(&mut self) {
        if self.read == 0 && !self.truncated {
            self.retry.get_or_insert_default();
        }
    }
    fn retry_buffer_truncated(&self) -> bool {
        self.truncated
    }
    fn get_retry_buffer(&self) -> Option<Bytes> {
        self.retry
            .as_ref()
            .filter(|v| !v.is_empty())
            .map(|v| Bytes::copy_from_slice(v))
    }
    async fn finish_custom(&mut self) -> Result<()> {
        Ok(())
    }
    fn take_custom_message_reader(&mut self) -> Option<Messages> {
        None
    }
    fn restore_custom_message_reader(&mut self, _: Messages) -> Result<()> {
        Error::err_down(ErrorType::InternalError)
    }
    fn take_custom_message_writer(&mut self) -> Option<Box<dyn CustomMessageWrite>> {
        None
    }
    fn restore_custom_message_writer(&mut self, _: Box<dyn CustomMessageWrite>) -> Result<()> {
        Error::err_down(ErrorType::InternalError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_is_unambiguous_before_proxying() {
        let uri = "https://a.test/ok";
        let req = Request::get(uri).body(()).unwrap();
        assert_eq!(validate(&req), Ok(None));
        for key in HOP {
            let req = Request::get(uri).header(key, "value").body(()).unwrap();
            assert_eq!(validate(&req), Err(400));
        }
        for length in ["", "-1", "1,1", "1, 2", "+10", " 3", "5 "] {
            let req = Request::post(uri)
                .header("content-length", length)
                .body(())
                .unwrap();
            assert_eq!(validate(&req), Err(400));
        }
        let req = Request::post(uri)
            .header("content-length", "1234")
            .body(())
            .unwrap();
        assert_eq!(validate(&req), Ok(Some(1234)));
        let mut req = req;
        req.headers_mut()
            .append("content-length", "1234".parse().unwrap());
        assert_eq!(validate(&req), Err(400));
        for uri in ["/", "https://user@a.test/", "http://a.test/"] {
            assert_eq!(validate(&Request::get(uri).body(()).unwrap()), Err(400));
        }
    }

    #[test]
    fn hop_by_hop_fields_never_reach_quic_clients() {
        let mut h = HeaderMap::new();
        h.append("connection", "close, nominated".parse().unwrap());
        h.append("connection", "second".parse().unwrap());
        for name in [
            "nominated",
            "second",
            "transfer-encoding",
            "keep-alive",
            "cache-control",
        ] {
            h.append(name, "test".parse().unwrap());
        }
        sanitize(&mut h);
        assert_eq!(h.len(), 1);
        assert_eq!(h["cache-control"], "test");

        let mut raw = HeaderMap::new();
        raw.append(
            "connection",
            http::HeaderValue::from_bytes(b"x-secret, \xff").unwrap(),
        );
        raw.append("x-secret", "1".parse().unwrap());
        raw.append("cache-control", "public".parse().unwrap());
        sanitize(&mut raw);
        assert_eq!(raw.len(), 1);
        assert_eq!(raw["cache-control"], "public");
    }
}
