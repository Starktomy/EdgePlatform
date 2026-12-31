//! A strict CRS response must be complete before Pingora commits the
//! downstream header. Reuse the normal peer selection, TLS, request
//! sanitization and cache admission policy for internal conditional GETs.
use crate::{
    proxy::{Cdn, Request, inspect_response, reject},
    waf::crs::MAX_RESPONSE,
};
use bytes::Bytes;
use http::Method;
use pingora::{
    Result,
    connectors::http::Connector,
    http::{RequestHeader, ResponseHeader},
    protocols::http::client::HttpSession,
    proxy::{ProxyHttp, Session},
    upstreams::peer::HttpPeer,
};
use std::{sync::LazyLock, time::Duration};

static UPSTREAM: LazyLock<Connector> = LazyLock::new(|| Connector::new(None));
const HOP: [&str; 8] = [
    "connection",
    "keep-alive",
    "upgrade",
    "transfer-encoding",
    "te",
    "trailer",
    "proxy-connection",
    "proxy-authenticate",
];

fn nominated(headers: &http::HeaderMap, key: &str) -> bool {
    headers.get_all("connection").iter().any(|v| {
        String::from_utf8_lossy(v.as_bytes())
            .split(',')
            .any(|n| n.trim().eq_ignore_ascii_case(key))
    })
}

struct OriginResponse {
    upstream: HttpSession,
    peer: Box<HttpPeer>,
    head: ResponseHeader,
    length: Option<usize>,
    no_body: bool,
    reusable: bool,
}

impl Cdn {
    pub(super) async fn revalidate_tcp(&self, s: &mut Session, c: &mut Request) -> Result<bool> {
        // Covers only an unconditional, bodyless GET upgraded to a conditional
        // upstream request. A changed object can be larger than the old one.
        let Ok(Ok(OriginResponse {
            mut upstream,
            peer,
            mut head,
            length,
            no_body,
            reusable,
        })) = tokio::time::timeout(Duration::from_secs(30), self.open_response(s, c)).await
        else {
            if let (Some(route), Some(index)) = (c.route.as_ref(), c.origin_index) {
                route.mark_origin_failure(index, crate::snapshot::now_ms().max(0) as u64);
            }
            return reject(s, 502).await;
        };
        if head.status == 304 {
            return self.serve_revalidated(s, c, &head).await;
        }
        if length.is_none() && !no_body && s.req_header().version == http::Version::HTTP_11 {
            head.insert_header("Transfer-Encoding", "chunked")?;
        }
        self.response_filter(s, &mut head, c).await?;
        s.write_response_header(Box::new(head), no_body).await?;
        if !no_body {
            let mut total = 0usize;
            while let Some(data) = upstream.read_response_body().await? {
                total = total.saturating_add(data.len());
                if length.is_some_and(|n| total > n) {
                    return pingora::Error::err_up(pingora::ErrorType::ReadError);
                }
                let mut chunk = Some(data);
                if let Some(delay) = self.response_body_filter(s, &mut chunk, false, c)? {
                    tokio::time::sleep(delay).await;
                }
                s.write_response_body(chunk, false).await?;
                self.record_delivery(s, c, false);
            }
            if length.is_some_and(|n| total != n) {
                return pingora::Error::err_up(pingora::ErrorType::ReadError);
            }
            s.write_response_body(None, true).await?;
            if reusable && upstream.response_done() {
                UPSTREAM
                    .release_http_session(upstream, peer.as_ref(), Some(Duration::from_secs(15)))
                    .await;
            }
        }
        Ok(true)
    }

    pub(super) async fn protected_response(
        &self,
        s: &mut Session,
        c: &mut Request,
    ) -> Result<bool> {
        let result =
            tokio::time::timeout(Duration::from_secs(30), self.fetch_protected(s, c)).await;
        let (mut head, body) = match result {
            Ok(Ok(reply)) => reply,
            Ok(Err(413)) => {
                if let Some(tx) = c.crs.take() {
                    tx.profile.outcome(&mut c.waf_hits, 413);
                }
                return reject(s, 413).await;
            }
            _ => {
                if let (Some(route), Some(index)) = (c.route.as_ref(), c.origin_index) {
                    route.mark_origin_failure(index, crate::snapshot::now_ms().max(0) as u64);
                }
                return reject(s, 502).await;
            }
        };
        if let Some(code) = inspect_response(c, &head, body.clone()).await {
            return reject(s, code).await;
        }
        self.response_filter(s, &mut head, c).await?;
        if let Some(fill) = &mut c.fill
            && !fill.push(&body)
        {
            c.fill = None;
        }
        let done = body.is_empty();
        s.write_response_header(Box::new(head), done).await?;
        if !done {
            s.write_response_body(Some(body), true).await?;
        }
        Ok(true)
    }

    async fn open_response(
        &self,
        s: &mut Session,
        c: &mut Request,
    ) -> std::result::Result<OriginResponse, u16> {
        let err = |_| 502u16;
        let raw = match &c.crs {
            Some(tx) => tx.body.clone(),
            None if c.revalidate.is_some()
                && s.req_header().method == Method::GET
                && s.is_body_empty() =>
            {
                Bytes::new()
            }
            _ => return Err(502),
        };
        let req = s.req_header();
        let idempotent = req.method.is_idempotent();
        let origin_target = req
            .uri
            .path_and_query()
            .map(|pq| pq.as_str().as_bytes())
            .unwrap_or(b"/");
        let mut template =
            RequestHeader::build(req.method.clone(), origin_target, Some(req.headers.len()))
                .map_err(err)?;
        for (k, v) in &req.headers {
            if !HOP.contains(&k.as_str())
                && !nominated(&req.headers, k.as_str())
                && !matches!(k.as_str(), "expect" | "content-length")
            {
                template.append_header(k.clone(), v.clone()).map_err(err)?;
            }
        }
        if !raw.is_empty() || req.headers.contains_key("content-length") {
            template
                .insert_header("Content-Length", raw.len().to_string())
                .map_err(err)?;
        }
        let mut retried_stale = false;
        let mut cached_peer: Option<Box<HttpPeer>> = None;
        let (upstream, peer, mut head) = loop {
            let (mut upstream, reused, peer) = if let Some(peer) = cached_peer.take() {
                match UPSTREAM.get_http_session(peer.as_ref()).await {
                    Ok((upstream, reused)) => (upstream, reused, peer),
                    Err(_) => return Err(502),
                }
            } else {
                loop {
                    let peer = self.upstream_peer(s, c).await.map_err(err)?;
                    match UPSTREAM.get_http_session(peer.as_ref()).await {
                        Ok((upstream, reused)) => break (upstream, reused, peer),
                        Err(mut e) => {
                            self.record_origin_failure(c, true, &mut e);
                            if c.route
                                .as_ref()
                                .is_none_or(|r| c.origin_attempts >= r.origins.len())
                            {
                                return Err(502);
                            }
                        }
                    }
                }
            };
            upstream.set_read_timeout(Some(Duration::from_secs(30)));
            upstream.set_write_timeout(Some(Duration::from_secs(30)));
            let mut request = template.clone();
            self.upstream_request_filter(s, &mut request, c)
                .await
                .map_err(err)?;
            let io_result = async {
                upstream.write_request_header(Box::new(request)).await?;
                if !raw.is_empty() {
                    upstream.write_request_body(raw.clone(), false).await?;
                }
                upstream.finish_request_body().await?;
                let mut interim = 0;
                loop {
                    upstream.read_response_header().await?;
                    let h = upstream.response_header().ok_or_else(|| {
                        pingora::Error::explain(
                            pingora::ErrorType::ReadError,
                            "missing upstream response header",
                        )
                    })?;
                    if !h.status.is_informational() {
                        break Ok(h.clone());
                    }
                    interim += 1;
                    if interim > 4 || h.status == 101 {
                        return pingora::Error::err_up(pingora::ErrorType::InvalidHTTPHeader);
                    }
                }
            }
            .await;
            match io_result {
                Ok(head) => break (upstream, peer, head),
                Err(_) if reused && idempotent && !retried_stale => {
                    retried_stale = true;
                    cached_peer = Some(peer);
                    continue;
                }
                Err(_) => return Err(502),
            }
        };
        let no_body =
            s.req_header().method == Method::HEAD || matches!(head.status.as_u16(), 204 | 304);
        if head.headers.get_all("content-length").iter().count() > 1
            || head.headers.contains_key("transfer-encoding")
                && head.headers.contains_key("content-length")
            || head
                .headers
                .get_all("transfer-encoding")
                .iter()
                .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"chunked"))
        {
            return Err(502);
        }
        let length = head
            .headers
            .get("content-length")
            .map(|v| {
                v.to_str()
                    .ok()
                    .and_then(|n| n.parse::<usize>().ok())
                    .ok_or(502u16)
            })
            .transpose()?;
        let close = head
            .headers
            .get_all("connection")
            .iter()
            .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"keep-alive"));
        let explicit_framing = length.is_some() || head.headers.contains_key("transfer-encoding");
        let reusable =
            head.version == http::Version::HTTP_11 && !close && !no_body && explicit_framing;
        let remove: Vec<_> = head
            .headers
            .keys()
            .filter(|k| nominated(&head.headers, k.as_str()))
            .cloned()
            .collect();
        for k in remove {
            head.remove_header(&k);
        }
        for h in HOP {
            head.remove_header(h);
        }
        Ok(OriginResponse {
            upstream,
            peer,
            head,
            length,
            no_body,
            reusable,
        })
    }

    async fn fetch_protected(
        &self,
        s: &mut Session,
        c: &mut Request,
    ) -> std::result::Result<(ResponseHeader, Bytes), u16> {
        let err = |_| 502u16;
        let OriginResponse {
            mut upstream,
            peer,
            mut head,
            length,
            no_body,
            reusable,
        } = self.open_response(s, c).await?;
        let mut data = Vec::new();
        if !no_body {
            if length.is_some_and(|n| n > MAX_RESPONSE) {
                return Err(413);
            }
            while let Some(b) = upstream.read_response_body().await.map_err(err)? {
                if b.len() > MAX_RESPONSE - data.len() {
                    return Err(413);
                }
                data.extend_from_slice(&b);
            }
            if length.is_some_and(|n| n != data.len()) {
                return Err(502);
            }
        }
        if reusable && upstream.response_done() {
            UPSTREAM
                .release_http_session(upstream, peer.as_ref(), Some(Duration::from_secs(15)))
                .await;
        }
        if !no_body {
            head.insert_header("Content-Length", data.len().to_string())
                .map_err(err)?;
        }
        Ok((head, Bytes::from(data)))
    }
}
