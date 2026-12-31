#[path = "protected.rs"]
mod protected;
#[path = "upstream_h3.rs"]
pub(crate) mod upstream_h3;
use crate::cache::range::Slice;
use crate::waf::crs::{Exchange, MAX_RESPONSE};
use crate::{
    access::{AccessContext, AccessLogger, AccessRecord, CacheStatus},
    cache::{self, Cache, Fill, Key},
    snapshot::{Binding, Route, Runtime, dns_name},
};
use async_trait::async_trait;
use bytes::Bytes;
use http::{Method, uri::Authority};
use openssl::{
    ex_data::Index,
    ssl::{NameType, Ssl, SslRef},
};
use pingora::{
    Error, Result,
    http::{RequestHeader, ResponseHeader},
    listeners::TlsAccept,
    proxy::{ProxyHttp, Session},
    upstreams::peer::HttpPeer,
};
use std::{
    any::Any,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

#[derive(Clone)]
pub struct Identity {
    pub(crate) host: String,
    pub(crate) binding: Binding,
}
pub struct Certificates {
    pub state: Arc<Runtime>,
    pub index: Index<Ssl, Identity>,
}
#[async_trait]
impl TlsAccept for Certificates {
    async fn certificate_callback(&self, ssl: &mut SslRef) {
        if self.state.draining.load(Ordering::Acquire) {
            return;
        }
        let Some(host) = ssl
            .servername(NameType::HOST_NAME)
            .map(str::to_ascii_lowercase)
        else {
            return;
        };
        let Some(route) = self
            .state
            .current
            .load()
            .as_ref()
            .and_then(|s| s.route(&host))
        else {
            return;
        };
        for ca in route.chain.iter().skip(1) {
            if ssl.add_chain_cert(ca.clone()).is_err() {
                return;
            }
        }
        if ssl.set_certificate(&route.chain[0]).is_err() || ssl.set_private_key(&route.key).is_err()
        {
            return;
        }
        ssl.set_ex_data(
            self.index,
            Identity {
                host,
                binding: route.binding.clone(),
            },
        );
    }
    async fn handshake_complete_callback(
        &self,
        ssl: &SslRef,
    ) -> Option<Arc<dyn Any + Send + Sync>> {
        Some(Arc::new(ssl.ex_data(self.index)?.clone()))
    }
}
static REQUEST_BUDGET: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4096);
static ORIGIN_BUDGET: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(256);

#[derive(Clone)]
pub struct Cdn {
    guard: Arc<crate::security::Guard>,
    state: Arc<Runtime>,
    cache: Cache,
    metering: Arc<crate::metering::Metering>,
    access: Arc<AccessLogger>,
    waf: Arc<crate::waf::Engine>,
}
impl Cdn {
    pub fn new(
        state: Arc<Runtime>,
        cache: Cache,
        metering: Arc<crate::metering::Metering>,
        access: Arc<AccessLogger>,
        guard: Arc<crate::security::Guard>,
    ) -> Self {
        Self {
            state,
            cache,
            metering,
            access,
            waf: Default::default(),
            guard,
        }
    }
}

#[derive(Default)]
pub struct Request {
    admission: Option<tokio::sync::SemaphorePermit<'static>>,
    origin_slot: Option<tokio::sync::SemaphorePermit<'static>>,
    route: Option<Arc<Route>>,
    origin: Option<crate::snapshot::OriginRoute>,
    origin_index: Option<usize>,
    selected_tcp: Option<usize>,
    excluded_origins: Vec<usize>,
    origin_attempts: usize,
    meter: Option<crate::metering::MeterContext>,
    key: Option<Key>,
    range: Slice,
    media: Option<crate::disk::media::Writer>,
    fill: Option<Fill>,
    hit: bool,
    disk_hit: bool,
    joined: bool,
    leader: Option<cache::flight::Leader>,
    counted: Option<Arc<Runtime>>,
    internal_prefetch: bool,
    access: Option<AccessContext>,
    started: Option<Instant>,
    cache_status: CacheStatus,
    bypass_reason: Option<cache::key::BypassReason>,
    revalidate: Option<cache::Object>,
    metered_bytes: u64,
    waf_hits: Vec<crate::pb::WafHit>,
    crs: Option<Exchange>,
    observed_response: Option<(ResponseHeader, Vec<u8>)>,
}
impl Drop for Request {
    fn drop(&mut self) {
        if let Some(state) = &self.counted {
            state.inflight.fetch_sub(1, Ordering::Relaxed);
        }
    }
}
fn host(req: &RequestHeader, port: u16) -> Option<String> {
    let mut headers = req.headers.get_all("host").iter();
    let authority = req.uri.authority().map(|a| a.as_str());
    let header = match headers.next() {
        Some(h) => Some(h.to_str().ok()?),
        None => None,
    };
    if headers.next().is_some()
        || matches!((authority,header),(Some(a),Some(h)) if !a.eq_ignore_ascii_case(h))
    {
        return None;
    }
    let raw = authority.or(header)?;
    let a = raw.parse::<Authority>().ok()?;
    let name = a.host().to_ascii_lowercase();
    if !dns_name(&name)
        || !(raw.eq_ignore_ascii_case(&name) || raw.eq_ignore_ascii_case(&format!("{name}:{port}")))
    {
        return None;
    }
    Some(name)
}
pub(crate) async fn reject(s: &mut Session, code: u16) -> Result<bool> {
    s.set_keepalive(None);
    s.respond_error(code).await?;
    Ok(true)
}
impl Cdn {
    fn advertise(&self, h: &mut ResponseHeader) -> Result<()> {
        h.remove_header("alt-svc");
        if self.state.h3_ready() && !self.state.draining.load(Ordering::Acquire) {
            h.insert_header(
                "Alt-Svc",
                format!("h3=\":{}\"; ma=300", self.state.cfg.listen.port()),
            )?;
        } else {
            h.insert_header("Alt-Svc", "clear")?;
        }
        Ok(())
    }

    // Account only bytes Pingora reports as delivered. Body filters run
    // before each write, and logging collects the final delta on all exits.
    fn record_delivery(&self, s: &Session, c: &mut Request, finished: bool) {
        if c.internal_prefetch {
            return;
        }
        if let (Some(route), Some(context)) = (c.route.as_ref(), c.meter) {
            let sent = s.body_bytes_sent() as u64;
            let delta = sent.saturating_sub(c.metered_bytes);
            if delta != 0 || finished {
                self.metering.record(
                    context,
                    route.binding.entitlement,
                    route.binding.site,
                    finished,
                    delta,
                );
                c.metered_bytes = sent;
            }
        }
    }

    // A 304 ends at its headers. Resolve our own conditional GET before
    // forwarding that end marker to any downstream HTTP implementation.
    async fn serve_revalidated(
        &self,
        s: &mut Session,
        c: &mut Request,
        validation: &ResponseHeader,
    ) -> Result<bool> {
        let Some(stale) = c.revalidate.take() else {
            return Ok(false);
        };
        let ttl = c.route.as_ref().map_or(0, |r| r.ttl);
        let mut hit = match self
            .cache
            .refresh_revalidated(&stale, validation, ttl)
            .await
        {
            Some(hit) => hit,
            None => {
                // Evict the stale object when revalidation rejects the 304 so a
                // poisoned entry does not keep failing future requests.
                self.cache.evict(&stale).await;
                let Some(key) = c.key else { return Ok(false) };
                let Some(hit) = self.cache.lookup_async(&key).await else {
                    return Ok(false);
                };
                hit
            }
        };
        if let (Some(route), Some(index)) = (c.route.as_ref(), c.origin_index) {
            route.mark_origin_success(index);
        }
        c.hit = true;
        c.disk_hit = hit.from_disk;
        c.cache_status = CacheStatus::Hit;
        c.leader = None;
        hit.header.insert_header("Age", hit.age().to_string())?;
        hit.header
            .insert_header("Content-Length", hit.body.len().to_string())?;
        hit.header.insert_header("X-Edge-Cache", "REVALIDATED")?;
        self.advertise(&mut hit.header)?;
        s.write_response_header(Box::new(hit.header), false).await?;
        s.write_response_body(Some(hit.body), true).await?;
        Ok(true)
    }

    fn record_origin_failure(&self, request: &mut Request, retry_safe: bool, error: &mut Error) {
        let Some(route) = request.route.as_ref() else {
            error.set_retry(false);
            return;
        };
        let Some(index) = request.origin_index else {
            error.set_retry(false);
            return;
        };
        let now = crate::snapshot::now_ms().max(0) as u64;
        route.mark_origin_failure(index, now);
        if !request.excluded_origins.contains(&index) {
            request.excluded_origins.push(index);
        }
        request.origin_attempts += 1;
        let can_try_again =
            retry_safe && request.origin_attempts < route.origins.len() && route.origins.len() > 1;
        error.set_retry(can_try_again);
    }
}

#[async_trait]
impl ProxyHttp for Cdn {
    type CTX = Request;
    fn new_ctx(&self) -> Request {
        Request::default()
    }
    async fn request_filter(&self, s: &mut Session, c: &mut Request) -> Result<bool> {
        c.started = Some(Instant::now());
        if s.client_addr()
            .and_then(|a| a.as_inet())
            .is_some_and(|addr| self.guard.blocked(addr.ip()))
        {
            s.set_read_timeout(Some(Duration::from_secs(5)));
            s.set_write_timeout(Some(Duration::from_secs(5)));
            return reject(s, 403).await;
        }
        s.set_read_timeout(Some(Duration::from_secs(30)));
        s.set_write_timeout(Some(Duration::from_secs(30)));
        let Ok(slot) = REQUEST_BUDGET.try_acquire() else {
            return reject(s, 503).await;
        };
        c.admission = Some(slot);
        if self.state.draining.load(Ordering::Acquire) {
            return reject(s, 503).await;
        }
        let Some(snap) = self.state.current.load_full().filter(|x| x.live()) else {
            return reject(s, 503).await;
        };
        let body_empty = s.is_body_empty();
        let req = s.req_header();
        let Some(name) = host(req, self.state.cfg.listen.port()) else {
            return reject(s, 400).await;
        };
        let Some(route) = snap.route(&name) else {
            return reject(s, 421).await;
        };
        if let Some(context) = snap.meter_context() {
            c.access = Some(AccessContext {
                assignment: context.assignment,
                site: route.binding.site,
                policy_revision: context.policy_revision,
            });
        }
        let identity = if req.version == http::Version::HTTP_3 {
            req.extensions.get::<Identity>()
        } else {
            s.digest()
                .and_then(|d| d.ssl_digest.as_ref())
                .and_then(|ssl| ssl.extension.get::<Identity>())
        };
        if !matches!(identity,Some(id) if id.host==name && id.binding==route.binding) {
            return reject(s, 421).await;
        }
        if req.method == Method::CONNECT
            || req.method == Method::TRACE
            || req.headers.contains_key("upgrade")
        {
            return reject(s, 405).await;
        }
        let mut prefetch_headers = req.headers.get_all("x-edge-internal-prefetch").iter();
        c.internal_prefetch = match (prefetch_headers.next(), prefetch_headers.next()) {
            (Some(value), None) => value
                .to_str()
                .ok()
                .is_some_and(|value| self.state.matches_prefetch_token(value)),
            _ => false,
        };
        if c.internal_prefetch {
            // The private proof must never enter WAF matching, origin
            // headers or the cache variant key. Untrusted headers still bypass.
            s.req_header_mut().remove_header("x-edge-internal-prefetch");
        }
        let req = s.req_header();
        let path = req.uri.path();
        let policy_path = crate::waf::policy_path(path);
        if !req.raw_path_is_utf8()
            || req.uri.scheme_str().is_some_and(|scheme| scheme != "https")
            || !path.starts_with('/')
            || path.contains('\\')
            || (!route.denied.is_empty() && policy_path.is_none())
        {
            return reject(s, 400).await;
        }
        if policy_path
            .as_deref()
            .is_some_and(|name| route.denied.iter().any(|prefix| name.starts_with(prefix)))
        {
            return reject(s, 403).await;
        }
        let policy_path = policy_path.map(|p| p.into_owned());
        let cookie = crate::waf::take_cookie(s.req_header_mut())?;
        if let Some(policy) = route.waf.as_ref() {
            let Some(peer) = s.client_addr().and_then(|addr| addr.as_inet()).copied() else {
                return reject(s, 400).await;
            };
            let ctx = crate::waf::Context {
                host: &name,
                path: policy_path.as_deref(),
                site: route.binding.site,
                peer: peer.ip().to_canonical(),
                remote: peer,
                local: s
                    .server_addr()
                    .and_then(|a| a.as_inet())
                    .copied()
                    .unwrap_or(self.state.cfg.listen),
                empty: body_empty,
                cookie: cookie.as_deref(),
                geo: &self.state.cfg.geo,
            };
            let done = policy
                .filter(s, &self.waf, ctx, &mut c.waf_hits, &mut c.crs)
                .await?;
            if self.state.cfg.access_log {
                for hit in &c.waf_hits {
                    eprintln!(
                        "site={} waf={} priority={}",
                        hex::encode(route.binding.site),
                        hit.decision,
                        hit.priority
                    );
                }
            }
            if done {
                return Ok(true);
            }
        } else if policy_path.as_deref() == Some(crate::waf::VERIFY_PATH)
            || s.req_header().uri.path() == crate::waf::VERIFY_PATH
        {
            return reject(s, 403).await;
        }
        self.state.inflight.fetch_add(1, Ordering::Relaxed);
        c.counted = Some(self.state.clone());
        // An observed failure or missing transaction must not seed a cache
        // with a response whose inspection can no longer complete.
        let checked = c.crs.is_some() || !route.waf.as_ref().is_some_and(|p| p.requires_crs());
        if checked
            && self.cache.enabled()
            && route.ttl > 0
            && body_empty
            && let Some(path) = policy_path.as_deref()
        {
            let cache_namespace = route.namespace_for_path(path);
            if let Some(range) = Slice::parse(&s.req_header().headers) {
                c.range = range;
                let allow_range = range != Slice::Full;
                if allow_range && c.crs.is_some() {
                    c.bypass_reason = Some(cache::key::BypassReason::CrsMedia);
                } else {
                    match cache::key::admit_request(
                        s.req_header(),
                        cache_namespace,
                        &name,
                        allow_range,
                    ) {
                        Ok(key) => c.key = Some(key),
                        Err(reason) => c.bypass_reason = Some(reason),
                    }
                }
            } else {
                c.bypass_reason = Some(cache::key::BypassReason::PartialResponse);
            }
        } else if !checked
            || (route.waf.as_ref().is_some_and(|p| p.requires_crs()) && c.crs.is_some())
        {
            c.bypass_reason = Some(cache::key::BypassReason::CrsMedia);
        }
        c.meter = snap.meter_context();
        c.route = Some(route);
        let hit = match c.key {
            Some(key) => {
                c.cache_status = CacheStatus::Miss;
                use cache::flight::Admission;
                // Only collapse cold misses. A hit needs no flight, and a
                // new leader rechecks after election to close the miss race.
                let mut checked_flight = false;
                loop {
                    if !snap.live()
                        || self.state.draining.load(Ordering::Acquire)
                        || snap.route(&name).is_none()
                        || (c.joined
                            && self
                                .state
                                .current
                                .load_full()
                                .is_none_or(|current| !Arc::ptr_eq(&current, &snap)))
                    {
                        return reject(s, 503).await;
                    }
                    c.revalidate = None;
                    let mut hit = match self.cache.lookup_with_stale(&key).await {
                        cache::LookupResult::Fresh(obj) => Some(obj),
                        cache::LookupResult::Stale(stale)
                            if c.range == Slice::Full
                                && c.crs.is_none()
                                && !s.req_header().headers.contains_key("if-none-match")
                                && !s.req_header().headers.contains_key("if-modified-since") =>
                        {
                            c.revalidate = Some(stale);
                            None
                        }
                        cache::LookupResult::Stale(_) | cache::LookupResult::Miss => None,
                    };
                    if c.range != Slice::Full {
                        hit = hit.and_then(|mut item| {
                            if item.header.headers.contains_key("content-encoding") {
                                return None;
                            }
                            let (from, to) =
                                c.range.response(&mut item.header, item.body.len() as u64)?;
                            item.body = item.body.slice(from as usize..to as usize);
                            Some(item)
                        });
                    }
                    if hit.is_none()
                        && c.crs.is_none()
                        && let Some(reader) = self.cache.media(key, c.range).await
                        && let Ok((mut reader, mut chunk)) = reader.next().await
                    {
                        c.leader = None;
                        c.hit = true;
                        c.disk_hit = true;
                        c.cache_status = CacheStatus::Hit;
                        reader.header.insert_header("X-Edge-Cache", "HIT")?;
                        self.advertise(&mut reader.header)?;
                        s.write_response_header(Box::new(reader.header.clone()), false)
                            .await?;
                        loop {
                            let done = reader.done();
                            s.write_response_body(Some(chunk), done).await?;
                            self.record_delivery(s, c, false);
                            if done {
                                return Ok(true);
                            }
                            (reader, chunk) = reader.next().await.map_err(|_| {
                                Error::explain(
                                    pingora::ErrorType::ReadError,
                                    "cache block unavailable",
                                )
                            })?;
                        }
                    }
                    if hit.is_some() || checked_flight {
                        break hit;
                    }
                    checked_flight = true;
                    match self.cache.flights.enter(c.range.flight(key)).await {
                        Admission::Lead(leader) => c.leader = Some(leader),
                        Admission::Recheck => c.joined = true,
                        Admission::Direct => break None,
                    }
                }
            }
            None => None,
        };
        if let Some(mut hit) = hit {
            c.leader = None;
            let age = hit.age().to_string();
            hit.header.insert_header("Age", age)?;
            hit.header.insert_header("X-Edge-Cache", "HIT")?;
            if let Some(code) = inspect_response(c, &hit.header, hit.body.clone()).await {
                if matches!(code, 403 | 415) {
                    self.cache.evict(&hit).await;
                }
                return reject(s, code).await;
            }
            self.advertise(&mut hit.header)?;
            c.hit = true;
            c.disk_hit = hit.from_disk;
            c.cache_status = CacheStatus::Hit;
            s.write_response_header(Box::new(hit.header), false).await?;
            s.write_response_body(Some(hit.body), true).await?;
            return Ok(true);
        }
        let Ok(slot) = ORIGIN_BUDGET.try_acquire() else {
            return reject(s, 503).await;
        };
        c.origin_slot = Some(slot);
        if c.route
            .as_ref()
            .is_some_and(|r| r.origins.iter().any(|o| o.quic.is_some()))
            && self.dispatch_h3(s, c).await?
        {
            return Ok(true);
        }
        if c.revalidate.is_some() {
            return self.revalidate_tcp(s, c).await;
        }
        if c.crs.as_ref().is_some_and(|tx| tx.profile.strict()) {
            return self.protected_response(s, c).await;
        }
        Ok(false)
    }
    async fn upstream_peer(&self, _: &mut Session, c: &mut Request) -> Result<Box<HttpPeer>> {
        let r = c.route.as_ref().ok_or_else(|| {
            Error::explain(pingora::ErrorType::InternalError, "route unavailable")
        })?;
        let now = crate::snapshot::now_ms().max(0) as u64;
        let mut excluded = c.excluded_origins.clone();
        excluded.extend(
            r.origins
                .iter()
                .enumerate()
                .filter_map(|(i, o)| o.quic.is_some().then_some(i)),
        );
        let Some((index, origin)) = c
            .selected_tcp
            .take()
            .map(|i| (i, &r.origins[i]))
            .or_else(|| r.choose_origin(&excluded, now))
        else {
            return Err(Error::explain(
                pingora::ErrorType::InternalError,
                "no permitted origin available",
            ));
        };
        c.origin = Some(origin.clone());
        c.origin_index = Some(index);
        let mut p = HttpPeer::new(
            origin.address,
            !origin.tls_name.is_empty(),
            origin.tls_name.clone(),
        );
        p.group_key = r.group ^ index as u64;
        p.options.verify_cert = true;
        p.options.verify_hostname = true;
        p.options.connection_timeout = Some(Duration::from_secs(4));
        p.options.total_connection_timeout = Some(Duration::from_secs(6));
        p.options.read_timeout = Some(Duration::from_secs(30));
        p.options.write_timeout = Some(Duration::from_secs(30));
        p.options.idle_timeout = Some(Duration::from_secs(45));
        Ok(Box::new(p))
    }
    fn fail_to_connect(
        &self,
        session: &mut Session,
        _peer: &HttpPeer,
        c: &mut Request,
        mut error: Box<Error>,
    ) -> Box<Error> {
        let retry = session.response_written().is_none()
            && session.req_header().method.is_idempotent()
            && !session.as_ref().retry_buffer_truncated();
        self.record_origin_failure(c, retry, &mut error);
        error
    }

    fn error_while_proxy(
        &self,
        _peer: &HttpPeer,
        session: &mut Session,
        mut error: Box<Error>,
        c: &mut Request,
        _client_reused: bool,
    ) -> Box<Error> {
        let retry = session.response_written().is_none()
            && session.req_header().method.is_idempotent()
            && !session.as_ref().retry_buffer_truncated();
        if matches!(error.esource, pingora::ErrorSource::Upstream) {
            self.record_origin_failure(c, retry, &mut error);
        } else {
            // Client disconnects must not evict healthy origins.
            error.set_retry(false);
        }
        error
    }

    async fn upstream_request_filter(
        &self,
        s: &mut Session,
        req: &mut RequestHeader,
        c: &mut Request,
    ) -> Result<()> {
        let origin = c.origin.as_ref().ok_or_else(|| {
            Error::explain(pingora::ErrorType::InternalError, "selected origin missing")
        })?;
        for h in [
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-port",
            "x-forwarded-proto",
            "x-real-ip",
            "proxy-authorization",
            "proxy-connection",
            "cf-connecting-ip",
            "x-original-url",
            "x-rewrite-url",
            "connection",
            "keep-alive",
            "upgrade",
            "x-edge-internal-prefetch",
        ] {
            req.remove_header(h);
        }
        req.insert_header("Host", origin.host.clone())?;
        req.insert_header("X-Forwarded-Proto", "https")?;
        if c.crs.is_some() {
            req.insert_header("Accept-Encoding", "identity")?;
        } else if c.key.is_some() {
            let encoding = cache::key::canonical_accept_encoding(s.req_header());
            if encoding == "identity" {
                req.remove_header("accept-encoding");
            } else {
                req.insert_header("Accept-Encoding", encoding)?;
            }
            req.remove_header("referer");
        }
        if let Some(a) = s.client_addr().and_then(|addr| addr.as_inet()) {
            req.insert_header("X-Forwarded-For", a.ip().to_canonical().to_string())?;
        }
        if let Some(stale) = &c.revalidate {
            if let Some(etag) = stale.header.headers.get("etag")
                && let Ok(v) = etag.to_str()
            {
                req.insert_header("If-None-Match", v)?;
            }
            if let Some(lm) = stale.header.headers.get("last-modified")
                && let Ok(v) = lm.to_str()
            {
                req.insert_header("If-Modified-Since", v)?;
            }
        }
        Ok(())
    }
    async fn response_filter(
        &self,
        _: &mut Session,
        h: &mut ResponseHeader,
        c: &mut Request,
    ) -> Result<()> {
        h.remove_header("alt-svc");
        let stale = c.revalidate.take();
        if c.crs.is_some() {
            c.observed_response = Some((h.clone(), Vec::new()));
        }
        if let (Some(key), Some(route)) = (c.key, c.route.as_ref()) {
            if c.range == Slice::Full {
                match self.cache.begin_checked(key, h, route.ttl) {
                    Ok(fill) => c.fill = Some(fill),
                    Err(reason) => c.bypass_reason = Some(reason),
                }
            }
            if c.fill.is_none() && !route.waf.as_ref().is_some_and(|w| w.requires_crs()) {
                c.media = self.cache.begin_media(key, c.range, h, route.ttl).await;
            }
            if !c.hit {
                c.cache_status = if c.fill.is_some() || c.media.is_some() {
                    CacheStatus::Miss
                } else {
                    CacheStatus::Bypass
                };
            }
        }
        if let Some(stale) = stale
            && c.fill.is_none()
            && c.media.is_none()
        {
            self.cache.evict(&stale).await;
        }
        if let (Some(route), Some(index)) = (c.route.as_ref(), c.origin_index) {
            let now = crate::snapshot::now_ms().max(0) as u64;
            if matches!(h.status.as_u16(), 502..=504) {
                route.mark_origin_failure(index, now);
            } else {
                route.mark_origin_success(index);
            }
        }
        if c.fill.is_none() && c.media.is_none() {
            c.leader = None;
        }
        self.advertise(h)?;
        h.insert_header(
            "X-Edge-Cache",
            if c.fill.is_some() || c.media.is_some() {
                "MISS"
            } else {
                "BYPASS"
            },
        )?;
        if c.fill.is_none()
            && c.media.is_none()
            && let Some(reason) = c.bypass_reason
        {
            h.insert_header("X-Edge-Cache-Reason", reason.as_str())?;
        }
        Ok(())
    }
    fn response_body_filter(
        &self,
        s: &mut Session,
        body: &mut Option<Bytes>,
        _end_of_stream: bool,
        c: &mut Request,
    ) -> Result<Option<Duration>> {
        self.record_delivery(s, c, false);
        if let (Some((_, observed)), Some(data)) = (&mut c.observed_response, body.as_ref()) {
            if data.len() <= MAX_RESPONSE - observed.len() {
                observed.extend_from_slice(data)
            } else {
                c.observed_response = None;
                if let Some(tx) = c.crs.take() {
                    if !tx.profile.strict() {
                        tx.profile.outcome(&mut c.waf_hits, 503);
                    }
                    c.fill = None;
                }
            }
        }
        if let (Some(stream), Some(data)) = (&mut c.media, body.as_ref())
            && !stream.push(data)
        {
            c.media = None;
            c.leader = None;
        }
        if let (Some(fill), Some(data)) = (&mut c.fill, body.as_ref())
            && !fill.push(data)
        {
            c.fill = None;
        }
        Ok(c.media.as_ref().and_then(|w| w.backpressure()))
    }
    async fn logging(&self, s: &mut Session, e: Option<&Error>, c: &mut Request) {
        if c.crs.is_some() {
            if let (None, Some((head, data))) = (e, c.observed_response.take()) {
                inspect_response(c, &head, Bytes::from(data)).await;
            } else if let Some(tx) = c.crs.take() {
                if !tx.profile.strict() {
                    tx.profile.outcome(&mut c.waf_hits, 503);
                }
                c.fill = None;
            }
        }
        if !c.internal_prefetch && c.route.is_some() {
            self.cache.record(c.cache_status, c.disk_hit, c.joined);
        }
        self.record_delivery(s, c, true);
        if self.state.cfg.access_log
            && let Some(r) = &c.route
        {
            eprintln!(
                "site={} status={} bytes={} hit={}",
                hex::encode(r.binding.site),
                s.response_written().map_or(0, |h| h.status.as_u16()),
                s.body_bytes_sent(),
                c.hit
            );
        }
        let response_status = s.response_written().map(|header| header.status.as_u16());
        if !c.internal_prefetch
            && let (Some(context), Some(status)) = (c.access, response_status)
        {
            let request = s.req_header();
            self.access.record(
                context,
                AccessRecord {
                    sampled_at_ms: crate::snapshot::now_ms().max(1),
                    status,
                    method: request.method.as_str().to_owned(),
                    path: request.uri.path().to_owned(),
                    delivered_bytes: s.body_bytes_sent() as u64,
                    cache: c.cache_status,
                    waf_hits: std::mem::take(&mut c.waf_hits),
                    duration_ms: c.started.map_or(0, |started| {
                        started.elapsed().as_millis().min(u128::from(u32::MAX)) as u32
                    }),
                },
            );
        }
        // Disk I/O may outlive a downstream connection. Account for bytes
        // already delivered before waiting for the cache commit.
        if e.is_none()
            && let Some(fill) = c.fill.take()
        {
            self.cache.finish_async(fill).await;
        }
        if let Some(stream) = c.media.take()
            && e.is_none()
        {
            stream.finish().await;
        }
        c.leader = None;
    }
}

async fn inspect_response(c: &mut Request, head: &ResponseHeader, body: Bytes) -> Option<u16> {
    let tx = c.crs.take()?;
    let profile = tx.profile;
    if let Err(code) = tx.response(head, body).await {
        c.fill = None;
        return profile.outcome(&mut c.waf_hits, code);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn require_unambiguous_authority() {
        let mut h = RequestHeader::build("GET", b"/test", None).unwrap();
        assert_eq!(host(&h, 8443), None);
        for raw in [
            "a.test:443",
            "user@a.test",
            "a.test.",
            "127.0.0.1",
            "bad..test",
        ] {
            h.insert_header("host", raw).unwrap();
            assert_eq!(host(&h, 8443), None);
        }
        h.insert_header("host", "A.TEST:8443").unwrap();
        assert_eq!(host(&h, 8443).as_deref(), Some("a.test"));
        h.set_uri("https://b.test:8443/test".parse().unwrap());
        assert_eq!(host(&h, 8443), None);
        h.remove_header("host");
        assert_eq!(host(&h, 8443).as_deref(), Some("b.test"));
        h.append_header("host", "b.test:8443").unwrap();
        h.append_header("host", "b.test:8443").unwrap();
        assert_eq!(host(&h, 8443), None);
    }
}
