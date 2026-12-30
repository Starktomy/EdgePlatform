//! Immutable, lazily compiled OWASP CRS 4.25.3. No operator-supplied
//! SecLang, include paths, callbacks or request content in error messages.
use super::inspect::Body;
use crate::pb::WafHit;
use anyhow::{Result, ensure};
use bytes::Bytes;
use flate2::read::ZlibDecoder;
use pingora::http::{RequestHeader, ResponseHeader};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, io::Read, net::SocketAddr, sync::OnceLock, time::Duration};
use tokio::sync::{Semaphore, SemaphorePermit};
use zentinel_modsec::{ModSecurity, Transaction};

static ENGINES: [OnceLock<Option<ModSecurity>>; 4] = [const { OnceLock::new() }; 4];
static SLOTS: Semaphore = Semaphore::const_new(32);
pub const MAX_RESPONSE: usize = 512 * 1024;

fn compile(level: usize) -> Result<ModSecurity> {
    let mut raw = Vec::new();
    ZlibDecoder::new(&include_bytes!("../../crs/4.25.3.json.zlib")[..])
        .take(2 << 20)
        .read_to_end(&mut raw)?;
    ensure!(hex::encode(Sha256::digest(&raw)) == include_str!("../../crs/SHA256").trim());
    let files: BTreeMap<String, String> = serde_json::from_slice(&raw)?;
    let dir = tempfile::Builder::new()
        .prefix("edge-crs-")
        .tempdir_in("/tmp")?;
    fs::create_dir(dir.path().join("rules"))?;
    let mut manifest = String::new();
    for (name, text) in &files {
        ensure!(!name.contains("..") && !name.starts_with('/'));
        manifest.push_str(&format!(
            "{}  {name}\n",
            hex::encode(Sha256::digest(text.as_bytes()))
        ));
        fs::write(dir.path().join(name), text)?;
    }
    ensure!(files.len() == 51 && manifest == include_str!("../../crs/manifest"));
    let root = dir.path().display();
    let engine = ModSecurity::from_string(&format!(
        r#"SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess On
SecRequestBodyLimit 65536
SecResponseBodyLimit 524288
SecUnicodeMapFile {root}/unicode.mapping 20127
Include "{root}/crs-setup.conf.example"
SecAction "id:900000,phase:1,pass,nolog,t:none,setvar:tx.blocking_paranoia_level={level}"
Include "{root}/rules/*.conf"
"#
    ))?;
    ensure!(engine.rule_count() == 710, "unexpected CRS rule count");
    Ok(engine)
}

#[derive(Debug, Clone, Copy)]
pub struct Profile {
    pub priority: u32,
    enforce: bool,
    report: bool,
    engine: &'static ModSecurity,
}
pub struct Exchange {
    tx: Transaction,
    _permit: SemaphorePermit<'static>,
    pub profile: Profile,
    pub body: Bytes,
}
impl Profile {
    pub fn new(name: &str, priority: u32, enforce: bool, report: bool) -> Result<Self> {
        let i = ["crs-v4-pl1", "crs-v4-pl2", "crs-v4-pl3", "crs-v4-pl4"]
            .iter()
            .position(|x| *x == name)
            .ok_or_else(|| anyhow::anyhow!("unknown CRS profile"))?;
        let engine = ENGINES[i]
            .get_or_init(|| compile(i + 1).ok())
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("CRS package validation failed"))?;
        Ok(Self {
            priority,
            enforce,
            report,
            engine,
        })
    }
    pub fn strict(&self) -> bool {
        self.enforce
    }
    pub fn outcome(&self, hits: &mut Vec<WafHit>, code: u16) -> Option<u16> {
        if self.report && !hits.iter().any(|h| h.priority == self.priority) {
            let decision = match (self.enforce, code) {
                (true, 403) => "block",
                (true, _) => "reject_body",
                (false, 403) => "observe",
                (false, _) => "uninspected",
            };
            hits.push(WafHit {
                priority: self.priority,
                decision: decision.into(),
            });
        }
        self.enforce.then_some(code)
    }
    pub(super) async fn request(
        self,
        req: &RequestHeader,
        body: &Body,
        peer: SocketAddr,
        local: SocketAddr,
        host: &str,
    ) -> Result<Exchange, u16> {
        let permit = SLOTS.try_acquire().map_err(|_| 503u16)?;
        let body = match body {
            Body::Empty => Bytes::new(),
            Body::Ready { raw, .. } => raw.clone(),
            Body::Unavailable(code) => return Err(*code),
        };
        let req = req.clone();
        let host = host.to_string();
        run(move || {
            let mut tx = self.engine.new_transaction();
            tx.set_client_addr(&peer.ip().to_canonical().to_string(), peer.port());
            tx.set_server_addr(&local.ip().to_string(), local.port());
            tx.set_server_name(&host);
            let protocol = match req.version {
                http::Version::HTTP_2 => "HTTP/2.0",
                http::Version::HTTP_10 => "HTTP/1.0",
                _ => "HTTP/1.1",
            };
            tx.process_uri_bytes(
                req.raw_path(),
                req.method.as_str().as_bytes(),
                protocol.as_bytes(),
            )?;
            for (name, value) in &req.headers {
                tx.add_request_header_bytes(name.as_str().as_bytes(), value.as_bytes())?;
            }
            if !req.headers.contains_key("host") {
                tx.add_request_header("Host", &host)?;
            }
            tx.process_request_headers()?;
            if !tx.has_intervention() {
                if !body.is_empty() {
                    tx.append_request_body(&body)?;
                }
                tx.process_request_body()?;
            }
            if tx.has_intervention() || tx.request_body_error().is_some() {
                let code = if tx.has_intervention() { 403 } else { 400 };
                tx.process_logging()?;
                return Ok(Err(code));
            }
            Ok(Ok(Exchange {
                tx,
                profile: self,
                body,
                _permit: permit,
            }))
        })
        .await
    }
}

// Own the permit in the blocking task, including after a timeout.
async fn run<T: Send + 'static>(
    job: impl FnOnce() -> Result<Result<T, u16>> + Send + 'static,
) -> Result<T, u16> {
    match tokio::time::timeout(Duration::from_secs(3), tokio::task::spawn_blocking(job)).await {
        Ok(Ok(Ok(v))) => v,
        _ => Err(503),
    }
}
impl Exchange {
    pub async fn response(mut self, head: &ResponseHeader, body: Bytes) -> Result<(), u16> {
        if body.len() > MAX_RESPONSE
            || head
                .headers
                .get_all("content-encoding")
                .iter()
                .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
        {
            return Err(415);
        }
        let h = head.clone();
        run(move || {
            // Move the entire exchange, including the admission permit.
            let _permit = self._permit;
            let tx = &mut self.tx;
            tx.set_response_status(h.status.as_u16(), "HTTP/1.1");
            for (k, v) in &h.headers {
                tx.add_response_header_bytes(k.as_str().as_bytes(), v.as_bytes())?;
            }
            tx.process_response_headers()?;
            if !tx.has_intervention() {
                if !body.is_empty() {
                    tx.append_response_body(&body)?;
                }
                tx.process_response_body()?;
            }
            let deny = tx.has_intervention();
            tx.process_logging()?;
            Ok(if deny { Err(403) } else { Ok(()) })
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn pinned_crs_runs_each_level_and_response() {
        let a = "192.0.2.1:443".parse().unwrap();
        for level in 1..=4 {
            let p = Profile::new(&format!("crs-v4-pl{level}"), 30, true, true).unwrap();
            let mut req = RequestHeader::build("GET", b"/", None).unwrap();
            for (k, v) in [
                ("Host", "example.org"),
                ("User-Agent", "Mozilla/5.0 Firefox/128.0"),
                ("Accept", "text/html"),
                ("Accept-Language", "en-US"),
                ("Accept-Encoding", "gzip"),
                ("Connection", "keep-alive"),
            ] {
                req.insert_header(k, v).unwrap();
            }
            let ok = p
                .request(&req, &Body::Empty, a, a, "example.org")
                .await
                .unwrap();
            let mut header = ResponseHeader::build(200, None).unwrap();
            header.insert_header("Content-Type", "text/html").unwrap();
            ok.response(&header, Bytes::from_static(b"Welcome"))
                .await
                .unwrap();
            let bad = p
                .request(&req, &Body::Empty, a, a, "example.org")
                .await
                .unwrap();
            assert_eq!(
                bad.response(
                    &header,
                    Bytes::from_static(b"<title>Index of /</title><h1>Index of /</h1>")
                )
                .await,
                Err(403)
            );
            req.set_raw_path(b"/?q=%3Cscript%3Ealert(1)%3C/script%3E")
                .unwrap();
            assert!(matches!(
                p.request(&req, &Body::Empty, a, a, "example.org").await,
                Err(403)
            ));
        }
    }
}
