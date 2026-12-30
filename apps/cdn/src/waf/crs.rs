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

static ENGINES: [OnceLock<ModSecurity>; 4] = [const { OnceLock::new() }; 4];
static SLOTS: Semaphore = Semaphore::const_new(128);
static CPU_SLOTS: Semaphore = Semaphore::const_new(32);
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
        .tempdir_in(std::env::temp_dir())?;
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
    // Admission reserves both inspection phases before contacting the origin.
    permit: SemaphorePermit<'static>,
    pub profile: Profile,
    pub body: Bytes,
}
#[derive(Debug, PartialEq)]
pub struct Failure {
    code: u16,
    phase: u32,
    ids: Vec<u32>,
}
impl From<u16> for Failure {
    fn from(code: u16) -> Self {
        Self {
            code,
            phase: 0,
            ids: Vec::new(),
        }
    }
}
impl Failure {
    fn intervention(tx: &Transaction, phase: u32, skip: usize) -> Self {
        let mut ids = Vec::new();
        for value in tx.matched_rules().iter().skip(skip) {
            if let Ok(id @ 910000..=999999) = value.parse::<u32>()
                && !ids.contains(&id)
            {
                ids.push(id);
                if ids.len() == 16 {
                    break;
                }
            }
        }
        Self {
            code: 403,
            phase: if ids.is_empty() { 0 } else { phase },
            ids,
        }
    }
}
impl Profile {
    pub fn new(name: &str, priority: u32, enforce: bool, report: bool) -> Result<Self> {
        let i = ["crs-v4-pl1", "crs-v4-pl2", "crs-v4-pl3", "crs-v4-pl4"]
            .iter()
            .position(|x| *x == name)
            .ok_or_else(|| anyhow::anyhow!("unknown CRS profile"))?;
        let engine = match ENGINES[i].get() {
            Some(engine) => engine,
            None => {
                let compiled = compile(i + 1)?;
                ENGINES[i].get_or_init(|| compiled)
            }
        };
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
    pub fn outcome(&self, hits: &mut Vec<WafHit>, failure: impl Into<Failure>) -> Option<u16> {
        let Failure { code, phase, ids } = failure.into();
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
                crs_phase: phase,
                crs_rule_ids: ids,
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
    ) -> Result<Exchange, Failure> {
        let permit = SLOTS.try_acquire().map_err(|_| 503u16)?;
        let (body, body_err) = match body {
            Body::Empty => (Bytes::new(), None),
            Body::Ready { raw, .. } => (raw.clone(), None),
            Body::Unavailable(code) => (Bytes::new(), Some(*code)),
        };
        let req = req.clone();
        let host = host.to_string();
        run(move || {
            let mut tx = self.engine.new_transaction();
            tx.set_client_addr(&peer.ip().to_canonical().to_string(), peer.port());
            tx.set_server_addr(&local.ip().to_string(), local.port());
            tx.set_server_name(&host);
            let protocol = match req.version {
                http::Version::HTTP_3 => "HTTP/3.0",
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
            if tx.has_intervention() {
                let code = Failure::intervention(&tx, 1, 0);
                tx.process_logging()?;
                return Ok(Err(code));
            }
            if let Some(code) = body_err {
                tx.process_logging()?;
                return Ok(Err(code.into()));
            }
            if !body.is_empty() {
                tx.append_request_body(&body)?;
            }
            tx.process_request_body()?;
            if tx.has_intervention() || tx.request_body_error().is_some() {
                let code = if tx.has_intervention() {
                    Failure::intervention(&tx, 2, 0)
                } else {
                    400u16.into()
                };
                tx.process_logging()?;
                return Ok(Err(code));
            }
            Ok(Ok(Exchange {
                permit,
                tx,
                profile: self,
                body,
            }))
        })
        .await
    }
}

// Own CPU concurrency in the blocking task without holding it across origin I/O.
async fn run<T: Send + 'static>(
    job: impl FnOnce() -> Result<Result<T, Failure>> + Send + 'static,
) -> Result<T, Failure> {
    let permit = CPU_SLOTS.try_acquire().map_err(|_| 503u16)?;
    match tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            job()
        }),
    )
    .await
    {
        Ok(Ok(Ok(v))) => v,
        _ => Err(503u16.into()),
    }
}
impl Exchange {
    pub async fn response(mut self, head: &ResponseHeader, body: Bytes) -> Result<(), Failure> {
        if body.len() > MAX_RESPONSE
            || head
                .headers
                .get_all("content-encoding")
                .iter()
                .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
        {
            return Err(415u16.into());
        }
        let h = head.clone();
        run(move || {
            let _permit = self.permit;
            let tx = &mut self.tx;
            tx.set_response_status(h.status.as_u16(), "HTTP/1.1");
            for (k, v) in &h.headers {
                tx.add_response_header_bytes(k.as_str().as_bytes(), v.as_bytes())?;
            }
            let skip = tx.matched_rules().len();
            tx.process_response_headers()?;
            let phase = if tx.has_intervention() { 3 } else { 4 };
            if !tx.has_intervention() {
                if !body.is_empty() {
                    tx.append_response_body(&body)?;
                }
                tx.process_response_body()?;
            }
            let denial = tx
                .has_intervention()
                .then(|| Failure::intervention(tx, phase, skip));
            tx.process_logging()?;
            Ok(denial.map_or(Ok(()), Err))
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
            // Other requests consume the entire remaining budget while this
            // origin responds. The admitted response must still be inspected.
            let busy = SLOTS.try_acquire_many(127).unwrap();
            assert!(matches!(
                p.request(&req, &Body::Empty, a, a, "example.org").await,
                Err(Failure { code: 503, .. })
            ));
            ok.response(&header, Bytes::from_static(b"Welcome"))
                .await
                .unwrap();
            drop(busy);
            assert_eq!(SLOTS.available_permits(), 128);
            let bad = p
                .request(&req, &Body::Empty, a, a, "example.org")
                .await
                .unwrap();
            let err = bad
                .response(
                    &header,
                    Bytes::from_static(b"<title>Index of /</title><h1>Index of /</h1>"),
                )
                .await
                .unwrap_err();
            assert_eq!(err.code, 403);
            assert_eq!(err.phase, 4);
            assert!(!err.ids.is_empty());
            req.set_raw_path(b"/?q=%3Cscript%3Ealert(1)%3C/script%3E")
                .unwrap();
            assert!(matches!(
                p.request(&req, &Body::Empty, a, a, "example.org").await,
                Err(Failure {
                    code: 403,
                    phase: 2,
                    ..
                })
            ));
        }
    }
}
