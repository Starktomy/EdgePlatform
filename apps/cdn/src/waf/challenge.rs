//! Short-lived, node-local visual challenges. Answers are never put in cookies,
//! URLs, access logs, SVG text or HTML attributes.
use super::limits::{Counters, Key, Limit};
use http::Method;
use lru::LruCache;
use openssl::rand::rand_bytes;
use pingora::{
    Result,
    http::{RequestHeader, ResponseHeader},
    proxy::Session,
};
use sha2::{Digest, Sha256};
use std::{
    fmt::Write,
    net::IpAddr,
    num::NonZeroUsize,
    sync::Mutex,
    time::{Duration, Instant},
};

pub const PATH: &str = "/.well-known/edge-waf/verify";
const COOKIE: &str = "__Host-EdgeClearance";
const TTL: u64 = 300;
static VERIFICATION_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(128);
type Binding = [u8; 32];

struct Puzzle {
    binding: Binding,
    code: String,
    until: Instant,
}
pub(super) struct Challenges {
    puzzles: Mutex<LruCache<String, Puzzle>>,
    cleared: Mutex<LruCache<String, (Binding, Instant)>>,
    issuance: Counters,
}
impl Default for Challenges {
    fn default() -> Self {
        Self {
            puzzles: Mutex::new(LruCache::new(NonZeroUsize::new(8192).unwrap())),
            cleared: Mutex::new(LruCache::new(NonZeroUsize::new(32768).unwrap())),
            issuance: Counters::default(),
        }
    }
}

pub(super) fn binding(
    req: &RequestHeader,
    host: &str,
    site: [u8; 16],
    policy: [u8; 32],
    ip: IpAddr,
) -> Binding {
    let mut d = Sha256::new();
    d.update(site);
    d.update(policy);
    d.update(host);
    d.update([0]);
    d.update(ip.to_string());
    d.update([0]);
    if let Some(ua) = req.headers.get("user-agent") {
        d.update(ua.as_bytes())
    }
    d.finalize().into()
}

// Strip the private cookie before cache lookup and upstream forwarding. Do not
// change the representation of application cookies unless a token is present.
pub fn take_cookie(req: &mut RequestHeader) -> Result<Option<String>> {
    let mut token = None;
    let mut kept = Vec::new();
    let mut found = false;
    let mut duplicate = false;
    for value in req.headers.get_all("cookie") {
        let mut fields = Vec::new();
        for part in value.as_bytes().split(|b| *b == b';') {
            let part = part.trim_ascii();
            let mut kv = part.splitn(2, |b| *b == b'=');
            if kv
                .next()
                .is_some_and(|k| k.trim_ascii().eq_ignore_ascii_case(COOKIE.as_bytes()))
            {
                duplicate |= found;
                found = true;
                token = kv
                    .next()
                    .and_then(|t| std::str::from_utf8(t).ok())
                    .filter(|s| valid_token(s))
                    .map(str::to_owned);
            } else if !part.is_empty() {
                fields.push(part)
            }
        }
        if !fields.is_empty() {
            kept.push(fields.join(&b"; "[..]))
        }
    }
    if found {
        req.remove_header("cookie");
        for field in kept {
            req.append_header("cookie", field)?;
        }
    }
    Ok(if duplicate { None } else { token })
}

fn valid_token(s: &str) -> bool {
    s.len() == 48 && s.bytes().all(|c| c.is_ascii_hexdigit())
}
fn random_token() -> Option<String> {
    let mut v = [0; 24];
    rand_bytes(&mut v).ok()?;
    Some(hex::encode(v))
}
impl Challenges {
    pub fn valid(&self, token: Option<&str>, who: Binding) -> bool {
        token.is_some_and(|t| {
            self.cleared.lock().is_ok_and(|s| {
                s.peek(t)
                    .is_some_and(|(b, exp)| *b == who && Instant::now() < *exp)
            })
        })
    }
    fn issue(&self, who: Binding, key: Key) -> Option<(String, String)> {
        if self.issuance.exceeded(
            key,
            Limit {
                requests: 15,
                seconds: 60,
            },
            Instant::now(),
        ) {
            return None;
        }
        let id = random_token()?;
        let mut random = [0u8; 80];
        rand_bytes(&mut random).ok()?;
        let mut code = String::with_capacity(5);
        for &b in &random[..21] {
            if b < 250 {
                code.push(char::from(b'0' + b % 10));
                if code.len() == 5 {
                    break;
                }
            }
        }
        while code.len() < 5 {
            let mut extra = [0u8; 16];
            rand_bytes(&mut extra).ok()?;
            for &b in &extra {
                if b < 250 {
                    code.push(char::from(b'0' + b % 10));
                    if code.len() == 5 {
                        break;
                    }
                }
            }
        }
        let image = image(&code, &random[21..]);
        self.puzzles.lock().ok()?.put(
            id.clone(),
            Puzzle {
                binding: who,
                code,
                until: Instant::now() + Duration::from_secs(120),
            },
        );
        let page = format!(
            r#"<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>访问验证</title>
<style>body{{font:16px system-ui;background:#f4f7fb;color:#152c48}}main{{margin:12vh auto;padding:2rem;background:white;border:1px solid #dae3ee;border-radius:16px;max-width:22rem}}input,button{{font:inherit;padding:.6rem;border-radius:6px;border:1px solid #acbaca}}button{{background:#1854cb;color:white}}svg{{display:block;margin:1rem 0;max-width:100%}}</style>
<main><h2>请完成访问验证</h2><p>输入图中的五位数字。验证码两分钟内有效。</p>{image}
<form><input aria-label="验证码" required inputmode="numeric" maxlength="5" pattern="[0-9]{{5}}" autocomplete="off"> <button>验证</button></form>
<p role="status"></p><a href="">换一张</a><noscript>请启用 JavaScript 后刷新。</noscript></main>
<script nonce="{id}">document.querySelector('form').onsubmit=async e=>{{e.preventDefault();const f=e.target;f.querySelector('button').disabled=true;try{{const r=await fetch('{PATH}',{{method:'POST',body:'{id}='+f.querySelector('input').value,credentials:'same-origin',redirect:'error'}});if(r.status===204){{location.reload();return}}}}catch{{}}document.querySelector('[role=status]').textContent='验证失败，请刷新重试。'}}</script></html>"#
        );
        Some((id, page))
    }

    fn solve(&self, who: Binding, data: &[u8]) -> Option<String> {
        let (id, answer) = std::str::from_utf8(data).ok()?.split_once('=')?;
        if !valid_token(id) {
            return None;
        }
        let puzzle = self.puzzles.lock().ok()?.pop(id)?;
        if puzzle.binding != who || puzzle.until <= Instant::now() || puzzle.code != answer {
            return None;
        }
        let token = random_token()?;
        self.cleared.lock().ok()?.put(
            token.clone(),
            (who, Instant::now() + Duration::from_secs(TTL)),
        );
        Some(token)
    }
    pub async fn verify(
        &self,
        s: &mut Session,
        who: Binding,
        site: [u8; 16],
        peer: IpAddr,
    ) -> Result<bool> {
        let req = s.req_header();
        if req.method != Method::POST
            || req.uri.query().is_some()
            || req.headers.contains_key("transfer-encoding")
            || req.headers.contains_key("content-encoding")
            || req.headers.get_all("content-length").iter().count() != 1
            || req.headers.get("content-length").is_none_or(|v| v != "54")
        {
            return deny(s, 403).await;
        }
        // Bound POST reads even when a sender has no pending ticket. Keep this
        // budget independent of the browser's User-Agent or submitted answer.
        if self.issuance.exceeded(
            Key {
                site,
                rule: [0; 32],
                peer,
            },
            Limit {
                requests: 30,
                seconds: 60,
            },
            Instant::now(),
        ) {
            return deny(s, 429).await;
        }
        let Ok(_slot) = VERIFICATION_SLOTS.try_acquire() else {
            return deny(s, 503).await;
        };
        let read = async {
            let mut data = Vec::with_capacity(54);
            while let Some(part) = s.read_request_body().await? {
                if data.len() + part.len() > 54 {
                    return Ok(None);
                }
                data.extend_from_slice(&part);
            }
            Ok::<_, Box<pingora::Error>>(self.solve(who, &data))
        };
        let Some(token) = tokio::time::timeout(Duration::from_secs(5), read)
            .await
            .ok()
            .transpose()?
            .flatten()
        else {
            return deny(s, 403).await;
        };
        let mut header = ResponseHeader::build(204, None)?;
        header.insert_header("cache-control", "no-store")?;
        header.insert_header(
            "set-cookie",
            format!("{COOKIE}={token}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age={TTL}"),
        )?;
        s.write_response_header(Box::new(header), true).await?;
        Ok(true)
    }
    pub async fn prompt(&self, s: &mut Session, who: Binding, key: Key) -> Result<bool> {
        if s.req_header().method != Method::GET || !s.is_body_empty() {
            return deny(s, 403).await;
        }
        let Some((nonce, page)) = self.issue(who, key) else {
            return deny(s, 403).await;
        };
        let mut header = ResponseHeader::build(403, None)?;
        header.insert_header("content-type", "text/html; charset=utf-8")?;
        header.insert_header("cache-control", "private, no-store")?;
        header.insert_header("referrer-policy", "no-referrer")?;
        header.insert_header("x-content-type-options", "nosniff")?;
        header.insert_header("content-security-policy",format!("default-src 'none'; frame-ancestors 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'"))?;
        header.insert_header("content-length", page.len().to_string())?;
        s.write_response_header(Box::new(header), false).await?;
        s.write_response_body(Some(page.into()), true).await?;
        Ok(true)
    }
}

async fn deny(s: &mut Session, status: u16) -> Result<bool> {
    s.set_keepalive(None);
    s.respond_error(status).await?;
    Ok(true)
}

// Five bitmap digits with independent offsets and stroke noise. No answer text.
fn image(code: &str, r: &[u8]) -> String {
    const DIGITS: [[u8; 7]; 10] = [
        [14, 17, 19, 21, 25, 17, 14],
        [4, 12, 4, 4, 4, 4, 14],
        [14, 17, 1, 2, 4, 8, 31],
        [30, 1, 1, 14, 1, 1, 30],
        [2, 6, 10, 18, 31, 2, 2],
        [31, 16, 16, 30, 1, 1, 30],
        [14, 16, 16, 30, 17, 17, 14],
        [31, 1, 2, 4, 8, 8, 8],
        [14, 17, 17, 14, 17, 17, 14],
        [14, 17, 17, 15, 1, 1, 14],
    ];
    let mut svg = String::from(
        r#"<svg width="260" height="76" viewBox="0 0 260 76" role="img" aria-label="五位数字"><rect width="260" height="76" rx="8" fill="aliceblue"/>"#,
    );
    let mut strokes = Vec::new();
    for (i, d) in code.bytes().enumerate() {
        for (y, row) in DIGITS[(d - b'0') as usize].iter().enumerate() {
            for x in 0..5 {
                if row & (16 >> x) == 0 {
                    continue;
                }
                let a = 12 + i * 48 + x * 7 + (r[i * 7 + y] % 4) as usize;
                let b = 8 + (r[35 + i] % 12) as usize + y * 7;
                strokes.push(format!("M{a} {b}h7v7h-7z"));
            }
        }
    }
    for i in (1..strokes.len()).rev() {
        strokes.swap(i, r[i % r.len()] as usize % (i + 1))
    }
    let _ = write!(
        svg,
        r#"<path fill="midnightblue" d="{}"/>"#,
        strokes.join("")
    );
    for v in r[40..].chunks_exact(3) {
        let _ = write!(
            svg,
            r#"<path fill="none" stroke="steelblue" stroke-opacity=".45" stroke-width="2" d="M0 {}Q130 {} 260 {}"/>"#,
            v[0] % 76,
            v[1] % 76,
            v[2] % 76
        );
    }
    svg.push_str("</svg>");
    svg
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_attempt_expiry_and_clearance_scope() {
        let state = Challenges::default();
        let key = Key {
            site: [1; 16],
            rule: [2; 32],
            peer: "::1".parse().unwrap(),
        };
        let who = [7; 32];
        let (token, page) = state.issue(who, key).unwrap();
        assert!(page.contains(&format!("nonce=\"{token}\"")));
        let answer = state
            .puzzles
            .lock()
            .unwrap()
            .peek(&token)
            .unwrap()
            .code
            .clone();
        let data = format!("{token}={answer}");
        let cookie = state.solve(who, data.as_bytes()).unwrap();
        assert!(state.solve(who, data.as_bytes()).is_none());
        assert!(state.valid(Some(&cookie), who));
        assert!(!state.valid(Some(&cookie), [8; 32]));
        state.cleared.lock().unwrap().get_mut(&cookie).unwrap().1 = Instant::now();
        assert!(!state.valid(Some(&cookie), who));
        for bad in [false, true] {
            let id = random_token().unwrap();
            state.puzzles.lock().unwrap().put(
                id.clone(),
                Puzzle {
                    binding: who,
                    code: "12345".into(),
                    until: if bad {
                        Instant::now()
                    } else {
                        Instant::now() + Duration::from_secs(5)
                    },
                },
            );
            assert!(
                state
                    .solve(
                        who,
                        format!("{id}={}", if bad { "12345" } else { "54321" }).as_bytes()
                    )
                    .is_none()
            );
            assert!(state.solve(who, format!("{id}=12345").as_bytes()).is_none());
        }
    }
    #[tokio::test]
    async fn verified_post_sets_scoped_cookie_and_later_block_still_runs() {
        use crate::{
            artifact,
            waf::{Context, Engine, Policy, geo},
        };
        use artifact::waf_rule::{Action, Kind};
        use pingora::protocols::l4::stream::Stream;
        use prost::Message;
        use tokio::{io::AsyncWriteExt, net::UnixStream};

        async fn session(msg: &str) -> (Session, UnixStream) {
            let (mut client, server) = UnixStream::pair().unwrap();
            client.write_all(msg.as_bytes()).await.unwrap();
            let mut s = Session::new_h1(Box::new(Stream::from(server)));
            s.read_request().await.unwrap();
            (s, client)
        }
        let policy = Policy::decode(
            &artifact::WafPolicy {
                mode: "enforce".into(),
                report_hits: true,
                rules: vec![
                    artifact::WafRule {
                        priority: 1,
                        kind: Kind::PathPrefix as i32,
                        expression: "/".into(),
                        action: Action::Challenge as i32,
                        ..Default::default()
                    },
                    artifact::WafRule {
                        priority: 2,
                        kind: Kind::PathPrefix as i32,
                        expression: "/private".into(),
                        action: Action::Block as i32,
                        ..Default::default()
                    },
                ],
            }
            .encode_to_vec(),
        )
        .unwrap();
        let engine = Engine::default();
        let db = geo::Databases::default();
        let context = || Context {
            host: "example.test",
            path: Some("/"),
            site: [1; 16],
            peer: "192.0.2.9".parse().unwrap(),
            remote: "192.0.2.9:31234".parse().unwrap(),
            local: "192.0.2.2:443".parse().unwrap(),
            empty: true,
            cookie: None,
            geo: &db,
        };
        let mut hits = vec![];
        let (mut get, _get_client) = session("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n").await;
        assert!(
            policy
                .filter(&mut get, &engine, context(), &mut hits, &mut None)
                .await
                .unwrap()
        );
        let header = get.response_written().unwrap();
        assert_eq!(header.status, 403);
        assert_eq!(header.headers["cache-control"], "private, no-store");
        assert_eq!(hits[0].decision, "challenge");
        // Inspect test process state directly, without inferring digits from the image.
        let answer = {
            let puzzles = engine.challenges.puzzles.lock().unwrap();
            let (id, puzzle) = puzzles.peek_lru().unwrap();
            format!("{id}={}", puzzle.code)
        };
        let post = format!(
            "POST {PATH} HTTP/1.1\r\nHost: example.test\r\nContent-Length: 54\r\n\r\n{answer}"
        );
        let (mut verify, _post_client) = session(&post).await;
        hits.clear();
        assert!(
            policy
                .filter(
                    &mut verify,
                    &engine,
                    Context {
                        empty: false,
                        path: Some(PATH),
                        ..context()
                    },
                    &mut hits,
                    &mut None
                )
                .await
                .unwrap()
        );
        let header = verify.response_written().unwrap();
        assert_eq!(header.status, 204);
        let cookie = header.headers["set-cookie"].to_str().unwrap();
        assert!(cookie.ends_with("; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=300"));
        let cookie = cookie.split(';').next().unwrap();
        for (path, blocked) in [("/", false), ("/private", true)] {
            let (mut req, _client) = session(&format!(
                "GET {path} HTTP/1.1\r\nHost: example.test\r\nCookie: {cookie}\r\n\r\n"
            ))
            .await;
            let token = take_cookie(req.req_header_mut()).unwrap();
            assert!(!req.req_header().headers.contains_key("cookie"));
            hits.clear();
            assert_eq!(
                policy
                    .filter(
                        &mut req,
                        &engine,
                        Context {
                            cookie: token.as_deref(),
                            path: Some(path),
                            ..context()
                        },
                        &mut hits,
                        &mut None
                    )
                    .await
                    .unwrap(),
                blocked
            );
            assert_eq!(hits[0].decision, "cleared");
            if blocked {
                assert_eq!(hits[1].decision, "block");
            }
        }
        let (mut replay, _replay_client) = session(&post).await;
        policy
            .filter(
                &mut replay,
                &engine,
                Context {
                    empty: false,
                    path: Some(PATH),
                    ..context()
                },
                &mut vec![],
                &mut None,
            )
            .await
            .unwrap();
        assert_eq!(replay.response_written().unwrap().status, 403);
    }

    #[test]
    fn only_private_cookie_is_removed() {
        let mut req = RequestHeader::build(Method::GET, b"/", None).unwrap();
        let token = random_token().unwrap();
        req.append_header("cookie", format!("order=1; {COOKIE}={token}; app=2"))
            .unwrap();
        assert_eq!(take_cookie(&mut req).unwrap(), Some(token));
        assert_eq!(req.headers["cookie"], "order=1; app=2");
    }
}
