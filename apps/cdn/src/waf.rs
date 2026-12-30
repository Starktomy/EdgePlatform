mod challenge;
pub mod crs;
pub mod geo;
mod inspect;
mod limits;

use crate::{
    artifact::{
        self,
        waf_rule::{Action, Kind},
    },
    pb::WafHit,
    snapshot::valid_path,
};
use anyhow::{Result, bail, ensure};
pub use challenge::{PATH as VERIFY_PATH, take_cookie};
use http::HeaderMap;
use inspect::{Body, Signature};
use limits::{Key, Limit};
use percent_encoding::percent_decode_str;
use pingora::{http::RequestHeader, proxy::Session};
use prost::Message;
use sha2::{Digest, Sha256};
use std::{borrow::Cow, net::IpAddr, str::FromStr, time::Instant};

pub fn policy_path(raw: &str) -> Option<Cow<'_, str>> {
    let decoded = percent_decode_str(raw).decode_utf8().ok()?;
    (valid_path(&decoded) && !decoded.chars().any(char::is_control)).then_some(decoded)
}

#[derive(Default)]
pub struct Engine {
    counters: limits::Counters,
    challenges: challenge::Challenges,
}

#[derive(Debug)]
enum Matcher {
    PathPrefix(String),
    QueryPair(String, String),
    HeaderContains(String, String),
    ClientCidr { network: IpAddr, bits: u8 },
    BodySizeGreater(u64),
    BodyContains(String),
    JsonPair(String, String),
    Managed(Signature),
    Bot(String),
    Country(String),
    Region(String),
    Asn(u32),
    Method(String),
}

#[derive(Debug)]
struct Rule {
    priority: u32,
    matchers: Vec<Matcher>,
    any: bool,
    action: Action,
    limit: Option<Limit>,
    fingerprint: [u8; 32],
}

#[derive(Debug)]
pub struct Policy {
    enforce: bool,
    rules: Vec<Rule>,
    report: bool,
    fingerprint: [u8; 32],
    geo: bool,
    challenge: bool,
    crs: Option<crs::Profile>,
}

fn parse_leaf(kind: Kind, x: String) -> Result<Matcher> {
    ensure!(
        !x.is_empty() && x.len() <= 512 && !x.chars().any(char::is_control),
        "invalid WAF expression"
    );
    Ok(match kind {
        Kind::PathPrefix => {
            ensure!(!x.contains('*') && valid_path(&x), "invalid WAF prefix");
            Matcher::PathPrefix(x)
        }
        Kind::QueryPair | Kind::HeaderContains | Kind::JsonPair => {
            let (k, v) = x
                .split_once(if kind == Kind::HeaderContains {
                    ':'
                } else {
                    '='
                })
                .ok_or_else(|| anyhow::anyhow!("expected WAF pair"))?;
            if kind == Kind::JsonPair {
                ensure!(
                    k.starts_with('/')
                        && k.matches('/').count() <= 32
                        && !k.replace("~0", "").replace("~1", "").contains('~'),
                    "invalid JSON pointer"
                );
                Matcher::JsonPair(k.into(), v.into())
            } else {
                ensure!(
                    !k.is_empty()
                        && k.len() <= 96
                        && v.len() <= 256
                        && k.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                    "invalid WAF pair"
                );
                if kind == Kind::QueryPair {
                    ensure!(!v.contains(['&', '#']), "invalid query value");
                    Matcher::QueryPair(k.into(), v.into())
                } else {
                    ensure!(!v.is_empty(), "empty header marker");
                    Matcher::HeaderContains(k.to_ascii_lowercase(), v.into())
                }
            }
        }
        Kind::ClientCidr => {
            let (network, bits) = parse_cidr(&x)?;
            ensure!(!network.is_multicast(), "invalid address");
            Matcher::ClientCidr { network, bits }
        }
        Kind::BodySizeGt => {
            let n = x.parse::<u64>()?;
            ensure!((1..=1 << 30).contains(&n), "invalid WAF limit");
            Matcher::BodySizeGreater(n)
        }
        Kind::BodyContains => Matcher::BodyContains(x),
        Kind::Managed => Matcher::Managed(match x.as_str() {
            "sqli-v1" => Signature::Sqli,
            "xss-v1" => Signature::Xss,
            _ => bail!("unknown managed rule version"),
        }),
        Kind::Bot => {
            ensure!(
                matches!(x.as_str(), "crawler" | "automated" | "missing"),
                "unknown bot class"
            );
            Matcher::Bot(x)
        }
        Kind::Country | Kind::Region => {
            let country = |s: &str| s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase());
            if kind == Kind::Country {
                ensure!(country(&x), "expected ISO country");
                Matcher::Country(x)
            } else {
                ensure!(
                    x.split_once('-').is_some_and(|(c, s)| country(c)
                        && (1..=3).contains(&s.len())
                        && s.bytes()
                            .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())),
                    "expected subdivision"
                );
                Matcher::Region(x)
            }
        }
        Kind::Asn => {
            let n = x.parse::<u32>()?;
            ensure!(n > 0, "bad ASN");
            Matcher::Asn(n)
        }
        Kind::Method => {
            ensure!(
                x.len() <= 16
                    && x.as_bytes()[0].is_ascii_uppercase()
                    && x.bytes().all(|b| b.is_ascii_uppercase()
                        || b.is_ascii_digit()
                        || b == b'-'
                        || b == b'_'),
                "invalid method"
            );
            Matcher::Method(x)
        }
        _ => bail!("group nesting or unspecified WAF matcher"),
    })
}

impl Policy {
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let wire = artifact::WafPolicy::decode(raw)?;
        ensure!(
            matches!(wire.mode.as_str(), "observe" | "enforce")
                && (1..=128).contains(&wire.rules.len()),
            "invalid WAF policy"
        );
        let mut rules = Vec::with_capacity(wire.rules.len());
        let mut total = 0;
        let mut geo = false;
        let mut crs = None;
        for r in wire.rules {
            ensure!(crs.is_none(), "CRS must run last");
            ensure!(
                r.priority <= 1_000_000
                    && rules.last().is_none_or(|p: &Rule| p.priority < r.priority),
                "invalid WAF priority"
            );
            let action = Action::try_from(r.action)?;
            ensure!(action != Action::Unspecified, "missing WAF action");
            let kind = Kind::try_from(r.kind)?;
            if kind == Kind::Managed && r.expression.starts_with("crs-v4-") {
                ensure!(
                    r.requests == 0
                        && r.window_seconds == 0
                        && r.conditions.is_empty()
                        && action != Action::Challenge
                        && total < 256,
                    "invalid CRS action"
                );
                crs = Some(crs::Profile::new(
                    &r.expression,
                    r.priority,
                    wire.mode == "enforce" && action == Action::Block,
                    wire.report_hits,
                )?);
                continue;
            }
            let fingerprint = Sha256::digest(r.encode_to_vec()).into();
            let limit = match (r.requests, r.window_seconds) {
                (0, 0) => None,
                (1..=1_000_000, 1..=3600) => Some(Limit {
                    requests: r.requests,
                    seconds: r.window_seconds,
                }),
                _ => bail!("invalid WAF threshold"),
            };
            let matchers = if matches!(kind, Kind::Any | Kind::All) {
                let min = if kind == Kind::All && limit.is_some() {
                    1
                } else {
                    2
                };
                ensure!(
                    r.expression.is_empty() && (min..=8).contains(&r.conditions.len()),
                    "invalid WAF group"
                );
                r.conditions
                    .into_iter()
                    .map(|c| parse_leaf(Kind::try_from(c.kind)?, c.expression))
                    .collect::<Result<Vec<_>>>()?
            } else {
                ensure!(
                    r.conditions.is_empty() && limit.is_none(),
                    "unexpected WAF group data"
                );
                vec![parse_leaf(kind, r.expression)?]
            };
            total += matchers.len();
            ensure!(total <= 256, "too many WAF conditions");
            geo |= matchers.iter().any(|m| {
                matches!(
                    m,
                    Matcher::Country(_) | Matcher::Region(_) | Matcher::Asn(_)
                )
            });
            rules.push(Rule {
                priority: r.priority,
                matchers,
                any: kind == Kind::Any,
                action,
                limit,
                fingerprint,
            });
        }
        Ok(Self {
            enforce: wire.mode == "enforce",
            challenge: wire.mode == "enforce"
                && rules.iter().any(|r| r.action == Action::Challenge),
            rules,
            report: wire.report_hits,
            crs,
            fingerprint: Sha256::digest(raw).into(),
            geo,
        })
    }
    pub fn requires_crs(&self) -> bool {
        self.crs.is_some()
    }
    pub fn validate_geo(&self, db: &geo::Databases) -> Result<()> {
        for rule in &self.rules {
            for m in &rule.matchers {
                db.check(m)?;
            }
        }
        Ok(())
    }
}

struct Facts<'a> {
    req: &'a RequestHeader,
    path: Option<&'a str>,
    scans: &'a inspect::Scans,
    peer: Option<IpAddr>,
    location: &'a geo::Location,
    empty: bool,
    body: Option<&'a Body>,
}

fn bot(headers: &HeaderMap, class: &str) -> bool {
    let mut agents = headers
        .get_all("user-agent")
        .iter()
        .map(|v| String::from_utf8_lossy(v.as_bytes()))
        .filter(|v| !v.trim().is_empty())
        .peekable();
    if class == "missing" {
        return agents.peek().is_none();
    }
    let markers: &[&str] = if class == "crawler" {
        &["bot", "crawler", "spider", "slurp"]
    } else {
        &[
            "curl/",
            "wget/",
            "headlesschrome",
            "python-requests",
            "python-httpx",
            "go-http-client",
            "scrapy/",
            "selenium",
            "playwright",
            "libwww-perl",
        ]
    };
    agents.any(|ua| {
        let lower = ua.to_ascii_lowercase();
        markers.iter().any(|m| lower.contains(m))
    })
}

impl Rule {
    // A missing body means "need inspection". A decisive cheap predicate can
    // discard that requirement for the whole group in either argument order.
    fn matches(&self, f: &Facts) -> Option<Result<bool, u16>> {
        let mut pending = false;
        let mut failed = None;
        for m in &self.matchers {
            let req = f.req;
            let value = match m {
                Matcher::PathPrefix(prefix) => f.path.is_none_or(|s| s.starts_with(prefix)),
                Matcher::QueryPair(name, value) => req.uri.query().is_some_and(|q| {
                    q.split('&').any(|pair| {
                        pair.split_once('=')
                            .is_some_and(|(k, v)| query_matches(k, name) && query_matches(v, value))
                    })
                }),
                Matcher::HeaderContains(name, value) => req
                    .headers
                    .get_all(name.as_str())
                    .iter()
                    .any(|v| String::from_utf8_lossy(v.as_bytes()).contains(value)),
                Matcher::ClientCidr { network, bits } => {
                    f.peer.is_some_and(|ip| cidr_contains(*network, *bits, ip))
                }
                Matcher::BodySizeGreater(n) => body_is_greater(&req.headers, *n, f.empty),
                Matcher::Method(v) => req.method.as_str() == v,
                Matcher::Bot(class) => bot(&req.headers, class),
                Matcher::Country(v) => f.location.country.as_ref() == Some(v),
                Matcher::Region(v) => f.location.regions.contains(v),
                Matcher::Asn(v) => f.location.asn == Some(*v),
                Matcher::Managed(s) if f.scans.target(*s, &req.uri) => true,
                _ if f.empty => false,
                other => {
                    let Some(body) = f.body else {
                        pending = true;
                        continue;
                    };
                    let result = match other {
                        Matcher::BodyContains(t) => body.contains(t),
                        Matcher::JsonPair(k, v) => body.pair(k, v),
                        Matcher::Managed(s) => f.scans.body(*s, body),
                        _ => unreachable!(),
                    };
                    match result {
                        Ok(matched) => matched,
                        Err(code) => {
                            failed = Some(code);
                            continue;
                        }
                    }
                }
            };
            if value == self.any {
                return Some(Ok(self.any));
            }
        }
        if pending {
            None
        } else {
            Some(failed.map_or(Ok(!self.any), Err))
        }
    }
}

pub struct Context<'a> {
    pub host: &'a str,
    pub path: Option<&'a str>,
    pub site: [u8; 16],
    pub peer: IpAddr,
    pub remote: std::net::SocketAddr,
    pub local: std::net::SocketAddr,
    pub empty: bool,
    pub cookie: Option<&'a str>,
    pub geo: &'a geo::Databases,
}

#[derive(PartialEq, Eq, Debug)]
enum Decision {
    Log,
    Block,
    Throttle,
    Challenge,
    Cleared,
    Reject(u16),
    Uninspected,
}
impl Decision {
    fn name(&self) -> &'static str {
        match self {
            Self::Log => "observe",
            Self::Block => "block",
            Self::Throttle => "rate_limit",
            Self::Challenge => "challenge",
            Self::Cleared => "cleared",
            Self::Reject(_) => "reject_body",
            Self::Uninspected => "uninspected",
        }
    }
}
impl Policy {
    fn decide(
        &self,
        rule: &Rule,
        matched: Result<bool, u16>,
        over_limit: impl FnOnce(Limit) -> bool,
        cleared: bool,
    ) -> Option<Decision> {
        let observe = !self.enforce || rule.action == Action::Log;
        match matched {
            Err(code) => {
                return Some(if observe {
                    Decision::Uninspected
                } else {
                    Decision::Reject(code)
                });
            }
            Ok(false) => return None,
            Ok(true) => {}
        }
        if let Some(limit) = rule.limit
            && !over_limit(limit)
        {
            return None;
        }
        Some(if observe {
            Decision::Log
        } else if rule.action == Action::Challenge {
            if cleared {
                Decision::Cleared
            } else {
                Decision::Challenge
            }
        } else if rule.limit.is_some() {
            Decision::Throttle
        } else {
            Decision::Block
        })
    }

    pub async fn filter(
        &self,
        s: &mut Session,
        engine: &Engine,
        ctx: Context<'_>,
        hits: &mut Vec<WafHit>,
        exchange: &mut Option<crs::Exchange>,
    ) -> pingora::Result<bool> {
        let who = self.challenge.then(|| {
            challenge::binding(
                s.req_header(),
                ctx.host,
                ctx.site,
                self.fingerprint,
                ctx.peer,
            )
        });
        if ctx.path == Some(VERIFY_PATH) || s.req_header().uri.path() == VERIFY_PATH {
            let Some(who) = who else {
                return crate::proxy::reject(s, 403).await;
            };
            return engine.challenges.verify(s, who, ctx.site, ctx.peer).await;
        }
        let cleared = who.is_some_and(|id| engine.challenges.valid(ctx.cookie, id));
        let location = if self.geo {
            ctx.geo.lookup(Some(ctx.peer))
        } else {
            geo::Location::default()
        };
        let scans = inspect::Scans::default();
        let mut body = None;
        for rule in &self.rules {
            let matched = loop {
                let facts = Facts {
                    req: s.req_header(),
                    path: ctx.path,
                    scans: &scans,
                    peer: Some(ctx.peer),
                    location: &location,
                    empty: ctx.empty,
                    body: body.as_ref(),
                };
                if let Some(value) = rule.matches(&facts) {
                    break value;
                }
                match inspect::inspect(s).await {
                    Ok(read) => body = Some(read),
                    Err(code) => return crate::proxy::reject(s, code).await,
                }
            };
            let key = Key {
                site: ctx.site,
                rule: rule.fingerprint,
                peer: ctx.peer,
            };
            let Some(decision) = self.decide(
                rule,
                matched,
                |limit| engine.counters.exceeded(key, limit, Instant::now()),
                cleared,
            ) else {
                continue;
            };
            if self.report {
                hits.push(WafHit {
                    priority: rule.priority,
                    decision: decision.name().into(),
                    ..Default::default()
                });
            }
            match decision {
                Decision::Log | Decision::Cleared | Decision::Uninspected => continue,
                Decision::Throttle => return crate::proxy::reject(s, 429).await,
                Decision::Block => return crate::proxy::reject(s, 403).await,
                Decision::Reject(code) => return crate::proxy::reject(s, code).await,
                Decision::Challenge => {
                    let Some(who) = who else {
                        return crate::proxy::reject(s, 403).await;
                    };
                    return engine.challenges.prompt(s, who, key).await;
                }
            }
        }
        if let Some(profile) = self.crs {
            if !ctx.empty && body.is_none() {
                body = Some(match inspect::inspect(s).await {
                    Ok(read) => read,
                    Err(code) => return crate::proxy::reject(s, code).await,
                });
            }
            match profile
                .request(
                    s.req_header(),
                    body.as_ref().unwrap_or(&Body::Empty),
                    ctx.remote,
                    ctx.local,
                    ctx.host,
                )
                .await
            {
                Ok(tx) => *exchange = Some(tx),
                Err(code) => {
                    if let Some(status) = profile.outcome(hits, code) {
                        return crate::proxy::reject(s, status).await;
                    }
                }
            }
        }
        Ok(false)
    }

    #[cfg(test)]
    fn evaluate(
        &self,
        request: &RequestHeader,
        client: Option<IpAddr>,
        body_empty: bool,
    ) -> Option<Decision> {
        let path = policy_path(request.uri.path());
        let facts = Facts {
            req: request,
            path: path.as_deref(),
            scans: &Default::default(),
            peer: client,
            location: &geo::Location::default(),
            body: Some(&Body::Empty),
            empty: body_empty,
        };
        let mut found = None;
        for rule in &self.rules {
            let Some(d) = self.decide(rule, rule.matches(&facts).unwrap(), |_| true, false) else {
                continue;
            };
            if d != Decision::Log {
                return Some(d);
            }
            found = Some(d)
        }
        found
    }
}

fn parse_cidr(value: &str) -> Result<(IpAddr, u8)> {
    let (address, bits) = value
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("invalid CIDR"))?;
    let network = IpAddr::from_str(address)?;
    if let IpAddr::V6(v6) = network {
        ensure!(
            v6.to_ipv4_mapped().is_none(),
            "invalid IPv4-mapped IPv6 CIDR"
        );
    }
    let bits: u8 = bits.parse()?;
    let maximum = if network.is_ipv4() { 32 } else { 128 };
    ensure!(bits <= maximum, "invalid CIDR prefix length");
    Ok((network, bits))
}

fn query_matches(raw: &str, want: &str) -> bool {
    if raw == want {
        return true;
    }
    if raw.contains('+') {
        return percent_decode_str(&raw.replace('+', " ")).eq(want.bytes());
    }
    percent_decode_str(raw).eq(want.bytes())
}

fn body_is_greater(headers: &HeaderMap, limit: u64, body_empty: bool) -> bool {
    if headers.contains_key("transfer-encoding")
        || headers.get_all("content-length").iter().count() > 1
    {
        return true;
    }
    if let Some(value) = headers.get("content-length") {
        return value
            .to_str()
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .is_none_or(|size| size > limit);
    }
    // A streaming or chunked body has no proven upper bound before buffering.
    // Treat it as exceeding the configured size so no unbounded body can pass.
    !body_empty
}

fn cidr_contains(network: IpAddr, bits: u8, candidate: IpAddr) -> bool {
    match (network, candidate) {
        (IpAddr::V4(network), IpAddr::V4(candidate)) => {
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            u32::from(network) & mask == u32::from(candidate) & mask
        }
        (IpAddr::V6(network), IpAddr::V6(candidate)) => {
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            u128::from(network) & mask == u128::from(candidate) & mask
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Method;

    fn policy(enforce: bool) -> Policy {
        Policy::decode(
            &artifact::WafPolicy {
                mode: if enforce { "enforce" } else { "observe" }.into(),
                rules: vec![
                    artifact::WafRule {
                        priority: 1,
                        kind: Kind::PathPrefix as i32,
                        expression: "/private".into(),
                        action: Action::Block as i32,
                        ..Default::default()
                    },
                    artifact::WafRule {
                        priority: 2,
                        kind: Kind::ClientCidr as i32,
                        expression: "203.0.113.0/24".into(),
                        action: Action::Log as i32,
                        ..Default::default()
                    },
                ],
                report_hits: true,
            }
            .encode_to_vec(),
        )
        .unwrap()
    }
    #[test]
    fn evaluates_structured_rules_without_regex() {
        let request = RequestHeader::build(Method::GET, b"/private/a?mode=raw", None).unwrap();
        assert_eq!(
            policy(true).evaluate(&request, None, true),
            Some(Decision::Block)
        );
        assert_eq!(
            policy(false).evaluate(&request, None, true),
            Some(Decision::Log)
        );
        let other = RequestHeader::build(Method::GET, b"/public", None).unwrap();
        assert_eq!(
            policy(true).evaluate(&other, Some("203.0.113.9".parse().unwrap()), true),
            Some(Decision::Log)
        );
        assert_eq!(
            policy(true).evaluate(&other, Some("198.51.100.1".parse().unwrap()), true),
            None
        );
    }

    #[test]
    fn header_log_does_not_short_circuit_a_later_block() {
        use artifact::waf_rule::{Action, Kind};
        use prost::Message;

        let mut wire = artifact::WafPolicy {
            mode: "enforce".into(),
            report_hits: true,
            rules: vec![
                artifact::WafRule {
                    priority: 10,
                    kind: Kind::HeaderContains as i32,
                    expression: "User-Agent:ExampleBot".into(),
                    action: Action::Log as i32,
                    ..Default::default()
                },
                artifact::WafRule {
                    priority: 20,
                    kind: Kind::QueryPair as i32,
                    expression: "debug=true".into(),
                    action: Action::Block as i32,
                    ..Default::default()
                },
            ],
        };
        let policy = Policy::decode(&wire.encode_to_vec()).unwrap();
        let mut req = RequestHeader::build(Method::GET, b"/", None).unwrap();
        req.append_header("user-agent", "examplebot").unwrap();
        assert_eq!(policy.evaluate(&req, None, true), None);
        req.append_header("user-agent", "Client ExampleBot/1")
            .unwrap();
        assert_eq!(policy.evaluate(&req, None, true), Some(Decision::Log));
        req.set_uri("/?debug=true".parse().unwrap());
        assert_eq!(policy.evaluate(&req, None, true), Some(Decision::Block));
        wire.mode = "observe".into();
        let observe = Policy::decode(&wire.encode_to_vec()).unwrap();
        assert_eq!(observe.evaluate(&req, None, true), Some(Decision::Log));
        wire.rules[1].priority = 10;
        assert!(Policy::decode(&wire.encode_to_vec()).is_err());
    }

    #[test]
    fn shared_policy_path_rejects_ambiguous_names() {
        assert_eq!(policy_path("/pr%69vate").as_deref(), Some("/private"));
        for bad in [
            "/a/%2e%2e/b",
            "/%252f",
            "/a%00",
            "/a%0a",
            "/x%5cy",
            "/%ff",
            "/%",
        ] {
            assert!(policy_path(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn decoded_request_targets_and_unbounded_streams() {
        let mut policy = policy(true);
        policy.rules.push(Rule {
            priority: 3,
            any: false,
            limit: None,
            fingerprint: [0; 32],
            matchers: vec![Matcher::QueryPair("mode".into(), "bad value".into())],
            action: Action::Block,
        });
        for path in [
            "/%70rivate/a",
            "/public/%2e%2e/private",
            "/public?m%6fde=b%61d+value",
        ] {
            let r = RequestHeader::build(Method::GET, path.as_bytes(), None).unwrap();
            assert_eq!(policy.evaluate(&r, None, true), Some(Decision::Block));
        }
        assert!(body_is_greater(&HeaderMap::new(), 128, false));
        assert!(!body_is_greater(&HeaderMap::new(), 128, true));
    }

    #[test]
    fn groups_skip_unneeded_bodies_and_preserve_decisive_results() {
        let req = RequestHeader::build(Method::GET, b"/public", None).unwrap();
        let mut facts = Facts {
            req: &req,
            peer: None,
            path: Some("/public"),
            scans: &Default::default(),
            location: &geo::Location::default(),
            body: None,
            empty: false,
        };
        let mut p = policy(true);
        let rule = &mut p.rules[0];
        rule.matchers
            .insert(0, Matcher::BodyContains("marker".into()));
        assert_eq!(rule.matches(&facts), Some(Ok(false)));
        rule.any = true;
        assert_eq!(rule.matches(&facts), None);
        facts.body = Some(&Body::Unavailable(413));
        assert_eq!(rule.matches(&facts), Some(Err(413)));
        facts.path = Some("/private");
        assert_eq!(rule.matches(&facts), Some(Ok(true)));
        rule.any = false;
        assert_eq!(rule.matches(&facts), Some(Err(413)));
        assert_eq!(
            p.decide(&p.rules[0], Err(413), |_| false, false),
            Some(Decision::Reject(413))
        );
        p.enforce = false;
        assert_eq!(
            p.decide(&p.rules[0], Err(413), |_| false, false),
            Some(Decision::Uninspected)
        );
    }

    #[test]
    fn thresholds_and_clearance_apply_only_to_their_own_actions() {
        let mut p = policy(true);
        p.rules[0].limit = Some(Limit {
            requests: 1,
            seconds: 5,
        });
        assert_eq!(p.decide(&p.rules[0], Ok(true), |_| false, false), None);
        assert_eq!(
            p.decide(&p.rules[0], Ok(true), |_| true, true),
            Some(Decision::Throttle)
        );
        p.rules[0].action = Action::Challenge;
        assert_eq!(
            p.decide(&p.rules[0], Ok(true), |_| true, true),
            Some(Decision::Cleared)
        );
        assert_eq!(
            p.decide(&p.rules[0], Ok(true), |_| true, false),
            Some(Decision::Challenge)
        );
        p.rules[0].limit = None;
        p.rules[0].action = Action::Block;
        assert_eq!(
            p.decide(&p.rules[0], Ok(true), |_| false, true),
            Some(Decision::Block)
        );
    }

    #[test]
    fn geo_prerequisites_and_bot_classes_are_explicit() {
        let mut req = RequestHeader::build(Method::GET, b"/", None).unwrap();
        assert!(bot(&req.headers, "missing"));
        req.append_header("user-agent", "CURL/8").unwrap();
        assert!(bot(&req.headers, "automated"));
        assert!(!bot(&req.headers, "crawler"));
        req.append_header("user-agent", "ExampleBot/1").unwrap();
        assert!(bot(&req.headers, "crawler"));
        assert!(!bot(&req.headers, "missing"));
        let facts = Facts {
            req: &req,
            peer: None,
            path: Some("/"),
            scans: &Default::default(),
            location: &geo::Location {
                country: Some("US".into()),
                regions: vec!["US-CA".into()],
                asn: Some(64500),
            },
            empty: true,
            body: None,
        };
        for (kind, expr) in [
            (Kind::Country, "US"),
            (Kind::Region, "US-CA"),
            (Kind::Asn, "64500"),
        ] {
            let mut p = policy(true);
            p.rules[0].matchers = vec![parse_leaf(kind, expr.into()).unwrap()];
            assert!(p.validate_geo(&Default::default()).is_err());
            assert_eq!(p.rules[0].matches(&facts), Some(Ok(true)));
            assert_eq!(p.evaluate(&req, None, true), None);
        }
        assert!(parse_leaf(Kind::Managed, "ambiguous".into()).is_err());
        assert!(parse_leaf(Kind::Bot, "other".into()).is_err());
    }

    #[test]
    fn cidr_and_body_limits_are_bounded() {
        assert!(cidr_contains(
            "203.0.113.0".parse().unwrap(),
            24,
            "203.0.113.7".parse().unwrap()
        ));
        assert!(!cidr_contains(
            "203.0.113.0".parse().unwrap(),
            24,
            "203.0.114.7".parse().unwrap()
        ));
        let mut request = RequestHeader::build(Method::POST, b"/upload", None).unwrap();
        request.insert_header("content-length", "1025").unwrap();
        assert!(body_is_greater(&request.headers, 1024, false));
        let mut chunked = RequestHeader::build(Method::POST, b"/upload", None).unwrap();
        chunked
            .insert_header("transfer-encoding", "chunked")
            .unwrap();
        assert!(body_is_greater(&chunked.headers, 1024, false));
    }
}
