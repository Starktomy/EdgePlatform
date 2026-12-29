use crate::{artifact, snapshot::valid_path};
use anyhow::{Result, bail, ensure};
use http::HeaderMap;
use percent_encoding::percent_decode_str;
use pingora::http::RequestHeader;
use std::{borrow::Cow, net::IpAddr, str::FromStr};

/// Return a single unambiguous path for ACL, WAF and purge matching.
/// Keep the original request URI for the origin and cache object key.
pub fn policy_path(raw: &str) -> Option<Cow<'_, str>> {
    let decoded = percent_decode_str(raw).decode_utf8().ok()?;
    (valid_path(&decoded) && !decoded.chars().any(char::is_control)).then_some(decoded)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Block,
    Log,
}

#[derive(Clone, Debug)]
pub enum Matcher {
    PathPrefix(String),
    QueryPair(String, String),
    HeaderContains(String, String),
    ClientCidr { network: IpAddr, bits: u8 },
    BodySizeGreater(u64),
}

#[derive(Clone, Debug)]
pub struct Rule {
    pub matcher: Matcher,
    pub action: Action,
}

#[derive(Clone, Debug)]
pub struct Policy {
    pub enforce: bool,
    pub rules: Vec<Rule>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Block,
    Log,
}

impl Policy {
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let wire = <artifact::WafPolicy as prost::Message>::decode(raw)?;
        ensure!(
            wire.mode == "enforce" || wire.mode == "observe",
            "invalid WAF mode"
        );
        ensure!(
            !wire.rules.is_empty() && wire.rules.len() <= 128,
            "invalid WAF rule count"
        );
        let mut rules = Vec::with_capacity(wire.rules.len());
        let mut previous = None;
        for rule in wire.rules {
            ensure!(
                rule.priority <= 1_000_000 && previous.is_none_or(|value| rule.priority > value),
                "invalid WAF rule priority"
            );
            previous = Some(rule.priority);
            let matcher = match artifact::waf_rule::Kind::try_from(rule.kind)? {
                artifact::waf_rule::Kind::PathPrefix => {
                    ensure!(
                        rule.expression.starts_with('/')
                            && rule.expression.len() <= 512
                            && !rule.expression.contains('*')
                            && valid_path(&rule.expression),
                        "invalid WAF path prefix"
                    );
                    Matcher::PathPrefix(rule.expression)
                }
                artifact::waf_rule::Kind::QueryPair => {
                    let (name, value) = rule
                        .expression
                        .split_once('=')
                        .ok_or_else(|| anyhow::anyhow!("invalid WAF query rule"))?;
                    ensure!(
                        !name.is_empty() && name.len() <= 96 && value.len() <= 256,
                        "invalid WAF query rule"
                    );
                    Matcher::QueryPair(name.to_owned(), value.to_owned())
                }
                artifact::waf_rule::Kind::HeaderContains => {
                    let (name, value) = rule
                        .expression
                        .split_once(':')
                        .ok_or_else(|| anyhow::anyhow!("invalid WAF header rule"))?;
                    ensure!(
                        value.len() <= 256 && http::HeaderName::from_bytes(name.as_bytes()).is_ok(),
                        "invalid WAF header rule"
                    );
                    Matcher::HeaderContains(name.to_ascii_lowercase(), value.to_owned())
                }
                artifact::waf_rule::Kind::ClientCidr => {
                    let (network, bits) = parse_cidr(&rule.expression)?;
                    Matcher::ClientCidr { network, bits }
                }
                artifact::waf_rule::Kind::BodySizeGt => {
                    let bytes: u64 = rule.expression.parse()?;
                    ensure!(bytes > 0 && bytes <= 1 << 30, "invalid WAF body limit");
                    Matcher::BodySizeGreater(bytes)
                }
                artifact::waf_rule::Kind::Unspecified => bail!("unspecified WAF rule kind"),
            };
            let action = match artifact::waf_rule::Action::try_from(rule.action)? {
                artifact::waf_rule::Action::Block => Action::Block,
                artifact::waf_rule::Action::Log => Action::Log,
                artifact::waf_rule::Action::Unspecified => bail!("unspecified WAF action"),
            };
            rules.push(Rule { matcher, action });
        }
        Ok(Self {
            enforce: wire.mode == "enforce",
            rules,
        })
    }

    #[cfg(test)]
    fn evaluate(
        &self,
        request: &RequestHeader,
        client: Option<IpAddr>,
        body_empty: bool,
    ) -> Option<Decision> {
        self.evaluate_path(
            request,
            policy_path(request.uri.path()).as_deref(),
            client,
            body_empty,
        )
    }

    pub fn evaluate_path(
        &self,
        request: &RequestHeader,
        path: Option<&str>,
        client: Option<IpAddr>,
        body_empty: bool,
    ) -> Option<Decision> {
        let mut observed = false;
        for rule in &self.rules {
            if !matches(rule, request, path, client, body_empty) {
                continue;
            }
            match rule.action {
                Action::Block if self.enforce => return Some(Decision::Block),
                Action::Block | Action::Log => observed = true,
            }
        }
        observed.then_some(Decision::Log)
    }
}

fn parse_cidr(value: &str) -> Result<(IpAddr, u8)> {
    let (address, bits) = value
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("invalid CIDR"))?;
    let network = IpAddr::from_str(address)?;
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

fn matches(
    rule: &Rule,
    request: &RequestHeader,
    path: Option<&str>,
    client: Option<IpAddr>,
    body_empty: bool,
) -> bool {
    match &rule.matcher {
        Matcher::PathPrefix(prefix) => path.is_none_or(|value| value.starts_with(prefix)),
        Matcher::QueryPair(name, value) => request.uri.query().is_some_and(|query| {
            query.split('&').any(|pair| {
                pair.split_once('=')
                    .is_some_and(|(k, v)| query_matches(k, name) && query_matches(v, value))
            })
        }),
        Matcher::HeaderContains(name, marker) => request
            .headers
            .get_all(name.as_str())
            .iter()
            .filter_map(|value| value.to_str().ok())
            .any(|value| value.contains(marker)),
        Matcher::ClientCidr { network, bits } => {
            client.is_some_and(|ip| cidr_contains(*network, *bits, ip))
        }
        Matcher::BodySizeGreater(limit) => body_is_greater(&request.headers, *limit, body_empty),
    }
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
        Policy {
            enforce,
            rules: vec![
                Rule {
                    matcher: Matcher::PathPrefix("/private".into()),
                    action: Action::Block,
                },
                Rule {
                    matcher: Matcher::ClientCidr {
                        network: "203.0.113.0".parse().unwrap(),
                        bits: 24,
                    },
                    action: Action::Log,
                },
            ],
        }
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
            rules: vec![
                artifact::WafRule {
                    priority: 10,
                    kind: Kind::HeaderContains as i32,
                    expression: "User-Agent:ExampleBot".into(),
                    action: Action::Log as i32,
                },
                artifact::WafRule {
                    priority: 20,
                    kind: Kind::QueryPair as i32,
                    expression: "debug=true".into(),
                    action: Action::Block as i32,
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
            matcher: Matcher::QueryPair("mode".into(), "bad value".into()),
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
