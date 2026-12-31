use super::Key;
use http::Method;
use pingora::http::RequestHeader;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BypassReason {
    Disabled,
    Method,
    Credentials,
    RequestDirective,
    RequestCondition,
    InvalidPath,
    SetCookie,
    Vary,
    ResponseDirective,
    NoFreshness,
    Expired,
    Status,
    PartialResponse,
    Oversize,
    CrsMedia,
    Capacity,
}

impl BypassReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Method => "method",
            Self::Credentials => "credentials",
            Self::RequestDirective => "request-directive",
            Self::RequestCondition => "request-condition",
            Self::InvalidPath => "invalid-path",
            Self::SetCookie => "set-cookie",
            Self::Vary => "vary",
            Self::ResponseDirective => "response-directive",
            Self::NoFreshness => "no-freshness",
            Self::Expired => "expired",
            Self::Status => "status",
            Self::PartialResponse => "partial-response",
            Self::Oversize => "oversize",
            Self::CrsMedia => "crs-media",
            Self::Capacity => "capacity",
        }
    }
}

fn unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

fn path_literal(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b';'
            | b'='
            | b':'
            | b'@'
            | b'/'
    )
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Normalize the request target path per RFC 3986 while keeping `%2F` distinct
/// from `/`, rejecting dot/empty segments, backslashes, and malformed escapes.
pub fn canonical_path(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.is_empty() || raw.len() > 8192 || raw[0] != b'/' {
        return None;
    }
    let (path, query) = match raw.iter().position(|&b| b == b'?') {
        Some(idx) => (&raw[..idx], Some(&raw[idx..])),
        None => (raw, None),
    };
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < path.len() {
        let b = path[i];
        if b == b'%' {
            let hi = hex_val(*path.get(i + 1)?)?;
            let lo = hex_val(*path.get(i + 2)?)?;
            let decoded = (hi << 4) | lo;
            if unreserved(decoded) {
                out.push(decoded);
            } else {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                out.push(b'%');
                out.push(HEX[(decoded >> 4) as usize]);
                out.push(HEX[(decoded & 0x0f) as usize]);
            }
            i += 3;
        } else if unreserved(b) || path_literal(b) {
            out.push(b);
            i += 1;
        } else {
            return None;
        }
    }
    // Reject empty segments (`//`) and dot segments (`.`, `..`). A single
    // trailing slash (e.g. `/dir/`) is valid.
    let mut segments = out[1..].split(|&b| b == b'/').peekable();
    while let Some(seg) = segments.next() {
        if seg == b"." || seg == b".." {
            return None;
        }
        if seg.is_empty() && segments.peek().is_some() {
            return None;
        }
    }
    if let Some(q) = query {
        if q.iter().any(|&b| b <= 0x20 || b == 0x7f || b == b'#') {
            return None;
        }
        out.extend_from_slice(q);
    }
    Some(out)
}

// Referer is forwarded unchanged. Only a single same-origin HTTPS URL
// without credentials, query or fragment may partition shared objects.
fn valid_referer(req: &RequestHeader, host: &str) -> bool {
    let mut headers = req.headers.get_all("referer").iter();
    let Some(value) = headers.next() else {
        return true;
    };
    let Ok(raw) = value.to_str() else {
        return false;
    };
    if headers.next().is_some() || raw.contains(['?', '#', '\\']) {
        return false;
    }
    let Ok(uri) = raw.parse::<http::Uri>() else {
        return false;
    };
    let Some(authority) = uri.authority() else {
        return false;
    };
    let port = req
        .uri
        .authority()
        .cloned()
        .or_else(|| req.headers.get("host")?.to_str().ok()?.parse().ok())
        .and_then(|a| a.port_u16())
        .unwrap_or(443);
    uri.scheme_str() == Some("https")
        && !authority.as_str().contains('@')
        && authority.host().eq_ignore_ascii_case(host)
        && (authority.as_str().eq_ignore_ascii_case(host) && port == 443
            || authority
                .as_str()
                .eq_ignore_ascii_case(&format!("{host}:{port}")))
}

pub fn admit_request(
    req: &RequestHeader,
    namespace: Key,
    host: &str,
    allow_range: bool,
) -> Result<Key, BypassReason> {
    if req.method != Method::GET {
        return Err(BypassReason::Method);
    }
    let Some(path) = canonical_path(req.raw_path()) else {
        return Err(BypassReason::InvalidPath);
    };
    if req.headers.contains_key("authorization")
        || req.headers.contains_key("proxy-authorization")
        || req.headers.contains_key("cookie")
    {
        return Err(BypassReason::Credentials);
    }
    if req.headers.contains_key("upgrade")
        || req.headers.contains_key("if-match")
        || req.headers.contains_key("if-none-match")
        || req.headers.contains_key("if-modified-since")
        || req.headers.contains_key("if-unmodified-since")
        || req.headers.contains_key("if-range")
    {
        return Err(BypassReason::RequestCondition);
    }
    if !allow_range && req.headers.contains_key("range") {
        return Err(BypassReason::PartialResponse);
    }
    for value in req.headers.get_all("connection") {
        let Ok(raw) = value.to_str() else {
            return Err(BypassReason::RequestDirective);
        };
        for token in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if !token.eq_ignore_ascii_case("close") && !token.eq_ignore_ascii_case("keep-alive") {
                return Err(BypassReason::RequestDirective);
            }
        }
    }
    for value in req.headers.get_all("cache-control") {
        let Ok(raw) = value.to_str() else {
            return Err(BypassReason::RequestDirective);
        };
        for token in raw.split(',').map(|s| s.trim().to_ascii_lowercase()) {
            if token == "no-store" || token == "no-cache" {
                return Err(BypassReason::RequestDirective);
            }
        }
    }
    for value in req.headers.get_all("pragma") {
        let Ok(raw) = value.to_str() else {
            return Err(BypassReason::RequestDirective);
        };
        for token in raw.split(',').map(|s| s.trim().to_ascii_lowercase()) {
            if token == "no-cache" {
                return Err(BypassReason::RequestDirective);
            }
        }
    }
    if !valid_referer(req, host) {
        return Err(BypassReason::RequestDirective);
    }
    let mut h = Sha256::new();
    h.update(b"cdn-request-variant-v2");
    h.update(namespace);
    for raw in [host.as_bytes(), path.as_slice()] {
        h.update((raw.len() as u64).to_be_bytes());
        h.update(raw);
    }
    // Include all wire values in order, preserving missing vs empty,
    // wildcard, q=0, unknown codings, preferences and multiple field lines.
    for name in ["accept-encoding", "referer"] {
        let fields = req.headers.get_all(name);
        h.update((fields.iter().count() as u64).to_be_bytes());
        for value in fields {
            h.update((value.len() as u64).to_be_bytes());
            h.update(value.as_bytes());
        }
    }
    Ok(h.finalize().into())
}
