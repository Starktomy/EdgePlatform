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

/// Collapse Accept-Encoding into a canonical negotiated variant token so
/// equivalent browser header orderings share one cache entry.
pub fn canonical_encoding(req: &RequestHeader) -> &'static str {
    let mut has_br = false;
    let mut has_zstd = false;
    let mut has_gzip = false;
    for value in req.headers.get_all("accept-encoding") {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for item in raw.split(',') {
            let mut parts = item.split(';');
            let enc = parts.next().unwrap_or("").trim().to_ascii_lowercase();
            let mut allowed = true;
            for param in parts {
                let param = param.trim().to_ascii_lowercase();
                if let Some(q) = param.strip_prefix("q=")
                    && q.trim().parse::<f32>().ok().is_some_and(|v| v <= 0.0)
                {
                    allowed = false;
                }
            }
            if !allowed {
                continue;
            }
            match enc.as_str() {
                "br" => has_br = true,
                "zstd" => has_zstd = true,
                "gzip" | "x-gzip" => has_gzip = true,
                _ => {}
            }
        }
    }
    if has_br {
        "br"
    } else if has_zstd {
        "zstd"
    } else if has_gzip {
        "gzip"
    } else {
        "identity"
    }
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
    let encoding = canonical_encoding(req);
    let mut h = Sha256::new();
    h.update(namespace);
    for raw in [host.as_bytes(), path.as_slice(), encoding.as_bytes()] {
        h.update((raw.len() as u64).to_be_bytes());
        h.update(raw);
    }
    Ok(h.finalize().into())
}
