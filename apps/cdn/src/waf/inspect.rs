use bytes::Bytes;
use http::HeaderMap;
use percent_encoding::percent_decode_str;
use pingora::proxy::Session;
use regex::Regex;
use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, SeqAccess, Visitor},
};
use serde_json::Value;
use std::{
    fmt,
    sync::{LazyLock, OnceLock},
    time::Duration,
};

// Pingora 0.9.1 keeps at most 64 KiB for retry/replay on either HTTP version.
// Check both the bound and the actual retained length before allowing proxying.
const MAX: usize = 64 * 1024;
static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(128);
static SQLI: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
 r"(?i)\bunion\s+(?:(?:all|distinct)\s+)?select\b|\b(?:sleep|benchmark|pg_sleep|load_file)\s*\(|\binformation_schema\s*\.|(?:'|\x22|;)\s*(?:or|and)\s+\d+\s*=\s*\d+|;\s*(?:drop|truncate|alter)\s+table\b"
).unwrap()
});
static XSS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
 r"(?i)<\s*/?\s*(?:script|iframe|object|embed|svg|math)\b|(?:javascript|vbscript)\s*:|<[^<>]{0,256}\bon(?:error|load|focus|click|mouseover|animationstart|toggle)\s*="
).unwrap()
});
static COMMENTS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)/\*.*?\*/").unwrap());

#[derive(Clone, Copy, Debug)]
pub(super) enum Signature {
    Sqli,
    Xss,
}
impl Signature {
    pub fn matches(self, input: &str) -> bool {
        match self {
            Self::Sqli => SQLI.is_match(&COMMENTS.replace_all(input, " ")),
            Self::Xss => XSS.is_match(input),
        }
    }
    pub fn target(self, uri: &http::Uri) -> bool {
        let decoded = percent_decode_str(uri.path()).decode_utf8_lossy();
        self.matches(&decoded) || uri.query().is_some_and(|q| self.matches(&decode_form(q)))
    }
}

fn decode_form(input: &str) -> String {
    percent_decode_str(&input.replace('+', " "))
        .decode_utf8_lossy()
        .into_owned()
}

#[derive(Debug, Default)]
pub(super) enum Body {
    #[default]
    Empty,
    Unavailable(u16),
    Ready {
        raw: Bytes,
        json: Option<Value>,
        normalized: Option<String>,
    },
}

// Reject ambiguous nested objects. A downstream parser can otherwise
// interpret a different instance of a repeated key than the firewall.
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        de.deserialize_any(UniqueVisitor).map(Unique)
    }
}
struct UniqueVisitor;
impl<'de> Visitor<'de> for UniqueVisitor {
    type Value = Value;
    fn expecting(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        fmt.write_str("unambiguous JSON")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Value, S::Error> {
        let mut items = Vec::new();
        while let Some(Unique(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Value, M::Error> {
        let mut fields = serde_json::Map::new();
        while let Some((name, Unique(value))) = map.next_entry::<String, Unique>()? {
            if fields.insert(name, value).is_some() {
                return Err(de::Error::custom("duplicate JSON object key"));
            }
        }
        Ok(Value::Object(fields))
    }
}

// Multiple rules can reuse the same signature for the same target or body.
#[derive(Default)]
pub(super) struct Scans {
    target: [OnceLock<bool>; 2],
    body: [OnceLock<Result<bool, u16>>; 2],
}
impl Scans {
    pub fn target(&self, signature: Signature, uri: &http::Uri) -> bool {
        *self.target[signature as usize].get_or_init(|| signature.target(uri))
    }
    pub fn body(&self, signature: Signature, body: &Body) -> Result<bool, u16> {
        *self.body[signature as usize].get_or_init(|| body.managed(signature))
    }
}

fn json_strings(value: &Value, out: &mut String) {
    match value {
        Value::String(s) => {
            out.push_str(s);
            out.push('\n');
        }
        Value::Array(values) => {
            for v in values {
                json_strings(v, out)
            }
        }
        Value::Object(map) => {
            for (key, val) in map {
                out.push_str(key);
                out.push('\n');
                json_strings(val, out)
            }
        }
        _ => {}
    }
}

impl Body {
    fn from_bytes(raw: Bytes, ty: &str) -> Self {
        if raw.is_empty() {
            return Self::Empty;
        }
        let mime = ty
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let mut json = None;
        let mut normalized = None;
        if mime == "application/json" || mime == "text/json" || mime.ends_with("+json") {
            let Ok(Unique(value)) = serde_json::from_slice::<Unique>(&raw) else {
                return Self::Unavailable(400);
            };
            let mut text = String::new();
            json_strings(&value, &mut text);
            normalized = Some(text);
            json = Some(value);
        } else if mime == "application/x-www-form-urlencoded" {
            normalized = Some(decode_form(&String::from_utf8_lossy(&raw)));
        } else if raw
            .iter()
            .copied()
            .find(|b| !b.is_ascii_whitespace())
            .is_some_and(|b| b == b'{' || b == b'[')
            && let Ok(Unique(value)) = serde_json::from_slice::<Unique>(&raw)
        {
            let mut text = String::new();
            json_strings(&value, &mut text);
            normalized = Some(text);
            json = Some(value);
        }
        Self::Ready {
            raw,
            json,
            normalized,
        }
    }

    pub fn contains(&self, text: &str) -> Result<bool, u16> {
        match self {
            Self::Unavailable(code) => Err(*code),
            Self::Empty => Ok(false),
            Self::Ready { raw, .. } => Ok(String::from_utf8_lossy(raw).contains(text)),
        }
    }
    pub fn pair(&self, path: &str, expected: &str) -> Result<bool, u16> {
        match self {
            Self::Unavailable(code) => Err(*code),
            Self::Empty => Ok(false),
            Self::Ready { json, .. } => Ok(json
                .as_ref()
                .and_then(|v| v.pointer(path))
                .is_some_and(|v| match v {
                    Value::String(s) => s == expected,
                    Value::Bool(b) => expected == if *b { "true" } else { "false" },
                    Value::Null => expected == "null",
                    Value::Number(n) => n.to_string().as_str() == expected,
                    _ => false,
                })),
        }
    }
    pub fn managed(&self, signature: Signature) -> Result<bool, u16> {
        match self {
            Self::Unavailable(code) => Err(*code),
            Self::Empty => Ok(false),
            Self::Ready {
                raw, normalized, ..
            } => Ok(signature.matches(&String::from_utf8_lossy(raw))
                || normalized.as_ref().is_some_and(|s| signature.matches(s))),
        }
    }
}

fn size(h: &HeaderMap) -> Result<Option<usize>, u16> {
    if h.get_all("content-encoding")
        .iter()
        .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return Err(415);
    }
    if h.get_all("content-type").iter().count() > 1
        || h.get_all("content-length").iter().count() > 1
    {
        return Err(400);
    }
    if h.contains_key("transfer-encoding") {
        if h.contains_key("content-length") {
            return Err(400);
        }
        return Ok(None);
    }
    let Some(cl) = h.get("content-length") else {
        return Ok(None);
    };
    let len = cl
        .to_str()
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .ok_or(400u16)?;
    if len > MAX {
        return Err(413);
    }
    Ok(Some(len))
}

pub(super) async fn inspect(s: &mut Session) -> Result<Body, u16> {
    let expected = match size(&s.req_header().headers) {
        Err(code) => return Ok(Body::Unavailable(code)),
        Ok(n) => n,
    };
    // Admission is bounded before allocating or waiting for the sender.
    let Ok(_permit) = SLOTS.try_acquire() else {
        return Ok(Body::Unavailable(503));
    };
    if s.req_header()
        .headers
        .get("expect")
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"100-continue"))
    {
        let header = pingora::http::ResponseHeader::build(100, None).map_err(|_| 400u16)?;
        s.write_response_header(Box::new(header), false)
            .await
            .map_err(|_| 400u16)?;
        s.req_header_mut().remove_header("expect");
    }
    s.enable_retry_buffering();
    let read = async {
        let mut seen = 0usize;
        while let Some(chunk) = s.read_request_body().await.map_err(|_| 400u16)? {
            seen = seen.saturating_add(chunk.len());
            if let Some(limit) = expected {
                if seen > limit || s.as_ref().retry_buffer_truncated() {
                    return Err(400);
                }
            } else if seen > MAX || s.as_ref().retry_buffer_truncated() {
                return Err(413);
            }
        }
        let bytes = s.as_ref().get_retry_buffer().unwrap_or_default();
        if let Some(limit) = expected {
            if seen != limit || bytes.len() != limit {
                return Err(400);
            }
        } else if bytes.len() > MAX {
            return Err(413);
        }
        let mime = s
            .req_header()
            .headers
            .get("content-type")
            .map(|h| String::from_utf8_lossy(h.as_bytes()).into_owned())
            .unwrap_or_default();
        Ok(Body::from_bytes(bytes, &mime))
    };
    tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .map_err(|_| 408u16)?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_signatures_and_json_normalization() {
        assert!(Signature::Sqli.matches("UNION ALL SELECT"));
        assert!(Signature::Xss.matches("<script>"));
        for good in ["choose a color", "select an order", "javascript guide"] {
            assert!(!Signature::Xss.matches(good) && !Signature::Sqli.matches(good));
        }
        let body = Body::from_bytes(
            Bytes::from_static(br#"{"a/b":[{"qty":12,"title":"\u003cscript\u003e"}]}"#),
            "application/problem+json; charset=utf-8",
        );
        assert_eq!(body.pair("/a~1b/0/qty", "12"), Ok(true));
        assert_eq!(body.managed(Signature::Xss), Ok(true));
        let form = Body::from_bytes(
            Bytes::from_static(b"note=union+select"),
            "application/x-www-form-urlencoded",
        );
        assert_eq!(form.managed(Signature::Sqli), Ok(true));
        assert_eq!(
            Body::from_bytes(Bytes::from_static(b"{"), "application/json").pair("/a", "a"),
            Err(400)
        );
    }
    #[test]
    fn ambiguous_json_keys_are_rejected_and_scalar_types_are_checked() {
        let ambiguous = Body::from_bytes(
            Bytes::from_static(br#"{"user":{"id":1,"\u0069d":2}}"#),
            "application/json",
        );
        assert_eq!(ambiguous.pair("/user/id", "1"), Err(400));
        let scalars = Body::from_bytes(
            Bytes::from_static(br#"[true,null,-42,0.5,"hello"]"#),
            "application/json",
        );
        for (i, value) in ["true", "null", "-42", "0.5", "hello"]
            .into_iter()
            .enumerate()
        {
            assert_eq!(scalars.pair(&format!("/{i}"), value), Ok(true));
        }
    }
    #[test]
    fn inspection_limits_are_explicit() {
        let mut h = HeaderMap::new();
        assert_eq!(size(&h), Ok(None));
        h.insert("content-length", "65536".parse().unwrap());
        assert_eq!(size(&h), Ok(Some(MAX)));
        h.insert("content-length", "65537".parse().unwrap());
        assert_eq!(size(&h), Err(413));
        h.insert("content-encoding", "gzip".parse().unwrap());
        assert_eq!(size(&h), Err(415));
    }
}
