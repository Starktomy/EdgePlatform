// Single byte ranges only. An unsupported or conditional range always goes
// through to the origin. End offsets inside the cache are exclusive.
use super::Key;
use http::HeaderMap;
use pingora::http::ResponseHeader;
use sha2::{Digest, Sha256};
#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
pub enum Slice {
    #[default]
    Full,
    From(u64, Option<u64>),
    Suffix(u64),
}
fn number(v: &str) -> Option<u64> {
    if v.is_empty() || !v.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    v.parse().ok()
}
impl Slice {
    pub fn parse(h: &HeaderMap) -> Option<Self> {
        let mut all = h.get_all("range").iter();
        let Some(raw) = all.next() else {
            return Some(Self::Full);
        };
        if all.next().is_some() || h.contains_key("if-range") {
            return None;
        }
        let (a, b) = raw.to_str().ok()?.strip_prefix("bytes=")?.split_once('-')?;
        if a.is_empty() {
            let n = number(b)?;
            return (n > 0).then_some(Self::Suffix(n));
        }
        let start = number(a)?;
        if b.is_empty() {
            return Some(Self::From(start, None));
        }
        let end = number(b)?;
        (end >= start).then_some(Self::From(start, Some(end)))
    }
    pub fn bounds(self, total: u64) -> Option<(u64, u64)> {
        let (start, end) = match self {
            Self::Full => (0, total),
            Self::Suffix(n) => (total.saturating_sub(n), total),
            Self::From(a, b) => (a, b.map_or(total, |v| v.saturating_add(1).min(total))),
        };
        (start < end).then_some((start, end))
    }
    pub fn flight(self, key: Key) -> Key {
        if self == Self::Full {
            return key;
        }
        let mut h = Sha256::new();
        h.update(key);
        h.update(format!("{self:?}"));
        h.finalize().into()
    }
    pub fn response(self, h: &mut ResponseHeader, total: u64) -> Option<(u64, u64)> {
        let (a, b) = self.bounds(total)?;
        let disabled = h
            .headers
            .get_all("accept-ranges")
            .iter()
            .any(|v| v.as_bytes().eq_ignore_ascii_case(b"none"));
        if disabled && self != Self::Full {
            return None;
        }
        if !disabled {
            h.insert_header("Accept-Ranges", "bytes").ok()?;
        }
        h.insert_header("Content-Length", (b - a).to_string())
            .ok()?;
        if self != Self::Full {
            // A digest of the full message is invalid for a byte slice.
            for name in ["content-digest", "content-md5", "digest"] {
                h.remove_header(name);
            }
            h.set_status(206).ok()?;
            h.insert_header("Content-Range", format!("bytes {a}-{}/{total}", b - 1))
                .ok()?;
        }
        Some((a, b))
    }
    pub fn validate(self, h: &HeaderMap, len: u64) -> Option<(u64, u64, u64)> {
        if self == Self::Full || h.get_all("content-range").iter().count() != 1 {
            return None;
        }
        let raw = h
            .get("content-range")?
            .to_str()
            .ok()?
            .strip_prefix("bytes ")?;
        let (range, total) = raw.split_once('/')?;
        let total = number(total)?;
        let (a, b) = range.split_once('-')?;
        let start = number(a)?;
        let end = number(b)?.checked_add(1)?;
        (self.bounds(total)? == (start, end) && end.checked_sub(start)? == len)
            .then_some((start, end, total))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn slices_honor_range_opt_out_and_drop_message_digests() {
        let mut h = ResponseHeader::build(200, None).unwrap();
        h.insert_header("Accept-Ranges", "none").unwrap();
        let slice = Slice::Suffix(5);
        assert!(slice.response(&mut h, 10).is_none());
        h.remove_header("Accept-Ranges");
        h.insert_header("Content-Digest", "complete").unwrap();
        assert_eq!(slice.response(&mut h, 10), Some((5, 10)));
        assert!(!h.headers.contains_key("content-digest"));
    }
    #[test]
    fn single_ranges_clamp_without_wrapping() {
        for (raw, expected) in [
            ("bytes=1-2", Some((1, 3))),
            ("bytes=-4", Some((6, 10))),
            ("bytes=1-", Some((1, 10))),
            ("bytes=10-", None),
            ("bytes=-0", None),
            ("bytes=0-18446744073709551615", Some((0, 10))),
            ("bytes=1-2,4-6", None),
            ("bytes=3-1", None),
            ("bytes=+1-2", None),
            ("items=1-2", None),
        ] {
            let mut h = HeaderMap::new();
            h.insert("range", raw.parse().unwrap());
            assert_eq!(Slice::parse(&h).and_then(|r| r.bounds(10)), expected);
            h.append("range", raw.parse().unwrap());
            assert!(Slice::parse(&h).is_none());
        }
    }
}
