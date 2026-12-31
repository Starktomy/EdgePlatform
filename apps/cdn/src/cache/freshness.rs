use super::key::BypassReason;
use http::HeaderMap;
use std::time::SystemTime;

/// Evaluate RFC 9111 shared-cache freshness for an upstream response.
/// Allows `Vary: Accept-Encoding`, `s-maxage`, `max-age` (without requiring
/// literal `public`), `Expires - Date`, and subtracts `Age`/`Date` elapsed time.
pub fn freshness_checked(headers: &HeaderMap, site_limit: u32) -> Result<(u64, u64), BypassReason> {
    if site_limit == 0 {
        return Err(BypassReason::NoFreshness);
    }
    if headers.contains_key("set-cookie") {
        return Err(BypassReason::SetCookie);
    }
    if headers.contains_key("content-range") {
        return Err(BypassReason::PartialResponse);
    }
    if headers.contains_key("upgrade") || headers.contains_key("trailer") {
        return Err(BypassReason::ResponseDirective);
    }
    for vary in headers.get_all("vary") {
        let raw = vary.to_str().map_err(|_| BypassReason::Vary)?;
        for token in raw.split(',').map(|s| s.trim().to_ascii_lowercase()) {
            if token.is_empty() {
                continue;
            }
            if token != "accept-encoding" {
                return Err(BypassReason::Vary);
            }
        }
    }

    let mut s_maxage: Option<u64> = None;
    let mut max_age: Option<u64> = None;
    for header in headers.get_all("cache-control") {
        let raw = header
            .to_str()
            .map_err(|_| BypassReason::ResponseDirective)?;
        for item in raw.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let (name, value) = match item.split_once('=') {
                Some((n, v)) => (
                    n.trim().to_ascii_lowercase(),
                    Some(v.trim().trim_matches('"')),
                ),
                None => (item.to_ascii_lowercase(), None),
            };
            match name.as_str() {
                "private" | "no-store" | "no-cache" => {
                    return Err(BypassReason::ResponseDirective);
                }
                "s-maxage" => {
                    let v = value
                        .and_then(|s| s.parse::<u64>().ok())
                        .ok_or(BypassReason::ResponseDirective)?;
                    if s_maxage.is_none() {
                        s_maxage = Some(v);
                    }
                }
                "max-age" => {
                    let v = value
                        .and_then(|s| s.parse::<u64>().ok())
                        .ok_or(BypassReason::ResponseDirective)?;
                    if max_age.is_none() {
                        max_age = Some(v);
                    }
                }
                _ => {}
            }
        }
    }

    let mut date_headers = headers.get_all("date").iter();
    let date_time = match (date_headers.next(), date_headers.next()) {
        (Some(v), None) => {
            let parsed = v
                .to_str()
                .ok()
                .and_then(|s| httpdate::parse_http_date(s).ok())
                .ok_or(BypassReason::ResponseDirective)?;
            Some(parsed)
        }
        (None, None) => None,
        _ => return Err(BypassReason::ResponseDirective),
    };

    let lifetime = if let Some(ttl) = s_maxage.or(max_age) {
        ttl
    } else if let (Some(date), Some(exp_hdr)) = (date_time, headers.get("expires")) {
        let exp = exp_hdr
            .to_str()
            .ok()
            .and_then(|s| httpdate::parse_http_date(s).ok())
            .ok_or(BypassReason::NoFreshness)?;
        exp.duration_since(date)
            .map_err(|_| BypassReason::Expired)?
            .as_secs()
    } else {
        return Err(BypassReason::NoFreshness);
    };

    let limit = lifetime.min(u64::from(site_limit));
    if limit == 0 {
        return Err(BypassReason::NoFreshness);
    }

    let mut age_headers = headers.get_all("age").iter();
    let age_hdr = match (age_headers.next(), age_headers.next()) {
        (Some(v), None) => v
            .to_str()
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .ok_or(BypassReason::ResponseDirective)?,
        (None, None) => 0,
        _ => return Err(BypassReason::ResponseDirective),
    };

    let date_age = date_time
        .map(|d| {
            SystemTime::now()
                .duration_since(d)
                .unwrap_or_default()
                .as_secs()
        })
        .unwrap_or(0);
    let initial_age = age_hdr.max(date_age);
    if initial_age >= limit {
        return Err(BypassReason::Expired);
    }
    Ok((initial_age, limit))
}
