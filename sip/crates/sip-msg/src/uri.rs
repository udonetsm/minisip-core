//! SIP URI helpers (RFC 3261 section 19.1.1) and Route parameters.

/// Splits a SIP URI into `(host, port)`; port defaults to 5060.
///
/// RFC 3261 section 19.1.1: `sip:user@host:port;params`. IPv6 references are
/// enclosed in brackets and returned without them. An unreadable port yields
/// the default.
pub fn split_host_port(uri: &str) -> (String, u16) {
    let lower = uri.to_ascii_lowercase();
    let is_tls = lower.starts_with("sips:") || lower.contains(";transport=tls");
    let default_port = if is_tls { 5061 } else { 5060 };
    let mut u = uri;
    if let Some(c) = u.find(':') {
        if u[..c].eq_ignore_ascii_case("sip") || u[..c].eq_ignore_ascii_case("sips") {
            u = &u[c + 1..];
        }
    }
    if let Some(q) = u.find('?') {
        u = &u[..q];
    }
    if let Some(semi) = u.find(';') {
        u = &u[..semi];
    }
    if let Some(at) = u.rfind('@') {
        u = &u[at + 1..];
    }
    let colon = match u.find(']') {
        Some(cb) => u[cb..].find(':').map(|i| cb + i),
        None => u.rfind(':'),
    };
    let (host, port_str) = match colon {
        Some(c) => (&u[..c], &u[c + 1..]),
        None => (u, ""),
    };
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let port = port_str.parse().unwrap_or(default_port);
    (host.to_string(), port)
}

/// True when a Route/Record-Route value carries the `lr` parameter.
///
/// RFC 3261 section 16.12.1.2 / 19.1.1: loose routing is signalled by `lr`.
pub fn has_lr(route: &str) -> bool {
    let uri = match (route.find('<'), route.rfind('>')) {
        (Some(open), Some(close)) if open < close => &route[open + 1..close],
        _ => route,
    };
    let s = uri.to_ascii_lowercase();
    let i = match s.find(";lr") {
        Some(i) => i,
        None => return false,
    };
    match s.as_bytes().get(i + 3) {
        None => true,
        Some(c) => matches!(c, b';' | b'=' | b'>' | b' '),
    }
}
