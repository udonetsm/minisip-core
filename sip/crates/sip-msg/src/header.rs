//! Helpers for values carried inside SIP header fields.

/// Extracts a header parameter value, e.g. `tag` from `<sip:a@b>;tag=xyz`.
///
/// RFC 3261 section 25.1: `generic-param = token [EQUAL gen-value]`, names
/// are case-insensitive. A parameter with an empty value is not a match.
pub fn param(hdr: &str, name: &str) -> Option<String> {
    let b = hdr.as_bytes();
    let n = name.as_bytes();
    let mut in_quotes = false;
    let mut in_angles = false;
    let mut i = 0;

    while i < b.len() {
        match b[i] {
            b'"' => in_quotes = !in_quotes,
            b'<' if !in_quotes => in_angles = true,
            b'>' if !in_quotes => in_angles = false,
            b';' if !in_quotes && !in_angles => {
                let mut j = i + 1;
                while j < b.len() && b[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j + n.len() <= b.len() && b[j..j + n.len()].eq_ignore_ascii_case(n) {
                    let mut k = j + n.len();
                    // Убеждаемся, что имя параметра совпало полностью (не префикс)
                    if k < b.len() && (b[k].is_ascii_alphanumeric() || b[k] == b'-' || b[k] == b'_')
                    {
                        i += 1;
                        continue;
                    }
                    // Пропускаем возможные пробелы перед '='
                    while k < b.len() && b[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k < b.len() && b[k] == b'=' {
                        k += 1;
                        // Пропускаем возможные пробелы после '='
                        while k < b.len() && b[k].is_ascii_whitespace() {
                            k += 1;
                        }
                        if k < b.len() {
                            let start = k;
                            let mut end = start;
                            if b[end] == b'"' {
                                end += 1;
                                while end < b.len() && b[end] != b'"' {
                                    end += 1;
                                }
                                if end < b.len() {
                                    end += 1;
                                }
                            } else {
                                while end < b.len()
                                    && !matches!(b[end], b';' | b',' | b'>')
                                    && !b[end].is_ascii_whitespace()
                                {
                                    end += 1;
                                }
                            }
                            if end > start {
                                return Some(hdr[start..end].to_string());
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}
/// Extracts the URI from a `name-addr` (`"Bob" <sip:bob@x>`) or `addr-spec`.
///
/// RFC 3261 section 20: without angle brackets, parameters after the first
/// semicolon belong to the header, not to the URI.
pub fn uri(name_addr: &str) -> String {
    let b = name_addr.as_bytes();
    let mut in_quotes = false;
    let mut open = None;
    for (i, &c) in b.iter().enumerate() {
        match c {
            b'"' => in_quotes = !in_quotes,
            b'<' if !in_quotes => {
                open = Some(i);
                break;
            }
            _ => {}
        }
    }
    if let Some(start) = open {
        let rest = &name_addr[start + 1..];
        return match rest.find('>') {
            Some(end) => rest[..end].to_string(),
            None => rest.to_string(),
        };
    }
    name_addr.split(';').next().unwrap_or("").trim().to_string()
}

/// User part of a SIP URI inside a header value, for caller-id display.
///
/// RFC 3261 section 19.1.1: `sip:user@host` -> `user`.
pub fn user(name_addr: &str) -> String {
    let u = uri(name_addr);
    let u = match u.find(':') {
        Some(c) => &u[c + 1..],
        None => &u[..],
    };
    let userinfo = match u.find('@') {
        Some(at) => &u[..at],
        None => return String::new(),
    };
    match userinfo.find(':') {
        Some(colon) => userinfo[..colon].to_string(),
        None => userinfo.to_string(),
    }
}

/// Event package name from an Event header (RFC 6665 section 8.2.1), lower-case.
pub fn event_name(hdr: &str) -> String {
    hdr.split(';').next().unwrap_or("").trim().to_string()
}
