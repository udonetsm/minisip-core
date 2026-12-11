//! Via based transaction matching keys.

use crate::header::param;

/// Builds a transaction key `branch|sent-by` from a Via value.
///
/// RFC 3261 section 17.1.3 (client) / 17.2.3 (server): a message belongs to a
/// transaction when the branch and the sent-by of the top Via match. The
/// sent-by port defaults to 5060 (5061 for TLS). Returns `None` when branch
/// or sent-by is missing.
pub fn via_key(via: &str) -> Option<String> {
    let branch = param(via, "branch")?;
    let main = via.split(';').next()?.trim();

    // Find 2nd slash in sent-protocol (e.g. SIP / 2.0 / UDP)
    let first_slash = main.find('/')?;
    let second_slash = first_slash + 1 + main[first_slash + 1..].find('/')?;
    let after_slash = main[second_slash + 1..].trim_start();

    // Extract transport (e.g. UDP, TLS) and remainder (sent-by)
    let space_idx = after_slash.find(|c: char| c.is_ascii_whitespace())?;
    let transport = &after_slash[..space_idx];
    let is_tls = transport.eq_ignore_ascii_case("tls");

    let sent_by_raw = after_slash[space_idx..].trim();
    if sent_by_raw.is_empty() {
        return None;
    }
    let sent_by_clean = sent_by_raw
        .split_whitespace()
        .collect::<Vec<_>>()
        .concat()
        .to_ascii_lowercase();

    let colon = match sent_by_clean.find(']') {
        Some(cb) => sent_by_clean[cb..].find(':'),
        None => sent_by_clean.find(':'),
    };
    let sent_by = if colon.is_none() {
        let default_port = if is_tls { 5061 } else { 5060 };
        format!("{}:{}", sent_by_clean, default_port)
    } else {
        sent_by_clean
    };
    Some(format!(
        "{}|{}",
        branch.trim().to_ascii_lowercase(),
        sent_by
    ))
}

/// Same as [`via_key`] for a serialised message: uses the first Via line
/// (long `Via:` or compact `v:` form, RFC 3261 section 7.3.3).
pub fn via_key_from_data(data: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(data);
    let s = s.trim_start_matches(|c| c == '\r' || c == '\n');
    for line in s.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line).trim();
        if line.is_empty() {
            break;
        }
        let colon = match line.find(':') {
            Some(c) if c > 0 => c,
            _ => continue,
        };
        let lower = line[..colon].trim().to_ascii_lowercase();
        if lower == "via" || lower == "v" {
            return via_key(line[colon + 1..].trim());
        }
    }
    None
}
