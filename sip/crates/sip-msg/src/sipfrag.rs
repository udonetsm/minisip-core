//! message/sipfrag status line reader (RFC 3420, used by RFC 3515 NOTIFY).

fn is_valid_status_code(code: &str) -> bool {
    code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit())
}

/// Status code from the first line of a sipfrag body: `SIP/2.0 200 OK` -> 200.
/// Returns 0 when the line is not a status-line.
pub fn sipfrag_code(body: &str) -> i32 {
    let line = body.split('\n').next().unwrap_or("").trim();
    let mut p = line.splitn(3, ' ');
    match (p.next(), p.next()) {
        (Some(v), Some(code))
            if v.get(..4).map_or(false, |s| s.eq_ignore_ascii_case("SIP/"))
                && is_valid_status_code(code) =>
        {
            code.parse().unwrap_or(0)
        }
        _ => 0,
    }
}

/// Reason phrase from the first line of a sipfrag body, empty when absent.
pub fn sipfrag_reason(body: &str) -> String {
    let line = body.split('\n').next().unwrap_or("").trim();
    let mut p = line.splitn(3, ' ');
    match (p.next(), p.next(), p.next()) {
        (Some(v), Some(code), Some(reason))
            if v.get(..4).map_or(false, |s| s.eq_ignore_ascii_case("SIP/"))
                && is_valid_status_code(code) =>
        {
            reason.to_string()
        }
        _ => String::new(),
    }
}
