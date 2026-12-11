//! Digest access authentication for SIP (RFC 2617, RFC 3261 section 22.4).
//!
//! Responsibility: turn a `WWW-Authenticate` / `Proxy-Authenticate` challenge
//! into the matching credentials header value. The crate is pure: the client
//! nonce is supplied by the caller, so there is no hidden randomness or state.

pub mod md5;

pub use md5::{md5, md5_hex};

/// Computes the credentials value (without the header name) for a challenge.
///
/// Returns `None` when the scheme is not Digest, the algorithm is not MD5, or
/// `realm` / `nonce` are missing. Only `qop=auth` is supported (RFC 2617
/// section 3.2.2.1); without `qop` the RFC 2069 response form is produced.
pub fn answer(
    challenge: &str,
    user: &str,
    pass: &str,
    method: &str,
    uri: &str,
    cnonce: &str,
) -> Option<String> {
    let head = challenge.get(..6)?;
    if !head.eq_ignore_ascii_case("Digest") {
        return None;
    }
    if !challenge[6..].starts_with(|c: char| c == ' ' || c == '\t' || c == '\r' || c == '\n') {
        return None;
    }
    let params = parse_params(&challenge[6..]);
    let get = |k: &str| params.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());

    if let Some(alg) = get("algorithm") {
        if !alg.eq_ignore_ascii_case("MD5") {
            return None;
        }
    }
    let realm = get("realm")?;
    let nonce = get("nonce")?;

    // RFC 2617 section 3.2.2.2: A1 = user:realm:password, A2 = method:uri.
    let ha1 = md5_hex(format!("{}:{}:{}", user, realm, pass).as_bytes());
    let ha2 = md5_hex(format!("{}:{}", method, uri).as_bytes());

    let mut out = format!(
        "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", algorithm=MD5",
        esc(user),
        esc(realm),
        esc(nonce),
        esc(uri)
    );
    let qop = get("qop");
    let auth_qop = qop
        .map(|q| q.split(',').any(|t| t.trim() == "auth"))
        .unwrap_or(false);
    if qop.is_some() && !auth_qop {
        return None;
    }
    if auth_qop {
        // RFC 2617 section 3.2.2.1: response with qop, nonce count, cnonce.
        let nc = "00000001";
        let resp = md5_hex(format!("{}:{}:{}:{}:auth:{}", ha1, nonce, nc, cnonce, ha2).as_bytes());
        out.push_str(&format!(
            ", response=\"{}\", qop=auth, nc={}, cnonce=\"{}\"",
            resp,
            nc,
            esc(cnonce)
        ));
    } else {
        let resp = md5_hex(format!("{}:{}:{}", ha1, nonce, ha2).as_bytes());
        out.push_str(&format!(", response=\"{}\"", resp));
    }
    if let Some(opaque) = get("opaque") {
        out.push_str(&format!(", opaque=\"{}\"", esc(opaque)));
    }
    Some(out)
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}
fn parse_params(s: &str) -> Vec<(String, String)> {
    let c: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    let ws = |i: &mut usize| {
        while *i < c.len() && c[*i].is_whitespace() {
            *i += 1
        }
    };
    loop {
        ws(&mut i);
        while i < c.len() && c[i] == ',' {
            i += 1;
            ws(&mut i);
        }
        if i >= c.len() {
            break;
        }
        let ns = i;
        while i < c.len() && !c[i].is_whitespace() && c[i] != '=' && c[i] != ',' {
            i += 1;
        }
        let name: String = c[ns..i].iter().collect::<String>().to_ascii_lowercase();
        ws(&mut i);
        if i >= c.len() || c[i] != '=' {
            continue;
        }
        i += 1;
        ws(&mut i);
        let mut v = String::new();
        if i < c.len() && c[i] == '"' {
            i += 1;
            while i < c.len() && c[i] != '"' {
                if c[i] == '\\' && i + 1 < c.len() {
                    i += 1;
                }
                v.push(c[i]);
                i += 1;
            }
            i += 1;
        } else {
            while i < c.len() && c[i] != ',' && !c[i].is_whitespace() {
                v.push(c[i]);
                i += 1;
            }
        }
        out.push((name, v));
    }
    out
}
