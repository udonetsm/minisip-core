//! Message serialisation.

/// Serialises a SIP message: start line, headers, Content-Length, body.
///
/// RFC 3261 section 7: header lines end with CRLF, an empty line precedes the
/// body. Section 20.14: Content-Length is the body size in octets.
pub fn message(first: &str, body: &str, headers: &[String]) -> String {
    let mut out = String::with_capacity(256 + body.len());
    out.push_str(first);
    out.push_str("\r\n");
    for h in headers {
        out.push_str(h);
        out.push_str("\r\n");
    }
    out.push_str("Content-Length: ");
    out.push_str(&body.len().to_string());
    out.push_str("\r\n\r\n");
    out.push_str(body);
    out
}
