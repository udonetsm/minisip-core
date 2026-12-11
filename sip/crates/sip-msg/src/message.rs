//! Parsed SIP message (RFC 3261 section 7).

use std::collections::HashMap;

/// Parsed SIP message with lower-case header names and expanded compact forms.
#[derive(Clone, Debug)]
pub struct Msg {
    /// Start line, trimmed (request-line or status-line).
    pub first: String,
    /// Message body (everything after the empty line).
    pub body: String,
    headers: HashMap<String, Vec<String>>,
}

/// RFC 3261 section 7.3.3: compact header forms and their long names.
fn expand_compact(name: &str) -> &str {
    match name {
        "i" => "call-id",
        "f" => "from",
        "t" => "to",
        "v" => "via",
        "m" => "contact",
        "c" => "content-type",
        "l" => "content-length",
        "r" => "refer-to",
        "o" => "event",
        "s" => "subject",
        "k" => "supported",
        "u" => "allow-events",
        "e" => "content-encoding",
        other => other,
    }
}

/// RFC 3261 section 7.3: headers that may carry several comma separated
/// values on one line, and which are therefore stored one value per entry.
fn is_multi_value(name: &str) -> bool {
    matches!(
        name,
        "via"
            | "record-route"
            | "route"
            | "contact"
            | "allow"
            | "accept"
            | "accept-encoding"
            | "accept-language"
            | "alert-info"
            | "call-info"
            | "content-encoding"
            | "content-language"
            | "proxy-require"
            | "require"
            | "supported"
            | "unsupported"
            | "warning"
    )
}

impl Msg {
    /// Parses a raw datagram payload. Returns `None` when it is not SIP/2.0.
    ///
    /// RFC 3261 section 7: start line, headers, empty line, body. Bare "\n"
    /// line ends are tolerated (RFC 3261 section 7.5 robustness).
    pub fn parse(data: &[u8]) -> Option<Msg> {
        let s = String::from_utf8_lossy(data);
        let s = s.trim_start_matches(|c| c == '\r' || c == '\n');
        let (head, body) = if let Some(i) = s.find("\r\n\r\n") {
            (&s[..i], &s[i + 4..])
        } else if let Some(i) = s.find("\n\n") {
            (&s[..i], &s[i + 2..])
        } else {
            (s, "")
        };
        let mut lines = head.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
        let first = lines.find(|l| !l.trim().is_empty())?.trim();
        let first_upper = first.to_ascii_uppercase();
        // Request-line ends with the version, status-line starts with it.
        if !first_upper.starts_with("SIP/2.0") && !first_upper.ends_with("SIP/2.0") {
            return None;
        }
        let mut m = Msg {
            first: first.to_string(),
            body: body.to_string(),
            headers: HashMap::new(),
        };
        let mut raw_headers: Vec<(String, String)> = Vec::new();
        for l in lines {
            // Folded continuation lines (RFC 3261 section 7.3.1)
            if l.starts_with(' ') || l.starts_with('\t') {
                if let Some((_, ref mut val)) = raw_headers.last_mut() {
                    val.push(' ');
                    val.push_str(l.trim());
                }
                continue;
            }
            let colon = match l.find(':') {
                Some(c) if c > 0 => c,
                _ => continue,
            };
            let lower = l[..colon].trim().to_ascii_lowercase();
            let name = expand_compact(&lower).to_string();
            let value = l[colon + 1..].trim().to_string();
            raw_headers.push((name, value));
        }

        for (name, value) in raw_headers {
            if is_multi_value(&name) {
                for part in split_values(&value) {
                    if !part.is_empty() {
                        m.add(&name, part);
                    }
                }
            } else {
                m.add(&name, value);
            }
        }
        if let Some(cl) = m
            .get("content-length")
            .and_then(|s| s.parse::<usize>().ok())
        {
            if cl < m.body.len() {
                let mut end = cl;
                while end > 0 && !m.body.is_char_boundary(end) {
                    end -= 1;
                }
                m.body.truncate(end);
            }
        }
        Some(m)
    }

    fn add(&mut self, name: &str, v: String) {
        self.headers.entry(name.to_string()).or_default().push(v);
    }

    /// True for a status-line (response), false for a request-line.
    pub fn is_response(&self) -> bool {
        self.first
            .get(..7)
            .map_or(false, |s| s.eq_ignore_ascii_case("SIP/2.0"))
    }

    /// Status code of a response, 0 when it cannot be read.
    pub fn status(&self) -> i32 {
        self.first
            .splitn(3, ' ')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    }

    /// Reason phrase of a response, empty when absent.
    pub fn reason(&self) -> &str {
        self.first.splitn(3, ' ').nth(2).unwrap_or("")
    }

    /// Method token of a request (first word of the request-line).
    pub fn method(&self) -> &str {
        self.first.split(' ').next().unwrap_or("")
    }

    /// First value of the header (name must be lower-case, long form).
    pub fn get(&self, name: &str) -> Option<&str> {
        self.headers
            .get(name)
            .and_then(|v| v.first())
            .map(|s| s.as_str())
    }

    /// All values of the header in message order.
    pub fn all(&self, name: &str) -> &[String] {
        self.headers.get(name).map(|v| v.as_slice()).unwrap_or(&[])
    }

    /// Sequence number from CSeq (RFC 3261 section 20.16), 0 when unreadable.
    pub fn cseq(&self) -> u32 {
        self.get("cseq")
            .and_then(|v| v.split_whitespace().next())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    }

    /// Method token from CSeq, empty when absent.
    pub fn cseq_method(&self) -> &str {
        self.get("cseq")
            .and_then(|v| v.split_whitespace().nth(1))
            .unwrap_or("")
    }

    /// Key used to pair a response with its request: Call-ID|CSeq|Method.
    pub fn key(&self) -> String {
        format!(
            "{}|{}|{}",
            self.get("call-id").unwrap_or(""),
            self.cseq(),
            self.cseq_method()
        )
    }
}

/// Splits a comma separated header value without breaking quoted strings or
/// angle-bracketed URIs (RFC 3261 section 25.1, quoted-string / addr-spec / quoted-pair).
fn split_values(v: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut quoted = false;
    let mut escaped = false;
    let mut start = 0;
    for (i, c) in v.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            _ if quoted => {}
            '<' => depth += 1,
            '>' => depth -= 1,
            ',' if depth == 0 => {
                out.push(v[start..i].trim().to_string());
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(v[start..].trim().to_string());
    out
}
