//! Minimal SDP (RFC 4566) for a single audio stream with G.711 codecs.
//!
//! Responsibility: build an offer and read the remote media address out of an
//! answer. Pure functions, no clock and no randomness (the caller supplies
//! the session id).
//!
//! Scope: IPv4 only (`c=IN IP4`) and plain RTP only (`RTP/AVP`). Our offer
//! uses `RTP/AVP`, and an answer must keep the offer's transport
//! (RFC 3264 §6), so SRTP (`RTP/SAVP`) and AVPF profiles are not usable here.

/// G.711 variant negotiated for the stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    /// G.711 µ-law, static PT 0.
    Pcmu,
    /// G.711 A-law, static PT 8.
    Pcma,
}

impl Codec {
    /// Static payload type table (RFC 3551 §6, table 4).
    fn from_static(pt: u8) -> Option<Codec> {
        match pt {
            0 => Some(Codec::Pcmu),
            8 => Some(Codec::Pcma),
            _ => None,
        }
    }

    /// Parses the `<encoding name>/<clock rate>[/<channels>]` part of an
    /// `a=rtpmap:` line (RFC 4566 §6). Encoding names are case-insensitive;
    /// G.711 is only accepted at 8000 Hz, mono.
    fn from_rtpmap(enc: &str) -> Option<Codec> {
        let mut it = enc.trim().split('/');
        let name = it.next()?;
        let clock = it.next()?;
        let channels = it.next();
        if it.next().is_some() || clock != "8000" {
            return None;
        }
        if channels.is_some_and(|ch| ch != "1") {
            return None;
        }
        if name.eq_ignore_ascii_case("PCMU") {
            Some(Codec::Pcmu)
        } else if name.eq_ignore_ascii_case("PCMA") {
            Some(Codec::Pcma)
        } else {
            None
        }
    }
}

/// Remote audio endpoint extracted from an SDP body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioEndpoint {
    pub ip: String,
    pub port: u16,
    /// RTP payload type as it appears in the m= line: the static 0/8 or a
    /// number bound by `a=rtpmap`. Use it in outgoing RTP headers; use
    /// `codec` to decide how to encode and decode.
    pub payload_type: u8,
    pub codec: Codec,
}

/// Builds an SDP offer (RFC 4566 section 5) for `ip:port` offering `pts` in
/// the given order. Payload type 8 is advertised as PCMA/8000 and any other
/// number as PCMU/8000.
///
/// RFC 3551 §3 allows rebinding static payload type numbers (such as 3) or
/// dynamic numbers (96..=127) via `a=rtpmap`. Callers typically pass 0 (PCMU),
/// 8 (PCMA), or dynamic payload numbers (96..=127).
pub fn make(session_id: u64, ip: &str, port: u16, pts: &[u8]) -> String {
    let at = if ip.contains(':') { "IP6" } else { "IP4" };
    let valid_pts: Vec<u8> = pts.iter().copied().filter(|&pt| pt <= 127).collect();
    let effective_pts = if valid_pts.is_empty() {
        &[0][..]
    } else {
        &valid_pts[..]
    };

    let mut fmts = String::new();
    let mut map = String::new();
    for &pt in effective_pts {
        fmts.push(' ');
        fmts.push_str(&pt.to_string());
        let name = if pt == 8 { "PCMA/8000" } else { "PCMU/8000" };
        map.push_str(&format!("a=rtpmap:{} {}\r\n", pt, name));
    }
    format!(
        "v=0\r\n\
         o=- {id} {id} IN {at} {ip}\r\n\
         s=-\r\n\
         c=IN {at} {ip}\r\n\
         t=0 0\r\n\
         m=audio {port} RTP/AVP{fmts}\r\n\
         {map}\
         a=ptime:20\r\n\
         a=sendrecv\r\n",
        id = session_id,
        at = at,
        ip = ip,
        port = port,
        fmts = fmts,
        map = map
    )
}

/// Connection data from a `c=` line (RFC 4566 §5.7).
#[derive(Clone, Debug)]
enum Conn {
    Ip4(String),
    /// IPv6, a non-`IN` network type or a malformed line. Recorded rather
    /// than skipped, so that it still overrides the session-level `c=` and
    /// a stream on an unsupported address is never sent to a wrong IPv4 one.
    Unsupported,
}

fn parse_conn(rest: &str) -> Conn {
    let mut f = rest.split_whitespace();
    match (f.next(), f.next(), f.next(), f.next()) {
        (Some("IN"), Some("IP4" | "IP6"), Some(addr), None) => {
            // Multicast form "224.2.1.1/127[/3]": keep the address only.
            let addr = addr.split('/').next().unwrap_or("");
            if addr.is_empty() {
                Conn::Unsupported
            } else {
                Conn::Ip4(addr.to_string())
            }
        }
        _ => Conn::Unsupported,
    }
}

/// One `m=audio ... RTP/AVP` block plus its own `c=` and `a=rtpmap` lines.
#[derive(Default)]
struct AudioBlock {
    port: u16,
    conn: Option<Conn>,
    pts: Vec<u8>,
    /// `None` codec means the PT is mapped to something that is not G.711.
    rtpmaps: Vec<(u8, Option<Codec>)>,
}

enum Outcome {
    Usable(AudioEndpoint),
    /// The stream cannot be used; a later stream may still be.
    Rejected,
    /// The chosen stream is on hold: the answer as a whole means "on hold".
    Hold,
}

impl AudioBlock {
    /// An explicit `a=rtpmap` wins over the static table, so a static number
    /// rebound to another codec is not taken for G.711.
    fn codec_for(&self, pt: u8) -> Option<Codec> {
        match self.rtpmaps.iter().find(|(n, _)| *n == pt) {
            Some((_, codec)) => *codec,
            None => Codec::from_static(pt),
        }
    }

    fn finalize(self, session: Option<&Conn>) -> Outcome {
        // Port 0 rejects or removes the stream (RFC 3264 §6, §8.2).
        if self.port == 0 {
            return Outcome::Rejected;
        }
        let Some((payload_type, codec)) = self
            .pts
            .iter()
            .find_map(|&pt| self.codec_for(pt).map(|c| (pt, c)))
        else {
            return Outcome::Rejected;
        };
        // Media-level c= wins over session-level (RFC 4566 §5.7).
        let ip = match self.conn.as_ref().or(session) {
            Some(Conn::Ip4(ip)) => ip.clone(),
            _ => return Outcome::Rejected,
        };
        // Old-style hold (RFC 3264 §8.4).
        if ip == "0.0.0.0" {
            return Outcome::Hold;
        }
        Outcome::Usable(AudioEndpoint {
            ip,
            port: self.port,
            payload_type,
            codec,
        })
    }
}

/// Parses the rest of an `m=` line; `None` for anything but G.711-capable
/// `audio <port>[/<count>] RTP/AVP <fmt>...` (RFC 4566 §5.14).
fn parse_media(rest: &str) -> Option<AudioBlock> {
    let p: Vec<&str> = rest.split_whitespace().collect();
    if p.len() < 4 || p[0] != "audio" || p[2] != "RTP/AVP" {
        return None;
    }
    let port = p[1].split('/').next()?.parse::<u16>().ok()?;
    let mut pts = Vec::with_capacity(p.len() - 3);
    for s in &p[3..] {
        let n = s.parse::<u8>().ok()?;
        if n > 127 {
            return None;
        }
        pts.push(n);
    }
    Some(AudioBlock {
        port,
        pts,
        ..Default::default()
    })
}

/// Reads the first usable audio stream.
///
/// - Only `RTP/AVP` audio over IPv4 is considered.
/// - Media-level `c=` wins over the session-level one (RFC 4566 §5.7); a
///   `c=` inside any media block never becomes session-level.
/// - The payload type must be G.711 at 8000 Hz: static 0/8 or any number
///   bound by `a=rtpmap` (which takes precedence over the static table).
/// - Streams with port 0 are skipped and the next audio stream is tried.
/// - Returns `None` if the first stream with a G.711 codec is on hold
///   (`0.0.0.0`), or if there is no usable stream at all.
pub fn parse(sdp: &str) -> Option<AudioEndpoint> {
    let mut session: Option<Conn> = None;
    let mut block: Option<AudioBlock> = None;
    let mut seen_media = false;

    for line in sdp.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);

        if let Some(rest) = line.strip_prefix("m=") {
            if let Some(done) = block.take() {
                match done.finalize(session.as_ref()) {
                    Outcome::Usable(ep) => return Some(ep),
                    Outcome::Hold => return None,
                    Outcome::Rejected => {}
                }
            }
            seen_media = true;
            block = parse_media(rest);
        } else if let Some(rest) = line.strip_prefix("c=") {
            let conn = parse_conn(rest);
            if let Some(b) = block.as_mut() {
                if b.conn.is_some() {
                    return None;
                }
                b.conn = Some(conn);
            } else if !seen_media {
                if session.is_some() {
                    return None;
                }
                session = Some(conn);
            }
        } else if let Some(rest) = line.strip_prefix("a=rtpmap:") {
            if let Some(b) = block.as_mut() {
                if let Some((pt, enc)) = rest.split_once(char::is_whitespace) {
                    if let Ok(n) = pt.parse::<u8>() {
                        b.rtpmaps.push((n, Codec::from_rtpmap(enc)));
                    }
                }
            }
        }
    }

    match block?.finalize(session.as_ref()) {
        Outcome::Usable(ep) => Some(ep),
        Outcome::Rejected | Outcome::Hold => None,
    }
}
