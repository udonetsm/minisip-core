// crates/sip-core/tests/build-test.rs
//
// Unit tests of src/build.rs, compiled as its child module:
//     #[cfg(test)] #[path = "../tests/build-test.rs"] mod tests;

use super::*;
use crate::core::SipCore;
use crate::ports::{MediaPort, Rng, Transport};
use crate::state::{Call, CallState};
use sip_msg::Msg;
use std::collections::HashSet;

// ===================================================================
// Fixtures
// ===================================================================

const USER: &str = "alice";
const HOST: &str = "example.com";
const PASS: &str = "secret";
const IP: &str = "192.0.2.10";
const PORT: u16 = 5060;

const REMOTE_AOR: &str = "sip:bob@example.com";
const TARGET: &str = "sip:bob@198.51.100.20:5060";
const CALL_ID: &str = "a84b4c76e66710@192.0.2.10";
const FROM: &str = "<sip:alice@example.com>;tag=1928301774";
const INVITE_BRANCH: &str = "z9hG4bKinv0001";
const RTP_PORT: u16 = 40000;

const REMOTE_HOST: &str = "198.51.100.20";
const LOCAL_TAG: &str = "1928301774";

/// Transport stub: socket on PORT, local address IP, sends nothing.
struct StubTransport;

impl Transport for StubTransport {
    fn open(&mut self) -> i32 {
        PORT as i32
    }
    fn local_ip(&mut self, _host: &str, _port: u16) -> Option<String> {
        Some(IP.into())
    }
    fn error(&mut self) -> String {
        String::new()
    }
    fn send(&mut self, _data: &[u8], _host: &str, _port: u16) {}
    fn close(&mut self) {}
}

/// Media stub: RTP port RTP_PORT, always starts.
struct StubMedia;

impl MediaPort for StubMedia {
    fn open(&mut self) -> i32 {
        RTP_PORT as i32
    }
    fn start(&mut self, _ip: &str, _port: u16, _payload_type: u8) -> bool {
        true
    }
    fn stop(&mut self) {}
}

/// SplitMix64 over a counter: a bijection, so every value is distinct
/// (RFC 3261 sections 8.1.1.7 and 19.3 require unique random values).
struct SeqRng(u64);

impl Rng for SeqRng {
    fn random_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// Registered user agent: account, local address and REGISTER dialog state.
fn core() -> SipCore {
    let mut c = SipCore::new(
        Box::new(StubTransport),
        Box::new(StubMedia),
        Box::new(SeqRng(1)),
    );
    c.host = HOST.into();
    c.port = PORT;
    c.user = USER.into();
    c.pass = PASS.into();
    c.ip = Some(IP.into());
    c.lport = PORT as i32;
    c.reg_id = format!("reg-1@{IP}");
    c.reg_tag = "regtag".into();
    c.reg_cseq = 1;
    c
}

fn msg(text: &str) -> Msg {
    Msg::parse(text.as_bytes()).expect("fixture message must parse")
}

/// Early (pre-dialog) call state: INVITE sent, no To from the peer yet.
fn call() -> Call {
    Call {
        serial: 1,
        state: CallState::Inviting,
        ended: false,
        id: CALL_ID.into(),
        ltag: LOCAL_TAG.into(),
        branch: INVITE_BRANCH.into(),
        uri: REMOTE_AOR.into(),
        from: FROM.into(),
        to: None,
        target: TARGET.into(),
        auth: None,
        cseq: 1,
        invite_cseq: 1,
        rtp: RTP_PORT as i32,
        route: vec![],
        dh: REMOTE_HOST.into(),
        dp: 5060,
        remote_cseq: 0,
        remote_method: None,
        ringing: false,
        provisional: 0,
        notify_code: 0,
        tx: None,
        refer_cseq: 0,
        refer_timer: None,
    }
}

/// Confirmed dialog: To carries the remote tag, the next local CSeq is
/// above the INVITE's.
fn dialog_call() -> Call {
    let mut k = call();
    k.state = CallState::Connected;
    k.to = Some(format!("<{REMOTE_AOR}>;tag=rtag1"));
    k.cseq = 2;
    k.refer_cseq = 2;
    k
}

/// To header value of the dialog.
fn dialog_to(k: &Call) -> &str {
    k.to.as_deref().expect("dialog without To")
}

fn loose_routes() -> Vec<String> {
    vec![
        "<sip:p1.example.com;lr>".into(),
        "<sip:p2.example.com;lr>".into(),
    ]
}

fn strict_routes() -> Vec<String> {
    vec![
        "<sip:p1.example.com>".into(),
        "<sip:p2.example.com;lr>".into(),
    ]
}

fn challenge(code: u16, reason: &str, hdr_name: &str, value: &str) -> Msg {
    msg(&format!(
        "SIP/2.0 {code} {reason}\r\n\
         Via: SIP/2.0/UDP {IP}:{PORT};branch=z9hG4bKreg1;rport={PORT};received={IP}\r\n\
         From: <sip:{USER}@{HOST}>;tag=regtag\r\n\
         To: <sip:{USER}@{HOST}>;tag=srvtag\r\n\
         Call-ID: reg-1@{IP}\r\n\
         CSeq: 1 REGISTER\r\n\
         {hdr_name}: {value}\r\n\
         Content-Length: 0\r\n\r\n"
    ))
}

const CHALLENGE: &str =
    "Digest realm=\"example.com\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", algorithm=MD5";
const CHALLENGE_QOP: &str =
    "Digest realm=\"example.com\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", algorithm=MD5, qop=\"auth\"";
const CHALLENGE_OPAQUE: &str =
    "Digest realm=\"example.com\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", opaque=\"5ccc069c403ebaf9f0171e9517f40e41\", algorithm=MD5";

const INBOUND_INVITE: &str = "INVITE sip:alice@192.0.2.10:5060 SIP/2.0\r\n\
     Via: SIP/2.0/UDP 203.0.113.1:5060;branch=z9hG4bKproxy1;received=203.0.113.1\r\n\
     Via: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bKuac1;rport=5060\r\n\
     Max-Forwards: 69\r\n\
     From: <sip:bob@example.com>;tag=btag\r\n\
     To: <sip:alice@example.com>\r\n\
     Call-ID: inbound-1@198.51.100.20\r\n\
     CSeq: 314159 INVITE\r\n\
     Content-Length: 0\r\n\r\n";

// ===================================================================
// Message inspection helpers (operate on the produced text only).
// ===================================================================

fn head(m: &str) -> &str {
    m.split("\r\n\r\n").next().unwrap()
}

fn body(m: &str) -> &str {
    m.splitn(2, "\r\n\r\n").nth(1).unwrap_or("")
}

fn start(m: &str) -> &str {
    head(m).split("\r\n").next().unwrap()
}

fn hdrs<'a>(m: &'a str, name: &str) -> Vec<&'a str> {
    head(m)
        .split("\r\n")
        .skip(1)
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
        })
        .collect()
}

fn hdr<'a>(m: &'a str, name: &str) -> &'a str {
    hdrs(m, name)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("missing header {name}:\n{m}"))
}

/// Header parameter outside of `<...>` (tag on From/To, branch/rport on Via).
fn param<'a>(v: &'a str, name: &str) -> Option<&'a str> {
    let tail = match v.rfind('>') {
        Some(i) => &v[i + 1..],
        None => v,
    };
    tail.split(';').skip(1).find_map(|p| {
        let (k, val) = p.split_once('=').unwrap_or((p, ""));
        k.trim().eq_ignore_ascii_case(name).then(|| val.trim())
    })
}

fn branch_of(m: &str) -> &str {
    param(hdr(m, "Via"), "branch").expect("Via without branch")
}

fn cseq(m: &str) -> (u32, &str) {
    let (n, method) = hdr(m, "CSeq").split_once(' ').expect("bad CSeq");
    (n.trim().parse().expect("CSeq number"), method.trim())
}

fn without_tag(v: &str) -> &str {
    v.split(";tag=").next().unwrap()
}

fn split_line(line: &str) -> (&str, &str) {
    let (k, v) = line.split_once(':').expect("header line");
    (k.trim(), v.trim())
}

fn digest(value: &str, name: &str) -> Option<String> {
    let rest = value.trim_start().strip_prefix("Digest")?;
    rest.split(',').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().trim_matches('"').to_string())
    })
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// RFC 3261 section 25.1 `token`.
fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-.!%*_+`'~".contains(c))
}

fn route_values(h: &[String]) -> Vec<String> {
    h.iter()
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("Route")
                .then(|| v.trim().to_string())
        })
        .collect()
}

fn assert_crlf_framing(m: &str) {
    // RFC 3261 section 7: header lines end with CRLF, an empty line
    // (CRLF) separates the headers from the body.
    assert!(m.contains("\r\n\r\n"), "no CRLF CRLF separator:\n{m}");
    assert!(
        !head(m).replace("\r\n", "").contains('\n'),
        "bare LF in header block:\n{m}"
    );
}

// ===================================================================
// id() — RFC 3261 section 19.3 (Tags), section 8.1.1.4 (Call-ID)
// ===================================================================

#[test]
fn rfc3261_s19_3_id_is_64_bit_hex() {
    // RFC 3261 section 19.3: tags MUST be cryptographically random with at
    // least 32 bits of randomness; we produce 64 bits as 16 hex digits.
    let mut c = core();
    let id = c.id();
    assert_eq!(id.len(), 16, "{id}");
    assert!(is_hex(&id), "{id}");
}

#[test]
fn rfc3261_s19_3_id_is_globally_unique() {
    // RFC 3261 section 19.3: tags MUST be globally unique.
    // RFC 3261 section 8.1.1.4: Call-ID MUST be unique across space and time.
    let mut c = core();
    let ids: HashSet<String> = (0..10_000).map(|_| c.id()).collect();
    assert_eq!(ids.len(), 10_000);
}

// ===================================================================
// branch() — RFC 3261 section 8.1.1.7
// ===================================================================

#[test]
fn rfc3261_s8_1_1_7_branch_begins_with_magic_cookie() {
    // RFC 3261 section 8.1.1.7: "The branch parameter value MUST always
    // begin with the characters z9hG4bK".
    let mut c = core();
    assert!(c.branch().starts_with("z9hG4bK"));
}

#[test]
fn rfc3261_s8_1_1_7_branch_remainder_is_nonempty_token() {
    // RFC 3261 section 8.1.1.7 / 25.1: branch is a token and carries a
    // unique part after the 7-character cookie.
    let mut c = core();
    let b = c.branch();
    assert!(b.len() > 7, "{b}");
    assert!(is_token(&b), "{b}");
}

#[test]
fn rfc3261_s8_1_1_7_branch_unique_across_transactions() {
    // RFC 3261 section 8.1.1.7: the remainder "MUST be unique across space
    // and time for all requests sent by the UA".
    let mut c = core();
    let all: HashSet<String> = (0..10_000).map(|_| c.branch()).collect();
    assert_eq!(all.len(), 10_000);
}

// ===================================================================
// via() / local_ip() — RFC 3261 section 20.42, 18.1.1; RFC 3581 section 3
// ===================================================================

#[test]
fn rfc3261_s18_1_1_local_ip_is_sent_by_host() {
    // RFC 3261 section 18.1.1: sent-by holds the address the UA sends from.
    let c = core();
    assert_eq!(c.local_ip(), IP);
}

#[test]
fn rfc3261_s20_42_via_udp_sent_by_and_branch() {
    // RFC 3261 section 20.42: Via = SIP/2.0/<transport> sent-by;branch=...
    let c = core();
    let v = c.via("z9hG4bKabc123");
    let v = v.strip_prefix("Via: ").unwrap_or(&v);
    assert_eq!(
        v,
        format!("SIP/2.0/UDP {IP}:{PORT};branch=z9hG4bKabc123;rport")
    );
}

#[test]
fn rfc3261_s20_42_via_keeps_given_branch_verbatim() {
    // RFC 3261 section 20.42 / 8.1.1.7: the branch identifies the transaction
    // and must not be altered by the Via builder.
    let c = core();
    let v = c.via("z9hG4bKxyz");
    assert_eq!(param(&v, "branch"), Some("z9hG4bKxyz"));
}

#[test]
fn rfc3581_s3_via_has_valueless_rport() {
    // RFC 3581 section 3: the client MUST include an rport parameter with
    // no value in the top Via of the request.
    let c = core();
    let v = c.via("z9hG4bKabc");
    assert_eq!(param(&v, "rport"), Some(""));
}

// ===================================================================
// contact() / aor() — RFC 3261 section 20.10, 8.1.1.8, 10
// ===================================================================

#[test]
fn rfc3261_s20_10_contact_is_direct_udp_uri() {
    // RFC 3261 section 20.10 / 8.1.1.8: Contact holds a SIP URI where the
    // UA can be reached directly (local IP, port, transport).
    let c = core();
    assert_eq!(
        c.contact(),
        format!("<sip:{USER}@{IP}:{PORT};transport=udp>")
    );
}

#[test]
fn rfc3261_s10_aor_points_to_domain() {
    // RFC 3261 section 10 / 6 (Address-of-Record): a SIP URI of the user
    // in the registrar's domain.
    let c = core();
    assert_eq!(c.aor(), format!("<sip:{USER}@{HOST}>"));
}

// ===================================================================
// auth_header() — RFC 3261 section 22.2, 22.3; RFC 2617 section 3.2.2
// ===================================================================

#[test]
fn rfc3261_s22_2_401_yields_authorization() {
    // RFC 3261 section 22.2: on 401 the UAC retries with Authorization.
    let mut c = core();
    let r = challenge(401, "Unauthorized", "WWW-Authenticate", CHALLENGE);
    let line = c
        .auth_header(&r, "REGISTER", "sip:example.com")
        .expect("credentials");
    let (name, value) = split_line(&line);
    assert_eq!(name, "Authorization");
    assert!(value.starts_with("Digest "), "{value}");
}

#[test]
fn rfc3261_s22_3_407_yields_proxy_authorization() {
    // RFC 3261 section 22.3: on 407 the UAC retries with Proxy-Authorization.
    let mut c = core();
    let r = challenge(
        407,
        "Proxy Authentication Required",
        "Proxy-Authenticate",
        CHALLENGE,
    );
    let line = c
        .auth_header(&r, "INVITE", REMOTE_AOR)
        .expect("credentials");
    let (name, value) = split_line(&line);
    assert_eq!(name, "Proxy-Authorization");
    assert!(value.starts_with("Digest "), "{value}");
}

#[test]
fn rfc3261_s22_2_no_challenge_yields_none() {
    // RFC 3261 section 22.2: credentials are sent only in reply to a
    // 401/407 challenge.
    let mut c = core();
    let ok = msg(&format!(
        "SIP/2.0 200 OK\r\n\
         Via: SIP/2.0/UDP {IP}:{PORT};branch=z9hG4bKreg1\r\n\
         From: <sip:{USER}@{HOST}>;tag=a\r\n\
         To: <sip:{USER}@{HOST}>;tag=b\r\n\
         Call-ID: reg-1@{IP}\r\n\
         CSeq: 1 REGISTER\r\n\
         Content-Length: 0\r\n\r\n"
    ));
    assert!(c.auth_header(&ok, "REGISTER", "sip:example.com").is_none());
}

#[test]
fn rfc2617_s3_2_2_digest_echoes_username_realm_nonce_uri() {
    // RFC 2617 section 3.2.2: username, realm, nonce and digest-uri are
    // mandatory; realm and nonce are copied from the challenge.
    let mut c = core();
    let r = challenge(401, "Unauthorized", "WWW-Authenticate", CHALLENGE);
    let line = c.auth_header(&r, "REGISTER", "sip:example.com").unwrap();
    let (_, v) = split_line(&line);
    assert_eq!(digest(v, "username").as_deref(), Some(USER));
    assert_eq!(digest(v, "realm").as_deref(), Some("example.com"));
    assert_eq!(
        digest(v, "nonce").as_deref(),
        Some("dcd98b7102dd2f0e8b11d0f600bfb0c093")
    );
    assert_eq!(digest(v, "uri").as_deref(), Some("sip:example.com"));
}

#[test]
fn rfc2617_s3_2_2_digest_response_is_32_hex() {
    // RFC 2617 section 3.2.2: request-digest = <"> 32LHEX <">.
    let mut c = core();
    let r = challenge(401, "Unauthorized", "WWW-Authenticate", CHALLENGE);
    let line = c.auth_header(&r, "REGISTER", "sip:example.com").unwrap();
    let resp = digest(split_line(&line).1, "response").expect("response");
    assert_eq!(resp.len(), 32, "{resp}");
    assert!(
        resp.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "{resp}"
    );
}

#[test]
fn rfc2617_s3_2_2_qop_auth_sends_cnonce_and_nc() {
    // RFC 2617 section 3.2.2: when qop is sent, cnonce and nc MUST be
    // present; the first use of a nonce has nc=00000001.
    let mut c = core();
    let r = challenge(401, "Unauthorized", "WWW-Authenticate", CHALLENGE_QOP);
    let line = c.auth_header(&r, "REGISTER", "sip:example.com").unwrap();
    let (_, v) = split_line(&line);
    assert_eq!(digest(v, "qop").as_deref(), Some("auth"));
    assert_eq!(digest(v, "nc").as_deref(), Some("00000001"));
    assert!(digest(v, "cnonce").map_or(false, |s| !s.is_empty()));
}

#[test]
fn rfc2617_s3_2_2_opaque_returned_unchanged() {
    // RFC 2617 section 3.2.2: opaque from the challenge MUST be returned
    // unchanged.
    let mut c = core();
    let r = challenge(401, "Unauthorized", "WWW-Authenticate", CHALLENGE_OPAQUE);
    let line = c.auth_header(&r, "REGISTER", "sip:example.com").unwrap();
    assert_eq!(
        digest(split_line(&line).1, "opaque").as_deref(),
        Some("5ccc069c403ebaf9f0171e9517f40e41")
    );
}

// ===================================================================
// register_msg() — RFC 3261 section 10.2
// ===================================================================

#[test]
fn rfc3261_s10_2_register_request_line() {
    // RFC 3261 section 10.2: Request-URI names the registrar domain,
    // without the user part.
    let mut c = core();
    let m = c.register_msg("z9hG4bKreg1", 3600, None);
    assert_eq!(start(&m), format!("REGISTER sip:{HOST} SIP/2.0"));
}

#[test]
fn rfc3261_s7_register_crlf_framing() {
    // RFC 3261 section 7: CRLF line endings and CRLF CRLF header end.
    let mut c = core();
    assert_crlf_framing(&c.register_msg("z9hG4bKreg1", 3600, None));
}

#[test]
fn rfc3261_s10_2_register_via_uses_given_branch_and_rport() {
    // RFC 3261 section 8.1.1.7 / RFC 3581 section 3.
    let mut c = core();
    let m = c.register_msg("z9hG4bKreg1", 3600, None);
    assert_eq!(
        hdr(&m, "Via"),
        format!("SIP/2.0/UDP {IP}:{PORT};branch=z9hG4bKreg1;rport")
    );
}

#[test]
fn rfc3261_s8_1_1_6_register_max_forwards_70() {
    // RFC 3261 section 8.1.1.6: Max-Forwards SHOULD be 70.
    let mut c = core();
    let m = c.register_msg("z9hG4bKreg1", 3600, None);
    assert_eq!(hdr(&m, "Max-Forwards"), "70");
}

#[test]
fn rfc3261_s10_2_register_from_is_aor_with_tag() {
    // RFC 3261 section 10.2: From is the AOR of the responsible party;
    // section 8.1.1.3: From MUST contain a tag.
    let mut c = core();
    let m = c.register_msg("z9hG4bKreg1", 3600, None);
    let from = hdr(&m, "From");
    assert_eq!(without_tag(from), format!("<sip:{USER}@{HOST}>"));
    assert!(param(from, "tag").map_or(false, is_token), "{from}");
}

#[test]
fn rfc3261_s10_2_register_to_is_aor_without_tag() {
    // RFC 3261 section 10.2: To holds the AOR being registered;
    // section 8.1.1.2: an out-of-dialog request has no To tag.
    let mut c = core();
    let m = c.register_msg("z9hG4bKreg1", 3600, None);
    assert_eq!(hdr(&m, "To"), format!("<sip:{USER}@{HOST}>"));
}

#[test]
fn rfc3261_s10_2_register_call_id_stable_across_registrations() {
    // RFC 3261 section 10.2: the UAC SHOULD use the same Call-ID for all
    // registrations to a registrar.
    let mut c = core();
    let a = c.register_msg("z9hG4bKreg1", 3600, None);
    let b = c.register_msg("z9hG4bKreg2", 3600, None);
    assert!(!hdr(&a, "Call-ID").is_empty());
    assert_eq!(hdr(&a, "Call-ID"), hdr(&b, "Call-ID"));
}

#[test]
fn rfc3261_s8_1_1_5_register_cseq_method() {
    // RFC 3261 section 8.1.1.5: CSeq method MUST match the request method.
    let mut c = core();
    let m = c.register_msg("z9hG4bKreg1", 3600, None);
    assert_eq!(cseq(&m).1, "REGISTER");
}

#[test]
fn rfc3261_s10_2_register_contact_binding() {
    // RFC 3261 section 10.2.1: Contact holds the address to bind.
    let mut c = core();
    let m = c.register_msg("z9hG4bKreg1", 3600, None);
    assert_eq!(
        hdr(&m, "Contact"),
        format!("<sip:{USER}@{IP}:{PORT};transport=udp>")
    );
}

#[test]
fn rfc3261_s10_2_1_register_expires_value() {
    // RFC 3261 section 10.2.1.1: the requested binding lifetime.
    let mut c = core();
    let m = c.register_msg("z9hG4bKreg1", 3600, None);
    assert_eq!(hdr(&m, "Expires"), "3600");
}

#[test]
fn rfc3261_s10_2_2_register_expires_zero_removes_binding() {
    // RFC 3261 section 10.2.2: Expires 0 requests removal of the binding.
    let mut c = core();
    let m = c.register_msg("z9hG4bKreg1", 0, None);
    assert_eq!(hdr(&m, "Expires"), "0");
    assert_eq!(
        hdr(&m, "Contact"),
        format!("<sip:{USER}@{IP}:{PORT};transport=udp>")
    );
}

#[test]
fn rfc3261_s20_41_register_user_agent() {
    // RFC 3261 section 20.41: User-Agent identifies the UAC software.
    let mut c = core();
    let m = c.register_msg("z9hG4bKreg1", 3600, None);
    assert_eq!(hdr(&m, "User-Agent"), "minisip");
}

#[test]
fn rfc3261_s22_2_register_carries_credentials() {
    // RFC 3261 section 22.2: the retried request carries Authorization.
    let mut c = core();
    let auth = "Authorization: Digest username=\"alice\", realm=\"example.com\", \
                nonce=\"n\", uri=\"sip:example.com\", response=\"0123456789abcdef0123456789abcdef\"";
    let m = c.register_msg("z9hG4bKreg2", 3600, Some(auth));
    assert!(head(&m).split("\r\n").any(|l| l == auth), "{m}");
}

#[test]
fn rfc3261_s22_2_register_without_credentials_has_no_authorization() {
    // RFC 3261 section 22.2: credentials are only sent after a challenge.
    let mut c = core();
    let m = c.register_msg("z9hG4bKreg1", 3600, None);
    assert!(hdrs(&m, "Authorization").is_empty());
    assert!(hdrs(&m, "Proxy-Authorization").is_empty());
}

// ===================================================================
// invite() — RFC 3261 section 13.2.1; RFC 3264 section 5; RFC 4566 section 5
// ===================================================================

#[test]
fn rfc3261_s13_2_1_invite_request_line() {
    // RFC 3261 section 8.1.1.1: Request-URI is the remote URI.
    let mut c = core();
    let m = c.invite(&call());
    assert_eq!(start(&m), format!("INVITE {REMOTE_AOR} SIP/2.0"));
}

#[test]
fn rfc3261_s7_invite_crlf_framing() {
    // RFC 3261 section 7: CRLF framing.
    let mut c = core();
    assert_crlf_framing(&c.invite(&call()));
}

#[test]
fn rfc3261_s8_1_1_7_invite_via_uses_call_branch() {
    // RFC 3261 section 8.1.1.7: top Via carries the transaction branch
    // (later reused by CANCEL / non-2xx ACK).
    let mut c = core();
    let m = c.invite(&call());
    assert_eq!(branch_of(&m), INVITE_BRANCH);
    assert_eq!(param(hdr(&m, "Via"), "rport"), Some(""));
}

#[test]
fn rfc3261_s8_1_1_invite_mandatory_headers() {
    // RFC 3261 section 8.1.1: To, From, CSeq, Call-ID, Max-Forwards, Via.
    let mut c = core();
    let m = c.invite(&call());
    assert_eq!(hdr(&m, "Max-Forwards"), "70");
    assert_eq!(hdr(&m, "From"), FROM);
    assert_eq!(hdr(&m, "To"), format!("<{REMOTE_AOR}>"));
    assert_eq!(hdr(&m, "Call-ID"), CALL_ID);
    assert_eq!(cseq(&m), (1, "INVITE"));
    assert_eq!(hdr(&m, "User-Agent"), "minisip");
}

#[test]
fn rfc3261_s8_1_1_2_invite_to_has_no_tag() {
    // RFC 3261 section 8.1.1.2: an out-of-dialog request has no To tag.
    let mut c = core();
    let m = c.invite(&call());
    assert!(param(hdr(&m, "To"), "tag").is_none());
}

#[test]
fn rfc3261_s8_1_1_8_invite_contact_required() {
    // RFC 3261 section 8.1.1.8: a dialog-creating request MUST contain a
    // Contact with exactly one SIP URI.
    let mut c = core();
    let m = c.invite(&call());
    assert_eq!(
        hdrs(&m, "Contact"),
        vec![format!("<sip:{USER}@{IP}:{PORT};transport=udp>")]
    );
}

#[test]
fn rfc3261_s13_2_1_invite_content_type_sdp() {
    // RFC 3261 section 13.2.1 / RFC 3264 section 5: the offer is SDP.
    let mut c = core();
    let m = c.invite(&call());
    assert_eq!(hdr(&m, "Content-Type"), "application/sdp");
}

#[test]
fn rfc3261_s20_14_invite_content_length_matches_body() {
    // RFC 3261 section 20.14: Content-Length is the body size in octets.
    let mut c = core();
    let m = c.invite(&call());
    let len: usize = hdr(&m, "Content-Length").parse().unwrap();
    assert_eq!(len, body(&m).len());
    assert!(len > 0);
}

#[test]
fn rfc4566_s5_invite_sdp_mandatory_lines() {
    // RFC 4566 section 5: v= first, then o=, s=, t= are mandatory.
    let mut c = core();
    let m = c.invite(&call());
    let lines: Vec<&str> = body(&m).lines().map(str::trim_end).collect();
    assert_eq!(lines.first().copied(), Some("v=0"));
    for p in ["o=", "s=", "t="] {
        assert!(
            lines.iter().any(|l| l.starts_with(p)),
            "missing {p}:\n{}",
            body(&m)
        );
    }
}

#[test]
fn rfc4566_s5_7_invite_sdp_connection_is_local_ip() {
    // RFC 4566 section 5.7: c=IN IP4 <address where media is received>.
    let mut c = core();
    let m = c.invite(&call());
    assert!(
        body(&m)
            .lines()
            .any(|l| l.trim_end() == format!("c=IN IP4 {IP}")),
        "{}",
        body(&m)
    );
}

#[test]
fn rfc3264_s5_invite_sdp_audio_offer_pcma_pcmu() {
    // RFC 3264 section 5 / RFC 4566 section 5.14 / RFC 3551 section 6:
    // m=audio <port> RTP/AVP 8 0 (PCMA, PCMU).
    let mut c = core();
    let m = c.invite(&call());
    assert!(
        body(&m)
            .lines()
            .any(|l| l.trim_end() == format!("m=audio {RTP_PORT} RTP/AVP 8 0")),
        "{}",
        body(&m)
    );
}

// ===================================================================
// cancel_msg() — RFC 3261 section 9.1
// ===================================================================

#[test]
fn rfc3261_s9_1_cancel_request_uri_matches_invite() {
    // RFC 3261 section 9.1: Request-URI MUST be identical to the INVITE.
    let mut c = core();
    let k = call();
    let inv = c.invite(&k);
    let can = c.cancel_msg(&k);
    assert_eq!(start(&can), format!("CANCEL {REMOTE_AOR} SIP/2.0"));
    assert_eq!(start(&inv).split(' ').nth(1), start(&can).split(' ').nth(1));
}

#[test]
fn rfc3261_s9_1_cancel_call_id_from_to_match_invite() {
    // RFC 3261 section 9.1: Call-ID, To and From MUST match the INVITE.
    let mut c = core();
    let k = call();
    let inv = c.invite(&k);
    let can = c.cancel_msg(&k);
    for h in ["Call-ID", "From", "To"] {
        assert_eq!(hdr(&inv, h), hdr(&can, h), "{h}");
    }
}

#[test]
fn rfc3261_s9_1_cancel_top_via_matches_invite() {
    // RFC 3261 section 9.1: a single Via equal to the top Via of the
    // INVITE, including the branch.
    let mut c = core();
    let k = call();
    let inv = c.invite(&k);
    let can = c.cancel_msg(&k);
    assert_eq!(hdrs(&can, "Via").len(), 1);
    assert_eq!(hdr(&can, "Via"), hdr(&inv, "Via"));
    assert_eq!(branch_of(&can), INVITE_BRANCH);
}

#[test]
fn rfc3261_s9_1_cancel_cseq_number_same_method_cancel() {
    // RFC 3261 section 9.1: numeric part of CSeq MUST match, method is CANCEL.
    let mut c = core();
    let k = call();
    let inv = c.invite(&k);
    let can = c.cancel_msg(&k);
    assert_eq!(cseq(&can), (cseq(&inv).0, "CANCEL"));
}

// ===================================================================
// bye_msg() — RFC 3261 section 15.1.1, 12.2.1.1
// ===================================================================

#[test]
fn rfc3261_s15_1_1_bye_request_line_is_remote_target() {
    // RFC 3261 section 12.2.1.1: without a route set the Request-URI is
    // the remote target.
    let mut c = core();
    let k = dialog_call();
    let m = c.bye_msg(&k, 2);
    assert_eq!(start(&m), format!("BYE {TARGET} SIP/2.0"));
}

#[test]
fn rfc3261_s15_1_1_bye_uses_new_cseq() {
    // RFC 3261 section 12.2.1.1: in-dialog CSeq MUST be incremented;
    // section 15.1.1: BYE is a new request in the dialog.
    let mut c = core();
    let k = dialog_call();
    let m = c.bye_msg(&k, 2);
    assert_eq!(cseq(&m), (2, "BYE"));
}

#[test]
fn rfc3261_s12_2_1_1_bye_dialog_identifiers() {
    // RFC 3261 section 12.2.1.1: From = local URI + local tag, To = remote
    // URI + remote tag, Call-ID = dialog Call-ID.
    let mut c = core();
    let k = dialog_call();
    let m = c.bye_msg(&k, 2);
    assert_eq!(hdr(&m, "From"), FROM);
    assert_eq!(hdr(&m, "To"), dialog_to(&k));
    assert_eq!(param(hdr(&m, "To"), "tag"), Some("rtag1"));
    assert_eq!(hdr(&m, "Call-ID"), CALL_ID);
    assert_eq!(hdr(&m, "Max-Forwards"), "70");
}

#[test]
fn rfc3261_s8_1_1_7_bye_new_transaction_branch() {
    // RFC 3261 section 8.1.1.7: BYE is a new transaction with a new branch.
    let mut c = core();
    let k = dialog_call();
    let m = c.bye_msg(&k, 2);
    assert!(branch_of(&m).starts_with("z9hG4bK"));
    assert_ne!(branch_of(&m), INVITE_BRANCH);
}

#[test]
fn rfc3261_s12_2_1_1_bye_loose_route_set() {
    // RFC 3261 section 12.2.1.1: loose router -> Request-URI is the remote
    // target, Route = route set in order.
    let mut c = core();
    let mut k = dialog_call();
    k.route = loose_routes();
    let m = c.bye_msg(&k, 2);
    assert_eq!(start(&m), format!("BYE {TARGET} SIP/2.0"));
    assert_eq!(
        hdrs(&m, "Route"),
        loose_routes()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
    );
}

#[test]
fn rfc3261_s12_2_1_1_bye_strict_route_set() {
    // RFC 3261 section 12.2.1.1: strict router -> Request-URI is the first
    // route, remote target appended as the last Route.
    let mut c = core();
    let mut k = dialog_call();
    k.route = strict_routes();
    let m = c.bye_msg(&k, 2);
    assert_eq!(start(&m), "BYE sip:p1.example.com SIP/2.0");
    assert_eq!(
        hdrs(&m, "Route").last().copied(),
        Some(format!("<{TARGET}>").as_str())
    );
}

// ===================================================================
// ack_2xx() — RFC 3261 section 13.2.2.4
// ===================================================================

#[test]
fn rfc3261_s13_2_2_4_ack_2xx_request_line_is_remote_target() {
    // RFC 3261 section 13.2.2.4: ACK is built per section 12.2.1.1.
    let mut c = core();
    let k = dialog_call();
    let m = c.ack_2xx(&k);
    assert_eq!(start(&m), format!("ACK {TARGET} SIP/2.0"));
}

#[test]
fn rfc3261_s13_2_2_4_ack_2xx_cseq_number_of_invite() {
    // RFC 3261 section 13.2.2.4: CSeq number MUST equal the INVITE's,
    // method ACK.
    let mut c = core();
    let k = dialog_call();
    let m = c.ack_2xx(&k);
    assert_eq!(cseq(&m), (k.invite_cseq, "ACK"));
}

#[test]
fn rfc3261_s13_2_2_4_ack_2xx_new_branch() {
    // RFC 3261 section 13.2.2.4 / 17.1.1.3: ACK for 2xx is its own
    // transaction, so the branch differs from the INVITE.
    let mut c = core();
    let k = dialog_call();
    let m = c.ack_2xx(&k);
    assert!(branch_of(&m).starts_with("z9hG4bK"));
    assert_ne!(branch_of(&m), INVITE_BRANCH);
}

#[test]
fn rfc3261_s13_2_2_4_ack_2xx_dialog_identifiers() {
    // RFC 3261 section 12.2.1.1: dialog From/To (with remote tag)/Call-ID.
    let mut c = core();
    let k = dialog_call();
    let m = c.ack_2xx(&k);
    assert_eq!(hdr(&m, "From"), FROM);
    assert_eq!(hdr(&m, "To"), dialog_to(&k));
    assert_eq!(hdr(&m, "Call-ID"), CALL_ID);
    assert_eq!(hdr(&m, "Max-Forwards"), "70");
}

#[test]
fn rfc3261_s13_2_2_4_ack_2xx_follows_route_set() {
    // RFC 3261 section 13.2.2.4 -> 12.2.1.1: ACK follows the route set.
    let mut c = core();
    let mut k = dialog_call();
    k.route = loose_routes();
    let m = c.ack_2xx(&k);
    assert_eq!(
        hdrs(&m, "Route"),
        loose_routes()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
    );
}

// ===================================================================
// ack_fail() — RFC 3261 section 17.1.1.3
// ===================================================================

fn busy() -> Msg {
    msg(&format!(
        "SIP/2.0 486 Busy Here\r\n\
         Via: SIP/2.0/UDP {IP}:{PORT};branch={INVITE_BRANCH};rport={PORT}\r\n\
         From: {FROM}\r\n\
         To: <{REMOTE_AOR}>;tag=busy77\r\n\
         Call-ID: {CALL_ID}\r\n\
         CSeq: 1 INVITE\r\n\
         Content-Length: 0\r\n\r\n"
    ))
}

#[test]
fn rfc3261_s17_1_1_3_ack_fail_request_uri_of_invite() {
    // RFC 3261 section 17.1.1.3: Request-URI equals the original INVITE's.
    let c = core();
    let m = c.ack_fail(&call(), &busy());
    assert_eq!(start(&m), format!("ACK {REMOTE_AOR} SIP/2.0"));
}

#[test]
fn rfc3261_s17_1_1_3_ack_fail_single_via_equal_to_invite_top_via() {
    // RFC 3261 section 17.1.1.3: a single Via equal to the INVITE's top Via
    // (same branch).
    let mut c = core();
    let k = call();
    let inv = c.invite(&k);
    let m = c.ack_fail(&k, &busy());
    assert_eq!(hdrs(&m, "Via").len(), 1);
    assert_eq!(hdr(&m, "Via"), hdr(&inv, "Via"));
    assert_eq!(branch_of(&m), INVITE_BRANCH);
}

#[test]
fn rfc3261_s17_1_1_3_ack_fail_to_from_response() {
    // RFC 3261 section 17.1.1.3: To equals the To of the response
    // (including the tag).
    let c = core();
    let m = c.ack_fail(&call(), &busy());
    assert_eq!(hdr(&m, "To"), format!("<{REMOTE_AOR}>;tag=busy77"));
}

#[test]
fn rfc3261_s17_1_1_3_ack_fail_from_call_id_cseq_of_invite() {
    // RFC 3261 section 17.1.1.3: Call-ID, From and CSeq number equal the
    // INVITE's; CSeq method is ACK.
    let c = core();
    let k = call();
    let m = c.ack_fail(&k, &busy());
    assert_eq!(hdr(&m, "From"), FROM);
    assert_eq!(hdr(&m, "Call-ID"), CALL_ID);
    assert_eq!(cseq(&m), (k.invite_cseq, "ACK"));
}

// ===================================================================
// refer_msg() — RFC 3515 section 2.4.1
// ===================================================================

const REFER_TARGET: &str = "sip:carol@example.com";

#[test]
fn rfc3515_s2_4_1_refer_request_line_is_remote_target() {
    // RFC 3515 section 2.4.1 / RFC 3261 section 12.2.1.1: in-dialog REFER.
    let mut c = core();
    let m = c.refer_msg(&dialog_call(), REFER_TARGET);
    assert_eq!(start(&m), format!("REFER {TARGET} SIP/2.0"));
}

#[test]
fn rfc3515_s2_4_1_refer_exactly_one_refer_to() {
    // RFC 3515 section 2.4.1: exactly one Refer-To header field value.
    let mut c = core();
    let m = c.refer_msg(&dialog_call(), REFER_TARGET);
    assert_eq!(hdrs(&m, "Refer-To"), vec![format!("<{REFER_TARGET}>")]);
}

#[test]
fn rfc3515_s2_4_1_refer_contact_present() {
    // RFC 3515 section 2.1 (header table): Contact is mandatory in REFER.
    let mut c = core();
    let m = c.refer_msg(&dialog_call(), REFER_TARGET);
    assert_eq!(
        hdr(&m, "Contact"),
        format!("<sip:{USER}@{IP}:{PORT};transport=udp>")
    );
}

#[test]
fn rfc3515_s2_4_1_refer_dialog_identifiers_and_cseq() {
    // RFC 3261 section 12.2.1.1: dialog From/To/Call-ID; CSeq method REFER
    // with a number above the INVITE's.
    let mut c = core();
    let k = dialog_call();
    let m = c.refer_msg(&k, REFER_TARGET);
    assert_eq!(hdr(&m, "From"), FROM);
    assert_eq!(hdr(&m, "To"), dialog_to(&k));
    assert_eq!(hdr(&m, "Call-ID"), CALL_ID);
    let (n, method) = cseq(&m);
    assert_eq!(method, "REFER");
    assert!(
        n > k.invite_cseq,
        "CSeq {n} not above INVITE {}",
        k.invite_cseq
    );
    assert_ne!(branch_of(&m), INVITE_BRANCH);
}

// ===================================================================
// response() — RFC 3261 section 8.2.6
// ===================================================================

#[test]
fn rfc3261_s8_2_6_status_line() {
    // RFC 3261 section 7.2: Status-Line = SIP-Version SP Status-Code SP Reason.
    let mut c = core();
    let m = c.response(&msg(INBOUND_INVITE), 180, "Ringing", &[]);
    assert_eq!(start(&m), "SIP/2.0 180 Ringing");
}

#[test]
fn rfc3261_s8_2_6_2_response_copies_all_vias_in_order() {
    // RFC 3261 section 8.2.6.2: Via values MUST equal the request's, in order.
    let mut c = core();
    let m = c.response(&msg(INBOUND_INVITE), 180, "Ringing", &[]);
    assert_eq!(hdrs(&m, "Via"), hdrs(INBOUND_INVITE, "Via"));
}

#[test]
fn rfc3261_s8_2_6_2_response_copies_from_call_id_cseq() {
    // RFC 3261 section 8.2.6.2: From, Call-ID and CSeq MUST equal the request's.
    let mut c = core();
    let m = c.response(&msg(INBOUND_INVITE), 200, "OK", &[]);
    for h in ["From", "Call-ID", "CSeq"] {
        assert_eq!(hdr(&m, h), hdr(INBOUND_INVITE, h), "{h}");
    }
}

#[test]
fn rfc3261_s8_2_6_2_non_100_response_adds_to_tag() {
    // RFC 3261 section 8.2.6.2: if To has no tag the UAS MUST add one
    // (except for 100 Trying); the URI part is unchanged.
    let mut c = core();
    let m = c.response(&msg(INBOUND_INVITE), 180, "Ringing", &[]);
    let to = hdr(&m, "To");
    assert_eq!(without_tag(to), hdr(INBOUND_INVITE, "To"));
    assert!(param(to, "tag").map_or(false, is_token), "{to}");
}

#[test]
fn rfc3261_s8_2_6_2_100_trying_without_to_tag() {
    // RFC 3261 section 8.2.6.2: 100 (Trying) is exempt from adding a tag.
    let mut c = core();
    let m = c.response(&msg(INBOUND_INVITE), 100, "Trying", &[]);
    assert_eq!(hdr(&m, "To"), hdr(INBOUND_INVITE, "To"));
}

#[test]
fn rfc3261_s8_2_6_2_existing_to_tag_preserved() {
    // RFC 3261 section 8.2.6.2: To MUST equal the request's when a tag is
    // already present (in-dialog request); no second tag.
    let mut c = core();
    let req = INBOUND_INVITE.replace(
        "To: <sip:alice@example.com>",
        "To: <sip:alice@example.com>;tag=mine42",
    );
    let m = c.response(&msg(&req), 200, "OK", &[]);
    assert_eq!(hdr(&m, "To"), "<sip:alice@example.com>;tag=mine42");
    assert_eq!(hdr(&m, "To").matches(";tag=").count(), 1);
}

#[test]
fn rfc3261_s8_2_6_2_same_to_tag_for_all_responses_to_request() {
    // RFC 3261 section 8.2.6.2: the same tag MUST be used for all responses
    // to that request, both final and provisional (except 100 Trying).
    let mut c = core();
    let req = msg(INBOUND_INVITE);
    let ringing = c.response(&req, 180, "Ringing", &[]);
    let ok = c.response(&req, 200, "OK", &[]);
    assert_eq!(
        param(hdr(&ringing, "To"), "tag"),
        param(hdr(&ok, "To"), "tag")
    );
}

#[test]
fn rfc3261_s8_2_6_response_appends_extra_headers() {
    // RFC 3261 section 8.2.6: additional headers (e.g. Contact for 2xx to
    // INVITE, section 12.1.1) are carried in the response.
    let mut c = core();
    let contact = format!("Contact: <sip:{USER}@{IP}:{PORT};transport=udp>");
    let m = c.response(&msg(INBOUND_INVITE), 200, "OK", &[contact.clone()]);
    assert!(head(&m).split("\r\n").any(|l| l == contact), "{m}");
}

#[test]
fn rfc3261_s7_response_crlf_framing() {
    // RFC 3261 section 7: CRLF framing.
    let mut c = core();
    assert_crlf_framing(&c.response(&msg(INBOUND_INVITE), 486, "Busy Here", &[]));
}

// ===================================================================
// req_uri() / add_routes() — RFC 3261 section 12.2.1.1
// ===================================================================

#[test]
fn rfc3261_s12_2_1_1_req_uri_empty_route_set_is_remote_target() {
    // RFC 3261 section 12.2.1.1: empty route set -> Request-URI = remote target.
    assert_eq!(req_uri(&dialog_call()), TARGET);
}

#[test]
fn rfc3261_s12_2_1_1_req_uri_loose_router_is_remote_target() {
    // RFC 3261 section 12.2.1.1: first route has ;lr -> Request-URI = remote target.
    let mut k = dialog_call();
    k.route = loose_routes();
    assert_eq!(req_uri(&k), TARGET);
}

#[test]
fn rfc3261_s12_2_1_1_req_uri_strict_router_is_first_route() {
    // RFC 3261 section 12.2.1.1: first route lacks ;lr -> Request-URI = first
    // route URI.
    let mut k = dialog_call();
    k.route = strict_routes();
    assert_eq!(req_uri(&k), "sip:p1.example.com");
}

#[test]
fn rfc3261_s12_2_1_1_add_routes_empty_route_set_adds_nothing() {
    // RFC 3261 section 12.2.1.1: empty route set -> no Route header.
    let mut h = Vec::new();
    add_routes(&dialog_call(), &mut h);
    assert!(route_values(&h).is_empty());
}

#[test]
fn rfc3261_s12_2_1_1_add_routes_loose_keeps_route_set_in_order() {
    // RFC 3261 section 12.2.1.1: loose routing -> Route = route set, in order.
    let mut k = dialog_call();
    k.route = loose_routes();
    let mut h = Vec::new();
    add_routes(&k, &mut h);
    assert_eq!(route_values(&h), loose_routes());
}

#[test]
fn rfc3261_s12_2_1_1_add_routes_strict_appends_remote_target_last() {
    // RFC 3261 section 12.2.1.1: strict routing -> the remote target is the
    // last Route value.
    let mut k = dialog_call();
    k.route = strict_routes();
    let mut h = Vec::new();
    add_routes(&k, &mut h);
    assert_eq!(
        route_values(&h).last().cloned(),
        Some(format!("<{TARGET}>"))
    );
}

#[test]
fn rfc3261_s12_2_1_1_add_routes_strict_omits_first_route() {
    // RFC 3261 section 12.2.1.1: strict routing -> Route holds the remainder
    // of the route set (the first URI moved into the Request-URI), then the
    // remote target.
    let mut k = dialog_call();
    k.route = strict_routes();
    let mut h = Vec::new();
    add_routes(&k, &mut h);
    assert_eq!(
        route_values(&h),
        vec!["<sip:p2.example.com;lr>".to_string(), format!("<{TARGET}>")]
    );
}

#[test]
fn rfc3261_s8_2_6_2_distinct_requests_get_distinct_to_tags() {
    // RFC 3261 section 8.2.6.2 / 19.3: the tag identifies the UAS side of
    // one dialog, so different requests (different Call-ID) MUST NOT share it.
    let mut c = core();
    let other = INBOUND_INVITE.replace("inbound-1@", "inbound-2@");
    let a = c.response(&msg(INBOUND_INVITE), 180, "Ringing", &[]);
    let b = c.response(&msg(&other), 180, "Ringing", &[]);
    assert_ne!(param(hdr(&a, "To"), "tag"), param(hdr(&b, "To"), "tag"));
}
