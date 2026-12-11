// crates/sip-core/tests/invite-test.rs
//
// Unit tests of src/invite.rs, compiled as its child module:
//     #[cfg(test)] #[path = "../tests/invite-test.rs"] mod tests;

use crate::core::SipCore;
use crate::ports::{Listener, MediaPort, Rng, Transport};
use crate::state::{Call, CallState};
use sip_msg::{via_key, Msg};
use std::sync::{Arc, Mutex};
// ===================================================================
// Fixtures
// ===================================================================

const USER: &str = "alice";
const HOST: &str = "example.com";
const PASS: &str = "secret";
const IP: &str = "192.0.2.10";
const PORT: u16 = 5060;
const LPORT: i32 = 40100;
const RTP: i32 = 40000;
const T0: u64 = 1_000_000;

const NUMBER: &str = "bob";
const REMOTE_TAG: &str = "bobtag";
const REMOTE_HOST: &str = "198.51.100.20";
const REMOTE_PORT: u16 = 5062;
const MEDIA_IP: &str = "203.0.113.5";
const MEDIA_PORT: u16 = 30000;

const CHALLENGE: &str =
    "Digest realm=\"example.com\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", algorithm=MD5";

/// SDP answer (RFC 3264 section 6): PCMA towards MEDIA_IP:MEDIA_PORT.
const SDP_ANSWER: &str = "v=0\r\n\
     o=bob 1 1 IN IP4 203.0.113.5\r\n\
     s=-\r\n\
     c=IN IP4 203.0.113.5\r\n\
     t=0 0\r\n\
     m=audio 30000 RTP/AVP 8\r\n\
     a=rtpmap:8 PCMA/8000\r\n";

/// (datagram, destination host, destination port)
type Sent = Arc<Mutex<Vec<(String, String, u16)>>>;
type Codes = Arc<Mutex<Vec<i32>>>;
type Starts = Arc<Mutex<Vec<(String, u16, u8)>>>;

struct StubTransport {
    sent: Sent,
    ip: Option<String>,
}

impl Transport for StubTransport {
    fn open(&mut self) -> i32 {
        LPORT
    }
    fn local_ip(&mut self, _host: &str, _port: u16) -> Option<String> {
        self.ip.clone()
    }
    fn error(&mut self) -> String {
        "stub".into()
    }
    fn send(&mut self, data: &[u8], host: &str, port: u16) {
        self.sent.lock().unwrap().push((
            String::from_utf8_lossy(data).into_owned(),
            host.to_string(),
            port,
        ));
    }
    fn close(&mut self) {}
}

/// Media stub: configurable RTP port and start result; records starts.
struct StubMedia {
    rtp: i32,
    start_ok: bool,
    starts: Starts,
}

impl MediaPort for StubMedia {
    fn open(&mut self) -> i32 {
        self.rtp
    }
    fn start(&mut self, ip: &str, port: u16, payload_type: u8) -> bool {
        self.starts
            .lock()
            .unwrap()
            .push((ip.to_string(), port, payload_type));
        self.start_ok
    }
    fn stop(&mut self) {}
}

/// SplitMix64 over a counter: every value is distinct.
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

/// Records every `on_invite` code.
struct RecListener(Codes);

impl Listener for RecListener {
    fn on_invite(&mut self, code: i32) {
        self.0.lock().unwrap().push(code);
    }
}

struct Ua {
    c: SipCore,
    sent: Sent,
    codes: Codes,
    starts: Starts,
}

impl Ua {
    fn sent_count(&self) -> usize {
        self.sent.lock().unwrap().len()
    }
    fn sent_at(&self, i: usize) -> (String, String, u16) {
        self.sent.lock().unwrap()[i].clone()
    }
    fn sent_since(&self, n: usize) -> Vec<String> {
        self.sent.lock().unwrap()[n..]
            .iter()
            .map(|s| s.0.clone())
            .collect()
    }
    fn last_sent(&self) -> String {
        self.sent
            .lock()
            .unwrap()
            .last()
            .expect("nothing sent")
            .0
            .clone()
    }
    /// Last sent request of `method`.
    fn last_req(&self, method: &str) -> String {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|s| s.0.starts_with(&format!("{method} ")))
            .unwrap_or_else(|| panic!("no {method} sent"))
            .0
            .clone()
    }
    fn count(&self, code: i32) -> usize {
        self.codes
            .lock()
            .unwrap()
            .iter()
            .filter(|&&c| c == code)
            .count()
    }
    fn starts(&self) -> Vec<(String, u16, u8)> {
        self.starts.lock().unwrap().clone()
    }
    fn call(&self) -> &Call {
        self.c.call.as_ref().expect("no current call")
    }
    /// Feeds a response to the last sent INVITE.
    fn answer(&mut self, code: u16, reason: &str, extra: &[&str], body: Option<&str>) {
        let r = response_to(
            &self.last_req("INVITE"),
            code,
            reason,
            REMOTE_TAG,
            extra,
            body,
        );
        self.c.on_invite_resp(&msg(&r));
    }
    fn feed(&mut self, r: &str) {
        self.c.on_invite_resp(&msg(r));
    }
}

fn ua_with(ip: Option<&str>, rtp: i32, start_ok: bool) -> Ua {
    let sent: Sent = Arc::default();
    let codes: Codes = Arc::default();
    let starts: Starts = Arc::default();
    let mut c = SipCore::new(
        Box::new(StubTransport {
            sent: sent.clone(),
            ip: ip.map(String::from),
        }),
        Box::new(StubMedia {
            rtp,
            start_ok,
            starts: starts.clone(),
        }),
        Box::new(SeqRng(1)),
    );
    c.set_listener(Box::new(RecListener(codes.clone())));
    c.host = HOST.into();
    c.port = PORT;
    c.user = USER.into();
    c.pass = PASS.into();
    c.ip = ip.map(String::from);
    c.lport = LPORT;
    c.now = T0;
    Ua {
        c,
        sent,
        codes,
        starts,
    }
}

fn ua() -> Ua {
    ua_with(Some(IP), RTP, true)
}

/// INVITE sent, no response yet.
fn inviting() -> Ua {
    let mut u = ua();
    u.c.start_call(NUMBER);
    u
}

fn contact_hdr() -> String {
    format!("Contact: <sip:{NUMBER}@{REMOTE_HOST}:{REMOTE_PORT}>")
}

/// 200 OK received and acknowledged, media running.
fn connected() -> Ua {
    let mut u = inviting();
    let c = contact_hdr();
    u.answer(200, "OK", &[c.as_str()], Some(SDP_ANSWER));
    u
}

fn msg(text: &str) -> Msg {
    Msg::parse(text.as_bytes()).expect("fixture message must parse")
}

/// UAS response (RFC 3261 section 8.2.6): Via, From, Call-ID, CSeq copied,
/// To tag added for non-100 responses.
fn response_to(
    req: &str,
    code: u16,
    reason: &str,
    to_tag: &str,
    extra: &[&str],
    body: Option<&str>,
) -> String {
    let to = if code > 100 {
        format!("{};tag={to_tag}", hdr(req, "To"))
    } else {
        hdr(req, "To").to_string()
    };
    let mut lines = vec![
        format!("SIP/2.0 {code} {reason}"),
        format!("Via: {}", hdr(req, "Via")),
        format!("From: {}", hdr(req, "From")),
        format!("To: {to}"),
        format!("Call-ID: {}", hdr(req, "Call-ID")),
        format!("CSeq: {}", hdr(req, "CSeq")),
    ];
    lines.extend(extra.iter().map(|s| s.to_string()));
    let b = body.unwrap_or("");
    if body.is_some() {
        lines.push("Content-Type: application/sdp".into());
    }
    lines.push(format!("Content-Length: {}", b.len()));
    format!("{}\r\n\r\n{b}", lines.join("\r\n"))
}

// ===================================================================
// Message inspection helpers
// ===================================================================

fn head(m: &str) -> &str {
    m.split("\r\n\r\n").next().unwrap()
}

fn start(m: &str) -> &str {
    head(m).split("\r\n").next().unwrap()
}

fn req_uri(m: &str) -> &str {
    start(m).split(' ').nth(1).expect("no Request-URI")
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

fn cseq(m: &str) -> (u32, &str) {
    let (n, method) = hdr(m, "CSeq").split_once(' ').expect("bad CSeq");
    (n.trim().parse().expect("CSeq number"), method.trim())
}

fn branch_of(m: &str) -> &str {
    param(hdr(m, "Via"), "branch").expect("Via without branch")
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn invites_in(v: &[String]) -> usize {
    v.iter().filter(|m| m.starts_with("INVITE ")).count()
}

// ===================================================================
// 1. start_call() — RFC 3261 section 13.2.1, 19.1.2, 8.1.1
// ===================================================================

#[test]
fn rfc3261_s13_2_1_start_call_sends_invite() {
    // RFC 3261 section 13.2.1: the UAC creates the INVITE and sends it.
    let u = inviting();
    assert_eq!(u.sent_count(), 1);
    assert!(u.last_sent().starts_with("INVITE "), "{}", u.last_sent());
}

#[test]
fn rfc3261_s13_2_1_start_call_initial_state() {
    // RFC 3261 section 13.2.1 / 8.1.1.5: early call state, first CSeq is 1.
    let u = inviting();
    let k = u.call();
    assert!(matches!(k.state, CallState::Inviting));
    assert_eq!(k.cseq, 1);
    assert_eq!(k.invite_cseq, 1);
    assert_eq!(cseq(&u.last_sent()), (1, "INVITE"));
}

#[test]
fn rfc3261_s8_1_1_4_start_call_call_id_hex_at_local_ip() {
    // RFC 3261 section 8.1.1.4: Call-ID "{hex}@{ip}", used on the wire.
    let u = inviting();
    let k = u.call();
    let (local, host) = k.id.split_once('@').expect("Call-ID without @");
    assert!(is_hex(local), "{}", k.id);
    assert_eq!(host, IP);
    assert_eq!(hdr(&u.last_sent(), "Call-ID"), k.id);
}

#[test]
fn rfc3261_s8_1_1_4_call_ids_unique_per_call() {
    // RFC 3261 section 8.1.1.4: every new call gets a new Call-ID.
    let mut a = ua();
    a.c.start_call(NUMBER);
    let first = a.call().id.clone();
    a.c.call = None;
    a.c.start_call(NUMBER);
    assert_ne!(a.call().id, first);
}

#[test]
fn rfc3261_s8_1_1_3_start_call_from_carries_ltag() {
    // RFC 3261 section 8.1.1.3: From MUST contain a tag, the local tag.
    let u = inviting();
    let k = u.call();
    assert!(!k.ltag.is_empty());
    assert_eq!(
        param(hdr(&u.last_sent(), "From"), "tag"),
        Some(k.ltag.as_str())
    );
}

#[test]
fn rfc3261_s8_1_1_2_start_call_to_without_tag() {
    // RFC 3261 section 8.1.1.2: an out-of-dialog request has no To tag.
    let u = inviting();
    assert!(param(hdr(&u.last_sent(), "To"), "tag").is_none());
}

#[test]
fn rfc3261_s13_2_2_4_start_call_tracks_invite_branch() {
    // RFC 3261 section 13.2.2.4: the INVITE branch is remembered so late or
    // forked 2xx responses can still be acknowledged.
    let u = inviting();
    let b = u.call().branch.clone();
    assert!(b.starts_with("z9hG4bK"));
    assert_eq!(branch_of(&u.last_sent()), b);
    let vk = via_key(&u.c.via(&b)).unwrap();
    assert!(u.c.sent_invites.contains(&vk));
}

#[test]
fn rfc3261_s19_1_2_hash_in_number_is_escaped() {
    // RFC 3261 section 19.1.2 / 25.1: '#' is not allowed unescaped in the
    // user part, it MUST be sent as %23.
    let mut u = ua();
    u.c.start_call("100#1");
    let m = u.last_sent();
    assert!(req_uri(&m).contains("100%231@"), "{}", req_uri(&m));
    assert!(!req_uri(&m).contains('#'));
    assert!(!hdr(&m, "To").contains('#'));
    assert!(u.call().uri.contains("100%231@"));
}

#[test]
fn rfc3261_s13_2_1_second_call_while_busy_ignored() {
    // RFC 3261 section 13.2.1: one call at a time; a new call while one
    // exists is ignored and the existing dialog is untouched.
    let mut u = inviting();
    let id = u.call().id.clone();
    u.c.start_call("carol");
    assert_eq!(u.sent_count(), 1);
    assert_eq!(u.call().id, id);
}

#[test]
fn rfc3261_s21_5_4_no_network_reports_503() {
    // RFC 3261 section 21.5.4: no local address -> 503, nothing sent.
    let mut u = ua_with(None, RTP, true);
    u.c.start_call(NUMBER);
    assert_eq!(u.count(503), 1);
    assert_eq!(u.sent_count(), 0);
}

#[test]
fn rfc3261_s21_5_1_no_rtp_port_reports_500() {
    // RFC 3261 section 21.5.1 / RFC 3264 section 5: no media port, no
    // offer can be made -> 500, nothing sent.
    let mut u = ua_with(Some(IP), -1, true);
    u.c.start_call(NUMBER);
    assert_eq!(u.count(500), 1);
    assert_eq!(u.sent_count(), 0);
}

#[test]
fn rfc3264_s5_offer_uses_opened_rtp_port() {
    // RFC 3264 section 5: the offer advertises the port reserved by media.
    let u = inviting();
    assert_eq!(u.call().rtp, RTP);
    assert!(u.last_sent().contains(&format!("m=audio {RTP} RTP/AVP")));
}

// ===================================================================
// 2. hangup_current() — RFC 3261 section 9.1, 15.1.1
// ===================================================================

#[test]
fn rfc3261_s9_1_hangup_while_inviting_sends_cancel() {
    // RFC 3261 section 9.1: CANCEL has the same Request-URI, Call-ID, CSeq
    // number and top Via branch as the INVITE, method CANCEL.
    let mut u = inviting();
    u.answer(180, "Ringing", &[], None);
    let inv = u.last_req("INVITE");
    u.c.hangup_current();
    let can = u.last_req("CANCEL");
    assert_eq!(req_uri(&can), req_uri(&inv));
    assert_eq!(hdr(&can, "Call-ID"), hdr(&inv, "Call-ID"));
    assert_eq!(branch_of(&can), branch_of(&inv));
    assert_eq!(cseq(&can), (cseq(&inv).0, "CANCEL"));
}

#[test]
fn rfc3261_s9_1_cancel_from_to_match_invite() {
    // RFC 3261 section 9.1: From and To of CANCEL equal the INVITE's.
    let mut u = inviting();
    u.answer(180, "Ringing", &[], None);
    let inv = u.last_req("INVITE");
    u.c.hangup_current();
    let can = u.last_req("CANCEL");
    assert_eq!(hdr(&can, "From"), hdr(&inv, "From"));
    assert_eq!(hdr(&can, "To"), hdr(&inv, "To"));
}

#[test]
fn rfc3261_s9_1_cancel_goes_to_invite_destination() {
    // RFC 3261 section 9.1: CANCEL is sent to the same address as the INVITE.
    let mut u = inviting();
    u.answer(180, "Ringing", &[], None);
    let (_, ih, ip) = u.sent_at(0);
    u.c.hangup_current();
    let (_, ch, cp) = u.sent_at(u.sent_count() - 1);
    assert_eq!((ch, cp), (ih, ip));
}

#[test]
fn rfc3261_s15_1_1_hangup_while_connected_sends_bye() {
    // RFC 3261 section 15.1.1 / 12.2.1.1: BYE is a new in-dialog request,
    // CSeq incremented by one over the INVITE.
    let mut u = connected();
    let inv = u.last_req("INVITE");
    u.c.hangup_current();
    let bye = u.last_req("BYE");
    assert_eq!(cseq(&bye), (cseq(&inv).0 + 1, "BYE"));
    assert_eq!(hdr(&bye, "Call-ID"), hdr(&inv, "Call-ID"));
    assert_eq!(param(hdr(&bye, "To"), "tag"), Some(REMOTE_TAG));
    assert_ne!(branch_of(&bye), branch_of(&inv));
}

#[test]
fn rfc3261_s12_2_1_1_bye_sent_to_remote_target() {
    // RFC 3261 section 12.2.1.1 / 18.1.1: without a route set the BYE goes
    // to the remote target from Contact.
    let mut u = connected();
    u.c.hangup_current();
    let (m, h, p) = u.sent_at(u.sent_count() - 1);
    assert!(m.starts_with("BYE "));
    assert_eq!((h.as_str(), p), (REMOTE_HOST, REMOTE_PORT));
}

// ===================================================================
// 3. update_dest() — RFC 3261 section 12.2.1.1, 19.1.2
// ===================================================================

fn early_call() -> (Ua, Call) {
    let mut u = inviting();
    let k = u.c.call.take().expect("no call");
    (u, k)
}

#[test]
fn rfc3261_s12_2_1_1_dest_is_top_route() {
    // RFC 3261 section 12.2.1.1: with a route set the request goes to the
    // first route.
    let (mut u, mut k) = early_call();
    k.route = vec![
        "<sip:p1.example.com:5070;lr>".into(),
        "<sip:p2.example.com;lr>".into(),
    ];
    k.target = format!("sip:{NUMBER}@{REMOTE_HOST}:{REMOTE_PORT}");
    u.c.update_dest(&mut k);
    assert_eq!((k.dh.as_str(), k.dp), ("p1.example.com", 5070));
}

#[test]
fn rfc3261_s12_2_1_1_dest_is_remote_target_without_routes() {
    // RFC 3261 section 12.2.1.1: empty route set -> remote target.
    let (mut u, mut k) = early_call();
    k.route.clear();
    k.target = format!("sip:{NUMBER}@{REMOTE_HOST}:{REMOTE_PORT}");
    u.c.update_dest(&mut k);
    assert_eq!((k.dh.as_str(), k.dp), (REMOTE_HOST, REMOTE_PORT));
}

#[test]
fn rfc3261_s19_1_2_dest_default_port_5060() {
    // RFC 3261 section 19.1.2: a SIP URI without a port means 5060.
    let (mut u, mut k) = early_call();
    k.route.clear();
    k.target = format!("sip:{NUMBER}@{REMOTE_HOST}");
    u.c.update_dest(&mut k);
    assert_eq!((k.dh.as_str(), k.dp), (REMOTE_HOST, 5060));
}

// ===================================================================
// 4. Response matching — RFC 3261 section 17.1.3
// ===================================================================

fn assert_untouched(u: &Ua) {
    assert!(!u.call().ringing);
    assert!(matches!(u.call().state, CallState::Inviting));
    assert_eq!(u.count(180), 0);
}

#[test]
fn rfc3261_s17_1_3_foreign_call_id_ignored() {
    // RFC 3261 section 17.1.3: a response of another Call-ID is not ours.
    let mut u = inviting();
    let id = u.call().id.clone();
    let r = response_to(&u.last_sent(), 180, "Ringing", REMOTE_TAG, &[], None)
        .replace(&id, "foreign@198.51.100.1");
    u.feed(&r);
    assert_untouched(&u);
}

#[test]
fn rfc3261_s17_1_3_wrong_cseq_number_ignored() {
    // RFC 3261 section 17.1.3: CSeq must match the INVITE transaction.
    let mut u = inviting();
    let r = response_to(&u.last_sent(), 180, "Ringing", REMOTE_TAG, &[], None)
        .replace("CSeq: 1 INVITE", "CSeq: 7 INVITE");
    u.feed(&r);
    assert_untouched(&u);
}

#[test]
fn rfc3261_s17_1_3_wrong_cseq_method_ignored() {
    // RFC 3261 section 17.1.3: the CSeq method must be INVITE.
    let mut u = inviting();
    let r = response_to(&u.last_sent(), 180, "Ringing", REMOTE_TAG, &[], None)
        .replace("CSeq: 1 INVITE", "CSeq: 1 OPTIONS");
    u.feed(&r);
    assert_untouched(&u);
}

#[test]
fn rfc3261_s17_1_3_wrong_branch_ignored() {
    // RFC 3261 section 17.1.3: the top Via branch must match the INVITE.
    let mut u = inviting();
    let b = u.call().branch.clone();
    let r = response_to(&u.last_sent(), 180, "Ringing", REMOTE_TAG, &[], None)
        .replace(&b, "z9hG4bKforeign1");
    u.feed(&r);
    assert_untouched(&u);
}

// ===================================================================
// 5. Provisional responses — RFC 3261 section 17.1.1.2, 13.2.2.1
// ===================================================================

#[test]
fn rfc3261_s17_1_1_2_invite_retransmitted_without_response() {
    // RFC 3261 section 17.1.1.2: Timer A (T1 = 500 ms) retransmits the
    // INVITE while no response arrives (baseline for the tests below).
    let mut u = inviting();
    let n = u.sent_count();
    u.c.poll(T0 + 1_000);
    assert!(invites_in(&u.sent_since(n)) >= 1);
}

#[test]
fn rfc3261_s17_1_1_2_provisional_stops_retransmission() {
    // RFC 3261 section 17.1.1.2: in Proceeding the client transaction stops
    // retransmitting the INVITE.
    let mut u = inviting();
    u.answer(100, "Trying", &[], None);
    let n = u.sent_count();
    u.c.poll(T0 + 1_000);
    u.c.poll(T0 + 4_000);
    assert_eq!(invites_in(&u.sent_since(n)), 0);
}

#[test]
fn rfc3261_s13_2_2_1_180_sets_ringing_and_reports() {
    // RFC 3261 section 13.2.2.1 / 21.1.2: 180 Ringing is passed to the user.
    let mut u = inviting();
    u.answer(180, "Ringing", &[], None);
    assert!(u.call().ringing);
    assert_eq!(u.count(180), 1);
}

#[test]
fn rfc3261_s13_2_2_1_183_sets_ringing_and_reports() {
    // RFC 3261 section 21.1.5: 183 Session Progress.
    let mut u = inviting();
    u.answer(183, "Session Progress", &[], None);
    assert!(u.call().ringing);
    assert_eq!(u.count(183), 1);
}

#[test]
fn rfc3261_s13_2_2_1_repeated_180_reported_once() {
    // RFC 3261 section 17.1.1.2: retransmitted provisionals are passed up
    // only once per code.
    let mut u = inviting();
    u.answer(180, "Ringing", &[], None);
    u.answer(180, "Ringing", &[], None);
    assert_eq!(u.count(180), 1);
}

#[test]
fn rfc3261_s13_2_2_1_180_then_183_both_reported() {
    // RFC 3261 section 13.2.2.1: a new provisional code is a new event.
    let mut u = inviting();
    u.answer(180, "Ringing", &[], None);
    u.answer(183, "Session Progress", &[], None);
    assert_eq!((u.count(180), u.count(183)), (1, 1));
}

#[test]
fn rfc3264_s6_183_with_sdp_starts_early_media() {
    // RFC 3264 section 6 / RFC 3261 section 13.2.1: an SDP answer in a
    // reliable-less 183 starts early media towards its c=/m= address.
    let mut u = inviting();
    u.answer(183, "Session Progress", &[], Some(SDP_ANSWER));
    assert_eq!(u.starts(), vec![(MEDIA_IP.to_string(), MEDIA_PORT, 8)]);
}

#[test]
fn rfc3264_s6_180_without_sdp_starts_no_media() {
    // RFC 3264 section 6: no answer, no media.
    let mut u = inviting();
    u.answer(180, "Ringing", &[], None);
    assert!(u.starts().is_empty());
}

// ===================================================================
// 6. 2xx retransmissions — RFC 3261 section 13.2.2.4
// ===================================================================

#[test]
fn rfc3261_s13_2_2_4_retransmitted_2xx_reacked() {
    // RFC 3261 section 13.2.2.4: every retransmission of the 2xx MUST be
    // acknowledged with the same ACK.
    let mut u = connected();
    let ack = u.last_req("ACK");
    let n = u.sent_count();
    let c = contact_hdr();
    u.answer(200, "OK", &[c.as_str()], Some(SDP_ANSWER));
    let new = u.sent_since(n);
    assert_eq!(new.len(), 1, "{new:?}");
    assert!(new[0].starts_with("ACK "));
    assert_eq!(cseq(&new[0]), cseq(&ack));
    assert_eq!(hdr(&new[0], "To"), hdr(&ack, "To"));
}

#[test]
fn rfc3261_s13_2_2_4_retransmitted_2xx_not_reported_again() {
    // RFC 3261 section 13.2.2.4: retransmissions do not create a new call.
    let mut u = connected();
    let c = contact_hdr();
    u.answer(200, "OK", &[c.as_str()], Some(SDP_ANSWER));
    assert_eq!(u.count(200), 1);
}

#[test]
fn rfc3261_s13_2_2_4_forked_2xx_acked_and_byed() {
    // RFC 3261 section 13.2.2.4: a 2xx from another fork creates another
    // dialog; the UAC MUST ACK it and then terminates it with BYE.
    let mut u = connected();
    let inv = u.last_req("INVITE");
    let n = u.sent_count();
    let c = contact_hdr();
    let r = response_to(&inv, 200, "OK", "fork2", &[c.as_str()], Some(SDP_ANSWER));
    u.feed(&r);
    let new = u.sent_since(n);
    let ack = new.iter().find(|m| m.starts_with("ACK ")).expect("no ACK");
    let bye = new.iter().find(|m| m.starts_with("BYE ")).expect("no BYE");
    assert_eq!(param(hdr(ack, "To"), "tag"), Some("fork2"));
    assert_eq!(param(hdr(bye, "To"), "tag"), Some("fork2"));
    assert_eq!(cseq(ack), (cseq(&inv).0, "ACK"));
}

#[test]
fn rfc3261_s13_2_2_4_forked_2xx_keeps_current_dialog() {
    // RFC 3261 section 12: the first dialog stays as it was.
    let mut u = connected();
    let inv = u.last_req("INVITE");
    let c = contact_hdr();
    let r = response_to(&inv, 200, "OK", "fork2", &[c.as_str()], Some(SDP_ANSWER));
    u.feed(&r);
    assert!(matches!(u.call().state, CallState::Connected));
    assert_eq!(
        param(u.call().to.as_deref().expect("no To"), "tag"),
        Some(REMOTE_TAG)
    );
}

// ===================================================================
// 7. 401 / 407 — RFC 3261 section 17.1.1.3, 22.2, 22.3
// ===================================================================

fn challenged(code: u16) -> (Ua, usize, String) {
    let mut u = inviting();
    let inv = u.last_req("INVITE");
    let n = u.sent_count();
    let (reason, h) = if code == 401 {
        ("Unauthorized", format!("WWW-Authenticate: {CHALLENGE}"))
    } else {
        (
            "Proxy Authentication Required",
            format!("Proxy-Authenticate: {CHALLENGE}"),
        )
    };
    u.answer(code, reason, &[h.as_str()], None);
    (u, n, inv)
}

#[test]
fn rfc3261_s17_1_1_3_401_acked_before_retry() {
    // RFC 3261 section 17.1.1.3: the 4xx is acknowledged first, with the
    // INVITE's branch and CSeq number.
    let (u, n, inv) = challenged(401);
    let new = u.sent_since(n);
    assert!(new.len() >= 2, "{new:?}");
    assert!(new[0].starts_with("ACK "), "{}", new[0]);
    assert_eq!(branch_of(&new[0]), branch_of(&inv));
    assert_eq!(cseq(&new[0]), (cseq(&inv).0, "ACK"));
    assert!(new[1].starts_with("INVITE "), "{}", new[1]);
}

#[test]
fn rfc3261_s22_2_401_retry_carries_authorization() {
    // RFC 3261 section 22.2: the new INVITE carries Authorization.
    let (u, _, _) = challenged(401);
    assert!(hdr(&u.last_req("INVITE"), "Authorization").starts_with("Digest "));
}

#[test]
fn rfc3261_s22_3_407_retry_carries_proxy_authorization() {
    // RFC 3261 section 22.3: the new INVITE carries Proxy-Authorization.
    let (u, _, _) = challenged(407);
    assert!(hdr(&u.last_req("INVITE"), "Proxy-Authorization").starts_with("Digest "));
}

#[test]
fn rfc3261_s8_1_1_5_auth_retry_increments_cseq() {
    // RFC 3261 section 8.1.1.5 / 22.2: the retry is a new request, CSeq + 1;
    // it becomes the INVITE CSeq of the call.
    let (u, _, inv) = challenged(401);
    let re = u.last_req("INVITE");
    assert_eq!(cseq(&re), (cseq(&inv).0 + 1, "INVITE"));
    assert_eq!(u.call().cseq, cseq(&inv).0 + 1);
    assert_eq!(u.call().invite_cseq, u.call().cseq);
}

#[test]
fn rfc3261_s8_1_1_7_auth_retry_new_branch() {
    // RFC 3261 section 8.1.1.7: the retry is a new transaction.
    let (u, _, inv) = challenged(401);
    let re = u.last_req("INVITE");
    assert_ne!(branch_of(&re), branch_of(&inv));
    assert_eq!(u.call().branch, branch_of(&re));
}

#[test]
fn rfc3261_s22_2_auth_retry_same_call_id_and_from_tag() {
    // RFC 3261 section 22.2 / 8.1.3.5: the retry keeps Call-ID and From tag.
    let (u, _, inv) = challenged(401);
    let re = u.last_req("INVITE");
    assert_eq!(hdr(&re, "Call-ID"), hdr(&inv, "Call-ID"));
    assert_eq!(
        param(hdr(&re, "From"), "tag"),
        param(hdr(&inv, "From"), "tag")
    );
    assert!(param(hdr(&re, "To"), "tag").is_none());
}

#[test]
fn rfc3261_s22_2_first_challenge_not_reported() {
    // RFC 3261 section 22.2: the first challenge is handled by the UAC.
    let (u, _, _) = challenged(401);
    assert_eq!(u.count(401), 0);
}

#[test]
fn rfc3261_s22_2_second_401_acked_and_fails() {
    // RFC 3261 section 22.2: rejected credentials -> ACK, report 401, no
    // further INVITE.
    let (mut u, _, _) = challenged(401);
    let n = u.sent_count();
    let h = format!("WWW-Authenticate: {CHALLENGE}");
    u.answer(401, "Unauthorized", &[h.as_str()], None);
    let new = u.sent_since(n);
    assert!(new.iter().any(|m| m.starts_with("ACK ")), "{new:?}");
    assert_eq!(invites_in(&new), 0);
    assert_eq!(u.count(401), 1);
    assert!(u.c.call.is_none());
}

#[test]
fn rfc3261_s22_3_second_407_acked_and_fails() {
    // RFC 3261 section 22.3: same for proxy authentication.
    let (mut u, _, _) = challenged(407);
    let n = u.sent_count();
    let h = format!("Proxy-Authenticate: {CHALLENGE}");
    u.answer(407, "Proxy Authentication Required", &[h.as_str()], None);
    let new = u.sent_since(n);
    assert!(new.iter().any(|m| m.starts_with("ACK ")), "{new:?}");
    assert_eq!(invites_in(&new), 0);
    assert_eq!(u.count(407), 1);
    assert!(u.c.call.is_none());
}

// ===================================================================
// 8. 3xx–6xx — RFC 3261 section 17.1.1.3
// ===================================================================

fn failed(code: u16, reason: &str) -> (Ua, usize, String) {
    let mut u = inviting();
    let inv = u.last_req("INVITE");
    let n = u.sent_count();
    u.answer(code, reason, &[], None);
    (u, n, inv)
}

#[test]
fn rfc3261_s17_1_1_3_486_acked_with_invite_identifiers() {
    // RFC 3261 section 17.1.1.3: ACK has the INVITE's Request-URI, Call-ID,
    // From, CSeq number and a single Via equal to the INVITE's top Via.
    let (u, n, inv) = failed(486, "Busy Here");
    let new = u.sent_since(n);
    let ack = new.iter().find(|m| m.starts_with("ACK ")).expect("no ACK");
    assert_eq!(req_uri(ack), req_uri(&inv));
    assert_eq!(hdr(ack, "Call-ID"), hdr(&inv, "Call-ID"));
    assert_eq!(hdr(ack, "From"), hdr(&inv, "From"));
    assert_eq!(cseq(ack), (cseq(&inv).0, "ACK"));
    assert_eq!(hdrs(ack, "Via"), vec![hdr(&inv, "Via")]);
}

#[test]
fn rfc3261_s17_1_1_3_486_ack_to_from_response() {
    // RFC 3261 section 17.1.1.3: To of the ACK equals the To of the response.
    let (u, n, _) = failed(486, "Busy Here");
    let new = u.sent_since(n);
    let ack = new.iter().find(|m| m.starts_with("ACK ")).expect("no ACK");
    assert_eq!(param(hdr(ack, "To"), "tag"), Some(REMOTE_TAG));
}

#[test]
fn rfc3261_s17_1_1_3_ack_goes_to_invite_destination() {
    // RFC 3261 section 17.1.1.3: the ACK is sent where the INVITE went.
    let (u, n, _) = failed(486, "Busy Here");
    let (_, ih, ip) = u.sent_at(0);
    let (m, h, p) = u.sent_at(n);
    assert!(m.starts_with("ACK "));
    assert_eq!((h, p), (ih, ip));
}

#[test]
fn rfc3261_s17_1_1_3_486_reported_and_call_closed() {
    // RFC 3261 section 13.2.2.3: a final non-2xx ends the call attempt.
    let (u, _, _) = failed(486, "Busy Here");
    assert_eq!(u.count(486), 1);
    assert!(u.c.call.is_none());
}

#[test]
fn rfc3261_s17_1_1_2_final_error_stops_retransmission() {
    // RFC 3261 section 17.1.1.2: a final response stops Timer A.
    let (mut u, _, _) = failed(486, "Busy Here");
    let n = u.sent_count();
    u.c.poll(T0 + 1_000);
    u.c.poll(T0 + 4_000);
    assert_eq!(invites_in(&u.sent_since(n)), 0);
}

#[test]
fn rfc3261_s13_2_2_4_final_error_forgets_branch() {
    // RFC 3261 section 17.1.1.3: the transaction is finished, its branch is
    // no longer tracked for stray 2xx.
    let mut u = inviting();
    let b = u.call().branch.clone();
    u.answer(486, "Busy Here", &[], None);
    let vk = via_key(&u.c.via(&b)).unwrap();
    assert!(!u.c.sent_invites.contains(&vk));
}

#[test]
fn rfc3261_s21_3_302_acked_and_reported() {
    // RFC 3261 section 17.1.1.3 / 21.3: 3xx is a non-2xx final response.
    let (u, n, _) = failed(302, "Moved Temporarily");
    assert!(u.sent_since(n).iter().any(|m| m.starts_with("ACK ")));
    assert_eq!(u.count(302), 1);
    assert!(u.c.call.is_none());
}

#[test]
fn rfc3261_s21_6_603_acked_and_reported() {
    // RFC 3261 section 17.1.1.3 / 21.6.2: 6xx is a non-2xx final response.
    let (u, n, _) = failed(603, "Decline");
    assert!(u.sent_since(n).iter().any(|m| m.starts_with("ACK ")));
    assert_eq!(u.count(603), 1);
    assert!(u.c.call.is_none());
}

// ===================================================================
// 9. 200 OK — RFC 3261 section 12.1.2, 13.2.2.4; RFC 3264 section 5
// ===================================================================

fn answered_with_rr() -> Ua {
    let mut u = inviting();
    let c = contact_hdr();
    u.answer(
        200,
        "OK",
        &[
            "Record-Route: <sip:p1.example.com;lr>",
            "Record-Route: <sip:p2.example.com:5070;lr>",
            c.as_str(),
        ],
        Some(SDP_ANSWER),
    );
    u
}

#[test]
fn rfc3261_s12_1_2_ok_stores_remote_to_with_tag() {
    // RFC 3261 section 12.1.2: the remote tag is the To tag of the response.
    let u = connected();
    let to = u.call().to.as_deref().expect("no To");
    assert_eq!(param(to, "tag"), Some(REMOTE_TAG));
}

#[test]
fn rfc3261_s12_1_2_ok_remote_target_from_contact() {
    // RFC 3261 section 12.1.2: the remote target is the Contact URI.
    let u = connected();
    assert_eq!(
        u.call().target,
        format!("sip:{NUMBER}@{REMOTE_HOST}:{REMOTE_PORT}")
    );
}

#[test]
fn rfc3261_s12_1_2_route_set_is_record_route_reversed() {
    // RFC 3261 section 12.1.2: the UAC route set is the Record-Route list in
    // reverse order.
    let u = answered_with_rr();
    assert_eq!(
        u.call().route,
        vec![
            "<sip:p2.example.com:5070;lr>".to_string(),
            "<sip:p1.example.com;lr>".to_string(),
        ]
    );
}

#[test]
fn rfc3261_s12_2_1_1_ok_updates_destination_to_top_route() {
    // RFC 3261 section 12.2.1.1: in-dialog requests go to the top route.
    let u = answered_with_rr();
    assert_eq!(
        (u.call().dh.as_str(), u.call().dp),
        ("p2.example.com", 5070)
    );
}

#[test]
fn rfc3261_s13_2_2_4_ok_acked_with_invite_cseq() {
    // RFC 3261 section 13.2.2.4: ACK with the INVITE's CSeq number, new
    // branch, To with the remote tag.
    let u = connected();
    let inv = u.last_req("INVITE");
    let ack = u.last_req("ACK");
    assert_eq!(cseq(&ack), (cseq(&inv).0, "ACK"));
    assert_ne!(branch_of(&ack), branch_of(&inv));
    assert_eq!(param(hdr(&ack, "To"), "tag"), Some(REMOTE_TAG));
    assert_eq!(hdr(&ack, "Call-ID"), hdr(&inv, "Call-ID"));
}

#[test]
fn rfc3261_s13_2_2_4_ack_sent_to_remote_target() {
    // RFC 3261 section 13.2.2.4 / 12.2.1.1: the ACK is sent directly to the
    // remote target when there is no route set.
    let u = connected();
    let (m, h, p) = u.sent_at(u.sent_count() - 1);
    assert!(m.starts_with("ACK "), "{m}");
    assert_eq!(
        req_uri(&m),
        format!("sip:{NUMBER}@{REMOTE_HOST}:{REMOTE_PORT}")
    );
    assert_eq!((h.as_str(), p), (REMOTE_HOST, REMOTE_PORT));
}

#[test]
fn rfc3261_s13_2_2_4_ack_follows_route_set() {
    // RFC 3261 section 13.2.2.4 / 12.2.1.1: with Record-Route the ACK goes
    // to the top route and carries the route set.
    let u = answered_with_rr();
    let (m, h, p) = u.sent_at(u.sent_count() - 1);
    assert!(m.starts_with("ACK "), "{m}");
    assert_eq!((h.as_str(), p), ("p2.example.com", 5070));
    assert_eq!(
        hdrs(&m, "Route"),
        vec!["<sip:p2.example.com:5070;lr>", "<sip:p1.example.com;lr>"]
    );
}

#[test]
fn rfc3264_s6_ok_starts_media_from_answer() {
    // RFC 3264 section 6: media starts towards the c=/m= of the answer with
    // the first payload type.
    let u = connected();
    assert_eq!(u.starts(), vec![(MEDIA_IP.to_string(), MEDIA_PORT, 8)]);
}

#[test]
fn rfc3261_s13_2_2_4_ok_connects_and_reports_200() {
    // RFC 3261 section 13.2.2.4: the session is established.
    let u = connected();
    assert!(matches!(u.call().state, CallState::Connected));
    assert_eq!(u.count(200), 1);
}

#[test]
fn rfc3261_s17_1_1_2_ok_stops_retransmission() {
    // RFC 3261 section 17.1.1.2: a 2xx terminates the INVITE client
    // transaction; no more INVITE retransmissions.
    let mut u = connected();
    let n = u.sent_count();
    u.c.poll(T0 + 1_000);
    u.c.poll(T0 + 4_000);
    assert_eq!(invites_in(&u.sent_since(n)), 0);
}

#[test]
fn rfc3264_s6_media_failure_acks_then_byes() {
    // RFC 3261 section 13.2.2.4 / 15: the 2xx is still acknowledged, then the
    // unusable session is terminated with BYE.
    let mut u = ua_with(Some(IP), RTP, false);
    u.c.start_call(NUMBER);
    let n = u.sent_count();
    let c = contact_hdr();
    u.answer(200, "OK", &[c.as_str()], Some(SDP_ANSWER));
    let new = u.sent_since(n);
    let ack = new
        .iter()
        .position(|m| m.starts_with("ACK "))
        .expect("no ACK");
    let bye = new
        .iter()
        .position(|m| m.starts_with("BYE "))
        .expect("no BYE");
    assert!(ack < bye, "{new:?}");
}

#[test]
fn rfc3261_s21_4_19_media_failure_reports_488() {
    // RFC 3261 section 21.4.26 (488 Not Acceptable Here): the session could
    // not be used; reported as 488, call closed, never reported as 200.
    let mut u = ua_with(Some(IP), RTP, false);
    u.c.start_call(NUMBER);
    let c = contact_hdr();
    u.answer(200, "OK", &[c.as_str()], Some(SDP_ANSWER));
    assert_eq!(u.count(488), 1);
    assert_eq!(u.count(200), 0);
    assert!(u.c.call.is_none());
}
