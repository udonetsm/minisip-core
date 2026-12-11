// crates/sip-core/tests/register-test.rs
//
// Unit tests of src/register.rs, compiled as its child module:
//     #[cfg(test)] #[path = "../tests/register-test.rs"] mod tests;

use crate::core::SipCore;
use crate::ports::{Listener, MediaPort, Rng, Transport};
use crate::state::{RegTimer, TxKind};
use sip_msg::Msg;
use std::collections::HashSet;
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
const T0: u64 = 1_000_000;

const CHALLENGE: &str =
    "Digest realm=\"example.com\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", algorithm=MD5";

type Sent = Arc<Mutex<Vec<String>>>;
type Codes = Arc<Mutex<Vec<i32>>>;

/// Transport stub: records every datagram; socket and local address are
/// configurable to simulate local failures.
struct StubTransport {
    sent: Sent,
    open_port: i32,
    ip: Option<String>,
}

impl Transport for StubTransport {
    fn open(&mut self) -> i32 {
        self.open_port
    }
    fn local_ip(&mut self, _host: &str, _port: u16) -> Option<String> {
        self.ip.clone()
    }
    fn error(&mut self) -> String {
        "stub".into()
    }
    fn send(&mut self, data: &[u8], _host: &str, _port: u16) {
        self.sent
            .lock()
            .unwrap()
            .push(String::from_utf8_lossy(data).into_owned());
    }
    fn close(&mut self) {}
}

struct StubMedia;

impl MediaPort for StubMedia {
    fn open(&mut self) -> i32 {
        40000
    }
    fn start(&mut self, _ip: &str, _port: u16, _payload_type: u8) -> bool {
        true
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

/// Listener stub: records every `on_register` code.
struct RecListener(Codes);

impl Listener for RecListener {
    fn on_register(&mut self, code: i32) {
        self.0.lock().unwrap().push(code);
    }
}

struct Ua {
    c: SipCore,
    sent: Sent,
    codes: Codes,
}

impl Ua {
    fn sent_count(&self) -> usize {
        self.sent.lock().unwrap().len()
    }
    fn last_sent(&self) -> String {
        self.sent
            .lock()
            .unwrap()
            .last()
            .cloned()
            .expect("nothing was sent")
    }
    fn codes(&self) -> Vec<i32> {
        self.codes.lock().unwrap().clone()
    }
    fn timer(&self) -> Option<(u64, RegTimer)> {
        self.c.reg_timer
    }
    /// Feeds a response to the last sent REGISTER.
    fn answer(&mut self, code: u16, reason: &str, extra: &[&str]) {
        let r = response_to(&self.last_sent(), code, reason, extra);
        self.c.on_reg_resp(&msg(&r));
    }
}

/// Configured account, nothing started yet.
fn ua_with(open_port: i32, ip: Option<&str>) -> Ua {
    let sent: Sent = Arc::default();
    let codes: Codes = Arc::default();
    let mut c = SipCore::new(
        Box::new(StubTransport {
            sent: sent.clone(),
            open_port,
            ip: ip.map(String::from),
        }),
        Box::new(StubMedia),
        Box::new(SeqRng(1)),
    );
    c.set_listener(Box::new(RecListener(codes.clone())));
    c.host = HOST.into();
    c.port = PORT;
    c.user = USER.into();
    c.pass = PASS.into();
    c.now = T0;
    Ua { c, sent, codes }
}

/// Socket open, first REGISTER sent.
fn started() -> Ua {
    let mut u = ua_with(LPORT, Some(IP));
    u.c.start_reg();
    u
}

fn msg(text: &str) -> Msg {
    Msg::parse(text.as_bytes()).expect("fixture message must parse")
}

/// Registrar response (RFC 3261 section 8.2.6): Via, From, To, Call-ID and
/// CSeq copied from the request; the server fills `rport`/`received`
/// (RFC 3581 section 4) and adds a To tag.
fn response_to(req: &str, code: u16, reason: &str, extra: &[&str]) -> String {
    let via = hdr(req, "Via").replacen(";rport", &format!(";received={IP};rport={LPORT}"), 1);
    let mut lines = vec![
        format!("SIP/2.0 {code} {reason}"),
        format!("Via: {via}"),
        format!("From: {}", hdr(req, "From")),
        format!("To: {};tag=srv1", hdr(req, "To")),
        format!("Call-ID: {}", hdr(req, "Call-ID")),
        format!("CSeq: {}", hdr(req, "CSeq")),
    ];
    lines.extend(extra.iter().map(|s| s.to_string()));
    lines.push("Content-Length: 0".into());
    format!("{}\r\n\r\n", lines.join("\r\n"))
}

// ===================================================================
// Message inspection helpers
// ===================================================================

fn head(m: &str) -> &str {
    m.split("\r\n\r\n").next().unwrap()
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

/// Header parameter outside of `<...>`.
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

fn is_restart_at(t: Option<(u64, RegTimer)>, at: u64) -> bool {
    matches!(t, Some((when, RegTimer::Restart)) if when == at)
}

fn is_renew_at(t: Option<(u64, RegTimer)>, at: u64) -> bool {
    matches!(t, Some((when, RegTimer::Renew)) if when == at)
}

fn is_restart(t: Option<(u64, RegTimer)>) -> bool {
    matches!(t, Some((_, RegTimer::Restart)))
}

// ===================================================================
// 1. start_reg() — RFC 3261 section 10.2: Call-ID and From tag
// ===================================================================

#[test]
fn rfc3261_s10_2_start_reg_sends_first_register() {
    // RFC 3261 section 10.2: the UA opens its binding with a REGISTER to
    // the registrar domain.
    let u = started();
    assert_eq!(u.sent_count(), 1);
    assert!(u
        .last_sent()
        .starts_with(&format!("REGISTER sip:{HOST} SIP/2.0\r\n")));
}

#[test]
fn rfc3261_s10_2_start_reg_call_id_is_hex_at_local_ip() {
    // RFC 3261 section 8.1.1.4 / 10.2: Call-ID "{hex}@{ip}", globally unique.
    let u = started();
    let (local, host) = u.c.reg_id.split_once('@').expect("Call-ID without @");
    assert!(is_hex(local), "{}", u.c.reg_id);
    assert_eq!(host, IP);
}

#[test]
fn rfc3261_s19_3_start_reg_from_tag_is_hex() {
    // RFC 3261 section 19.3: From tag is a random token.
    let u = started();
    assert!(is_hex(&u.c.reg_tag), "{}", u.c.reg_tag);
}

#[test]
fn rfc3261_s10_2_start_reg_wire_uses_reg_id_and_reg_tag() {
    // RFC 3261 section 10.2: Call-ID and From tag of the REGISTER are the
    // binding identifiers.
    let u = started();
    let m = u.last_sent();
    assert_eq!(hdr(&m, "Call-ID"), u.c.reg_id);
    assert_eq!(param(hdr(&m, "From"), "tag"), Some(u.c.reg_tag.as_str()));
}

#[test]
fn rfc3261_s10_2_reregister_keeps_call_id_and_from_tag() {
    // RFC 3261 section 10.2: "the same Call-ID ... for all registrations"
    // and the same From tag for a single binding.
    let mut u = started();
    let (id, tag) = (u.c.reg_id.clone(), u.c.reg_tag.clone());
    for _ in 0..3 {
        u.c.do_register();
        let m = u.last_sent();
        assert_eq!(u.c.reg_id, id);
        assert_eq!(u.c.reg_tag, tag);
        assert_eq!(hdr(&m, "Call-ID"), id);
        assert_eq!(param(hdr(&m, "From"), "tag"), Some(tag.as_str()));
    }
}

#[test]
fn rfc3261_s18_start_reg_no_local_address_reports_503() {
    // RFC 3261 section 18 (transport) / 21.5.4: no route to the registrar
    // is a local failure reported as 503 Service Unavailable.
    let mut u = ua_with(LPORT, None);
    u.c.start_reg();
    assert_eq!(u.codes(), vec![503]);
    assert_eq!(u.sent_count(), 0);
}

#[test]
fn rfc3261_s18_start_reg_no_local_address_restarts_in_20s() {
    // RFC 3261 section 10.2 / 21.5.4: after a local failure the UA retries;
    // restart is scheduled 20 s later.
    let mut u = ua_with(LPORT, None);
    u.c.start_reg();
    assert!(is_restart_at(u.timer(), T0 + 20_000));
}

#[test]
fn rfc3261_s18_start_reg_socket_open_failure_reports_503_and_restarts() {
    // RFC 3261 section 18: the socket cannot be opened -> local failure,
    // 503 and restart in 20 s.
    let mut u = ua_with(0, Some(IP));
    u.c.start_reg();
    assert_eq!(u.codes(), vec![503]);
    assert_eq!(u.sent_count(), 0);
    assert!(is_restart_at(u.timer(), T0 + 20_000));
}

// ===================================================================
// 2. do_register() — RFC 3261 section 10.2, 8.1.1.5, 8.1.1.7
// ===================================================================

#[test]
fn rfc3261_s8_1_1_5_do_register_increments_cseq_by_one() {
    // RFC 3261 section 10.2: CSeq "MUST be incremented by one for each
    // REGISTER request with the same Call-ID".
    let mut u = started();
    let before = u.c.reg_cseq;
    u.c.do_register();
    assert_eq!(u.c.reg_cseq, before + 1);
    assert_eq!(cseq(&u.last_sent()), (before + 1, "REGISTER"));
}

#[test]
fn rfc3261_s8_1_1_5_cseq_strictly_increasing_on_wire() {
    // RFC 3261 section 8.1.1.5 / 10.2: consecutive REGISTERs carry
    // consecutive CSeq numbers.
    let mut u = started();
    let mut prev = cseq(&u.last_sent()).0;
    for _ in 0..5 {
        u.c.do_register();
        let n = cseq(&u.last_sent()).0;
        assert_eq!(n, prev + 1);
        prev = n;
    }
}

#[test]
fn rfc3261_s8_1_1_7_do_register_new_branch_with_magic_cookie() {
    // RFC 3261 section 8.1.1.7: every new request gets a new branch that
    // begins with z9hG4bK.
    let mut u = started();
    let old = u.c.reg_branch.clone();
    u.c.do_register();
    let m = u.last_sent();
    assert!(u.c.reg_branch.starts_with("z9hG4bK"), "{}", u.c.reg_branch);
    assert_ne!(u.c.reg_branch, old);
    assert_eq!(branch_of(&m), u.c.reg_branch);
}

#[test]
fn rfc3261_s8_1_1_7_branches_unique_across_registers() {
    // RFC 3261 section 8.1.1.7: the branch is unique for all requests.
    let mut u = started();
    let mut seen = HashSet::new();
    seen.insert(u.c.reg_branch.clone());
    for _ in 0..50 {
        u.c.do_register();
        assert!(seen.insert(u.c.reg_branch.clone()), "{}", u.c.reg_branch);
    }
}

#[test]
fn rfc3261_s17_1_do_register_creates_register_transaction() {
    // RFC 3261 section 17.1: the request runs in a client transaction.
    let mut u = started();
    u.c.do_register();
    let tx = u.c.reg_tx.as_ref().expect("no REGISTER transaction");
    assert!(tx.kind == TxKind::Register);
    assert_eq!(String::from_utf8_lossy(&tx.data), u.last_sent());
}

#[test]
fn rfc3261_s10_2_1_do_register_requests_120s_binding() {
    // RFC 3261 section 10.2.1: the UA proposes the binding lifetime in
    // Expires; this UA asks for 120 s.
    let mut u = started();
    u.c.do_register();
    let tx = u.c.reg_tx.as_ref().expect("no REGISTER transaction");
    assert_eq!(hdr(&String::from_utf8_lossy(&tx.data), "Expires"), "120");
    assert_eq!(hdr(&u.last_sent(), "Expires"), "120");
}

// ===================================================================
// 3. send_unregister() — RFC 3261 section 10.2.2
// ===================================================================

#[test]
fn rfc3261_s10_2_2_unregister_sends_expires_zero() {
    // RFC 3261 section 10.2.2: removal is a REGISTER with Expires: 0.
    let mut u = started();
    let n = u.sent_count();
    u.c.send_unregister();
    assert_eq!(u.sent_count(), n + 1);
    let m = u.last_sent();
    assert!(m.starts_with(&format!("REGISTER sip:{HOST} SIP/2.0\r\n")));
    assert_eq!(hdr(&m, "Expires"), "0");
}

#[test]
fn rfc3261_s10_2_2_unregister_increments_cseq() {
    // RFC 3261 section 10.2: de-registration is a new REGISTER in the same
    // Call-ID, so CSeq is incremented by one.
    let mut u = started();
    let before = u.c.reg_cseq;
    u.c.send_unregister();
    assert_eq!(u.c.reg_cseq, before + 1);
    assert_eq!(cseq(&u.last_sent()), (before + 1, "REGISTER"));
}

#[test]
fn rfc3261_s10_2_2_unregister_same_call_id_and_from_tag() {
    // RFC 3261 section 10.2: the removal refers to the same binding, so it
    // keeps Call-ID and From tag.
    let mut u = started();
    u.c.send_unregister();
    let m = u.last_sent();
    assert_eq!(hdr(&m, "Call-ID"), u.c.reg_id);
    assert_eq!(param(hdr(&m, "From"), "tag"), Some(u.c.reg_tag.as_str()));
}

#[test]
fn rfc3261_s10_2_2_unregister_without_local_address_sends_nothing() {
    // RFC 3261 section 10.2.2: there is no binding to remove without a
    // local address.
    let mut u = ua_with(LPORT, Some(IP));
    u.c.ip = None;
    u.c.send_unregister();
    assert_eq!(u.sent_count(), 0);
}

#[test]
fn rfc3261_s10_2_2_unregister_without_credentials_sends_nothing() {
    // RFC 3261 section 10.2.2: without configured credentials there is no
    // account to de-register.
    let mut u = started();
    let n = u.sent_count();
    u.c.user.clear();
    u.c.pass.clear();
    u.c.send_unregister();
    assert_eq!(u.sent_count(), n);
}

// ===================================================================
// 4. on_reg_resp() matching — RFC 3261 section 17.1.3, 10.2
// ===================================================================

#[test]
fn rfc3261_s17_1_3_response_with_foreign_call_id_ignored() {
    // RFC 3261 section 17.1.3 / 10.2: a response of another Call-ID does
    // not belong to the REGISTER transaction.
    let mut u = started();
    let r =
        response_to(&u.last_sent(), 200, "OK", &[]).replace(&u.c.reg_id, "foreign@198.51.100.1");
    u.c.on_reg_resp(&msg(&r));
    assert!(u.c.reg_tx.is_some());
    assert!(u.codes().is_empty());
    assert!(!matches!(u.timer(), Some((_, RegTimer::Renew))));
}

#[test]
fn rfc3261_s17_1_3_response_with_foreign_branch_ignored() {
    // RFC 3261 section 17.1.3: the top Via branch must match the request.
    let mut u = started();
    let r = response_to(&u.last_sent(), 200, "OK", &[]).replace(&u.c.reg_branch, "z9hG4bKforeign1");
    u.c.on_reg_resp(&msg(&r));
    assert!(u.c.reg_tx.is_some());
    assert!(u.codes().is_empty());
}

#[test]
fn rfc3261_s17_1_3_response_with_foreign_sent_by_ignored() {
    // RFC 3261 section 17.1.3: the sent-by of the top Via must match too.
    let mut u = started();
    let r = response_to(&u.last_sent(), 200, "OK", &[]).replacen(
        &format!("UDP {IP}"),
        "UDP 198.51.100.99",
        1,
    );
    u.c.on_reg_resp(&msg(&r));
    assert!(u.c.reg_tx.is_some());
    assert!(u.codes().is_empty());
}

#[test]
fn rfc3581_s4_response_with_received_and_rport_matches() {
    // RFC 3581 section 4: the server adds received/rport values to the Via;
    // the response still belongs to the transaction.
    let mut u = started();
    u.answer(200, "OK", &[]);
    assert!(u.c.reg_tx.is_none());
    assert_eq!(u.codes(), vec![200]);
}

#[test]
fn rfc3261_s17_1_2_2_provisional_keeps_transaction() {
    // RFC 3261 section 17.1.2.2: a provisional response moves the
    // transaction to Proceeding; it stays open.
    let mut u = started();
    u.answer(100, "Trying", &[]);
    assert!(u.c.reg_tx.is_some());
    assert!(u.codes().is_empty());
}

#[test]
fn rfc3261_s17_1_2_2_final_2xx_closes_transaction() {
    // RFC 3261 section 17.1.2.2: a final response completes the transaction.
    let mut u = started();
    u.answer(200, "OK", &[]);
    assert!(u.c.reg_tx.is_none());
}

#[test]
fn rfc3261_s17_1_2_2_final_4xx_closes_transaction() {
    // RFC 3261 section 17.1.2.2: any final response completes it.
    let mut u = started();
    u.answer(403, "Forbidden", &[]);
    assert!(u.c.reg_tx.is_none());
}

// ===================================================================
// 5. 401 / 407 — RFC 3261 section 22.2, 22.3
// ===================================================================

#[test]
fn rfc3261_s22_2_first_401_retries_with_authorization() {
    // RFC 3261 section 22.2: on 401 the UAC retries with Authorization.
    let mut u = started();
    let n = u.sent_count();
    u.answer(
        401,
        "Unauthorized",
        &[format!("WWW-Authenticate: {CHALLENGE}").as_str()],
    );
    assert_eq!(u.sent_count(), n + 1);
    let m = u.last_sent();
    assert!(hdr(&m, "Authorization").starts_with("Digest "), "{m}");
    assert!(u.c.reg_auth);
}

#[test]
fn rfc3261_s22_3_first_407_retries_with_proxy_authorization() {
    // RFC 3261 section 22.3: on 407 the UAC retries with Proxy-Authorization.
    let mut u = started();
    u.answer(
        407,
        "Proxy Authentication Required",
        &[format!("Proxy-Authenticate: {CHALLENGE}").as_str()],
    );
    let m = u.last_sent();
    assert!(hdr(&m, "Proxy-Authorization").starts_with("Digest "), "{m}");
    assert!(u.c.reg_auth);
}

#[test]
fn rfc3261_s22_2_auth_retry_increments_cseq() {
    // RFC 3261 section 22.2 / 8.1.1.5: the retried request is new, its
    // CSeq is incremented by one.
    let mut u = started();
    let before = cseq(&u.last_sent()).0;
    u.answer(
        401,
        "Unauthorized",
        &[format!("WWW-Authenticate: {CHALLENGE}").as_str()],
    );
    assert_eq!(cseq(&u.last_sent()), (before + 1, "REGISTER"));
    assert_eq!(u.c.reg_cseq, before + 1);
}

#[test]
fn rfc3261_s22_2_auth_retry_new_branch() {
    // RFC 3261 section 8.1.1.7: the retry is a new transaction.
    let mut u = started();
    let old = branch_of(&u.last_sent()).to_string();
    u.answer(
        401,
        "Unauthorized",
        &[format!("WWW-Authenticate: {CHALLENGE}").as_str()],
    );
    let m = u.last_sent();
    assert!(branch_of(&m).starts_with("z9hG4bK"));
    assert_ne!(branch_of(&m), old);
}

#[test]
fn rfc3261_s10_2_auth_retry_keeps_call_id_and_from_tag() {
    // RFC 3261 section 10.2: the retry belongs to the same binding.
    let mut u = started();
    let first = u.last_sent();
    u.answer(
        401,
        "Unauthorized",
        &[format!("WWW-Authenticate: {CHALLENGE}").as_str()],
    );
    let m = u.last_sent();
    assert_eq!(hdr(&m, "Call-ID"), hdr(&first, "Call-ID"));
    assert_eq!(
        param(hdr(&m, "From"), "tag"),
        param(hdr(&first, "From"), "tag")
    );
}

#[test]
fn rfc2617_s3_2_2_auth_retry_digest_fields() {
    // RFC 2617 section 3.2.2: username, realm and nonce from the challenge,
    // digest-uri equal to the Request-URI of REGISTER.
    let mut u = started();
    u.answer(
        401,
        "Unauthorized",
        &[format!("WWW-Authenticate: {CHALLENGE}").as_str()],
    );
    let v = hdr(&u.last_sent(), "Authorization").to_string();
    assert_eq!(digest(&v, "username").as_deref(), Some(USER));
    assert_eq!(digest(&v, "realm").as_deref(), Some("example.com"));
    assert_eq!(
        digest(&v, "nonce").as_deref(),
        Some("dcd98b7102dd2f0e8b11d0f600bfb0c093")
    );
    assert_eq!(digest(&v, "uri"), Some(format!("sip:{HOST}")));
}

#[test]
fn rfc3261_s22_2_first_challenge_not_reported() {
    // RFC 3261 section 22.2: the first challenge is handled by the UAC
    // itself; it is not a registration result.
    let mut u = started();
    u.answer(
        401,
        "Unauthorized",
        &[format!("WWW-Authenticate: {CHALLENGE}").as_str()],
    );
    assert!(u.codes().is_empty());
}

#[test]
fn rfc3261_s22_2_second_401_reported_without_retry() {
    // RFC 3261 section 22.2: credentials were rejected; retrying with the
    // same credentials is pointless -> report 401, no retry.
    let mut u = started();
    u.answer(
        401,
        "Unauthorized",
        &[format!("WWW-Authenticate: {CHALLENGE}").as_str()],
    );
    let n = u.sent_count();
    u.answer(
        401,
        "Unauthorized",
        &[format!("WWW-Authenticate: {CHALLENGE}").as_str()],
    );
    assert_eq!(u.codes(), vec![401]);
    assert_eq!(u.sent_count(), n);
    assert!(!is_restart(u.timer()));
}

#[test]
fn rfc3261_s22_3_second_407_reported_without_retry() {
    // RFC 3261 section 22.3: same rule for proxy authentication.
    let mut u = started();
    let ch = format!("Proxy-Authenticate: {CHALLENGE}");
    u.answer(407, "Proxy Authentication Required", &[ch.as_str()]);
    let n = u.sent_count();
    u.answer(407, "Proxy Authentication Required", &[ch.as_str()]);
    assert_eq!(u.codes(), vec![407]);
    assert_eq!(u.sent_count(), n);
    assert!(!is_restart(u.timer()));
}

#[test]
fn rfc3261_s22_2_401_without_challenge_reported_without_retry() {
    // RFC 3261 section 20.44 / 22.2: a 401 MUST carry WWW-Authenticate;
    // without it no credentials can be computed -> report, no retry.
    let mut u = started();
    let n = u.sent_count();
    u.answer(401, "Unauthorized", &[]);
    assert_eq!(u.codes(), vec![401]);
    assert_eq!(u.sent_count(), n);
    assert!(!is_restart(u.timer()));
}

// ===================================================================
// 6. 2xx — RFC 3261 section 10.2.4, 10.3
// ===================================================================

fn own_contact(u: &Ua) -> String {
    hdr(&u.last_sent(), "Contact").to_string()
}

#[test]
fn rfc3261_s10_2_4_ok_reported() {
    // RFC 3261 section 10.2.4: 200 OK confirms the binding.
    let mut u = started();
    u.answer(200, "OK", &[]);
    assert_eq!(u.codes(), vec![200]);
}

#[test]
fn rfc3261_s10_2_4_expires_from_contact_param() {
    // RFC 3261 section 10.2.4 / 10.3 step 8: the 200 lists bindings with
    // their expires; refresh at half of 3600 s.
    let mut u = started();
    let c = format!("Contact: {};expires=3600", own_contact(&u));
    u.answer(200, "OK", &[c.as_str()]);
    assert!(
        is_renew_at(u.timer(), T0 + 1_800_000),
        "{:?}",
        u.timer().map(|t| t.0)
    );
}

#[test]
fn rfc3261_s10_2_4_contact_param_wins_over_expires_header() {
    // RFC 3261 section 10.2.1.1 / 10.2.4: the Contact expires parameter
    // takes precedence over the Expires header.
    let mut u = started();
    let c = format!("Contact: {};expires=3600", own_contact(&u));
    u.answer(200, "OK", &[c.as_str(), "Expires: 600"]);
    assert!(
        is_renew_at(u.timer(), T0 + 1_800_000),
        "{:?}",
        u.timer().map(|t| t.0)
    );
}

#[test]
fn rfc3261_s10_2_4_expires_from_header() {
    // RFC 3261 section 10.2.4: without a Contact parameter the Expires
    // header gives the lifetime; refresh at half of 600 s.
    let mut u = started();
    u.answer(200, "OK", &["Expires: 600"]);
    assert!(
        is_renew_at(u.timer(), T0 + 300_000),
        "{:?}",
        u.timer().map(|t| t.0)
    );
}

#[test]
fn rfc3261_s10_2_4_default_expires_120() {
    // RFC 3261 section 10.2.4: no lifetime in the response -> the
    // requested 120 s; refresh at 60 s.
    let mut u = started();
    u.answer(200, "OK", &[]);
    assert!(
        is_renew_at(u.timer(), T0 + 60_000),
        "{:?}",
        u.timer().map(|t| t.0)
    );
}

#[test]
fn rfc3261_s10_2_4_refresh_not_earlier_than_20s() {
    // RFC 3261 section 10.2.4: refresh before expiry, but not more often
    // than every 20 s (exp 30 -> max(15, 20) = 20 s).
    let mut u = started();
    let c = format!("Contact: {};expires=30", own_contact(&u));
    u.answer(200, "OK", &[c.as_str()]);
    assert!(
        is_renew_at(u.timer(), T0 + 20_000),
        "{:?}",
        u.timer().map(|t| t.0)
    );
}

#[test]
fn rfc3261_s10_2_4_refresh_keeps_binding_identifiers() {
    // RFC 3261 section 10.2.4 / 10.2: the refresh uses the same Call-ID and
    // From tag with the next CSeq.
    let mut u = started();
    let first = u.last_sent();
    u.answer(200, "OK", &[]);
    u.c.do_register();
    let m = u.last_sent();
    assert_eq!(hdr(&m, "Call-ID"), hdr(&first, "Call-ID"));
    assert_eq!(
        param(hdr(&m, "From"), "tag"),
        param(hdr(&first, "From"), "tag")
    );
    assert_eq!(cseq(&m).0, cseq(&first).0 + 1);
}

// ===================================================================
// 7. 3xx–6xx — RFC 3261 section 10.3, 21.4, 21.5
// ===================================================================

#[test]
fn rfc3261_s21_4_4_403_reported_no_retry() {
    // RFC 3261 section 21.4.4: 403 Forbidden, "authorization will not help";
    // client error -> no automatic retry.
    let mut u = started();
    u.answer(403, "Forbidden", &[]);
    assert_eq!(u.codes(), vec![403]);
    assert!(!is_restart(u.timer()));
}

#[test]
fn rfc3261_s21_4_5_404_reported_no_retry() {
    // RFC 3261 section 21.4.5: 404 Not Found, client error -> no retry.
    let mut u = started();
    u.answer(404, "Not Found", &[]);
    assert_eq!(u.codes(), vec![404]);
    assert!(!is_restart(u.timer()));
}

#[test]
fn rfc3261_s21_3_302_reported_no_retry() {
    // RFC 3261 section 21.3 / 10.3: 3xx is a failed registration, below 500
    // -> no automatic retry.
    let mut u = started();
    u.answer(302, "Moved Temporarily", &[]);
    assert_eq!(u.codes(), vec![302]);
    assert!(!is_restart(u.timer()));
}

#[test]
fn rfc3261_s21_5_1_500_reported_restart_in_20s() {
    // RFC 3261 section 21.5.1: server error -> report and retry in 20 s.
    let mut u = started();
    u.answer(500, "Server Internal Error", &[]);
    assert_eq!(u.codes(), vec![500]);
    assert!(is_restart_at(u.timer(), T0 + 20_000));
}

#[test]
fn rfc3261_s21_5_4_503_reported_restart_in_20s() {
    // RFC 3261 section 21.5.4: 503 Service Unavailable -> report and retry
    // in 20 s.
    let mut u = started();
    u.answer(503, "Service Unavailable", &[]);
    assert_eq!(u.codes(), vec![503]);
    assert!(is_restart_at(u.timer(), T0 + 20_000));
}

#[test]
fn rfc3261_s21_6_600_reported_restart_in_20s() {
    // RFC 3261 section 21.6: global failure, code >= 500 -> retry in 20 s.
    let mut u = started();
    u.answer(603, "Decline", &[]);
    assert_eq!(u.codes(), vec![603]);
    assert!(is_restart_at(u.timer(), T0 + 20_000));
}
