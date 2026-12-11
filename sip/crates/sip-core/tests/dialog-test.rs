// crates/sip-core/tests/dialog-test.rs
//
// RFC 3261 / RFC 3515 conformance tests for SIP dialog request dispatching,
// CSeq sequence validation, incoming request handling (BYE, OPTIONS, NOTIFY),
// and background transaction response dispatching.
//
// Compiled as a child module of src/dialog.rs:
//     #[cfg(test)] #[path = "../tests/dialog-test.rs"] mod tests;

use crate::core::SipCore;
use crate::ports::{Listener, MediaPort, Rng, Transport};
use crate::state::{Call, CallState, TxKind};
use std::sync::{Arc, Mutex};

type SentPackets = Arc<Mutex<Vec<(String, String, u16)>>>;

struct TestTransport {
    sent: SentPackets,
}

impl Transport for TestTransport {
    fn open(&mut self) -> i32 {
        5060
    }
    fn local_ip(&mut self, _host: &str, _port: u16) -> Option<String> {
        Some("192.0.2.10".into())
    }
    fn error(&mut self) -> String {
        String::new()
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

struct TestMedia {
    stop_count: Arc<Mutex<usize>>,
}

impl MediaPort for TestMedia {
    fn open(&mut self) -> i32 {
        40000
    }
    fn start(&mut self, _ip: &str, _port: u16, _pt: u8) -> bool {
        true
    }
    fn stop(&mut self) {
        *self.stop_count.lock().unwrap() += 1;
    }
}

struct TestRng;
impl Rng for TestRng {
    fn random_u64(&mut self) -> u64 {
        0x1234_5678_9ABC_DEF0
    }
}

#[derive(Default)]
struct TestListener {
    remote_bye_codes: Arc<Mutex<Vec<i32>>>,
    bye_codes: Arc<Mutex<Vec<i32>>>,
    cancel_codes: Arc<Mutex<Vec<i32>>>,
    notify_codes: Arc<Mutex<Vec<i32>>>,
    refer_codes: Arc<Mutex<Vec<i32>>>,
    invite_codes: Arc<Mutex<Vec<i32>>>,
}

impl Listener for TestListener {
    fn on_remote_bye(&mut self, code: i32) {
        self.remote_bye_codes.lock().unwrap().push(code);
    }
    fn on_bye(&mut self, code: i32) {
        self.bye_codes.lock().unwrap().push(code);
    }
    fn on_cancel(&mut self, code: i32) {
        self.cancel_codes.lock().unwrap().push(code);
    }
    fn on_notify(&mut self, code: i32) {
        self.notify_codes.lock().unwrap().push(code);
    }
    fn on_refer(&mut self, code: i32) {
        self.refer_codes.lock().unwrap().push(code);
    }
    fn on_invite(&mut self, code: i32) {
        self.invite_codes.lock().unwrap().push(code);
    }
}

struct Harness {
    core: SipCore,
    sent: SentPackets,
    media_stop_count: Arc<Mutex<usize>>,
    remote_bye_codes: Arc<Mutex<Vec<i32>>>,
    bye_codes: Arc<Mutex<Vec<i32>>>,
    cancel_codes: Arc<Mutex<Vec<i32>>>,
    notify_codes: Arc<Mutex<Vec<i32>>>,
    _refer_codes: Arc<Mutex<Vec<i32>>>,
    _invite_codes: Arc<Mutex<Vec<i32>>>,
}

impl Harness {
    fn new() -> Self {
        let sent: SentPackets = Arc::new(Mutex::new(Vec::new()));
        let media_stop_count = Arc::new(Mutex::new(0));

        let transport = Box::new(TestTransport { sent: sent.clone() });
        let media = Box::new(TestMedia {
            stop_count: media_stop_count.clone(),
        });
        let rng = Box::new(TestRng);

        let mut core = SipCore::new(transport, media, rng);

        let remote_bye_codes = Arc::new(Mutex::new(Vec::new()));
        let bye_codes = Arc::new(Mutex::new(Vec::new()));
        let cancel_codes = Arc::new(Mutex::new(Vec::new()));
        let notify_codes = Arc::new(Mutex::new(Vec::new()));
        let refer_codes = Arc::new(Mutex::new(Vec::new()));
        let invite_codes = Arc::new(Mutex::new(Vec::new()));

        let listener = Box::new(TestListener {
            remote_bye_codes: remote_bye_codes.clone(),
            bye_codes: bye_codes.clone(),
            cancel_codes: cancel_codes.clone(),
            notify_codes: notify_codes.clone(),
            refer_codes: refer_codes.clone(),
            invite_codes: invite_codes.clone(),
        });

        core.set_listener(listener);
        core.host = "192.0.2.10".to_string();
        core.port = 5060;

        Harness {
            core,
            sent,
            media_stop_count,
            remote_bye_codes,
            bye_codes,
            cancel_codes,
            notify_codes,
            _refer_codes: refer_codes,
            _invite_codes: invite_codes,
        }
    }

    fn pop_last_sent(&self) -> Option<String> {
        self.sent.lock().unwrap().pop().map(|(msg, _, _)| msg)
    }

    fn get_sent_messages(&self) -> Vec<String> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .map(|(msg, _, _)| msg.clone())
            .collect()
    }
}

fn dummy_call() -> Call {
    Call {
        serial: 1,
        state: CallState::Connected,
        ended: false,
        id: "call123@192.0.2.10".to_string(),
        ltag: "ltag1".to_string(),
        branch: "z9hG4bK-branch1".to_string(),
        uri: "sip:alice@example.com".to_string(),
        from: "<sip:alice@example.com>;tag=ltag1".to_string(),
        to: Some("<sip:bob@example.com>;tag=rtag1".to_string()),
        target: "sip:bob@198.51.100.20:5060".to_string(),
        auth: None,
        cseq: 10,
        invite_cseq: 10,
        rtp: 40000,
        route: Vec::new(),
        dh: "198.51.100.20".to_string(),
        dp: 5060,
        remote_cseq: 100,
        remote_method: Some("INVITE".to_string()),
        ringing: false,
        provisional: 0,
        notify_code: 0,
        tx: None,
        refer_cseq: 0,
        refer_timer: None,
    }
}

/// RFC 3261 §12.2.2: Requests at a UAS match an existing dialog if and only if
/// Call-ID, remote tag (in From header), and local tag (in To header) match.
#[test]
fn rfc3261_s12_2_2_in_dialog_request_matched_by_call_id_and_tags() {
    let mut h = Harness::new();
    h.core.call = Some(dummy_call());

    // 1. Fully matching in-dialog OPTIONS request
    let valid_req = "OPTIONS sip:alice@example.com SIP/2.0\r\n\
                     Via: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bK-match1\r\n\
                     From: <sip:bob@example.com>;tag=rtag1\r\n\
                     To: <sip:alice@example.com>;tag=ltag1\r\n\
                     Call-ID: call123@192.0.2.10\r\n\
                     CSeq: 101 OPTIONS\r\n\
                     \r\n";
    h.core
        .on_packet(1000, valid_req.as_bytes(), "198.51.100.20", 5060);
    let resp = h.pop_last_sent().expect("should reply to matching request");
    assert!(
        resp.starts_with("SIP/2.0 200 OK"),
        "Matching in-dialog request must be accepted, got: {}",
        resp
    );

    // 2. Mismatched From tag (remote tag) on BYE request
    let bad_tag_req = "BYE sip:alice@example.com SIP/2.0\r\n\
                       Via: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bK-badtag\r\n\
                       From: <sip:bob@example.com>;tag=wrongtag\r\n\
                       To: <sip:alice@example.com>;tag=ltag1\r\n\
                       Call-ID: call123@192.0.2.10\r\n\
                       CSeq: 102 BYE\r\n\
                       \r\n";
    h.core
        .on_packet(1000, bad_tag_req.as_bytes(), "198.51.100.20", 5060);
    let resp = h.pop_last_sent().expect("should reply to non-matching BYE");
    assert!(
        resp.starts_with("SIP/2.0 481"),
        "BYE with mismatched tag must return 481 Call/Transaction Does Not Exist, got: {}",
        resp
    );
}

/// RFC 3261 §8.2.1 & §20.16: Request-Line method and CSeq header method MUST match
/// (except for ACK). Discrepancy requires returning a 400 Bad Request response.
#[test]
fn rfc3261_s8_2_1_mismatched_cseq_method_returns_400_bad_request() {
    let mut h = Harness::new();
    h.core.call = Some(dummy_call());

    let mismatched_req = "BYE sip:alice@example.com SIP/2.0\r\n\
                          Via: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bK-mismatch\r\n\
                          From: <sip:bob@example.com>;tag=rtag1\r\n\
                          To: <sip:alice@example.com>;tag=ltag1\r\n\
                          Call-ID: call123@192.0.2.10\r\n\
                          CSeq: 101 INVITE\r\n\
                          \r\n";
    h.core
        .on_packet(1000, mismatched_req.as_bytes(), "198.51.100.20", 5060);
    let resp = h
        .pop_last_sent()
        .expect("should reply with 400 Bad Request");
    assert!(
        resp.starts_with("SIP/2.0 400"),
        "Mismatched Request-Line and CSeq methods MUST result in 400 Bad Request, got: {}",
        resp
    );
}

/// RFC 3261 §12.2.2: In-dialog requests with CSeq less than remote_cseq are out of order
/// and MUST be rejected with a 500 (Server Internal Error) response.
#[test]
fn rfc3261_s12_2_2_stale_cseq_rejected() {
    let mut h = Harness::new();
    let mut call = dummy_call();
    call.remote_cseq = 100;
    h.core.call = Some(call);

    let stale_req = "OPTIONS sip:alice@example.com SIP/2.0\r\n\
                     Via: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bK-stale\r\n\
                     From: <sip:bob@example.com>;tag=rtag1\r\n\
                     To: <sip:alice@example.com>;tag=ltag1\r\n\
                     Call-ID: call123@192.0.2.10\r\n\
                     CSeq: 50 OPTIONS\r\n\
                     \r\n";
    h.core
        .on_packet(1000, stale_req.as_bytes(), "198.51.100.20", 5060);
    let resp = h
        .pop_last_sent()
        .expect("should send error response for stale CSeq");
    assert!(
        resp.starts_with("SIP/2.0 500"),
        "Stale CSeq MUST be rejected with 500 response, got: {}",
        resp
    );

    let call_ref = h.core.call.as_ref().expect("call should still exist");
    assert_eq!(
        call_ref.remote_cseq, 100,
        "remote_cseq must remain unchanged after stale request"
    );
}

/// RFC 3261 §15.1.2: Processing an incoming in-dialog BYE request sends 200 OK,
/// stops RTP media via MediaPort::stop(), notifies listener via on_remote_bye(200),
/// and moves the dialog to closed_call for retention.
#[test]
fn rfc3261_s15_1_2_incoming_bye_sends_200_stops_media_and_notifies() {
    let mut h = Harness::new();
    h.core.call = Some(dummy_call());

    let bye_req = "BYE sip:alice@example.com SIP/2.0\r\n\
                   Via: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bK-bye1\r\n\
                   From: <sip:bob@example.com>;tag=rtag1\r\n\
                   To: <sip:alice@example.com>;tag=ltag1\r\n\
                   Call-ID: call123@192.0.2.10\r\n\
                   CSeq: 101 BYE\r\n\
                   \r\n";
    h.core
        .on_packet(1000, bye_req.as_bytes(), "198.51.100.20", 5060);

    let resp = h.pop_last_sent().expect("should send response to BYE");
    assert!(
        resp.starts_with("SIP/2.0 200 OK"),
        "Incoming BYE must receive 200 OK response, got: {}",
        resp
    );

    assert_eq!(
        *h.media_stop_count.lock().unwrap(),
        1,
        "MediaPort::stop() must be called on BYE"
    );

    let remote_bye = h.remote_bye_codes.lock().unwrap();
    assert_eq!(
        *remote_bye,
        vec![200],
        "Listener on_remote_bye must be called with 200"
    );

    assert!(
        h.core.call.is_none(),
        "Active call must be cleared after BYE"
    );
    assert!(
        h.core.closed_call.is_some(),
        "Call must be retained in closed_call after BYE"
    );
}

/// RFC 3261 §8.2.6: Incoming OPTIONS request MUST be answered with 200 OK
/// containing an Allow header listing supported SIP methods.
#[test]
fn rfc3261_s8_2_6_incoming_options_sends_200_ok_with_allow_header() {
    let mut h = Harness::new();

    let options_req = "OPTIONS sip:alice@example.com SIP/2.0\r\n\
                       Via: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bK-opt1\r\n\
                       From: <sip:bob@example.com>;tag=rtag1\r\n\
                       To: <sip:alice@example.com>\r\n\
                       Call-ID: optcall123@198.51.100.20\r\n\
                       CSeq: 1 OPTIONS\r\n\
                       \r\n";
    h.core
        .on_packet(1000, options_req.as_bytes(), "198.51.100.20", 5060);

    let resp = h.pop_last_sent().expect("should respond to OPTIONS");
    assert!(
        resp.starts_with("SIP/2.0 200 OK"),
        "OPTIONS request must be answered with 200 OK, got: {}",
        resp
    );
    assert!(
        resp.to_ascii_lowercase().contains("allow:"),
        "200 OK response to OPTIONS MUST contain an Allow header, got: {}",
        resp
    );
}

/// RFC 3515 §2.4.5: Incoming NOTIFY with Event: refer and message/sipfrag body:
/// 1. Sends 200 OK response to NOTIFY.
/// 2. Extracts status code (200 OK) from sipfrag body.
/// 3. Completes REFER, sends BYE, ends call, and invokes listener.on_notify(200).
#[test]
fn rfc3515_s2_4_5_incoming_notify_parses_sipfrag_and_completes_refer() {
    let mut h = Harness::new();
    let mut call = dummy_call();
    call.refer_cseq = 5;
    h.core.call = Some(call);

    let notify_req = "NOTIFY sip:alice@example.com SIP/2.0\r\n\
                      Via: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bK-notify1\r\n\
                      From: <sip:bob@example.com>;tag=rtag1\r\n\
                      To: <sip:alice@example.com>;tag=ltag1\r\n\
                      Call-ID: call123@192.0.2.10\r\n\
                      CSeq: 101 NOTIFY\r\n\
                      Event: refer\r\n\
                      Content-Type: message/sipfrag\r\n\
                      Content-Length: 15\r\n\
                      \r\n\
                      SIP/2.0 200 OK";
    h.core
        .on_packet(1000, notify_req.as_bytes(), "198.51.100.20", 5060);

    let sent_msgs = h.get_sent_messages();
    assert!(
        sent_msgs.iter().any(|m| m.starts_with("SIP/2.0 200 OK")),
        "Must send 200 OK response to incoming NOTIFY"
    );

    let notify_codes = h.notify_codes.lock().unwrap();
    assert_eq!(
        *notify_codes,
        vec![200],
        "listener.on_notify MUST be called with 200 from sipfrag body"
    );

    assert!(
        sent_msgs.iter().any(|m| m.starts_with("BYE ")),
        "BYE must be sent to terminate the call upon successful transfer completion"
    );
}

/// RFC 3261 §17.1.2.2: When a final response (e.g. 200 OK) to a background BYE request
/// is received, matching the active background transaction in bg:
/// 1. The transaction timer is stopped and transaction removed from bg.
/// 2. listener.on_bye(status_code) is invoked.
#[test]
fn rfc3261_s17_1_2_2_background_bye_response_notifies_listener() {
    let mut h = Harness::new();

    let bye_req_msg = "BYE sip:bob@example.com SIP/2.0\r\n\
                       Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-byebranch1\r\n\
                       From: <sip:alice@example.com>;tag=ltag1\r\n\
                       To: <sip:bob@example.com>;tag=rtag1\r\n\
                       Call-ID: call123@192.0.2.10\r\n\
                       CSeq: 15 BYE\r\n\
                       \r\n";
    let tx_key = "call123@192.0.2.10|15|BYE".to_string();
    h.core.reliable(
        bye_req_msg,
        tx_key.clone(),
        "198.51.100.20",
        5060,
        TxKind::Bye,
        1,
    );

    assert!(
        h.core.bg.contains_key(&tx_key),
        "Background BYE transaction must be registered"
    );

    let bye_resp = "SIP/2.0 200 OK\r\n\
                    Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-byebranch1\r\n\
                    From: <sip:alice@example.com>;tag=ltag1\r\n\
                    To: <sip:bob@example.com>;tag=rtag1\r\n\
                    Call-ID: call123@192.0.2.10\r\n\
                    CSeq: 15 BYE\r\n\
                    \r\n";
    h.core
        .on_packet(1000, bye_resp.as_bytes(), "198.51.100.20", 5060);

    assert!(
        !h.core.bg.contains_key(&tx_key),
        "BYE transaction should be removed from bg"
    );
    let bye_codes = h.bye_codes.lock().unwrap();
    assert_eq!(
        *bye_codes,
        vec![200],
        "listener.on_bye MUST be called with 200"
    );
}

/// RFC 3261 §17.1.2.2: When a final response (e.g. 200 OK) to a background CANCEL request
/// is received, matching the active background transaction in bg:
/// 1. The transaction is cleared from bg.
/// 2. listener.on_cancel(status_code) is invoked.
#[test]
fn rfc3261_s17_1_2_2_background_cancel_response_notifies_listener() {
    let mut h = Harness::new();

    let cancel_req_msg = "CANCEL sip:bob@example.com SIP/2.0\r\n\
                          Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-cancelbranch1\r\n\
                          From: <sip:alice@example.com>;tag=ltag1\r\n\
                          To: <sip:bob@example.com>\r\n\
                          Call-ID: call123@192.0.2.10\r\n\
                          CSeq: 1 CANCEL\r\n\
                          \r\n";
    let tx_key = "call123@192.0.2.10|1|CANCEL".to_string();
    h.core.reliable(
        cancel_req_msg,
        tx_key.clone(),
        "198.51.100.20",
        5060,
        TxKind::Cancel,
        1,
    );

    assert!(
        h.core.bg.contains_key(&tx_key),
        "Background CANCEL transaction must be registered"
    );

    let cancel_resp = "SIP/2.0 200 OK\r\n\
                       Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-cancelbranch1\r\n\
                       From: <sip:alice@example.com>;tag=ltag1\r\n\
                       To: <sip:bob@example.com>\r\n\
                       Call-ID: call123@192.0.2.10\r\n\
                       CSeq: 1 CANCEL\r\n\
                       \r\n";
    h.core
        .on_packet(1000, cancel_resp.as_bytes(), "198.51.100.20", 5060);

    assert!(
        !h.core.bg.contains_key(&tx_key),
        "CANCEL transaction should be removed from bg"
    );
    let cancel_codes = h.cancel_codes.lock().unwrap();
    assert_eq!(
        *cancel_codes,
        vec![200],
        "listener.on_cancel MUST be called with 200"
    );
}

/// RFC 3261 §8.2.1: Requests with unknown or unsupported methods MUST be rejected
/// with 405 Method Not Allowed containing an Allow header.
#[test]
fn rfc3261_s8_2_1_unknown_method_returns_405_method_not_allowed() {
    let mut h = Harness::new();

    let unknown_req = "FOOBAR sip:alice@example.com SIP/2.0\r\n\
                       Via: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bK-unknown1\r\n\
                       From: <sip:bob@example.com>;tag=rtag1\r\n\
                       To: <sip:alice@example.com>\r\n\
                       Call-ID: unk123@198.51.100.20\r\n\
                       CSeq: 1 FOOBAR\r\n\
                       \r\n";
    h.core
        .on_packet(1000, unknown_req.as_bytes(), "198.51.100.20", 5060);

    let resp = h.pop_last_sent().expect("should respond to unknown method");
    assert!(
        resp.starts_with("SIP/2.0 405"),
        "Unknown method MUST receive 405 Method Not Allowed, got: {}",
        resp
    );
    assert!(
        resp.to_ascii_lowercase().contains("allow:"),
        "405 Method Not Allowed response MUST contain Allow header, got: {}",
        resp
    );
}

/// RFC 3261 §15.1.2: A BYE received out-of-dialog (no matching call) MUST return
/// 481 Call/Transaction Does Not Exist.
#[test]
fn rfc3261_s15_1_2_bye_without_dialog_returns_481() {
    let mut h = Harness::new();

    let stray_bye = "BYE sip:alice@example.com SIP/2.0\r\n\
                     Via: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bK-straybye\r\n\
                     From: <sip:bob@example.com>;tag=rtag1\r\n\
                     To: <sip:alice@example.com>;tag=ltag1\r\n\
                     Call-ID: nonexisting@198.51.100.20\r\n\
                     CSeq: 10 BYE\r\n\
                     \r\n";
    h.core
        .on_packet(1000, stray_bye.as_bytes(), "198.51.100.20", 5060);

    let resp = h.pop_last_sent().expect("should reply to stray BYE");
    assert!(
        resp.starts_with("SIP/2.0 481"),
        "BYE without active dialog MUST return 481 Call/Transaction Does Not Exist, got: {}",
        resp
    );
}

/// RFC 6665 §4.1: A NOTIFY received without a matching dialog/subscription MUST return
/// 481 Call/Transaction Does Not Exist.
#[test]
fn rfc6665_s4_1_notify_without_dialog_returns_481() {
    let mut h = Harness::new();

    let stray_notify = "NOTIFY sip:alice@example.com SIP/2.0\r\n\
                        Via: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bK-straynotify\r\n\
                        From: <sip:bob@example.com>;tag=rtag1\r\n\
                        To: <sip:alice@example.com>;tag=ltag1\r\n\
                        Call-ID: nonexisting@198.51.100.20\r\n\
                        CSeq: 1 NOTIFY\r\n\
                        Event: refer\r\n\
                        Content-Type: message/sipfrag\r\n\
                        Content-Length: 15\r\n\
                        \r\n\
                        SIP/2.0 200 OK";
    h.core
        .on_packet(1000, stray_notify.as_bytes(), "198.51.100.20", 5060);

    let resp = h.pop_last_sent().expect("should reply to stray NOTIFY");
    assert!(
        resp.starts_with("SIP/2.0 481"),
        "NOTIFY without active dialog MUST return 481 Call/Transaction Does Not Exist, got: {}",
        resp
    );
}

/// RFC 3261 §9.2: A CANCEL received for a non-existent transaction MUST return
/// 481 Call/Transaction Does Not Exist.
#[test]
fn rfc3261_s9_2_cancel_without_transaction_returns_481() {
    let mut h = Harness::new();

    let stray_cancel = "CANCEL sip:alice@example.com SIP/2.0\r\n\
                        Via: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bK-straycancel\r\n\
                        From: <sip:bob@example.com>;tag=rtag1\r\n\
                        To: <sip:alice@example.com>\r\n\
                        Call-ID: nonexisting@198.51.100.20\r\n\
                        CSeq: 1 CANCEL\r\n\
                        \r\n";
    h.core
        .on_packet(1000, stray_cancel.as_bytes(), "198.51.100.20", 5060);

    let resp = h.pop_last_sent().expect("should reply to stray CANCEL");
    assert!(
        resp.starts_with("SIP/2.0 481"),
        "CANCEL without active transaction MUST return 481 Call/Transaction Does Not Exist, got: {}",
        resp
    );
}

/// RFC 3261 §17.1.2.2: A background response with a mismatched top Via branch
/// does NOT match the transaction in bg and MUST be ignored without notifying listener.
#[test]
fn rfc3261_s17_1_2_2_mismatched_via_background_response_ignored() {
    let mut h = Harness::new();

    let bye_req_msg = "BYE sip:bob@example.com SIP/2.0\r\n\
                       Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-correctbranch\r\n\
                       From: <sip:alice@example.com>;tag=ltag1\r\n\
                       To: <sip:bob@example.com>;tag=rtag1\r\n\
                       Call-ID: call123@192.0.2.10\r\n\
                       CSeq: 15 BYE\r\n\
                       \r\n";
    let tx_key = "call123@192.0.2.10|15|BYE".to_string();
    h.core.reliable(
        bye_req_msg,
        tx_key.clone(),
        "198.51.100.20",
        5060,
        TxKind::Bye,
        1,
    );

    let mismatched_via_resp = "SIP/2.0 200 OK\r\n\
                               Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-WRONGBRANCH\r\n\
                               From: <sip:alice@example.com>;tag=ltag1\r\n\
                               To: <sip:bob@example.com>;tag=rtag1\r\n\
                               Call-ID: call123@192.0.2.10\r\n\
                               CSeq: 15 BYE\r\n\
                               \r\n";
    h.core
        .on_packet(1000, mismatched_via_resp.as_bytes(), "198.51.100.20", 5060);

    assert!(
        h.core.bg.contains_key(&tx_key),
        "Transaction with mismatched Via branch must remain in bg"
    );
    let bye_codes = h.bye_codes.lock().unwrap();
    assert!(
        bye_codes.is_empty(),
        "listener.on_bye MUST NOT be called for mismatched Via branch"
    );
}
