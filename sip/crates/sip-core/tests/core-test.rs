// crates/sip-core/tests/core-test.rs
//
// RFC 3261 / RFC 3515 unit tests for core.rs (main API, packet dispatch,
// timer driving, and high-level commands).
//
// Compiled as a child module of src/core.rs:
//     #[cfg(test)] #[path = "../tests/core-test.rs"] mod tests;

use crate::core::SipCore;
use crate::ports::{Listener, MediaPort, Rng, Transport};
use crate::state::{Call, CallState, RegTimer, TxKind};
use std::sync::{Arc, Mutex};

// ===================================================================
// Fixtures & Stubs
// ===================================================================

struct TestTransport {
    sent: Arc<Mutex<Vec<(Vec<u8>, String, u16)>>>,
    open_port: i32,
    local_ip: Option<String>,
    closed: Arc<Mutex<bool>>,
}

impl Transport for TestTransport {
    fn open(&mut self) -> i32 {
        self.open_port
    }
    fn local_ip(&mut self, _host: &str, _port: u16) -> Option<String> {
        self.local_ip.clone()
    }
    fn error(&mut self) -> String {
        "stub transport error".into()
    }
    fn send(&mut self, data: &[u8], host: &str, port: u16) {
        self.sent
            .lock()
            .unwrap()
            .push((data.to_vec(), host.to_string(), port));
    }
    fn close(&mut self) {
        *self.closed.lock().unwrap() = true;
    }
}

struct TestMedia {
    started: Arc<Mutex<bool>>,
    stopped: Arc<Mutex<bool>>,
}

impl MediaPort for TestMedia {
    fn open(&mut self) -> i32 {
        40000
    }
    fn start(&mut self, _ip: &str, _port: u16, _payload_type: u8) -> bool {
        *self.started.lock().unwrap() = true;
        true
    }
    fn stop(&mut self) {
        *self.stopped.lock().unwrap() = true;
    }
}

struct TestRng(u64);

impl Rng for TestRng {
    fn random_u64(&mut self) -> u64 {
        self.0 += 1;
        self.0
    }
}

#[derive(Default)]
struct TestListener {
    register_codes: Arc<Mutex<Vec<i32>>>,
    invite_codes: Arc<Mutex<Vec<i32>>>,
    bye_codes: Arc<Mutex<Vec<i32>>>,
    remote_bye_codes: Arc<Mutex<Vec<i32>>>,
    cancel_codes: Arc<Mutex<Vec<i32>>>,
    refer_codes: Arc<Mutex<Vec<i32>>>,
    notify_codes: Arc<Mutex<Vec<i32>>>,
}

impl Listener for TestListener {
    fn on_register(&mut self, code: i32) {
        self.register_codes.lock().unwrap().push(code);
    }
    fn on_invite(&mut self, code: i32) {
        self.invite_codes.lock().unwrap().push(code);
    }
    fn on_bye(&mut self, code: i32) {
        self.bye_codes.lock().unwrap().push(code);
    }
    fn on_remote_bye(&mut self, code: i32) {
        self.remote_bye_codes.lock().unwrap().push(code);
    }
    fn on_cancel(&mut self, code: i32) {
        self.cancel_codes.lock().unwrap().push(code);
    }
    fn on_refer(&mut self, code: i32) {
        self.refer_codes.lock().unwrap().push(code);
    }
    fn on_notify(&mut self, code: i32) {
        self.notify_codes.lock().unwrap().push(code);
    }
}

struct TestHarness {
    core: SipCore,
    sent: Arc<Mutex<Vec<(Vec<u8>, String, u16)>>>,
    transport_closed: Arc<Mutex<bool>>,
    _media_started: Arc<Mutex<bool>>,
    media_stopped: Arc<Mutex<bool>>,
    listener_register: Arc<Mutex<Vec<i32>>>,
    _listener_invite: Arc<Mutex<Vec<i32>>>,
    _listener_bye: Arc<Mutex<Vec<i32>>>,
    listener_notify: Arc<Mutex<Vec<i32>>>,
    _listener_refer: Arc<Mutex<Vec<i32>>>,
}

fn new_harness() -> TestHarness {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let transport_closed = Arc::new(Mutex::new(false));
    let transport = TestTransport {
        sent: sent.clone(),
        open_port: 40100,
        local_ip: Some("192.0.2.10".into()),
        closed: transport_closed.clone(),
    };

    let media_started = Arc::new(Mutex::new(false));
    let media_stopped = Arc::new(Mutex::new(false));
    let media = TestMedia {
        started: media_started.clone(),
        stopped: media_stopped.clone(),
    };

    let rng = TestRng(100);

    let mut core = SipCore::new(Box::new(transport), Box::new(media), Box::new(rng));

    let listener_register = Arc::new(Mutex::new(Vec::new()));
    let listener_invite = Arc::new(Mutex::new(Vec::new()));
    let listener_bye = Arc::new(Mutex::new(Vec::new()));
    let listener_notify = Arc::new(Mutex::new(Vec::new()));
    let listener_refer = Arc::new(Mutex::new(Vec::new()));

    let listener = TestListener {
        register_codes: listener_register.clone(),
        invite_codes: listener_invite.clone(),
        bye_codes: listener_bye.clone(),
        remote_bye_codes: Arc::new(Mutex::new(Vec::new())),
        cancel_codes: Arc::new(Mutex::new(Vec::new())),
        refer_codes: listener_refer.clone(),
        notify_codes: listener_notify.clone(),
    };

    core.set_listener(Box::new(listener));

    TestHarness {
        core,
        sent,
        transport_closed,
        _media_started: media_started,
        media_stopped,
        listener_register,
        _listener_invite: listener_invite,
        _listener_bye: listener_bye,
        listener_notify,
        _listener_refer: listener_refer,
    }
}

fn create_dummy_call(serial: u64) -> Call {
    Call {
        serial,
        state: CallState::Connected,
        ended: false,
        id: "call-id-123@example.com".into(),
        ltag: "ltag123".into(),
        branch: "z9hG4bK-call123".into(),
        uri: "sip:bob@example.com".into(),
        from: "<sip:alice@example.com>;tag=ltag123".into(),
        to: Some("<sip:bob@example.com>;tag=rtag456".into()),
        target: "sip:bob@198.51.100.20:5060".into(),
        auth: None,
        cseq: 1,
        invite_cseq: 1,
        rtp: 40000,
        route: Vec::new(),
        dh: "198.51.100.20".into(),
        dp: 5060,
        remote_cseq: 10,
        remote_method: None,
        ringing: false,
        provisional: 0,
        notify_code: 0,
        tx: None,
        refer_cseq: 0,
        refer_timer: None,
    }
}

// ===================================================================
// Conformance Tests
// ===================================================================

/// RFC 3261 Section 18.2.1 / 18.1.2: UDP Packet Reception (on_packet).
/// Verifies parsing of incoming UDP datagrams into requests and responses.
#[test]
fn rfc3261_s18_on_packet_parses_valid_request_and_response() {
    let mut h = new_harness();

    // 1. Process valid incoming request (OPTIONS)
    let options_req = b"OPTIONS sip:alice@192.0.2.10:40100 SIP/2.0\r\n\
Via: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bK-opt1\r\n\
From: <sip:bob@example.com>;tag=src1\r\n\
To: <sip:alice@example.com>\r\n\
Call-ID: opt-123@example.com\r\n\
CSeq: 1 OPTIONS\r\n\
\r\n";

    h.core.on_packet(1000, options_req, "198.51.100.20", 5060);
    // RFC 3261 Section 8.2.6: OPTIONS request handled and answered with 200 OK
    let sent_guard = h.sent.lock().unwrap();
    assert!(!sent_guard.is_empty());
    let (sent_bytes, dest_host, dest_port) = &sent_guard[0];
    let sent_str = String::from_utf8_lossy(sent_bytes);
    assert!(sent_str.contains("SIP/2.0 200 OK"));
    assert_eq!(dest_host, "198.51.100.20");
    assert_eq!(*dest_port, 5060);
    drop(sent_guard);

    // 2. Process valid incoming response (200 OK to REGISTER)
    h.sent.lock().unwrap().clear();
    h.core
        .register(2000, "example.com", 5060, "alice", "secret");
    let reg_branch = h.core.reg_branch.clone();
    let reg_id = h.core.reg_id.clone();

    let reg_resp = format!(
        "SIP/2.0 200 OK\r\n\
Via: SIP/2.0/UDP 192.0.2.10:40100;branch={}\r\n\
From: <sip:alice@example.com>;tag={}\r\n\
To: <sip:alice@example.com>;tag=dst1\r\n\
Call-ID: {}\r\n\
CSeq: 1 REGISTER\r\n\
Contact: <sip:alice@192.0.2.10:40100>;expires=3600\r\n\
\r\n",
        reg_branch, h.core.reg_tag, reg_id
    );

    h.core
        .on_packet(2005, reg_resp.as_bytes(), "198.51.100.20", 5060);
    // RFC 3261 Section 10.2.4: successful registration notifies listener
    assert_eq!(*h.listener_register.lock().unwrap(), vec![200]);
}

/// RFC 3261 Section 18: Malformed or invalid UDP bytes must be safely ignored without panic.
#[test]
fn rfc3261_s18_on_packet_ignores_malformed_garbage_bytes() {
    let mut h = new_harness();

    // Empty packet buffer
    h.core.on_packet(1000, b"", "198.51.100.20", 5060);
    assert!(h.sent.lock().unwrap().is_empty());

    // Non-SIP text buffer
    h.core
        .on_packet(1001, b"GARBAGE NOT SIP MSG\r\n\r\n", "198.51.100.20", 5060);
    assert!(h.sent.lock().unwrap().is_empty());

    // Binary garbage
    h.core
        .on_packet(1002, &[0x00, 0x88, 0xFF, 0xFE, 0x12], "198.51.100.20", 5060);
    assert!(h.sent.lock().unwrap().is_empty());

    // Incomplete SIP header without CRLF CRLF
    h.core
        .on_packet(1003, b"INVITE sip:alice@example.com", "198.51.100.20", 5060);
    assert!(h.sent.lock().unwrap().is_empty());
}

/// RFC 3261 Section 17 & 10 & 12: Returns None when no timers are active across core.
#[test]
fn next_deadline_returns_none_when_no_timers_active() {
    let h = new_harness();

    assert!(h.core.reg_tx.is_none());
    assert!(h.core.reg_timer.is_none());
    assert!(h.core.closed_timer.is_none());
    assert!(h.core.call.is_none());
    assert!(h.core.bg.is_empty());

    assert_eq!(h.core.next_deadline(), None);
}

/// RFC 3261 / RFC 3515: Calculates earliest timestamp across all 4 timer groups.
#[test]
fn next_deadline_calculates_earliest_timestamp_across_all_timer_groups() {
    let mut h = new_harness();

    // Group 1: Registration refresh timer scheduled at t = 3000
    h.core.reg_timer = Some((3000, RegTimer::Renew));
    assert_eq!(h.core.next_deadline(), Some(3000));

    // Group 2: Closed call timer (Timer J) scheduled at t = 2500 (earlier than 3000)
    h.core.closed_timer = Some(2500);
    assert_eq!(h.core.next_deadline(), Some(2500));

    // Group 3: Active call refer guard timer scheduled at t = 2000 (earlier than 2500)
    let mut dummy_call = create_dummy_call(1);
    dummy_call.refer_timer = Some(2000);
    h.core.call = Some(dummy_call);
    assert_eq!(h.core.next_deadline(), Some(2000));

    // Group 4: Background transaction retransmission timer scheduled at t = 500
    let bg_tx = h
        .core
        .new_tx("BYE sip:bob SIP/2.0", "198.51.100.20", 5060, TxKind::Bye, 1);
    h.core.bg.insert("z9hG4bK-bye".into(), bg_tx);
    assert_eq!(h.core.next_deadline(), Some(500));
}

/// RFC 3261 Section 17.1.1.2 / 17.1.2.2: Poll drives transaction retransmissions.
#[test]
fn poll_drives_transaction_retransmissions() {
    let mut h = new_harness();

    // Initiate registration at now = 1000 ms
    h.core
        .register(1000, "example.com", 5060, "alice", "secret");
    assert_eq!(h.sent.lock().unwrap().len(), 1);

    // Retx deadline is 1000 + 500 = 1500 ms. Poll before deadline -> no retx
    h.core.poll(1400);
    assert_eq!(h.sent.lock().unwrap().len(), 1);

    // Poll at deadline -> retransmission occurs
    h.core.poll(1500);
    assert_eq!(h.sent.lock().unwrap().len(), 2);
    let sent_list = h.sent.lock().unwrap();
    assert_eq!(sent_list[0].0, sent_list[1].0);
}

/// RFC 3261 Section 10.2.4: Poll drives registration renew and restart timers.
#[test]
fn poll_drives_registration_renew_and_restart() {
    let mut h = new_harness();

    // 1. Test RegTimer::Renew
    h.core.host = "example.com".into();
    h.core.user = "alice".into();
    h.core.port = 5060;
    h.core.lport = 40100;
    h.core.ip = Some("192.0.2.10".into());
    h.core.reg_timer = Some((5000, RegTimer::Renew));

    h.core.poll(4999);
    assert!(h.core.reg_timer.is_some());

    h.core.poll(5000);
    assert!(h.core.reg_timer.is_none());
    let sent_guard = h.sent.lock().unwrap();
    assert!(!sent_guard.is_empty());
    let sent_str = String::from_utf8_lossy(&sent_guard.last().unwrap().0);
    assert!(sent_str.contains("REGISTER sip:example.com"));
    drop(sent_guard);

    // 2. Test RegTimer::Restart
    h.sent.lock().unwrap().clear();
    h.core.reg_timer = Some((10000, RegTimer::Restart));

    h.core.poll(9999);
    assert!(h.core.reg_timer.is_some());

    h.core.poll(10000);
    assert!(h.core.reg_timer.is_none());
    assert!(!h.sent.lock().unwrap().is_empty());
}

/// RFC 3515 Section 2.4: Poll drives refer guard timer timeout when no NOTIFY is received.
#[test]
fn poll_drives_refer_timeout_guard() {
    let mut h = new_harness();

    let mut call = create_dummy_call(10);
    call.refer_cseq = 5;
    call.refer_timer = Some(30000);
    h.core.call = Some(call);

    // Poll before deadline
    h.core.poll(29999);
    assert_eq!(*h.listener_notify.lock().unwrap(), Vec::<i32>::new());

    // Poll at deadline -> fires 408 timeout for REFER implicit subscription
    h.core.poll(30000);
    assert_eq!(*h.listener_notify.lock().unwrap(), vec![408]);
}

/// RFC 3261 Section 17.2.3: Poll clears closed call state after 32s Timer J expiration.
#[test]
fn rfc3261_s17_2_3_poll_clears_closed_call_after_32s_timer_j() {
    let mut h = new_harness();

    let mut call = create_dummy_call(1);
    h.core.now = 1000;
    h.core.end(&mut call);
    h.core.closed_call = Some(call);

    // CLOSED_CALL_MS = 32_000, deadline = 1000 + 32_000 = 33_000
    assert_eq!(h.core.closed_timer, Some(33000));
    assert!(h.core.closed_call.is_some());

    // Poll before expiration
    h.core.poll(32999);
    assert!(h.core.closed_call.is_some());

    // Poll at expiration -> closed_call cleared from memory
    h.core.poll(33000);
    assert!(h.core.closed_call.is_none());
    assert!(h.core.closed_timer.is_none());
}

/// RFC 3261 Section 10.2.2 / Section 15.1: Unregister clears registration, ends call, and closes transport.
#[test]
fn unregister_clears_registration_and_ends_active_call() {
    let mut h = new_harness();

    // Setup active registration and connected call
    h.core
        .register(1000, "example.com", 5060, "alice", "secret");
    let mut call = create_dummy_call(1);
    call.state = CallState::Connected;
    h.core.call = Some(call);

    h.sent.lock().unwrap().clear();

    // Perform unregistration
    h.core.unregister(2000);

    // Active call ended and media stopped
    assert!(h.core.call.is_none());
    assert!(*h.media_stopped.lock().unwrap());

    // Deregistration request (Expires: 0) sent
    let sent_list = h.sent.lock().unwrap();
    assert!(!sent_list.is_empty());
    let dereg_msg = String::from_utf8_lossy(&sent_list.last().unwrap().0);
    assert!(dereg_msg.contains("REGISTER sip:example.com"));
    assert!(dereg_msg.contains("Expires: 0"));

    // Socket closed and binding cleared
    assert!(*h.transport_closed.lock().unwrap());
    assert_eq!(h.core.ip, None);
    assert_eq!(h.core.lport, 0);
}
