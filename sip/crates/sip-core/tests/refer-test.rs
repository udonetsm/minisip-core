// crates/sip-core/tests/refer-test.rs
//
// RFC 3515 conformance tests for SIP REFER (Blind Call Transfer)
// and implicit subscription lifecycle (NOTIFY with message/sipfrag).
//
// Compiled as a child module of src/refer.rs:
//     #[cfg(test)] #[path = "../tests/refer-test.rs"] mod tests;

use crate::core::SipCore;
use crate::ports::{Listener, MediaPort, Rng, Transport};
use crate::state::{Call, CallState};
use sip_msg::Msg;
use std::sync::{Arc, Mutex};

// ===================================================================
// Fixtures & Stubs
// ===================================================================

const USER: &str = "alice";
const HOST: &str = "example.com";
const PASS: &str = "secret";
const IP: &str = "192.0.2.10";
const PORT: u16 = 5060;
const LPORT: i32 = 40100;
const RTP: i32 = 40000;

const CALL_ID: &str = "call123@192.0.2.10";
const LOCAL_TAG: &str = "ltag1";
const REMOTE_TAG: &str = "rtag1";
const REMOTE_URI: &str = "sip:bob@example.com";
const TARGET_URI: &str = "sip:carol@example.com";
const REMOTE_HOST: &str = "198.51.100.20";

type Sent = Arc<Mutex<Vec<(String, String, u16)>>>;
type ReferCodes = Arc<Mutex<Vec<i32>>>;
type NotifyCodes = Arc<Mutex<Vec<i32>>>;

struct StubTransport {
    sent: Sent,
}

impl Transport for StubTransport {
    fn open(&mut self) -> i32 {
        LPORT
    }
    fn local_ip(&mut self, _host: &str, _port: u16) -> Option<String> {
        Some(IP.into())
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

struct StubMedia;
impl MediaPort for StubMedia {
    fn open(&mut self) -> i32 {
        RTP
    }
    fn start(&mut self, _ip: &str, _port: u16, _pt: u8) -> bool {
        true
    }
    fn stop(&mut self) {}
}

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

struct RecListener {
    refer_codes: ReferCodes,
    notify_codes: NotifyCodes,
}

impl Listener for RecListener {
    fn on_refer(&mut self, code: i32) {
        self.refer_codes.lock().unwrap().push(code);
    }
    fn on_notify(&mut self, code: i32) {
        self.notify_codes.lock().unwrap().push(code);
    }
}

struct Ua {
    c: SipCore,
    sent: Sent,
    refer_codes: ReferCodes,
    notify_codes: NotifyCodes,
}

impl Ua {
    fn last_sent(&self) -> String {
        self.sent
            .lock()
            .unwrap()
            .last()
            .map(|(d, _, _)| d.clone())
            .expect("no packet sent")
    }

    fn send_resp(&mut self, raw: &str) {
        let now = self.c.now;
        self.c.on_packet(now, raw.as_bytes(), REMOTE_HOST, PORT);
    }
}

fn connected_ua() -> Ua {
    let sent: Sent = Arc::new(Mutex::new(Vec::new()));
    let refer_codes: ReferCodes = Arc::new(Mutex::new(Vec::new()));
    let notify_codes: NotifyCodes = Arc::new(Mutex::new(Vec::new()));

    let mut c = SipCore::new(
        Box::new(StubTransport { sent: sent.clone() }),
        Box::new(StubMedia),
        Box::new(SeqRng(1)),
    );
    c.set_listener(Box::new(RecListener {
        refer_codes: refer_codes.clone(),
        notify_codes: notify_codes.clone(),
    }));

    c.host = HOST.into();
    c.port = PORT;
    c.user = USER.into();
    c.pass = PASS.into();
    c.ip = Some(IP.into());
    c.lport = LPORT;

    // Установленное разговорное соединение (RFC 3261 §12)
    c.call = Some(Call {
        serial: 1,
        state: CallState::Connected,
        ended: false,
        id: CALL_ID.into(),
        ltag: LOCAL_TAG.into(),
        branch: "z9hG4bKinv1".into(),
        uri: REMOTE_URI.into(),
        from: format!("<sip:{USER}@{HOST}>;tag={LOCAL_TAG}"),
        to: Some(format!("<{REMOTE_URI}>;tag={REMOTE_TAG}")),
        target: format!("sip:{USER}@{REMOTE_HOST}:{PORT}"),
        auth: None,
        cseq: 1,
        invite_cseq: 1,
        rtp: RTP,
        route: vec![],
        dh: REMOTE_HOST.into(),
        dp: PORT,
        remote_cseq: 0,
        remote_method: None,
        ringing: false,
        provisional: 0,
        notify_code: 0,
        tx: None,
        refer_cseq: 0,
        refer_timer: None,
    });

    Ua {
        c,
        sent,
        refer_codes,
        notify_codes,
    }
}

// Хелпер формирования ответа на REFER (RFC 3515 §2.4.2)
fn refer_resp(c: &SipCore, code: u16, reason: &str) -> String {
    let k = c.call.as_ref().unwrap();
    // Извлекаем отправленный запрос REFER из фоновых транзакций
    let tx = c.bg.values().next().expect("REFER transaction in bg");
    let req = Msg::parse(&tx.data).expect("sent REFER request");
    let via = req.get("via").expect("Via header in REFER");

    format!(
        "SIP/2.0 {code} {reason}\r\n\
         Via: {via}\r\n\
         From: <sip:{USER}@{HOST}>;tag={LOCAL_TAG}\r\n\
         To: <{REMOTE_URI}>;tag={REMOTE_TAG}\r\n\
         Call-ID: {CALL_ID}\r\n\
         CSeq: {} REFER\r\n\
         Content-Length: 0\r\n\r\n",
        k.refer_cseq
    )
}

// Хелпер формирования входящего NOTIFY с теплом message/sipfrag (RFC 3515 §2.4.5, RFC 3420)
fn notify_req(_c: &SipCore, frag_code: u16, frag_reason: &str) -> String {
    let frag = format!("SIP/2.0 {frag_code} {frag_reason}\r\n");
    format!(
        "NOTIFY sip:{USER}@{IP}:{LPORT} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {REMOTE_HOST}:{PORT};branch=z9hG4bKnotify1\r\n\
         Max-Forwards: 70\r\n\
         From: <{REMOTE_URI}>;tag={REMOTE_TAG}\r\n\
         To: <sip:{USER}@{HOST}>;tag={LOCAL_TAG}\r\n\
         Call-ID: {CALL_ID}\r\n\
         CSeq: 101 NOTIFY\r\n\
         Event: refer\r\n\
         Subscription-State: active\r\n\
         Content-Type: message/sipfrag\r\n\
         Content-Length: {}\r\n\r\n{}",
        frag.len(),
        frag
    )
}

// ===================================================================
// ПОЛОЖИТЕЛЬНЫЕ СЦЕНАРИИ (Happy Paths)
// ===================================================================

#[test]
fn rfc3515_s2_4_1_start_transfer_sends_refer_in_dialog() {
    // RFC 3515 §2.4.1: REFER отправляется в активном диалоге с заголовком Refer-To.
    let mut u = connected_ua();
    u.c.start_transfer(TARGET_URI);

    let msg = u.last_sent();
    assert!(msg.starts_with("REFER "), "{msg}");
    assert!(msg.contains(&format!("Refer-To: <{TARGET_URI}>")), "{msg}");
    assert!(msg.contains(&format!("Call-ID: {CALL_ID}")), "{msg}");
    assert!(msg.contains("CSeq: 2 REFER"), "{msg}");
}

#[test]
fn rfc3515_s2_4_1_start_transfer_formats_plain_number_to_sip_uri() {
    // RFC 3515 §2.4.1: Если передан только номер "200", он должен преобразоваться в sip:200@host
    let mut u = connected_ua();
    u.c.start_transfer("200");

    let msg = u.last_sent();
    assert!(
        msg.contains(&format!("Refer-To: <sip:200@{HOST}>")),
        "{msg}"
    );
}

#[test]
fn rfc3515_s2_4_2_on_202_accepted_starts_notify_wait_timer() {
    // RFC 3515 §2.4.2: Ответ 202 Accepted устанавливает подписку и запускает 32с таймер ожидания NOTIFY.
    let mut u = connected_ua();
    u.c.start_transfer(TARGET_URI);

    let resp = refer_resp(&u.c, 202, "Accepted");
    u.send_resp(&resp);

    assert_eq!(*u.refer_codes.lock().unwrap(), vec![202]);
    assert_eq!(
        u.c.call.as_ref().unwrap().refer_timer,
        Some(u.c.now + 32_000)
    );
}

#[test]
fn rfc3515_s2_4_5_notify_sipfrag_200_succeeds_and_byes_call() {
    // RFC 3515 §2.4.5: Окончательное NOTIFY с sipfrag 200 OK завершает перевод и отправляет BYE.
    let mut u = connected_ua();
    u.c.start_transfer(TARGET_URI);
    let resp = refer_resp(&u.c, 202, "Accepted");
    u.send_resp(&resp);

    let notify = notify_req(&u.c, 200, "OK");
    u.send_resp(&notify);

    // Проверяем вызов listener.on_notify(200) и отправку BYE
    assert_eq!(*u.notify_codes.lock().unwrap(), vec![200]);
    assert!(u.last_sent().starts_with("BYE "), "{}", u.last_sent());
}

#[test]
fn rfc3515_s2_4_5_notify_sipfrag_100_reports_progress_keeps_call() {
    // RFC 3515 §2.4.5: Провизорный NOTIFY (например 100 Trying или 180 Ringing) информирует о прогрессе.
    let mut u = connected_ua();
    u.c.start_transfer(TARGET_URI);
    let resp = refer_resp(&u.c, 202, "Accepted");
    u.send_resp(&resp);

    let notify = notify_req(&u.c, 180, "Ringing");
    u.send_resp(&notify);

    // Вызов остается активным (не BYE)
    assert!(u.c.call.is_some());
}

// ===================================================================
// НЕГАТИВНЫЕ СЦЕНАРИИ И КРАЕВЫЕ СЛУЧАИ (Negative & Edge Cases)
// ===================================================================

#[test]
fn rfc3515_s2_4_1_transfer_without_active_call_ignored() {
    // RFC 3515 §2.4.1: Вызов transfer() при отсутствии звонка ничего не делает.
    let mut u = connected_ua();
    u.c.call = None;

    u.c.start_transfer(TARGET_URI);
    assert!(u.sent.lock().unwrap().is_empty());
}

#[test]
fn rfc3515_s2_4_1_transfer_while_inviting_state_ignored() {
    // RFC 3515 §2.4.1: Перевод невозможен до установления соединения (в состоянии Inviting).
    let mut u = connected_ua();
    u.c.call.as_mut().unwrap().state = CallState::Inviting;

    u.c.start_transfer(TARGET_URI);
    assert!(u.sent.lock().unwrap().is_empty());
}

#[test]
fn rfc3515_s2_4_1_transfer_with_empty_target_ignored() {
    // RFC 3515 §2.4.1: Пустая цель перевода игнорируется.
    let mut u = connected_ua();
    u.c.start_transfer("   ");

    assert!(u.sent.lock().unwrap().is_empty());
}

#[test]
fn rfc3515_s2_4_1_duplicate_transfer_already_in_progress_ignored() {
    // RFC 3515 §2.4.1: Если перевод уже выполняется (refer_cseq > 0), повторный вызов игнорируется.
    let mut u = connected_ua();
    u.c.start_transfer(TARGET_URI);
    let count_sent = u.sent.lock().unwrap().len();

    u.c.start_transfer("sip:other@example.com");
    assert_eq!(u.sent.lock().unwrap().len(), count_sent);
}

#[test]
fn rfc3515_s2_4_2_refer_response_4xx_reports_error_no_timer() {
    // RFC 3515 §2.4.2: Ошибка 403 Forbidden на REFER завершает перевод без запуска таймера.
    let mut u = connected_ua();
    u.c.start_transfer(TARGET_URI);

    let resp = refer_resp(&u.c, 403, "Forbidden");
    u.send_resp(&resp);

    assert_eq!(*u.refer_codes.lock().unwrap(), vec![403]);
    assert_eq!(u.c.call.as_ref().unwrap().refer_cseq, 0);
    assert_eq!(u.c.call.as_ref().unwrap().refer_timer, None);
}

#[test]
fn rfc3515_s2_4_5_notify_sipfrag_503_fails_transfer_and_byes_call() {
    // RFC 3515 §2.4.5: Ошибка 503 в NOTIFY указывает на неудачу перевода, звонок завершается.
    let mut u = connected_ua();
    u.c.start_transfer(TARGET_URI);
    let resp = refer_resp(&u.c, 202, "Accepted");
    u.send_resp(&resp);

    let notify = notify_req(&u.c, 503, "Service Unavailable");
    u.send_resp(&notify);

    assert_eq!(*u.notify_codes.lock().unwrap(), vec![503]);
    assert!(u.last_sent().starts_with("BYE "), "{}", u.last_sent());
}

#[test]
fn rfc3515_s2_4_5_notify_wait_timeout_32s_fires_408() {
    // RFC 3515 §2.4.5 / Timer B: Если за 32 секунды NOTIFY не пришел, перевод завершается по таймауту 408.
    let mut u = connected_ua();
    u.c.start_transfer(TARGET_URI);
    let resp = refer_resp(&u.c, 202, "Accepted");
    u.send_resp(&resp);

    // Продвигаем время на 32001 мс
    u.c.now += 32_001;
    u.c.poll(u.c.now);

    assert_eq!(*u.notify_codes.lock().unwrap(), vec![408]);
    assert!(u.last_sent().starts_with("BYE "), "{}", u.last_sent());
}
