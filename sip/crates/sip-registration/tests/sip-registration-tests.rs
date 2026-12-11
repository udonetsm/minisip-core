//! RFC 3261 conformance tests for SIP registration behavior.

use sip_registration::{Account, Action, Registration};

fn acc() -> Account {
    Account {
        host: "biloxi.com".to_string(),
        port: 5060,
        user: "bob".to_string(),
        password: "secret".to_string(),
    }
}

#[test]
fn rfc_3261_10_2_initial_state_idle() {
    // RFC 3261 §10.2: no binding exists until a REGISTER request is sent.
    let reg = Registration::new();
    assert!(!reg.is_registered());
    assert!(!reg.is_connecting());
    assert!(!reg.has_account());
    assert!(reg.account().is_none());
}

#[test]
fn rfc_3261_10_2_connect_returns_register() {
    // RFC 3261 §10.2: connecting an account issues the REGISTER request.
    let mut reg = Registration::new();
    assert_eq!(reg.connect(acc()), Action::Register);
}

#[test]
fn rfc_3261_10_2_connect_stores_account() {
    // RFC 3261 §10.2: REGISTER binds the address-of-record conveyed by the account.
    let mut reg = Registration::new();
    reg.connect(acc());
    assert!(reg.has_account());
    assert!(reg.account().is_some());
}

#[test]
fn rfc_3261_10_2_connect_marks_connecting() {
    // RFC 3261 §10.2: the binding is provisional until a final response arrives.
    let mut reg = Registration::new();
    reg.connect(acc());
    assert!(reg.is_connecting());
    assert!(!reg.is_registered());
}

#[test]
fn rfc_3261_10_2_2_disconnect_returns_unregister() {
    // RFC 3261 §10.2.2: removing a binding is REGISTER with Expires: 0.
    let mut reg = Registration::new();
    reg.connect(acc());
    assert_eq!(reg.disconnect(), Action::Unregister);
}

#[test]
fn rfc_3261_10_2_2_disconnect_clears_account() {
    // RFC 3261 §10.2.2: after Expires: 0 the account is no longer bound.
    let mut reg = Registration::new();
    reg.connect(acc());
    reg.disconnect();
    assert!(!reg.has_account());
    assert!(reg.account().is_none());
}

#[test]
fn rfc_3261_10_3_apply_result_2xx_registers() {
    // RFC 3261 §10.3: a 200 (OK) response confirms the binding.
    let mut reg = Registration::new();
    reg.connect(acc());
    reg.apply_result(200);
    assert!(reg.is_registered());
    assert!(!reg.is_connecting());
}

#[test]
fn rfc_3261_10_3_apply_result_4xx_not_registered() {
    // RFC 3261 §10.3: any 4xx final response leaves no binding.
    let mut reg = Registration::new();
    reg.connect(acc());
    reg.apply_result(401);
    assert!(!reg.is_registered());
}

#[test]
fn rfc_3261_10_3_apply_result_5xx_not_registered() {
    // RFC 3261 §21.5: server failure; no binding is created.
    let mut reg = Registration::new();
    reg.connect(acc());
    reg.apply_result(503);
    assert!(!reg.is_registered());
}

#[test]
fn rfc_3261_10_3_apply_result_6xx_not_registered() {
    // RFC 3261 §21.6: global failure; no binding is created.
    let mut reg = Registration::new();
    reg.connect(acc());
    reg.apply_result(600);
    assert!(!reg.is_registered());
}

#[test]
fn rfc_3261_10_2_4_reregister_returns_register_when_active() {
    // RFC 3261 §10.2.4: an active binding is refreshed by re-sending REGISTER.
    let mut reg = Registration::new();
    reg.connect(acc());
    reg.apply_result(200);
    assert_eq!(reg.reregister(), Action::Register);
}

#[test]
fn rfc_3261_10_2_4_reregister_returns_none_without_account() {
    // RFC 3261 §10.2.4: nothing to refresh when no account is bound.
    let mut reg = Registration::new();
    assert_eq!(reg.reregister(), Action::None);
}

#[test]
fn rfc_3261_10_2_4_reregister_returns_none_after_disconnect() {
    // RFC 3261 §10.2.4: after removing the binding there is nothing to refresh.
    let mut reg = Registration::new();
    reg.connect(acc());
    reg.disconnect();
    assert_eq!(reg.reregister(), Action::None);
}

#[test]
fn rfc_3261_10_2_4_force_reregister_after_failure() {
    // RFC 3261 §10.2.4: retry even after a failed registration attempt.
    let mut reg = Registration::new();
    reg.connect(acc());
    reg.apply_result(500);
    assert!(!reg.is_registered());
    assert_eq!(reg.force_reregister(), Action::Register);
}

#[test]
fn rfc_3261_10_2_4_reregister_and_resume() {
    // RFC 3261 §10.2.4: refresh now, and schedule one more refresh on next reregister().
    let mut reg = Registration::new();
    reg.connect(acc());
    reg.apply_result(200);
    assert_eq!(reg.reregister_and_resume(), Action::Register);
    assert_eq!(reg.reregister(), Action::Register);
}

#[test]
fn rfc_3261_10_3_show_status_sets_line() {
    // RFC 3261 §10.3: registration status is reported to the user.
    let mut reg = Registration::new();
    reg.show_status("registered to sip:registrar");
    assert_eq!(reg.status(), "registered to sip:registrar");
}

#[test]
fn rfc_3261_10_2_mark_connecting_resets_registered() {
    // RFC 3261 §10.2: re-issuing REGISTER returns to "connecting" until the final response.
    let mut reg = Registration::new();
    reg.connect(acc());
    reg.apply_result(200);
    assert!(reg.is_registered());
    reg.mark_connecting();
    assert!(reg.is_connecting());
    assert!(!reg.is_registered());
}

#[test]
fn connect_with_empty_account_accepts_and_starts_connecting() {
    let mut reg = Registration::new();
    let empty_acc = Account::default();

    assert_eq!(reg.connect(empty_acc.clone()), Action::Register);
    assert!(reg.has_account());
    assert_eq!(reg.account(), Some(&empty_acc));
    assert!(reg.is_connecting());
    assert_eq!(reg.status(), "init");
}

#[test]
fn connect_with_missing_password_or_port() {
    let mut reg = Registration::new();
    let partial_acc = Account {
        host: "sip.example.com".to_string(),
        port: 0, // порт не указан
        user: "alice".to_string(),
        password: String::new(), // без пароля
    };

    assert_eq!(reg.connect(partial_acc.clone()), Action::Register);
    assert_eq!(reg.account().unwrap().password, "");
    assert_eq!(reg.account().unwrap().port, 0);
}
