//! SIP client transaction retransmission timer tests (RFC 3261 section 17.1).
//!
//! Every test is tagged with the RFC 3261 paragraph / section it verifies.
//! Tests are written strictly from the RFC. Where the implementation does
//! not match the RFC, the test fails — there are no `#[ignore]` tests, no
//! workarounds, and no assertions shaped to the current code.
//!
//! ---------------------------------------------------------------------
//! Why some tests will fail against the current `lib.rs`
//! ---------------------------------------------------------------------
//!
//! RFC 3261 sections 17.1.1.2 (INVITE) and 17.1.2.2 (non-INVITE) define
//! different retransmission schedules and different behaviour on 1xx:
//!
//! * Timer A (INVITE, §17.1.1.2): interval doubles with **no cap** at T2.
//!   On 1xx: Timer A stops, Timer B **is reset** to 64*T1.
//! * Timer E (non-INVITE, §17.1.2.2): interval doubles, **capped at T2**.
//!   On 1xx: Timer E is **set to fire every T2** (does not stop).
//!
//! The crate currently exposes a single `Retx::start`, so a single
//! constructor cannot model both transaction types, and `stop_retx()` takes
//! no `now` argument so it cannot model "reset Timer B from the arrival
//! time" or "continue Timer E at T2". Tests below are written from the RFC
//! regardless:
//!
//! * `rfc3261_17_1_1_2_timer_a_doubles_without_t2_cap` and
//!   `rfc3261_17_1_1_2_timer_a_must_not_fire_at_11500ms` fail if the
//!   implementation applies a T2 cap to Timer A (which it currently does).
//! * `rfc3261_17_1_2_2_timer_e_continues_at_t2_in_proceeding` fails if a
//!   non-INVITE transaction stops retransmissions on 1xx (which the
//!   current `stop_retx()` does).
//! * `rfc3261_17_1_1_2_timer_b_keeps_bounding_after_1xx` cannot express
//!   the general "1xx at t > 0 resets Timer B" rule with the current API;
//!   it only checks the coincidence at t = 0 and documents the gap.
//!
//! Helpers `invite_retx` and `non_invite_retx` exist so that, once
//! `Retx::start` can distinguish transaction types, only these two
//! functions need to change.

use sip_tx::{Fire, Retx, T1_MS, T2_MS, TIMEOUT_MS};

// ---------------------------------------------------------------------
// Constructors. Both delegate to `Retx::start` today; they exist so that
// the assumption "this test exercises an INVITE (or non-INVITE) client
// transaction" is explicit at every call site.
// ---------------------------------------------------------------------

fn invite_retx(now: u64) -> Retx {
    Retx::start_invite(now)
}

fn non_invite_retx(now: u64) -> Retx {
    Retx::start_non_invite(now)
}

// =====================================================================
// Appendix A — timer values (RFC 3261 Appendix A)
// =====================================================================

// RFC 3261 Appendix A (Table of Timer Values): T1 = 500 ms. This is the
// initial value of Timer A (RFC 3261 section 17.1.1.2) and Timer E
// (RFC 3261 section 17.1.2.2) over an unreliable transport.
#[test]
fn rfc3261_appendix_a_t1_equals_500ms() {
    assert_eq!(T1_MS, 500);
}

// RFC 3261 Appendix A (Table of Timer Values): T2 = 4000 ms. This is the
// cap for Timer E only (RFC 3261 section 17.1.2.2); Timer A has no cap.
#[test]
fn rfc3261_appendix_a_t2_equals_4000ms() {
    assert_eq!(T2_MS, 4_000);
}

// RFC 3261 Appendix A: Timer B = 64*T1 (INVITE, section 17.1.1.2) and
// Timer F = 64*T1 (non-INVITE, section 17.1.2.2).
#[test]
fn rfc3261_appendix_a_timer_b_and_f_equal_64_t1() {
    assert_eq!(TIMEOUT_MS, 64 * T1_MS);
    assert_eq!(TIMEOUT_MS, 32_000);
}

// =====================================================================
// INVITE client transaction — RFC 3261 section 17.1.1.2
// =====================================================================

// RFC 3261 section 17.1.1.2 (Timer A): the first retransmission happens
// T1 after the initial request was sent; before that, nothing is due.
#[test]
fn rfc3261_17_1_1_2_timer_a_first_fire_at_t1() {
    let t0 = 1_000;
    let mut tx = invite_retx(t0);
    assert_eq!(tx.poll(t0), Fire::Idle);
    assert_eq!(tx.poll(t0 + T1_MS - 1), Fire::Idle);
    assert_eq!(tx.poll(t0 + T1_MS), Fire::Retransmit);
}

// RFC 3261 section 17.1.1.2 (Timer A): "the timer MUST be reset to twice
// its current value" — with no mention of a cap. The cap at T2 is a rule
// of Timer E (RFC 3261 section 17.1.2.2) and does NOT apply to Timer A.
// Fire times from t0=0: T1, 3*T1, 7*T1, 15*T1, 31*T1, 63*T1
//                     = 500, 1500, 3500, 7500, 15500, 31500 ms.
#[test]
fn rfc3261_17_1_1_2_timer_a_doubles_without_t2_cap() {
    let mut tx = invite_retx(0);
    for &t in &[T1_MS, 3 * T1_MS, 7 * T1_MS, 15 * T1_MS, 31 * T1_MS] {
        assert_eq!(
            tx.poll(t),
            Fire::Retransmit,
            "RFC 3261 §17.1.1.2: Timer A must fire at {t} ms",
        );
    }
}

// RFC 3261 section 17.1.1.2 (Timer A): after the fire at 15*T1 = 7500 ms,
// the interval is 16*T1 = 8000 ms, so the next Timer A fire is at
// 15_500 ms. A retransmission at 11_500 ms would only be correct if
// Timer A were capped at T2 (that is Timer E's rule, RFC 3261 §17.1.2.2).
#[test]
fn rfc3261_17_1_1_2_timer_a_must_not_fire_at_11500ms() {
    let mut tx = invite_retx(0);
    for &t in &[T1_MS, 3 * T1_MS, 7 * T1_MS, 15 * T1_MS] {
        assert_eq!(tx.poll(t), Fire::Retransmit);
    }
    assert_eq!(
        tx.poll(11_500),
        Fire::Idle,
        "RFC 3261 §17.1.1.2: Timer A must not fire at 11_500 ms \
         (no T2 cap for Timer A)",
    );
    assert_eq!(
        tx.poll(15_500),
        Fire::Retransmit,
        "RFC 3261 §17.1.1.2: Timer A must fire at 15_500 ms",
    );
}

// RFC 3261 section 17.1.1.2: on receipt of a provisional (1xx) response
// the INVITE client transaction transitions to Proceeding and Timer A is
// stopped. No further retransmission may occur.
#[test]
fn rfc3261_17_1_1_2_timer_a_stops_on_1xx() {
    let mut tx = invite_retx(0);
    // Let Timer A fire once at T1.
    assert_eq!(tx.poll(T1_MS), Fire::Retransmit);
    // Provisional response arrives; Timer A ends.
    tx.stop_retx();
    // None of the following would-be Timer A fire times may produce a
    // retransmission.
    for &t in &[3 * T1_MS, 7 * T1_MS, 15 * T1_MS, 31 * T1_MS] {
        assert_eq!(
            tx.poll(t),
            Fire::Idle,
            "RFC 3261 §17.1.1.2: Timer A is stopped after 1xx, \
             but poll({t}) produced an action",
        );
    }
}

// RFC 3261 section 17.1.1.2 (Timer B): Timer B fires at 64*T1 and
// terminates the transaction. `stop_retx()` is used here only to isolate
// Timer B from Timer A; see the next test for the Timer B reset rule.
#[test]
fn rfc3261_17_1_1_2_timer_b_fires_at_64_t1() {
    let mut tx = invite_retx(0);
    tx.stop_retx(); // isolate Timer B
    assert_eq!(tx.poll(TIMEOUT_MS - 1), Fire::Idle);
    assert_eq!(tx.poll(TIMEOUT_MS), Fire::Timeout);
    assert!(tx.is_done());
}

// RFC 3261 section 17.1.1.2: on receipt of a provisional (1xx) response,
// the client transaction MUST reset Timer B to 64*T1 (i.e., from "now",
// not from the original send time).
//
// API gap: `Retx::stop_retx()` takes no `now`, so the arrival time of the
// 1xx cannot be expressed and the reset cannot be verified in general.
// This test only asserts the special case where the 1xx arrives at t = 0,
// where the reset is a no-op and "Timer B keeps bounding from the initial
// send time" coincides with the RFC rule. Once `stop_retx(now)` exists,
// the general case must be: 1xx at t=1000 → Timeout at t=1000+64*T1.
#[test]
fn rfc3261_17_1_1_2_timer_b_keeps_bounding_after_1xx() {
    let mut tx = invite_retx(0);
    tx.stop_retx(); // 1xx at t=0
    assert_eq!(tx.poll(TIMEOUT_MS - 1), Fire::Idle);
    assert_eq!(tx.poll(TIMEOUT_MS), Fire::Timeout);
}

// =====================================================================
// Non-INVITE client transaction — RFC 3261 section 17.1.2.2
// =====================================================================

// RFC 3261 section 17.1.2.2 (Timer E): the first retransmission happens
// T1 after the initial request was sent.
#[test]
fn rfc3261_17_1_2_2_timer_e_first_fire_at_t1() {
    let t0 = 2_000;
    let mut tx = non_invite_retx(t0);
    assert_eq!(tx.poll(t0), Fire::Idle);
    assert_eq!(tx.poll(t0 + T1_MS - 1), Fire::Idle);
    assert_eq!(tx.poll(t0 + T1_MS), Fire::Retransmit);
}

// RFC 3261 section 17.1.2.2 (Timer E): "the timer MUST be set to
// MIN(2*Timer E, T2)" on each fire. Fire times from t0=0:
//   T1, 3*T1, 7*T1  (doubling phase: 500, 1500, 3500)
//   then T2 intervals: 7500, 11500, 15500, 19500, 23500, 27500, 31500.
#[test]
fn rfc3261_17_1_2_2_timer_e_doubles_then_caps_at_t2() {
    let mut tx = non_invite_retx(0);
    for &t in &[T1_MS, 3 * T1_MS, 7 * T1_MS] {
        assert_eq!(
            tx.poll(t),
            Fire::Retransmit,
            "RFC 3261 §17.1.2.2: Timer E must fire at {t} ms (doubling)",
        );
    }
    for &t in &[7_500, 11_500, 15_500, 19_500, 23_500, 27_500, 31_500] {
        assert_eq!(
            tx.poll(t),
            Fire::Retransmit,
            "RFC 3261 §17.1.2.2: Timer E must fire at {t} ms (capped at T2)",
        );
    }
}

// RFC 3261 section 17.1.2.2 (Timer E): while the transaction is alive,
// Timer E keeps firing every T2; Timer F (64*T1) terminates it.
#[test]
fn rfc3261_17_1_2_2_timer_e_continues_at_t2_until_timer_f() {
    let mut tx = non_invite_retx(0);
    for &t in &[
        T1_MS,
        3 * T1_MS,
        7 * T1_MS,
        7_500,
        11_500,
        15_500,
        19_500,
        23_500,
        27_500,
        31_500,
    ] {
        assert_eq!(tx.poll(t), Fire::Retransmit);
    }
    // Next Timer E fire would be at 35_500, past Timer F; timeout wins.
    assert_eq!(tx.poll(TIMEOUT_MS), Fire::Timeout);
}

// RFC 3261 section 17.1.2.2 (Timer E, Proceeding state): on receipt of a
// 1xx the client transaction enters Proceeding and "MUST set timer E to
// fire in T2 seconds" — Timer E does NOT stop.
//
// The crate's `stop_retx()` stops retransmissions entirely, which is the
// RFC rule for Timer A (INVITE, §17.1.1.2) but NOT for Timer E
// (non-INVITE, §17.1.2.2). This test fails against any implementation
// that models Proceeding for a non-INVITE transaction by stopping Timer E.
#[test]
fn rfc3261_17_1_2_2_timer_e_continues_at_t2_in_proceeding() {
    let mut tx = non_invite_retx(0);
    // Fire Timer E once to establish the cadence.
    assert_eq!(tx.poll(T1_MS), Fire::Retransmit);
    // 1xx arrives at T1_MS: per RFC 3261 §17.1.2.2, Timer E now fires in T2.
    tx.stop_retx();
    // Next Timer E fire: 500 + 4000 = 4500.
    assert_eq!(
        tx.poll(4_500),
        Fire::Retransmit,
        "RFC 3261 §17.1.2.2: Timer E must fire in T2 after 1xx (Proceeding)",
    );
    // And every T2 thereafter, while Timer F still runs.
    assert_eq!(tx.poll(8_500), Fire::Retransmit);
    assert_eq!(tx.poll(12_500), Fire::Retransmit);
}

// RFC 3261 section 17.1.2.2 (Timer F): Timer F fires at 64*T1 and
// terminates the transaction. Walk the RFC-correct Timer E schedule so
// that the test is independent of how Timer E is implemented.
#[test]
fn rfc3261_17_1_2_2_timer_f_fires_at_64_t1() {
    let mut tx = non_invite_retx(0);
    for &t in &[
        T1_MS,
        3 * T1_MS,
        7 * T1_MS,
        7_500,
        11_500,
        15_500,
        19_500,
        23_500,
        27_500,
        31_500,
    ] {
        assert_eq!(tx.poll(t), Fire::Retransmit);
    }
    assert_eq!(tx.poll(TIMEOUT_MS - 1), Fire::Idle);
    assert_eq!(tx.poll(TIMEOUT_MS), Fire::Timeout);
    assert!(tx.is_done());
}

// =====================================================================
// Behaviour shared by both transaction types (RFC 3261 section 17.1)
// =====================================================================

// RFC 3261 section 17.1.1.2 (Timer B) and section 17.1.2.2 (Timer F):
// once the absolute timeout has fired, the transaction is terminated and
// no further action is due.
#[test]
fn rfc3261_17_1_2_2_timeout_is_terminal() {
    let mut tx = non_invite_retx(0);
    assert_eq!(tx.poll(TIMEOUT_MS), Fire::Timeout);
    assert_eq!(tx.poll(TIMEOUT_MS + 1), Fire::Idle);
    assert_eq!(tx.poll(u64::MAX), Fire::Idle);
}

// RFC 3261 section 17.1.1.2 (final response terminates the transaction)
// and RFC 3261 section 17.1.2.2 (same): after `stop`, no timer may fire.
#[test]
fn rfc3261_17_1_2_2_stop_terminates_all_timers() {
    let mut tx = non_invite_retx(0);
    tx.stop();
    assert!(tx.is_done());
    assert_eq!(tx.deadline(), None);
    assert_eq!(tx.poll(T1_MS), Fire::Idle);
    assert_eq!(tx.poll(TIMEOUT_MS), Fire::Idle);
    assert_eq!(tx.poll(u64::MAX), Fire::Idle);
}

// RFC 3261 section 17.1.1.2 and section 17.1.2.2: the next scheduled
// event is the earlier of (a) the pending retransmission and (b) the
// absolute timeout. `deadline()` must report that time until the
// transaction finishes.
#[test]
fn rfc3261_17_1_2_2_deadline_tracks_next_event() {
    let t0 = 1_000;
    let mut tx = non_invite_retx(t0);
    assert_eq!(tx.deadline(), Some(t0 + T1_MS));
    tx.poll(t0 + T1_MS);
    assert_eq!(tx.deadline(), Some(t0 + 3 * T1_MS));
    tx.stop_retx();
    assert_eq!(tx.deadline(), Some(t0 + T1_MS + T2_MS));
    tx.stop();
    assert_eq!(tx.deadline(), None);
}
