//! `SipCore`: public API, packet dispatch and timer driving.

use std::collections::HashMap;

use sip_msg::{via_key, Msg};
use sip_tx::{Fire, Retx};

use crate::ports::{Listener, LogSink, MediaPort, NoListener, NoLog, Rng, Transport};
use crate::state::{Call, IncomingInvite, RegTimer, Tx, TxKind};

/// Maximum remembered branches / incoming INVITEs.
const KEEP: usize = 16;
/// How long a finished call still absorbs retransmitted in-dialog requests
/// (RFC 3261 section 17.2.3 / Timer J = 64*T1).
const CLOSED_CALL_MS: u64 = 32_000;

/// SIP user agent state machine. See the crate docs for the driving contract.
pub struct SipCore {
    pub(crate) transport: Box<dyn Transport>,
    pub(crate) media: Box<dyn MediaPort>,
    pub(crate) rng: Box<dyn Rng>,
    pub(crate) listener: Box<dyn Listener>,
    pub(crate) sink: Box<dyn LogSink>,
    /// Time of the call being processed (ms, monotonic).
    pub(crate) now: u64,

    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) user: String,
    pub(crate) pass: String,
    pub(crate) ip: Option<String>,
    pub(crate) lport: i32,

    pub(crate) reg_id: String,
    pub(crate) reg_tag: String,
    pub(crate) reg_branch: String,
    pub(crate) reg_cseq: u32,
    pub(crate) reg_auth: bool,
    pub(crate) reg_tx: Option<Tx>,
    pub(crate) reg_timer: Option<(u64, RegTimer)>,

    pub(crate) call: Option<Call>,
    pub(crate) closed_call: Option<Call>,
    pub(crate) closed_timer: Option<u64>,
    /// BYE / CANCEL / REFER transactions awaiting a final response.
    pub(crate) bg: HashMap<String, Tx>,
    /// Recently sent INVITE branches, for stray responses (RFC 3261 section 13.2.2.4).
    pub(crate) sent_invites: Vec<String>,
    /// Incoming INVITEs in least-recently-used order.
    pub(crate) incoming: Vec<(String, IncomingInvite)>,
    pub(crate) next_serial: u64,
}

impl SipCore {
    pub fn new(
        transport: Box<dyn Transport>,
        media: Box<dyn MediaPort>,
        rng: Box<dyn Rng>,
    ) -> Self {
        SipCore {
            transport,
            media,
            rng,
            listener: Box::new(NoListener),
            sink: Box::new(NoLog),
            now: 0,
            host: String::new(),
            port: 0,
            user: String::new(),
            pass: String::new(),
            ip: None,
            lport: 0,
            reg_id: String::new(),
            reg_tag: String::new(),
            reg_branch: String::new(),
            reg_cseq: 0,
            reg_auth: false,
            reg_tx: None,
            reg_timer: None,
            call: None,
            closed_call: None,
            closed_timer: None,
            bg: HashMap::new(),
            sent_invites: Vec::new(),
            incoming: Vec::new(),
            next_serial: 0,
        }
    }

    pub fn set_listener(&mut self, l: Box<dyn Listener>) {
        self.listener = l;
    }

    /// Replaces the debug log sink (default: discard).
    pub fn set_log_sink(&mut self, s: Box<dyn LogSink>) {
        self.sink = s;
    }

    // ---------------------------------------------------------------- commands

    /// Opens the socket and registers, then keeps the binding refreshed.
    pub fn register(&mut self, now: u64, host: &str, port: u16, user: &str, password: &str) {
        self.now = now;
        self.log(&format!("register {}:{} {}", host, port, user));
        self.host = host.to_string();
        self.port = port;
        self.user = user.to_string();
        self.pass = password.to_string();
        self.start_reg();
    }

    /// Removes the binding, ends a running call and closes the socket.
    pub fn unregister(&mut self, now: u64) {
        self.now = now;
        self.log("unregister");
        self.cancel_reg();
        // The call is ended first, while the socket is still open (the
        // original deferred this until after the socket was closed).
        self.hangup_current();
        self.send_unregister();
        self.transport.close();
        self.ip = None;
        self.lport = 0;
    }

    /// Starts an outgoing call (RFC 3261 section 13.2).
    pub fn call(&mut self, now: u64, number: &str) {
        self.now = now;
        self.start_call(number);
    }

    /// Blind transfer of the active call (RFC 3515).
    pub fn transfer(&mut self, now: u64, target: &str) {
        self.now = now;
        self.start_transfer(target);
    }

    /// CANCEL while ringing, BYE when connected (RFC 3261 section 9.1 / 15.1).
    pub fn hangup(&mut self, now: u64) {
        self.now = now;
        self.hangup_current();
    }

    // ------------------------------------------------------------------- input

    /// Feeds one received datagram.
    pub fn on_packet(&mut self, now: u64, data: &[u8], host: &str, port: u16) {
        self.now = now;
        let m = match Msg::parse(data) {
            Some(m) => m,
            None => return,
        };
        if m.is_response() {
            self.on_resp(&m);
        } else {
            self.on_req(&m, host, port);
        }
    }

    /// Runs every timer that is due at `now`.
    pub fn poll(&mut self, now: u64) {
        self.now = now;
        self.poll_register_tx();
        self.poll_invite_tx();
        self.poll_background();

        if let Some((at, kind)) = self.reg_timer {
            if now >= at {
                self.reg_timer = None;
                match kind {
                    RegTimer::Renew => self.do_register(),
                    RegTimer::Restart => self.start_reg(),
                }
            }
        }
        if self.closed_timer.map_or(false, |t| now >= t) {
            self.closed_call = None;
            self.closed_timer = None;
        }
        self.poll_refer_timer();
    }

    /// Earliest absolute time (ms) at which [`SipCore::poll`] has work.
    pub fn next_deadline(&self) -> Option<u64> {
        let mut best: Option<u64> = None;
        let mut take = |d: Option<u64>| {
            if let Some(d) = d {
                best = Some(best.map_or(d, |b| b.min(d)));
            }
        };
        take(self.reg_tx.as_ref().and_then(|t| t.timer.deadline()));
        take(self.reg_timer.map(|(t, _)| t));
        take(self.closed_timer);
        if let Some(k) = &self.call {
            take(k.tx.as_ref().and_then(|t| t.timer.deadline()));
            take(k.refer_timer);
        }
        for t in self.bg.values() {
            take(t.timer.deadline());
        }
        best
    }

    // --------------------------------------------------------------- internals

    pub(crate) fn log(&mut self, s: &str) {
        self.sink.log(s);
    }

    pub(crate) fn send_raw(&mut self, m: &str, host: &str, port: u16) {
        self.transport.send(m.as_bytes(), host, port);
    }

    /// Sends to the configured server.
    pub(crate) fn send_server(&mut self, m: &str) {
        self.transport.send(m.as_bytes(), &self.host, self.port);
    }

    /// Sends a request once and starts its retransmission timers
    /// (RFC 3261 section 17.1.1.2 / 17.1.2.2).
    pub(crate) fn new_tx(
        &mut self,
        msg: &str,
        host: &str,
        port: u16,
        kind: TxKind,
        serial: u64,
    ) -> Tx {
        let tx = Tx {
            data: msg.as_bytes().to_vec(),
            host: host.to_string(),
            port,
            timer: Retx::start(self.now),
            kind,
            serial,
        };
        self.transport.send(&tx.data, &tx.host, tx.port);
        tx
    }

    /// Registers a background transaction (BYE, CANCEL, REFER) under `key`.
    pub(crate) fn reliable(
        &mut self,
        msg: &str,
        key: String,
        host: &str,
        port: u16,
        kind: TxKind,
        serial: u64,
    ) {
        let tx = self.new_tx(msg, host, port, kind, serial);
        self.bg.insert(key, tx);
    }

    pub(crate) fn new_serial(&mut self) -> u64 {
        self.next_serial += 1;
        self.next_serial
    }

    /// Remembers an INVITE branch so its late responses can be handled.
    pub(crate) fn track_invite(&mut self, branch: &str) {
        if let Some(vk) = via_key(&self.via(branch)) {
            if self.sent_invites.len() >= KEEP {
                self.sent_invites.remove(0);
            }
            if !self.sent_invites.contains(&vk) {
                self.sent_invites.push(vk);
            }
        }
    }

    pub(crate) fn forget_invite(&mut self, branch: &str) {
        if let Some(vk) = via_key(&self.via(branch)) {
            self.sent_invites.retain(|x| *x != vk);
        }
    }

    /// Stores an incoming INVITE; the map is bounded and least-recently-used.
    pub(crate) fn remember_incoming(&mut self, key: String, inv: IncomingInvite) {
        self.incoming.retain(|(k, _)| *k != key);
        self.incoming.push((key, inv));
        while self.incoming.len() > KEEP {
            self.incoming.remove(0);
        }
    }

    /// Looks an incoming INVITE up and marks it most recently used.
    pub(crate) fn incoming_touch(&mut self, key: &str) -> Option<&mut IncomingInvite> {
        let pos = self.incoming.iter().position(|(k, _)| k == key)?;
        let e = self.incoming.remove(pos);
        self.incoming.push(e);
        self.incoming.last_mut().map(|(_, v)| v)
    }

    /// Moves a finished call to the closed slot for a short grace period.
    pub(crate) fn end(&mut self, k: &mut Call) {
        if k.ended {
            return;
        }
        k.ended = true;
        self.closed_timer = Some(self.now + CLOSED_CALL_MS);
        k.tx = None;
        k.refer_timer = None;
        self.media.stop();
    }

    /// Ends the call and reports the INVITE result code.
    pub(crate) fn fail_invite(&mut self, k: &mut Call, code: i32, why: &str) {
        if k.ended {
            return;
        }
        self.log(&format!("call failed: {}", why));
        self.end(k);
        self.listener.on_invite(code);
    }

    /// Puts a call taken out for processing back into its slot.
    pub(crate) fn restore(&mut self, k: Call) {
        self.put_dialog(k, true);
    }

    pub(crate) fn put_dialog(&mut self, k: Call, current: bool) {
        if current && !k.ended {
            self.call = Some(k);
        } else {
            self.closed_call = Some(k);
        }
    }

    // ------------------------------------------------------------------ timers

    fn poll_register_tx(&mut self) {
        let now = self.now;
        let fire = match self.reg_tx.as_mut() {
            Some(tx) => {
                let f = tx.timer.poll(now);
                if f == Fire::Retransmit {
                    self.transport.send(&tx.data, &tx.host, tx.port);
                }
                f
            }
            None => Fire::Idle,
        };
        if fire == Fire::Timeout {
            self.reg_tx = None;
            self.reg_fail(408, "server not responding", true);
        }
    }

    fn poll_invite_tx(&mut self) {
        let now = self.now;
        let mut timed_out: Option<u64> = None;
        if let Some(k) = self.call.as_mut() {
            if let Some(tx) = k.tx.as_mut() {
                match tx.timer.poll(now) {
                    Fire::Retransmit => self.transport.send(&tx.data, &tx.host, tx.port),
                    Fire::Timeout => timed_out = Some(k.serial),
                    Fire::Idle => {}
                }
            }
        }
        if timed_out.is_some() {
            if let Some(mut k) = self.call.take() {
                self.fail_invite(&mut k, 408, "no answer");
                self.restore(k);
            }
        }
    }

    fn poll_background(&mut self) {
        let now = self.now;
        let keys: Vec<String> = self.bg.keys().cloned().collect();
        for key in keys {
            let (fire, kind, serial) = match self.bg.get_mut(&key) {
                Some(tx) => {
                    let f = tx.timer.poll(now);
                    if f == Fire::Retransmit {
                        self.transport.send(&tx.data, &tx.host, tx.port);
                    }
                    (f, tx.kind, tx.serial)
                }
                None => continue,
            };
            if fire == Fire::Timeout {
                self.bg.remove(&key);
                match kind {
                    TxKind::Bye => self.listener.on_bye(408),
                    TxKind::Cancel => self.listener.on_cancel(408),
                    TxKind::Refer => {
                        self.log("transfer: no response");
                        if let Some(k) = self.call.as_mut() {
                            if k.serial == serial {
                                k.refer_cseq = 0;
                                self.listener.on_refer(408);
                            }
                        }
                    }
                    TxKind::Register | TxKind::Invite => {}
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "../tests/core-test.rs"]
mod tests;
