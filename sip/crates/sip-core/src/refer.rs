//! Blind call transfer: REFER and its implicit subscription (RFC 3515).

use sip_msg::{via_key, via_key_from_data, Msg};

use crate::core::SipCore;
use crate::state::{Call, CallState, TxKind};

/// RFC 3515 section 2.4.5 / Timer B: how long we wait for the final NOTIFY.
const NOTIFY_WAIT_MS: u64 = 32_000;

impl SipCore {
    pub(crate) fn start_transfer(&mut self, target: &str) {
        let mut k = match self.call.take() {
            Some(k) => k,
            None => {
                self.log("transfer: no active call");
                return;
            }
        };
        self.transfer_in(&mut k, target);
        self.restore(k);
    }

    /// RFC 3515 section 2.4.1: REFER with a Refer-To in the existing dialog.
    fn transfer_in(&mut self, k: &mut Call, target: &str) {
        if k.state != CallState::Connected {
            self.log("transfer: no active call");
            return;
        }
        if k.refer_cseq > 0 {
            self.log("transfer already in progress");
            return;
        }
        let t = target.trim();
        if t.is_empty() {
            return;
        }
        let uri = if t.starts_with("sip:") {
            t.to_string()
        } else if t.contains('@') {
            format!("sip:{}", t)
        } else {
            format!("sip:{}@{}", t, self.host)
        };
        k.cseq += 1;
        k.refer_cseq = k.cseq;
        k.notify_code = 0;
        self.log(&format!("REFER → {}", uri));
        let msg = self.refer_msg(k, &uri);
        let key = format!("{}|{}|REFER", k.id, k.refer_cseq);
        let (h, p) = (k.dh.clone(), k.dp);
        self.reliable(&msg, key, &h, p, TxKind::Refer, k.serial);
    }

    /// Response to our REFER; 202 starts the wait for NOTIFY
    /// (RFC 3515 section 2.4.2).
    pub(crate) fn on_refer_resp(&mut self, m: &Msg) {
        let relevant = self.call.as_ref().map_or(false, |k| {
            m.get("call-id") == Some(k.id.as_str()) && k.refer_cseq == m.cseq()
        });
        if !relevant {
            return;
        }
        let c = m.status();
        if c < 200 {
            return;
        }
        let key = m.key();
        let matches = match self.bg.get(&key) {
            Some(t) => {
                let req = via_key_from_data(&t.data);
                req.is_none() || req == m.get("via").and_then(via_key)
            }
            None => return,
        };
        if !matches {
            return;
        }
        if let Some(mut t) = self.bg.remove(&key) {
            t.timer.stop();
        }
        if c >= 300 {
            self.log(&format!("transfer failed: {} {}", c, m.reason()));
            if let Some(k) = self.call.as_mut() {
                k.refer_cseq = 0;
            }
            self.listener.on_refer(c);
            return;
        }
        self.log("202 Accepted");
        if let Some(k) = self.call.as_mut() {
            k.refer_timer = Some(self.now + NOTIFY_WAIT_MS);
        }
        self.listener.on_refer(c);
    }

    /// Final NOTIFY (or its absence): the transfer is over, so is this call.
    /// `current` is false for a call already moved to the closed slot.
    pub(crate) fn on_refer_final(&mut self, k: &mut Call, code: i32, reason: &str, current: bool) {
        if k.refer_cseq == 0 {
            return;
        }
        k.refer_cseq = 0;
        k.refer_timer = None;
        if !current {
            return;
        }
        let line = if code < 300 {
            "transferred".to_string()
        } else {
            format!("transfer failed: {} {}", code, reason)
        };
        self.log(&line);
        self.bye(k);
        self.end(k);
        self.listener.on_notify(code);
    }

    /// Fires the "no NOTIFY" guard when it is due.
    pub(crate) fn poll_refer_timer(&mut self) {
        let now = self.now;
        let due = self
            .call
            .as_ref()
            .and_then(|k| k.refer_timer)
            .map_or(false, |t| now >= t);
        if !due {
            return;
        }
        if let Some(mut k) = self.call.take() {
            k.refer_timer = None;
            if k.refer_cseq != 0 {
                self.log("transfer: no NOTIFY");
                self.on_refer_final(&mut k, 408, "no notify", true);
            }
            self.restore(k);
        }
    }
}
// crates/sip-core/src/refer.rs — append
#[cfg(test)]
#[path = "../tests/refer-test.rs"]
mod tests;
