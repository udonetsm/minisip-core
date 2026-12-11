//! Dispatch of incoming messages: responses by CSeq method, requests by
//! dialog (RFC 3261 section 12.2.2) and stray responses (section 13.2.2.4).

use sip_msg::{
    event_name, param, sipfrag_code, sipfrag_reason, split_host_port, uri as header_uri, via_key,
    via_key_from_data, Msg,
};

use crate::core::SipCore;
use crate::state::{Call, IncomingInvite};

const ALLOW: &str = "Allow: INVITE, ACK, CANCEL, BYE, NOTIFY, OPTIONS";

/// RFC 3261 section 12.2.2: a request belongs to the dialog when Call-ID and
/// both tags match (remote tag in From, local tag in To).
fn in_dialog(m: &Msg, k: &Call) -> bool {
    if m.get("call-id") != Some(k.id.as_str()) {
        return false;
    }
    let remote = match k.to.as_deref().and_then(|t| param(t, "tag")) {
        Some(t) => t,
        None => return false,
    };
    if m.get("from").and_then(|f| param(f, "tag")).as_deref() != Some(remote.as_str()) {
        return false;
    }
    m.get("to").and_then(|t| param(t, "tag")).as_deref() == Some(k.ltag.as_str())
}

impl SipCore {
    pub(crate) fn on_resp(&mut self, m: &Msg) {
        let method = m.cseq_method();
        match method {
            "REGISTER" => self.on_reg_resp(m),
            "INVITE" => self.on_invite_resp(m),
            "REFER" => self.on_refer_resp(m),
            _ if m.status() >= 200 => self.on_background_resp(m),
            _ => {}
        }
    }

    /// Final response to a BYE or CANCEL we sent (RFC 3261 section 17.1.2.2).
    fn on_background_resp(&mut self, m: &Msg) {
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
        match m.cseq_method() {
            "BYE" => self.listener.on_bye(m.status()),
            "CANCEL" => self.listener.on_cancel(m.status()),
            _ => {}
        }
    }

    /// Takes the dialog a request belongs to out of its slot.
    /// The flag tells whether it was the current call.
    fn take_dialog(&mut self, m: &Msg) -> (Option<Call>, bool) {
        if self.call.as_ref().map_or(false, |k| in_dialog(m, k)) {
            return (self.call.take(), true);
        }
        if self.closed_call.as_ref().map_or(false, |k| in_dialog(m, k)) {
            return (self.closed_call.take(), false);
        }
        (None, false)
    }

    pub(crate) fn on_req(&mut self, m: &Msg, h: &str, p: u16) {
        let (mut k, current) = self.take_dialog(m);
        self.on_req_in(m, h, p, &mut k, current);
        if let Some(k) = k {
            self.put_dialog(k, current);
        }
    }

    fn reply(&mut self, req: &Msg, code: u16, reason: &str, extra: &[String], h: &str, p: u16) {
        let r = self.response(req, code, reason, extra);
        self.send_raw(&r, h, p);
    }

    fn on_req_in(&mut self, m: &Msg, h: &str, p: u16, k: &mut Option<Call>, current: bool) {
        let method = m.method().to_string();
        // RFC 3261 section 8.2.1 / 20.16: request-line and CSeq must agree.
        if method != "ACK" && !method.eq_ignore_ascii_case(m.cseq_method()) {
            self.reply(m, 400, "Bad Request", &[], h, p);
            return;
        }
        // RFC 3261 section 12.2.2: in-dialog CSeq must not go backwards.
        if method != "ACK" && method != "CANCEL" {
            if let Some(kk) = k.as_mut() {
                let stale = m.cseq() < kk.remote_cseq
                    || (m.cseq() == kk.remote_cseq
                        && kk
                            .remote_method
                            .as_deref()
                            .map_or(false, |rm| !method.eq_ignore_ascii_case(rm)));
                if stale {
                    self.reply(m, 500, "Server Internal Error", &[], h, p);
                    return;
                }
                kk.remote_cseq = m.cseq();
                kk.remote_method = Some(method.clone());
            }
        }

        match method.as_str() {
            "INVITE" => {
                // Incoming calls are not supported: ring, remember for CANCEL.
                if let Some(key) = m.get("via").and_then(via_key) {
                    self.remember_incoming(
                        key,
                        IncomingInvite {
                            req: m.clone(),
                            host: h.to_string(),
                            port: p,
                            final_sent: false,
                        },
                    );
                }
                self.reply(m, 180, "Ringing", &[], h, p);
            }
            "ACK" => {
                // RFC 3261 section 17.2.1: the ACK ends the server transaction.
                if let Some(kk) = k.as_mut() {
                    kk.tx = None;
                }
            }
            "BYE" => {
                // RFC 3261 section 15.1.2.
                let kk = match k.as_mut() {
                    Some(kk) => kk,
                    None => {
                        self.reply(m, 481, "Call/Transaction Does Not Exist", &[], h, p);
                        return;
                    }
                };
                self.reply(m, 200, "OK", &[], h, p);
                if current {
                    self.end(kk);
                    self.listener.on_remote_bye(200);
                }
            }
            "CANCEL" => {
                // RFC 3261 section 9.2: 200 for the CANCEL, 487 for the INVITE.
                let key = m.get("via").and_then(via_key);
                let found = key.and_then(|key| {
                    self.incoming_touch(&key).map(|inv| {
                        let first = !inv.final_sent;
                        inv.final_sent = true;
                        (inv.req.clone(), inv.host.clone(), inv.port, first)
                    })
                });
                match found {
                    Some((req, ih, ip, first)) => {
                        if first {
                            self.reply(&req, 487, "Request Terminated", &[], &ih, ip);
                        }
                        self.reply(m, 200, "OK", &[], h, p);
                    }
                    None => self.reply(m, 481, "Call/Transaction Does Not Exist", &[], h, p),
                }
            }
            "OPTIONS" => {
                self.reply(m, 200, "OK", &[ALLOW.to_string()], h, p);
            }
            "NOTIFY" => {
                // RFC 6665 section 4.1 / RFC 3515 section 2.4.5.
                let kk = match k.as_mut() {
                    Some(kk) => kk,
                    None => {
                        self.reply(m, 481, "Call/Transaction Does Not Exist", &[], h, p);
                        return;
                    }
                };
                self.reply(m, 200, "OK", &[], h, p);
                let is_refer = m.get("event").map_or(false, |e| event_name(e) == "refer");
                if is_refer {
                    let code = sipfrag_code(&m.body);
                    if code >= 200 {
                        let reason = sipfrag_reason(&m.body);
                        self.on_refer_final(kk, code, &reason, current);
                    } else if code > 0 && current && kk.refer_cseq > 0 && code != kk.notify_code {
                        kk.notify_code = code;
                        self.listener.on_notify(code);
                    }
                }
            }
            _ => {
                // RFC 3261 section 8.2.1: unknown method -> 405 with Allow.
                self.reply(m, 405, "Method Not Allowed", &[ALLOW.to_string()], h, p);
            }
        }
    }

    /// Final response to an INVITE that is no longer current: acknowledge it
    /// so the server stops retransmitting (RFC 3261 section 17.1.1.3).
    pub(crate) fn stray(&mut self, m: &Msg) {
        let c = m.status();
        if c < 200 {
            return;
        }
        let vk = match m.get("via").and_then(via_key) {
            Some(v) => v,
            None => return,
        };
        if !self.sent_invites.contains(&vk) {
            return;
        }
        self.sent_invites.retain(|x| *x != vk);
        if c >= 300 {
            let ruri = match m.get("to").map(header_uri) {
                Some(u) => u,
                None => return,
            };
            let branch = m
                .get("via")
                .and_then(|v| param(v, "branch"))
                .unwrap_or_default();
            let h = vec![
                format!("Via: {}", self.via(&branch)),
                "Max-Forwards: 70".to_string(),
                format!("From: {}", m.get("from").unwrap_or("")),
                format!("To: {}", m.get("to").unwrap_or("")),
                format!("Call-ID: {}", m.get("call-id").unwrap_or("")),
                format!("CSeq: {} ACK", m.cseq()),
            ];
            let ack = sip_msg::build_message(&format!("ACK {} SIP/2.0", ruri), "", &h);
            self.send_server(&ack);
            return;
        }
        self.stray_2xx(m);
    }

    /// A 2xx from a forked or cancelled INVITE: ACK it and terminate that
    /// dialog with BYE (RFC 3261 section 13.2.2.4).
    pub(crate) fn stray_2xx(&mut self, m: &Msg) {
        let ruri = match m
            .get("contact")
            .map(header_uri)
            .or_else(|| m.get("to").map(header_uri))
        {
            Some(u) => u,
            None => return,
        };
        let mut rr = m.all("record-route").to_vec();
        rr.reverse();
        let dest = match rr.first() {
            Some(r) => header_uri(r),
            None => ruri.clone(),
        };
        let (mut th, mut tp) = (self.host.clone(), self.port);
        if dest.starts_with("sip:") {
            let (h, p) = split_host_port(&dest);
            th = h;
            tp = p;
        }
        let from = m.get("from").unwrap_or("").to_string();
        let to = m.get("to").unwrap_or("").to_string();
        let call_id = m.get("call-id").unwrap_or("").to_string();

        for (method, cseq) in [("ACK", m.cseq()), ("BYE", m.cseq() + 1)] {
            let b = self.branch();
            let mut h = vec![
                format!("Via: {}", self.via(&b)),
                "Max-Forwards: 70".to_string(),
            ];
            for r in &rr {
                h.push(format!("Route: {}", r));
            }
            h.push(format!("From: {}", from));
            h.push(format!("To: {}", to));
            h.push(format!("Call-ID: {}", call_id));
            h.push(format!("CSeq: {} {}", cseq, method));
            let msg = sip_msg::build_message(&format!("{} {} SIP/2.0", method, ruri), "", &h);
            self.send_raw(&msg, &th, tp);
        }
    }
}

#[cfg(test)]
#[path = "../tests/dialog-test.rs"]
mod tests;
