//! Outgoing call: INVITE client transaction, CANCEL, BYE
//! (RFC 3261 sections 13, 9, 15, 17.1.1).

use sip_msg::{param, split_host_port, uri as header_uri, via_key, Msg};

use crate::core::SipCore;
use crate::state::{Call, CallState, TxKind};

impl SipCore {
    /// RFC 3261 section 13.2.1: create the dialog state and send the INVITE.
    pub(crate) fn start_call(&mut self, number: &str) {
        self.log(&format!("INVITE → {}", number.trim()));
        if self.call.is_some() {
            return;
        }
        let ip = match self.ip.clone() {
            Some(ip) => ip,
            None => {
                self.log("call failed: no network");
                self.listener.on_invite(503);
                return;
            }
        };
        // '#' must be escaped inside a SIP URI (RFC 3261 section 19.1.2).
        let n = number.trim().replace('#', "%23");
        let rtp = self.media.open();
        if rtp < 0 {
            self.log("call failed: no free RTP port");
            self.listener.on_invite(500);
            return;
        }
        let ltag = self.id();
        let k = Call {
            serial: self.new_serial(),
            state: CallState::Inviting,
            ended: false,
            id: format!("{}@{}", self.id(), ip),
            from: format!("<sip:{}@{}>;tag={}", self.user, self.host, ltag),
            ltag,
            branch: self.branch(),
            uri: if n.starts_with("sip:") {
                n
            } else if n.contains('@') {
                format!("sip:{}", n)
            } else {
                format!("sip:{}@{}", n, self.host)
            },
            to: None,
            target: String::new(),
            auth: None,
            cseq: 1,
            invite_cseq: 1,
            rtp,
            route: Vec::new(),
            dh: self.host.clone(),
            dp: self.port,
            remote_cseq: 0,
            remote_method: None,
            ringing: false,
            provisional: 0,
            notify_code: 0,
            tx: None,
            refer_cseq: 0,
            refer_timer: None,
        };
        self.track_invite(&k.branch);
        self.send_invite(k);
    }

    /// Sends (or re-sends after authentication) the INVITE and stores the call.
    fn send_invite(&mut self, mut k: Call) {
        let msg = self.invite(&k);
        let host = self.host.clone();
        k.tx = Some(self.new_tx(&msg, &host, self.port, TxKind::Invite, k.serial));
        self.call = Some(k);
    }

    /// CANCEL while ringing, BYE when connected, then the call is closed.
    pub(crate) fn hangup_current(&mut self) {
        if let Some(mut k) = self.call.take() {
            if k.state == CallState::Connected {
                self.bye(&mut k);
            } else {
                self.cancel(&mut k);
            }
            self.end(&mut k);
            self.restore(k);
        }
    }

    /// RFC 3261 section 9.1: CANCEL goes to the same next hop as the INVITE.
    fn cancel(&mut self, k: &mut Call) {
        self.log("CANCEL");
        let msg = self.cancel_msg(k);
        let key = format!("{}|{}|CANCEL", k.id, k.cseq);
        let (h, p) = (k.dh.clone(), k.dp);
        self.reliable(&msg, key, &h, p, TxKind::Cancel, k.serial);
    }

    /// RFC 3261 section 15.1.1: BYE is a new in-dialog transaction.
    pub(crate) fn bye(&mut self, k: &mut Call) {
        k.cseq += 1;
        let n = k.cseq;
        self.log("BYE");
        let msg = self.bye_msg(k, n);
        let key = format!("{}|{}|BYE", k.id, n);
        let (h, p) = (k.dh.clone(), k.dp);
        self.reliable(&msg, key, &h, p, TxKind::Bye, k.serial);
    }

    /// RFC 3261 section 12.2.1.1 / 18.1: in-dialog requests go to the top
    /// route, or to the remote target when there is no route set.
    pub(crate) fn update_dest(&mut self, k: &mut Call) {
        let r = k.route.first().cloned().unwrap_or_else(|| k.target.clone());
        let u = header_uri(&r);
        if !u.starts_with("sip:") {
            return;
        }
        let (h, p) = split_host_port(&u);
        k.dh = h;
        k.dp = p;
    }

    /// Response to an INVITE we sent (RFC 3261 section 13.2.2).
    pub(crate) fn on_invite_resp(&mut self, m: &Msg) {
        let mine = self.call.as_ref().map_or(false, |k| {
            m.get("call-id") == Some(k.id.as_str())
                && k.invite_cseq == m.cseq()
                && m.cseq_method().eq_ignore_ascii_case("INVITE")
        });
        if !mine {
            self.stray(m);
            return;
        }
        if let Some(mut k) = self.call.take() {
            self.handle_invite_resp(&mut k, m);
            self.restore(k);
        }
    }

    fn handle_invite_resp(&mut self, k: &mut Call, m: &Msg) {
        let c = m.status();
        // RFC 3261 section 17.1.3: branch + sent-by of the top Via.
        let got = m.get("via").and_then(via_key);
        if got.is_none() || got != via_key(&self.via(&k.branch)) {
            return;
        }

        if c < 200 {
            // RFC 3261 section 17.1.1.2: a provisional response stops Timer A.
            if let Some(tx) = k.tx.as_mut() {
                tx.timer.stop_retx();
            }
            if c == 100 {
                self.log("100 Trying");
            }
            if (c == 180 || c == 183) && !k.ringing {
                k.ringing = true;
                self.log(&format!("{} Ringing", c));
                // Early media (RFC 3261 section 13.2.1): start it when SDP is present.
                if let Some(ep) = sdp_lite::parse(&m.body) {
                    self.media.start(&ep.ip, ep.port, ep.payload_type);
                }
            }
            if c != k.provisional {
                k.provisional = c;
                self.listener.on_invite(c);
            }
            return;
        }

        if k.state == CallState::Connected {
            // RFC 3261 section 13.2.2.4: every retransmitted 2xx is acknowledged again.
            if c < 300 {
                let known = k.to.as_deref().and_then(|t| param(t, "tag"));
                let got = m.get("to").and_then(|t| param(t, "tag"));
                if known.is_some() && known == got {
                    let ack = self.ack_2xx(k);
                    let (h, p) = (k.dh.clone(), k.dp);
                    self.send_raw(&ack, &h, p);
                } else {
                    // Another fork answered (RFC 3261 section 13.2.2.4).
                    self.stray_2xx(m);
                }
            }
            return;
        }

        if let Some(tx) = k.tx.as_mut() {
            tx.timer.stop();
        }
        if c == 401 || c == 407 {
            // The 4xx is acknowledged first (RFC 3261 section 17.1.1.3), then
            // the INVITE is repeated once with credentials (section 22.2).
            let ack = self.ack_fail(k, m);
            self.send_server(&ack);
            let auth = if k.auth.is_some() {
                None
            } else {
                let uri = k.uri.clone();
                self.auth_header(m, "INVITE", &uri)
            };
            let auth = match auth {
                Some(a) => a,
                None => {
                    self.fail_invite(k, c, "authentication error");
                    return;
                }
            };
            k.auth = Some(auth);
            k.cseq += 1;
            k.invite_cseq = k.cseq;
            k.branch = self.branch();
            self.track_invite(&k.branch);
            let msg = self.invite(k);
            let host = self.host.clone();
            k.tx = Some(self.new_tx(&msg, &host, self.port, TxKind::Invite, k.serial));
        } else if c >= 300 {
            self.forget_invite(&k.branch);
            let ack = self.ack_fail(k, m);
            self.send_server(&ack);
            self.fail_invite(k, c, &format!("{} {}", c, m.reason()));
        } else {
            self.forget_invite(&k.branch);
            // RFC 3261 section 12.1.2: dialog state from the 2xx.
            k.to = m.get("to").map(|s| s.to_string());
            k.target = m
                .get("contact")
                .map(header_uri)
                .unwrap_or_else(|| k.uri.clone());
            // Route set = Record-Route in reverse order for the caller.
            let mut rr = m.all("record-route").to_vec();
            rr.reverse();
            k.route = rr;
            self.update_dest(k);
            let ack = self.ack_2xx(k);
            let (h, p) = (k.dh.clone(), k.dp);
            self.send_raw(&ack, &h, p);
            self.log("200 OK");
            self.log("ACK");
            let started = match sdp_lite::parse(&m.body) {
                Some(ep) => self.media.start(&ep.ip, ep.port, ep.payload_type),
                None => false,
            };
            if !started {
                self.bye(k);
                self.fail_invite(k, 488, "media error");
                return;
            }
            k.state = CallState::Connected;
            self.listener.on_invite(c);
        }
    }
}

// crates/sip-core/src/invite.rs — append
#[cfg(test)]
#[path = "../tests/invite-test.rs"]
mod tests;
