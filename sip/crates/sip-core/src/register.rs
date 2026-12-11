//! Registration (RFC 3261 section 10).

use sip_msg::{param, via_key, Msg};

use crate::core::SipCore;
use crate::state::{RegTimer, TxKind};

/// Retry delay after a network or server failure.
const RETRY_MS: u64 = 20_000;
/// Expiry we ask for (RFC 3261 section 10.2: `Expires` header).
const REQUESTED_EXPIRES: u32 = 120;

impl SipCore {
    /// Opens the socket, learns the local address and sends the first REGISTER.
    pub(crate) fn start_reg(&mut self) {
        self.cancel_reg();
        self.lport = self.transport.open();
        self.ip = if self.lport > 0 {
            self.transport.local_ip(&self.host, self.port)
        } else {
            None
        };
        let ip = match self.ip.clone() {
            Some(ip) => ip,
            None => {
                let e = self.transport.error();
                self.log(&format!(
                    "register failed: no network or server not found ({})",
                    e
                ));
                self.listener.on_register(503);
                self.reg_timer = Some((self.now + RETRY_MS, RegTimer::Restart));
                return;
            }
        };
        // RFC 3261 section 10.2: one Call-ID and From tag for all REGISTERs of a binding.
        self.reg_id = format!("{}@{}", self.id(), ip);
        self.reg_tag = self.id();
        self.reg_cseq = 0;
        self.do_register();
    }

    pub(crate) fn cancel_reg(&mut self) {
        self.reg_tx = None;
        self.reg_timer = None;
    }

    /// New REGISTER request with an incremented CSeq (RFC 3261 section 10.2).
    pub(crate) fn do_register(&mut self) {
        self.reg_cseq += 1;
        self.reg_auth = false;
        self.send_reg(None);
    }

    pub(crate) fn send_reg(&mut self, auth: Option<String>) {
        self.reg_tx = None;
        self.reg_branch = self.branch();
        let branch = self.reg_branch.clone();
        let msg = self.register_msg(&branch, REQUESTED_EXPIRES, auth.as_deref());
        let host = self.host.clone();
        self.reg_tx = Some(self.new_tx(&msg, &host, self.port, TxKind::Register, 0));
    }

    /// De-registration: `Expires: 0` (RFC 3261 section 10.2.2), sent once.
    pub(crate) fn send_unregister(&mut self) {
        if self.ip.is_none() || self.user.is_empty() || self.host.is_empty() {
            return;
        }
        self.reg_cseq += 1;
        let branch = self.branch();
        let msg = self.register_msg(&branch, 0, None);
        self.send_server(&msg);
    }

    /// Reaction to a response of our REGISTER.
    pub(crate) fn on_reg_resp(&mut self, m: &Msg) {
        if m.get("call-id") != Some(self.reg_id.as_str()) {
            return;
        }
        // RFC 3261 section 17.1.3: match by branch and sent-by of the top Via.
        let own = via_key(&self.via(&self.reg_branch));
        let got = m.get("via").and_then(via_key);
        if got.is_none() || got != own {
            return;
        }
        let c = m.status();
        if c < 200 {
            return;
        }
        self.reg_tx = None;
        if c == 401 || c == 407 {
            self.log(&format!("{} received", c));
            // RFC 3261 section 22.2: retry once with credentials.
            let auth = if self.reg_auth {
                None
            } else {
                let uri = format!("sip:{}", self.host);
                self.auth_header(m, "REGISTER", &uri)
            };
            let auth = match auth {
                Some(a) => a,
                None => {
                    self.reg_fail(c, "invalid login or password", false);
                    return;
                }
            };
            self.reg_auth = true;
            self.log("authorized");
            self.reg_cseq += 1;
            self.send_reg(Some(auth));
        } else if c < 300 {
            // RFC 3261 section 10.2.4: the granted expiry is in the Contact
            // `expires` parameter, else in the Expires header.
            let expires = m
                .get("contact")
                .and_then(|c| param(c, "expires"))
                .or_else(|| m.get("expires").map(|e| e.to_string()));
            let exp: i64 = expires.and_then(|e| e.trim().parse().ok()).unwrap_or(120);
            self.log(&format!("registered ok (expires={})", exp));
            self.listener.on_register(c);
            // Refresh at half of the lifetime, but not more often than every 20 s.
            let secs = (exp / 2).max(20) as u64;
            self.reg_timer = Some((self.now + secs * 1000, RegTimer::Renew));
        } else {
            self.reg_fail(c, &format!("{} {}", c, m.reason()), c >= 500);
        }
    }

    pub(crate) fn reg_fail(&mut self, code: i32, why: &str, retry: bool) {
        self.log(&format!("register failed: {}", why));
        self.listener.on_register(code);
        if retry {
            self.reg_timer = Some((self.now + RETRY_MS, RegTimer::Restart));
        }
    }
}

// crates/sip-core/src/register.rs — append
#[cfg(test)]
#[path = "../tests/register-test.rs"]
mod tests;
