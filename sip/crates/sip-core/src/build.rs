//! Construction of outgoing requests and responses.

use sip_msg::{build_message, has_lr, param, uri as header_uri, Msg};

use crate::core::SipCore;
use crate::state::Call;

const UA: &str = "User-Agent: minisip";
const MAX_FORWARDS: &str = "Max-Forwards: 70";

impl SipCore {
    /// 64 random bits as 16 hex digits (tags, Call-ID local part, cnonce).
    pub(crate) fn id(&mut self) -> String {
        format!("{:016x}", self.rng.random_u64())
    }

    /// RFC 3261 section 8.1.1.7: a branch starts with the magic cookie
    /// `z9hG4bK`, the rest is random and unique per transaction.
    pub(crate) fn branch(&mut self) -> String {
        format!("z9hG4bK{}", self.id())
    }

    pub(crate) fn local_ip(&self) -> &str {
        self.ip.as_deref().unwrap_or("")
    }

    /// RFC 3261 section 20.42 plus RFC 3581 `rport` (reply to the source port).
    pub(crate) fn via(&self, branch: &str) -> String {
        format!(
            "SIP/2.0/UDP {}:{};branch={};rport",
            self.local_ip(),
            self.lport,
            branch
        )
    }

    /// RFC 3261 section 20.10: where the server reaches us directly.
    pub(crate) fn contact(&self) -> String {
        format!(
            "<sip:{}@{}:{};transport=udp>",
            self.user,
            self.local_ip(),
            self.lport
        )
    }

    /// Address of record of the account (RFC 3261 section 10).
    pub(crate) fn aor(&self) -> String {
        format!("<sip:{}@{}>", self.user, self.host)
    }

    /// Digest credentials header for a 401/407 challenge (RFC 3261 section 22.2).
    pub(crate) fn auth_header(&mut self, m: &Msg, method: &str, uri: &str) -> Option<String> {
        let proxy = m.status() == 407;
        let name = if proxy {
            "proxy-authenticate"
        } else {
            "www-authenticate"
        };
        for challenge in m.all(name) {
            let cnonce = self.id();
            if let Some(a) =
                sip_digest::answer(challenge, &self.user, &self.pass, method, uri, &cnonce)
            {
                let hdr = if proxy {
                    "Proxy-Authorization"
                } else {
                    "Authorization"
                };
                return Some(format!("{}: {}", hdr, a));
            }
        }
        None
    }

    /// REGISTER request (RFC 3261 section 10.2). `expires` 0 removes the binding.
    pub(crate) fn register_msg(
        &mut self,
        branch: &str,
        expires: u32,
        auth: Option<&str>,
    ) -> String {
        let aor = self.aor();
        let mut h = vec![
            format!("Via: {}", self.via(branch)),
            MAX_FORWARDS.to_string(),
            format!("From: {};tag={}", aor, self.reg_tag),
            format!("To: {}", aor),
            format!("Call-ID: {}", self.reg_id),
            format!("CSeq: {} REGISTER", self.reg_cseq),
            format!("Contact: {}", self.contact()),
            format!("Expires: {}", expires),
            UA.to_string(),
        ];
        if let Some(a) = auth {
            h.push(a.to_string());
        }
        build_message(&format!("REGISTER sip:{} SIP/2.0", self.host), "", &h)
    }

    /// INVITE with an SDP offer (RFC 3261 section 13.2.1, RFC 3264).
    pub(crate) fn invite(&mut self, k: &Call) -> String {
        let session = self.rng.random_u64() >> 32;
        let sdp = sdp_lite::make(session, self.local_ip(), k.rtp as u16, &[8, 0]);
        let mut h = vec![
            format!("Via: {}", self.via(&k.branch)),
            MAX_FORWARDS.to_string(),
            format!("From: {}", k.from),
            format!("To: <{}>", k.uri),
            format!("Call-ID: {}", k.id),
            format!("CSeq: {} INVITE", k.cseq),
            format!("Contact: {}", self.contact()),
            UA.to_string(),
        ];
        if let Some(a) = &k.auth {
            h.push(a.clone());
        }
        h.push("Content-Type: application/sdp".to_string());
        build_message(&format!("INVITE {} SIP/2.0", k.uri), &sdp, &h)
    }

    /// CANCEL: same Request-URI, Call-ID, From, To, CSeq number and top Via
    /// (branch) as the INVITE it cancels (RFC 3261 section 9.1).
    pub(crate) fn cancel_msg(&self, k: &Call) -> String {
        let h = vec![
            format!("Via: {}", self.via(&k.branch)),
            MAX_FORWARDS.to_string(),
            format!("From: {}", k.from),
            format!("To: <{}>", k.uri),
            format!("Call-ID: {}", k.id),
            format!("CSeq: {} CANCEL", k.cseq),
        ];
        build_message(&format!("CANCEL {} SIP/2.0", k.uri), "", &h)
    }

    /// In-dialog request skeleton: Via, Max-Forwards, Route set
    /// (RFC 3261 section 12.2.1.1).
    fn dialog_head(&mut self, k: &Call) -> Vec<String> {
        let b = self.branch();
        let mut h = vec![format!("Via: {}", self.via(&b)), MAX_FORWARDS.to_string()];
        add_routes(k, &mut h);
        h
    }

    /// BYE inside the dialog (RFC 3261 section 15.1.1).
    pub(crate) fn bye_msg(&mut self, k: &Call, cseq: u32) -> String {
        let mut h = self.dialog_head(k);
        h.push(format!("From: {}", k.from));
        h.push(format!("To: {}", k.to.as_deref().unwrap_or("")));
        h.push(format!("Call-ID: {}", k.id));
        h.push(format!("CSeq: {} BYE", cseq));
        h.push(UA.to_string());
        build_message(&format!("BYE {} SIP/2.0", req_uri(k)), "", &h)
    }

    /// ACK for a 2xx: a new transaction inside the dialog, CSeq number of the
    /// INVITE (RFC 3261 section 13.2.2.4).
    pub(crate) fn ack_2xx(&mut self, k: &Call) -> String {
        let mut h = self.dialog_head(k);
        h.push(format!("From: {}", k.from));
        h.push(format!("To: {}", k.to.as_deref().unwrap_or("")));
        h.push(format!("Call-ID: {}", k.id));
        h.push(format!("CSeq: {} ACK", k.invite_cseq));
        build_message(&format!("ACK {} SIP/2.0", req_uri(k)), "", &h)
    }

    /// ACK for a non-2xx final response: same Via branch, Request-URI, From,
    /// Call-ID and CSeq number as the INVITE, To from the response
    /// (RFC 3261 section 17.1.1.3).
    pub(crate) fn ack_fail(&self, k: &Call, resp: &Msg) -> String {
        let h = vec![
            format!("Via: {}", self.via(&k.branch)),
            MAX_FORWARDS.to_string(),
            format!("From: {}", k.from),
            format!("To: {}", resp.get("to").unwrap_or("")),
            format!("Call-ID: {}", k.id),
            format!("CSeq: {} ACK", k.cseq),
        ];
        build_message(&format!("ACK {} SIP/2.0", k.uri), "", &h)
    }

    /// REFER inside the dialog with a Refer-To target (RFC 3515 section 2.4.1).
    pub(crate) fn refer_msg(&mut self, k: &Call, target: &str) -> String {
        let mut h = self.dialog_head(k);
        h.push(format!("From: {}", k.from));
        h.push(format!("To: {}", k.to.as_deref().unwrap_or("")));
        h.push(format!("Call-ID: {}", k.id));
        h.push(format!("CSeq: {} REFER", k.refer_cseq));
        h.push(format!("Contact: {}", self.contact()));
        h.push(format!("Refer-To: <{}>", target));
        h.push(UA.to_string());
        build_message(&format!("REFER {} SIP/2.0", req_uri(k)), "", &h)
    }

    /// Response to a request: Via, From, To, Call-ID and CSeq are copied and a
    /// To tag is added to non-100 responses (RFC 3261 section 8.2.6).
    pub(crate) fn response(
        &mut self,
        req: &Msg,
        code: u16,
        reason: &str,
        extra: &[String],
    ) -> String {
        let mut h: Vec<String> = req
            .all("via")
            .iter()
            .map(|v| format!("Via: {}", v))
            .collect();
        h.push(format!("From: {}", req.get("from").unwrap_or("")));
        let mut to = req.get("to").unwrap_or("").to_string();
        if code > 100 && param(&to, "tag").is_none() {
            to.push_str(&format!(";tag={}", self.to_tag(req)));
        }
        h.push(format!("To: {}", to));
        h.push(format!("Call-ID: {}", req.get("call-id").unwrap_or("")));
        h.push(format!("CSeq: {}", req.get("cseq").unwrap_or("")));
        h.push(UA.to_string());
        h.extend(extra.iter().cloned());
        build_message(&format!("SIP/2.0 {} {}", code, reason), "", &h)
    }
    /// To tag for a response (RFC 3261 section 8.2.6.2): the same tag MUST be
    /// used for all responses to one request, so it is derived from the
    /// request identity (Call-ID, From tag, top Via branch) mixed with a
    /// per-UA random secret (RFC 3261 section 19.3: unpredictable tags).
    fn to_tag(&self, req: &Msg) -> String {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        self.reg_tag.hash(&mut h);
        req.get("call-id").unwrap_or("").hash(&mut h);
        req.get("from").unwrap_or("").hash(&mut h);
        req.all("via")
            .first()
            .map(|v| v.to_string())
            .unwrap_or_default()
            .hash(&mut h);
        format!("{:016x}", h.finish())
    }
}

/// Request-URI of an in-dialog request (RFC 3261 section 12.2.1.1): the first
/// route when it is a strict router, otherwise the remote target.
pub(crate) fn req_uri(k: &Call) -> String {
    match k.route.first() {
        Some(r) if !has_lr(r) => header_uri(r),
        _ => k.target.clone(),
    }
}

/// Route headers for an in-dialog request (RFC 3261 section 12.2.1.1).
/// Strict routing: the remote target is appended as the last Route.
pub(crate) fn add_routes(k: &Call, h: &mut Vec<String>) {
    match k.route.first() {
        None => {}
        Some(r) if has_lr(r) => {
            for r in &k.route {
                h.push(format!("Route: {}", r));
            }
        }
        Some(_) => {
            for r in &k.route[1..] {
                h.push(format!("Route: {}", r));
            }
            h.push(format!("Route: <{}>", k.target));
        }
    }
}

// crates/sip-core/src/build.rs — append
#[cfg(test)]
#[path = "../tests/build-test.rs"]
mod tests;
