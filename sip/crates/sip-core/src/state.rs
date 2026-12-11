//! Internal state records of the SIP core.

use sip_msg::Msg;
use sip_tx::Retx;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallState {
    Inviting,
    Connected,
}

/// What a client transaction is for; decides the timeout reaction.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TxKind {
    Register,
    Invite,
    Refer,
    Bye,
    Cancel,
}

/// A request that is retransmitted until answered (RFC 3261 section 17.1).
pub(crate) struct Tx {
    pub data: Vec<u8>,
    pub host: String,
    pub port: u16,
    pub timer: Retx,
    pub kind: TxKind,
    /// Serial of the owning call (0 for REGISTER).
    pub serial: u64,
}

#[derive(Clone, Copy)]
pub(crate) enum RegTimer {
    /// Refresh the binding before it expires (RFC 3261 section 10.2.4).
    Renew,
    /// Start over after a local or server failure.
    Restart,
}

/// One dialog / outgoing call (RFC 3261 section 12).
pub(crate) struct Call {
    pub serial: u64,
    pub state: CallState,
    /// Set by `end`: the call moved to the closed slot.
    pub ended: bool,
    pub id: String,
    pub ltag: String,
    pub branch: String,
    pub uri: String,
    pub from: String,
    pub to: Option<String>,
    pub target: String,
    pub auth: Option<String>,
    pub cseq: u32,
    pub invite_cseq: u32,
    pub rtp: i32,
    pub route: Vec<String>,
    /// In-dialog destination host/port (RFC 3261 section 12.2.1.1).
    pub dh: String,
    pub dp: u16,
    pub remote_cseq: u32,
    pub remote_method: Option<String>,
    pub ringing: bool,
    pub provisional: i32,
    pub notify_code: i32,
    pub tx: Option<Tx>,
    pub refer_cseq: u32,
    /// Deadline of the "no NOTIFY" guard after a 202 to REFER.
    pub refer_timer: Option<u64>,
}

/// Incoming INVITE remembered to answer a later CANCEL (RFC 3261 section 9.2).
pub(crate) struct IncomingInvite {
    pub req: Msg,
    pub host: String,
    pub port: u16,
    pub final_sent: bool,
}
