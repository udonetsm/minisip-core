//! Interfaces the SIP core needs from its environment.
//!
//! The core uses only these traits and plain types (`&str`, `&[u8]`, integers),
//! so any platform (Windows, Linux, Android, iOS) can plug in its own socket,
//! media engine and entropy source.

/// UDP signalling socket (RFC 3261 section 18, transport layer).
pub trait Transport {
    /// Opens (or re-opens) a socket on an ephemeral port. Returns the local
    /// port, or a value `<= 0` when no network is available.
    fn open(&mut self) -> i32;
    /// Local address the OS would use to reach `host:port`; `None` when the
    /// host is unreachable (RFC 3261 section 18.2.1: Via sent-by address).
    fn local_ip(&mut self, host: &str, port: u16) -> Option<String>;
    /// Last socket error, for diagnostics only.
    fn error(&mut self) -> String;
    /// Sends one datagram.
    fn send(&mut self, data: &[u8], host: &str, port: u16);
    /// Closes the socket.
    fn close(&mut self);
}

/// RTP media endpoint controlled by the signalling layer.
pub trait MediaPort {
    /// Reserves a local RTP port; negative when none is free.
    fn open(&mut self) -> i32;
    /// Starts media towards the remote endpoint (RFC 3264 answer). Payload
    /// type is 0 (PCMU) or 8 (PCMA). Returns false when it cannot start.
    fn start(&mut self, ip: &str, port: u16, payload_type: u8) -> bool;
    /// Stops media.
    fn stop(&mut self);
}

/// Source of unpredictable numbers for tags, branches, Call-IDs and cnonce
/// (RFC 3261 section 8.1.1.7, 19.3 require globally unique random values).
pub trait Rng {
    fn random_u64(&mut self) -> u64;
}

/// Debug log sink. Credentials are never passed to it.
pub trait LogSink {
    fn log(&mut self, line: &str);
}

/// Events for the application. All methods have empty defaults.
pub trait Listener {
    /// Final REGISTER status code (or 503/408 for local failures).
    fn on_register(&mut self, _code: i32) {}
    /// Status code of the current outgoing INVITE (provisional or final).
    fn on_invite(&mut self, _code: i32) {}
    /// Final status of a BYE sent by this client.
    fn on_bye(&mut self, _code: i32) {}
    /// The remote party ended the call; code is the response sent to its BYE.
    fn on_remote_bye(&mut self, _code: i32) {}
    /// Final status of a CANCEL sent by this client.
    fn on_cancel(&mut self, _code: i32) {}
    /// Final REFER status (RFC 3515 section 2.4.2).
    fn on_refer(&mut self, _code: i32) {}
    /// Transfer progress from the NOTIFY sipfrag body (RFC 3515 section 2.4.5).
    /// A final code (200 and above) also means that the call has ended.
    fn on_notify(&mut self, _code: i32) {}
}

pub(crate) struct NoLog;
impl LogSink for NoLog {
    fn log(&mut self, _line: &str) {}
}

pub(crate) struct NoListener;
impl Listener for NoListener {}
