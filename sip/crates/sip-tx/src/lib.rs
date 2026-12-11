//! Client transaction retransmission timers.
//!
//! RFC 3261 section 17.1 defines the client transaction state machine.
//! INVITE client transactions use Timer A (retransmission) and Timer B
//! (timeout), see RFC 3261 section 17.1.1.2. Non-INVITE client transactions
//! use Timer E (retransmission) and Timer F (timeout), see RFC 3261
//! section 17.1.2.2. Both share the same schedule over an unreliable
//! transport:
//!
//! * first retransmission after T1,
//! * each subsequent interval doubled, capped at T2,
//! * the absolute transaction timeout is 64*T1.
//!
//! The numeric values are listed in RFC 3261 Appendix A (Table of Timer
//! Values): T1 = 500 ms, T2 = 4 s, Timer B / Timer F = 64*T1.
//!
//! Responsibility: decide *when* a request must be sent again and when the
//! transaction times out. The crate has no clock, no threads and no sockets:
//! the owner passes the current time in milliseconds to [`Retx::poll`] and
//! sleeps until [`Retx::deadline`].

/// RFC 3261 Appendix A (Table of Timer Values): T1 = 500 ms, the initial
/// retransmission interval and the round-trip time estimate. Used as the
/// initial value for Timer A (RFC 3261 section 17.1.1.2) and Timer E
/// (RFC 3261 section 17.1.2.2).
pub const T1_MS: u64 = 500;

/// RFC 3261 Appendix A (Table of Timer Values): T2 = 4000 ms, the maximum
/// retransmission interval. Timer A (RFC 3261 section 17.1.1.2) and Timer E
/// (RFC 3261 section 17.1.2.2) cap the doubled interval at this value.
pub const T2_MS: u64 = 4000;

/// RFC 3261 section 17.1.1.2 (Timer B) and RFC 3261 section 17.1.2.2
/// (Timer F): both timers fire 64*T1 after the initial transmission,
/// which is 32000 ms with the default T1 from RFC 3261 Appendix A.
pub const TIMEOUT_MS: u64 = 64 * T1_MS;

/// What the owner has to do after a [`Retx::poll`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fire {
    /// Nothing is due.
    Idle,
    /// Send the request again (Timer A / Timer E).
    Retransmit,
    /// The transaction timed out (Timer B / Timer F).
    Timeout,
}

/// Type of client transaction according to RFC 3261 section 17.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxType {
    Invite,
    NonInvite,
}

/// Retransmission state of one client transaction over an unreliable transport.
#[derive(Clone, Debug)]
pub struct Retx {
    kind: TxType,
    next_retx: Option<u64>,
    timeout_at: u64,
    delay: u64,
    last_now: u64,
    done: bool,
}

impl Retx {
    /// Starts timers for an INVITE client transaction (RFC 3261 §17.1.1.2).
    /// Timer A doubles without a T2 cap.
    pub fn start_invite(now: u64) -> Self {
        Retx {
            kind: TxType::Invite,
            next_retx: Some(now + T1_MS),
            timeout_at: now + TIMEOUT_MS,
            delay: T1_MS,
            last_now: now,
            done: false,
        }
    }

    /// Starts timers for a non-INVITE client transaction (RFC 3261 §17.1.2.2).
    /// Timer E doubles up to T2 cap.
    pub fn start_non_invite(now: u64) -> Self {
        Retx {
            kind: TxType::NonInvite,
            next_retx: Some(now + T1_MS),
            timeout_at: now + TIMEOUT_MS,
            delay: T1_MS,
            last_now: now,
            done: false,
        }
    }

    /// Retransmission timers for client transaction (defaults to INVITE).
    pub fn start(now: u64) -> Self {
        Self::start_invite(now)
    }

    /// Stops all timers (final response received or transaction abandoned).
    pub fn stop(&mut self) {
        self.done = true;
        self.next_retx = None;
    }

    /// Stops retransmissions.
    pub fn stop_retx(&mut self) {
        match self.kind {
            TxType::Invite => {
                self.next_retx = None;
            }
            TxType::NonInvite => {
                self.delay = T2_MS;
                self.next_retx = Some(self.last_now + T2_MS);
            }
        }
    }

    /// True after [`Retx::stop`] or a [`Fire::Timeout`].
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Absolute time (ms) of the next event, `None` when finished.
    pub fn deadline(&self) -> Option<u64> {
        if self.done {
            return None;
        }
        Some(match self.next_retx {
            Some(r) => r.min(self.timeout_at),
            None => self.timeout_at,
        })
    }

    /// Advances the timers to `now` and reports the single due action.
    pub fn poll(&mut self, now: u64) -> Fire {
        if self.done {
            return Fire::Idle;
        }
        self.last_now = now;
        if now >= self.timeout_at {
            self.done = true;
            return Fire::Timeout;
        }
        if let Some(r) = self.next_retx {
            if now >= r {
                match self.kind {
                    TxType::Invite => {
                        self.delay *= 2;
                    }
                    TxType::NonInvite => {
                        self.delay = (self.delay * 2).min(T2_MS);
                    }
                }
                self.next_retx = Some(now + self.delay);
                return Fire::Retransmit;
            }
        }
        Fire::Idle
    }
}
