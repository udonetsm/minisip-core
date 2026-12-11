//! SIP user-agent core over UDP: registration, outgoing call, hang-up and
//! blind transfer.
//!
//! Responsibility: the SIP *protocol logic* only. The crate owns no socket,
//! no thread and no clock. Everything outside the protocol is reached through
//! the traits in [`ports`], and the owner drives the machine:
//!
//! * [`SipCore::on_packet`] - a datagram arrived,
//! * [`SipCore::poll`] - the time returned by [`SipCore::next_deadline`] came,
//! * [`SipCore::register`], [`SipCore::call`], [`SipCore::transfer`],
//!   [`SipCore::hangup`] - user commands.
//!
//! All times are caller supplied monotonic milliseconds. All calls must be
//! serialised by the owner (the machine is not re-entrant): listener
//! callbacks must not call back into the same `SipCore` synchronously.

mod build;
mod core;
mod dialog;
mod invite;
mod refer;
mod register;
mod state;

pub mod ports;

pub use crate::core::SipCore;
pub use ports::{Listener, LogSink, MediaPort, Rng, Transport};
