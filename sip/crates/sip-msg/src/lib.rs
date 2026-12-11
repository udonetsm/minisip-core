//! SIP message toolkit (RFC 3261): parse, inspect and serialise messages.
//!
//! Responsibility: text <-> structure conversion of SIP messages and of the
//! small value grammars carried inside headers. No I/O, no state, no
//! dependencies, so the crate can be reused on any platform.

mod build;
mod header;
mod message;
mod sipfrag;
mod uri;
mod via;

pub use build::message as build_message;
pub use header::{event_name, param, uri, user};
pub use message::Msg;
pub use sipfrag::{sipfrag_code, sipfrag_reason};
pub use uri::{has_lr, split_host_port};
pub use via::{via_key, via_key_from_data};
