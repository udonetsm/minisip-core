//! Registration status book-keeping for one SIP account.
//!
//! Responsibility: remember the account, the outcome of the last REGISTER
//! and the status line shown to the user, and decide *what to do next*
//! (see [`Action`]). The crate never talks to a SIP stack: methods return an
//! [`Action`] and the owner executes it. That keeps it free of callbacks,
//! threads and dependencies (RFC 3261 section 10 describes the REGISTER
//! exchange itself; it lives in `sip-core`).

const INIT: &str = "init";
const TERM: &str = "terminated";
const ACTIVE: &str = "active";

/// SIP account credentials and registrar address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Account {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
}

/// Request the owner must forward to the SIP stack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Nothing to do.
    None,
    /// Send REGISTER for this account (RFC 3261 section 10.2).
    Register,
    /// Remove the binding: REGISTER with `Expires: 0` (RFC 3261 section 10.2.2).
    Unregister,
}

/// Registration state of one account.
#[derive(Debug)]
pub struct Registration {
    account: Option<Account>,
    registered: bool,
    connecting: bool,
    status: String,
    /// The registration was active when the network dropped: register again
    /// on the next [`Registration::reregister`].
    resume: bool,
}

impl Default for Registration {
    fn default() -> Self {
        Self::new()
    }
}

impl Registration {
    pub fn new() -> Self {
        Registration {
            account: None,
            registered: false,
            connecting: false,
            status: TERM.to_string(),
            resume: false,
        }
    }

    pub fn is_registered(&self) -> bool {
        self.registered
    }

    pub fn is_connecting(&self) -> bool {
        self.connecting
    }

    pub fn has_account(&self) -> bool {
        self.account.is_some()
    }

    /// Current account, if any; the owner needs it to execute `Action::Register`.
    pub fn account(&self) -> Option<&Account> {
        self.account.as_ref()
    }

    /// Shared status line.
    pub fn status(&self) -> &str {
        &self.status
    }

    /// Overrides the status line (for messages produced by other components).
    pub fn show_status(&mut self, text: &str) {
        self.status = text.to_string();
    }

    /// Stores the account and starts connecting. Returns `Action::Register`;
    /// the owner runs its "before send" work, then sends the request.
    pub fn connect(&mut self, account: Account) -> Action {
        self.account = Some(account);
        self.mark_connecting();
        Action::Register
    }

    /// Forgets the account and asks to unregister.
    pub fn disconnect(&mut self) -> Action {
        self.account = None;
        self.resume = false;
        self.registered = false;
        self.connecting = false;
        self.status = TERM.to_string();
        Action::Unregister
    }

    /// Applies the final REGISTER status code: 2xx means registered.
    pub fn apply_result(&mut self, code: i32) {
        self.registered = (200..300).contains(&code);
        self.connecting = false;
        self.status = if self.registered {
            ACTIVE.to_string()
        } else {
            format!("Error: {}", code)
        };
    }

    /// Registers again if the registration is active or waiting to be resumed.
    pub fn reregister(&mut self) -> Action {
        if self.account.is_none() || !(self.registered || self.connecting || self.resume) {
            return Action::None;
        }
        self.resume = false;
        self.mark_connecting();
        Action::Register
    }

    /// Registers again even if the previous registration has failed.
    pub fn force_reregister(&mut self) -> Action {
        self.resume = true;
        self.reregister()
    }

    /// Registers again now and once more on the next `reregister()` call.
    pub fn reregister_and_resume(&mut self) -> Action {
        if self.account.is_none() || !(self.registered || self.connecting) {
            return Action::None;
        }
        let action = self.reregister();
        self.resume = true;
        action
    }

    pub fn mark_connecting(&mut self) {
        self.registered = false;
        self.connecting = true;
        self.status = INIT.to_string();
    }
}
