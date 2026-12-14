//! Unix control socket (plan section 7.5).

pub mod client;
pub mod frame;
pub mod server;

pub use client::{blocking_exchange, CtlClientError, CtlClientIo};
pub use server::{ControlDispatch, CtlServer, PeerCred, Reply};

/// Cap for control requests.
pub use frame::MAX_REQUEST;
/// Cap for control responses.
pub use frame::MAX_RESPONSE;

/// Control-plane notes from the io layer (never written to UBIFS; the
/// daemon surfaces them in its RAM log ring, plan section 7.5/8.2).
pub fn note(what: &str, detail: &str) {
    // The daemon's log macro picks these up via a global note hook to keep
    // the io layer free of core imports; for host dev builds the note goes
    // to stderr before readiness only.
    eprintln!("dnxpro ctl: {what}: {detail}");
}
