//! `src/io`: the io_uring layer and the unix control socket (plan section 7).
//!
//! This layer owns every interaction with the kernel and hides ring
//! mechanics, buffer lifetimes and capability tiers from the other modules.
//! It contains no DNS, HTTP or storage knowledge. `unsafe` is confined to
//! `sys.rs` and `ring.rs` (AGENTS.md); the reactor and op builders are safe
//! code on top, and every buffer submitted to the kernel lives in a boxed,
//! non-moving slot until its CQE is reaped (AGENTS.md rule 3).
//!
//! Dependency direction: `io -> proto` only (plan section 5.4).

// Formatting a post must never inspect bytes while the kernel owns them.
macro_rules! opaque_post_debug {
    ($post:ty) => {
        impl std::fmt::Debug for $post {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($post)).finish_non_exhaustive()
            }
        }
    };
}

pub mod buf;
pub mod event;
pub mod file;
pub mod mock;
pub mod net;
pub mod op;
pub mod probe;
pub mod reactor;
pub mod ring;
pub mod sys;
pub mod timer;
pub mod uds;

pub use op::Sqe;
pub use reactor::{Handler, HandlerId, Reactor, SlotId, MAX_SLOTS, TAG_CANCEL_ACK, TAG_SINK};
pub use ring::Ring;
pub use sys::user_data;

/// Errors raised by the io layer (hand-written: `src/io` keeps no
/// dependencies beyond std/libc, decision D-14).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IoError {
    /// A syscall failed; the call name and raw errno are carried alongside.
    Syscall(&'static str, i32),
    /// The required io_uring Tier-A opcodes are missing on this kernel.
    TierAUnsupported(String),
    /// A ring-level unrecoverable failure.
    Ring(String),
}

impl core::fmt::Display for IoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            IoError::Syscall(name, errno) => {
                write!(
                    f,
                    "syscall {name} failed, errno {errno} ({})",
                    sys::errno_name(*errno)
                )
            }
            IoError::TierAUnsupported(missing) => {
                write!(f, "kernel lacks tier-A io_uring ops: {missing}")
            }
            IoError::Ring(msg) => write!(f, "ring failure: {msg}"),
        }
    }
}

impl std::error::Error for IoError {}
