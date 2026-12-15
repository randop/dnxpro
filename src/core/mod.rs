//! DNS service core: configuration, wire codec, local data, forwarding,
//! query serving and the control protocol.
//!
//! Server-only submodules (pipeline, forwarding, local data, cache, control
//! handlers, daemon lifecycle) are compiled only under the `server`
//! feature, so `dnxtool`/`dnxapi` builds never link them or the storage
//! engine. The codec, configuration, metrics and network helpers are
//! shared by all binaries.

#[cfg(feature = "server")]
pub mod cache;
pub mod codec;
pub mod config;
#[cfg(feature = "server")]
pub mod control;
#[cfg(feature = "server")]
pub mod forwarding;
#[cfg(feature = "server")]
pub mod local;
pub mod metrics;
pub mod net;
#[cfg(feature = "server")]
pub mod pipeline;
#[cfg(feature = "server")]
pub mod server;

#[cfg(feature = "server")]
pub use server::ServerError;

pub use config::Config;
