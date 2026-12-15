//! dnxpro — a small, memory-bounded DNS forwarder with a durable admin store,
//! a binary unix-socket control plane, a CLI and an optional HTTP API.
//!
//! The crate is organised in five layers:
//!
//! * [`io`] — OS integration: io_uring capability probing, ring helpers and
//!   portable socket helpers. No DNS or storage knowledge lives here.
//! * [`storage`] — the Coordinode LSM store, key encoding and typed repositories (server feature only).
//! * [`core`] — DNS wire codec, configuration, resolution pipeline, query
//!   server and control-protocol handlers.
//! * [`tool`] — the `dnxtool` administration client.
//! * [`api`] — the `dnxapi` HTTP/REST edge.
//!
//! The generated protobuf modules live in [`proto`] and are intentionally
//! logic-free.

#![deny(unsafe_code)]
#![warn(unused_qualifications)]
#![warn(rust_2018_idioms)]

#[cfg(feature = "api")]
pub mod api;
pub mod core;
pub mod io;
pub mod proto;
#[cfg(feature = "server")]
pub mod storage;
pub mod tool;
