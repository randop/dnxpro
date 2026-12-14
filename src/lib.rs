//! dnxpro: a small, memory-bounded DNS server for resource-constrained Linux
//! devices (plan `dnxpro-project-plan.md`).
//!
//! The crate is internal and unpublished. It is one package with three
//! binaries (`dnxpro`, `dnxtool`, `dnxapi`) built from five source layers
//! whose dependency direction is fixed (plan section 5.4, AGENTS.md):
//!
//! ```text
//! io      -> proto                       (raw syscalls only)
//! storage -> io, proto                   (only layer allowed to own the engine)
//! core    -> storage, io, proto          (DNS service)
//! tool    -> io (ctl client), proto       (CLI)
//! api     -> io (ring, TCP, ctl), proto  (HTTP REST)
//! ```
//!
//! A crate-root module named `core` shadows the extern `core` crate for bare
//! paths in this file, so std `core` paths are written `::core::…` here.

#[cfg(feature = "server")]
pub mod core;

#[cfg(feature = "server")]
pub mod storage;

#[cfg(any(
    feature = "server",
    feature = "tool",
    feature = "api",
    feature = "test-util"
))]
pub mod io;

// `proto` needs the optional `buffa` runtime, which only the binary
// features (and `test-util`, via `io::uds`) enable; a feature-less build
// compiles no layer and so no proto types.
#[cfg(any(
    feature = "server",
    feature = "tool",
    feature = "api",
    feature = "test-util"
))]
pub mod proto;

#[cfg(feature = "tool")]
pub mod tool;

#[cfg(feature = "api")]
pub mod api;

/// Crate version as declared in `Cargo.toml`, reported over the control
/// protocol and REST status endpoints.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(any(feature = "server", feature = "api"))]
#[path = "core/config/toml.rs"]
pub mod settings;
