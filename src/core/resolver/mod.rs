//! Resolver: upstream selection, health and hardening (plan sections
//! 8.3-8.5). Pure decisions in `forward.rs` and `upstream.rs`; the
//! reactor-driven socket pool lives in `core/server`. Iterative recursion
//! stays on hold (D-19).

pub mod forward;
pub mod upstream;

pub use forward::{route_query, Routing};
pub use upstream::{UpstreamHealth, UpstreamState, UpstreamTable};
