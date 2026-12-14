//! Rules v1 messages (Buffa-generated from
//! `proto/dnxpro/rules/v1/rules.proto`, plan section 10.2).
//!
//! RESERVED: the rules engine is developed later (D-21); v1 ships only the
//! PRE/POST hook points as no-ops and these message definitions. Namespaces
//! 0x06 (rules) and 0x08 (domain sets) stay unused until the engine exists.

use super::gen::dnxpro::rules::v1 as gen;
pub use gen::{r#match, Action, CidrMap, Match, Rule};

/// Current rules schema version.
pub const SCHEMA_VERSION: u32 = 1;
