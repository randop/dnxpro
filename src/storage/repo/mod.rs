//! Typed repositories over key namespaces (plan section 9, `storage/repo/`).
//!
//! Every repository writes only its own namespace (AGENTS.md rule 10:
//! there is no raw `put`). Namespaces 0x06 (rules) and 0x08 (domain sets)
//! are reserved for the later rules engine and stay unused in v1
//! (AGENTS.md rule 7).

pub mod meta;
pub mod rrset;
pub mod rules;
pub mod sets;
pub mod zone;
