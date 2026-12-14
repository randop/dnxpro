//! Rewrite rule engine hook points (plan section 10, D-21).
//!
//! v1 ships the PRE and POST hook points as **no-ops**: the rules engine
//! is developed later. The pipeline calls [`pre_hook`] and [`post_hook`];
//! both currently return the message unchanged. Namespaces 0x06/0x08 stay
//! reserved, and no rule requests exist in the control protocol (AGENTS.md
//! rules on D-21). `tests/rewrite_semantics.rs` asserts the no-op
//! behaviour so the hook points stay observable and honest.

use crate::core::codec::Message;

/// Pipeline stage before the admin lookup (plan section 5.3 step 4).
/// No-op in v1 (D-21).
#[must_use]
pub fn pre_hook(query: &Message) -> HookOutcome {
    HookOutcome::Continue(query.clone())
}

/// Pipeline stage after the answer is built (plan section 5.3 step 8).
/// No-op in v1 (D-21): a reply that no rewrite touched passes DO/AD/RRSIG
/// data through unchanged (plan section 2.2 on DNSSEC passthrough).
#[must_use]
pub fn post_hook(reply: &Message) -> Message {
    reply.clone()
}

/// What a PRE hook decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookOutcome {
    /// Continue the pipeline unchanged.
    Continue(Message),
    /// Answer the query now with this message (reserved for the later
    /// engine).
    AnswerNow(Message),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hooks_are_identity_noops() {
        let query = Message::query(0x1234, "example.lan", 1).expect("valid name");
        let outcome = pre_hook(&query);
        let HookOutcome::Continue(unchanged) = outcome else {
            panic!("v1 pre hook must continue");
        };
        assert_eq!(unchanged, query, "pre hook preserves the query");
        let reply = Message {
            id: 0x4321,
            rcode: crate::core::codec::Rcode::NxDomain,
            ..Message::default()
        };
        assert_eq!(post_hook(&reply), reply, "post hook preserves the reply");
    }
}
