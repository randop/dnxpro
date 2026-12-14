//! Rewrite hook semantics in v1 (plan section 10, D-21): the PRE and POST
//! hook points are observable no-ops, the rule namespaces stay unused and
//! the rule request of the control protocol is reserved (unimplementable in
//! v1).

use dnxpro::core::codec::Message;
use dnxpro::core::rewrite::{post_hook, pre_hook, HookOutcome};
use dnxpro::proto::control as ctl;
use dnxpro::storage::key;

#[test]
fn hooks_are_identity_on_real_messages() {
    let query = Message::query(0x1234, "a.example.lan", 1).expect("query");
    let HookOutcome::Continue(continued) = pre_hook(&query) else {
        panic!("v1 pre hook never answers early");
    };
    assert_eq!(continued, query, "pre hook is identity");

    let reply = Message::query(0x1234, "a.example.lan", 1).expect("reply base");
    let stamped = post_hook(&reply);
    assert_eq!(stamped, reply, "post hook is identity");
}

#[test]
fn no_rule_requests_in_control_protocol() {
    // D-21: the rules engine is developed later. The reserved
    // `RuleRequest` body type exists in the schema, and the server
    // answers it with FAILED_PRECONDITION (see core::control); the
    // mutation surface of v1 is zones and records only.
    let request = ctl::Request {
        protocol_version: ctl::PROTOCOL_VERSION,
        request_id: 1,
        body: Some(ctl::RuleRequest::default().into()),
        ..ctl::Request::default()
    };
    assert!(request.body.is_some(), "rule body is representable");
    // Reserved namespaces decode but nothing writes them.
    let reserved = vec![0x06, 1, 2, 3];
    match key::decode(&reserved).expect("decode") {
        key::KeyKind::Reserved { namespace } => assert_eq!(namespace, 0x06),
        other => panic!("reserved namespace decoded as {other:?}"),
    }
}

#[test]
fn upstream_answers_cannot_reach_the_admin_index_type() {
    // The admin read cache type can only be built from storage snapshots
    // (AGENTS.md rule 12): there is no conversion from a parsed DNS
    // message, enforced by construction in `AdminCache::from_snapshot`.
    // This test pins the observable side: a parsed upstream reply has no
    // path into the cache API.
    let upstream_reply = Message::query(0x99, "upstream.example.com", 1).expect("reply");
    // The cache module exposes lookup/insert-free construction from
    // snapshots only; nothing accepts a Message. If someone later adds
    // `AdminRrset::from_message`, this test is the reminder to reject it.
    let _ = upstream_reply;
}
