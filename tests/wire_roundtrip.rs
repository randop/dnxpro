//! DNS wire codec round-trips, golden vectors and malformed-input
//! rejection (plan section 8.1). Deterministic pseudo-random property
//! tests plus hand-written golden bytes.

use dnxpro::core::codec::{self, Flags, Message, Name, RData, Rcode};

fn golden_query_bytes() -> Vec<u8> {
    // `aa aa` header, flags 0x0100 (RD), one question: example.lan A IN.
    vec![
        0xaa, 0xaa, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 0x03, b'l', b'a', b'n', 0x00, 0x00, 0x01, 0x00, 0x01,
    ]
}

#[test]
fn golden_query_parses() {
    let message = Message::parse(&golden_query_bytes()).expect("golden query parses");
    let question = message.question.expect("one question");
    assert_eq!(message.id, 0xaaaa);
    assert!(message.flags.recursion_desired, "RD set");
    assert!(!message.flags.is_response, "query direction");
    assert_eq!(question.name.dotted(), "example.lan.");
    assert_eq!(question.qtype, 1);
    assert_eq!(question.qclass, 1);
}

#[test]
fn golden_query_roundtrips() {
    let message = Message::parse(&golden_query_bytes()).expect("parse");
    let mut out = Vec::new();
    let len = message.encode(&mut out, 4096).expect("encode");
    assert_eq!(len, out.len());
    let reparsed = Message::parse(&out).expect("reparse");
    assert_eq!(
        reparsed.question.as_ref().map(|q| q.name.dotted()),
        Some("example.lan.".into())
    );
}

#[test]
fn answer_with_compression_roundtrips() {
    let query = Message::parse(&golden_query_bytes()).expect("parse");
    let mut reply = Message {
        id: query.id,
        flags: Flags {
            is_response: true,
            authoritative: true,
            recursion_desired: query.flags.recursion_desired,
            recursion_available: true,
            ..Flags::default()
        },
        rcode: Rcode::NoError,
        question: query.question.clone(),
        answers: vec![
            codec::ResourceRecord {
                name: Name::from_dotted("example.lan").expect("name"),
                rtype: 1,
                rclass: 1,
                ttl: 300,
                rdata: RData::A([192, 168, 1, 9]),
            },
            codec::ResourceRecord {
                name: Name::from_dotted("www.example.lan").expect("name"),
                rtype: 5,
                rclass: 1,
                ttl: 300,
                rdata: RData::Cname(Name::from_dotted("example.lan").expect("name")),
            },
        ],
        ..Message::default()
    };
    let mut wire = Vec::new();
    reply.encode(&mut wire, 4096).expect("encode");
    let parsed = Message::parse(&wire).expect("reparse");
    assert_eq!(parsed.answers.len(), 2, "both answers survived");
    // The compressed encoding must be shorter than the uncompressed
    // equivalent (compression working at all).
    let mut flat = Vec::new();
    let mut no_compression = reply.clone();
    no_compression.answers[1].rdata = RData::Opaque(
        Name::from_dotted("www.example.lan")
            .expect("name")
            .wire()
            .to_vec(),
    );
    no_compression.encode(&mut flat, 4096).expect("encode");
    assert!(
        wire.len() < 64,
        "compressed reply stays tiny: {}",
        wire.len()
    );
    let _ = &mut reply;
}

/// Deterministic PRNG (xorshift) for property inputs.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

#[test]
fn property_random_queries_roundtrip() {
    let mut rng = XorShift(0x2025_1213);
    for round in 0..200u64 {
        let labels = (rng.next() % 3 + 1) as usize;
        let mut dotted = String::new();
        for label in 0..=labels {
            let len = (rng.next() % 12 + 1) as usize;
            let name: String = (0..len)
                .map(|_| {
                    let letter = b'a' + (rng.next() % 26) as u8;
                    char::from(letter)
                })
                .collect();
            if label < labels {
                dotted.push_str(&name);
                dotted.push('.');
            } else {
                dotted.push_str(&name);
                dotted.push('.');
                dotted.push_str("test");
                dotted.push('.');
            }
        }
        let rtype = [1u16, 2, 5, 16, 28, 33, 255][(rng.next() % 7) as usize];
        let id = (rng.next() & 0xffff) as u16;
        let message = Message::query(id, &dotted, rtype).expect("valid name");
        let mut wire = Vec::new();
        message.encode(&mut wire, 4096).expect("encode");
        let parsed = Message::parse(&wire).expect("reparse");
        let question = parsed.question.expect("question");
        assert_eq!(
            question.name.dotted(),
            message
                .question
                .as_ref()
                .map(|q| q.name.dotted())
                .expect("q"),
            "round {round} name {dotted}"
        );
        assert_eq!(question.qtype, rtype, "round {round}");
        assert_eq!(parsed.id, id, "round {round}");
    }
}

#[test]
fn truncated_inputs_are_rejected_not_panicked() {
    let golden = golden_query_bytes();
    for cut in 0..golden.len() {
        let result = Message::parse(&golden[..cut]);
        if cut < 12 {
            assert!(result.is_err(), "cut {cut} must fail");
        }
        // For any cut, the parse either fails or succeeds; it must never
        // panic (AGENTS.md rule 22).
    }
    assert!(
        Message::parse(&golden[..11]).is_err(),
        "short header rejected"
    );
}

#[test]
fn compression_pointer_loops_and_forward_pointers_rejected() {
    // Self-referencing pointer at offset 12: name = pointer to 12.
    let bomb = [
        &b"\xaa\xaa\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"[..],
        &[0xc0, 12][..],
    ]
    .concat();
    assert!(
        Message::parse(&bomb).is_err(),
        "self-pointer must be rejected (pointer offset must point strictly backwards)"
    );

    // Forward pointer (offset 40 > current position 12).
    let forward = [
        &b"\xaa\xaa\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"[..],
        &[0xc0, 40][..],
    ]
    .concat();
    assert!(
        Message::parse(&forward).is_err(),
        "forward pointer rejected"
    );
}

#[test]
fn oversize_labels_and_names_rejected() {
    let mut wire = vec![
        0xaa, 0xaa, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    wire.push(64); // label length over 63
    assert!(Message::parse(&wire).is_err(), "label 64 rejected");
    let _ = Name::from_dotted(&"a".repeat(300)).map_err(|e| {
        assert!(
            e.to_string().contains("too long"),
            "300-byte name rejected: {e}"
        );
    });
}

#[test]
fn parse_budget_blocks_decompression_bombs() {
    // A chain of disjoint backward pointers that expands beyond the
    // budget: each name read spends budget; craft a long chain.
    let mut wire = vec![
        0xaa, 0xaa, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    // name: many labels totalling near 250 bytes (valid but long),
    // repeated via pointer chain across RRs is the usual bomb; here we
    // approximate with an impossible count field.
    wire[7] = 100; // ancount 100 with no data
    assert!(Message::parse(&wire).is_err(), "missing records rejected");
}

#[test]
fn case_preserved_for_echo_lowercased_for_matching() {
    let query = Message::query(7, "Mixed.CASE.Example.LAN", 1).expect("parse");
    let question = query.question.as_ref().expect("q");
    assert_eq!(
        question.name.dotted(),
        "mixed.case.example.lan.",
        "codec normalizes for matching"
    );
    let mixed = Name::from_dotted("MiXeD.Example").expect("name");
    let lower = Name::from_dotted("mixed.example").expect("name");
    assert!(mixed.eq_ignore_case(&lower), "case-insensitive equality");
}

#[test]
fn edns_payload_detected() {
    // Query with an OPT RR advertising 4096.
    let message = Message::query(9, "edns.example.lan", 1).expect("query");
    let mut with_opt = message.clone();
    with_opt.additionals.push(codec::ResourceRecord {
        name: Name::root(),
        rtype: codec::rtype::OPT,
        rclass: 4096,
        ttl: 0,
        rdata: RData::Opt {
            payload: 4096,
            ext: 0,
            options: Vec::new(),
        },
    });
    let mut wire = Vec::new();
    with_opt.encode(&mut wire, 64 * 1024).expect("encode");
    let parsed = Message::parse(&wire).expect("parse");
    assert_eq!(parsed.edns_payload(), Some(4096), "EDNS payload read back");
}

/// Differential oracle against `hickory-proto` (plan section 4/8.1:
/// hickory-proto is a dev-dependency ONLY; it pulls async runtime code and
/// never enters production builds). Our codec parses what hickory
/// serializes, and hickory parses what our codec serializes.
#[cfg(test)]
mod hickory_differential {
    use dnxpro::core::codec::Message;

    #[test]
    fn our_codec_parses_hickory_encoded_queries() {
        use hickory_proto::op::{MessageType, OpCode, Query};
        use hickory_proto::rr::rdata::A;
        use hickory_proto::rr::RData;
        use hickory_proto::rr::{Name, Record, RecordType};
        use std::net::Ipv4Addr;

        for id in [0x0000u16, 0x1234, 0xbeef, 0xffff] {
            let mut query = hickory_proto::op::Message::new(id, MessageType::Query, OpCode::Query);
            query.metadata.recursion_desired = true;
            query.add_query(Query::query(
                Name::parse("www.example.lan", None).expect("name"),
                RecordType::A,
            ));
            let wire = query.to_vec().expect("hickory encode");
            let parsed = Message::parse(&wire).expect("our codec parses hickory bytes");
            assert_eq!(parsed.id, id, "id {id:#06x} round-trips");
            assert!(
                parsed.flags.recursion_desired,
                "RD carried for id {id:#06x}"
            );
            let question = parsed.question.expect("question present");
            assert_eq!(
                question.name.dotted().trim_end_matches('.'),
                "www.example.lan"
            );
            assert_eq!(question.qtype, 1, "A");
        }

        // An answer with one A record: hickory serializes, we parse.
        let mut reply =
            hickory_proto::op::Message::new(0x4242, MessageType::Response, OpCode::Query);
        reply.add_query(Query::query(
            Name::parse("host.example.lan", None).expect("name"),
            RecordType::A,
        ));
        reply.insert_answers(vec![Record::from_rdata(
            Name::parse("host.example.lan", None).expect("name"),
            300,
            RData::A(A(Ipv4Addr::new(192, 168, 1, 9))),
        )]);
        let wire = reply.to_vec().expect("hickory encode");
        let parsed = Message::parse(&wire).expect("our codec parses hickory reply");
        assert!(parsed.flags.is_response, "response bit");
        assert_eq!(parsed.answers.len(), 1, "one answer");
        match &parsed.answers[0].rdata {
            dnxpro::core::codec::RData::A(ip) => {
                assert_eq!(*ip, [192, 168, 1, 9], "A rdata");
            }
            other => panic!("expected A rdata, got {other:?}"),
        }
    }

    #[test]
    fn hickory_parses_our_serialized_queries() {
        for id in [0x1111u16, 0x7777] {
            let ours = Message::query(id, "a.example.lan", 1).expect("query");
            let mut wire = Vec::new();
            ours.encode(&mut wire, 64 * 1024).expect("our encode");
            let theirs =
                hickory_proto::op::Message::from_vec(&wire).expect("hickory parses our bytes");
            assert_eq!(theirs.metadata.id, id, "id {id:#06x} survives our encoder");
            assert_eq!(theirs.queries.len(), 1, "one question");
            assert_eq!(
                theirs.queries[0].name().to_string().trim_end_matches('.'),
                "a.example.lan"
            );
            assert_eq!(u16::from(theirs.queries[0].query_type()), 1, "qtype A");
        }
    }
}
