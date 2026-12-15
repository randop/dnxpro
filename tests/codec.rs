//! Wire-codec integration tests: round trips, compression safety, EDNS and
//! truncation handling through the public `codec` API.

#![allow(clippy::expect_used, clippy::unwrap_used)]
use std::net::Ipv4Addr;

use dnxpro::core::codec::{self, Header, Message, Name, Question, Rdata, Record, CLASS_IN};

fn sample_query() -> Message {
    Message {
        header: Header {
            id: 0xBEEF,
            rd: true,
            ..Header::default()
        },
        questions: vec![Question {
            name: Name::from_ascii("www.example.lan").expect("name"),
            qtype: codec::rtype::A,
            qclass: CLASS_IN,
        }],
        ..Message::default()
    }
}

#[test]
fn query_round_trips_through_wire_format() {
    let query = sample_query();
    let bytes = codec::serialize(&query, 512).expect("serialize");
    let parsed = codec::parse(&bytes).expect("parse");
    assert_eq!(parsed.header.id, 0xBEEF);
    assert!(parsed.header.rd);
    assert_eq!(parsed.questions.len(), 1);
    assert_eq!(parsed.questions[0].name.to_ascii(), "www.example.lan");
    assert_eq!(parsed.questions[0].qtype, codec::rtype::A);
}

#[test]
fn answer_with_compressed_names_round_trips() {
    let mut message = Message::response_for(&sample_query(), 0);
    message.header.aa = true;
    message.answers.push(Record {
        name: Name::from_ascii("www.example.lan").expect("name"),
        rtype: codec::rtype::A,
        class: CLASS_IN,
        ttl: 300,
        rdata: Rdata::A(Ipv4Addr::new(192, 0, 2, 44)),
    });
    let bytes = codec::serialize(&message, 1232).expect("serialize");
    // Owner name should be compressed against the question (pointer byte).
    let owner = 16 + message.questions[0].name.wire_len();
    assert_eq!(&bytes[owner..owner + 2], &[0xc0, 12]);
    let parsed = codec::parse(&bytes).expect("parse");
    assert_eq!(parsed.answers.len(), 1);
    assert_eq!(parsed.answers[0].name.to_ascii(), "www.example.lan");
    match &parsed.answers[0].rdata {
        Rdata::A(addr) => assert_eq!(*addr, Ipv4Addr::new(192, 0, 2, 44)),
        other => panic!("unexpected rdata {other:?}"),
    }
    assert_eq!(
        codec::rdata_to_text(
            codec::rtype::A,
            &codec::rdata_to_wire(&parsed.answers[0].rdata).expect("wire")
        )
        .expect("text"),
        "192.0.2.44"
    );
}

#[test]
fn compression_pointer_loops_are_rejected() {
    // Header (qd=1) + a question name that is a pointer to itself.
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&0x1234u16.to_be_bytes());
    bytes.extend_from_slice(&0x0100u16.to_be_bytes()); // rd
    bytes.extend_from_slice(&1u16.to_be_bytes()); // qd
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(&[0xC0, 0x0C]); // name -> offset 12 (itself)
    bytes.extend_from_slice(&codec::rtype::A.to_be_bytes());
    bytes.extend_from_slice(&CLASS_IN.to_be_bytes());
    assert!(
        codec::parse(&bytes).is_err(),
        "pointer loop must be rejected"
    );
}

#[test]
fn truncated_messages_are_rejected() {
    let bytes = codec::serialize(&sample_query(), 512).expect("serialize");
    for cut in [0usize, 5, 11, bytes.len() - 1] {
        assert!(codec::parse(&bytes[..cut]).is_err(), "cut at {cut}");
    }
}

#[test]
fn edns_opt_survives_round_trip() {
    let mut query = sample_query();
    query.additional.push(Record {
        name: Name::root(),
        rtype: codec::rtype::OPT,
        class: 4096,
        ttl: 1 << 15, // DO bit
        rdata: Rdata::Opt(Vec::new()),
    });
    let mut response = Message::response_for(&query, 0);
    response.echo_opt(&query, 1232);
    let bytes = codec::serialize(&response, 1232).expect("serialize");
    let parsed = codec::parse(&bytes).expect("parse");
    let opt = parsed.opt().expect("OPT record");
    assert_eq!(opt.edns_payload_size(), 1232);
    assert_eq!(parsed.udp_payload_size(), 1232);
}

#[test]
fn oversized_udp_response_is_truncated_with_tc() {
    let mut message = Message::response_for(&sample_query(), 0);
    for index in 0..40u8 {
        message.answers.push(Record {
            name: Name::from_ascii("www.example.lan").expect("name"),
            rtype: codec::rtype::TXT,
            class: CLASS_IN,
            ttl: 60,
            rdata: Rdata::Txt(vec![vec![b'x'; 40], vec![b'y'; 10 + usize::from(index)]]),
        });
    }
    let bytes = codec::serialize_udp(&message, 512).expect("serialize");
    assert!(bytes.len() <= 512, "len {}", bytes.len());
    let parsed = codec::parse(&bytes).expect("parse truncated response");
    assert!(parsed.header.tc, "TC must be set on truncation");
    assert!(parsed.answers.len() < 40);
}

#[test]
fn text_rdata_conversion_covers_common_types() {
    for (rtype, text) in [
        (codec::rtype::A, "203.0.113.9"),
        (codec::rtype::AAAA, "2001:db8::1"),
        (codec::rtype::CNAME, "target.example.lan"),
    ] {
        let wire = codec::rdata_from_text(rtype, text).expect("from text");
        // A/AAAA/CNAME wire forms are not text; round trip via parse of a
        // synthetic record is covered by the answer test. Here we only check
        // presentation conversion accepts the canonical spellings.
        assert!(!wire.is_empty());
    }
    assert_eq!(
        codec::type_from_str("aaaa").expect("type"),
        codec::rtype::AAAA
    );
    assert_eq!(codec::type_to_str(codec::rtype::MX), "MX");
}
