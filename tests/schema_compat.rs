//! Schema compatibility (plan section 9/schema): protobuf wire round-trips
//! through the Buffa-generated types and forward compatibility — unknown
//! fields are skipped and preserved, unknown enum values decode as
//! `Unknown`, and versioning is carried in `DatabaseMetadata`.

use buffa::Message;
use dnxpro::proto::control as ctl;
use dnxpro::proto::control::ControlMessage as _;
use dnxpro::proto::rules;
use dnxpro::proto::storage;
use dnxpro::proto::storage::StorageMessage as _;

/// Encodes one protobuf field manually: tag (field `number`, wire type
/// `3` = length-delimited), varint length, bytes.
fn append_field(buf: &mut Vec<u8>, number: u32, payload: &[u8]) {
    let tag = (number << 3) | 2;
    append_varint(buf, u64::from(tag));
    append_varint(buf, payload.len() as u64);
    buf.extend_from_slice(payload);
}

fn append_varint(buf: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            buf.push(byte);
            return;
        }
        buf.push(byte | 0x80);
    }
}

#[test]
fn control_envelope_roundtrip_with_unknown_fields() {
    let request = ctl::Request {
        protocol_version: ctl::PROTOCOL_VERSION,
        request_id: 42,
        body: Some(ctl::StatusRequest::default().into()),
        ..ctl::Request::default()
    };
    let mut buf = request.encode_to_vec();
    // Append an unknown field (field number 99, length-delimited).
    append_field(&mut buf, 99, b"future-extension");
    let decoded =
        <ctl::Request as Message>::decode_from_slice(&buf).expect("decode with unknown field");
    assert_eq!(decoded.request_id, 42, "request id survived");
    assert_eq!(decoded.protocol_version, ctl::PROTOCOL_VERSION);
    assert!(
        matches!(decoded.body, Some(ctl::request::Body::Status(_))),
        "typed body survived"
    );
    assert!(
        !decoded.__buffa_unknown_fields.is_empty(),
        "unknown field retained by Buffa's UnknownFields"
    );
}

#[test]
fn unknown_enum_values_decode_as_unknown() {
    // A cache op value of 99 is unknown to this build: Buffa decodes it as
    // `EnumValue::Unknown(99)` and `as_known()` returns None — the caller
    // must fail closed on it (see core::control::dispatch).
    let mut buf = Vec::new();
    append_varint(&mut buf, (1 << 3) | 0); // field 1, varint
    append_varint(&mut buf, 99);
    let cache = <ctl::CacheRequest as Message>::decode_from_slice(&buf).expect("decode");
    assert!(
        cache.op.is_unknown(),
        "unknown enum value decodes as Unknown"
    );
    assert_eq!(cache.op.to_i32(), 99, "wire value preserved");
}

#[test]
fn storage_values_roundtrip() {
    let value = storage::RrsetValue {
        schema_version: storage::SCHEMA_VERSION,
        ttl_seconds: 300,
        canonical_rdata: vec![vec![192, 168, 1, 9]],
        flags: 0,
        ..storage::RrsetValue::default()
    };
    let buf = value.encode_to_vec();
    assert_eq!(
        <storage::RrsetValue as Message>::decode_from_slice(&buf).expect("decode"),
        value,
        "rrset value roundtrip"
    );

    let zone = storage::ZoneMetadata {
        schema_version: storage::SCHEMA_VERSION,
        dns_class: 1,
        serial: 3,
        flags: storage::ZONE_FLAG_AUTHORITATIVE,
        canonical_apex_wire: vec![
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'l', b'a', b'n', 0,
        ],
        ..storage::ZoneMetadata::default()
    };
    let buf = zone.encode_to_vec();
    assert_eq!(
        <storage::ZoneMetadata as Message>::decode_from_slice(&buf).expect("decode"),
        zone,
        "zone metadata roundtrip"
    );

    let meta = storage::DatabaseMetadata {
        schema_version: storage::SCHEMA_VERSION,
        generation: 12,
        rules_generation: 0,
        flags: 0,
        sets: Vec::new(),
        zones: Vec::new(),
        ..storage::DatabaseMetadata::default()
    };
    let buf = meta.encode_to_vec();
    assert_eq!(
        <storage::DatabaseMetadata as Message>::decode_from_slice(&buf).expect("decode"),
        meta,
        "database metadata roundtrip"
    );
}

#[test]
fn schema_version_is_explicit() {
    // Any key or value format change needs a version bump + migration
    // test (AGENTS.md); the field must not default away.
    let meta = storage::DatabaseMetadata::default();
    let buf = meta.encode_to_vec();
    assert!(
        buf.is_empty(),
        "default metadata encodes to the empty payload (proto3 defaults)"
    );
    assert_eq!(storage::SCHEMA_VERSION, 1, "documented version");
}

#[test]
fn rules_schema_is_reserved_and_working() {
    // The rules engine is developed later (D-21); the schema round-trips
    // so the reserved namespace 0x06 layout is fixed.
    let rule = rules::Rule {
        schema_version: rules::SCHEMA_VERSION,
        id: 5,
        name: "block-ads".into(),
        enabled: true,
        priority: 10,
        stage: dnxpro::proto::gen::dnxpro::rules::v1::rule::Stage::PRE.into(),
        r#match: None.into(),
        actions: Vec::new(),
        stop: false,
        comment: String::new(),
        created_unix_seconds: 0,
        updated_unix_seconds: 0,
        source: "api".into(),
        ..rules::Rule::default()
    };
    let buf = rule.encode_to_vec();
    assert_eq!(
        <rules::Rule as Message>::decode_from_slice(&buf).expect("decode"),
        rule,
        "reserved rules schema roundtrip"
    );
}

#[test]
fn bounded_decoder_rejects_oversized_payloads() {
    let mut buf = Vec::new();
    // A length-delimited field claiming MAX_PAYLOAD + 1 with a tiny body.
    append_varint(&mut buf, (4 << 3) | 2); // field 4 (next_cursor), length-delimited
    append_varint(&mut buf, (ctl::MAX_PAYLOAD + 1) as u64);
    buf.extend_from_slice(b"tiny");
    let decoded = <ctl::Response as dnxpro::proto::control::ControlMessage>::decode(&buf);
    assert!(decoded.is_err(), "oversized payload rejected");
}
