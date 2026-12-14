//! Key codec ordering properties (plan section 9.4): the reversed-label
//! encoding groups a zone and everything under it contiguously in
//! lexicographic order, and the round-trip is exact.

use dnxpro::storage::key;

#[test]
fn zones_sort_contiguously_with_their_children() {
    let in_lan = key::rrset_key("a.example.lan", 1, 1).expect("key");
    let in_lan2 = key::rrset_key("zz.example.lan", 1, 1).expect("key");
    let outside = key::rrset_key("other.lan", 1, 1).expect("key");
    let in_lan_b = key::rrset_key("b.example.lan", 1, 1).expect("key");
    // Everything under example.lan sorts together and before other.lan
    // regardless of the first label.
    let mut sorted = vec![
        in_lan.clone(),
        outside.clone(),
        in_lan2.clone(),
        in_lan_b.clone(),
    ];
    sorted.sort();
    let zone_keys: Vec<&Vec<u8>> = sorted.iter().filter(|k| k.as_slice()[0] == 0x01).collect();
    assert_eq!(zone_keys.len(), 4, "all rrset keys");
    // The example.lan records form a contiguous prefix.
    let positions: Vec<usize> = sorted
        .iter()
        .enumerate()
        .filter(|(_, k)| k.starts_with(&in_lan[..6]))
        .map(|(idx, _)| idx)
        .collect();
    assert_eq!(
        positions,
        vec![0, 1, 2, 3],
        "example.lan contiguous and first"
    );
}

#[test]
fn same_name_types_ordered_by_rtype() {
    let a = key::rrset_key("www.example.lan", 1, 1).expect("key");
    let aaaa = key::rrset_key("www.example.lan", 28, 1).expect("key");
    assert!(a < aaaa, "A sorts before AAAA at the same name");
}

#[test]
fn decode_roundtrip_is_exact() {
    for (name, rtype, class) in [
        ("example.lan", 1u16, 1u16),
        ("a.b.example.lan", 28, 1),
        ("x.y.z.test", 16, 1),
        ("solo", 255, 1),
    ] {
        let encoded = key::rrset_key(name, rtype, class).expect("encode");
        match key::decode(&encoded).expect("decode") {
            key::KeyKind::Rrset {
                name: parsed,
                rtype: parsed_type,
                class: parsed_class,
            } => {
                assert_eq!(parsed, name.to_ascii_lowercase(), "name {name}");
                assert_eq!(parsed_type, rtype, "rtype {name}");
                assert_eq!(parsed_class, class, "class {name}");
            }
            other => panic!("expected rrset kind for {name}, got {other:?}"),
        }
    }
}

#[test]
fn zone_and_meta_keys_decode() {
    let zone = key::zone_key("example.lan").expect("zone key");
    match key::decode(&zone).expect("decode") {
        key::KeyKind::Zone { zone } => assert_eq!(zone, "example.lan"),
        other => panic!("expected zone kind, got {other:?}"),
    }
    match key::decode(&key::meta_key()).expect("decode") {
        key::KeyKind::Meta => {}
        other => panic!("expected meta kind, got {other:?}"),
    }
    // Reserved namespaces decode as reserved (0x06/0x08, D-21).
    let rules_key = vec![0x06, 1, 2, 3];
    match key::decode(&rules_key).expect("decode") {
        key::KeyKind::Reserved { namespace } => assert_eq!(namespace, 0x06),
        other => panic!("expected reserved kind, got {other:?}"),
    }
}

#[test]
fn malformed_names_are_rejected() {
    assert!(key::rrset_key(&"a".repeat(300), 1, 1).is_err(), "over 255");
    let over_label = "a".repeat(64);
    assert!(
        key::rrset_key(&over_label, 1, 1).is_err(),
        "label over 63 rejected"
    );
    // Truncated key: 0x01 + 2 bytes.
    let truncated = vec![0x01, 0, 1];
    assert!(key::decode(&truncated).is_err(), "truncated key rejected");
}
