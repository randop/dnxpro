#![no_main]
//! Fuzz the binary key decoder: arbitrary bytes must decode to Ok or
//! KeyError, never panic, and a decoded RRset key must re-encode to the
//! same bytes (plan section 9.4).

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(kind) = dnxpro::storage::key::decode(data) {
        if let dnxpro::storage::key::KeyKind::Rrset { name, rtype, class } = kind {
            if let Ok(encoded) = dnxpro::storage::key::rrset_key(&name, rtype, class) {
                assert_eq!(
                    data, &encoded[..],
                    "rrset key re-encode must be byte-identical"
                );
            }
        }
    }
});
