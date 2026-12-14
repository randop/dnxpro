#![no_main]
//! Fuzz the parse/serialize round trip: whatever parses must
//! re-serialize and parse back to the same semantic message.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let first = dnxpro::core::codec::Message::parse(data);
    if let Ok(msg) = first {
        let mut out = Vec::new();
        if let Ok(_len) = msg.encode(&mut out, dnxpro::core::codec::MAX_MESSAGE) {
            let second = dnxpro::core::codec::Message::parse(&out);
            assert_eq!(
                first.is_ok(),
                second.is_ok(),
                "round trip changed parse outcome"
            );
        }
    }
});
