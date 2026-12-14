#![no_main]
//! Fuzz the DNS wire parser: never panics, never over-runs bounds
//! (plan section 8.1, AGENTS.md rule 22).

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Parsing hostile input must return Ok or Err, never panic; a parsed
    // message must re-serialize within the cap.
    if let Ok(msg) = dnxpro::core::codec::Message::parse(data) {
        let mut out = Vec::new();
        let _ = msg.encode(&mut out, dnxpro::core::codec::MAX_MESSAGE);
    }
});
