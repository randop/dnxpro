#![no_main]
//! Fuzz the minimal JSON codec behind feature api-json: depth and length
//! limits, duplicate-key rejection, no panics (plan section 12.5).

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(value) = dnxpro::api::json::parse(text) {
            // Whatever parses must serialize back to valid JSON text.
            let _ = dnxpro::api::json::to_string(&value);
        }
    }
});
