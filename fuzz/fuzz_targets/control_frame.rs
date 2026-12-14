#![no_main]
//! Fuzz the control-socket frame decoder: length-prefixed frames must be
//! bounded, never allocate past the cap, and never panic.

use dnxpro::io::uds::frame::FrameDecoder;
use libfuzzer_sys::fuzz_target;

const REQUEST_CAP: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    let mut decoder = FrameDecoder::new();
    // Feed in two chunks to exercise partial-delivery state.
    let (a, b) = data.split_at(data.len() / 2);
    for chunk in [a, b] {
        if let Ok(Some(_payload)) = decoder.feed(chunk, REQUEST_CAP) {
            // A frame that completed must stay within the cap.
            debug_assert!(_payload.len() <= REQUEST_CAP);
        }
    }
});
