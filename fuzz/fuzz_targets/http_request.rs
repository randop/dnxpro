#![no_main]
//! Fuzz the bounded HTTP/1.1 request parser (dnxapi edge).

use dnxpro::api::http::RequestParser;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut parser = RequestParser::default();
    let (a, b) = data.split_at(data.len() / 2);
    for chunk in [a, b] {
        let _ = parser.feed(chunk);
    }
});
