# D-3 — JSON at the HTTP edge via `serde-json-core`

Context: plan section 12.5 called for a minimal codec in `api/json.rs`
behind `api-json`. Project direction (operator instruction) selects
https://github.com/rust-embedded-community/serde-json-core instead.
Decision: `serde-json-core` 0.7 behind feature `api-json`, used in
`src/api/json.rs`. The crate has no dynamic `Value` and no
`deserialize_any`, so requests deserialize into typed DTOs
(`from_slice_escaped`) and responses are built as bounded `Value`s and
serialized with `to_slice`. Duplicate keys, floats into integer fields,
trailing data, depth and string-length limits are enforced by the DTO layer
plus the module pre-scan. JSON never reaches storage, config or the control
protocol; `application/x-protobuf` remains available, and builds without
`api-json` reject JSON media types.

Update: responses are typed `Serialize` DTOs rather than a hand-rolled
bounded `Value`, and `serde-json-core` is linked by the `api` feature
(without its unused `heapless` default feature) so serialization —
including RFC 9457 problem documents and the health endpoints — works in
protobuf-only builds. `api-json` now gates only JSON request parsing and
`application/json` negotiation; the crate choice, typed-DTO requests and
the bounds pre-scan are unchanged.
