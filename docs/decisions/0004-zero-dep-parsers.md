# 0004 — Zero-dependency parsers for TOML, HTTP and JSON

- Status: PARTIALLY REVERTED 2026-12-14 — `httparse` is now the HTTP parser
  and `thiserror` the error surface outside `src/io`; the strict TOML subset
  and the `api-json` codec remain zero-dep by design (D-3). See
  docs/third-party-components.md.
- HTTP superseded 2026-12-14 — the hand-rolled parser/response builder in
  `src/api/http.rs` (and the direct `httparse` dependency) are deleted;
  `dnxapi` now serves HTTP with hyper 1.x (`http1` + `server`) on the
  project's io_uring `hyper::rt` adapters and timer (plan §12, D-23).
  Hyper owns parsing, keep-alive, `Date` and framing; `src/api/http.rs`
  keeps only the adapters, the bounded body collect and the service.
  `httparse` remains in the tree solely as hyper's internal parser.
  Wire behaviour is covered by `tests/api_http.rs`.
- Original status: accepted
- Date: 2026-12-13

## Context

The plan selected `httparse` + own router, `thiserror` outside `src/io`
and a minimal JSON codec behind `api-json`. AGENTS.md's dependency rule:
"prefer 50 lines of local code to a dependency tree". `httparse` and
`thiserror` were fetchable via crates.io but add audit surface and
compile cost on a 256 MiB NAND target for very little code volume.

## Outcome

Hand-written, bounded, fuzz-targeted parsers, all behind the same
boundaries the plan set:

- `src/core/config/toml.rs` — strict TOML subset for the §13.1 config
  contract (tables, arrays of tables, strings, integers, booleans;
  unknown keys are errors).
- `src/api/http.rs` — bounded HTTP/1.1 parser (Content-Length bodies,
  chunked requests rejected, header/body/idle limits).
- `src/api/json.rs` — minimal JSON codec behind feature `api-json`;
  depth and length limits, duplicate-key rejection.
- Hand-written `Display`/`Error` impls everywhere instead of `thiserror`
  (which the plan already restricted to compile-time derive).

`hickory-proto` as a differential oracle was dropped for this build
environment; codec correctness is covered by round-trip property tests,
golden fixtures and `fuzz/` targets.

## Revisit when

Any parser shows a correctness gap: pull the maintained crate in
deliberately (single dependency, sized for ARM32) rather than patching
the local parser ad hoc.
