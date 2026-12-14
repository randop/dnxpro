# 0003 — Hand-rolled protobuf wire codecs instead of Buffa-generated code

- Status: REVERTED 2026-12-14 — superseded: all three schemas are now
  Buffa-generated (`buffa` 0.9.2 + `buffa-build`; see
  docs/third-party-components.md). This record is kept for history.
- Original status: accepted
- Date: 2026-12-13

## Context

Buffa (the plan's schema toolchain) was not fetchable, and the plan
already required "Protobuf codegen runs on the host; commit generated
sources or pin the generator for reproducibility".

## Outcome

`src/proto/wire.rs` is a bounded encoder/decoder for **standard protobuf
wire format** (varint tags, length-delimited fields, unknown-field
preservation on round-trip). `src/proto/{storage,control,rules}.rs`
mirror the `.proto` message definitions in `proto/dnxpro/…` exactly
(field numbers and names match, so the `.proto` files remain the source
of truth for schema evolution). Any conformant protobuf runtime can
interoperate with the storage values and control frames.

The rules that follow the generated-code policy still hold: `src/proto`
contains no logic, only codecs; `#[allow]`/`#[expect]` freedom exists
there as with generated code; decoding fails closed on oversized
payloads (`tests/schema_compat.rs`).

## Revisit when

A Buffa version pair can be pinned in the build environment; regenerate
`src/proto/*` and diff against the hand-rolled codecs as a compatibility
check before deleting them.
