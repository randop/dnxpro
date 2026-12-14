//! Buffa-generated protobuf module wiring (plan section 6: "src/proto —
//! Buffa-generated module wiring only (no logic)").
//!
//! The three schemas under `proto/dnxpro/{storage,rules,control}/v1` are
//! compiled by `buffa-build` (see `build.rs`) into generated Rust types;
//! this module pulls them in and re-exports them flat. Binary encoding only;
//! no JSON. The `wire` module is gone: the codec is Buffa's.
//!
//! Thin `Ext` traits adapt the generated `encode_to_vec`/`decode_from_slice`
//! API to the `encode(&mut Vec)`/`decode(&[u8])` shape the repositories use,
//! so no call site hand-rolls protobuf bytes.

/// The generated module tree (`dnxpro::{storage,rules,control}::v1`).
pub mod gen {
    // Buffa-generated code: the generator emits its own allow header; this
    // module-level gate keeps the crate's strict lints (missing_docs,
    // pedantic clippy, ...) from firing on generated items.
    #![allow(
        non_camel_case_types,
        dead_code,
        unused_imports,
        unused_qualifications,
        missing_docs,
        clippy::all,
        clippy::pedantic,
        clippy::nursery,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason,
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        clippy::must_use_candidate,
        clippy::module_name_repetitions,
        clippy::doc_markdown,
        elided_lifetimes_in_paths
    )]
    include!(concat!(env!("OUT_DIR"), "/dnxpro_proto.rs"));
}

pub mod control;
pub mod rules;
pub mod storage;

pub use buffa::DecodeError;
