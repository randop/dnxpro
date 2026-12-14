//! Generated protobuf types. This module contains no handwritten logic.
//!
//! Code generation is performed by `build.rs` with Buffa. JSON generation is
//! disabled; the only JSON in the project is the deliberately small HTTP edge
//! in `src/api`.

#[allow(clippy::derivable_impls, clippy::match_single_binding)]
pub mod control {
    include!(concat!(env!("OUT_DIR"), "/dnxpro.control.v1.rs"));
}

#[allow(clippy::derivable_impls, clippy::match_single_binding)]
pub mod rules {
    include!(concat!(env!("OUT_DIR"), "/dnxpro.rules.v1.rs"));
}

#[allow(clippy::derivable_impls, clippy::match_single_binding)]
pub mod storage {
    include!(concat!(env!("OUT_DIR"), "/dnxpro.storage.v1.rs"));
}
