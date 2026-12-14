//! build.rs: Buffa code generation (plan section 6, "build.rs — only if
//! buffa-build is selected": it is selected).
//!
//! Compiles `proto/dnxpro/{storage,rules,control}/v1/*.proto` into Rust
//! modules via `buffa-build` + `protoc` into `OUT_DIR`, and emits a module
//! tree include file `dnxpro_proto.rs` that `src/proto` pulls in.
//!
//! `protoc` is located on `PATH` or through the `PROTOC` environment
//! variable (same convention as prost-build/tonic-build).

fn main() {
    let protos: &[&str] = &[
        "proto/dnxpro/storage/v1/storage.proto",
        "proto/dnxpro/rules/v1/rules.proto",
        "proto/dnxpro/control/v1/control.proto",
    ];
    for proto in protos {
        println!("cargo:rerun-if-changed={proto}");
    }
    println!("cargo:rerun-if-changed=proto/dnxpro/storage/v1/storage.proto");
    println!("cargo:rerun-if-env-changed=PROTOC");

    buffa_build::Config::new()
        .files(protos)
        .includes(&["proto"])
        .generate_views(true)
        .include_file("dnxpro_proto.rs")
        .compile()
        .expect("buffa code generation failed");
}
