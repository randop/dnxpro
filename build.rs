use std::path::PathBuf;

#[expect(
    clippy::expect_used,
    reason = "build script: OUT_DIR is always set by cargo and codegen failure is fatal"
)]
fn main() {
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR is set by cargo"));
    println!("cargo:rerun-if-changed=proto");
    println!("cargo:rerun-if-changed=build.rs");

    let files: Vec<PathBuf> = [
        "proto/dnxpro/storage/v1/storage.proto",
        "proto/dnxpro/rules/v1/rules.proto",
        "proto/dnxpro/control/v1/control.proto",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect();

    buffa_build::Config::new()
        .files(&files)
        .includes(&["proto"])
        .out_dir(&out_dir)
        .file_per_package(true)
        .generate_views(false)
        .generate_json(false)
        .generate_text(true)
        .compile()
        .expect("protobuf code generation failed");
}
