# D-1 — Ring access via the `io-uring` crate (pinned)

Context: plan rev3 section 3.2. The crate (=0.7.17) ships prebuilt bindings
only for 64-bit targets and refuses ARMv7 at compile time.
Decision: use the crate everywhere in `src/io`, pinned exactly
(`io-uring = "=0.7.17"`). On ARMv7, build with
`--cfg io_uring_skip_arch_check` only while
`scripts/check-io-uring-abi.sh` passes for the pinned version (version guard
in the script; update it on every bump). Fallbacks if the gate fails:
vendored ARMv7 bindings or an own raw layer (plan D-1).
Evidence: `scripts/arm-release.sh check --target armv7-unknown-linux-musleabihf` passes with
the gated cfg; host ABI comparison (C vs crate bindings) passes.
