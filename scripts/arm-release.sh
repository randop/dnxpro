#!/bin/sh
# Static musl ARMv7 release build (plan rev3 sections 4.2, 15.2).
# Refuses to build unless the io_uring ABI gate passes for the pinned
# crate version, then verifies the resulting ELFs are fully static.
set -eu
cd "$(dirname "$0")/.."

echo "==> io_uring ABI gate"
REQUIRE_ARM_ABI="${REQUIRE_ARM_ABI:-0}" scripts/check-io-uring-abi.sh

if ! command -v armv7l-linux-musleabihf-gcc >/dev/null 2>&1; then
    echo "ERROR: armv7l-linux-musleabihf-gcc not in PATH." >&2
    echo "Run scripts/bootstrap-arm-musl.sh and add its bin/ directory to PATH." >&2
    exit 1
fi

echo "==> cargo build --release --target armv7-unknown-linux-musleabihf"
cargo build --release --target armv7-unknown-linux-musleabihf

echo "==> static ELF verification"
scripts/check-static-arm.sh
echo "arm-release: PASS"
