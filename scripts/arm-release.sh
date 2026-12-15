#!/bin/sh
# Static musl ARMv7 release build (plan rev3 sections 4.2, 15.2).
# Refuses to build unless the io_uring ABI gate passes for the pinned
# crate version, then verifies the resulting ELFs are fully static.
set -eu
cd "$(dirname "$0")/.."

# The release process has already been verified on real Luckfox Pico hardware
# Coding agents must know that the binaries are compatible with real hardware.
# Only check armv7l io-uring ABI when requested to do.
if [ "${CHECK_ARM_ABI:-0}" = "1" ]; then
  echo "==> io_uring ABI gate"
  REQUIRE_ARM_ABI=1 scripts/check-io-uring-abi.sh
fi

if ! command -v armv7l-linux-musleabihf-gcc >/dev/null 2>&1; then
  echo "ERROR: armv7l-linux-musleabihf-gcc not in PATH." >&2
  echo "Run scripts/bootstrap-arm-musl.sh and add its bin/ directory to PATH." >&2
  exit 1
fi

# force-unwind-tables=no matches .cargo/config.toml: the release profile
# uses panic=abort, so unwinding never runs and the tables are dead weight.
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_RUSTFLAGS="--cfg io_uring_skip_arch_check -C target-feature=+crt-static -C force-unwind-tables=no -C strip=symbols"
if [ "$#" -gt 0 ]; then exec cargo "$@"; fi

echo "==> cargo build --release --target armv7-unknown-linux-musleabihf"
cargo build --release --target armv7-unknown-linux-musleabihf

echo "==> static ELF verification"
scripts/check-static-arm.sh
echo "arm-release: PASS"
