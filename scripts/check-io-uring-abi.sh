#!/bin/sh
# ABI gate for building the io-uring crate on ARMv7 (plan rev3 section 3.2).
#
# The crate (=0.7.17, pinned) ships prebuilt bindings only for 64-bit
# targets and refuses 32-bit ARM at compile time. The sanctioned workaround
# is --cfg io_uring_skip_arch_check (scripts/arm-release.sh), which makes the
# crate use its x86_64 kernel-ABI definitions. That is only sound if those
# layouts are identical on ARMv7. This script proves it for the pinned
# version:
#
#   1. version guard: Cargo.toml/Cargo.lock pin io-uring =0.7.17;
#   2. C probe (_Static_assert + printed sizes/offsets) for the host ABI;
#   3. the same C probe cross-compiled for ARMv7 when the musl cross
#      compiler is available, compared byte-for-byte;
#   4. a Rust probe through the crate's own bindings (host), compared
#      against the C probe.
#
# On every io-uring bump, update PINNED_VERSION below and re-run. Never
# remove this check while the cfg bypass is in use.
set -eu

PINNED_VERSION="0.7.17"
cd "$(dirname "$0")/.."

fail() {
    echo "check-io-uring-abi: ERROR: $*" >&2
    exit 1
}

echo "==> version guard: io-uring =${PINNED_VERSION}"
grep -q "io-uring = { version = \"=${PINNED_VERSION}\"" Cargo.toml \
    || fail "Cargo.toml does not pin io-uring =${PINNED_VERSION} (update this script on bumps)"
grep -A1 'name = "io-uring"' Cargo.lock | grep -q "version = \"${PINNED_VERSION}\"" \
    || fail "Cargo.lock does not resolve io-uring ${PINNED_VERSION}; run cargo update -p io-uring"

WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/dnxpro-abi-check.XXXXXX")
trap 'rm -rf "${WORK_DIR}"' EXIT INT TERM

cat > "${WORK_DIR}/probe.c" <<'EOF'
#include <stddef.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <linux/io_uring.h>
#include <linux/time_types.h>

/* Sizes that must not depend on pointer width. */
_Static_assert(sizeof(struct io_uring_sqe) == 64, "sqe size");
_Static_assert(sizeof(struct io_uring_cqe) == 16, "cqe size");
_Static_assert(sizeof(struct __kernel_timespec) == 16, "timespec size");

int main(void) {
    printf("sizeof_sqe=%zu\n", sizeof(struct io_uring_sqe));
    printf("sizeof_cqe=%zu\n", sizeof(struct io_uring_cqe));
    printf("sizeof_params=%zu\n", sizeof(struct io_uring_params));
    printf("sizeof_timespec=%zu\n", sizeof(struct __kernel_timespec));
    printf("offsetof_sqe_fd=%zu\n", offsetof(struct io_uring_sqe, fd));
    printf("offsetof_sqe_opcode=%zu\n", offsetof(struct io_uring_sqe, opcode));
    printf("offsetof_sqe_user_data=%zu\n", offsetof(struct io_uring_sqe, user_data));
    printf("offsetof_cqe_user_data=%zu\n", offsetof(struct io_uring_cqe, user_data));
    printf("offsetof_cqe_res=%zu\n", offsetof(struct io_uring_cqe, res));
    printf("offsetof_cqe_flags=%zu\n", offsetof(struct io_uring_cqe, flags));
    printf("offsetof_params_sq_entries=%zu\n", offsetof(struct io_uring_params, sq_entries));
    printf("offsetof_params_cq_entries=%zu\n", offsetof(struct io_uring_params, cq_entries));
    printf("offsetof_params_features=%zu\n", offsetof(struct io_uring_params, features));
    printf("offsetof_params_wq_fd=%zu\n", offsetof(struct io_uring_params, wq_fd));
    printf("offsetof_params_flags=%zu\n", offsetof(struct io_uring_params, flags));
    return 0;
}
EOF

HOST_CC="${HOST_CC:-cc}"
command -v "${HOST_CC}" >/dev/null 2>&1 || fail "host C compiler '${HOST_CC}' not found"
echo "==> building host C probe with ${HOST_CC}"
"${HOST_CC}" -std=c11 -Wall -Wextra -Werror -o "${WORK_DIR}/probe-host" "${WORK_DIR}/probe.c"
"${WORK_DIR}/probe-host" > "${WORK_DIR}/c-host.txt"
cat "${WORK_DIR}/c-host.txt"

ARM_CC="${ARM_CC:-armv7l-linux-musleabihf-gcc}"
if command -v "${ARM_CC}" >/dev/null 2>&1; then
    echo "==> cross-compiling C probe for ARMv7 with ${ARM_CC}"
    # The probe only prints constants; run it under qemu-arm when present,
    # otherwise extract the values from a static compile via strings is not
    # possible, so require qemu-arm for the comparison.
    "${ARM_CC}" -static -std=c11 -Wall -Wextra -Werror \
        -o "${WORK_DIR}/probe-arm" "${WORK_DIR}/probe.c"
    if command -v qemu-arm >/dev/null 2>&1; then
        qemu-arm "${WORK_DIR}/probe-arm" > "${WORK_DIR}/c-arm.txt"
        echo "==> comparing ARM C probe against host C probe"
        python3 scripts/compare-io-uring-bindings.py \
            "${WORK_DIR}/c-host.txt" "${WORK_DIR}/c-arm.txt"
    else
        echo "WARNING: qemu-arm not found; ARM layout comparison skipped." >&2
        echo "Install qemu-user (or run on the board) for the full gate." >&2
        if [ "${REQUIRE_ARM_ABI:-0}" = "1" ]; then
            fail "REQUIRE_ARM_ABI=1 but qemu-arm is unavailable"
        fi
    fi
else
    echo "WARNING: ${ARM_CC} not found; ARM layout comparison skipped." >&2
    echo "Run scripts/bootstrap-arm-musl.sh first for the full gate." >&2
    if [ "${REQUIRE_ARM_ABI:-0}" = "1" ]; then
        fail "REQUIRE_ARM_ABI=1 but ${ARM_CC} is unavailable"
    fi
fi

echo "==> building Rust probe through the crate bindings"
mkdir -p "${WORK_DIR}/rustprobe/src"
cat > "${WORK_DIR}/rustprobe/Cargo.toml" <<EOF
[package]
name = "abi-probe"
version = "0.0.0"
edition = "2021"

[dependencies]
io-uring = "=${PINNED_VERSION}"
cfg-if = "1"
libc = "0.2"

[workspace]
EOF
# The crate's sys module is private; include its bindings file directly in
# the probe so the exact layouts the crate compiles with are measured.
SYS_RS="$(find "${CARGO_HOME:-${HOME}/.cargo}/registry/src" \
    -path "*io-uring-${PINNED_VERSION}/src/sys/sys.rs" 2>/dev/null | head -n 1)"
[ -n "${SYS_RS}" ] || fail "crate bindings file for io-uring ${PINNED_VERSION} not found in the cargo registry cache (run cargo fetch first)"
cat > "${WORK_DIR}/rustprobe/src/main.rs" <<'EOF'
mod sys {
    include!(env!("IO_URING_SYS_RS"));
}
use std::mem::{offset_of, size_of};

fn main() {
    // io_uring_sqe / io_uring_cqe / io_uring_params are the kernel structs
    // re-exported by the crate bindings.
    println!("sizeof_sqe={}", size_of::<sys::io_uring_sqe>());
    println!("sizeof_cqe={}", size_of::<sys::io_uring_cqe>());
    println!("sizeof_params={}", size_of::<sys::io_uring_params>());
    println!("sizeof_timespec={}", size_of::<sys::__kernel_timespec>());
    println!("offsetof_sqe_fd={}", offset_of!(sys::io_uring_sqe, fd));
    println!("offsetof_sqe_opcode={}", offset_of!(sys::io_uring_sqe, opcode));
    println!("offsetof_sqe_user_data={}", offset_of!(sys::io_uring_sqe, user_data));
    println!("offsetof_cqe_user_data={}", offset_of!(sys::io_uring_cqe, user_data));
    println!("offsetof_cqe_res={}", offset_of!(sys::io_uring_cqe, res));
    println!("offsetof_cqe_flags={}", offset_of!(sys::io_uring_cqe, flags));
    println!("offsetof_params_sq_entries={}", offset_of!(sys::io_uring_params, sq_entries));
    println!("offsetof_params_cq_entries={}", offset_of!(sys::io_uring_params, cq_entries));
    println!("offsetof_params_features={}", offset_of!(sys::io_uring_params, features));
    println!("offsetof_params_wq_fd={}", offset_of!(sys::io_uring_params, wq_fd));
    println!("offsetof_params_flags={}", offset_of!(sys::io_uring_params, flags));
}
EOF
IO_URING_SYS_RS="${SYS_RS}" cargo run --quiet --manifest-path "${WORK_DIR}/rustprobe/Cargo.toml" \
    > "${WORK_DIR}/rust-host.txt" 2>"${WORK_DIR}/rustprobe.log" \
    || { cat "${WORK_DIR}/rustprobe.log" >&2; fail "Rust ABI probe failed to build/run"; }
echo "==> comparing Rust crate bindings against host C probe"
python3 scripts/compare-io-uring-bindings.py \
    "${WORK_DIR}/c-host.txt" "${WORK_DIR}/rust-host.txt"

echo "check-io-uring-abi: PASS (pinned io-uring ${PINNED_VERSION})"
