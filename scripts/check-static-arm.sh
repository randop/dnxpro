#!/bin/sh
# Verify release binaries are static ELF32 ARM (musl) with no INTERP/NEEDED
# and record stripped sizes against the budget (plan rev3 section 15.2).
#
# Tunables:
#   CARGO_TARGET_DIR   cargo target directory (default: target)
#   MAX_BINARY_BYTES   per-binary size ceiling (default: 2097152 = 2 MiB)
set -eu
cd "$(dirname "$0")/.."

TARGET_DIR="${CARGO_TARGET_DIR:-target}"
TRIPLE="armv7-unknown-linux-musleabihf"
MAX_BINARY_BYTES="${MAX_BINARY_BYTES:-2097152}"
DIR="${TARGET_DIR}/${TRIPLE}/release"

fail() {
    echo "check-static-arm: ERROR: $*" >&2
    exit 1
}

command -v readelf >/dev/null 2>&1 || fail "readelf not found (install binutils)"
command -v file >/dev/null 2>&1 || fail "file not found"

status=0
for bin in dnxpro dnxtool dnxapi; do
    path="${DIR}/${bin}"
    [ -f "${path}" ] || fail "${path} missing; run scripts/arm-release.sh first"
    description="$(file -b "${path}")"
    case "${description}" in
        "ELF 32-bit LSB"*"ARM"*) ;;
        *) echo "check-static-arm: ERROR: ${bin} is not ELF32 ARM: ${description}" >&2; status=1 ;;
    esac
    if readelf -l "${path}" 2>/dev/null | grep -q INTERP; then
        echo "check-static-arm: ERROR: ${bin} has an INTERP segment (not static)" >&2
        status=1
    fi
    if readelf -d "${path}" 2>/dev/null | grep -q NEEDED; then
        echo "check-static-arm: ERROR: ${bin} has NEEDED entries (not static):" >&2
        readelf -d "${path}" | grep NEEDED >&2
        status=1
    fi
    size="$(stat -c %s "${path}" 2>/dev/null || stat -f %z "${path}")"
    if [ "${size}" -gt "${MAX_BINARY_BYTES}" ]; then
        echo "check-static-arm: ERROR: ${bin} is ${size} bytes, over the ${MAX_BINARY_BYTES}-byte budget" >&2
        status=1
    fi
    echo "check-static-arm: ${bin}: ${size} bytes (budget ${MAX_BINARY_BYTES})"
done

[ "${status}" -eq 0 ] || exit 1
echo "check-static-arm: PASS"
