#!/bin/sh
# Bootstrap the pinned musl.cc ARMv7 cross toolchain plus the Rust target.
#
# The target is static musl (armv7-unknown-linux-musleabihf, plan rev3
# section 15.2). Set MUSL_CC_SHA256 to the SHA-256 of the downloaded archive
# to verify it before extraction; when unset the script prints the observed
# hash so it can be pinned from a known-good download.
set -eu

MUSL_CC_URL="${MUSL_CC_URL:-https://musl.cc/armv7-linux-musleabihf-cross.tgz}"
INSTALL_DIR="${HOME}/opt/armv7l-linux-musleabihf-cross"
WORK_DIR="${TMPDIR:-/tmp}/dnxpro-musl-bootstrap.$$"
mkdir -p "${WORK_DIR}"
trap 'rm -rf "${WORK_DIR}"' EXIT INT TERM

echo "==> downloading ${MUSL_CC_URL}"
curl -fL -o "${WORK_DIR}/toolchain.tgz" "${MUSL_CC_URL}"
OBSERVED_SHA256="$(sha256sum "${WORK_DIR}/toolchain.tgz" | cut -d' ' -f1)"
echo "observed sha256: ${OBSERVED_SHA256}"
if [ -n "${MUSL_CC_SHA256:-}" ]; then
    if [ "${OBSERVED_SHA256}" != "${MUSL_CC_SHA256}" ]; then
        echo "ERROR: toolchain archive hash mismatch (want ${MUSL_CC_SHA256})" >&2
        exit 1
    fi
    echo "==> sha256 verified"
else
    echo "WARNING: MUSL_CC_SHA256 is unset; pin the observed hash for reproducible bootstraps" >&2
fi

echo "==> installing to ${INSTALL_DIR}"
mkdir -p "${INSTALL_DIR}"
tar -xzf "${WORK_DIR}/toolchain.tgz" -C "${INSTALL_DIR}" --strip-components=1

echo "==> adding Rust target armv7-unknown-linux-musleabihf"
rustup target add armv7-unknown-linux-musleabihf

ARM_GCC="${INSTALL_DIR}/bin/armv7l-linux-musleabihf-gcc"
if [ ! -x "${ARM_GCC}" ]; then
    # Some archives nest the tree one level deeper.
    ARM_GCC="$(find "${INSTALL_DIR}" -name 'armv7l-linux-musleabihf-gcc' -type f | head -n 1)"
fi
echo "==> cross compiler: ${ARM_GCC}"
"${ARM_GCC}" --version | head -n 1

cat > "${WORK_DIR}/hello.c" <<'EOF'
#include <stdio.h>
int main(void) { puts("arm musl toolchain ok"); return 0; }
EOF
"${ARM_GCC}" -static -o "${WORK_DIR}/hello" "${WORK_DIR}/hello.c"
file "${WORK_DIR}/hello"

echo "Bootstrap complete. Add the toolchain to PATH for .cargo/config.toml:"
echo "  export PATH=\"${INSTALL_DIR}/bin:\$PATH\""
