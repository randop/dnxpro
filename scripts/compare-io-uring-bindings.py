#!/usr/bin/env python3
"""Compare two key=value ABI probe outputs (C vs Rust bindgen layout).

Usage: compare-io-uring-bindings.py <c-probe-output> <rust-probe-output>
Exits non-zero and prints every mismatching key when they differ.
"""

import sys


def load(path: str) -> dict[str, str]:
    values = {}
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            key, sep, value = line.partition("=")
            if sep:
                values[key.strip()] = value.strip()
    return values


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__.strip())
        return 2
    c_values = load(sys.argv[1])
    rust_values = load(sys.argv[2])
    if not c_values or not rust_values:
        print("error: empty probe output", file=sys.stderr)
        return 1
    mismatches = []
    for key in sorted(set(c_values) | set(rust_values)):
        if c_values.get(key) != rust_values.get(key):
            mismatches.append(
                f"{key}: C={c_values.get(key)!r} rust={rust_values.get(key)!r}"
            )
    if mismatches:
        print("io_uring ABI mismatch between C headers and crate bindings:")
        for line in mismatches:
            print(f"  {line}")
        return 1
    print(f"io_uring ABI layouts agree on {len(c_values)} values")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
