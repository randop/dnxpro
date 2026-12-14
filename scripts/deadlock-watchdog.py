#!/usr/bin/env python3
"""Deadlock watchdog runner: static lock-order review + runtime tests.

Runs, in order:

1. `scripts/check-lock-order.py` — static lock-acquisition graph + DFS
   cycle detection over `src/` (skip with `--skip-static`).
2. `cargo test --test deadlock` under a hard wall-clock timeout. On
   timeout the whole process group is killed and the run fails as a
   suspected deadlock (exit 124), instead of hanging CI forever; on
   failure the tail of the test output is printed.

Usage:
    scripts/deadlock-watchdog.py [--timeout SECONDS] [--skip-static]
                                 [--verbose] [-- <cargo-test args>...]

No third-party packages required (stdlib only).
"""

import os
import signal
import subprocess
import sys
import time


def run_static(root: str, verbose: bool) -> bool:
    print("==> static lock-order review (scripts/check-lock-order.py)")
    proc = subprocess.run(
        [sys.executable, os.path.join(root, "scripts", "check-lock-order.py"), "--graph"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if verbose or proc.returncode != 0:
        print(proc.stdout, end="")
        print(proc.stderr, end="", file=sys.stderr)
    if proc.returncode != 0:
        print("deadlock-watchdog: FAIL (static lock-order cycle or self-reacquire)",
              file=sys.stderr)
        return False
    print("deadlock-watchdog: static lock-order review passed")
    return True


def run_runtime_tests(root: str, timeout_secs: int, extra_args, verbose: bool) -> bool:
    cmd = ["cargo", "test", "--test", "deadlock", "--", "--nocapture", *extra_args]
    print(f"==> runtime deadlock suite (timeout {timeout_secs}s): {' '.join(cmd)}")
    started = time.monotonic()
    proc = subprocess.Popen(
        cmd,
        cwd=root,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        start_new_session=True,
    )
    try:
        output, _ = proc.communicate(timeout=timeout_secs)
    except subprocess.TimeoutExpired:
        elapsed = time.monotonic() - started
        print(f"deadlock-watchdog: HANG DETECTED after {elapsed:.1f}s "
              f"(limit {timeout_secs}s); killing process group", file=sys.stderr)
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            output, _ = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            output = ""
        if output:
            print("--- test output (tail) ---", file=sys.stderr)
            print("\n".join(output.splitlines()[-40:]), file=sys.stderr)
        print("deadlock-watchdog: FAIL (suspected deadlock / hang)", file=sys.stderr)
        return False

    elapsed = time.monotonic() - started
    if verbose:
        print(output, end="")
    if proc.returncode != 0:
        print(f"--- test output (tail, {elapsed:.1f}s) ---", file=sys.stderr)
        print("\n".join(output.splitlines()[-40:]), file=sys.stderr)
        print("deadlock-watchdog: FAIL (runtime deadlock suite)", file=sys.stderr)
        return False
    print(f"deadlock-watchdog: runtime suite passed in {elapsed:.1f}s")
    return True


def main(argv):
    timeout_secs = 120
    skip_static = False
    verbose = False
    extra = []
    args = list(argv[1:])
    while args:
        arg = args.pop(0)
        if arg == "--timeout":
            if not args:
                print("deadlock-watchdog: --timeout needs a value", file=sys.stderr)
                return 2
            timeout_secs = int(args.pop(0))
        elif arg == "--skip-static":
            skip_static = True
        elif arg == "--verbose":
            verbose = True
        elif arg in ("-h", "--help"):
            print(__doc__.strip())
            return 0
        elif arg == "--":
            extra = args
            break
        else:
            print(f"deadlock-watchdog: unknown argument {arg!r}", file=sys.stderr)
            return 2

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ok = True
    if not skip_static:
        ok = run_static(root, verbose) and ok
    ok = run_runtime_tests(root, timeout_secs, extra, verbose) and ok
    if ok:
        print("deadlock-watchdog: PASS")
        return 0
    print("deadlock-watchdog: FAIL", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
