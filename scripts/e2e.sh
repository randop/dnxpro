#!/usr/bin/env bash
# dnxpro end-to-end test driver.
#
# Builds the three binaries (unless --skip-build), starts a mock upstream,
# the daemon, and the HTTP API on loopback ports inside a temporary
# directory, then exercises:
#
#   * configuration validation
#   * dnxtool status/stats/query/cache/record/zone/upstream/config/storage
#   * raw DNS over UDP and TCP (local answers and forwarded answers)
#   * upstream failover (silent first upstream -> mock second upstream)
#   * bearer-token management and the REST API (auth, scopes, JSON DTOs,
#     ETags, problem+json, deferred rules)
#   * restart persistence of a durable record
#
# Usage:
#   scripts/e2e.sh [--debug] [--skip-build] [--keep-tmp] [--verbose]
#
# Environment:
#   DNX_E2E_PROFILE=release|debug   binary profile (default: release)
#   DNX_E2E_SKIP_BUILD=1            reuse existing binaries
#   DNX_E2E_KEEP_TMP=1              keep the temporary work directory
#   DNX_E2E_VERBOSE=1               print captured command output
#
# Requires: bash, cargo (unless --skip-build), python3, /proc (for the
# effective-gid lookup; falls back to `id -g`).

set -u -o pipefail

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="${DNX_E2E_PROFILE:-release}"
SKIP_BUILD="${DNX_E2E_SKIP_BUILD:-0}"
KEEP_TMP="${DNX_E2E_KEEP_TMP:-0}"
VERBOSE="${DNX_E2E_VERBOSE:-0}"

usage() {
    sed -n '2,28p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
    case "$1" in
        --debug) PROFILE="debug" ;;
        --release) PROFILE="release" ;;
        --skip-build) SKIP_BUILD=1 ;;
        --keep-tmp) KEEP_TMP=1 ;;
        --verbose) VERBOSE=1 ;;
        -h | --help) usage; exit 0 ;;
        *) echo "e2e: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

case "$PROFILE" in
    release | debug) ;;
    *) echo "e2e: DNX_E2E_PROFILE must be release or debug (got: $PROFILE)" >&2; exit 2 ;;
esac

BIN_DIR="${ROOT_DIR}/target/${PROFILE}"
DNXPRO_BIN="${BIN_DIR}/dnxpro"
DNXTOOL_BIN="${BIN_DIR}/dnxtool"
DNXAPI_BIN="${BIN_DIR}/dnxapi"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/dnxpro-e2e.XXXXXX")"
CONTROL_SOCKET="${WORK_DIR}/control.sock"
CONFIG_FILE="${WORK_DIR}/dnxpro.toml"
STORE_DIR="${WORK_DIR}/store"
TOKEN_FILE="${WORK_DIR}/api-tokens"
HELPER="${WORK_DIR}/e2e_helpers.py"
DAEMON_LOG="${WORK_DIR}/dnxpro.log"
API_LOG="${WORK_DIR}/dnxapi.log"
MOCK_LOG="${WORK_DIR}/mock-upstream.log"

DAEMON_PID=""
API_PID=""
MOCK_PID=""
DNS_PORT=""
API_PORT=""
MOCK_GOOD_PORT=""
MOCK_BLACKHOLE_PORT=""
ADMIN_TOKEN=""
READ_TOKEN=""

TESTS_RUN=0
TESTS_FAILED=0
LAST_OUTPUT=""
LAST_STATUS=0
HTTP_STATUS=0
HTTP_BODY=""
HTTP_HEADERS=""

# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

pass() {
    TESTS_RUN=$((TESTS_RUN + 1))
    printf 'ok %d - %s\n' "$TESTS_RUN" "$1"
}

fail() {
    TESTS_RUN=$((TESTS_RUN + 1))
    TESTS_FAILED=$((TESTS_FAILED + 1))
    printf 'not ok %d - %s\n' "$TESTS_RUN" "$1" >&2
}

print_output_tail() {
    # $1 = output text: keep failure diagnostics bounded but useful.
    printf '%s\n' "$1" | tail -n 20 | sed 's/^/    | /' >&2
}

assert_contains() {
    local description="$1" needle="$2" haystack="$3"
    if [[ "$haystack" == *"$needle"* ]]; then
        pass "$description"
    else
        fail "$description (missing: $needle)"
        print_output_tail "$haystack"
    fi
}

assert_not_contains() {
    local description="$1" needle="$2" haystack="$3"
    if [[ "$haystack" != *"$needle"* ]]; then
        pass "$description"
    else
        fail "$description (unexpected: $needle)"
        print_output_tail "$haystack"
    fi
}

assert_status() {
    local description="$1" expected="$2" actual="$3"
    if [ "$actual" -eq "$expected" ]; then
        pass "$description"
    else
        fail "$description (status $actual, expected $expected)"
        print_output_tail "$LAST_OUTPUT"
    fi
}

assert_last_ok() {
    assert_status "$1" 0 "$LAST_STATUS"
}

assert_last_contains() {
    assert_contains "$1" "$2" "$LAST_OUTPUT"
}

assert_last_not_contains() {
    assert_not_contains "$1" "$2" "$LAST_OUTPUT"
}

capture() {
    LAST_OUTPUT="$("$@" 2>&1)"
    LAST_STATUS=$?
    if [ "$VERBOSE" = "1" ]; then
        printf '$ %s\n' "$*" >&2
        printf '%s\n' "$LAST_OUTPUT" >&2
    fi
    return 0
}

expect_ok() {
    local description="$1" needle="${2:-}"
    shift
    if [ $# -gt 0 ] && [ -n "$needle" ] && [ "$1" = "--" ]; then
        shift
    fi
    capture "$@"
    assert_last_ok "$description"
    if [ -n "$needle" ]; then
        assert_last_contains "$description output" "$needle"
    fi
}

expect_fail_contains() {
    local description="$1" needle="$2"
    shift 2
    capture "$@"
    if [ "$LAST_STATUS" -ne 0 ]; then
        pass "$description (non-zero exit)"
    else
        fail "$description (expected failure, got exit 0)"
        print_output_tail "$LAST_OUTPUT"
    fi
    assert_last_contains "$description error" "$needle"
}

dump_logs() {
    local log
    for log in "$DAEMON_LOG" "$API_LOG" "$MOCK_LOG"; do
        if [ -f "$log" ]; then
            printf '\n--- %s (tail) ---\n' "$log" >&2
            tail -n 60 "$log" >&2 || true
        fi
    done
}

fatal() {
    printf 'e2e: FATAL: %s\n' "$*" >&2
    dump_logs
    exit 1
}

tool() {
    "$DNXTOOL_BIN" --socket "$CONTROL_SOCKET" --timeout 5 "$@"
}

pid_running() {
    local pid="${1:-}"
    [ -n "$pid" ] || return 1
    kill -0 "$pid" 2>/dev/null || return 1
    # A zombie still answers kill -0; treat it as exited.
    local state=""
    state="$(ps -o stat= -p "$pid" 2>/dev/null || true)"
    case "$state" in
        Z* | "") return 1 ;;
        *) return 0 ;;
    esac
}

wait_pid_exit() {
    local pid="$1" timeout_secs="${2:-10}" waited=0
    while pid_running "$pid"; do
        if [ "$waited" -ge $((timeout_secs * 10)) ]; then
            return 1
        fi
        sleep 0.1
        waited=$((waited + 1))
    done
    wait "$pid" 2>/dev/null
    return $?
}

stop_pid() {
    local pid="${1:-}" label="${2:-process}"
    [ -n "$pid" ] || return 0
    if pid_running "$pid"; then
        kill "$pid" 2>/dev/null || true
        if ! wait_pid_exit "$pid" 5; then
            printf 'e2e: %s did not exit after SIGTERM; sending SIGKILL\n' "$label" >&2
            kill -9 "$pid" 2>/dev/null || true
            wait_pid_exit "$pid" 5 || true
        fi
    else
        wait "$pid" 2>/dev/null || true
    fi
}

cleanup() {
    local rc=$?
    trap - EXIT INT TERM
    stop_pid "$API_PID" "dnxapi"
    stop_pid "$DAEMON_PID" "dnxpro"
    stop_pid "$MOCK_PID" "mock upstream"
    if [ "$rc" -ne 0 ] || [ "$TESTS_FAILED" -gt 0 ] || [ "$VERBOSE" = "1" ]; then
        dump_logs
    fi
    if [ "$KEEP_TMP" = "1" ] || [ "$rc" -ne 0 ] || [ "$TESTS_FAILED" -gt 0 ]; then
        printf 'e2e: work directory preserved at %s\n' "$WORK_DIR" >&2
    else
        rm -rf "$WORK_DIR"
    fi
    exit "$rc"
}
trap cleanup EXIT INT TERM

# HTTP via the python helper: body -> $HTTP_BODY, headers -> $HTTP_HEADERS.
http_call() {
    local method="$1" path="$2" token="${3:--}" body="${4:--}" content_type="${5:--}"
    local body_file="${WORK_DIR}/http-body.out" header_file="${WORK_DIR}/http-headers.out"
    LAST_OUTPUT=""
    python3 "$HELPER" http "$method" "http://127.0.0.1:${API_PORT}${path}" \
        "$token" "$body" "$content_type" >"$body_file" 2>"$header_file"
    LAST_STATUS=$?
    HTTP_BODY="$(cat "$body_file" 2>/dev/null || true)"
    HTTP_HEADERS="$(cat "$header_file" 2>/dev/null || true)"
    HTTP_STATUS="$(printf '%s\n' "$HTTP_HEADERS" | sed -n 's/^HTTP_STATUS=//p' | head -n 1)"
    HTTP_STATUS="${HTTP_STATUS:-0}"
    LAST_OUTPUT="${HTTP_BODY}"
    return 0
}

assert_http() {
    local description="$1" expected="$2" needle="${3:-}"
    if [ "$HTTP_STATUS" -eq "$expected" ]; then
        pass "$description"
    else
        fail "$description (HTTP $HTTP_STATUS, expected $expected)"
        print_output_tail "$HTTP_BODY"
        return
    fi
    if [ -n "$needle" ]; then
        assert_contains "$description body" "$needle" "$HTTP_BODY"
    fi
}

assert_http_header_contains() {
    assert_contains "$1" "$2" "$HTTP_HEADERS"
}

# --------------------------------------------------------------------------
# Python helper (ports, mock upstream, raw DNS, HTTP client)
# --------------------------------------------------------------------------

write_helper() {
    cat >"$HELPER" <<'PYEOF'
#!/usr/bin/env python3
import http.client
import os
import random
import select
import signal
import socket
import struct
import sys
import time
from urllib.parse import urlparse


def allocate_ports(count, dual_first=False):
    """Allocate `count` distinct loopback ports (first optionally UDP+TCP)."""
    held = []
    ports = []
    for index in range(count):
        dual = dual_first and index == 0
        for _ in range(100):
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.bind(("127.0.0.1", 0))
            port = udp.getsockname()[1]
            if dual:
                tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    tcp.bind(("127.0.0.1", port))
                except OSError:
                    udp.close()
                    tcp.close()
                    continue
                held.append(tcp)
            held.append(udp)
            ports.append(port)
            break
        else:
            raise RuntimeError("could not allocate a free port")
    for sock in held:
        sock.close()
    return ports


def read_name(data, offset):
    labels = []
    jumped = False
    next_offset = None
    jumps = 0
    while True:
        if offset >= len(data):
            raise ValueError("name beyond packet")
        length = data[offset]
        if length == 0:
            if not jumped:
                next_offset = offset + 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("truncated compression pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                next_offset = offset + 2
            offset = pointer
            jumped = True
            jumps += 1
            if jumps > 20:
                raise ValueError("compression loop")
            continue
        if length & 0xC0:
            raise ValueError("invalid label bits")
        offset += 1
        labels.append(data[offset:offset + length].decode("ascii", "replace"))
        offset += length
    return ".".join(labels), next_offset


def parse_qname_end(data):
    _, offset = read_name(data, 12)
    return offset + 4


def build_response(query, answer_ip):
    txid, _flags, qd, _an, _ns, _ar = struct.unpack("!HHHHHH", query[:12])
    qend = parse_qname_end(query)
    qtype, qclass = struct.unpack("!HH", query[qend - 4:qend])
    header = struct.pack("!HHHHHH", txid, 0x8180, qd, 1, 0, 0)
    answer = struct.pack("!HHHIH", 0xC00C, qtype, qclass, 60, 4)
    return header + query[12:qend] + answer + socket.inet_aton(answer_ip)


def mock_upstream(ready_file, answer_ip):
    def stop_handler(signum, frame):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, stop_handler)
    signal.signal(signal.SIGINT, stop_handler)
    blackhole = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    blackhole.bind(("127.0.0.1", 0))
    good = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    good.bind(("127.0.0.1", 0))
    tmp = ready_file + ".tmp"
    with open(tmp, "w", encoding="ascii") as fh:
        fh.write(f"blackhole={blackhole.getsockname()[1]}\n")
        fh.write(f"good={good.getsockname()[1]}\n")
    os.replace(tmp, ready_file)
    # The blackhole socket is intentionally never read: datagrams sent to it
    # are accepted by the kernel and silently dropped.
    while True:
        try:
            readable, _, _ = select.select([good], [], [], 0.5)
        except (OSError, ValueError):
            continue
        if not readable:
            continue
        try:
            data, peer = good.recvfrom(65535)
            response = build_response(data, answer_ip)
        except Exception:
            continue
        try:
            good.sendto(response, peer)
        except OSError:
            continue


def build_query(name, qtype=1):
    txid = random.randrange(65536)
    qname = b"".join(
        bytes([len(label)]) + label.encode("ascii")
        for label in name.rstrip(".").split(".") if label
    ) + b"\x00"
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    return txid, header + qname + struct.pack("!HH", qtype, 1)


def parse_dns(data):
    txid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
    offset = 12
    for _ in range(qd):
        _, offset = read_name(data, offset)
        offset += 4
    ips = []
    for _ in range(an + ns + ar):
        _, offset = read_name(data, offset)
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlen]
        if rtype == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(rdata))
        offset += rdlen
    return {
        "id": txid,
        "rcode": flags & 0x000F,
        "answers": len(ips),
        "ips": ips,
    }


def recv_exact(sock, count):
    chunks = []
    remaining = count
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("connection closed early")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def dns_query(host, port, name, qtype_name, transport):
    qtypes = {"A": 1, "AAAA": 28, "CNAME": 5, "NS": 2, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16}
    txid, packet = build_query(name, qtypes[qtype_name.upper()])
    if transport == "tcp":
        with socket.create_connection((host, port), timeout=5) as sock:
            sock.settimeout(5)
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            (length,) = struct.unpack("!H", recv_exact(sock, 2))
            data = recv_exact(sock, length)
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(5)
            sock.sendto(packet, (host, port))
            data, _peer = sock.recvfrom(65535)
    parsed = parse_dns(data)
    if parsed["id"] != txid:
        raise SystemExit(f"id mismatch {parsed['id']} != {txid}")
    print(f"rcode={parsed['rcode']}")
    print(f"answers={parsed['answers']}")
    for ip in parsed["ips"]:
        print(f"answer_ip={ip}")
    return 0


def http_request(method, url, token, body, content_type):
    parsed = urlparse(url)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=5)
    headers = {"Connection": "close"}
    if token != "-":
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if body != "-":
        data = body.encode("utf-8")
        headers["Content-Type"] = "application/json" if content_type == "-" else content_type
        headers["Content-Length"] = str(len(data))
    try:
        conn.request(method, parsed.path or "/", body=data, headers=headers)
        resp = conn.getresponse()
        payload = resp.read()
    except Exception as error:  # connection refused while waiting for startup, etc.
        print(f"HTTP_ERROR={error}", file=sys.stderr)
        return 9
    finally:
        conn.close()
    sys.stdout.write(payload.decode("utf-8", "replace"))
    sys.stderr.write(f"HTTP_STATUS={resp.status}\n")
    for key, value in resp.getheaders():
        sys.stderr.write(f"header:{key.lower()}: {value}\n")
    return 0


def main(argv):
    if len(argv) < 2:
        print("helper: missing subcommand", file=sys.stderr)
        return 2
    command = argv[1]
    if command == "free-ports":
        count = int(argv[2]) if len(argv) > 2 else 1
        dual = len(argv) > 3 and argv[3] == "--dual-first"
        for port in allocate_ports(count, dual_first=dual):
            print(port)
        return 0
    if command == "mock-upstream":
        mock_upstream(argv[2], argv[3])
        return 0
    if command == "dns-query":
        return dns_query(argv[2], int(argv[3]), argv[4], argv[5], argv[6])
    if command == "http":
        return http_request(argv[2], argv[3], argv[4], argv[5], argv[6])
    print(f"helper: unknown subcommand {command}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
PYEOF
    chmod +x "$HELPER"
}

# --------------------------------------------------------------------------
# Startup / shutdown of the pieces under test
# --------------------------------------------------------------------------

wait_for_daemon() {
    local deadline=$((SECONDS + 20))
    while [ "$SECONDS" -lt "$deadline" ]; do
        pid_running "$DAEMON_PID" || return 1
        if [ -S "$CONTROL_SOCKET" ] && tool status >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.2
    done
    return 1
}

start_daemon() {
    [ -z "$DAEMON_PID" ] || fatal "previous daemon not cleaned up"
    : >"$DAEMON_LOG"
    "$DNXPRO_BIN" --config "$CONFIG_FILE" >>"$DAEMON_LOG" 2>&1 &
    DAEMON_PID=$!
    if ! wait_for_daemon; then
        printf '%s\n' "--- dnxpro log ---" >&2
        cat "$DAEMON_LOG" >&2 || true
        return 1
    fi
}

wait_for_api() {
    local deadline=$((SECONDS + 20))
    while [ "$SECONDS" -lt "$deadline" ]; do
        pid_running "$API_PID" || return 1
        http_call GET /healthz -
        if [ "$HTTP_STATUS" -eq 200 ]; then
            return 0
        fi
        sleep 0.2
    done
    return 1
}

start_api() {
    : >"$API_LOG"
    "$DNXAPI_BIN" --listen "127.0.0.1:${API_PORT}" \
        --control-socket "$CONTROL_SOCKET" \
        --tokens "$TOKEN_FILE" >>"$API_LOG" 2>&1 &
    API_PID=$!
    if ! wait_for_api; then
        printf '%s\n' "--- dnxapi log ---" >&2
        cat "$API_LOG" >&2 || true
        return 1
    fi
}

start_mock() {
    local ready_file="${WORK_DIR}/mock.ports"
    rm -f "$ready_file"
    python3 "$HELPER" mock-upstream "$ready_file" "203.0.113.7" >>"$MOCK_LOG" 2>&1 &
    MOCK_PID=$!
    local deadline=$((SECONDS + 10))
    while [ "$SECONDS" -lt "$deadline" ]; do
        pid_running "$MOCK_PID" || return 1
        if [ -f "$ready_file" ]; then
            MOCK_BLACKHOLE_PORT="$(sed -n 's/^blackhole=//p' "$ready_file" | head -n 1)"
            MOCK_GOOD_PORT="$(sed -n 's/^good=//p' "$ready_file" | head -n 1)"
            [ -n "$MOCK_BLACKHOLE_PORT" ] && [ -n "$MOCK_GOOD_PORT" ] && return 0
        fi
        sleep 0.1
    done
    return 1
}

shutdown_daemon_via_tool() {
    capture tool shutdown
    assert_last_ok "dnxtool shutdown acknowledged"
    if wait_pid_exit "$DAEMON_PID" 10; then
        pass "daemon exited after dnxtool shutdown"
    else
        fatal "daemon did not exit after dnxtool shutdown"
    fi
    DAEMON_PID=""
}

# --------------------------------------------------------------------------
# Main flow
# --------------------------------------------------------------------------

main() {
    # --- prerequisites -----------------------------------------------------
    local missing=""
    for cmd in python3 awk sed grep ps; do
        command -v "$cmd" >/dev/null 2>&1 || missing="${missing} ${cmd}"
    done
    [ -z "$missing" ] || fatal "missing required commands:${missing}"
    [ "$SKIP_BUILD" = "1" ] || command -v cargo >/dev/null 2>&1 \
        || fatal "cargo not found (install Rust or run with --skip-build)"

    write_helper

    if [ "$SKIP_BUILD" != "1" ]; then
        cd "$ROOT_DIR" || fatal "cannot enter repository"
        printf '==> building binaries (profile=%s)\n' "$PROFILE"
        if [ "$PROFILE" = "release" ]; then
            cargo build --release --quiet --bin dnxpro --bin dnxtool --bin dnxapi \
                || fatal "cargo build (release) failed"
        else
            cargo build --quiet --bin dnxpro --bin dnxtool --bin dnxapi \
                || fatal "cargo build (debug) failed"
        fi
    fi
    for bin in "$DNXPRO_BIN" "$DNXTOOL_BIN" "$DNXAPI_BIN"; do
        [ -x "$bin" ] || fatal "binary missing or not executable: $bin (build first or drop --skip-build)"
    done

    capture "$DNXPRO_BIN" --version
    assert_last_ok "dnxpro --version exits 0"
    assert_last_contains "dnxpro --version prints a version" "dnxpro "

    # --- ports, mock upstream, tokens, config ------------------------------
    local ports
    ports="$(python3 "$HELPER" free-ports 2 --dual-first)" \
        || fatal "could not allocate free loopback ports"
    DNS_PORT="$(printf '%s\n' "$ports" | sed -n '1p')"
    API_PORT="$(printf '%s\n' "$ports" | sed -n '2p')"
    [ -n "$DNS_PORT" ] && [ -n "$API_PORT" ] || fatal "port allocation failed"

    start_mock || fatal "mock upstream did not start"

    local gid="1000"
    if [ -r /proc/self/status ]; then
        gid="$(awk '/^Gid:/{print $2}' /proc/self/status)"
    fi
    gid="$(id -g 2>/dev/null || printf '%s' "$gid")"

    mkdir -p "$STORE_DIR"
    cat >"$CONFIG_FILE" <<EOF
[server]
listen = ["127.0.0.1:${DNS_PORT}"]
control_socket = "${CONTROL_SOCKET}"
workers = 2
max_inflight = 16
udp_recv_slots = 4
domain_needed = false
bogus_priv = false
tcp_idle_seconds = 5

[acl]
allow = ["127.0.0.0/8"]

[forward]
mode = "failover"
timeout_ms = 1000
upstreams = ["127.0.0.1:${MOCK_BLACKHOLE_PORT}", "127.0.0.1:${MOCK_GOOD_PORT}"]

[storage]
path = "${STORE_DIR}"

[storage.commit]
max_commits_per_minute = 0

[local]
hosts_files = []

[[local.address]]
name = "router.lan"
addr = ["192.168.1.1"]

[control]
admin_gids = [${gid}]
EOF

    capture "$DNXPRO_BIN" --config "$CONFIG_FILE" --check
    assert_last_ok "dnxpro --check accepts the generated config"
    assert_last_contains "config check confirmation" "configuration is valid"

    # --- daemon + control plane --------------------------------------------
    start_daemon || fatal "dnxpro daemon did not become ready"

    capture tool status
    assert_last_ok "dnxtool status exits 0"
    assert_last_contains "status reports ready" "ready:             true"
    assert_last_contains "status reports version" "version:"
    assert_last_contains "status reports io_uring tier" "io_uring:"
    assert_last_contains "status lists the DNS listener" "127.0.0.1:${DNS_PORT}"

    capture tool stats
    assert_last_ok "dnxtool stats exits 0"
    assert_last_contains "stats reports RSS" "rss="
    assert_last_contains "stats reports fd count" "fds="

    capture tool upstream list
    assert_last_ok "dnxtool upstream list exits 0"
    assert_last_contains "upstream list shows failover mode" "mode=failover"
    assert_last_contains "upstream list shows the mock upstream" "127.0.0.1#${MOCK_GOOD_PORT}"

    capture tool query router.lan A
    assert_last_ok "dnxtool query (local) exits 0"
    assert_last_contains "local query rcode" "rcode=0"
    assert_last_contains "local query answer" "192.168.1.1"

    capture tool query example.com A
    assert_last_ok "dnxtool query (forwarded) exits 0"
    assert_last_contains "forwarded query reaches the mock upstream after failover" "203.0.113.7"

    # Raw DNS: UDP (local + forwarded) and TCP (local).
    capture python3 "$HELPER" dns-query 127.0.0.1 "$DNS_PORT" router.lan A udp
    assert_last_ok "raw UDP query (local) succeeds"
    assert_last_contains "raw UDP local rcode" "rcode=0"
    assert_last_contains "raw UDP local answer" "answer_ip=192.168.1.1"

    capture python3 "$HELPER" dns-query 127.0.0.1 "$DNS_PORT" example.com A udp
    assert_last_ok "raw UDP query (forwarded) succeeds"
    assert_last_contains "raw UDP forwarded answer" "answer_ip=203.0.113.7"

    capture python3 "$HELPER" dns-query 127.0.0.1 "$DNS_PORT" router.lan A tcp
    assert_last_ok "raw TCP query succeeds"
    assert_last_contains "raw TCP answer" "answer_ip=192.168.1.1"

    # --- records, zones, cache, storage ------------------------------------
    capture tool zone add e2e.lan 42
    assert_last_ok "dnxtool zone add exits 0"
    assert_last_contains "zone add output" "e2e.lan class=1 serial=42"

    capture tool record put www.e2e.lan A 300 192.0.2.44
    assert_last_ok "dnxtool record put exits 0"
    assert_last_contains "record put output" "www.e2e.lan A 300 192.0.2.44"

    capture tool record get www.e2e.lan A
    assert_last_ok "dnxtool record get exits 0"
    assert_last_contains "record get output" "www.e2e.lan A 300 192.0.2.44"

    capture tool record list --zone e2e.lan
    assert_last_ok "dnxtool record list exits 0"
    assert_last_contains "record list output" "www.e2e.lan"

    capture tool zone show e2e.lan
    assert_last_ok "dnxtool zone show exits 0"
    assert_last_contains "zone show output" "e2e.lan"

    capture tool cache stat
    assert_last_ok "dnxtool cache stat exits 0"
    assert_last_contains "cache stat reports records" "records="

    capture tool cache dump --name www.e2e.lan
    assert_last_ok "dnxtool cache dump exits 0"
    assert_last_contains "cache dump contains the record" "www.e2e.lan"

    capture tool storage status
    assert_last_ok "dnxtool storage status exits 0"
    assert_last_contains "storage status generation" "generation="
    assert_last_contains "storage status snapshot bytes" "snapshot_bytes="

    capture tool storage verify
    assert_last_ok "dnxtool storage verify exits 0"

    local export_file="${WORK_DIR}/export.snap"
    capture tool storage export "$export_file"
    assert_last_ok "dnxtool storage export exits 0"
    if [ -s "$export_file" ]; then
        pass "storage export file is non-empty"
    else
        fail "storage export file is missing or empty"
    fi

    capture tool config check "$CONFIG_FILE"
    assert_last_ok "dnxtool config check exits 0"

    capture tool config reload
    assert_last_ok "dnxtool config reload exits 0"

    capture tool log tail --limit 5
    assert_last_ok "dnxtool log tail exits 0"
    assert_last_contains "log tail reports a level" "level="

    capture tool record del www.e2e.lan A
    assert_last_ok "dnxtool record del exits 0"

    expect_fail_contains "dnxtool record get of deleted record fails" "NOT_FOUND" \
        tool record get www.e2e.lan A

    capture tool zone del e2e.lan
    assert_last_ok "dnxtool zone del exits 0"

    expect_fail_contains "dnxtool rule list is deferred" "UNIMPLEMENTED" \
        tool rule list

    # --- API tokens + HTTP edge ---------------------------------------------
    "$DNXAPI_BIN" token create --name e2e-admin --scope admin --rate 10000 \
        --tokens "$TOKEN_FILE" >"${WORK_DIR}/admin-token.txt" 2>"${WORK_DIR}/admin-token.log" \
        || fatal "creating the admin token failed"
    ADMIN_TOKEN="$(head -n 1 "${WORK_DIR}/admin-token.txt")"
    "$DNXAPI_BIN" token create --name e2e-read --scope read --rate 10000 \
        --tokens "$TOKEN_FILE" >"${WORK_DIR}/read-token.txt" 2>"${WORK_DIR}/read-token.log" \
        || fatal "creating the read token failed"
    READ_TOKEN="$(head -n 1 "${WORK_DIR}/read-token.txt")"
    [ -n "$ADMIN_TOKEN" ] && [ -n "$READ_TOKEN" ] || fatal "token creation produced empty tokens"

    local mode_octal=""
    mode_octal="$(stat -c %a "$TOKEN_FILE" 2>/dev/null || stat -f %Lp "$TOKEN_FILE" 2>/dev/null || true)"
    if [ -n "$mode_octal" ]; then
        assert_status "token file mode is 0600" "600" "$mode_octal"
    fi

    capture "$DNXAPI_BIN" token list --tokens "$TOKEN_FILE"
    assert_last_ok "dnxapi token list exits 0"
    assert_last_contains "token list shows the read token" "e2e-read"

    start_api || fatal "dnxapi did not become ready"

    http_call GET /healthz -
    assert_http "GET /healthz without auth" 200 '"ok"'

    http_call GET /readyz -
    assert_http "GET /readyz" 200 '"ready":true'

    http_call GET /api/v1/status -
    assert_http "GET /api/v1/status without a token" 401 "UNAUTHENTICATED"
    assert_http_header_contains "unauthenticated response is problem+json" \
        "header:content-type: application/problem+json"

    http_call GET /api/v1/status "$READ_TOKEN"
    assert_http "GET /api/v1/status with read token" 200 '"ready":true'
    assert_contains "status body mentions io_uring" "io_uring" "$HTTP_BODY"

    http_call GET /api/v1/stats "$READ_TOKEN"
    assert_http "GET /api/v1/stats with read token" 200 "rss_bytes"

    local query_body='{"name":"router.lan","type":"A"}'
    http_call POST /api/v1/query "$READ_TOKEN" "$query_body" "application/json"
    assert_http "POST /api/v1/query (local)" 200 "192.168.1.1"
    assert_contains "query body rcode" '"rcode":0' "$HTTP_BODY"

    http_call POST /api/v1/query "$ADMIN_TOKEN" '{"name":}' "application/json"
    assert_http "POST /api/v1/query malformed JSON" 400 "INVALID_ARGUMENT"

    local put_body='{"ttl":120,"rdata":["192.0.2.99"]}'
    http_call PUT /api/v1/records/api.e2e.lan/A "$ADMIN_TOKEN" "$put_body" "application/json"
    assert_http "PUT /api/v1/records/... with admin token" 200 "192.0.2.99"
    assert_http_header_contains "PUT returns a generation ETag" "header:etag:"

    http_call GET /api/v1/records/api.e2e.lan/A "$READ_TOKEN"
    assert_http "GET /api/v1/records/... with read token" 200 "192.0.2.99"

    http_call PUT /api/v1/records/api.e2e.lan/A "$READ_TOKEN" "$put_body" "application/json"
    assert_http "PUT with read token is forbidden" 403 "PERMISSION_DENIED"

    http_call GET /api/v1/zones "$READ_TOKEN"
    assert_http "GET /api/v1/zones" 200

    http_call GET /api/v1/upstreams "$READ_TOKEN"
    assert_http "GET /api/v1/upstreams" 200 "#${MOCK_GOOD_PORT}"

    http_call GET /api/v1/storage "$ADMIN_TOKEN"
    assert_http "GET /api/v1/storage" 200 "generation"

    http_call POST /api/v1/storage:flush "$ADMIN_TOKEN" -
    assert_http "POST /api/v1/storage:flush" 200

    http_call POST /api/v1/config:reload "$ADMIN_TOKEN" -
    assert_http "POST /api/v1/config:reload" 200

    http_call GET /api/v1/rules "$ADMIN_TOKEN"
    assert_http "GET /api/v1/rules is deferred" 501 "UNIMPLEMENTED"

    http_call GET /api/v1/no-such-resource "$ADMIN_TOKEN"
    assert_http "unknown route is a problem document" 404 '"status":404'

    # --- restart persistence -------------------------------------------------
    stop_pid "$API_PID" "dnxapi (pre-restart)"
    API_PID=""

    shutdown_daemon_via_tool

    start_daemon || fatal "dnxpro did not restart after shutdown"

    capture tool query api.e2e.lan A
    assert_last_ok "query after restart exits 0"
    assert_last_contains "API-written record survives daemon restart" "192.0.2.99"

    capture python3 "$HELPER" dns-query 127.0.0.1 "$DNS_PORT" api.e2e.lan A udp
    assert_last_ok "raw UDP query after restart succeeds"
    assert_last_contains "raw UDP answer after restart" "answer_ip=192.0.2.99"

    start_api || fatal "dnxapi did not restart"

    http_call GET /api/v1/status "$READ_TOKEN"
    assert_http "GET /api/v1/status after restart" 200 '"ready":true'

    http_call GET /api/v1/records/api.e2e.lan/A "$READ_TOKEN"
    assert_http "GET persisted record after restart" 200 "192.0.2.99"

    capture tool record del api.e2e.lan A
    assert_last_ok "cleanup delete of the persisted record exits 0"

    stop_pid "$API_PID" "dnxapi"
    API_PID=""
    shutdown_daemon_via_tool

    # --- summary --------------------------------------------------------------
    printf '\n%d checks run, %d failed\n' "$TESTS_RUN" "$TESTS_FAILED"
    if [ "$TESTS_FAILED" -ne 0 ]; then
        printf 'e2e: FAILED (%d/%d)\n' "$TESTS_FAILED" "$TESTS_RUN" >&2
        return 1
    fi
    printf 'e2e: PASS (%d checks)\n' "$TESTS_RUN"
    return 0
}

main "$@"
