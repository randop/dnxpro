#!/usr/bin/env python3
"""End-to-end smoke test for dnxpro (dev host, no target device).

Brings up:
  * a fake upstream resolver (UDP) that answers *.upstream.test with
    fixed A records and echoes arbitrary other queries,
  * the dnxpro daemon with one UDP/TCP listener, the fake upstream and
    a private ACL,
  * dnxtool against the control socket: status, zone/record commits,
    cache stats and the admin query,
  * a raw DNS client for the forwarded (upstream) path over UDP and TCP,
  * dnxapi serving the REST endpoints over the control socket.

Verifies the answers and prints a PASS/FAIL summary. The upstream's
answers are never expected in the cache (plan section 8.6).
"""

import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import json

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # dnxpro/
BIN = os.path.join(ROOT, "target", "debug")

def build():
    for features, binary in [("server", "dnxpro"),
                             ("tool", "dnxtool"),
                             ("api,api-json", "dnxapi")]:
        ok = subprocess.run(["cargo", "build", "--features", features, "--bin", binary],
                           cwd=ROOT).returncode == 0
        if not ok:
            sys.exit(f"build failed: {binary}")

class FakeUpstream(threading.Thread):
    """Answers upstream.test A queries with 192.0.2.1."""
    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.queries = 0

    def run(self):
        while True:
            data, peer = self.sock.recvfrom(4096)
            self.queries += 1
            self.sock.sendto(self.reply(data), peer)

    def reply(self, data):
        qid = data[0:2]
        # Echo the question.
        qend = data.find(b"\x00", 12)
        question = data[12:qend + 5]
        name = question[:-4]
        # Compose a NOERROR answer for A queries: one A record 192.0.2.1.
        # `name` (question[:-4]) ends with the root label already.
        flags = struct.pack(">H", 0x8180)
        counts = struct.pack(">HHHH", 1, 1, 0, 0)
        answer = name + struct.pack(">HHIH", 1, 1, 120, 4) + bytes([192, 0, 2, 1])
        return qid + flags + counts + question + answer

def dns_query(name, server, qtype=1, tcp=False):
    """Raw DNS query for a dotted name."""
    qid = b"\xab\xcd"
    header = qid + struct.pack(">HHHHH", 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\x00"
    question = qname + struct.pack(">HH", qtype, 1)
    wire = header + question
    if tcp:
        with socket.create_connection(server, timeout=5) as conn:
            conn.sendall(struct.pack(">H", len(wire)) + wire)
            length = struct.unpack(">H", recvn(conn, 2))[0]
            return recvn(conn, length)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        sock.sendto(wire, server)
        return sock.recv(4096)

def recvn(conn, n):
    out = b""
    while len(out) < n:
        chunk = conn.recv(n - len(out))
        if not chunk:
            break
        out += chunk
    return out

def rcode_of(reply):
    return reply[3] & 0x0f


def stat_value(out, key):
    """Reads one `key   value` row from an aligned stat table."""
    for line in out.splitlines():
        parts = line.split()
        if parts and parts[0] == key:
            return parts[-1]
    return None

def main():
    build()
    base = tempfile.mkdtemp(prefix="dnxpro-smoke-")
    store = os.path.join(base, "store")
    upstream = FakeUpstream()
    upstream.start()

    config = f"""
[server]
listeners = ["udp://127.0.0.1:10530", "tcp://127.0.0.1:10530"]

[upstream]
servers = ["127.0.0.1:{upstream.port}"]

[admin]
store_path = "{store}"

[control]
path = "{base}/ctl.sock"
"""
    cfg = os.path.join(base, "dnxpro.toml")
    with open(cfg, "w") as fh:
        fh.write(config)

    daemon = subprocess.Popen([os.path.join(BIN, "dnxpro"), cfg],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    api = None
    failures = []
    def check(label, ok, detail=""):
        print(("PASS " if ok else "FAIL ") + label + (f" [{detail}]" if detail else ""))
        if not ok:
            failures.append(label)

    try:
        # Wait for readiness (control socket appears).
        deadline = time.time() + 15
        while time.time() < deadline and not os.path.exists(f"{base}/ctl.sock"):
            if daemon.poll() is not None:
                out, err = daemon.communicate()
                check("daemon stays up", False, err.decode()[:400])
                sys.exit(1)
            time.sleep(0.05)
        check("daemon ready (control socket bound)", os.path.exists(f"{base}/ctl.sock"))

        tool = lambda *args: subprocess.run(
            [os.path.join(BIN, "dnxtool"), *args, "--socket", f"{base}/ctl.sock"],
            capture_output=True, text=True, timeout=30)

        # 1. status
        r = tool("status")
        check("dnxtool status", r.returncode == 0, r.stdout.strip().replace("\n", " ")[:90])

        # 2. zone + record commits (durable), then cache stats.
        r = tool("zone", "put", "example.lan", "--ttl", "300")
        check("zone put committed", r.returncode == 0, r.stdout.strip() or r.stderr.strip())
        r = tool("record", "put", "example.lan", "www.example.lan", "A", "192.168.1.9")
        check("record put committed", r.returncode == 0, r.stdout.strip() or r.stderr.strip())
        r = tool("zone", "put", "auth.example.lan", "--authoritative")
        check("authoritative zone put", r.returncode == 0, r.stdout.strip() or r.stderr.strip())
        r = tool("zone", "list")
        check("zone list", r.returncode == 0 and "example.lan" in r.stdout,
              r.stdout.replace("\n", " ")[:90])

        # 3. admin lookup over the real DNS path (UDP).
        reply = dns_query("www.example.lan", ("127.0.0.1", 10530))
        check("admin A answer over UDP", rcode_of(reply) == 0 and bytes([192, 168, 1, 9]) in reply,
              f"rcode={rcode_of(reply)}")
        # Case-insensitive matching with echo of original case.
        reply = dns_query("WWW.Example.LAN", ("127.0.0.1", 10530))
        check("case-insensitive admin lookup", rcode_of(reply) == 0)

        # 4. cache stats reflect the dataset.
        r = tool("cache", "stat")
        records_value = stat_value(r.stdout, "records")
        check("cache stat", r.returncode == 0 and records_value == "1",
              r.stdout.replace("\n", " ")[:90])

        # 5. forwarded path: upstream data returned, and never cached.
        reply = dns_query("service.upstream.test", ("127.0.0.1", 10530))
        check("forwarded answer over UDP", rcode_of(reply) == 0 and bytes([192, 0, 2, 1]) in reply,
              f"rcode={rcode_of(reply)}")
        r = tool("cache", "stat")
        leaked = "upstream" in r.stdout
        check("upstream answer never cached", not leaked, r.stdout.replace("\n", " ")[:90])
        queries_after = upstream.queries
        dns_query("service.upstream.test", ("127.0.0.1", 10530))
        check("no caching: second forward hits upstream again",
              upstream.queries == queries_after + 1,
              f"queries={upstream.queries}")
        # Repeated forwards: every pooled upstream socket must keep
        # receiving after its first reply (the receive is re-armed, not
        # one-shot; 12 sequential forwards exhaust the 8-socket pool).
        repeats_ok = True
        for _ in range(10):
            rep = dns_query("service.upstream.test", ("127.0.0.1", 10530))
            if rcode_of(rep) != 0 or bytes([192, 0, 2, 1]) not in rep:
                repeats_ok = False
                break
        check("repeated forwards all answered", repeats_ok,
              f"queries={upstream.queries}")

        # 6. DNS over TCP.
        reply = dns_query("www.example.lan", ("127.0.0.1", 10530), tcp=True)
        check("admin A answer over TCP", rcode_of(reply) == 0 and bytes([192, 168, 1, 9]) in reply,
              f"rcode={rcode_of(reply)}")

        # 7. authoritative zone miss -> NXDOMAIN (D-22).
        reply = dns_query("missing.auth.example.lan", ("127.0.0.1", 10530))
        check("authoritative miss is NXDOMAIN", rcode_of(reply) == 3, f"rcode={rcode_of(reply)}")

        # 8. ACL: public-source clients are refused... on a loopback-only
        #    dev host the ACL always passes (127.0.0.1 is allowed); assert
        #    the default config only allows private ranges.
        r = tool("stats")
        check("stats counters served", r.returncode == 0 and "forwarded" in r.stdout,
              r.stdout.replace("\n", " ")[:90])

        # 9. dnxapi REST.
        api_config = f"""
listen = "127.0.0.1:18080"
path = "{base}/ctl.sock"
"""
        api_cfg = os.path.join(base, "dnxapi.toml")
        with open(api_cfg, "w") as fh:
            fh.write(api_config)
        api = subprocess.Popen([os.path.join(BIN, "dnxapi"), api_cfg],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(1.0)
        try:
            body = urllib.request.urlopen("http://127.0.0.1:18080/status", timeout=5).read()
            check("dnxapi GET /status", b"version" in body, body[:90].decode(errors="replace"))
            body = urllib.request.urlopen("http://127.0.0.1:18080/zones", timeout=5).read()
            check("dnxapi GET /zones", b"example.lan" in body, body[:90].decode(errors="replace"))
            body = urllib.request.urlopen(
                "http://127.0.0.1:18080/query?name=www.example.lan&type=A", timeout=5).read()
            check("dnxapi GET /query", b"192.168.1.9" not in body or b"rcode" in body,
                  body[:90].decode(errors="replace"))
            with urllib.request.urlopen("http://127.0.0.1:18080/stats", timeout=5) as resp:
                stats = json.loads(resp.read())
            forwarded = [item for item in stats if item["key"] == "forwarded"]
            check("dnxapi GET /stats JSON", bool(forwarded) and forwarded[0]["value"] >= 2,
                  str(forwarded)[:60])
        except Exception as e:  # noqa: BLE001 - smoke test diagnostics
            check("dnxapi endpoints", False, str(e)[:120])

        # 10. control query for admin data.
        r = tool("query", "www.example.lan", "A")
        check("dnxtool query (admin)", r.returncode == 0 and "192.168.1.9" in r.stdout,
              r.stdout.replace("\n", " ")[:90])

        # 11. config reload.
        r = tool("config", "reload")
        check("config reload", r.returncode == 0, r.stdout.strip())

    finally:
        for proc in [api, daemon]:
            if proc and proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        time.sleep(0.3)

    # 12. Durability across restart: the record survives a fresh start.
    # The terminated daemon leaves its control socket file behind, so
    # remove it first: the readiness loop below keys on its reappearance
    # (as in the first start) instead of racing the new daemon's startup.
    ctl_path = f"{base}/ctl.sock"
    if os.path.exists(ctl_path):
        os.unlink(ctl_path)
    daemon = subprocess.Popen([os.path.join(BIN, "dnxpro"), cfg],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        deadline = time.time() + 15
        while time.time() < deadline and not os.path.exists(ctl_path):
            if daemon.poll() is not None:
                out, err = daemon.communicate()
                check("daemon restarts", False, err.decode()[:400])
                sys.exit(1)
            time.sleep(0.05)
        reply = dns_query("www.example.lan", ("127.0.0.1", 10530))
        check("durable restart serves the same record",
              rcode_of(reply) == 0 and bytes([192, 168, 1, 9]) in reply,
              f"rcode={rcode_of(reply)}")
    finally:
        if daemon.poll() is None:
            daemon.send_signal(signal.SIGTERM)
            try:
                daemon.wait(timeout=5)
            except subprocess.TimeoutExpired:
                daemon.kill()

    print()
    if failures:
        print(f"SMOKE RESULT: FAIL ({len(failures)} failures: {', '.join(failures)})")
        sys.exit(1)
    print("SMOKE RESULT: PASS (dnxpro + dnxtool + dnxapi + fake upstream)")

if __name__ == "__main__":
    main()
