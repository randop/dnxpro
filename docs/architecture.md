# Architecture

dnxpro is one Cargo package producing three binaries from five source layers.
The dependency direction is strict and checked in CI:

```text
io      -> proto
storage -> io, proto
core    -> storage, io, proto
tool    -> io (control client), proto
api     -> io, proto, hyper (HTTP edge only)
```

## Binaries

| Binary | Entry | Role |
|---|---|---|
| `dnxpro` | `src/bin/dnxpro.rs` | DNS server. The only process that opens the durable store. Loads config, probes io_uring, binds UDP/TCP listeners and the unix control socket, serves queries from a bounded worker pool. |
| `dnxtool` | `src/bin/dnxtool.rs` | CLI admin client of the control socket (`status`, `stats`, `query`, `cache`, `record`, `zone`, `upstream`, `config`, `storage`, `log`, `shutdown`). |
| `dnxapi` | `src/bin/dnxapi.rs` | HTTP/1.1 REST edge (hyper) translating REST to control-protocol requests. Stateless; never opens storage, never binds :53. Bearer-token auth with `read`/`admin` scopes; offline `dnxapi token {create,list,revoke}` management. |

## Layers

- **`src/io`** — kernel mechanics only: io_uring capability probing
  (`uring.rs`, built on the pinned `io-uring` crate), the ring-backed UDP
  reactor (`udp.rs`: single-shot `RECVMSG` slots, `SENDMSG` replies, an
  eventfd armed with a ring `READ` as the worker wake path, explicit
  cancellation and drain on shutdown), bounded TCP framing (`tcp.rs`),
  `SO_PEERCRED` peer credentials (`peer.rs`), and reviewed socket bind
  helpers with an explicit IPv6 `IPV6_V6ONLY` policy (`socket.rs`). See
  `docs/io-uring.md` for the exact io_uring boundary and current deviations.
- **`src/storage`** — durable admin data: binary key encoding (`key.rs`,
  plan section 9.4), the typed model (`model.rs`, namespaces `0x01` RRsets,
  `0x02` zones, `0x05` metadata), and the Coordinode LSM store
  (`store.rs`, using `IoUringRawFs`; `snapshot.rs` is only the backup
  export format). Repositories write only their own namespace; there is
  no raw put.
- **`src/core`** — the DNS service: wire codec (`codec.rs`, bounded,
  compression-pointer-loop rejection, EDNS), configuration (`config/`,
  strict TOML schema, `<stem>.d/*.toml` layering), local data and the RAM
  admin index (`local.rs`), the forwarder (`forwarding.rs`: failover,
  strict-order, all-servers, per-domain suffixes, health demotion, random
  txid/source port, reply validation, TC-to-TCP fallback), the resolution
  pipeline (`pipeline.rs`: local-first, domain-needed/bogus-priv/class
  policy, PRE/POST hooks as no-ops), metrics (`metrics.rs`), the daemon
  lifecycle (`server.rs`: admission permits, ACLs, bounded workers,
  listeners, signals, orderly shutdown), and the control plane
  (`control.rs`).
- **`src/tool`** — the hand-written argv CLI (no clap).
- **`src/api`** — the hyper HTTP edge: bearer tokens (`token.rs`, salted
  SHA-256 hashes, constant-time compare, per-token rate limit), RFC 9457
  problem documents (`problem.rs`), and JSON via `serde-json-core`
  (`json.rs`; request parsing behind `api-json`, serialization always
  linked by `api`). Protobuf content type is also served, so a build
  without `api-json` is protobuf-only for requests.

## Query flow

1. A UDP datagram completes on a ring reactor slot (or a TCP frame arrives);
   the bounded dispatcher applies the ACL and the global in-flight permit
   before a worker is touched. Over-limit queries get a minimal REFUSED.
2. Each query first snapshots the pipeline runtime (admin-index `Arc`,
   forwarder `Arc`, policy) under a short read lock and releases it before
   any lookup or forwarding, so a configuration reload never waits behind
   an in-flight query blocked on upstream I/O; the query resolves against
   that one consistent generation snapshot (decision D-26).
3. The pipeline checks local data: address overrides, hosts files, then the
   RAM admin index (longest-suffix zone match, exact `(name, type, class)`).
   A hit is answered authoritatively, including CNAME chains.
4. A miss under an `authoritative` zone is NXDOMAIN/NODATA locally; any
   other miss is forwarded upstream (fresh query, random txid/port, reply
   validated against txid/question/server). **Upstream answers are never
   retained** — no positive, negative or stale caching in RAM or on flash.
   The only cache is the admin dataset itself, which lives entirely in RAM
   (cap: `admin_index.ram_bytes`, default 2 MiB) over the durable LSM
   store. Validity is generation-driven, never TTL-driven.
5. The PRE/POST rewrite hooks are no-ops in v1 (decision D-21). Rule
   requests on the control protocol and REST return `UNIMPLEMENTED`.

## Process model

- `dnxpro`: one io_uring UDP reactor thread per listener, a bounded TCP
  accept loop per listener, a bounded worker pool (`server.workers`,
  `server.max_inflight` admission), the control-socket server, and one
  dedicated storage worker thread (`dnxpro-storage`) that owns the LSM
  engine: it opens the tree and reports startup completion back before
  the reactors are armed, then executes every commit/flush/compaction/
  verify/export/import job serially from a bounded queue (depth 32),
  publishing each new dataset snapshot before replying. Slow storage
  commits therefore never block the network reactor or query workers;
  only the calling control thread waits for the reply. Signals:
  SIGTERM/SIGINT stop, SIGHUP reloads configuration, SIGUSR1 dumps counters.
- `dnxapi`: hyper serving on tokio (current implementation; the rev3 target
  is hyper on the project's own io_uring executor, decision D-23 — see
  `docs/io-uring.md`). Bounded to 16 connections, 16 KiB request bodies,
  256 KiB responses, `Content-Length` bodies only.

## Configuration

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:a978293b63241409001104f3aa7ef64a5d5d82f564c5f0162bd8172502e95f95 -->

`/etc/dnxpro.toml` plus an optional sibling `/etc/dnxpro.d/*.toml` merge
directory. Validation is strict (unknown keys are errors; unenforceable
limits fail startup). The default ACL admits private/loopback ranges only;
an empty `acl.allow` refuses to start. Reload (SIGHUP or the control
protocol) swaps pipeline-affecting configuration atomically; listener
bindings and worker counts are startup-only in v1. Both reload paths apply
ACL and query-log changes. The ACL applies at admission: requests already
admitted may still receive answers after a reload, including queued UDP
requests. Changes to `control.admin_gids`, `control.read_gids`,
`admin_index.max_records` or `admin_index.ram_bytes` require a restart and
cause reload to fail without replacing the active configuration.

<!-- /coderabbit-ai-generated:v1 -->

## Durability in one paragraph

Every admin mutation is one atomic LSM batch (changed keys plus the
generation bump) followed by a synced memtable flush and manifest
persist — and only then is the commit acknowledged (flush-before-ack, no
WAL, no replay). Startup recovers the engine from its manifest and loads
the complete dataset into RAM. See `docs/storage-format.md` and
`docs/durability.md`.
