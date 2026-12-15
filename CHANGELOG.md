# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-15

First release. The complete v1 implementation plus the pre-release hardening,
correction, path-simplification, and performance commits listed under
“Fixed” and “Changed” below. No earlier version was released, so those
corrections describe behaviour already included in 0.1.0 rather than fixes
to a shipped release.

### Added

- Three binaries from one Cargo package:
  - `dnxpro` — memory-bounded forwarding DNS daemon and the only process
    that opens the durable store. io_uring-probed UDP/TCP listeners,
    bounded worker/admission pool, private-range default ACL (an empty
    `acl.allow` refuses to start), SIGHUP reload, SIGUSR1 counter dump,
    orderly shutdown.
  - `dnxtool` — CLI admin client of the unix control socket: `status`,
    `stats`, `query`, `cache`, `record`, `zone`, `rule` (deferred,
    `UNIMPLEMENTED`), `upstream`, `config`, `storage`, `log`, `shutdown`.
  - `dnxapi` — stateless HTTP/1.1 REST edge (hyper) translating REST to
    control-protocol requests: health/readiness, status, stats, query,
    cache, zones, records, upstreams, config reload and storage endpoints
    per `docs/openapi.yaml`. Rules endpoints are present in the contract
    but report `UNIMPLEMENTED` (rules engine deferred, D-21). Bearer-token
    auth with `read`/`admin` scopes, salted SHA-256 token hashes,
    constant-time comparison, per-token rate limiting, offline
    `dnxapi token {create,list,revoke}` management, loopback-only binding,
    and RFC 9457 problem documents.
- Query flow: bounded RAM admin index first (longest-suffix zone match,
  then exact `(name, type, class)`, including CNAME chains and address
  overrides), then upstream forwarding. Upstream answers are never cached
  in RAM or on flash — no positive, negative, stale, or prefetched entries.
  The PRE/POST hook points exist as no-ops in v1. Cache validity is
  generation-driven, never TTL-driven.
- Forwarder with failover, strict-order, and all-servers modes,
  per-domain suffix upstreams, health demotion, bounded endpoint count,
  random transaction ID and source port, strict reply validation against
  `(txid, server, question)`, and TC-to-TCP fallback.
- Durable admin store on the pinned Coordinode LSM engine
  (`IoUringRawFs`, only in `src/storage`): admin RRsets (`0x01`), zone
  metadata (`0x02`), and database metadata (`0x05`). Each mutation is one
  atomic batch acknowledged only after a synced flush and manifest
  persist (no WAL, no replay). The complete dataset is loaded into a
  bounded RAM index at startup. Snapshot export/import, storage
  status/flush/compact/verify, and a serial storage worker thread that
  publishes each new index generation before replying.
- Binary Buffa protobuf control protocol (`proto/dnxpro/control/v1/`)
  over the unix socket, authorised per connection with `SO_PEERCRED`
  (root and configured admin/read groups), with bounded connection
  handling and orderly worker shutdown. Storage and rules protobuf
  schemas are included; rules namespaces remain reserved and unused.
- Bounded DNS wire codec: compression-pointer-loop rejection, EDNS,
  case-insensitive suffix matching, legacy name-carrying types and MINFO,
  no compression pointers in canonical (stored) RDATA, bounded TXT escape
  handling, and `TYPE<n>` round-tripping.
- JSON for the REST edge via the `serde-json-core` crate behind the
  `api-json` feature (typed DTOs in both directions, no dynamic `Value`);
  protobuf representations are always available. Content negotiation
  honours `q=0` exclusions, and ETags/conditional requests are
  representation-specific (`"gen-<n>"` vs `"gen-<n>-proto"`).
- Strict TOML configuration with `--check` validation, unenforceable
  limits failing startup, and atomic reload of pipeline-affecting settings.
  Listener bindings, worker counts, admin index limits, and control groups
  are restart-only and cause reload to fail without replacing the active
  configuration.
- Buildroot overlay (`buildroot/overlay/`), static ARM musl release
  scripts for `armv7-unknown-linux-musleabihf`, io_uring ABI check scripts,
  deadlock watchdog and static lock-order checks, and end-to-end test
  script.
- Tests and documentation: integration suites for the codec, forwarding,
  store, control protocol, REST contract, and deadlock rules; the project
  plan, architecture, durability, storage-format, control-protocol,
  recovery, and io_uring documents; an extensive `.gitignore` manifest
  and the vendored Rust best-practices agent skill under `.agents/`.

### Changed

- Default runtime paths are the flattened forms shipped in 0.1.0 —
  pre-release builds used nested directories. Deployments upgrading from
  a pre-release build must move files accordingly:
  - config: `/etc/dnxpro.toml`, drop-ins in `/etc/dnxpro.d/*.toml`
  - control socket: `/run/dnxpro.sock` (all three binaries)
  - pidfiles: `/run/dnxpro.pid` and `/run/dnxapi.pid`
  - API tokens: `/etc/dnxapi.tokens`
  - storage: `/var/lib/dnxpro`
  - init scripts: `S51dnxpro` and `S52dnxapi`
- Release profile tuned for ARM size and speed: the `dnxpro` package
  builds at opt-level `s` while dependencies stay at `z` (measured host
  codec round-trip 1453 → 810 ns/op for about +5% ARM binary size, to
  3,296,080 bytes), overflow checks are off in the release profile
  (-74 KiB; arithmetic wraps instead of panicking, checked arithmetic in
  the linted codec/storage-key/zone/io modules unchanged), and ARM builds
  pass `-C force-unwind-tables=no` and explicit symbol stripping (-16 KiB).
  Hot-path allocation was cut in codec name compression and local lookup,
  and daemon log timestamps use integer formatting.
- `scripts/arm-release.sh` now runs the io_uring ABI gate only when
  `CHECK_ARM_ABI=1` is set, instead of unconditionally.

### Fixed

Pre-release corrections folded into this first release:

- DNS parsing and forwarding hardened: compressed names rejected in
  canonical RDATA (including SOA/MX/SRV), compression suffix handling
  corrected for long suffix series, EDNS extended flags preserved and
  duplicate OPT records removed, reply validation tightened and applied
  to TCP fallback replies, random transaction IDs fail closed on entropy
  failure, and upstream endpoint counts bounded.
- Admin updates are validated (including an index build) before any
  durable commit, and storage flush failures reconcile via reload instead
  of acknowledging a possibly-unpublished commit. A refused LSM batch
  clears its pending state so it no longer forces spurious reconciliation.
- DNS failover corrected: a stalled TC-to-TCP fallback no longer blocks a
  healthy UDP winner (fallback attempts run on bounded, capped threads),
  and timeouts are classified distinctly from other I/O errors.
- Local answers corrected: address-override misses follow the matching
  zone’s authoritative policy, negative-answer SOA TTLs are clamped to
  the SOA minimum, the admin-index size estimate is checked before
  building, and answers use the EDNS payload limit from the policy
  snapshot that produced them. Index publication is reported as a
  retryable busy state instead of racing a reload.
- REST conditional requests corrected: representation-specific ETags so a
  JSON tag cannot produce a `304` for a protobuf body (and vice versa),
  `If-Match` is rejected for operations that cannot enforce it, non-IN
  classes are rejected, JSON bound checks validate ignored scalars and
  normalise surrogate pairs, and the token file must be a regular file.
- Control-socket shutdown now interrupts and joins connection workers
  deterministically, and a competing control server cannot displace the
  socket of a running daemon.
