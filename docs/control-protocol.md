# Control protocol (unix socket, binary protobuf)

Transport: `SOCK_STREAM` on `/run/dnxpro/dnxpro.sock` (tmpfs — never on
UBIFS), mode 0660, owner `dnxpro`, group `dnxadmin`.

## Framing

`u32` big-endian length prefix + protobuf payload.

| Direction | Max frame |
|---|---|
| request | 64 KiB (rejected before allocation) |
| response | 256 KiB |

One request → one response. Limits: 8 simultaneous connections, 30 s idle
timeout, 5 s request timeout, one in-flight request per connection.

`src/io/uds/frame.rs` implements the codec; `server.rs`/`client.rs` are
shared by `dnxtool` and `dnxapi` so both sides are io_uring-based.

## Messages (`proto/dnxpro/control/v1/control.proto`, codec in `src/proto/control.rs`)

```text
Request { protocol_version = 1, request_id: u64, body: oneof
  Status | Stats | Query | Cache | Record | Zone | Rule (reserved)
  | Upstream | Config | Storage | Log | Shutdown }
Response { protocol_version, request_id, status, next_cursor, body: oneof }
```

`RuleRequest` is **reserved** and returns `Estate`/unimplemented in v1
(rules engine deferred, plan D-21). No rule mutation is reachable from
`dnxtool`, `dnxapi` or the wire.

## Status codes (stable numeric values)

| Code | Meaning |
|---|---|
| `Ok` | success |
| `Einval` | malformed request |
| `Enotfound` | requested entity missing |
| `Eexists` | entity already exists |
| `Elimit` | a bound was exceeded |
| `Ebusy` | conflicts with a pending commit |
| `Estate` | server not ready / wrong state |
| `Eauth` | peer not authorized |
| `Eio` | storage I/O failure |

## Authorization

`SO_PEERCRED` is read once per accepted connection (a permitted setup
syscall) and mapped to roles: root and group `dnxadmin` → `admin`;
group `dnxread` → `read`. Mutations, reload and shutdown require `admin`.
The control server is the trust boundary — handlers validate everything
the REST layer might have missed.

## Mutations and durability

Mutating calls (record/zone/storage changes) are acknowledged only after
the durable flush of `docs/durability.md`. Mutating requests are
idempotent (PUT/DELETE of keys) and carry `expected_generation` for
optimistic concurrency.

## Handlers (`src/core/control/mod.rs`)

In-memory state (status, stats, cache, upstreams, logs) is served inline
on the reactor thread; durable operations are forwarded to the storage
worker.

## Contract test

`tests/control_protocol.rs` — version negotiation, frame limits,
status-code mapping, role enforcement, malformed frames rejected before
allocation, `Rule` requests refused as unimplemented.
