# Control protocol

Binary protobuf (Buffa) over a unix stream socket, defined in
`proto/dnxpro/control/v1/control.proto`. This is the single semantics layer
behind both `dnxtool` and `dnxapi`; the daemon is the trust boundary and
re-validates everything.

## Framing

```text
length:u32 BE (<payload>) | payload: Request/Response protobuf
```

Request frames are capped at 64 KiB and response frames at 256 KiB; lengths
are checked before allocation. The server keeps the connection open and sends one response per request.
`dnxtool` and `dnxapi` open a fresh connection for each call. `protocol_version` must be 1; anything else returns
`UNSUPPORTED_VERSION` (REST: 426). Every response echoes `request_id` and
carries a `Status { code, message }`.

## Status codes

| Code | Meaning | REST |
|---|---|---|
| `OK` | success | 200 |
| `INVALID_ARGUMENT` | malformed/invalid input | 400 |
| `NOT_FOUND` | object absent | 404 |
| `ALREADY_EXISTS` | duplicate zone | 409 |
| `PERMISSION_DENIED` | role insufficient | 403 |
| `RESOURCE_EXHAUSTED` | caps/rate limits | 429 |
| `FAILED_PRECONDITION` | generation conflict | 412 |
| `UNAVAILABLE` | control plane down (API-side) | 503 |
| `INTERNAL` | internal error | 500 |
| `UNSUPPORTED_VERSION` | protocol mismatch | 426 |
| `UNIMPLEMENTED` | deferred feature (rules) | 501 |

## Authorization

Peer credentials are read once per connection with `SO_PEERCRED`. UID 0 and
any configured `control.admin_gids` peer get the `admin` role (mutations,
reload, shutdown); everyone else gets `read` (status, stats, queries,
lists). The REST layer additionally enforces bearer-token scopes before
calling, so both layers must agree (defense in depth).

## Requests

| Body | Purpose |
|---|---|
| `Status` | version, engine, io_uring tier, readiness, uptime, generation, record/zone counts, listeners, upstream health, index bytes, forward mode |
| `Stats` | counters, latency histogram, RSS bytes, open fds |
| `Query` | diagnostic resolution through the real pipeline (rcode, answer/authority/additional sections, source, elapsed, optional trace) |
| `Cache` | admin-index stat / flush (all or one name) / bounded dump |
| `Record` | put/get/delete/list RRsets, cursor-paginated (default 100, max 1000), optional `expected_generation` |
| `Zone` | add/show/delete/list zones, optional `expected_generation` |
| `Rule` | reserved: always `UNIMPLEMENTED` in v1 (decision D-21) |
| `Upstream` | list/health of configured upstreams and forward mode |
| `Config` | show effective TOML / reload / check supplied TOML |
| `Storage` | status/flush/compact/verify/export/import (optional `expected_generation` on import) |
| `Log` | set level / tail the bounded RAM log ring |
| `Shutdown` | orderly stop (admin; optional force flag) |

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:60a6a8c83cf8fcb6f0910c0636759fffe5d251bcc3c07f9a403f45c867819da2 -->

Mutating calls are acknowledged only after the durable commit returns
(flush-before-ack; see `docs/durability.md`). Responses for record/zone/
cache/storage mutations carry the new generation, which the REST layer
exposes as `ETag: "gen-N"` for JSON and `ETag: "gen-N-proto"` for protobuf.
Record and zone writes accept either format as a single strong `If-Match`
tag for generation N. Conditional reads compare `If-None-Match` with the
selected representation’s tag.

<!-- /coderabbit-ai-generated:v1 -->

## Clients

- `dnxtool`: hand-written argv parser; exit codes 0 ok, 1 usage, 2
  server-reported error, 3 connection/permission failure, 4 timeout.
  `--output pb-text` prints the raw protobuf response.
- `dnxapi`: translates each REST endpoint in `docs/openapi.yaml` to exactly
  one control request and maps status codes to RFC 9457 problems.

Record, zone and log requests require an explicit action, including zero-valued
PUT, ADD and SET_LEVEL. Regenerate clients that previously omitted these values.
Omit `expected_generation` for unconditional writes; zero checks generation zero.
Changes to control group IDs and admin index limits require a restart.
