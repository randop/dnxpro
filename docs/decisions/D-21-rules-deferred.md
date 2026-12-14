# D-21 — Rules engine deferred; hooks only in v1

Decision: v1 ships PRE/POST hook points as no-ops, the reserved
`rules.proto` schema and namespaces 0x06/0x08 (unused), and a reserved
control stub returning `UNIMPLEMENTED` for valid v1 requests. Authorized REST requests reach the 501 handler; insufficient scope can return 403. Config
`[[rule]]` entries are parsed and warned about, never applied. Design is
retained in `docs/rewrite-rules.md`.
