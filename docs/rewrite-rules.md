# Rewrite rules (deferred, decision D-21)

**Status: not built in v1.** This document records the retained design so
the later engine implements the same semantics.

v1 ships:

- PRE and POST hook points in the query pipeline (`src/core/pipeline.rs`)
  as no-ops.
- The reserved `proto/dnxpro/rules/v1/rules.proto` schema and storage
  namespaces `0x06` (rules) / `0x08` (domain sets), unused.
- A reserved `Rule` body in the control protocol that always returns
  `UNIMPLEMENTED`, and REST rule routes that return 501 for authorized requests (403 for insufficient scope).
- Reserved `[[rule]]` keys in configuration are parsed and warned about at
  startup ("reserved; the rules engine is deferred"), never silently
  applied.
- The legacy-converter warnings for rule-shaped options (see
  `docs/legacy-compat.md`).

Retained design (plan section 10, summary):

- Two stages: PRE (after admission, before local lookup/upstream) and POST
  (after a reply is obtained, before sending). Terminal PRE actions end the
  pipeline; POST actions rewrite the reply and the message is
  re-serialized with fresh compression and TC handling.
- Actions: `ANSWER`, `NXDOMAIN`, `NODATA`, `REFUSE`, `SERVFAIL`, `DROP`,
  `SINKHOLE`, `FORWARD_GROUP`, `REDIRECT_CNAME`, `REPLACE_ADDR`,
  `CLAMP_TTL`, `STRIP_TYPES`, `FILTER_AAAA`, `BOGUS_TO_NXDOMAIN`,
  `REBIND_PROTECT`, `RETARGET_CNAME`, `APPEND_RR`, `SET_RCODE`.
- Ordering: ascending priority, then specificity (exact > longest suffix >
  shorter suffix > any), then lowest id. `stop = true` ends the stage.
- Work limits: CNAME depth ≤ 8, actions per query ≤ 32, appended records
  capped; exceeding a limit is SERVFAIL, never a loop.
- DNSSEC interplay: altering an RRset strips its RRSIG/NSEC/NSEC3 and
  clears AD.
- Storage: rules and domain sets in namespaces `0x06`/`0x08`; a rule change
  and its `rules_generation` bump commit atomically with the durable flush.
  Hit counters live in RAM only.
- Built-in templates reproduce the legacy behaviours mapped in
  `docs/legacy-compat.md` (`address=`, `bogus-nxdomain`,
  `stop-dns-rebind`, `min/max-cache-ttl`, `filter-AAAA`).
