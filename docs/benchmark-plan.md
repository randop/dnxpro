# Benchmark plan (Phase 11)

Performance and NAND-wear qualification runs on the target board (single
Cortex-A7 core). Host numbers are not acceptance evidence. Nothing in this
plan has been measured on the board yet; record results per release.

## Workloads

- **Hot admin set:** ~1,000 RRsets (100 zones × 10 records), Zipf-ish name
  distribution; local-hit latency is the primary metric.
- **Forwarded mix:** misses to a conventional caching upstream on loopback/LAN;
  measure added latency over upstream RTT and throughput at
  `max_inflight = 64` (bounded by inflight ÷ RTT).
- **Management churn:** record puts at the commit rate limit; measure
  commit latency, bytes written per commit and write amplification
  (physical bytes ÷ useful bytes).

## Metrics

- qps, p50/p99/p999 latency per class (admin hit, forwarded, TCP).
- RSS steady-state and peak (`dnxtool stats` rss_bytes, VmHWM), fd count.
- Commit flush bytes and duration; LSM on-disk bytes (`storage_stats`).
- 72 h soak: mixed query/update load, one core — no RSS growth beyond
  budget, no fd leaks, latency SLOs held.

## Budgets (compare against plan section 3.4)

- `dnxpro` ≤ 32 MiB RSS steady state; `dnxapi` ≤ 8 MiB under 16 connections.
- Static binary ≤ 2 MiB each (recorded by `scripts/check-static-arm.sh`).
- Admin-hit p99 < 2 ms and ≥ 3,000 qps on one Cortex-A7 core (proposal).
- Forwarding overhead < 3 ms over upstream RTT (proposal).

## Method

Same firmware, same kernel, warm page cache for steady-state runs; report
cold-start separately (startup load time for the expected dataset and the
10× envelope). Power-cut and wear tests run on sacrificial/recoverable
hardware only, following `docs/nand-layout-migration.md`.
