# Recovery runbook

Procedures for the operator. Nothing here touches raw NAND; UBI/UBIFS
manages flash (AGENTS.md "Safety around hardware and flash").

## Inspect

```sh
dnxtool --socket /run/dnxpro/dnxpro.sock status   # version, tier, storage
dnxtool stats                                     # counters, latency, RSS
dnxtool storage status                             # generation, segments
dnxtool cache stat                                 # RAM admin index size
```

`GET /status` and `GET /stats` on dnxapi return the same data.

## Back up and restore

```sh
dnxtool storage export /userdata/backup.dnxz     # stream all records+meta
dnxtool storage import /userdata/backup.dnxz      # restore into a fresh store
```

The dump is a protobuf stream written through the storage worker; it is
the supported backup path. Checksum failures during import abort the
import; the active generation is untouched.

## The store will not open (checksum failure)

The engine fails closed on corruption: no automatic destructive repair.

1. Stop the daemon: `dnxtool shutdown` (or stop the init service).
2. Move the store directory aside: `mv /userdata/dnxpro/store{,.bad}`.
3. Restore: `dnxtool storage import /userdata/backup.dnxz` (as a
   bootstrap, or start the daemon with an empty store and import).
4. Restart and compare `dnxtool storage status` generation counters.

## After an unclean power cut

No operator action is required: recovery opens `CURRENT`, validates its
CRC, scans manifests when torn, loads the highest intact generation and
GCs orphaned segments. The durable generation before the crash and after
it differs by at most one commit; acknowledged commits are never lost
(`docs/durability.md`; `tests/power_cut_recovery.rs`).

## Roll back to dnsmasq

1. Stop services: `S41dnxapi stop` (if present), `S40dnxpro stop`.
2. Re-enable the vendor dnsmasq service.
3. `dnxtool import-dnsmasq` in reverse is unnecessary — keep the old
   dnsmasq.conf untouched; dnxpro never edits it.

## Emergency thresholds

- Writes rejected with `Elimit` while reads continue: the stop-write
  threshold or the commit rate limiter is active; check free space and
  commit rate, then raise the limit or back off tooling.
- Crash loop: the supervisor leaves the system in the documented safe
  state (vendor resolver / static forwarder config); inspect the RAM log
  ring via `dnxtool log tail` after restart.
