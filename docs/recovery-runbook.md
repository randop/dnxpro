# Recovery runbook

## Daemon will not start

1. `dnxpro --config <path> --check` — configuration validity (strict TOML,
   enforceable limits). Fix the reported key; unknown keys are errors.
2. Read the startup log: io_uring probe failures list the missing Tier A
   opcodes; listener bind failures name the address (port already bound,
   e.g. a vendor resolver still owning :53 — disable it per
   `docs/buildroot.md`).
3. Check `storage.path` exists, is writable, and is on UBIFS with free
   space above the commit floor. The directory holds the LSM tree
   (manifest, SSTs); a second `dnxpro` process must not share it.

## A record/zone edit was lost or looks wrong

- Mutations are acknowledged only after the durable commit, so an
  acknowledged edit survives restart. Check the generation:
  `dnxtool status` (storage generation) and `dnxtool storage status`.
- If the engine reports corrupt committed state at startup, it fails
  closed (no automatic destructive repair). With dnxpro stopped, move the damaged directory aside intact.
  Point `storage.path` at an empty writable directory and start dnxpro.
  Once the control socket is ready, run `dnxtool storage import <backup.snap>`
  followed by `dnxtool storage verify`.
- Generation conflicts (`FAILED_PRECONDITION`, REST 412) mean another
  writer committed first; re-read (`GET` with the current ETag) and retry.
- Verify integrity any time with `dnxtool storage verify`.

## Migrating a pre-LSM snapshot store

Builds before the Coordinode restoration kept data in `snap-*.snap`
snapshot files; the LSM engine does not read that directory layout as a
database. To migrate: run the old binary once with
`dnxtool storage export <backup.snap>`, then start the new binary
against a fresh (or the same, engine-owned) data directory and run
`dnxtool storage import <backup.snap>`. Verify with
`dnxtool storage verify` and `dnxtool record list` afterwards.

## Queries SERVFAIL / REFUSED / time out

- `dnxtool stats` — dropped/refused counters and upstream health.
- `dnxtool upstream list` — per-upstream healthy/failure/timeout counts;
  check ordering, per-domain rules and the ACL (`acl.allow` must cover
  the clients; the default is private/loopback only).
- `dnxtool query <name> <type> --trace` — resolves through the real
  pipeline without sending to a client.
- Remember: upstream answers are never cached by dnxpro, so every miss
  pays the upstream RTT; latency lives at the upstream.

## API returns 503 / 401 / 403

- 503: the control socket (`server.control_socket`, tmpfs) is unreachable;
  check `dnxpro` is running and the socket directory permissions.
- 401: missing/invalid bearer token. Re-issue with
  `dnxapi token create --name <n> --scope read|admin` (mode-0600 file).
- 403: token scope too low for mutations, or the API process identity is
  not in `control.admin_gids` for control-plane mutations.

## Rollback

Restore the previous image per the board's recovery procedure
(`docs/nand-layout-migration.md`), or re-enable the vendor resolver service
and stop `S40dnxpro`. The LSM data directory can be kept or removed;
dnxpro modifies it only through the engine's commit path.
