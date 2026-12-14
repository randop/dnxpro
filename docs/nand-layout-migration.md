# NAND layout migration (human-executed only)

> Safety: partition, MTD, UBI and flash changes are **never** run from
> automation. This procedure is executed by a human on a spare/recoverable
> board, with backups verified first. No partition string, offset or size
> from any document (including the plan) may be copied into a script or
> flashing command; the running device and the verified firmware config
> are authoritative.

Goal (context only): place all usable non-boot SPI NAND under one UBI
device so the wear-leveling pool spans system and data volumes, with
UBIFS volumes for rootfs and persist. Boot-critical raw regions stay
unchanged.

## Procedure

1. Record the exact board config file, SDK commit, kernel version,
   NAND part number/geometry and current partition/environment tables
   (`cat /proc/mtd`, `dmesg`, `df -Th`, `mount`, `ubinfo -a`,
   `/proc/cmdline`, U-Boot environment).
2. Back up every MTD partition and the boot environment with the
   vendor-supported procedure; verify hashes; prove the restore path on a
   spare board **before** changing anything.
3. Inspect the image packager, `ubinize` config and factory-upgrade
   scripts. Decide single-volume vs multi-volume on the same UBI device
   from measured free-space needs (see plan section 14.2): an empty OEM
   volume does not enlarge userdata.
4. Build a test image; validate boot and recovery on a spare board only.
5. Apply the migration with the documented rollback image and
   serial/USB recovery procedure at hand.
6. Verify cold boot, warm reboot, power interruption, firmware update
   and factory recovery. `ubinfo -a` must show the intended single UBI
   device and volumes; `mount` must show UBIFS for rootfs and persist.

## Runtime rules

- Never on UBIFS: control socket, query logs, API access logs, PID files,
  temporary files. Runtime state lives on tmpfs (`/run`, `/tmp`).
- Durable dnxpro data (`storage.path`) is the only application data on
  the persistent volume; logs and counters are RAM-only.
- Keep UBI internal reserve and UBIFS headroom free; the daemon refuses
  commits below its configured free-space floor.
