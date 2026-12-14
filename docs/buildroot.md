# Buildroot / ARM packaging

Target: **static musl** `armv7-unknown-linux-musleabihf` (plan rev3
sections 4.2 and 15.2). Binaries are fully static (no `INTERP`, no
`NEEDED`); there is no target-side `liburing` and no C/C++ database library.

## Toolchain and build

```sh
scripts/bootstrap-arm-musl.sh   # musl.cc ARMv7 cross GCC -> ~/opt/..., rustup target
export PATH="$HOME/opt/armv7l-linux-musleabihf-cross/bin:$PATH"
scripts/arm-release.sh          # io_uring ABI gate, then cargo build --release --target armv7-unknown-linux-musleabihf
scripts/check-static-arm.sh     # ELF32 ARM, no INTERP/NEEDED, size budget (2 MiB each)
```

`.cargo/config.toml` selects the cross linker and `-C target-feature=+crt-static`.
Only `scripts/arm-release.sh` supplies `--cfg io_uring_skip_arch_check` for the pinned `io-uring =0.7.17`. The
cfg bypass is allowed only while `scripts/check-io-uring-abi.sh` passes
(see `docs/io-uring.md`). `scripts/arm-release.sh check --target armv7-unknown-linux-musleabihf`
must pass in CI. Never ship dynamic glibc/uClibc builds for the board, and
never copy partition strings or offsets from documentation into scripts.

Remote API access requires an authenticated encrypted tunnel terminating on
loopback. Even with `--allow-remote`, dnxapi refuses non-loopback listeners.

## Overlay (`buildroot/overlay/`)

```text
etc/dnxpro.toml               sample configuration (loopback/private ACL defaults)
etc/init.d/S51dnxpro          starts the daemon after persist is mounted; waits for ready
etc/init.d/S52dnxapi          starts the REST edge (disabled unless tokens exist)
```

Deploy the overlay through the SDK's supported rootfs-overlay mechanism;
never hand-edit generated output directories. Service accounts
(`dnxpro`, `dnxapi`, `dnxadmin`, `dnxread`) are created by the image's
user/group table; the init scripts assume `dnxpro` exists. The control
socket (`/run/dnxpro.sock`), pidfiles (`/run/dnxpro.pid`,
`/run/dnxapi.pid`), logs and any other runtime files live directly under
`/run` or `/tmp` — never on UBIFS. Durable data lives under the configured
`storage.path` (`/var/lib/dnxpro` by default) on the persistent UBIFS volume.

## Kernel requirements (verify on the exact image)

`CONFIG_IO_URING=y`, MTD SPI NAND, UBI, UBIFS, UNIX, INET (and IPV6 if
serving v6). Record the exact SDK/kernel/board identity before flashing
anything; see `docs/nand-layout-migration.md` for the human-executed
migration procedure. Disable any vendor resolver service in the image so
dnxpro owns :53 (rollback: re-enable the vendor service per the runbook).

## Verification in CI

- Host: `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`,
  `cargo test --all-features`, `cargo doc --no-deps`.
- Dependency direction: `cargo tree` checks that `hyper` is absent from
  `dnxpro`/`dnxtool` builds and that no LSM/storage crate reaches
  `dnxtool`/`dnxapi`.
- ARM: `scripts/arm-release.sh check --target armv7-unknown-linux-musleabihf --all-targets`,
  plus the ABI gate and static-ELF checks in the ARM job.
