# kboop

Build and temporarily boot a kernel with a complete userspace root, using fastboop for
bootloader/device profiles and smoo for USB block transport. The normal test
loop builds locally, packages a coherent kernel/DTB/modules set, then uses
`fastboot boot`; it does not require a public kernel or image build.

For PocketFed, use `../pocketfed/tools/liveboot/README.md` and its runner. That
workflow prepares SELinux-correct fixtures, selects a specific device serial,
records immutable inputs and UART results, and provides SysRq recovery. Kboop
itself is the general boot/transport layer.

## Scope of the retained PocketFed work

The September 2026 PocketFed integration expanded beyond its original fast
iteration task. Keep the extra code and diagnostics for now as a retained
runaway experiment, not an agreed long-term fastboop architecture. In particular,
whole-root RAM staging has not passed Sargo userspace startup; the working
hardware path is USB-root hosting. Do not resume or expand the RAM investigation
by default. The proposed device-side block cache, LRU and learned prefetching
are separate design ideas and were not implemented by these additions.

## Build

Build from this repository, using its normal `target` directory:

```sh
cargo +1.93.0 build --release --locked -p kboop-cli
rustup target add --toolchain stable aarch64-unknown-linux-musl
cargo +stable build --release --locked --target aarch64-unknown-linux-musl -p kboop-init
```

The tested toolchains were Rust 1.93.0 for the host and Rust 1.96.0 (`stable`)
for the static ARM64 init. `.cargo/config.toml` selects `rust-lld` for musl.
The init enables SHA256 acceleration on ARM64 through runtime CPU detection,
with a portable fallback on CPUs without SHA2. No global CPU flags are needed.
The `sha2-asm` build dependency needs an ARM64 assembler, such as
`aarch64-linux-gnu-gcc`, when cross compiling.
Use `--offline` when the locked dependencies are already cached. The resulting
binaries are `target/release/kboop` and
`target/aarch64-unknown-linux-musl/release/kboop-init`.

```sh
cargo +stable test --locked -p kboop-cli -p kboop-init
cargo +stable fmt --all --check
```

## Trial modes

The default serves compressed root and modules images continuously over USB,
with a temporary writable overlay. It is suitable for camera, fingerprint,
Wi-Fi and other work that leaves the hosting USB connection intact. Keep the
host process running while the guest uses those images.

The retained experimental `--resident-root` preparation mode was added to
investigate USB-C role changes, controller resets and cable removal. It is
currently unaccepted on Sargo and must not be presented as a working path for
those tests. Init copies both compressed images into a dedicated RAM tmpfs with swapping disabled,
verifies their exact sizes and SHA256 hashes, mounts read-only loop devices,
then unbinds and removes its bootstrap USB gadget and stops smoo before starting
the distro. An independent UART is required for recovery/logging after this
handoff; USB ACM logging stops with the gadget.

Resident mode requires `CONFIG_BLK_DEV_LOOP` (built in or in the matching early
module set), enough available RAM for both compressed images plus 16 MiB copy
headroom and at least 768 MiB reserved for the guest, and a kernel supporting
`LOOP_CONFIGURE` and the tmpfs `noswap` option. Insufficient RAM, a truncated/corrupt transfer, failed mount,
or failed gadget shutdown stops the handoff rather than falling back to a
USB-dependent root. All guest changes still disappear on reboot.

`/run/kboop/root-mode.json` is written only after the verified RAM handoff. It
records `mode: "ram"`, `smoo_detached: true`, `hashes_verified: true`, image
hashes/sizes and loop device paths. UART reports `resident root ready; smoo
detached`. A small console keeper retains UART RX for SysRq during systemd
startup after smoo exits. Use `sysrq_always_enabled=1` in the device cmdline.

See [KERNEL-BUNDLES.md](KERNEL-BUNDLES.md) for coherent prebuilt kernel inputs,
ABLX placement and hash-verified `--prepared` runs. `--resident-root` is encoded
in the prepared boot image, so omit that flag when invoking `--prepared`.

## Diagnostic: retain the resident bootstrap

For isolating a reset during the RAM handoff, add
`kboop.resident_keep_bootstrap=1` to the kernel cmdline of a resident-root
preparation. This changes only bootstrap teardown: both verified images are
still mounted through RAM-backed read-only loop devices, but init leaves its
USB gadget and smoo child running. Keep the host process and cable connected.
The default (or `=0`) performs the normal detach; invalid or duplicate values
are rejected in resident mode. USB-root mode does not use this parameter.

The diagnostic writes `smoo_detached: false` and
`diagnostic: "resident_keep_bootstrap"` to `/run/kboop/root-mode.json`, and emits
an explicit `DIAGNOSTIC` UART marker. It must never pass a detached-root health
check or release the host. It is an isolation experiment, not the accepted
path for USB-C driver trials.

## Known kernel warning during gadget removal

Linux 7.1.2 can warn in `ffs_fs_kill_sb → cancel_work_sync → __flush_work`
when resident mode removes the bootstrap FunctionFS mount. Its `reset_work`
was never initialized on the ordinary disconnect path. Upstream commit
`3137b243c93982fe3460335e12f9247739766e10` (`usb: gadget: f_fs: initialize
reset_work at allocation time`) fixes that kernel issue. Both PocketFed `.8`
and `.11` kernels showed this warning and continued into systemd; keep it in
the run evidence and assess later resets or driver failures separately.
