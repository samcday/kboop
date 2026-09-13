# Prebuilt kernel bundles

`--kernel-bundle bundle.json` uses an immutable set of kernel inputs. It does
not read a kernel tree or `.config`, repair configuration, invoke kernel `make`,
install modules, or run `depmod`. Rootfs, early modules, initrd generation,
device profiles, and USB serving otherwise use the existing kboop path.
The existing kernel build path is unchanged when this option is absent.

```sh
kboop --kernel-bundle /path/to/bundle/bundle.json \
  --rootfs /path/to/pocketfed.ero --work-dir /path/to/experiment \
  --device-profile google-sargo --init /path/to/kboop-init --no-boot
```

`--no-boot` prepares the artifacts without accessing the device. `--work-dir`
defaults to `.kboop` beside the manifest. Build-specific `--build-dir`, `--jobs`,
`--modules-install-dir`, and `--no-build` options conflict with `--kernel-bundle`.
`--kernel-tree` and `--arch` are unused for bundle inputs.

The version 1 JSON schema is:

```json
{
  "schema_version": 1,
  "release": "6.19.8-example.aarch64",
  "image": {"path": "Image.gz", "sha256": "<64 hex digits>"},
  "dtb": {"path": "qcom/sdm670-google-sargo.dtb", "sha256": "<64 hex digits>"},
  "modules_install": "modules",
  "module_files": {
    "lib/modules/6.19.8-example.aarch64/modules.dep": "<64 hex digits>",
    "lib/modules/6.19.8-example.aarch64/modules.builtin": "<64 hex digits>",
    "lib/modules/6.19.8-example.aarch64/kernel/drivers/example.ko.zst": "<64 hex digits>"
  }
}
```

The example file map is abbreviated. Include **every regular file** below the
release directory, including all depmod metadata. `modules.dep` and
`modules.builtin` must exist. `lib/modules` must contain exactly the declared
release directory. Remove `build` and `source` symlinks when producing a bundle;
all symlinks and special files are rejected. Any added, missing, or changed
module or metadata file fails validation before artifact generation.

Image, DTB, and modules_install paths are relative to the manifest directory.
Module file keys are relative to modules_install. Paths must be normalized,
relative, and contain no `.`/`..` components or symlinks. All hashes are SHA256;
upper- and lowercase hex are accepted. Unknown schema versions and fields fail.
Hashes establish consistency with the manifest; the producer must establish
that the kernel, DTB, modules, and declared release came from the same build
and that its configuration meets kboop's requirements. Bundle mode never edits
those inputs to satisfy a missing feature.

## ABLX ramdisk placement

For PocketFed's production ABLX envelope, use an extracted raw arm64 shim with
`--abl-exorcist /path/to/shim.Image --abl-exorcist-mode ramdisk`. Kboop places
the gzip-compressed shim in Android's kernel section and an ABLX container
holding the real kernel and generated initrd in its ramdisk section. The
device profile still determines header version and DTB placement; the Sargo
production profile uses Android v2 with `kernel.encoding: image.gz` for a
separate DTB section. Add `--ramdisk-offset 0x04000000` for its production
ramdisk address. The pinned fastboop schema silently ignores a profile's
`ramdisk_offset`, so this explicit option is necessary. The address is checked
as profile base plus offset within a 32-bit Android v0-v2 header. The assembler
is pinned to the PocketFed vendor revision
`dca5beb10f8c49fb361ca3fb834843686ff5fb54`.

`--abl-exorcist-mode kernel` remains the default and keeps the existing combined
shim/kernel wrapper. An explicitly supplied mode requires `--abl-exorcist`.

## Boot an already prepared experiment

After preparation, write a manifest containing hashes of the three artifacts:

```json
{
  "schema_version": 1,
  "rootfs": {"path": "/path/to/pocketfed.ero", "sha256": "<64 hex digits>"},
  "modules_image": {"path": "/path/to/work/modules.ero", "sha256": "<64 hex digits>"},
  "boot_image": {"path": "/path/to/work/boot.img", "sha256": "<64 hex digits>"}
}
```

```sh
kboop --prepared /path/to/prepared.json \
  --device-profile test-sargo-serial-specific --usb-serial pf-test-sargo \
  --no-serial --wait 120
```

Prepared paths may be absolute or relative to their manifest. Kboop validates
all three hashes and the block-image alignment **before device discovery**,
then uses those exact files without kernel, config, initrd, or EROFS preparation.
Preparation options conflict with `--prepared`; omit `--rootfs` in this mode.
`--prepared ... --no-boot` performs validation only. Use the same runtime
USB serial and serial-log setting as preparation, and select the intended
device's profile explicitly. This mode does not infer hardware identity from
the boot image.
