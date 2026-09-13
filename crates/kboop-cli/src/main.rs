use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs as unix_fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::{Parser, ValueEnum};
use fastboop_core::bootimg::build_android_bootimg;
use fastboop_core::fastboot::{
    FastbootProtocolError, FastbootSession, FastbootWire, Response, profile_matches_vid_pid,
};
use fastboop_core::{
    DeviceEvent, DeviceHandle as _, DeviceProfile, DeviceWatcher as _, detect_rootfs_kind,
    join_cmdline, profile_filters,
};
use fastboop_environment_std::{
    NativeSmooExport, SmooHostEvent, SmooHostOptions, Stage0RootfsProvider, channel_matching_pool,
    resolve_devpro_dirs, resolve_profile_in_pool, run_native_smoo_host_exports,
};
use fastboop_fastboot_rusb::{DeviceWatcher, FastbootRusb, RusbDeviceHandle};
use flate2::{Compression, write::GzEncoder};
use gibblox_core::{BlockReader, block_identity_string};
use gibblox_file::FileReader;
use gobblytes_core::Filesystem;
use kboop_common::{
    DEFAULT_USB_SERIAL, INIT_CONFIG_PATH, InitConfig, MODULE_LOAD_PLAN_PATH, MODULES_EXPORT_ID,
    ROOTFS_EXPORT_ID,
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

mod kernel_bundle;
use kboop_common::{ImageIdentity, ResidentRootConfig};
mod prepared;

const DEFAULT_ARCH: &str = "arm64";
const DEFAULT_DEVICE_PROFILE: &str = "oneplus-fajita";
const DEFAULT_BLOCK_SIZE: u32 = 4096;
const ROOT_PASSWORD_CREDENTIAL: &str = "passwd.plaintext-password.root";
const INIT_TARGET: &str = "aarch64-unknown-linux-musl";
const INIT_PACKAGE: &str = "kboop-init";
const INIT_BINARY: &str = "kboop-init";
const ROOTFS_READER_BLOCK_SIZE: u32 = 512;
const FASTBOOT_DOWNLOAD_CHUNK_BYTES: usize = 1024 * 1024;
const SELINUX_CONFIG_PATH: &str = "/etc/selinux/config";
const DEFAULT_SELINUX_TYPE: &str = "targeted";
const ROOTFS_FILE_CONTEXTS_CACHE: &str = "rootfs-file_contexts";
const BASE_EARLY_MODULES: &[&str] = &[
    "configfs",
    "libcomposite",
    "usb_f_fs",
    "ublk_drv",
    "erofs",
    "overlay",
];

const SERIAL_EARLY_MODULES: &[&str] = &["usb_f_acm"];

const REQUIRED_KCONFIGS: &[KconfigRequirement] = &[
    KconfigRequirement::enabled("MODULES", "kboop needs initrd module loading"),
    KconfigRequirement::enabled("BLK_DEV_INITRD", "kboop boots with a generated initrd"),
    KconfigRequirement::enabled("RD_GZIP", "kboop generates a gzip-compressed initrd"),
    KconfigRequirement::enabled("DEVTMPFS", "kboop-init mounts devtmpfs"),
    KconfigRequirement::enabled(
        "TMPFS",
        "kboop-init uses tmpfs for /run and overlay upperdir",
    ),
    KconfigRequirement::enabled("CONFIGFS_FS", "smoo configures USB gadget configfs"),
    KconfigRequirement::enabled("USB_GADGET", "smoo exposes a USB gadget"),
    KconfigRequirement::enabled("USB_CONFIGFS", "smoo configures the gadget via configfs"),
    KconfigRequirement::enabled("USB_CONFIGFS_F_FS", "smoo uses FunctionFS through configfs"),
    KconfigRequirement::module("USB_LIBCOMPOSITE", "smoo needs libcomposite"),
    KconfigRequirement::module("USB_F_FS", "smoo needs the FunctionFS function"),
    KconfigRequirement::enabled("IO_URING", "ublk depends on io_uring"),
    KconfigRequirement::module("BLK_DEV_UBLK", "smoo exports block devices through ublk"),
    KconfigRequirement::module("EROFS_FS", "kboop mounts rootfs and modules as EROFS"),
    KconfigRequirement::enabled("EROFS_FS_ZIP", "compressed EROFS rootfs images must mount"),
    KconfigRequirement::module("OVERLAY_FS", "kboop overlays a tmpfs upper over rootfs"),
];

const SERIAL_KCONFIGS: &[KconfigRequirement] = &[
    KconfigRequirement::enabled("USB_CONFIGFS_ACM", "kboop streams logs over CDC-ACM serial"),
    KconfigRequirement::enabled("TTY", "CDC-ACM gadget serial depends on TTY"),
];

#[derive(Debug, Parser)]
#[command(name = "kboop", version)]
struct Args {
    /// Kernel-less EROFS rootfs image to serve as the final userspace.
    #[arg(long, value_name = "PATH", required_unless_present = "prepared")]
    rootfs: Option<PathBuf>,
    /// Hash-verified prepared runtime manifest; skips all building and packaging.
    #[arg(long, value_name = "PATH", conflicts_with_all = ["rootfs", "kernel_bundle", "kernel_tree", "build_dir", "arch", "work_dir", "jobs", "modules_install_dir", "modules_file_contexts", "no_build", "init", "early_modules", "cmdline", "root_password", "boot_image", "abl_exorcist", "abl_exorcist_mode", "ramdisk_offset", "resident_root"])]
    prepared: Option<PathBuf>,
    /// Validated prebuilt kernel bundle JSON; bypasses kernel tree, config, and make.
    #[arg(long, value_name = "PATH", conflicts_with_all = ["build_dir", "modules_install_dir", "jobs", "no_build"])]
    kernel_bundle: Option<PathBuf>,
    /// Kernel tree to build. Defaults to the current directory.
    #[arg(long, default_value = ".", value_name = "PATH")]
    kernel_tree: PathBuf,
    /// Kbuild output directory. Defaults to KBUILD_OUTPUT/O if set, otherwise in-tree.
    #[arg(long, short = 'O', env = "KBUILD_OUTPUT", value_name = "PATH")]
    build_dir: Option<PathBuf>,
    /// fastboop device profile id.
    #[arg(long, default_value = DEFAULT_DEVICE_PROFILE)]
    device_profile: String,
    /// Kernel ARCH value.
    #[arg(long, default_value = DEFAULT_ARCH)]
    arch: String,
    /// Working/cache directory for generated modules, initrd, and boot image.
    #[arg(long, value_name = "PATH")]
    work_dir: Option<PathBuf>,
    /// Number of jobs for kernel make invocations.
    #[arg(short = 'j', long)]
    jobs: Option<usize>,
    /// Existing modules_install root to use instead of running `make modules_install`.
    #[arg(long, value_name = "PATH")]
    modules_install_dir: Option<PathBuf>,
    /// SELinux file_contexts file to label the generated modules EROFS image.
    #[arg(long, value_name = "PATH")]
    modules_file_contexts: Option<PathBuf>,
    /// Skip `make Image.gz dtbs modules` and use existing build artifacts.
    #[arg(long)]
    no_build: bool,
    /// Use an existing kboop-init binary instead of building one.
    #[arg(long, value_name = "PATH")]
    init: Option<PathBuf>,
    /// Additional kernel module to include in the initrd and load early. Repeatable.
    #[arg(long = "early-module", value_name = "MODULE")]
    early_modules: Vec<String>,
    /// Extra kernel cmdline arguments to append to the boot image.
    #[arg(long, value_name = "ARGS")]
    cmdline: Vec<String>,
    /// Copy verified compressed rootfs/modules into RAM, then release USB before distro init.
    #[arg(long)]
    resident_root: bool,
    /// Root password to pass through as a systemd credential.
    #[arg(long, value_name = "PASSWORD")]
    root_password: Option<String>,
    /// Write boot.img here. Defaults to <work-dir>/boot.img.
    #[arg(long, value_name = "PATH")]
    boot_image: Option<PathBuf>,
    /// ABL exorcist raw arm64 Image shim to wrap around the kernel.
    #[arg(long = "abl-exorcist", value_name = "PATH")]
    abl_exorcist: Option<PathBuf>,
    /// ABLX placement: kernel wrapper, or shim kernel plus ABLX kernel/initrd ramdisk.
    #[arg(long, value_enum, default_value_t = AblExorcistMode::Kernel, requires = "abl_exorcist")]
    abl_exorcist_mode: AblExorcistMode,
    /// Override Android v0-v2 ramdisk address offset from profile base (hex or decimal).
    #[arg(long, value_name = "OFFSET", value_parser = parse_address_offset)]
    ramdisk_offset: Option<u64>,
    /// Prepare artifacts but do not invoke fastboot or smoo hosting.
    #[arg(long)]
    no_boot: bool,
    /// Disable streaming device kmsg over kboop's CDC-ACM gadget serial.
    #[arg(long = "no-serial", default_value_t = true, action = clap::ArgAction::SetFalse)]
    serial: bool,
    /// USB serial string used by the kboop gadget descriptor.
    #[arg(long, default_value = DEFAULT_USB_SERIAL)]
    usb_serial: String,
    /// Wait up to N seconds for fastboot device detection (0 = forever).
    #[arg(long, default_value_t = 0)]
    wait: u64,
    /// Expose smoo host Prometheus metrics on this TCP port (0 disables).
    #[arg(long, default_value_t = 0)]
    smoo_metrics_port: u16,
    /// Number of smoo/ublk queues.
    #[arg(long, default_value_t = 1)]
    smoo_queue_count: u16,
    /// Depth of each smoo/ublk queue.
    #[arg(long, default_value_t = 16)]
    smoo_queue_depth: u16,
    /// Maximum per-I/O size advertised by smoo.
    #[arg(long, default_value_t = 1024 * 1024)]
    smoo_max_io_bytes: usize,
}

#[derive(Debug)]
struct PreparedKboop {
    rootfs: PathBuf,
    modules_image: PathBuf,
    boot_image: PathBuf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum AblExorcistMode {
    Kernel,
    Ramdisk,
}

#[derive(Debug)]
struct KernelArtifacts {
    image: PathBuf,
    dtb: PathBuf,
    release: String,
    installed_modules: PathBuf,
}

enum KernelSource {
    Bundle(KernelArtifacts),
    Build {
        kernel_tree: PathBuf,
        build_dir: Option<PathBuf>,
    },
}

impl KernelSource {
    fn resolve(args: &Args) -> Result<(Self, PathBuf)> {
        if let Some(path) = &args.kernel_bundle {
            let manifest = canonical_file(path, "kernel bundle manifest")?;
            let artifacts = kernel_bundle::load(&manifest)?;
            let work_dir = resolve_work_dir(manifest.parent().unwrap(), args.work_dir.as_deref())?;
            return Ok((Self::Bundle(artifacts), work_dir));
        }
        let kernel_tree = canonical_dir(&args.kernel_tree, "kernel tree")?;
        ensure!(
            kernel_tree.join("Makefile").is_file(),
            "missing kernel Makefile"
        );
        let build_dir = resolve_build_dir(&kernel_tree, args.build_dir.as_deref())?;
        let build_root = build_dir.as_deref().unwrap_or(&kernel_tree);
        let work_dir = resolve_work_dir(build_root, args.work_dir.as_deref())?;
        Ok((
            Self::Build {
                kernel_tree,
                build_dir,
            },
            work_dir,
        ))
    }

    fn prepare(
        self,
        args: &Args,
        work_dir: &Path,
        profile: &DeviceProfile,
    ) -> Result<KernelArtifacts> {
        match self {
            Self::Bundle(artifacts) => Ok(artifacts),
            Self::Build {
                kernel_tree,
                build_dir,
            } => prepare_kernel_artifacts(
                args,
                &kernel_tree,
                build_dir.as_deref(),
                work_dir,
                profile,
            ),
        }
    }
}

#[derive(Default)]
struct ModuleMetadata {
    deps: BTreeMap<String, Vec<String>>,
    paths: BTreeMap<String, String>,
    builtin: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KconfigValue {
    Enabled,
    Module,
    Disabled,
    Unset,
}

#[derive(Clone, Copy, Debug)]
enum KconfigDesired {
    Enabled,
    Module,
}

#[derive(Clone, Copy, Debug)]
struct KconfigRequirement {
    symbol: &'static str,
    desired: KconfigDesired,
    reason: &'static str,
}

impl KconfigRequirement {
    const fn enabled(symbol: &'static str, reason: &'static str) -> Self {
        Self {
            symbol,
            desired: KconfigDesired::Enabled,
            reason,
        }
    }

    const fn module(symbol: &'static str, reason: &'static str) -> Self {
        Self {
            symbol,
            desired: KconfigDesired::Module,
            reason,
        }
    }

    fn desired_flag(self) -> &'static str {
        match self.desired {
            KconfigDesired::Enabled => "--enable",
            KconfigDesired::Module => "--module",
        }
    }

    fn desired_label(self) -> &'static str {
        match self.desired {
            KconfigDesired::Enabled => "y",
            KconfigDesired::Module => "m",
        }
    }

    fn is_satisfied_by(self, value: KconfigValue) -> bool {
        match self.desired {
            KconfigDesired::Enabled => value == KconfigValue::Enabled,
            KconfigDesired::Module => {
                value == KconfigValue::Enabled || value == KconfigValue::Module
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    let prepared = prepare_or_load(&args).await?;
    if args.no_boot {
        info!(boot_image = %prepared.boot_image.display(), "prepared kboop boot image");
        return Ok(());
    }

    let profile = load_device_profile(&args.device_profile)?;
    fastboot_boot(
        &profile,
        &prepared.boot_image,
        Duration::from_secs(args.wait),
    )
    .await
    .context("fastboot boot")?;
    serve_runtime(&args, &prepared).await
}

async fn prepare_or_load(args: &Args) -> Result<PreparedKboop> {
    if let Some(manifest) = &args.prepared {
        return prepared::load(manifest);
    }
    prepare(args).await
}

async fn prepare(args: &Args) -> Result<PreparedKboop> {
    let rootfs = canonical_file(
        args.rootfs
            .as_deref()
            .context("--rootfs is required for preparation")?,
        "rootfs image",
    )?;
    ensure_aligned_file(&rootfs, DEFAULT_BLOCK_SIZE).context("validate rootfs image")?;

    let (kernel_source, work_dir) = KernelSource::resolve(args)?;
    fs::create_dir_all(&work_dir).with_context(|| format!("create {}", work_dir.display()))?;
    let modules_file_contexts = if let Some(path) = args.modules_file_contexts.as_deref() {
        Some(canonical_file(path, "modules SELinux file_contexts")?)
    } else {
        auto_modules_file_contexts(&rootfs, &work_dir).await
    };
    let systemd_credentials = systemd_credentials_from_host(args.root_password.as_deref());

    let profile = load_device_profile(&args.device_profile)?;
    let artifacts = kernel_source.prepare(args, &work_dir, &profile)?;
    let modules_image =
        build_modules_image(&work_dir, &artifacts, modules_file_contexts.as_deref())?;
    let init_binary = match args.init.as_deref() {
        Some(path) => canonical_file(path, "kboop-init binary")?,
        None => build_kboop_init()?,
    };
    let initrd = build_initrd(
        args,
        &profile,
        &artifacts,
        &init_binary,
        &systemd_credentials,
        if args.resident_root {
            Some(ResidentRootConfig {
                rootfs: image_identity(&rootfs)?,
                modules: image_identity(&modules_image)?,
                reserve_bytes: 768 * 1024 * 1024,
            })
        } else {
            None
        },
    )?;
    let boot_image = args
        .boot_image
        .clone()
        .unwrap_or_else(|| work_dir.join("boot.img"));
    write_boot_image(&profile, &artifacts, initrd, &boot_image, args)?;
    Ok(PreparedKboop {
        rootfs,
        modules_image,
        boot_image,
    })
}

fn load_device_profile(requested: &str) -> Result<DeviceProfile> {
    let devpro_dirs = resolve_devpro_dirs()?;
    let pool = channel_matching_pool(&[], &devpro_dirs)?;
    resolve_profile_in_pool(&pool, &devpro_dirs, requested)
}

fn prepare_kernel_artifacts(
    args: &Args,
    kernel_tree: &Path,
    build_dir: Option<&Path>,
    work_dir: &Path,
    profile: &DeviceProfile,
) -> Result<KernelArtifacts> {
    let dtb_target = format!("{}.dtb", profile.devicetree_name.trim_start_matches('/'));
    let build_root = build_dir.unwrap_or(kernel_tree);
    let jobs = args.jobs.unwrap_or_else(parallel_jobs);
    let config_changed = repair_kernel_config(
        kernel_tree,
        build_dir,
        &args.arch,
        args.serial,
        args.resident_root,
    )?;
    let should_build = !args.no_build || config_changed;
    if config_changed && args.no_build {
        warn!("kernel .config was updated for kboop; ignoring --no-build for this run");
    }
    if should_build {
        let mut build = make_command(kernel_tree, build_dir, &args.arch)?;
        build
            .arg(format!("-j{jobs}"))
            .arg("Image.gz")
            .arg(&dtb_target)
            .arg("modules");
        run_command(build, "make kernel image, dtb, and modules")?;
    }

    let release = kernel_release(kernel_tree, build_dir, &args.arch)?;
    let installed_modules = if let Some(path) = args.modules_install_dir.as_deref() {
        let install_root = canonical_dir(path, "modules_install directory")?;
        let installed_modules = install_root.join("lib/modules");
        let release_modules = installed_modules.join(&release);
        ensure!(
            release_modules.is_dir(),
            "modules install directory does not contain {}",
            release_modules.display()
        );
        installed_modules
    } else {
        let config_hash = config_fingerprint(build_root)?;
        let install_root = work_dir.join("modules-install").join(format!(
            "{}-config-{config_hash}",
            sanitize_path_component(&release)
        ));
        replace_dir(&install_root)?;
        let mut install = make_command(kernel_tree, build_dir, &args.arch)?;
        install
            .arg(format!("-j{jobs}"))
            .arg("modules_install")
            .arg(format!("INSTALL_MOD_PATH={}", install_root.display()));
        run_command(install, "make modules_install")?;
        run_depmod(&install_root, &release)?;
        install_root.join("lib/modules")
    };

    let image = build_root.join(format!("arch/{}/boot/Image.gz", args.arch));
    let dtb = build_root
        .join(format!("arch/{}/boot/dts", args.arch))
        .join(&dtb_target);
    ensure_file(&image, "kernel Image.gz")?;
    ensure_file(&dtb, "kernel dtb")?;

    Ok(KernelArtifacts {
        image,
        dtb,
        release,
        installed_modules,
    })
}

fn kernel_release(kernel_tree: &Path, build_dir: Option<&Path>, arch: &str) -> Result<String> {
    let output = make_command(kernel_tree, build_dir, arch)?
        .arg("-s")
        .arg("kernelrelease")
        .output()
        .context("spawn make kernelrelease")?;
    if !output.status.success() {
        bail!("make kernelrelease failed with {}", output.status);
    }
    let release = String::from_utf8(output.stdout).context("kernelrelease was not UTF-8")?;
    let release = release.trim().to_string();
    ensure!(
        !release.is_empty(),
        "make kernelrelease returned an empty release"
    );
    Ok(release)
}

fn repair_kernel_config(
    kernel_tree: &Path,
    build_dir: Option<&Path>,
    arch: &str,
    serial_enabled: bool,
    resident_root: bool,
) -> Result<bool> {
    let build_root = build_dir.unwrap_or(kernel_tree);
    let config_path = build_root.join(".config");
    ensure_file(&config_path, "kernel .config")?;

    let scripts_config = kernel_tree.join("scripts/config");
    ensure_file(&scripts_config, "kernel scripts/config")?;

    let config = read_kconfig(&config_path)?;
    let mut requirements = REQUIRED_KCONFIGS.to_vec();
    if resident_root {
        requirements.push(KconfigRequirement::enabled(
            "BLK_DEV_LOOP",
            "resident root mounts RAM images through loop devices",
        ));
    }
    if serial_enabled {
        requirements.extend_from_slice(SERIAL_KCONFIGS);
    }
    if module_compression_enabled(&config) {
        requirements.push(KconfigRequirement::enabled(
            "MODULE_DECOMPRESS",
            "kboop-init loads compressed modules directly with finit_module",
        ));
    }

    let mut changed = false;
    for requirement in &requirements {
        let current = kconfig_value(&config, requirement.symbol);
        if requirement.is_satisfied_by(current) {
            continue;
        }

        eprintln!(
            "warning: overriding CONFIG_{} from {} to {} ({})",
            requirement.symbol,
            kconfig_value_label(current),
            requirement.desired_label(),
            requirement.reason
        );
        warn!(
            symbol = %format!("CONFIG_{}", requirement.symbol),
            current = %kconfig_value_label(current),
            desired = %requirement.desired_label(),
            reason = %requirement.reason,
            "overriding kernel config for kboop"
        );

        let mut config_cmd = Command::new(&scripts_config);
        config_cmd
            .arg("--file")
            .arg(&config_path)
            .arg(requirement.desired_flag())
            .arg(requirement.symbol);
        let action = format!(
            "scripts/config set CONFIG_{}={}",
            requirement.symbol,
            requirement.desired_label()
        );
        run_command(config_cmd, &action)?;
        changed = true;
    }

    if !changed {
        return Ok(false);
    }

    let mut olddefconfig = make_command(kernel_tree, build_dir, arch)?;
    olddefconfig.arg("olddefconfig");
    run_command(olddefconfig, "make olddefconfig after kboop config repair")?;

    let repaired = read_kconfig(&config_path)?;
    let mut unsatisfied = Vec::new();
    for requirement in &requirements {
        let current = kconfig_value(&repaired, requirement.symbol);
        if !requirement.is_satisfied_by(current) {
            unsatisfied.push(format!(
                "CONFIG_{} is {} after olddefconfig, expected {} ({})",
                requirement.symbol,
                kconfig_value_label(current),
                requirement.desired_label(),
                requirement.reason
            ));
        }
    }
    if !unsatisfied.is_empty() {
        bail!(
            "kernel config cannot satisfy kboop requirements:\n{}",
            unsatisfied.join("\n")
        );
    }

    Ok(true)
}

fn module_compression_enabled(values: &BTreeMap<String, KconfigValue>) -> bool {
    [
        "MODULE_COMPRESS",
        "MODULE_COMPRESS_ALL",
        "MODULE_COMPRESS_GZIP",
        "MODULE_COMPRESS_XZ",
        "MODULE_COMPRESS_ZSTD",
    ]
    .into_iter()
    .any(|symbol| kconfig_value(values, symbol) == KconfigValue::Enabled)
}

fn read_kconfig(path: &Path) -> Result<BTreeMap<String, KconfigValue>> {
    let data = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let mut values = BTreeMap::new();
    for line in data.lines() {
        if let Some(rest) = line.strip_prefix("CONFIG_") {
            let Some((symbol, value)) = rest.split_once('=') else {
                continue;
            };
            let value = match value {
                "y" => KconfigValue::Enabled,
                "m" => KconfigValue::Module,
                "n" => KconfigValue::Disabled,
                _ => KconfigValue::Enabled,
            };
            values.insert(symbol.to_string(), value);
            continue;
        }

        if let Some(rest) = line.strip_prefix("# CONFIG_")
            && let Some(symbol) = rest.strip_suffix(" is not set")
        {
            values.insert(symbol.to_string(), KconfigValue::Disabled);
        }
    }
    Ok(values)
}

fn kconfig_value(values: &BTreeMap<String, KconfigValue>, symbol: &str) -> KconfigValue {
    values.get(symbol).copied().unwrap_or(KconfigValue::Unset)
}

fn kconfig_value_label(value: KconfigValue) -> &'static str {
    match value {
        KconfigValue::Enabled => "y",
        KconfigValue::Module => "m",
        KconfigValue::Disabled => "n",
        KconfigValue::Unset => "unset",
    }
}

async fn auto_modules_file_contexts(rootfs: &Path, work_dir: &Path) -> Option<PathBuf> {
    match try_auto_modules_file_contexts(rootfs, work_dir).await {
        Ok(file_contexts) => file_contexts,
        Err(err) => {
            warn!(rootfs = %rootfs.display(), error = ?err, "could not auto-detect SELinux file_contexts from rootfs");
            None
        }
    }
}

async fn try_auto_modules_file_contexts(rootfs: &Path, work_dir: &Path) -> Result<Option<PathBuf>> {
    let reader = FileReader::open(rootfs, ROOTFS_READER_BLOCK_SIZE)
        .map_err(|err| anyhow!("open rootfs reader {}: {err}", rootfs.display()))?;
    let image_size_bytes = fs::metadata(rootfs)
        .with_context(|| format!("stat {}", rootfs.display()))?
        .len();
    let reader: Arc<dyn BlockReader> = Arc::new(reader);
    let Some(kind) = detect_rootfs_kind(reader.as_ref())
        .await
        .map_err(|err| anyhow!("detect rootfs filesystem kind: {err}"))?
    else {
        debug!(rootfs = %rootfs.display(), "rootfs filesystem is not supported for SELinux file_contexts auto-detection");
        return Ok(None);
    };
    let rootfs = Stage0RootfsProvider::open(kind, reader, image_size_bytes)
        .await
        .map_err(|err| anyhow!("open rootfs filesystem: {err}"))?;

    let selinux_type = read_selinux_type_from_rootfs(&rootfs).await?;
    for path in selinux_file_context_paths(selinux_type.as_deref()) {
        let exists = rootfs
            .exists(&path)
            .await
            .map_err(|err| anyhow!("check rootfs path {path}: {err}"))?;
        if !exists {
            continue;
        }

        let file_contexts = rootfs
            .read_all(&path)
            .await
            .map_err(|err| anyhow!("read rootfs path {path}: {err}"))?;
        let output = work_dir.join(ROOTFS_FILE_CONTEXTS_CACHE);
        fs::write(&output, file_contexts).with_context(|| format!("write {}", output.display()))?;
        info!(rootfs_path = %path, file_contexts = %output.display(), "using SELinux file_contexts from rootfs");
        return Ok(Some(output));
    }

    debug!("rootfs does not contain SELinux file_contexts");
    Ok(None)
}

async fn read_selinux_type_from_rootfs(rootfs: &Stage0RootfsProvider) -> Result<Option<String>> {
    let exists = rootfs
        .exists(SELINUX_CONFIG_PATH)
        .await
        .map_err(|err| anyhow!("check rootfs path {SELINUX_CONFIG_PATH}: {err}"))?;
    if !exists {
        return Ok(None);
    }

    let config = rootfs
        .read_all(SELINUX_CONFIG_PATH)
        .await
        .map_err(|err| anyhow!("read rootfs path {SELINUX_CONFIG_PATH}: {err}"))?;
    Ok(parse_selinux_type(&String::from_utf8_lossy(&config)))
}

fn parse_selinux_type(config: &str) -> Option<String> {
    for line in config.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim() != "SELINUXTYPE" {
            continue;
        }

        let value = selinux_config_value(value);
        if is_valid_selinux_type(value) {
            return Some(value.to_string());
        }
    }
    None
}

fn selinux_config_value(value: &str) -> &str {
    let value = value.trim();
    let Some(first) = value.chars().next() else {
        return value;
    };
    if matches!(first, '"' | '\'') {
        let rest = &value[first.len_utf8()..];
        return rest
            .split_once(first)
            .map_or(rest, |(before_quote, _)| before_quote)
            .trim();
    }
    value
        .split_once('#')
        .map_or(value, |(before_comment, _)| before_comment)
        .trim()
}

fn is_valid_selinux_type(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn selinux_file_context_paths(selinux_type: Option<&str>) -> Vec<String> {
    let mut paths = Vec::new();
    if let Some(selinux_type) = selinux_type.filter(|value| !value.is_empty()) {
        paths.push(format!(
            "/etc/selinux/{selinux_type}/contexts/files/file_contexts"
        ));
    }
    if selinux_type != Some(DEFAULT_SELINUX_TYPE) {
        paths.push(format!(
            "/etc/selinux/{DEFAULT_SELINUX_TYPE}/contexts/files/file_contexts"
        ));
    }
    paths
}

fn config_fingerprint(build_root: &Path) -> Result<String> {
    let config_path = build_root.join(".config");
    let data = fs::read(&config_path).with_context(|| format!("read {}", config_path.display()))?;
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in data {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    Ok(format!("{hash:016x}"))
}

fn sanitize_path_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "unknown".to_string()
    } else {
        out
    }
}

fn run_depmod(install_root: &Path, release: &str) -> Result<()> {
    let mut depmod = Command::new("depmod");
    depmod.arg("-b").arg(install_root).arg(release);
    run_command(depmod, "depmod installed modules")
}

fn build_modules_image(
    work_dir: &Path,
    artifacts: &KernelArtifacts,
    file_contexts: Option<&Path>,
) -> Result<PathBuf> {
    let source = artifacts.installed_modules.join(&artifacts.release);
    ensure!(
        source.is_dir(),
        "modules_install did not create {}",
        source.display()
    );

    let erofs_root = work_dir.join("modules-erofs-root");
    replace_dir(&erofs_root)?;
    let target = erofs_root.join("usr/lib/modules").join(&artifacts.release);
    copy_tree(&source, &target).with_context(|| {
        format!(
            "copy installed modules {} to {}",
            source.display(),
            target.display()
        )
    })?;

    let image = work_dir.join("modules.ero");
    match fs::remove_file(&image) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err).with_context(|| format!("remove {}", image.display())),
    }
    let mut mkfs = Command::new("mkfs.erofs");
    mkfs.arg("--quiet");
    if let Some(file_contexts) = file_contexts {
        mkfs.arg("--file-contexts")
            .arg(file_contexts)
            .arg("--mount-point=/");
    }
    mkfs.arg(&image).arg(&erofs_root);
    run_command(mkfs, "mkfs.erofs modules image")?;
    ensure_aligned_file(&image, DEFAULT_BLOCK_SIZE).context("validate modules image")?;
    Ok(image)
}

fn build_kboop_init() -> Result<PathBuf> {
    let workspace = workspace_root()?;
    let mut cargo = Command::new(env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo")));
    cargo.current_dir(&workspace).args([
        "build",
        "--release",
        "--target",
        INIT_TARGET,
        "-p",
        INIT_PACKAGE,
    ]);
    run_command(cargo, "cargo build kboop-init")?;

    let init = cargo_target_dir(&workspace)
        .join(INIT_TARGET)
        .join("release")
        .join(INIT_BINARY);
    ensure_file(&init, "kboop-init binary")?;
    Ok(init)
}

fn build_initrd(
    args: &Args,
    profile: &DeviceProfile,
    artifacts: &KernelArtifacts,
    init_binary: &Path,
    systemd_credentials: &BTreeMap<String, String>,
    resident_root: Option<ResidentRootConfig>,
) -> Result<Vec<u8>> {
    let (vendor, product) = profile_fastboot_vid_pid(profile)?;
    let mut config = InitConfig::new(&artifacts.release, vendor, product);
    config.smoo_queue_count = args.smoo_queue_count;
    config.smoo_queue_depth = args.smoo_queue_depth;
    config.smoo_max_io_bytes = Some(args.smoo_max_io_bytes);
    config.serial_enabled = args.serial;
    config.usb_serial = args.usb_serial.clone();
    config.systemd_credentials = systemd_credentials.clone();
    config.resident_root = resident_root;

    let modules_root = artifacts.installed_modules.join(&artifacts.release);
    let metadata = read_module_metadata(&modules_root)?;
    let mut early_modules = args.early_modules.clone();
    if args.resident_root {
        ensure!(
            metadata.paths.contains_key("loop") || metadata.builtin.contains("loop"),
            "resident root requires loop in modules.dep or modules.builtin"
        );
        early_modules.push("loop".to_string());
    }
    let module_plan = collect_early_module_plan(&metadata, args.serial, &early_modules);

    let mut image = CpioImage::new();
    for dir in [
        "dev",
        "etc",
        "etc/kboop",
        "lib",
        "lib/modules",
        "proc",
        "run",
        "sys",
        "tmp",
    ] {
        image.ensure_dir(dir)?;
    }
    image.ensure_char_dev("dev/console", 0o600, 5, 1)?;
    image.ensure_char_dev("dev/kmsg", 0o600, 1, 11)?;
    image.ensure_char_dev("dev/null", 0o666, 1, 3)?;
    image.ensure_file_from_path("init", init_binary, 0o755)?;
    image.ensure_file(
        INIT_CONFIG_PATH.trim_start_matches('/'),
        0o644,
        &serde_json::to_vec_pretty(&config).context("serialize init config")?,
    )?;
    add_module_indexes(&mut image, &modules_root, &artifacts.release)?;

    let mut load_plan = Vec::new();
    for rel_path in module_plan {
        let source = modules_root.join(&rel_path);
        if !source.is_file() {
            warn!(module = %rel_path, "skipping missing early module payload");
            continue;
        }
        let initrd_path = format!("lib/modules/{}/{}", artifacts.release, rel_path);
        image.ensure_file_from_path(&initrd_path, &source, 0o644)?;
        load_plan.extend_from_slice(initrd_path.as_bytes());
        load_plan.push(b'\n');
    }
    image.ensure_file(
        MODULE_LOAD_PLAN_PATH.trim_start_matches('/'),
        0o644,
        &load_plan,
    )?;
    let cpio = image.finish()?;
    let mut initrd = GzEncoder::new(Vec::new(), Compression::default());
    initrd.write_all(&cpio).context("gzip initrd")?;
    initrd.finish().context("finish gzip initrd")
}

fn write_boot_image(
    profile: &DeviceProfile,
    artifacts: &KernelArtifacts,
    mut initrd: Vec<u8>,
    output: &Path,
    args: &Args,
) -> Result<()> {
    let kernel_cmdline_append = args
        .cmdline
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let abl_exorcist = read_abl_exorcist(args.abl_exorcist.as_deref())?;
    let mut kernel_image = fs::read(&artifacts.image)
        .with_context(|| format!("read kernel image {}", artifacts.image.display()))?;
    let dtb = fs::read(&artifacts.dtb)
        .with_context(|| format!("read dtb {}", artifacts.dtb.display()))?;
    if let Some(shim) = abl_exorcist.as_deref() {
        match args.abl_exorcist_mode {
            AblExorcistMode::Kernel => {
                kernel_image = wrap_kernel_with_abl_exorcist(&kernel_image, shim)?;
            }
            AblExorcistMode::Ramdisk => {
                let raw_kernel = abl_exorcist_assembler::canonicalize_kernel(&kernel_image)
                    .map_err(|err| anyhow!("decode kernel for abl-exorcist ramdisk: {err}"))?;
                initrd = abl_exorcist_assembler::assemble_ramdisk(&raw_kernel, &initrd)
                    .map_err(|err| anyhow!("assemble abl-exorcist ramdisk: {err}"))?;
                kernel_image = gzip_bytes(shim)?;
            }
        }
    }

    let mut bootimg_cmdline = join_cmdline(
        profile
            .boot
            .fastboot_boot
            .android_bootimg
            .cmdline_append
            .as_deref(),
        Some(kernel_cmdline_append.as_str()),
    );
    if abl_exorcist.is_some() {
        bootimg_cmdline = wrap_abl_exorcist_cmdline(&bootimg_cmdline);
    }

    if profile
        .boot
        .fastboot_boot
        .android_bootimg
        .kernel
        .encoding
        .append_dtb()
    {
        kernel_image.extend_from_slice(&dtb);
    }

    let mut boot_image = build_android_bootimg(
        profile,
        &kernel_image,
        &initrd,
        Some(&dtb),
        &bootimg_cmdline,
    )
    .map_err(|err| anyhow!(err.to_string()))?;
    if let Some(offset) = args.ramdisk_offset {
        override_ramdisk_offset(
            &mut boot_image,
            profile.boot.fastboot_boot.android_bootimg.base.unwrap_or(0),
            offset,
        )?;
    }

    if let Some(parent) = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    fs::write(output, boot_image).with_context(|| format!("write boot image {}", output.display()))
}

fn parse_address_offset(value: &str) -> std::result::Result<u64, String> {
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
    } else {
        value.parse()
    }
    .map_err(|err| format!("invalid address offset {value:?}: {err}"))
}

fn override_ramdisk_offset(image: &mut [u8], base: u64, offset: u64) -> Result<()> {
    ensure!(
        image.len() >= 1632 && &image[..8] == b"ANDROID!",
        "ramdisk offset override requires an Android boot image"
    );
    let version = u32::from_le_bytes(image[40..44].try_into().unwrap());
    ensure!(
        version <= 2,
        "ramdisk offset override only supports Android v0-v2"
    );
    let address = base
        .checked_add(offset)
        .and_then(|value| u32::try_from(value).ok())
        .context("Android ramdisk address overflows u32")?;
    // Android boot header v0-v2 has ramdisk_addr at byte 20. The pinned
    // fastboop schema predates configurable ramdisk offsets.
    image[20..24].copy_from_slice(&address.to_le_bytes());
    Ok(())
}

fn read_abl_exorcist(path: Option<&Path>) -> Result<Option<Vec<u8>>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let data =
        fs::read(path).with_context(|| format!("read abl-exorcist shim {}", path.display()))?;
    ensure!(
        !data.is_empty(),
        "abl-exorcist shim is empty: {}",
        path.display()
    );
    Ok(Some(data))
}

fn wrap_kernel_with_abl_exorcist(kernel_image: &[u8], shim: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = flate2::read::GzDecoder::new(kernel_image);
    let mut raw_kernel = Vec::new();
    decoder
        .read_to_end(&mut raw_kernel)
        .context("decompress kernel Image.gz for abl-exorcist")?;
    let assembled = abl_exorcist_assembler::assemble(&raw_kernel, shim)
        .map_err(|err| anyhow!("assemble abl-exorcist kernel: {err}"))?;

    gzip_bytes(&assembled)
}

fn gzip_bytes(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder
        .write_all(bytes)
        .context("compress abl-exorcist kernel Image.gz")?;
    encoder.finish().context("finish abl-exorcist kernel gzip")
}

fn wrap_abl_exorcist_cmdline(cmdline: &str) -> String {
    let cmdline = cmdline.trim();
    if cmdline.is_empty() {
        "<S> <E>".to_string()
    } else {
        format!("<S> {cmdline} <E>")
    }
}

fn systemd_credentials_from_host(root_password: Option<&str>) -> BTreeMap<String, String> {
    let locale = detect_locale().unwrap_or_else(|| "en_US.UTF-8".to_string());
    let locale_messages = detect_locale_messages().unwrap_or_else(|| locale.clone());
    let keymap = detect_keymap().unwrap_or_else(|| "us".to_string());
    let timezone = detect_timezone().unwrap_or_else(|| "UTC".to_string());

    let mut credentials = BTreeMap::new();
    push_nonempty_credential(&mut credentials, "firstboot.locale", &locale);
    push_nonempty_credential(
        &mut credentials,
        "firstboot.locale-messages",
        &locale_messages,
    );
    push_nonempty_credential(&mut credentials, "firstboot.keymap", &keymap);
    push_nonempty_credential(&mut credentials, "firstboot.timezone", &timezone);
    if let Some(root_password) = root_password {
        credentials.insert(
            ROOT_PASSWORD_CREDENTIAL.to_string(),
            root_password.to_string(),
        );
    }
    credentials
}

fn push_nonempty_credential(credentials: &mut BTreeMap<String, String>, name: &str, value: &str) {
    let value = value.trim();
    if !value.is_empty() {
        credentials.insert(name.to_string(), value.to_string());
    }
}

fn detect_locale() -> Option<String> {
    locale_from_env_or_file("LC_ALL").or_else(|| locale_from_env_or_file("LANG"))
}

fn detect_locale_messages() -> Option<String> {
    locale_from_env_or_file("LC_MESSAGES")
        .or_else(|| locale_from_env_or_file("LC_ALL"))
        .or_else(|| locale_from_env_or_file("LANG"))
}

fn locale_from_env_or_file(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .and_then(nonempty)
        .or_else(|| read_key_from_file(Path::new("/etc/locale.conf"), key))
}

fn detect_keymap() -> Option<String> {
    read_key_from_file(Path::new("/etc/vconsole.conf"), "KEYMAP")
        .or_else(|| read_key_from_file(Path::new("/etc/default/keyboard"), "XKBLAYOUT"))
        .map(|s| s.split(',').next().unwrap_or(&s).trim().to_string())
        .and_then(nonempty)
}

fn detect_timezone() -> Option<String> {
    if let Some(tz) = read_timezone_from_localtime() {
        return Some(tz);
    }
    if let Ok(tz) = fs::read_to_string("/etc/timezone")
        && let Some(tz) = nonempty(tz)
    {
        return Some(tz);
    }
    env::var("TZ").ok().and_then(nonempty)
}

fn read_timezone_from_localtime() -> Option<String> {
    let target = fs::read_link("/etc/localtime").ok()?;
    let target = if target.is_absolute() {
        target
    } else {
        Path::new("/etc").join(target)
    };
    let target = target.to_string_lossy();
    let marker = "zoneinfo/";
    let idx = target.find(marker)? + marker.len();
    nonempty(target[idx..].to_string())
}

fn read_key_from_file(path: &Path, key: &str) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if k.trim() != key {
            continue;
        }
        let v = v.trim().trim_matches('"').trim_matches('\'');
        if let Some(v) = nonempty(v.to_string()) {
            return Some(v);
        }
    }
    None
}

fn nonempty(value: String) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

async fn fastboot_boot(profile: &DeviceProfile, boot_image: &Path, wait: Duration) -> Result<()> {
    let boot_image =
        fs::read(boot_image).with_context(|| format!("read {}", boot_image.display()))?;
    let mut fastboot = wait_for_fastboot_device(profile, wait).await?;
    fastboot_download(&mut fastboot, &boot_image)
        .await
        .map_err(|err| anyhow!("fastboot handoff failed: {err}"))?;
    fastboot_boot_command(&mut fastboot)
        .await
        .map_err(|err| anyhow!("fastboot handoff failed: {err}"))
}

async fn fastboot_download<F: FastbootWire>(
    fastboot: &mut F,
    data: &[u8],
) -> std::result::Result<(), FastbootProtocolError<F::Error>> {
    if data.len() > u32::MAX as usize {
        return Err(FastbootProtocolError::DownloadTooLarge(data.len()));
    }
    debug!(bytes = data.len(), "fastboot download send");
    let response = fastboot
        .send_command(&format!("download:{:08x}", data.len()))
        .await
        .map_err(FastbootProtocolError::Transport)?;
    let response = read_after_intermediate_fastboot_responses(fastboot, response).await?;
    expect_fastboot_data(response)?;
    for chunk in data.chunks(FASTBOOT_DOWNLOAD_CHUNK_BYTES) {
        fastboot
            .send_data(chunk)
            .await
            .map_err(FastbootProtocolError::Transport)?;
    }
    let response = fastboot
        .read_response()
        .await
        .map_err(FastbootProtocolError::Transport)?;
    let response = read_after_intermediate_fastboot_responses(fastboot, response).await?;
    let _ = expect_fastboot_okay(response)?;
    Ok(())
}

async fn fastboot_boot_command<F: FastbootWire>(
    fastboot: &mut F,
) -> std::result::Result<(), FastbootProtocolError<F::Error>> {
    let response = fastboot
        .send_command("boot")
        .await
        .map_err(FastbootProtocolError::Transport)?;
    let response = read_after_intermediate_fastboot_responses(fastboot, response).await?;
    let _ = expect_fastboot_okay(response)?;
    Ok(())
}

async fn read_after_intermediate_fastboot_responses<F: FastbootWire>(
    fastboot: &mut F,
    mut response: Response,
) -> std::result::Result<Response, FastbootProtocolError<F::Error>> {
    loop {
        match response.status.as_str() {
            "INFO" => debug!(payload = %response.payload.as_str(), "fastboot info"),
            "TEXT" => debug!(payload = %response.payload.as_str(), "fastboot text"),
            _ => return Ok(response),
        }
        response = fastboot
            .read_response()
            .await
            .map_err(FastbootProtocolError::Transport)?;
    }
}

fn expect_fastboot_okay<E>(
    response: Response,
) -> std::result::Result<String, FastbootProtocolError<E>> {
    match response.status.as_str() {
        "OKAY" => Ok(response.payload),
        "FAIL" => Err(FastbootProtocolError::Fail(response.payload)),
        other => Err(FastbootProtocolError::UnexpectedStatus(other.to_string())),
    }
}

fn expect_fastboot_data<E>(
    response: Response,
) -> std::result::Result<(), FastbootProtocolError<E>> {
    match response.status.as_str() {
        "DATA" => Ok(()),
        "FAIL" => Err(FastbootProtocolError::Fail(response.payload)),
        other => Err(FastbootProtocolError::UnexpectedStatus(other.to_string())),
    }
}

async fn wait_for_fastboot_device(profile: &DeviceProfile, wait: Duration) -> Result<FastbootRusb> {
    let filters = profile_filters(std::slice::from_ref(profile));
    let mut watcher = DeviceWatcher::new(&filters).context("starting USB hotplug watcher")?;
    let deadline = if wait.is_zero() {
        None
    } else {
        Some(Instant::now() + wait)
    };
    let mut waiting = false;

    loop {
        match watcher.try_next_event() {
            Poll::Ready(Ok(DeviceEvent::Arrived { device })) => {
                if let Some(fastboot) = probe_arrived_device(profile, device).await? {
                    return Ok(fastboot);
                }
            }
            Poll::Ready(Ok(DeviceEvent::Left { .. })) => {}
            Poll::Ready(Err(err)) => bail!("USB watcher disconnected: {err}"),
            Poll::Pending => {
                if !waiting {
                    waiting = true;
                    if wait.is_zero() {
                        info!(profile = %profile.id, "waiting for fastboot device");
                    } else {
                        info!(profile = %profile.id, wait_seconds = wait.as_secs(), "waiting for fastboot device");
                    }
                }

                if let Some(deadline) = deadline {
                    let now = Instant::now();
                    if now >= deadline {
                        bail!(
                            "timed out waiting for fastboot device matching {}",
                            profile.id
                        );
                    }
                    tokio::time::sleep(
                        deadline
                            .saturating_duration_since(now)
                            .min(Duration::from_millis(100)),
                    )
                    .await;
                } else {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

async fn probe_arrived_device(
    profile: &DeviceProfile,
    device: RusbDeviceHandle,
) -> Result<Option<FastbootRusb>> {
    let vid = device.vid();
    let pid = device.pid();
    if !profile_matches_vid_pid(profile, vid, pid) {
        return Ok(None);
    }

    let mut fastboot = match device.open_fastboot().await {
        Ok(fastboot) => fastboot,
        Err(err) => {
            info!(%err, vid = %format!("{vid:04x}"), pid = %format!("{pid:04x}"), "skipping fastboot device after open failure");
            return Ok(None);
        }
    };

    let mut session = FastbootSession::new(&mut fastboot);
    match session.probe_profile(profile).await {
        Ok(()) => {
            info!(profile = %profile.id, vid = %format!("{vid:04x}"), pid = %format!("{pid:04x}"), "detected fastboot device");
            Ok(Some(fastboot))
        }
        Err(err) => {
            debug!(profile = %profile.id, error = ?err, "fastboot probe failed");
            Ok(None)
        }
    }
}

async fn serve_runtime(args: &Args, prepared: &PreparedKboop) -> Result<()> {
    let _serial_thread = if args.serial {
        let profile = load_device_profile(&args.device_profile)?;
        let (vid, pid) = profile_fastboot_vid_pid(&profile)?;
        let serial = args.usb_serial.clone();
        Some(std::thread::spawn(move || {
            stream_serial_logs_forever(vid, pid, serial);
        }))
    } else {
        None
    };

    let rootfs_reader = open_export_reader(&prepared.rootfs)?;
    let modules_reader = open_export_reader(&prepared.modules_image)?;
    let rootfs_size = fs::metadata(&prepared.rootfs)
        .with_context(|| format!("stat {}", prepared.rootfs.display()))?
        .len();
    let modules_size = fs::metadata(&prepared.modules_image)
        .with_context(|| format!("stat {}", prepared.modules_image.display()))?
        .len();
    let exports = vec![
        NativeSmooExport {
            identity: block_identity_string(rootfs_reader.as_ref()),
            reader: rootfs_reader,
            size_bytes: rootfs_size,
            export_id: Some(ROOTFS_EXPORT_ID),
        },
        NativeSmooExport {
            identity: block_identity_string(modules_reader.as_ref()),
            reader: modules_reader,
            size_bytes: modules_size,
            export_id: Some(MODULES_EXPORT_ID),
        },
    ];
    let (tx, rx) = std::sync::mpsc::channel::<SmooHostEvent>();
    let logger = std::thread::spawn(move || {
        while let Ok(event) = rx.recv() {
            log_smoo_event(event);
        }
    });
    let result = run_native_smoo_host_exports(
        exports,
        SmooHostOptions {
            impersonate_fastboot: true,
            metrics_port: args.smoo_metrics_port,
        },
        tx,
        CancellationToken::new(),
    )
    .await;
    let _ = logger.join();
    result
}

fn open_export_reader(path: &Path) -> Result<Arc<dyn BlockReader>> {
    let reader = FileReader::open(path, DEFAULT_BLOCK_SIZE)
        .map_err(|err| anyhow!("open export reader {}: {err}", path.display()))?;
    Ok(Arc::new(reader))
}

fn log_smoo_event(event: SmooHostEvent) {
    match event {
        SmooHostEvent::Phase { phase, detail } => info!(?phase, detail = %detail, "smoo host"),
        SmooHostEvent::Log(line) => info!(message = %line, "smoo host"),
        SmooHostEvent::Status {
            active,
            export_count,
            session_id,
            ios_up,
            ios_down,
            bytes_up,
            bytes_down,
            inflight_requests,
            max_inflight_requests,
        } => debug!(
            active,
            export_count,
            session_id,
            ios_up,
            ios_down,
            bytes_up,
            bytes_down,
            inflight_requests,
            max_inflight_requests,
            "smoo status"
        ),
    }
}

fn stream_serial_logs_forever(vid: u16, pid: u16, serial: String) {
    loop {
        let path = wait_for_serial_tty(vid, pid, &serial);
        info!(path = %path.display(), "streaming device kmsg over serial");
        if let Err(err) = stream_serial_path(&path) {
            warn!(path = %path.display(), error = ?err, "serial stream ended; reconnecting");
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn wait_for_serial_tty(vid: u16, pid: u16, serial: &str) -> PathBuf {
    let mut last_log = Instant::now() - Duration::from_secs(10);
    loop {
        match find_serial_tty(vid, pid, serial) {
            Ok(Some(path)) => return path,
            Ok(None) => {}
            Err(err) => warn!(error = ?err, "serial tty scan failed"),
        }
        if last_log.elapsed() >= Duration::from_secs(5) {
            info!(vid = %format!("{vid:04x}"), pid = %format!("{pid:04x}"), serial, "waiting for kboop serial tty");
            last_log = Instant::now();
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn find_serial_tty(vid: u16, pid: u16, serial: &str) -> Result<Option<PathBuf>> {
    let Ok(entries) = fs::read_dir("/sys/class/tty") else {
        return Ok(None);
    };
    let mut entries = entries
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("read /sys/class/tty entries")?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with("ttyACM") {
            continue;
        }
        let device = entry.path().join("device");
        let Ok(device) = fs::canonicalize(device) else {
            continue;
        };
        if serial_tty_matches(&device, vid, pid, serial) {
            return Ok(Some(Path::new("/dev").join(name.as_ref())));
        }
    }
    Ok(None)
}

fn serial_tty_matches(device: &Path, vid: u16, pid: u16, serial: &str) -> bool {
    let expected_vid = format!("{vid:04x}");
    let expected_pid = format!("{pid:04x}");
    let expected_serial = serial.trim();
    let mut current = Some(device.to_path_buf());
    while let Some(path) = current {
        let vendor = read_sysfs_trimmed(&path.join("idVendor"));
        let product = read_sysfs_trimmed(&path.join("idProduct"));
        if vendor.as_deref() == Some(expected_vid.as_str())
            && product.as_deref() == Some(expected_pid.as_str())
        {
            if expected_serial.is_empty() {
                return true;
            }
            return read_sysfs_trimmed(&path.join("serial")).as_deref() == Some(expected_serial);
        }
        current = path.parent().map(Path::to_path_buf);
    }
    false
}

fn read_sysfs_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_string())
}

fn stream_serial_path(path: &Path) -> Result<()> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| format!("open serial tty {}", path.display()))?;
    configure_serial_raw(&file)
        .with_context(|| format!("configure serial tty {}", path.display()))?;

    let mut stdout = io::stdout().lock();
    let mut buffer = [0u8; 4096];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                stdout.write_all(&buffer[..n]).context("write serial log")?;
                stdout.flush().ok();
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err).context("read serial tty"),
        }
    }
}

fn configure_serial_raw(file: &File) -> io::Result<()> {
    let fd = file.as_raw_fd();
    let mut termios = unsafe { std::mem::zeroed::<libc::termios>() };
    if unsafe { libc::tcgetattr(fd, &mut termios) } != 0 {
        return Err(io::Error::last_os_error());
    }
    unsafe { libc::cfmakeraw(&mut termios) };
    termios.c_cflag |= libc::CLOCAL | libc::CREAD;
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &termios) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn read_module_metadata(modules_root: &Path) -> Result<ModuleMetadata> {
    let dep_data = fs::read(modules_root.join("modules.dep")).unwrap_or_default();
    let builtin_data = fs::read(modules_root.join("modules.builtin")).unwrap_or_default();
    let (deps, paths) = parse_modules_dep(&dep_data);
    let builtin = parse_modules_builtin(&builtin_data);
    Ok(ModuleMetadata {
        deps,
        paths,
        builtin,
    })
}

fn parse_modules_dep(data: &[u8]) -> (BTreeMap<String, Vec<String>>, BTreeMap<String, String>) {
    let mut deps = BTreeMap::new();
    let mut paths = BTreeMap::new();
    for line in data.split(|b| *b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let Some((left, right)) = split_once(line, b':') else {
            continue;
        };
        let module = module_name_from_path(left);
        if let Ok(path) = std::str::from_utf8(left) {
            paths.insert(module.clone(), path.trim().to_string());
        }
        let mut module_deps = Vec::new();
        for dep in right.split(|b| *b == b' ').filter(|dep| !dep.is_empty()) {
            module_deps.push(module_name_from_path(dep));
        }
        deps.insert(module, module_deps);
    }
    (deps, paths)
}

fn parse_modules_builtin(data: &[u8]) -> BTreeSet<String> {
    data.split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .map(module_name_from_path)
        .collect()
}

fn collect_early_module_plan(
    metadata: &ModuleMetadata,
    serial_enabled: bool,
    early_modules: &[String],
) -> Vec<String> {
    let mut visited = BTreeSet::new();
    let mut out = Vec::new();
    for module in BASE_EARLY_MODULES {
        collect_module(module, metadata, &mut visited, &mut out);
    }
    if serial_enabled {
        for module in SERIAL_EARLY_MODULES {
            collect_module(module, metadata, &mut visited, &mut out);
        }
    }
    for module in early_modules.iter().map(String::as_str).map(str::trim) {
        if !module.is_empty() {
            collect_module(module, metadata, &mut visited, &mut out);
        }
    }
    out
}

fn collect_module(
    module: &str,
    metadata: &ModuleMetadata,
    visited: &mut BTreeSet<String>,
    out: &mut Vec<String>,
) {
    let module = normalize_module_name(module);
    if !visited.insert(module.clone()) {
        return;
    }
    if let Some(deps) = metadata.deps.get(&module) {
        for dep in deps {
            collect_module(dep, metadata, visited, out);
        }
    }
    if metadata.builtin.contains(&module) {
        return;
    }
    match metadata.paths.get(&module) {
        Some(path) => out.push(path.clone()),
        None => {
            warn!(module = %module, "early module not found in modules.dep or modules.builtin; assuming built-in")
        }
    }
}

fn module_name_from_path(path: &[u8]) -> String {
    let path = std::str::from_utf8(path).unwrap_or_default().trim();
    let base = path.rsplit('/').next().unwrap_or(path);
    normalize_module_name(strip_module_suffix(base))
}

fn normalize_module_name(name: &str) -> String {
    name.replace('-', "_")
}

fn strip_module_suffix(name: &str) -> &str {
    let mut out = name;
    for suffix in [".ko.zst", ".ko.xz", ".ko.gz", ".ko"] {
        if let Some(stripped) = out.strip_suffix(suffix) {
            out = stripped;
            break;
        }
    }
    out
}

fn split_once(bytes: &[u8], needle: u8) -> Option<(&[u8], &[u8])> {
    bytes
        .iter()
        .position(|b| *b == needle)
        .map(|idx| (&bytes[..idx], &bytes[idx + 1..]))
}

fn add_module_indexes(image: &mut CpioImage, modules_root: &Path, release: &str) -> Result<()> {
    for name in ["modules.dep", "modules.builtin", "modules.order"] {
        let source = modules_root.join(name);
        if source.is_file() {
            image.ensure_file_from_path(
                &format!("lib/modules/{release}/{name}"),
                &source,
                0o644,
            )?;
        }
    }
    Ok(())
}

fn make_command(kernel_tree: &Path, build_dir: Option<&Path>, arch: &str) -> Result<Command> {
    let mut command = Command::new(env::var_os("MAKE").unwrap_or_else(|| OsString::from("make")));
    command.current_dir(kernel_tree).env("ARCH", arch);
    if let Some(build_dir) = build_dir {
        command.arg(format!("O={}", build_dir.display()));
    }
    if env::var_os("CROSS_COMPILE").is_none() && env::var_os("LLVM").is_none() && arch == "arm64" {
        command.env("CROSS_COMPILE", "aarch64-linux-gnu-");
    }
    Ok(command)
}

fn run_command(mut command: Command, action: &str) -> Result<()> {
    debug!(?command, action, "running command");
    let status = command
        .status()
        .with_context(|| format!("spawn {action}"))?;
    if !status.success() {
        bail!("{action} failed with {status}");
    }
    Ok(())
}

fn copy_tree(source: &Path, target: &Path) -> Result<()> {
    let metadata =
        fs::symlink_metadata(source).with_context(|| format!("stat {}", source.display()))?;
    if metadata.file_type().is_symlink() {
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        }
        let link_target =
            fs::read_link(source).with_context(|| format!("readlink {}", source.display()))?;
        unix_fs::symlink(&link_target, target).with_context(|| {
            format!("symlink {} -> {}", target.display(), link_target.display())
        })?;
    } else if metadata.is_dir() {
        fs::create_dir_all(target).with_context(|| format!("create {}", target.display()))?;
        let mut entries = fs::read_dir(source)
            .with_context(|| format!("read directory {}", source.display()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .with_context(|| format!("read directory entries under {}", source.display()))?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            copy_tree(&entry.path(), &target.join(entry.file_name()))?;
        }
    } else if metadata.is_file() {
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        }
        fs::copy(source, target)
            .with_context(|| format!("copy {} to {}", source.display(), target.display()))?;
    }
    Ok(())
}

fn profile_fastboot_vid_pid(profile: &DeviceProfile) -> Result<(u16, u16)> {
    let rule = profile
        .r#match
        .first()
        .ok_or_else(|| anyhow!("device profile {} has no fastboot match rules", profile.id))?;
    Ok((rule.fastboot.vid, rule.fastboot.pid))
}

fn resolve_build_dir(kernel_tree: &Path, build_dir: Option<&Path>) -> Result<Option<PathBuf>> {
    let Some(build_dir) = build_dir else {
        return Ok(None);
    };
    let path = if build_dir.is_absolute() {
        build_dir.to_path_buf()
    } else {
        kernel_tree.join(build_dir)
    };
    fs::create_dir_all(&path).with_context(|| format!("create {}", path.display()))?;
    Ok(Some(path))
}

fn resolve_work_dir(build_root: &Path, work_dir: Option<&Path>) -> Result<PathBuf> {
    let path = match work_dir {
        Some(path) if path.is_absolute() => path.to_path_buf(),
        Some(path) => env::current_dir()?.join(path),
        None => build_root.join(".kboop"),
    };
    Ok(path)
}

fn canonical_file(path: &Path, description: &str) -> Result<PathBuf> {
    let path =
        fs::canonicalize(path).with_context(|| format!("canonicalize {}", path.display()))?;
    ensure_file(&path, description)?;
    Ok(path)
}

fn canonical_dir(path: &Path, description: &str) -> Result<PathBuf> {
    let path =
        fs::canonicalize(path).with_context(|| format!("canonicalize {}", path.display()))?;
    ensure!(path.is_dir(), "missing {description}: {}", path.display());
    Ok(path)
}

fn ensure_file(path: &Path, description: &str) -> Result<()> {
    ensure!(path.is_file(), "missing {description}: {}", path.display());
    Ok(())
}

fn ensure_aligned_file(path: &Path, block_size: u32) -> Result<()> {
    let len = fs::metadata(path)
        .with_context(|| format!("stat {}", path.display()))?
        .len();
    ensure!(
        len.is_multiple_of(block_size as u64),
        "{} size {} is not aligned to {} bytes",
        path.display(),
        len,
        block_size
    );
    Ok(())
}

fn replace_dir(path: &Path) -> Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err).with_context(|| format!("remove {}", path.display())),
    }
    fs::create_dir_all(path).with_context(|| format!("create {}", path.display()))
}

fn parallel_jobs() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from)
}

fn workspace_root() -> Result<PathBuf> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| anyhow!("could not resolve kboop workspace root"))
}

fn cargo_target_dir(workspace: &Path) -> PathBuf {
    match env::var_os("CARGO_TARGET_DIR") {
        Some(path) => {
            let path = PathBuf::from(path);
            if path.is_absolute() {
                path
            } else {
                workspace.join(path)
            }
        }
        None => workspace.join("target"),
    }
}

#[derive(Clone)]
struct CpioEntry {
    path: String,
    mode: u32,
    data: Vec<u8>,
    rdev_major: u32,
    rdev_minor: u32,
}

struct CpioImage {
    entries: Vec<CpioEntry>,
    index: BTreeSet<String>,
}

impl CpioImage {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
            index: BTreeSet::new(),
        }
    }

    fn ensure_dir(&mut self, path: &str) -> Result<()> {
        let path = normalize_cpio_path(path)?;
        if self.index.contains(&path) {
            return Ok(());
        }
        self.push(CpioEntry {
            path,
            mode: 0o040755,
            data: Vec::new(),
            rdev_major: 0,
            rdev_minor: 0,
        });
        Ok(())
    }

    fn ensure_char_dev(&mut self, path: &str, mode: u32, major: u32, minor: u32) -> Result<()> {
        let path = normalize_cpio_path(path)?;
        self.ensure_parent_dirs(&path)?;
        if self.index.contains(&path) {
            return Ok(());
        }
        self.push(CpioEntry {
            path,
            mode: 0o020000 | mode,
            data: Vec::new(),
            rdev_major: major,
            rdev_minor: minor,
        });
        Ok(())
    }

    fn ensure_file_from_path(&mut self, path: &str, source: &Path, mode: u32) -> Result<()> {
        let data = fs::read(source).with_context(|| format!("read {}", source.display()))?;
        self.ensure_file(path, mode, &data)
    }

    fn ensure_file(&mut self, path: &str, mode: u32, data: &[u8]) -> Result<()> {
        let path = normalize_cpio_path(path)?;
        self.ensure_parent_dirs(&path)?;
        if self.index.contains(&path) {
            return Ok(());
        }
        self.push(CpioEntry {
            path,
            mode: 0o100000 | mode,
            data: data.to_vec(),
            rdev_major: 0,
            rdev_minor: 0,
        });
        Ok(())
    }

    fn finish(mut self) -> Result<Vec<u8>> {
        self.entries.sort_by(|a, b| {
            let a_dir = (a.mode & 0o170000) == 0o040000;
            let b_dir = (b.mode & 0o170000) == 0o040000;
            match (a_dir, b_dir) {
                (true, false) => std::cmp::Ordering::Less,
                (false, true) => std::cmp::Ordering::Greater,
                _ => a.path.cmp(&b.path),
            }
        });
        let mut writer = NewcWriter::new();
        for entry in self.entries {
            writer.entry(&entry)?;
        }
        writer.finish()
    }

    fn ensure_parent_dirs(&mut self, path: &str) -> Result<()> {
        let parents: Vec<String> = parent_paths(path).map(str::to_string).collect();
        for parent in parents.into_iter().rev() {
            self.ensure_dir(&parent)?;
        }
        Ok(())
    }

    fn push(&mut self, entry: CpioEntry) {
        self.index.insert(entry.path.clone());
        self.entries.push(entry);
    }
}

struct NewcWriter {
    buf: Vec<u8>,
    ino: u32,
}

impl NewcWriter {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            ino: 1,
        }
    }

    fn entry(&mut self, entry: &CpioEntry) -> Result<()> {
        let namesize = entry.path.len() + 1;
        let filesize: u32 = entry
            .data
            .len()
            .try_into()
            .map_err(|_| anyhow!("cpio entry too large: {}", entry.path))?;
        self.buf.extend_from_slice(b"070701");
        self.write_hex(self.ino);
        self.ino = self.ino.wrapping_add(1);
        self.write_hex(entry.mode);
        self.write_hex(0);
        self.write_hex(0);
        self.write_hex(if (entry.mode & 0o170000) == 0o040000 {
            2
        } else {
            1
        });
        self.write_hex(0);
        self.write_hex(filesize);
        self.write_hex(0);
        self.write_hex(0);
        self.write_hex(entry.rdev_major);
        self.write_hex(entry.rdev_minor);
        self.write_hex(namesize as u32);
        self.write_hex(0);
        self.buf.extend_from_slice(entry.path.as_bytes());
        self.buf.push(0);
        self.pad();
        self.buf.extend_from_slice(&entry.data);
        self.pad();
        Ok(())
    }

    fn finish(mut self) -> Result<Vec<u8>> {
        self.entry(&CpioEntry {
            path: "TRAILER!!!".to_string(),
            mode: 0o100644,
            data: Vec::new(),
            rdev_major: 0,
            rdev_minor: 0,
        })?;
        Ok(self.buf)
    }

    fn write_hex(&mut self, value: u32) {
        write!(&mut self.buf, "{value:08x}").expect("write to Vec cannot fail");
    }

    fn pad(&mut self) {
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
    }
}

fn normalize_cpio_path(path: &str) -> Result<String> {
    let path = path.trim_start_matches('/');
    ensure!(!path.is_empty(), "cpio path must not be empty");
    ensure!(!path.contains("\0"), "cpio path contains NUL: {path:?}");
    Ok(path.to_string())
}

fn parent_paths(path: &str) -> impl Iterator<Item = &str> {
    let mut end = path.rfind('/');
    std::iter::from_fn(move || {
        let idx = end?;
        let parent = &path[..idx];
        end = parent.rfind('/');
        if parent.is_empty() {
            None
        } else {
            Some(parent)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct MockFastbootError;

    struct MockFastbootWire {
        command_responses: Vec<Response>,
        read_responses: Vec<Response>,
        sent_commands: Vec<String>,
        sent_data: Vec<Vec<u8>>,
    }

    impl MockFastbootWire {
        fn new(command_responses: Vec<Response>, read_responses: Vec<Response>) -> Self {
            Self {
                command_responses,
                read_responses,
                sent_commands: Vec::new(),
                sent_data: Vec::new(),
            }
        }

        fn command_response(&mut self) -> Response {
            assert!(!self.command_responses.is_empty());
            self.command_responses.remove(0)
        }

        fn next_read_response(&mut self) -> Response {
            assert!(!self.read_responses.is_empty());
            self.read_responses.remove(0)
        }
    }

    impl FastbootWire for MockFastbootWire {
        type Error = MockFastbootError;
        type SendCommandFuture<'a>
            = std::future::Ready<std::result::Result<Response, Self::Error>>
        where
            Self: 'a;
        type SendDataFuture<'a>
            = std::future::Ready<std::result::Result<(), Self::Error>>
        where
            Self: 'a;
        type ReadResponseFuture<'a>
            = std::future::Ready<std::result::Result<Response, Self::Error>>
        where
            Self: 'a;

        fn send_command<'a>(&'a mut self, cmd: &'a str) -> Self::SendCommandFuture<'a> {
            self.sent_commands.push(cmd.to_string());
            std::future::ready(Ok(self.command_response()))
        }

        fn send_data<'a>(&'a mut self, data: &'a [u8]) -> Self::SendDataFuture<'a> {
            self.sent_data.push(data.to_vec());
            std::future::ready(Ok(()))
        }

        fn read_response<'a>(&'a mut self) -> Self::ReadResponseFuture<'a> {
            std::future::ready(Ok(self.next_read_response()))
        }
    }

    fn fastboot_response(status: &str, payload: &str) -> Response {
        Response {
            status: status.to_string(),
            payload: payload.to_string(),
        }
    }

    #[test]
    fn additional_early_modules_include_dependencies_first() {
        let mut metadata = ModuleMetadata {
            builtin: BASE_EARLY_MODULES
                .iter()
                .map(|module| normalize_module_name(module))
                .collect(),
            ..ModuleMetadata::default()
        };
        metadata
            .deps
            .insert("foo_bar".to_string(), vec!["baz".to_string()]);
        metadata.deps.insert("baz".to_string(), Vec::new());
        metadata
            .paths
            .insert("foo_bar".to_string(), "extra/foo-bar.ko".to_string());
        metadata
            .paths
            .insert("baz".to_string(), "extra/baz.ko".to_string());

        let modules = collect_early_module_plan(&metadata, false, &["foo-bar".to_string()]);

        assert_eq!(modules, ["extra/baz.ko", "extra/foo-bar.ko"]);
    }

    #[test]
    fn parses_selinux_type_from_config() {
        let config = r#"
            #SELINUXTYPE=ignored
            SELINUX=enforcing
            SELINUXTYPE="mls" # trailing comment
        "#;

        assert_eq!(parse_selinux_type(config).as_deref(), Some("mls"));
    }

    #[test]
    fn rejects_invalid_selinux_type() {
        assert_eq!(parse_selinux_type("SELINUXTYPE=../../bad"), None);
        assert_eq!(parse_selinux_type("SELINUXTYPE="), None);
    }

    #[test]
    fn selinux_file_context_paths_fall_back_to_targeted() {
        assert_eq!(
            selinux_file_context_paths(Some("mls")),
            [
                "/etc/selinux/mls/contexts/files/file_contexts".to_string(),
                "/etc/selinux/targeted/contexts/files/file_contexts".to_string(),
            ]
        );
        assert_eq!(
            selinux_file_context_paths(None),
            ["/etc/selinux/targeted/contexts/files/file_contexts".to_string()]
        );
    }

    #[test]
    fn wraps_abl_exorcist_cmdline_markers() {
        assert_eq!(
            wrap_abl_exorcist_cmdline("quiet foo=bar"),
            "<S> quiet foo=bar <E>"
        );
        assert_eq!(wrap_abl_exorcist_cmdline("   "), "<S> <E>");
    }

    #[test]
    fn abl_exorcist_ramdisk_mode_requires_shim() {
        assert!(
            Args::try_parse_from([
                "kboop",
                "--rootfs",
                "root.ero",
                "--abl-exorcist-mode",
                "ramdisk"
            ])
            .is_err()
        );
        assert!(Args::try_parse_from(["kboop", "--rootfs", "root.ero"]).is_ok());
    }

    #[test]
    fn ramdisk_offset_checks_version_base_and_overflow() {
        assert_eq!(parse_address_offset("0x04000000").unwrap(), 0x04000000);
        assert_eq!(parse_address_offset("67108864").unwrap(), 0x04000000);
        assert!(parse_address_offset("-1").is_err());
        let mut image = vec![0u8; 4096];
        image[..8].copy_from_slice(b"ANDROID!");
        for version in 0..=2u32 {
            image[40..44].copy_from_slice(&version.to_le_bytes());
            override_ramdisk_offset(&mut image, 0x10000000, 0x04000000).unwrap();
            assert_eq!(
                u32::from_le_bytes(image[20..24].try_into().unwrap()),
                0x14000000
            );
        }
        assert!(override_ramdisk_offset(&mut image, u32::MAX as u64, 1).is_err());
        assert!(override_ramdisk_offset(&mut image, u64::MAX, 1).is_err());
        image[40..44].copy_from_slice(&3u32.to_le_bytes());
        assert!(override_ramdisk_offset(&mut image, 0, 1).is_err());
        assert!(override_ramdisk_offset(&mut [], 0, 1).is_err());
    }

    #[test]
    fn abl_exorcist_ramdisk_v2_places_shim_kernel_container_and_separate_dtb() {
        let directory = env::temp_dir().join(format!("kboop-ablx-test-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let mut raw_kernel = vec![0u8; 256];
        raw_kernel[16..24].copy_from_slice(&0x2000u64.to_le_bytes());
        raw_kernel[56..60].copy_from_slice(b"ARM\x64");
        let image_path = directory.join("Image.gz");
        fs::write(&image_path, gzip_bytes(&raw_kernel).unwrap()).unwrap();
        let shim = b"raw arm64 shim bytes";
        let shim_path = directory.join("ablx.Image");
        fs::write(&shim_path, shim).unwrap();
        let dtb = b"test DTB";
        let dtb_path = directory.join("device.dtb");
        fs::write(&dtb_path, dtb).unwrap();
        let profile: DeviceProfile = serde_json::from_value(serde_json::json!({
            "id": "sargo-test", "devicetree_name": "qcom/sdm670-google-sargo",
            "match": [], "probe": [],
            "boot": {"fastboot_boot": {"android_bootimg": {
                "header_version": 2, "page_size": 4096,
                "kernel": {"encoding": "image.gz"}
            }}}
        }))
        .unwrap();
        let artifacts = KernelArtifacts {
            image: image_path,
            dtb: dtb_path,
            release: "6.1-test".to_owned(),
            installed_modules: directory.join("unused"),
        };
        let initrd = b"real initramfs";
        let output = directory.join("boot.img");
        let args = Args::try_parse_from([
            "kboop",
            "--rootfs",
            "unused.ero",
            "--cmdline",
            "console=ttyMSM0",
            "--abl-exorcist",
            shim_path.to_str().unwrap(),
            "--abl-exorcist-mode",
            "ramdisk",
            "--ramdisk-offset",
            "0x04000000",
        ])
        .unwrap();
        write_boot_image(&profile, &artifacts, initrd.to_vec(), &output, &args).unwrap();
        let image = fs::read(output).unwrap();
        let u32_at =
            |offset| u32::from_le_bytes(image[offset..offset + 4].try_into().unwrap()) as usize;
        let kernel_size = u32_at(8);
        let ramdisk_size = u32_at(16);
        assert_eq!(&image[..8], b"ANDROID!");
        assert_eq!(u32_at(40), 2);
        assert_eq!(u32_at(20), 0x04000000);
        assert_eq!(u32_at(1648), dtb.len());
        let page = 4096usize;
        let ramdisk_offset = page + kernel_size.div_ceil(page) * page;
        let dtb_offset = ramdisk_offset + ramdisk_size.div_ceil(page) * page;
        let mut decoded_shim = Vec::new();
        flate2::read::GzDecoder::new(&image[page..page + kernel_size])
            .read_to_end(&mut decoded_shim)
            .unwrap();
        assert_eq!(decoded_shim, shim);
        let container = &image[ramdisk_offset..ramdisk_offset + ramdisk_size];
        assert_eq!(&container[..8], b"ABLXRD1\0");
        let u64_at =
            |offset| u64::from_le_bytes(container[offset..offset + 8].try_into().unwrap()) as usize;
        assert_eq!(u64_at(32), raw_kernel.len());
        assert_eq!(u64_at(56), initrd.len());
        assert_eq!(&container[u64_at(48)..u64_at(48) + initrd.len()], initrd);
        assert_eq!(&image[dtb_offset..dtb_offset + dtb.len()], dtb);
        assert!(
            image
                .windows(b"<S> console=ttyMSM0 <E>".len())
                .any(|bytes| bytes == b"<S> console=ttyMSM0 <E>")
        );
    }

    #[tokio::test]
    async fn fastboot_boot_skips_intermediate_info_and_text_before_okay() {
        let mut wire = MockFastbootWire::new(
            vec![fastboot_response("INFO", "bootloader warning")],
            vec![
                fastboot_response("TEXT", "continuing"),
                fastboot_response("OKAY", ""),
            ],
        );

        fastboot_boot_command(&mut wire).await.unwrap();

        assert_eq!(wire.sent_commands, ["boot".to_string()]);
        assert!(wire.sent_data.is_empty());
    }

    #[tokio::test]
    async fn fastboot_download_skips_intermediate_responses() {
        let data = b"payload";
        let mut wire = MockFastbootWire::new(
            vec![fastboot_response("INFO", "preparing download")],
            vec![
                fastboot_response("DATA", "00000007"),
                fastboot_response("INFO", "writing image"),
                fastboot_response("OKAY", ""),
            ],
        );

        fastboot_download(&mut wire, data).await.unwrap();

        assert_eq!(wire.sent_commands, ["download:00000007".to_string()]);
        assert_eq!(wire.sent_data, [data.to_vec()]);
    }
}

fn image_identity(path: &Path) -> Result<ImageIdentity> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file = fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 1024 * 1024];
    let mut size_bytes = 0;
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
        size_bytes += count as u64;
    }
    Ok(ImageIdentity {
        size_bytes,
        sha256: format!("{:x}", hash.finalize()),
    })
}
