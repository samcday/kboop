use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use gadgetry_most_foul::{
    Class, Config, Gadget, Id, RegGadget, Strings,
    function::{
        custom::{Custom, CustomBuilder, Endpoint, EndpointDirection, Interface, TransferType},
        serial::{Serial, SerialClass},
    },
};
use kboop_common::{
    INIT_CONFIG_PATH, InitConfig, MODULE_LOAD_PLAN_PATH, SMOO_EXPORT_MAP_PATH, SMOO_STATE_PATH,
    SYSTEMD_CREDENTIALS_DIR, SmooExportMap,
};

const CORE_DIRS: &[&str] = &["/proc", "/sys", "/dev", "/run"];
const MODULE_INIT_COMPRESSED_FILE: libc::c_int = 4;
const SMOO_SUBCLASS: u8 = 0x53;
const SMOO_PROTOCOL: u8 = 0x4D;
const FASTBOOT_SUBCLASS: u8 = 0x42;
const FASTBOOT_PROTOCOL: u8 = 0x03;
const SMOO_FFS_DIR_ENV: &str = "KBOOP_SMOO_FFS_DIR";

fn main() {
    let result = if std::env::args().any(|arg| arg == "--smoo-child") {
        run_smoo_child()
    } else if std::env::args().any(|arg| arg == "--serial-daemon") {
        run_serial_daemon()
    } else {
        run_pid1()
    };

    if let Err(err) = result {
        log_line(&format!("kboop-init: fatal: {err:#}"));
        let _ = debug_shell();
        loop {
            thread::sleep(Duration::from_secs(60));
        }
    }
}

fn run_pid1() -> Result<()> {
    ensure!(
        unsafe { libc::getpid() } == 1,
        "kboop-init must run as PID 1"
    );
    log_line("kboop-init: starting");

    mount_core_vfs().context("mount core virtual filesystems")?;
    let config = read_init_config().context("read init config")?;
    load_initrd_modules().context("load initrd modules")?;

    if !wait_for_udc(Duration::from_secs(15))? {
        bail!("timed out waiting for USB device controller");
    }
    let gadget_guard = setup_configfs(&config).context("setup configfs gadget")?;
    let ffs_dir = gadget_guard.ffs_dir.clone();
    let mut smoo_child = spawn_smoo_child(&ffs_dir).context("spawn smoo child")?;
    if !wait_for_ffs_endpoints(&ffs_dir, Duration::from_secs(15), &mut smoo_child)? {
        bail!(
            "timed out waiting for smoo FunctionFS endpoints under {}",
            ffs_dir.display()
        );
    }
    let udc = gadgetry_most_foul::default_udc().context("locate UDC")?;
    gadget_guard
        .registration
        .bind(Some(&udc))
        .context("bind gadget to UDC")?;
    if config.serial_enabled {
        if let Err(err) = spawn_serial_daemon() {
            log_line(&format!(
                "kboop-init: failed to spawn serial daemon: {err:#}"
            ));
        }
    }

    let (rootfs_dev, modules_dev) = wait_for_exports(&config, &mut smoo_child)
        .context("wait for smoo exported block devices")?;

    mount_final_root(&config, &rootfs_dev, &modules_dev).context("mount final root")?;
    stage_systemd_credentials(&config).context("stage systemd credentials")?;
    switch_root().context("switch root")?;
    exec_init().context("exec distro init")?;
    Ok(())
}

fn read_init_config() -> Result<InitConfig> {
    let data = fs::read(INIT_CONFIG_PATH).with_context(|| format!("read {INIT_CONFIG_PATH}"))?;
    serde_json::from_slice(&data).with_context(|| format!("parse {INIT_CONFIG_PATH}"))
}

fn stage_systemd_credentials(config: &InitConfig) -> Result<()> {
    if config.systemd_credentials.is_empty() {
        return Ok(());
    }

    let credentials_dir =
        Path::new("/sysroot").join(SYSTEMD_CREDENTIALS_DIR.trim_start_matches('/'));
    fs::create_dir_all(&credentials_dir)
        .with_context(|| format!("create {}", credentials_dir.display()))?;
    for (name, value) in &config.systemd_credentials {
        ensure_credential_name(name)?;
        let path = credentials_dir.join(name);
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o400)
            .open(&path)
            .with_context(|| format!("open {}", path.display()))?;
        file.write_all(value.as_bytes())
            .with_context(|| format!("write {}", path.display()))?;
    }

    log_line(&format!(
        "kboop-init: staged {} systemd credentials in {}",
        config.systemd_credentials.len(),
        credentials_dir.display()
    ));
    Ok(())
}

fn ensure_credential_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty(),
        "systemd credential name must not be empty"
    );
    ensure!(
        name != "." && name != ".." && !name.contains('/') && !name.contains('\0'),
        "invalid systemd credential name: {name:?}"
    );
    Ok(())
}

fn mount_core_vfs() -> Result<()> {
    for dir in CORE_DIRS {
        fs::create_dir_all(dir).with_context(|| format!("create {dir}"))?;
    }

    mount_fs(Some("proc"), "/proc", Some("proc"), 0, None)?;
    mount_fs(Some("sysfs"), "/sys", Some("sysfs"), 0, None)?;
    mount_fs(
        Some("devtmpfs"),
        "/dev",
        Some("devtmpfs"),
        0,
        Some("mode=0755"),
    )?;
    mount_fs(Some("tmpfs"), "/run", Some("tmpfs"), 0, Some("mode=0755"))?;

    fs::create_dir_all("/dev/pts").context("create /dev/pts")?;
    mount_fs(Some("devpts"), "/dev/pts", Some("devpts"), 0, None)?;

    fs::create_dir_all("/sys/kernel/config").context("create /sys/kernel/config")?;
    mount_fs(
        Some("configfs"),
        "/sys/kernel/config",
        Some("configfs"),
        0,
        None,
    )?;
    Ok(())
}

fn load_initrd_modules() -> Result<()> {
    let plan = match fs::read_to_string(MODULE_LOAD_PLAN_PATH) {
        Ok(plan) => plan,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err).with_context(|| format!("read {MODULE_LOAD_PLAN_PATH}")),
    };

    for line in plan.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let path = if line.starts_with('/') {
            PathBuf::from(line)
        } else {
            Path::new("/").join(line)
        };
        match finit_module(&path) {
            Ok(()) => log_line(&format!("kboop-init: loaded module {}", path.display())),
            Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {}
            Err(err) => return Err(err).with_context(|| format!("load module {}", path.display())),
        }
    }
    Ok(())
}

fn finit_module(path: &Path) -> io::Result<()> {
    let file = File::open(path)?;
    let params = CString::new("").unwrap();
    let flags = if path.to_string_lossy().ends_with(".ko") {
        0
    } else {
        MODULE_INIT_COMPRESSED_FILE
    };
    let rc = unsafe {
        libc::syscall(
            libc::SYS_finit_module,
            file.as_raw_fd(),
            params.as_ptr(),
            flags,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn spawn_smoo_child(ffs_dir: &Path) -> Result<Child> {
    Command::new("/init")
        .arg("--smoo-child")
        .env(SMOO_FFS_DIR_ENV, ffs_dir)
        .spawn()
        .context("spawn /init --smoo-child")
}

fn run_smoo_child() -> Result<()> {
    mount_core_vfs().ok();
    let config = read_init_config().context("read init config in smoo child")?;
    let args = smoo_gadget_app::Args {
        vendor_id: config.smoo_vendor_id,
        product_id: config.smoo_product_id,
        queue_count: config.smoo_queue_count,
        queue_depth: config.smoo_queue_depth,
        max_io_bytes: config.smoo_max_io_bytes,
        experimental_dma_buf: false,
        dma_heap: smoo_gadget_app::DmaHeapSelection::System,
        state_file: Some(PathBuf::from(SMOO_STATE_PATH)),
        export_map_file: Some(PathBuf::from(SMOO_EXPORT_MAP_PATH)),
        adopt: false,
        adopt_deadline: None,
        metrics_port: 0,
        ffs_dir: Some(PathBuf::from(
            std::env::var_os(SMOO_FFS_DIR_ENV)
                .ok_or_else(|| anyhow!("missing {SMOO_FFS_DIR_ENV} for smoo child"))?,
        )),
        mimic_fastboot: config.smoo_mimic_fastboot,
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("build tokio runtime")?;
    runtime.block_on(smoo_gadget_app::run_with_args(args))
}

struct GadgetGuard {
    registration: RegGadget,
    ffs_dir: PathBuf,
}

fn setup_configfs(config: &InitConfig) -> Result<GadgetGuard> {
    gadgetry_most_foul::remove_all().context("remove existing USB gadgets")?;
    let mut builder = configfs_builder(config);
    builder.ffs_no_init = true;
    let (mut custom, handle) = builder.build();

    let klass = Class::INTERFACE_SPECIFIC;
    let id = Id::new(config.smoo_vendor_id, config.smoo_product_id);
    let strings = Strings::new("kboop", "kboop gadget", config.usb_serial.as_str());
    let mut gadget_config = Config::new("config").with_function(handle);

    if config.serial_enabled {
        let serial_builder = Serial::builder(SerialClass::Acm);
        let (_serial, serial_handle) = serial_builder.build();
        gadget_config = gadget_config.with_function(serial_handle);
        log_line("kboop-init: enabled USB ACM serial function");
    }

    let gadget = Gadget::new(klass, id, strings).with_config(gadget_config);
    let registration = gadget.register().context("register gadget")?;
    let ffs_dir = custom.ffs_dir().context("resolve smoo FunctionFS dir")?;
    Ok(GadgetGuard {
        registration,
        ffs_dir,
    })
}

fn configfs_builder(config: &InitConfig) -> CustomBuilder {
    let (subclass, protocol) = if config.smoo_mimic_fastboot {
        (FASTBOOT_SUBCLASS, FASTBOOT_PROTOCOL)
    } else {
        (SMOO_SUBCLASS, SMOO_PROTOCOL)
    };
    Custom::builder().with_interface(
        Interface::new(Class::vendor_specific(subclass, protocol), "smoo")
            .with_endpoint(interrupt_in_ep())
            .with_endpoint(interrupt_out_ep())
            .with_endpoint(bulk_in_ep())
            .with_endpoint(bulk_out_ep()),
    )
}

fn interrupt_in_ep() -> Endpoint {
    let (_, dir) = EndpointDirection::device_to_host();
    make_ep(dir, TransferType::Interrupt, 1024)
}

fn interrupt_out_ep() -> Endpoint {
    let (_, dir) = EndpointDirection::host_to_device();
    make_ep(dir, TransferType::Interrupt, 1024)
}

fn bulk_in_ep() -> Endpoint {
    let (_, dir) = EndpointDirection::device_to_host();
    make_ep(dir, TransferType::Bulk, 512)
}

fn bulk_out_ep() -> Endpoint {
    let (_, dir) = EndpointDirection::host_to_device();
    make_ep(dir, TransferType::Bulk, 512)
}

fn make_ep(direction: EndpointDirection, ty: TransferType, packet_size: u16) -> Endpoint {
    let mut ep = match ty {
        TransferType::Bulk => Endpoint::bulk(direction),
        _ => Endpoint::custom(direction, ty),
    };
    ep.max_packet_size_hs = packet_size;
    ep.max_packet_size_ss = packet_size;
    if matches!(ty, TransferType::Interrupt) {
        ep.interval = 1;
    }
    ep
}

fn wait_for_udc(timeout: Duration) -> Result<bool> {
    let start = Instant::now();
    loop {
        if let Ok(entries) = fs::read_dir("/sys/class/udc")
            && entries.filter_map(|entry| entry.ok()).next().is_some()
        {
            return Ok(true);
        }
        if start.elapsed() >= timeout {
            return Ok(false);
        }
        thread::sleep(Duration::from_millis(250));
    }
}

fn wait_for_ffs_endpoints(ffs_dir: &Path, timeout: Duration, child: &mut Child) -> Result<bool> {
    let start = Instant::now();
    let ep1 = ffs_dir.join("ep1");
    loop {
        if ep1.exists() {
            return Ok(true);
        }
        if let Some(status) = child.try_wait().context("poll smoo child")? {
            bail!("smoo child exited before FunctionFS endpoints were ready: {status}");
        }
        if start.elapsed() >= timeout {
            return Ok(false);
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn spawn_serial_daemon() -> Result<Child> {
    Command::new("/init")
        .arg("--serial-daemon")
        .spawn()
        .context("spawn /init --serial-daemon")
}

fn run_serial_daemon() -> Result<()> {
    mount_core_vfs().ok();
    log_line("kboop-init: serial daemon starting");
    loop {
        if let Err(err) = stream_kmsg_to_serial() {
            log_line(&format!("kboop-init: serial daemon: {err:#}; retrying"));
            thread::sleep(Duration::from_secs(1));
        }
    }
}

fn stream_kmsg_to_serial() -> Result<()> {
    let mut kmsg = File::open("/dev/kmsg").context("open /dev/kmsg")?;
    let mut tty = OpenOptions::new()
        .write(true)
        .open("/dev/ttyGS0")
        .context("open /dev/ttyGS0")?;
    let mut buffer = vec![0u8; 8192];
    let mut pending = Vec::new();
    loop {
        match kmsg.read(&mut buffer) {
            Ok(0) => thread::sleep(Duration::from_millis(50)),
            Ok(n) => {
                pending.extend_from_slice(&buffer[..n]);
                while let Some(pos) = pending.iter().position(|&b| b == b'\n') {
                    let mut line = pending.drain(..=pos).collect::<Vec<u8>>();
                    if line.ends_with(b"\n") {
                        line.pop();
                    }
                    if line.ends_with(b"\r") {
                        line.pop();
                    }
                    if line.is_empty() {
                        continue;
                    }
                    let Some(sep) = line.iter().position(|&b| b == b';') else {
                        continue;
                    };
                    let meta = &line[..sep];
                    let msg = &line[sep + 1..];
                    if msg.is_empty() {
                        continue;
                    }
                    if let Some(prefix) = kmsg_prefix(meta) {
                        tty.write_all(prefix.as_bytes())
                            .context("write kmsg prefix to /dev/ttyGS0")?;
                    }
                    tty.write_all(msg)
                        .context("write kmsg line to /dev/ttyGS0")?;
                    tty.write_all(b"\r\n")
                        .context("write newline to /dev/ttyGS0")?;
                }
                if pending.len() > 1024 * 1024 {
                    pending.clear();
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err).context("read /dev/kmsg"),
        }
    }
}

fn kmsg_prefix(meta: &[u8]) -> Option<String> {
    let meta_str = std::str::from_utf8(meta).ok()?;
    let mut parts = meta_str.splitn(4, ',');
    let _pri = parts.next()?;
    let _seq = parts.next()?;
    let ts = parts.next()?;
    let ts = ts.parse::<u64>().ok()?;
    let secs = ts / 1_000_000;
    let usec = ts % 1_000_000;
    Some(format!("[{secs:>5}.{usec:06}] "))
}

fn wait_for_exports(config: &InitConfig, child: &mut Child) -> Result<(String, String)> {
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut last_log = Instant::now() - Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().context("poll smoo child")? {
            bail!("smoo child exited before exports were ready: {status}");
        }

        if Instant::now() > deadline {
            bail!("timed out waiting for smoo exports");
        }

        if last_log.elapsed() >= Duration::from_secs(5) {
            log_line("kboop-init: waiting for smoo exports");
            last_log = Instant::now();
        }

        if let Ok(data) = fs::read(SMOO_EXPORT_MAP_PATH)
            && let Ok(map) = serde_json::from_slice::<SmooExportMap>(&data)
            && let (Some(rootfs), Some(modules)) = (
                map.devnode_for_export(config.rootfs_export_id),
                map.devnode_for_export(config.modules_export_id),
            )
            && Path::new(rootfs).exists()
            && Path::new(modules).exists()
        {
            return Ok((rootfs.to_string(), modules.to_string()));
        }

        thread::sleep(Duration::from_millis(100));
    }
}

fn mount_final_root(config: &InitConfig, rootfs_dev: &str, modules_dev: &str) -> Result<()> {
    for dir in [
        "/lower",
        "/upper",
        "/upper/upper",
        "/upper/work",
        "/sysroot",
        "/modules",
    ] {
        fs::create_dir_all(dir).with_context(|| format!("create {dir}"))?;
    }

    log_line(&format!("kboop-init: mounting rootfs from {rootfs_dev}"));
    mount_fs(
        Some(rootfs_dev),
        "/lower",
        Some(config.rootfs_fs.as_str()),
        libc::MS_RDONLY as libc::c_ulong,
        None,
    )?;
    mount_fs(Some("tmpfs"), "/upper", Some("tmpfs"), 0, Some("mode=0755"))?;
    fs::create_dir_all("/upper/upper").ok();
    fs::create_dir_all("/upper/work").ok();
    mount_fs(
        Some("overlay"),
        "/sysroot",
        Some("overlay"),
        0,
        Some("lowerdir=/lower,upperdir=/upper/upper,workdir=/upper/work"),
    )?;

    log_line(&format!("kboop-init: mounting modules from {modules_dev}"));
    mount_fs(
        Some(modules_dev),
        "/modules",
        Some(config.modules_fs.as_str()),
        libc::MS_RDONLY as libc::c_ulong,
        None,
    )?;
    bind_modules(config)?;

    mount_fs(None, "/", None, libc::MS_PRIVATE | libc::MS_REC, None)?;
    for dir in ["proc", "sys", "dev", "run"] {
        let target = format!("/sysroot/{dir}");
        fs::create_dir_all(&target).with_context(|| format!("create {target}"))?;
        mount_fs(
            Some(&format!("/{dir}")),
            &target,
            None,
            (libc::MS_BIND | libc::MS_REC) as libc::c_ulong,
            None,
        )?;
    }
    Ok(())
}

fn bind_modules(config: &InitConfig) -> Result<()> {
    let source_candidates = [
        format!("/modules/usr/lib/modules/{}", config.kernel_release),
        format!("/modules/lib/modules/{}", config.kernel_release),
    ];
    let source = source_candidates
        .iter()
        .find(|path| Path::new(path.as_str()).is_dir())
        .ok_or_else(|| {
            anyhow!(
                "modules export does not contain kernel release {}",
                config.kernel_release
            )
        })?;
    let target = format!("/sysroot/usr/lib/modules/{}", config.kernel_release);
    if let Some(parent) = Path::new(&target).parent() {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    fs::create_dir_all(&target).with_context(|| format!("create {target}"))?;
    mount_fs(
        Some(source),
        &target,
        None,
        (libc::MS_BIND | libc::MS_REC | libc::MS_RDONLY) as libc::c_ulong,
        None,
    )?;
    Ok(())
}

fn switch_root() -> Result<()> {
    std::env::set_current_dir("/sysroot").context("cd /sysroot")?;
    mount_fs(
        Some("/sysroot"),
        "/",
        None,
        libc::MS_MOVE as libc::c_ulong,
        None,
    )?;
    chroot(".").context("chroot to new root")?;
    std::env::set_current_dir("/").context("cd /")?;
    Ok(())
}

fn exec_init() -> Result<()> {
    for init in [
        "/lib/systemd/systemd",
        "/usr/lib/systemd/systemd",
        "/sbin/init",
        "/bin/init",
    ] {
        if Path::new(init).exists() {
            log_line(&format!("kboop-init: exec {init}"));
            let err = Command::new(init)
                .env("CREDENTIALS_DIRECTORY", SYSTEMD_CREDENTIALS_DIR)
                .exec();
            return Err(err).with_context(|| format!("exec {init}"));
        }
    }
    bail!("no distro init found")
}

fn chroot(path: &str) -> io::Result<()> {
    let path = CString::new(path).unwrap();
    let rc = unsafe { libc::chroot(path.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn mount_fs(
    source: Option<&str>,
    target: &str,
    fstype: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> Result<()> {
    let source = source.map(cstring).transpose()?;
    let target_c = cstring(target)?;
    let fstype = fstype.map(cstring).transpose()?;
    let data = data.map(cstring).transpose()?;
    let data_ptr = data
        .as_ref()
        .map(|s| s.as_ptr() as *const libc::c_void)
        .unwrap_or(std::ptr::null());

    let rc = unsafe {
        libc::mount(
            source
                .as_ref()
                .map(|s| s.as_ptr())
                .unwrap_or(std::ptr::null()),
            target_c.as_ptr(),
            fstype
                .as_ref()
                .map(|s| s.as_ptr())
                .unwrap_or(std::ptr::null()),
            flags,
            data_ptr,
        )
    };

    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EBUSY) {
        return Ok(());
    }
    Err(err).with_context(|| format!("mount {source:?} on {target} as {fstype:?}"))
}

fn cstring(value: &str) -> Result<CString> {
    CString::new(value).map_err(|_| anyhow!("string contains NUL byte: {value:?}"))
}

fn log_line(line: &str) {
    if let Ok(mut file) = OpenOptions::new().write(true).open("/dev/kmsg") {
        let _ = writeln!(file, "{line}");
    } else {
        eprintln!("{line}");
    }
}

fn debug_shell() -> Result<()> {
    for shell in ["/bin/sh", "/sbin/sh", "/busybox"] {
        if Path::new(shell).exists() {
            let _ = Command::new(shell).spawn()?.wait();
            return Ok(());
        }
    }
    Ok(())
}
