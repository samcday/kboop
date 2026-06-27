use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use kboop_common::{
    INIT_CONFIG_PATH, InitConfig, MODULE_LOAD_PLAN_PATH, SMOO_EXPORT_MAP_PATH, SMOO_STATE_PATH,
    SmooExportMap,
};

const CORE_DIRS: &[&str] = &["/proc", "/sys", "/dev", "/run"];
const MODULE_INIT_COMPRESSED_FILE: libc::c_int = 4;

fn main() {
    let result = if std::env::args().any(|arg| arg == "--smoo-child") {
        run_smoo_child()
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

    let mut smoo_child = spawn_smoo_child().context("spawn smoo child")?;
    let (rootfs_dev, modules_dev) = wait_for_exports(&config, &mut smoo_child)
        .context("wait for smoo exported block devices")?;

    mount_final_root(&config, &rootfs_dev, &modules_dev).context("mount final root")?;
    switch_root().context("switch root")?;
    exec_init().context("exec distro init")?;
    Ok(())
}

fn read_init_config() -> Result<InitConfig> {
    let data = fs::read(INIT_CONFIG_PATH).with_context(|| format!("read {INIT_CONFIG_PATH}"))?;
    serde_json::from_slice(&data).with_context(|| format!("parse {INIT_CONFIG_PATH}"))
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

fn spawn_smoo_child() -> Result<Child> {
    Command::new("/init")
        .arg("--smoo-child")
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
        ffs_dir: None,
        mimic_fastboot: config.smoo_mimic_fastboot,
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("build tokio runtime")?;
    runtime.block_on(smoo_gadget_app::run_with_args(args))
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
            let init_c = CString::new(init).unwrap();
            let argv = [init_c.as_ptr(), std::ptr::null()];
            unsafe { libc::execv(init_c.as_ptr(), argv.as_ptr()) };
            return Err(io::Error::last_os_error()).with_context(|| format!("exec {init}"));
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
