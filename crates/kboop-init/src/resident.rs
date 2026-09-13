//! Copy the compressed block images into RAM before relinquishing the USB gadget.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use kboop_common::{ImageIdentity, ResidentRootConfig};
use sha2::{Digest, Sha256};

const DIRECTORY: &str = "/run/kboop/resident";
const OVERHEAD: u64 = 16 * 1024 * 1024;
const BLKGETSIZE64: libc::c_ulong = 0x80081272;
const LOOP_CTL_GET_FREE: libc::c_ulong = 0x4c82;
const LOOP_CONFIGURE: libc::c_ulong = 0x4c0a;
const LO_FLAGS_READ_ONLY: u32 = 1;
const LO_FLAGS_AUTOCLEAR: u32 = 4;

// Linux UAPI linux/loop.h, fixed-width layout on our arm64 and x86_64 targets.
#[repr(C)]
struct LoopInfo64 {
    device: u64,
    inode: u64,
    rdevice: u64,
    offset: u64,
    sizelimit: u64,
    number: u32,
    encrypt_type: u32,
    encrypt_key_size: u32,
    flags: u32,
    file_name: [u8; 64],
    crypt_name: [u8; 64],
    encrypt_key: [u8; 32],
    init: [u64; 2],
}

#[repr(C)]
struct LoopConfig {
    fd: u32,
    block_size: u32,
    info: LoopInfo64,
    reserved: [u64; 8],
}

pub(super) struct ResidentImages {
    // Autoclear loops need an open reference until both filesystems are mounted.
    _rootfs_loop: File,
    _modules_loop: File,
    pub rootfs_device: String,
    pub modules_device: String,
}

pub(super) fn prepare(
    config: &ResidentRootConfig,
    rootfs_device: &str,
    modules_device: &str,
) -> Result<ResidentImages> {
    let mut rootfs = open_export(rootfs_device, &config.rootfs)?;
    let mut modules = open_export(modules_device, &config.modules)?;
    let available = mem_available(&fs::read_to_string("/proc/meminfo")?)?;
    let capacity = memory_budget(config, available)?;
    super::log_line(&format!(
        "kboop-init: resident copy: {} rootfs bytes + {} modules bytes; {} bytes available, {} reserved",
        config.rootfs.size_bytes, config.modules.size_bytes, available, config.reserve_bytes
    ));
    fs::create_dir_all(DIRECTORY)?;
    super::mount_fs(
        Some("tmpfs"),
        DIRECTORY,
        Some("tmpfs"),
        (libc::MS_NOSUID | libc::MS_NODEV) as libc::c_ulong,
        Some(&format!("mode=0700,noswap,size={capacity}")),
    )?;
    let directory = Path::new(DIRECTORY);
    let rootfs_path = directory.join("rootfs.erofs");
    let modules_path = directory.join("modules.erofs");
    copy_image(&mut rootfs, &rootfs_path, &config.rootfs)?;
    copy_image(&mut modules, &modules_path, &config.modules)?;
    // Observation only: absent fields or a failed read must not gate the handoff.
    super::log_line(&post_copy_memory_summary(fs::read_to_string(
        "/proc/meminfo",
    )));
    let (rootfs_loop, rootfs_device) = attach_loop(&rootfs_path)?;
    let (modules_loop, modules_device) = attach_loop(&modules_path)?;
    Ok(ResidentImages {
        _rootfs_loop: rootfs_loop,
        _modules_loop: modules_loop,
        rootfs_device,
        modules_device,
    })
}

fn post_copy_memory_summary(contents: io::Result<String>) -> String {
    let contents = match contents {
        Ok(contents) => contents,
        Err(error) => {
            return format!("kboop-init: warning: resident post-copy memory unavailable: {error}");
        }
    };
    let mut incomplete = false;
    let fields = [
        "MemAvailable",
        "MemFree",
        "Shmem",
        "Cached",
        "Slab",
        "CmaFree",
    ]
    .map(|name| {
        let value = contents.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            if key != name {
                return None;
            }
            let mut parts = value.split_whitespace();
            let amount = parts.next()?.parse::<u64>().ok()?;
            (parts.next() == Some("kB") && parts.next().is_none()).then_some(amount)
        });
        match value {
            Some(amount) => format!("{name}={amount}"),
            None => {
                incomplete = true;
                format!("{name}=unavailable")
            }
        }
    })
    .join(" ");
    let warning = if incomplete { "warning: " } else { "" };
    format!("kboop-init: {warning}resident post-copy memory (kB): {fields}")
}

fn mem_available(contents: &str) -> Result<u64> {
    for line in contents.lines() {
        let parts: Vec<_> = line.split_whitespace().collect();
        if parts.first() == Some(&"MemAvailable:") {
            ensure!(
                parts.len() == 3 && parts[2] == "kB",
                "invalid MemAvailable units"
            );
            return parts[1]
                .parse::<u64>()?
                .checked_mul(1024)
                .context("MemAvailable overflow");
        }
    }
    bail!("/proc/meminfo lacks MemAvailable")
}

fn memory_budget(config: &ResidentRootConfig, available: u64) -> Result<u64> {
    let images = config
        .rootfs
        .size_bytes
        .checked_add(config.modules.size_bytes)
        .context("resident image sizes overflow")?;
    let capacity = images
        .checked_add(OVERHEAD)
        .context("resident tmpfs size overflow")?;
    let needed = capacity
        .checked_add(config.reserve_bytes)
        .context("resident memory budget overflow")?;
    ensure!(
        config.reserve_bytes >= 768 * 1024 * 1024,
        "resident reserve must be at least 768 MiB"
    );
    ensure!(
        available >= needed,
        "insufficient RAM for resident root: need {needed} bytes including reserve, MemAvailable={available}; use USB-root mode or a smaller fixture"
    );
    Ok(capacity)
}

fn open_export(path: &str, expected: &ImageIdentity) -> Result<File> {
    ensure!(
        expected.size_bytes > 0 && expected.size_bytes % 4096 == 0,
        "resident image must be nonempty and 4096-byte aligned"
    );
    ensure!(
        expected.sha256.len() == 64 && expected.sha256.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid resident image SHA256"
    );
    let file = File::open(path).with_context(|| format!("open resident source {path}"))?;
    ensure!(
        file.metadata()?.file_type().is_block_device(),
        "resident source is not a block device"
    );
    let mut size = 0_u64;
    if unsafe { libc::ioctl(file.as_raw_fd(), BLKGETSIZE64 as _, &mut size) } < 0 {
        return Err(io::Error::last_os_error()).context("read exported block image size");
    }
    ensure!(
        size == expected.size_bytes,
        "resident source size mismatch: expected {}, received {size}",
        expected.size_bytes
    );
    unsafe {
        libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_SEQUENTIAL);
    }
    Ok(file)
}

fn copy_image(source: &mut File, destination: &Path, expected: &ImageIdentity) -> Result<()> {
    let partial = destination.with_extension("partial");
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&partial)?;
    let source_fd = source.as_raw_fd();
    let mut last_log = Instant::now();
    let result = copy_verified(source, &mut output, expected, |offset, length| {
        // Drop each completed raw-block cache range; tmpfs retains the verified
        // compressed bytes. This avoids retaining a second full image cache.
        unsafe {
            libc::posix_fadvise(
                source_fd,
                offset as i64,
                length as i64,
                libc::POSIX_FADV_DONTNEED,
            );
        }
        if last_log.elapsed() >= Duration::from_secs(5) {
            super::log_line(&format!(
                "kboop-init: resident copy {}: {}/{} bytes",
                destination.display(),
                offset + length,
                expected.size_bytes
            ));
            last_log = Instant::now();
        }
    });
    if let Err(error) = result {
        drop(output);
        let _ = fs::remove_file(&partial);
        return Err(error).with_context(|| format!("copy {} into RAM", destination.display()));
    }
    output.set_permissions(fs::Permissions::from_mode(0o400))?;
    drop(output);
    fs::rename(&partial, destination)?;
    super::log_line(&format!(
        "kboop-init: resident verified {} sha256={}",
        destination.display(),
        expected.sha256
    ));
    Ok(())
}

fn copy_verified(
    source: &mut impl Read,
    output: &mut impl Write,
    expected: &ImageIdentity,
    mut progress: impl FnMut(u64, u64),
) -> Result<()> {
    let mut buffer = vec![0; 1024 * 1024];
    let mut hash = Sha256::new();
    let mut copied = 0;
    while copied < expected.size_bytes {
        let length = buffer.len().min((expected.size_bytes - copied) as usize);
        let count = match source.read(&mut buffer[..length]) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        ensure!(
            count != 0,
            "resident source ended at {copied}/{} bytes",
            expected.size_bytes
        );
        output.write_all(&buffer[..count])?;
        hash.update(&buffer[..count]);
        progress(copied, count as u64);
        copied += count as u64;
    }
    let mut extra = [0];
    ensure!(
        source.read(&mut extra)? == 0,
        "resident source is longer than the declared image"
    );
    ensure!(
        format!("{:x}", hash.finalize()).eq_ignore_ascii_case(&expected.sha256),
        "resident image SHA256 mismatch"
    );
    output.flush()?;
    Ok(())
}

fn attach_loop(image: &Path) -> Result<(File, String)> {
    let backing = File::open(image)?;
    let control = OpenOptions::new().read(true).write(true).open("/dev/loop-control")
        .context("open loop control; resident mode requires CONFIG_BLK_DEV_LOOP and the loop early module")?;
    for _ in 0..16 {
        let index = unsafe { libc::ioctl(control.as_raw_fd(), LOOP_CTL_GET_FREE as _) };
        if index < 0 {
            return Err(io::Error::last_os_error()).context("allocate loop index");
        }
        let path = format!("/dev/loop{index}");
        let deadline = Instant::now() + Duration::from_secs(2);
        let device = loop {
            match OpenOptions::new().read(true).write(true).open(&path) {
                Ok(device) => break device,
                Err(error)
                    if error.kind() == io::ErrorKind::NotFound && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(error) => return Err(error).context("open allocated loop device"),
            }
        };
        let config = LoopConfig {
            fd: backing.as_raw_fd() as u32,
            block_size: 4096,
            info: LoopInfo64 {
                flags: LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR,
                ..Default::default()
            },
            ..Default::default()
        };
        if unsafe { libc::ioctl(device.as_raw_fd(), LOOP_CONFIGURE as _, &config) } == 0 {
            return Ok((device, path));
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EBUSY) {
            return Err(error).context("configure read-only resident loop");
        }
    }
    bail!("could not acquire a free loop device after 16 attempts")
}

pub(super) fn keep_bootstrap_from_cmdline(cmdline: &str) -> Result<bool> {
    const PARAMETER: &str = "kboop.resident_keep_bootstrap";
    let mut requested = None;
    for word in cmdline.split_ascii_whitespace() {
        let (key, value) = word.split_once('=').unwrap_or((word, ""));
        if key != PARAMETER {
            continue;
        }
        ensure!(requested.is_none(), "duplicate {PARAMETER} parameter");
        requested = Some(match value {
            "0" => false,
            "1" => true,
            _ => bail!("{PARAMETER} must be 0 or 1"),
        });
    }
    Ok(requested.unwrap_or(false))
}

fn status(
    config: &ResidentRootConfig,
    rootfs_device: &str,
    modules_device: &str,
    smoo_detached: bool,
) -> serde_json::Value {
    let mut status = serde_json::json!({
        "schema_version": 1, "mode": "ram", "smoo_detached": smoo_detached, "hashes_verified": true,
        "rootfs": {"device": rootfs_device, "path": format!("{DIRECTORY}/rootfs.erofs"),
            "size_bytes": config.rootfs.size_bytes, "sha256": config.rootfs.sha256},
        "modules": {"device": modules_device, "path": format!("{DIRECTORY}/modules.erofs"),
            "size_bytes": config.modules.size_bytes, "sha256": config.modules.sha256},
        "reserve_bytes": config.reserve_bytes,
    });
    if !smoo_detached {
        status["diagnostic"] = "resident_keep_bootstrap".into();
    }
    status
}

pub(super) fn publish(
    config: &ResidentRootConfig,
    images: &ResidentImages,
    smoo_detached: bool,
) -> Result<()> {
    let status = status(
        config,
        &images.rootfs_device,
        &images.modules_device,
        smoo_detached,
    );
    fs::write(
        "/run/kboop/root-mode.json",
        serde_json::to_vec_pretty(&status)?,
    )?;
    if smoo_detached {
        super::log_line(
            "kboop-init: resident root ready; smoo detached; rootfs and modules are RAM-backed",
        );
    } else {
        super::log_line(
            "kboop-init: DIAGNOSTIC resident root ready; bootstrap gadget and smoo retained; smoo_detached=false; rootfs and modules are RAM-backed",
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn identity(bytes: &[u8]) -> ImageIdentity {
        ImageIdentity {
            size_bytes: bytes.len() as u64,
            sha256: format!("{:x}", Sha256::digest(bytes)),
        }
    }
    #[test]
    fn bootstrap_diagnostic_requires_an_explicit_unambiguous_cmdline_value() {
        for cmdline in [
            "",
            "quiet",
            "kboop.resident_keep_bootstrap=0",
            "other.kboop.resident_keep_bootstrap=1",
        ] {
            assert!(!keep_bootstrap_from_cmdline(cmdline).unwrap());
        }
        assert!(
            keep_bootstrap_from_cmdline("quiet kboop.resident_keep_bootstrap=1 console=ttyMSM0")
                .unwrap()
        );
        for cmdline in [
            "kboop.resident_keep_bootstrap",
            "kboop.resident_keep_bootstrap=true",
            "kboop.resident_keep_bootstrap=1 kboop.resident_keep_bootstrap=0",
            "kboop.resident_keep_bootstrap=1 kboop.resident_keep_bootstrap=1",
        ] {
            assert!(keep_bootstrap_from_cmdline(cmdline).is_err());
        }
    }
    #[test]
    fn bootstrap_diagnostic_proof_cannot_claim_a_detached_transport() {
        let config = ResidentRootConfig {
            rootfs: identity(&[1; 4096]),
            modules: identity(&[2; 4096]),
            reserve_bytes: 768 * 1024 * 1024,
        };
        let normal = status(&config, "/dev/loop0", "/dev/loop1", true);
        let diagnostic = status(&config, "/dev/loop0", "/dev/loop1", false);
        assert_eq!(normal["smoo_detached"], true);
        assert!(normal.get("diagnostic").is_none());
        assert_eq!(diagnostic["mode"], "ram");
        assert_eq!(diagnostic["smoo_detached"], false);
        assert_eq!(diagnostic["diagnostic"], "resident_keep_bootstrap");
        for key in ["rootfs", "modules", "reserve_bytes", "hashes_verified"] {
            assert_eq!(normal[key], diagnostic[key]);
        }
    }
    #[test]
    fn copy_hash_matches_known_sha256_vectors() {
        // Fixed expected digests also exercise whichever CPU backend was selected.
        for (bytes, sha256) in [
            (
                Vec::new(),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc".to_vec(),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                vec![b'a'; 1_000_000],
                "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
            ),
        ] {
            let expected = ImageIdentity {
                size_bytes: bytes.len() as u64,
                sha256: sha256.into(),
            };
            let mut output = Vec::new();
            copy_verified(&mut bytes.as_slice(), &mut output, &expected, |_, _| {}).unwrap();
            assert_eq!(output, bytes);
        }
    }
    #[test]
    fn verifies_copies_and_rejects_truncation_extra_bytes_and_corruption() {
        let bytes = vec![42; 1024 * 1024 + 17];
        let expected = identity(&bytes);
        let mut output = Vec::new();
        copy_verified(&mut bytes.as_slice(), &mut output, &expected, |_, _| {}).unwrap();
        assert_eq!(output, bytes);
        assert!(
            copy_verified(
                &mut &bytes[..bytes.len() - 1],
                &mut Vec::new(),
                &expected,
                |_, _| {}
            )
            .is_err()
        );
        let mut longer = bytes.clone();
        longer.push(1);
        assert!(
            copy_verified(
                &mut longer.as_slice(),
                &mut Vec::new(),
                &expected,
                |_, _| {}
            )
            .is_err()
        );
        let mut wrong = bytes.clone();
        wrong[700] = 2;
        assert!(
            copy_verified(&mut wrong.as_slice(), &mut Vec::new(), &expected, |_, _| {}).is_err()
        );
    }
    #[test]
    fn propagates_io_failure_without_accepting_copy() {
        struct Full;
        impl Write for Full {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::from_raw_os_error(libc::ENOSPC))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let bytes = b"abc";
        let error = copy_verified(
            &mut bytes.as_slice(),
            &mut Full,
            &identity(bytes),
            |_, _| {},
        )
        .unwrap_err();
        assert_eq!(
            error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
            Some(libc::ENOSPC)
        );
    }
    #[test]
    fn post_copy_memory_reports_pressure_and_warns_without_failing() {
        let complete = "MemFree:  1 kB\nMemAvailable: 2 kB\nShmem: 3 kB\nCached: 4 kB\nSlab: 5 kB\nCmaFree: 0 kB\nSwapCached: 999 kB\n";
        assert_eq!(
            post_copy_memory_summary(Ok(complete.into())),
            "kboop-init: resident post-copy memory (kB): MemAvailable=2 MemFree=1 Shmem=3 Cached=4 Slab=5 CmaFree=0"
        );
        let partial =
            post_copy_memory_summary(Ok("MemFree: 1 kB\nCached: 4 MB\nSlab: invalid kB\n".into()));
        assert!(partial.starts_with("kboop-init: warning:"));
        assert!(partial.contains("MemFree=1"));
        for name in ["MemAvailable", "Shmem", "Cached", "Slab", "CmaFree"] {
            assert!(partial.contains(&format!("{name}=unavailable")));
        }
        let unreadable = post_copy_memory_summary(Err(io::Error::from_raw_os_error(libc::EIO)));
        assert!(
            unreadable.starts_with("kboop-init: warning: resident post-copy memory unavailable:")
        );
    }
    #[test]
    fn memory_budget_accounts_for_both_images_and_reserve() {
        let mut config = ResidentRootConfig {
            rootfs: identity(&[0; 4096]),
            modules: identity(&[0; 4096]),
            reserve_bytes: 768 * 1024 * 1024,
        };
        let needed = 8192 + OVERHEAD + config.reserve_bytes;
        assert_eq!(memory_budget(&config, needed).unwrap(), 8192 + OVERHEAD);
        assert!(memory_budget(&config, needed - 1).is_err());
        config.rootfs.size_bytes = u64::MAX;
        assert!(memory_budget(&config, u64::MAX).is_err());
        assert_eq!(
            mem_available("MemFree: 1 kB\nMemAvailable: 42 kB\n").unwrap(),
            42 * 1024
        );
        assert!(mem_available("MemAvailable: 42 MB").is_err());
        assert!(mem_available("MemFree: 42 kB").is_err());
    }
    #[test]
    fn failed_file_copy_removes_partial_and_success_is_read_only() {
        let directory = std::env::temp_dir().join(format!(
            "kboop-resident-copy-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        let bytes = [42; 4096];
        let input = directory.join("input");
        let output = directory.join("output.erofs");
        fs::write(&input, bytes).unwrap();
        let mut bad = identity(&bytes);
        bad.sha256 = "0".repeat(64);
        assert!(copy_image(&mut File::open(&input).unwrap(), &output, &bad).is_err());
        assert!(!output.exists());
        assert!(!output.with_extension("partial").exists());
        copy_image(&mut File::open(&input).unwrap(), &output, &identity(&bytes)).unwrap();
        assert_eq!(fs::read(&output).unwrap(), bytes);
        assert_eq!(
            fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o400
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn loop_uapi_layout_matches_linux() {
        assert_eq!(std::mem::size_of::<LoopInfo64>(), 232);
        assert_eq!(std::mem::size_of::<LoopConfig>(), 304);
    }
}

impl Default for LoopInfo64 {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}
impl Default for LoopConfig {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}
