use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub const ROOTFS_EXPORT_ID: u32 = 0x6b62_0001;
pub const MODULES_EXPORT_ID: u32 = 0x6b62_0002;

pub const INIT_CONFIG_PATH: &str = "/etc/kboop/config.json";
pub const MODULE_LOAD_PLAN_PATH: &str = "/etc/kboop/modules-load";
// Use systemd's canonical directory so PID 1 need not create a foreign-path
// symlink after loading SELinux policy. /run also avoids copying up /etc before
// the policy can assign labels to the writable root.
pub const SYSTEMD_CREDENTIALS_DIR: &str = "/run/credentials/@system";
pub const SMOO_STATE_PATH: &str = "/run/smoo/state.json";
pub const SMOO_EXPORT_MAP_PATH: &str = "/run/smoo/exports.json";
pub const DEFAULT_USB_SERIAL: &str = "kboop";

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct InitConfig {
    #[serde(default)]
    pub resident_root: Option<ResidentRootConfig>,
    pub kernel_release: String,
    pub rootfs_export_id: u32,
    pub modules_export_id: u32,
    pub rootfs_fs: String,
    pub modules_fs: String,
    pub smoo_vendor_id: u16,
    pub smoo_product_id: u16,
    pub smoo_mimic_fastboot: bool,
    pub smoo_queue_count: u16,
    pub smoo_queue_depth: u16,
    pub smoo_max_io_bytes: Option<usize>,
    pub serial_enabled: bool,
    pub usb_serial: String,
    #[serde(default)]
    pub systemd_credentials: BTreeMap<String, String>,
}

impl InitConfig {
    pub fn new(
        kernel_release: impl Into<String>,
        smoo_vendor_id: u16,
        smoo_product_id: u16,
    ) -> Self {
        Self {
            resident_root: None,
            kernel_release: kernel_release.into(),
            rootfs_export_id: ROOTFS_EXPORT_ID,
            modules_export_id: MODULES_EXPORT_ID,
            rootfs_fs: "erofs".to_string(),
            modules_fs: "erofs".to_string(),
            smoo_vendor_id,
            smoo_product_id,
            smoo_mimic_fastboot: true,
            smoo_queue_count: 1,
            smoo_queue_depth: 16,
            smoo_max_io_bytes: Some(1024 * 1024),
            serial_enabled: true,
            usb_serial: DEFAULT_USB_SERIAL.to_string(),
            systemd_credentials: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct SmooExportMap {
    pub version: u32,
    pub session_id: u64,
    pub exports: Vec<SmooExportMapRecord>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct SmooExportMapRecord {
    pub export_id: u32,
    pub block_size: u32,
    pub size_bytes: u64,
    pub assigned_dev_id: Option<u32>,
    pub devnode: Option<String>,
}

impl SmooExportMap {
    pub fn devnode_for_export(&self, export_id: u32) -> Option<&str> {
        self.exports
            .iter()
            .find(|record| record.export_id == export_id)
            .and_then(|record| record.devnode.as_deref())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ImageIdentity {
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResidentRootConfig {
    pub rootfs: ImageIdentity,
    pub modules: ImageIdentity,
    pub reserve_bytes: u64,
}
