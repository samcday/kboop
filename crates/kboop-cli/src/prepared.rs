//! Load only previously generated and fingerprinted runtime artifacts.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

use super::{DEFAULT_BLOCK_SIZE, PreparedKboop, canonical_file, ensure_aligned_file};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema_version: u32,
    rootfs: Artifact,
    modules_image: Artifact,
    boot_image: Artifact,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    path: PathBuf,
    sha256: String,
}

pub(super) fn load(path: &Path) -> Result<PreparedKboop> {
    let path = canonical_file(path, "prepared runtime manifest")?;
    let manifest: Manifest =
        serde_json::from_slice(&fs::read(&path)?).context("parse prepared runtime manifest")?;
    ensure!(
        manifest.schema_version == 1,
        "unsupported prepared runtime schema_version {}",
        manifest.schema_version
    );
    let base = path
        .parent()
        .context("prepared runtime manifest has no parent")?;
    let rootfs = artifact(base, &manifest.rootfs)?;
    let modules_image = artifact(base, &manifest.modules_image)?;
    let boot_image = artifact(base, &manifest.boot_image)?;
    ensure_aligned_file(&rootfs, DEFAULT_BLOCK_SIZE).context("validate prepared rootfs image")?;
    ensure_aligned_file(&modules_image, DEFAULT_BLOCK_SIZE)
        .context("validate prepared modules image")?;
    Ok(PreparedKboop {
        rootfs,
        modules_image,
        boot_image,
    })
}

fn artifact(base: &Path, artifact: &Artifact) -> Result<PathBuf> {
    // These are explicit local input paths, so absolute paths are permitted.
    let path = canonical_file(&base.join(&artifact.path), "prepared artifact")?;
    super::kernel_bundle::verify_hash(&path, &artifact.sha256)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Fixture {
        directory: PathBuf,
        manifest: Value,
    }

    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let directory = std::env::temp_dir().join(format!(
                "kboop-prepared-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&directory).unwrap();
            let mut manifest = json!({"schema_version": 1});
            for (index, name) in ["rootfs", "modules_image", "boot_image"]
                .into_iter()
                .enumerate()
            {
                let bytes = vec![index as u8; 4096];
                let path = directory.join(name);
                fs::write(&path, &bytes).unwrap();
                manifest[name] =
                    json!({"path": path, "sha256": format!("{:x}", Sha256::digest(&bytes))});
            }
            Self {
                directory,
                manifest,
            }
        }
        fn write(&self) -> PathBuf {
            let path = self.directory.join("prepared.json");
            fs::write(&path, serde_json::to_vec(&self.manifest).unwrap()).unwrap();
            path
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    #[tokio::test]
    async fn prepared_dispatch_uses_exact_files_without_preparation_inputs() {
        let fixture = Fixture::new();
        let path = fixture.write();
        let args = crate::Args::try_parse_from([
            "kboop",
            "--prepared",
            path.to_str().unwrap(),
            "--no-boot",
        ])
        .unwrap();
        assert!(args.rootfs.is_none());
        assert!(args.kernel_bundle.is_none());
        let prepared = crate::prepare_or_load(&args).await.unwrap();
        assert_eq!(prepared.rootfs, fixture.directory.join("rootfs"));
        assert_eq!(
            prepared.modules_image,
            fixture.directory.join("modules_image")
        );
        assert_eq!(prepared.boot_image, fixture.directory.join("boot_image"));
        assert_eq!(fs::read_dir(&fixture.directory).unwrap().count(), 4);
    }

    #[test]
    fn rejects_each_changed_or_missing_artifact() {
        for name in ["rootfs", "modules_image", "boot_image"] {
            let fixture = Fixture::new();
            fs::write(fixture.directory.join(name), vec![9u8; 4096]).unwrap();
            assert!(
                load(&fixture.write())
                    .unwrap_err()
                    .to_string()
                    .contains("SHA256 mismatch"),
                "{name}"
            );
            let fixture = Fixture::new();
            fs::remove_file(fixture.directory.join(name)).unwrap();
            assert!(load(&fixture.write()).is_err(), "{name}");
        }
    }

    #[test]
    fn resolves_relative_paths_beside_manifest() {
        let mut fixture = Fixture::new();
        fixture.manifest["boot_image"]["path"] = json!("boot_image");
        assert_eq!(
            load(&fixture.write()).unwrap().boot_image,
            fixture.directory.join("boot_image")
        );
    }

    #[test]
    fn rejects_preparation_flags_and_unknown_schema() {
        for option in [
            "--rootfs=root.ero",
            "--kernel-bundle=bundle.json",
            "--kernel-tree=.",
            "--build-dir=build",
            "--work-dir=work",
            "--no-build",
            "--resident-root",
            "--init=init",
            "--ramdisk-offset=0x4000000",
        ] {
            assert!(
                crate::Args::try_parse_from(["kboop", "--prepared", "prepared.json", option])
                    .is_err(),
                "{option}"
            );
        }
        let mut fixture = Fixture::new();
        fixture.manifest["schema_version"] = json!(2);
        assert!(
            load(&fixture.write())
                .unwrap_err()
                .to_string()
                .contains("schema_version")
        );
    }
}
