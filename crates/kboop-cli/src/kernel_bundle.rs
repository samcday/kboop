//! Portable, immutable input for a kernel experiment. Paths never escape the bundle.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::KernelArtifacts;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema_version: u32,
    release: String,
    image: Artifact,
    dtb: Artifact,
    modules_install: String,
    /// Paths relative to modules_install, including lib/modules/<release>/.
    module_files: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    path: String,
    sha256: String,
}

pub(super) fn load(manifest_path: &Path) -> Result<KernelArtifacts> {
    let manifest: Manifest = serde_json::from_slice(
        &fs::read(manifest_path).with_context(|| format!("read {}", manifest_path.display()))?,
    )
    .context("parse kernel bundle manifest")?;
    ensure!(
        manifest.schema_version == 1,
        "unsupported kernel bundle schema_version {}",
        manifest.schema_version
    );
    ensure!(
        !manifest.release.is_empty()
            && manifest.release != "."
            && manifest.release != ".."
            && manifest
                .release
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c)),
        "invalid kernel bundle release {:?}",
        manifest.release
    );
    let base = manifest_path
        .parent()
        .context("kernel bundle has no parent directory")?;
    let image = checked_artifact(base, &manifest.image)?;
    let dtb = checked_artifact(base, &manifest.dtb)?;
    let install_root = contained_path(base, &manifest.modules_install)?;
    ensure!(install_root.is_dir(), "modules_install must be a directory");
    let installed_modules = contained_path(&install_root, "lib/modules")?;
    ensure!(
        installed_modules.is_dir(),
        "bundle lacks lib/modules directory"
    );
    let releases = fs::read_dir(&installed_modules)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?;
    ensure!(
        releases.len() == 1 && releases[0] == manifest.release.as_str(),
        "lib/modules must contain exactly the declared release {}",
        manifest.release
    );
    let release_relative = format!("lib/modules/{}", manifest.release);
    let release_root = contained_path(&install_root, &release_relative)?;
    ensure!(
        release_root.is_dir(),
        "declared module release must be a directory"
    );
    let prefix = format!("{release_relative}/");
    let mut actual_files = BTreeSet::new();
    collect_files(&install_root, &release_root, &mut actual_files)?;
    let declared_files: BTreeSet<_> = manifest.module_files.keys().cloned().collect();
    for path in &declared_files {
        validate_relative_path(path)?;
        ensure!(
            path.starts_with(&prefix),
            "module manifest path is outside declared release: {path}"
        );
    }
    ensure!(
        actual_files == declared_files,
        "module file manifest differs from disk (unlisted: {:?}; missing: {:?})",
        actual_files
            .difference(&declared_files)
            .take(5)
            .collect::<Vec<_>>(),
        declared_files
            .difference(&actual_files)
            .take(5)
            .collect::<Vec<_>>()
    );
    // The early-module planner consumes these files and otherwise silently assumes built-ins.
    for name in ["modules.dep", "modules.builtin"] {
        ensure!(
            declared_files.contains(&format!("{prefix}{name}")),
            "kernel bundle lacks required {name}"
        );
    }
    for (path, expected) in &manifest.module_files {
        verify_hash(&install_root.join(path), expected)?;
    }
    Ok(KernelArtifacts {
        image,
        dtb,
        release: manifest.release,
        installed_modules,
    })
}

fn checked_artifact(base: &Path, artifact: &Artifact) -> Result<PathBuf> {
    let path = contained_path(base, &artifact.path)?;
    ensure!(
        path.is_file(),
        "bundle artifact must be a regular file: {}",
        path.display()
    );
    verify_hash(&path, &artifact.sha256)?;
    Ok(path)
}

fn validate_relative_path(path: &str) -> Result<()> {
    ensure!(
        !path.is_empty()
            && !path.contains(['\\', '\0'])
            && path
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != ".."),
        "bundle path must be a normalized relative path: {path:?}"
    );
    Ok(())
}

fn contained_path(base: &Path, relative: &str) -> Result<PathBuf> {
    validate_relative_path(relative)?;
    let mut path = base.to_path_buf();
    for part in relative.split('/') {
        path.push(part);
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("stat bundle path {}", path.display()))?;
        ensure!(
            !metadata.file_type().is_symlink(),
            "symlinks are not allowed in kernel bundles: {}",
            path.display()
        );
        ensure!(
            metadata.is_dir() || metadata.is_file(),
            "special file in kernel bundle: {}",
            path.display()
        );
    }
    Ok(path)
}

fn collect_files(base: &Path, directory: &Path, files: &mut BTreeSet<String>) -> Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let kind = entry.file_type()?;
        if kind.is_dir() {
            collect_files(base, &path, files)?;
        } else {
            ensure!(
                kind.is_file(),
                "non-regular file in module tree (remove build/source symlinks): {}",
                path.display()
            );
            let relative = path
                .strip_prefix(base)?
                .to_str()
                .context("non-UTF-8 module path")?;
            validate_relative_path(relative)?;
            files.insert(relative.to_owned());
        }
    }
    Ok(())
}

pub(super) fn verify_hash(path: &Path, expected: &str) -> Result<()> {
    ensure!(
        expected.len() == 64 && expected.bytes().all(|c| c.is_ascii_hexdigit()),
        "invalid SHA256 for {}",
        path.display()
    );
    let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 128 * 1024];
    loop {
        let size = file.read(&mut buffer)?;
        if size == 0 {
            break;
        }
        hasher.update(&buffer[..size]);
    }
    let actual = format!("{:x}", hasher.finalize());
    ensure!(
        actual.eq_ignore_ascii_case(expected),
        "SHA256 mismatch for {}: expected {expected}, got {actual}",
        path.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use serde_json::{Value, json};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Fixture {
        path: PathBuf,
        manifest: Value,
    }

    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "kboop-bundle-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(path.join("modules/lib/modules/6.1-test/kernel")).unwrap();
            let mut module_files = BTreeMap::new();
            for (file, data) in [
                ("kernel/test.ko", "module data"),
                ("modules.dep", "kernel/test.ko:\n"),
                ("modules.builtin", ""),
                ("modules.alias", "alias test test\n"),
            ] {
                let relative = format!("lib/modules/6.1-test/{file}");
                fs::write(path.join("modules").join(&relative), data).unwrap();
                module_files.insert(relative, format!("{:x}", Sha256::digest(data.as_bytes())));
            }
            fs::write(path.join("Image.gz"), b"image").unwrap();
            fs::write(path.join("device.dtb"), b"dtb").unwrap();
            let manifest = json!({
                "schema_version": 1, "release": "6.1-test",
                "image": {"path": "Image.gz", "sha256": format!("{:x}", Sha256::digest(b"image"))},
                "dtb": {"path": "device.dtb", "sha256": format!("{:x}", Sha256::digest(b"dtb"))},
                "modules_install": "modules", "module_files": module_files
            });
            Self { path, manifest }
        }
        fn write(&self) -> PathBuf {
            let path = self.path.join("bundle.json");
            fs::write(&path, serde_json::to_vec(&self.manifest).unwrap()).unwrap();
            path
        }
        fn load(&self) -> Result<KernelArtifacts> {
            load(&self.write())
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn accepts_complete_bundle_and_bypasses_kernel_tree() {
        let fixture = Fixture::new();
        let manifest = fixture.write();
        let absent_kernel = fixture.path.join("no-kernel-source-here");
        let args = crate::Args::try_parse_from([
            "kboop",
            "--rootfs",
            "unused.ero",
            "--kernel-bundle",
            manifest.to_str().unwrap(),
            "--kernel-tree",
            absent_kernel.to_str().unwrap(),
        ])
        .unwrap();
        let (source, work_dir) = crate::KernelSource::resolve(&args).unwrap();
        assert!(matches!(source, crate::KernelSource::Bundle(_)));
        let profile = serde_json::from_value(json!({
            "id": "bundle-test", "devicetree_name": "device",
            "match": [], "probe": [],
            "boot": {"fastboot_boot": {"android_bootimg": {
                "header_version": 2, "page_size": 4096,
                "kernel": {"encoding": "image.gz"}
            }}}
        }))
        .unwrap();
        // Reaches the same preparation dispatch as the CLI with no source tree,
        // Makefile, scripts/config, .config, or modules_install available.
        let artifacts = source.prepare(&args, &work_dir, &profile).unwrap();
        assert_eq!(artifacts.release, "6.1-test");
        assert_eq!(work_dir, fixture.path.join(".kboop"));
        assert!(!absent_kernel.exists());
    }

    #[test]
    fn rejects_tampered_image_dtb_module_and_dependency_metadata() {
        for file in [
            "Image.gz",
            "device.dtb",
            "modules/lib/modules/6.1-test/kernel/test.ko",
            "modules/lib/modules/6.1-test/modules.dep",
            "modules/lib/modules/6.1-test/modules.alias",
        ] {
            let fixture = Fixture::new();
            fs::write(fixture.path.join(file), b"tampered").unwrap();
            assert!(
                fixture
                    .load()
                    .unwrap_err()
                    .to_string()
                    .contains("SHA256 mismatch"),
                "{file}"
            );
        }
    }

    #[test]
    fn rejects_missing_and_unlisted_module_files() {
        let fixture = Fixture::new();
        fs::remove_file(
            fixture
                .path
                .join("modules/lib/modules/6.1-test/kernel/test.ko"),
        )
        .unwrap();
        assert!(fixture.load().unwrap_err().to_string().contains("missing:"));
        let fixture = Fixture::new();
        fs::write(
            fixture
                .path
                .join("modules/lib/modules/6.1-test/modules.extra"),
            "extra",
        )
        .unwrap();
        assert!(
            fixture
                .load()
                .unwrap_err()
                .to_string()
                .contains("unlisted:")
        );
    }

    #[test]
    fn rejects_paths_that_escape_or_alias() {
        for path in [
            "../Image.gz",
            "/Image.gz",
            "a/../../Image.gz",
            "./Image.gz",
            "a//Image.gz",
            "a\\Image.gz",
        ] {
            let mut fixture = Fixture::new();
            fixture.manifest["image"]["path"] = json!(path);
            assert!(
                fixture
                    .load()
                    .unwrap_err()
                    .to_string()
                    .contains("normalized relative path"),
                "{path}"
            );
        }
        let mut fixture = Fixture::new();
        fixture.manifest["module_files"]["../outside"] = json!("0".repeat(64));
        assert!(
            fixture
                .load()
                .unwrap_err()
                .to_string()
                .contains("normalized relative path")
        );
    }

    #[test]
    fn rejects_symlink_artifacts_directories_and_modules() {
        for location in [
            "Image.gz",
            "modules/lib/modules/6.1-test/kernel/test.ko",
            "modules/lib/modules/6.1-test/build",
        ] {
            let fixture = Fixture::new();
            let path = fixture.path.join(location);
            let _ = fs::remove_file(&path);
            std::os::unix::fs::symlink("/etc/passwd", path).unwrap();
            assert!(fixture.load().is_err(), "{location}");
        }
        let mut fixture = Fixture::new();
        std::os::unix::fs::symlink("modules", fixture.path.join("alias")).unwrap();
        fixture.manifest["modules_install"] = json!("alias");
        assert!(fixture.load().unwrap_err().to_string().contains("symlinks"));
    }

    #[test]
    fn rejects_release_layout_and_version_mismatches() {
        let mut fixture = Fixture::new();
        fixture.manifest["release"] = json!("6.2-other");
        assert!(
            fixture
                .load()
                .unwrap_err()
                .to_string()
                .contains("exactly the declared release")
        );
        let fixture = Fixture::new();
        fs::create_dir(fixture.path.join("modules/lib/modules/6.2-other")).unwrap();
        assert!(fixture.load().is_err());
        let mut fixture = Fixture::new();
        fixture.manifest["schema_version"] = json!(2);
        assert!(
            fixture
                .load()
                .unwrap_err()
                .to_string()
                .contains("schema_version")
        );
    }

    #[test]
    fn rejects_absent_required_metadata_even_with_matching_file_manifest() {
        let mut fixture = Fixture::new();
        let relative = "lib/modules/6.1-test/modules.builtin";
        fs::remove_file(fixture.path.join("modules").join(relative)).unwrap();
        fixture.manifest["module_files"]
            .as_object_mut()
            .unwrap()
            .remove(relative);
        assert!(
            fixture
                .load()
                .unwrap_err()
                .to_string()
                .contains("required modules.builtin")
        );
    }

    #[test]
    fn bundle_rejects_conflicting_build_flags() {
        for extra in [
            "--no-build",
            "--build-dir=output",
            "--modules-install-dir=modules",
            "--jobs=4",
        ] {
            assert!(
                crate::Args::try_parse_from([
                    "kboop",
                    "--rootfs",
                    "root.ero",
                    "--kernel-bundle",
                    "bundle.json",
                    extra
                ])
                .is_err()
            );
        }
    }
}
