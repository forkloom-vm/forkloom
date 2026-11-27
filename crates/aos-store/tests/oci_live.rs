//! Pass-2 tests for OCI import on Linux: what lands on disk, with owners and modes.
//!
//! Needs root (files are chowned to image owners); prints `skipping` otherwise. Uses a
//! non-Btrfs test pool; `linux_btrfs_live` covers a real Btrfs pool.

#![cfg(target_os = "linux")]

mod oci_fixture;

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use aos_store::{OciImportOptions, OciPlatform, StoreError, TreeStore, TreeStoreConfig, plan_oci_import};
use aos_types::FrameId;
use oci_fixture::{Hdr, Image, Layer, RawTar, spool};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Pool {
    dir: PathBuf,
    store: TreeStore,
}

impl Pool {
    fn new(label: &str) -> Option<Self> {
        if unsafe_geteuid() != 0 {
            eprintln!("skipping oci live test: needs root to chown files to image owners");
            return None;
        }
        let dir = std::env::temp_dir().join(format!(
            "aos-oci-{label}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let store = TreeStore::open(TreeStoreConfig::for_testing(dir.join("pool"))).unwrap();
        Some(Self { dir, store })
    }

    fn import(&self, archive: &[u8]) -> Result<PathBuf, StoreError> {
        self.import_with(archive, &AtomicBool::new(false))
    }

    fn import_with(&self, archive: &[u8], cancel: &AtomicBool) -> Result<PathBuf, StoreError> {
        let file = spool(archive);
        let opts = OciImportOptions::default();
        let plan = plan_oci_import(&file, &opts, &OciPlatform::host(), &AtomicBool::new(false))?;
        let frame = FrameId::random();
        let handle = self.store.import_oci(frame, &plan, &file, &opts, cancel)?;
        Ok(handle.value().path().to_path_buf())
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        // Imported trees are sealed only on Btrfs; a plain test pool is removable as is.
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn unsafe_geteuid() -> u32 {
    // `id -u` keeps this crate's tests free of unsafe code.
    let out = std::process::Command::new("id").arg("-u").output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().parse().unwrap()
}

fn layer(f: impl FnOnce(&mut RawTar)) -> Vec<u8> {
    let mut t = RawTar::default();
    f(&mut t);
    t.finish()
}

fn owner_mode(p: &Path) -> (u32, u32, u32) {
    let m = fs::symlink_metadata(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    (m.uid(), m.gid(), m.mode() & 0o7777)
}

#[test]
fn layers_land_on_disk_with_their_owners_modes_and_links() {
    let Some(pool) = Pool::new("roundtrip") else {
        return;
    };
    let lower = layer(|t| {
        t.dir_owned("./", 0o700, 0, 0)
            .dir("etc/")
            .file("etc/os-release", b"ID=test\n")
            .dir_owned("tmp/", 0o1777, 0, 0)
            .dir("var/empty/")
            .dir_owned("home/app/", 0o750, 1000, 1000)
            .file_owned("home/app/data", b"secret", 0o600, 1000, 1000)
            .symlink("bin/sh", "/bin/busybox")
            .dir("usr/lib/")
            .symlink("lib", "usr/lib")
            .file("usr/lib/a", b"v1")
            .hardlink("usr/lib/b", "usr/lib/a")
            .file("usr/bin/x", b"x")
            .hardlink("usr/bin/y", "/usr/bin/x")
            .file_owned("sbin/su", b"su", 0o4755, 0, 0)
            .header(&Hdr::new("dev/null", b'3'))
            .file("src/.git/config", b"[core]\n")
            .file("gone", b"");
    });
    let upper = layer(|t| {
        t.dir_owned("./", 0o755, 0, 0)
            .file_owned("usr/lib/a", b"v2", 0o600, 0, 0)
            .whiteout(".wh.gone");
    });
    let root = pool
        .import(&Image::new(vec![Layer::gzip(lower), Layer::plain(upper)]).build().archive)
        .unwrap();

    assert_eq!(owner_mode(&root), (0, 0, 0o755));
    assert_eq!(owner_mode(&root.join("tmp")), (0, 0, 0o1777));
    assert!(fs::metadata(root.join("var/empty")).unwrap().is_dir());
    assert_eq!(owner_mode(&root.join("home/app")), (1000, 1000, 0o750));
    assert_eq!(owner_mode(&root.join("home/app/data")), (1000, 1000, 0o600));
    assert_eq!(owner_mode(&root.join("usr/bin")), (0, 0, 0o755), "implicit parents");
    assert_eq!(fs::read_link(root.join("bin/sh")).unwrap(), Path::new("/bin/busybox"));
    assert_eq!(fs::read_link(root.join("lib")).unwrap(), Path::new("usr/lib"));
    assert_eq!(fs::read(root.join("usr/lib/a")).unwrap(), b"v2");
    assert_eq!(owner_mode(&root.join("usr/lib/a")), (0, 0, 0o600));
    assert_eq!(fs::read(root.join("usr/lib/b")).unwrap(), b"v1", "b keeps the file a held");
    let (x, y) = (fs::metadata(root.join("usr/bin/x")).unwrap(), fs::metadata(root.join("usr/bin/y")).unwrap());
    assert_eq!((x.ino(), x.nlink()), (y.ino(), 2));
    assert_eq!(owner_mode(&root.join("sbin/su")).2, 0o755, "setuid is dropped");
    assert!(fs::symlink_metadata(root.join("dev/null")).is_err(), "devices are skipped");
    assert!(root.join("src/.git/config").is_file());
    assert!(fs::symlink_metadata(root.join("gone")).is_err());
}

#[test]
fn a_cancelled_import_leaves_no_subvolume() {
    let Some(pool) = Pool::new("cancel") else {
        return;
    };
    let archive = Image::new(vec![Layer::gzip(layer(|t| {
        t.dir("a/").file("a/b", b"x");
    }))])
    .build()
    .archive;
    let err = pool.import_with(&archive, &AtomicBool::new(true)).unwrap_err();
    assert!(matches!(err, StoreError::Cancelled), "{err:?}");
    let objects: Vec<_> = fs::read_dir(pool.store.objects_dir()).unwrap().collect();
    assert!(objects.is_empty(), "partial subvolume left behind: {objects:?}");
}

/// The longest and deepest accepted path must survive sealing and `fsync_subvolume`, which
/// walk the tree by absolute host paths.
#[test]
fn the_deepest_longest_accepted_path_survives_fsync() {
    let Some(pool) = Pool::new("deep") else {
        return;
    };
    let deep = vec!["c".repeat(11); 256].join("/");
    assert_eq!(deep.len(), 3071);
    let archive = Image::new(vec![Layer::gzip(layer(|t| {
        t.pax(&[("path", &deep)]).file("placeholder", b"deep");
    }))])
    .build()
    .archive;
    let root = pool.import(&archive).unwrap();
    assert_eq!(fs::read(root.join(&deep)).unwrap(), b"deep");
}
