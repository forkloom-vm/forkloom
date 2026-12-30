//! Limits on the space of worlds in pools on XFS and ext4 (R-046 design, D8). Root only: every test
//! mounts a pool of its own from a file in the temporary directory.

#![cfg(target_os = "linux")]

use std::fs::{self, File};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use aos_meta::{ManagedObject, ObjectKind};
use aos_store::quota::{DEFAULT_WORLD_DISK_BYTES, DiskUse, MIN_WORLD_DISK_BYTES};
use aos_store::{StoreError, SubvolHandle, TreeStore, TreeStoreConfig};
use aos_types::FrameId;

const MIB: u64 = 1 << 20;

fn run(cmd: &mut Command) -> String {
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{cmd:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

struct Pool {
    dir: tempfile::TempDir,
    fs: &'static str,
}

impl Pool {
    /// Mounted with `options`; `None` without root.
    fn new(fs: &'static str, options: &str) -> Option<Self> {
        if run(Command::new("id").arg("-u")).trim() != "0" {
            eprintln!("skipping disk limit test: needs root");
            return None;
        }
        let dir = tempfile::Builder::new()
            .prefix("disk-limits-")
            .tempdir()
            .unwrap();
        let img = dir.path().join("img");
        File::create(&img).unwrap().set_len(512 * MIB).unwrap();
        let args: &[&str] = match fs {
            "ext4" => &["-q", "-O", "quota,project", "-E", "quotatype=prjquota"],
            _ => &["-q"],
        };
        run(Command::new(format!("mkfs.{fs}")).args(args).arg(&img));
        let pool = Self { dir, fs };
        fs::create_dir(pool.path()).unwrap();
        pool.mount(options);
        Some(pool)
    }

    fn path(&self) -> PathBuf {
        self.dir.path().join("pool")
    }

    fn mount(&self, options: &str) {
        run(Command::new("mount")
            .args(["-o", options])
            .arg(self.dir.path().join("img"))
            .arg(self.path()));
    }

    fn unmount(&self) {
        run(Command::new("umount").arg(self.path()));
    }

    fn open(&self) -> TreeStore {
        let store = TreeStore::open(TreeStoreConfig::new(self.path())).unwrap();
        store.start_layers().unwrap();
        store
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        let _ = Command::new("umount").arg("-q").arg(self.path()).status();
    }
}

fn import(store: &TreeStore) -> SubvolHandle {
    let name = ManagedObject::new(FrameId::random(), ObjectKind::TreeSubvol).name();
    let staged = store.stage_tree(&name).unwrap();
    fs::write(staged.path().join("f"), "x").unwrap();
    staged.seal().unwrap().into_parts().0
}

fn world(store: &TreeStore, base: &SubvolHandle, name: &str, limit: u64) -> PathBuf {
    let w = store.create_world(base, name, Some(limit)).unwrap();
    w.path().to_path_buf()
}

fn usage(store: &TreeStore, world: &Path) -> DiskUse {
    store.world_disk(world).unwrap().unwrap()
}

/// `script` in the world's own layer, without the capability that lets root pass a limit on ext4,
/// which no world has.
fn write(world: &Path, script: &str) -> bool {
    let mut cmd = Command::new("setpriv");
    cmd.args(["--bounding-set", "-sys_resource", "sh", "-c", script]);
    cmd.current_dir(world.join("up"))
        .output()
        .unwrap()
        .status
        .success()
}

const FILL: &str = "exec dd if=/dev/zero of=big bs=1M count=64 conv=fsync";
const MANY: &str = "i=0; while [ $i -lt 3000 ]; do : > n$i || exit 1; i=$((i+1)); done";

/// The number of the project that `path` belongs to.
fn number(path: &Path) -> String {
    let out = run(Command::new("lsattr").arg("-pd").arg(path));
    out.split_whitespace().next().unwrap().to_owned()
}

fn a_world_fills_its_limit_and_no_more(fs: &'static str) {
    let Some(pool) = Pool::new(fs, "loop,prjquota") else {
        return;
    };
    let store = pool.open();
    let base = import(&store);
    let limit = 20 * MIB;
    let (one, two) = (
        world(&store, &base, "w-one", limit),
        world(&store, &base, "w-two", 2 * limit),
    );
    assert!(usage(&store, &one).used < MIB && usage(&store, &one).limit == limit);

    assert!(!write(&one, FILL), "past the limit");
    let used = usage(&store, &one).used;
    assert!(used <= limit && used > limit - 2 * MIB, "{used}");
    assert!(write(&two, "echo x > f && mkdir -p a/b && echo y > a/b/c"));
    assert!(usage(&store, &two).used < MIB);
    // It can go on once it has made space, but not with files without contents.
    assert!(write(&one, "rm big && echo x > f"));
    assert!(!write(&one, MANY), "more files than it may have");
    assert!(write(&two, "echo z > g"));

    // Nor can it leave its project: worlds run in user namespaces, where the kernel refuses that,
    // also to who owns the file.
    assert!(write(&two, "mkdir -p d/e"));
    for change in ["chattr -p 0 d", "chattr -P d"] {
        let in_a_namespace = format!("unshare --user --map-root-user {change}");
        assert!(!write(&two, &in_a_namespace), "{change}");
        assert!(write(&two, change), "{change}: refused for another reason");
    }

    // What a checkpoint copies is not the world's.
    let name = ManagedObject::new(FrameId::random(), ObjectKind::TreeSubvol).name();
    let staged = store.stage_checkpoint(&two, &name).unwrap();
    let before = usage(&store, &two);
    run(Command::new("cp")
        .arg("-a")
        .arg(two.join("up/a"))
        .arg(staged.path()));
    File::create(staged.path().join("big"))
        .unwrap()
        .set_len(1)
        .unwrap();
    fs::write(staged.path().join("data"), vec![7; MIB as usize]).unwrap();
    staged.seal().unwrap();
    assert_eq!(usage(&store, &two), before);
    assert_eq!(store.world_disk(&two).unwrap().unwrap().limit, 2 * limit);

    // Nobody's limit is none.
    let any = store.create_writable_clone(&base, "w-any").unwrap();
    assert_eq!(usage(&store, any.path()).limit, DEFAULT_WORLD_DISK_BYTES);
    for too_small in [0, MIN_WORLD_DISK_BYTES - 1] {
        store
            .create_world(&base, "w-small", Some(too_small))
            .unwrap_err();
        assert!(!pool.path().join("worlds/w-small").exists());
    }
}

#[test]
fn a_world_on_xfs_fills_its_limit_and_no_more() {
    a_world_fills_its_limit_and_no_more("xfs");
}

#[test]
fn a_world_on_ext4_fills_its_limit_and_no_more() {
    a_world_fills_its_limit_and_no_more("ext4");
}

/// A number whose files are not all deleted belongs to nobody else, also after a restart.
fn a_number_is_free_when_all_of_it_is_gone(fs: &'static str) {
    let Some(pool) = Pool::new(fs, "loop,prjquota") else {
        return;
    };
    let limit = MIN_WORLD_DISK_BYTES;
    let base = {
        let store = pool.open();
        let base = import(&store);
        let old = world(&store, &base, "w-old", limit);
        assert!(!write(&old, FILL));
        base
    };
    // `aos-meta` moves the worlds of an earlier run away before the store starts.
    let store = TreeStore::open(TreeStoreConfig::new(pool.path())).unwrap();
    store
        .destroy_subvolume(&pool.path().join("worlds/w-old"))
        .unwrap();
    store.start_layers().unwrap();
    let base = store.open_subvolume(base.path()).unwrap();
    let layered = store.layered().unwrap();
    let old = layered.trashed().unwrap().remove(0);

    let new = world(&store, &base, "w-new", limit);
    assert_ne!(number(&old), number(&new));
    assert!(usage(&store, &new).used < MIB);
    // Its number is still taken while the directory is empty.
    for name in ["up", "wk", "root"] {
        fs::remove_dir_all(old.join(name)).unwrap();
    }
    let third = world(&store, &base, "w-third", limit);
    assert_ne!(number(&old), number(&third));
    assert!(layered.delete_empty(&old).unwrap());
    assert!(!write(&new, FILL), "the limit went with the old world");
    assert_eq!(usage(&store, &new).limit, limit);
}

#[test]
fn a_number_on_xfs_is_free_when_all_of_it_is_gone() {
    a_number_is_free_when_all_of_it_is_gone("xfs");
}

#[test]
fn a_number_on_ext4_is_free_when_all_of_it_is_gone() {
    a_number_is_free_when_all_of_it_is_gone("ext4");
}

/// Quotas that only count do not limit anything.
#[test]
fn a_pool_without_enforced_limits_is_for_trials() {
    for (fs, options) in [
        ("xfs", "loop,pqnoenforce"),
        ("xfs", "loop"),
        ("ext4", "loop"),
    ] {
        let Some(pool) = Pool::new(fs, options) else {
            return;
        };
        let mut cfg = TreeStoreConfig::new(pool.path());
        let e = TreeStore::open(cfg.clone()).unwrap_err();
        assert!(matches!(e, StoreError::NoDiskLimits { .. }), "{fs}: {e}");
        assert!(e.to_string().contains("prjquota"), "{e}");
        assert!(!pool.path().join("objects").exists(), "{fs}: changed");

        cfg.allow_unlimited_disk = true;
        let store = TreeStore::open(cfg.clone()).unwrap();
        store.start_layers().unwrap();
        let base = import(&store);
        assert!(!store.has_disk_limits());
        let w = store.create_writable_clone(&base, "w-1").unwrap();
        assert_eq!(store.world_disk(w.path()).unwrap(), None);
        store
            .create_world(&base, "w-2", Some(64 * MIB))
            .unwrap_err();
        drop(store);

        // With limits they hold, whether it has to be so or not.
        pool.unmount();
        pool.mount("loop,prjquota");
        let store = TreeStore::open(cfg).unwrap();
        assert!(store.has_disk_limits(), "{fs}");
        assert_eq!(pool.fs, fs);
    }
}

/// In a project of the administrator's, no world's directory could be moved out of the way.
#[test]
fn a_pool_in_somebody_elses_project_is_refused() {
    let Some(pool) = Pool::new("xfs", "loop,prjquota") else {
        return;
    };
    let sub = pool.path().join("sub");
    fs::create_dir(&sub).unwrap();
    run(Command::new("chattr").args(["-p", "7", "+P"]).arg(&sub));
    let e = TreeStore::open(TreeStoreConfig::new(&sub)).unwrap_err();
    assert!(e.to_string().contains("project"), "{e}");
    assert_eq!(fs::metadata(&sub).unwrap().nlink(), 2, "changed");
}
