//! `VolatileStore` (R-016 design §六): the mount checks on plain facts, and as root the store
//! on a real tmpfs.

#![cfg(target_os = "linux")]

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use aos_store::{MountFacts, TMPFS_MAGIC, VolatileStore, check_mount, mem_total_bytes};
use aos_types::FrameId;

const GIB: u64 = 1 << 30;

fn good() -> MountFacts {
    MountFacts {
        fs_type: TMPFS_MAGIC,
        blocks: 1024,
        block_size: 4096,
        flags: libc::ST_NOSUID | libc::ST_NODEV | libc::ST_NOEXEC,
        dev: 50,
        parent_dev: 2049,
        uid: 0,
        gid: 0,
        mode: libc::S_IFDIR | 0o700,
        mem_total: 8 * GIB,
    }
}

#[test]
fn each_mount_check_disables_volatile_on_its_own() {
    assert_eq!(check_mount(&good()), Ok(()));
    let cases: Vec<(&str, MountFacts)> = vec![
        (
            "not a tmpfs",
            MountFacts {
                fs_type: 0x9123_683e,
                ..good()
            },
        ),
        (
            "no size limit",
            MountFacts {
                blocks: 0,
                ..good()
            },
        ),
        (
            "nosuid",
            MountFacts {
                flags: libc::ST_NODEV | libc::ST_NOEXEC,
                ..good()
            },
        ),
        (
            "nodev",
            MountFacts {
                flags: libc::ST_NOSUID | libc::ST_NOEXEC,
                ..good()
            },
        ),
        (
            "noexec",
            MountFacts {
                flags: libc::ST_NOSUID | libc::ST_NODEV,
                ..good()
            },
        ),
        (
            "read-only",
            MountFacts {
                flags: good().flags | libc::ST_RDONLY,
                ..good()
            },
        ),
        (
            "not a mount point",
            MountFacts {
                parent_dev: 50,
                ..good()
            },
        ),
        (
            "owned by",
            MountFacts {
                uid: 1000,
                ..good()
            },
        ),
        (
            "owned by",
            MountFacts {
                gid: 1000,
                ..good()
            },
        ),
        (
            "mode",
            MountFacts {
                mode: libc::S_IFDIR | 0o755,
                ..good()
            },
        ),
        (
            "mode",
            MountFacts {
                mode: libc::S_IFDIR | 0o1700,
                ..good()
            },
        ),
        (
            "MemTotal",
            MountFacts {
                blocks: 2 * 1024 * 1024,
                ..good()
            },
        ),
    ];
    for (want, facts) in cases {
        let err = check_mount(&facts).unwrap_err();
        assert!(
            err.contains(want),
            "{facts:?}: {err:?} should mention {want:?}"
        );
    }
}

#[test]
fn mem_total_is_read_in_bytes() {
    let info = "MemFree:  100 kB\nMemTotal:       8000000 kB\nSwapTotal: 0 kB\n";
    assert_eq!(mem_total_bytes(info), Some(8_000_000 * 1024));
    assert_eq!(mem_total_bytes("MemTotal: 12\n"), None);
    assert_eq!(mem_total_bytes("MemFree: 1 kB\n"), None);
}

fn is_root() -> bool {
    fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0)
}

/// A tmpfs mounted at a fresh directory; unmounted on drop.
struct Tmpfs {
    dir: tempfile::TempDir,
    at: PathBuf,
}

impl Tmpfs {
    fn mount(opts: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().join("vol");
        fs::create_dir(&at).unwrap();
        let ok = Command::new("mount")
            .args(["-t", "tmpfs", "-o", opts, "tmpfs"])
            .arg(&at)
            .status()
            .unwrap()
            .success();
        assert!(ok, "mount tmpfs -o {opts}");
        Self { dir, at }
    }

    fn standard() -> Self {
        Self::mount("size=8m,mode=0700,nosuid,nodev,noexec")
    }
}

impl Drop for Tmpfs {
    fn drop(&mut self) {
        let _ = Command::new("umount").arg(&self.at).status();
        let _ = &self.dir;
    }
}

fn skip() -> bool {
    if is_root() {
        return false;
    }
    eprintln!("skipped: needs root (mount)");
    true
}

#[test]
fn an_operator_mounted_tmpfs_passes_and_gets_its_two_directories() {
    if skip() {
        return;
    }
    let t = Tmpfs::standard();
    let v = VolatileStore::open(&t.at).unwrap();
    assert_eq!(v.path(), t.at.as_path());
    for d in ["objects", "worlds"] {
        let md = fs::symlink_metadata(t.at.join(d)).unwrap();
        assert!(md.is_dir());
        assert_eq!((md.uid(), md.gid()), (0, 0));
        assert_eq!(
            md.permissions().mode() & 0o7777,
            0o700,
            "{d} whatever the umask"
        );
    }
    // Opening again finds them and keeps them.
    VolatileStore::open(&t.at).unwrap();
}

#[test]
fn a_mount_that_fails_a_check_is_refused_with_the_reason() {
    if skip() {
        return;
    }
    for (opts, want) in [
        ("size=8m,mode=0700,nodev,noexec", "nosuid"),
        ("size=8m,mode=0755,nosuid,nodev,noexec", "mode"),
        ("size=8m,mode=0700,nosuid,nodev,noexec,ro", "read-only"),
    ] {
        let t = Tmpfs::mount(opts);
        let err = VolatileStore::open(&t.at).unwrap_err();
        assert!(err.contains(want), "{opts}: {err}");
    }
    // A plain directory is no mount at all.
    let d = tempfile::tempdir().unwrap();
    assert!(VolatileStore::open(d.path()).unwrap_err().contains("tmpfs"));
}

#[test]
fn a_symlinked_or_foreign_subdirectory_is_refused() {
    if skip() {
        return;
    }
    let t = Tmpfs::standard();
    let elsewhere = t.at.join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, t.at.join("objects")).unwrap();
    assert!(VolatileStore::open(&t.at).unwrap_err().contains("objects/"));

    let t = Tmpfs::standard();
    fs::create_dir(t.at.join("worlds")).unwrap();
    std::os::unix::fs::chown(t.at.join("worlds"), Some(1000), Some(1000)).unwrap();
    assert!(VolatileStore::open(&t.at).unwrap_err().contains("worlds/"));
}

#[test]
fn a_world_staging_file_opens_only_for_its_owner_as_a_single_link_regular_file() {
    if skip() {
        return;
    }
    let t = Tmpfs::standard();
    let v = VolatileStore::open(&t.at).unwrap();
    let path = v.create_world_staging("w-1").unwrap();
    assert_eq!(path, t.at.join("worlds/w-1.mem.vsnap"));
    let md = fs::symlink_metadata(&path).unwrap();
    assert_eq!(
        (md.uid(), md.len(), md.permissions().mode() & 0o7777),
        (0, 0, 0o600)
    );
    assert!(v.create_world_staging("w-1").is_err(), "O_EXCL");

    std::os::unix::fs::chown(&path, Some(4242), Some(4242)).unwrap();
    let mut f = v.open_world_staging("w-1", 4242).unwrap();
    f.write_all(b"rw").unwrap();
    assert!(v.open_world_staging("w-1", 4243).is_err(), "another owner");

    fs::hard_link(&path, t.at.join("worlds/extra")).unwrap();
    assert!(v.open_world_staging("w-1", 4242).is_err(), "two links");
    fs::remove_file(t.at.join("worlds/extra")).unwrap();

    v.destroy_world_staging("w-1").unwrap();
    v.destroy_world_staging("w-1").unwrap();
    assert!(!path.exists());

    std::os::unix::fs::symlink("/etc/passwd", t.at.join("worlds/w-2.mem.vsnap")).unwrap();
    assert!(
        v.open_world_staging("w-2", 0).is_err(),
        "never follows a symlink"
    );

    v.create_world_staging("w-3").unwrap();
    assert_eq!(v.clear_world_staging().unwrap(), 2);
    assert_eq!(fs::read_dir(t.at.join("worlds")).unwrap().count(), 0);
    assert!(fs::metadata("/etc/passwd").is_ok());
}

#[test]
fn an_object_is_sealed_only_at_the_memory_size_and_opens_read_only() {
    if skip() {
        return;
    }
    let t = Tmpfs::standard();
    let v = VolatileStore::open(&t.at).unwrap();
    let frame = FrameId::random();
    let mut f = v.create_object(frame).unwrap();
    assert!(v.create_object(frame).is_err(), "O_EXCL");
    f.write_all(&[7u8; 4096]).unwrap();
    assert!(v.seal_object(frame, &f, 8192).is_err(), "short");
    f.write_all(&[7u8; 4096]).unwrap();
    v.seal_object(frame, &f, 8192).unwrap();
    let md = fs::symlink_metadata(v.object_path(frame)).unwrap();
    assert_eq!(md.permissions().mode() & 0o7777, 0o444);
    let r = v.open_frame_object(frame).unwrap();
    assert_eq!(r.metadata().unwrap().len(), 8192);
    let name = v
        .object_path(frame)
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(v.object_exists(&name).unwrap());
    v.destroy_object(&name).unwrap();
    v.destroy_object(&name).unwrap();
    assert!(!v.object_exists(&name).unwrap());
    assert!(v.destroy_object("../worlds").is_err());
}

#[test]
fn orphans_go_whatever_their_name_and_directories_stay() {
    if skip() {
        return;
    }
    let t = Tmpfs::standard();
    let v = VolatileStore::open(&t.at).unwrap();
    let keep = FrameId::random();
    drop(v.create_object(keep).unwrap());
    let objects = t.at.join("objects");
    fs::write(objects.join("stray"), b"x").unwrap();
    fs::write(objects.join(OsStr::from_bytes(b"bad-\xff")), b"x").unwrap();
    std::os::unix::fs::symlink("/etc/passwd", objects.join("link")).unwrap();
    fs::create_dir(objects.join("dir")).unwrap();
    let known: HashSet<String> = [file_name(&v.object_path(keep))].into();
    let sweep = v.remove_orphans(&known).unwrap();
    assert_eq!(sweep.removed.len(), 3);
    assert_eq!(sweep.kept_dirs, vec![OsStr::new("dir").to_owned()]);
    let left: Vec<_> = fs::read_dir(&objects)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left.len(), 2);
    assert!(fs::metadata("/etc/passwd").is_ok());
}

/// The store keeps its directory fds for the life of the process: every sweep lists the
/// directory from its first entry, not from where the last sweep stopped.
#[test]
fn every_sweep_lists_the_directory_from_its_start() {
    if skip() {
        return;
    }
    let t = Tmpfs::standard();
    let v = VolatileStore::open(&t.at).unwrap();
    let objects = t.at.join("objects");
    fs::create_dir(objects.join("dir")).unwrap();
    for round in 0..2 {
        fs::write(objects.join(format!("stray-{round}")), b"x").unwrap();
        let sweep = v.remove_orphans(&HashSet::new()).unwrap();
        assert_eq!(sweep.removed.len(), 1, "round {round}");
        assert_eq!(
            sweep.kept_dirs,
            vec![OsStr::new("dir").to_owned()],
            "round {round}"
        );
    }
}

fn file_name(p: &Path) -> String {
    p.file_name().unwrap().to_str().unwrap().to_owned()
}
