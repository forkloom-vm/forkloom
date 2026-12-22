//! R2 refuses to go on while a stale epoch cgroup still holds anything (R-012 design §4.6
//! step 1, C1/N3): it writes `cgroup.kill`, waits for `populated 0` in `cgroup.events` for at
//! most the stale-kill timeout, and returns `Err` (agentd refuses to start) instead of
//! swallowing the failure.
//!
//! A plain directory stands in for the cgroup root: a regular `cgroup.events` file that keeps
//! saying `populated 1` is a cgroup that never empties.

#![cfg(unix)]
#![forbid(unsafe_code)]

use std::fs;
use std::time::{Duration, Instant};

use agentd::backend::ProductionRecoveryHooks;
use aos_meta::RecoveryHooks;
use aos_store::{TreeStore, TreeStoreConfig};
use aos_types::EpochId;

fn hooks(root: &std::path::Path, timeout: Duration) -> ProductionRecoveryHooks {
    let store = TreeStore::open(TreeStoreConfig::for_testing(root.join("pool"))).unwrap();
    ProductionRecoveryHooks::new(store, root.join("cgroups")).with_stale_kill_timeout(timeout)
}

/// Replaces `cgroup.events` atomically: R2 may be reading it, and must not see it truncated.
fn fake_cgroup(dir: &std::path::Path, populated: bool) {
    fs::create_dir_all(dir).unwrap();
    let tmp = dir.join("cgroup.events.tmp");
    fs::write(
        &tmp,
        format!("populated {}\nfrozen 0\n", u8::from(populated)),
    )
    .unwrap();
    fs::rename(tmp, dir.join("cgroup.events")).unwrap();
}

/// Held by every test that mounts. Until it execs, a child spawned by one test (`mount`,
/// `umount`) has copies of the fds another test holds open on its own mount, whose unmount
/// then fails with `EBUSY`.
fn mount_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[test]
fn a_stale_epoch_that_never_empties_fails_r2_after_the_timeout() {
    let tmp = tempfile::tempdir().unwrap();
    let mut h = hooks(tmp.path(), Duration::from_millis(300));
    let epoch1 = tmp.path().join("cgroups/epoch-1");
    fake_cgroup(&epoch1, true);
    fake_cgroup(&epoch1.join("w-a"), true);

    let start = Instant::now();
    let err = h
        .kill_stale_epochs(EpochId::new(2).unwrap())
        .expect_err("R2 must not go on while epoch-1 is populated");
    assert!(start.elapsed() >= Duration::from_millis(300), "it waited for the timeout");
    assert!(err.to_string().contains("epoch-1"), "{err}");
    assert_eq!(
        fs::read_to_string(epoch1.join("cgroup.kill")).unwrap().trim(),
        "1",
        "cgroup.kill was written on the epoch directory"
    );
    assert!(epoch1.join("w-a").exists(), "nothing is removed while populated");
}

#[test]
fn an_unreadable_populated_flag_fails_r2() {
    let tmp = tempfile::tempdir().unwrap();
    let mut h = hooks(tmp.path(), Duration::from_millis(50));
    let epoch1 = tmp.path().join("cgroups/epoch-1");
    fs::create_dir_all(&epoch1).unwrap();
    fs::write(epoch1.join("cgroup.events"), "frozen 0\n").unwrap();

    h.kill_stale_epochs(EpochId::new(2).unwrap())
        .expect_err("a cgroup.events without a populated line is an error");
}

/// R-016 design §七, §八: R2 kills what an earlier run left in `<cgroup_root>/volatile` but
/// keeps the directory (the pages charged to it stay); one that never empties fails R2.
#[test]
fn r2_kills_the_volatile_cgroup_and_keeps_it() {
    let tmp = tempfile::tempdir().unwrap();
    let volatile = tmp.path().join("cgroups/volatile");
    // A leftover helper child that dies on `cgroup.kill`.
    fake_cgroup(&volatile, true);
    let dir = volatile.clone();
    let child = std::thread::spawn(move || {
        while !dir.join("cgroup.kill").exists() {
            std::thread::sleep(Duration::from_millis(5));
        }
        fake_cgroup(&dir, false);
    });
    let mut h = hooks(tmp.path(), Duration::from_secs(5));
    h.kill_stale_epochs(EpochId::new(2).unwrap()).unwrap();
    child.join().unwrap();
    assert_eq!(
        fs::read_to_string(volatile.join("cgroup.kill"))
            .unwrap()
            .trim(),
        "1"
    );
    assert!(
        volatile.join("cgroup.events").exists(),
        "the directory stays"
    );

    let mut h = hooks(tmp.path(), Duration::from_millis(200));

    fake_cgroup(&volatile, true);
    let err = h
        .kill_stale_epochs(EpochId::new(2).unwrap())
        .expect_err("R2 must not go on while a helper child may still run");
    assert!(err.to_string().contains("volatile"), "{err}");
}

/// R-016 design §八: with `Volatile` available R2 deletes the old epoch's tmpfs staging files;
/// without it (R2 never touches an unchecked `VOL`) they stay.
#[cfg(target_os = "linux")]
#[test]
fn r2_clears_the_tmpfs_staging_files_only_when_volatile_is_available() {
    if !is_root() {
        eprintln!("skipped: needs root to mount a tmpfs");
        return;
    }
    let _mounts = mount_lock();
    let tmp = tempfile::tempdir().unwrap();
    let vol = tmp.path().join("vol");
    fs::create_dir(&vol).unwrap();
    mount(&[
        "-t",
        "tmpfs",
        "-o",
        "size=4m,mode=0700,nosuid,nodev,noexec",
        "tmpfs",
        vol.to_str().unwrap(),
    ]);
    let res = std::panic::catch_unwind(|| {
        let store = aos_store::VolatileStore::open(&vol).unwrap();
        let staging = store.create_world_staging("w-old").unwrap();

        hooks(tmp.path(), Duration::from_millis(200))
            .kill_stale_epochs(EpochId::new(2).unwrap())
            .unwrap();
        assert!(staging.exists(), "Volatile is off: VOL is not touched");

        hooks(tmp.path(), Duration::from_millis(200))
            .with_volatile(store)
            .kill_stale_epochs(EpochId::new(2).unwrap())
            .unwrap();
        assert!(!staging.exists());
    });
    let st = std::process::Command::new("umount")
        .arg(&vol)
        .status()
        .unwrap();
    assert!(st.success());
    res.unwrap();
}

fn is_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0)
}

fn mount(args: &[&str]) {
    let st = std::process::Command::new("mount").args(args).status().unwrap();
    assert!(st.success(), "mount {args:?}");
}

fn mounts_below(root: &std::path::Path) -> Vec<String> {
    let root = root.to_str().unwrap();
    fs::read_to_string("/proc/self/mountinfo")
        .unwrap()
        .lines()
        .filter(|l| l.split(' ').nth(4).is_some_and(|mp| mp == root || mp.starts_with(&format!("{root}/"))))
        .map(str::to_owned)
        .collect()
}

/// R2 step 2 (R-012 design §4.6): every mount under the jail root, stacked ones included, and
/// the root itself come off without `MNT_DETACH`; a busy mount fails recovery; the directory
/// is deleted afterwards.
#[test]
fn r2_unmounts_the_jail_root_strictly_and_removes_it() {
    if !is_root() {
        eprintln!("skipped: needs root");
        return;
    }
    let _mounts = mount_lock();
    let tmp = tempfile::tempdir().unwrap();
    let jail = tmp.path().join("jail");
    fs::create_dir(&jail).unwrap();
    let j = |p: &str| jail.join(p).to_str().unwrap().to_owned();
    mount(&["-t", "tmpfs", "-o", "mode=0700,size=8m", "tmpfs", &j("")]);
    mount(&["--make-private", &j("")]);
    fs::create_dir_all(jail.join("firecracker/w-a/root")).unwrap();
    fs::create_dir_all(jail.join("netns")).unwrap();
    fs::create_dir(jail.join("odd dir")).unwrap();
    for f in ["firecracker/w-a/root/disk.img", "netns/w-a"] {
        fs::write(jail.join(f), b"").unwrap();
    }
    let src = tmp.path().join("disk-src");
    fs::write(&src, b"disk").unwrap();
    let src2 = tmp.path().join("disk-src2");
    fs::write(&src2, b"disk2").unwrap();
    let disk = j("firecracker/w-a/root/disk.img");
    mount(&["--bind", src.to_str().unwrap(), &disk]);
    mount(&["--bind", src2.to_str().unwrap(), &disk]);
    mount(&["--bind", "/proc/self/ns/net", &j("netns/w-a")]);
    mount(&["-t", "tmpfs", "-o", "size=1m", "tmpfs", &j("odd dir")]);
    assert_eq!(mounts_below(&jail).len(), 5);

    let mut h = hooks(tmp.path(), Duration::from_millis(50)).with_fc_jail_root(&jail);
    let busy = fs::File::create(jail.join("odd dir/held")).unwrap();
    let err = h
        .kill_stale_epochs(EpochId::new(2).unwrap())
        .expect_err("a busy mount under the jail root must fail R2");
    assert!(err.to_string().contains("odd dir"), "{err}");
    assert!(!mounts_below(&jail).is_empty(), "the busy mount and the root are still there");
    drop(busy);

    h.kill_stale_epochs(EpochId::new(2).unwrap()).unwrap();
    assert_eq!(mounts_below(&jail), Vec::<String>::new());
    assert!(!jail.exists(), "the jail root directory is removed");
    assert_eq!(fs::read(&src).unwrap(), b"disk", "bind sources are untouched");

    // Nothing there (a host reboot, or a run with the driver off): nothing to do.
    h.kill_stale_epochs(EpochId::new(2).unwrap()).unwrap();
}

/// R-013-C1: a jail root named through a symlinked parent (`/var/run` → `/run`) appears in
/// mountinfo under its resolved path; R2 must still find and unmount everything below it.
#[test]
fn r2_unmounts_a_jail_root_named_through_a_symlinked_parent() {
    if !is_root() {
        eprintln!("skipped: needs root");
        return;
    }
    let _mounts = mount_lock();
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("run");
    fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, tmp.path().join("var-run")).unwrap();
    let jail = real.join("jail");
    fs::create_dir(&jail).unwrap();
    let j = |p: &str| jail.join(p).to_str().unwrap().to_owned();
    mount(&["-t", "tmpfs", "-o", "mode=0700,size=8m", "tmpfs", &j("")]);
    mount(&["--make-private", &j("")]);
    fs::create_dir(jail.join("netns")).unwrap();
    fs::write(jail.join("netns/w-a"), b"").unwrap();
    mount(&["--bind", "/proc/self/ns/net", &j("netns/w-a")]);
    assert_eq!(mounts_below(&jail).len(), 2);

    let mut h = hooks(tmp.path(), Duration::from_millis(50))
        .with_fc_jail_root(tmp.path().join("var-run/jail"));
    let r = h.kill_stale_epochs(EpochId::new(2).unwrap());
    let left = mounts_below(&jail);
    if !left.is_empty() {
        // Leave the host clean even when the assertions below fail.
        let _ = std::process::Command::new("umount").arg("-R").arg(&jail).status();
    }
    r.expect("R2 through the symlinked parent");
    assert_eq!(left, Vec::<String>::new());
    assert!(!jail.exists(), "the jail root directory is removed");
}

#[test]
fn the_current_and_newer_epochs_are_left_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let mut h = hooks(tmp.path(), Duration::from_millis(50));
    for n in [2, 3] {
        fake_cgroup(&tmp.path().join(format!("cgroups/epoch-{n}")), true);
    }
    fs::create_dir_all(tmp.path().join("cgroups/not-an-epoch")).unwrap();

    h.kill_stale_epochs(EpochId::new(2).unwrap()).unwrap();
    for n in [2, 3] {
        assert!(!tmp.path().join(format!("cgroups/epoch-{n}/cgroup.kill")).exists());
    }
}

/// R2 step 3 (R-012 design §4.6): world disks left in `worlds/` go with the subvolumes.
#[test]
fn r2_reclaims_leftover_world_disks_and_trees() {
    let tmp = tempfile::tempdir().unwrap();
    let mut h = hooks(tmp.path(), Duration::from_millis(50));
    let worlds = tmp.path().join("pool/worlds");
    fs::write(worlds.join("w-a.disk.img"), b"disk").unwrap();
    fs::create_dir_all(worlds.join("w-b/etc")).unwrap();
    fs::write(worlds.join("w-b/etc/hostname"), b"b").unwrap();

    h.kill_stale_epochs(EpochId::new(2).unwrap()).unwrap();
    assert_eq!(fs::read_dir(&worlds).unwrap().count(), 0);
}
