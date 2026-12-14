//! Live tests of the Firecracker driver (R-012 design §4.4). Root, `/dev/kvm` and the pinned
//! assets only; set `FORKLOOM_FC_LIVE=1` to run them, with
//!
//! - `FORKLOOM_FC_BIN_DIR`: directory holding `firecracker` and `jailer` v1.18.0;
//! - `FORKLOOM_GUEST_KERNEL`, `FORKLOOM_GUEST_INITRD`: the guest kernel and the `aos-guest`
//!   initramfs (`guest-image/`);
//! - `FORKLOOM_FC_TEST_DISK`: an ext4 image of a tree with `/bin/sh` (e.g. Alpine).
//!
//! Without `FORKLOOM_FC_LIVE=1` they pass without doing anything.

#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use aos_meta::ObjectKind;
use aos_sandbox::firecracker::{FirecrackerConfig, FirecrackerDriver, WorldFiles};
use aos_sandbox::{DEFAULT_CGROUP_SLICE_ROOT, ExecRequest, FreezeOptions, SandboxError};
use aos_types::{EpochId, FrameId, WorldId};
use sha2::{Digest, Sha256};

fn env_path(name: &str) -> PathBuf {
    PathBuf::from(
        std::env::var_os(name).unwrap_or_else(|| panic!("FORKLOOM_FC_LIVE=1 needs {name}")),
    )
}

fn sha256(path: &Path) -> String {
    Sha256::digest(fs::read(path).unwrap())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn mounts_at_or_below(root: &Path) -> Vec<PathBuf> {
    aos_store::btrfs::unmount_order_at_or_below(
        &fs::read_to_string("/proc/self/mountinfo").unwrap(),
        root,
    )
}

fn fc_live() -> bool {
    if std::env::var("FORKLOOM_FC_LIVE").as_deref() == Ok("1") {
        return true;
    }
    eprintln!("skipping Firecracker live test: FORKLOOM_FC_LIVE is not 1");
    false
}

/// One driver with its own jail root, cgroup root and scratch directory.
struct Live {
    driver: FirecrackerDriver,
    cfg: FirecrackerConfig,
    dir: PathBuf,
}

impl Live {
    fn new(tag: &str) -> Option<Self> {
        Self::with_jail_size(tag, 256)
    }

    fn with_jail_size(tag: &str, jail_size_mib: u64) -> Option<Self> {
        let pid = std::process::id();
        let jail = PathBuf::from(format!("/run/forkloom-test/jail-{tag}-{pid}"));
        Self::with(tag, jail_size_mib, jail)
    }

    fn with(tag: &str, jail_size_mib: u64, jail_root: PathBuf) -> Option<Self> {
        Self::with_mem(tag, jail_size_mib, jail_root, 256)
    }

    fn with_mem(tag: &str, jail_size_mib: u64, jail_root: PathBuf, mem_mib: u64) -> Option<Self> {
        if !fc_live() {
            return None;
        }
        let bins = env_path("FORKLOOM_FC_BIN_DIR");
        let kernel = env_path("FORKLOOM_GUEST_KERNEL");
        let initrd = env_path("FORKLOOM_GUEST_INITRD");
        let pid = std::process::id();
        let dir = PathBuf::from(format!("/var/lib/forkloom/fc-test/run-{tag}-{pid}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg = FirecrackerConfig {
            firecracker_bin: bins.join("firecracker"),
            jailer_bin: bins.join("jailer"),
            kernel_sha256: Some(sha256(&kernel)),
            kernel,
            initrd_sha256: Some(sha256(&initrd)),
            initrd,
            jail_root,
            jail_size_mib,
            vcpus: 1,
            mem_mib,
            vmm_overhead_mib: 128,
            cgroup_root: Path::new(DEFAULT_CGROUP_SLICE_ROOT).join(format!("test-fc-{tag}-{pid}")),
            epoch: EpochId::new(7).unwrap(),
            handshake_timeout: Duration::from_secs(20),
            snapshot_timeout: Duration::from_secs(120),
        };
        let driver = FirecrackerDriver::init(cfg.clone()).expect("driver init");
        Some(Self { driver, cfg, dir })
    }

    /// A private copy of the test disk and two empty staging files, as agentd makes them.
    fn world_disk(&self, name: &str) -> WorldFiles {
        let disk = self.dir.join(name);
        fs::copy(env_path("FORKLOOM_FC_TEST_DISK"), &disk).unwrap();
        staged(disk)
    }

    fn epoch_cgroup(&self) -> PathBuf {
        self.cfg.cgroup_root.join(self.cfg.epoch.cgroup_dir_name())
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        let _ = aos_sandbox::jail_mounts::remove_jail_root(&self.cfg.jail_root);
        let _ = aos_sandbox::cgroup_wait::kill_cgroup_and_wait(
            &self.cfg.cgroup_root,
            Duration::from_secs(10),
        );
        let _ = aos_sandbox::cgroup_wait::remove_cgroup_tree(&self.cfg.cgroup_root);
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// `disk` with two new empty `0600` staging files next to it.
fn staged(disk: PathBuf) -> WorldFiles {
    let files = WorldFiles {
        mem_staging: disk.with_extension("mem.snap"),
        vmstate_staging: disk.with_extension("vmstate.snap"),
        disk,
        vmem_staging: None,
    };
    for p in [&files.mem_staging, &files.vmstate_staging] {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(p)
            .unwrap();
    }
    files
}

fn sh(handle: &mut aos_sandbox::WorldHandle, script: &str) -> (Option<i32>, String) {
    let mut req = ExecRequest::new("t", vec!["/bin/sh".into(), "-c".into(), script.into()]);
    req.timeout = Some(Duration::from_secs(20));
    let reply = handle.exec(req).expect("exec");
    (
        reply.exit_code,
        String::from_utf8_lossy(&reply.stdout.head.0)
            .trim()
            .to_owned(),
    )
}

#[test]
fn live_firecracker_world_boots_runs_and_leaves_nothing() {
    let Some(live) = Live::new("boot") else {
        return;
    };
    let jail = &live.cfg.jail_root;

    // The jail root is a private tmpfs holding the verified kernel and initramfs.
    let line = fs::read_to_string("/proc/self/mountinfo")
        .unwrap()
        .lines()
        .find(|l| l.split(' ').nth(4) == Some(jail.to_str().unwrap()))
        .expect("jail root mounted")
        .to_owned();
    let (pre, post) = line.split_once(" - ").unwrap();
    assert!(post.starts_with("tmpfs "), "{line}");
    assert!(
        !pre.contains("shared:") && !pre.contains("master:"),
        "jail root is private: {line}"
    );
    for name in ["vmlinux", "initrd"] {
        let md = fs::metadata(jail.join("boot").join(name)).unwrap();
        assert_eq!((md.mode() & 0o7777, md.uid()), (0o444, 0), "{name}");
    }

    let world_id = WorldId::random();
    let files = live.world_disk("w.disk.img");
    let disk = &files.disk;
    let mut handle = live.driver.spawn(world_id, &files).expect("spawn");
    let name = format!("w-{world_id}");
    let cg = live.epoch_cgroup().join(&name);

    // The disk now belongs to the World's host uid; Firecracker runs as that uid.
    let h = fs::metadata(disk).unwrap().uid();
    assert_ne!(h, 0);
    assert_eq!(fs::metadata(disk).unwrap().mode() & 0o777, 0o600);
    // So do the staging files its Firecracker writes snapshots into (R-014 design §六).
    for p in [&files.mem_staging, &files.vmstate_staging] {
        let md = fs::metadata(p).unwrap();
        assert_eq!((md.uid(), md.mode() & 0o777), (h, 0o600), "{}", p.display());
    }
    let pids: Vec<i32> = fs::read_to_string(cg.join("cgroup.procs"))
        .unwrap()
        .split_whitespace()
        .map(|p| p.parse().unwrap())
        .collect();
    assert!(!pids.is_empty(), "Firecracker is in the World cgroup");
    for pid in &pids {
        let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        let uid = status.lines().find(|l| l.starts_with("Uid:")).unwrap();
        assert_eq!(
            uid.split_whitespace().nth(1),
            Some(h.to_string().as_str()),
            "pid {pid}: {uid}"
        );
    }
    let mem = fs::read_to_string(cg.join("memory.max")).unwrap();
    assert_eq!(mem.trim(), ((256u64 + 128) << 20).to_string());

    let (rc, out) = sh(
        &mut handle,
        "cat /etc/alpine-release && echo hi > /root/m && cat /root/m",
    );
    assert_eq!(rc, Some(0), "{out}");
    assert!(out.ends_with("hi"), "{out}");
    let pong = handle.ping(42).unwrap();
    assert_eq!(pong.pid, 1, "aos-guest is PID 1 in the VM");

    let chroot = jail.join("firecracker").join(&name);
    assert!(!mounts_at_or_below(&chroot).is_empty());
    handle.destroy().expect("destroy");
    assert!(
        mounts_at_or_below(&chroot).is_empty(),
        "no mount left under the chroot"
    );
    assert!(!chroot.exists(), "chroot tree removed");
    assert!(
        !jail.join("netns").join(&name).exists(),
        "netns file removed"
    );
    assert!(!cg.exists(), "World cgroup removed");
    assert!(disk.exists(), "the disk is the caller's to delete");
    for p in [disk, &files.mem_staging, &files.vmstate_staging] {
        assert_eq!(
            fs::metadata(p).unwrap().uid(),
            0,
            "{} is root's again before the id range is released",
            p.display()
        );
    }
}

/// R-013-C1: with `--fc-jail-root` named through a symlinked parent (as `/var/run` → `/run`),
/// mountinfo lists the resolved path; destroying a World and removing the jail root must
/// still find and unmount every mount.
#[test]
fn live_a_jail_root_behind_a_symlinked_parent_is_torn_down() {
    if !fc_live() {
        return;
    }
    let pid = std::process::id();
    let real = PathBuf::from(format!("/run/forkloom-test/real-{pid}"));
    let link = PathBuf::from(format!("/run/forkloom-test/link-{pid}"));
    fs::create_dir_all(&real).unwrap();
    let _ = fs::remove_file(&link);
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let real_jail = real.join("jail");
    let live = Live::with("symlink", 256, link.join("jail")).unwrap();
    assert!(
        !mounts_at_or_below(&real_jail).is_empty(),
        "jail tmpfs mounted"
    );

    let world_id = WorldId::random();
    let files = live.world_disk("w.disk.img");
    let mut handle = live.driver.spawn(world_id, &files).expect("spawn");
    let chroot = real_jail.join("firecracker").join(format!("w-{world_id}"));
    assert!(!mounts_at_or_below(&chroot).is_empty());
    let destroyed = handle.destroy();
    let left = mounts_at_or_below(&chroot);
    let removed = aos_sandbox::jail_mounts::remove_jail_root(&link.join("jail"));
    let jail_left = mounts_at_or_below(&real_jail);
    if !jail_left.is_empty() {
        // Leave the host clean even when the assertions below fail.
        let _ = std::process::Command::new("umount")
            .arg("-R")
            .arg(&real_jail)
            .status();
    }
    drop(live);
    let _ = fs::remove_file(&link);
    let _ = fs::remove_dir_all(&real);

    destroyed.expect("destroy");
    assert_eq!(
        left,
        Vec::<PathBuf>::new(),
        "no mount left under the chroot"
    );
    removed.expect("remove the jail root through the link");
    assert_eq!(jail_left, Vec::<PathBuf>::new());
}

#[test]
fn live_a_disk_that_is_not_ext4_ends_the_vm_before_the_handshake() {
    let Some(live) = Live::new("garbage") else {
        return;
    };
    let disk = live.dir.join("garbage.img");
    fs::write(&disk, vec![0x5a; 1 << 20]).unwrap();
    fs::File::options()
        .write(true)
        .open(&disk)
        .unwrap()
        .set_len(64 << 20)
        .unwrap();
    let files = staged(disk);
    let world_id = WorldId::random();
    let err = live
        .driver
        .spawn(world_id, &files)
        .err()
        .expect("spawn must fail");
    assert!(
        matches!(&err, SandboxError::HandshakeFailed(m) if m.contains("VM ended")),
        "{err}"
    );
    let name = format!("w-{world_id}");
    assert!(!live.epoch_cgroup().join(&name).exists());
    assert!(!live.cfg.jail_root.join("firecracker").join(&name).exists());
    assert!(!live.cfg.jail_root.join("netns").join(&name).exists());
}

#[test]
fn live_init_refuses_a_wrong_kernel_digest_and_mounts_nothing() {
    if std::env::var("FORKLOOM_FC_LIVE").as_deref() != Ok("1") {
        return;
    }
    let bins = env_path("FORKLOOM_FC_BIN_DIR");
    let initrd = env_path("FORKLOOM_GUEST_INITRD");
    let jail = PathBuf::from(format!(
        "/run/forkloom-test/jail-digest-{}",
        std::process::id()
    ));
    let cfg = FirecrackerConfig {
        firecracker_bin: bins.join("firecracker"),
        jailer_bin: bins.join("jailer"),
        kernel: env_path("FORKLOOM_GUEST_KERNEL"),
        kernel_sha256: Some("00".repeat(32)),
        initrd_sha256: Some(sha256(&initrd)),
        initrd,
        jail_root: jail.clone(),
        jail_size_mib: 64,
        vcpus: 1,
        mem_mib: 128,
        vmm_overhead_mib: 64,
        cgroup_root: PathBuf::from(DEFAULT_CGROUP_SLICE_ROOT),
        epoch: EpochId::new(1).unwrap(),
        handshake_timeout: Duration::from_secs(5),
        snapshot_timeout: Duration::from_secs(120),
    };
    let err = FirecrackerDriver::init(cfg.clone())
        .unwrap_err()
        .to_string();
    assert!(err.contains("--guest-kernel-sha256"), "{err}");
    let kernel_sha256 = Some(sha256(&cfg.kernel));
    let err = FirecrackerDriver::init(FirecrackerConfig {
        kernel_sha256,
        jail_size_mib: 8,
        ..cfg.clone()
    })
    .unwrap_err()
    .to_string();
    assert!(err.contains("--fc-jail-size-mib 8"), "{err}");
    assert!(mounts_at_or_below(&jail).is_empty());
    let err = FirecrackerDriver::init(FirecrackerConfig {
        kernel_sha256: None,
        ..cfg
    })
    .unwrap_err()
    .to_string();
    assert!(err.contains("must pin"), "{err}");
}

#[test]
fn live_a_full_jail_tmpfs_refuses_the_world_with_resource_exhausted() {
    if std::env::var("FORKLOOM_FC_LIVE").as_deref() != Ok("1") {
        return;
    }
    let size = |p: PathBuf| fs::metadata(p).unwrap().len();
    let bytes = size(env_path("FORKLOOM_GUEST_KERNEL"))
        + size(env_path("FORKLOOM_GUEST_INITRD"))
        + size(env_path("FORKLOOM_FC_BIN_DIR").join("firecracker"));
    // Room for the boot files and one World, not two.
    let mib = (bytes + (2 << 20)).div_ceil(1 << 20);
    let Some(live) = Live::with_jail_size("full", mib) else {
        return;
    };
    let disk_a = live.world_disk("a.disk.img");
    let mut a = live
        .driver
        .spawn(WorldId::random(), &disk_a)
        .expect("the first World fits");
    let disk_b = live.world_disk("b.disk.img");
    let b = WorldId::random();
    let err = live
        .driver
        .spawn(b, &disk_b)
        .err()
        .expect("no room for a second World");
    assert!(matches!(err, SandboxError::ResourceExhausted(_)), "{err}");
    assert_eq!(
        fs::metadata(&disk_b.disk).unwrap().uid(),
        0,
        "refused before the disk changed hands"
    );
    assert!(!live.epoch_cgroup().join(format!("w-{b}")).exists());
    a.destroy().unwrap();
    let mut c = live
        .driver
        .spawn(WorldId::random(), &disk_b)
        .expect("room again after destroy");
    c.destroy().unwrap();
}

// ---- R-014: Checkpoint and restore of Firecracker worlds ----

/// A pool under the live test directory, as agentd's would be.
fn pool(live: &Live) -> aos_store::BlockStore {
    let tree = aos_store::TreeStore::open(aos_store::TreeStoreConfig::for_testing(
        live.dir.join("pool"),
    ))
    .unwrap();
    aos_store::BlockStore::new(tree)
}

/// World `w-<id>`'s disk (a copy of the test disk) and staging files in `bs`'s pool.
fn pool_world(bs: &aos_store::BlockStore, world_id: WorldId) -> WorldFiles {
    let name = format!("w-{world_id}");
    let disk = bs.world_image_path(&name).unwrap();
    fs::copy(env_path("FORKLOOM_FC_TEST_DISK"), &disk).unwrap();
    let [mem_staging, vmstate_staging] = bs.create_world_staging(&name).unwrap();
    WorldFiles {
        disk,
        mem_staging,
        vmstate_staging,
        vmem_staging: None,
    }
}

/// Snapshot `handle` into a new frame of `bs` and seal it.
fn checkpoint(
    bs: &aos_store::BlockStore,
    handle: &mut aos_sandbox::WorldHandle,
) -> Result<(FrameId, aos_store::SealedSnapshot), SandboxError> {
    let frame = FrameId::random();
    let targets = bs.create_snapshot_targets(frame).unwrap();
    let cp = handle.checkpoint_vm(bs, &targets, FreezeOptions::disk_clean(), None)?;
    assert!(cp.disk_clean);
    let sizes = aos_store::SnapshotSizes {
        disk: cp.disk_bytes,
        mem: cp.mem_bytes,
    };
    Ok((frame, bs.seal_snapshot(targets, sizes).unwrap()))
}

#[test]
fn live_a_checkpoint_resumes_the_world_and_restores_into_an_isolated_clone() {
    let Some(live) = Live::new("snap") else {
        return;
    };
    let bs = pool(&live);
    let src_id = WorldId::random();
    let src_files = pool_world(&bs, src_id);
    let mut src = live.driver.spawn(src_id, &src_files).expect("spawn");
    assert_eq!(
        sh(&mut src, "echo one > /m && sync && cat /m"),
        (Some(0), "one".into())
    );

    let (frame, sealed) = checkpoint(&bs, &mut src).expect("checkpoint");
    // The source runs on, and the staging files are empty again (D10).
    assert_eq!(sh(&mut src, "cat /m"), (Some(0), "one".into()));
    for p in [&src_files.mem_staging, &src_files.vmstate_staging] {
        assert_eq!(fs::metadata(p).unwrap().len(), 0, "{}", p.display());
    }
    // A second Checkpoint of the same World after the truncation works too (R-014 N2).
    assert_eq!(
        sh(&mut src, "echo two > /m && sync && cat /m"),
        (Some(0), "two".into())
    );
    checkpoint(&bs, &mut src).expect("second checkpoint");

    // Restore the first frame into a new World: it sees the state at the first Checkpoint.
    let clone_id = WorldId::random();
    let clone_name = format!("w-{clone_id}");
    drop(bs.clone_image_for_world(frame, &clone_name, 0).unwrap());
    let [mem_staging, vmstate_staging] = bs.create_world_staging(&clone_name).unwrap();
    let clone_files = WorldFiles {
        disk: bs.world_image_path(&clone_name).unwrap(),
        mem_staging,
        vmstate_staging,
        vmem_staging: None,
    };
    let mut clone = live
        .driver
        .restore(
            clone_id,
            &clone_files,
            &bs.open_frame_object(frame, ObjectKind::MemImage).unwrap(),
            &bs.open_frame_object(frame, ObjectKind::VmState).unwrap(),
        )
        .expect("restore");
    assert_eq!(sh(&mut clone, "cat /m"), (Some(0), "one".into()));
    assert_eq!(
        sh(&mut clone, "echo clone > /m && cat /m"),
        (Some(0), "clone".into())
    );
    assert_eq!(sh(&mut src, "cat /m"), (Some(0), "two".into()));
    // The frame's objects are untouched by either World.
    for h in [sealed.mem.as_ref().unwrap(), &sealed.vmstate] {
        let md = fs::metadata(h.value().path()).unwrap();
        assert_eq!((md.uid(), md.mode() & 0o7777), (0, 0o444));
    }

    clone.destroy().unwrap();
    src.destroy().unwrap();
    for p in [
        &src_files.disk,
        &src_files.mem_staging,
        &src_files.vmstate_staging,
        &clone_files.disk,
        &clone_files.mem_staging,
        &clone_files.vmstate_staging,
    ] {
        assert_eq!(fs::metadata(p).unwrap().uid(), 0, "{}", p.display());
    }
}

#[test]
fn live_a_failed_checkpoint_resumes_the_world_and_empties_the_staging_files() {
    let Some(live) = Live::new("snapfail") else {
        return;
    };
    let bs = pool(&live);
    let id = WorldId::random();
    let files = pool_world(&bs, id);
    let mut handle = live.driver.spawn(id, &files).expect("spawn");
    let h = fs::metadata(&files.mem_staging).unwrap().uid();

    // The staging file no longer belongs to the World: the snapshot or the capture fails.
    std::os::unix::fs::chown(&files.mem_staging, Some(0), Some(0)).unwrap();
    let err = checkpoint(&bs, &mut handle).expect_err("checkpoint must fail");
    assert!(matches!(err, SandboxError::SnapshotFailed { .. }), "{err}");
    assert_eq!(sh(&mut handle, "echo alive"), (Some(0), "alive".into()));
    for p in [&files.mem_staging, &files.vmstate_staging] {
        assert_eq!(fs::metadata(p).unwrap().len(), 0, "{}", p.display());
    }

    // Given back, the next Checkpoint works.
    std::os::unix::fs::chown(&files.mem_staging, Some(h), Some(h)).unwrap();
    checkpoint(&bs, &mut handle).expect("checkpoint after the failure");
    handle.destroy().unwrap();
}

#[test]
fn live_restore_refuses_objects_of_the_wrong_size_before_claiming_anything() {
    let Some(live) = Live::new("snapbad") else {
        return;
    };
    let bs = pool(&live);
    let id = WorldId::random();
    let files = pool_world(&bs, id);
    let mut src = live.driver.spawn(id, &files).expect("spawn");
    let (frame, _) = checkpoint(&bs, &mut src).expect("checkpoint");
    src.destroy().unwrap();

    let clone_id = WorldId::random();
    // The `vmstate` where the memory belongs.
    let vmstate = bs.open_frame_object(frame, ObjectKind::VmState).unwrap();
    let err = live
        .driver
        .restore(clone_id, &files, &vmstate, &vmstate)
        .err()
        .expect("restore must fail");
    assert!(err.to_string().contains("check_frame_object"), "{err}");
    assert!(!live.epoch_cgroup().join(format!("w-{clone_id}")).exists());
}

/// R-015-C3: a guest of more than 3 GiB has its memory split around the 32-bit MMIO gap. Its
/// snapshot memory file must still be exactly `mem_mib` MiB, a disk smaller than the memory
/// must not trip `RLIMIT_FSIZE` (`fsize = max(disk, memory)`), and memory above 4 GiB of guest
/// physical addresses must come back in a clone. Needs `FORKLOOM_FC_BIG_MEM=1` besides
/// `FORKLOOM_FC_LIVE=1`: about 9 GiB of pool space and 4.2 GiB of host memory per VM.
#[test]
fn live_a_4_gib_guest_checkpoints_and_restores() {
    if std::env::var("FORKLOOM_FC_BIG_MEM").as_deref() != Ok("1") {
        eprintln!("skipping: FORKLOOM_FC_BIG_MEM is not 1");
        return;
    }
    let pid = std::process::id();
    let jail = PathBuf::from(format!("/run/forkloom-test/jail-bigmem-{pid}"));
    let Some(live) = Live::with_mem("bigmem", 256, jail, 4096) else {
        return;
    };
    let long = |handle: &mut aos_sandbox::WorldHandle, script: &str| {
        let mut req = ExecRequest::new("t", vec!["/bin/sh".into(), "-c".into(), script.into()]);
        req.timeout = Some(Duration::from_secs(600));
        let reply = handle.exec(req).expect("exec");
        (
            reply.exit_code,
            String::from_utf8_lossy(&reply.stdout.head.0)
                .trim()
                .to_owned(),
        )
    };
    let bs = pool(&live);
    let src_id = WorldId::random();
    let src_files = pool_world(&bs, src_id);
    assert!(fs::metadata(&src_files.disk).unwrap().len() < 4096 << 20);
    let mut src = live.driver.spawn(src_id, &src_files).expect("spawn");
    // 3300 MiB of random data in a guest tmpfs: guest memory past the MMIO gap is in use.
    let (code, sum) = long(
        &mut src,
        "mkdir -p /big && mount -t tmpfs -o size=3400m tmpfs /big \
         && dd if=/dev/urandom of=/big/fill bs=1M count=3300 2>/dev/null \
         && sha256sum /big/fill | cut -d' ' -f1",
    );
    assert_eq!(code, Some(0), "{sum}");
    assert_eq!(sum.len(), 64, "{sum}");

    let (frame, _) = checkpoint(&bs, &mut src).expect("checkpoint");
    let mem = bs.frame_object_path(frame, ObjectKind::MemImage);
    assert_eq!(fs::metadata(&mem).unwrap().len(), 4096 << 20);
    assert_eq!(long(&mut src, "echo alive"), (Some(0), "alive".into()));
    src.destroy().unwrap();

    let clone_id = WorldId::random();
    let clone_name = format!("w-{clone_id}");
    drop(bs.clone_image_for_world(frame, &clone_name, 0).unwrap());
    let [mem_staging, vmstate_staging] = bs.create_world_staging(&clone_name).unwrap();
    let clone_files = WorldFiles {
        disk: bs.world_image_path(&clone_name).unwrap(),
        mem_staging,
        vmstate_staging,
        vmem_staging: None,
    };
    let mut clone = live
        .driver
        .restore(
            clone_id,
            &clone_files,
            &bs.open_frame_object(frame, ObjectKind::MemImage).unwrap(),
            &bs.open_frame_object(frame, ObjectKind::VmState).unwrap(),
        )
        .expect("restore");
    assert_eq!(
        long(&mut clone, "sha256sum /big/fill | cut -d' ' -f1"),
        (Some(0), sum)
    );
    clone.destroy().unwrap();
}
