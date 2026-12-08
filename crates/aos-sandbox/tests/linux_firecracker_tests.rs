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

use aos_sandbox::firecracker::{FirecrackerConfig, FirecrackerDriver};
use aos_sandbox::{DEFAULT_CGROUP_SLICE_ROOT, ExecRequest, SandboxError};
use aos_types::{EpochId, WorldId};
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
            mem_mib: 256,
            vmm_overhead_mib: 128,
            cgroup_root: Path::new(DEFAULT_CGROUP_SLICE_ROOT).join(format!("test-fc-{tag}-{pid}")),
            epoch: EpochId::new(7).unwrap(),
            handshake_timeout: Duration::from_secs(20),
        };
        let driver = FirecrackerDriver::init(cfg.clone()).expect("driver init");
        Some(Self { driver, cfg, dir })
    }

    /// A private copy of the test disk, as agentd's world disk would be.
    fn world_disk(&self, name: &str) -> PathBuf {
        let disk = self.dir.join(name);
        fs::copy(env_path("FORKLOOM_FC_TEST_DISK"), &disk).unwrap();
        disk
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
    let disk = live.world_disk("w.disk.img");
    let mut handle = live.driver.spawn(world_id, &disk).expect("spawn");
    let name = format!("w-{world_id}");
    let cg = live.epoch_cgroup().join(&name);

    // The disk now belongs to the World's host uid; Firecracker runs as that uid.
    let h = fs::metadata(&disk).unwrap().uid();
    assert_ne!(h, 0);
    assert_eq!(fs::metadata(&disk).unwrap().mode() & 0o777, 0o600);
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
    assert_eq!(
        fs::metadata(&disk).unwrap().uid(),
        0,
        "the disk is root's again before the id range is released"
    );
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
    let disk = live.world_disk("w.disk.img");
    let mut handle = live.driver.spawn(world_id, &disk).expect("spawn");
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
    let world_id = WorldId::random();
    let err = live
        .driver
        .spawn(world_id, &disk)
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
        fs::metadata(&disk_b).unwrap().uid(),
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
