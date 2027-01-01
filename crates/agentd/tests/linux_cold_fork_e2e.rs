//! Live Linux End-to-End Cold-Fork Integration Test (`agentd --backend production` + `aos` CLI +
//! real Btrfs loop pool + separate `ext4` `meta/` + `TreeStore` + `NamespaceDriver` + `aos-guest`
//! over a `0600` Unix Domain Socket).
//!
//! Exercises the complete Phase 1 production stack inside `wsl -d Forkloom-Dev`:
//! 1. `aos version --json` (`NegotiateVersion` over `0600` UDS; zero TCP sockets).
//! 2. `aos frame import` (real rootfs tar with static `aos-guest` + `busybox` + `seccomp-probe`
//!    -> `openat2` confined unpack -> sealed `BTRFS_SUBVOL_RDONLY` subvolume + `fsync_subvolume`
//!    -> committed in `ext4` `forkloom.redb`).
//! 3. `aos world create --driver namespace` (O(1) writable Btrfs snapshot `pool/worlds/w-<id>` +
//!    `NamespaceDriver` `clone3(CLONE_INTO_CGROUP | CLONE_NEW*)` + `seccomp-bpf` + `aos-guest`).
//! 4. `aos world exec` running `/usr/bin/seccomp-probe` inside the Btrfs sandbox:
//!    verifies `FICLONE -> EOPNOTSUPP (95)`, `unshare(CLONE_NEWUSER) -> EPERM (1)`,
//!    `mount -> EPERM (1)`, `io_uring_setup -> EPERM (1)`, and `pthread_create -> 0:12345`.
//! 5. `aos world exec` mutating `/workspace/app.txt` and creating `/workspace/added.txt`.
//! 6. `aos world checkpoint --timeline main` (host cgroup freeze + `syncfs` -> O(1) read-only
//!    Btrfs snapshot -> **unfreeze** -> T2 commit with `disk_clean=true`).
//! 7. Post-checkpoint `aos world exec` verifying the world resumed after `unfreeze()` and continues
//!    executing commands cleanly.
//! 8. `aos frame patch` computing a real Btrfs tree diff through `Untrusted<RawPatchBundle>` ->
//!    `PatchPathValidator` and returning the verified unified diff.
//! 9. `aos world destroy` (`cgroup.kill` -> 0 surviving processes, writable Btrfs subvolume removed).
//! 10. Crash/restart recovery: spawns a second world with a double-forked background daemon, kills
//!     `agentd`, restarts `agentd --backend production`, and verifies R2 kills the stale epoch
//!     cgroup (`0` surviving processes) & removes the stale world subvolume, R5 marks the world
//!     `Lost`, R6 finds `0` orphans, and replaying `aos world exec --request-id ...` returns
//!     explicit `ERROR_CODE_OUTCOME_UNKNOWN`.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

#[path = "linux_cold_fork_e2e/changes.rs"]
mod changes;
#[path = "linux_cold_fork_e2e/container.rs"]
mod container;
#[path = "linux_cold_fork_e2e/disk.rs"]
mod disk;
#[path = "linux_cold_fork_e2e/egress.rs"]
mod egress;
#[path = "linux_cold_fork_e2e/files.rs"]
mod files;
#[path = "linux_cold_fork_e2e/layers.rs"]
mod layers;
#[path = "linux_cold_fork_e2e/merge.rs"]
mod merge;
#[path = "linux_cold_fork_e2e/net.rs"]
mod net;
#[path = "linux_cold_fork_e2e/owners.rs"]
mod owners;
mod unpack_support;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_ROOTFS_STAGE: &str = "/var/lib/forkloom/guest-image/rootfs-stage";

struct E2eHarness {
    base_dir: PathBuf,
    img_path: PathBuf,
    pool_dir: PathBuf,
    /// The file system of the pool.
    pool_fs: String,
    meta_dir: PathBuf,
    tmpfs_dir: PathBuf,
    cgroup_root: PathBuf,
    sock_path: PathBuf,
    mounted: bool,
    daemon: Option<Child>,
    /// A sized tmpfs is mounted at `tmpfs_dir` ([`E2eHarness::mount_volatile`]).
    volatile_mounted: bool,
    /// `--world-memory-max-mib`.
    world_memory_max_mib: &'static str,
    /// Command and arguments that run `agentd` (appended after them); empty: run it directly.
    agentd_wrapper: Vec<String>,
    /// `agentd` finds its own cgroup root (`--container-cgroup`).
    in_container: bool,
}

impl E2eHarness {
    /// With a pool on Btrfs, or on what `FORKLOOM_E2E_POOL` names (`xfs`, `ext4`).
    fn new() -> Option<Self> {
        Self::with_pool(&std::env::var("FORKLOOM_E2E_POOL").unwrap_or("btrfs".to_owned()))
    }

    fn with_pool(pool_fs: &str) -> Option<Self> {
        if !Path::new(DEFAULT_ROOTFS_STAGE).is_dir()
            || !Path::new("/sys/fs/cgroup/cgroup.controllers").exists()
        {
            eprintln!("skipping live E2E test: rootfs-stage or cgroup v2 unavailable");
            return None;
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base_dir = PathBuf::from(format!(
            "/var/lib/forkloom/phase1-e2e-test/run-{}-{nanos}",
            std::process::id()
        ));
        let img_path = base_dir.join("pool.img");
        let pool_dir = base_dir.join("pool");
        let meta_dir = base_dir.join("meta");
        let tmpfs_dir = base_dir.join("volatile");
        let cgroup_root = PathBuf::from(format!(
            "/sys/fs/cgroup/forkloom.slice/e2e-{}-{nanos}",
            std::process::id()
        ));
        let sock_path = base_dir.join("run/agentd.sock");

        fs::create_dir_all(&pool_dir).unwrap();
        fs::create_dir_all(&meta_dir).unwrap();
        fs::create_dir_all(&tmpfs_dir).unwrap();
        fs::create_dir_all(&cgroup_root).unwrap();

        // Format and mount a 2 GiB loop pool (separate from ext4 meta_dir!); each
        // Firecracker snapshot frame holds the guest's whole memory (256 MiB here).
        let f = fs::File::create(&img_path).unwrap();
        f.set_len(2048 * 1024 * 1024).unwrap();
        drop(f);

        // ext4 has places for a fixed number of files; one test makes many small ones.
        let options: &[&str] = match pool_fs {
            "ext4" => &[
                "-F",
                "-q",
                "-i",
                "4096",
                "-O",
                "quota,project",
                "-E",
                "quotatype=prjquota",
            ],
            _ => &["-f", "-q"],
        };
        let mkfs = Command::new(format!("mkfs.{pool_fs}"))
            .args(options)
            .arg(&img_path)
            .status()
            .expect("mkfs");
        assert!(mkfs.success(), "mkfs.{pool_fs} failed");

        let options = match pool_fs {
            "btrfs" => "loop,noatime",
            _ => "loop,noatime,prjquota",
        };
        let mount = Command::new("mount")
            .args(["-o", options])
            .arg(&img_path)
            .arg(&pool_dir)
            .status()
            .expect("mount the loop pool");
        assert!(mount.success(), "mounting the loop pool failed");

        Some(Self {
            base_dir,
            img_path,
            pool_dir,
            pool_fs: pool_fs.to_owned(),
            meta_dir,
            tmpfs_dir,
            cgroup_root,
            sock_path,
            mounted: true,
            daemon: None,
            volatile_mounted: false,
            world_memory_max_mib: "512",
            agentd_wrapper: Vec::new(),
            in_container: false,
        })
    }

    /// What a container needs besides for `agentd` and worlds, in MiB.
    fn layer_workers_mib(&self) -> u64 {
        if self.pool_fs == "btrfs" { 0 } else { 448 }
    }

    /// Mount a sized tmpfs at `--tmpfs-dir` as the operator does (R-016 design §六), which turns
    /// Volatile checkpoints on. Without it `--tmpfs-dir` is a plain directory: Volatile is off and
    /// agentd runs on.
    fn mount_volatile(&mut self, mib: u64) {
        let opts = format!("size={mib}m,mode=0700,nosuid,nodev,noexec");
        let st = Command::new("mount")
            .args(["-t", "tmpfs", "-o", &opts, "tmpfs"])
            .arg(&self.tmpfs_dir)
            .status()
            .unwrap();
        assert!(st.success(), "mount the tmpfs");
        self.volatile_mounted = true;
    }

    fn volatile_cgroup(&self) -> PathBuf {
        self.cgroup_root
            .join(aos_sandbox::firecracker::VOLATILE_CGROUP)
    }

    /// `agentd_bin`, under [`Self::agentd_wrapper`] if one is set.
    fn agentd_command(&self, agentd_bin: &Path) -> Command {
        let Some((wrapper, args)) = self.agentd_wrapper.split_first() else {
            return Command::new(agentd_bin);
        };
        let mut cmd = Command::new(wrapper);
        cmd.args(args).arg(agentd_bin);
        cmd
    }

    /// Per-harness host lock, so parallel tests do not contend for `/run/forkloom/host.lock`.
    fn host_lock(&self) -> PathBuf {
        self.base_dir.join("run/host.lock")
    }

    fn start_agentd(&mut self, agentd_bin: &Path) {
        self.start_agentd_with(agentd_bin, &[]);
    }

    /// `agentd` as [`Self::start_agentd_with`] starts it.
    fn production_command(&self, agentd_bin: &Path, extra_args: &[&str]) -> Command {
        // Notice: we do NOT pass `--allow-same-fs` or `--allow-non-btrfs` because `meta_dir` is on
        // ext4 and `pool_dir` is a mounted file system of its own!
        let mut cmd = self.agentd_command(agentd_bin);
        cmd.arg("--backend")
            .arg("production")
            .arg("--socket")
            .arg(&self.sock_path)
            .arg("--meta-dir")
            .arg(&self.meta_dir)
            .arg("--pool-dir")
            .arg(&self.pool_dir)
            .arg("--tmpfs-dir")
            .arg(&self.tmpfs_dir)
            .args((!self.in_container).then_some("--cgroup-root"))
            .args((!self.in_container).then_some(&self.cgroup_root))
            .arg("--host-lock")
            .arg(self.host_lock())
            .arg("--fc-jail-root")
            .arg(self.base_dir.join("run/jail"))
            .arg("--unpack-worker-bin")
            .arg(unpack_support::worker_bin())
            .arg("--ballast-mib")
            .arg("32")
            .arg("--world-memory-max-mib")
            .arg(self.world_memory_max_mib)
            .arg("--world-pids-max")
            .arg("256")
            .args(extra_args);
        cmd
    }

    fn start_agentd_with(&mut self, agentd_bin: &Path, extra_args: &[&str]) {
        self.stop_agentd();
        let log_path = self.base_dir.join("agentd.log");
        let log_file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .unwrap();
        let err_file = log_file.try_clone().unwrap();

        let child = self
            .production_command(agentd_bin, extra_args)
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(err_file))
            .spawn()
            .expect("spawn agentd");
        self.daemon = Some(child);

        for _ in 0..100 {
            if self.sock_path.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let log = fs::read_to_string(&log_path).unwrap_or_default();
        panic!("agentd did not bind socket {:?}:\n{log}", self.sock_path);
    }

    fn stop_agentd(&mut self) {
        if let Some(mut child) = self.daemon.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_file(&self.sock_path);
    }
}

impl Drop for E2eHarness {
    fn drop(&mut self) {
        self.stop_agentd();
        // A killed agentd leaves its Firecracker jail tmpfs mounted (the next start's R2 would
        // remove it); after the cgroups below are empty nothing holds it.
        // Thaw every level, kill the tree and wait for `populated 0`, and only then remove the
        // cgroups: an rmdir right after `cgroup.kill` can find them still populated.
        let jail = self.base_dir.join("run/jail");
        if self.cgroup_root.exists() {
            thaw_cgroup_tree(&self.cgroup_root);
            let cleaned = aos_sandbox::cgroup_wait::kill_cgroup_and_wait(
                &self.cgroup_root,
                Duration::from_secs(10),
            )
            .and_then(|()| aos_sandbox::cgroup_wait::remove_cgroup_tree(&self.cgroup_root));
            if let Err(e) = cleaned {
                eprintln!("e2e cleanup: cgroup {:?}: {e}", self.cgroup_root);
            }
        }
        if let Err(e) = aos_sandbox::jail_mounts::remove_jail_root(&jail) {
            eprintln!("e2e cleanup: jail root {jail:?}: {e}");
        }
        if self.volatile_mounted {
            let umounted = Command::new("umount")
                .arg(&self.tmpfs_dir)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !umounted {
                let _ = Command::new("umount")
                    .arg("-l")
                    .arg(&self.tmpfs_dir)
                    .status();
            }
            self.volatile_mounted = false;
        }
        if self.mounted {
            for _ in 0..10 {
                if Command::new("umount")
                    .arg(&self.pool_dir)
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
                {
                    self.mounted = false;
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            if self.mounted {
                let _ = Command::new("umount").args(["-l"]).arg(&self.pool_dir).status();
                self.mounted = false;
            }
        }
        let _ = fs::remove_file(&self.img_path);
        let _ = fs::remove_dir_all(&self.base_dir);
        if let Some(parent) = self.base_dir.parent() {
            let _ = fs::remove_dir(parent);
        }
    }
}

/// Write `cgroup.freeze=0` into `cg` and every cgroup below it: each level has its own flag.
fn thaw_cgroup_tree(cg: &Path) {
    let _ = fs::write(cg.join("cgroup.freeze"), b"0");
    if let Ok(entries) = fs::read_dir(cg) {
        for e in entries.flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                thaw_cgroup_tree(&e.path());
            }
        }
    }
}

fn build_static_seccomp_probe(dst_path: &Path) {
    let src_path = dst_path.with_extension("c");
    let c_code = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include <unistd.h>

static void *thread_fn(void *arg) {
    *(int *)arg = 12345;
    return NULL;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--spawn-daemon") == 0) {
        pid_t p = fork();
        if (p < 0) return 20;
        if (p == 0) {
            setsid();
            pid_t p2 = fork();
            if (p2 > 0) _exit(0);
            if (p2 == 0) {
                for (int fd = 0; fd < 64; fd++) close(fd);
                pause();
                _exit(0);
            }
            _exit(21);
        }
        printf("DAEMON_SPAWNED\n");
        fflush(stdout);
        return 0;
    }

    int fd = open("/tmp/probe.tmp", O_CREAT | O_RDWR, 0600);
    if (fd < 0) return 10;
    errno = 0;
    int rc_ficlone = ioctl(fd, 0x40049409UL, fd);
    int err_ficlone = errno;
    close(fd);

    errno = 0;
    int rc_unshare = unshare(CLONE_NEWUSER);
    int err_unshare = errno;

    errno = 0;
    int rc_mount = mount("none", "/tmp", "tmpfs", 0, NULL);
    int err_mount = errno;

    errno = 0;
    long rc_uring = syscall(425, 1, NULL);
    int err_uring = errno;

    int thread_val = 0;
    pthread_t tid;
    int rc_thread = pthread_create(&tid, NULL, thread_fn, &thread_val);
    if (rc_thread == 0) pthread_join(tid, NULL);

    printf("ficlone=%d:%d unshare=%d:%d mount=%d:%d uring=%ld:%d thread=%d:%d\n",
           rc_ficlone, err_ficlone,
           rc_unshare, err_unshare,
           rc_mount, err_mount,
           rc_uring, err_uring,
           rc_thread, thread_val);
    return 0;
}
"#;
    fs::write(&src_path, c_code).unwrap();
    let status = Command::new("gcc")
        .args(["-static", "-O2", "-pthread"])
        .arg(&src_path)
        .arg("-o")
        .arg(dst_path)
        .status()
        .expect("gcc -static seccomp-probe");
    let _ = fs::remove_file(&src_path);
    assert!(status.success(), "gcc -static seccomp-probe failed");
}

fn prepare_clean_rootfs_tar(base_dir: &Path) -> PathBuf {
    let stage_src = Path::new(DEFAULT_ROOTFS_STAGE);
    let stage_copy = base_dir.join("rootfs-prep");
    for d in ["bin", "sbin", "usr/bin", "proc", "sys", "dev", "tmp", "etc", "workspace"] {
        fs::create_dir_all(stage_copy.join(d)).unwrap();
    }

    // Copy static musl `aos-guest` (/sbin/init) and static `busybox` (/bin/busybox)
    fs::copy(stage_src.join("sbin/init"), stage_copy.join("sbin/init")).unwrap();
    fs::set_permissions(
        stage_copy.join("sbin/init"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::copy(
        stage_src.join("bin/busybox"),
        stage_copy.join("bin/busybox"),
    )
    .unwrap();
    fs::set_permissions(
        stage_copy.join("bin/busybox"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();

    // Use strictly relative symlinks inside the rootfs so zero-trust PatchPathValidator
    // verifies every link stays confined inside the rootfs tree!
    for applet in ["sh", "cat", "echo", "ls", "grep", "hostname", "mkdir", "rm"] {
        std::os::unix::fs::symlink("busybox", stage_copy.join("bin").join(applet)).unwrap();
    }
    std::os::unix::fs::symlink("../../sbin/init", stage_copy.join("usr/bin/aos-guest")).unwrap();

    build_static_seccomp_probe(&stage_copy.join("usr/bin/seccomp-probe"));
    fs::write(stage_copy.join("workspace/app.txt"), b"initial-v1\n").unwrap();

    let tar_path = base_dir.join("rootfs.tar");
    let tar_st = Command::new("tar")
        .args(["--format=ustar", "-cf"])
        .arg(&tar_path)
        .arg("-C")
        .arg(&stage_copy)
        .arg(".")
        .status()
        .expect("tar rootfs");
    assert!(tar_st.success(), "tar rootfs failed");
    tar_path
}

fn run_aos(aos_bin: &Path, sock: &Path, args: &[&str]) -> (bool, String, String) {
    run_aos_as("e2e", aos_bin, sock, args)
}

fn run_aos_as(
    owner: &str,
    aos_bin: &Path,
    sock: &Path,
    args: &[&str],
) -> (bool, String, String) {
    let out = Command::new(aos_bin)
        .arg("--socket")
        .arg(sock)
        .arg("--owner")
        .arg(owner)
        .args(args)
        .output()
        .expect("run aos CLI");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn build_aos() -> PathBuf {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let st = Command::new("cargo")
        .args(["build", "-p", "aos-cli"])
        .current_dir(&workspace_root)
        .status()
        .expect("cargo build -p aos-cli");
    assert!(st.success(), "building aos-cli failed");
    let aos_bin = workspace_root.join("target/debug/aos");
    assert!(aos_bin.is_file(), "aos binary not found at {:?}", aos_bin);
    aos_bin
}

/// Start `agentd`, import the rootfs and return `(aos binary, base frame id)`.
fn start_with_base_frame(h: &mut E2eHarness) -> (PathBuf, String) {
    let aos = build_aos();
    let tar_path = prepare_clean_rootfs_tar(&h.base_dir);
    h.start_agentd(&PathBuf::from(env!("CARGO_BIN_EXE_agentd")));
    let (ok, out, err) = run_aos(
        &aos,
        &h.sock_path,
        &["--json", "frame", "import", tar_path.to_str().unwrap()],
    );
    assert!(ok, "aos frame import failed: {err}");
    let json: serde_json::Value = serde_json::from_str(&out).unwrap();
    (aos, json["frame_id"].as_str().unwrap().to_owned())
}

/// Create a world and return `(world id, fencing token)`.
fn create_world(aos: &Path, h: &E2eHarness, base: &str, lease_ttl_ms: &str) -> (String, String) {
    let (ok, out, err) = run_aos(
        aos,
        &h.sock_path,
        &["--json", "world", "create", "--base", base, "--lease-ttl-ms", lease_ttl_ms],
    );
    assert!(ok, "aos world create failed: {err}");
    let json: serde_json::Value = serde_json::from_str(&out).unwrap();
    (
        json["world_id"].as_str().unwrap().to_owned(),
        json["fencing_token"].as_u64().unwrap().to_string(),
    )
}

fn spawn_exec(aos: &Path, h: &E2eHarness, wid: &str, fence: &str, script: &str) -> Child {
    Command::new(aos)
        .arg("--socket")
        .arg(&h.sock_path)
        .args(["--owner", "e2e", "world", "exec", wid, "--fence", fence])
        .args(["--timeout-ms", "30000", "--", "/bin/sh", "-c", script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn aos world exec")
}

fn wait_until(what: &str, secs: u64, mut cond: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(secs);
    while !cond() {
        assert!(std::time::Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A number of a cgroup's `memory.stat`. Linux before 5.18 says what `kernel` is made of, not its sum.
fn stat_of(stat: &str, name: &str) -> u64 {
    let find = |name: &str| {
        let mut lines = stat.lines().filter_map(|l| l.split_once(' '));
        lines
            .find(|l| l.0 == name)
            .map(|l| l.1.parse::<u64>().unwrap())
    };
    let parts = ["kernel_stack", "pagetables", "percpu", "slab"];
    match find(name) {
        None if name == "kernel" => parts.iter().filter_map(|n| find(n)).sum(),
        n => n.unwrap(),
    }
}

/// One production agentd per host (R-012 design §4.4, C14/N8): a second instance on another
/// pool is refused before it opens its pool or runs any recovery.
#[test]
fn live_a_second_agentd_on_the_host_lock_is_refused_before_touching_its_pool() {
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    let agentd = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    h.start_agentd(&agentd);

    let other = h.base_dir.join("other");
    let out = Command::new(&agentd)
        .args(["--backend", "production", "--allow-same-fs", "--allow-non-btrfs"])
        .arg("--socket")
        .arg(other.join("run/agentd.sock"))
        .arg("--meta-dir")
        .arg(other.join("meta"))
        .arg("--pool-dir")
        .arg(other.join("pool"))
        .arg("--tmpfs-dir")
        .arg(other.join("volatile"))
        .arg("--cgroup-root")
        .arg(&h.cgroup_root)
        .arg("--host-lock")
        .arg(h.host_lock())
        .output()
        .expect("spawn second agentd");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "the second agentd must exit");
    assert!(stderr.contains("another agentd on this host"), "{stderr}");
    assert!(!other.join("pool").exists(), "it must not have opened its pool");
    assert!(!other.join("meta").exists(), "it must not have opened its metadata");
    assert!(h.sock_path.exists(), "the first agentd keeps serving");
}

/// A real image, pulled with `skopeo copy docker://alpine:3.20 oci:<dir>:3.20`, goes through
/// `aos frame import-oci` and runs: alpine has no usable `/sbin/init` mountpoint, so this also
/// covers the host agent mounted in the sandbox's own `/dev` tmpfs.
#[test]
fn live_oci_alpine_imports_runs_checkpoints_and_exports_a_patch() {
    let Some(layout) = std::env::var_os("FORKLOOM_OCI_ALPINE_DIR") else {
        eprintln!("skipping live OCI E2E: FORKLOOM_OCI_ALPINE_DIR is not set");
        return;
    };
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    let aos = build_aos();
    let agent = Path::new(DEFAULT_ROOTFS_STAGE).join("sbin/init");
    h.start_agentd_with(
        &PathBuf::from(env!("CARGO_BIN_EXE_agentd")),
        &["--guest-agent-host-bin", agent.to_str().unwrap()],
    );
    let layout = layout.to_str().unwrap().to_owned();
    let (ok, out, err) = run_aos(
        &aos,
        &h.sock_path,
        &["--json", "frame", "import-oci", &layout, "--timeline", "alpine"],
    );
    assert!(ok, "aos frame import-oci failed: {err}");
    let imported: serde_json::Value = serde_json::from_str(&out).unwrap();
    let base = imported["frame_id"].as_str().unwrap().to_owned();
    assert!(imported["manifest_digest"].as_str().unwrap().starts_with("sha256:"));
    assert_eq!(imported["image_config"]["cmd"][0], "/bin/sh");

    let (wid, fence) = create_world(&aos, &h, &base, "600000");
    let (ok, out, err) = run_aos(
        &aos,
        &h.sock_path,
        &[
            "world", "exec", &wid, "--fence", &fence, "--", "/bin/sh", "-c",
            "grep -q Alpine /etc/os-release && echo ALPINE; id -u; stat -c %A /tmp; readlink /bin/sh; \
             echo hi > /root/new.txt",
        ],
    );
    assert!(ok, "exec in the alpine world failed: {err}");
    for want in ["ALPINE", "\n0\n", "drwxrwxrwt", "/bin/busybox"] {
        assert!(out.contains(want), "missing {want:?} in {out:?}");
    }

    let (ok, out, err) = run_aos(
        &aos,
        &h.sock_path,
        &["--json", "world", "checkpoint", &wid, "--fence", &fence, "--timeline", "alpine-work"],
    );
    assert!(ok, "checkpoint of the alpine world failed: {err}");
    let cp: serde_json::Value = serde_json::from_str(&out).unwrap();
    let cp_fid = cp["frame_id"].as_str().unwrap().to_owned();
    let (ok, patch, err) = run_aos(&aos, &h.sock_path, &["frame", "patch", &cp_fid, "--base", &base]);
    assert!(ok, "patch against the OCI base failed: {err}");
    assert!(patch.contains("root/new.txt"), "{patch}");
    let (ok, _, err) = run_aos(&aos, &h.sock_path, &["world", "destroy", &wid, "--fence", &fence]);
    assert!(ok, "destroy failed: {err}");
}

/// A multi-layer usrmerge image (`skopeo copy docker://python:3.12-slim oci:<dir>:3.12-slim`)
/// in `FORKLOOM_OCI_PYTHON_DIR`: its interpreter must run in a world.
#[test]
fn live_oci_python_slim_runs_its_interpreter() {
    let Some(layout) = std::env::var_os("FORKLOOM_OCI_PYTHON_DIR") else {
        eprintln!("skipping live OCI python E2E: FORKLOOM_OCI_PYTHON_DIR is not set");
        return;
    };
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    let aos = build_aos();
    let agent = Path::new(DEFAULT_ROOTFS_STAGE).join("sbin/init");
    h.start_agentd_with(
        &PathBuf::from(env!("CARGO_BIN_EXE_agentd")),
        &["--guest-agent-host-bin", agent.to_str().unwrap()],
    );
    let (ok, out, err) = run_aos(
        &aos,
        &h.sock_path,
        &["--json", "frame", "import-oci", layout.to_str().unwrap()],
    );
    assert!(ok, "aos frame import-oci failed: {err}");
    let imported: serde_json::Value = serde_json::from_str(&out).unwrap();
    let base = imported["frame_id"].as_str().unwrap().to_owned();
    let (wid, fence) = create_world(&aos, &h, &base, "600000");
    let (ok, out, err) = run_aos(
        &aos,
        &h.sock_path,
        &[
            "world", "exec", &wid, "--fence", &fence, "--", "/usr/local/bin/python3", "-c",
            "import os, sqlite3; print(6 * 7, os.readlink('/bin'), sqlite3.sqlite_version_info[0])",
        ],
    );
    assert!(ok, "python in the world failed: {err}");
    assert!(out.contains("42 usr/bin 3"), "{out:?}");
    let (ok, _, err) = run_aos(&aos, &h.sock_path, &["world", "destroy", &wid, "--fence", &fence]);
    assert!(ok, "destroy failed: {err}");
}

#[test]
fn live_expired_world_lease_is_reaped_but_not_during_an_inflight_exec() {
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    let (aos, base) = start_with_base_frame(&mut h);
    let epoch = h.cgroup_root.join("epoch-1");
    let cg = |w: &str| epoch.join(format!("w-{w}"));
    let subvol = |h: &E2eHarness, w: &str| h.pool_dir.join("worlds").join(format!("w-{w}"));

    let (idle, _) = create_world(&aos, &h, &base, "1500");
    let (busy, busy_fence) = create_world(&aos, &h, &base, "1500");
    let (kept, kept_fence) = create_world(&aos, &h, &base, "600000");
    let exec = spawn_exec(&aos, &h, &busy, &busy_fence, "sleep 6; echo finished");

    wait_until("idle world reaped", 5, || {
        !cg(&idle).exists() && !subvol(&h, &idle).exists()
    });
    let (ok, out, _) = run_aos(&aos, &h.sock_path, &["--json", "world", "get", &idle]);
    assert!(ok && out.contains("LeaseExpired"), "idle world tombstone: {out}");
    assert!(cg(&busy).exists(), "a world with an in-flight Exec must not be reaped");

    let res = exec.wait_with_output().unwrap();
    assert!(
        res.status.success() && String::from_utf8_lossy(&res.stdout).contains("finished"),
        "in-flight Exec must run to completion: {res:?}"
    );
    wait_until("busy world reaped after its Exec", 5, || {
        !cg(&busy).exists() && !subvol(&h, &busy).exists()
    });

    // A detached process is not an in-flight Exec: it goes down with its world's lease.
    let (svc, svc_fence) = create_world(&aos, &h, &base, "1500");
    let (ok, _, err) = run_aos(
        &aos,
        &h.sock_path,
        &["world", "exec", &svc, "--fence", &svc_fence, "--detach", "--", "/bin/sh", "-c", "sleep 300"],
    );
    assert!(ok, "detached exec failed: {err}");
    let pid = fs::read_to_string(cg(&svc).join("detached/cgroup.procs")).unwrap();
    assert!(!pid.trim().is_empty(), "detached process must be running");
    wait_until("world with detached process reaped", 5, || !cg(&svc).exists());
    assert!(!Path::new("/proc").join(pid.trim()).exists());

    // A live lease is untouched.
    let (ok, _, err) = run_aos(
        &aos,
        &h.sock_path,
        &["world", "exec", &kept, "--fence", &kept_fence, "--", "/bin/sh", "-c", ":"],
    );
    assert!(ok, "world with a live lease must stay usable: {err}");
}

#[test]
fn live_destroy_interrupts_inflight_exec_without_blocking_other_worlds() {
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    let (aos, base) = start_with_base_frame(&mut h);
    let (wid, fence) = create_world(&aos, &h, &base, "600000");
    let (other, other_fence) = create_world(&aos, &h, &base, "600000");
    let cg = h.cgroup_root.join("epoch-1").join(format!("w-{wid}"));
    let exec = spawn_exec(&aos, &h, &wid, &fence, "sleep 20");
    wait_until("exec running", 5, || {
        fs::read_to_string(cg.join("exec/cgroup.procs")).is_ok_and(|p| !p.is_empty())
    });

    let start = std::time::Instant::now();
    let destroy = Command::new(&aos)
        .arg("--socket")
        .arg(&h.sock_path)
        .args(["--owner", "e2e", "world", "destroy", &wid, "--fence", &fence])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let (ok, _, err) = run_aos(
        &aos,
        &h.sock_path,
        &["world", "exec", &other, "--fence", &other_fence, "--", "/bin/sh", "-c", ":"],
    );
    assert!(ok, "other world failed: {err}");
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "destroying one world blocked another for {:?}",
        start.elapsed()
    );
    assert!(destroy.wait_with_output().unwrap().status.success());
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "destroy waited {:?} for the in-flight Exec",
        start.elapsed()
    );
    assert!(!cg.exists());
    assert!(!exec.wait_with_output().unwrap().status.success());
}

#[test]
fn live_gc_reclaims_only_frames_whose_deletion_was_requested_and_is_unheld() {
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    let (aos, untouched) = start_with_base_frame(&mut h);
    let tar = h.base_dir.join("gc.tar");
    let import = |h: &E2eHarness| {
        let (ok, out, err) = run_aos(
            &aos,
            &h.sock_path,
            &["--json", "frame", "import", tar.to_str().unwrap()],
        );
        assert!(ok, "aos frame import failed: {err}");
        let json: serde_json::Value = serde_json::from_str(&out).unwrap();
        json["frame_id"].as_str().unwrap().to_owned()
    };
    let src = h.base_dir.join("gc-src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("f"), b"x").unwrap();
    let st = Command::new("tar")
        .args(["--format=ustar", "-cf"])
        .arg(&tar)
        .arg("-C")
        .arg(&src)
        .arg(".")
        .status()
        .unwrap();
    assert!(st.success());

    let (expiring, pinned, based) = (import(&h), import(&h), import(&h));
    let aos_ok = |h: &E2eHarness, args: &[&str]| {
        let (ok, out, err) = run_aos(&aos, &h.sock_path, args);
        assert!(ok, "aos {args:?} failed: {err}");
        out
    };
    aos_ok(&h, &["frame", "pin", &expiring, "--pin-id", "p", "--ttl-ms", "1500"]);
    aos_ok(&h, &["frame", "pin", &pinned, "--pin-id", "p", "--ttl-ms", "600000"]);
    // Expired pin, but nobody asked for this frame to be deleted.
    aos_ok(&h, &["frame", "pin", &based, "--pin-id", "p", "--ttl-ms", "1"]);
    for f in [&expiring, &pinned] {
        aos_ok(&h, &["frame", "delete", f]);
    }
    let objects = h.pool_dir.join("objects");
    let on_disk = |f: &str| {
        fs::read_dir(&objects)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().contains(f))
    };
    for f in [&untouched, &expiring, &pinned, &based] {
        assert!(on_disk(f), "frame {f} must still be on disk");
    }

    wait_until("frame reclaimed after its last pin expired", 60, || !on_disk(&expiring));
    let (ok, _, _) = run_aos(&aos, &h.sock_path, &["frame", "get", &expiring]);
    assert!(!ok, "a reclaimed frame must not be listed any more");
    for f in [&untouched, &pinned, &based] {
        assert!(on_disk(f), "frame {f} must survive GC");
        aos_ok(&h, &["frame", "get", f]);
    }
}

#[test]
fn live_quarantined_btrfs_orphans_are_purged_only_after_their_grace_period() {
    use agentd::backend::ProductionRecoveryHooks;
    use aos_meta::{Clock, ManualClock, MetaConfig, MetaEngine};
    use aos_store::{TreeStore, TreeStoreConfig};
    use std::sync::Arc;

    let Some(h) = E2eHarness::with_pool("btrfs") else {
        return;
    };
    let clock = Arc::new(ManualClock::new(1_760_000_000_000));
    let open = || {
        let store = TreeStore::open(TreeStoreConfig::new(&h.pool_dir).with_ballast_bytes(1 << 20));
        let store = store.unwrap();
        let hooks = ProductionRecoveryHooks::new(store, &h.cgroup_root);
        let mut cfg = MetaConfig::new(&h.meta_dir, &h.pool_dir);
        cfg.max_small_pool_orphans = 10;
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
        let boot = aos_types::BootId::parse(boot.trim()).unwrap();
        MetaEngine::open_and_recover(cfg, boot, Box::new(hooks), clock.clone()).unwrap()
    };
    drop(open());

    let objects = h.pool_dir.join("objects");
    let btrfs = |args: &[&str], path: &Path| {
        let st = Command::new("btrfs").args(args).arg(path).stdout(Stdio::null()).status();
        assert!(st.unwrap().success(), "btrfs {args:?}");
    };
    for (name, sealed) in [("orphan-rw", false), ("orphan-ro", true)] {
        let sv = objects.join(name);
        btrfs(&["subvolume", "create"], &sv);
        fs::write(sv.join("f"), b"x").unwrap();
        if sealed {
            let st = Command::new("btrfs")
                .args(["property", "set", "-ts"])
                .arg(&sv)
                .args(["ro", "true"])
                .status();
            assert!(st.unwrap().success());
        }
    }
    fs::create_dir_all(objects.join("orphan-dir/sub")).unwrap();
    fs::write(objects.join("orphan-file"), b"x").unwrap();
    let outside = h.base_dir.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("precious"), b"x").unwrap();
    std::os::unix::fs::symlink(&outside, objects.join("orphan-link")).unwrap();

    let (mut e, summary) = open();
    assert_eq!(summary.orphans_quarantined, 5);
    let quarantined = || {
        let q = h.pool_dir.join("quarantine");
        fs::read_dir(q)
            .unwrap()
            .flatten()
            .flat_map(|d| fs::read_dir(d.path()).unwrap().flatten().collect::<Vec<_>>())
            .count()
    };
    assert_eq!(quarantined(), 5);
    let ro = Command::new("btrfs")
        .args(["property", "get", "-ts"])
        .arg(h.pool_dir.join("quarantine/epoch-2/orphan-ro"))
        .arg("ro")
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&ro.stdout).trim(), "ro=true", "stays sealed");

    clock.advance(e.config().quarantine_grace_ms - 1);
    assert_eq!(e.collect_garbage(clock.now_ms()).unwrap().quarantine_purged, 0);
    assert_eq!(quarantined(), 5);
    clock.advance(1);
    let gc = e.collect_garbage(clock.now_ms()).unwrap();
    assert_eq!((gc.quarantine_purged, gc.failures), (5, vec![]));
    assert_eq!(quarantined(), 0);
    assert!(outside.join("precious").exists(), "a quarantined symlink must not be followed");
}

#[test]
fn live_linux_btrfs_namespace_agentd_and_aos_cli_cold_fork_e2e() {
    let Some(mut h) = E2eHarness::new() else {
        return;
    };

    let agentd_bin = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    let aos_bin = build_aos();

    let tar_path = prepare_clean_rootfs_tar(&h.base_dir);
    h.start_agentd(&agentd_bin);

    // Verify 0700 parent dir and 0600 socket permissions
    let dir_mode = fs::symlink_metadata(h.sock_path.parent().unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let sock_mode = fs::symlink_metadata(&h.sock_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700);
    assert_eq!(sock_mode, 0o600);

    // 1. aos version --json
    let (ok, ver_out, ver_err) = run_aos(&aos_bin, &h.sock_path, &["--json", "version"]);
    assert!(ok, "aos version failed: {ver_err}");
    let ver_json: serde_json::Value = serde_json::from_str(&ver_out).unwrap();
    assert_eq!(ver_json["api_major"], 1);
    assert_eq!(ver_json["daemon_epoch"], 1);

    // 2. aos frame import (real tar -> openat2 -> Btrfs RO subvol -> redb commit)
    let (ok, imp_out, imp_err) = run_aos(
        &aos_bin,
        &h.sock_path,
        &[
            "--json",
            "frame",
            "import",
            tar_path.to_str().unwrap(),
            "--label",
            "suite=phase1-e2e",
        ],
    );
    assert!(ok, "aos frame import failed: {imp_err}");
    let imp_json: serde_json::Value = serde_json::from_str(&imp_out).unwrap();
    let base_fid = imp_json["frame_id"].as_str().unwrap().to_owned();
    assert_eq!(imp_json["disk_clean"], true);
    let base_subvol = h.pool_dir.join("objects").join(format!("f-{base_fid}-subvol"));
    assert!(base_subvol.is_dir(), "Btrfs base subvolume must exist");

    // 3. aos world create --base <base_fid> --driver namespace
    let (ok, cw_out, cw_err) = run_aos(
        &aos_bin,
        &h.sock_path,
        &["--json", "world", "create", "--base", &base_fid, "--driver", "namespace"],
    );
    assert!(ok, "aos world create failed: {cw_err}");
    let cw_json: serde_json::Value = serde_json::from_str(&cw_out).unwrap();
    let wid = cw_json["world_id"].as_str().unwrap().to_owned();
    let fence = cw_json["fencing_token"].as_u64().unwrap().to_string();

    // 4. aos world exec: run static seccomp-probe inside live Btrfs + NamespaceDriver sandbox!
    let (ok, probe_out, probe_err) = run_aos(
        &aos_bin,
        &h.sock_path,
        &["world", "exec", &wid, "--fence", &fence, "--", "/usr/bin/seccomp-probe"],
    );
    assert!(ok, "seccomp-probe failed: {probe_err}");
    assert!(
        probe_out.contains("ficlone=-1:95"),
        "expected BTRFS_IOCTL_MAGIC FICLONE -> EOPNOTSUPP (95), got: {probe_out}"
    );
    assert!(
        probe_out.contains("unshare=-1:1"),
        "expected unshare(CLONE_NEWUSER) -> EPERM (1), got: {probe_out}"
    );
    assert!(
        probe_out.contains("mount=-1:1") && probe_out.contains("uring=-1:1"),
        "expected mount & io_uring -> EPERM (1), got: {probe_out}"
    );
    assert!(
        probe_out.contains("thread=0:12345"),
        "expected pthread_create to succeed via clone3->ENOSYS->clone fallback, got: {probe_out}"
    );

    // 5. aos world exec: mutate files inside the writable Btrfs world subvolume
    let (ok, _, mut_err) = run_aos(
        &aos_bin,
        &h.sock_path,
        &[
            "world",
            "exec",
            &wid,
            "--fence",
            &fence,
            "--",
            "/bin/sh",
            "-c",
            "printf 'mutated-v2\n' > /workspace/app.txt && printf 'created-in-sandbox\n' > /workspace/added.txt",
        ],
    );
    assert!(ok, "file mutation exec failed: {mut_err}");

    // 6. aos world checkpoint (freeze_and_sync -> Btrfs RO snapshot -> unfreeze -> commit)
    let (ok, cp_out, cp_err) = run_aos(
        &aos_bin,
        &h.sock_path,
        &[
            "--json",
            "world",
            "checkpoint",
            &wid,
            "--fence",
            &fence,
            "--timeline",
            "main",
        ],
    );
    assert!(ok, "aos world checkpoint failed: {cp_err}");
    let cp_json: serde_json::Value = serde_json::from_str(&cp_out).unwrap();
    let cp_fid = cp_json["frame_id"].as_str().unwrap().to_owned();
    assert_eq!(cp_json["disk_clean"], true);
    assert_eq!(cp_json["timeline"], "main");

    // 7. Post-checkpoint aos world exec: verify world unfroze cleanly and continues running!
    let (ok, post_out, post_err) = run_aos(
        &aos_bin,
        &h.sock_path,
        &[
            "world",
            "exec",
            &wid,
            "--fence",
            &fence,
            "--",
            "/bin/sh",
            "-c",
            "cat /workspace/app.txt && echo POST_CHECKPOINT_OK",
        ],
    );
    assert!(ok, "post-checkpoint exec failed (did unfreeze run?): {post_err}");
    assert!(post_out.contains("mutated-v2") && post_out.contains("POST_CHECKPOINT_OK"));

    // 8. aos frame patch: real Btrfs tree diff validated through Untrusted + PatchPathValidator
    let (ok, patch_out, patch_err) = run_aos(
        &aos_bin,
        &h.sock_path,
        &["frame", "patch", &cp_fid, "--base", &base_fid],
    );
    assert!(ok, "aos frame patch failed: {patch_err}");
    assert!(
        patch_out.contains("+++ b/workspace/app.txt")
            && patch_out.contains("+mutated-v2")
            && patch_out.contains("+++ b/workspace/added.txt")
            && patch_out.contains("+created-in-sandbox"),
        "unexpected patch diff:\n{patch_out}"
    );

    // 9. aos world destroy: cgroup.kill + Btrfs writable clone destruction
    let world_cg = h.cgroup_root.join("epoch-1").join(format!("w-{wid}"));
    for (file, want) in [("memory.max", "536870912"), ("pids.max", "256")] {
        let got = fs::read_to_string(world_cg.join(file)).expect("world limit file");
        assert_eq!(got.trim(), want, "{file} must follow the agentd flag");
    }
    let world_subvol = h.pool_dir.join("worlds").join(format!("w-{wid}"));
    assert!(world_cg.exists());
    assert!(world_subvol.exists());

    let (ok, _, destroy_err) = run_aos(
        &aos_bin,
        &h.sock_path,
        &["world", "destroy", &wid, "--fence", &fence],
    );
    assert!(ok, "aos world destroy failed: {destroy_err}");
    assert!(!world_cg.exists(), "world cgroup must be removed on destroy");
    assert!(!world_subvol.exists(), "writable Btrfs world subvol must be destroyed");

    // 10. Crash/restart recovery test: kill agentd during an in-flight Exec in w2, restart!
    let (ok, cw2_out, _) = run_aos(
        &aos_bin,
        &h.sock_path,
        &["--json", "world", "create", "--base", &base_fid],
    );
    assert!(ok);
    let cw2_json: serde_json::Value = serde_json::from_str(&cw2_out).unwrap();
    let wid2 = cw2_json["world_id"].as_str().unwrap().to_owned();
    let fence2 = cw2_json["fencing_token"].as_u64().unwrap().to_string();
    let w2_cg = h.cgroup_root.join("epoch-1").join(format!("w-{wid2}"));
    let mut inflight = Command::new(&aos_bin)
        .arg("--socket")
        .arg(&h.sock_path)
        .args(["--owner", "e2e"])
        .args(["world", "exec", &wid2, "--fence", &fence2, "--"])
        .args(["/bin/sh", "-c", "/usr/bin/seccomp-probe --spawn-daemon; sleep 300"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn in-flight aos world exec");
    // Wait until both the shell (busybox runs `sleep` in-process) and the daemon are running.
    let is_probe = |pid: &str| {
        fs::read_to_string(Path::new("/proc").join(pid).join("cmdline"))
            .is_ok_and(|c| c.starts_with("/usr/bin/seccomp-probe"))
    };
    let mut w2_pids: Vec<String> = Vec::new();
    for _ in 0..100 {
        w2_pids = fs::read_to_string(w2_cg.join("exec/cgroup.procs"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect();
        if w2_pids.len() == 2 && w2_pids.iter().any(|pid| is_probe(pid)) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        w2_pids.len() == 2 && w2_pids.iter().any(|pid| is_probe(pid)),
        "in-flight exec must hold its shell and the daemon: {w2_pids:?}"
    );

    let w2_subvol = h.pool_dir.join("worlds").join(format!("w-{wid2}"));
    assert!(w2_cg.exists());
    assert!(w2_subvol.exists());

    // Simulate abrupt agentd crash and restart into epoch 2!
    h.start_agentd(&agentd_bin);

    // R2 must have killed & removed epoch-1 cgroups and reclaimed pool/worlds/w-<wid2>!
    assert!(!w2_cg.exists(), "R2 must kill and remove stale epoch-1 world cgroup");
    for pid in &w2_pids {
        assert!(
            !Path::new("/proc").join(pid).exists(),
            "in-flight exec pid {pid} survived R2"
        );
    }
    let _ = inflight.wait();
    assert!(!w2_subvol.exists(), "R2 must reclaim stale writable world subvolume");

    // Exec with idempotency key on lost w2 must return explicit ERROR_CODE_OUTCOME_UNKNOWN!
    let (ok, _, unk_err) = run_aos(
        &aos_bin,
        &h.sock_path,
        &[
            "world",
            "exec",
            &wid2,
            "--fence",
            &fence2,
            "--request-id",
            "inflight-before-crash",
            "--",
            "/bin/sh",
            "-c",
            "echo should-not-run",
        ],
    );
    assert!(!ok, "exec on lost world must fail");
    assert!(
        unk_err.contains("ERROR_CODE_OUTCOME_UNKNOWN"),
        "expected ERROR_CODE_OUTCOME_UNKNOWN, got: {unk_err}"
    );
}

/// `MaterializeBlock` with the pinned static `mke2fs` (R-012 S1): refused while the binary is
/// not pinned, then a sealed ext4 image whose identity is derived from the new frame id and
/// which holds the source tree. Needs `FORKLOOM_MKE2FS` (the guest-image build's `mke2fs`).
#[test]
fn live_materialize_block_builds_a_sealed_ext4_image_of_a_tree_frame() {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::MetadataExt;

    let Some(mkfs) = std::env::var_os("FORKLOOM_MKE2FS").map(PathBuf::from) else {
        eprintln!("skipping: FORKLOOM_MKE2FS is not set");
        return;
    };
    let Some(mut h) = E2eHarness::with_pool("btrfs") else {
        return;
    };
    let aos = build_aos();
    let agentd_bin = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    let mkfs_arg = mkfs.to_str().unwrap().to_owned();

    // Not pinned: unavailable, and nothing is left behind.
    h.start_agentd_with(&agentd_bin, &["--mkfs-ext4-bin", &mkfs_arg]);
    let tar = h.base_dir.join("hello.tar");
    fs::write(
        &tar,
        agentd::backend::build_ustar_archive(&[("hello.txt", b"materialized\n")]),
    )
    .unwrap();
    let (ok, out, err) = run_aos(&aos, &h.sock_path, &["--json", "frame", "import", tar.to_str().unwrap()]);
    assert!(ok, "aos frame import failed: {err}");
    let src = serde_json::from_str::<serde_json::Value>(&out).unwrap()["frame_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (ok, _, err) = run_aos(
        &aos,
        &h.sock_path,
        &["frame", "materialize-block", &src, "--disk-size-mib", "64"],
    );
    assert!(!ok && err.contains("DRIVER_UNAVAILABLE"), "{err}");

    let sha: String = Sha256::digest(fs::read(&mkfs).unwrap())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    h.start_agentd_with(
        &agentd_bin,
        &["--mkfs-ext4-bin", &mkfs_arg, "--mkfs-ext4-sha256", &sha],
    );
    let (ok, out, err) = run_aos(
        &aos,
        &h.sock_path,
        &["--json", "frame", "materialize-block", &src, "--disk-size-mib", "64", "--timeline", "disk"],
    );
    assert!(ok, "aos frame materialize-block failed: {err}");
    let json: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(json["parent_frame_id"].as_str(), Some(src.as_str()));
    assert_eq!(json["disk_size_bytes"].as_u64(), Some(64 * 1024 * 1024));
    let frame = json["frame_id"].as_str().unwrap().to_owned();

    let image = h.pool_dir.join("objects").join(format!("f-{frame}-disk.img"));
    let md = fs::metadata(&image).unwrap();
    assert_eq!(md.len(), 64 * 1024 * 1024);
    assert_eq!(md.mode() & 0o7777, 0o444);
    assert_eq!((md.uid(), md.gid(), md.nlink()), (0, 0, 1));

    let (uuid, hash_seed) =
        agentd::materialize::filesystem_ids(frame.parse::<aos_types::FrameId>().unwrap());
    let header = Command::new("dumpe2fs").arg("-h").arg(&image).output().unwrap();
    let header = String::from_utf8_lossy(&header.stdout);
    let field = |name: &str| {
        header
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .map(|v| v.trim().to_owned())
            .unwrap_or_else(|| panic!("{name} missing:\n{header}"))
    };
    assert_eq!(field("Filesystem UUID:"), uuid);
    assert_eq!(field("Directory Hash Seed:"), hash_seed);
    assert_eq!(field("Filesystem state:"), "clean");

    let cat = Command::new("debugfs")
        .args(["-R", "cat /hello.txt"])
        .arg(&image)
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&cat.stdout), "materialized\n");
    let fsck = Command::new("e2fsck").args(["-fn"]).arg(&image).status().unwrap();
    assert!(fsck.success(), "e2fsck found problems");

    // A tree that does not fit: RESOURCE_EXHAUSTED naming the knob, and no image left behind.
    let rootfs = prepare_clean_rootfs_tar(&h.base_dir);
    let (ok, out, err) = run_aos(&aos, &h.sock_path, &["--json", "frame", "import", rootfs.to_str().unwrap()]);
    assert!(ok, "aos frame import failed: {err}");
    let big = serde_json::from_str::<serde_json::Value>(&out).unwrap()["frame_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (ok, _, err) = run_aos(
        &aos,
        &h.sock_path,
        &["frame", "materialize-block", &big, "--disk-size-mib", "1"],
    );
    assert!(!ok && err.contains("RESOURCE_EXHAUSTED") && err.contains("disk_size_mib"), "{err}");
    let images: Vec<_> = fs::read_dir(h.pool_dir.join("objects"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with("disk.img"))
        .collect();
    assert_eq!(images, vec![format!("f-{frame}-disk.img")]);
}

// ---- Firecracker worlds (R-012 design §4.4, §4.6, §4.8) ----
//
// Root, `/dev/kvm` and the pinned assets only: `FORKLOOM_FC_LIVE=1` with `FORKLOOM_MKE2FS`,
// `FORKLOOM_FC_BIN_DIR`, `FORKLOOM_GUEST_KERNEL` and `FORKLOOM_GUEST_INITRD` (see
// `aos-sandbox/tests/linux_firecracker_tests.rs`). Without `FORKLOOM_FC_LIVE=1` they do nothing.

fn sha256_hex(path: &Path) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(fs::read(path).unwrap())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `agentd` flags enabling MaterializeBlock and FIRECRACKER worlds, or `None` to skip.
fn firecracker_flags() -> Option<Vec<String>> {
    if std::env::var("FORKLOOM_FC_LIVE").as_deref() != Ok("1") {
        eprintln!("skipping: FORKLOOM_FC_LIVE is not 1");
        return None;
    }
    let env = |n: &str| PathBuf::from(std::env::var_os(n).unwrap_or_else(|| panic!("needs {n}")));
    let (mkfs, bins) = (env("FORKLOOM_MKE2FS"), env("FORKLOOM_FC_BIN_DIR"));
    let (kernel, initrd) = (env("FORKLOOM_GUEST_KERNEL"), env("FORKLOOM_GUEST_INITRD"));
    let s = |p: &Path| p.to_str().unwrap().to_owned();
    Some(vec![
        "--mkfs-ext4-bin".into(),
        s(&mkfs),
        "--mkfs-ext4-sha256".into(),
        sha256_hex(&mkfs),
        "--firecracker-bin".into(),
        s(&bins.join("firecracker")),
        "--jailer-bin".into(),
        s(&bins.join("jailer")),
        "--guest-kernel".into(),
        s(&kernel),
        "--guest-kernel-sha256".into(),
        sha256_hex(&kernel),
        "--guest-initrd".into(),
        s(&initrd),
        "--guest-initrd-sha256".into(),
        sha256_hex(&initrd),
        "--fc-jail-size-mib".into(),
        "256".into(),
        "--fc-mem-mib".into(),
        "256".into(),
        "--fc-handshake-timeout-secs".into(),
        "30".into(),
    ])
}

fn json_of(out: &str) -> serde_json::Value {
    serde_json::from_str(out).unwrap_or_else(|e| panic!("bad JSON ({e}): {out}"))
}

/// Start agentd with Firecracker, import the Alpine fixture (`FORKLOOM_OCI_ALPINE_DIR`) and
/// materialize it; returns `(aos, tree frame id, block frame id)`.
fn start_with_block_frame(h: &mut E2eHarness, flags: &[String]) -> (PathBuf, String, String) {
    let aos = build_aos();
    let args: Vec<&str> = flags.iter().map(String::as_str).collect();
    h.start_agentd_with(&PathBuf::from(env!("CARGO_BIN_EXE_agentd")), &args);
    let (ok, out, err) = run_aos(&aos, &h.sock_path, &["--json", "version"]);
    assert!(ok, "{err}");
    let drivers = json_of(&out)["enabled_drivers"].clone();
    assert!(
        drivers.as_array().unwrap().iter().any(|d| d == "firecracker"),
        "firecracker not enabled: {drivers}\n{}",
        fs::read_to_string(h.base_dir.join("agentd.log")).unwrap_or_default()
    );
    let layout = PathBuf::from(
        std::env::var_os("FORKLOOM_OCI_ALPINE_DIR").expect("FORKLOOM_FC_LIVE=1 needs FORKLOOM_OCI_ALPINE_DIR"),
    );
    let (ok, out, err) = run_aos(
        &aos,
        &h.sock_path,
        &["--json", "frame", "import-oci", layout.to_str().unwrap()],
    );
    assert!(ok, "import-oci: {err}");
    let tree = json_of(&out)["frame_id"].as_str().unwrap().to_owned();
    let (ok, out, err) = run_aos(
        &aos,
        &h.sock_path,
        &["--json", "frame", "materialize-block", &tree, "--disk-size-mib", "128"],
    );
    assert!(ok, "materialize-block: {err}");
    let block = json_of(&out)["frame_id"].as_str().unwrap().to_owned();
    (aos, tree, block)
}

fn create_fc_world(aos: &Path, h: &E2eHarness, base: &str, ttl_ms: &str) -> (String, String) {
    let (ok, out, err) = run_aos(
        aos,
        &h.sock_path,
        &[
            "--json", "world", "create", "--base", base, "--driver", "firecracker",
            "--lease-ttl-ms", ttl_ms,
        ],
    );
    assert!(
        ok,
        "world create --driver firecracker: {err}\n{}",
        fs::read_to_string(h.base_dir.join("agentd.log")).unwrap_or_default()
    );
    let json = json_of(&out);
    (
        json["world_id"].as_str().unwrap().to_owned(),
        json["fencing_token"].as_u64().unwrap().to_string(),
    )
}

/// `aos world exec --no-stream --json`; returns the result JSON.
fn fc_exec(aos: &Path, h: &E2eHarness, wid: &str, fence: &str, extra: &[&str], script: &str) -> serde_json::Value {
    let mut args = vec!["--json", "world", "exec", wid, "--fence", fence, "--no-stream"];
    args.extend_from_slice(extra);
    args.extend_from_slice(&["--", "/bin/sh", "-c", script]);
    let (_, out, err) = run_aos(aos, &h.sock_path, &args);
    serde_json::from_str(&out).unwrap_or_else(|_| panic!("exec {script:?}: {err}"))
}

fn jail_mount_count(jail: &Path) -> usize {
    fs::read_to_string("/proc/self/mountinfo")
        .unwrap()
        .lines()
        .filter(|l| l.split(' ').nth(4) == Some(jail.to_str().unwrap()))
        .count()
}

fn dir_entries(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .map(|it| {
            it.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn live_firecracker_world_execs_and_is_destroyed_or_reaped() {
    let Some(flags) = firecracker_flags() else { return };
    let Some(mut h) = E2eHarness::new() else { return };
    let (aos, _, block) = start_with_block_frame(&mut h, &flags);
    let jail = h.base_dir.join("run/jail");
    let (wid, fence) = create_fc_world(&aos, &h, &block, "600000");
    let disk = h.pool_dir.join("worlds").join(format!("w-{wid}.disk.img"));
    assert!(disk.exists());

    let r = fc_exec(&aos, &h, &wid, &fence, &[], "cat /etc/alpine-release; echo hi > /root/m; cat /root/m");
    assert_eq!(r["exit_code"], 0, "{r}");
    assert!(r["stdout"]["head"].as_str().unwrap().ends_with("hi\n"), "{r}");

    // Output truncation.
    let r = fc_exec(&aos, &h, &wid, &fence, &["--max-output-bytes", "1024"], "head -c 100000 /dev/zero | tr '\\0' x");
    assert_eq!(r["stdout"]["truncated"], true, "{r}");
    assert_eq!(r["stdout"]["total_bytes"], 100_000, "{r}");

    // Timeout.
    let r = fc_exec(&aos, &h, &wid, &fence, &["--timeout-ms", "1000"], "sleep 30");
    assert_eq!(r["timed_out"], true, "{r}");

    // A background process of an Exec does not outlive it; a detached one does.
    let r = fc_exec(&aos, &h, &wid, &fence, &[], "sleep 301 & echo started");
    assert_eq!(r["exit_code"], 0, "{r}");
    let (ok, _, err) = run_aos(
        &aos,
        &h.sock_path,
        &["world", "exec", &wid, "--fence", &fence, "--detach", "--", "sleep", "302"],
    );
    assert!(ok, "detach: {err}");
    let r = fc_exec(&aos, &h, &wid, &fence, &[], "sleep 1; ps -o args | grep -c '^sleep 30[12]' ; ps -o args | grep '^sleep 30'");
    let out = r["stdout"]["head"].as_str().unwrap().to_owned();
    assert!(out.contains("sleep 302") && !out.contains("sleep 301"), "{out}");

    let (ok, _, err) = run_aos(&aos, &h.sock_path, &["world", "destroy", &wid, "--fence", &fence]);
    assert!(ok, "destroy: {err}");
    assert!(!disk.exists(), "world disk deleted");
    assert_eq!(dir_entries(&jail.join("firecracker")), Vec::<String>::new());
    assert_eq!(dir_entries(&jail.join("netns")), Vec::<String>::new());

    // Lease expiry reclaims a Firecracker world the same way.
    let (wid2, _) = create_fc_world(&aos, &h, &block, "1500");
    let disk2 = h.pool_dir.join("worlds").join(format!("w-{wid2}.disk.img"));
    wait_until("lease reaper ends the Firecracker world", 30, || !disk2.exists());
    wait_until("its jail is gone", 10, || dir_entries(&jail.join("firecracker")).is_empty());
    assert_eq!(dir_entries(&jail.join("netns")), Vec::<String>::new());
    assert_eq!(jail_mount_count(&jail), 1);
}

/// R-014 §三: a Checkpoint of a running Firecracker world, two worlds restored from it that see
/// its disk and processes but not each other, and a restore refused before claiming anything on
/// an agentd configured differently. Nothing of the worlds is left once they are destroyed.
#[test]
fn live_firecracker_checkpoint_restores_isolated_worlds() {
    use std::os::unix::fs::MetadataExt;
    let Some(flags) = firecracker_flags() else {
        return;
    };
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    let (aos, _, block) = start_with_block_frame(&mut h, &flags);
    let worlds = h.pool_dir.join("worlds");
    let jail = h.base_dir.join("run/jail");
    let files = |wid: &str| {
        [".disk.img", ".mem.snap", ".vmstate.snap"].map(|s| worlds.join(format!("w-{wid}{s}")))
    };
    let stdout = |r: &serde_json::Value| r["stdout"]["head"].as_str().unwrap().to_owned();

    let (src, src_fence) = create_fc_world(&aos, &h, &block, "600000");
    assert!(files(&src).iter().all(|p| p.exists()));
    let (ok, _, err) = run_aos(
        &aos,
        &h.sock_path,
        &[
            "world", "exec", &src, "--fence", &src_fence, "--detach", "--", "sleep", "302",
        ],
    );
    assert!(ok, "detach: {err}");
    let r = fc_exec(
        &aos,
        &h,
        &src,
        &src_fence,
        &[],
        "echo one > /root/m && cat /root/m",
    );
    assert_eq!(stdout(&r), "one\n", "{r}");

    let checkpoint_args = [
        "--json",
        "world",
        "checkpoint",
        src.as_str(),
        "--fence",
        src_fence.as_str(),
        "--request-id",
        "cp-src",
    ];
    let (ok, out, err) = run_aos(&aos, &h.sock_path, &checkpoint_args);
    assert!(
        ok,
        "checkpoint: {err}\n{}",
        fs::read_to_string(h.base_dir.join("agentd.log")).unwrap_or_default()
    );
    let cp = json_of(&out);
    assert_eq!(cp["disk_clean"], true, "{cp}");
    let frame = cp["frame_id"].as_str().unwrap().to_owned();
    let mut objects: Vec<String> = dir_entries(&h.pool_dir.join("objects"))
        .into_iter()
        .filter(|n| n.starts_with(&format!("f-{frame}-")))
        .collect();
    objects.sort();
    assert_eq!(
        objects,
        ["disk.img", "mem.img", "vmstate"].map(|k| format!("f-{frame}-{k}")),
    );
    // The same key again is a replay: the same frame, no second snapshot.
    let sorted_objects = || {
        let mut v = dir_entries(&h.pool_dir.join("objects"));
        v.sort();
        v
    };
    let all_objects = sorted_objects();
    let (ok, out, err) = run_aos(&aos, &h.sock_path, &checkpoint_args);
    assert!(ok, "checkpoint replay: {err}");
    assert_eq!(json_of(&out)["frame_id"], frame.as_str(), "{out}");
    assert_eq!(sorted_objects(), all_objects);
    for name in &objects {
        let md = fs::metadata(h.pool_dir.join("objects").join(name)).unwrap();
        assert_eq!((md.uid(), md.mode() & 0o7777), (0, 0o444), "{name}");
    }
    // The source runs on, its staging files empty again (D10).
    let r = fc_exec(
        &aos,
        &h,
        &src,
        &src_fence,
        &[],
        "cat /root/m; echo two > /root/m",
    );
    assert_eq!(stdout(&r), "one\n", "{r}");
    for p in &files(&src)[1..] {
        assert_eq!(fs::metadata(p).unwrap().len(), 0, "{}", p.display());
    }

    // Two restores: each sees the disk and the detached process of the Checkpoint, writes only
    // its own disk and has its own randomness.
    let clones = [
        create_fc_world(&aos, &h, &frame, "600000"),
        create_fc_world(&aos, &h, &frame, "600000"),
    ];
    let mut random = Vec::new();
    for (wid, fence) in &clones {
        let r = fc_exec(
            &aos,
            &h,
            wid,
            fence,
            &[],
            "cat /root/m; ps -o args | grep -c '^sleep 302'",
        );
        assert_eq!(stdout(&r), "one\n1\n", "{r}");
        let r = fc_exec(
            &aos,
            &h,
            wid,
            fence,
            &[],
            "head -c 16 /dev/urandom | od -An -tx1",
        );
        random.push(stdout(&r));
    }
    assert_ne!(random[0], random[1]);
    let (c1, f1) = &clones[0];
    fc_exec(&aos, &h, c1, f1, &[], "echo clone > /root/m && sync");
    let (c2, f2) = &clones[1];
    assert_eq!(
        stdout(&fc_exec(&aos, &h, c2, f2, &[], "cat /root/m")),
        "one\n"
    );
    assert_eq!(
        stdout(&fc_exec(&aos, &h, &src, &src_fence, &[], "cat /root/m")),
        "two\n"
    );

    // A restored world is checkpointed and restored again (its memory is the read-only frame
    // object it was restored from).
    let (ok, out, err) = run_aos(
        &aos,
        &h.sock_path,
        &["--json", "world", "checkpoint", c1, "--fence", f1],
    );
    assert!(ok, "checkpoint of a restored world: {err}");
    let frame2 = json_of(&out)["frame_id"].as_str().unwrap().to_owned();
    let chained = create_fc_world(&aos, &h, &frame2, "600000");
    let (c3, f3) = &chained;
    let r = fc_exec(
        &aos,
        &h,
        c3,
        f3,
        &[],
        "cat /root/m; ps -o args | grep -c '^sleep 302'",
    );
    assert_eq!(stdout(&r), "clone\n1\n", "{r}");

    // Every world ran under its own host ids; destroying them hands every range back.
    let source = (src.clone(), src_fence.clone());
    let all: Vec<&(String, String)> = clones.iter().chain([&chained, &source]).collect();
    let uids: Vec<u32> = all
        .iter()
        .map(|(wid, _)| fs::metadata(&files(wid)[0]).unwrap().uid())
        .collect();
    let mut distinct = uids.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(distinct.len(), all.len(), "{uids:?}");
    for (wid, fence) in &all {
        let (ok, _, err) = run_aos(
            &aos,
            &h.sock_path,
            &["world", "destroy", wid, "--fence", fence],
        );
        assert!(ok, "destroy {wid}: {err}");
        assert!(files(wid).iter().all(|p| !p.exists()), "{wid}");
    }
    assert_eq!(dir_entries(&worlds), Vec::<String>::new());
    assert_eq!(dir_entries(&jail.join("firecracker")), Vec::<String>::new());
    assert_eq!(jail_mount_count(&jail), 1);
    let (again, again_fence) = create_fc_world(&aos, &h, &frame, "600000");
    assert_eq!(fs::metadata(&files(&again)[0]).unwrap().uid(), distinct[0]);
    let (ok, _, err) = run_aos(
        &aos,
        &h.sock_path,
        &["world", "destroy", &again, "--fence", &again_fence],
    );
    assert!(ok, "destroy {again}: {err}");
    assert_eq!(dir_entries(&worlds), Vec::<String>::new());

    // With another guest memory size the frame no longer matches this host (D3).
    h.stop_agentd();
    let mut other = flags.clone();
    let i = other.iter().position(|f| f == "--fc-mem-mib").unwrap();
    other[i + 1] = "128".into();
    let args: Vec<&str> = other.iter().map(String::as_str).collect();
    h.start_agentd_with(&PathBuf::from(env!("CARGO_BIN_EXE_agentd")), &args);
    let (ok, _, err) = run_aos(
        &aos,
        &h.sock_path,
        &[
            "world",
            "create",
            "--base",
            &frame,
            "--driver",
            "firecracker",
        ],
    );
    assert!(!ok);
    assert!(err.contains("ERROR_CODE_SNAPSHOT_INCOMPATIBLE"), "{err}");
    assert!(err.contains("mem_mib: frame 256, host 128"), "{err}");
    assert_eq!(dir_entries(&worlds), Vec::<String>::new());
    assert_eq!(dir_entries(&jail.join("firecracker")), Vec::<String>::new());
}

/// Starts `aos world checkpoint` of `wid` and returns once Firecracker is writing the world's
/// memory staging file, i.e. in the middle of `snapshot/create`.
fn checkpoint_in_flight(aos: &Path, h: &E2eHarness, wid: &str, fence: &str) -> Child {
    let mem = h.pool_dir.join("worlds").join(format!("w-{wid}.mem.snap"));
    let child = Command::new(aos)
        .arg("--socket")
        .arg(&h.sock_path)
        .args([
            "--owner",
            "e2e",
            "world",
            "checkpoint",
            wid,
            "--fence",
            fence,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while fs::metadata(&mem).map(|m| m.len()).unwrap_or(0) == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "the snapshot never started"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    child
}

/// Frame objects that appeared since `before`: none (the frame was rolled back) or exactly the
/// three of one frame (the Checkpoint committed before the failure hit it).
fn assert_all_or_no_objects(h: &E2eHarness, before: &[String], what: &str) {
    let mut new: Vec<String> = dir_entries(&h.pool_dir.join("objects"))
        .into_iter()
        .filter(|n| !before.contains(n))
        .collect();
    new.sort();
    if new.is_empty() {
        eprintln!("{what}: the frame was rolled back");
        return;
    }
    let prefix = new[0].rsplit_once('-').unwrap().0.to_owned();
    assert_eq!(
        new,
        ["disk.img", "mem.img", "vmstate"].map(|k| format!("{prefix}-{k}")),
        "{what}"
    );
    eprintln!("{what}: the Checkpoint committed first");
}

/// R-014 §四 failure handling: Firecracker killed during `snapshot/create`, the world destroyed
/// during a Checkpoint, and agentd killed during one. Each leaves no Preparing frame, no partial
/// frame and nothing of the world.
#[test]
fn live_a_firecracker_checkpoint_interrupted_leaves_nothing() {
    let Some(flags) = firecracker_flags() else {
        return;
    };
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    let (aos, _, block) = start_with_block_frame(&mut h, &flags);
    let args: Vec<&str> = flags.iter().map(String::as_str).collect();
    let worlds = h.pool_dir.join("worlds");
    let jail = h.base_dir.join("run/jail");
    let objects_dir = h.pool_dir.join("objects");
    let objects = || dir_entries(&objects_dir);

    // 1. Firecracker is killed in the middle of the snapshot: the Checkpoint fails, the world
    //    is unusable and its destruction leaves nothing.
    let (wid, fence) = create_fc_world(&aos, &h, &block, "600000");
    let before = objects();
    let procs = h.cgroup_root.join(format!("epoch-1/w-{wid}/cgroup.procs"));
    let cp = checkpoint_in_flight(&aos, &h, &wid, &fence);
    let pids = fs::read_to_string(&procs).unwrap();
    let mut kill = Command::new("kill");
    kill.arg("-9").args(pids.split_whitespace());
    assert!(kill.status().unwrap().success());
    let out = cp.wait_with_output().unwrap();
    assert!(
        !out.status.success(),
        "the Checkpoint of a killed VM succeeded"
    );
    assert_all_or_no_objects(&h, &before, "Firecracker killed");
    let (ok, _, _) = run_aos(
        &aos,
        &h.sock_path,
        &["world", "exec", &wid, "--fence", &fence, "--", "true"],
    );
    assert!(!ok, "the world still runs");
    let (ok, _, err) = run_aos(
        &aos,
        &h.sock_path,
        &["world", "destroy", &wid, "--fence", &fence],
    );
    assert!(ok, "destroy: {err}");
    assert_eq!(dir_entries(&worlds), Vec::<String>::new());
    assert_eq!(dir_entries(&jail.join("firecracker")), Vec::<String>::new());
    assert_eq!(jail_mount_count(&jail), 1);

    // 2. The world is destroyed during a Checkpoint.
    let (wid, fence) = create_fc_world(&aos, &h, &block, "600000");
    let before = objects();
    let cp = checkpoint_in_flight(&aos, &h, &wid, &fence);
    let (ok, _, err) = run_aos(
        &aos,
        &h.sock_path,
        &["world", "destroy", &wid, "--fence", &fence],
    );
    assert!(ok, "destroy during a Checkpoint: {err}");
    let _ = cp.wait_with_output().unwrap();
    assert_all_or_no_objects(&h, &before, "destroyed during the Checkpoint");
    assert_eq!(dir_entries(&worlds), Vec::<String>::new());
    assert_eq!(dir_entries(&jail.join("firecracker")), Vec::<String>::new());
    assert_eq!(jail_mount_count(&jail), 1);

    // 3. agentd is killed during a Checkpoint (R2/R3): after the restart the Preparing frame
    //    and its objects are gone, and so is the world with its staging files.
    let (wid, fence) = create_fc_world(&aos, &h, &block, "600000");
    let before = objects();
    let cp = checkpoint_in_flight(&aos, &h, &wid, &fence);
    h.start_agentd_with(&PathBuf::from(env!("CARGO_BIN_EXE_agentd")), &args);
    let _ = cp.wait_with_output().unwrap();
    assert_all_or_no_objects(&h, &before, "agentd killed");
    assert_eq!(dir_entries(&worlds), Vec::<String>::new());
    assert_eq!(dir_entries(&jail.join("firecracker")), Vec::<String>::new());
    assert_eq!(jail_mount_count(&jail), 1);
    let (ok, out, err) = run_aos(&aos, &h.sock_path, &["--json", "frame", "list"]);
    assert!(ok, "{err}");
    assert!(!out.to_uppercase().contains("PREPARING"), "{out}");
}

/// R-014 D8: rounds of "restore -> Exec -> destroy", every tenth also checkpointing the
/// restored world and replacing the frame with the new one. Five rounds later each time, a
/// Volatile Checkpoint of the world is restored once and deleted (R-016 design §十一). Each round
/// checks that nothing of the world is left, that the pool holds only the live frames' objects,
/// and that the tmpfs is empty and its memory uncharged. Gated on `FORKLOOM_FC_SOAK=1` besides
/// `FORKLOOM_FC_LIVE=1`; `FORKLOOM_FC_SOAK_ROUNDS` (default 200).
#[test]
fn live_firecracker_restore_soak() {
    if std::env::var("FORKLOOM_FC_SOAK").as_deref() != Ok("1") {
        eprintln!("skipping: FORKLOOM_FC_SOAK is not 1");
        return;
    }
    let Some(flags) = firecracker_flags() else {
        return;
    };
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    h.mount_volatile(1280);
    let rounds: usize = std::env::var("FORKLOOM_FC_SOAK_ROUNDS")
        .ok()
        .map(|v| v.parse().expect("FORKLOOM_FC_SOAK_ROUNDS"))
        .unwrap_or(200);
    let (aos, _, block) = start_with_block_frame(&mut h, &flags);
    let worlds = h.pool_dir.join("worlds");
    let jail = h.base_dir.join("run/jail");
    let epoch = h.cgroup_root.join("epoch-1");
    let objects_dir = h.pool_dir.join("objects");
    let ok = |args: &[&str]| {
        let (ok, out, err) = run_aos(&aos, &h.sock_path, args);
        assert!(ok, "{args:?}: {err}");
        out
    };
    let checkpoint = |wid: &str, fence: &str| {
        let out = ok(&["--json", "world", "checkpoint", wid, "--fence", fence]);
        json_of(&out)["frame_id"].as_str().unwrap().to_owned()
    };

    let baseline = dir_entries(&objects_dir);
    let (src, src_fence) = create_fc_world(&aos, &h, &block, "600000");
    fc_exec(&aos, &h, &src, &src_fence, &[], "echo 0 > /root/m && sync");
    let mut frame = checkpoint(&src, &src_fence);
    ok(&["world", "destroy", &src, "--fence", &src_fence]);
    let mut expect = 0;

    for round in 1..=rounds {
        let (wid, fence) = create_fc_world(&aos, &h, &frame, "600000");
        let script =
            format!("cat /root/m; echo {round} > /root/m && echo {round} > /dev/fl-m && sync");
        let r = fc_exec(&aos, &h, &wid, &fence, &[], &script);
        assert_eq!(r["exit_code"], 0, "round {round}: {r}");
        assert_eq!(
            r["stdout"]["head"],
            format!("{expect}\n"),
            "round {round}: {r}"
        );
        if round % 10 == 5 {
            let volatile = checkpoint_as(&aos, &h, &wid, &fence, "volatile");
            ok(&["world", "destroy", &wid, "--fence", &fence]);
            let (v, v_fence) = create_fc_world(&aos, &h, &volatile, "600000");
            let r = fc_exec(&aos, &h, &v, &v_fence, &[], "cat /root/m /dev/fl-m");
            assert_eq!(
                r["stdout"]["head"],
                format!("{round}\n{round}\n"),
                "round {round}: {r}"
            );
            ok(&["world", "destroy", &v, "--fence", &v_fence]);
            ok(&["frame", "delete", &volatile]);
        } else if round % 10 == 0 {
            let next = checkpoint(&wid, &fence);
            ok(&["world", "destroy", &wid, "--fence", &fence]);
            ok(&["frame", "delete", &frame]);
            frame = next;
            expect = round;
        } else {
            ok(&["world", "destroy", &wid, "--fence", &fence]);
        }

        assert_eq!(dir_entries(&worlds), Vec::<String>::new(), "round {round}");
        assert_eq!(
            dir_entries(&jail.join("firecracker")),
            Vec::<String>::new(),
            "round {round}"
        );
        assert_eq!(
            dir_entries(&jail.join("netns")),
            Vec::<String>::new(),
            "round {round}"
        );
        assert_eq!(jail_mount_count(&jail), 1, "round {round}");
        let cgroups: Vec<String> = dir_entries(&epoch)
            .into_iter()
            .filter(|n| n.starts_with("w-"))
            .collect();
        assert_eq!(cgroups, Vec::<String>::new(), "round {round}");
        let mut extra: Vec<String> = dir_entries(&objects_dir)
            .into_iter()
            .filter(|n| !baseline.contains(n))
            .collect();
        extra.sort();
        assert_eq!(
            extra,
            ["disk.img", "mem.img", "vmstate"].map(|k| format!("f-{frame}-{k}")),
            "round {round}"
        );
        for dir in ["worlds", "objects"] {
            assert_eq!(
                dir_entries(&h.tmpfs_dir.join(dir)),
                Vec::<String>::new(),
                "round {round}"
            );
        }
        let held = cgroup_value(&h.volatile_cgroup(), "memory.current");
        assert!(
            held < FC_MEM / 4,
            "round {round}: volatile memory.current {held}"
        );
    }
    eprintln!("soak: {rounds} rounds");
}

#[test]
fn live_kill_9_during_a_firecracker_world_and_a_materialize_leaves_nothing_after_restart() {
    let Some(flags) = firecracker_flags() else { return };
    let Some(mut h) = E2eHarness::new() else { return };
    let (aos, tree, block) = start_with_block_frame(&mut h, &flags);
    let args: Vec<&str> = flags.iter().map(String::as_str).collect();
    let agentd_bin = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    let jail = h.base_dir.join("run/jail");
    let (wid, fence) = create_fc_world(&aos, &h, &block, "600000");
    let (ok, _, err) = run_aos(
        &aos,
        &h.sock_path,
        &["world", "exec", &wid, "--fence", &fence, "--detach", "--", "sleep", "600"],
    );
    assert!(ok, "{err}");
    let epoch1 = h.cgroup_root.join("epoch-1");
    let vm_pids = fs::read_to_string(epoch1.join(format!("w-{wid}/cgroup.procs"))).unwrap();
    assert!(!vm_pids.trim().is_empty());

    // kill -9 agentd while the VM runs; restart in the same boot.
    h.start_agentd_with(&agentd_bin, &args);
    assert!(!epoch1.exists(), "R2 removed the old epoch's cgroups");
    for pid in vm_pids.split_whitespace() {
        assert!(!Path::new("/proc").join(pid).exists(), "Firecracker pid {pid} survived R2");
    }
    assert_eq!(jail_mount_count(&jail), 1, "a fresh jail tmpfs, not stacked on the old one");
    assert_eq!(dir_entries(&jail.join("firecracker")), Vec::<String>::new());
    assert_eq!(dir_entries(&jail.join("netns")), Vec::<String>::new());
    assert_eq!(dir_entries(&h.pool_dir.join("worlds")), Vec::<String>::new(), "world disk reclaimed");
    let (ok, _, _) = run_aos(&aos, &h.sock_path, &["world", "exec", &wid, "--fence", &fence, "--", "true"]);
    assert!(!ok, "the world is lost");

    // kill -9 agentd while the materialize worker runs (a large image takes a while).
    let images_before = dir_entries(&h.pool_dir.join("objects"))
        .into_iter()
        .filter(|n| n.ends_with("disk.img"))
        .count();
    let mut mat = Command::new(&aos)
        .arg("--socket")
        .arg(&h.sock_path)
        .args(["--owner", "e2e", "frame", "materialize-block", &tree, "--disk-size-mib", "8192"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let epoch2 = h.cgroup_root.join("epoch-2");
    wait_until("the materialize worker runs", 20, || {
        dir_entries(&epoch2).iter().any(|n| !n.starts_with("w-") && !n.contains('.'))
    });
    h.start_agentd_with(&agentd_bin, &args);
    let _ = mat.wait();
    assert!(!epoch2.exists(), "R2 removed the worker's cgroup");
    let images_after = dir_entries(&h.pool_dir.join("objects"))
        .into_iter()
        .filter(|n| n.ends_with("disk.img"))
        .count();
    assert_eq!(images_after, images_before, "R3 deleted the half-written image");
    assert_eq!(jail_mount_count(&jail), 1);
}

/// Guest memory of the live Firecracker worlds (`--fc-mem-mib 256`).
const FC_MEM: u64 = 256 << 20;

fn cgroup_value(cgroup: &Path, file: &str) -> u64 {
    let v = fs::read_to_string(cgroup.join(file)).unwrap();
    v.trim()
        .parse()
        .unwrap_or_else(|_| panic!("{}: {v}", cgroup.join(file).display()))
}

/// `oom` and `oom_kill` of a cgroup's `memory.events`.
fn ooms(cgroup: &Path) -> (u64, u64) {
    let events = fs::read_to_string(cgroup.join("memory.events")).unwrap();
    let get = |key: &str| -> u64 {
        events
            .lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix(' ')?.parse().ok())
            .unwrap()
    };
    (get("oom"), get("oom_kill"))
}

/// `aos world checkpoint --durability <durability>` of `wid`, running in the background.
fn spawn_checkpoint(aos: &Path, h: &E2eHarness, wid: &str, fence: &str, durability: &str) -> Child {
    Command::new(aos)
        .arg("--socket")
        .arg(&h.sock_path)
        .args([
            "--owner",
            "e2e",
            "--json",
            "world",
            "checkpoint",
            wid,
            "--fence",
            fence,
            "--durability",
            durability,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// The frame of a successful [`spawn_checkpoint`].
fn checkpoint_frame(child: Child) -> String {
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "checkpoint: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    json_of(&String::from_utf8_lossy(&out.stdout))["frame_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn checkpoint_as(aos: &Path, h: &E2eHarness, wid: &str, fence: &str, durability: &str) -> String {
    checkpoint_frame(spawn_checkpoint(aos, h, wid, fence, durability))
}

/// Restore a world from `base`, read the guest-memory file `/dev/fl-m` and destroy the world.
/// `/dev` is the guest's devtmpfs: a file there lives only in the guest's memory.
fn restored_ram(aos: &Path, h: &E2eHarness, base: &str) -> String {
    let (wid, fence) = create_fc_world(aos, h, base, "600000");
    let r = fc_exec(aos, h, &wid, &fence, &[], "cat /dev/fl-m");
    let (ok, _, err) = run_aos(
        aos,
        &h.sock_path,
        &["world", "destroy", &wid, "--fence", &fence],
    );
    assert!(ok, "destroy {wid}: {err}");
    r["stdout"]["head"].as_str().unwrap().to_owned()
}

/// Wait until the reserve of the Volatile Checkpoint `cp` of `wid` is done: the world's tmpfs
/// staging file and a new (still `0600`) memory object hold the whole memory, and the reserve
/// child is gone. Firecracker writes the snapshot next.
fn wait_reserved(h: &E2eHarness, wid: &str, cp: &mut Child) {
    use std::os::unix::fs::MetadataExt;
    let staging = h.tmpfs_dir.join(format!("worlds/w-{wid}.mem.vsnap"));
    let objects = h.tmpfs_dir.join("objects");
    let procs = h.volatile_cgroup().join("cgroup.procs");
    let reserved = |p: &Path| {
        fs::metadata(p)
            .map(|m| m.blocks() * 512 >= FC_MEM && m.mode() & 0o7777 == 0o600)
            .unwrap_or(false)
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while !(reserved(&staging)
        && dir_entries(&objects)
            .iter()
            .any(|n| reserved(&objects.join(n)))
        && fs::read_to_string(&procs).unwrap().trim().is_empty())
    {
        if let Some(st) = cp.try_wait().unwrap() {
            let mut err = String::new();
            std::io::Read::read_to_string(cp.stderr.as_mut().unwrap(), &mut err).unwrap();
            panic!("the Checkpoint ended ({st}) before its reserve was seen: {err}");
        }
        assert!(std::time::Instant::now() < deadline, "no reserve");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Writes `0` into a `cgroup.freeze` file when dropped, whether the test passed or not.
struct Thaw(PathBuf);

impl Drop for Thaw {
    fn drop(&mut self) {
        let _ = fs::write(&self.0, "0");
    }
}

/// Hold the copy out of the staging file (R-016 design §四 step 6) of the Volatile Checkpoint
/// `cp` of `wid`: once its reserve is done, freeze the volatile cgroup, so the copy child starts
/// frozen. Returns the thaw guard and the child's pids.
fn hold_copy(h: &E2eHarness, wid: &str, cp: &mut Child) -> (Thaw, Vec<String>) {
    wait_reserved(h, wid, cp);
    let cgroup = h.volatile_cgroup();
    fs::write(cgroup.join("cgroup.freeze"), "1").unwrap();
    let thaw = Thaw(cgroup.join("cgroup.freeze"));
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        let pids = fs::read_to_string(cgroup.join("cgroup.procs")).unwrap();
        if !pids.trim().is_empty() {
            return (thaw, pids.split_whitespace().map(str::to_owned).collect());
        }
        if let Some(st) = cp.try_wait().unwrap() {
            panic!("missed the window: the Checkpoint ended ({st}) before its copy");
        }
        assert!(std::time::Instant::now() < deadline, "no copy child");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Objects that appeared since `pool` and `vol` were listed: none (the frame was rolled back) or
/// exactly the disk and `vmstate` in the pool and the memory in the tmpfs of one frame.
fn assert_volatile_all_or_nothing(h: &E2eHarness, pool: &[String], vol: &[String], what: &str) {
    let new = |dir: PathBuf, before: &[String]| {
        let mut v: Vec<String> = dir_entries(&dir)
            .into_iter()
            .filter(|n| !before.contains(n))
            .collect();
        v.sort();
        v
    };
    let in_pool = new(h.pool_dir.join("objects"), pool);
    let in_vol = new(h.tmpfs_dir.join("objects"), vol);
    if in_pool.is_empty() && in_vol.is_empty() {
        eprintln!("{what}: the frame was rolled back");
        return;
    }
    assert_eq!(in_vol.len(), 1, "{what}: {in_pool:?} {in_vol:?}");
    let prefix = in_vol[0].strip_suffix("-mem.img").unwrap();
    assert_eq!(
        in_pool,
        [format!("{prefix}-disk.img"), format!("{prefix}-vmstate")],
        "{what}"
    );
    eprintln!("{what}: the Checkpoint committed first");
}

fn stdout_of(r: &serde_json::Value) -> String {
    r["stdout"]["head"].as_str().unwrap().to_owned()
}

/// R-016 design §四, §五, §十一: a Volatile Checkpoint keeps the memory in the tmpfs, charged to
/// the volatile cgroup and not to the world; two clones restore from it; a restored world is
/// promoted with a Durable Checkpoint; the Volatile frame survives an agentd restart within the
/// boot but not a change of `boot_id` (agentd in a mount namespace of its own, with a bind mount
/// over `/proc/sys/kernel/random/boot_id`), while the promoted frame stays.
#[test]
fn live_firecracker_volatile_checkpoint_restores_clones_is_promoted_and_ends_with_the_boot() {
    use std::os::unix::fs::MetadataExt;
    let Some(flags) = firecracker_flags() else {
        return;
    };
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    h.mount_volatile(1280);
    let (aos, _, block) = start_with_block_frame(&mut h, &flags);
    let args: Vec<&str> = flags.iter().map(String::as_str).collect();
    let agentd_bin = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    let vol_objects = h.tmpfs_dir.join("objects");
    let pool_objects = h.pool_dir.join("objects");

    let (src, src_fence) = create_fc_world(&aos, &h, &block, "600000");
    let (ok, _, err) = run_aos(
        &aos,
        &h.sock_path,
        &[
            "world", "exec", &src, "--fence", &src_fence, "--detach", "--", "sleep", "302",
        ],
    );
    assert!(ok, "detach: {err}");
    let r = fc_exec(
        &aos,
        &h,
        &src,
        &src_fence,
        &[],
        "echo one > /root/m && echo ram-one > /dev/fl-m && sync",
    );
    assert_eq!(r["exit_code"], 0, "{r}");
    let world_cg = h.cgroup_root.join(format!("epoch-1/w-{src}"));
    let world_before = cgroup_value(&world_cg, "memory.current");

    let frame = checkpoint_as(&aos, &h, &src, &src_fence, "volatile");
    let mem = vol_objects.join(format!("f-{frame}-mem.img"));
    let md = fs::metadata(&mem).unwrap();
    assert_eq!((md.len(), md.uid(), md.mode() & 0o7777), (FC_MEM, 0, 0o444));
    let mut in_pool: Vec<String> = dir_entries(&pool_objects)
        .into_iter()
        .filter(|n| n.starts_with(&format!("f-{frame}-")))
        .collect();
    in_pool.sort();
    assert_eq!(
        in_pool,
        [format!("f-{frame}-disk.img"), format!("f-{frame}-vmstate")]
    );
    let staging = h.tmpfs_dir.join(format!("worlds/w-{src}.mem.vsnap"));
    assert_eq!(fs::metadata(&staging).unwrap().len(), 0);
    // Two copies of the memory in the volatile cgroup at the peak, one once the staging file is
    // empty again; the world was charged for neither (G11).
    let vcg = h.volatile_cgroup();
    let peak = cgroup_value(&vcg, "memory.peak");
    assert!(peak >= 2 * FC_MEM, "volatile memory.peak {peak}");
    let current = cgroup_value(&vcg, "memory.current");
    assert!(
        (FC_MEM..FC_MEM + FC_MEM / 4).contains(&current),
        "volatile memory.current {current}"
    );
    let world_after = cgroup_value(&world_cg, "memory.current");
    assert!(
        world_after < world_before + FC_MEM / 4,
        "world memory.current {world_before} -> {world_after}"
    );
    assert_eq!(ooms(&world_cg), (0, 0));
    let r = fc_exec(&aos, &h, &src, &src_fence, &[], "cat /root/m /dev/fl-m");
    assert_eq!(stdout_of(&r), "one\nram-one\n", "{r}");

    // Two clones restore the memory (the file in /dev, the detached process) and the disk.
    let clones = [
        create_fc_world(&aos, &h, &frame, "600000"),
        create_fc_world(&aos, &h, &frame, "600000"),
    ];
    let mut random = Vec::new();
    for (wid, fence) in &clones {
        let r = fc_exec(
            &aos,
            &h,
            wid,
            fence,
            &[],
            "cat /root/m /dev/fl-m; ps -o args | grep -c '^sleep 302'",
        );
        assert_eq!(stdout_of(&r), "one\nram-one\n1\n", "{r}");
        let r = fc_exec(
            &aos,
            &h,
            wid,
            fence,
            &[],
            "head -c 16 /dev/urandom | od -An -tx1",
        );
        random.push(stdout_of(&r));
    }
    assert_ne!(random[0], random[1]);

    // Promotion: a Durable Checkpoint of a restored world puts its memory in the pool.
    let (c1, f1) = &clones[0];
    fc_exec(&aos, &h, c1, f1, &[], "echo ram-two > /dev/fl-m");
    let durable = checkpoint_as(&aos, &h, c1, f1, "durable");
    assert!(pool_objects.join(format!("f-{durable}-mem.img")).exists());
    assert_eq!(restored_ram(&aos, &h, &durable), "ram-two\n");
    let source = (src.clone(), src_fence.clone());
    for (wid, fence) in clones.iter().chain([&source]) {
        let (ok, _, err) = run_aos(
            &aos,
            &h.sock_path,
            &["world", "destroy", wid, "--fence", fence],
        );
        assert!(ok, "destroy {wid}: {err}");
    }
    assert_eq!(
        dir_entries(&h.tmpfs_dir.join("worlds")),
        Vec::<String>::new()
    );

    // agentd restarts within the boot: the Volatile frame is still restored.
    h.start_agentd_with(&agentd_bin, &args);
    assert_eq!(restored_ram(&aos, &h, &frame), "ram-one\n");

    // Another boot_id: R1 deletes the Volatile frame and its memory; the promoted frame stays.
    let fake = h.base_dir.join("boot_id");
    fs::write(&fake, "00000000-0000-4000-8000-0000000000aa\n").unwrap();
    h.agentd_wrapper = [
        "unshare",
        "-m",
        "--propagation",
        "private",
        "sh",
        "-c",
        "mount --bind \"$0\" /proc/sys/kernel/random/boot_id && exec \"$@\"",
        fake.to_str().unwrap(),
    ]
    .map(str::to_owned)
    .to_vec();
    h.start_agentd_with(&agentd_bin, &args);
    let (ok, out, err) = run_aos(&aos, &h.sock_path, &["--json", "frame", "list"]);
    assert!(ok, "{err}");
    let listed = |id: &str| {
        json_of(&out)
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["frame_id"] == id)
            .cloned()
    };
    assert!(listed(&frame).is_none(), "{out}");
    // The promoted frame keeps the id of its parent, which is gone.
    assert_eq!(listed(&durable).unwrap()["parent"], frame.as_str(), "{out}");
    assert!(!mem.exists(), "the memory of the Volatile frame is gone");
    h.agentd_wrapper.clear();
    h.start_agentd_with(&agentd_bin, &args);
    let (ok, _, err) = run_aos(
        &aos,
        &h.sock_path,
        &[
            "world",
            "create",
            "--base",
            &frame,
            "--driver",
            "firecracker",
        ],
    );
    assert!(!ok);
    assert!(err.contains("ERROR_CODE_FRAME_NOT_FOUND"), "{err}");
    assert_eq!(restored_ram(&aos, &h, &durable), "ram-two\n");
    assert_eq!(dir_entries(&vol_objects), Vec::<String>::new());
    assert_eq!(
        dir_entries(&h.tmpfs_dir.join("worlds")),
        Vec::<String>::new()
    );
}

/// R-016 design §四 step 6, §十一 (r2) and C7.2: the copy out of the staging file is held (the
/// volatile cgroup is frozen once the reserve is done, so the copy child starts frozen).
/// Meanwhile an Exec in the world runs and a second Checkpoint queues; each frame holds the
/// memory of its own moment. Then agentd is killed during a copy (slowed down with `cpu.max`):
/// the child dies with it, the next agentd gets the host lock, and nothing of that Checkpoint
/// is left in the tmpfs.
#[test]
fn live_firecracker_volatile_copy_held_lets_exec_run_and_dies_with_agentd() {
    let Some(flags) = firecracker_flags() else {
        return;
    };
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    h.mount_volatile(1280);
    let (aos, _, block) = start_with_block_frame(&mut h, &flags);
    let args: Vec<&str> = flags.iter().map(String::as_str).collect();
    let agentd_bin = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    let vol_objects = h.tmpfs_dir.join("objects");
    let (wid, fence) = create_fc_world(&aos, &h, &block, "600000");
    let r = fc_exec(&aos, &h, &wid, &fence, &[], "echo A > /dev/fl-m");
    assert_eq!(r["exit_code"], 0, "{r}");

    let mut cp1 = spawn_checkpoint(&aos, &h, &wid, &fence, "volatile");
    let (thaw, _) = hold_copy(&h, &wid, &mut cp1);
    let mut exec = Command::new(&aos)
        .arg("--socket")
        .arg(&h.sock_path)
        .args([
            "--owner",
            "e2e",
            "--json",
            "world",
            "exec",
            &wid,
            "--fence",
            &fence,
            "--no-stream",
            "--",
            "/bin/sh",
            "-c",
            "echo B > /dev/fl-m && echo ok",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_until("the Exec runs while the copy is held", 30, || {
        exec.try_wait().unwrap().is_some()
    });
    let out = exec.wait_with_output().unwrap();
    let r = json_of(&String::from_utf8_lossy(&out.stdout));
    assert_eq!(stdout_of(&r), "ok\n", "{r}");
    let cp2 = spawn_checkpoint(&aos, &h, &wid, &fence, "volatile");
    std::thread::sleep(Duration::from_millis(500));
    assert!(cp1.try_wait().unwrap().is_none(), "the copy was held");
    drop(thaw);
    let (f1, f2) = (checkpoint_frame(cp1), checkpoint_frame(cp2));
    assert_eq!(restored_ram(&aos, &h, &f1), "A\n");
    assert_eq!(restored_ram(&aos, &h, &f2), "B\n");
    assert_eq!(
        ooms(&h.cgroup_root.join(format!("epoch-1/w-{wid}"))),
        (0, 0)
    );

    // C7.2: agentd is killed during a copy. A frozen child would not have run yet (it sets its
    // parent-death signal and closes the inherited fds, the host lock among them, first), so the
    // copy is slowed down instead, and the child is taken once it holds only its two fds.
    let vcg = h.volatile_cgroup();
    for dir in [h.cgroup_root.parent().unwrap(), h.cgroup_root.as_path()] {
        fs::write(dir.join("cgroup.subtree_control"), "+cpu").unwrap();
    }
    fs::write(vcg.join("cpu.max"), "5000 100000").unwrap();
    let mut vol_before = dir_entries(&vol_objects);
    vol_before.sort();
    let mut cp3 = spawn_checkpoint(&aos, &h, &wid, &fence, "volatile");
    wait_reserved(&h, &wid, &mut cp3);
    let procs = vcg.join("cgroup.procs");
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let copier = loop {
        let pids = fs::read_to_string(&procs).unwrap();
        let ready = pids
            .split_whitespace()
            .find(|pid| dir_entries(&Path::new("/proc").join(pid).join("fd")).len() == 2);
        if let Some(pid) = ready {
            break pid.to_owned();
        }
        if let Some(st) = cp3.try_wait().unwrap() {
            panic!("missed the window: the Checkpoint ended ({st}) before its copy");
        }
        assert!(std::time::Instant::now() < deadline, "no copy child");
        std::thread::sleep(Duration::from_millis(1));
    };
    h.stop_agentd();
    wait_until("the copy child dies with agentd", 10, || {
        fs::read_to_string(&procs).unwrap().trim().is_empty()
    });
    // Out of the cgroup once it exits; until its new parent reaps it, a zombie with no fds.
    wait_until("the copy child exits", 10, || {
        fs::read_to_string(Path::new("/proc").join(&copier).join("stat"))
            .map_or(true, |stat| stat.rsplit(')').next().unwrap().trim_start().starts_with('Z'))
    });
    let _ = cp3.wait_with_output();
    fs::write(vcg.join("cpu.max"), "max 100000").unwrap();
    h.start_agentd_with(&agentd_bin, &args);
    let mut vol_after = dir_entries(&vol_objects);
    vol_after.sort();
    assert_eq!(vol_after, vol_before);
    assert_eq!(
        dir_entries(&h.tmpfs_dir.join("worlds")),
        Vec::<String>::new()
    );
    let (ok, out, err) = run_aos(&aos, &h.sock_path, &["--json", "frame", "list"]);
    assert!(ok, "{err}");
    assert!(!out.to_uppercase().contains("PREPARING"), "{out}");
    let current = cgroup_value(&h.volatile_cgroup(), "memory.current");
    assert!(
        (2 * FC_MEM..2 * FC_MEM + FC_MEM / 4).contains(&current),
        "volatile memory.current {current}"
    );
    assert_eq!(restored_ram(&aos, &h, &f1), "A\n");
}

/// R-016 design §十一 faults: a guest that filled its memory is checkpointed without an OOM of
/// its world (G11); a full tmpfs is RESOURCE_EXHAUSTED and the world runs on; Firecracker killed,
/// the world destroyed and agentd killed during a Volatile Checkpoint leave no half-made frame
/// and nothing in the tmpfs; and a round of Volatile and Durable restores with 2 vCPUs.
#[test]
fn live_firecracker_volatile_faults_leave_nothing() {
    let Some(flags) = firecracker_flags() else {
        return;
    };
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    h.mount_volatile(1280);
    // Room for the guest and Firecracker, not for another copy of the memory.
    h.world_memory_max_mib = "384";
    let (aos, _, block) = start_with_block_frame(&mut h, &flags);
    let args: Vec<&str> = flags.iter().map(String::as_str).collect();
    let agentd_bin = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    let vol_objects = h.tmpfs_dir.join("objects");
    let vol_worlds = h.tmpfs_dir.join("worlds");
    let destroy = |h: &E2eHarness, wid: &str, fence: &str| {
        let (ok, _, err) = run_aos(
            &aos,
            &h.sock_path,
            &["world", "destroy", wid, "--fence", fence],
        );
        assert!(ok, "destroy {wid}: {err}");
    };

    // G11: the world's memory plus one more copy of the guest's is over its limit. The guest's
    // devtmpfs (110 MiB) and the page cache of its disk fill its memory.
    let (wid, fence) = create_fc_world(&aos, &h, &block, "600000");
    let r = fc_exec(
        &aos,
        &h,
        &wid,
        &fence,
        &["--timeout-ms", "60000"],
        "dd if=/dev/urandom of=/dev/fill bs=1048576 count=100 2>/dev/null && cat /dev/vda > /dev/null \
         && echo ram > /dev/fl-m && wc -c < /dev/fill",
    );
    assert_eq!(stdout_of(&r).trim(), "104857600", "{r}");
    let world_cg = h.cgroup_root.join(format!("epoch-1/w-{wid}"));
    let used = cgroup_value(&world_cg, "memory.current");
    let max = cgroup_value(&world_cg, "memory.max");
    assert!(
        used + FC_MEM > max,
        "the test needs a fuller guest: {used} of {max}"
    );
    let frame = checkpoint_as(&aos, &h, &wid, &fence, "volatile");
    assert_eq!(ooms(&world_cg), (0, 0));
    let r = fc_exec(&aos, &h, &wid, &fence, &[], "wc -c < /dev/fill");
    assert_eq!(stdout_of(&r).trim(), "104857600", "{r}");
    assert_eq!(restored_ram(&aos, &h, &frame), "ram\n");

    // A tmpfs without room for two copies of the memory.
    let avail = Command::new("df")
        .args(["-B1", "--output=avail"])
        .arg(&h.tmpfs_dir)
        .output()
        .unwrap();
    let avail: u64 = String::from_utf8_lossy(&avail.stdout)
        .lines()
        .nth(1)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let filler = h.tmpfs_dir.join("filler");
    let st = Command::new("fallocate")
        .args(["-l", &(avail - FC_MEM).to_string()])
        .arg(&filler)
        .status()
        .unwrap();
    assert!(st.success());
    let mut vol_before = dir_entries(&vol_objects);
    vol_before.sort();
    let out = spawn_checkpoint(&aos, &h, &wid, &fence, "volatile")
        .wait_with_output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("ERROR_CODE_RESOURCE_EXHAUSTED"), "{err}");
    let mut vol_after = dir_entries(&vol_objects);
    vol_after.sort();
    assert_eq!(vol_after, vol_before);
    let staging = vol_worlds.join(format!("w-{wid}.mem.vsnap"));
    assert_eq!(fs::metadata(&staging).unwrap().len(), 0);
    let r = fc_exec(&aos, &h, &wid, &fence, &[], "cat /dev/fl-m");
    assert_eq!(stdout_of(&r), "ram\n", "{r}");
    fs::remove_file(&filler).unwrap();
    checkpoint_as(&aos, &h, &wid, &fence, "volatile");
    assert_eq!(ooms(&world_cg), (0, 0));
    destroy(&h, &wid, &fence);

    let listing = |dir: &Path| {
        let mut v = dir_entries(dir);
        v.sort();
        v
    };
    // 1. Firecracker is killed during the snapshot.
    let (wid, fence) = create_fc_world(&aos, &h, &block, "600000");
    let (pool, vol) = (listing(&h.pool_dir.join("objects")), listing(&vol_objects));
    let procs = h.cgroup_root.join(format!("epoch-1/w-{wid}/cgroup.procs"));
    let mut cp = spawn_checkpoint(&aos, &h, &wid, &fence, "volatile");
    wait_reserved(&h, &wid, &mut cp);
    let pids = fs::read_to_string(&procs).unwrap();
    let mut kill = Command::new("kill");
    kill.arg("-9").args(pids.split_whitespace());
    assert!(kill.status().unwrap().success());
    let out = cp.wait_with_output().unwrap();
    assert!(
        !out.status.success(),
        "the Checkpoint of a killed VM succeeded"
    );
    assert_volatile_all_or_nothing(&h, &pool, &vol, "Firecracker killed");
    destroy(&h, &wid, &fence);
    assert_eq!(dir_entries(&vol_worlds), Vec::<String>::new());

    // 2. The world is destroyed during a Checkpoint.
    let (wid, fence) = create_fc_world(&aos, &h, &block, "600000");
    let (pool, vol) = (listing(&h.pool_dir.join("objects")), listing(&vol_objects));
    let mut cp = spawn_checkpoint(&aos, &h, &wid, &fence, "volatile");
    wait_reserved(&h, &wid, &mut cp);
    destroy(&h, &wid, &fence);
    let _ = cp.wait_with_output().unwrap();
    assert_volatile_all_or_nothing(&h, &pool, &vol, "destroyed during the Checkpoint");
    assert_eq!(dir_entries(&vol_worlds), Vec::<String>::new());

    // 3. agentd is killed during a Checkpoint.
    let (wid, fence) = create_fc_world(&aos, &h, &block, "600000");
    let (pool, vol) = (listing(&h.pool_dir.join("objects")), listing(&vol_objects));
    let mut cp = spawn_checkpoint(&aos, &h, &wid, &fence, "volatile");
    wait_reserved(&h, &wid, &mut cp);
    h.start_agentd_with(&agentd_bin, &args);
    let _ = cp.wait_with_output().unwrap();
    assert_volatile_all_or_nothing(&h, &pool, &vol, "agentd killed");
    assert_eq!(dir_entries(&vol_worlds), Vec::<String>::new());
    let (ok, out, err) = run_aos(&aos, &h.sock_path, &["--json", "frame", "list"]);
    assert!(ok, "{err}");
    assert!(!out.to_uppercase().contains("PREPARING"), "{out}");

    // 2 vCPUs: a Volatile and a Durable Checkpoint, each restored.
    let mut two = args.clone();
    two.extend(["--fc-vcpus", "2"]);
    h.start_agentd_with(&agentd_bin, &two);
    let (wid, fence) = create_fc_world(&aos, &h, &block, "600000");
    let r = fc_exec(
        &aos,
        &h,
        &wid,
        &fence,
        &[],
        "echo two-vcpus > /dev/fl-m; nproc",
    );
    assert_eq!(stdout_of(&r), "2\n", "{r}");
    let volatile = checkpoint_as(&aos, &h, &wid, &fence, "volatile");
    let durable = checkpoint_as(&aos, &h, &wid, &fence, "durable");
    assert_eq!(restored_ram(&aos, &h, &volatile), "two-vcpus\n");
    assert_eq!(restored_ram(&aos, &h, &durable), "two-vcpus\n");
    destroy(&h, &wid, &fence);
    assert_eq!(dir_entries(&vol_worlds), Vec::<String>::new());
}

// ---- ExportPatch of Firecracker frames through the Inspector VM (R-020 design §九) ----

/// [`firecracker_flags`] plus the Inspector, on the World's initramfs, and the host agent for
/// namespace worlds.
fn inspector_flags(timeout_secs: u64, max_inspections: usize) -> Option<Vec<String>> {
    let mut flags = firecracker_flags()?;
    let at = flags.iter().position(|f| f == "--guest-initrd").unwrap() + 1;
    let initrd = flags[at].clone();
    let agent = Path::new(DEFAULT_ROOTFS_STAGE).join("sbin/init");
    flags.extend([
        "--fc-inspector-initrd".into(),
        initrd.clone(),
        "--fc-inspector-initrd-sha256".into(),
        sha256_hex(Path::new(&initrd)),
        "--fc-inspect-timeout-secs".into(),
        timeout_secs.to_string(),
        "--max-concurrent-inspections".into(),
        max_inspections.to_string(),
        "--guest-agent-host-bin".into(),
        agent.to_str().unwrap().into(),
    ]);
    Some(flags)
}

fn spawn_patch(aos: &Path, h: &E2eHarness, target: &str, base: &str) -> Child {
    Command::new(aos)
        .arg("--socket")
        .arg(&h.sock_path)
        .args([
            "--owner", "e2e", "--json", "frame", "patch", target, "--base", base,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// The response of a [`spawn_patch`], or its error text.
fn patch_result(child: Child) -> Result<serde_json::Value, String> {
    let out = child.wait_with_output().unwrap();
    if out.status.success() {
        Ok(json_of(&String::from_utf8_lossy(&out.stdout)))
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

/// A [`spawn_patch`] that agentd has admitted, with the epoch frozen so that admitted
/// Inspectors stay: it returns once `running` of them hold a permit. A refusal for want of a
/// permit is retried for a while.
fn admitted_patch(aos: &Path, h: &E2eHarness, target: &str, base: &str, running: usize) -> Child {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let mut child = spawn_patch(aos, h, target, base);
        let err = loop {
            if inspections_running(h) == running {
                return child;
            }
            if child.try_wait().unwrap().is_some() {
                break patch_result(child).unwrap_err();
            }
            assert!(std::time::Instant::now() < deadline, "not admitted");
            std::thread::sleep(Duration::from_millis(50));
        };
        assert!(
            err.contains("RESOURCE_EXHAUSTED") && std::time::Instant::now() < deadline,
            "{err}"
        );
    }
}

/// `aos --json frame patch <target> --base <base>`.
fn patch(
    aos: &Path,
    h: &E2eHarness,
    target: &str,
    base: &str,
) -> Result<serde_json::Value, String> {
    patch_result(spawn_patch(aos, h, target, base))
}

/// Whatever an Inspector `i-<id>` has on the host: its scratch copies in `worlds/`, its jail,
/// its network namespace and its cgroup.
fn inspector_leftovers(h: &E2eHarness) -> Vec<String> {
    let jail = h.base_dir.join("run/jail");
    let mut dirs = vec![
        h.pool_dir.join("worlds"),
        jail.join("firecracker"),
        jail.join("netns"),
    ];
    dirs.extend(
        dir_entries(&h.cgroup_root)
            .into_iter()
            .map(|e| h.cgroup_root.join(e)),
    );
    dirs.iter()
        .flat_map(|d| {
            dir_entries(d)
                .into_iter()
                .filter(|n| n.starts_with("i-"))
                .map(move |n| d.join(n).display().to_string())
        })
        .collect()
}

/// How many Inspectors hold scratch copies now.
fn inspections_running(h: &E2eHarness) -> usize {
    dir_entries(&h.pool_dir.join("worlds"))
        .iter()
        .filter(|n| n.starts_with("i-") && n.ends_with(".target.img"))
        .count()
}

fn materialize_again(aos: &Path, h: &E2eHarness, tree: &str) -> String {
    let (ok, out, err) = run_aos(
        aos,
        &h.sock_path,
        &[
            "--json",
            "frame",
            "materialize-block",
            tree,
            "--disk-size-mib",
            "128",
        ],
    );
    assert!(ok, "materialize-block: {err}");
    json_of(&out)["frame_id"].as_str().unwrap().to_owned()
}

/// The same changes made in a Firecracker world and in a namespace world give the same patch,
/// whether the Firecracker frame is Durable or Volatile; two frames with one disk give an empty
/// patch; a tree is not compared with a disk image. Nothing of the Inspector is left.
#[test]
fn live_export_patch_of_firecracker_frames_matches_the_tree_path() {
    let Some(flags) = inspector_flags(120, 2) else {
        return;
    };
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    h.mount_volatile(1280);
    let (aos, tree, block) = start_with_block_frame(&mut h, &flags);
    let script = "mkdir -p /root/d && echo hello > /root/d/new.txt && \
                  printf '#!/bin/sh\\necho x\\n' > /root/d/run.sh && chmod +x /root/d/run.sh && \
                  ln -s new.txt /root/d/link && rm /etc/motd && echo changed >> /etc/hostname && sync";

    let (fw, ff) = create_fc_world(&aos, &h, &block, "600000");
    let r = fc_exec(&aos, &h, &fw, &ff, &[], script);
    assert_eq!(r["exit_code"], 0, "{r}");
    let durable = checkpoint_as(&aos, &h, &fw, &ff, "durable");
    let volatile = checkpoint_as(&aos, &h, &fw, &ff, "volatile");

    let (nw, nf) = create_world(&aos, &h, &tree, "600000");
    let r = fc_exec(&aos, &h, &nw, &nf, &[], script);
    assert_eq!(r["exit_code"], 0, "{r}");
    let ns = checkpoint_as(&aos, &h, &nw, &nf, "durable");

    let tree_patch = patch(&aos, &h, &ns, &tree).unwrap();
    // The base defaults to the lineage parent, the materialized frame.
    let fc_patch = patch(&aos, &h, &durable, "").unwrap();
    assert_eq!(fc_patch["base_frame_id"], block.as_str());
    for key in ["entries", "unified_diff", "blake3_hex"] {
        assert_eq!(fc_patch[key], tree_patch[key], "{key}");
    }
    let paths: Vec<&str> = fc_patch["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["path"].as_str().unwrap())
        .collect();
    for want in [
        "root/d/new.txt",
        "root/d/run.sh",
        "root/d/link",
        "etc/motd",
        "etc/hostname",
    ] {
        assert!(paths.contains(&want), "{want} in {paths:?}");
    }

    let vol_patch = patch(&aos, &h, &volatile, &block).unwrap();
    assert_eq!(vol_patch["blake3_hex"], fc_patch["blake3_hex"]);
    let same = patch(&aos, &h, &volatile, &durable).unwrap();
    assert_eq!(same["entries"], serde_json::json!([]), "{same}");

    for (target, base) in [
        (durable.as_str(), tree.as_str()),
        (ns.as_str(), block.as_str()),
    ] {
        let err = patch(&aos, &h, target, base).unwrap_err();
        assert!(
            err.contains("INVALID_ARGUMENT"),
            "{target} against {base}: {err}"
        );
    }

    for (wid, fence) in [(&fw, &ff), (&nw, &nf)] {
        let (ok, _, err) = run_aos(
            &aos,
            &h.sock_path,
            &["world", "destroy", wid, "--fence", fence],
        );
        assert!(ok, "destroy {wid}: {err}");
    }
    assert_eq!(inspector_leftovers(&h), Vec::<String>::new());
}

/// A target that does not mount, the concurrency limit, a target deleted mid-export, a
/// cancelled request, `kill -9` of agentd during an inspection and the deadline: each ends as
/// the design says and leaves nothing of the Inspector.
#[test]
fn live_export_patch_faults_leave_nothing() {
    let Some(flags) = inspector_flags(120, 2) else {
        return;
    };
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    let (aos, tree, block) = start_with_block_frame(&mut h, &flags);
    let agentd_bin = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    let jail = h.base_dir.join("run/jail");
    let (b2, b3, b4) = (
        materialize_again(&aos, &h, &tree),
        materialize_again(&aos, &h, &tree),
        materialize_again(&aos, &h, &tree),
    );

    // A target whose ext4 superblock is gone (root writes through the sealed mode): the
    // Inspector cannot mount it, and the error names that frame.
    {
        use std::os::unix::fs::FileExt;
        let img = h.pool_dir.join("objects").join(format!("f-{b3}-disk.img"));
        let f = fs::OpenOptions::new().write(true).open(&img).unwrap();
        f.write_all_at(&[0u8; 1024], 1024).unwrap();
    }
    let err = patch(&aos, &h, &b3, &block).unwrap_err();
    assert!(
        err.contains("INVALID_ARGUMENT") && err.contains(&format!("resource={b3}")),
        "{err}"
    );
    assert_eq!(inspector_leftovers(&h), Vec::<String>::new());

    // Below, the epoch's cgroup is frozen first: each Inspector then stops at its first
    // process, its guest never answers, and it stays in flight until thawed.
    let in_flight = |n: usize| {
        wait_until("the Inspectors run", 60, || {
            inspections_running(&h) == n
                && dir_entries(&jail.join("firecracker"))
                    .iter()
                    .filter(|e| e.starts_with("i-"))
                    .count()
                    == n
        })
    };

    // Two at once; a third is refused while they run.
    let frozen = freeze_epoch(&h, 1);
    let running = [
        spawn_patch(&aos, &h, &b2, &block),
        spawn_patch(&aos, &h, &b2, &block),
    ];
    in_flight(2);
    let err = patch(&aos, &h, &b2, &block).unwrap_err();
    assert!(err.contains("RESOURCE_EXHAUSTED"), "{err}");
    drop(frozen);
    for child in running {
        patch_result(child).unwrap();
    }
    assert_eq!(inspector_leftovers(&h), Vec::<String>::new());

    // The target deleted during the export: the copies come from the objects opened under the
    // lock (D6), so the export completes.
    let frozen = freeze_epoch(&h, 1);
    let child = spawn_patch(&aos, &h, &b2, &block);
    in_flight(1);
    let (ok, _, err) = run_aos(&aos, &h.sock_path, &["frame", "delete", &b2]);
    assert!(ok, "delete: {err}");
    drop(frozen);
    patch_result(child).unwrap();
    assert_eq!(inspector_leftovers(&h), Vec::<String>::new());

    // The client goes away while the guest sends nothing: the VM and the copies go long
    // before the deadline, and the permits come back.
    let frozen = freeze_epoch(&h, 1);
    let mut child = spawn_patch(&aos, &h, &b4, &block);
    in_flight(1);
    child.kill().unwrap();
    let _ = child.wait();
    wait_until("the cancelled Inspector is gone", 20, || {
        inspector_leftovers(&h).is_empty()
    });
    // Both permits are back: two Inspectors run at once. Its permit goes back just after
    // the cancelled Inspector's last file, so a refusal in between is retried.
    let both = [
        admitted_patch(&aos, &h, &b4, &block, 1),
        admitted_patch(&aos, &h, &b4, &block, 2),
    ];
    in_flight(2);
    drop(frozen);
    for child in both {
        patch_result(child).unwrap();
    }

    // kill -9 of agentd during an inspection: R2 removes the cgroup, the jail and the copies.
    // Only the VM is frozen here, once Firecracker runs: a child frozen before its exec would
    // still hold agentd's host lock.
    let child = spawn_patch(&aos, &h, &b4, &block);
    let _frozen = freeze_inspector_vm(&h);
    let short = inspector_flags(1, 2).unwrap();
    let args: Vec<&str> = short.iter().map(String::as_str).collect();
    h.start_agentd_with(&agentd_bin, &args);
    assert!(patch_result(child).is_err());
    assert!(
        !h.cgroup_root.join("epoch-1").exists(),
        "R2 removed the old epoch's cgroups"
    );
    assert_eq!(inspector_leftovers(&h), Vec::<String>::new());
    assert_eq!(jail_mount_count(&jail), 1);

    // The deadline (1 s here) ends an Inspector whose guest never answers.
    let frozen = freeze_epoch(&h, 2);
    let err = patch(&aos, &h, &b4, &block).unwrap_err();
    assert!(err.contains("--fc-inspect-timeout-secs"), "{err}");
    assert_eq!(inspector_leftovers(&h), Vec::<String>::new());
    drop(frozen);
}

/// Wait until an Inspector's Firecracker runs, then freeze its cgroup; thawed on drop.
fn freeze_inspector_vm(h: &E2eHarness) -> Thaw {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        let epochs = dir_entries(&h.cgroup_root)
            .into_iter()
            .filter(|n| n.starts_with("epoch-"));
        for epoch in epochs {
            let dir = h.cgroup_root.join(epoch);
            for vm in dir_entries(&dir)
                .into_iter()
                .filter(|n| n.starts_with("i-"))
            {
                let cg = dir.join(vm);
                let procs = fs::read_to_string(cg.join("cgroup.procs")).unwrap_or_default();
                let firecracker = procs.split_whitespace().any(|pid| {
                    fs::read_to_string(format!("/proc/{pid}/comm"))
                        .is_ok_and(|c| c.trim() == "firecracker")
                });
                if firecracker {
                    fs::write(cg.join("cgroup.freeze"), "1").unwrap();
                    return Thaw(cg.join("cgroup.freeze"));
                }
            }
        }
        assert!(std::time::Instant::now() < deadline, "no Inspector VM ran");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Freeze the cgroup of agentd's epoch `epoch`, made here if no VM or worker has made it yet,
/// so every VM started under it stops at its first process; thawed on drop.
fn freeze_epoch(h: &E2eHarness, epoch: u64) -> Thaw {
    let dir = h.cgroup_root.join(format!("epoch-{epoch}"));
    fs::create_dir_all(&dir).unwrap();
    let flag = dir.join("cgroup.freeze");
    fs::write(&flag, "1").unwrap();
    Thaw(flag)
}
