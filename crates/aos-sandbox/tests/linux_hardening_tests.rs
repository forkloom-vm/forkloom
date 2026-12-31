//! Live Linux `NamespaceDriver` privilege-isolation and resource-limit tests (`R-001`).
//!
//! Must run as root on Linux with `/var/lib/forkloom/guest-image/rootfs-stage` present.

#![cfg(target_os = "linux")]
#![deny(unsafe_code)]

#[path = "linux_hardening_tests/layers.rs"]
mod layers;
#[path = "linux_hardening_tests/net.rs"]
mod net;

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aos_guest::ErrorCode;
use aos_sandbox::{
    DEFAULT_CGROUP_SLICE_ROOT, DEFAULT_USERNS_HOST_BASE, DEFAULT_USERNS_ID_COUNT, ExecReply, ExecRequest, FreezeOptions, GuestAgentSource, IdMapRange, NamespaceDriver, ResourceLimits,
    SandboxDriver, SandboxError, SpawnWorldSpec, WorldHandle,
};
use aos_types::{EpochId, WorldId};

const ROOTFS_STAGE: &str = "/var/lib/forkloom/guest-image/rootfs-stage";

/// Scratch rootfs under a root-only (`0700`) parent, removed on drop.
struct Scratch {
    base: PathBuf,
    cgroup_root: PathBuf,
}

impl Scratch {
    fn new(prefix: &str) -> Option<Self> {
        Self::new_in(prefix, &std::env::temp_dir())
    }

    fn new_in(prefix: &str, dir: &Path) -> Option<Self> {
        if !Path::new(ROOTFS_STAGE).is_dir()
            || !Path::new("/sys/fs/cgroup/cgroup.controllers").exists()
        {
            eprintln!("skipping live hardening test: {ROOTFS_STAGE} or cgroup v2 not present");
            return None;
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let name = format!("aos-sandbox-{prefix}-{}-{nanos}", std::process::id());
        let base = dir.join(&name);
        let cgroup_root = Path::new(DEFAULT_CGROUP_SLICE_ROOT).join(&name);
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let ok = Command::new("cp")
            .args(["-a", ROOTFS_STAGE])
            .arg(base.join("rootfs"))
            .status()
            .unwrap()
            .success();
        assert!(ok, "copying rootfs-stage failed");
        Some(Self { base, cgroup_root })
    }

    fn rootfs(&self) -> PathBuf {
        self.base.join("rootfs")
    }

    /// Copied by another process: a child that a parallel test is starting shares this process's
    /// open files until its exec, and a program open for writing cannot be executed (`ETXTBSY`).
    fn copy_agent(&self, to: &Path) {
        let from = self.rootfs().join("sbin/init");
        assert!(
            Command::new("cp")
                .arg(from)
                .arg(to)
                .status()
                .unwrap()
                .success()
        );
    }

    fn spec(&self) -> SpawnWorldSpec {
        let mut spec = SpawnWorldSpec::new(
            WorldId::random(),
            EpochId::new(98).unwrap(),
            self.rootfs(),
            GuestAgentSource::InRootfs(PathBuf::from("/sbin/init")),
        );
        spec.cgroup_root = self.cgroup_root.clone();
        spec
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir(self.cgroup_root.join("epoch-98"));
        let _ = fs::remove_dir(&self.cgroup_root);
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn sh(world: &mut WorldHandle, id: &str, script: &str) -> ExecReply {
    world
        .exec(ExecRequest::new(
            id,
            vec!["/bin/sh".into(), "-c".into(), script.into()],
        ))
        .unwrap_or_else(|e| panic!("exec {id} failed: {e}"))
}

fn stdout(reply: &ExecReply) -> String {
    String::from_utf8_lossy(reply.stdout.head.as_slice())
        .trim()
        .to_owned()
}

/// `/proc/<pid>/status` field as whitespace-separated host ids.
fn status_ids(pid: u32, key: &str) -> Vec<u32> {
    let raw = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    raw.lines()
        .find_map(|l| l.strip_prefix(&format!("{key}:")))
        .unwrap_or_else(|| panic!("missing {key} in /proc/{pid}/status"))
        .split_whitespace()
        .map(|v| v.parse().unwrap())
        .collect()
}

fn assert_unprivileged_on_host(pid: u32) {
    let uids = status_ids(pid, "Uid");
    let gids = status_ids(pid, "Gid");
    assert!(
        uids.iter().all(|u| *u != 0),
        "sandbox uid 0 must not be host uid 0, got {uids:?}"
    );
    assert!(
        gids.iter().all(|g| *g != 0),
        "sandbox gid 0 must not be host gid 0, got {gids:?}"
    );
    let groups = status_ids(pid, "Groups");
    assert!(
        groups.is_empty(),
        "sandbox must not inherit host supplementary groups, got {groups:?}"
    );
}

#[test]
fn root_agentd_maps_sandbox_root_to_unprivileged_host_ids() {
    let Some(scratch) = Scratch::new("uid") else {
        return;
    };
    // Root-owned, root-only content must stay usable by sandbox root.
    fs::create_dir_all(scratch.rootfs().join("private")).unwrap();
    fs::set_permissions(
        scratch.rootfs().join("private"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    fs::write(scratch.rootfs().join("private/seed"), "seed").unwrap();

    let mut world = NamespaceDriver::new().spawn_world(scratch.spec()).unwrap();
    assert_unprivileged_on_host(world.info().host_pid.unwrap());

    // Inside the sandbox the workload is still uid 0 and owns the imported tree.
    let who = sh(&mut world, "id", "id -u; id -g; stat -c %u:%g /private/seed");
    assert_eq!(stdout(&who), "0\n0\n0:0");
    let write = sh(
        &mut world,
        "write",
        "cat /private/seed && echo changed > /private/seed && echo new > /private/added && mkdir /made",
    );
    assert_eq!(
        write.exit_code,
        Some(0),
        "sandbox root must be able to modify its rootfs: {}",
        String::from_utf8_lossy(write.stderr.head.as_slice())
    );

    // Sandbox mounts must not propagate into the host mount namespace.
    let host_mounts = fs::read_to_string("/proc/self/mountinfo").unwrap();
    assert!(
        !host_mounts.contains(scratch.base.to_str().unwrap()),
        "sandbox mounts leaked into host mountinfo:\n{host_mounts}"
    );
    world.destroy().unwrap();

    // On-disk ownership is unshifted, so checkpoints and re-forks are range-independent.
    for rel in ["private/seed", "private/added", "made"] {
        let m = fs::metadata(scratch.rootfs().join(rel)).unwrap();
        assert_eq!((m.uid(), m.gid()), (0, 0), "{rel} on-disk owner shifted");
    }
    assert_eq!(
        fs::read_to_string(scratch.rootfs().join("private/seed")).unwrap(),
        "changed\n"
    );
}

/// Kernel quotas (keys, epoll watches, pending signals, RLIMIT_NPROC) and DAC are per host uid.
#[test]
fn concurrent_worlds_get_disjoint_host_id_ranges() {
    let Some(scratch) = Scratch::new("id-ranges") else {
        return;
    };
    let worlds: Vec<WorldHandle> = (0..2)
        .map(|_| NamespaceDriver::new().spawn_world(scratch.spec()).unwrap())
        .collect();
    let bases: Vec<u32> = worlds
        .iter()
        .map(|w| {
            let pid = w.info().host_pid.unwrap();
            let (uids, gids) = (status_ids(pid, "Uid"), status_ids(pid, "Gid"));
            assert!(uids.iter().chain(&gids).all(|id| *id == uids[0]), "{uids:?} {gids:?}");
            uids[0]
        })
        .collect();
    assert_ne!(bases[0], bases[1], "two live worlds share host ids");
    for base in &bases {
        assert!(*base >= DEFAULT_USERNS_HOST_BASE, "{base:#x}");
        assert_eq!((base - DEFAULT_USERNS_HOST_BASE) % DEFAULT_USERNS_ID_COUNT, 0, "{base:#x}");
    }
    for mut w in worlds {
        w.destroy().unwrap();
    }
}

#[test]
fn rootfs_reachable_by_other_host_users_is_rejected() {
    let Some(scratch) = Scratch::new("perms") else {
        return;
    };
    // A setuid binary planted by the world would be setuid-root for every host user.
    fs::set_permissions(&scratch.base, fs::Permissions::from_mode(0o755)).unwrap();
    let err = NamespaceDriver::new().spawn_world(scratch.spec()).err();
    assert!(
        matches!(&err, Some(SandboxError::InvalidConfig(m)) if m.contains("0700")),
        "world-reachable rootfs must be rejected, got {err:?}"
    );
}

#[test]
fn setuid_file_planted_by_the_world_is_unusable_by_other_host_users() {
    let Some(scratch) = Scratch::new("setuid") else {
        return;
    };
    let mut world = NamespaceDriver::new().spawn_world(scratch.spec()).unwrap();
    let r = sh(&mut world, "plant", "cp /bin/busybox /pwn && chmod 4755 /pwn && chmod 755 /");
    assert_eq!(r.exit_code, Some(0), "{r:?}");
    world.destroy().unwrap();
    let pwn = scratch.rootfs().join("pwn");
    let m = fs::metadata(&pwn).unwrap();
    assert_eq!((m.uid(), m.mode() & 0o4000), (0, 0o4000), "precondition: setuid-root on disk");
    // From a shell: `setpriv` itself still traverses 0700 directories while it execs.
    let out = Command::new("setpriv")
        .args(["--reuid=65534", "--regid=65534", "--clear-groups", "sh", "-c", "exec \"$0\" id"])
        .arg(&pwn)
        .output()
        .unwrap();
    assert!(
        !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("Permission denied"),
        "host user nobody reached the planted setuid file: {out:?}"
    );
}

#[test]
fn bind_mounted_host_agent_works_from_root_only_dir_and_stays_readonly() {
    let Some(scratch) = Scratch::new("agent") else {
        return;
    };
    let host_dir = scratch.base.join("host-bin");
    fs::create_dir(&host_dir).unwrap();
    fs::set_permissions(&host_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let host_bin = host_dir.join("aos-guest");
    scratch.copy_agent(&host_bin);
    fs::set_permissions(&host_bin, fs::Permissions::from_mode(0o700)).unwrap();
    let before = fs::read(&host_bin).unwrap();

    let mut spec = scratch.spec();
    spec.guest_agent = GuestAgentSource::BindMountHostBinary {
        host_path: host_bin.clone(),
        guest_mount_path: PathBuf::from("/sbin/init"),
    };
    let mut world = NamespaceDriver::new().spawn_world(spec).unwrap();
    assert_unprivileged_on_host(world.info().host_pid.unwrap());
    let w = sh(
        &mut world,
        "tamper",
        "echo x >> /sbin/init || chmod 777 /sbin/init",
    );
    assert_ne!(w.exit_code, Some(0), "host aos-guest must be read-only");
    world.destroy().unwrap();
    assert_eq!(fs::read(&host_bin).unwrap(), before);
    assert_eq!(
        fs::metadata(&host_bin).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[test]
fn bind_mounted_host_agent_may_be_given_through_a_symlink() {
    let Some(scratch) = Scratch::new("agent-link") else {
        return;
    };
    let host_bin = scratch.base.join("aos-guest");
    scratch.copy_agent(&host_bin);
    let link = scratch.base.join("aos-guest-current");
    std::os::unix::fs::symlink(&host_bin, &link).unwrap();
    let mut spec = scratch.spec();
    spec.guest_agent = GuestAgentSource::BindMountHostBinary {
        host_path: link,
        guest_mount_path: PathBuf::from("/sbin/init"),
    };
    let mut world = NamespaceDriver::new().spawn_world(spec).expect("symlinked agent path");
    assert_eq!(world.ping(4).unwrap().nonce, 4);
    world.destroy().unwrap();
}

/// OCI images rarely have a usable `/sbin/init` mountpoint (alpine links it, usrmerge links
/// `/sbin` itself), so the agent goes into the sandbox's own `/dev` tmpfs instead.
#[test]
fn host_agent_in_dev_tmpfs_needs_no_mountpoint_in_the_image() {
    let Some(scratch) = Scratch::new("agent-dev") else {
        return;
    };
    let host_bin = scratch.base.join("aos-guest");
    scratch.copy_agent(&host_bin);
    let rootfs = scratch.rootfs();
    fs::remove_dir_all(rootfs.join("sbin")).unwrap();
    fs::create_dir_all(rootfs.join("usr/sbin")).unwrap();
    std::os::unix::fs::symlink("usr/sbin", rootfs.join("sbin")).unwrap();
    // Entries the image ships below `/dev` are hidden by the tmpfs and must not matter.
    fs::create_dir_all(rootfs.join("dev")).unwrap();
    let _ = fs::remove_file(rootfs.join("dev/null"));
    std::os::unix::fs::symlink("/etc/passwd", rootfs.join("dev/null")).unwrap();
    let _ = fs::remove_dir_all(rootfs.join("dev/shm"));
    std::os::unix::fs::symlink("/run/shm", rootfs.join("dev/shm")).unwrap();

    let mut spec = scratch.spec();
    spec.guest_agent = GuestAgentSource::BindMountHostBinary {
        host_path: host_bin.clone(),
        guest_mount_path: PathBuf::from("/dev/.forkloom-guest"),
    };
    let mut world = NamespaceDriver::new().spawn_world(spec).expect("agent in /dev tmpfs");
    assert_eq!(world.ping(7).unwrap().nonce, 7);
    let r = sh(
        &mut world,
        "dev",
        "test -c /dev/null && test -d /dev/shm && test -f /dev/.forkloom-guest && echo ok",
    );
    assert_eq!(stdout(&r), "ok", "{r:?}");
    let w = sh(&mut world, "tamper", "echo x >> /dev/.forkloom-guest || rm /dev/.forkloom-guest");
    assert_ne!(w.exit_code, Some(0), "host aos-guest must stay read-only and mounted");
    world.destroy().unwrap();
    assert!(
        fs::symlink_metadata(rootfs.join("dev/.forkloom-guest")).is_err(),
        "the agent mountpoint must not reach the world subvolume"
    );
}

#[test]
fn explicit_map_to_host_root_is_rejected_for_root_agentd() {
    let Some(scratch) = Scratch::new("map0") else {
        return;
    };
    for (uid, gid) in [(0, 5000), (5000, 0)] {
        let mut spec = scratch.spec();
        spec.uid_map = vec![IdMapRange::new(0, uid, 1)];
        spec.gid_map = vec![IdMapRange::new(0, gid, 1)];
        let err = NamespaceDriver::new().spawn_world(spec).err();
        assert!(
            matches!(err, Some(SandboxError::InvalidConfig(_))),
            "mapping to host id 0 must be rejected, got {err:?}"
        );
    }
}

#[test]
fn default_limits_are_enforced_on_the_world_cgroup() {
    let Some(scratch) = Scratch::new("limits") else {
        return;
    };
    let mut world = NamespaceDriver::new().spawn_world(scratch.spec()).unwrap();
    let cg = world.info().cgroup_path.clone().unwrap();
    let read = |f: &str| {
        fs::read_to_string(cg.join(f))
            .unwrap_or_else(|e| panic!("{f} unavailable on world cgroup: {e}"))
            .trim()
            .to_owned()
    };
    assert_eq!(read("memory.max"), (2u64 << 30).to_string());
    assert_eq!(read("memory.swap.max"), "0");
    assert_eq!(read("pids.max"), "512");
    world.destroy().unwrap();
}

#[test]
fn default_pids_limit_contains_a_fork_bomb() {
    let Some(scratch) = Scratch::new("pids") else {
        return;
    };
    let mut world = NamespaceDriver::new().spawn_world(scratch.spec()).unwrap();
    let cg = world.info().cgroup_path.clone().unwrap();
    // `setsid` execs, so the sleepers do not keep busybox's saved copies of the exec pipes open.
    sh(
        &mut world,
        "bomb",
        "i=0; while [ $i -lt 700 ]; do setsid sleep 60 >/dev/null 2>&1 & i=$((i+1)); done; true",
    );
    // The bomb itself is gone once its Exec ended, so look at what the kernel recorded.
    let peak: u64 = fs::read_to_string(cg.join("pids.peak"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(peak > 100, "fork bomb did not run, peak {peak}");
    assert!(peak <= 512, "fork bomb reached {peak} tasks");
    let events = fs::read_to_string(cg.join("pids.events")).unwrap();
    assert!(!events.contains("max 0"), "pids.max was never hit: {events}");
    assert_eq!(world.ping(7).expect("world survives").nonce, 7);
    world.destroy().unwrap();
}

/// Not even for a guest that does not answer.
#[test]
fn a_ping_does_not_wait_forever() {
    let Some(scratch) = Scratch::new("ping") else {
        return;
    };
    let mut spec = scratch.spec();
    spec.handshake_timeout = Duration::from_secs(3);
    let mut world = NamespaceDriver::new().spawn_world(spec).unwrap();
    let pid = world.info().host_pid.unwrap().to_string();
    let signal = |name: &str| {
        let sent = Command::new("kill").args([name, &pid]).status().unwrap();
        assert!(sent.success());
    };
    signal("-STOP");
    let (tx, rx) = std::sync::mpsc::channel();
    let asked = std::thread::spawn(move || {
        tx.send(world.ping(1).map(|_| ())).unwrap();
        world
    });
    let r = rx.recv_timeout(Duration::from_secs(20));
    signal("-CONT");
    let mut world = asked.join().unwrap();
    assert!(
        matches!(r, Ok(Err(SandboxError::Codec(_) | SandboxError::Io(_)))),
        "{r:?}"
    );
    // The late answer would be taken for the next one.
    assert!(matches!(
        world.ping(2),
        Err(SandboxError::ProtocolViolation(_))
    ));
    world.destroy().unwrap();
}

#[test]
fn exec_without_room_for_drain_threads_fails_and_keeps_the_world() {
    let Some(scratch) = Scratch::new("pids-tight") else {
        return;
    };
    // aos-guest's main and reaper threads plus the Exec child leave room for one drain thread
    // at 4 and for none at 3. The command must not end before the second one is tried.
    for pids_max in [3, 4] {
        let mut spec = scratch.spec();
        spec.limits.pids_max = Some(pids_max);
        let mut world = NamespaceDriver::new().spawn_world(spec).unwrap();
        let err = world
            .exec(ExecRequest::new(
                "tight",
                vec!["/bin/sleep".into(), "5".into()],
            ))
            .err();
        assert!(
            matches!(&err, Some(SandboxError::GuestError { code: ErrorCode::ExecFailed, message })
                if message.contains("drain thread")),
            "pids.max {pids_max}: {err:?}"
        );
        assert_eq!(world.ping(5).expect("aos-guest survives").nonce, 5);
        world.destroy().unwrap();
    }
}

#[test]
fn the_oom_killer_prefers_the_workload_over_aos_guest() {
    let Some(scratch) = Scratch::new("oom-adj") else {
        return;
    };
    let mut world = NamespaceDriver::new().spawn_world(scratch.spec()).unwrap();
    let r = sh(&mut world, "adj", "cat /proc/self/oom_score_adj /proc/1/oom_score_adj");
    assert_eq!(stdout(&r), "500\n0", "{r:?}");
    detach(&mut world, &["/bin/sh", "-c", "cat /proc/self/oom_score_adj > /tmp/adj.part && mv /tmp/adj.part /tmp/adj"])
        .unwrap();
    let r = sh(&mut world, "adj-detached", "for i in $(seq 50); do [ -e /tmp/adj ] && break; sleep 0.1; done; cat /tmp/adj");
    assert_eq!(stdout(&r), "500", "detached service: {r:?}");
    world.destroy().unwrap();
}

#[test]
fn explicit_limits_contain_memory_hog_and_write_cpu_max() {
    let Some(scratch) = Scratch::new("mem") else {
        return;
    };
    let mut spec = scratch.spec();
    spec.limits = ResourceLimits {
        memory_max_bytes: Some(48 << 20),
        pids_max: Some(64),
        cpu_max_percent: Some(150),
    };
    let mut world = NamespaceDriver::new().spawn_world(spec).unwrap();
    let cg = world.info().cgroup_path.clone().unwrap();
    assert_eq!(
        fs::read_to_string(cg.join("cpu.max")).unwrap().trim(),
        "150000 100000"
    );
    // `tail -c` buffers everything it might have to print.
    let hog = sh(
        &mut world,
        "hog",
        "head -c 200000000 /dev/zero | tail -c 150000000 | wc -c",
    );
    let events = fs::read_to_string(cg.join("memory.events")).unwrap();
    let oom_kills: u64 = events
        .lines()
        .find_map(|l| l.strip_prefix("oom_kill "))
        .unwrap()
        .parse()
        .unwrap();
    assert!(oom_kills >= 1, "expected an OOM kill, got {events} ({hog:?})");
    assert_ne!(stdout(&hog), "150000000", "hog escaped memory.max");
    assert_eq!(world.ping(9).expect("aos-guest survives OOM").nonce, 9);
    world.destroy().unwrap();
}

#[test]
fn none_limits_stay_unlimited() {
    let Some(scratch) = Scratch::new("nolimit") else {
        return;
    };
    let mut spec = scratch.spec();
    spec.limits = ResourceLimits {
        memory_max_bytes: None,
        pids_max: None,
        cpu_max_percent: None,
    };
    let mut world = NamespaceDriver::new().spawn_world(spec).unwrap();
    let cg = world.info().cgroup_path.clone().unwrap();
    for file in ["memory.max", "pids.max"] {
        let v = fs::read_to_string(cg.join(file)).unwrap_or_else(|_| "max".to_owned());
        assert_eq!(v.trim(), "max", "{file}");
    }
    world.destroy().unwrap();
}

fn exec_with_timeout(
    world: &mut WorldHandle,
    id: &str,
    script: &str,
    timeout: Duration,
) -> ExecReply {
    let mut req = ExecRequest::new(id, vec!["/bin/sh".into(), "-c".into(), script.into()]);
    req.timeout = Some(timeout);
    world
        .exec(req)
        .unwrap_or_else(|e| panic!("exec {id} failed: {e}"))
}

/// Host pids of every task in the world cgroup subtree.
fn world_pids(world: &WorldHandle) -> Vec<u32> {
    let cg = world.info().cgroup_path.clone().unwrap();
    let mut pids = Vec::new();
    for dir in [cg.clone(), cg.join("exec"), cg.join("detached")] {
        let raw = fs::read_to_string(dir.join("cgroup.procs")).unwrap_or_default();
        pids.extend(raw.lines().map(|l| l.trim().parse::<u32>().unwrap()));
    }
    pids
}

#[test]
fn exec_timeout_kills_background_descendants_and_keeps_the_world_usable() {
    let Some(scratch) = Scratch::new("exec-timeout") else {
        return;
    };
    let mut world = NamespaceDriver::new().spawn_world(scratch.spec()).unwrap();
    let agent = world.info().host_pid.unwrap();
    for (id, script) in [
        ("direct", "sleep 30"),
        ("grandchild", "sleep 30 & wait"),
        ("setsid", "setsid sleep 30 & wait"),
    ] {
        let start = Instant::now();
        let r = exec_with_timeout(&mut world, id, script, Duration::from_millis(500));
        assert!(r.timed_out, "{id}: {r:?}");
        assert!(r.cgroup_killed, "{id}: {r:?}");
        assert!(start.elapsed() < Duration::from_secs(2), "{id} hung");
        assert_eq!(world_pids(&world), vec![agent], "{id} left processes behind");
        assert_eq!(world.ping(3).expect("world stays usable").nonce, 3);
    }
    world.destroy().unwrap();
}

#[test]
fn foreground_exec_returns_and_leaves_no_processes_behind() {
    let Some(scratch) = Scratch::new("exec-end") else {
        return;
    };
    let mut world = NamespaceDriver::new().spawn_world(scratch.spec()).unwrap();
    let agent = world.info().host_pid.unwrap();
    for (id, script, leftovers) in [
        ("clean", "echo hi", false),
        ("pipe-holder", "sleep 30 & echo hi", true),
        (
            "daemon",
            "setsid sleep 30 </dev/null >/dev/null 2>&1 & echo hi",
            true,
        ),
        // Re-running right after a kill must not be hit by the previous exec's kill.
        ("again", "echo hi", false),
    ] {
        let start = Instant::now();
        let r = exec_with_timeout(&mut world, id, script, Duration::from_secs(10));
        assert_eq!(r.exit_code, Some(0), "{id}: {r:?}");
        assert!(!r.timed_out, "{id}: {r:?}");
        assert_eq!(stdout(&r), "hi", "{id}");
        assert!(start.elapsed() < Duration::from_secs(3), "{id} hung");
        // The daemon may not have left the fork yet, so only its absence afterwards is certain.
        if !leftovers {
            assert!(!r.cgroup_killed, "{id}: {r:?}");
        }
        assert_eq!(world_pids(&world), vec![agent], "{id} left processes behind");
    }
    world.destroy().unwrap();
}

#[test]
fn workload_cannot_reach_the_exec_cgroup_controls() {
    let Some(scratch) = Scratch::new("exec-fd") else {
        return;
    };
    let mut world = NamespaceDriver::new().spawn_world(scratch.spec()).unwrap();
    // Neither inherited fds nor reopening aos-guest's fds may move the workload out of `exec`.
    let r = exec_with_timeout(
        &mut world,
        "escape",
        "ls /proc/self/fd; for f in /proc/1/fd/*; do echo 0 > $f && echo WROTE $f; done 2>/dev/null; \
         cat /proc/self/cgroup",
        Duration::from_secs(5),
    );
    let out = stdout(&r);
    assert!(
        out.lines().any(|l| l.starts_with("0::") && l.ends_with("/exec")),
        "workload must run in and stay inside the exec cgroup:\n{out}"
    );
    for line in out.lines().filter(|l| l.starts_with("WROTE")) {
        let fd: u32 = line.rsplit('/').next().unwrap().parse().unwrap();
        assert!(fd < 10, "workload reopened a cgroup control fd: {out}");
    }
    assert!(
        !out.lines().any(|l| l.parse::<u32>().is_ok_and(|fd| fd >= 10)),
        "cgroup control fds leaked into the workload:\n{out}"
    );
    world.destroy().unwrap();
}

#[test]
fn workload_cannot_inspect_or_modify_aos_guest() {
    let Some(scratch) = Scratch::new("guest-mem") else {
        return;
    };
    let mut world = NamespaceDriver::new().spawn_world(scratch.spec()).unwrap();
    // `environ` and fd links only need PTRACE_MODE_READ, so unlike `mem` they are not masked by
    // `kernel.yama.ptrace_scope=1` and prove that the dumpable check itself rejects the workload.
    for probe in [
        "cat /proc/1/environ",
        "readlink /proc/1/fd/3",
        "exec 3<>/proc/1/mem",
    ] {
        let r = sh(&mut world, "probe", probe);
        assert_ne!(r.exit_code, Some(0), "{probe} must be denied: {r:?}");
    }
    // The workload itself stays dumpable.
    let own = sh(&mut world, "own", "cat /proc/self/environ >/dev/null && readlink /proc/self/fd/0");
    assert_eq!(own.exit_code, Some(0));
    world.destroy().unwrap();
}

#[test]
fn spawn_world_does_not_deadlock_while_other_threads_start() {
    let Some(scratch) = Scratch::new("spawn-race") else {
        return;
    };
    let stop = std::sync::atomic::AtomicBool::new(false);
    let (tx, rx) = std::sync::mpsc::channel();
    let stuck = std::thread::scope(|scope| {
        // glibc's set*id wrappers wait for threads that are just starting; after `clone3` those
        // threads do not exist in the child.
        for _ in 0..4 {
            scope.spawn(|| {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = std::thread::spawn(|| {}).join();
                }
            });
        }
        scope.spawn(|| {
            for i in 0..150 {
                let spawned = NamespaceDriver::new().spawn_world(scratch.spec());
                let _ = tx.send(i);
                // A world killed by the watchdog below ends the loop.
                let Ok(mut world) = spawned else { break };
                world.destroy().unwrap();
            }
        });
        let mut stuck = None;
        for i in 0..150 {
            if rx.recv_timeout(Duration::from_secs(10)).is_err() {
                stuck = Some(i);
                // Release the blocked spawn so the scope can end.
                let _ = fs::write(scratch.cgroup_root.join("epoch-98/cgroup.kill"), "1");
                break;
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        stuck
    });
    assert_eq!(stuck, None, "spawn_world deadlocked");
}

fn detach(world: &mut WorldHandle, argv: &[&str]) -> Result<ExecReply, SandboxError> {
    let mut req = ExecRequest::new("detached", argv.iter().map(|a| (*a).to_owned()).collect());
    req.detached = true;
    req.timeout = Some(Duration::from_secs(5));
    world.exec(req)
}

#[test]
fn detached_process_outlives_foreground_execs_until_the_world_is_destroyed() {
    let Some(scratch) = Scratch::new("detached") else {
        return;
    };
    let mut world = NamespaceDriver::new().spawn_world(scratch.spec()).unwrap();
    let cg = world.info().cgroup_path.clone().unwrap();
    let start = Instant::now();
    let r = detach(
        &mut world,
        &["/bin/sh", "-c", "echo noise; while :; do echo t >> /ticks; sleep 0.05; done"],
    )
    .unwrap();
    assert!(start.elapsed() < Duration::from_secs(2), "detached Exec waited");
    assert_eq!((r.exit_code, r.signal, r.timed_out), (None, None, false));
    assert_eq!(stdout(&r), "");

    let procs = || fs::read_to_string(cg.join("detached/cgroup.procs")).unwrap();
    let pid: u32 = procs().trim().parse().expect("one detached process");
    assert_unprivileged_on_host(pid);

    // Neither a clean nor a killed foreground Exec touches it.
    let alive = "a=$(wc -l < /ticks); sleep 0.3; b=$(wc -l < /ticks); test $b -gt $a";
    assert_eq!(sh(&mut world, "clean", "sleep 0.2; true").exit_code, Some(0));
    let killed = exec_with_timeout(&mut world, "kill", "sleep 9 & wait", Duration::from_millis(300));
    assert!(killed.timed_out && killed.cgroup_killed, "{killed:?}");
    assert_eq!(sh(&mut world, "alive", alive).exit_code, Some(0));

    // Checkpoint freezes and resumes it with the world.
    world.freeze_and_sync(FreezeOptions::disk_clean()).unwrap();
    let ticks = || fs::metadata(scratch.rootfs().join("ticks")).unwrap().len();
    let frozen = ticks();
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(ticks(), frozen, "detached process must freeze with its world");
    world.unfreeze(Duration::from_secs(5)).unwrap();
    assert_eq!(sh(&mut world, "resumed", alive).exit_code, Some(0));
    assert_eq!(procs().trim(), pid.to_string());

    // A command that cannot start is reported, and an exited one leaves no zombie behind.
    assert!(matches!(
        detach(&mut world, &["/no/such/binary"]),
        Err(SandboxError::GuestError { .. })
    ));
    detach(&mut world, &["/bin/sh", "-c", "exit 3"]).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let zombies = sh(&mut world, "zombies", "grep -l '^State:.Z' /proc/[0-9]*/status; true");
    assert_eq!(stdout(&zombies), "", "detached zombies must be reaped");

    world.destroy().unwrap();
    assert!(!cg.exists());
    assert!(!Path::new(&format!("/proc/{pid}")).exists(), "detached process survived destroy");
}

#[test]
fn detached_processes_share_the_world_pids_limit() {
    let Some(scratch) = Scratch::new("detached-pids") else {
        return;
    };
    let mut spec = scratch.spec();
    spec.limits.pids_max = Some(32);
    let mut world = NamespaceDriver::new().spawn_world(spec).unwrap();
    let mut refused = 0;
    for _ in 0..60 {
        if detach(&mut world, &["/bin/sh", "-c", "sleep 60"]).is_err() {
            refused += 1;
        }
    }
    assert!(refused >= 28, "only {refused} of 60 detached commands were refused");
    assert_eq!(world.ping(5).expect("aos-guest survives").nonce, 5);

    // With one or two task slots left a foreground Exec can start its child but not both output
    // drain threads; it must fail on its own and leave aos-guest and the services running. The
    // command lasts, because one that has ended makes room for the second thread.
    let cg = world.info().cgroup_path.clone().unwrap();
    let read = |f: &str| fs::read_to_string(cg.join(f)).unwrap();
    for free in 1..=2u32 {
        let before: u32 = read("pids.current").trim().parse().unwrap();
        let victim = read("detached/cgroup.procs").lines().next().unwrap().to_owned();
        assert!(Command::new("kill").args(["-9", &victim]).status().unwrap().success());
        let deadline = Instant::now() + Duration::from_secs(5);
        while read("pids.current").trim().parse::<u32>().unwrap() >= before {
            assert!(Instant::now() < deadline, "killed service was not reaped");
            std::thread::sleep(Duration::from_millis(10));
        }
        let services = read("detached/cgroup.procs").lines().count();
        let err = world
            .exec(ExecRequest::new(
                "fg",
                vec!["/bin/sleep".into(), "5".into()],
            ))
            .err();
        assert!(
            matches!(&err, Some(SandboxError::GuestError { code: ErrorCode::ExecFailed, .. })),
            "{free} free slot(s): {err:?}"
        );
        assert_eq!(world.ping(6).expect("aos-guest survives").nonce, 6);
        assert_eq!(read("detached/cgroup.procs").lines().count(), services, "services died");
    }
    world.destroy().unwrap();
}
