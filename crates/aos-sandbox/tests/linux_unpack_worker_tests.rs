//! Live tests of the `aos-unpack` worker sandbox (R-009 design-final §十一.2). Root only.
//!
//! Needs the static worker: `cargo build -p aos-unpack --release --target
//! x86_64-unknown-linux-musl`, or `FORKLOOM_UNPACK_WORKER=<path>`. As root, a missing worker
//! fails the test instead of skipping it, so a regression run cannot go green without it.

#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use aos_sandbox::linux_sys;
use aos_sandbox::unpack_worker::{
    ChildExit, UnpackWorker, UnpackWorkerConfig, WorkerJob, unpack_worker_unavailable,
};
use aos_sandbox::{DEFAULT_CGROUP_SLICE_ROOT, DEFAULT_USERNS_HOST_BASE};

pub fn worker_bin() -> PathBuf {
    std::env::var_os("FORKLOOM_UNPACK_WORKER").map(PathBuf::from).unwrap_or_else(|| {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/x86_64-unknown-linux-musl/release/aos-unpack")
    })
}

struct Scratch {
    cfg: UnpackWorkerConfig,
    dir: PathBuf,
}

impl Scratch {
    fn new(tag: &str) -> Option<Self> {
        if !cfg!(target_arch = "x86_64") || linux_sys::current_euid_egid().0 != 0 {
            eprintln!("skipping unpack worker test: needs root on x86_64");
            return None;
        }
        let bin = worker_bin();
        assert!(bin.is_file(), "root run without the unpack worker at {}", bin.display());
        let cgroup_root = Path::new(DEFAULT_CGROUP_SLICE_ROOT).join(format!("test-unpack-{tag}-{}", std::process::id()));
        let dir = std::env::temp_dir().join(format!("forkloom-unpack-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg = UnpackWorkerConfig {
            worker_bin: bin,
            cgroup_root,
            epoch: 7,
            memory_max: 256 * 1024 * 1024,
            memory_total: None,
            spawn_timeout: Duration::from_secs(5),
        };
        assert_eq!(unpack_worker_unavailable(&cfg), None);
        Some(Self { cfg, dir })
    }

    fn target(&self, name: &str) -> PathBuf {
        let t = self.dir.join(name);
        fs::create_dir(&t).unwrap();
        fs::set_permissions(&t, fs::Permissions::from_mode(0o700)).unwrap();
        t
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
        let _ = fs::remove_dir(self.cfg.cgroup_root.join(format!("epoch-{}", self.cfg.epoch)));
        let _ = fs::remove_dir(&self.cfg.cgroup_root);
    }
}

fn frame(json: &str) -> Vec<u8> {
    let mut out = (json.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(json.as_bytes());
    out
}

fn read_reply(ipc: &mut File) -> serde_json::Value {
    let mut len = [0u8; 4];
    ipc.read_exact(&mut len).unwrap();
    let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
    ipc.read_exact(&mut body).unwrap();
    serde_json::from_slice(&body).unwrap()
}

fn host_uid(pid: i32) -> u32 {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let line = status.lines().find(|l| l.starts_with("Uid:")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

#[test]
fn the_worker_sandbox_refuses_what_a_compromised_worker_would_try() {
    let Some(s) = Scratch::new("probe") else { return };
    let target = s.target("t");
    let mut w = UnpackWorker::spawn(&s.cfg, None, WorkerJob::Import).unwrap();
    let pid = w.pid();
    let uid = host_uid(pid);
    assert!(uid >= DEFAULT_USERNS_HOST_BASE && uid.is_multiple_of(65536), "worker runs as host uid {uid}");
    let cg = w.cgroup().to_path_buf();
    assert_eq!(fs::read_to_string(cg.join("pids.max")).unwrap().trim(), "1");
    assert_eq!(fs::read_to_string(cg.join("cgroup.procs")).unwrap().trim(), pid.to_string());

    let mut ipc = w.ipc_file().unwrap();
    ipc.write_all(&frame(r#"{"Start":"SelfTest"}"#)).unwrap();
    let mnt = w.target_mount(&target).unwrap();
    linux_sys::send_with_fd(w.ipc_fd(), &frame(r#""Write""#), std::os::fd::AsRawFd::as_raw_fd(&mnt)).unwrap();
    drop(mnt);
    let reply = read_reply(&mut ipc);
    let probes: BTreeMap<String, String> = reply["Probes"]
        .as_array()
        .unwrap_or_else(|| panic!("unexpected reply {reply}"))
        .iter()
        .map(|p| (p[0].as_str().unwrap().to_owned(), p[1].as_str().unwrap().to_owned()))
        .collect();
    let expect = [
        ("getuid", "0"),
        ("geteuid", "0"),
        ("open /etc/passwd", "errno 2"),
        ("open /proc/self", "errno 2"),
        ("open /dev/null", "errno 2"),
        ("socket AF_INET", "errno 1"),
        ("socket AF_UNIX", "errno 1"),
        ("ioctl btrfs subvol create", "errno 1"),
        ("fsetxattr", "errno 1"),
        ("mknodat fifo", "errno 1"),
        ("mknodat char", "errno 1"),
        ("execve", "errno 1"),
        ("mmap PROT_EXEC", "errno 1"),
        ("clone", "errno 1"),
        ("fcntl F_DUPFD", "errno 1"),
        ("create file in target", "ok"),
        ("fchown 1000:1000", "ok"),
        ("fchown 70000", "errno 22"),
        ("fchmod 0000", "ok"),
        ("open 0000 file O_RDONLY", "errno 13"),
        ("linkat flags 0", "ok"),
        ("linkat AT_EMPTY_PATH", "errno 1"),
        ("linkat from outside the target", "errno 18"),
        ("openat .. stays at target root", "true"),
        ("sendmsg", "errno 1"),
        ("prctl", "errno 1"),
    ];
    for (name, want) in expect {
        assert_eq!(probes.get(name).map(String::as_str), Some(want), "probe {name:?}; all: {probes:?}");
    }
    assert_eq!(w.wait_for(Duration::from_secs(5)).unwrap(), Some(ChildExit::Exited(0)));

    // On disk the owner is unshifted and nothing else was created.
    let m = fs::metadata(target.join("probe-file")).unwrap();
    assert_eq!((m.uid(), m.gid(), m.mode() & 0o7777, m.nlink()), (1000, 1000, 0, 2));
    let mut names: Vec<String> = fs::read_dir(&target).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    assert_eq!(names, ["probe-file", "probe-link"]);

    drop(w);
    assert!(!cg.exists(), "worker cgroup left behind");
}

#[test]
fn a_killed_worker_is_reaped_and_its_cgroup_removed() {
    let Some(s) = Scratch::new("kill") else { return };
    let mut w = UnpackWorker::spawn(&s.cfg, None, WorkerJob::Import).unwrap();
    let cg = w.cgroup().to_path_buf();
    assert_eq!(w.wait(true).unwrap(), None, "worker waits for Start");
    w.kill();
    assert_eq!(w.wait_for(Duration::from_secs(5)).unwrap(), Some(ChildExit::Signaled(9)));
    assert!(w.killed_by_us());
    drop(w);
    assert!(!cg.exists());
}
