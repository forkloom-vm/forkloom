//! Real `Tar` and `Oci` jobs through the sandboxed worker, under its allowlist (R-009
//! design-final §十.2, §十一.6, §十一.7). Root only.
//!
//! Needs the static worker: `cargo build -p aos-unpack --release --target
//! x86_64-unknown-linux-musl`, or `FORKLOOM_UNPACK_WORKER=<path>`. As root, a missing worker
//! fails the test instead of skipping it.

#![cfg(target_os = "linux")]

#[path = "../../aos-store/tests/oci_fixture/mod.rs"]
mod oci_fixture;

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use aos_sandbox::linux_sys;
use aos_sandbox::unpack_worker::{
    ChildExit, UnpackWorker, UnpackWorkerConfig, WorkerJob, unpack_worker_unavailable,
};
use aos_sandbox::DEFAULT_CGROUP_SLICE_ROOT;
use aos_store::unpack_ipc::{FromWorker, Job, ToWorker, encode, max_from_worker_frame, read_frame};
use aos_store::{OciImportOptions, OciPlatform, TarImportOptions};
use oci_fixture::{Image, Layer, RawTar, sha256_hex, spool};

fn worker_bin() -> PathBuf {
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
            eprintln!("skipping unpack worker job test: needs root on x86_64");
            return None;
        }
        let bin = worker_bin();
        assert!(bin.is_file(), "root run without the unpack worker at {}", bin.display());
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("forkloom-unpack-job-{tag}-{pid}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg = UnpackWorkerConfig {
            worker_bin: bin,
            cgroup_root: Path::new(DEFAULT_CGROUP_SLICE_ROOT).join(format!("test-unpack-job-{tag}-{pid}")),
            epoch: 3,
            memory_max: 256 * 1024 * 1024,
            memory_total: None,
            spawn_timeout: Duration::from_secs(5),
        };
        assert_eq!(unpack_worker_unavailable(&cfg), None);
        Some(Self { cfg, dir })
    }

    fn target(&self) -> PathBuf {
        let t = self.dir.join("target");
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

fn send(ipc: &mut File, msg: &ToWorker) {
    ipc.write_all(&encode(msg).unwrap()).unwrap();
}

fn send_write(w: &UnpackWorker, target: &Path) {
    let mnt = w.target_mount(target).unwrap();
    linux_sys::send_with_fd(w.ipc_fd(), &encode(&ToWorker::Write).unwrap(), mnt.as_raw_fd()).unwrap();
}

fn reply(ipc: &mut File) -> FromWorker {
    read_frame(ipc, max_from_worker_frame(OciImportOptions::default().max_json_bytes)).unwrap()
}

fn finish(mut w: UnpackWorker) {
    assert_eq!(w.wait_for(Duration::from_secs(5)).unwrap(), Some(ChildExit::Exited(0)));
    if let Some(peak) = w.memory_peak() {
        eprintln!("worker memory.peak = {peak}");
    }
    let cg = w.cgroup().to_path_buf();
    drop(w);
    assert!(!cg.exists(), "worker cgroup left behind");
}

fn meta(p: &Path) -> (u32, u32, u32, u64) {
    let m = fs::symlink_metadata(p).unwrap();
    (m.uid(), m.gid(), m.mode() & 0o7777, m.nlink())
}

/// Every entry kind, plus hardlink groups whose source the worker cannot open for reading.
fn mixed_tar() -> Vec<u8> {
    let mut t = RawTar::default();
    t.dir("etc/")
        .file("etc/hello", b"hello world")
        .file_owned("etc/secret", b"s", 0o600, 1000, 1000)
        .hardlink("etc/secret-link", "etc/secret")
        .file_owned("etc/none", b"n", 0o000, 0, 0)
        .hardlink("etc/none-link", "etc/none")
        .file_owned("etc/exec-only", b"x", 0o111, 0, 0)
        .hardlink("etc/exec-only-link", "etc/exec-only")
        .symlink("etc/sh", "hello")
        .dir_owned("home/", 0o750, 1000, 1000);
    t.finish()
}

#[test]
fn a_tar_job_unpacks_every_entry_kind_and_leaves_owners_at_zero() {
    let Some(s) = Scratch::new("tar") else { return };
    let target = s.target();
    let input = spool(&mixed_tar());
    let w = UnpackWorker::spawn(&s.cfg, Some(&input), WorkerJob::Import).unwrap();
    let mut ipc = w.ipc_file().unwrap();
    send(&mut ipc, &ToWorker::Start(Job::Tar((&TarImportOptions::default()).into())));
    send_write(&w, &target);
    let r = reply(&mut ipc);
    assert_eq!(r, FromWorker::Done, "{r:?}");
    finish(w);

    assert_eq!(fs::read(target.join("etc/hello")).unwrap(), b"hello world");
    for (name, mode) in [("etc/secret", 0o600), ("etc/none", 0o000), ("etc/exec-only", 0o111)] {
        let (uid, gid, m, nlink) = meta(&target.join(name));
        assert_eq!((uid, gid, nlink), (0, 0, 2), "{name}");
        assert_eq!(m & 0o777, mode, "{name}");
        let link = target.join(format!("{name}-link"));
        assert_eq!(fs::metadata(&link).unwrap().ino(), fs::metadata(target.join(name)).unwrap().ino());
    }
    assert_eq!(fs::read_link(target.join("etc/sh")).unwrap(), Path::new("hello"));
}

#[test]
fn an_unsafe_tar_entry_is_reported_as_a_failure() {
    let Some(s) = Scratch::new("tarbad") else { return };
    let target = s.target();
    let mut t = RawTar::default();
    t.file("../escape", b"x");
    let input = spool(&t.finish());
    let w = UnpackWorker::spawn(&s.cfg, Some(&input), WorkerJob::Import).unwrap();
    let mut ipc = w.ipc_file().unwrap();
    send(&mut ipc, &ToWorker::Start(Job::Tar((&TarImportOptions::default()).into())));
    send_write(&w, &target);
    let r = reply(&mut ipc);
    assert!(matches!(r, FromWorker::Failed { kind: aos_store::unpack_ipc::FailKind::UnsafeTarEntry, .. }), "{r:?}");
    finish(w);
    assert!(!s.dir.join("escape").exists());
}

#[test]
fn an_oci_job_plans_then_writes_with_image_owners() {
    let Some(s) = Scratch::new("oci") else { return };
    let target = s.target();
    let base = {
        let mut t = RawTar::default();
        t.dir("etc/")
            .file_owned("etc/app", b"app", 0o600, 1000, 1000)
            .hardlink("etc/app-link", "etc/app")
            .file_owned("etc/none", b"n", 0o000, 1000, 1000)
            .hardlink("etc/none-link", "etc/none")
            .file_owned("etc/exec-only", b"x", 0o111, 0, 42)
            .hardlink("etc/exec-only-link", "etc/exec-only")
            .file("etc/gone", b"g")
            .symlink("bin/sh", "/bin/busybox")
            .dir_owned("tmp/", 0o1777, 0, 0)
            .header(&oci_fixture::Hdr::new("dev/console", b'3'));
        t.finish()
    };
    let top = {
        let mut t = RawTar::default();
        t.whiteout("etc/.wh.gone").file("etc/new", b"new");
        t.finish()
    };
    let built = Image::new(vec![Layer::gzip(base), Layer::plain(top)]).build();
    let input = spool(&built.archive);
    let opts = OciImportOptions::default();

    let w = UnpackWorker::spawn(&s.cfg, Some(&input), WorkerJob::Import).unwrap();
    let mut ipc = w.ipc_file().unwrap();
    send(
        &mut ipc,
        &ToWorker::Start(Job::Oci {
            opts: (&opts).into(),
            platform: (&OciPlatform::host()).into(),
        }),
    );
    let FromWorker::Planned(summary) = reply(&mut ipc) else { panic!("no Planned") };
    summary.validate().unwrap();
    assert_eq!(summary.manifest_digest, format!("sha256:{}", sha256_hex(&built.manifest)));
    assert_eq!(summary.config_digest, format!("sha256:{}", sha256_hex(&built.config)));
    assert_eq!(summary.skipped_special_entries, 1);
    assert_eq!(summary.image_config.cmd, ["/bin/sh"]);
    send_write(&w, &target);
    let r = reply(&mut ipc);
    assert_eq!(r, FromWorker::Done, "{r:?}");
    finish(w);

    assert_eq!(meta(&target.join("etc/app")), (1000, 1000, 0o600, 2));
    assert_eq!(meta(&target.join("etc/none")), (1000, 1000, 0o000, 2));
    assert_eq!(meta(&target.join("etc/exec-only")), (0, 42, 0o111, 2));
    assert_eq!(meta(&target.join("tmp")).2, 0o1777);
    assert!(!target.join("etc/gone").exists());
    assert!(!target.join("dev/console").exists());
    let mut buf = String::new();
    File::open(target.join("etc/new")).unwrap().read_to_string(&mut buf).unwrap();
    assert_eq!(buf, "new");
    assert_eq!(fs::read_link(target.join("bin/sh")).unwrap(), Path::new("/bin/busybox"));
}

#[test]
fn closing_the_socket_after_planned_ends_the_worker_cleanly() {
    let Some(s) = Scratch::new("ocistop") else { return };
    let built = Image::new(vec![Layer::gzip({
        let mut t = RawTar::default();
        t.file("a", b"a");
        t.finish()
    })])
    .build();
    let input = spool(&built.archive);
    let opts = OciImportOptions::default();
    let w = UnpackWorker::spawn(&s.cfg, Some(&input), WorkerJob::Import).unwrap();
    let mut ipc = w.ipc_file().unwrap();
    send(
        &mut ipc,
        &ToWorker::Start(Job::Oci {
            opts: (&opts).into(),
            platform: (&OciPlatform::host()).into(),
        }),
    );
    assert!(matches!(reply(&mut ipc), FromWorker::Planned(_)));
    drop(ipc);
    // The parent keeps its own end in `w`; shut it so the worker sees EOF.
    // SAFETY: plain syscall on a socket fd `w` owns.
    assert_eq!(unsafe { libc::shutdown(w.ipc_fd(), libc::SHUT_WR) }, 0);
    finish(w);
}

/// Run one OCI job on `archive` with a 1 GiB limit and report the cgroup's `memory.peak`.
fn measure_oci_peak(s: &Scratch, archive: &File, what: &str) {
    let target = s.target();
    let mut cfg = s.cfg.clone();
    // GATE6_MEMORY_MIB lowers the limit to see whether the job still fits.
    let mib: u64 = std::env::var("GATE6_MEMORY_MIB").ok().and_then(|v| v.parse().ok()).unwrap_or(1024);
    cfg.memory_max = mib * 1024 * 1024;
    let opts = OciImportOptions::default();
    let w = UnpackWorker::spawn(&cfg, Some(archive), WorkerJob::Import).unwrap();
    let mut ipc = w.ipc_file().unwrap();
    send(
        &mut ipc,
        &ToWorker::Start(Job::Oci {
            opts: (&opts).into(),
            platform: (&OciPlatform::host()).into(),
        }),
    );
    let r = reply(&mut ipc);
    assert!(matches!(r, FromWorker::Planned(_)), "{what}: {r:?}");
    let after_pass1 = w.memory_peak();
    send_write(&w, &target);
    let r = reply(&mut ipc);
    assert_eq!(r, FromWorker::Done, "{what}");
    eprintln!("GATE6 {what}: memory.peak after pass 1 = {after_pass1:?}, at exit = {:?}", w.memory_peak());
    finish(w);
}

/// R-009 design-final §十.6, real image. `FORKLOOM_OCI_PYTHON_DIR` names an OCI layout dir.
#[test]
#[ignore = "measurement for gate 6; run explicitly as root"]
fn gate6_memory_peak_python_slim() {
    let Some(dir) = std::env::var_os("FORKLOOM_OCI_PYTHON_DIR") else {
        eprintln!("skipping gate 6 python: FORKLOOM_OCI_PYTHON_DIR is not set");
        return;
    };
    let Some(s) = Scratch::new("gate6py") else { return };
    let tar = s.dir.join("python.tar");
    let ok = std::process::Command::new("tar")
        .arg("-C")
        .arg(&dir)
        .arg("-cf")
        .arg(&tar)
        .arg(".")
        .status()
        .unwrap()
        .success();
    assert!(ok);
    measure_oci_peak(&s, &File::open(&tar).unwrap(), "python:3.12-slim");
}

/// R-009 design-final §十.6, synthetic image near the tree-node and name-byte limits:
/// 450 000 empty files with ~55-byte names in 500 directories, one plain layer (longer names
/// trip the 64 MiB name budget first).
#[test]
#[ignore = "measurement for gate 6; run explicitly as root"]
fn gate6_memory_peak_synthetic_near_limits() {
    let Some(s) = Scratch::new("gate6syn") else { return };
    let mut t = RawTar::default();
    for d in 0..500 {
        t.dir(&format!("d{d:03}/"));
    }
    let pad = "p".repeat(40);
    for i in 0..450_000u32 {
        t.file(&format!("d{:03}/{pad}{i:07}", i % 500), b"");
    }
    let built = Image::new(vec![Layer::plain(t.finish())]).build();
    let archive = s.dir.join("synthetic.tar");
    fs::write(&archive, &built.archive).unwrap();
    drop(built);
    measure_oci_peak(&s, &File::open(&archive).unwrap(), "synthetic 450k entries");
}
