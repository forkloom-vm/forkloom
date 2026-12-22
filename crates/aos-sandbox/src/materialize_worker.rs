//! The materialize worker: a static `mke2fs -d` that writes a frame's tree into a block image
//! (R-012 design §4.2).
//!
//! `mke2fs` walks an untrusted tree, so it is treated as compromised. [`run_materialize`]
//! starts it the way [`crate::unpack_worker`] starts `aos-unpack`: its own user, mount, pid,
//! network, ipc and uts namespaces, a fresh `<cgroup_root>/epoch-<e>/<name>` cgroup entered at
//! birth, a host id range `H` from the pool worlds use, and an empty read-only tmpfs root.
//! Differences:
//! - the root holds three detached mounts and nothing else: `/mke2fs` (read-only),
//!   `/out` (the target image file, `nosuid,nodev,noexec`) and `/src` (the tree, read-only,
//!   idmapped with the worker's user namespace, `nosuid,nodev,noexec`), sent over a socket
//!   once that namespace exists;
//! - the bounding set keeps only `CAP_DAC_READ_SEARCH` (to read `0700`/`0600` entries owned by
//!   other ids);
//! - `RLIMIT_FSIZE` = the image size, with `SIGXFSZ` ignored, so growing the image fails with
//!   `EFBIG`;
//! - `mke2fs` is exec'd under [`build_x86_64_materialize_filter`], an allowlist;
//! - its stderr goes to a pipe drained into a bounded buffer.
//!
//! The host mount namespace never sees any of these mounts. After the worker is reaped, its
//! cgroup must report `populated 0` (after a `cgroup.kill` if need be) before the id range is
//! handed back; otherwise the range stays reserved and the run fails.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::time::Duration;

#[cfg(target_os = "linux")]
use crate::seccomp::build_x86_64_materialize_filter;

/// Default `memory.max` of the worker's cgroup.
pub const DEFAULT_MATERIALIZE_MEMORY_MAX: u64 = 1024 * 1024 * 1024;

/// ext4 features of every materialized image. `none,` first: without `/etc/mke2fs.conf`
/// (the worker has no `/etc`) the built-in defaults of e2fsprogs 1.47.4 add `orphan_file`
/// and `metadata_csum_seed`, and `-O` only edits defaults.
pub const MKE2FS_FEATURES: &str = "none,has_journal,ext_attr,resize_inode,dir_index,filetype,extent,64bit,\
flex_bg,sparse_super,large_file,huge_file,dir_nlink,extra_isize,metadata_csum";

/// Bytes of the worker's stderr kept; the rest is dropped.
pub const MAX_STDERR_BYTES: usize = 16 * 1024;

/// Where and how to run the worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterializeConfig {
    /// Static `mke2fs` on the host.
    pub mkfs_bin: PathBuf,
    /// cgroup v2 directory that holds the `epoch-<e>` directories (shared with worlds).
    pub cgroup_root: PathBuf,
    /// `agentd`'s current epoch.
    pub epoch: u64,
    /// `memory.max` of the worker's cgroup (`memory.swap.max` is 0).
    pub memory_max: u64,
    /// How long the child may take to reach `execve`.
    pub spawn_timeout: Duration,
    /// How long to wait for the cgroup to empty after the worker is reaped, before and again
    /// after `cgroup.kill`.
    pub reap_timeout: Duration,
    /// Unlisted syscalls kill the worker instead of failing with `EPERM`. For gate runs and
    /// tests, so a syscall missing from the allowlist cannot go unnoticed.
    pub kill_on_unlisted_syscall: bool,
}

#[cfg(target_os = "linux")]
impl MaterializeConfig {
    fn filter(&self) -> Vec<crate::seccomp::SockFilter> {
        build_x86_64_materialize_filter(if self.kill_on_unlisted_syscall {
            crate::seccomp::SECCOMP_RET_KILL_PROCESS
        } else {
            crate::seccomp::ret_errno(crate::seccomp::EPERM)
        })
    }
}

/// Why the worker cannot run here; `None` when it can.
#[must_use]
pub fn materialize_worker_unavailable(cfg: &MaterializeConfig) -> Option<String> {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Some("the materialize worker needs Linux on x86_64".into());
    }
    #[cfg(target_os = "linux")]
    if crate::linux_sys::current_euid_egid().0 != 0 {
        return Some("the materialize worker needs agentd to run as root".into());
    }
    if !cfg.mkfs_bin.is_file() {
        return Some(format!(
            "mke2fs binary {} not found",
            cfg.mkfs_bin.display()
        ));
    }
    let on_cgroup2 = cfg
        .cgroup_root
        .ancestors()
        .find(|p| p.exists())
        .is_some_and(|p| p.join("cgroup.controllers").is_file());
    if !on_cgroup2 {
        return Some(format!(
            "cgroup root {} is not on cgroup v2",
            cfg.cgroup_root.display()
        ));
    }
    None
}

/// How a run ended. Infrastructure failures are `Err` from [`run_materialize`] instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterializeOutcome {
    /// `Exited(code)` or `Signaled(signal)`.
    pub exit: MaterializeExit,
    /// The first [`MAX_STDERR_BYTES`] of `mke2fs`'s stderr, lossily decoded.
    pub stderr: String,
    /// Whether stderr was longer than what is kept.
    pub stderr_truncated: bool,
    /// The kernel's OOM killer fired in the worker's cgroup.
    pub oom_killed: bool,
    /// Killed because the deadline passed.
    pub timed_out: bool,
    /// Killed because the caller cancelled.
    pub cancelled: bool,
}

/// Exit status of the worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaterializeExit {
    Exited(i32),
    Signaled(i32),
}

impl MaterializeOutcome {
    /// `mke2fs` exited 0 on its own.
    #[must_use]
    pub fn succeeded(&self) -> bool {
        self.exit == MaterializeExit::Exited(0)
            && !self.timed_out
            && !self.cancelled
            && !self.oom_killed
    }

    /// The image was too small for the tree (blocks or inodes ran out).
    #[must_use]
    pub fn out_of_space(&self) -> bool {
        !self.succeeded()
            && [
                "Could not allocate block",
                "Could not allocate inode",
                "No space left on device",
                "Filesystem too small",
            ]
            .iter()
            .any(|m| self.stderr.contains(m))
    }
}

/// `mke2fs` arguments for an image labelled `forkloom` with filesystem UUID `uuid` and
/// directory hash seed `hash_seed` (both UUID strings).
///
/// Both are given so `mke2fs` never generates a UUID: with no `/dev/urandom` in the worker's
/// root, libuuid would fall back to time-based UUIDs, which open a socket to read a MAC address.
#[must_use]
pub fn mke2fs_args(uuid: &str, hash_seed: &str) -> Vec<String> {
    let extended = format!("root_owner=0:0,hash_seed={hash_seed}");
    [
        "-t",
        "ext4",
        "-F",
        "-q",
        "-b",
        "4096",
        "-L",
        "forkloom",
        "-U",
        uuid,
        "-E",
        &extended,
        "-O",
        MKE2FS_FEATURES,
        "-d",
        "/src",
        "/out",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

/// The one warning `mke2fs` always prints in the worker (it has no `/proc` or `/etc/mtab`).
pub const MKE2FS_NO_MTAB_WARNING: &str = "ext2fs_check_if_mount: Can't check if filesystem is mounted due to missing mtab file while determining whether /out is mounted.
";

#[cfg(target_os = "linux")]
pub use linux::{MaterializeJob, run_materialize};

#[cfg(target_os = "linux")]
mod linux {
    use std::fs::{self, File};
    use std::io::{self, Read, Write};
    use std::os::fd::{AsFd, AsRawFd, OwnedFd};
    use std::os::unix::fs::fchown;
    use std::path::Path;
    use std::time::{Duration, Instant};

    use super::{
        MAX_STDERR_BYTES, MaterializeConfig, MaterializeExit, MaterializeOutcome, mke2fs_args,
    };
    use crate::cgroup_wait::{kill_cgroup_and_wait, wait_cgroup_empty};
    use crate::config::{DEFAULT_USERNS_ID_COUNT, IdMapRange, ResourceLimits};
    use crate::error::SandboxError;
    use crate::linux_sys::{self, ChildExit, ChildStage, WorkerLaunchPlan, WorkerMountPoint};
    use crate::namespace::linux_impl::{
        HostIdRange, configure_userns_maps, enable_cgroup_controllers, write_cgroup_limits,
    };

    const CAP_DAC_READ_SEARCH: u32 = 2;

    /// One run's inputs.
    pub struct MaterializeJob<'a> {
        /// The source tree (a committed, read-only frame subvolume), opened as a directory.
        pub src: &'a File,
        /// The target image: a regular file opened read-write, already `disk_size` long. Its
        /// owner becomes the worker's `H`.
        pub out: &'a File,
        /// Size of the image; also the worker's `RLIMIT_FSIZE`.
        pub disk_size: u64,
        /// Filesystem UUID (`-U`).
        pub uuid: &'a str,
        /// Directory hash seed (`-E hash_seed=`), a UUID.
        pub hash_seed: &'a str,
        /// Name of the worker's cgroup under `epoch-<e>` (`m-<frame-id>`).
        pub cgroup_name: &'a str,
        /// The worker is killed once this passes.
        pub deadline: Instant,
    }

    /// Run `mke2fs` over `job.src` into `job.out` and wait for it. `cancelled` is polled while
    /// it runs; returning `true` kills the worker.
    pub fn run_materialize(
        cfg: &MaterializeConfig,
        job: &MaterializeJob<'_>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<MaterializeOutcome, SandboxError> {
        if job.cgroup_name.is_empty()
            || job.cgroup_name.contains('/')
            || job.cgroup_name.starts_with('.')
        {
            return Err(SandboxError::InvalidConfig(format!(
                "bad worker cgroup name {:?}",
                job.cgroup_name
            )));
        }
        let host_ids = HostIdRange::claim()?;
        let epoch_dir = cfg.cgroup_root.join(format!("epoch-{}", cfg.epoch));
        let cgroup = epoch_dir.join(job.cgroup_name);
        let limits = ResourceLimits {
            memory_max_bytes: Some(cfg.memory_max),
            pids_max: Some(1),
            cpu_max_percent: None,
        };
        fs::create_dir_all(&epoch_dir).map_err(|e| SandboxError::cgroup(&epoch_dir, e))?;
        enable_cgroup_controllers(&epoch_dir, &limits)?;
        fs::create_dir(&cgroup).map_err(|e| SandboxError::cgroup(&cgroup, e))?;

        let res = run_in(cfg, job, &cgroup, &host_ids, &limits, cancelled);
        let reaped = match &res {
            Ok(_) => true,
            Err((_, reaped)) => *reaped,
        };
        // Nothing may still hold `/out` or the ids once we report back.
        let emptied = matches!(wait_cgroup_empty(&cgroup, cfg.reap_timeout), Ok(true))
            || kill_cgroup_and_wait(&cgroup, cfg.reap_timeout).is_ok();
        if !(reaped && emptied) {
            host_ids.keep_reserved();
            let cause = match res {
                Err((e, _)) => format!("; run failed first: {e}"),
                Ok(_) => String::new(),
            };
            return Err(SandboxError::cgroup(
                &cgroup,
                format!("materialize worker not reaped or its cgroup not empty{cause}"),
            ));
        }
        // Back to root before H's range is released: if the caller then fails to seal or
        // delete the image, no file is left owned by an id that gets reused (R-013-C7/N4).
        if let Err(e) = fchown(job.out, Some(0), Some(0)) {
            host_ids.keep_reserved();
            return Err(SandboxError::spawn("chown_materialize_target_back", e));
        }
        remove_cgroup(&cgroup);
        res.map_err(|(e, _)| e)
    }

    /// `Err((error, reaped))`: whether the child (if any) was reaped.
    fn run_in(
        cfg: &MaterializeConfig,
        job: &MaterializeJob<'_>,
        cgroup: &Path,
        host_ids: &HostIdRange,
        limits: &ResourceLimits,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<MaterializeOutcome, (SandboxError, bool)> {
        let early = |e: SandboxError| (e, true);
        write_cgroup_limits(cgroup, limits).map_err(early)?;
        let cg_fd = linux_sys::open_dir_nofollow_cloexec(cgroup)
            .map_err(|e| early(SandboxError::cgroup(cgroup, e)))?;

        let h = host_ids.first_id();
        fchown(job.out, Some(h), Some(h))
            .map_err(|e| early(SandboxError::spawn("chown_materialize_target", e)))?;
        let out_mnt = linux_sys::clone_detached_mount_fd(job.out.as_raw_fd(), false)
            .and_then(|m| linux_sys::lock_down_mount(m.as_raw_fd()).map(|()| m))
            .map_err(|e| early(SandboxError::spawn("clone_target_mount", e)))?;
        let bin = fs::canonicalize(&cfg.mkfs_bin).map_err(|e| {
            early(SandboxError::InvalidConfig(format!(
                "mke2fs {}: {e}",
                cfg.mkfs_bin.display()
            )))
        })?;
        let bin_mnt = linux_sys::clone_detached_mount(&bin, true)
            .map_err(|e| early(SandboxError::spawn("clone_mke2fs_mount", e)))?;

        let args = mke2fs_args(job.uuid, job.hash_seed);
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut plan = WorkerLaunchPlan::new(
            "mke2fs",
            bin_mnt.as_raw_fd(),
            vec![CAP_DAC_READ_SEARCH],
            &arg_refs,
            cfg.filter(),
        )
        .map_err(|e| early(SandboxError::InvalidConfig(e.to_string())))?;
        plan.mounts
            .push((out_mnt.as_raw_fd(), c"/out".into(), WorkerMountPoint::File));
        plan.late_mounts
            .push((c"/src".into(), WorkerMountPoint::Dir));
        plan.keep_ipc = false;
        plan.fsize_limit = Some(job.disk_size);

        let (parent_sock, child_sock) =
            linux_sys::create_cloexec_socketpair().map_err(|e| early(SandboxError::Io(e)))?;
        let (sync_rd, sync_wr) =
            linux_sys::create_cloexec_pipe().map_err(|e| early(SandboxError::Io(e)))?;
        let (err_rd, err_wr) =
            linux_sys::create_cloexec_pipe().map_err(|e| early(SandboxError::Io(e)))?;
        let (stderr_rd, stderr_wr) =
            linux_sys::create_cloexec_pipe().map_err(|e| early(SandboxError::Io(e)))?;
        plan.stderr_fd = Some(stderr_wr.as_raw_fd());

        let pid = linux_sys::spawn_worker_child(
            &plan,
            cg_fd.as_raw_fd(),
            child_sock.as_raw_fd(),
            None,
            (sync_rd.as_raw_fd(), sync_wr.as_raw_fd()),
            err_wr.as_raw_fd(),
        )
        .map_err(|e| early(SandboxError::spawn("clone3_materialize_worker", e)))?;
        drop((child_sock, sync_rd, err_wr, stderr_wr, cg_fd));

        let mut child = Child { pid, exit: None };
        let res = child.start_and_wait(
            cfg,
            job,
            host_ids,
            &parent_sock,
            sync_wr,
            err_rd,
            stderr_rd,
            cgroup,
            cancelled,
        );
        drop((bin_mnt, out_mnt));
        if res.is_err() && child.exit.is_none() {
            let _ = linux_sys::kill_pid_sigkill(pid);
            if let Ok(Some(exit)) = linux_sys::wait_child(pid, false) {
                child.exit = Some(exit);
            }
        }
        let reaped = child.exit.is_some();
        res.map_err(|e| (e, reaped))
    }

    struct Child {
        pid: i32,
        exit: Option<ChildExit>,
    }

    impl Child {
        #[allow(clippy::too_many_arguments)]
        fn start_and_wait(
            &mut self,
            cfg: &MaterializeConfig,
            job: &MaterializeJob<'_>,
            host_ids: &HostIdRange,
            parent_sock: &OwnedFd,
            sync_wr: OwnedFd,
            err_rd: OwnedFd,
            stderr_rd: OwnedFd,
            cgroup: &Path,
            cancelled: &dyn Fn() -> bool,
        ) -> Result<MaterializeOutcome, SandboxError> {
            let pid = self.pid;
            let map = [IdMapRange::new(
                0,
                host_ids.first_id(),
                DEFAULT_USERNS_ID_COUNT,
            )];
            configure_userns_maps(pid, &map, &map, true)?;
            let userns = File::open(format!("/proc/{pid}/ns/user"))
                .map_err(|e| SandboxError::spawn("open_worker_userns", e))?;
            let src_mnt = linux_sys::clone_detached_mount_fd(job.src.as_raw_fd(), true)
                .map_err(|e| SandboxError::spawn("clone_source_mount", e))?;
            linux_sys::idmap_mount_locked_down(src_mnt.as_raw_fd(), userns.as_raw_fd())
                .map_err(|e| SandboxError::spawn("idmap_source_mount", e))?;
            linux_sys::send_with_fd(parent_sock.as_raw_fd(), b"M", src_mnt.as_raw_fd())
                .map_err(|e| SandboxError::spawn("send_source_mount", e))?;
            drop(src_mnt);
            File::from(sync_wr)
                .write_all(b"G")
                .map_err(|e| SandboxError::spawn("sync_pipe_write", e))?;

            let err_buf = linux_sys::read_to_end_within(err_rd, cfg.spawn_timeout)
                .map_err(|e| SandboxError::spawn("err_pipe_read", e))?;
            if !err_buf.is_empty() {
                return Err(if err_buf.len() >= 8 {
                    let stage =
                        u32::from_ne_bytes([err_buf[0], err_buf[1], err_buf[2], err_buf[3]]);
                    let errno =
                        i32::from_ne_bytes([err_buf[4], err_buf[5], err_buf[6], err_buf[7]]);
                    SandboxError::SpawnFailed {
                        stage: ChildStage::from_u32(stage),
                        message: format!("{} (errno={errno})", io::Error::from_raw_os_error(errno)),
                    }
                } else {
                    SandboxError::spawn("materialize_worker_setup", "short error report")
                });
            }

            let mut stderr = File::from(stderr_rd);
            let mut kept = Vec::new();
            let mut truncated = false;
            let drain =
                |stderr: &mut File, kept: &mut Vec<u8>, truncated: &mut bool| -> io::Result<bool> {
                    let mut buf = [0u8; 4096];
                    let n = stderr.read(&mut buf)?;
                    let room = MAX_STDERR_BYTES - kept.len();
                    kept.extend_from_slice(&buf[..n.min(room)]);
                    *truncated |= n > room;
                    Ok(n > 0)
                };
            let (mut timed_out, mut was_cancelled, mut stderr_open) = (false, false, true);
            let exit = loop {
                if stderr_open
                    && linux_sys::poll_readable(
                        stderr.as_fd().as_raw_fd(),
                        Duration::from_millis(10),
                    )
                    .map_err(SandboxError::Io)?
                {
                    stderr_open =
                        drain(&mut stderr, &mut kept, &mut truncated).map_err(SandboxError::Io)?;
                } else if !stderr_open {
                    std::thread::sleep(Duration::from_millis(10));
                }
                if let Some(exit) = linux_sys::wait_child(pid, true).map_err(SandboxError::Io)? {
                    self.exit = Some(exit);
                    break exit;
                }
                if !timed_out && !was_cancelled {
                    if Instant::now() >= job.deadline {
                        timed_out = true;
                    } else if cancelled() {
                        was_cancelled = true;
                    }
                    if timed_out || was_cancelled {
                        let _ = linux_sys::kill_pid_sigkill(pid);
                    }
                }
            };
            // The write end died with the worker; collect what is still buffered.
            while stderr_open
                && linux_sys::poll_readable(stderr.as_raw_fd(), Duration::ZERO).unwrap_or(false)
            {
                stderr_open = drain(&mut stderr, &mut kept, &mut truncated).unwrap_or(false);
            }

            Ok(MaterializeOutcome {
                exit: match exit {
                    ChildExit::Exited(c) => MaterializeExit::Exited(c),
                    ChildExit::Signaled(s) => MaterializeExit::Signaled(s),
                },
                stderr: String::from_utf8_lossy(&kept).into_owned(),
                stderr_truncated: truncated,
                oom_killed: oom_killed(cgroup),
                timed_out,
                cancelled: was_cancelled,
            })
        }
    }

    fn oom_killed(cg: &Path) -> bool {
        fs::read_to_string(cg.join("memory.events")).is_ok_and(|s| {
            s.lines()
                .filter_map(|l| l.strip_prefix("oom_kill "))
                .any(|n| n.trim().parse::<u64>().is_ok_and(|n| n > 0))
        })
    }

    fn remove_cgroup(cg: &Path) {
        // A reaped task can linger in `cgroup.procs` for a moment.
        for _ in 0..100 {
            if fs::remove_dir(cg).is_ok() || !cg.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}
