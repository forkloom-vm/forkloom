//! Spawning and owning the `aos-unpack` worker (R-009 design-final §四, §七).
//!
//! [`UnpackWorker::spawn`] starts the worker in its own user, mount, pid, network, ipc and uts
//! namespaces, inside a fresh `<cgroup_root>/epoch-<e>/u-<n>` cgroup, with a host id range
//! claimed from the pool worlds use. The worker is exec'd only after `pivot_root` into a
//! read-only tmpfs, the capabilities of its [`WorkerJob`], `no_new_privs` and the baseline
//! seccomp filter; it then installs its own allowlist before reading anything.
//!
//! The value owns the process and everything claimed for it. Dropping it kills and reaps the
//! worker, removes its cgroup and hands the id range back (or keeps the range reserved when
//! the worker could not be reaped). Create and drop it on one thread: `PR_SET_PDEATHSIG`
//! fires when the thread that cloned the worker exits.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::time::Duration;

/// Default `memory.max` of a worker's cgroup.
pub const DEFAULT_UNPACK_MEMORY_MAX: u64 = 1024 * 1024 * 1024;

/// Where and how to run workers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnpackWorkerConfig {
    /// Static `aos-unpack` binary on the host.
    pub worker_bin: PathBuf,
    /// cgroup v2 directory that holds the `epoch-<e>` directories (shared with worlds).
    pub cgroup_root: PathBuf,
    /// `agentd`'s current epoch.
    pub epoch: u64,
    /// `memory.max` for each worker.
    pub memory_max: u64,
    /// See [`crate::config::SpawnWorldSpec::memory_total`].
    pub memory_total: Option<u64>,
    /// How long the child may take to reach `execve`.
    pub spawn_timeout: Duration,
}

/// What a worker is for. Decides its capabilities, and, as `aos-unpack` learns it from its command
/// line, which system calls it may make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerJob {
    /// Unpack an image. The worker owns whatever it writes, and gives it away at last.
    Import,
    /// Copy a layer, from what belongs to anyone in a world.
    Copy,
    /// Make one layer of many, see [`UnpackWorker::spawn_merge`].
    Merge,
    /// Delete such a tree.
    Delete,
}

impl WorkerJob {
    /// The arguments for `aos-unpack`.
    #[must_use]
    pub fn args(self) -> &'static [&'static str] {
        match self {
            Self::Import => &[],
            Self::Copy => &["copy"],
            Self::Merge => &["merge"],
            Self::Delete => &["delete"],
        }
    }

    /// The job for which [`Self::args`] gives `args`.
    pub fn from_args(args: impl Iterator<Item = String>) -> Option<Self> {
        let args: Vec<_> = args.collect();
        let jobs = [Self::Import, Self::Copy, Self::Merge, Self::Delete];
        jobs.into_iter().find(|j| j.args() == args)
    }

    #[cfg(target_os = "linux")]
    fn caps(self) -> Vec<u32> {
        const CHOWN: u32 = 0;
        const DAC_OVERRIDE: u32 = 1;
        const FOWNER: u32 = 3;
        // Without it `fchmod` drops the set-group-ID bit of a file whose group is not 0.
        const FSETID: u32 = 4;
        match self {
            Self::Import => vec![CHOWN, FOWNER],
            Self::Copy | Self::Merge => vec![CHOWN, DAC_OVERRIDE, FOWNER, FSETID],
            Self::Delete => vec![DAC_OVERRIDE, FOWNER],
        }
    }
}

/// Why a worker cannot run here; `None` when it can. Cheap enough to call per request.
#[must_use]
pub fn unpack_worker_unavailable(cfg: &UnpackWorkerConfig) -> Option<String> {
    worker_unavailable("unpack worker", &cfg.worker_bin, &cfg.cgroup_root)
}

/// Whether `cgroup_root` is on cgroup v2, or would be once it is created.
#[must_use]
pub fn on_cgroup2(cgroup_root: &Path) -> bool {
    cgroup_root
        .ancestors()
        .find(|p| p.exists())
        .is_some_and(|p| p.join("cgroup.controllers").is_file())
}

pub(crate) fn worker_unavailable(what: &str, bin: &Path, cgroup_root: &Path) -> Option<String> {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Some(format!("the {what} needs Linux on x86_64"));
    }
    #[cfg(target_os = "linux")]
    if crate::linux_sys::current_euid_egid().0 != 0 {
        return Some(format!("the {what} needs agentd to run as root"));
    }
    if !bin.is_file() {
        return Some(format!("{what} binary {} not found", bin.display()));
    }
    if !on_cgroup2(cgroup_root) {
        return Some(format!(
            "cgroup root {} is not on cgroup v2",
            cgroup_root.display()
        ));
    }
    None
}

#[cfg(target_os = "linux")]
pub use linux::UnpackWorker;
#[cfg(target_os = "linux")]
pub use crate::linux_sys::ChildExit;

#[cfg(target_os = "linux")]
pub(crate) mod linux {
    use std::ffi::CString;
    use std::fs::{self, File};
    use std::io::{self, Write};
    use std::os::fd::{AsRawFd, OwnedFd, RawFd};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use super::{UnpackWorkerConfig, WorkerJob};
    use crate::config::{DEFAULT_USERNS_ID_COUNT, IdMapRange, ResourceLimits};
    use crate::error::SandboxError;
    use crate::linux_sys::{self, ChildExit, ChildStage, WorkerLaunchPlan, WorkerMountPoint};
    use crate::namespace::linux_impl::{
        HostIdRange, configure_userns_maps, create_cgroup, enable_cgroup_controllers, leave_behind,
    };
    use crate::seccomp::build_x86_64_baseline_filter;

    static NEXT_WORKER: AtomicU64 = AtomicU64::new(0);

    /// How to start one worker program; shared by `aos-unpack` and `aos-gw-worker`.
    pub(crate) struct WorkerLaunch<'a> {
        /// File name in the worker's root, also `argv[0]`.
        pub program: &'static str,
        pub worker_bin: &'a Path,
        pub keep_caps: Vec<u32>,
        pub die_with_parent_thread: bool,
        pub spawn_timeout: Duration,
        /// A directory, and trees in it, top first, that the worker is to find as one.
        pub merged: Option<(&'a Path, &'a [String])>,
    }

    impl WorkerLaunch<'_> {
        /// Clone, map ids and wait for `execve`. An error carries the pid when a child exists
        /// that the caller must kill and reap.
        #[allow(clippy::type_complexity)]
        pub(crate) fn spawn_into(
            self,
            input: Option<&File>,
            args: &[&str],
            cgroup: &Path,
            host_ids: &HostIdRange,
        ) -> Result<(i32, OwnedFd, File), (SandboxError, Option<i32>)> {
            let early = |e: SandboxError| (e, None);
            let cg_fd = linux_sys::open_dir_nofollow_cloexec(cgroup)
                .map_err(|e| early(SandboxError::cgroup(cgroup, e)))?;
            let bin = fs::canonicalize(self.worker_bin).map_err(|e| {
                early(SandboxError::InvalidConfig(format!(
                    "{} {}: {e}",
                    self.program,
                    self.worker_bin.display()
                )))
            })?;
            let bin_mnt = linux_sys::clone_detached_mount(&bin, true)
                .map_err(|e| early(SandboxError::spawn("clone_worker_binary_mount", e)))?;
            let mut plan = WorkerLaunchPlan::new(
                self.program,
                bin_mnt.as_raw_fd(),
                self.keep_caps,
                args,
                build_x86_64_baseline_filter(),
            )
            .map_err(|e| early(SandboxError::InvalidConfig(e.to_string())))?;
            plan.die_with_parent_thread = self.die_with_parent_thread;
            if let Some((_, trees)) = self.merged {
                let options = format!("lowerdir={},userxattr", trees.join(":"));
                // The kernel takes one page and cuts off the rest.
                let options = CString::new(options)
                    .ok()
                    .filter(|o| o.count_bytes() < 4096);
                let invalid = || SandboxError::InvalidConfig("unusable names of layers".to_owned());
                plan.overlay = Some(options.ok_or_else(|| early(invalid()))?);
                let at = linux_sys::WORKER_LAYERS_DIR.to_owned();
                plan.late_mounts.push((at, WorkerMountPoint::Dir));
            }
            let (parent_sock, child_sock) = linux_sys::create_cloexec_socketpair().map_err(|e| early(SandboxError::Io(e)))?;
            let (sync_rd, sync_wr) = linux_sys::create_cloexec_pipe().map_err(|e| early(SandboxError::Io(e)))?;
            let (err_rd, err_wr) = linux_sys::create_cloexec_pipe().map_err(|e| early(SandboxError::Io(e)))?;

            let pid = linux_sys::spawn_worker_child(
                &plan,
                cg_fd.as_raw_fd(),
                child_sock.as_raw_fd(),
                input.map(AsRawFd::as_raw_fd),
                (sync_rd.as_raw_fd(), sync_wr.as_raw_fd()),
                err_wr.as_raw_fd(),
            )
            .map_err(|e| early(SandboxError::spawn("clone3_worker", e)))?;
            drop((child_sock, sync_rd, err_wr, cg_fd));
            let late = |e: SandboxError| (e, Some(pid));

            let map = [IdMapRange::new(0, host_ids.first_id(), DEFAULT_USERNS_ID_COUNT)];
            configure_userns_maps(pid, &map, &map, true).map_err(late)?;
            let userns = File::open(format!("/proc/{pid}/ns/user")).map_err(|e| late(SandboxError::spawn("open_worker_userns", e)))?;
            if let Some((dir, _)) = self.merged {
                let mount = worker_mount(dir, true, &userns).map_err(late)?;
                linux_sys::send_with_fd(parent_sock.as_raw_fd(), b"M", mount.as_raw_fd())
                    .map_err(|e| late(SandboxError::spawn("send_layers_mount", e)))?;
            }
            File::from(sync_wr)
                .write_all(b"G")
                .map_err(|e| late(SandboxError::spawn("sync_pipe_write", e)))?;
            drop(bin_mnt);
            let err_buf = linux_sys::read_to_end_within(err_rd, self.spawn_timeout)
                .map_err(|e| late(SandboxError::spawn("err_pipe_read", e)))?;
            if !err_buf.is_empty() {
                let e = if err_buf.len() >= 8 {
                    let stage = u32::from_ne_bytes([err_buf[0], err_buf[1], err_buf[2], err_buf[3]]);
                    let errno = i32::from_ne_bytes([err_buf[4], err_buf[5], err_buf[6], err_buf[7]]);
                    SandboxError::SpawnFailed {
                        stage: ChildStage::from_u32(stage),
                        message: format!("{} (errno={errno})", io::Error::from_raw_os_error(errno)),
                    }
                } else {
                    SandboxError::spawn("worker_setup", "short error report")
                };
                return Err(late(e));
            }
            Ok((pid, parent_sock, userns))
        }
    }

    /// Detached mount of `tree`, idmapped with the user namespace of a worker and set
    /// `nosuid,nodev,noexec`.
    fn worker_mount(tree: &Path, read_only: bool, userns: &File) -> Result<OwnedFd, SandboxError> {
        let mnt = linux_sys::clone_detached_mount(tree, read_only)
            .map_err(|e| SandboxError::spawn("clone_target_mount", e))?;
        linux_sys::idmap_mount_locked_down(mnt.as_raw_fd(), userns.as_raw_fd())
            .map_err(|e| SandboxError::spawn("idmap_target_mount", e))?;
        Ok(mnt)
    }

    /// A running (or finished, not yet reaped) worker and everything claimed for it.
    pub struct UnpackWorker {
        pid: i32,
        ipc: OwnedFd,
        userns: File,
        cgroup: PathBuf,
        memory_high: u64,
        host_ids: Option<HostIdRange>,
        exit: Option<ChildExit>,
        killed: bool,
    }

    impl UnpackWorker {
        /// Start a worker for `job`, handing it `input` (read-only) as fd 4.
        pub fn spawn(
            cfg: &UnpackWorkerConfig,
            input: Option<&File>,
            job: WorkerJob,
        ) -> Result<Self, SandboxError> {
            Self::spawn_with(cfg, input, job, None)
        }

        /// Start a worker that is to merge `trees`, which are in the directory `layers`, top first.
        /// It reads them as an overlay, and has no other way to them.
        pub fn spawn_merge(
            cfg: &UnpackWorkerConfig,
            layers: &Path,
            trees: &[String],
        ) -> Result<Self, SandboxError> {
            Self::spawn_with(cfg, None, WorkerJob::Merge, Some((layers, trees)))
        }

        fn spawn_with(
            cfg: &UnpackWorkerConfig,
            input: Option<&File>,
            job: WorkerJob,
            merged: Option<(&Path, &[String])>,
        ) -> Result<Self, SandboxError> {
            let host_ids = HostIdRange::claim()?;
            let epoch_dir = cfg.cgroup_root.join(format!("epoch-{}", cfg.epoch));
            let cgroup =
                epoch_dir.join(format!("u-{}", NEXT_WORKER.fetch_add(1, Ordering::Relaxed)));
            let limits = ResourceLimits {
                memory_max_bytes: Some(cfg.memory_max),
                pids_max: Some(1),
                cpu_max_percent: None,
            };
            fs::create_dir_all(&epoch_dir).map_err(|e| SandboxError::cgroup(&epoch_dir, e))?;
            enable_cgroup_controllers(&epoch_dir, &limits)?;
            create_cgroup(&cgroup, &limits, cfg.memory_total)?;
            // Almost all of its memory is the kernel's, for files. The kernel can get that back, but
            // not before it is on disk: above this limit it lets the worker wait, at the other one
            // it soon kills it.
            let memory_high = cfg.memory_max / 4 * 3;
            fs::write(cgroup.join("memory.high"), memory_high.to_string()).map_err(|e| {
                remove_cgroup(&cgroup);
                SandboxError::cgroup(&cgroup, e)
            })?;
            let launch = WorkerLaunch {
                program: "aos-unpack",
                worker_bin: &cfg.worker_bin,
                keep_caps: job.caps(),
                die_with_parent_thread: true,
                spawn_timeout: cfg.spawn_timeout,
                merged,
            };
            let res = launch.spawn_into(input, job.args(), &cgroup, &host_ids);
            match res {
                Ok((pid, ipc, userns)) => Ok(Self {
                    pid,
                    ipc,
                    userns,
                    cgroup,
                    memory_high,
                    host_ids: Some(host_ids),
                    exit: None,
                    killed: false,
                }),
                Err((e, pid)) => {
                    if let Some(pid) = pid {
                        let _ = linux_sys::kill_pid_sigkill(pid);
                        if linux_sys::wait_child(pid, false).is_err() {
                            host_ids.keep_reserved();
                        }
                    }
                    remove_cgroup(&cgroup);
                    Err(e)
                }
            }
        }

        /// Host pid of the worker.
        #[must_use]
        pub fn pid(&self) -> i32 {
            self.pid
        }

        /// Parent end of the IPC socket.
        #[must_use]
        pub fn ipc_fd(&self) -> RawFd {
            self.ipc.as_raw_fd()
        }

        /// A `File` on a duplicate of the parent end of the IPC socket.
        pub fn ipc_file(&self) -> io::Result<File> {
            Ok(File::from(self.ipc.try_clone()?))
        }

        /// Detached mount of `subvol`, idmapped with the worker's user namespace and set
        /// `nosuid,nodev,noexec`, ready to be passed to the worker.
        pub fn target_mount(&self, subvol: &Path) -> Result<OwnedFd, SandboxError> {
            worker_mount(subvol, false, &self.userns)
        }

        /// [`Self::target_mount`] of a tree the worker only reads.
        pub fn source_mount(&self, tree: &Path) -> Result<OwnedFd, SandboxError> {
            worker_mount(tree, true, &self.userns)
        }

        /// `SIGKILL` the worker (no-op once reaped).
        pub fn kill(&mut self) {
            if self.exit.is_none() {
                self.killed = true;
                let _ = linux_sys::kill_pid_sigkill(self.pid);
            }
        }

        /// Whether [`Self::kill`] was called before the worker ended.
        #[must_use]
        pub fn killed_by_us(&self) -> bool {
            self.killed
        }

        /// Reap the worker; with `nohang`, `None` while it still runs.
        pub fn wait(&mut self, nohang: bool) -> Result<Option<ChildExit>, SandboxError> {
            if let Some(exit) = self.exit {
                return Ok(Some(exit));
            }
            let exit = linux_sys::wait_child(self.pid, nohang).map_err(SandboxError::Io)?;
            self.exit = exit;
            Ok(exit)
        }

        /// Wait up to `timeout` for the worker to exit on its own.
        pub fn wait_for(&mut self, timeout: Duration) -> Result<Option<ChildExit>, SandboxError> {
            let deadline = Instant::now() + timeout;
            loop {
                if let Some(exit) = self.wait(true)? {
                    return Ok(Some(exit));
                }
                if Instant::now() >= deadline {
                    return Ok(None);
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        }

        /// Whether the kernel's OOM killer fired in the worker's cgroup.
        #[must_use]
        pub fn oom_killed(&self) -> bool {
            fs::read_to_string(self.cgroup.join("memory.events")).is_ok_and(|s| {
                s.lines()
                    .filter_map(|l| l.strip_prefix("oom_kill "))
                    .any(|n| n.trim().parse::<u64>().is_ok_and(|n| n > 0))
            })
        }

        /// Whether what the worker itself keeps in memory, which the kernel cannot get back, is more
        /// than `memory.high`. The kernel then slows it down so much that it would not end in time.
        #[must_use]
        pub fn starved(&self) -> bool {
            let anon = fs::read_to_string(self.cgroup.join("memory.stat"))
                .ok()
                .and_then(|s| {
                    let anon = s.lines().find_map(|l| l.strip_prefix("anon "))?;
                    anon.parse::<u64>().ok()
                });
            anon.is_some_and(|n| n > self.memory_high)
        }

        /// Highest memory use of the worker's cgroup (`memory.peak`), when the kernel has it.
        #[must_use]
        pub fn memory_peak(&self) -> Option<u64> {
            fs::read_to_string(self.cgroup.join("memory.peak")).ok()?.trim().parse().ok()
        }

        /// The worker's cgroup directory.
        #[must_use]
        pub fn cgroup(&self) -> &Path {
            &self.cgroup
        }
    }

    impl Drop for UnpackWorker {
        fn drop(&mut self) {
            self.kill();
            let reaped = self.exit.is_some() || linux_sys::wait_child(self.pid, false).is_ok();
            remove_cgroup(&self.cgroup);
            if let Some(ids) = self.host_ids.take()
                && !reaped
            {
                ids.keep_reserved();
            }
        }
    }

    pub(crate) fn remove_cgroup(cg: &Path) {
        // A reaped task can linger in `cgroup.procs` for a moment.
        for _ in 0..100 {
            if fs::remove_dir(cg).is_ok() || !cg.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        leave_behind(cg);
    }
}
