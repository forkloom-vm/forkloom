//! Spawning and owning one World's `aos-gw-worker` (R-023 design, sections 4 and 5).
//!
//! The worker runs isolated like `aos-unpack` (own user, mount, pid, network, ipc and uts
//! namespaces, read-only empty root, own host id range), with three differences:
//! - it keeps no capability at all;
//! - its cgroup is `<cgroup_root>/epoch-<e>/<name>`, chosen by the caller (`g-<world>`), so R2
//!   finds and kills it with everything else of a stale epoch;
//! - it does not use `PR_SET_PDEATHSIG`, which follows the thread that spawned it, not the
//!   process. A well-behaved worker exits when its control socket reaches EOF; R2 kills any
//!   other.
//!
//! [`GatewayWorker`] is the process's only owner and the only one that reaps it, exactly once.
//! It may be stopped or dropped on any thread.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::time::Duration;

/// `memory.max` of a gateway's cgroup (`memory.swap.max` is 0).
pub const DEFAULT_GATEWAY_MEMORY_MAX: u64 = 256 * 1024 * 1024;
/// What the sockets of a gateway's connections to upstreams may take: 64 for TLS routes, each with
/// 1 MiB to receive and 256 KiB to send, and 64 for HTTP routes with 256 and 128 KiB. The kernel
/// exceeds each number by up to one segment. `agentd` makes them, so they are charged to its cgroup
/// and not to the gateway's. The sockets a gateway accepts are charged to its own.
pub const GATEWAY_SOCKETS_MEMORY: u64 = 128 * 1024 * 1024;
/// What the name of a gateway's cgroup starts with; the memory promised for one includes
/// [`GATEWAY_SOCKETS_MEMORY`].
pub const GATEWAY_CGROUP_PREFIX: &str = "g-";

/// Where and how to run one gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayWorkerConfig {
    /// Static `aos-gw-worker` binary on the host.
    pub worker_bin: PathBuf,
    /// cgroup v2 directory that holds the `epoch-<e>` directories (shared with worlds).
    pub cgroup_root: PathBuf,
    /// `agentd`'s current epoch.
    pub epoch: u64,
    /// Name of the cgroup inside `epoch-<e>`.
    /// Starts with [`GATEWAY_CGROUP_PREFIX`].
    pub cgroup_name: String,
    /// `memory.max` of the cgroup.
    pub memory_max: u64,
    /// See [`crate::config::SpawnWorldSpec::memory_total`].
    pub memory_total: Option<u64>,
    /// How long the child may take to reach `execve`.
    pub spawn_timeout: Duration,
    /// How long to wait for the cgroup to empty after `cgroup.kill`.
    pub stop_timeout: Duration,
}

/// Why a gateway cannot run on this host as configured, if it cannot.
#[must_use]
pub fn gateway_worker_unavailable(worker_bin: &Path, cgroup_root: &Path) -> Option<String> {
    crate::unpack_worker::worker_unavailable("gateway worker", worker_bin, cgroup_root)
}

#[cfg(target_os = "linux")]
pub use linux::GatewayWorker;

#[cfg(target_os = "linux")]
mod linux {
    use std::fs;
    use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use super::GatewayWorkerConfig;
    use crate::cgroup_wait::kill_cgroup_and_wait;
    use crate::config::ResourceLimits;
    use crate::error::SandboxError;
    use crate::linux_sys::{self, ChildExit};
    use crate::namespace::linux_impl::{HostIdRange, create_cgroup, enable_cgroup_controllers};
    use crate::unpack_worker::linux::{WorkerLaunch, remove_cgroup};

    /// A gateway process and everything claimed for it.
    pub struct GatewayWorker {
        pid: i32,
        pidfd: OwnedFd,
        control: Option<OwnedFd>,
        cgroup: PathBuf,
        host_ids: HostIdRange,
        stop_timeout: Duration,
        exit: Option<ChildExit>,
        stopped: bool,
    }

    impl GatewayWorker {
        /// Start a worker with `args`. It has only its control socket until told otherwise.
        pub fn spawn(cfg: &GatewayWorkerConfig, args: &[&str]) -> Result<Self, SandboxError> {
            // The memory promised for it goes by the name.
            if !cfg.cgroup_name.starts_with(super::GATEWAY_CGROUP_PREFIX)
                || cfg.cgroup_name.contains('/')
            {
                return Err(SandboxError::InvalidConfig(format!(
                    "bad gateway cgroup name {:?}",
                    cfg.cgroup_name
                )));
            }
            let host_ids = HostIdRange::claim()?;
            let epoch_dir = cfg.cgroup_root.join(format!("epoch-{}", cfg.epoch));
            let cgroup = epoch_dir.join(&cfg.cgroup_name);
            let limits = ResourceLimits {
                memory_max_bytes: Some(cfg.memory_max),
                pids_max: Some(1),
                cpu_max_percent: None,
            };
            fs::create_dir_all(&epoch_dir).map_err(|e| SandboxError::cgroup(&epoch_dir, e))?;
            enable_cgroup_controllers(&epoch_dir, &limits)?;
            create_cgroup(&cgroup, &limits, cfg.memory_total)?;
            let launch = WorkerLaunch {
                program: "aos-gw-worker",
                worker_bin: &cfg.worker_bin,
                keep_caps: Vec::new(),
                die_with_parent_thread: false,
                spawn_timeout: cfg.spawn_timeout,
                merged: None,
            };
            let res = launch.spawn_into(None, args, &cgroup, &host_ids).and_then(
                |(pid, control, _userns)| match linux_sys::pidfd_open(pid) {
                    Ok(pidfd) => Ok((pid, pidfd, control)),
                    Err(e) => Err((SandboxError::spawn("pidfd_open", e), Some(pid))),
                });
            match res {
                Ok((pid, pidfd, control)) => Ok(Self {
                    pid,
                    pidfd,
                    control: Some(control),
                    cgroup,
                    host_ids,
                    stop_timeout: cfg.stop_timeout,
                    exit: None,
                    stopped: false,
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

        /// Host pid. Do not signal it: after the exit it may belong to another process.
        #[must_use]
        pub fn pid(&self) -> i32 {
            self.pid
        }

        /// Take `agentd`'s end of the control socket. Closing it makes the worker exit.
        pub fn take_control(&mut self) -> Option<OwnedFd> {
            self.control.take()
        }

        /// Readable once the process has exited.
        #[must_use]
        pub fn pidfd(&self) -> BorrowedFd<'_> {
            use std::os::fd::AsFd;
            self.pidfd.as_fd()
        }

        /// Wait up to `timeout` for the process to exit on its own, and reap it.
        pub fn wait_exit(&mut self, timeout: Duration) -> Result<Option<ChildExit>, SandboxError> {
            if self.exit.is_none()
                && linux_sys::poll_readable(self.pidfd.as_raw_fd(), timeout)
                    .map_err(SandboxError::Io)?
            {
                self.exit = linux_sys::wait_child(self.pid, false).map_err(SandboxError::Io)?;
            }
            Ok(self.exit)
        }

        /// Kill whatever is left, reap it and remove the cgroup. Once this returns `Ok`, no
        /// process holds this World's credentials. On failure the host id range stays reserved
        /// for good. Calling it again retries.
        pub fn stop(&mut self) -> Result<(), SandboxError> {
            if self.stopped {
                return Ok(());
            }
            self.control = None;
            let res = self.kill_and_reap();
            if res.is_ok() {
                remove_cgroup(&self.cgroup);
                self.stopped = true;
            }
            res
        }

        fn kill_and_reap(&mut self) -> Result<(), SandboxError> {
            kill_cgroup_and_wait(&self.cgroup, self.stop_timeout)
                .map_err(|e| SandboxError::cgroup(&self.cgroup, e))?;
            // An empty cgroup means the process is a zombie at most, so this cannot block.
            if self.exit.is_none() {
                self.exit = linux_sys::wait_child(self.pid, false).map_err(SandboxError::Io)?;
            }
            Ok(())
        }

        /// The gateway's cgroup directory.
        #[must_use]
        pub fn cgroup(&self) -> &Path {
            &self.cgroup
        }
    }

    impl Drop for GatewayWorker {
        fn drop(&mut self) {
            if self.stop().is_err() {
                self.host_ids.keep_reserved();
            }
        }
    }
}
