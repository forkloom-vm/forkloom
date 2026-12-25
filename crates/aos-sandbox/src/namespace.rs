//! Phase 1 `NamespaceDriver` cold-fork implementation.
//!
//! Composes `config`, `client`, `seccomp`, and (on Linux) `linux_sys` with zero
//! `unsafe` code in this module.

#![forbid(unsafe_code)]

use crate::config::SpawnWorldSpec;
use crate::driver::{SandboxDriver, WorldHandle};
use crate::error::SandboxError;

/// Phase 1 Linux namespace-isolated cold-fork sandbox driver.
///
/// Isolates each `World` in fresh `userns`, `mountns` (`pivot_root`), `pidns`,
/// `ipcns`, `utsns`, and isolated `netns`, places it directly into
/// `<cgroup_root>/epoch-<e>/w-<id>` via `clone3(CLONE_INTO_CGROUP)`, drops all
/// capabilities, sets `PR_SET_NO_NEW_PRIVS`, installs the strict §7.4 / §5.1
/// `seccomp-bpf` filter, spawns static `aos-guest` over an inherited `socketpair`,
/// and verifies `Ping -> Pong` before returning [`WorldHandle`].
#[derive(Debug, Clone, Default)]
pub struct NamespaceDriver;

impl NamespaceDriver {
    pub fn new() -> Self {
        Self
    }
}

impl SandboxDriver for NamespaceDriver {
    fn driver_name(&self) -> &'static str {
        "namespace"
    }

    #[cfg(target_os = "linux")]
    fn spawn_world(&self, spec: SpawnWorldSpec) -> Result<WorldHandle, SandboxError> {
        linux_impl::spawn_world_linux(spec)
    }

    #[cfg(not(target_os = "linux"))]
    fn spawn_world(&self, spec: SpawnWorldSpec) -> Result<WorldHandle, SandboxError> {
        spec.validate()?;
        Err(SandboxError::UnsupportedPlatform(
            "NamespaceDriver requires Linux (userns/mountns/clone3/seccomp/cgroup2)",
        ))
    }
}

#[cfg(target_os = "linux")]
pub(crate) mod linux_impl {
    use std::ffi::{CString, OsStr};
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Write};
    use std::os::fd::{AsRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, PoisonError};
    use std::thread;
    use std::time::{Duration, Instant};

    use aos_guest::{AgentState, CgroupV2Controller, ErrorCode};

    use crate::cgroup_wait::remove_cgroup_tree;
    use crate::client::GuestRpcClient;
    use crate::config::{
        DEFAULT_USERNS_HOST_BASE, DEFAULT_USERNS_ID_COUNT, DEV_NODES, dev_tmpfs_agent_name, ExecOutputChunk, ExecReply, ExecRequest, FreezeOptions, FreezeReply, GuestAgentSource,
        IdMapRange, NetnsMode, PingReply, ResourceLimits, SeccompPolicy, SpawnWorldSpec,
        USERNS_HOST_RANGES, WorldInfo,
    };
    use crate::driver::{WorldBackend, WorldHandle};
    use crate::egress::EgressGuard;
    use crate::error::SandboxError;
    use crate::gateway_worker::{GATEWAY_CGROUP_PREFIX, GATEWAY_SOCKETS_MEMORY};
    use crate::linux_sys::{
        self, AgentBindSource, ChildLaunchPlan, ChildStage, GUEST_CONTROL_FD,
    };
    use crate::seccomp::build_x86_64_baseline_filter;
    use crate::world_net;

    const HANDSHAKE_NONCE: u64 = 0x464C_4F4F_4D01;
    const EXEC_SOCKET_TIMEOUT_GRACE: Duration = Duration::from_secs(2);
    /// Child of `w-<id>` holding the processes of the current `Exec` (`aos-guest` stays outside).
    const EXEC_CGROUP: &str = "exec";
    /// Child of `w-<id>` holding detached processes, which only the world's end kills.
    const DETACHED_CGROUP: &str = "detached";
    const EXEC_KILL_TIMEOUT: Duration = Duration::from_secs(1);
    const DEFAULT_FREEZE_TIMEOUT: Duration = Duration::from_secs(5);

    /// Per-world host id ranges (by index) held by worlds of this process.
    static HOST_RANGES_IN_USE: Mutex<BTreeSet<u32>> = Mutex::new(BTreeSet::new());

    /// One world's host id range, handed back on drop unless the world may still be running.
    pub(crate) struct HostIdRange {
        index: u32,
        keep_reserved: AtomicBool,
    }

    impl HostIdRange {
        pub(crate) fn claim() -> Result<Self, SandboxError> {
            let mut in_use = HOST_RANGES_IN_USE.lock().unwrap_or_else(PoisonError::into_inner);
            let index = (0..USERNS_HOST_RANGES)
                .find(|i| !in_use.contains(i))
                .ok_or_else(|| {
                    SandboxError::spawn(
                        "claim_host_ids",
                        format!("all {USERNS_HOST_RANGES} host id ranges are in use"),
                    )
                })?;
            in_use.insert(index);
            Ok(Self {
                index,
                keep_reserved: AtomicBool::new(false),
            })
        }

        pub(crate) fn first_id(&self) -> u32 {
            DEFAULT_USERNS_HOST_BASE + self.index * DEFAULT_USERNS_ID_COUNT
        }

        /// Teardown failed: processes with these ids may survive, so never reuse them.
        pub(crate) fn keep_reserved(&self) {
            self.keep_reserved.store(true, Ordering::Relaxed);
        }
    }

    impl Drop for HostIdRange {
        fn drop(&mut self) {
            if !self.keep_reserved.load(Ordering::Relaxed) {
                HOST_RANGES_IN_USE
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&self.index);
            }
        }
    }

    /// What there is of a World outside this process, from its first process on. It ends with
    /// [`Self::end`], or when this is dropped.
    struct Running {
        gateway: Option<Box<dyn EgressGuard>>,
        child_pid: i32,
        cgroup: Option<PathBuf>,
        host_ids: Option<HostIdRange>,
        ended: bool,
    }

    impl Running {
        /// Stop the gateway, then the World. A gateway that would not stop does not keep the World
        /// alive. Only the first call does anything.
        fn end(&mut self) -> Result<(), SandboxError> {
            if std::mem::replace(&mut self.ended, true) {
                return Ok(());
            }
            let gateway = self.gateway.take().map_or(Ok(()), |mut g| g.stop());
            let world = teardown_world_resources(self.child_pid, self.cgroup.as_deref());
            if let (Err(_), Some(ids)) = (&world, &self.host_ids) {
                ids.keep_reserved();
            }
            self.host_ids = None;
            world.and(gateway)
        }
    }

    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.end();
        }
    }

    struct NamespaceWorldBackend {
        info: WorldInfo,
        client: GuestRpcClient<File, File>,
        sock_raw_fd: RawFd,
        running: Running,
        rootfs_dir: PathBuf,
        frozen: bool,
        frozen_disk_clean: bool,
        poisoned: bool,
        destroyed: bool,
    }

    impl NamespaceWorldBackend {
        fn check_usable(&self) -> Result<(), SandboxError> {
            if self.destroyed {
                return Err(SandboxError::WorldDestroyed);
            }
            if self.poisoned {
                return Err(SandboxError::ProtocolViolation(
                    "sandbox control transport was poisoned after an I/O or timeout error"
                        .to_owned(),
                ));
            }
            Ok(())
        }
    }

    impl WorldBackend for NamespaceWorldBackend {
        fn info(&self) -> &WorldInfo {
            &self.info
        }

        fn ping(&mut self, nonce: u64) -> Result<PingReply, SandboxError> {
            self.check_usable()?;
            if self.frozen {
                // `aos-guest` itself is frozen inside `w-<id>`, so return the host-authoritative
                // Frozen state without blocking on the frozen socketpair.
                return Ok(PingReply {
                    nonce,
                    state: AgentState::Frozen {
                        disk_clean: self.frozen_disk_clean,
                    },
                    uptime_ms: 0,
                    pid: 1,
                    epoch_generation: 0,
                });
            }
            match self.client.ping(nonce) {
                Ok(reply) => Ok(reply),
                Err(err @ (SandboxError::Codec(_) | SandboxError::Io(_))) => {
                    self.poisoned = true;
                    Err(err)
                }
                Err(err) => Err(err),
            }
        }

        fn exec_streaming(
            &mut self,
            req: ExecRequest,
            on_chunk: &mut dyn FnMut(ExecOutputChunk),
        ) -> Result<ExecReply, SandboxError> {
            self.check_usable()?;
            if self.frozen {
                return Err(SandboxError::GuestError {
                    code: ErrorCode::AgentFrozen,
                    message: "world cgroup is frozen; exec is rejected".to_owned(),
                });
            }

            if let Some(t) = req.timeout {
                let sock_timeout = t.saturating_add(EXEC_SOCKET_TIMEOUT_GRACE);
                linux_sys::set_socket_timeout(self.sock_raw_fd, Some(sock_timeout))?;
            }

            let res = self.client.exec_streaming(req, on_chunk);

            // Always reset host socket timeout afterward.
            let _ = linux_sys::set_socket_timeout(self.sock_raw_fd, None);

            // Host-enforced §7.1: nothing of this Exec survives it, whatever aos-guest did.
            let killed = match &self.running.cgroup {
                Some(cg) => match kill_exec_cgroup(&cg.join(EXEC_CGROUP)) {
                    Ok(killed) => killed,
                    Err(e) => {
                        self.poisoned = true;
                        return Err(e);
                    }
                },
                None => false,
            };

            match res {
                Ok(mut reply) => {
                    reply.cgroup_killed |= killed;
                    Ok(reply)
                }
                Err(err @ (SandboxError::Codec(_) | SandboxError::Io(_))) => {
                    // Poison transport so a late frame from a timed-out guest cannot
                    // desynchronize subsequent req_ids.
                    self.poisoned = true;
                    Err(err)
                }
                Err(err) => Err(err),
            }
        }

        fn freeze_and_sync(&mut self, opts: FreezeOptions) -> Result<FreezeReply, SandboxError> {
            self.check_usable()?;
            if self.frozen {
                return Err(SandboxError::GuestError {
                    code: ErrorCode::InvalidStateTransition,
                    message: "world is already frozen".to_owned(),
                });
            }

            let timeout = opts.freeze_timeout.unwrap_or(DEFAULT_FREEZE_TIMEOUT);

            // 1. Optional pre_freeze_hook runs inside the sandbox BEFORE host freezes w-<id>.
            if let Some(argv) = opts.pre_freeze_hook {
                if argv.is_empty() || argv[0].is_empty() {
                    return Err(SandboxError::InvalidConfig(
                        "pre_freeze_hook argv must be non-empty when provided".to_owned(),
                    ));
                }
                let mut hook_req = ExecRequest::new("pre-freeze-hook", argv);
                hook_req.timeout = Some(timeout);
                let reply = self
                    .exec_streaming(hook_req, &mut |_| {})
                    .map_err(|e| SandboxError::GuestError {
                        code: ErrorCode::PreFreezeHookFailed,
                        message: format!("pre_freeze_hook execution failed: {e}"),
                    })?;
                if reply.timed_out || reply.exit_code != Some(0) {
                    return Err(SandboxError::GuestError {
                        code: ErrorCode::PreFreezeHookFailed,
                        message: format!(
                            "pre_freeze_hook failed (exit={:?}, timed_out={})",
                            reply.exit_code, reply.timed_out
                        ),
                    });
                }
            }

            // 2. Host freezes the world cgroup `w-<id>` (which contains both workload and aos-guest).
            let cg = self.running.cgroup.as_ref().ok_or_else(|| {
                SandboxError::InvalidConfig(
                    "freeze_and_sync requires enable_cgroup=true on NamespaceDriver".to_owned(),
                )
            })?;
            let ctrl = CgroupV2Controller::new(cg);
            let frozen_elapsed = match ctrl.set_freeze_and_wait(true, timeout) {
                Ok(d) => d,
                Err(e) => {
                    let _ = ctrl.set_freeze_and_wait(false, timeout);
                    return Err(SandboxError::GuestError {
                        code: ErrorCode::FreezeTimeout,
                        message: e.to_string(),
                    });
                }
            };

            // 3. While frozen, flush the sandbox rootfs filesystem via host `syncfs(2)`.
            let (syncfs_elapsed, synced_paths) = if opts.perform_syncfs {
                let t_sync = Instant::now();
                if let Err(e) = linux_sys::syncfs_dir_nofollow(&self.rootfs_dir) {
                    let _ = ctrl.set_freeze_and_wait(false, timeout);
                    return Err(SandboxError::GuestError {
                        code: ErrorCode::SyncFailed,
                        message: format!("syncfs({:?}) failed: {e}", self.rootfs_dir),
                    });
                }
                (t_sync.elapsed(), 1usize)
            } else {
                (Duration::ZERO, 0usize)
            };

            self.frozen = true;
            self.frozen_disk_clean = opts.perform_syncfs;

            Ok(FreezeReply {
                disk_clean: opts.perform_syncfs,
                frozen_elapsed_ms: frozen_elapsed.as_millis() as u64,
                syncfs_elapsed_ms: syncfs_elapsed.as_millis() as u64,
                synced_paths,
            })
        }

        fn unfreeze(&mut self, timeout: Duration) -> Result<(), SandboxError> {
            self.check_usable()?;
            if !self.frozen {
                return Err(SandboxError::GuestError {
                    code: ErrorCode::InvalidStateTransition,
                    message: "world is not frozen".to_owned(),
                });
            }
            if timeout.is_zero() {
                return Err(SandboxError::InvalidConfig(
                    "unfreeze timeout must be > 0".to_owned(),
                ));
            }
            let cg = self.running.cgroup.as_ref().ok_or_else(|| {
                SandboxError::InvalidConfig(
                    "unfreeze requires enable_cgroup=true on NamespaceDriver".to_owned(),
                )
            })?;
            let ctrl = CgroupV2Controller::new(cg);
            ctrl.set_freeze_and_wait(false, timeout).map_err(|e| {
                SandboxError::GuestError {
                    code: ErrorCode::UnfreezeFailed,
                    message: e.to_string(),
                }
            })?;
            self.frozen = false;
            self.frozen_disk_clean = false;
            Ok(())
        }

        fn destroy(&mut self) -> Result<(), SandboxError> {
            self.destroyed = true;
            self.running.end()
        }
    }

    pub fn spawn_world_linux(spec: SpawnWorldSpec) -> Result<WorldHandle, SandboxError> {
        spec.validate()?;

        let remap_root = remaps_root_ids(&spec);
        let host_ids = if remap_root && (spec.uid_map.is_empty() || spec.gid_map.is_empty()) {
            Some(HostIdRange::claim()?)
        } else {
            None
        };
        let (uid_map, gid_map) = effective_id_maps(&spec, host_ids.as_ref())?;

        // Refuse symlinked rootfs_dir itself (P0-2).
        let root_meta = fs::symlink_metadata(&spec.rootfs_dir).map_err(|e| {
            SandboxError::InvalidConfig(format!(
                "failed to stat rootfs_dir {:?}: {e}",
                spec.rootfs_dir
            ))
        })?;
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            return Err(SandboxError::InvalidConfig(format!(
                "rootfs_dir must be a real non-symlink directory: {:?}",
                spec.rootfs_dir
            )));
        }
        if remap_root {
            require_root_only_ancestor(&spec.rootfs_dir)?;
        }

        // 1. Create CLOEXEC control socketpair + parent->child sync pipe + child->parent error pipe.
        let (host_sock, guest_sock) = linux_sys::create_cloexec_socketpair()?;
        let (sync_rd, sync_wr) = linux_sys::create_cloexec_pipe()?;
        let (err_rd, err_wr) = linux_sys::create_cloexec_pipe()?;

        // 2. Prepare per-epoch / per-world cgroup v2 directory.
        let world_cgroup = if spec.enable_cgroup {
            let path = spec.world_cgroup_path();
            let epoch_dir = path.parent().ok_or_else(|| {
                SandboxError::InvalidConfig("world cgroup path missing parent".to_owned())
            })?;
            fs::create_dir_all(epoch_dir).map_err(|e| SandboxError::cgroup(epoch_dir, e))?;
            enable_cgroup_controllers(epoch_dir, &spec.limits)?;
            // Limits are in place before `clone3` puts the first task into the world.
            create_cgroup(&path, &spec.limits, spec.memory_total)?;
            let create = |name: &str| {
                let dir = path.join(name);
                fs::create_dir(&dir).map_err(|e| SandboxError::cgroup(&dir, e))
            };
            if let Err(e) = create(EXEC_CGROUP).and_then(|()| create(DETACHED_CGROUP)) {
                remove_world_cgroup(&path);
                return Err(e);
            }
            Some(path)
        } else {
            None
        };

        let cgroup_dirfd = match &world_cgroup {
            Some(path) => match linux_sys::open_dir_nofollow_cloexec(path) {
                Ok(fd) => Some(fd),
                Err(e) => {
                    remove_world_cgroup(path);
                    return Err(SandboxError::cgroup(path, e));
                }
            },
            None => None,
        };

        // 3. Build async-signal-safe ChildLaunchPlan in parent BEFORE `clone3`.
        let (plan, idmapped_mounts, inherited_fds) =
            match build_launch_plan(&spec, world_cgroup.as_deref()) {
                Ok(p) => p,
                Err(e) => {
                    drop(cgroup_dirfd);
                    if let Some(cg) = &world_cgroup {
                        remove_world_cgroup(cg);
                    }
                    return Err(e);
                }
            };

        // 4. Spawn isolated child via `clone3(CLONE_INTO_CGROUP | CLONE_NEW*)`.
        let child_pid = match linux_sys::spawn_isolated_child(
            &plan,
            cgroup_dirfd.as_ref().map(|fd| fd.as_raw_fd()),
            guest_sock.as_raw_fd(),
            sync_rd.as_raw_fd(),
            err_wr.as_raw_fd(),
        ) {
            Ok(pid) => pid,
            Err(e) => {
                drop(cgroup_dirfd);
                if let Some(cg) = &world_cgroup {
                    remove_world_cgroup(cg);
                }
                return Err(SandboxError::spawn("clone3", e));
            }
        };

        // Parent immediately closes child-only ends and cgroup dirfd.
        drop(guest_sock);
        drop(sync_rd);
        drop(err_wr);
        drop(cgroup_dirfd);
        drop(inherited_fds);

        // From here on an error drops, and so ends, what there is of the World.
        let mut running = Running {
            gateway: None,
            child_pid,
            cgroup: world_cgroup,
            host_ids,
            ended: false,
        };

        // 5. Configure UID/GID maps if userns is enabled, then idmap the still-detached mounts
        //    (shared with the child through inherited fds) with the child's user namespace.
        if spec.enable_userns {
            configure_userns_maps(child_pid, &uid_map, &gid_map, remap_root)?;
            idmap_detached_mounts(child_pid, &idmapped_mounts)?;
        }
        drop(idmapped_mounts);

        // The gateway is ready before anything of the image runs (R-040 design, D2).
        if let Some(egress) = &spec.egress {
            let listeners =
                world_net::set_up_loopback(child_pid, egress.serves_http(), egress.tls_ports())
                    .map_err(|e| SandboxError::spawn("egress_listeners", e))?;
            running.gateway = Some(egress.launch(listeners)?);
        }

        // 6. Release child to execute pivot_root, cap drop, seccomp, and execve.
        File::from(sync_wr)
            .write_all(b"G")
            .map_err(|e| SandboxError::spawn("sync_pipe_write", e))?;

        // 7. Read child error pipe until EOF (FD_CLOEXEC closes it automatically on execve). A
        //    child stuck before `execve` must not block the caller forever.
        let err_buf = linux_sys::read_to_end_within(err_rd, spec.handshake_timeout)
            .map_err(|e| SandboxError::spawn("err_pipe_read", e))?;
        if !err_buf.is_empty() {
            if err_buf.len() >= 8 {
                let stage_num = u32::from_ne_bytes([err_buf[0], err_buf[1], err_buf[2], err_buf[3]]);
                let errno = i32::from_ne_bytes([err_buf[4], err_buf[5], err_buf[6], err_buf[7]]);
                let os_err = io::Error::from_raw_os_error(errno);
                return Err(SandboxError::SpawnFailed {
                    stage: ChildStage::from_u32(stage_num),
                    message: format!("{os_err} (errno={errno})"),
                });
            }
            return Err(SandboxError::spawn(
                "child_setup",
                format!("unexpected {} bytes on child error pipe", err_buf.len()),
            ));
        }

        // 8. Perform initial framed v1 `Ping -> Pong` handshake with bounded timeout.
        linux_sys::set_socket_timeout(host_sock.as_raw_fd(), Some(spec.handshake_timeout))
            .map_err(|e| {
                SandboxError::HandshakeFailed(format!("failed to set handshake timeout: {e}"))
            })?;

        let (reader, writer) = linux_sys::split_owned_fd(host_sock)?;
        let sock_raw_fd = reader.as_raw_fd();
        let mut client = GuestRpcClient::new(reader, writer);

        let pong = client
            .ping(HANDSHAKE_NONCE)
            .map_err(|e| SandboxError::HandshakeFailed(e.to_string()))?;
        if pong.state != AgentState::Ready {
            drop(client);
            return Err(SandboxError::HandshakeFailed(format!(
                "expected guest Ready state on spawn, got {:?}",
                pong.state
            )));
        }

        // Clear handshake timeout; per-Exec timeouts are applied dynamically in `exec_streaming`.
        let _ = linux_sys::set_socket_timeout(sock_raw_fd, None);

        let info = WorldInfo {
            world_id: spec.world_id,
            epoch: spec.epoch,
            driver_name: "namespace",
            host_pid: Some(child_pid as u32),
            cgroup_path: running.cgroup.clone(),
            seccomp_enabled: spec.seccomp_policy == SeccompPolicy::StrictBaseline,
            userns_enabled: spec.enable_userns,
            netns_isolated: spec.netns_mode == NetnsMode::IsolatedLoopback,
        };

        let backend = NamespaceWorldBackend {
            info,
            client,
            sock_raw_fd,
            running,
            rootfs_dir: spec.rootfs_dir,
            frozen: false,
            frozen_disk_clean: false,
            poisoned: false,
            destroyed: false,
        };

        Ok(WorldHandle::from_backend(Box::new(backend)))
    }

    /// Delegate the controllers `limits` needs from the cgroup v2 mount root down to `dir`.
    pub(crate) fn enable_cgroup_controllers(dir: &Path, limits: &ResourceLimits) -> Result<(), SandboxError> {
        let wanted: Vec<&str> = [
            (limits.memory_max_bytes.is_some(), "memory"),
            (limits.pids_max.is_some(), "pids"),
            (limits.cpu_max_percent.is_some(), "cpu"),
        ]
        .into_iter()
        .filter_map(|(needed, name)| needed.then_some(name))
        .collect();
        let chain: Vec<&Path> = dir
            .ancestors()
            .take_while(|p| p.join("cgroup.controllers").exists())
            .collect();
        for parent in chain.into_iter().rev() {
            let path = parent.join("cgroup.subtree_control");
            let enabled =
                fs::read_to_string(&path).map_err(|e| SandboxError::cgroup(&path, e))?;
            for name in &wanted {
                if !enabled.split_whitespace().any(|c| c == *name) {
                    fs::write(&path, format!("+{name}"))
                        .map_err(|e| SandboxError::cgroup(&path, format!("+{name}: {e}")))?;
                }
            }
        }
        Ok(())
    }

    /// Held while a cgroup is created; the cgroups that could not be removed.
    static CREATING: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    /// Create `cgroup`, which must not exist, with `limits`. With a `memory_total` its `memory.max`
    /// and those of the cgroups next to it may not add up to more. A cgroup counts for as long as
    /// it exists: what a killed process has not given back yet is not promised to another.
    pub(crate) fn create_cgroup(
        cgroup: &Path,
        limits: &ResourceLimits,
        memory_total: Option<u64>,
    ) -> Result<(), SandboxError> {
        let mut left_behind = CREATING.lock().unwrap_or_else(PoisonError::into_inner);
        left_behind.retain(|cg| remove_cgroup_tree(cg).is_err());
        if let (Some(total), Some(dir)) = (memory_total, cgroup.parent()) {
            let own = limits.memory_max_bytes.unwrap_or(u64::MAX);
            let own = own.saturating_add(outside(cgroup.file_name().unwrap_or_default()));
            let promised = promised_memory(dir).map_err(|e| SandboxError::cgroup(dir, e))?;
            if promised.saturating_add(own) > total {
                return Err(SandboxError::ResourceExhausted(format!(
                    "no memory for another world or import: {} of {} MiB are in use, this one needs {}",
                    promised >> 20,
                    total >> 20,
                    own >> 20
                )));
            }
        }
        fs::create_dir(cgroup).map_err(|e| SandboxError::cgroup(cgroup, e))?;
        write_cgroup_limits(cgroup, limits).inspect_err(|_| {
            let _ = fs::remove_dir(cgroup);
        })
    }

    /// `cgroup` could not be removed; the next [`create_cgroup`] tries again.
    pub(crate) fn leave_behind(cgroup: &Path) {
        let mut left_behind = CREATING.lock().unwrap_or_else(PoisonError::into_inner);
        left_behind.push(cgroup.to_owned());
    }

    /// What the kernel charges to `agentd` instead of the cgroup of this name.
    fn outside(cgroup_name: &OsStr) -> u64 {
        let gateway = cgroup_name.as_bytes().starts_with(GATEWAY_CGROUP_PREFIX.as_bytes());
        if gateway { GATEWAY_SOCKETS_MEMORY } else { 0 }
    }

    /// The `memory.max` of all cgroups in `dir` together, and what is [`outside`] them.
    fn promised_memory(dir: &Path) -> io::Result<u64> {
        let mut sum = 0u64;
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            match fs::read_to_string(entry.path().join("memory.max")) {
                // `max` is no number.
                Ok(s) => {
                    let max = s.trim().parse().unwrap_or(u64::MAX);
                    sum = sum.saturating_add(max).saturating_add(outside(&entry.file_name()));
                }
                // Removed a moment ago.
                Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENODEV)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(sum)
    }

    pub(crate) fn write_cgroup_limits(world_cg: &Path, limits: &ResourceLimits) -> Result<(), SandboxError> {
        let write = |file: &str, value: String| {
            let path = world_cg.join(file);
            fs::write(&path, value).map_err(|e| SandboxError::cgroup(&path, e))
        };
        if let Some(bytes) = limits.memory_max_bytes {
            write("memory.max", bytes.to_string())?;
            // The file is absent on kernels without swap accounting.
            if world_cg.join("memory.swap.max").exists() {
                write("memory.swap.max", "0".to_owned())?;
            }
        }
        if let Some(n) = limits.pids_max {
            write("pids.max", n.to_string())?;
        }
        if let Some(percent) = limits.cpu_max_percent {
            write("cpu.max", format!("{} 100000", u64::from(percent) * 1000))?;
        }
        Ok(())
    }

    /// Reject any symlink component along `rel_path` under `rootfs_dir` (P0-2).
    fn reject_symlinks_along(rootfs_dir: &Path, rel_path: &Path) -> Result<(), SandboxError> {
        let mut cur = rootfs_dir.to_path_buf();
        for comp in rel_path.components() {
            cur.push(comp.as_os_str());
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(SandboxError::InvalidConfig(format!(
                            "refusing symlink in rootfs mount path: {:?}",
                            cur
                        )));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                Err(e) => {
                    return Err(SandboxError::InvalidConfig(format!(
                        "failed to stat rootfs component {:?}: {e}",
                        cur
                    )));
                }
            }
        }
        Ok(())
    }

    /// The idmapped rootfs keeps on-disk ownership unshifted, so a setuid file the sandbox
    /// creates is setuid-root on the host. Only root may be able to reach it.
    fn require_root_only_ancestor(rootfs_dir: &Path) -> Result<(), SandboxError> {
        use std::os::unix::fs::MetadataExt;
        let canonical = fs::canonicalize(rootfs_dir).map_err(|e| {
            SandboxError::InvalidConfig(format!("failed to resolve rootfs_dir {rootfs_dir:?}: {e}"))
        })?;
        for dir in canonical.ancestors().skip(1) {
            let meta = fs::metadata(dir).map_err(|e| {
                SandboxError::InvalidConfig(format!("failed to stat {dir:?}: {e}"))
            })?;
            if meta.uid() == 0 && meta.mode() & 0o077 == 0 {
                return Ok(());
            }
        }
        Err(SandboxError::InvalidConfig(format!(
            "rootfs_dir {rootfs_dir:?} needs a root-owned ancestor with mode 0700: files the \
             sandbox makes setuid are setuid-root on the host"
        )))
    }

    /// A root `agentd` must back sandbox ids with unprivileged host ids. On-disk ownership stays
    /// unshifted: the rootfs is attached as an idmapped mount instead of being chowned.
    fn remaps_root_ids(spec: &SpawnWorldSpec) -> bool {
        spec.enable_userns && linux_sys::current_euid_egid().0 == 0
    }

    /// `host_ids` is set whenever a root `agentd` has to fill in a map itself.
    fn effective_id_maps(
        spec: &SpawnWorldSpec,
        host_ids: Option<&HostIdRange>,
    ) -> Result<(Vec<IdMapRange>, Vec<IdMapRange>), SandboxError> {
        let (euid, egid) = linux_sys::current_euid_egid();
        let remap_root = remaps_root_ids(spec);
        let pick = |explicit: &[IdMapRange], own_id: u32| {
            if !explicit.is_empty() {
                explicit.to_vec()
            } else if let Some(ids) = host_ids {
                vec![IdMapRange::new(0, ids.first_id(), DEFAULT_USERNS_ID_COUNT)]
            } else {
                vec![IdMapRange::new(0, own_id, 1)]
            }
        };
        let uid_map = pick(&spec.uid_map, euid);
        let gid_map = pick(&spec.gid_map, egid);
        if remap_root && uid_map.iter().chain(&gid_map).any(|r| r.outside_id == 0) {
            return Err(SandboxError::InvalidConfig(
                "uid_map / gid_map must not map sandbox ids onto host id 0".to_owned(),
            ));
        }
        Ok((uid_map, gid_map))
    }

    fn idmap_detached_mounts(child_pid: i32, mounts: &[OwnedFd]) -> Result<(), SandboxError> {
        if mounts.is_empty() {
            return Ok(());
        }
        let userns = File::open(format!("/proc/{child_pid}/ns/user"))
            .map_err(|e| SandboxError::spawn("open_child_userns", e))?;
        for mnt in mounts {
            linux_sys::idmap_mount(mnt.as_raw_fd(), userns.as_raw_fd())
                .map_err(|e| SandboxError::spawn("idmap_mount", e))?;
        }
        Ok(())
    }

    /// Returns the plan plus the fds it refers to by number: detached mounts (to be kept open
    /// until they have been idmapped) and [`ChildLaunchPlan::inherit_fds`] (until `clone3` has
    /// returned).
    fn build_launch_plan(
        spec: &SpawnWorldSpec,
        world_cgroup: Option<&Path>,
    ) -> Result<(ChildLaunchPlan, Vec<OwnedFd>, Vec<OwnedFd>), SandboxError> {
        let mut inherited = Vec::new();
        let mut guest_args = Vec::new();
        if let Some(cg) = world_cgroup {
            // Opened with host credentials, which is what the kernel checks on migration.
            for (dir, file, read) in [
                (EXEC_CGROUP, "cgroup.procs", true),
                (EXEC_CGROUP, "cgroup.kill", false),
                (DETACHED_CGROUP, "cgroup.procs", false),
            ] {
                let path = cg.join(dir).join(file);
                let fd = OpenOptions::new()
                    .read(read)
                    .write(true)
                    .open(&path)
                    .and_then(|f| linux_sys::dup_above_control_fd(f.as_raw_fd()))
                    .map_err(|e| SandboxError::cgroup(&path, e))?;
                inherited.push(fd);
            }
            let fds: Vec<_> = inherited
                .iter()
                .map(|f| f.as_raw_fd().to_string())
                .collect();
            guest_args.extend(["--exec-cgroup-fds".to_owned(), fds.join(",")]);
        }
        // Names are only needed for TLS routes. Without any the image keeps its `resolv.conf`.
        let resolves = (spec.egress.as_ref()).is_some_and(|e| !e.tls_ports().is_empty());
        let dns_fds = if resolves {
            // The arguments name them, so their numbers are taken before the sockets exist.
            let null = File::open("/dev/null")?;
            let udp = linux_sys::dup_above_control_fd(null.as_raw_fd())?;
            let tcp = linux_sys::dup_above_control_fd(null.as_raw_fd())?;
            let fds = [udp.as_raw_fd(), tcp.as_raw_fd()];
            guest_args.extend(["--dns-fds".to_owned(), format!("{},{}", fds[0], fds[1])]);
            inherited.extend([udp, tcp]);
            Some(fds)
        } else {
            None
        };
        let inherit_fds = inherited.iter().map(AsRawFd::as_raw_fd).collect();

        // Verify no symlinks at mount targets inside untrusted rootfs (P0-2). Everything below
        // `dev` lives in the fresh tmpfs the child mounts there, so only `dev` itself matters.
        for rel in ["proc", "tmp", "dev"] {
            reject_symlinks_along(&spec.rootfs_dir, Path::new(rel))?;
        }

        let rootfs = ChildLaunchPlan::path_to_cstr(&spec.rootfs_dir)?;

        let mut idmapped_mounts = Vec::new();
        let rootfs_mount_fd = if remaps_root_ids(spec) {
            let mnt = linux_sys::clone_detached_mount(&spec.rootfs_dir, false)
                .map_err(|e| SandboxError::spawn("clone_rootfs_mount", e))?;
            let fd = mnt.as_raw_fd();
            idmapped_mounts.push(mnt);
            Some(fd)
        } else {
            None
        };

        let mut dev_binds = Vec::new();
        for node in DEV_NODES {
            let src_path = PathBuf::from("/dev").join(node);
            if src_path.exists() {
                let src = ChildLaunchPlan::path_to_cstr(&src_path)?;
                let dst = ChildLaunchPlan::path_to_cstr(&PathBuf::from("dev").join(node))?;
                dev_binds.push((src, dst));
            }
        }

        let mut agent_in_dev_tmpfs = false;
        let (exec_inside_path, agent_bind) = match &spec.guest_agent {
            GuestAgentSource::InRootfs(p) => (p.clone(), None),
            GuestAgentSource::BindMountHostBinary {
                host_path,
                guest_mount_path,
            } => {
                // The mount is taken without following symlinks, so resolve the (host-admin
                // supplied) path first.
                let host_path = &fs::canonicalize(host_path)
                    .ok()
                    .filter(|p| p.is_file())
                    .ok_or_else(|| {
                        SandboxError::InvalidConfig(format!(
                            "BindMountHostBinary host_path is not an existing file: {host_path:?}"
                        ))
                    })?;
                let rel = guest_mount_path
                    .strip_prefix("/")
                    .unwrap_or(guest_mount_path.as_path());
                agent_in_dev_tmpfs = dev_tmpfs_agent_name(guest_mount_path)?.is_some();
                if !agent_in_dev_tmpfs {
                    reject_symlinks_along(&spec.rootfs_dir, rel)?;
                    let dst_on_host = spec.rootfs_dir.join(rel);
                    if !fs::symlink_metadata(&dst_on_host).is_ok_and(|m| m.is_file()) {
                        return Err(SandboxError::InvalidConfig(format!(
                            "BindMountHostBinary mountpoint is not a regular file inside rootfs: \
                             {dst_on_host:?}"
                        )));
                    }
                }
                let dst_c = ChildLaunchPlan::path_to_cstr(rel)?;
                let src = if rootfs_mount_fd.is_some() {
                    let mnt = linux_sys::clone_detached_mount(host_path, true)
                        .map_err(|e| SandboxError::spawn("clone_agent_mount", e))?;
                    let fd = mnt.as_raw_fd();
                    idmapped_mounts.push(mnt);
                    AgentBindSource::DetachedMount(fd)
                } else {
                    AgentBindSource::HostPath(ChildLaunchPlan::path_to_cstr(host_path)?)
                };
                (guest_mount_path.clone(), Some((src, dst_c)))
            }
        };

        let exec_path = ChildLaunchPlan::path_to_cstr(&exec_inside_path)?;

        let mut argv_storage = Vec::with_capacity(4 + spec.extra_guest_args.len());
        argv_storage.push(exec_path.clone());
        argv_storage.push(
            CString::new("--socketpair-fd")
                .map_err(|e| SandboxError::InvalidConfig(e.to_string()))?,
        );
        argv_storage.push(
            CString::new(GUEST_CONTROL_FD.to_string())
                .map_err(|e| SandboxError::InvalidConfig(e.to_string()))?,
        );
        for extra in guest_args.iter().chain(&spec.extra_guest_args) {
            argv_storage.push(
                CString::new(extra.as_str())
                    .map_err(|e| SandboxError::InvalidConfig(e.to_string()))?,
            );
        }
        let mut argv_ptrs: Vec<*const libc::c_char> =
            argv_storage.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(std::ptr::null());

        let envp_storage = vec![
            CString::new("PATH=/sbin:/usr/sbin:/bin:/usr/bin").expect("static env"),
            CString::new("HOME=/root").expect("static env"),
            CString::new("TERM=dumb").expect("static env"),
        ];
        let mut envp_ptrs: Vec<*const libc::c_char> =
            envp_storage.iter().map(|s| s.as_ptr()).collect();
        envp_ptrs.push(std::ptr::null());

        let seccomp_filter = match spec.seccomp_policy {
            SeccompPolicy::StrictBaseline => Some(build_x86_64_baseline_filter()),
            SeccompPolicy::Disabled => None,
        };

        let plan = ChildLaunchPlan {
            enable_userns: spec.enable_userns,
            drop_groups: remaps_root_ids(spec),
            rootfs_mount_fd,
            isolate_netns: spec.netns_mode == NetnsMode::IsolatedLoopback,
            rootfs,
            dev_binds,
            agent_bind,
            agent_in_dev_tmpfs,
            hostname: spec.effective_hostname().into_bytes(),
            inherit_fds,
            dns_fds,
            exec_path,
            argv_storage,
            argv_ptrs,
            envp_storage,
            envp_ptrs,
            seccomp_filter,
        };
        Ok((plan, idmapped_mounts, inherited))
    }

    pub(crate) fn configure_userns_maps(
        child_pid: i32,
        uid_map: &[IdMapRange],
        gid_map: &[IdMapRange],
        remap_root: bool,
    ) -> Result<(), SandboxError> {
        let proc_dir = PathBuf::from(format!("/proc/{child_pid}"));

        // Deny setgroups when unprivileged (required by Linux before writing gid_map without
        // CAP_SETGID in the parent userns). Under a root agentd it stays allowed so the child
        // can drop the supplementary groups it inherited from the host.
        if !remap_root {
            fs::write(proc_dir.join("setgroups"), "deny")
                .map_err(|e| SandboxError::spawn("write_setgroups", e))?;
        }

        let uid_text: String = uid_map.iter().map(IdMapRange::format_proc_line).collect();
        fs::write(proc_dir.join("uid_map"), uid_text)
            .map_err(|e| SandboxError::spawn("write_uid_map", e))?;

        let gid_text: String = gid_map.iter().map(IdMapRange::format_proc_line).collect();
        fs::write(proc_dir.join("gid_map"), gid_text)
            .map_err(|e| SandboxError::spawn("write_gid_map", e))?;

        Ok(())
    }

    /// Kill every process in the exec cgroup and wait until it is empty; returns whether any
    /// were left.
    fn kill_exec_cgroup(exec_cg: &Path) -> Result<bool, SandboxError> {
        let ctrl = CgroupV2Controller::new(exec_cg);
        let populated = || {
            ctrl.read_events()
                .map(|ev| ev.populated)
                .map_err(|e| SandboxError::cgroup(exec_cg, e))
        };
        if !populated()? {
            return Ok(false);
        }
        ctrl.trigger_cgroup_kill(exec_cg)
            .map_err(|e| SandboxError::cgroup(exec_cg, e))?;
        let deadline = Instant::now() + EXEC_KILL_TIMEOUT;
        while populated()? {
            if Instant::now() >= deadline {
                return Err(SandboxError::cgroup(exec_cg, "still populated after cgroup.kill"));
            }
            thread::sleep(Duration::from_millis(1));
        }
        Ok(true)
    }

    /// Pids in `cg` and in every cgroup below it (`exec/` holds the workload).
    fn subtree_pids(ctrl: &CgroupV2Controller, cg: &Path) -> io::Result<Vec<i32>> {
        let mut pids = ctrl.read_pids(cg).map_err(io::Error::other)?;
        for entry in fs::read_dir(cg)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                pids.extend(subtree_pids(ctrl, &entry.path())?);
            }
        }
        Ok(pids)
    }

    /// Remove the cgroup of a world that did not start.
    fn remove_world_cgroup(world_cg: &Path) {
        if remove_cgroup_tree(world_cg).is_err() {
            leave_behind(world_cg);
        }
    }

    fn remove_exec_cgroups(world_cg: &Path) {
        for name in [EXEC_CGROUP, DETACHED_CGROUP] {
            let _ = fs::remove_dir(world_cg.join(name));
        }
    }

    /// Deterministically kill the entire world process tree (`cgroup.kill` + fallback
    /// freeze/SIGKILL loop + unfreeze), reap `child_pid` (destroying its private `netns`),
    /// and remove the empty world cgroup directory.
    fn teardown_world_resources(
        child_pid: i32,
        world_cgroup: Option<&Path>,
    ) -> Result<(), SandboxError> {
        if let Some(cg) = world_cgroup {
            let ctrl = CgroupV2Controller::new(cg);
            match ctrl.trigger_cgroup_kill(cg) {
                Ok(true) => {
                    // Ensure frozen cgroup is unfrozen so killed tasks finish exiting cleanly.
                    let _ = ctrl.write_freeze_at(cg, false);
                }
                Ok(false) | Err(_) => {
                    let _ = ctrl.write_freeze_at(cg, true);
                    let deadline = Instant::now() + Duration::from_millis(500);
                    while Instant::now() < deadline {
                        let Ok(pids) = subtree_pids(&ctrl, cg) else {
                            break;
                        };
                        if pids.is_empty() {
                            break;
                        }
                        for pid in pids {
                            let _ = linux_sys::kill_pid_sigkill(pid);
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    let _ = ctrl.write_freeze_at(cg, false);
                }
            }
        }

        let _ = linux_sys::kill_pid_sigkill(child_pid);
        if let Err(e) = linux_sys::reap_child_blocking(child_pid) {
            if let Some(cg) = world_cgroup {
                leave_behind(cg);
            }
            return Err(e.into());
        }

        if let Some(cg) = world_cgroup {
            let deadline = Instant::now() + Duration::from_millis(500);
            loop {
                remove_exec_cgroups(cg);
                match fs::remove_dir(cg) {
                    Ok(()) => break,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                    Err(_) if Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) => {
                        leave_behind(cg);
                        return Err(SandboxError::cgroup(cg, e));
                    }
                }
            }
        }

        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Leaves no cgroup behind, whatever happens.
        struct Slice(PathBuf);

        impl Drop for Slice {
            fn drop(&mut self) {
                let _ = crate::cgroup_wait::kill_cgroup_and_wait(&self.0, Duration::from_secs(5));
                let _ = remove_cgroup_tree(&self.0);
            }
        }

        #[test]
        fn memory_is_promised_for_as_long_as_the_cgroup_exists() {
            let root = Path::new(crate::config::DEFAULT_CGROUP_SLICE_ROOT);
            if linux_sys::current_euid_egid().0 != 0 || !crate::unpack_worker::on_cgroup2(root) {
                eprintln!("skipped: needs root and cgroup v2");
                return;
            }
            let slice = Slice(root.join(format!("test-promised-{}", std::process::id())));
            let limits = ResourceLimits {
                memory_max_bytes: Some(64 << 20),
                ..ResourceLimits::default()
            };
            fs::create_dir_all(&slice.0).unwrap();
            enable_cgroup_controllers(&slice.0, &limits).unwrap();
            let create = |name: &str| create_cgroup(&slice.0.join(name), &limits, Some(130 << 20));
            let refused = |name: &str| {
                let e = create(name).unwrap_err();
                assert!(matches!(e, SandboxError::ResourceExhausted(_)), "{e}");
                assert!(!slice.0.join(name).exists());
            };
            create("a").unwrap();
            create("b").unwrap();
            refused("c");

            // Something in it still runs: it is not removed, and its memory is not free.
            let a = slice.0.join("a");
            let mut sleep = std::process::Command::new("sleep")
                .arg("60")
                .spawn()
                .unwrap();
            fs::write(a.join("cgroup.procs"), sleep.id().to_string()).unwrap();
            leave_behind(&a);
            refused("c");
            sleep.kill().unwrap();
            sleep.wait().unwrap();
            create("c").unwrap();
            assert!(!a.exists());
            refused("a");
        }
    }
}
