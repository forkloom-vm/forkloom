//! Driving the isolated `aos-unpack` worker for the production tree backend (R-009
//! design-final §二, §六, §七).
//!
//! The worker parses every untrusted byte of `ImportTar` and `ImportOci`. This side only
//! creates, seals and destroys subvolumes, and treats each worker reply as untrusted input:
//! frames are read through one `poll` loop that checks the deadline and the cancel flag before
//! every `read`, a frame length is checked against its cap before anything is allocated, and an
//! OCI plan summary is validated before it reaches `meta`.
//!
//! Order of a write (§七): reap the worker, close every fd that reaches the target, and only
//! then seal and `fsync` (success) or destroy (failure). The caller does T2 or `delete_frame`.
//!
//! A [`Session`] must be created and dropped on one thread (the worker's `PR_SET_PDEATHSIG`
//! is tied to the thread that cloned it); the callers run it inside one `spawn_blocking` task.

#![forbid(unsafe_code)]

use std::time::Duration;

use aos_sandbox::unpack_worker::{UnpackWorkerConfig, unpack_worker_unavailable};

use crate::error::BackendError;

/// Default wall-clock limit on one worker, from spawn to exit.
pub const DEFAULT_UNPACK_TIMEOUT: Duration = Duration::from_secs(3600);

/// How the production tree backend runs its unpack workers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnpackSettings {
    /// Where and how to spawn each worker.
    pub worker: UnpackWorkerConfig,
    /// Wall-clock limit on one worker.
    pub timeout: Duration,
}

impl UnpackSettings {
    /// `FailedPrecondition` when a worker cannot run on this host as configured.
    pub fn precheck(&self) -> Result<(), BackendError> {
        match unpack_worker_unavailable(&self.worker) {
            Some(why) => Err(BackendError::FailedPrecondition(why)),
            None => Ok(()),
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) use linux::{LayerWorker, import_tar, start_oci};

#[cfg(target_os = "linux")]
mod linux {
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, OwnedFd, RawFd};
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use aos_sandbox::SandboxError;
    use aos_sandbox::linux_sys::{poll_readable, send_with_fds};
    use aos_sandbox::unpack_worker::{ChildExit, UnpackWorker, WorkerJob};
    use aos_store::unpack_ipc::{
        FailKind, FromWorker, Job, MAX_FAILURE_MESSAGE, ToWorker, decode, encode, max_from_worker_frame,
    };
    use aos_store::layer_jobs::Copied;
    use aos_store::layered::HeldLayers;
    use aos_store::{
        OciImportOptions, OciPlanSummary, OciPlatform, StoreError, TarImportOptions, TreeStore,
    };
    use aos_types::PersistProof;

    use super::{UnpackSettings, UnpackWorkerConfig};
    use crate::backend::{OciImportSession, map_store_error};
    use crate::error::BackendError;
    use crate::space::{Floor, PoolSpace};

    /// Longest single `poll`, so cancellation is noticed promptly.
    const POLL_SLICE: Duration = Duration::from_millis(100);
    /// How long a worker may take to exit after its last message or after its socket closed.
    const EXIT_GRACE: Duration = Duration::from_secs(5);

    fn internal(msg: impl Into<String>) -> BackendError {
        BackendError::Internal(msg.into())
    }

    fn unexpected(msg: &FromWorker) -> BackendError {
        let what = match msg {
            FromWorker::Planned(_) => "Planned",
            FromWorker::Ready => "Ready",
            FromWorker::Progress { .. } => "Progress",
            FromWorker::Done => "Done",
            FromWorker::Failed { .. } => "Failed",
            FromWorker::Probes(_) => "Probes",
        };
        internal(format!("unpack worker sent {what} out of order"))
    }

    /// The error for a worker's `Failed`: the variant [`map_store_error`] gives
    /// `kind.into_error(..)` (a test keeps them in step), carrying the worker's own message,
    /// which already names the error, cut to [`MAX_FAILURE_MESSAGE`].
    pub(super) fn failed(kind: FailKind, message: &str) -> BackendError {
        let mut end = message.len().min(MAX_FAILURE_MESSAGE);
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        let message = format!("unpack worker: {}", &message[..end]);
        match kind {
            FailKind::UnsafeTarEntry => BackendError::UnsafePatch(message),
            FailKind::InvalidImage => BackendError::InvalidArgument(message),
            FailKind::NoSpace => BackendError::ResourceExhausted(message),
            FailKind::Cancelled | FailKind::Io => BackendError::Internal(message),
        }
    }

    /// One running worker, owned by the thread that spawned it.
    pub(crate) struct Session<'a> {
        worker: UnpackWorker,
        ipc: File,
        deadline: Instant,
        timeout: Duration,
        memory_max: u64,
        cancel: &'a AtomicBool,
        max_frame: usize,
        /// What the worker has to leave of the pool. Nothing else limits it, and running worlds
        /// write too.
        space: Option<(Arc<PoolSpace>, Floor)>,
    }

    impl<'a> Session<'a> {
        fn spawn(
            settings: &UnpackSettings,
            spawn: impl FnOnce(&UnpackWorkerConfig) -> Result<UnpackWorker, SandboxError>,
            max_frame: usize,
            cancel: &'a AtomicBool,
        ) -> Result<Self, BackendError> {
            let worker = spawn(&settings.worker).map_err(|e| match e {
                SandboxError::ResourceExhausted(why) => BackendError::ResourceExhausted(why),
                e => BackendError::FailedPrecondition(format!("starting the unpack worker: {e}")),
            })?;
            let ipc = worker
                .ipc_file()
                .map_err(|e| internal(format!("unpack worker socket: {e}")))?;
            Ok(Self {
                worker,
                ipc,
                deadline: Instant::now() + settings.timeout,
                timeout: settings.timeout,
                memory_max: settings.worker.memory_max,
                cancel,
                max_frame,
                space: None,
            })
        }

        /// Spawn a worker on a fresh read-only open of `input` and send it `job`.
        fn start(
            settings: &UnpackSettings,
            input: &File,
            job: Job,
            max_frame: usize,
            cancel: &'a AtomicBool,
        ) -> Result<Self, BackendError> {
            // A new open file description: offset 0, read-only, nothing shared with ours.
            let reopened = File::open(format!("/proc/self/fd/{}", input.as_raw_fd()))
                .map_err(|e| internal(format!("reopening the unpack input: {e}")))?;
            let mut s = Self::spawn(
                settings,
                |cfg| UnpackWorker::spawn(cfg, Some(&reopened), WorkerJob::Import),
                max_frame,
                cancel,
            )?;
            drop(reopened);
            let start = encode(&ToWorker::Start(job)).map_err(|e| internal(format!("encoding Start: {e}")))?;
            if s.ipc.write_all(&start).is_err() {
                return Err(s.ended());
            }
            Ok(s)
        }

        /// An idmapped detached mount of `tree`, for the worker to write to.
        fn target(&self, tree: &Path) -> Result<OwnedFd, BackendError> {
            (self.worker.target_mount(tree)).map_err(|e| {
                BackendError::FailedPrecondition(format!("idmapped target mount: {e}"))
            })
        }

        /// Hand the worker its trees with `Write`. Our copies are closed.
        fn send_write(&mut self, trees: Vec<OwnedFd>) -> Result<(), BackendError> {
            let frame = encode(&ToWorker::Write).map_err(|e| internal(format!("encoding Write: {e}")))?;
            let fds: Vec<RawFd> = trees.iter().map(AsRawFd::as_raw_fd).collect();
            if send_with_fds(self.ipc.as_raw_fd(), &frame, &fds).is_err() {
                return Err(self.ended());
            }
            Ok(())
        }

        /// Next message from the worker.
        fn recv(&mut self) -> Result<FromWorker, BackendError> {
            let mut len = [0u8; 4];
            self.fill(&mut len)?;
            let len = u32::from_be_bytes(len) as usize;
            if len > self.max_frame {
                self.worker.kill();
                return Err(internal(format!(
                    "unpack worker sent a {len}-byte frame; the limit is {}",
                    self.max_frame
                )));
            }
            let mut body = vec![0u8; len];
            self.fill(&mut body)?;
            decode(&body).map_err(|e| {
                self.worker.kill();
                internal(format!("unpack worker sent an unreadable message: {e}"))
            })
        }

        /// Fill `buf` with one `read` per readable `poll`, checking cancel and the deadline
        /// before each, so a worker that sends a byte and stalls holds nothing up.
        fn fill(&mut self, buf: &mut [u8]) -> Result<(), BackendError> {
            let mut got = 0;
            while got < buf.len() {
                if self.cancel.load(Ordering::Relaxed) {
                    self.worker.kill();
                    return Err(map_store_error(StoreError::Cancelled));
                }
                let now = Instant::now();
                if now >= self.deadline {
                    self.worker.kill();
                    return Err(BackendError::DeadlineExceeded(format!(
                        "the unpack worker ran longer than {} s",
                        self.timeout.as_secs()
                    )));
                }
                if let Some(Err(e)) = self.space.as_ref().map(|(s, floor)| s.check(*floor)) {
                    self.worker.kill();
                    return Err(e);
                }
                if self.worker.starved() {
                    self.worker.kill();
                    return Err(self.out_of_memory());
                }
                match poll_readable(self.ipc.as_raw_fd(), (self.deadline - now).min(POLL_SLICE)) {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        self.worker.kill();
                        return Err(internal(format!("polling the unpack worker: {e}")));
                    }
                }
                // A plain `read`: no control buffer, so any fd the worker attaches is dropped.
                match self.ipc.read(&mut buf[got..]) {
                    Ok(0) => return Err(self.ended()),
                    // It ended before it read what we sent.
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {
                        return Err(self.ended());
                    }
                    Ok(n) => got += n,
                    Err(e) if matches!(e.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock) => {}
                    Err(e) => {
                        self.worker.kill();
                        return Err(internal(format!("reading from the unpack worker: {e}")));
                    }
                }
            }
            Ok(())
        }

        /// The worker closed its socket (or could not be written to): reap it and say why.
        /// Reads the cgroup's OOM count before the worker (and its cgroup) is dropped.
        fn ended(&mut self) -> BackendError {
            let exit = match self.wait_exit() {
                Ok(Some(exit)) => exit,
                Ok(None) => return self.stalled("unpack worker closed its socket but did not exit"),
                Err(e) => {
                    self.worker.kill();
                    return e;
                }
            };
            if !self.worker.killed_by_us() && self.worker.oom_killed() {
                return self.out_of_memory();
            }
            internal(format!("unpack worker ended without a reply ({exit:?})"))
        }

        fn out_of_memory(&self) -> BackendError {
            BackendError::ResourceExhausted(format!(
                "the unpack worker ran out of memory: it may use {} bytes, three quarters of its \
                 memory.max",
                self.memory_max / 4 * 3
            ))
        }

        /// After `Done`: the worker must exit 0 on its own, promptly. What it wrote since the last
        /// look may have been too much.
        fn finish(&mut self) -> Result<(), BackendError> {
            match self.wait_exit()? {
                Some(ChildExit::Exited(0)) => match &self.space {
                    Some((space, floor)) => space.check(*floor),
                    None => Ok(()),
                },
                Some(exit) => Err(internal(format!("unpack worker reported Done but ended with {exit:?}"))),
                None => Err(self.stalled("unpack worker did not exit after Done")),
            }
        }

        /// Reap the worker if it exits within [`EXIT_GRACE`], never waiting past the deadline
        /// or once the request is cancelled (R-010-C2). `None` while it still runs.
        fn wait_exit(&mut self) -> Result<Option<ChildExit>, BackendError> {
            let until = (Instant::now() + EXIT_GRACE).min(self.deadline);
            loop {
                if let Some(exit) = self
                    .worker
                    .wait(true)
                    .map_err(|e| internal(format!("reaping the unpack worker: {e}")))?
                {
                    return Ok(Some(exit));
                }
                if self.cancel.load(Ordering::Relaxed) || Instant::now() >= until {
                    return Ok(None);
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        }

        /// The worker would not exit: kill it, and say whether the request was cancelled, ran
        /// out of time, or the worker simply hung (`what`).
        fn stalled(&mut self, what: &str) -> BackendError {
            self.worker.kill();
            let _ = self.worker.wait(false);
            if self.cancel.load(Ordering::Relaxed) {
                map_store_error(StoreError::Cancelled)
            } else if Instant::now() >= self.deadline {
                BackendError::DeadlineExceeded(format!(
                    "the unpack worker ran longer than {} s",
                    self.timeout.as_secs()
                ))
            } else {
                internal(what)
            }
        }
    }

    /// Hand `session`'s worker a fresh tree for the frame `target_name`, let it write, then seal.
    fn write_target(
        store: &TreeStore,
        space: &Arc<PoolSpace>,
        target_name: &str,
        mut session: Session<'_>,
    ) -> Result<PersistProof, BackendError> {
        let staged = store.stage_tree(target_name).map_err(map_store_error)?;
        let res = (|| {
            session.space = Some((space.clone(), Floor::Reserve));
            session.send_write(vec![session.target(staged.path())?])?;
            match session.recv()? {
                FromWorker::Done => session.finish(),
                FromWorker::Failed { kind, message } => Err(failed(kind, &message)),
                other => Err(unexpected(&other)),
            }
        })();
        // Reap the worker, close the socket, remove its cgroup: nothing can write any more.
        drop(session);
        res?;
        let sealed = staged.seal().map_err(map_store_error)?;
        Ok(sealed.into_parts().1)
    }

    /// `ImportTar` through a worker: unpack `input` into a new sealed subvolume `target_name`.
    pub(crate) fn import_tar(
        settings: &UnpackSettings,
        store: &TreeStore,
        space: &Arc<PoolSpace>,
        target_name: &str,
        input: &File,
        opts: &TarImportOptions,
        cancel: &AtomicBool,
    ) -> Result<PersistProof, BackendError> {
        let session = Session::start(settings, input, Job::Tar(opts.into()), max_from_worker_frame(0), cancel)?;
        write_target(store, space, target_name, session)
    }

    /// A worker that is to copy, merge or delete the trees of layers. It has started, and waits for
    /// where to do it.
    pub(crate) struct LayerWorker<'a> {
        session: Session<'a>,
        /// What it reported last.
        done: Copied,
    }

    impl<'a> LayerWorker<'a> {
        pub(crate) fn start(
            settings: &UnpackSettings,
            job: WorkerJob,
            cancel: &'a AtomicBool,
        ) -> Result<Self, BackendError> {
            Self::ready(settings, |cfg| UnpackWorker::spawn(cfg, None, job), cancel)
        }

        /// One that is to merge `layers`.
        pub(crate) fn start_merge(
            settings: &UnpackSettings,
            layers: &HeldLayers,
            cancel: &'a AtomicBool,
        ) -> Result<Self, BackendError> {
            let spawn = |cfg: &_| UnpackWorker::spawn_merge(cfg, &layers.dir(), &layers.trees());
            Self::ready(settings, spawn, cancel)
        }

        fn ready(
            settings: &UnpackSettings,
            spawn: impl FnOnce(&UnpackWorkerConfig) -> Result<UnpackWorker, SandboxError>,
            cancel: &'a AtomicBool,
        ) -> Result<Self, BackendError> {
            let mut s = Session::spawn(settings, spawn, max_from_worker_frame(0), cancel)?;
            match s.recv()? {
                FromWorker::Ready => Ok(Self {
                    session: s,
                    done: Copied::default(),
                }),
                FromWorker::Failed { kind, message } => Err(failed(kind, &message)),
                other => Err(unexpected(&other)),
            }
        }

        /// Delete what is in the directory `tree`, before the time runs out that it was given.
        pub(crate) fn delete(&mut self, tree: &Path) -> Result<(), BackendError> {
            let tree = self.session.target(tree)?;
            self.session.send_write(vec![tree])?;
            match self.session.recv()? {
                FromWorker::Done => self.session.finish(),
                FromWorker::Failed { kind, message } => Err(failed(kind, &message)),
                other => Err(unexpected(&other)),
            }
        }

        /// Copy the tree `from` into the empty tree `to`, in no more than `within`, and not if it
        /// fills the pool.
        pub(crate) fn copy(
            &mut self,
            space: &Arc<PoolSpace>,
            from: &Path,
            to: &Path,
            within: Duration,
        ) -> Result<(), BackendError> {
            let s = &mut self.session;
            (s.deadline, s.timeout) = (Instant::now() + within, within);
            s.space = Some((space.clone(), Floor::Quarter));
            let from = (s.worker.source_mount(from)).map_err(|e| {
                BackendError::FailedPrecondition(format!("idmapped source mount: {e}"))
            })?;
            let to = s.target(to)?;
            self.write(vec![from, to])
        }

        /// Write the tree that the layers make together into the empty tree `to`, before the time
        /// runs out that the worker was given, and not if it needs what is reserved in the pool.
        pub(crate) fn merge(
            &mut self,
            space: &Arc<PoolSpace>,
            to: &Path,
        ) -> Result<(), BackendError> {
            self.session.space = Some((space.clone(), Floor::Reserve));
            let to = self.session.target(to)?;
            self.write(vec![to])
        }

        fn write(&mut self, trees: Vec<OwnedFd>) -> Result<(), BackendError> {
            self.session.send_write(trees)?;
            loop {
                match self.session.recv()? {
                    FromWorker::Progress { entries, bytes } => {
                        self.done = Copied { entries, bytes }
                    }
                    FromWorker::Done => return self.session.finish(),
                    FromWorker::Failed { kind, message } => return Err(failed(kind, &message)),
                    other => return Err(unexpected(&other)),
                }
            }
        }

        /// How far it had come when it last said so.
        pub(crate) fn done(&self) -> Copied {
            self.done
        }
    }

    /// An `ImportOci` whose worker finished pass 1 and waits for its target.
    pub(crate) struct OciSession<'a> {
        store: &'a TreeStore,
        space: &'a Arc<PoolSpace>,
        session: Session<'a>,
        summary: OciPlanSummary,
    }

    /// Start an `ImportOci` worker on `spool` and wait for its validated plan summary.
    pub(crate) fn start_oci<'a>(
        settings: &UnpackSettings,
        store: &'a TreeStore,
        space: &'a Arc<PoolSpace>,
        spool: &File,
        platform: &OciPlatform,
        opts: &OciImportOptions,
        cancel: &'a AtomicBool,
    ) -> Result<OciSession<'a>, BackendError> {
        let job = Job::Oci {
            opts: opts.into(),
            platform: platform.into(),
        };
        let mut session = Session::start(settings, spool, job, max_from_worker_frame(opts.max_json_bytes), cancel)?;
        match session.recv()? {
            FromWorker::Planned(summary) => {
                summary
                    .validate()
                    .map_err(|e| internal(format!("unpack worker sent an invalid plan: {e}")))?;
                Ok(OciSession {
                    store,
                    space,
                    session,
                    summary,
                })
            }
            FromWorker::Failed { kind, message } => Err(failed(kind, &message)),
            other => Err(unexpected(&other)),
        }
    }

    impl OciImportSession for OciSession<'_> {
        fn summary(&self) -> &OciPlanSummary {
            &self.summary
        }

        fn write(self: Box<Self>, target_path: &Path) -> Result<PersistProof, BackendError> {
            let name = crate::backend::target_name(target_path)?;
            let OciSession {
                store,
                space,
                session,
                ..
            } = *self;
            write_target(store, space, name, session)
        }
    }

    #[cfg(test)]
    mod tests {
        use std::mem::discriminant;

        use aos_sandbox::DEFAULT_CGROUP_SLICE_ROOT;
        use aos_sandbox::linux_sys::current_euid_egid;

        use super::*;

        /// As `aos-unpack` root tests, this needs a worker: the one that misbehaves.
        #[test]
        fn a_delete_reports_no_progress() {
            if !cfg!(target_arch = "x86_64") || current_euid_egid().0 != 0 {
                eprintln!("skipping test of a worker that misbehaves: needs root on x86_64");
                return;
            }
            let bin = std::env::var_os("FORKLOOM_UNPACK_FAKE_WORKER").map_or_else(
                || {
                    let target = "../../target/x86_64-unknown-linux-musl/release/aos-unpack-fake";
                    Path::new(env!("CARGO_MANIFEST_DIR")).join(target)
                },
                Into::into,
            );
            let name = format!("test-delete-{}", std::process::id());
            let cgroup_root = Path::new(DEFAULT_CGROUP_SLICE_ROOT).join(name);
            let worker = UnpackWorkerConfig {
                worker_bin: bin,
                cgroup_root: cgroup_root.clone(),
                epoch: 1,
                memory_max: 64 << 20,
                memory_total: None,
                spawn_timeout: Duration::from_secs(5),
            };
            let timeout = Duration::from_secs(30);
            let settings = UnpackSettings { worker, timeout };
            let dir = tempfile::tempdir().unwrap();
            let never = AtomicBool::new(false);
            let mut w = LayerWorker::start(&settings, WorkerJob::Delete, &never).unwrap();
            let e = w.delete(dir.path()).unwrap_err();
            assert!(e.to_string().contains("sent Progress out of order"), "{e}");
            drop(w);
            std::fs::remove_dir(cgroup_root.join("epoch-1")).unwrap();
            std::fs::remove_dir(cgroup_root).unwrap();
        }

        #[test]
        fn worker_failures_map_like_in_process_errors() {
            for kind in [
                FailKind::UnsafeTarEntry,
                FailKind::InvalidImage,
                FailKind::NoSpace,
                FailKind::Cancelled,
                FailKind::Io,
            ] {
                let direct = failed(kind, "boom");
                let via_store = map_store_error(kind.into_error("boom"));
                assert_eq!(discriminant(&direct), discriminant(&via_store), "{kind:?}");
                assert!(direct.to_string().ends_with("unpack worker: boom"), "{direct}");
            }
            let long = "é".repeat(MAX_FAILURE_MESSAGE);
            let BackendError::Internal(m) = failed(FailKind::Io, &long) else { unreachable!() };
            assert!(m.len() <= MAX_FAILURE_MESSAGE + "unpack worker: ".len());
        }
    }
}
