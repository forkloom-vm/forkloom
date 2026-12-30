//! `aos-unpack`: the isolated unpack worker `agentd` spawns for `ImportTar` and `ImportOci`
//! (R-009 design-final), and, with the argument `copy`, `merge` or `delete`, for the layers of pools
//! on XFS and ext4 (R-046 design, D4 and D9).
//!
//! `agentd` execs this binary inside a fresh user, mount, pid and network namespace, with a
//! read-only tmpfs as root, only the capabilities of the job (`CAP_CHOWN | CAP_FOWNER` for an
//! import), `no_new_privs` and the baseline seccomp filter. The first thing `main` does is install
//! the narrower allowlist of the job; only then does it read from the IPC socket (fd 3) and the
//! input (fd 4).
//!
//! It never sees a pool path: the target arrives as an idmapped detached mount fd with the
//! `Write` message, after `agentd` has recorded the frame (T1). Only layers that are to be merged
//! are there from the start, as one read-only tree at `/src`.

#![deny(unsafe_code)]

#[cfg(target_os = "linux")]
mod selftest;

#[cfg(target_os = "linux")]
fn main() {
    std::process::exit(linux::run());
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("aos-unpack runs only on Linux");
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
mod linux {
    use std::fs::File;
    use std::io::{self, BufReader, Read};
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::sync::atomic::AtomicBool;

    use aos_sandbox::linux_sys::{
        WORKER_MERGED_DIR, adopt_worker_fds, recv_with_fds, worker_lockdown,
    };
    use aos_sandbox::seccomp::{
        build_x86_64_copy_worker_filter, build_x86_64_delete_worker_filter,
        build_x86_64_merge_worker_filter, build_x86_64_unpack_worker_filter,
    };
    use aos_sandbox::unpack_worker::WorkerJob;
    use aos_store::layer_jobs::{Copied, copy_tree, delete_tree, merge_tree};
    use aos_store::openat2::linux_impl::open_dir_in_root;
    use aos_store::unpack_ipc::{
        FromWorker, Job, MAX_TO_WORKER_FRAME, ToWorker, failure, read_body, read_frame, write_frame,
    };
    use aos_store::{
        OciImportOptions, OciPlatform, TarImportOptions, plan_oci_import, unpack_tar_into, write_plan_into,
    };

    /// Exit codes. The parent trusts only messages, and treats any non-zero exit as failure.
    const EXIT_OK: i32 = 0;
    const EXIT_LOCKDOWN: i32 = 3;
    const EXIT_PROTOCOL: i32 = 4;
    /// Where the launcher puts the socket.
    const IPC_FD: u32 = 3;

    pub fn run() -> i32 {
        let Some(job) = WorkerJob::from_args(std::env::args().skip(1)) else {
            return EXIT_PROTOCOL;
        };
        let filter = match job {
            WorkerJob::Import => build_x86_64_unpack_worker_filter(),
            WorkerJob::Copy => build_x86_64_copy_worker_filter(IPC_FD),
            WorkerJob::Merge => build_x86_64_merge_worker_filter(IPC_FD),
            WorkerJob::Delete => build_x86_64_delete_worker_filter(IPC_FD),
        };
        // Before any input is read.
        if worker_lockdown(&filter, true).is_err() {
            return EXIT_LOCKDOWN;
        }
        let Some((mut ipc, input)) = adopt_worker_fds() else {
            return EXIT_PROTOCOL;
        };
        let done = match job {
            WorkerJob::Import => match read_frame::<ToWorker>(&mut ipc, MAX_TO_WORKER_FRAME) {
                Ok(ToWorker::Start(job)) => run_job(&mut ipc, &input, job),
                _ => return EXIT_PROTOCOL,
            },
            WorkerJob::Copy => copy(&mut ipc),
            WorkerJob::Merge => merge(&mut ipc),
            WorkerJob::Delete => delete(&mut ipc),
        };
        match done {
            Ok(Some(reply)) => {
                if write_frame(&mut ipc, &reply).is_err() {
                    return EXIT_PROTOCOL;
                }
                EXIT_OK
            }
            // The parent closed the socket instead of sending `Write`: nothing to do.
            Ok(None) => EXIT_OK,
            Err(Protocol) => EXIT_PROTOCOL,
        }
    }

    struct Protocol;

    impl From<io::Error> for Protocol {
        fn from(_: io::Error) -> Self {
            Self
        }
    }

    fn copy(ipc: &mut File) -> Result<Option<FromWorker>, Protocol> {
        write_frame(ipc, &FromWorker::Ready)?;
        let Some([src, dst]) = recv_mounts(ipc)? else {
            return Ok(None);
        };
        let copied = copy_tree(&src, &dst, &mut |c| progress(ipc, c));
        Ok(Some(match copied {
            Ok(_) => FromWorker::Done,
            Err(e) => failure(&e),
        }))
    }

    fn merge(ipc: &mut File) -> Result<Option<FromWorker>, Protocol> {
        write_frame(ipc, &FromWorker::Ready)?;
        let Some([dst]) = recv_mounts(ipc)? else {
            return Ok(None);
        };
        let merged = merge_tree(WORKER_MERGED_DIR, &dst, &mut |c| progress(ipc, c));
        Ok(Some(match merged {
            Ok(_) => FromWorker::Done,
            Err(e) => failure(&e),
        }))
    }

    fn progress(ipc: &mut File, done: Copied) -> io::Result<()> {
        let (entries, bytes) = (done.entries, done.bytes);
        write_frame(ipc, &FromWorker::Progress { entries, bytes })
    }

    fn delete(ipc: &mut File) -> Result<Option<FromWorker>, Protocol> {
        write_frame(ipc, &FromWorker::Ready)?;
        let Some([dir]) = recv_mounts(ipc)? else {
            return Ok(None);
        };
        Ok(Some(match delete_tree(&dir) {
            Ok(()) => FromWorker::Done,
            Err(e) => failure(&e),
        }))
    }

    /// Runs the job. `Ok(None)` means the parent went away before `Write`.
    fn run_job(ipc: &mut File, input: &File, job: Job) -> Result<Option<FromWorker>, Protocol> {
        let cancel = AtomicBool::new(false);
        match job {
            Job::Tar(wire) => {
                let opts = TarImportOptions::from(&wire);
                let Some(root) = recv_write(ipc)? else {
                    return Ok(None);
                };
                let reader = BufReader::with_capacity(256 * 1024, input);
                Ok(Some(match unpack_tar_into(&root, reader, &opts) {
                    Ok(()) => FromWorker::Done,
                    Err(e) => failure(&e),
                }))
            }
            Job::Oci { opts, platform } => {
                let opts = OciImportOptions::from(&opts);
                let platform = OciPlatform::from(&platform);
                let plan = match plan_oci_import(input, &opts, &platform, &cancel) {
                    Ok(p) => p,
                    Err(e) => return Ok(Some(failure(&e))),
                };
                write_frame(ipc, &FromWorker::Planned(plan.summary()))?;
                let Some(root) = recv_write(ipc)? else {
                    return Ok(None);
                };
                Ok(Some(match write_plan_into(&plan, input, &root, &opts, &cancel) {
                    Ok(()) => FromWorker::Done,
                    Err(e) => failure(&e),
                }))
            }
            Job::SelfTest => {
                let Some(root) = recv_write(ipc)? else {
                    return Ok(None);
                };
                Ok(Some(FromWorker::Probes(crate::selftest::probes(&root, ipc.as_raw_fd()))))
            }
        }
    }

    /// Wait for `Write` and return the target as a plain directory fd.
    fn recv_write(ipc: &mut File) -> Result<Option<OwnedFd>, Protocol> {
        let Some([mnt]) = recv_mounts(ipc)? else {
            return Ok(None);
        };
        // The mount fd is `O_PATH`; reopen "." on it so `fchown` / `fchmod` work (R-009-C2).
        Ok(Some(open_dir_in_root(&mnt, "")?))
    }

    /// Wait for `Write` and return the mounts that come with it.
    ///
    /// The first read is a `recvmsg`: on a stream socket the `SCM_RIGHTS` fd rides on the
    /// first byte of the message, and a plain `read` of that byte would make the kernel drop
    /// it (R-009-C13).
    fn recv_mounts<const N: usize>(ipc: &mut File) -> Result<Option<[OwnedFd; N]>, Protocol> {
        let mut len = [0u8; 4];
        let (n, fds) = recv_with_fds(ipc.as_raw_fd(), &mut len)?;
        if n == 0 {
            return Ok(None);
        }
        let mounts = fds.try_into().map_err(|_| Protocol)?;
        ipc.read_exact(&mut len[n..])?;
        let msg: ToWorker = read_body(ipc, u32::from_be_bytes(len), MAX_TO_WORKER_FRAME)?;
        if msg != ToWorker::Write {
            return Err(Protocol);
        }
        Ok(Some(mounts))
    }
}
