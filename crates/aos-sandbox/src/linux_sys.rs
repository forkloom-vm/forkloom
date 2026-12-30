//! Minimal, isolated Linux syscall wrappers for `NamespaceDriver`.
//!
//! This is the ONLY module in `aos-sandbox` permitted to contain `unsafe` code,
//! and it is compiled exclusively on `target_os = "linux"`.
//!
//! CRITICAL INVARIANT: Everything executed in the child process after `clone3`
//! returns `0` is strictly async-signal-safe (zero heap allocations, zero locks,
//! zero Rust std I/O). All `CString`s, pointer arrays, and BPF filter buffers
//! are prepared in the parent BEFORE `clone3` is invoked.

#![cfg(target_os = "linux")]
#![allow(unsafe_code)]

use std::cell::Cell;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::time::{Duration, Instant};

use crate::seccomp::{
    CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWUSER, CLONE_NEWUTS, SockFilter,
};

// Linux x86_64 syscall numbers & constants (verified against scout #52).
const SYS_CLONE3: libc::c_long = 435;
const SYS_CLOSE_RANGE: libc::c_long = 436;
const SYS_PIVOT_ROOT: libc::c_long = 155;
const SYS_CAPSET: libc::c_long = 126;
const SYS_SECCOMP: libc::c_long = 317;
const SYS_OPEN_TREE: libc::c_long = 428;
const SYS_MOVE_MOUNT: libc::c_long = 429;
const SYS_MOUNT_SETATTR: libc::c_long = 442;

const OPEN_TREE_CLONE: libc::c_uint = 1;
const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 0x4;
const MOVE_MOUNT_T_EMPTY_PATH: libc::c_uint = 0x40;
const MOUNT_ATTR_RDONLY: u64 = 0x1;
const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;

const CLONE_INTO_CGROUP: u64 = 0x0002_0000_0000;
const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
const PR_CAPBSET_DROP: libc::c_int = 24;
const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
const PR_CAP_AMBIENT: libc::c_int = 47;
const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;
const SIOCGIFFLAGS: libc::c_ulong = 0x8913;
const SIOCSIFFLAGS: libc::c_ulong = 0x8914;

/// Control socketpair fd number inherited by `aos-guest --socketpair-fd 3`.
pub const GUEST_CONTROL_FD: RawFd = 3;

/// Linux `struct clone_args` (88 bytes, `<uapi/linux/sched.h>`).
#[repr(C)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

/// Linux `struct mount_attr` (32 bytes, `<uapi/linux/mount.h>`).
#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

/// Linux `struct sock_fprog` (`<uapi/linux/filter.h>`).
#[repr(C)]
struct SockFprog {
    len: libc::c_ushort,
    filter: *const SockFilter,
}

/// Linux `struct __user_cap_header_struct` (`<uapi/linux/capability.h>`).
#[repr(C)]
struct CapUserHeader {
    version: u32,
    pid: i32,
}

/// Linux `struct __user_cap_data_struct` (`<uapi/linux/capability.h>`).
#[repr(C)]
#[derive(Clone, Copy)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Numeric child setup stage codes reported back over `err_pipe` on failure.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildStage {
    WaitParentSync = 1,
    SetResGid = 2,
    SetResUid = 3,
    RaiseLoopback = 4,
    SetHostname = 5,
    MountRootPrivate = 6,
    BindRootfs = 7,
    MountProc = 8,
    MountTmp = 9,
    MountDev = 10,
    BindDevNode = 11,
    BindAgentBinary = 12,
    ChdirRootfs = 13,
    PivotRoot = 14,
    UmountOldRoot = 15,
    ChdirNewRoot = 16,
    DupControlFd = 17,
    DropCaps = 18,
    NoNewPrivs = 19,
    InstallSeccomp = 20,
    ExecGuest = 21,
    MountDevShm = 22,
    CloseRange = 23,
    SetGroups = 24,
    WorkerPrctl = 25,
    WorkerRoot = 26,
    WorkerMount = 27,
    WorkerRecvMounts = 28,
    ListenDns = 29,
    CoverResolvConf = 30,
    LayersRoot = 31,
    CopyRootAttributes = 32,
    MountLayers = 33,
    SymlinkInRoot = 34,
    ProbeLayers = 35,
}

impl ChildStage {
    pub fn from_u32(v: u32) -> &'static str {
        match v {
            1 => "wait_parent_sync",
            2 => "setresgid",
            3 => "setresuid",
            4 => "raise_loopback",
            5 => "sethostname",
            6 => "mount_root_private",
            7 => "bind_rootfs",
            8 => "mount_proc",
            9 => "mount_tmp",
            10 => "mount_dev",
            11 => "bind_dev_node",
            12 => "bind_agent_binary",
            13 => "chdir_rootfs",
            14 => "pivot_root",
            15 => "umount_old_root",
            16 => "chdir_new_root",
            17 => "dup_control_fd",
            18 => "drop_caps",
            19 => "pr_set_no_new_privs",
            20 => "install_seccomp",
            21 => "execve_aos_guest",
            22 => "mount_dev_shm",
            23 => "close_range_cloexec",
            24 => "setgroups",
            25 => "worker_prctl",
            26 => "worker_root",
            27 => "worker_mount",
            28 => "worker_recv_mounts",
            29 => "listen_dns",
            30 => "cover_etc_resolv_conf",
            31 => "layers_root",
            32 => "copy_root_attributes",
            33 => "mount_layers",
            34 => "symlink_in_root",
            35 => "probe_layers",
            _ => "unknown_child_stage",
        }
    }
}

/// Source of the read-only `aos-guest` bind mount.
pub enum AgentBindSource {
    /// Host path bind-mounted by the child itself (unprivileged `agentd`).
    HostPath(CString),
    /// Detached read-only idmapped mount prepared by the parent (root `agentd`).
    DetachedMount(RawFd),
}

/// Size of each of [`LayersPlan::buffers`]: what the names or one value of a file's extended
/// attributes take at most.
pub const XATTR_BUFFER: usize = 64 << 10;

/// The root is an overlay that the child mounts in its own user namespace.
pub struct LayersPlan {
    /// Detached idmapped mounts: the directory of all layers, read-only, and the world's own.
    pub layers_fd: RawFd,
    pub world_fd: RawFd,
    /// An empty directory on the host that the child covers with a small tmpfs to mount all in.
    pub mount_dir: CString,
    /// The tree of the topmost layer, below `r/`. The world's root begins with its attributes.
    pub top: CString,
    pub options: CString,
    pub buffers: [Box<[Cell<u8>]>; 2],
}

/// Pre-allocated, async-signal-safe launch plan built in the parent BEFORE `clone3`.
#[derive(Default)]
pub struct ChildLaunchPlan {
    /// Instead of `rootfs`.
    pub layers: Option<LayersPlan>,
    /// Try out [`Self::layers`] and exit.
    pub probe: bool,
    pub enable_userns: bool,
    /// Drop inherited host supplementary groups (requires `setgroups` to be allowed).
    pub drop_groups: bool,
    pub isolate_netns: bool,
    pub rootfs: CString,
    /// Detached idmapped clone of `rootfs`; `None` bind-mounts `rootfs` onto itself instead.
    pub rootfs_mount_fd: Option<RawFd>,
    /// `(host source, target relative to rootfs)`.
    pub dev_binds: Vec<(CString, CString)>,
    /// `(source, target relative to rootfs)`.
    pub agent_bind: Option<(AgentBindSource, CString)>,
    /// The agent target is a file the child creates in its own `/dev` tmpfs, so the rootfs
    /// needs no mountpoint for it.
    pub agent_in_dev_tmpfs: bool,
    pub hostname: Vec<u8>,
    /// Fds (all above [`GUEST_CONTROL_FD`]) left open across `execve` for `aos-guest`.
    pub inherit_fds: Vec<RawFd>,
    /// The World's name server (UDP, TCP): two of `inherit_fds`, which the child replaces with
    /// sockets at `127.0.0.1:53`. It also makes `/etc/resolv.conf` name that address.
    pub dns_fds: Option<[RawFd; 2]>,
    pub exec_path: CString,
    pub argv_storage: Vec<CString>,
    pub argv_ptrs: Vec<*const libc::c_char>,
    pub envp_storage: Vec<CString>,
    pub envp_ptrs: Vec<*const libc::c_char>,
    pub seccomp_filter: Option<Vec<SockFilter>>,
}

impl ChildLaunchPlan {
    /// Convert a path to a `CString` losslessly via `OsStrExt::as_bytes()`.
    pub fn path_to_cstr(path: &Path) -> io::Result<CString> {
        CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("path contains NUL byte: {:?}", path),
            )
        })
    }
}

/// Create an `AF_UNIX` `SOCK_STREAM` socketpair with `SOCK_CLOEXEC` set on both ends.
pub fn create_cloexec_socketpair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1 as libc::c_int; 2];
    // SAFETY: `fds` is a valid 2-element output array for `socketpair(2)`.
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Both descriptors were freshly created by `socketpair`.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Create a pipe with `O_CLOEXEC` on both ends (`(read_end, write_end)`).
pub fn create_cloexec_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1 as libc::c_int; 2];
    // SAFETY: `fds` is a valid 2-element output array for `pipe2(2)`.
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Both descriptors were freshly created by `pipe2`.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Read `fd` to EOF, failing with `TimedOut` once `timeout` has passed.
pub fn read_to_end_within(fd: OwnedFd, timeout: Duration) -> io::Result<Vec<u8>> {
    read_to_end_checked(fd, timeout, None)
}

/// [`read_to_end_within`], and with `check` each wait lasts at most `slice`, after which
/// `check` runs: its error ends the read.
pub fn read_to_end_checked(
    fd: OwnedFd,
    timeout: Duration,
    check: Option<(Duration, &dyn Fn() -> io::Result<()>)>,
) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let deadline = Instant::now() + timeout;
    let mut file = File::from(fd);
    let mut out = Vec::new();
    let mut buf = [0u8; 64];
    loop {
        if let Some((_, check)) = check {
            check()?;
        }
        let mut remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if let Some((slice, _)) = check {
            remaining = remaining.min(slice);
        }
        let mut pfd = libc::pollfd {
            fd: file.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = remaining.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
        // SAFETY: `pfd` is one valid `pollfd` for the duration of the call.
        let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            continue;
        }
        match file.read(&mut buf) {
            Ok(0) => return Ok(out),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// Open a directory fd with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
pub fn open_dir_nofollow_cloexec(path: &Path) -> io::Result<OwnedFd> {
    let cpath = ChildLaunchPlan::path_to_cstr(path)?;
    // SAFETY: `cpath` is a NUL-terminated path string; `open(2)` returns a fresh fd or -1.
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a freshly opened valid directory fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Flush the filesystem hosting `dir` via `open(O_DIRECTORY | O_NOFOLLOW)` + `syncfs(2)`.
pub fn syncfs_dir_nofollow(dir: &Path) -> io::Result<()> {
    let fd = open_dir_nofollow_cloexec(dir)?;
    // SAFETY: `fd` is a valid open directory descriptor owned by `OwnedFd`; `syncfs` takes
    // only an integer fd.
    let rc = unsafe { libc::syncfs(fd.as_raw_fd()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Set or clear `SO_RCVTIMEO` and `SO_SNDTIMEO` on a socket fd.
pub fn set_socket_timeout(fd: RawFd, timeout: Option<Duration>) -> io::Result<()> {
    let tv = match timeout {
        Some(d) => libc::timeval {
            tv_sec: d.as_secs() as _,
            tv_usec: d.subsec_micros() as _,
        },
        None => libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
    };
    for opt in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        // SAFETY: `fd` is an open socket and `&tv` is a properly initialized `libc::timeval`.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                (&tv as *const libc::timeval).cast::<libc::c_void>(),
                mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Convert an [`OwnedFd`] into a pair of `(reader, writer)` [`File`] handles sharing the fd.
pub fn split_owned_fd(fd: OwnedFd) -> io::Result<(File, File)> {
    let reader = File::from(fd);
    let writer = reader.try_clone()?;
    Ok((reader, writer))
}

/// Duplicate `fd` (`FD_CLOEXEC`) to a number the child's 0..=3 rewiring cannot collide with.
pub fn dup_above_control_fd(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: `fcntl` takes no pointers here.
    let new = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 10) };
    if new < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel just returned this fd and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(new) })
}

/// `umount2(path, UMOUNT_NOFOLLOW)`: unmount the top mount at `path`, never following a trailing
/// symlink and never lazily (`EBUSY` is returned, not hidden).
pub fn umount_nofollow(path: &Path) -> io::Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: `c_path` is a valid NUL-terminated string that outlives the call.
    if unsafe { libc::umount2(c_path.as_ptr(), libc::UMOUNT_NOFOLLOW) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Clone the mount at `path` (never following a trailing symlink) into a detached, private mount.
///
/// Private propagation keeps the sandbox's own sub-mounts out of the host mount namespace.
pub fn clone_detached_mount(path: &Path, readonly: bool) -> io::Result<OwnedFd> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: `c_path` is a valid NUL-terminated string that outlives the call.
    let fd = unsafe {
        libc::syscall(
            SYS_OPEN_TREE,
            libc::AT_FDCWD,
            c_path.as_ptr(),
            OPEN_TREE_CLONE | (libc::O_CLOEXEC | libc::AT_SYMLINK_NOFOLLOW) as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel just returned this fd and nothing else owns it.
    let mnt = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
    mount_setattr_fd(
        mnt.as_raw_fd(),
        &MountAttr {
            attr_set: if readonly { MOUNT_ATTR_RDONLY } else { 0 },
            attr_clr: 0,
            propagation: libc::MS_PRIVATE,
            userns_fd: 0,
        },
    )?;
    Ok(mnt)
}

/// Like [`clone_detached_mount`], but of the file or directory `fd` refers to
/// (`open_tree(fd, "", OPEN_TREE_CLONE | AT_EMPTY_PATH)`), so no path is resolved again.
pub fn clone_detached_mount_fd(fd: RawFd, readonly: bool) -> io::Result<OwnedFd> {
    // SAFETY: the empty path with `AT_EMPTY_PATH` targets `fd`; no pointer outlives the call.
    let mnt = unsafe {
        libc::syscall(
            SYS_OPEN_TREE,
            fd,
            c"".as_ptr(),
            OPEN_TREE_CLONE | (libc::O_CLOEXEC | libc::AT_EMPTY_PATH) as libc::c_uint,
        )
    };
    if mnt < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel just returned this fd and nothing else owns it.
    let mnt = unsafe { OwnedFd::from_raw_fd(mnt as RawFd) };
    mount_setattr_fd(
        mnt.as_raw_fd(),
        &MountAttr {
            attr_set: if readonly { MOUNT_ATTR_RDONLY } else { 0 },
            attr_clr: 0,
            propagation: libc::MS_PRIVATE,
            userns_fd: 0,
        },
    )?;
    Ok(mnt)
}

/// Set `nosuid`, `nodev` and `noexec` on a detached mount.
pub fn lock_down_mount(mnt_fd: RawFd) -> io::Result<()> {
    mount_setattr_fd(
        mnt_fd,
        &MountAttr {
            attr_set: MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC,
            attr_clr: 0,
            propagation: 0,
            userns_fd: 0,
        },
    )
}

/// Apply the id mapping of `userns_fd` to a detached mount.
pub fn idmap_mount(mnt_fd: RawFd, userns_fd: RawFd) -> io::Result<()> {
    mount_setattr_fd(
        mnt_fd,
        &MountAttr {
            attr_set: MOUNT_ATTR_IDMAP,
            attr_clr: 0,
            propagation: 0,
            userns_fd: userns_fd as u64,
        },
    )
}

fn mount_setattr_fd(mnt_fd: RawFd, attr: &MountAttr) -> io::Result<()> {
    // SAFETY: the empty path with `AT_EMPTY_PATH` targets `mnt_fd`; `attr` has the exact
    // `struct mount_attr` layout and outlives the call.
    let rc = unsafe {
        libc::syscall(
            SYS_MOUNT_SETATTR,
            mnt_fd,
            c"".as_ptr(),
            libc::AT_EMPTY_PATH as libc::c_uint,
            attr as *const MountAttr,
            mem::size_of::<MountAttr>(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Return current process effective UID and GID.
pub fn current_euid_egid() -> (u32, u32) {
    // SAFETY: `geteuid` and `getegid` are always safe and cannot fail.
    unsafe { (libc::geteuid(), libc::getegid()) }
}

/// Send `SIGKILL` to a positive child PID, ignoring `ESRCH`.
pub fn kill_pid_sigkill(pid: i32) -> io::Result<()> {
    if pid <= 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to SIGKILL protected pid {pid}"),
        ));
    }
    // SAFETY: `pid > 1` validated above; `kill(2)` takes no pointers.
    let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    if rc == 0 {
        Ok(())
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            Ok(())
        } else {
            Err(err)
        }
    }
}

/// Blocking `waitpid(pid, &mut status, 0)` retrying `EINTR` and ignoring `ECHILD`.
pub fn reap_child_blocking(pid: i32) -> io::Result<()> {
    if pid <= 0 {
        return Ok(());
    }
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: `waitpid` writes only into our stack `status` integer.
        let rc = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) };
        if rc >= 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if err.raw_os_error() == Some(libc::ECHILD) {
            return Ok(());
        }
        return Err(err);
    }
}

// ---------------------------------------------------------------------------
// Async-signal-safe child setup (runs strictly after `clone3` returns 0)
// ---------------------------------------------------------------------------

#[inline]
unsafe fn raw_errno() -> i32 {
    // SAFETY: Reading thread-local errno via `io::Error::last_os_error()` performs
    // no heap allocation.
    io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

unsafe fn fail_child(err_fd: RawFd, stage: ChildStage, errno: i32) -> ! {
    let mut payload = [0u8; 8];
    let s = (stage as u32).to_ne_bytes();
    let e = errno.to_ne_bytes();
    payload[0..4].copy_from_slice(&s);
    payload[4..8].copy_from_slice(&e);
    // SAFETY: `write` and `_exit` are async-signal-safe; `payload` is stack-allocated.
    unsafe {
        let _ = libc::write(err_fd, payload.as_ptr().cast::<libc::c_void>(), payload.len());
        libc::_exit(127);
    }
}

unsafe fn child_make_root_private(err_wr_fd: RawFd) {
    // SAFETY: `mount` is a raw syscall on a static path; `fail_child` diverges.
    unsafe {
        if libc::mount(
            ptr::null(),
            c"/".as_ptr(),
            ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            ptr::null(),
        ) != 0
        {
            fail_child(err_wr_fd, ChildStage::MountRootPrivate, raw_errno());
        }
    }
}

/// Put sockets at `127.0.0.1:53` in place of `fds` (UDP, TCP). Returns 0 or an errno.
unsafe fn child_listen_dns(fds: [RawFd; 2]) -> i32 {
    let addr = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: crate::world_net::DNS_PORT.to_be(),
        sin_addr: libc::in_addr {
            s_addr: libc::INADDR_LOOPBACK.to_be(),
        },
        sin_zero: [0; 8],
    };
    for (kind, to) in [(libc::SOCK_DGRAM, fds[0]), (libc::SOCK_STREAM, fds[1])] {
        // SAFETY: raw system calls; `addr` outlives them.
        unsafe {
            let fd = libc::socket(libc::AF_INET, kind | libc::SOCK_CLOEXEC, 0);
            if fd < 0
                || libc::bind(
                    fd,
                    ptr::from_ref(&addr).cast(),
                    mem::size_of_val(&addr) as libc::socklen_t,
                ) != 0
                || (kind == libc::SOCK_STREAM && libc::listen(fd, 64) != 0)
                || libc::dup3(fd, to, libc::O_CLOEXEC) < 0
            {
                return raw_errno();
            }
            libc::close(fd);
        }
    }
    0
}

/// Mount a read-only file that names `127.0.0.1` over `/etc/resolv.conf`. The image's own file,
/// checkpoints and patches do not change. An image without the file needs none: resolvers then ask
/// `127.0.0.1` by themselves.
///
/// The image is not trusted, and this process still has files of `agentd`'s open, which a link to
/// `/proc/self/fd` would lead to. So the path is resolved once, without such links and without
/// leaving the root file system, and what was found is what gets mounted on.
///
/// Runs between `clone3` and `execve`: system calls only, and no memory is allocated.
fn child_cover_resolv_conf() -> io::Result<()> {
    let own = |fd: libc::c_long| match fd {
        0.. => {
            // SAFETY: the kernel just returned this fd and nothing else owns it.
            Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
        }
        _ => Err(io::Error::last_os_error()),
    };
    // SAFETY: a plain C struct; all zeroes is valid.
    let mut how: libc::open_how = unsafe { mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_NO_MAGICLINKS | libc::RESOLVE_NO_XDEV;
    // SAFETY: the path is static and `how` outlives the call, which gets its size.
    let target = own(unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            c"/etc/resolv.conf".as_ptr(),
            ptr::from_ref(&how),
            mem::size_of_val(&how),
        )
    });
    let target = match target {
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(()),
        t => t?,
    };
    // SAFETY: a plain C struct that `fstat` fills in.
    let mut st: libc::stat = unsafe { mem::zeroed() };
    // SAFETY: `target` is open and `st` a valid place for the result.
    if unsafe { libc::fstat(target.as_raw_fd(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if st.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }

    // In the World's own `/dev`, a tmpfs that nothing of the image has touched yet.
    let name = c"/dev/.resolv.conf";
    let flags = libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_CLOEXEC;
    // SAFETY: the path is static.
    let source = own(unsafe { libc::open(name.as_ptr(), flags, 0o444) }.into())?;
    let text = b"nameserver 127.0.0.1\n";
    // SAFETY: `source` is open and `text` static. `agentd`'s umask does not apply to `fchmod`.
    let written = unsafe {
        match libc::fchmod(source.as_raw_fd(), 0o444) {
            0 => libc::write(source.as_raw_fd(), text.as_ptr().cast(), text.len()),
            _ => -1,
        }
    };
    if written != text.len() as isize {
        return Err(io::Error::last_os_error());
    }
    let mount = clone_detached_mount_fd(source.as_raw_fd(), true)?;
    lock_down_mount(mount.as_raw_fd())?;
    // SAFETY: both paths are empty and stand for the open fds.
    let rc = unsafe {
        libc::syscall(
            SYS_MOVE_MOUNT,
            mount.as_raw_fd(),
            c"".as_ptr(),
            target.as_raw_fd(),
            c"".as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH,
        )
    };
    // SAFETY: the path is static. The mount keeps the file.
    if rc != 0 || unsafe { libc::unlink(name.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Attach the detached mount `mnt_fd` at `target`; returns the raw syscall result.
unsafe fn child_move_mount(mnt_fd: RawFd, target: *const libc::c_char) -> libc::c_long {
    // SAFETY: `target` points into the pre-allocated launch plan; the source path is static.
    unsafe {
        libc::syscall(
            SYS_MOVE_MOUNT,
            mnt_fd,
            c"".as_ptr(),
            libc::AT_FDCWD,
            target,
            MOVE_MOUNT_F_EMPTY_PATH,
        )
    }
}

/// The last error of this process if `failed`, with the stage it belongs to.
fn stage_check(stage: ChildStage, failed: bool) -> Result<(), (ChildStage, i32)> {
    // SAFETY: reads `errno`.
    if failed {
        Err((stage, unsafe { raw_errno() }))
    } else {
        Ok(())
    }
}

/// Mount the overlay and make it the working directory. The caller is root of its own user
/// namespace, and its working directory is the empty tmpfs.
///
/// Runs between `clone3` and `execve`: system calls only, and no memory is allocated.
unsafe fn child_mount_layers(plan: &LayersPlan) -> Result<(), (ChildStage, i32)> {
    let root = |failed| stage_check(ChildStage::LayersRoot, failed);
    let mount = |failed| stage_check(ChildStage::MountLayers, failed);
    // SAFETY: raw system calls on static strings and on data of `plan`.
    unsafe {
        for dir in [c"r", c"w", c"m"] {
            root(libc::mkdir(dir.as_ptr(), 0o755) != 0)?;
        }
        for (fd, dir) in [(plan.layers_fd, c"r"), (plan.world_fd, c"w")] {
            root(child_move_mount(fd, dir.as_ptr()) != 0)?;
            libc::close(fd);
        }
        // Layers are named relative to their directory: 64 names have to fit into one page.
        root(libc::chdir(c"r".as_ptr()) != 0)?;
        child_copy_attributes(plan.top.as_ptr(), c"../w/up".as_ptr(), &plan.buffers)
            .map_err(|errno| (ChildStage::CopyRootAttributes, errno))?;
        mount(
            libc::mount(
                c"overlay".as_ptr(),
                c"../m".as_ptr(),
                c"overlay".as_ptr(),
                0,
                plan.options.as_ptr().cast(),
            ) != 0,
        )?;
        mount(libc::chdir(c"../m".as_ptr()) != 0)
    }
}

/// Give the directory `to` the owner, ACLs, `user.*` attributes and mode of the directory `from`,
/// except what an overlay keeps for itself.
unsafe fn child_copy_attributes(
    from: *const libc::c_char,
    to: *const libc::c_char,
    [names, value]: &[Box<[Cell<u8>]>; 2],
) -> Result<(), i32> {
    let check = |failed| stage_check(ChildStage::CopyRootAttributes, failed).map_err(|e| e.1);
    let buffer = |b: &[Cell<u8>]| b.as_ptr().cast_mut().cast::<libc::c_void>();
    // SAFETY: both paths end with NUL. The kernel gets each buffer with its size, and writes to
    // memory that is made of cells; it ends every name with NUL.
    unsafe {
        let mut st: libc::stat = mem::zeroed();
        check(libc::lstat(from, &mut st) != 0)?;
        check(libc::lchown(to, st.st_uid, st.st_gid) != 0)?;
        let listed = libc::llistxattr(from, buffer(names).cast(), names.len());
        check(listed < 0)?;
        let mut at = 0;
        while at < listed as usize {
            let name = CStr::from_ptr(buffer(&names[at..]).cast());
            at += name.count_bytes() + 1;
            let n = name.to_bytes();
            let kept = n.starts_with(b"system.posix_acl_")
                || n.starts_with(b"user.overlay.overlay.")
                || (n.starts_with(b"user.") && !n.starts_with(b"user.overlay."));
            if !kept {
                continue;
            }
            let size = libc::lgetxattr(from, name.as_ptr(), buffer(value), value.len());
            check(size < 0)?;
            let rc = libc::lsetxattr(to, name.as_ptr(), buffer(value), size as usize, 0);
            check(rc != 0)?;
        }
        // Last: a new owner and an ACL change it.
        check(libc::chmod(to, st.st_mode & 0o7777) != 0)
    }
}

/// What a world does with a tree made of layers, as [`crate::layers::probe_layers`] prepared it:
/// hide a file, replace a directory, which needs extended attributes, and write a new file.
unsafe fn child_probe() -> Result<(), (ChildStage, i32)> {
    let check = |failed| stage_check(ChildStage::ProbeLayers, failed);
    // SAFETY: raw system calls on static strings and `st`.
    unsafe {
        check(libc::unlink(c"file".as_ptr()) != 0)?;
        check(libc::rmdir(c"dir".as_ptr()) != 0)?;
        check(libc::mkdir(c"dir".as_ptr(), 0o755) != 0)?;
        let flags = libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_CLOEXEC;
        let fd = libc::open(c"new".as_ptr(), flags, 0o600);
        check(fd < 0)?;
        check(libc::write(fd, c"x".as_ptr().cast(), 1) != 1)?;
        let mut st: libc::stat = mem::zeroed();
        check(libc::fstat(fd, &mut st) != 0)?;
        if (st.st_uid, st.st_gid) != (0, 0) {
            return Err((ChildStage::ProbeLayers, libc::EOVERFLOW));
        }
    }
    Ok(())
}

/// Whether `proc`, `tmp` or `dev` is a link: a mount there would end up somewhere else. What is
/// below `dev` is in the World's own tmpfs.
unsafe fn child_check_mount_points() -> Result<(), i32> {
    for name in [c"proc", c"tmp", c"dev"] {
        // SAFETY: `name` is static, and `lstat` fills in `st`, for which all zeroes is valid.
        let (rc, st) = unsafe {
            let mut st: libc::stat = mem::zeroed();
            (libc::lstat(name.as_ptr(), &mut st), st)
        };
        if rc == 0 && st.st_mode & libc::S_IFMT == libc::S_IFLNK {
            return Err(libc::ELOOP);
        }
    }
    Ok(())
}

unsafe fn child_raise_loopback() -> i32 {
    // SAFETY: All calls (`socket`, `ioctl`, `close`) are async-signal-safe raw syscalls.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return raw_errno();
        }
        let mut ifr: libc::ifreq = mem::zeroed();
        ifr.ifr_name[0] = b'l' as libc::c_char;
        ifr.ifr_name[1] = b'o' as libc::c_char;

        if libc::ioctl(fd, SIOCGIFFLAGS as _, &mut ifr as *mut libc::ifreq) != 0 {
            let e = raw_errno();
            libc::close(fd);
            return e;
        }
        if (ifr.ifr_ifru.ifru_flags & libc::IFF_UP as libc::c_short) == 0 {
            ifr.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
            if libc::ioctl(fd, SIOCSIFFLAGS as _, &ifr as *const libc::ifreq) != 0 {
                let e = raw_errno();
                libc::close(fd);
                return e;
            }
        }
        libc::close(fd);
        0
    }
}

unsafe fn child_drop_all_caps() -> i32 {
    // SAFETY: `prctl` and `SYS_capset` are async-signal-safe syscalls operating on stack PODs.
    unsafe {
        // Drop all bounding capabilities (0..=63; ignore EINVAL beyond kernel's last_cap).
        for cap in 0..=63u64 {
            let rc = libc::prctl(PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0);
            if rc != 0 {
                let e = raw_errno();
                if e != libc::EINVAL && e != libc::EPERM {
                    return e;
                }
            }
        }
        // Clear ambient capabilities (ignore EINVAL on older kernels).
        let _ = libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);

        let hdr = CapUserHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let data = [
            CapUserData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            };
            2
        ];
        let rc = libc::syscall(
            SYS_CAPSET,
            &hdr as *const CapUserHeader,
            data.as_ptr(),
        );
        if rc != 0 {
            return raw_errno();
        }
        0
    }
}

unsafe fn run_child_setup(
    plan: &ChildLaunchPlan,
    close: &[(libc::c_uint, libc::c_uint)],
    mut guest_sock_fd: RawFd,
    sync_rd_fd: RawFd,
    mut err_wr_fd: RawFd,
) -> ! {
    // SAFETY: Runs exclusively in the freshly cloned child before `execve`. Every pointer
    // borrowed from `plan` was pre-allocated in the parent before `clone3` and stays valid
    // until `execve` replaces the address space.
    unsafe {
        // 0. This process has a copy of every fd `agentd` had open, and the wait below may take as
        //    long as a gateway needs to start. Whoever waits for the end of another world's pipe
        //    or socket would wait for this one too.
        for &(first, last) in close {
            if libc::syscall(SYS_CLOSE_RANGE, first, last, 0 as libc::c_uint) != 0 {
                fail_child(err_wr_fd, ChildStage::CloseRange, raw_errno());
            }
        }

        // 1. Wait for parent to finish writing uid_map / gid_map and send 1 sync byte.
        let mut go = [0u8; 1];
        loop {
            let n = libc::read(sync_rd_fd, go.as_mut_ptr().cast::<libc::c_void>(), 1);
            if n == 1 {
                break;
            }
            if n < 0 && raw_errno() == libc::EINTR {
                continue;
            }
            fail_child(err_wr_fd, ChildStage::WaitParentSync, raw_errno());
        }
        libc::close(sync_rd_fd);

        // Attach the idmapped rootfs while still holding the parent's uid: after `setresuid` the
        // host-side ancestors of `rootfs` may no longer be traversable.
        let slash = c"/";
        if let Some(layers) = &plan.layers {
            child_make_root_private(err_wr_fd);
            let dir = layers.mount_dir.as_ptr();
            if libc::mount(
                c"tmpfs".as_ptr(),
                dir,
                c"tmpfs".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV,
                c"uid=0,gid=0,mode=0755,size=64k,nr_inodes=16"
                    .as_ptr()
                    .cast(),
            ) != 0
                || libc::chdir(dir) != 0
            {
                fail_child(err_wr_fd, ChildStage::LayersRoot, raw_errno());
            }
        } else if let Some(root_fd) = plan.rootfs_mount_fd {
            child_make_root_private(err_wr_fd);
            if child_move_mount(root_fd, plan.rootfs.as_ptr()) != 0 {
                fail_child(err_wr_fd, ChildStage::BindRootfs, raw_errno());
            }
        }

        // 2. Enter UID 0 / GID 0 inside the new user namespace. Raw syscalls: the glibc wrappers
        //    synchronize all threads of the process and would wait forever for threads that
        //    exist only in the parent.
        if plan.drop_groups && libc::syscall(libc::SYS_setgroups, 0, ptr::null::<libc::gid_t>()) != 0 {
            fail_child(err_wr_fd, ChildStage::SetGroups, raw_errno());
        }
        if plan.enable_userns {
            if libc::syscall(libc::SYS_setresgid, 0, 0, 0) != 0 {
                fail_child(err_wr_fd, ChildStage::SetResGid, raw_errno());
            }
            if libc::syscall(libc::SYS_setresuid, 0, 0, 0) != 0 {
                fail_child(err_wr_fd, ChildStage::SetResUid, raw_errno());
            }
        }

        // 3. Raise loopback interface inside isolated netns while we still hold netns CAP_NET_ADMIN.
        if plan.isolate_netns {
            let rc = child_raise_loopback();
            if rc != 0 {
                fail_child(err_wr_fd, ChildStage::RaiseLoopback, rc);
            }
        }
        // The port needs a capability, which is gone when `aos-guest` starts.
        if let Some(fds) = plan.dns_fds {
            let rc = child_listen_dns(fds);
            if rc != 0 {
                fail_child(err_wr_fd, ChildStage::ListenDns, rc);
            }
        }

        // 4. Set isolated UTS hostname.
        if !plan.hostname.is_empty()
            && libc::sethostname(
                plan.hostname.as_ptr().cast::<libc::c_char>(),
                plan.hostname.len(),
            ) != 0
        {
            fail_child(err_wr_fd, ChildStage::SetHostname, raw_errno());
        }

        // 5-6. Without an idmapped rootfs: make mount propagation private so sandbox mounts never
        //      propagate to host, then bind-mount rootfs_dir onto itself so it is a mountpoint
        //      for pivot_root. Either way, continue with cwd = new root and relative paths.
        if let Some(layers) = &plan.layers {
            if let Err((stage, errno)) = child_mount_layers(layers) {
                fail_child(err_wr_fd, stage, errno);
            }
            if plan.probe {
                if let Err((stage, errno)) = child_probe() {
                    fail_child(err_wr_fd, stage, errno);
                }
                libc::_exit(0);
            }
        } else if let Some(root_fd) = plan.rootfs_mount_fd {
            if libc::fchdir(root_fd) != 0 {
                fail_child(err_wr_fd, ChildStage::ChdirRootfs, raw_errno());
            }
        } else {
            child_make_root_private(err_wr_fd);
            if libc::mount(
                plan.rootfs.as_ptr(),
                plan.rootfs.as_ptr(),
                ptr::null(),
                libc::MS_BIND | libc::MS_REC,
                ptr::null(),
            ) != 0
            {
                fail_child(err_wr_fd, ChildStage::BindRootfs, raw_errno());
            }
            if libc::chdir(plan.rootfs.as_ptr()) != 0 {
                fail_child(err_wr_fd, ChildStage::ChdirRootfs, raw_errno());
            }
        }

        // The image is not trusted (P0-2).
        if let Err(errno) = child_check_mount_points() {
            fail_child(err_wr_fd, ChildStage::SymlinkInRoot, errno);
        }

        // 7. Mount fresh minimal `/dev` tmpfs and bind-mount standard safe device nodes
        //    (must happen before pivot_root while host `/dev/*` is accessible).
        let fstype_tmpfs = c"tmpfs";
        let rel_dev = c"dev";
        let _ = libc::mkdir(rel_dev.as_ptr(), 0o755);
        let dev_opts = c"mode=0755,size=64k";
        if libc::mount(
            fstype_tmpfs.as_ptr(),
            rel_dev.as_ptr(),
            fstype_tmpfs.as_ptr(),
            libc::MS_NOSUID | libc::MS_STRICTATIME,
            dev_opts.as_ptr().cast::<libc::c_void>(),
        ) != 0
        {
            fail_child(err_wr_fd, ChildStage::MountDev, raw_errno());
        }

        for (src, dst) in &plan.dev_binds {
            let fd = libc::open(
                dst.as_ptr(),
                libc::O_CREAT | libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o666,
            );
            if fd < 0 {
                fail_child(err_wr_fd, ChildStage::BindDevNode, raw_errno());
            }
            libc::close(fd);
            if libc::mount(
                src.as_ptr(),
                dst.as_ptr(),
                ptr::null(),
                libc::MS_BIND,
                ptr::null(),
            ) != 0
            {
                fail_child(err_wr_fd, ChildStage::BindDevNode, raw_errno());
            }
        }

        // Optional read-only bind-mount of host static `aos-guest` binary.
        // Preserves locked mount flags from `statvfs` so `MS_REMOUNT | MS_RDONLY`
        // succeeds cleanly inside `CLONE_NEWUSER` and fails closed on error.
        if plan.agent_in_dev_tmpfs
            && let Some((_, dst_bin)) = &plan.agent_bind
        {
            let fd = libc::open(
                dst_bin.as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o444,
            );
            if fd < 0 {
                fail_child(err_wr_fd, ChildStage::BindAgentBinary, raw_errno());
            }
            libc::close(fd);
        }
        if let Some((AgentBindSource::DetachedMount(fd), dst_bin)) = &plan.agent_bind
            && child_move_mount(*fd, dst_bin.as_ptr()) != 0
        {
            fail_child(err_wr_fd, ChildStage::BindAgentBinary, raw_errno());
        }
        if let Some((AgentBindSource::HostPath(host_bin), dst_bin)) = &plan.agent_bind {
            if libc::mount(
                host_bin.as_ptr(),
                dst_bin.as_ptr(),
                ptr::null(),
                libc::MS_BIND,
                ptr::null(),
            ) != 0
            {
                fail_child(err_wr_fd, ChildStage::BindAgentBinary, raw_errno());
            }
            let mut st: libc::statvfs = mem::zeroed();
            if libc::statvfs(dst_bin.as_ptr(), &mut st) != 0 {
                fail_child(err_wr_fd, ChildStage::BindAgentBinary, raw_errno());
            }
            let preserved = (st.f_flag as libc::c_ulong)
                & (libc::MS_NOSUID
                    | libc::MS_NODEV
                    | libc::MS_NOEXEC
                    | libc::MS_RELATIME
                    | libc::MS_NOATIME
                    | libc::MS_NODIRATIME);
            if libc::mount(
                ptr::null(),
                dst_bin.as_ptr(),
                ptr::null(),
                preserved | libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
                ptr::null(),
            ) != 0
            {
                fail_child(err_wr_fd, ChildStage::BindAgentBinary, raw_errno());
            }
        }

        // 8. Pivot root using `pivot_root(".", ".")` (zero `.put_old` left in rootfs!).
        let dot = c".";
        if libc::syscall(SYS_PIVOT_ROOT, dot.as_ptr(), dot.as_ptr()) != 0 {
            fail_child(err_wr_fd, ChildStage::PivotRoot, raw_errno());
        }

        // Mount fresh `/proc` inside the pivoted new root BEFORE detaching old root `.`
        // so Linux `fs_fully_visible(proc)` succeeds inside `CLONE_NEWUSER` while `/proc`
        // resolves strictly within the sandbox root.
        let fstype_proc = c"proc";
        let new_proc = c"/proc";
        let _ = libc::mkdir(new_proc.as_ptr(), 0o555);
        if libc::mount(
            fstype_proc.as_ptr(),
            new_proc.as_ptr(),
            fstype_proc.as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            ptr::null(),
        ) != 0
        {
            fail_child(err_wr_fd, ChildStage::MountProc, raw_errno());
        }

        // Detach old host root completely and chdir to new `/`.
        if libc::umount2(dot.as_ptr(), libc::MNT_DETACH) != 0 {
            fail_child(err_wr_fd, ChildStage::UmountOldRoot, raw_errno());
        }
        if libc::chdir(slash.as_ptr()) != 0 {
            fail_child(err_wr_fd, ChildStage::ChdirNewRoot, raw_errno());
        }

        // Mount bounded `/tmp` and `/dev/shm` strictly inside the pivoted sandbox root
        // (per `ARCHITECTURE_V2.md` §7.4).
        let new_tmp = c"/tmp";
        let _ = libc::mkdir(new_tmp.as_ptr(), 0o1777);
        let tmp_opts = c"mode=1777,size=64m";
        if libc::mount(
            fstype_tmpfs.as_ptr(),
            new_tmp.as_ptr(),
            fstype_tmpfs.as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            tmp_opts.as_ptr().cast::<libc::c_void>(),
        ) != 0
        {
            fail_child(err_wr_fd, ChildStage::MountTmp, raw_errno());
        }

        let new_shm = c"/dev/shm";
        let _ = libc::mkdir(new_shm.as_ptr(), 0o1777);
        let shm_opts = c"mode=1777,size=64m";
        if libc::mount(
            fstype_tmpfs.as_ptr(),
            new_shm.as_ptr(),
            fstype_tmpfs.as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            shm_opts.as_ptr().cast::<libc::c_void>(),
        ) != 0
        {
            fail_child(err_wr_fd, ChildStage::MountDevShm, raw_errno());
        }

        // After every mount of the World's own, so that a path into one of them shows.
        if plan.dns_fds.is_some()
            && let Err(e) = child_cover_resolv_conf()
        {
            let errno = e.raw_os_error().unwrap_or(libc::EIO);
            fail_child(err_wr_fd, ChildStage::CoverResolvConf, errno);
        }

        // 9. Relocate `err_wr_fd` and `guest_sock_fd` away from 0..=3 to prevent any
        //    FD collision when duping `/dev/null` -> 0..=2 and `guest_sock_fd` -> 3.
        if err_wr_fd <= GUEST_CONTROL_FD {
            let moved = libc::fcntl(err_wr_fd, libc::F_DUPFD_CLOEXEC, GUEST_CONTROL_FD + 1);
            if moved < 0 {
                fail_child(err_wr_fd, ChildStage::DupControlFd, raw_errno());
            }
            libc::close(err_wr_fd);
            err_wr_fd = moved;
        }
        if guest_sock_fd <= 2 {
            let moved = libc::fcntl(guest_sock_fd, libc::F_DUPFD_CLOEXEC, GUEST_CONTROL_FD + 1);
            if moved < 0 {
                fail_child(err_wr_fd, ChildStage::DupControlFd, raw_errno());
            }
            libc::close(guest_sock_fd);
            guest_sock_fd = moved;
        }

        // Redirect stdin/stdout/stderr to `/dev/null`.
        let devnull = c"/dev/null";
        let null_fd = libc::open(devnull.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        if null_fd < 0 {
            fail_child(err_wr_fd, ChildStage::DupControlFd, raw_errno());
        }
        for target in 0..=2 {
            if null_fd == target {
                let flags = libc::fcntl(target, libc::F_GETFD);
                if flags < 0 || libc::fcntl(target, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    fail_child(err_wr_fd, ChildStage::DupControlFd, raw_errno());
                }
            } else if libc::dup2(null_fd, target) < 0 {
                fail_child(err_wr_fd, ChildStage::DupControlFd, raw_errno());
            }
        }
        if null_fd > 2 {
            libc::close(null_fd);
        }

        // Wire control socketpair onto GUEST_CONTROL_FD (fd 3, WITHOUT FD_CLOEXEC).
        if guest_sock_fd == GUEST_CONTROL_FD {
            let flags = libc::fcntl(guest_sock_fd, libc::F_GETFD);
            if flags < 0
                || libc::fcntl(guest_sock_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0
            {
                fail_child(err_wr_fd, ChildStage::DupControlFd, raw_errno());
            }
        } else {
            if libc::dup2(guest_sock_fd, GUEST_CONTROL_FD) < 0 {
                fail_child(err_wr_fd, ChildStage::DupControlFd, raw_errno());
            }
            libc::close(guest_sock_fd);
        }

        // Mark EVERY fd >= 4 (including err_wr_fd and any non-CLOEXEC parent fds) as
        // FD_CLOEXEC atomically so zero parent fds can leak across execve.
        let cr_rc = libc::syscall(
            SYS_CLOSE_RANGE,
            (GUEST_CONTROL_FD + 1) as libc::c_uint,
            u32::MAX as libc::c_uint,
            CLOSE_RANGE_CLOEXEC,
        );
        if cr_rc != 0 {
            fail_child(err_wr_fd, ChildStage::CloseRange, raw_errno());
        }
        for fd in &plan.inherit_fds {
            if libc::fcntl(*fd, libc::F_SETFD, 0) != 0 {
                fail_child(err_wr_fd, ChildStage::CloseRange, raw_errno());
            }
        }

        // 10. Drop all workload capabilities.
        let cap_rc = child_drop_all_caps();
        if cap_rc != 0 {
            fail_child(err_wr_fd, ChildStage::DropCaps, cap_rc);
        }

        // 11. Set PR_SET_NO_NEW_PRIVS (required for unprivileged seccomp and prevents setuid escalation).
        if libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            fail_child(err_wr_fd, ChildStage::NoNewPrivs, raw_errno());
        }

        // 12. Install strict seccomp-BPF filter right before execve.
        if let Some(filter) = &plan.seccomp_filter {
            let fprog = SockFprog {
                len: filter.len() as libc::c_ushort,
                filter: filter.as_ptr(),
            };
            if libc::syscall(
                SYS_SECCOMP,
                SECCOMP_SET_MODE_FILTER,
                0 as libc::c_uint,
                &fprog as *const SockFprog,
            ) != 0
            {
                fail_child(err_wr_fd, ChildStage::InstallSeccomp, raw_errno());
            }
        }

        // 13. Exec static `aos-guest` (FD_CLOEXEC closes `err_wr_fd` automatically on success!).
        libc::execve(
            plan.exec_path.as_ptr(),
            plan.argv_ptrs.as_ptr(),
            plan.envp_ptrs.as_ptr(),
        );
        fail_child(err_wr_fd, ChildStage::ExecGuest, raw_errno());
    }
}

/// Spawn an isolated child directly into `cgroup_dirfd` (when `Some`) via `clone3(2)`.
///
/// Returns the child's host PID (`> 0`) in the parent.
pub fn spawn_isolated_child(
    plan: &ChildLaunchPlan,
    cgroup_dirfd: Option<RawFd>,
    guest_sock_fd: RawFd,
    sync_rd_fd: RawFd,
    err_wr_fd: RawFd,
) -> io::Result<i32> {
    let mut flags: u64 =
        u64::from(CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWUTS);
    if plan.enable_userns {
        flags |= u64::from(CLONE_NEWUSER);
    }
    if plan.isolate_netns {
        flags |= u64::from(CLONE_NEWNET);
    }
    let cgroup_fd_u64 = match cgroup_dirfd {
        Some(fd) => {
            flags |= CLONE_INTO_CGROUP;
            fd as u64
        }
        None => 0,
    };
    let mut kept = vec![guest_sock_fd, sync_rd_fd, err_wr_fd];
    kept.extend(plan.rootfs_mount_fd);
    if let Some(layers) = &plan.layers {
        kept.extend([layers.layers_fd, layers.world_fd]);
    }
    if let Some((AgentBindSource::DetachedMount(fd), _)) = &plan.agent_bind {
        kept.push(*fd);
    }
    kept.extend(&plan.inherit_fds);
    if (1..kept.len()).any(|i| kept[..i].contains(&kept[i])) {
        return Err(io::Error::other("two uses of one fd number"));
    }
    kept.extend(0..=2);
    let close = close_ranges_around(&kept);

    let args = CloneArgs {
        flags,
        pidfd: 0,
        child_tid: 0,
        parent_tid: 0,
        exit_signal: libc::SIGCHLD as u64,
        stack: 0,
        stack_size: 0,
        tls: 0,
        set_tid: 0,
        set_tid_size: 0,
        cgroup: cgroup_fd_u64,
    };

    // SAFETY: `args` has exact Linux `struct clone_args` layout (88 bytes). On return == 0
    // (child), `run_child_setup` executes ONLY async-signal-safe raw syscalls using
    // pre-allocated data in `plan` and `close` and never returns to Rust parent stack frames.
    let pid = unsafe {
        libc::syscall(
            SYS_CLONE3,
            &args as *const CloneArgs,
            mem::size_of::<CloneArgs>(),
        )
    };

    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        // SAFETY: We are in the cloned child; `run_child_setup` diverges via `execve` or `_exit`.
        unsafe { run_child_setup(plan, &close, guest_sock_fd, sync_rd_fd, err_wr_fd) };
    }
    Ok(pid as i32)
}

// ---------------------------------------------------------------------------
// Unpack worker (R-009 design-final §四): launch, IPC fd passing, self lockdown
// ---------------------------------------------------------------------------

const MOUNT_ATTR_NOSUID: u64 = 0x2;
const MOUNT_ATTR_NODEV: u64 = 0x4;
const MOUNT_ATTR_NOEXEC: u64 = 0x8;

/// Fd number of the IPC socket inside the worker.
pub const WORKER_IPC_FD: RawFd = 3;
/// Fd number of the read-only input inside the worker.
pub const WORKER_INPUT_FD: RawFd = 4;

/// Where a worker that merges layers finds them as one tree, and where they are before that.
pub const WORKER_MERGED_DIR: &CStr = c"/src";
pub const WORKER_LAYERS_DIR: &CStr = c"/layers";

/// What a worker mount point is: an empty file or an empty directory in the worker's root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerMountPoint {
    File,
    Dir,
}

/// Pre-allocated launch plan for a worker (`aos-unpack`, the materialize `mke2fs`), built in
/// the parent before `clone3`.
pub struct WorkerLaunchPlan {
    /// In-sandbox path of the program (`/<name>`), also `argv[0]`.
    pub exec_path: CString,
    /// Detached mounts the child attaches before `pivot_root`: `(fd, path in the new root,
    /// kind)`. The program's own read-only mount comes first, at `exec_path`.
    pub mounts: Vec<(RawFd, CString, WorkerMountPoint)>,
    /// Mount points for detached mounts the parent sends over the IPC socket (`SCM_RIGHTS`, in
    /// this order) once the child's user namespace exists, e.g. an idmapped source tree.
    pub late_mounts: Vec<(CString, WorkerMountPoint)>,
    /// Options of a read-only overlay for [`WORKER_MERGED_DIR`], of what is in the directory
    /// [`WORKER_LAYERS_DIR`] among the mounts above, which is gone then.
    pub overlay: Option<CString>,
    /// Capabilities (bit numbers) kept in the bounding, permitted and effective sets.
    pub keep_caps: Vec<u32>,
    pub argv_storage: Vec<CString>,
    pub argv_ptrs: Vec<*const libc::c_char>,
    pub envp_ptrs: Vec<*const libc::c_char>,
    /// Filter installed right before `execve`.
    pub seccomp_filter: Vec<SockFilter>,
    /// Keep the IPC socket as fd [`WORKER_IPC_FD`] and the input as [`WORKER_INPUT_FD`];
    /// otherwise the program gets only fds 0..=2.
    pub keep_ipc: bool,
    /// The program's fd 2 (a pipe the parent drains); `/dev/null` when `None`.
    pub stderr_fd: Option<RawFd>,
    /// `RLIMIT_FSIZE` (soft = hard). `SIGXFSZ` is then ignored, so a write past the limit
    /// fails with `EFBIG` instead of killing the program.
    pub fsize_limit: Option<u64>,
    /// Set `PR_SET_PDEATHSIG = SIGKILL`. It fires when the *thread* that cloned the worker
    /// exits, so it must be `false` for a worker that outlives the thread that started it
    /// (the gateway: `CreateWorld` runs on a blocking-pool thread).
    pub die_with_parent_thread: bool,
}

impl WorkerLaunchPlan {
    /// Build a plan for the program mounted from `binary_mount_fd` at `/<name>`. Set the other
    /// fields as needed.
    pub fn new(
        name: &str,
        binary_mount_fd: RawFd,
        keep_caps: Vec<u32>,
        args: &[&str],
        seccomp_filter: Vec<SockFilter>,
    ) -> io::Result<Self> {
        let cstr = |s: &str| CString::new(s).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e));
        if name.is_empty() || name.contains('/') {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("bad worker program name {name:?}")));
        }
        let exec_path = cstr(&format!("/{name}"))?;
        let mut argv_storage = vec![exec_path.clone()];
        for a in args {
            argv_storage.push(cstr(a)?);
        }
        let mut argv_ptrs: Vec<*const libc::c_char> = argv_storage.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(ptr::null());
        Ok(Self {
            mounts: vec![(binary_mount_fd, exec_path.clone(), WorkerMountPoint::File)],
            exec_path,
            late_mounts: Vec::new(),
            overlay: None,
            keep_caps,
            argv_storage,
            argv_ptrs,
            envp_ptrs: vec![ptr::null()],
            seccomp_filter,
            keep_ipc: true,
            stderr_fd: None,
            fsize_limit: None,
            die_with_parent_thread: true,
        })
    }
}

/// Most detached mounts the parent may send after the go signal.
pub const MAX_LATE_MOUNTS: usize = 4;

unsafe fn child_keep_only_caps(keep: &[u32]) -> i32 {
    // SAFETY: `prctl` and `SYS_capset` are async-signal-safe syscalls operating on stack PODs.
    unsafe {
        let mut mask: u64 = 0;
        for &c in keep {
            mask |= 1u64 << c;
        }
        for cap in 0..=63u64 {
            if mask & (1u64 << cap) != 0 {
                continue;
            }
            if libc::prctl(PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) != 0 {
                let e = raw_errno();
                if e != libc::EINVAL && e != libc::EPERM {
                    return e;
                }
            }
        }
        let _ = libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
        let hdr = CapUserHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let data = [
            CapUserData {
                effective: mask as u32,
                permitted: mask as u32,
                inheritable: 0,
            },
            CapUserData {
                effective: (mask >> 32) as u32,
                permitted: (mask >> 32) as u32,
                inheritable: 0,
            },
        ];
        if libc::syscall(SYS_CAPSET, &hdr as *const CapUserHeader, data.as_ptr()) != 0 {
            return raw_errno();
        }
        0
    }
}

/// Move `fd` to exactly `target` without `FD_CLOEXEC`.
unsafe fn child_place_fd(fd: RawFd, target: RawFd) -> i32 {
    // SAFETY: plain fd syscalls.
    unsafe {
        if fd == target {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return raw_errno();
            }
        } else if libc::dup2(fd, target) < 0 {
            return raw_errno();
        }
        0
    }
}

/// Create an empty mount point at `path` in the current directory's tree and attach `mnt_fd`.
unsafe fn child_attach_at(err_wr_fd: RawFd, mnt_fd: RawFd, path: &CString, kind: WorkerMountPoint) {
    // SAFETY: raw syscalls on a path from the pre-allocated plan; `fail_child` diverges.
    unsafe {
        // Paths are absolute in the new root; here the root is still the host's, so use them
        // relative to the tmpfs we stand in.
        let rel = path.as_ptr().add(1);
        let rc = match kind {
            WorkerMountPoint::File => {
                let fd = libc::open(rel, libc::O_CREAT | libc::O_EXCL | libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC, 0o444);
                if fd >= 0 {
                    libc::close(fd);
                    0
                } else {
                    -1
                }
            }
            WorkerMountPoint::Dir => libc::mkdir(rel, 0o755),
        };
        if rc != 0 {
            fail_child(err_wr_fd, ChildStage::WorkerMount, raw_errno());
        }
        if child_move_mount(mnt_fd, rel) != 0 {
            fail_child(err_wr_fd, ChildStage::WorkerMount, raw_errno());
        }
    }
}

/// Mount the layers in [`WORKER_LAYERS_DIR`] as one tree at [`WORKER_MERGED_DIR`], both in the
/// current directory still, and take the layers themselves away. The kernel keeps what it needs.
unsafe fn child_mount_merged(options: &CStr) -> Result<(), i32> {
    let check = |failed| stage_check(ChildStage::MountLayers, failed).map_err(|e| e.1);
    // SAFETY: raw system calls on static strings, of which each is longer than its slash, and on one
    // from the pre-allocated plan.
    unsafe {
        check(libc::mkdir(WORKER_MERGED_DIR.as_ptr().add(1), 0o755) != 0)?;
        // Layers are named relative to their directory: 64 names have to fit into one page.
        check(libc::chdir(WORKER_LAYERS_DIR.as_ptr().add(1)) != 0)?;
        check(
            libc::mount(
                c"overlay".as_ptr(),
                c"../src".as_ptr(),
                c"overlay".as_ptr(),
                libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                options.as_ptr().cast(),
            ) != 0,
        )?;
        check(libc::chdir(c"..".as_ptr()) != 0)?;
        check(libc::umount2(WORKER_LAYERS_DIR.as_ptr().add(1), libc::MNT_DETACH) != 0)
    }
}

/// Receive up to `fds.len()` descriptors (`MSG_CMSG_CLOEXEC`) in one message on `sock`.
/// Returns how many arrived, or `-errno`.
unsafe fn child_recv_fds(sock: RawFd, fds: &mut [RawFd; MAX_LATE_MOUNTS]) -> i32 {
    // SAFETY: every buffer lives on this stack frame; `recvmsg` and the CMSG accessors make no
    // allocation.
    unsafe {
        let mut byte = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast::<libc::c_void>(),
            iov_len: 1,
        };
        // Room for MAX_LATE_MOUNTS fds, 8-byte aligned.
        let mut cbuf = [0u64; 8];
        let mut msg: libc::msghdr = mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = mem::size_of_val(&cbuf) as _;
        let n = loop {
            let n = libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC);
            if n < 0 && raw_errno() == libc::EINTR {
                continue;
            }
            break n;
        };
        if n < 0 {
            return -raw_errno();
        }
        if n == 0 || msg.msg_flags & libc::MSG_CTRUNC != 0 {
            return -libc::EPROTO;
        }
        let mut count = 0usize;
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(cmsg).cast::<RawFd>();
                let len = (*cmsg).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                for i in 0..len / mem::size_of::<RawFd>() {
                    let fd = ptr::read_unaligned(data.add(i));
                    if count < fds.len() {
                        fds[count] = fd;
                        count += 1;
                    } else {
                        libc::close(fd);
                        return -libc::EPROTO;
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
        count as i32
    }
}

unsafe fn run_worker_child_setup(
    plan: &WorkerLaunchPlan,
    ipc_fd: RawFd,
    input_fd: Option<RawFd>,
    (sync_rd_fd, sync_wr_fd): (RawFd, RawFd),
    err_wr_fd: RawFd,
) -> ! {
    // SAFETY: Runs only in the freshly cloned child before `execve`; every pointer comes from
    // `plan`, allocated in the parent before `clone3`.
    unsafe {
        // The clone copied the parent's end of the sync pipe too. While this process holds it,
        // the read below never sees EOF if the parent dies.
        libc::close(sync_wr_fd);
        let mut go = [0u8; 1];
        loop {
            let n = libc::read(sync_rd_fd, go.as_mut_ptr().cast::<libc::c_void>(), 1);
            if n == 1 {
                break;
            }
            if n < 0 && raw_errno() == libc::EINTR {
                continue;
            }
            fail_child(err_wr_fd, ChildStage::WaitParentSync, raw_errno());
        }
        libc::close(sync_rd_fd);

        if libc::syscall(libc::SYS_setgroups, 0, ptr::null::<libc::gid_t>()) != 0 {
            fail_child(err_wr_fd, ChildStage::SetGroups, raw_errno());
        }
        if libc::syscall(libc::SYS_setresgid, 0, 0, 0) != 0 {
            fail_child(err_wr_fd, ChildStage::SetResGid, raw_errno());
        }
        if libc::syscall(libc::SYS_setresuid, 0, 0, 0) != 0 {
            fail_child(err_wr_fd, ChildStage::SetResUid, raw_errno());
        }
        // After the credential change, which clears it (R-009-C7).
        if plan.die_with_parent_thread
            && libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
        {
            fail_child(err_wr_fd, ChildStage::WorkerPrctl, raw_errno());
        }

        // New root: a tiny tmpfs over this namespace's private copy of `/tmp`, holding only
        // the program and the plan's mounts.
        child_make_root_private(err_wr_fd);
        let fstype_tmpfs = c"tmpfs";
        let base = c"/tmp";
        if libc::mount(
            fstype_tmpfs.as_ptr(),
            base.as_ptr(),
            fstype_tmpfs.as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            c"mode=0755,size=64k,nr_inodes=16".as_ptr().cast::<libc::c_void>(),
        ) != 0
        {
            fail_child(err_wr_fd, ChildStage::WorkerRoot, raw_errno());
        }
        if libc::chdir(base.as_ptr()) != 0 {
            fail_child(err_wr_fd, ChildStage::ChdirRootfs, raw_errno());
        }
        for (fd, path, kind) in &plan.mounts {
            child_attach_at(err_wr_fd, *fd, path, *kind);
        }
        if !plan.late_mounts.is_empty() {
            let mut fds = [-1 as RawFd; MAX_LATE_MOUNTS];
            let n = child_recv_fds(ipc_fd, &mut fds);
            if n < 0 {
                fail_child(err_wr_fd, ChildStage::WorkerRecvMounts, -n);
            }
            if n as usize != plan.late_mounts.len() {
                fail_child(err_wr_fd, ChildStage::WorkerRecvMounts, libc::EPROTO);
            }
            for (i, (path, kind)) in plan.late_mounts.iter().enumerate() {
                child_attach_at(err_wr_fd, fds[i], path, *kind);
                libc::close(fds[i]);
            }
        }
        if let Some(options) = &plan.overlay
            && let Err(errno) = child_mount_merged(options)
        {
            fail_child(err_wr_fd, ChildStage::MountLayers, errno);
        }
        // Fresh `/dev/null` for fds 0..=2, opened before the host tree goes away.
        let null_fd = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        if null_fd < 0 {
            fail_child(err_wr_fd, ChildStage::DupControlFd, raw_errno());
        }

        let dot = c".";
        if libc::syscall(SYS_PIVOT_ROOT, dot.as_ptr(), dot.as_ptr()) != 0 {
            fail_child(err_wr_fd, ChildStage::PivotRoot, raw_errno());
        }
        if libc::umount2(dot.as_ptr(), libc::MNT_DETACH) != 0 {
            fail_child(err_wr_fd, ChildStage::UmountOldRoot, raw_errno());
        }
        let slash = c"/";
        if libc::chdir(slash.as_ptr()) != 0 {
            fail_child(err_wr_fd, ChildStage::ChdirNewRoot, raw_errno());
        }
        if libc::mount(
            ptr::null(),
            slash.as_ptr(),
            ptr::null(),
            libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            ptr::null(),
        ) != 0
        {
            fail_child(err_wr_fd, ChildStage::WorkerRoot, raw_errno());
        }

        // Fds: move every source above the targets first, then place them.
        let high = |fd: RawFd| libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 16);
        let err_hi = high(err_wr_fd);
        if err_hi < 0 {
            fail_child(err_wr_fd, ChildStage::DupControlFd, raw_errno());
        }
        let err_wr_fd = err_hi;
        let null_hi = high(null_fd);
        let stderr_hi = match plan.stderr_fd {
            Some(fd) => high(fd),
            None => null_hi,
        };
        if null_hi < 0 || stderr_hi < 0 {
            fail_child(err_wr_fd, ChildStage::DupControlFd, raw_errno());
        }
        let first_closed = if plan.keep_ipc {
            let ipc_hi = high(ipc_fd);
            let input_hi = match input_fd {
                Some(fd) => high(fd),
                None => null_hi,
            };
            if ipc_hi < 0 || input_hi < 0 {
                fail_child(err_wr_fd, ChildStage::DupControlFd, raw_errno());
            }
            for (src, dst) in [(ipc_hi, WORKER_IPC_FD), (input_hi, WORKER_INPUT_FD)] {
                let rc = child_place_fd(src, dst);
                if rc != 0 {
                    fail_child(err_wr_fd, ChildStage::DupControlFd, rc);
                }
            }
            WORKER_INPUT_FD + 1
        } else {
            3
        };
        for (src, dst) in [(null_hi, 0), (null_hi, 1), (stderr_hi, 2)] {
            let rc = child_place_fd(src, dst);
            if rc != 0 {
                fail_child(err_wr_fd, ChildStage::DupControlFd, rc);
            }
        }
        // Everything above the program's fds (the error pipe included) closes on `execve`.
        if libc::syscall(SYS_CLOSE_RANGE, first_closed as libc::c_uint, u32::MAX as libc::c_uint, CLOSE_RANGE_CLOEXEC) != 0
        {
            fail_child(err_wr_fd, ChildStage::CloseRange, raw_errno());
        }

        if let Some(limit) = plan.fsize_limit {
            let fsize = libc::rlimit {
                rlim_cur: limit as libc::rlim_t,
                rlim_max: limit as libc::rlim_t,
            };
            if libc::setrlimit(libc::RLIMIT_FSIZE, &fsize) != 0 {
                fail_child(err_wr_fd, ChildStage::WorkerPrctl, raw_errno());
            }
            // An ignored disposition survives `execve`: past the limit, writes fail with
            // `EFBIG` rather than the default `SIGXFSZ` death.
            let mut ign: libc::sigaction = mem::zeroed();
            ign.sa_sigaction = libc::SIG_IGN;
            if libc::sigaction(libc::SIGXFSZ, &ign, ptr::null_mut()) != 0 {
                fail_child(err_wr_fd, ChildStage::WorkerPrctl, raw_errno());
            }
        }
        let no_core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &no_core) != 0 {
            fail_child(err_wr_fd, ChildStage::WorkerPrctl, raw_errno());
        }
        let cap_rc = child_keep_only_caps(&plan.keep_caps);
        if cap_rc != 0 {
            fail_child(err_wr_fd, ChildStage::DropCaps, cap_rc);
        }
        if libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            fail_child(err_wr_fd, ChildStage::NoNewPrivs, raw_errno());
        }
        let fprog = SockFprog {
            len: plan.seccomp_filter.len() as libc::c_ushort,
            filter: plan.seccomp_filter.as_ptr(),
        };
        if libc::syscall(SYS_SECCOMP, SECCOMP_SET_MODE_FILTER, 0 as libc::c_uint, &fprog as *const SockFprog) != 0 {
            fail_child(err_wr_fd, ChildStage::InstallSeccomp, raw_errno());
        }
        libc::execve(plan.exec_path.as_ptr(), plan.argv_ptrs.as_ptr(), plan.envp_ptrs.as_ptr());
        fail_child(err_wr_fd, ChildStage::ExecGuest, raw_errno());
    }
}

/// Spawn a worker with `clone3(CLONE_NEWUSER | NEWNS | NEWPID | NEWNET | NEWIPC |
/// NEWUTS [| CLONE_INTO_CGROUP])`. Returns the child's host pid. `sync` is the (read, write)
/// pair of the pipe on which the child waits for the go byte.
pub fn spawn_worker_child(
    plan: &WorkerLaunchPlan,
    cgroup_dirfd: RawFd,
    ipc_fd: RawFd,
    input_fd: Option<RawFd>,
    sync: (RawFd, RawFd),
    err_wr_fd: RawFd,
) -> io::Result<i32> {
    let flags = u64::from(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS)
        | CLONE_INTO_CGROUP;
    let args = CloneArgs {
        flags,
        pidfd: 0,
        child_tid: 0,
        parent_tid: 0,
        exit_signal: libc::SIGCHLD as u64,
        stack: 0,
        stack_size: 0,
        tls: 0,
        set_tid: 0,
        set_tid_size: 0,
        cgroup: cgroup_dirfd as u64,
    };
    // SAFETY: `args` has the exact `struct clone_args` layout. In the child (return 0),
    // `run_worker_child_setup` only makes async-signal-safe raw syscalls on data in `plan`
    // and never returns.
    let pid = unsafe { libc::syscall(SYS_CLONE3, &args as *const CloneArgs, mem::size_of::<CloneArgs>()) };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        // SAFETY: we are the cloned child; the function diverges.
        unsafe { run_worker_child_setup(plan, ipc_fd, input_fd, sync, err_wr_fd) };
    }
    Ok(pid as i32)
}

/// Apply the id mapping of `userns_fd` plus `nosuid`, `nodev` and `noexec` to a detached
/// mount, in one `mount_setattr` (gate 4 in `reviews/evidence/r10-gate.log`).
pub fn idmap_mount_locked_down(mnt_fd: RawFd, userns_fd: RawFd) -> io::Result<()> {
    mount_setattr_fd(
        mnt_fd,
        &MountAttr {
            attr_set: MOUNT_ATTR_IDMAP | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC,
            attr_clr: 0,
            propagation: 0,
            userns_fd: userns_fd as u64,
        },
    )
}

/// [`send_with_fds`] with one fd.
pub fn send_with_fd(sock: RawFd, bytes: &[u8], fd: RawFd) -> io::Result<()> {
    send_with_fds(sock, bytes, &[fd])
}

/// `sendmsg` `bytes` with `fds` (1 to 32) attached to the first byte as one `SCM_RIGHTS`
/// message.
pub fn send_with_fds(sock: RawFd, bytes: &[u8], fds: &[RawFd]) -> io::Result<()> {
    let mut cbuf = [0u8; 160];
    let len = mem::size_of_val(fds);
    let space = unsafe { libc::CMSG_SPACE(len as u32) } as usize;
    assert!(!fds.is_empty() && space <= cbuf.len());
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr() as *mut libc::c_void,
        iov_len: bytes.len(),
    };
    // SAFETY: `msg` points at the stack `iov` and `cbuf`, both alive for the call; the cmsg
    // macros stay within `space` bytes of `cbuf`.
    unsafe {
        let mut msg: libc::msghdr = mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = space as _;
        let cm = libc::CMSG_FIRSTHDR(&msg);
        (*cm).cmsg_level = libc::SOL_SOCKET;
        (*cm).cmsg_type = libc::SCM_RIGHTS;
        (*cm).cmsg_len = libc::CMSG_LEN(len as u32) as _;
        ptr::copy_nonoverlapping(fds.as_ptr().cast::<u8>(), libc::CMSG_DATA(cm), len);
        let mut sent = 0usize;
        while sent == 0 {
            let n = libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL);
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            sent = n as usize;
        }
        // The fds ride on the first byte; any rest is plain data.
        if sent < bytes.len() {
            let mut rest = &bytes[sent..];
            while !rest.is_empty() {
                let n = libc::send(sock, rest.as_ptr().cast::<libc::c_void>(), rest.len(), libc::MSG_NOSIGNAL);
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                rest = &rest[n as usize..];
            }
        }
    }
    Ok(())
}

/// `recvmsg` into `buf` with `MSG_CMSG_CLOEXEC`; returns the byte count and every
/// `SCM_RIGHTS` fd received (each now owned by the caller).
pub fn recv_with_fds(sock: RawFd, buf: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
    let mut cbuf = [0u8; 256];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: buf.len(),
    };
    // SAFETY: `msg` points at stack buffers alive for the call; cmsg traversal uses the
    // kernel-filled `msg_controllen`, and every fd read out is fresh and owned by us.
    unsafe {
        let mut msg: libc::msghdr = mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = cbuf.len() as _;
        let n = loop {
            let n = libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC);
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            break n as usize;
        };
        let mut fds = Vec::new();
        let mut cm = libc::CMSG_FIRSTHDR(&msg);
        while !cm.is_null() {
            if (*cm).cmsg_level == libc::SOL_SOCKET && (*cm).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(cm);
                let len = ((*cm).cmsg_len as usize).saturating_sub(data as usize - cm as usize);
                for i in 0..len / mem::size_of::<RawFd>() {
                    let mut fd: RawFd = -1;
                    ptr::copy_nonoverlapping(
                        data.add(i * mem::size_of::<RawFd>()),
                        (&mut fd as *mut RawFd).cast::<u8>(),
                        mem::size_of::<RawFd>(),
                    );
                    fds.push(OwnedFd::from_raw_fd(fd));
                }
            }
            cm = libc::CMSG_NXTHDR(&msg, cm);
        }
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "control message truncated"));
        }
        Ok((n, fds))
    }
}

/// Wait until `fd` is readable or `timeout` passes; `Ok(false)` on timeout. Signals do not end
/// the wait, and `fd` is looked at once even with a zero `timeout`.
pub fn poll_readable(fd: RawFd, timeout: Duration) -> io::Result<bool> {
    let start = std::time::Instant::now();
    loop {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let left = timeout.saturating_sub(start.elapsed());
        // Rounded up, so that a retry does not end the wait early.
        let ms = left.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as libc::c_int;
        // SAFETY: one valid `pollfd` for the duration of the call.
        let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
        if rc >= 0 {
            return Ok(rc > 0);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// `listen(fd, backlog)`, also on a socket that already listens.
pub fn set_backlog(fd: RawFd, backlog: i32) -> io::Result<()> {
    // SAFETY: `listen` takes no pointers.
    if unsafe { libc::listen(fd, backlog) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Set `O_NONBLOCK` with `fcntl` (std uses `ioctl(FIONBIO)`, which no worker filter allows).
pub fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fcntl` takes no pointers here.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Have the kernel drop this process's memory when it crashes. A core limit of 1 is the only one that
/// does so whether dumps go to a file or, as with `systemd-coredump`, to a program, which gets them
/// even at 0. (`PR_SET_DUMPABLE` would also bar this process from its children's namespaces, unless
/// it has `CAP_SYS_PTRACE`.) Whoever inherits the limit can raise it again, up to the hard one; that
/// changes only if it is 0, which takes `CAP_SYS_RESOURCE`.
pub fn refuse_core_dumps() -> io::Result<()> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid `rlimit` for both calls.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_CORE, &mut limit) != 0 {
            return Err(io::Error::last_os_error());
        }
        limit.rlim_cur = 1;
        limit.rlim_max = limit.rlim_max.max(1);
        if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// `pidfd_open(pid)`: readable once `pid` has exited. Call it only for an unreaped child.
pub fn pidfd_open(pid: i32) -> io::Result<OwnedFd> {
    // SAFETY: plain syscall; a non-negative return is a fresh `O_CLOEXEC` fd.
    unsafe {
        let fd = libc::syscall(libc::SYS_pidfd_open, pid, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(fd as RawFd))
    }
}

/// How a reaped child ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildExit {
    Exited(i32),
    Signaled(i32),
}

/// Reap `pid`: blocking, or with `nohang` returning `None` while it still runs.
pub fn wait_child(pid: i32, nohang: bool) -> io::Result<Option<ChildExit>> {
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: `waitpid` writes only into `status`.
        let rc = unsafe { libc::waitpid(pid, &mut status, if nohang { libc::WNOHANG } else { 0 }) };
        if rc == 0 {
            return Ok(None);
        }
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(Some(if libc::WIFSIGNALED(status) {
            ChildExit::Signaled(libc::WTERMSIG(status))
        } else {
            ChildExit::Exited(libc::WEXITSTATUS(status))
        }));
    }
}

/// `memfd_create(name, MFD_CLOEXEC | MFD_ALLOW_SEALING)`.
pub fn create_sealable_memfd(name: &std::ffi::CStr) -> io::Result<File> {
    // SAFETY: `name` is NUL-terminated; a non-negative return is a fresh fd.
    let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh fd owned by nobody else.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Seal a memfd against any further write, shrink, grow or seal change.
pub fn seal_memfd(file: &File) -> io::Result<()> {
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    // SAFETY: `fcntl` takes no pointers here.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Worker side: take ownership of the IPC socket (fd 3) and the input (fd 4) the launcher
/// placed there. Returns `None` the second time, so the fds are never owned twice.
pub fn adopt_worker_fds() -> Option<(File, File)> {
    use std::sync::atomic::{AtomicBool, Ordering};
    static TAKEN: AtomicBool = AtomicBool::new(false);
    if TAKEN.swap(true, Ordering::SeqCst) {
        return None;
    }
    // SAFETY: fds 3 and 4 were placed by `run_worker_child_setup` before `execve` and nothing
    // else in the worker owns them; `TAKEN` makes this happen at most once.
    Some(unsafe { (File::from_raw_fd(WORKER_IPC_FD), File::from_raw_fd(WORKER_INPUT_FD)) })
}

/// Worker side: with `die_with_parent_thread`, set `PDEATHSIG` again (exec may clear it); make
/// the process non-dumpable (exec resets that), then install `filter`. Call before reading any
/// input; the allowlist has no `prctl`, so this order is the only one that works.
pub fn worker_lockdown(filter: &[SockFilter], die_with_parent_thread: bool) -> io::Result<()> {
    // SAFETY: `prctl` takes no pointers here; `fprog` points at `filter`, alive for the call.
    unsafe {
        if die_with_parent_thread
            && libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
        {
            return Err(io::Error::last_os_error());
        }
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        let fprog = SockFprog {
            len: filter.len() as libc::c_ushort,
            filter: filter.as_ptr(),
        };
        if libc::syscall(SYS_SECCOMP, SECCOMP_SET_MODE_FILTER, 0 as libc::c_uint, &fprog as *const SockFprog) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Firecracker driver (R-012 design §4.4)
// ---------------------------------------------------------------------------

fn path_cstr(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

/// Mount a fresh tmpfs at `path` (`mode=0700`, `size=<size_mib>m`, `nosuid`; not `nodev`: the
/// jailer makes device nodes in it) and make it `MS_PRIVATE` right away, so nothing mounted
/// below it propagates into other mount namespaces.
pub fn mount_private_tmpfs(path: &Path, size_mib: u64) -> io::Result<()> {
    let c_path = path_cstr(path)?;
    let opts = CString::new(format!("mode=0700,size={size_mib}m")).expect("no NUL in tmpfs options");
    // SAFETY: every pointer is a NUL-terminated string that outlives the call.
    if unsafe {
        libc::mount(
            c"tmpfs".as_ptr(),
            c_path.as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NOSUID,
            opts.as_ptr().cast::<libc::c_void>(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: as above; a propagation change takes no source, type or data.
    if unsafe { libc::mount(ptr::null(), c_path.as_ptr(), ptr::null(), libc::MS_PRIVATE, ptr::null()) } != 0 {
        let err = io::Error::last_os_error();
        let _ = umount_nofollow(path);
        return Err(err);
    }
    Ok(())
}

/// Attach the detached mount `mnt_fd` at `target` (`move_mount`; a trailing symlink at
/// `target` is not followed).
pub fn attach_detached_mount(mnt_fd: RawFd, target: &Path) -> io::Result<()> {
    let c_target = path_cstr(target)?;
    // SAFETY: the empty source path with `MOVE_MOUNT_F_EMPTY_PATH` targets `mnt_fd`; `c_target`
    // is NUL-terminated and outlives the call.
    let rc = unsafe {
        libc::syscall(
            SYS_MOVE_MOUNT,
            mnt_fd,
            c"".as_ptr(),
            libc::AT_FDCWD,
            c_target.as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Create an empty network namespace and bind its nsfs file onto `target` (an existing empty
/// file). The namespace is made by a single-threaded `clone3(CLONE_NEWNET)` child, never by
/// `unshare` on a thread of this multi-threaded process; the child only binds and exits.
pub fn bind_new_netns(target: &Path) -> io::Result<()> {
    let c_target = path_cstr(target)?;
    let args = CloneArgs {
        flags: u64::from(CLONE_NEWNET),
        pidfd: 0,
        child_tid: 0,
        parent_tid: 0,
        exit_signal: libc::SIGCHLD as u64,
        stack: 0,
        stack_size: 0,
        tls: 0,
        set_tid: 0,
        set_tid_size: 0,
        cgroup: 0,
    };
    // SAFETY: `args` has the exact `struct clone_args` layout. The child makes one `mount` on
    // strings allocated before the clone and `_exit`s; nothing else runs there.
    let pid = unsafe { libc::syscall(SYS_CLONE3, &args as *const CloneArgs, mem::size_of::<CloneArgs>()) };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        // SAFETY: see above; `_exit` never returns.
        unsafe {
            let rc = libc::mount(
                c"/proc/self/ns/net".as_ptr(),
                c_target.as_ptr(),
                ptr::null(),
                libc::MS_BIND,
                ptr::null(),
            );
            libc::_exit(if rc == 0 { 0 } else { raw_errno() & 0xff });
        }
    }
    match wait_child(pid as i32, false)? {
        Some(ChildExit::Exited(0)) => Ok(()),
        Some(ChildExit::Exited(errno)) => Err(io::Error::from_raw_os_error(errno)),
        other => Err(io::Error::other(format!("netns child ended with {other:?}"))),
    }
}

/// Bytes available to an unprivileged writer on the filesystem holding `path` (`statvfs`).
pub fn statvfs_available(path: &Path) -> io::Result<u64> {
    let c_path = path_cstr(path)?;
    // SAFETY: `st` is a plain C struct the call fills in; `c_path` outlives the call.
    let mut st: libc::statvfs = unsafe { mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st.f_bavail.saturating_mul(st.f_frsize))
}

/// A program to `execve` as is, prepared before `clone3`.
pub struct ExecPlan {
    exec_path: CString,
    _argv_storage: Vec<CString>,
    argv_ptrs: Vec<*const libc::c_char>,
    envp_ptrs: Vec<*const libc::c_char>,
}

// SAFETY: the raw pointers point into `_argv_storage`, owned by the plan and never mutated.
unsafe impl Send for ExecPlan {}

impl ExecPlan {
    /// `argv[0]` is `exec`; the environment is empty.
    pub fn new(exec: &Path, args: &[String]) -> io::Result<Self> {
        let exec_path = path_cstr(exec)?;
        let mut argv_storage = vec![exec_path.clone()];
        for a in args {
            argv_storage.push(CString::new(a.as_str()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?);
        }
        let mut argv_ptrs: Vec<*const libc::c_char> = argv_storage.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(ptr::null());
        Ok(Self {
            exec_path,
            _argv_storage: argv_storage,
            argv_ptrs,
            envp_ptrs: vec![ptr::null()],
        })
    }
}

/// Start `plan` with `clone3(CLONE_INTO_CGROUP)` so it is born inside the cgroup `cgroup_dirfd`
/// refers to. Its fds 0..=2 are `null_fd`; every other fd closes on `execve`; `SIGPIPE` is back
/// to its default. A failure before `execve` is reported as `(stage, errno)` on `err_wr_fd`
/// (close-on-exec, so EOF means the program runs). Returns the child's pid.
pub fn spawn_exec_in_cgroup(
    plan: &ExecPlan,
    cgroup_dirfd: RawFd,
    null_fd: RawFd,
    err_wr_fd: RawFd,
) -> io::Result<i32> {
    let args = CloneArgs {
        flags: CLONE_INTO_CGROUP,
        pidfd: 0,
        child_tid: 0,
        parent_tid: 0,
        exit_signal: libc::SIGCHLD as u64,
        stack: 0,
        stack_size: 0,
        tls: 0,
        set_tid: 0,
        set_tid_size: 0,
        cgroup: cgroup_dirfd as u64,
    };
    // SAFETY: `args` has the exact `struct clone_args` layout. The child only makes
    // async-signal-safe syscalls on data prepared in `plan` and never returns.
    let pid = unsafe { libc::syscall(SYS_CLONE3, &args as *const CloneArgs, mem::size_of::<CloneArgs>()) };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        // SAFETY: we are the cloned child; every call is async-signal-safe and the block
        // diverges through `execve` or `fail_child`.
        unsafe {
            let err_hi = libc::fcntl(err_wr_fd, libc::F_DUPFD_CLOEXEC, 16);
            if err_hi < 0 {
                fail_child(err_wr_fd, ChildStage::DupControlFd, raw_errno());
            }
            let null_hi = libc::fcntl(null_fd, libc::F_DUPFD_CLOEXEC, 16);
            if null_hi < 0 {
                fail_child(err_hi, ChildStage::DupControlFd, raw_errno());
            }
            for target in 0..=2 {
                let rc = child_place_fd(null_hi, target);
                if rc != 0 {
                    fail_child(err_hi, ChildStage::DupControlFd, rc);
                }
            }
            if libc::syscall(SYS_CLOSE_RANGE, 3 as libc::c_uint, u32::MAX as libc::c_uint, CLOSE_RANGE_CLOEXEC) != 0 {
                fail_child(err_hi, ChildStage::CloseRange, raw_errno());
            }
            // Rust ignores `SIGPIPE`; an ignored disposition would survive `execve`.
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            let mut empty: libc::sigset_t = mem::zeroed();
            libc::sigemptyset(&mut empty);
            libc::sigprocmask(libc::SIG_SETMASK, &empty, ptr::null_mut());
            libc::execve(plan.exec_path.as_ptr(), plan.argv_ptrs.as_ptr(), plan.envp_ptrs.as_ptr());
            fail_child(err_hi, ChildStage::ExecGuest, raw_errno());
        }
    }
    Ok(pid as i32)
}

/// What a Volatile helper child does (R-016 design §四 steps 4 and 6, §七).
#[derive(Debug, Clone, Copy)]
enum VolatileOp {
    /// `fallocate(fd, 0, 0, len)` on each fd.
    Reserve([RawFd; 2]),
    /// Copy exactly `len` bytes from offset 0 of `src` to offset 0 of `dst`; with
    /// `copy_file_range` false only by `pread`/`pwrite`.
    Copy {
        src: RawFd,
        dst: RawFd,
        copy_file_range: bool,
    },
}

/// Reserve `len` bytes in each of `files` (`fallocate(fd, 0, 0, len)`) from a short-lived
/// child born in the cgroup `cgroup_dirfd` refers to, so the tmpfs pages are charged to that
/// cgroup, not to `agentd` or a World (R-016 design §四 step 4, §七). `ENOSPC` is returned as
/// is; a file reserved before a failure keeps its pages until the caller truncates it.
pub fn volatile_reserve(cgroup_dirfd: &impl AsRawFd, files: [&File; 2], len: u64) -> io::Result<()> {
    run_volatile_child(
        cgroup_dirfd.as_raw_fd(),
        VolatileOp::Reserve([files[0].as_raw_fd(), files[1].as_raw_fd()]),
        len,
    )
}

/// Copy exactly `len` bytes from offset 0 of `src` to offset 0 of `dst` (the fds' own
/// offsets are not used) from a child as [`volatile_reserve`] makes, by `copy_file_range`,
/// falling back to `pread`/`pwrite` where the kernel refuses it (R-016 design §四 step 6).
/// A source that ends before `len` bytes fails with `EIO`.
pub fn volatile_copy(cgroup_dirfd: &impl AsRawFd, src: &File, dst: &File, len: u64) -> io::Result<()> {
    run_volatile_child(
        cgroup_dirfd.as_raw_fd(),
        VolatileOp::Copy {
            src: src.as_raw_fd(),
            dst: dst.as_raw_fd(),
            copy_file_range: true,
        },
        len,
    )
}

/// The ranges `close_range` gets in a child: every fd except those in `kept`, as closed
/// ranges `first..=last` with `first <= last`, from fd 0 (R-016 design §七, R-016 P2 C7.2).
fn close_ranges_around(kept: &[RawFd]) -> Vec<(libc::c_uint, libc::c_uint)> {
    let mut kept: Vec<_> = kept.iter().map(|fd| *fd as libc::c_uint).collect();
    kept.sort_unstable();
    let mut out = Vec::with_capacity(kept.len() + 1);
    let mut next = 0;
    for fd in kept {
        if next < fd {
            out.push((next, fd - 1));
        }
        next = fd + 1;
    }
    out.push((next, libc::c_uint::MAX));
    out
}

/// Run `op` in a child made by `clone3(CLONE_INTO_CGROUP)` into `cgroup_dirfd` and reap it.
/// The child never `execve`s, so it is created and waited for on this one thread: its
/// `PR_SET_PDEATHSIG` fires when the creating thread exits (R-016 design §七).
fn run_volatile_child(cgroup_dirfd: RawFd, op: VolatileOp, len: u64) -> io::Result<()> {
    let len = libc::off_t::try_from(len).map_err(|_| io::Error::from_raw_os_error(libc::EFBIG))?;
    let kept = match op {
        VolatileOp::Reserve(fds) => fds,
        VolatileOp::Copy { src, dst, .. } => [src, dst],
    };
    let ranges = close_ranges_around(&kept);
    let parent = std::process::id() as libc::pid_t;
    let args = CloneArgs {
        flags: CLONE_INTO_CGROUP,
        pidfd: 0,
        child_tid: 0,
        parent_tid: 0,
        exit_signal: libc::SIGCHLD as u64,
        stack: 0,
        stack_size: 0,
        tls: 0,
        set_tid: 0,
        set_tid_size: 0,
        cgroup: cgroup_dirfd as u64,
    };
    // SAFETY: `args` has the exact `struct clone_args` layout. The child runs only
    // `volatile_child`, which makes async-signal-safe raw syscalls and never returns.
    let pid = unsafe { libc::syscall(SYS_CLONE3, &args as *const CloneArgs, mem::size_of::<CloneArgs>()) };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        // SAFETY: we are the cloned child; see `volatile_child`.
        unsafe { volatile_child(parent, &ranges, op, len) }
    }
    match wait_child(pid as i32, false)? {
        Some(ChildExit::Exited(0)) => Ok(()),
        Some(ChildExit::Exited(errno)) => Err(io::Error::from_raw_os_error(errno)),
        other => Err(io::Error::other(format!("the Volatile helper ended with {other:?}"))),
    }
}

/// End the child with `_exit(code)` (`exit_group`).
unsafe fn child_exit(code: libc::c_int) -> ! {
    // SAFETY: `_exit` is async-signal-safe and never returns.
    unsafe { libc::_exit(code & 0xff) }
}

/// The Volatile helper child (R-016 design §七): only raw async-signal-safe syscalls on stack
/// data, no heap, no locks, no panics; its exit status is 0 or an errno. It dies with its
/// creator, keeps only the fds `op` names, then does `op`.
#[inline(never)]
unsafe fn volatile_child(
    parent: libc::pid_t,
    close: &[(libc::c_uint, libc::c_uint)],
    op: VolatileOp,
    len: libc::off_t,
) -> ! {
    // SAFETY: raw syscalls on values prepared before `clone3`.
    unsafe {
        if libc::syscall(libc::SYS_prctl, libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
            child_exit(raw_errno());
        }
        // `agentd` may have died between `clone3` and `prctl`.
        if libc::syscall(libc::SYS_getppid) as libc::pid_t != parent {
            child_exit(libc::ESRCH);
        }
        // Flags 0: closed now. The child never `execve`s, so `O_CLOEXEC` would not close the
        // host and pool locks it inherited.
        for &(first, last) in close {
            if libc::syscall(SYS_CLOSE_RANGE, first, last, 0 as libc::c_uint) != 0 {
                child_exit(raw_errno());
            }
        }
        let rc = match op {
            VolatileOp::Reserve(fds) => {
                let mut rc = 0;
                for fd in fds {
                    rc = loop {
                        if libc::syscall(libc::SYS_fallocate, fd, 0 as libc::c_int, 0 as libc::off_t, len) == 0 {
                            break 0;
                        }
                        let e = raw_errno();
                        if e != libc::EINTR {
                            break e;
                        }
                    };
                    if rc != 0 {
                        break;
                    }
                }
                rc
            }
            VolatileOp::Copy {
                src,
                dst,
                copy_file_range,
            } => child_copy(src, dst, len, copy_file_range),
        };
        child_exit(rc)
    }
}

/// Copy exactly `len` bytes at offset 0 from `src` to `dst`; 0 or an errno, `EIO` when `src`
/// ends early (R-016 P2 C7.1).
#[inline(never)]
unsafe fn child_copy(src: RawFd, dst: RawFd, len: libc::off_t, mut use_cfr: bool) -> libc::c_int {
    let mut buf = [0u8; 64 * 1024];
    let mut off: libc::off_t = 0;
    // SAFETY: raw syscalls on the kept fds, the stack buffer and stack offsets.
    unsafe {
        while off < len {
            let want = (len - off).min(1 << 30) as usize;
            if use_cfr {
                let mut off_in: libc::loff_t = off;
                let mut off_out: libc::loff_t = off;
                let n = libc::syscall(
                    libc::SYS_copy_file_range,
                    src,
                    &mut off_in as *mut libc::loff_t,
                    dst,
                    &mut off_out as *mut libc::loff_t,
                    want,
                    0 as libc::c_uint,
                );
                if n > 0 {
                    off += n as libc::off_t;
                    continue;
                }
                if n == 0 {
                    return libc::EIO;
                }
                match raw_errno() {
                    libc::EINTR => {}
                    libc::EXDEV | libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP => use_cfr = false,
                    e => return e,
                }
                continue;
            }
            let chunk = want.min(buf.len());
            let n = libc::syscall(libc::SYS_pread64, src, buf.as_mut_ptr(), chunk, off);
            if n == 0 {
                return libc::EIO;
            }
            if n < 0 {
                match raw_errno() {
                    libc::EINTR => continue,
                    e => return e,
                }
            }
            let n = n as usize;
            let mut done = 0;
            while done < n {
                let w = libc::syscall(
                    libc::SYS_pwrite64,
                    dst,
                    buf.as_ptr().add(done),
                    n - done,
                    off + done as libc::off_t,
                );
                if w < 0 {
                    match raw_errno() {
                        libc::EINTR => continue,
                        e => return e,
                    }
                }
                if w == 0 {
                    return libc::EIO;
                }
                done += w as usize;
            }
            off += n as libc::off_t;
        }
    }
    0
}

// ---- The network of a World (R-030 design, section 5; R-040 design, section 3) ----

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const TUNSETPERSIST: libc::c_ulong = 0x4004_54cb;
const TUNSETOWNER: libc::c_ulong = 0x4004_54cc;
const SIOCSIFADDR: libc::c_ulong = 0x8916;
const SIOCSIFNETMASK: libc::c_ulong = 0x891c;
const SIOCSIFHWADDR: libc::c_ulong = 0x8924;

/// Move the calling thread, and only it, into a new network namespace for good, and bind that
/// onto `target` (an existing empty file). The thread must not do anything else afterwards; see
/// [`bind_new_netns`] for a namespace nothing has to be done in.
pub fn move_to_new_netns(target: &Path) -> io::Result<()> {
    let target = path_cstr(target)?;
    // SAFETY: `unshare` takes no pointers, and which namespace a thread is in is no matter of
    // memory safety; `mount` gets NUL-terminated strings that outlive the call.
    let rc = unsafe {
        match libc::unshare(libc::CLONE_NEWNET) {
            0 => libc::mount(
                c"/proc/thread-self/ns/net".as_ptr(),
                target.as_ptr(),
                ptr::null(),
                libc::MS_BIND,
                ptr::null(),
            ),
            rc => rc,
        }
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Move the calling thread, and only it, into a new mount namespace for good. Nobody else sees what
/// it mounts there, and that goes when the thread ends.
pub fn move_to_new_mount_namespace() -> io::Result<()> {
    // SAFETY: `unshare` takes no pointers, and which namespace a thread is in is no matter of
    // memory safety; `mount` gets a NUL-terminated string that outlives the call.
    let rc = unsafe {
        match libc::unshare(libc::CLONE_NEWNS) {
            0 => libc::mount(
                ptr::null(),
                c"/".as_ptr(),
                ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                ptr::null(),
            ),
            rc => rc,
        }
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Mount an overlay without an upper layer at `path`.
pub fn mount_overlay_readonly(path: &Path, options: &str) -> io::Result<()> {
    let path = path_cstr(path)?;
    let options = CString::new(options)?;
    // SAFETY: every pointer is a NUL-terminated string that outlives the call.
    let rc = unsafe {
        libc::mount(
            c"overlay".as_ptr(),
            path.as_ptr(),
            c"overlay".as_ptr(),
            libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            options.as_ptr().cast::<libc::c_void>(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Move the calling thread, and only it, into the network namespace `netns` for good.
pub fn enter_netns(netns: &File) -> io::Result<()> {
    // SAFETY: `netns` is open, and which namespace a thread is in is no matter of memory safety.
    if unsafe { libc::setns(netns.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Bring up `lo` in the calling thread's network namespace and give it `addrs` next to
/// `127.0.0.1`.
pub fn add_loopback_addresses(addrs: &[std::net::Ipv4Addr]) -> io::Result<()> {
    // First, because the kernel adds `127.0.0.1` only to an interface that has no address.
    // SAFETY: it only makes system calls on data of its own.
    let rc = unsafe { child_raise_loopback() };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }
    // Each with a label of its own; as `lo` it would replace `127.0.0.1`.
    for (i, addr) in addrs.iter().enumerate() {
        set_address(&format!("lo:{i}"), *addr, std::net::Ipv4Addr::BROADCAST)?;
    }
    Ok(())
}

/// Give the interface `name` in the calling thread's network namespace an address.
fn set_address(
    name: &str,
    addr: std::net::Ipv4Addr,
    netmask: std::net::Ipv4Addr,
) -> io::Result<()> {
    for (op, a) in [(SIOCSIFADDR, addr), (SIOCSIFNETMASK, netmask)] {
        let mut ifr = named_ifreq(name)?;
        ifr.ifr_ifru.ifru_addr = ipv4_sockaddr(a);
        set_interface(op, &ifr)?;
    }
    Ok(())
}

/// Change an interface in the calling thread's network namespace.
fn set_interface(op: libc::c_ulong, ifr: &libc::ifreq) -> io::Result<()> {
    // Any socket of the namespace does.
    let sock = std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))?;
    // SAFETY: `sock` is open and `ifr` a valid `ifreq` with the member `op` reads.
    if unsafe { libc::ioctl(sock.as_raw_fd(), op as _, ptr::from_ref(ifr)) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Open the tap `name` in the calling thread's network namespace; it is made if it is not there.
pub(crate) fn open_tap(name: &str) -> io::Result<std::fs::File> {
    let mut ifr = named_ifreq(name)?;
    ifr.ifr_ifru.ifru_flags =
        (libc::IFF_TAP | libc::IFF_NO_PI | libc::IFF_VNET_HDR) as libc::c_short;
    let tun = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")?;
    // SAFETY: `tun` is open and `ifr` a valid `ifreq`.
    if unsafe { libc::ioctl(tun.as_raw_fd(), TUNSETIFF as _, &mut ifr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(tun)
}

fn named_ifreq(name: &str) -> io::Result<libc::ifreq> {
    // SAFETY: `ifreq` is a plain C struct; all zeroes is valid.
    let mut ifr: libc::ifreq = unsafe { mem::zeroed() };
    // The last byte stays zero.
    if name.len() >= ifr.ifr_name.len() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for (to, from) in ifr.ifr_name.iter_mut().zip(name.bytes()) {
        *to = from as libc::c_char;
    }
    Ok(ifr)
}

/// Create the tap `name` in the calling thread's network namespace, let the uid `owner` open it,
/// and bring it up with `mac` and `addr`. It stays until the namespace ends.
pub fn create_tap(
    name: &str,
    owner: u32,
    mac: [u8; 6],
    addr: std::net::Ipv4Addr,
    netmask: std::net::Ipv4Addr,
) -> io::Result<()> {
    let named = named_ifreq(name)?;
    let check = |rc: libc::c_int| match rc {
        0.. => Ok(()),
        _ => Err(io::Error::last_os_error()),
    };

    let tun = open_tap(name)?;
    // SAFETY: `tun` is open, and both take a number.
    unsafe {
        check(libc::ioctl(
            tun.as_raw_fd(),
            TUNSETOWNER as _,
            libc::c_ulong::from(owner),
        ))?;
        check(libc::ioctl(
            tun.as_raw_fd(),
            TUNSETPERSIST as _,
            1 as libc::c_ulong,
        ))?;
    }

    let mut ifr = named;
    // SAFETY: a union member of plain integers.
    let hw = unsafe { &mut ifr.ifr_ifru.ifru_hwaddr };
    hw.sa_family = libc::ARPHRD_ETHER;
    for (to, from) in hw.sa_data.iter_mut().zip(mac) {
        *to = from as libc::c_char;
    }
    set_interface(SIOCSIFHWADDR, &ifr)?;
    set_address(name, addr, netmask)?;
    let mut ifr = named;
    ifr.ifr_ifru.ifru_flags = libc::IFF_UP as libc::c_short;
    set_interface(SIOCSIFFLAGS, &ifr)
}

fn ipv4_sockaddr(addr: std::net::Ipv4Addr) -> libc::sockaddr {
    let sin = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from(addr).to_be(),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: both are plain 16-byte C structs, the second being the general form of the first.
    unsafe { mem::transmute::<libc::sockaddr_in, libc::sockaddr>(sin) }
}

fn set_socket_option<T>(
    sock: RawFd,
    level: libc::c_int,
    option: libc::c_int,
    value: &T,
) -> io::Result<()> {
    // SAFETY: `value` is a live `T` and its size is given.
    let rc = unsafe {
        libc::setsockopt(
            sock,
            level,
            option,
            ptr::from_ref(value).cast(),
            mem::size_of::<T>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// An epoll instance.
pub fn epoll_create() -> io::Result<OwnedFd> {
    // SAFETY: no pointers are passed.
    let fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just created and nobody else has it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Put `fd` into `epoll`, to be told of nothing.
pub fn epoll_add(epoll: RawFd, fd: RawFd) -> io::Result<()> {
    let mut event = libc::epoll_event { events: 0, u64: 0 };
    // SAFETY: `event` is valid for the call, and the kernel checks both descriptors.
    if unsafe { libc::epoll_ctl(epoll, libc::EPOLL_CTL_ADD, fd, &mut event) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `SO_LINGER` of zero: closing the socket resets the connection and frees it at once. Accepted
/// connections inherit it from their listener.
pub fn discard_on_close(sock: RawFd) -> io::Result<()> {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    set_socket_option(sock, libc::SOL_SOCKET, libc::SO_LINGER, &linger)
}

/// `SO_RCVBUF` and `SO_SNDBUF`. Accepted connections inherit them from their listener.
pub fn set_socket_buffers(sock: RawFd, bytes: libc::c_int) -> io::Result<()> {
    set_socket_option(sock, libc::SOL_SOCKET, libc::SO_RCVBUF, &bytes)?;
    set_socket_option(sock, libc::SOL_SOCKET, libc::SO_SNDBUF, &bytes)
}

/// `SO_RCVBUF` and `SO_SNDBUF` beyond the host's limits for them, which needs `CAP_NET_ADMIN`.
/// Without it the limits apply. The kernel doubles both numbers and stops adjusting them.
pub fn fix_socket_buffers(sock: RawFd, receive: libc::c_int, send: libc::c_int) -> io::Result<()> {
    for (force, plain, bytes) in [
        (libc::SO_RCVBUFFORCE, libc::SO_RCVBUF, receive),
        (libc::SO_SNDBUFFORCE, libc::SO_SNDBUF, send),
    ] {
        set_socket_option(sock, libc::SOL_SOCKET, force, &bytes)
            .or_else(|_| set_socket_option(sock, libc::SOL_SOCKET, plain, &bytes))?;
    }
    Ok(())
}

/// `TCP_NODELAY`. Accepted connections inherit it from their listener.
pub fn set_nodelay(sock: RawFd) -> io::Result<()> {
    let on: libc::c_int = 1;
    set_socket_option(sock, libc::IPPROTO_TCP, libc::TCP_NODELAY, &on)
}

/// Have the kernel kill the child of `cmd` when the thread that spawns it ends, and so also when
/// this process does.
pub fn die_with_this_thread(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: the hook makes one async-signal-safe system call.
    unsafe {
        cmd.pre_exec(
            || match libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) {
                0 => Ok(()),
                _ => Err(io::Error::last_os_error()),
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::unix::fs::{FileExt, MetadataExt};

    use super::*;

    #[test]
    fn a_core_limit_of_zero_is_raised_to_the_one_that_refuses_dumps() {
        if current_euid_egid().0 != 0 {
            eprintln!("skipped: needs root to raise a hard limit");
            return;
        }
        // The soft and the hard limit of a program that began with `hard`.
        let limits_after = |hard: libc::rlim_t, may_raise: bool| {
            let mut cat = std::process::Command::new("cat");
            cat.arg("/proc/self/limits");
            // SAFETY: async-signal-safe calls only.
            unsafe {
                std::os::unix::process::CommandExt::pre_exec(&mut cat, move || {
                    let limit = libc::rlimit {
                        rlim_cur: 0,
                        rlim_max: hard,
                    };
                    if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0
                        || (!may_raise && libc::setresuid(65534, 65534, 65534) != 0)
                    {
                        return Err(io::Error::last_os_error());
                    }
                    match refuse_core_dumps() {
                        Ok(()) if may_raise => Ok(()),
                        Err(e) if !may_raise && e.raw_os_error() == Some(libc::EPERM) => Ok(()),
                        _ => Err(io::Error::from_raw_os_error(libc::EPROTO)),
                    }
                });
            }
            let out = String::from_utf8(cat.output().unwrap().stdout).unwrap();
            let line = out.lines().find(|l| l.starts_with("Max core file size"));
            let of = |n| line.unwrap().split_whitespace().nth(n).unwrap().to_owned();
            (of(4), of(5))
        };
        let is = |soft: &str, hard: &str| (soft.to_owned(), hard.to_owned());
        assert_eq!(limits_after(0, true), is("1", "1"));
        assert_eq!(limits_after(4096, true), is("1", "4096"));
        assert_eq!(
            limits_after(libc::RLIM_INFINITY, true),
            is("1", "unlimited")
        );
        // Said, not hidden: with 0 a program that takes dumps gets this one, too.
        assert_eq!(limits_after(0, false), is("0", "0"));
    }

    /// This process's own cgroup v2 directory, or `None` (with a note) where a test cannot
    /// `clone3(CLONE_INTO_CGROUP)` into it: not root or no cgroup v2.
    fn own_cgroup() -> Option<OwnedFd> {
        if current_euid_egid().0 != 0 {
            eprintln!("skipped: needs root for CLONE_INTO_CGROUP");
            return None;
        }
        let rel = std::fs::read_to_string("/proc/self/cgroup")
            .ok()?
            .lines()
            .find_map(|l| l.strip_prefix("0::").map(str::to_owned))?;
        let dir = Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
        match open_dir_nofollow_cloexec(&dir) {
            Ok(fd) => Some(fd),
            Err(e) => {
                eprintln!("skipped: no cgroup v2 directory {}: {e}", dir.display());
                None
            }
        }
    }

    #[test]
    fn poll_readable_waits_out_its_timeout_when_signals_interrupt_it() {
        extern "C" fn ignore(_: libc::c_int) {}
        let (rd, wr) = create_cloexec_pipe().unwrap();
        // SAFETY: the handler does nothing, and `poller` is not joined before the last signal.
        unsafe {
            let handler = ignore as extern "C" fn(libc::c_int);
            libc::signal(libc::SIGUSR1, handler as libc::sighandler_t);
            let poller = std::thread::spawn(move || {
                let start = std::time::Instant::now();
                let r = poll_readable(rd.as_raw_fd(), Duration::from_millis(600));
                (r.unwrap(), start.elapsed())
            });
            use std::os::unix::thread::JoinHandleExt;
            for _ in 0..5 {
                std::thread::sleep(Duration::from_millis(50));
                libc::pthread_kill(poller.as_pthread_t(), libc::SIGUSR1);
            }
            let (readable, waited) = poller.join().unwrap();
            assert!(!readable);
            assert!(waited >= Duration::from_millis(600), "{waited:?}");
        }
        drop(wr);
    }

    fn scratch(name: &str, bytes: &[u8]) -> (std::path::PathBuf, File) {
        let path = std::env::temp_dir().join(format!("vol-helper-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        f.write_all_at(bytes, 0).unwrap();
        (path, f)
    }

    #[test]
    fn the_child_keeps_exactly_its_two_fds() {
        let all = |kept: [RawFd; 2]| close_ranges_around(&kept);
        let max = libc::c_uint::MAX;
        assert_eq!(all([3, 4]), [(0, 2), (5, max)]);
        assert_eq!(all([4, 3]), [(0, 2), (5, max)]);
        assert_eq!(all([0, 7]), [(1, 6), (8, max)]);
        assert_eq!(all([5, 5]), [(0, 4), (6, max)]);
        assert_eq!(all([9, 4]), [(0, 3), (5, 8), (10, max)]);
        assert_eq!(all([0, 1]), [(2, max)]);
        assert_eq!(
            close_ranges_around(&[12, 0, 5, 1, 2, 6]),
            [(3, 4), (7, 11), (13, max)]
        );
    }

    #[test]
    fn reserve_allocates_both_files_in_the_cgroup() {
        let Some(cg) = own_cgroup() else { return };
        let len = 3 << 20;
        let (pa, a) = scratch("reserve-a", b"");
        let (pb, b) = scratch("reserve-b", b"");
        volatile_reserve(&cg, [&a, &b], len).unwrap();
        for f in [&a, &b] {
            let md = f.metadata().unwrap();
            assert_eq!(md.len(), len);
            assert!(md.blocks() * 512 >= len, "{} blocks", md.blocks());
        }
        for p in [pa, pb] {
            std::fs::remove_file(p).unwrap();
        }
    }

    #[test]
    fn copy_takes_exactly_len_bytes_from_offset_0_either_way() {
        let Some(cg) = own_cgroup() else { return };
        let len: usize = 200 * 1024 + 7;
        let data: Vec<u8> = (0..len + 4096).map(|i| (i % 251) as u8).collect();
        for cfr in [true, false] {
            let (ps, mut src) = scratch(&format!("copy-src-{cfr}"), &data);
            let (pd, dst) = scratch(&format!("copy-dst-{cfr}"), b"");
            dst.set_len(len as u64).unwrap();
            // The fds' own offsets are not used.
            std::io::Seek::seek(&mut src, std::io::SeekFrom::Start(100)).unwrap();
            let op = VolatileOp::Copy {
                src: src.as_raw_fd(),
                dst: dst.as_raw_fd(),
                copy_file_range: cfr,
            };
            run_volatile_child(cg.as_raw_fd(), op, len as u64).unwrap();
            assert_eq!(std::fs::read(&pd).unwrap(), data[..len], "copy_file_range {cfr}");
            for p in [ps, pd] {
                std::fs::remove_file(p).unwrap();
            }
        }
    }

    #[test]
    fn a_source_shorter_than_len_fails_with_eio_either_way() {
        let Some(cg) = own_cgroup() else { return };
        for cfr in [true, false] {
            let (ps, src) = scratch(&format!("short-src-{cfr}"), &[7u8; 1000]);
            let (pd, dst) = scratch(&format!("short-dst-{cfr}"), b"");
            let op = VolatileOp::Copy {
                src: src.as_raw_fd(),
                dst: dst.as_raw_fd(),
                copy_file_range: cfr,
            };
            let err = run_volatile_child(cg.as_raw_fd(), op, 4096).unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::EIO), "copy_file_range {cfr}: {err}");
            for p in [ps, pd] {
                std::fs::remove_file(p).unwrap();
            }
        }
    }

    #[test]
    fn read_to_end_within_stops_at_the_deadline_while_the_writer_stays_open() {
        let (rd, wr) = create_cloexec_pipe().unwrap();
        let start = std::time::Instant::now();
        let err = read_to_end_within(rd, Duration::from_millis(100)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(2));
        drop(wr);

        let (rd, wr) = create_cloexec_pipe().unwrap();
        File::from(wr).write_all(b"stage").unwrap();
        assert_eq!(read_to_end_within(rd, Duration::from_secs(5)).unwrap(), b"stage");
    }

    #[test]
    fn read_to_end_checked_ends_with_the_check_error_between_slices() {
        let (rd, wr) = create_cloexec_pipe().unwrap();
        let calls = std::cell::Cell::new(0u32);
        let check = || {
            calls.set(calls.get() + 1);
            if calls.get() > 3 {
                Err(io::Error::from(io::ErrorKind::ConnectionAborted))
            } else {
                Ok(())
            }
        };
        let err = read_to_end_checked(
            rd,
            Duration::from_secs(60),
            Some((Duration::from_millis(20), &check)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(calls.get(), 4, "checked once per slice");
        drop(wr);
    }
}
