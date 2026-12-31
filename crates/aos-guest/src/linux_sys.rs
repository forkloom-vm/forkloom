//! Minimal, isolated Linux syscall / ioctl wrappers for `aos-guest`.
//!
//! This is the ONLY module in `aos-guest` permitted to contain `unsafe` code,
//! and it is compiled exclusively on `target_os = "linux"`.

#![cfg(target_os = "linux")]
#![allow(unsafe_code)]

use std::collections::HashSet;
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::ptr;
use std::sync::{Mutex, OnceLock};

use crate::netlink_tcp::NETLINK_SOCK_DIAG;
use crate::protocol::RESEED_ENTROPY_LEN;

/// Linux `RNDADDENTROPY = _IOW('R', 0x03, int[2])` from `include/uapi/linux/random.h`.
const RNDADDENTROPY: libc::c_ulong = 0x4008_5203;

/// Linux `RNDRESEEDCRNG = _IO('R', 0x07)` from `include/uapi/linux/random.h`.
const RNDRESEEDCRNG: libc::c_ulong = 0x0000_5207;

/// Linux `AF_VSOCK` address family and `VMADDR_CID_ANY`.
const AF_VSOCK: libc::c_int = 40;
const VMADDR_CID_ANY: u32 = u32::MAX;

/// Linux `SIOCGIFFLAGS` / `SIOCSIFFLAGS` ioctls (`include/uapi/linux/sockios.h`).
const SIOCGIFFLAGS: libc::c_ulong = 0x8913;
const SIOCSIFFLAGS: libc::c_ulong = 0x8914;
const SIOCSIFADDR: libc::c_ulong = 0x8916;
const SIOCSIFNETMASK: libc::c_ulong = 0x891c;

#[repr(C)]
struct RandPoolInfo64 {
    entropy_count: libc::c_int,
    buf_size: libc::c_int,
    buf: [u8; RESEED_ENTROPY_LEN],
}

#[repr(C)]
struct SockAddrVm {
    svm_family: libc::sa_family_t,
    svm_reserved1: u16,
    svm_port: u32,
    svm_cid: u32,
    svm_flags: u8,
    svm_zero: [u8; 3],
}

// ---------------------------------------------------------------------------
// Race-free PID-1 Orphan Reaper Coordination
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ActiveChildren {
    /// Number of in-flight `Command::spawn()` / `Command::output()` calls whose
    /// child PID is not yet registered. While `> 0`, the PID-1 reaper pauses so
    /// it can never race between `fork()` and `pids.insert(pid)`.
    spawning_count: usize,
    /// Direct child PIDs owned by `std::process::Child::wait()` / `try_wait()`.
    pids: HashSet<i32>,
}

fn active_children() -> &'static Mutex<ActiveChildren> {
    static TRACKER: OnceLock<Mutex<ActiveChildren>> = OnceLock::new();
    TRACKER.get_or_init(|| Mutex::new(ActiveChildren::default()))
}

/// RAII guard held across `Command::spawn()` (or `Command::output()`) to prevent
/// the PID-1 orphan reaper from racing with a newly forked direct child.
pub struct ChildSpawnGuard {
    released: bool,
}

impl ChildSpawnGuard {
    /// Transition from an in-flight spawn to tracking a concrete direct child PID.
    pub fn register_pid(mut self, pid: u32) -> ActiveChildGuard {
        let pid_i32 = pid as i32;
        let mut guard = active_children()
            .lock()
            .expect("active_children mutex poisoned");
        guard.spawning_count = guard.spawning_count.saturating_sub(1);
        guard.pids.insert(pid_i32);
        self.released = true;
        ActiveChildGuard { pid: pid_i32 }
    }
}

impl Drop for ChildSpawnGuard {
    fn drop(&mut self) {
        if !self.released {
            let mut guard = active_children()
                .lock()
                .expect("active_children mutex poisoned");
            guard.spawning_count = guard.spawning_count.saturating_sub(1);
        }
    }
}

/// RAII guard keeping a direct child PID protected from the PID-1 orphan reaper
/// until AFTER `Child::wait()` / `try_wait()` has consumed its exit status.
pub struct ActiveChildGuard {
    pid: i32,
}

impl Drop for ActiveChildGuard {
    fn drop(&mut self) {
        let mut guard = active_children()
            .lock()
            .expect("active_children mutex poisoned");
        guard.pids.remove(&self.pid);
    }
}

/// Pause PID-1 orphan reaping while spawning a direct child process.
pub fn begin_child_spawn() -> ChildSpawnGuard {
    let mut guard = active_children()
        .lock()
        .expect("active_children mutex poisoned");
    guard.spawning_count += 1;
    ChildSpawnGuard { released: false }
}

/// Reap exited orphaned grandchildren without EVER stealing exit status from
/// active direct `Exec` / `pre_freeze_hook` / `ss` children.
///
/// Uses `waitid(P_ALL, 0, &mut siginfo, WEXITED | WNOHANG | WNOWAIT)` to peek
/// at a waitable zombie non-destructively while holding the `ActiveChildren` lock,
/// then reaps via `waitpid(pid, ..., WNOHANG)` ONLY if `pid` is not an active
/// direct child.
pub fn reap_orphans_nonblocking() -> usize {
    let mut reaped = 0usize;
    loop {
        let guard = active_children()
            .lock()
            .expect("active_children mutex poisoned");
        if guard.spawning_count > 0 {
            // A direct child is mid-spawn; wait for the next tick.
            break;
        }

        // SAFETY: `siginfo_t` is a POD C struct zero-initialized before passing to `waitid`.
        let mut info: libc::siginfo_t = unsafe { mem::zeroed() };
        // SAFETY: `waitid` with `WNOWAIT | WNOHANG` peeks at an exited child without
        // removing its zombie entry, writing only into our stack `info`.
        let rc = unsafe {
            libc::waitid(
                libc::P_ALL,
                0,
                &mut info as *mut libc::siginfo_t,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if rc != 0 {
            break;
        }

        // SAFETY: On Linux, when `waitid` succeeds with a waitable child, `si_pid()`
        // returns the child's PID (> 0), or 0 when no waitable child exists.
        let pid = unsafe { info.si_pid() };
        if pid <= 0 {
            break;
        }

        if guard.pids.contains(&pid) {
            // Owned by an active `Child::wait()`/`try_wait()`; do not touch it.
            break;
        }

        let mut status: libc::c_int = 0;
        // SAFETY: `pid > 0` is confirmed NOT in `guard.pids` while we hold `guard`;
        // reaping this specific orphan PID cannot race with any direct child.
        let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        drop(guard);

        if waited > 0 {
            reaped += 1;
        } else {
            break;
        }
    }
    reaped
}

// ---------------------------------------------------------------------------
// Core Syscalls & Ioctls
// ---------------------------------------------------------------------------

/// Flush all dirty pages and metadata for the filesystem hosting `file` via `syncfs(2)`.
pub fn syncfs_file(file: &File) -> io::Result<()> {
    let fd = file.as_raw_fd();
    // SAFETY: `fd` is a valid open file descriptor borrowed from `file`; `syncfs` takes
    // only an integer fd and performs no pointer dereferences.
    let rc = unsafe { libc::syncfs(fd) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Inject 64 bytes of host CSPRNG entropy into `/dev/urandom` via `RNDADDENTROPY`
/// (crediting 512 entropy bits) and force immediate CRNG reseed via `RNDRESEEDCRNG`.
///
/// Requires `CAP_SYS_ADMIN` (always held by PID-1 `aos-guest` inside Firecracker).
pub fn inject_entropy_and_reseed(entropy: &[u8; RESEED_ENTROPY_LEN]) -> io::Result<()> {
    let urandom = OpenOptions::new().write(true).open("/dev/urandom")?;
    let fd = urandom.as_raw_fd();

    let info = RandPoolInfo64 {
        entropy_count: (RESEED_ENTROPY_LEN * 8) as libc::c_int,
        buf_size: RESEED_ENTROPY_LEN as libc::c_int,
        buf: *entropy,
    };

    // SAFETY: `fd` is an open `/dev/urandom` descriptor and `&info` points to a properly
    // initialized `struct rand_pool_info` whose `buf_size` matches `info.buf.len()`.
    let add_rc = unsafe { libc::ioctl(fd, RNDADDENTROPY as _, &info as *const RandPoolInfo64) };
    if add_rc != 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `RNDRESEEDCRNG` is an `_IO` ioctl taking no pointer argument on `/dev/urandom`.
    let reseed_rc = unsafe { libc::ioctl(fd, RNDRESEEDCRNG as _, 0 as libc::c_ulong) };
    if reseed_rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Set kernel wall-clock time (`CLOCK_REALTIME`) via `clock_settime(2)`.
pub fn set_clock_realtime(secs: i64, nanos: u32) -> io::Result<()> {
    let ts = libc::timespec {
        tv_sec: secs as _,
        tv_nsec: nanos as libc::c_long,
    };
    // SAFETY: `&ts` is a valid initialized `libc::timespec` with `0 <= tv_nsec < 1_000_000_000`.
    let rc = unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts as *const libc::timespec) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Send `SIGKILL` to a specific positive PID (used as fallback if `cgroup.kill` is unavailable).
pub fn kill_pid_sigkill(pid: i32) -> io::Result<()> {
    if pid <= 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to SIGKILL protected pid {pid}"),
        ));
    }
    // SAFETY: `pid > 1` is validated above; `kill(2)` is signal-safe and takes no pointers.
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

/// Open and bind a `NETLINK_SOCK_DIAG` datagram socket for querying and destroying TCP sockets.
pub struct NetlinkSockDiag {
    fd: OwnedFd,
}

impl NetlinkSockDiag {
    pub fn open() -> io::Result<Self> {
        // SAFETY: `socket(2)` with constant valid parameters returns a fresh fd or -1.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_SOCK_DIAG,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a newly created valid fd owned exclusively by `OwnedFd`.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        // SAFETY: `sockaddr_nl` is a POD C struct.
        let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_pid = 0;
        addr.nl_groups = 0;

        // SAFETY: `fd` is valid and `addr` is a properly sized `sockaddr_nl`.
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
                mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(Self { fd })
    }

    pub fn send(&self, msg: &[u8]) -> io::Result<usize> {
        loop {
            // SAFETY: `fd` is valid and `msg` points to `msg.len()` readable bytes.
            let n = unsafe {
                libc::send(
                    self.fd.as_raw_fd(),
                    msg.as_ptr().cast::<libc::c_void>(),
                    msg.len(),
                    0,
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    pub fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            // SAFETY: `fd` is valid and `buf` points to `buf.len()` writable bytes.
            let n = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    0,
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }
}

/// Listening `AF_VSOCK` stream socket accepting host connections from Firecracker.
pub struct VsockListener {
    fd: OwnedFd,
}

impl VsockListener {
    pub fn bind(port: u32) -> io::Result<Self> {
        // SAFETY: `socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0)` creates a fresh fd or -1.
        let raw = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a newly created owned fd.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        let addr = SockAddrVm {
            svm_family: AF_VSOCK as libc::sa_family_t,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: VMADDR_CID_ANY,
            svm_flags: 0,
            svm_zero: [0; 3],
        };

        // SAFETY: `fd` is valid and `addr` has the exact layout of Linux `struct sockaddr_vm`.
        let bind_rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&addr as *const SockAddrVm).cast::<libc::sockaddr>(),
                mem::size_of::<SockAddrVm>() as libc::socklen_t,
            )
        };
        if bind_rc != 0 {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: `fd` is bound and valid.
        let listen_rc = unsafe { libc::listen(fd.as_raw_fd(), 16) };
        if listen_rc != 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(Self { fd })
    }

    /// Accept the next host vsock connection as a pair of `(reader, writer)` [`File`] handles.
    pub fn accept(&self) -> io::Result<(File, File)> {
        loop {
            // SAFETY: `accept4` with `SOCK_CLOEXEC` and null peer addr returns a valid cloexec fd or -1.
            let conn = unsafe {
                libc::accept4(
                    self.fd.as_raw_fd(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    libc::SOCK_CLOEXEC,
                )
            };
            if conn >= 0 {
                // SAFETY: `conn` is a freshly accepted fd owned exclusively by `reader`.
                let reader = unsafe { File::from_raw_fd(conn) };
                let writer = reader.try_clone()?;
                return Ok((reader, writer));
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }
}

/// Connect to vsock `port` of the host.
pub fn vsock_connect_host(port: u32) -> io::Result<OwnedFd> {
    // SAFETY: `socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0)` creates a fresh fd or -1.
    let raw = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly created owned fd.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let addr = SockAddrVm {
        svm_family: AF_VSOCK as libc::sa_family_t,
        svm_reserved1: 0,
        svm_port: port,
        svm_cid: libc::VMADDR_CID_HOST,
        svm_flags: 0,
        svm_zero: [0; 3],
    };
    // SAFETY: `fd` is valid and `addr` has the exact layout of Linux `struct sockaddr_vm`.
    let rc = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&addr as *const SockAddrVm).cast::<libc::sockaddr>(),
            mem::size_of::<SockAddrVm>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// Adopt an inherited `socketpair` file descriptor passed by `NamespaceDriver`.
///
/// Explicitly sets `FD_CLOEXEC` on `fd` before wrapping so untrusted `Exec` child
/// processes can never inherit the host control channel.
pub fn stream_from_inherited_fd(fd: RawFd) -> io::Result<(File, File)> {
    let reader = file_from_inherited_fd(fd)?;
    // `File::try_clone()` uses `F_DUPFD_CLOEXEC` on Unix so `writer` is also `FD_CLOEXEC`.
    let writer = reader.try_clone()?;
    Ok((reader, writer))
}

/// Make this process non-dumpable so same-uid workloads can neither write its memory nor reopen
/// its fds through `/proc`, whatever `kernel.yama.ptrace_scope` is. `execve` resets this.
pub fn set_non_dumpable() -> io::Result<()> {
    // SAFETY: `prctl(PR_SET_DUMPABLE)` takes no pointers.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Adopt an inherited file descriptor, setting `FD_CLOEXEC` so `Exec` children never see it.
pub fn file_from_inherited_fd(fd: RawFd) -> io::Result<File> {
    if fd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("negative inherited fd {fd}"),
        ));
    }
    // Validate the fd is actually open before taking ownership.
    // SAFETY: `fcntl(fd, F_GETFD)` checks fd validity without modifying state.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if (flags & libc::FD_CLOEXEC) == 0 {
        // SAFETY: `fd` is validated open; setting `FD_CLOEXEC` prevents leaking the
        // control channel to untrusted `Exec` children.
        let set_rc = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
        if set_rc < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    // SAFETY: `fd` is validated open, marked `FD_CLOEXEC`, and dedicated to this agent.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Bring up the loopback interface (`lo`) with `IFF_UP | IFF_RUNNING` during PID-1 init.
///
/// The Linux kernel leaves `lo` in `DOWN` state until userspace raises `IFF_UP`;
/// raising it causes `devinet`/`addrconf` to automatically attach `127.0.0.1/8` and `::1/128`.
pub fn bring_up_loopback() -> io::Result<()> {
    bring_up("lo", None)
}

/// Give `eth0` the address every world has (R-030 design, section 5) and raise it: no default
/// route, and no IPv6, which the host drops.
pub fn bring_up_eth0() -> io::Result<()> {
    match std::fs::write("/proc/sys/net/ipv6/conf/eth0/disable_ipv6", "1") {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mask = std::net::Ipv4Addr::new(255, 255, 255, 252);
    bring_up("eth0", Some((std::net::Ipv4Addr::new(198, 18, 0, 2), mask)))
}

/// Raise the interface `name`, after giving it an address and netmask if there are any.
fn bring_up(name: &str, addr: Option<(std::net::Ipv4Addr, std::net::Ipv4Addr)>) -> io::Result<()> {
    // SAFETY: `socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)` returns a fresh fd or -1.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly created owned fd.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    // SAFETY: `libc::ifreq` is a POD C struct zero-initialized before setting `ifr_name`.
    let mut ifr: libc::ifreq = unsafe { mem::zeroed() };
    // Shorter than the field, so the last byte stays zero.
    for (to, from) in ifr
        .ifr_name
        .iter_mut()
        .zip(name.bytes().take(libc::IFNAMSIZ - 1))
    {
        *to = from as libc::c_char;
    }

    if let Some((addr, mask)) = addr {
        for (op, a) in [(SIOCSIFADDR, addr), (SIOCSIFNETMASK, mask)] {
            let mut ifr = ifr;
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: 0,
                sin_addr: libc::in_addr {
                    s_addr: u32::from(a).to_be(),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: both are plain 16-byte C structs, the second being the general form of
            // the first.
            ifr.ifr_ifru.ifru_addr =
                unsafe { mem::transmute::<libc::sockaddr_in, libc::sockaddr>(sin) };
            // SAFETY: `fd` is a valid AF_INET socket and `ifr` holds the address `op` reads.
            if unsafe { libc::ioctl(fd.as_raw_fd(), op as _, &ifr as *const libc::ifreq) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }

    // SAFETY: `fd` is a valid AF_INET socket and `&mut ifr` is a properly aligned `ifreq`.
    if unsafe { libc::ioctl(fd.as_raw_fd(), SIOCGIFFLAGS as _, &mut ifr as *mut libc::ifreq) } != 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `SIOCGIFFLAGS` populated `ifr.ifr_ifru.ifru_flags` in the union.
    let already_up = unsafe { (ifr.ifr_ifru.ifru_flags & libc::IFF_UP as libc::c_short) != 0 };
    if already_up {
        return Ok(());
    }

    // SAFETY: `SIOCGIFFLAGS` populated `ifr.ifr_ifru.ifru_flags` in the union.
    unsafe {
        ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    }

    // SAFETY: `fd` is valid and `ifr` holds the updated `ifru_flags`.
    if unsafe { libc::ioctl(fd.as_raw_fd(), SIOCSIFFLAGS as _, &ifr as *const libc::ifreq) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Point the resolver at `127.0.0.1` by mounting a read-only file over `/etc/resolv.conf`; the
/// disk, and so every checkpoint and patch, keeps the original. Without the file there is nothing
/// to do: resolvers ask `127.0.0.1` then.
pub fn cover_resolv_conf() -> io::Result<()> {
    const TARGET: &str = "/etc/resolv.conf";
    // On devtmpfs, so in memory; unlinked below, the mount keeps it.
    const SOURCE: &str = "/dev/.aos-resolv.conf";
    // Follows links as resolvers do. The root was changed to the disk, so none leads out of it.
    match std::fs::metadata(TARGET) {
        Ok(m) if m.is_file() => {}
        Ok(_) => return Err(io::Error::other("not a regular file")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    }
    std::fs::write(SOURCE, "nameserver 127.0.0.1\n")?;
    let res = std::fs::set_permissions(SOURCE, std::os::unix::fs::PermissionsExt::from_mode(0o444))
        .and_then(|()| mount_raw(SOURCE, TARGET, None, libc::MS_BIND))
        .and_then(|()| {
            let flags = libc::MS_REMOUNT
                | libc::MS_BIND
                | libc::MS_RDONLY
                | libc::MS_NOSUID
                | libc::MS_NODEV
                | libc::MS_NOEXEC;
            mount_raw("none", TARGET, None, flags)
        });
    std::fs::remove_file(SOURCE)?;
    res
}

/// The PID-1 virtual filesystems, in mount order.
const PID1_MOUNTS: [(&str, &str, &str, libc::c_ulong); 4] = [
    ("proc", "/proc", "proc", libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC),
    ("sysfs", "/sys", "sysfs", libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC),
    ("devtmpfs", "/dev", "devtmpfs", libc::MS_NOSUID),
    (
        "cgroup2",
        "/sys/fs/cgroup",
        "cgroup2",
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
    ),
];

/// Best-effort PID-1 virtual filesystem mounts (`/proc`, `/sys`, `/dev`, `/sys/fs/cgroup`).
/// Namespace worlds only: the host has already mounted them there.
pub fn mount_pid1_filesystems() {
    for (src, target, fstype, flags) in PID1_MOUNTS {
        let _ = std::fs::create_dir_all(target);
        let (Ok(c_src), Ok(c_target), Ok(c_fstype)) = (
            CString::new(src),
            CString::new(target),
            CString::new(fstype),
        ) else {
            continue;
        };
        // SAFETY: All three CStrings are NUL-terminated and live for the duration of `mount(2)`.
        let _ = unsafe {
            libc::mount(
                c_src.as_ptr(),
                c_target.as_ptr(),
                c_fstype.as_ptr(),
                flags,
                ptr::null(),
            )
        };
    }
}

fn mount_raw(src: &str, target: &str, fstype: Option<&str>, flags: libc::c_ulong) -> io::Result<()> {
    mount_os(src, target, fstype, flags)
        .map_err(|e| io::Error::new(e.kind(), format!("mount {src} on {target}: {e}")))
}

/// `mount(2)`; the error is its errno, with no context.
fn mount_os(src: &str, target: &str, fstype: Option<&str>, flags: libc::c_ulong) -> io::Result<()> {
    let cstr = |s: &str| CString::new(s).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e));
    let (c_src, c_target) = (cstr(src)?, cstr(target)?);
    let c_fstype = fstype.map(cstr).transpose()?;
    // SAFETY: NUL-terminated strings that outlive the call; a null fstype is allowed.
    let rc = unsafe {
        libc::mount(
            c_src.as_ptr(),
            c_target.as_ptr(),
            c_fstype.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
            flags,
            ptr::null(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn path_cstr(p: &str) -> io::Result<CString> {
    CString::new(p).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

/// Switch from the initramfs to the ext4 root filesystem on `dev` (`--root-device`, R-012
/// design §4.4). The canonical `switch_root` order:
/// 1. devtmpfs on the initramfs `/dev` (for the device node), `dev` mounted on `/newroot`;
/// 2. the initramfs `/dev` unmounted, the initramfs `/init` (this binary; the running image is
///    unaffected) removed so the initramfs keeps no file content;
/// 3. `chdir /newroot`, `mount --move . /`, `chroot .`, `chdir /`;
/// 4. `/proc`, `/sys` and `/dev` made plain directories in the new root (missing ones created,
///    symlinks and non-directories replaced), then [`mount_pid1_filesystems_strict`].
///
/// The root is mounted without `nosuid`, `nodev` or `noexec`: it is an ordinary image whose
/// programs must run as usual (R-012 design §4.7). Any error is fatal to the caller (PID 1),
/// which ends the VM before the host's handshake.
pub fn switch_to_root_device(dev: &str) -> io::Result<()> {
    match mount_raw("devtmpfs", "/dev", Some("devtmpfs"), libc::MS_NOSUID) {
        Err(e) if e.raw_os_error() != Some(libc::EBUSY) => return Err(e),
        _ => {}
    }
    let _ = std::fs::create_dir("/newroot");
    // virtio-blk probes synchronously before init runs, but allow the node a moment.
    let mut tries = 0;
    loop {
        match mount_raw(dev, "/newroot", Some("ext4"), 0) {
            Ok(()) => break,
            Err(e) if e.kind() == io::ErrorKind::NotFound && tries < 100 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) => return Err(e),
        }
    }
    let dev_c = path_cstr("/dev")?;
    // SAFETY: NUL-terminated path; nothing of ours is open on the initramfs devtmpfs.
    if unsafe { libc::umount2(dev_c.as_ptr(), 0) } != 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(e.kind(), format!("umount initramfs /dev: {e}")));
    }
    match std::fs::remove_file("/init") {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    std::env::set_current_dir("/newroot")?;
    mount_raw(".", "/", None, libc::MS_MOVE)?;
    let dot = path_cstr(".")?;
    // SAFETY: NUL-terminated path.
    if unsafe { libc::chroot(dot.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    std::env::set_current_dir("/")?;
    for dir in ["/proc", "/sys", "/dev"] {
        prepare_mountpoint(dir)?;
    }
    mount_pid1_filesystems_strict()
}

/// Make `path` an empty-or-existing directory to mount on: create it when missing, replace a
/// symlink or non-directory with a fresh `0755` directory, keep a directory as is. Only this
/// world's disk is touched, before any workload runs.
fn prepare_mountpoint(path: &str) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_dir() => return Ok(()),
        Ok(_) => std::fs::remove_file(path)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    std::fs::create_dir(path)?;
    std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o755))
}

/// [`mount_pid1_filesystems`], failing on the first mount that does not succeed.
pub fn mount_pid1_filesystems_strict() -> io::Result<()> {
    for (src, target, fstype, flags) in PID1_MOUNTS {
        mount_raw(src, target, Some(fstype), flags)?;
    }
    Ok(())
}

/// Make sure fds 0..=2 are open, filling any closed one with `/dev/null`, so later opens (the
/// vsock listener, device files) never land on them and get stderr written into them.
pub fn ensure_std_fds_open() -> io::Result<()> {
    for fd in 0..=2 {
        // SAFETY: `fcntl(F_GETFD)` only inspects the descriptor table.
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0 {
            continue;
        }
        let null = OpenOptions::new().read(true).write(true).open("/dev/null")?;
        let raw = null.as_raw_fd();
        if raw == fd {
            // The lowest free number is the one we need; keep it open.
            mem::forget(null);
        } else {
            // SAFETY: both are valid descriptors; `dup2` takes no pointers.
            if unsafe { libc::dup2(raw, fd) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

/// Attach a `pre_exec` hook moving the forked child into the cgroup whose `cgroup.procs` the
/// host opened as `procs_fd`; `procs_fd` must stay open until the command has been spawned.
pub fn attach_child_to_cgroup_fd(cmd: &mut Command, procs_fd: RawFd) {
    // SAFETY: The closure runs between `fork` and `exec` and only invokes the async-signal-safe
    // `pwrite` syscall with a static payload. `pwrite` leaves the offset shared with aos-guest
    // alone.
    unsafe {
        cmd.pre_exec(move || write_all_at_start(procs_fd, b"0\n"));
    }
}

/// Value the workload gets in `/proc/self/oom_score_adj`, so a world-wide OOM picks it before
/// aos-guest (whose death ends the world) even when its own RSS is small.
const WORKLOAD_OOM_SCORE_ADJ: &[u8] = b"500\n";

/// Attach a `pre_exec` hook raising the child's `oom_score_adj` to [`WORKLOAD_OOM_SCORE_ADJ`].
/// Without `CAP_SYS_RESOURCE` the child cannot go below the floor (`oom_score_adj_min`) it
/// inherits through aos-guest from whoever last set the score with that capability, e.g.
/// systemd's `OOMScoreAdjust=`. A floor above 500 makes 500 fail with `EACCES`; the child then
/// takes the maximum, 1000, which still ranks it above aos-guest.
pub fn prefer_child_for_oom_kill(cmd: &mut Command) {
    // SAFETY: The closure runs between `fork` and `exec` and invokes only async-signal-safe
    // syscalls (`open`, `pwrite`, `close`) on a static path and payloads.
    unsafe {
        cmd.pre_exec(|| {
            let fd = libc::open(
                c"/proc/self/oom_score_adj".as_ptr(),
                libc::O_WRONLY | libc::O_CLOEXEC,
            );
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut res = write_all_at_start(fd, WORKLOAD_OOM_SCORE_ADJ);
            if matches!(&res, Err(e) if e.raw_os_error() == Some(libc::EACCES)) {
                res = write_all_at_start(fd, b"1000\n");
            }
            libc::close(fd);
            res
        });
    }
}

/// `pwrite(fd, payload, 0)` until it is complete, retrying `EINTR`. Async-signal-safe.
fn write_all_at_start(fd: RawFd, payload: &[u8]) -> io::Result<()> {
    loop {
        // SAFETY: `payload` is a valid slice for the duration of the call.
        let written = unsafe {
            libc::pwrite(fd, payload.as_ptr().cast::<libc::c_void>(), payload.len(), 0)
        };
        if written < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if written as usize != payload.len() {
            // `io::Error::new` would allocate, which is not safe after `fork`.
            return Err(io::ErrorKind::WriteZero.into());
        }
        return Ok(());
    }
}

/// Attach a `pre_exec` hook placing the forked child into `<sub_cgroup>/cgroup.procs`
/// before `execve` runs so the entire process tree is contained from its first instruction.
pub fn attach_child_to_cgroup(cmd: &mut Command, cgroup_procs_path: PathBuf) -> io::Result<()> {
    let c_path = CString::new(cgroup_procs_path.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "cgroup.procs path contains NUL byte",
        )
    })?;

    // SAFETY: The closure runs between `fork` and `exec` and invokes only async-signal-safe
    // syscalls (`open`, `pwrite`, `close`) with pre-allocated `c_path` and a static byte slice.
    unsafe {
        cmd.pre_exec(move || {
            let fd = libc::open(c_path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let res = write_all_at_start(fd, b"0\n");
            libc::close(fd);
            res
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Inspector mode (`--inspect`, R-020 design §五)
// ---------------------------------------------------------------------------------------------

/// Mount points of the base and target disks in an Inspector VM.
pub const INSPECT_BASE_MOUNT: &str = "/inspect/base";
/// See [`INSPECT_BASE_MOUNT`].
pub const INSPECT_TARGET_MOUNT: &str = "/inspect/target";

/// Inspector PID-1 setup: create `/proc`, `/sys` and the two mount points, then mount `proc`,
/// `sysfs` and `devtmpfs` (no cgroup2), failing on the first error. `devtmpfs` already on
/// `/dev` is fine.
pub fn mount_inspect_filesystems() -> io::Result<()> {
    for dir in [
        "/proc",
        "/sys",
        "/dev",
        INSPECT_BASE_MOUNT,
        INSPECT_TARGET_MOUNT,
    ] {
        std::fs::create_dir_all(dir)?;
    }
    for (src, target, fstype, flags) in &PID1_MOUNTS[..3] {
        match mount_raw(src, target, Some(fstype), *flags) {
            Err(e) if *fstype == "devtmpfs" && e.raw_os_error() == Some(libc::EBUSY) => {}
            r => r?,
        }
    }
    Ok(())
}

/// Mount the ext4 filesystem on block device `dev` at `target` read-only, `nosuid`, `nodev`,
/// `noexec`. The device itself is writable, so the kernel replays the journal. Retries briefly
/// while the device node is missing. The error keeps the `mount(2)` errno.
pub fn mount_ext4_readonly(dev: &str, target: &str) -> io::Result<()> {
    let flags = libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    let mut tries = 0;
    loop {
        match mount_os(dev, target, Some("ext4"), flags) {
            Err(e) if e.kind() == io::ErrorKind::NotFound && tries < 100 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            r => return r,
        }
    }
}

const SYS_OPENAT2: libc::c_long = 437;
pub const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
pub const RESOLVE_BENEATH: u64 = 0x08;

/// Linux `struct open_how`.
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// Open a directory itself (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`).
pub fn open_dir_nofollow(path: &std::path::Path) -> io::Result<OwnedFd> {
    let c = CString::new(path.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: `c` is NUL-terminated; returns a new fd or -1.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel just returned this new fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// `openat2(dirfd, rel, flags | O_NOFOLLOW | O_CLOEXEC, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
/// RESOLVE_NO_MAGICLINKS)`: no component of `rel` may be a symlink or leave `dirfd`.
pub fn openat2_beneath(dirfd: &OwnedFd, rel: &str, flags: libc::c_int) -> io::Result<OwnedFd> {
    openat2(
        Some(dirfd),
        rel.as_bytes(),
        flags | libc::O_NOFOLLOW,
        0,
        RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    )
}

/// `openat2(dirfd, path, flags | O_CLOEXEC, mode, resolve)`; without `dirfd`, `path` is to be
/// absolute.
pub fn openat2(
    dirfd: Option<&OwnedFd>,
    path: &[u8],
    flags: libc::c_int,
    mode: u32,
    resolve: u64,
) -> io::Result<OwnedFd> {
    let c = CString::new(path).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let how = OpenHow {
        flags: (flags | libc::O_CLOEXEC) as u64,
        mode: u64::from(mode),
        resolve,
    };
    // SAFETY: `c` is NUL-terminated and `how` is a valid `struct open_how` of the given size.
    let fd = unsafe {
        libc::syscall(
            SYS_OPENAT2,
            dirfd.map_or(libc::AT_FDCWD, AsRawFd::as_raw_fd),
            c.as_ptr(),
            ptr::from_ref(&how),
            mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel just returned this new fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
}

/// `fstatat(dirfd, name, AT_SYMLINK_NOFOLLOW)`.
pub fn lstat_at(dirfd: &OwnedFd, name: &std::ffi::OsStr) -> io::Result<libc::stat> {
    let c = CString::new(name.as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: a zeroed `stat` is a valid out-parameter.
    let mut st: libc::stat = unsafe { mem::zeroed() };
    // SAFETY: valid fd, NUL-terminated name, writable `st`.
    let rc = unsafe {
        libc::fstatat(
            dirfd.as_raw_fd(),
            c.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        Ok(st)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `readlinkat(dirfd, name)` into a buffer of `cap` bytes; a result of exactly `cap` bytes
/// means the target may be longer.
pub fn readlink_at(dirfd: &OwnedFd, name: &std::ffi::OsStr, cap: usize) -> io::Result<Vec<u8>> {
    let c = CString::new(name.as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut buf = vec![0u8; cap];
    // SAFETY: valid fd, NUL-terminated name, `buf` writable for `cap` bytes.
    let n = unsafe {
        libc::readlinkat(
            dirfd.as_raw_fd(),
            c.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(n as usize);
    Ok(buf)
}

fn c_name(name: &[u8]) -> io::Result<CString> {
    CString::new(name).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

fn done(rc: libc::c_int) -> io::Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `mkdirat(dirfd, name, mode)`; the umask applies.
pub fn mkdir_at(dirfd: &OwnedFd, name: &[u8], mode: u32) -> io::Result<()> {
    let c = c_name(name)?;
    // SAFETY: valid fd, NUL-terminated name.
    done(unsafe { libc::mkdirat(dirfd.as_raw_fd(), c.as_ptr(), mode) })
}

/// `unlinkat(dirfd, name, 0)`: anything but a directory.
pub fn unlink_at(dirfd: &OwnedFd, name: &[u8]) -> io::Result<()> {
    let c = c_name(name)?;
    // SAFETY: valid fd, NUL-terminated name.
    done(unsafe { libc::unlinkat(dirfd.as_raw_fd(), c.as_ptr(), 0) })
}

/// `renameat(dirfd, from, dirfd, to)`.
pub fn rename_at(dirfd: &OwnedFd, from: &[u8], to: &[u8]) -> io::Result<()> {
    let (from, to, fd) = (c_name(from)?, c_name(to)?, dirfd.as_raw_fd());
    // SAFETY: valid fd, NUL-terminated names.
    done(unsafe { libc::renameat(fd, from.as_ptr(), fd, to.as_ptr()) })
}

/// `symlinkat(target, dirfd, name)`.
pub fn symlink_at(target: &[u8], dirfd: &OwnedFd, name: &[u8]) -> io::Result<()> {
    let (target, name) = (c_name(target)?, c_name(name)?);
    // SAFETY: valid fd, NUL-terminated strings.
    done(unsafe { libc::symlinkat(target.as_ptr(), dirfd.as_raw_fd(), name.as_ptr()) })
}

/// `linkat(from.0, from.1, to.0, to.1, 0)`: a symlink itself is linked, not what it names.
pub fn link_at(from: (&OwnedFd, &[u8]), to: (&OwnedFd, &[u8])) -> io::Result<()> {
    let (old, new) = (c_name(from.1)?, c_name(to.1)?);
    let (old_dir, new_dir) = (from.0.as_raw_fd(), to.0.as_raw_fd());
    // SAFETY: valid fds, NUL-terminated names.
    done(unsafe { libc::linkat(old_dir, old.as_ptr(), new_dir, new.as_ptr(), 0) })
}

/// Whether `fd` is in a procfs.
pub fn is_on_procfs(fd: &OwnedFd) -> io::Result<bool> {
    // SAFETY: a zeroed `statfs` is a valid out-parameter.
    let mut st: libc::statfs = unsafe { mem::zeroed() };
    // SAFETY: valid fd, writable `st`.
    done(unsafe { libc::fstatfs(fd.as_raw_fd(), &mut st) })?;
    Ok(st.f_type as i64 == libc::PROC_SUPER_MAGIC as i64)
}

/// Sixteen random hexadecimal digits.
pub fn random_hex() -> io::Result<String> {
    let mut b = [0u8; 8];
    // SAFETY: `b` is writable for its length; so few bytes come whole.
    let n = unsafe { libc::getrandom(b.as_mut_ptr().cast(), b.len(), 0) };
    if n != b.len() as isize {
        return Err(io::Error::last_os_error());
    }
    Ok(format!("{:016x}", u64::from_ne_bytes(b)))
}

/// Names in directory `dirfd` (without `.` and `..`), read through a duplicate of the fd.
pub fn read_dir_names(dirfd: &OwnedFd) -> io::Result<Vec<std::ffi::OsString>> {
    use std::os::unix::ffi::OsStringExt;
    let mut names = Vec::new();
    for_each_dir_name(dirfd, |name| {
        names.push(std::ffi::OsString::from_vec(name.to_vec()));
        Ok(())
    })?;
    Ok(names)
}

/// [`read_dir_names`] one at a time, until `f` fails.
pub fn for_each_dir_name(
    dirfd: &OwnedFd,
    mut f: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let dup = dirfd.try_clone()?;
    // SAFETY: `fdopendir` takes ownership of the duplicated fd.
    let dirp = unsafe { libc::fdopendir(std::os::fd::IntoRawFd::into_raw_fd(dup)) };
    if dirp.is_null() {
        return Err(io::Error::last_os_error());
    }
    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            // SAFETY: returned by `fdopendir`, closed exactly once.
            unsafe { libc::closedir(self.0) };
        }
    }
    let guard = DirGuard(dirp);
    // SAFETY: valid `DIR*`; the duplicate shares the offset, so start from the beginning.
    unsafe { libc::rewinddir(guard.0) };
    loop {
        // SAFETY: the thread's errno location is always valid.
        unsafe { *libc::__errno_location() = 0 };
        // SAFETY: valid `DIR*`.
        let ent = unsafe { libc::readdir(guard.0) };
        if ent.is_null() {
            let err = io::Error::last_os_error();
            if err.raw_os_error().unwrap_or(0) != 0 {
                return Err(err);
            }
            return Ok(());
        }
        // SAFETY: `d_name` of a returned entry is a NUL-terminated string.
        let name = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
        let bytes = name.to_bytes();
        if bytes != b"." && bytes != b".." {
            f(bytes)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_ext4_mount_keeps_its_errno() {
        // The Inspector reports it to the host, which tells a bad image from its own
        // failures by it (R-020 design §三 4). A regular file is no block device: ENOTBLK as
        // root, EPERM otherwise.
        let dir = std::env::temp_dir().join(format!("aos-guest-mount-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("image");
        std::fs::write(&file, b"").unwrap();
        let e = mount_ext4_readonly(file.to_str().unwrap(), dir.to_str().unwrap()).unwrap_err();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(
            matches!(e.raw_os_error(), Some(libc::ENOTBLK | libc::EPERM)),
            "{e:?}"
        );
    }

    /// Gives the child an `oom_score_adj` floor of 600, the way a privileged ancestor such as
    /// systemd's `OOMScoreAdjust=600` does, then drops `CAP_SYS_RESOURCE` (a new user namespace
    /// has no capabilities in the initial one) as aos-guest has.
    fn with_oom_floor_600(cmd: &mut Command) {
        // SAFETY: Runs between `fork` and `exec` and invokes only async-signal-safe syscalls on a
        // static path and payload.
        unsafe {
            cmd.pre_exec(|| {
                let fd = libc::open(
                    c"/proc/self/oom_score_adj".as_ptr(),
                    libc::O_WRONLY | libc::O_CLOEXEC,
                );
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                let res = write_all_at_start(fd, b"600\n");
                libc::close(fd);
                res?;
                if libc::unshare(libc::CLONE_NEWUSER) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    #[test]
    fn a_workload_starts_under_an_inherited_oom_floor_above_500() {
        // Only a writer with CAP_SYS_RESOURCE sets the floor.
        // SAFETY: `geteuid` has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipping oom floor test: needs root to set an oom_score_adj floor");
            return;
        }
        // The floor is real: without the privilege it was set with, 500 is refused.
        let mut lower = Command::new("/bin/sh");
        lower.args(["-c", "echo 500 > /proc/self/oom_score_adj"]);
        with_oom_floor_600(&mut lower);
        assert!(!lower.status().expect("spawn sh").success(), "the floor must hold");

        let mut cmd = Command::new("/bin/cat");
        cmd.arg("/proc/self/oom_score_adj");
        with_oom_floor_600(&mut cmd);
        prefer_child_for_oom_kill(&mut cmd);
        let out = cmd.output().expect("the workload must still start");
        assert!(out.status.success());
        let adj: i32 = String::from_utf8(out.stdout).unwrap().trim().parse().unwrap();
        assert!(adj > 600, "the workload must still rank above aos-guest, got {adj}");
    }
}
