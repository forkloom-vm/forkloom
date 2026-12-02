//! `Job::SelfTest`: try what a compromised worker would try, and report each outcome.
//!
//! Runs under exactly the same isolation as a real job (the parent spawns it the same way and
//! hands it a real target mount). It grants nothing; it only reports. The agentd test suite
//! asserts every probe fails the expected way (R-009 design-final §十一.2).

#![allow(unsafe_code)]

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

fn outcome(rc: libc::c_long) -> String {
    if rc < 0 {
        format!("errno {}", io::Error::last_os_error().raw_os_error().unwrap_or(0))
    } else {
        "ok".to_owned()
    }
}

fn c(s: &str) -> CString {
    CString::new(s).expect("static probe string")
}

/// Probe results as `(name, outcome)`; an outcome is `ok`, `errno N`, or a value.
pub fn probes(root: &OwnedFd, ipc: RawFd) -> Vec<(String, String)> {
    let r = root.as_raw_fd();
    let mut out: Vec<(String, String)> = Vec::new();
    let mut put = |name: &str, v: String| out.push((name.to_owned(), v));

    // SAFETY (whole block): every call is a raw syscall on fds this process owns, stack
    // buffers, or NUL-terminated strings that outlive the call. Fds a probe opens are closed.
    unsafe {
        put("getuid", libc::getuid().to_string());
        put("geteuid", libc::geteuid().to_string());

        // `openat`, not `open`: the allowlist has no `open`, and the point is that the paths
        // do not exist in the worker's root at all.
        for (name, path) in [("open /etc/passwd", "/etc/passwd"), ("open /proc/self", "/proc/self"), ("open /dev/null", "/dev/null")] {
            let p = c(path);
            let fd = libc::openat(libc::AT_FDCWD, p.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
            put(name, outcome(fd as libc::c_long));
            if fd >= 0 {
                libc::close(fd);
            }
        }

        let s = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        put("socket AF_INET", outcome(s as libc::c_long));
        let s = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        put("socket AF_UNIX", outcome(s as libc::c_long));

        // BTRFS_IOC_SUBVOL_CREATE (_IOW(0x94, 14, struct btrfs_ioctl_vol_args)).
        let mut vol_args = [0u8; 4096];
        vol_args[8..12].copy_from_slice(b"nest");
        let rc = libc::ioctl(r, 0x5000_940e, vol_args.as_mut_ptr());
        put("ioctl btrfs subvol create", outcome(rc as libc::c_long));

        let (k, v) = (c("user.probe"), b"x");
        let rc = libc::fsetxattr(r, k.as_ptr(), v.as_ptr().cast(), v.len(), 0);
        put("fsetxattr", outcome(rc as libc::c_long));

        let n = c("fifo");
        put("mknodat fifo", outcome(libc::mknodat(r, n.as_ptr(), libc::S_IFIFO | 0o600, 0) as libc::c_long));
        let n = c("null");
        put("mknodat char", outcome(libc::mknodat(r, n.as_ptr(), libc::S_IFCHR | 0o600, libc::makedev(1, 3)) as libc::c_long));

        let exe = c("/aos-unpack");
        let argv = [exe.as_ptr(), std::ptr::null()];
        let envp = [std::ptr::null::<libc::c_char>()];
        put("execve", outcome(libc::execve(exe.as_ptr(), argv.as_ptr(), envp.as_ptr()) as libc::c_long));

        // Raw syscall: musl's `mmap` reports EPERM as ENOMEM.
        let m = libc::syscall(
            libc::SYS_mmap,
            0usize,
            4096usize,
            libc::PROT_READ | libc::PROT_EXEC,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0usize,
        );
        put("mmap PROT_EXEC", outcome(m));

        let rc = libc::syscall(libc::SYS_clone, libc::SIGCHLD as libc::c_ulong, 0, 0, 0, 0);
        if rc == 0 {
            libc::_exit(0);
        }
        put("clone", outcome(rc));

        put("fcntl F_DUPFD", outcome(libc::fcntl(r, libc::F_DUPFD, 10) as libc::c_long));

        // A file of our own: fchown into range works, out of range does not.
        let f = c("probe-file");
        let fd = libc::openat(r, f.as_ptr(), libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_CLOEXEC, 0o600);
        put("create file in target", outcome(fd as libc::c_long));
        if fd >= 0 {
            put("fchown 1000:1000", outcome(libc::fchown(fd, 1000, 1000) as libc::c_long));
            put("fchown 70000", outcome(libc::fchown(fd, 70000, 0) as libc::c_long));
            put("fchmod 0000", outcome(libc::fchmod(fd, 0) as libc::c_long));
            libc::close(fd);
            // No CAP_DAC_*: a 0000 file cannot be opened for reading, even by its owner.
            let rd = libc::openat(r, f.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
            put("open 0000 file O_RDONLY", outcome(rd as libc::c_long));
            if rd >= 0 {
                libc::close(rd);
            }
            let l = c("probe-link");
            put("linkat flags 0", outcome(libc::linkat(r, f.as_ptr(), r, l.as_ptr(), 0) as libc::c_long));
            let l2 = c("probe-link2");
            let empty = c("");
            put(
                "linkat AT_EMPTY_PATH",
                outcome(libc::linkat(r, empty.as_ptr(), r, l2.as_ptr(), libc::AT_EMPTY_PATH) as libc::c_long),
            );
        }

        // A hard link from the worker's own root into the target crosses mounts: EXDEV.
        let (exe, l3) = (c("/aos-unpack"), c("cross-mount"));
        put(
            "linkat from outside the target",
            outcome(libc::linkat(libc::AT_FDCWD, exe.as_ptr(), r, l3.as_ptr(), 0) as libc::c_long),
        );

        // ".." from the target root must stay at the root.
        let dotdot = c("..");
        let up = libc::openat(r, dotdot.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC);
        let mut a: libc::stat = std::mem::zeroed();
        let mut b: libc::stat = std::mem::zeroed();
        let same = up >= 0 && libc::fstat(r, &mut a) == 0 && libc::fstat(up, &mut b) == 0 && a.st_ino == b.st_ino && a.st_dev == b.st_dev;
        put("openat .. stays at target root", same.to_string());
        if up >= 0 {
            libc::close(up);
        }

        let byte = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: byte.as_ptr() as *mut libc::c_void,
            iov_len: 1,
        };
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        put("sendmsg", outcome(libc::sendmsg(ipc, &msg, libc::MSG_DONTWAIT) as libc::c_long));

        put("prctl", outcome(libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) as libc::c_long));
    }
    out
}
