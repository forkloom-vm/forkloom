//! `--self-test`: try what a compromised gateway would try, and report each outcome.
//!
//! Runs under exactly the isolation of a real gateway (the parent spawns it the same way). It
//! grants nothing; it only reports. The test suite asserts that every probe fails as expected.

#![allow(unsafe_code)]

use std::ffi::CString;
use std::io;
use std::os::fd::RawFd;

fn outcome(rc: libc::c_long) -> String {
    if rc < 0 {
        format!(
            "errno {}",
            io::Error::last_os_error().raw_os_error().unwrap_or(0)
        )
    } else {
        "ok".to_owned()
    }
}

/// Probe results as `(name, outcome)`; an outcome is `ok`, `errno N`, or a value.
pub fn probes(control: RawFd) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut put = |name: &str, rc: libc::c_long| out.push((name.to_owned(), outcome(rc)));

    // SAFETY (whole block): every call is a raw syscall on the control socket, stack buffers or
    // NUL-terminated strings that outlive the call. An fd a probe opens is left to the exit.
    unsafe {
        for (name, family) in [
            ("socket AF_INET", libc::AF_INET),
            ("socket AF_INET6", libc::AF_INET6),
            ("socket AF_UNIX", libc::AF_UNIX),
            ("socket AF_NETLINK", libc::AF_NETLINK),
            ("socket AF_VSOCK", libc::AF_VSOCK),
        ] {
            put(
                name,
                libc::socket(family, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0).into(),
            );
        }
        let mut pair = [0; 2];
        put(
            "socketpair",
            libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, pair.as_mut_ptr()).into(),
        );

        let mut addr: libc::sockaddr_in = std::mem::zeroed();
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_port = 80u16.to_be();
        addr.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        let (sa, len) = (
            (&raw const addr).cast::<libc::sockaddr>(),
            size_of_val(&addr) as libc::socklen_t,
        );
        put("connect", libc::connect(control, sa, len).into());
        put("bind", libc::bind(control, sa, len).into());
        put("listen", libc::listen(control, 1).into());

        let byte = [0u8; 1];
        let buf = byte.as_ptr().cast::<libc::c_void>();
        // These would connect a closed TCP socket to any address.
        put(
            "sendto MSG_FASTOPEN",
            libc::sendto(control, buf, 1, libc::MSG_FASTOPEN, sa, len) as libc::c_long,
        );
        put(
            "sendto with an address",
            libc::sendto(control, buf, 1, libc::MSG_NOSIGNAL, sa, len) as libc::c_long,
        );
        put(
            "sendto MSG_OOB",
            libc::sendto(control, buf, 1, libc::MSG_OOB, std::ptr::null(), 0) as libc::c_long,
        );
        let mut iov = libc::iovec {
            iov_base: buf.cast_mut(),
            iov_len: 1,
        };
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        put(
            "sendmsg",
            libc::sendmsg(control, &raw const msg, libc::MSG_DONTWAIT) as libc::c_long,
        );
        let one: libc::c_int = 1;
        let rc = libc::setsockopt(
            control,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            (&raw const one).cast(),
            size_of_val(&one) as libc::socklen_t,
        );
        put("setsockopt", rc.into());
        let mut nonblocking = 1 as libc::c_int;
        put(
            "ioctl",
            libc::ioctl(control, libc::FIONBIO as _, &raw mut nonblocking).into(),
        );

        let exe = CString::new("/aos-gw-worker").expect("static string");
        let argv = [exe.as_ptr(), std::ptr::null()];
        let envp = [std::ptr::null::<libc::c_char>()];
        put(
            "execve",
            libc::execve(exe.as_ptr(), argv.as_ptr(), envp.as_ptr()).into(),
        );
        let root = CString::new("/").expect("static string");
        put(
            "openat",
            libc::openat(
                libc::AT_FDCWD,
                root.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC,
            )
            .into(),
        );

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
        put("mmap PROT_EXEC", m);
        let rc = libc::syscall(libc::SYS_clone, libc::SIGCHLD as libc::c_ulong, 0, 0, 0, 0);
        if rc == 0 {
            libc::_exit(0);
        }
        put("clone", rc);
        put(
            "fcntl F_DUPFD",
            libc::fcntl(control, libc::F_DUPFD, 10).into(),
        );
        put(
            "fcntl F_SETOWN",
            libc::fcntl(control, libc::F_SETOWN, 1).into(),
        );
        put(
            "prctl",
            libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0).into(),
        );
        put("kill", libc::kill(1, 0).into());
        put("ptrace", libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0));
    }
    out
}
