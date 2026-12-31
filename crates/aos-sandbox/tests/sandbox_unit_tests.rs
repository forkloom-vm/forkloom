//! Cross-platform unit and integration tests for `aos-sandbox`.
//!
//! Runs natively on Windows, macOS, and Linux with zero `unsafe` code:
//! - Exhaustively verifies the compiled `x86_64` seccomp-BPF bytecode via our
//!   pure-Rust cBPF VM evaluator (`eval_filter`).
//! - Verifies `SpawnWorldSpec` validation, cgroup path formatting, and `IdMapRange`.
//! - Verifies full `GuestRpcClient` + `WorldHandle` round-trips against a live
//!   in-memory `aos_guest::AgentServer` (Ping, streaming Exec, FreezeAndSync,
//!   idempotent destroy, post-destroy rejection).

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::io::{self, Cursor, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use aos_guest::{
    AgentServer, AgentState, BackendError, ErrorCode, ExecOutcome, ExecSpec, GuestBackend,
    OutputStream, RESEED_ENTROPY_LEN, SocketKillReport, SyncOutcome, drain_stream,
};
use aos_sandbox::seccomp::{
    CLONE_NEWCGROUP, CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWTIME,
    CLONE_NEWUTS, nr,
};
use aos_sandbox::{
    AUDIT_ARCH_X86_64, BLOCKED_EPERM_SYSCALLS, CLONE_NEWUSER, DEFAULT_DEV_TMPFS_AGENT_PATH,
    ENOSYS, EOPNOTSUPP, EPERM,
    ExecOutputChunk, ExecReply, ExecRequest, FreezeOptions, FreezeReply, GuestAgentSource,
    GuestRpcClient, IdMapRange, PingReply, RpcWorldBackend, SECCOMP_RET_ALLOW,
    SECCOMP_RET_KILL_PROCESS, SandboxError, SeccompData, SpawnWorldSpec, WorldBackend,
    WorldHandle, WorldInfo, build_x86_64_baseline_filter, eval_filter, ret_errno,
};
#[cfg(not(target_os = "linux"))]
use aos_sandbox::{NamespaceDriver, SandboxDriver};
use aos_types::{EpochId, WorldId};

// ---------------------------------------------------------------------------
// 1. Seccomp-BPF Bytecode Verification (Pure-Rust cBPF VM)
// ---------------------------------------------------------------------------

#[test]
fn seccomp_filter_verifies_arch_and_blocks_x32() {
    let filter = build_x86_64_baseline_filter();

    // Non-x86_64 arch (e.g. i386 = 0x4000_0003) MUST kill process.
    let i386 = SeccompData {
        nr: 1,
        arch: 0x4000_0003,
        instruction_pointer: 0,
        args: [0; 6],
    };
    assert_eq!(eval_filter(&filter, &i386).unwrap(), SECCOMP_RET_KILL_PROCESS);

    // x32 ABI syscall (bit 30 set) MUST kill process.
    let x32 = SeccompData::x86_64(0x4000_0000 | 1, [0; 6]);
    assert_eq!(eval_filter(&filter, &x32).unwrap(), SECCOMP_RET_KILL_PROCESS);
}

#[test]
fn unpack_worker_allowlist_allows_only_its_calls_and_checks_arguments() {
    use aos_sandbox::seccomp::{UNPACK_WORKER_ALLOWED, build_x86_64_unpack_worker_filter, worker_nr as w};
    let f = build_x86_64_unpack_worker_filter();
    let eval = |nr: u32, args: [u64; 6]| eval_filter(&f, &SeccompData::x86_64(nr, args)).unwrap();
    let eperm = ret_errno(EPERM);
    let hi = 1u64 << 32;

    for &nr in UNPACK_WORKER_ALLOWED {
        assert_eq!(eval(nr, [0; 6]), SECCOMP_RET_ALLOW, "nr {nr}");
    }
    for nr in [w::EXECVE, w::SENDMSG, nr::IOCTL, nr::CLONE, nr::CLONE3, nr::PTRACE, nr::MOUNT, 41 /* socket */,
        133 /* mknod */, 259 /* mknodat */, 190 /* fsetxattr */, 263 /* unlinkat */, 316 /* renameat2 */,
        285 /* fallocate */, 157 /* prctl */, 2 /* open */, 7 /* poll */, 62 /* kill */]
    {
        assert_eq!(eval(nr, [0; 6]), eperm, "nr {nr}");
    }

    // linkat flags (args[4]) must be 0.
    assert_eq!(eval(w::LINKAT, [0; 6]), SECCOMP_RET_ALLOW);
    for flags in [0x1000 /* AT_EMPTY_PATH */, 0x400 /* AT_SYMLINK_FOLLOW */, hi] {
        assert_eq!(eval(w::LINKAT, [0, 0, 0, 0, flags, 0]), eperm, "linkat flags {flags:#x}");
    }
    // fcntl cmd (args[1]): F_GETFD..F_SETFL only.
    for cmd in [1, 2, 3, 4] {
        assert_eq!(eval(w::FCNTL, [0, cmd, 0, 0, 0, 0]), SECCOMP_RET_ALLOW, "fcntl {cmd}");
    }
    for cmd in [0 /* F_DUPFD */, 1030 /* F_DUPFD_CLOEXEC */, 1024 /* F_SETLEASE */, 1026 /* F_NOTIFY */, 8 /* F_SETOWN */, hi | 1] {
        assert_eq!(eval(w::FCNTL, [0, cmd, 0, 0, 0, 0]), eperm, "fcntl {cmd:#x}");
    }
    // mmap / mprotect prot (args[2]): no PROT_EXEC.
    for nr in [w::MMAP, w::MPROTECT] {
        assert_eq!(eval(nr, [0, 4096, 3, 0, 0, 0]), SECCOMP_RET_ALLOW);
        assert_eq!(eval(nr, [0, 4096, 4, 0, 0, 0]), eperm);
        assert_eq!(eval(nr, [0, 4096, 7, 0, 0, 0]), eperm);
        assert_eq!(eval(nr, [0, 4096, hi | 3, 0, 0, 0]), eperm);
    }

    // Wrong architecture or x32 ABI: kill.
    let i386 = SeccompData {
        nr: 0,
        arch: 0x4000_0003,
        instruction_pointer: 0,
        args: [0; 6],
    };
    assert_eq!(eval_filter(&f, &i386).unwrap(), SECCOMP_RET_KILL_PROCESS);
    assert_eq!(eval(0x4000_0000, [0; 6]), SECCOMP_RET_KILL_PROCESS);
}

/// R-046 design, D4: what is not listed kills the workers for layers, and data has one way only.
#[test]
fn layer_worker_filters_kill_whatever_is_not_listed() {
    use aos_sandbox::seccomp::{
        COPY_WORKER_ALLOWED, DELETE_WORKER_ALLOWED, UNPACK_WORKER_ALLOWED,
        build_x86_64_copy_worker_filter, build_x86_64_delete_worker_filter,
        build_x86_64_merge_worker_filter, worker_nr as w,
    };
    let kill = SECCOMP_RET_KILL_PROCESS;
    let checked = [w::FCNTL, w::MMAP, w::MPROTECT];
    for (f, allowed, mut extra) in [
        (
            build_x86_64_copy_worker_filter(3),
            COPY_WORKER_ALLOWED,
            vec![w::LINKAT, w::COPY_FILE_RANGE],
        ),
        (
            build_x86_64_merge_worker_filter(3),
            COPY_WORKER_ALLOWED,
            vec![w::LINKAT, w::SENDFILE],
        ),
        (
            build_x86_64_delete_worker_filter(3),
            DELETE_WORKER_ALLOWED,
            vec![w::OPENAT],
        ),
    ] {
        let eval = |nr: u32, args| eval_filter(&f, &SeccompData::x86_64(nr, args)).unwrap();
        extra.extend(checked);
        extra.push(w::WRITE);
        for nr in 0..600 {
            // With arguments that suit every check: the socket, and `F_GETFL`.
            let args = if nr == w::FCNTL {
                [0, 3, 0, 0, 0, 0]
            } else {
                [3, 0, 0, 0, 0, 0]
            };
            let listed = allowed.contains(&nr) || extra.contains(&nr);
            let expected = if listed { SECCOMP_RET_ALLOW } else { kill };
            assert_eq!(eval(nr, args), expected, "nr {nr}");
        }
        for fd in [0, 1, 4, 5, (1 << 32) | 3] {
            assert_eq!(eval(w::WRITE, [fd, 0, 0, 0, 0, 0]), kill, "write to {fd}");
        }
        for nr in [w::MMAP, w::MPROTECT] {
            assert_eq!(eval(nr, [0, 4096, 5, 0, 0, 0]), kill);
        }
        assert_eq!(eval(w::FCNTL, [0; 6]), kill);
        assert_eq!(eval(w::LINKAT, [0, 0, 0, 0, 0x1000, 0]), kill);
        assert_eq!(eval(0x4000_0000, [0; 6]), kill);
    }
    let delete = build_x86_64_delete_worker_filter(3);
    for flags in [1u64, 2, 0x40, 0x200, 0x41_0002, 1 << 32] {
        let open = SeccompData::x86_64(w::OPENAT, [0, 0, flags, 0, 0, 0]);
        assert_eq!(
            eval_filter(&delete, &open).unwrap(),
            kill,
            "openat {flags:#x}"
        );
    }
    // An import gets none of what these add.
    for nr in [
        w::GETDENTS64,
        w::FSETXATTR,
        w::MKNODAT,
        w::UNLINKAT,
        w::RENAMEAT,
        w::COPY_FILE_RANGE,
        w::SENDFILE,
    ] {
        assert!(!UNPACK_WORKER_ALLOWED.contains(&nr), "nr {nr}");
    }
}

#[test]
fn materialize_filter_allows_only_the_measured_set_and_checks_arguments() {
    use aos_sandbox::seccomp::{
        ARCH_SET_FS, ENOTTY, MATERIALIZE_ALLOWED, build_x86_64_materialize_filter, mkfs_nr as m, worker_nr as w,
    };
    let eperm = ret_errno(EPERM);
    let hi = 1u64 << 32;
    for unlisted in [eperm, SECCOMP_RET_KILL_PROCESS] {
        let f = build_x86_64_materialize_filter(unlisted);
        let eval = |nr: u32, args: [u64; 6]| eval_filter(&f, &SeccompData::x86_64(nr, args)).unwrap();

        for &nr in MATERIALIZE_ALLOWED {
            assert_eq!(eval(nr, [0; 6]), SECCOMP_RET_ALLOW, "nr {nr}");
        }
        // Never listed: sockets, process creation, mounts, namespaces, xattr writes, device
        // nodes, link/unlink/rename, ptrace, keys, bpf, io_uring, prlimit64, kill, truncate.
        for nr in [41 /* socket */, 42 /* connect */, nr::CLONE, nr::CLONE3, 57 /* fork */, 58 /* vfork */,
            nr::MOUNT, nr::UMOUNT2, nr::PIVOT_ROOT, nr::OPEN_TREE, nr::MOVE_MOUNT, nr::FSOPEN, nr::UNSHARE,
            nr::SETNS, 188 /* setxattr */, 189 /* lsetxattr */, 190 /* fsetxattr */, 197 /* removexattr */,
            133 /* mknod */, 259 /* mknodat */, 86 /* link */, w::LINKAT, w::SYMLINKAT, 87 /* unlink */,
            263 /* unlinkat */, 82 /* rename */, 316 /* renameat2 */, nr::PTRACE, nr::KEYCTL, nr::ADD_KEY,
            nr::BPF, nr::IO_URING_SETUP, 298 /* perf_event_open */, 323 /* userfaultfd */, nr::PRLIMIT64,
            62 /* kill */, 76 /* truncate */, 77 /* ftruncate */, w::SENDMSG, w::RECVMSG, w::OPENAT, w::MKDIRAT]
        {
            assert_eq!(eval(nr, [0; 6]), unlisted, "nr {nr}");
        }
        // Fixed answers.
        for cmd in [0x8008_6601u64 /* FS_IOC_GETFLAGS */, 0x8008_1272 /* BLKGETSIZE64 */, 0x5413 /* TIOCGWINSZ */,
            0xC020_660B /* FS_IOC_FIEMAP */, 0x4004_9409 /* FICLONE */]
        {
            assert_eq!(eval(nr::IOCTL, [3, cmd, 0, 0, 0, 0]), ret_errno(ENOTTY), "ioctl {cmd:#x}");
        }
        assert_eq!(eval(m::PRCTL, [3 /* PR_GET_DUMPABLE */, 0, 0, 0, 0, 0]), eperm);
        // fcntl cmd (args[1]): F_GETFD..F_SETFL only.
        for cmd in [1, 2, 3, 4] {
            assert_eq!(eval(w::FCNTL, [0, cmd, 0, 0, 0, 0]), SECCOMP_RET_ALLOW, "fcntl {cmd}");
        }
        for cmd in [0 /* F_DUPFD */, 1030 /* F_DUPFD_CLOEXEC */, 1024 /* F_SETLEASE */, hi | 1] {
            assert_eq!(eval(w::FCNTL, [0, cmd, 0, 0, 0, 0]), eperm, "fcntl {cmd:#x}");
        }
        // mmap / mprotect prot (args[2]): no PROT_EXEC.
        for nr in [w::MMAP, w::MPROTECT] {
            assert_eq!(eval(nr, [0, 4096, 3, 0, 0, 0]), SECCOMP_RET_ALLOW);
            assert_eq!(eval(nr, [0, 4096, 4, 0, 0, 0]), eperm);
            assert_eq!(eval(nr, [0, 4096, hi | 3, 0, 0, 0]), eperm);
        }
        // arch_prctl: ARCH_SET_FS only.
        assert_eq!(eval(m::ARCH_PRCTL, [u64::from(ARCH_SET_FS), 0, 0, 0, 0, 0]), SECCOMP_RET_ALLOW);
        for code in [0x1001u64 /* ARCH_SET_GS */, 0x1003 /* ARCH_GET_FS */, hi | u64::from(ARCH_SET_FS)] {
            assert_eq!(eval(m::ARCH_PRCTL, [code, 0, 0, 0, 0, 0]), eperm, "arch_prctl {code:#x}");
        }
        // Wrong architecture or x32 ABI: kill.
        let i386 = SeccompData {
            nr: 0,
            arch: 0x4000_0003,
            instruction_pointer: 0,
            args: [0; 6],
        };
        assert_eq!(eval_filter(&f, &i386).unwrap(), SECCOMP_RET_KILL_PROCESS);
        assert_eq!(eval(0x4000_0000, [0; 6]), SECCOMP_RET_KILL_PROCESS);
    }
}

#[test]
fn gateway_filter_leaves_no_way_to_open_a_connection() {
    use aos_sandbox::seccomp::{
        GATEWAY_WORKER_ALLOWED, build_x86_64_gateway_worker_filter, gateway_nr as g, worker_nr as w,
    };
    let hi = 1u64 << 32;
    for unlisted in [ret_errno(EPERM), SECCOMP_RET_KILL_PROCESS] {
        let f = build_x86_64_gateway_worker_filter(unlisted);
        let eval =
            |nr: u32, args: [u64; 6]| eval_filter(&f, &SeccompData::x86_64(nr, args)).unwrap();

        for &nr in GATEWAY_WORKER_ALLOWED {
            assert_eq!(eval(nr, [0; 6]), SECCOMP_RET_ALLOW, "nr {nr}");
        }
        for nr in [
            41, /* socket */
            42, /* connect */
            43, /* accept */
            49, /* bind */
            50, /* listen */
            53, /* socketpair */
            54, /* setsockopt */
            w::SENDMSG,
            307, /* sendmmsg */
            nr::IOCTL,
            w::OPENAT,
            nr::CLONE,
            nr::CLONE3,
            57,  /* fork */
            58,  /* vfork */
            59,  /* execve */
            322, /* execveat */
            62,  /* kill */
            157, /* prctl */
            nr::PTRACE,
            nr::BPF,
            nr::IO_URING_SETUP,
            32,  /* dup */
            434, /* pidfd_open */
            438, /* pidfd_getfd */
        ] {
            assert_eq!(eval(nr, [0; 6]), unlisted, "nr {nr}");
        }
        // sendto flags (args[3]) and address (args[4]).
        for flags in [0u64, 0x40, 0x4000, 0x4040] {
            assert_eq!(
                eval(g::SENDTO, [5, 1, 1, flags, 0, 0]),
                SECCOMP_RET_ALLOW,
                "flags {flags:#x}"
            );
            for addr in [1u64, hi] {
                assert_eq!(
                    eval(g::SENDTO, [5, 1, 1, flags, addr, 16]),
                    unlisted,
                    "addr {addr:#x}"
                );
            }
        }
        for flags in [
            0x2000_0000u64, /* MSG_FASTOPEN */
            0x2000_4040,
            1,           /* MSG_OOB */
            0x0400_0000, /* MSG_ZEROCOPY */
            hi,
            hi | 0x40,
        ] {
            assert_eq!(
                eval(g::SENDTO, [5, 1, 1, flags, 0, 0]),
                unlisted,
                "flags {flags:#x}"
            );
        }
        for cmd in [1, 2, 3, 4] {
            assert_eq!(
                eval(w::FCNTL, [0, cmd, 0, 0, 0, 0]),
                SECCOMP_RET_ALLOW,
                "fcntl {cmd}"
            );
        }
        for cmd in [
            0,    /* F_DUPFD */
            8,    /* F_SETOWN */
            1030, /* F_DUPFD_CLOEXEC */
            hi | 1,
        ] {
            assert_eq!(
                eval(w::FCNTL, [0, cmd, 0, 0, 0, 0]),
                unlisted,
                "fcntl {cmd:#x}"
            );
        }
        for nr in [w::MMAP, w::MPROTECT] {
            assert_eq!(eval(nr, [0, 4096, 3, 0, 0, 0]), SECCOMP_RET_ALLOW);
            assert_eq!(eval(nr, [0, 4096, 4, 0, 0, 0]), unlisted);
            assert_eq!(eval(nr, [0, 4096, hi | 3, 0, 0, 0]), unlisted);
        }
        let i386 = SeccompData {
            nr: 0,
            arch: 0x4000_0003,
            instruction_pointer: 0,
            args: [0; 6],
        };
        assert_eq!(eval_filter(&f, &i386).unwrap(), SECCOMP_RET_KILL_PROCESS);
        assert_eq!(eval(0x4000_0000, [0; 6]), SECCOMP_RET_KILL_PROCESS);
    }
}

#[test]
fn seccomp_filter_btrfs_ioctl_returns_eopnotsupp_not_kill() {
    let filter = build_x86_64_baseline_filter();

    // FICLONE = _IOW(0x94, 9, int) = 0x4004_9409
    // BTRFS_IOC_SUBVOL_CREATE = _IOW(0x94, 14, ...) = 0x5000_940E
    // BTRFS_IOC_SUBVOL_SETFLAGS = _IOW(0x94, 26, __u64) = 0x4008_941A
    // BTRFS_IOC_SNAP_DESTROY_V2 = _IOW(0x94, 63, ...) = 0x5000_943F
    for btrfs_cmd in [0x4004_9409u64, 0x5000_940Eu64, 0x4008_941Au64, 0x5000_943Fu64] {
        let data = SeccompData::x86_64(nr::IOCTL, [3, btrfs_cmd, 0, 0, 0, 0]);
        assert_eq!(
            eval_filter(&filter, &data).unwrap(),
            ret_errno(EOPNOTSUPP),
            "Btrfs ioctl 0x{btrfs_cmd:x} must return EOPNOTSUPP (not SIGSYS/KILL)"
        );
    }

    // Standard non-Btrfs ioctls (TIOCGWINSZ, TCGETS, FIONBIO, SIOCGIFFLAGS) MUST be allowed.
    for safe_cmd in [0x5413u64, 0x5401u64, 0x5421u64, 0x8913u64] {
        let data = SeccompData::x86_64(nr::IOCTL, [1, safe_cmd, 0, 0, 0, 0]);
        assert_eq!(
            eval_filter(&filter, &data).unwrap(),
            SECCOMP_RET_ALLOW,
            "non-Btrfs ioctl 0x{safe_cmd:x} should be allowed"
        );
    }
}

#[test]
fn seccomp_filter_blocks_nested_namespaces_mounts_iouring_bpf_ptrace_kexec() {
    let filter = build_x86_64_baseline_filter();

    // Every unconditionally blocked §7.4 syscall returns EPERM.
    for &sys_nr in BLOCKED_EPERM_SYSCALLS {
        let data = SeccompData::x86_64(sys_nr, [0; 6]);
        assert_eq!(
            eval_filter(&filter, &data).unwrap(),
            ret_errno(EPERM),
            "syscall nr {sys_nr} must return EPERM"
        );
    }

    // clone3 returns ENOSYS so glibc/musl pthread_create falls back cleanly to clone(2).
    assert_eq!(
        eval_filter(&filter, &SeccompData::x86_64(nr::CLONE3, [0; 6])).unwrap(),
        ret_errno(ENOSYS)
    );

    // clone(2) with ANY CLONE_NEW* bit (including CLONE_NEWTIME) returns EPERM.
    for ns_flag in [
        CLONE_NEWTIME,
        CLONE_NEWUSER,
        CLONE_NEWNS,
        CLONE_NEWPID,
        CLONE_NEWNET,
        CLONE_NEWIPC,
        CLONE_NEWUTS,
        CLONE_NEWCGROUP,
        CLONE_NEWUSER | 17, // CLONE_NEWUSER | SIGCHLD
    ] {
        let data = SeccompData::x86_64(nr::CLONE, [u64::from(ns_flag), 0, 0, 0, 0, 0]);
        assert_eq!(
            eval_filter(&filter, &data).unwrap(),
            ret_errno(EPERM),
            "clone with flag 0x{ns_flag:x} must return EPERM"
        );
    }

    // Normal thread clone (CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD = 0x10f00)
    // and normal fork clone (SIGCHLD = 17) MUST be allowed!
    for ok_flags in [0x0001_0F00u64, 17u64, 0x003D_0F00u64] {
        let data = SeccompData::x86_64(nr::CLONE, [ok_flags, 0, 0, 0, 0, 0]);
        assert_eq!(
            eval_filter(&filter, &data).unwrap(),
            SECCOMP_RET_ALLOW,
            "normal clone flags 0x{ok_flags:x} should be allowed"
        );
    }

    // Standard workload syscalls MUST be allowed.
    for ok_nr in [0u32, 1, 2, 3, 9, 59, 41, 42, 202, 257] {
        let data = SeccompData {
            nr: ok_nr,
            arch: AUDIT_ARCH_X86_64,
            instruction_pointer: 0x7fff_1234,
            args: [0; 6],
        };
        assert_eq!(eval_filter(&filter, &data).unwrap(), SECCOMP_RET_ALLOW);
    }
}

/// Workloads share aos-guest's uid, so the kernel's same-owner checks alone let them reach PID 1.
#[test]
fn seccomp_filter_keeps_workloads_off_pid_1_and_the_keyrings() {
    let filter = build_x86_64_baseline_filter();
    let eval = |sys_nr: u32, a0: u64, a1: u64| {
        eval_filter(&filter, &SeccompData::x86_64(sys_nr, [a0, a1, 0, 0, 0, 0])).unwrap()
    };
    let eperm = ret_errno(EPERM);

    // Resource limits only for the caller itself: any thread id of aos-guest shares its limits.
    // The kernel reads pid as a 32-bit int.
    assert_eq!(eval(nr::PRLIMIT64, 0, 7), SECCOMP_RET_ALLOW);
    assert_eq!(eval(nr::PRLIMIT64, 1 << 32, 7), SECCOMP_RET_ALLOW);
    for pid in [1, 2, 1234, (1 << 32) | 1] {
        assert_eq!(eval(nr::PRLIMIT64, pid, 7), eperm, "prlimit64 pid {pid:#x}");
    }

    // Priorities: one process at a time and never PID 1 (`who == 0` is the caller).
    for (which, who) in [(0, 0), (0, 1234)] {
        assert_eq!(eval(nr::SETPRIORITY, which, who), SECCOMP_RET_ALLOW);
        assert_eq!(eval(nr::IOPRIO_SET, which + 1, who), SECCOMP_RET_ALLOW);
    }
    // PRIO_PROCESS/IOPRIO_WHO_PROCESS on PID 1, then process groups and users (which cover PID 1).
    for (which, who) in [(0, 1), (1, 0), (2, 0), (1, 1234)] {
        assert_eq!(eval(nr::SETPRIORITY, which, who), eperm, "setpriority({which}, {who})");
        assert_eq!(eval(nr::IOPRIO_SET, which + 1, who), eperm, "ioprio_set({}, {who})", which + 1);
    }

    for sys_nr in [
        nr::SCHED_SETPARAM,
        nr::SCHED_SETSCHEDULER,
        nr::SCHED_SETAFFINITY,
        nr::SCHED_SETATTR,
    ] {
        assert_eq!(eval(sys_nr, 0, 0), SECCOMP_RET_ALLOW, "nr {sys_nr} on self");
        assert_eq!(eval(sys_nr, 1234, 0), SECCOMP_RET_ALLOW, "nr {sys_nr} on a workload");
        assert_eq!(eval(sys_nr, 1, 0), eperm, "nr {sys_nr} on PID 1");
    }

    // Keyring quotas are per host uid.
    for sys_nr in [nr::ADD_KEY, nr::REQUEST_KEY, nr::KEYCTL] {
        assert_eq!(eval(sys_nr, 0, 0), eperm, "nr {sys_nr}");
    }
}

// ---------------------------------------------------------------------------
// 2. Spec Validation & Cgroup Path Formatting
// ---------------------------------------------------------------------------

#[test]
fn spawn_spec_validation_and_cgroup_path_layout() {
    let wid = WorldId::random();
    let epoch = EpochId::new(7).unwrap();
    let spec = SpawnWorldSpec::new(
        wid,
        epoch,
        "/var/lib/forkloom/pool/objects/w-rootfs",
        GuestAgentSource::InRootfs(PathBuf::from("/sbin/init")),
    );
    spec.validate().unwrap();

    let cg = spec.world_cgroup_path();
    let cg_str = cg.to_string_lossy().replace('\\', "/");
    assert!(
        cg_str.ends_with(&format!("forkloom.slice/epoch-7/w-{wid}")),
        "unexpected cgroup path: {cg_str}"
    );
    assert_eq!(IdMapRange::new(0, 1000, 1).format_proc_line(), "0 1000 1\n");

    // Reject empty rootfs_dir.
    let mut bad = spec.clone();
    bad.rootfs_dir = PathBuf::new();
    assert!(matches!(bad.validate(), Err(SandboxError::InvalidConfig(_))));

    // Reject relative InRootfs path and traversal (`..` / `.`) in guest paths.
    let mut bad = spec.clone();
    bad.guest_agent = GuestAgentSource::InRootfs(PathBuf::from("sbin/init"));
    assert!(matches!(bad.validate(), Err(SandboxError::InvalidConfig(_))));

    let mut bad = spec.clone();
    bad.guest_agent = GuestAgentSource::InRootfs(PathBuf::from("/sbin/../etc/passwd"));
    assert!(matches!(bad.validate(), Err(SandboxError::InvalidConfig(_))));

    let mut bad = spec.clone();
    bad.guest_agent = GuestAgentSource::BindMountHostBinary {
        host_path: PathBuf::from("/usr/bin/aos-guest"),
        guest_mount_path: PathBuf::from("/usr/bin/../../../etc/passwd"),
    };
    assert!(matches!(bad.validate(), Err(SandboxError::InvalidConfig(_))));

    let mut bad = spec.clone();
    bad.guest_agent = GuestAgentSource::BindMountHostBinary {
        host_path: PathBuf::from("/usr/bin/aos-guest"),
        guest_mount_path: PathBuf::from("/usr/./bin/aos-guest"),
    };
    assert!(matches!(bad.validate(), Err(SandboxError::InvalidConfig(_))));

    // Reject zero resource limits.
    let mut bad = spec.clone();
    bad.limits.pids_max = Some(0);
    assert!(matches!(
        bad.validate(),
        Err(SandboxError::InvalidConfig(_))
    ));

    // Reject zero-count uid_map.
    let mut bad = spec.clone();
    bad.uid_map = vec![IdMapRange::new(0, 1000, 0)];
    assert!(matches!(bad.validate(), Err(SandboxError::InvalidConfig(_))));

    // Reject zero handshake timeout.
    let mut bad = spec;
    bad.handshake_timeout = Duration::ZERO;
    assert!(matches!(bad.validate(), Err(SandboxError::InvalidConfig(_))));
}

#[test]
fn agent_mount_path_under_dev_must_be_a_single_new_name() {
    use aos_sandbox::config::dev_tmpfs_agent_name;
    use std::path::Path;

    assert_eq!(
        dev_tmpfs_agent_name(Path::new(DEFAULT_DEV_TMPFS_AGENT_PATH)).unwrap(),
        Some(".forkloom-guest")
    );
    for outside in ["/sbin/init", "/usr/bin/aos-guest", "/device", "/devx/agent"] {
        assert_eq!(dev_tmpfs_agent_name(Path::new(outside)).unwrap(), None, "{outside}");
    }
    for bad in ["/dev/.", "/dev/..", "/dev/a\0"] {
        assert!(dev_tmpfs_agent_name(Path::new(bad)).is_err(), "{bad:?} must be rejected");
    }
    // A non-UTF-8 path can only be spelled with Unix's byte-string `OsStr`.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let not_utf8 = Path::new(std::ffi::OsStr::from_bytes(b"/dev/x\xff"));
        assert!(dev_tmpfs_agent_name(not_utf8).is_err());
    }
    for bad in ["/dev", "/dev/", "/dev/null", "/dev/shm", "/dev/full", "/dev/a/b", "/dev//x"] {
        assert!(dev_tmpfs_agent_name(Path::new(bad)).is_err(), "{bad} must be rejected");
        let mut spec = SpawnWorldSpec::new(
            WorldId::random(),
            EpochId::new(7).unwrap(),
            "/var/lib/forkloom/pool/worlds/w-x",
            GuestAgentSource::BindMountHostBinary {
                host_path: PathBuf::from("/usr/lib/forkloom/aos-guest"),
                guest_mount_path: PathBuf::from(bad),
            },
        );
        spec.handshake_timeout = Duration::from_secs(1);
        assert!(spec.validate().is_err(), "{bad} must fail validation");
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn namespace_driver_returns_unsupported_platform_on_non_linux() {
    let driver = NamespaceDriver::new();
    assert_eq!(driver.driver_name(), "namespace");
    let spec = SpawnWorldSpec::new(
        WorldId::random(),
        EpochId::new(1).unwrap(),
        "/tmp/fake-rootfs",
        GuestAgentSource::InRootfs(PathBuf::from("/sbin/init")),
    );
    assert!(matches!(
        driver.spawn_world(spec),
        Err(SandboxError::UnsupportedPlatform(_))
    ));
}

// ---------------------------------------------------------------------------
// 3. Bidirectional In-Memory Transport Round-Trip with Real `aos_guest::AgentServer`
// ---------------------------------------------------------------------------

struct PipeInner {
    buf: VecDeque<u8>,
    closed: bool,
}

fn in_mem_pipe() -> (InMemReader, InMemWriter) {
    let state = Arc::new((
        Mutex::new(PipeInner {
            buf: VecDeque::new(),
            closed: false,
        }),
        Condvar::new(),
    ));
    (
        InMemReader {
            state: Arc::clone(&state),
        },
        InMemWriter { state },
    )
}

struct InMemReader {
    state: Arc<(Mutex<PipeInner>, Condvar)>,
}

impl Read for InMemReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let (lock, cvar) = &*self.state;
        let mut guard = lock.lock().unwrap();
        while guard.buf.is_empty() && !guard.closed {
            guard = cvar.wait(guard).unwrap();
        }
        let mut n = 0;
        while n < out.len() {
            let Some(b) = guard.buf.pop_front() else {
                break;
            };
            out[n] = b;
            n += 1;
        }
        Ok(n)
    }
}

struct InMemWriter {
    state: Arc<(Mutex<PipeInner>, Condvar)>,
}

impl Write for InMemWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let (lock, cvar) = &*self.state;
        let mut guard = lock.lock().unwrap();
        if guard.closed {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed"));
        }
        guard.buf.extend(data);
        cvar.notify_all();
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for InMemWriter {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.state;
        let mut guard = lock.lock().unwrap();
        guard.closed = true;
        cvar.notify_all();
    }
}

struct FakeGuestBackend;

impl GuestBackend for FakeGuestBackend {
    fn run_exec(
        &self,
        spec: ExecSpec,
        on_chunk: &mut dyn FnMut(OutputStream, &[u8]) -> io::Result<()>,
    ) -> Result<ExecOutcome, BackendError> {
        let out_bytes = format!("ran:{}", spec.argv.join(" ")).into_bytes();
        let err_bytes = b"stderr-note".to_vec();
        let stdout = drain_stream(
            Cursor::new(out_bytes),
            spec.max_output_bytes,
            spec.stream_chunk_bytes,
            |c| on_chunk(OutputStream::Stdout, c),
        )
        .map_err(|e| BackendError::new(ErrorCode::ExecFailed, e.to_string()))?;
        let stderr = drain_stream(
            Cursor::new(err_bytes),
            spec.max_output_bytes,
            spec.stream_chunk_bytes,
            |c| on_chunk(OutputStream::Stderr, c),
        )
        .map_err(|e| BackendError::new(ErrorCode::ExecFailed, e.to_string()))?;

        Ok(ExecOutcome {
            exit_code: Some(0),
            signal: None,
            timed_out: false,
            cgroup_killed: false,
            duration: Duration::from_millis(1),
            stdout,
            stderr,
        })
    }

    fn run_pre_freeze_hook(&self, _argv: &[String], _timeout: Duration) -> Result<(), BackendError> {
        Ok(())
    }

    fn freeze_workload(&self, _timeout: Duration) -> Result<Duration, BackendError> {
        Ok(Duration::from_millis(1))
    }

    fn unfreeze_workload(&self, _timeout: Duration) -> Result<Duration, BackendError> {
        Ok(Duration::from_millis(1))
    }

    fn sync_filesystems(&self, paths: &[String]) -> Result<SyncOutcome, BackendError> {
        Ok(SyncOutcome {
            synced_paths: paths.len(),
            elapsed: Duration::from_millis(1),
        })
    }

    fn reseed_entropy(&self, _entropy: &[u8; RESEED_ENTROPY_LEN]) -> Result<(), BackendError> {
        Ok(())
    }

    fn sync_clock_realtime(&self, _secs: i64, _nanos: u32) -> Result<(), BackendError> {
        Ok(())
    }

    fn kill_external_tcp(&self) -> Result<SocketKillReport, BackendError> {
        Ok(SocketKillReport::default())
    }
}

#[test]
fn world_handle_roundtrips_ping_streaming_exec_freeze_and_idempotent_destroy() {
    let (mut srv_rd, cli_wr) = in_mem_pipe();
    let (cli_rd, mut srv_wr) = in_mem_pipe();

    let server_thread = thread::spawn(move || {
        let mut srv = AgentServer::new(FakeGuestBackend);
        srv.serve_connection(&mut srv_rd, &mut srv_wr).unwrap();
    });

    let destroy_count = Arc::new(AtomicUsize::new(0));
    let destroy_count_cb = Arc::clone(&destroy_count);

    let info = WorldInfo {
        world_id: WorldId::random(),
        epoch: EpochId::new(1).unwrap(),
        driver_name: "in-memory-test",
        host_pid: Some(4242),
        cgroup_path: None,
        seccomp_enabled: true,
        userns_enabled: true,
        netns_isolated: true,
    };

    let client = GuestRpcClient::new(cli_rd, cli_wr);
    let backend = RpcWorldBackend::new(info, client, move || {
        destroy_count_cb.fetch_add(1, Ordering::SeqCst);
        Ok(())
    });
    let mut handle = WorldHandle::from_backend(Box::new(backend));

    // 1. Ping
    let pong = handle.ping(777).unwrap();
    assert_eq!(pong.nonce, 777);
    assert_eq!(pong.state, AgentState::Ready);

    // 2. Streaming Exec
    let mut req = ExecRequest::new("e1", vec!["echo".into(), "hello-sandbox".into()]);
    req.stream_chunk_bytes = Some(4);
    let mut streamed_out = Vec::new();
    let mut streamed_err = Vec::new();
    let reply = handle
        .exec_streaming(req, |chunk| match chunk.stream {
            OutputStream::Stdout => streamed_out.extend_from_slice(&chunk.data),
            OutputStream::Stderr => streamed_err.extend_from_slice(&chunk.data),
        })
        .unwrap();
    assert_eq!(reply.exit_code, Some(0));
    assert!(!reply.cgroup_killed);
    assert_eq!(streamed_out, b"ran:echo hello-sandbox");
    assert_eq!(streamed_err, b"stderr-note");
    assert_eq!(reply.stdout.head.as_slice(), b"ran:echo hello-sandbox");

    // 3. FreezeAndSync -> FrozenAck { disk_clean: true }
    let freeze = handle.freeze_and_sync(FreezeOptions::disk_clean()).unwrap();
    assert!(freeze.disk_clean);
    assert_eq!(freeze.synced_paths, 1);

    // 4. Exec while frozen -> GuestError(AgentFrozen)
    let err = handle
        .exec(ExecRequest::new("e2", vec!["/bin/true".into()]))
        .unwrap_err();
    assert!(matches!(
        err,
        SandboxError::GuestError {
            code: ErrorCode::AgentFrozen,
            ..
        }
    ));

    // 5. Idempotent destroy & post-destroy guard
    handle.destroy().unwrap();
    handle.destroy().unwrap();
    assert_eq!(destroy_count.load(Ordering::SeqCst), 1);
    assert!(matches!(handle.ping(1), Err(SandboxError::WorldDestroyed)));
    assert!(matches!(
        handle.unfreeze(Duration::from_secs(1)),
        Err(SandboxError::WorldDestroyed)
    ));

    drop(handle);
    assert_eq!(destroy_count.load(Ordering::SeqCst), 1);
    server_thread.join().unwrap();
}

struct StatefulFreezeMockBackend {
    info: WorldInfo,
    frozen: bool,
    disk_clean: bool,
    unfreeze_calls: usize,
}

impl WorldBackend for StatefulFreezeMockBackend {
    fn info(&self) -> &WorldInfo {
        &self.info
    }

    fn ping(&mut self, nonce: u64) -> Result<PingReply, SandboxError> {
        let state = if self.frozen {
            AgentState::Frozen {
                disk_clean: self.disk_clean,
            }
        } else {
            AgentState::Ready
        };
        Ok(PingReply {
            nonce,
            state,
            uptime_ms: 10,
            pid: 1,
            epoch_generation: 0,
            features: 0,
        })
    }

    fn exec_streaming(
        &mut self,
        req: ExecRequest,
        _on_chunk: &mut dyn FnMut(ExecOutputChunk),
    ) -> Result<ExecReply, SandboxError> {
        if self.frozen {
            return Err(SandboxError::GuestError {
                code: ErrorCode::AgentFrozen,
                message: "world is frozen".to_owned(),
            });
        }
        Ok(ExecReply {
            exec_id: req.exec_id,
            exit_code: Some(0),
            signal: None,
            timed_out: false,
            cgroup_killed: false,
            duration_ms: 1,
            stdout: Default::default(),
            stderr: Default::default(),
        })
    }

    fn freeze_and_sync(&mut self, opts: FreezeOptions) -> Result<FreezeReply, SandboxError> {
        if self.frozen {
            return Err(SandboxError::GuestError {
                code: ErrorCode::InvalidStateTransition,
                message: "already frozen".to_owned(),
            });
        }
        self.frozen = true;
        self.disk_clean = opts.perform_syncfs;
        Ok(FreezeReply {
            disk_clean: opts.perform_syncfs,
            frozen_elapsed_ms: 1,
            syncfs_elapsed_ms: 1,
            synced_paths: usize::from(opts.perform_syncfs),
        })
    }

    fn unfreeze(&mut self, timeout: Duration) -> Result<(), SandboxError> {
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
        self.frozen = false;
        self.disk_clean = false;
        self.unfreeze_calls += 1;
        Ok(())
    }

    fn destroy(&mut self) -> Result<(), SandboxError> {
        Ok(())
    }
}

#[test]
fn world_handle_freeze_unfreeze_resume_exec_lifecycle() {
    let info = WorldInfo {
        world_id: WorldId::random(),
        epoch: EpochId::new(2).unwrap(),
        driver_name: "stateful-mock",
        host_pid: Some(100),
        cgroup_path: None,
        seccomp_enabled: true,
        userns_enabled: true,
        netns_isolated: true,
    };
    let backend = StatefulFreezeMockBackend {
        info,
        frozen: false,
        disk_clean: false,
        unfreeze_calls: 0,
    };
    let mut handle = WorldHandle::from_backend(Box::new(backend));

    // Unfreeze before freeze -> InvalidStateTransition.
    let err = handle.unfreeze(Duration::from_secs(5)).unwrap_err();
    assert!(matches!(
        err,
        SandboxError::GuestError {
            code: ErrorCode::InvalidStateTransition,
            ..
        }
    ));

    // Exec -> FreezeAndSync -> Exec blocked (AgentFrozen) -> Ping Frozen.
    assert_eq!(
        handle
            .exec(ExecRequest::new("pre-freeze", vec!["/bin/true".into()]))
            .unwrap()
            .exit_code,
        Some(0)
    );
    let f = handle.freeze_and_sync(FreezeOptions::disk_clean()).unwrap();
    assert!(f.disk_clean);
    assert!(matches!(
        handle.ping(10).unwrap().state,
        AgentState::Frozen { disk_clean: true }
    ));
    assert!(matches!(
        handle.exec(ExecRequest::new("blocked", vec!["/bin/true".into()])),
        Err(SandboxError::GuestError {
            code: ErrorCode::AgentFrozen,
            ..
        })
    ));

    // Unfreeze -> Ping Ready -> subsequent Exec succeeds!
    handle.unfreeze(Duration::from_secs(5)).unwrap();
    assert_eq!(handle.ping(11).unwrap().state, AgentState::Ready);
    assert_eq!(
        handle
            .exec(ExecRequest::new("post-unfreeze", vec!["/bin/true".into()]))
            .unwrap()
            .exit_code,
        Some(0)
    );
}
