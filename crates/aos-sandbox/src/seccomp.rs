//! Pure-Rust Linux `x86_64` seccomp-BPF filter compiler & cBPF evaluator.
//!
//! Enforces `docs/ARCHITECTURE_V2.md` §5.1 and §7.4 hardening baseline:
//! - Validates `AUDIT_ARCH_X86_64` and rejects x32 ABI syscalls (`KILL_PROCESS`).
//! - Intercepts `ioctl(fd, cmd, ...)` where `((cmd >> 8) & 0xFF) == 0x94` (`BTRFS_IOCTL_MAGIC`)
//!   and returns **`EOPNOTSUPP`** (`SECCOMP_RET_ERRNO | 95`), NEVER `SECCOMP_RET_KILL`,
//!   so `cp` and standard tools gracefully fall back to regular copies instead of dying on `SIGSYS`.
//! - Blocks nested namespace creation:
//!   - `clone(flags, ...)` with any `CLONE_NEW*` bit (including `CLONE_NEWUSER`) -> `EPERM`
//!   - `clone3` -> `ENOSYS` (so glibc/musl `pthread_create` transparently falls back to `clone(2)`!)
//!   - `unshare`, `setns` -> `EPERM`
//! - Blocks mount family (`mount`, `umount2`, `pivot_root`, `open_tree`, `move_mount`,
//!   `fsopen`, `fsconfig`, `fsmount`, `fspick`, `mount_setattr`) -> `EPERM`
//! - Blocks `io_uring_*`, `bpf`, `ptrace`, `kexec_load`, `kexec_file_load` and the keyring calls
//!   (`add_key`, `request_key`, `keyctl`) -> `EPERM`
//! - Keeps workloads, which share `aos-guest`'s uid, off PID 1 -> `EPERM`:
//!   - `prlimit64` on any pid but `0` (every thread id of `aos-guest` shares its limits)
//!   - `setpriority` / `ioprio_set` on process groups, users, or PID 1
//!   - `sched_setparam`, `sched_setscheduler`, `sched_setaffinity`, `sched_setattr` on PID 1
//!
//! Compiled with `#![forbid(unsafe_code)]` and includes a pure-Rust cBPF VM evaluator
//! so every jump offset, bitmask, and return code is unit-tested cross-platform.

#![forbid(unsafe_code)]

// ---------------------------------------------------------------------------
// Linux cBPF & seccomp ABI constants (x86_64)
// ---------------------------------------------------------------------------

pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
pub const SECCOMP_RET_DATA: u32 = 0x0000_FFFF;

// Linux x86_64 errno values.
pub const EPERM: u32 = 1;
pub const ENOSYS: u32 = 38;
pub const EOPNOTSUPP: u32 = 95;

// Linux `BTRFS_IOCTL_MAGIC` (`include/uapi/linux/btrfs.h`).
pub const BTRFS_IOCTL_MAGIC: u32 = 0x94;

// Linux `CLONE_NEW*` flags (`include/uapi/linux/sched.h`).
pub const CLONE_NEWTIME: u32 = 0x0000_0080;
pub const CLONE_NEWNS: u32 = 0x0002_0000;
pub const CLONE_NEWCGROUP: u32 = 0x0200_0000;
pub const CLONE_NEWUTS: u32 = 0x0400_0000;
pub const CLONE_NEWIPC: u32 = 0x0800_0000;
pub const CLONE_NEWUSER: u32 = 0x1000_0000;
pub const CLONE_NEWPID: u32 = 0x2000_0000;
pub const CLONE_NEWNET: u32 = 0x4000_0000;
pub const CLONE_NEW_ALL_MASK: u32 = CLONE_NEWTIME
    | CLONE_NEWNS
    | CLONE_NEWCGROUP
    | CLONE_NEWUTS
    | CLONE_NEWIPC
    | CLONE_NEWUSER
    | CLONE_NEWPID
    | CLONE_NEWNET;

// Exact Linux x86_64 syscall numbers (`arch/x86/entry/syscalls/syscall_64.tbl`).
pub mod nr {
    pub const IOCTL: u32 = 16;
    pub const CLONE: u32 = 56;
    pub const PTRACE: u32 = 101;
    pub const SYSLOG: u32 = 103;
    pub const SETPRIORITY: u32 = 141;
    pub const SCHED_SETPARAM: u32 = 142;
    pub const SCHED_SETSCHEDULER: u32 = 144;
    pub const PIVOT_ROOT: u32 = 155;
    pub const MOUNT: u32 = 165;
    pub const UMOUNT2: u32 = 166;
    pub const SCHED_SETAFFINITY: u32 = 203;
    pub const KEXEC_LOAD: u32 = 246;
    pub const ADD_KEY: u32 = 248;
    pub const REQUEST_KEY: u32 = 249;
    pub const KEYCTL: u32 = 250;
    pub const IOPRIO_SET: u32 = 251;
    pub const UNSHARE: u32 = 272;
    pub const PRLIMIT64: u32 = 302;
    pub const SETNS: u32 = 308;
    pub const SCHED_SETATTR: u32 = 314;
    pub const KEXEC_FILE_LOAD: u32 = 320;
    pub const BPF: u32 = 321;
    pub const IO_URING_SETUP: u32 = 425;
    pub const IO_URING_ENTER: u32 = 426;
    pub const IO_URING_REGISTER: u32 = 427;
    pub const OPEN_TREE: u32 = 428;
    pub const MOVE_MOUNT: u32 = 429;
    pub const FSOPEN: u32 = 430;
    pub const FSCONFIG: u32 = 431;
    pub const FSMOUNT: u32 = 432;
    pub const FSPICK: u32 = 433;
    pub const CLONE3: u32 = 435;
    pub const MOUNT_SETATTR: u32 = 442;
}

/// Unconditionally blocked syscalls returning `EPERM` per `ARCHITECTURE_V2.md` §7.4.
pub const BLOCKED_EPERM_SYSCALLS: &[u32] = &[
    nr::UNSHARE,
    nr::SETNS,
    nr::MOUNT,
    nr::UMOUNT2,
    nr::PIVOT_ROOT,
    nr::OPEN_TREE,
    nr::MOVE_MOUNT,
    nr::FSOPEN,
    nr::FSCONFIG,
    nr::FSMOUNT,
    nr::FSPICK,
    nr::MOUNT_SETATTR,
    nr::IO_URING_SETUP,
    nr::IO_URING_ENTER,
    nr::IO_URING_REGISTER,
    nr::BPF,
    nr::PTRACE,
    nr::KEXEC_LOAD,
    nr::KEXEC_FILE_LOAD,
    nr::ADD_KEY,
    nr::REQUEST_KEY,
    nr::KEYCTL,
    // The log is the whole host's, and many distributions let anyone read it.
    nr::SYSLOG,
];

/// `setpriority(2)` `which` value for a single process.
const PRIO_PROCESS: u32 = 0;
/// `ioprio_set(2)` `which` value for a single process.
const IOPRIO_WHO_PROCESS: u32 = 1;
/// The only pid `aos-guest` can have inside the world's pid namespace.
const GUEST_PID: u32 = 1;

// cBPF instruction opcodes (`include/uapi/linux/bpf_common.h`, `filter.h`).
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;

const BPF_ALU: u16 = 0x04;
const BPF_AND: u16 = 0x50;
const BPF_RSH: u16 = 0x70;

const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JGE: u16 = 0x30;
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;

const BPF_RET: u16 = 0x06;

// Offsets inside `struct seccomp_data` (x86_64 little-endian):
//   u32 nr                  @ 0
//   u32 arch                @ 4
//   u64 instruction_pointer @ 8
//   u64 args[6]             @ 16 (arg i low32 = 16 + 8*i, high32 = 20 + 8*i)
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const OFF_ARG0_LO: u32 = 16;
const OFF_ARG1_LO: u32 = 24;

/// Exact C ABI layout of Linux `struct sock_filter`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

impl SockFilter {
    pub const fn stmt(code: u16, k: u32) -> Self {
        Self {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    pub const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> Self {
        Self { code, jt, jf, k }
    }
}

/// Pure-Rust mirror of Linux `struct seccomp_data` for cross-platform BPF evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeccompData {
    pub nr: u32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

impl SeccompData {
    pub const fn x86_64(nr: u32, args: [u64; 6]) -> Self {
        Self {
            nr,
            arch: AUDIT_ARCH_X86_64,
            instruction_pointer: 0,
            args,
        }
    }

    /// Read a little-endian 32-bit word at byte offset `off` inside `struct seccomp_data`.
    pub fn load_word(&self, off: u32) -> Option<u32> {
        match off {
            0 => Some(self.nr),
            4 => Some(self.arch),
            8 => Some(self.instruction_pointer as u32),
            12 => Some((self.instruction_pointer >> 32) as u32),
            16..=60 if off.is_multiple_of(4) => {
                let idx = ((off - 16) / 8) as usize;
                let hi = !(off - 16).is_multiple_of(8);
                let val = self.args[idx];
                Some(if hi { (val >> 32) as u32 } else { val as u32 })
            }
            _ => None,
        }
    }
}

/// Build the return value for `SECCOMP_RET_ERRNO | errno`.
pub const fn ret_errno(errno: u32) -> u32 {
    SECCOMP_RET_ERRNO | (errno & SECCOMP_RET_DATA)
}

/// Jump targets inside the program, resolved by [`Asm::finish`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Label {
    Allow,
    Eperm,
    Enosys,
    Eopnotsupp,
    Kill,
    IoctlCheck,
    CloneCheck,
    OwnPidOnly,
    NotGuestPid,
    PrioCheck,
    IoprioCheck,
    LinkatCheck,
    FcntlCheck,
    ProtCheck,
    ArchPrctlCheck,
    SendtoCheck,
    WriteCheck,
    OpenatCheck,
    Deny,
    Enotty,
}

/// Minimal forward-only cBPF assembler: every jump names a label or falls through.
#[derive(Default)]
struct Asm {
    prog: Vec<SockFilter>,
    labels: Vec<(Label, usize)>,
    jumps: Vec<(usize, Option<Label>, Option<Label>)>,
}

impl Asm {
    fn stmt(&mut self, code: u16, k: u32) {
        self.prog.push(SockFilter::stmt(code, k));
    }

    /// Conditional jump against `k`; `None` falls through to the next instruction.
    fn jump(&mut self, code: u16, k: u32, jt: Option<Label>, jf: Option<Label>) {
        self.jumps.push((self.prog.len(), jt, jf));
        self.prog.push(SockFilter::jump(code, k, 0, 0));
    }

    fn label(&mut self, label: Label) {
        self.labels.push((label, self.prog.len()));
    }

    fn finish(mut self) -> Vec<SockFilter> {
        for &(from, jt, jf) in &self.jumps {
            let rel = |target: Option<Label>| -> u8 {
                let Some(label) = target else { return 0 };
                let to = self
                    .labels
                    .iter()
                    .find(|(l, _)| *l == label)
                    .map(|(_, i)| *i)
                    .expect("seccomp BPF label must be placed");
                let delta = to
                    .checked_sub(from + 1)
                    .expect("seccomp BPF jumps must always move forward");
                u8::try_from(delta).expect("seccomp BPF jump offset fits in u8")
            };
            let (t, f) = (rel(jt), rel(jf));
            self.prog[from].jt = t;
            self.prog[from].jf = f;
        }
        self.prog
    }
}

/// Compile the strict §7.4 + §5.1 `x86_64` seccomp-BPF program.
///
/// Layout: arch and x32 checks, one `JEQ` per syscall that needs a decision (jumping to an
/// argument check or straight to a return), fallthrough `ALLOW`, the argument checks, then the
/// shared terminal returns. All jumps move forward and fit in `u8`.
pub fn build_x86_64_baseline_filter() -> Vec<SockFilter> {
    use Label::*;
    const JEQ: u16 = BPF_JMP | BPF_JEQ | BPF_K;
    const LD: u16 = BPF_LD | BPF_W | BPF_ABS;
    let mut a = Asm::default();

    // Wrong architecture or x32 ABI -> KILL_PROCESS.
    a.stmt(LD, OFF_ARCH);
    a.jump(JEQ, AUDIT_ARCH_X86_64, None, Some(Kill));
    a.stmt(LD, OFF_NR);
    a.jump(BPF_JMP | BPF_JGE | BPF_K, X32_SYSCALL_BIT, Some(Kill), None);

    // Dispatch on the syscall number (still in the accumulator).
    let dispatch = [
        (nr::IOCTL, IoctlCheck),
        (nr::CLONE, CloneCheck),
        // ENOSYS makes glibc/musl `pthread_create` fall back to clone(2).
        (nr::CLONE3, Enosys),
        (nr::PRLIMIT64, OwnPidOnly),
        (nr::SETPRIORITY, PrioCheck),
        (nr::IOPRIO_SET, IoprioCheck),
        (nr::SCHED_SETPARAM, NotGuestPid),
        (nr::SCHED_SETSCHEDULER, NotGuestPid),
        (nr::SCHED_SETAFFINITY, NotGuestPid),
        (nr::SCHED_SETATTR, NotGuestPid),
    ];
    for (sys_nr, target) in dispatch {
        a.jump(JEQ, sys_nr, Some(target), None);
    }
    for &sys_nr in BLOCKED_EPERM_SYSCALLS {
        a.jump(JEQ, sys_nr, Some(Eperm), None);
    }
    a.stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

    // ((args[1] as u32 >> 8) & 0xFF) == BTRFS_IOCTL_MAGIC -> EOPNOTSUPP.
    a.label(IoctlCheck);
    a.stmt(LD, OFF_ARG1_LO);
    a.stmt(BPF_ALU | BPF_RSH | BPF_K, 8);
    a.stmt(BPF_ALU | BPF_AND | BPF_K, 0xFF);
    a.jump(JEQ, BTRFS_IOCTL_MAGIC, Some(Eopnotsupp), Some(Allow));

    // Any CLONE_NEW* flag -> EPERM.
    a.label(CloneCheck);
    a.stmt(LD, OFF_ARG0_LO);
    a.jump(BPF_JMP | BPF_JSET | BPF_K, CLONE_NEW_ALL_MASK, Some(Eperm), Some(Allow));

    // Pid arguments are C ints, so the low word is what the kernel uses.
    a.label(OwnPidOnly);
    a.stmt(LD, OFF_ARG0_LO);
    a.jump(JEQ, 0, Some(Allow), Some(Eperm));

    // setpriority(which, who) / ioprio_set(which, who): one process, and not PID 1.
    for (label, single_process) in [(PrioCheck, PRIO_PROCESS), (IoprioCheck, IOPRIO_WHO_PROCESS)] {
        a.label(label);
        a.stmt(LD, OFF_ARG0_LO);
        a.jump(JEQ, single_process, None, Some(Eperm));
        a.stmt(LD, OFF_ARG1_LO);
        a.jump(JEQ, GUEST_PID, Some(Eperm), Some(Allow));
    }

    a.label(NotGuestPid);
    a.stmt(LD, OFF_ARG0_LO);
    a.jump(JEQ, GUEST_PID, Some(Eperm), Some(Allow));

    for (label, ret) in [
        (Allow, SECCOMP_RET_ALLOW),
        (Eperm, ret_errno(EPERM)),
        (Enosys, ret_errno(ENOSYS)),
        (Eopnotsupp, ret_errno(EOPNOTSUPP)),
        (Kill, SECCOMP_RET_KILL_PROCESS),
    ] {
        a.label(label);
        a.stmt(BPF_RET | BPF_K, ret);
    }
    a.finish()
}

/// x86_64 numbers of the syscalls the unpack worker allowlist names.
pub mod worker_nr {
    pub const READ: u32 = 0;
    pub const WRITE: u32 = 1;
    pub const CLOSE: u32 = 3;
    pub const FSTAT: u32 = 5;
    pub const LSEEK: u32 = 8;
    pub const MMAP: u32 = 9;
    pub const MPROTECT: u32 = 10;
    pub const MUNMAP: u32 = 11;
    pub const BRK: u32 = 12;
    pub const RT_SIGPROCMASK: u32 = 14;
    pub const RT_SIGRETURN: u32 = 15;
    pub const PREAD64: u32 = 17;
    pub const READV: u32 = 19;
    pub const WRITEV: u32 = 20;
    pub const MREMAP: u32 = 25;
    pub const MADVISE: u32 = 28;
    pub const SENDMSG: u32 = 46;
    pub const RECVMSG: u32 = 47;
    pub const EXECVE: u32 = 59;
    pub const EXIT: u32 = 60;
    pub const FCNTL: u32 = 72;
    pub const FCHMOD: u32 = 91;
    pub const FCHOWN: u32 = 93;
    pub const GETUID: u32 = 102;
    pub const GETGID: u32 = 104;
    pub const GETEUID: u32 = 107;
    pub const GETEGID: u32 = 108;
    pub const SIGALTSTACK: u32 = 131;
    pub const FUTEX: u32 = 202;
    pub const CLOCK_GETTIME: u32 = 228;
    pub const EXIT_GROUP: u32 = 231;
    pub const OPENAT: u32 = 257;
    pub const MKDIRAT: u32 = 258;
    pub const FCHOWNAT: u32 = 260;
    pub const NEWFSTATAT: u32 = 262;
    pub const LINKAT: u32 = 265;
    pub const SYMLINKAT: u32 = 266;
    pub const GETRANDOM: u32 = 318;
    pub const STATX: u32 = 332;
    pub const OPENAT2: u32 = 437;
    // Of the jobs on layers only.
    pub const FTRUNCATE: u32 = 77;
    pub const FCHDIR: u32 = 81;
    pub const LSETXATTR: u32 = 189;
    pub const FSETXATTR: u32 = 190;
    pub const LGETXATTR: u32 = 192;
    pub const FGETXATTR: u32 = 193;
    pub const LLISTXATTR: u32 = 195;
    pub const FLISTXATTR: u32 = 196;
    pub const GETDENTS64: u32 = 217;
    pub const MKNODAT: u32 = 259;
    pub const UNLINKAT: u32 = 263;
    pub const RENAMEAT: u32 = 264;
    pub const READLINKAT: u32 = 267;
    pub const FCHMODAT: u32 = 268;
    pub const UTIMENSAT: u32 = 280;
    pub const SYNCFS: u32 = 306;
    pub const COPY_FILE_RANGE: u32 = 326;
    pub const SENDFILE: u32 = 40;
}

/// Syscalls the unpack worker may make with any arguments (R-009 design-final §四).
pub const UNPACK_WORKER_ALLOWED: &[u32] = &[
    worker_nr::READ,
    worker_nr::WRITE,
    worker_nr::PREAD64,
    worker_nr::READV,
    worker_nr::WRITEV,
    worker_nr::LSEEK,
    worker_nr::CLOSE,
    worker_nr::OPENAT,
    worker_nr::OPENAT2,
    worker_nr::MKDIRAT,
    worker_nr::SYMLINKAT,
    worker_nr::FCHOWN,
    worker_nr::FCHOWNAT,
    worker_nr::FCHMOD,
    worker_nr::NEWFSTATAT,
    worker_nr::FSTAT,
    worker_nr::STATX,
    worker_nr::RECVMSG,
    worker_nr::BRK,
    worker_nr::MUNMAP,
    worker_nr::MREMAP,
    worker_nr::MADVISE,
    worker_nr::FUTEX,
    worker_nr::GETRANDOM,
    worker_nr::RT_SIGRETURN,
    worker_nr::RT_SIGPROCMASK,
    worker_nr::SIGALTSTACK,
    worker_nr::EXIT,
    worker_nr::EXIT_GROUP,
    worker_nr::CLOCK_GETTIME,
    worker_nr::GETUID,
    worker_nr::GETEUID,
    worker_nr::GETGID,
    worker_nr::GETEGID,
];

/// What `aos-unpack` may call with any arguments while it copies or merges layers (R-046 design, D4).
/// `write` is checked: file contents have a call of their own, `copy_file_range` or `sendfile`.
pub const COPY_WORKER_ALLOWED: &[u32] = &[
    worker_nr::READ,
    worker_nr::LSEEK,
    worker_nr::CLOSE,
    worker_nr::OPENAT,
    worker_nr::MKDIRAT,
    worker_nr::MKNODAT,
    worker_nr::SYMLINKAT,
    worker_nr::READLINKAT,
    worker_nr::GETDENTS64,
    worker_nr::FCHDIR,
    worker_nr::FTRUNCATE,
    worker_nr::SYNCFS,
    worker_nr::FCHOWN,
    worker_nr::FCHOWNAT,
    worker_nr::FCHMOD,
    worker_nr::FCHMODAT,
    worker_nr::UTIMENSAT,
    worker_nr::FLISTXATTR,
    worker_nr::FGETXATTR,
    worker_nr::FSETXATTR,
    worker_nr::LLISTXATTR,
    worker_nr::LGETXATTR,
    worker_nr::LSETXATTR,
    worker_nr::NEWFSTATAT,
    worker_nr::FSTAT,
    worker_nr::RECVMSG,
    worker_nr::BRK,
    worker_nr::MUNMAP,
    worker_nr::MREMAP,
    worker_nr::MADVISE,
    worker_nr::FUTEX,
    worker_nr::GETRANDOM,
    worker_nr::RT_SIGRETURN,
    worker_nr::RT_SIGPROCMASK,
    worker_nr::SIGALTSTACK,
    worker_nr::EXIT,
    worker_nr::EXIT_GROUP,
];

/// The same while it deletes a tree. `openat` is checked as well: it only reads.
pub const DELETE_WORKER_ALLOWED: &[u32] = &[
    worker_nr::READ,
    worker_nr::LSEEK,
    worker_nr::CLOSE,
    worker_nr::GETDENTS64,
    worker_nr::UNLINKAT,
    worker_nr::RENAMEAT,
    worker_nr::FSTAT,
    worker_nr::RECVMSG,
    worker_nr::BRK,
    worker_nr::MUNMAP,
    worker_nr::MREMAP,
    worker_nr::MADVISE,
    worker_nr::FUTEX,
    worker_nr::RT_SIGRETURN,
    worker_nr::RT_SIGPROCMASK,
    worker_nr::SIGALTSTACK,
    worker_nr::EXIT,
    worker_nr::EXIT_GROUP,
];

/// `openat` flags with which a file could be changed: `O_WRONLY`, `O_RDWR`, `O_CREAT`, `O_TRUNC`.
pub const OPEN_TO_CHANGE: u32 = 0x3 | 0x40 | 0x200;

/// `fcntl` commands the worker may use (`F_GETFD`, `F_SETFD`, `F_GETFL`, `F_SETFL`).
pub const UNPACK_WORKER_FCNTL_CMDS: &[u32] = &[1, 2, 3, 4];
/// `PROT_EXEC`.
pub const PROT_EXEC: u32 = 0x4;

/// Compile the unpack worker's allowlist, installed by the worker itself before it reads any
/// input, on top of the baseline it was exec'd under.
///
/// Anything not listed returns `EPERM`. With conditions:
/// - `linkat` only with `flags == 0` (no `AT_EMPTY_PATH`, no `AT_SYMLINK_FOLLOW`);
/// - `fcntl` only with the commands in [`UNPACK_WORKER_FCNTL_CMDS`] (no `F_DUPFD*`);
/// - `mmap` / `mprotect` only without `PROT_EXEC`.
///
/// Each argument check also requires the high 32 bits to be zero.
pub fn build_x86_64_unpack_worker_filter() -> Vec<SockFilter> {
    unpack_worker_filter(&WorkerRules {
        allowed: UNPACK_WORKER_ALLOWED,
        contents: None,
        linkat: true,
        write_to: None,
        openat_reads: false,
        unlisted: ret_errno(EPERM),
    })
}

/// [`COPY_WORKER_ALLOWED`] and `copy_file_range`, and `linkat`, `fcntl` and `mmap` like
/// [`build_x86_64_unpack_worker_filter`]. `write` only to `ipc`. Anything else kills the worker.
pub fn build_x86_64_copy_worker_filter(ipc: u32) -> Vec<SockFilter> {
    layer_filter(ipc, worker_nr::COPY_FILE_RANGE)
}

/// [`build_x86_64_copy_worker_filter`] with `sendfile` instead: no kernel shares or copies a range
/// from an overlay to the filesystem below it.
pub fn build_x86_64_merge_worker_filter(ipc: u32) -> Vec<SockFilter> {
    layer_filter(ipc, worker_nr::SENDFILE)
}

fn layer_filter(ipc: u32, contents: u32) -> Vec<SockFilter> {
    unpack_worker_filter(&WorkerRules {
        allowed: COPY_WORKER_ALLOWED,
        contents: Some(contents),
        linkat: true,
        write_to: Some(ipc),
        openat_reads: false,
        unlisted: SECCOMP_RET_KILL_PROCESS,
    })
}

/// [`DELETE_WORKER_ALLOWED`], `write` only to `ipc`, and `openat` without [`OPEN_TO_CHANGE`].
/// Anything else kills the worker.
pub fn build_x86_64_delete_worker_filter(ipc: u32) -> Vec<SockFilter> {
    unpack_worker_filter(&WorkerRules {
        allowed: DELETE_WORKER_ALLOWED,
        contents: None,
        linkat: false,
        write_to: Some(ipc),
        openat_reads: true,
        unlisted: SECCOMP_RET_KILL_PROCESS,
    })
}

struct WorkerRules {
    /// With any arguments.
    allowed: &'static [u32],
    /// One more of these, for file contents.
    contents: Option<u32>,
    linkat: bool,
    /// The one descriptor for `write`, if that is not in `allowed`.
    write_to: Option<u32>,
    /// `openat`, not in `allowed` then, only without [`OPEN_TO_CHANGE`].
    openat_reads: bool,
    unlisted: u32,
}

fn unpack_worker_filter(rules: &WorkerRules) -> Vec<SockFilter> {
    use Label::*;
    const JEQ: u16 = BPF_JMP | BPF_JEQ | BPF_K;
    const LD: u16 = BPF_LD | BPF_W | BPF_ABS;
    let hi = |arg: u32| OFF_ARG0_LO + 8 * arg + 4;
    let lo = |arg: u32| OFF_ARG0_LO + 8 * arg;
    let mut a = Asm::default();

    a.stmt(LD, OFF_ARCH);
    a.jump(JEQ, AUDIT_ARCH_X86_64, None, Some(Kill));
    a.stmt(LD, OFF_NR);
    a.jump(BPF_JMP | BPF_JGE | BPF_K, X32_SYSCALL_BIT, Some(Kill), None);

    for &sys_nr in rules.allowed.iter().chain(&rules.contents) {
        a.jump(JEQ, sys_nr, Some(Allow), None);
    }
    if rules.linkat {
        a.jump(JEQ, worker_nr::LINKAT, Some(LinkatCheck), None);
    }
    if rules.write_to.is_some() {
        a.jump(JEQ, worker_nr::WRITE, Some(WriteCheck), None);
    }
    if rules.openat_reads {
        a.jump(JEQ, worker_nr::OPENAT, Some(OpenatCheck), None);
    }
    a.jump(JEQ, worker_nr::FCNTL, Some(FcntlCheck), None);
    a.jump(JEQ, worker_nr::MMAP, Some(ProtCheck), None);
    a.jump(JEQ, worker_nr::MPROTECT, Some(ProtCheck), None);
    a.stmt(BPF_RET | BPF_K, rules.unlisted);

    // linkat(olddirfd, oldpath, newdirfd, newpath, flags): flags == 0.
    if rules.linkat {
        a.label(LinkatCheck);
        a.stmt(LD, hi(4));
        a.jump(JEQ, 0, None, Some(Deny));
        a.stmt(LD, lo(4));
        a.jump(JEQ, 0, Some(Allow), Some(Deny));
    }

    // write(fd, ...).
    if let Some(fd) = rules.write_to {
        a.label(WriteCheck);
        a.stmt(LD, hi(0));
        a.jump(JEQ, 0, None, Some(Deny));
        a.stmt(LD, lo(0));
        a.jump(JEQ, fd, Some(Allow), Some(Deny));
    }

    // openat(dirfd, path, flags, ...).
    if rules.openat_reads {
        a.label(OpenatCheck);
        a.stmt(LD, hi(2));
        a.jump(JEQ, 0, None, Some(Deny));
        a.stmt(LD, lo(2));
        a.jump(
            BPF_JMP | BPF_JSET | BPF_K,
            OPEN_TO_CHANGE,
            Some(Deny),
            Some(Allow),
        );
    }

    // fcntl(fd, cmd, ...): cmd in the allowed set.
    a.label(FcntlCheck);
    a.stmt(LD, hi(1));
    a.jump(JEQ, 0, None, Some(Deny));
    a.stmt(LD, lo(1));
    for &cmd in UNPACK_WORKER_FCNTL_CMDS {
        a.jump(JEQ, cmd, Some(Allow), None);
    }
    a.stmt(BPF_RET | BPF_K, rules.unlisted);

    // mmap(addr, len, prot, ...) / mprotect(addr, len, prot): no PROT_EXEC.
    a.label(ProtCheck);
    a.stmt(LD, hi(2));
    a.jump(JEQ, 0, None, Some(Deny));
    a.stmt(LD, lo(2));
    a.jump(
        BPF_JMP | BPF_JSET | BPF_K,
        PROT_EXEC,
        Some(Deny),
        Some(Allow),
    );

    for (label, ret) in [
        (Allow, SECCOMP_RET_ALLOW),
        (Deny, rules.unlisted),
        (Kill, SECCOMP_RET_KILL_PROCESS),
    ] {
        a.label(label);
        a.stmt(BPF_RET | BPF_K, ret);
    }
    a.finish()
}

/// x86_64 numbers of the syscalls the gateway filter names that [`worker_nr`] lacks.
pub mod gateway_nr {
    pub const SENDTO: u32 = 44;
    pub const RECVFROM: u32 = 45;
    pub const SHUTDOWN: u32 = 48;
    pub const GETPEERNAME: u32 = 52;
    pub const EPOLL_WAIT: u32 = 232;
    pub const EPOLL_CTL: u32 = 233;
    pub const EPOLL_PWAIT: u32 = 281;
    pub const ACCEPT4: u32 = 288;
}

/// Syscalls `aos-gw-worker` may make with any arguments (R-023 design, section 4).
///
/// It only ever works on descriptors `agentd` handed it, so nothing here creates a socket or
/// names an address: no `socket`, `connect`, `bind`, `listen`, `sendmsg`, `setsockopt` or
/// `ioctl`.
pub const GATEWAY_WORKER_ALLOWED: &[u32] = &[
    worker_nr::READ,
    worker_nr::WRITE,
    worker_nr::READV,
    worker_nr::WRITEV,
    worker_nr::CLOSE,
    worker_nr::RECVMSG,
    gateway_nr::RECVFROM,
    gateway_nr::SHUTDOWN,
    gateway_nr::GETPEERNAME,
    gateway_nr::ACCEPT4,
    gateway_nr::EPOLL_WAIT,
    gateway_nr::EPOLL_PWAIT,
    gateway_nr::EPOLL_CTL,
    worker_nr::BRK,
    worker_nr::MUNMAP,
    worker_nr::MREMAP,
    worker_nr::MADVISE,
    worker_nr::FUTEX,
    worker_nr::GETRANDOM,
    worker_nr::CLOCK_GETTIME,
    worker_nr::RT_SIGRETURN,
    worker_nr::RT_SIGPROCMASK,
    worker_nr::SIGALTSTACK,
    worker_nr::EXIT,
    worker_nr::EXIT_GROUP,
];

/// The only `sendto` flags allowed: `MSG_DONTWAIT | MSG_NOSIGNAL`.
pub const GATEWAY_SENDTO_FLAGS: u32 = 0x40 | 0x4000;

/// Compile the allowlist `aos-gw-worker` installs before it reads its configuration, on top of
/// the baseline it was exec'd under. Anything not listed returns `unlisted`. With conditions:
/// - `sendto` only without an address and with [`GATEWAY_SENDTO_FLAGS`]. `MSG_FASTOPEN` opens
///   a connection to any address, and the upstream sockets live in the host's network
///   namespace, so it would undo the ban on `connect`;
/// - `fcntl` only with the commands in [`UNPACK_WORKER_FCNTL_CMDS`];
/// - `mmap` / `mprotect` only without `PROT_EXEC`.
pub fn build_x86_64_gateway_worker_filter(unlisted: u32) -> Vec<SockFilter> {
    use Label::*;
    const JEQ: u16 = BPF_JMP | BPF_JEQ | BPF_K;
    const LD: u16 = BPF_LD | BPF_W | BPF_ABS;
    let hi = |arg: u32| OFF_ARG0_LO + 8 * arg + 4;
    let lo = |arg: u32| OFF_ARG0_LO + 8 * arg;
    let mut a = Asm::default();

    a.stmt(LD, OFF_ARCH);
    a.jump(JEQ, AUDIT_ARCH_X86_64, None, Some(Kill));
    a.stmt(LD, OFF_NR);
    a.jump(BPF_JMP | BPF_JGE | BPF_K, X32_SYSCALL_BIT, Some(Kill), None);

    for &sys_nr in GATEWAY_WORKER_ALLOWED {
        a.jump(JEQ, sys_nr, Some(Allow), None);
    }
    a.jump(JEQ, gateway_nr::SENDTO, Some(SendtoCheck), None);
    a.jump(JEQ, worker_nr::FCNTL, Some(FcntlCheck), None);
    a.jump(JEQ, worker_nr::MMAP, Some(ProtCheck), None);
    a.jump(JEQ, worker_nr::MPROTECT, Some(ProtCheck), None);
    a.stmt(BPF_RET | BPF_K, unlisted);

    // sendto(fd, buf, len, flags, addr, addrlen).
    a.label(SendtoCheck);
    a.stmt(LD, hi(3));
    a.jump(JEQ, 0, None, Some(Deny));
    a.stmt(LD, lo(3));
    a.jump(
        BPF_JMP | BPF_JSET | BPF_K,
        !GATEWAY_SENDTO_FLAGS,
        Some(Deny),
        None,
    );
    a.stmt(LD, hi(4));
    a.jump(JEQ, 0, None, Some(Deny));
    a.stmt(LD, lo(4));
    a.jump(JEQ, 0, Some(Allow), Some(Deny));

    a.label(FcntlCheck);
    a.stmt(LD, hi(1));
    a.jump(JEQ, 0, None, Some(Deny));
    a.stmt(LD, lo(1));
    for &cmd in UNPACK_WORKER_FCNTL_CMDS {
        a.jump(JEQ, cmd, Some(Allow), None);
    }
    a.stmt(BPF_RET | BPF_K, unlisted);

    a.label(ProtCheck);
    a.stmt(LD, hi(2));
    a.jump(JEQ, 0, None, Some(Deny));
    a.stmt(LD, lo(2));
    a.jump(
        BPF_JMP | BPF_JSET | BPF_K,
        PROT_EXEC,
        Some(Deny),
        Some(Allow),
    );

    for (label, ret) in [
        (Allow, SECCOMP_RET_ALLOW),
        (Deny, unlisted),
        (Kill, SECCOMP_RET_KILL_PROCESS),
    ] {
        a.label(label);
        a.stmt(BPF_RET | BPF_K, ret);
    }
    a.finish()
}

/// x86_64 numbers of the syscalls the materialize filter names that [`worker_nr`] lacks.
pub mod mkfs_nr {
    pub const OPEN: u32 = 2;
    pub const STAT: u32 = 4;
    pub const LSTAT: u32 = 6;
    pub const PWRITE64: u32 = 18;
    pub const ACCESS: u32 = 21;
    pub const GETPID: u32 = 39;
    pub const UNAME: u32 = 63;
    pub const FSYNC: u32 = 74;
    pub const CHDIR: u32 = 80;
    pub const READLINK: u32 = 89;
    pub const GETPPID: u32 = 110;
    pub const PRCTL: u32 = 157;
    pub const ARCH_PRCTL: u32 = 158;
    pub const LGETXATTR: u32 = 192;
    pub const LLISTXATTR: u32 = 195;
    pub const GETDENTS64: u32 = 217;
    pub const SET_TID_ADDRESS: u32 = 218;
    pub const FALLOCATE: u32 = 285;
}

/// `ARCH_SET_FS`: the only `arch_prctl` a static musl binary makes (thread pointer setup).
pub const ARCH_SET_FS: u32 = 0x1002;
/// `ENOTTY`.
pub const ENOTTY: u32 = 25;

/// Syscalls the static `mke2fs` may make with any arguments (R-012 design §4.2).
///
/// The set `strace` recorded for `mke2fs -d` over a tree with every inode kind, xattrs, sparse
/// and large files, deep and `0700`/`0000` directories, on success and on a full disk
/// (gate G7), plus `write`, `exit` and `rt_sigreturn`, which reach nothing new.
pub const MATERIALIZE_ALLOWED: &[u32] = &[
    worker_nr::READ,
    worker_nr::WRITE,
    worker_nr::WRITEV,
    worker_nr::PREAD64,
    mkfs_nr::PWRITE64,
    worker_nr::LSEEK,
    worker_nr::CLOSE,
    mkfs_nr::OPEN,
    mkfs_nr::STAT,
    mkfs_nr::LSTAT,
    worker_nr::FSTAT,
    mkfs_nr::ACCESS,
    mkfs_nr::READLINK,
    mkfs_nr::CHDIR,
    mkfs_nr::GETDENTS64,
    mkfs_nr::LGETXATTR,
    mkfs_nr::LLISTXATTR,
    mkfs_nr::FALLOCATE,
    mkfs_nr::FSYNC,
    worker_nr::BRK,
    worker_nr::MUNMAP,
    worker_nr::GETRANDOM,
    mkfs_nr::UNAME,
    mkfs_nr::GETPID,
    mkfs_nr::GETPPID,
    worker_nr::GETUID,
    worker_nr::GETEUID,
    worker_nr::GETGID,
    worker_nr::GETEGID,
    mkfs_nr::SET_TID_ADDRESS,
    worker_nr::EXECVE,
    worker_nr::RT_SIGRETURN,
    worker_nr::EXIT,
    worker_nr::EXIT_GROUP,
];

/// Compile the filter the materialize worker `execve`s `mke2fs` under (R-012 design §4.2).
///
/// An allowlist: everything else gets `unlisted` (`ret_errno(EPERM)` in production;
/// [`SECCOMP_RET_KILL_PROCESS`] in gate runs, so an omission cannot pass unnoticed). With
/// conditions or fixed answers:
/// - `ioctl` -> `ENOTTY`, the answer a regular file gives to the block-device and terminal
///   probes `mke2fs` makes (`FS_IOC_GETFLAGS` failing just leaves the inode flags at 0);
/// - `prctl` -> `EPERM` (only `PR_GET_DUMPABLE` is ever asked; the environment is empty anyway);
/// - `mmap` / `mprotect` only without `PROT_EXEC` (the binary is static, not PIE);
/// - `fcntl` only with the commands in [`UNPACK_WORKER_FCNTL_CMDS`];
/// - `arch_prctl` only `ARCH_SET_FS`.
///
/// No `socket`, `clone*`/`fork`, mount family, `unshare`/`setns`, xattr writes, `mknod`,
/// `link`/`symlink`/`unlink`/`rename`, `ptrace`, `keyctl`, `bpf`, `io_uring`, `prlimit64`.
pub fn build_x86_64_materialize_filter(unlisted: u32) -> Vec<SockFilter> {
    use Label::*;
    const JEQ: u16 = BPF_JMP | BPF_JEQ | BPF_K;
    const LD: u16 = BPF_LD | BPF_W | BPF_ABS;
    let hi = |arg: u32| OFF_ARG0_LO + 8 * arg + 4;
    let lo = |arg: u32| OFF_ARG0_LO + 8 * arg;
    let mut a = Asm::default();

    a.stmt(LD, OFF_ARCH);
    a.jump(JEQ, AUDIT_ARCH_X86_64, None, Some(Kill));
    a.stmt(LD, OFF_NR);
    a.jump(BPF_JMP | BPF_JGE | BPF_K, X32_SYSCALL_BIT, Some(Kill), None);

    for &sys_nr in MATERIALIZE_ALLOWED {
        a.jump(JEQ, sys_nr, Some(Allow), None);
    }
    a.jump(JEQ, nr::IOCTL, Some(Enotty), None);
    a.jump(JEQ, mkfs_nr::PRCTL, Some(Eperm), None);
    a.jump(JEQ, worker_nr::FCNTL, Some(FcntlCheck), None);
    a.jump(JEQ, worker_nr::MMAP, Some(ProtCheck), None);
    a.jump(JEQ, worker_nr::MPROTECT, Some(ProtCheck), None);
    a.jump(JEQ, mkfs_nr::ARCH_PRCTL, Some(ArchPrctlCheck), None);
    a.stmt(BPF_RET | BPF_K, unlisted);

    a.label(FcntlCheck);
    a.stmt(LD, hi(1));
    a.jump(JEQ, 0, None, Some(Eperm));
    a.stmt(LD, lo(1));
    for &cmd in UNPACK_WORKER_FCNTL_CMDS {
        a.jump(JEQ, cmd, Some(Allow), None);
    }
    a.stmt(BPF_RET | BPF_K, ret_errno(EPERM));

    a.label(ProtCheck);
    a.stmt(LD, hi(2));
    a.jump(JEQ, 0, None, Some(Eperm));
    a.stmt(LD, lo(2));
    a.jump(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC, Some(Eperm), Some(Allow));

    a.label(ArchPrctlCheck);
    a.stmt(LD, hi(0));
    a.jump(JEQ, 0, None, Some(Eperm));
    a.stmt(LD, lo(0));
    a.jump(JEQ, ARCH_SET_FS, Some(Allow), Some(Eperm));

    for (label, ret) in [
        (Allow, SECCOMP_RET_ALLOW),
        (Eperm, ret_errno(EPERM)),
        (Enotty, ret_errno(ENOTTY)),
        (Kill, SECCOMP_RET_KILL_PROCESS),
    ] {
        a.label(label);
        a.stmt(BPF_RET | BPF_K, ret);
    }
    a.finish()
}

/// Evaluate a classic BPF seccomp program against `data` in pure Rust.
///
/// Mirrors the Linux kernel's `BPF_PROG_RUN` semantics for the instruction subset
/// used by seccomp filters, enabling exhaustive cross-platform verification of
/// jump offsets, masks, and return codes.
pub fn eval_filter(program: &[SockFilter], data: &SeccompData) -> Result<u32, String> {
    let mut pc = 0usize;
    let mut acc: u32 = 0;

    while pc < program.len() {
        let insn = program[pc];
        match insn.code {
            c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                acc = data
                    .load_word(insn.k)
                    .ok_or_else(|| format!("out-of-bounds seccomp_data load at offset {}", insn.k))?;
                pc += 1;
            }
            c if c == (BPF_ALU | BPF_RSH | BPF_K) => {
                acc = acc.wrapping_shr(insn.k);
                pc += 1;
            }
            c if c == (BPF_ALU | BPF_AND | BPF_K) => {
                acc &= insn.k;
                pc += 1;
            }
            c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                let jump = if acc == insn.k { insn.jt } else { insn.jf } as usize;
                pc += 1 + jump;
            }
            c if c == (BPF_JMP | BPF_JGE | BPF_K) => {
                let jump = if acc >= insn.k { insn.jt } else { insn.jf } as usize;
                pc += 1 + jump;
            }
            c if c == (BPF_JMP | BPF_JSET | BPF_K) => {
                let jump = if (acc & insn.k) != 0 { insn.jt } else { insn.jf } as usize;
                pc += 1 + jump;
            }
            c if c == (BPF_RET | BPF_K) => {
                return Ok(insn.k);
            }
            other => {
                return Err(format!("unsupported cBPF opcode 0x{other:04x} at pc={pc}"));
            }
        }
    }
    Err("seccomp BPF program terminated without RET instruction".to_owned())
}
