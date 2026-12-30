//! Limits on the disk space of worlds: project quotas of XFS and ext4 (R-046 design, D8).
//!
//! A directory has a project number, which everything made in it gets too, and the kernel lets a
//! project have no more bytes and files than its hard limits say. A world cannot change the number:
//! that takes a process outside of any user namespace.
//!
//! A number is used again only when no directory has it any more and the kernel counts nothing for
//! it. Its limits are never taken away, only replaced by those of the next world.

use std::collections::HashSet;
use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// The limit of a world for which none was asked.
pub const DEFAULT_WORLD_DISK_BYTES: u64 = 10 << 30;
/// Least limit of a world. The kernel takes 0 as none, in units of 1 KiB.
pub const MIN_WORLD_DISK_BYTES: u64 = 16 << 20;
/// A world may have one file for so many bytes. XFS does not count what a file without contents
/// takes up.
const BYTES_PER_FILE: u64 = 16 << 10;

/// The numbers of worlds, far from those that kubelet gives out, which begin at 1048577.
const FIRST: u32 = 1_800_000_000;
const NUMBERS: u32 = if cfg!(test) { 4 } else { 1 << 16 };

/// What a world has of the pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskUse {
    /// Bytes that its changes take up.
    pub used: u64,
    /// Most that they may.
    pub limit: u64,
}

/// The projects of the worlds in a pool.
#[derive(Debug)]
pub(crate) struct Projects {
    pool: File,
    taken: Mutex<Taken>,
}

#[derive(Debug, Default)]
struct Taken {
    /// Those a directory has or is about to get.
    numbers: HashSet<u32>,
    /// Where to look for a free one next, from [`FIRST`].
    next: u32,
}

impl Projects {
    /// `None` if the kernel does not enforce project quotas for the filesystem of `pool`.
    pub(crate) fn open(pool: &Path) -> io::Result<Option<Self>> {
        let pool = File::open(pool)?;
        if !sys::enforced(&pool)? {
            return Ok(None);
        }
        if sys::project(&pool)?.inherited {
            // The kernel would let no world's directory be moved to another one there.
            return Err(io::Error::other(
                "the pool's directory belongs to a project that the administrator made; use a \
                 directory, or a file system, without one",
            ));
        }
        let taken = Mutex::default();
        Ok(Some(Self { pool, taken }))
    }

    fn lock(&self) -> MutexGuard<'_, Taken> {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A free number, with limits for a world that may use `bytes`.
    pub(crate) fn take(&self, bytes: u64) -> io::Result<u32> {
        if bytes < MIN_WORLD_DISK_BYTES {
            let why = format!("a limit of {bytes} bytes; the least is {MIN_WORLD_DISK_BYTES}");
            return Err(io::Error::new(io::ErrorKind::InvalidInput, why));
        }
        let number = self.free()?;
        sys::set_limits(&self.pool, number, bytes, bytes / BYTES_PER_FILE)
            .inspect_err(|_| self.give_back(number))?;
        Ok(number)
    }

    fn free(&self) -> io::Result<u32> {
        let mut taken = self.lock();
        for _ in 0..NUMBERS {
            let number = FIRST + taken.next;
            taken.next = (taken.next + 1) % NUMBERS;
            // XFS may still be busy with files that are gone.
            if !taken.numbers.contains(&number) && sys::usage(&self.pool, number)?.is_unused() {
                taken.numbers.insert(number);
                return Ok(number);
            }
        }
        Err(io::Error::other("every project number is in use"))
    }

    /// Nothing has `number` any more.
    pub(crate) fn give_back(&self, number: u32) {
        self.lock().numbers.remove(&number);
    }

    /// The empty directory `dir`, and what will be made in it, belongs to `number`.
    pub(crate) fn assign(&self, dir: &Path, number: u32) -> io::Result<()> {
        sys::set_project(&open_dir(dir)?, number)
    }

    /// The number of the world that `dir` is or was the directory of.
    pub(crate) fn number_of(&self, dir: &Path) -> io::Result<Option<u32>> {
        let number = sys::project(&open_dir(dir)?)?.number;
        Ok((FIRST..FIRST + NUMBERS).contains(&number).then_some(number))
    }

    /// An earlier run gave out the number that `dir` has, if it has one.
    pub(crate) fn note(&self, dir: &Path) -> io::Result<()> {
        if let Some(number) = self.number_of(dir)? {
            self.lock().numbers.insert(number);
        }
        Ok(())
    }

    /// What the world in `dir` uses.
    pub(crate) fn usage(&self, dir: &Path) -> io::Result<Option<DiskUse>> {
        let Some(number) = self.number_of(dir)? else {
            return Ok(None);
        };
        let u = sys::usage(&self.pool, number)?;
        Ok(Some(DiskUse {
            used: u.bytes,
            limit: u.max_bytes,
        }))
    }
}

struct Usage {
    bytes: u64,
    files: u64,
    max_bytes: u64,
}

impl Usage {
    fn is_unused(&self) -> bool {
        self.bytes == 0 && self.files == 0
    }
}

struct Project {
    number: u32,
    /// What is made in the directory gets the number too.
    inherited: bool,
}

#[cfg(target_os = "linux")]
fn open_dir(dir: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
}

#[cfg(not(target_os = "linux"))]
fn open_dir(dir: &Path) -> io::Result<File> {
    File::open(dir)
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod sys {
    use std::fs::File;
    use std::io;
    use std::os::fd::AsRawFd;

    use super::{Project, Usage};
    use crate::btrfs::linux_ioc;

    /// Linux 5.14: `quotactl` without the device, which a container does not have.
    const SYS_QUOTACTL_FD: libc::c_long = 443;
    const PRJQUOTA: libc::c_int = 2;
    /// `Q_XGETQSTAT`, which ext4 answers as well.
    const Q_XGETQSTAT: libc::c_int = ((b'X' as libc::c_int) << 8) + 5;
    /// `FS_QUOTA_PDQ_ENFD`: project quotas are enforced, not only counted.
    const PROJECTS_ENFORCED: u16 = 1 << 5;
    const QIF_LIMITS: u32 = 1 | 4;
    const FS_XFLAG_PROJINHERIT: u32 = 0x200;

    /// `struct fs_quota_stat`, whose other fields take up less than `rest`.
    #[repr(C)]
    #[derive(Default)]
    struct FsQuotaStat {
        version: i8,
        flags: u16,
        rest: [u64; 16],
    }

    #[repr(C)]
    #[derive(Default)]
    pub(super) struct Fsxattr {
        xflags: u32,
        extsize: u32,
        nextents: u32,
        projid: u32,
        cowextsize: u32,
        pad: [u8; 8],
    }

    pub(super) const FS_IOC_FSGETXATTR: u64 = linux_ioc(2, b'X' as u64, 31, size_of::<Fsxattr>());
    pub(super) const FS_IOC_FSSETXATTR: u64 = linux_ioc(1, b'X' as u64, 32, size_of::<Fsxattr>());

    /// `T` is what `cmd` reads or writes.
    fn quotactl<T>(pool: &File, cmd: libc::c_int, number: u32, arg: &mut T) -> io::Result<()> {
        let cmd = ((cmd << 8) | PRJQUOTA) as libc::c_uint;
        // SAFETY: `arg` is valid for reads and writes of the structure that belongs to `cmd`, see
        // the callers, and outlives the call.
        let rc = unsafe {
            libc::syscall(
                SYS_QUOTACTL_FD,
                pool.as_raw_fd() as libc::c_uint,
                cmd,
                number,
                std::ptr::from_mut(arg),
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn enforced(pool: &File) -> io::Result<bool> {
        let mut stat = FsQuotaStat::default();
        match quotactl(pool, Q_XGETQSTAT, 0, &mut stat) {
            Ok(()) => Ok(stat.flags & PROJECTS_ENFORCED != 0),
            Err(e) => match e.raw_os_error() {
                // No quotas at all.
                Some(libc::ENOSYS | libc::ESRCH | libc::EINVAL | libc::EOPNOTSUPP) => Ok(false),
                _ => Err(e),
            },
        }
    }

    fn no_quota() -> libc::dqblk {
        // SAFETY: a structure of integers.
        unsafe { std::mem::zeroed() }
    }

    pub(super) fn usage(pool: &File, number: u32) -> io::Result<Usage> {
        let mut q = no_quota();
        match quotactl(pool, libc::Q_GETQUOTA, number, &mut q) {
            // It was never used.
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => {
                q = no_quota();
            }
            r => r?,
        }
        Ok(Usage {
            bytes: q.dqb_curspace,
            files: q.dqb_curinodes,
            max_bytes: q.dqb_bhardlimit << 10,
        })
    }

    pub(super) fn set_limits(pool: &File, number: u32, bytes: u64, files: u64) -> io::Result<()> {
        let mut q = no_quota();
        q.dqb_bhardlimit = bytes >> 10;
        q.dqb_ihardlimit = files;
        q.dqb_valid = QIF_LIMITS;
        quotactl(pool, libc::Q_SETQUOTA, number, &mut q)
    }

    fn fsxattr(dir: &File, request: u64, attr: &mut Fsxattr) -> io::Result<()> {
        // SAFETY: both requests take a `struct fsxattr`, for which `attr` is valid.
        let rc = unsafe { libc::ioctl(dir.as_raw_fd(), request as _, std::ptr::from_mut(attr)) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn project(dir: &File) -> io::Result<Project> {
        let mut attr = Fsxattr::default();
        fsxattr(dir, FS_IOC_FSGETXATTR, &mut attr)?;
        Ok(Project {
            number: attr.projid,
            inherited: attr.xflags & FS_XFLAG_PROJINHERIT != 0,
        })
    }

    pub(super) fn set_project(dir: &File, number: u32) -> io::Result<()> {
        let mut attr = Fsxattr::default();
        fsxattr(dir, FS_IOC_FSGETXATTR, &mut attr)?;
        attr.projid = number;
        attr.xflags |= FS_XFLAG_PROJINHERIT;
        fsxattr(dir, FS_IOC_FSSETXATTR, &mut attr)
    }

    #[test]
    fn requests_are_those_of_the_kernel() {
        assert_eq!(size_of::<Fsxattr>(), 28);
        assert_eq!(FS_IOC_FSGETXATTR, 0x801c_581f);
        assert_eq!(FS_IOC_FSSETXATTR, 0x401c_5820);
        assert_eq!(std::mem::offset_of!(FsQuotaStat, flags), 2);
        assert!(size_of::<FsQuotaStat>() >= 80);
    }
}

/// Pools of layers elsewhere are for tests, and have no limits.
#[cfg(not(target_os = "linux"))]
mod sys {
    use std::fs::File;
    use std::io;

    use super::{Project, Usage};

    fn none<T>() -> io::Result<T> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(super) fn enforced(_: &File) -> io::Result<bool> {
        Ok(false)
    }

    pub(super) fn usage(_: &File, _: u32) -> io::Result<Usage> {
        none()
    }

    pub(super) fn set_limits(_: &File, _: u32, _: u64, _: u64) -> io::Result<()> {
        none()
    }

    pub(super) fn project(_: &File) -> io::Result<Project> {
        none()
    }

    pub(super) fn set_project(_: &File, _: u32) -> io::Result<()> {
        none()
    }
}
