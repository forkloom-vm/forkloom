//! `VolatileStore`: the quota-limited tmpfs (`VOL`) holding the memory objects of `Volatile`
//! Firecracker snapshot frames and each World's memory staging file (R-016 design §六).
//!
//! * `VOL/objects/f-<frame>-mem.img`: a frame's memory, created empty by root after T1
//!   ([`VolatileStore::create_object`]), filled by `agentd`'s helper child, sealed `0444`
//!   ([`VolatileStore::seal_object`]). No `fsync`: the frame holds an `Ephemeral` proof.
//! * `VOL/worlds/w-<id>.mem.vsnap`: the file a World's Firecracker writes a `Volatile`
//!   snapshot's memory into, bound to `/snap.vmem` ([`VolatileStore::create_world_staging`]).
//!
//! The operator mounts `VOL`; [`VolatileStore::open`] checks it and keeps the checked root fd.
//! Every later open, create and delete is anchored on that fd (`openat2` with `RESOLVE_IN_ROOT
//! | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, or `*at` on a checked directory fd), so what
//! was checked is what is used.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aos_meta::hooks::VOLATILE_OBJECTS_DIR;
use aos_meta::{ManagedObject, ObjectKind};
use aos_types::FrameId;

use crate::WORLD_VMEM_STAGING_SUFFIX;
use crate::error::{Result, StoreError};
use crate::openat2::linux_impl as at;
use crate::tree_store::validate_single_name;

/// `VOL/worlds`, the Worlds' memory staging files.
pub const VOLATILE_WORLDS_DIR: &str = "worlds";

/// `statfs.f_type` of tmpfs.
pub const TMPFS_MAGIC: i64 = 0x0102_1994;

/// What [`VolatileStore::open`] reads from the opened `VOL` root, for [`check_mount`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountFacts {
    /// `statfs.f_type`.
    pub fs_type: i64,
    /// `statvfs.f_blocks`.
    pub blocks: u64,
    /// `statvfs.f_frsize` (bytes per block).
    pub block_size: u64,
    /// `statvfs.f_flag` (`ST_*`).
    pub flags: u64,
    /// `st_dev` of the root.
    pub dev: u64,
    /// `st_dev` of its parent (`..`).
    pub parent_dev: u64,
    /// Owner of the root.
    pub uid: u32,
    /// Group of the root.
    pub gid: u32,
    /// `st_mode` of the root.
    pub mode: u32,
    /// `MemTotal` of the host in bytes.
    pub mem_total: u64,
}

/// Checks 1–7 of R-016 design §六 on facts read from the opened root: a tmpfs with a `size=`
/// below `MemTotal`, mounted `nosuid,nodev,noexec` and read-write, the root of its own mount,
/// owned `0:0` with mode `0700`. `Err` names the first check that fails.
pub fn check_mount(f: &MountFacts) -> std::result::Result<(), String> {
    if f.fs_type != TMPFS_MAGIC {
        return Err(format!("not a tmpfs (f_type {:#x})", f.fs_type));
    }
    if f.blocks == 0 {
        return Err("the tmpfs has no size limit (size=0)".into());
    }
    for (flag, name) in [
        (libc::ST_NOSUID, "nosuid"),
        (libc::ST_NODEV, "nodev"),
        (libc::ST_NOEXEC, "noexec"),
    ] {
        if f.flags & flag == 0 {
            return Err(format!("not mounted {name}"));
        }
    }
    if f.flags & libc::ST_RDONLY != 0 {
        return Err("mounted read-only".into());
    }
    if f.dev == f.parent_dev {
        return Err("not a mount point (same device as its parent)".into());
    }
    if f.uid != 0 || f.gid != 0 {
        return Err(format!("owned by {}:{}, expected 0:0", f.uid, f.gid));
    }
    if f.mode & 0o7777 != 0o700 {
        return Err(format!("mode {:o}, expected 700", f.mode & 0o7777));
    }
    let size = f.blocks.saturating_mul(f.block_size);
    if size >= f.mem_total {
        return Err(format!(
            "size {size} bytes is not below MemTotal {} bytes",
            f.mem_total
        ));
    }
    Ok(())
}

/// `MemTotal` from a `/proc/meminfo` text, in bytes.
pub fn mem_total_bytes(meminfo: &str) -> Option<u64> {
    let line = meminfo.lines().find(|l| l.starts_with("MemTotal:"))?;
    let mut parts = line["MemTotal:".len()..].split_whitespace();
    let kib: u64 = parts.next()?.parse().ok()?;
    (parts.next() == Some("kB")).then(|| kib.saturating_mul(1024))
}

/// What R6 did in `VOL/objects/`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OrphanSweep {
    /// Unreferenced entries deleted.
    pub removed: Vec<OsString>,
    /// Unreferenced directories left alone (only root can make one).
    pub kept_dirs: Vec<OsString>,
}

/// The checked `VOL` tmpfs.
#[derive(Debug, Clone)]
pub struct VolatileStore {
    path: PathBuf,
    objects: Arc<OwnedFd>,
    worlds: Arc<OwnedFd>,
}

impl VolatileStore {
    /// Open and check `path` (R-016 design §六 checks 1–8): every check runs on the root opened
    /// `O_DIRECTORY | O_NOFOLLOW`, then `objects/` and `worlds/` are created if missing
    /// (`0700` whatever the umask) and must be real `0:0` `0700` directories. `Err` says why
    /// `VOL` cannot be used; the caller disables `Volatile` for this run.
    pub fn open(path: &Path) -> std::result::Result<Self, String> {
        let shown = path.display();
        let root = at::open_root_dir(path).map_err(|e| format!("{shown}: {e}"))?;
        let sfs = at::fstatfs_fd(&root).map_err(|e| format!("{shown}: statfs: {e}"))?;
        let svfs = at::fstatvfs_fd(&root).map_err(|e| format!("{shown}: statvfs: {e}"))?;
        let st = at::fstat_fd(&root).map_err(|e| format!("{shown}: fstat: {e}"))?;
        let parent =
            at::lstat_in_dir(&root, OsStr::new("..")).map_err(|e| format!("{shown}/..: {e}"))?;
        let meminfo =
            std::fs::read_to_string("/proc/meminfo").map_err(|e| format!("/proc/meminfo: {e}"))?;
        let mem_total =
            mem_total_bytes(&meminfo).ok_or_else(|| "/proc/meminfo has no MemTotal".to_owned())?;
        let facts = MountFacts {
            fs_type: sfs.f_type as i64,
            blocks: svfs.f_blocks,
            block_size: svfs.f_frsize,
            flags: svfs.f_flag,
            dev: st.st_dev,
            parent_dev: parent.st_dev,
            uid: st.st_uid,
            gid: st.st_gid,
            mode: st.st_mode,
            mem_total,
        };
        check_mount(&facts).map_err(|why| format!("{shown}: {why}"))?;
        let objects =
            subdir(&root, VOLATILE_OBJECTS_DIR).map_err(|why| format!("{shown}: {why}"))?;
        let worlds = subdir(&root, VOLATILE_WORLDS_DIR).map_err(|why| format!("{shown}: {why}"))?;
        Ok(Self {
            path: path.to_path_buf(),
            objects: Arc::new(objects),
            worlds: Arc::new(worlds),
        })
    }

    /// The mount point.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `VOL/objects/<name>` of `frame`'s memory object.
    #[must_use]
    pub fn object_path(&self, frame: FrameId) -> PathBuf {
        self.path
            .join(VOLATILE_OBJECTS_DIR)
            .join(ManagedObject::new(frame, ObjectKind::MemImage).name())
    }

    /// `VOL/worlds/<world>.mem.vsnap`.
    pub fn world_staging_path(&self, world: &str) -> Result<PathBuf> {
        Ok(self
            .path
            .join(VOLATILE_WORLDS_DIR)
            .join(staging_name(world)?))
    }

    /// Create world `world`'s empty memory staging file (`O_CREAT | O_EXCL`, `0600`,
    /// root-owned; the driver hands it to the World's host id). Returns its path.
    pub fn create_world_staging(&self, world: &str) -> Result<PathBuf> {
        let name = staging_name(world)?;
        let path = self.world_staging_path(world)?;
        at::create_file_in_root(&self.worlds, &name).map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                StoreError::AlreadyExists { path: path.clone() }
            } else {
                StoreError::io_or_enospc(format!("creating {}", path.display()), e)
            }
        })?;
        Ok(path)
    }

    /// Open world `world`'s staging file read-write for a `Volatile` Checkpoint (R-016-C7.1):
    /// it must be a regular file with one link owned by `owner_uid`, the World's host id.
    pub fn open_world_staging(&self, world: &str, owner_uid: u32) -> Result<File> {
        let name = staging_name(world)?;
        let path = self.world_staging_path(world)?;
        let ctx = |what: &str| format!("opening {}: {what}", path.display());
        let f = at::open_file_in_root_readwrite(&self.worlds, &name)
            .map_err(|e| StoreError::io(ctx("open"), e))?;
        let st = at::fstat_fd(&f).map_err(|e| StoreError::io(ctx("fstat"), e))?;
        let problem = if st.st_mode & libc::S_IFMT != libc::S_IFREG {
            Some("not a regular file".to_owned())
        } else if st.st_nlink != 1 {
            Some(format!("{} links, expected 1", st.st_nlink))
        } else if st.st_uid != owner_uid {
            Some(format!("owned by uid {}, expected {owner_uid}", st.st_uid))
        } else {
            None
        };
        match problem {
            Some(p) => Err(refused(ctx("refused"), p)),
            None => Ok(f),
        }
    }

    /// Delete world `world`'s staging file; a missing file is success.
    pub fn destroy_world_staging(&self, world: &str) -> Result<()> {
        let name = staging_name(world)?;
        let path = self.world_staging_path(world)?;
        unlink_quietly(&self.worlds, OsStr::new(&name))
            .map_err(|e| StoreError::io(format!("deleting {}", path.display()), e))
    }

    /// R2: delete every entry of `VOL/worlds/` (every World of an older epoch is gone).
    /// Returns how many were deleted.
    pub fn clear_world_staging(&self) -> Result<usize> {
        let dir = self.path.join(VOLATILE_WORLDS_DIR);
        let names = at::read_dir_names(&self.worlds)
            .map_err(|e| StoreError::io(format!("listing {}", dir.display()), e))?;
        for name in &names {
            unlink_quietly(&self.worlds, name)
                .map_err(|e| StoreError::io(format!("deleting {}", dir.join(name).display()), e))?;
        }
        Ok(names.len())
    }

    /// Create `frame`'s empty memory object (`O_CREAT | O_EXCL`, `0600`, root-owned), open for
    /// writing. Call it only after T1 recorded the frame.
    pub fn create_object(&self, frame: FrameId) -> Result<File> {
        let path = self.object_path(frame);
        let name = ManagedObject::new(frame, ObjectKind::MemImage).name();
        at::create_file_in_root(&self.objects, &name).map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                StoreError::AlreadyExists { path: path.clone() }
            } else {
                StoreError::io_or_enospc(format!("creating {}", path.display()), e)
            }
        })
    }

    /// Seal `frame`'s filled memory object on the fd [`Self::create_object`] returned: a
    /// regular file with one link, owned `0:0`, of exactly `mem_bytes`; then `fchmod(0444)`.
    /// No `fsync` (tmpfs; the frame holds an `Ephemeral` proof).
    pub fn seal_object(&self, frame: FrameId, file: &File, mem_bytes: u64) -> Result<()> {
        let path = self.object_path(frame);
        let ctx = |what: &str| format!("sealing {}: {what}", path.display());
        let st = at::fstat_fd(file).map_err(|e| StoreError::io(ctx("fstat"), e))?;
        let size = u64::try_from(st.st_size).unwrap_or(u64::MAX);
        let problem = if st.st_mode & libc::S_IFMT != libc::S_IFREG {
            Some("not a regular file".to_owned())
        } else if st.st_nlink != 1 {
            Some(format!("{} links, expected 1", st.st_nlink))
        } else if st.st_uid != 0 || st.st_gid != 0 {
            Some(format!(
                "owned by {}:{}, expected 0:0",
                st.st_uid, st.st_gid
            ))
        } else if size != mem_bytes {
            Some(format!("{size} bytes, expected {mem_bytes}"))
        } else {
            None
        };
        if let Some(p) = problem {
            return Err(refused(ctx("refused"), p));
        }
        at::fchmod_exact(file, 0o444).map_err(|e| StoreError::io(ctx("fchmod 0444"), e))
    }

    /// Open `frame`'s memory object read-only for a restore. The caller checks the file
    /// (owner, mode, links, size) on the fd.
    pub fn open_frame_object(&self, frame: FrameId) -> Result<File> {
        let name = ManagedObject::new(frame, ObjectKind::MemImage).name();
        at::open_file_in_root_readonly(&self.objects, &name).map_err(|e| {
            StoreError::io(format!("opening {}", self.object_path(frame).display()), e)
        })
    }

    /// Delete the object named `name` from `VOL/objects/`; a missing one is success.
    pub fn destroy_object(&self, name: &str) -> io::Result<()> {
        validate_single_name(name)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        unlink_quietly(&self.objects, OsStr::new(name))
    }

    /// Whether `VOL/objects/<name>` exists (as anything).
    pub fn object_exists(&self, name: &str) -> io::Result<bool> {
        match at::lstat_in_dir(&self.objects, OsStr::new(name)) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// R6: delete every entry of `VOL/objects/` whose name is not in `known`, whatever the
    /// name (R-016 design §八). Directories are left alone and reported.
    pub fn remove_orphans(
        &self,
        known: &std::collections::HashSet<String>,
    ) -> io::Result<OrphanSweep> {
        let mut sweep = OrphanSweep::default();
        for name in at::read_dir_names(&self.objects)? {
            if name.to_str().is_some_and(|n| known.contains(n)) {
                continue;
            }
            let st = match at::lstat_in_dir(&self.objects, &name) {
                Ok(st) => st,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
                sweep.kept_dirs.push(name);
                continue;
            }
            unlink_quietly(&self.objects, &name)?;
            sweep.removed.push(name);
        }
        Ok(sweep)
    }
}

/// Open (creating if missing) directory `name` of the checked root: a real directory, `0:0`,
/// `0700`.
fn subdir(root: &OwnedFd, name: &str) -> std::result::Result<OwnedFd, String> {
    let created = match at::mkdir_in_dir(root, name, 0o700) {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(format!("{name}/: mkdir: {e}")),
    };
    let fd = at::open_child_dir(root, name).map_err(|e| format!("{name}/: {e}"))?;
    if created {
        // `mkdirat` applied the umask.
        at::fchmod_exact(&fd, 0o700).map_err(|e| format!("{name}/: fchmod: {e}"))?;
    }
    let st = at::fstat_fd(&fd).map_err(|e| format!("{name}/: fstat: {e}"))?;
    if st.st_uid != 0 || st.st_gid != 0 {
        return Err(format!(
            "{name}/ is owned by {}:{}, expected 0:0",
            st.st_uid, st.st_gid
        ));
    }
    if st.st_mode & 0o7777 != 0o700 {
        return Err(format!(
            "{name}/ has mode {:o}, expected 700",
            st.st_mode & 0o7777
        ));
    }
    Ok(fd)
}

fn unlink_quietly(dir: &OwnedFd, name: &OsStr) -> io::Result<()> {
    match at::unlink_in_dir_os(dir, name) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

fn staging_name(world: &str) -> Result<String> {
    let name = format!("{world}{WORLD_VMEM_STAGING_SUFFIX}");
    validate_single_name(&name)?;
    Ok(name)
}

fn refused(context: String, problem: String) -> StoreError {
    StoreError::io(context, io::Error::new(io::ErrorKind::InvalidData, problem))
}
