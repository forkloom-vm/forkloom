//! `BlockStore`: raw ext4 disk images in the pool for Firecracker worlds (R-012 design §4.2,
//! §4.3), and the objects of Firecracker snapshot frames (R-014 design §四, §六). The host
//! never mounts or parses them; [`BlockImageHandle`] has no mount API.
//!
//! * Frame object: `objects/f-<frame>-disk.img`, created after T1 by
//!   [`BlockStore::create_image_target`], written by the isolated materialize worker, sealed
//!   by [`BlockStore::seal_image`] (`0444`, root-owned, `fsync`ed).
//! * World disk: `worlds/<world>.disk.img`, a `FICLONE` of the frame image owned by the
//!   world's host id ([`BlockStore::clone_image_for_world`]).
//! * Staging files: `worlds/<world>.mem.snap` and `worlds/<world>.vmstate.snap`, where the
//!   world's Firecracker writes a snapshot ([`BlockStore::create_world_staging`]).
//! * Snapshot frame objects: `objects/f-<frame>-{disk.img,mem.img,vmstate}`, created empty by
//!   [`BlockStore::create_snapshot_targets`], filled from the world's disk and staging files by
//!   [`BlockStore::capture_world`], sealed by [`BlockStore::seal_snapshot`]. A `Volatile`
//!   snapshot keeps only `disk.img` and `vmstate` in the pool
//!   ([`BlockStore::create_volatile_snapshot_targets`]); its memory goes to the tmpfs
//!   (`VolatileStore`, R-016 design §四).
//!
//! Every open goes through the pool root fd with `openat2(RESOLVE_IN_ROOT |
//! RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`. Deletes go through
//! [`TreeStore::destroy_file_object`] (ballast retry, parent `fsync`).

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use aos_meta::{ManagedObject, ObjectKind};
use aos_types::{FrameId, PersistProof, Persisted};

use crate::error::{Result, StoreError};
use crate::kind::BlockImageHandle;
use crate::openat2::linux_impl as at;
use crate::tree_store::{OBJECTS_DIR, TreeStore, WORLDS_DIR, validate_single_name};
use crate::{WORLD_DISK_SUFFIX, WORLD_MEM_STAGING_SUFFIX, WORLD_VMSTATE_STAGING_SUFFIX};

/// Largest `vmstate` a snapshot frame may hold (R-014 design §四 step 3.5).
pub const MAX_VMSTATE_BYTES: u64 = 16 << 20;

/// Suffix of an Inspector's scratch copy of the base frame disk (`worlds/i-<id>.base.img`).
pub const INSPECT_BASE_SUFFIX: &str = ".base.img";
/// Suffix of an Inspector's scratch copy of the target frame disk (`worlds/i-<id>.target.img`).
pub const INSPECT_TARGET_SUFFIX: &str = ".target.img";
/// How much longer the target copy is made when both disks have the same size, so the host
/// can tell the two guest devices apart by size (R-020 design D14).
pub const INSPECT_TARGET_PAD: u64 = 1 << 20;

/// Chunk of the non-Btrfs fallback copy; the caller's check runs between chunks.
const SCRATCH_COPY_CHUNK: usize = 1 << 20;

/// The two scratch disks of one Inspector VM (R-020 design §四 step 3), root-owned `0600`
/// files under `worlds/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectScratch {
    /// Copy of the base frame disk.
    pub base: PathBuf,
    /// Copy of the target frame disk.
    pub target: PathBuf,
    /// Bytes of `base`.
    pub base_len: u64,
    /// Bytes of `target` (after padding; never equal to `base_len`).
    pub target_len: u64,
}

/// The object kinds of a snapshot frame, in the order the store handles them.
const SNAPSHOT_KINDS: [ObjectKind; 3] = [
    ObjectKind::DiskImage,
    ObjectKind::MemImage,
    ObjectKind::VmState,
];

/// The pool objects of a `Volatile` snapshot frame: its memory is in the tmpfs.
const VOLATILE_SNAPSHOT_KINDS: [ObjectKind; 2] = [ObjectKind::DiskImage, ObjectKind::VmState];

/// Disk images in a [`TreeStore`] pool.
#[derive(Debug, Clone)]
pub struct BlockStore {
    store: TreeStore,
}

/// The pool objects of snapshot frame [`Self::frame`], open for writing: all three, made by
/// [`BlockStore::create_snapshot_targets`], or without the memory for a `Volatile` snapshot,
/// made by [`BlockStore::create_volatile_snapshot_targets`].
#[derive(Debug)]
pub struct SnapshotTargets {
    frame: FrameId,
    disk: File,
    /// `None` for a `Volatile` snapshot.
    mem: Option<File>,
    vmstate: File,
}

impl SnapshotTargets {
    /// The frame the objects belong to.
    #[must_use]
    pub fn frame(&self) -> FrameId {
        self.frame
    }

    /// Whether the snapshot's memory goes to the tmpfs, not the pool.
    #[must_use]
    pub fn is_volatile(&self) -> bool {
        self.mem.is_none()
    }

    /// The targets with their kinds, in the order the store handles them.
    fn files(&self) -> Vec<(ObjectKind, &File)> {
        let mut files = vec![(ObjectKind::DiskImage, &self.disk)];
        files.extend(self.mem.as_ref().map(|f| (ObjectKind::MemImage, f)));
        files.push((ObjectKind::VmState, &self.vmstate));
        files
    }
}

/// The sizes a snapshot's objects must have: the disk the size the world was created with,
/// memory exactly the VM's memory. A `vmstate` holds `1..=`[`MAX_VMSTATE_BYTES`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotSizes {
    /// Bytes of the world disk.
    pub disk: u64,
    /// Bytes of guest memory.
    pub mem: u64,
}

/// The sealed pool objects of a snapshot frame, with their proofs.
#[derive(Debug)]
pub struct SealedSnapshot {
    /// `f-<frame>-disk.img`.
    pub disk: Persisted<BlockImageHandle>,
    /// `f-<frame>-mem.img`; `None` for a `Volatile` snapshot.
    pub mem: Option<Persisted<BlockImageHandle>>,
    /// `f-<frame>-vmstate`.
    pub vmstate: Persisted<BlockImageHandle>,
}

/// What size an object must have.
#[derive(Debug, Clone, Copy)]
enum SizeRule {
    Exact(u64),
    /// `1..=max`.
    UpTo(u64),
}

impl SizeRule {
    fn for_snapshot(kind: ObjectKind, sizes: SnapshotSizes) -> Self {
        match kind {
            ObjectKind::MemImage => Self::Exact(sizes.mem),
            ObjectKind::VmState => Self::UpTo(MAX_VMSTATE_BYTES),
            _ => Self::Exact(sizes.disk),
        }
    }

    fn max(self) -> u64 {
        match self {
            Self::Exact(n) | Self::UpTo(n) => n,
        }
    }

    fn problem(self, size: u64) -> Option<String> {
        match self {
            Self::Exact(n) if size != n => Some(format!("{size} bytes, expected {n}")),
            Self::UpTo(n) if size == 0 || size > n => {
                Some(format!("{size} bytes, expected 1..={n}"))
            }
            _ => None,
        }
    }
}

impl BlockStore {
    /// Disk images in `store`'s pool.
    #[must_use]
    pub fn new(store: TreeStore) -> Self {
        Self { store }
    }

    /// The pool this store works in.
    #[must_use]
    pub fn tree_store(&self) -> &TreeStore {
        &self.store
    }

    /// `objects/f-<frame>-disk.img`.
    #[must_use]
    pub fn frame_image_path(&self, frame: FrameId) -> PathBuf {
        self.frame_object_path(frame, ObjectKind::DiskImage)
    }

    /// `objects/<name>` of `frame`'s object of `kind`.
    #[must_use]
    pub fn frame_object_path(&self, frame: FrameId, kind: ObjectKind) -> PathBuf {
        self.store
            .objects_dir()
            .join(ManagedObject::new(frame, kind).name())
    }

    /// `worlds/<world>.disk.img`.
    pub fn world_image_path(&self, world: &str) -> Result<PathBuf> {
        Ok(self
            .store
            .worlds_dir()
            .join(world_file_name(world, WORLD_DISK_SUFFIX)?))
    }

    /// `worlds/<world>.mem.snap` and `worlds/<world>.vmstate.snap`.
    pub fn world_staging_paths(&self, world: &str) -> Result<[PathBuf; 2]> {
        let dir = self.store.worlds_dir();
        Ok([
            dir.join(world_file_name(world, WORLD_MEM_STAGING_SUFFIX)?),
            dir.join(world_file_name(world, WORLD_VMSTATE_STAGING_SUFFIX)?),
        ])
    }

    /// Create `objects/f-<frame>-disk.img` (`O_CREAT | O_EXCL`, `0600`, root-owned) and
    /// `ftruncate` it to `disk_size`. Call it only after T1 recorded the frame, so R3 deletes a
    /// half-written image after a crash. The returned file is open for writing.
    pub fn create_image_target(&self, frame: FrameId, disk_size: u64) -> Result<File> {
        let path = self.frame_image_path(frame);
        let file = self.create_object(&self.root()?, frame, ObjectKind::DiskImage)?;
        if let Err(e) = file.set_len(disk_size) {
            drop(file);
            let _ = self.destroy_image(&path);
            return Err(StoreError::io_or_enospc(
                format!("ftruncate {} to {disk_size}", path.display()),
                e,
            ));
        }
        Ok(file)
    }

    /// Create the three empty objects of snapshot frame `frame` (`O_CREAT | O_EXCL`, `0600`,
    /// root-owned). Call it only after T1 recorded the frame. On failure the objects this call
    /// created are deleted again; one that already existed is left alone.
    pub fn create_snapshot_targets(&self, frame: FrameId) -> Result<SnapshotTargets> {
        let [disk, mem, vmstate] = self.create_objects(frame, SNAPSHOT_KINDS)?;
        Ok(SnapshotTargets {
            frame,
            disk,
            mem: Some(mem),
            vmstate,
        })
    }

    /// [`Self::create_snapshot_targets`] for a `Volatile` snapshot: only the disk and the
    /// `vmstate` objects; the memory object is in the tmpfs.
    pub fn create_volatile_snapshot_targets(&self, frame: FrameId) -> Result<SnapshotTargets> {
        let [disk, vmstate] = self.create_objects(frame, VOLATILE_SNAPSHOT_KINDS)?;
        Ok(SnapshotTargets {
            frame,
            disk,
            mem: None,
            vmstate,
        })
    }

    /// Create `frame`'s empty objects of `kinds`; on failure delete those this call created.
    fn create_objects<const N: usize>(
        &self,
        frame: FrameId,
        kinds: [ObjectKind; N],
    ) -> Result<[File; N]> {
        let root = self.root()?;
        let mut files = Vec::with_capacity(N);
        for kind in kinds {
            match self.create_object(&root, frame, kind) {
                Ok(f) => files.push(f),
                Err(e) => {
                    for made in kinds.iter().take(files.len()) {
                        let _ = self.destroy_image(&self.frame_object_path(frame, *made));
                    }
                    return Err(e);
                }
            }
        }
        Ok(files.try_into().expect("one file per kind"))
    }

    /// Fill `targets` from world `world`'s disk and staging files while its Firecracker is
    /// paused (R-014 design §四 step 3.5). For `Volatile` targets the memory staging file is
    /// not read (R-016 design §四 step 5.3). First opens the sources (`O_NOFOLLOW`) and
    /// requires each to be a regular file with one link owned by `owner_uid`, the world's host
    /// id. Then `FICLONE`s each into its target (on a non-Btrfs test pool, copies at most one
    /// byte more than the target may hold). Sizes are checked only on the root-owned targets,
    /// after cloning: a compromised Firecracker can still change the sources.
    pub fn capture_world(
        &self,
        world: &str,
        owner_uid: u32,
        targets: &SnapshotTargets,
        sizes: SnapshotSizes,
    ) -> Result<()> {
        let root = self.root()?;
        let files = targets.files();
        let names = files
            .iter()
            .map(|(kind, _)| {
                world_file_name(
                    world,
                    match kind {
                        ObjectKind::MemImage => WORLD_MEM_STAGING_SUFFIX,
                        ObjectKind::VmState => WORLD_VMSTATE_STAGING_SUFFIX,
                        _ => WORLD_DISK_SUFFIX,
                    },
                )
            })
            .collect::<Result<Vec<_>>>()?;
        let mut sources = Vec::with_capacity(names.len());
        for name in &names {
            let path = self.store.worlds_dir().join(name);
            let ctx = |what: &str| format!("capturing {}: {what}", path.display());
            let src = at::open_file_in_root_readonly(&root, &format!("{WORLDS_DIR}/{name}"))
                .map_err(|e| StoreError::io(ctx("open"), e))?;
            let st = at::fstat_fd(&src).map_err(|e| StoreError::io(ctx("fstat"), e))?;
            let problem = if st.st_mode & libc::S_IFMT != libc::S_IFREG {
                Some("not a regular file".to_owned())
            } else if st.st_nlink != 1 {
                Some(format!("{} links, expected 1", st.st_nlink))
            } else if st.st_uid != owner_uid {
                Some(format!("owned by uid {}, expected {owner_uid}", st.st_uid))
            } else {
                None
            };
            if let Some(p) = problem {
                return Err(refused(ctx("refused"), p));
            }
            sources.push(src);
        }
        for (((kind, dst), src), name) in files.into_iter().zip(&sources).zip(&names) {
            let target = self.frame_object_path(targets.frame, kind);
            let ctx = |what: &str| format!("capturing {name} into {}: {what}", target.display());
            let rule = SizeRule::for_snapshot(kind, sizes);
            if self.store.is_btrfs_backed() {
                crate::btrfs::linux_impl::ficlone(dst, src)
                    .map_err(|e| StoreError::io_or_enospc(ctx("FICLONE"), e))?;
            } else {
                io::copy(&mut src.take(rule.max().saturating_add(1)), &mut &*dst)
                    .map_err(|e| StoreError::io_or_enospc(ctx("copy"), e))?;
            }
            let st = at::fstat_fd(dst).map_err(|e| StoreError::io(ctx("fstat"), e))?;
            if let Some(p) = rule.problem(u64::try_from(st.st_size).unwrap_or(u64::MAX)) {
                return Err(refused(ctx("refused"), p));
            }
        }
        Ok(())
    }

    /// Seal a written frame image: open it read-only without following symlinks, require a
    /// regular file with one link and exactly `disk_size` bytes, then `fchown(0, 0)`,
    /// `fchmod(0444)` and `fsync` it and `objects/`. Call it only once the worker's cgroup is
    /// empty. On failure the image is left for the caller to delete with the frame.
    pub fn seal_image(&self, frame: FrameId, disk_size: u64) -> Result<Persisted<BlockImageHandle>> {
        self.seal_object(
            &self.root()?,
            frame,
            ObjectKind::DiskImage,
            SizeRule::Exact(disk_size),
        )
    }

    /// Seal the pool objects of a captured snapshot as [`Self::seal_image`] does, with the
    /// sizes [`Self::capture_world`] checked. Closes the targets' write fds first. On failure
    /// the objects are left for the caller to delete with the frame.
    pub fn seal_snapshot(
        &self,
        targets: SnapshotTargets,
        sizes: SnapshotSizes,
    ) -> Result<SealedSnapshot> {
        let frame = targets.frame;
        let volatile = targets.is_volatile();
        drop(targets);
        let root = self.root()?;
        let seal = |kind| self.seal_object(&root, frame, kind, SizeRule::for_snapshot(kind, sizes));
        Ok(SealedSnapshot {
            disk: seal(ObjectKind::DiskImage)?,
            mem: if volatile {
                None
            } else {
                Some(seal(ObjectKind::MemImage)?)
            },
            vmstate: seal(ObjectKind::VmState)?,
        })
    }

    /// Open `frame`'s object of `kind` read-only for a restore, through the pool root fd
    /// (R-015-N1). The caller checks the file (owner, mode, links, size) on the fd.
    pub fn open_frame_object(&self, frame: FrameId, kind: ObjectKind) -> Result<File> {
        let name = ManagedObject::new(frame, kind).name();
        at::open_file_in_root_readonly(&self.root()?, &format!("{OBJECTS_DIR}/{name}")).map_err(
            |e| {
                let path = self.frame_object_path(frame, kind);
                StoreError::io(format!("opening {}", path.display()), e)
            },
        )
    }

    /// Make `worlds/<world>.disk.img` a `FICLONE` of the sealed frame image (a plain copy on a
    /// non-Btrfs test pool), owned by `uid:uid` with mode `0600`. Fails if it already exists.
    pub fn clone_image_for_world(
        &self,
        frame: FrameId,
        world: &str,
        uid: u32,
    ) -> Result<BlockImageHandle> {
        let name = world_file_name(world, WORLD_DISK_SUFFIX)?;
        let path = self.store.worlds_dir().join(&name);
        let ctx = |what: &str| format!("cloning {} to {}: {what}", frame_image_name(frame), path.display());
        let root = self.root()?;
        let src = at::open_file_in_root_readonly(
            &root,
            &format!("{OBJECTS_DIR}/{}", frame_image_name(frame)),
        )
        .map_err(|e| StoreError::io(ctx("open source"), e))?;
        let dst = at::create_file_in_root(&root, &format!("{WORLDS_DIR}/{name}")).map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                StoreError::AlreadyExists { path: path.clone() }
            } else {
                StoreError::io_or_enospc(ctx("create"), e)
            }
        })?;
        let res = (|| {
            if self.store.is_btrfs_backed() {
                crate::btrfs::linux_impl::ficlone(&dst, &src)
                    .map_err(|e| StoreError::io_or_enospc(ctx("FICLONE"), e))?;
            } else {
                io::copy(&mut &src, &mut &dst).map_err(|e| StoreError::io_or_enospc(ctx("copy"), e))?;
            }
            at::fchown_fd(&dst, uid, uid).map_err(|e| StoreError::io(ctx("fchown"), e))?;
            at::fchmod_exact(&dst, 0o600).map_err(|e| StoreError::io(ctx("fchmod"), e))
        })();
        if let Err(e) = res {
            drop(dst);
            let _ = self.destroy_image(&path);
            return Err(e);
        }
        Ok(BlockImageHandle::new(path, name, None, false))
    }

    /// Create world `world`'s two empty staging files (`O_CREAT | O_EXCL`, `0600`, root-owned;
    /// the driver hands them to the world's host id with its disk). On failure the files this
    /// call created are deleted again. Returns their paths (memory, then `vmstate`).
    pub fn create_world_staging(&self, world: &str) -> Result<[PathBuf; 2]> {
        let root = self.root()?;
        let paths = self.world_staging_paths(world)?;
        for (i, path) in paths.iter().enumerate() {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if let Err(e) = at::create_file_in_root(&root, &format!("{WORLDS_DIR}/{name}")) {
                for made in &paths[..i] {
                    let _ = self.destroy_image(made);
                }
                return Err(if e.kind() == io::ErrorKind::AlreadyExists {
                    StoreError::AlreadyExists { path: path.clone() }
                } else {
                    StoreError::io_or_enospc(format!("creating {}", path.display()), e)
                });
            }
        }
        Ok(paths)
    }

    /// Truncate world `world`'s staging files to 0 bytes (R-014 design D10). Tries both and
    /// returns the first error; a missing file is success.
    pub fn truncate_world_staging(&self, world: &str) -> Result<()> {
        let root = self.root()?;
        let mut first = None;
        for path in self.world_staging_paths(world)? {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            let ctx = |what: &str| format!("truncating {}: {what}", path.display());
            let res = match at::open_file_in_root_writeonly(&root, &format!("{WORLDS_DIR}/{name}"))
            {
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(StoreError::io(ctx("open"), e)),
                Ok(f) => match at::fstat_fd(&f) {
                    Err(e) => Err(StoreError::io(ctx("fstat"), e)),
                    Ok(st) if st.st_mode & libc::S_IFMT != libc::S_IFREG => {
                        Err(refused(ctx("refused"), "not a regular file".to_owned()))
                    }
                    Ok(_) => f
                        .set_len(0)
                        .map_err(|e| StoreError::io(ctx("ftruncate"), e)),
                },
            };
            if let Err(e) = res {
                first.get_or_insert(e);
            }
        }
        first.map_or(Ok(()), Err)
    }

    /// Delete world `world`'s disk and staging files. Tries all three and returns the first
    /// error; a missing file is success.
    pub fn destroy_world_files(&self, world: &str) -> Result<()> {
        let mut first = None;
        let [mem, vmstate] = self.world_staging_paths(world)?;
        for path in [self.world_image_path(world)?, mem, vmstate] {
            if let Err(e) = self.destroy_image(&path) {
                first.get_or_insert(e);
            }
        }
        first.map_or(Ok(()), Err)
    }

    /// `worlds/<id>.base.img` and `worlds/<id>.target.img`.
    pub fn inspect_scratch_paths(&self, id: &str) -> Result<[PathBuf; 2]> {
        let dir = self.store.worlds_dir();
        Ok([
            dir.join(world_file_name(id, INSPECT_BASE_SUFFIX)?),
            dir.join(world_file_name(id, INSPECT_TARGET_SUFFIX)?),
        ])
    }

    /// Make the scratch copies an Inspector mounts (R-020 design §四 step 3): create
    /// `worlds/<id>.{base,target}.img` (`O_CREAT | O_EXCL`, `0600`, root-owned) and `FICLONE`
    /// each frame disk into its copy (on a non-Btrfs test pool, copy in chunks and call `check`
    /// before each; its error aborts). `base` and `target` are fds of the sealed frame disks,
    /// opened separately; each is closed as soon as its copy is made. If both copies have the
    /// same size the target is extended by [`INSPECT_TARGET_PAD`]. On failure the copies this
    /// call created are deleted again.
    pub fn create_inspect_scratch(
        &self,
        id: &str,
        base: File,
        target: File,
        check: &dyn Fn() -> io::Result<()>,
    ) -> Result<InspectScratch> {
        let root = self.root()?;
        let paths = self.inspect_scratch_paths(id)?;
        let mut made = 0;
        let res = (|| {
            let mut copies = Vec::with_capacity(2);
            for (src, path) in [base, target].into_iter().zip(&paths) {
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default();
                let ctx = |what: &str| format!("making scratch {}: {what}", path.display());
                let dst = at::create_file_in_root(&root, &format!("{WORLDS_DIR}/{name}")).map_err(
                    |e| {
                        if e.kind() == io::ErrorKind::AlreadyExists {
                            StoreError::AlreadyExists { path: path.clone() }
                        } else {
                            StoreError::io_or_enospc(ctx("create"), e)
                        }
                    },
                )?;
                made += 1;
                check().map_err(|e| StoreError::io(ctx("copy"), e))?;
                if self.store.is_btrfs_backed() {
                    crate::btrfs::linux_impl::ficlone(&dst, &src)
                        .map_err(|e| StoreError::io_or_enospc(ctx("FICLONE"), e))?;
                } else {
                    copy_checked(&src, &dst, check)
                        .map_err(|e| StoreError::io_or_enospc(ctx("copy"), e))?;
                }
                drop(src);
                let st = at::fstat_fd(&dst).map_err(|e| StoreError::io(ctx("fstat"), e))?;
                copies.push((dst, u64::try_from(st.st_size).unwrap_or(u64::MAX)));
            }
            let (base_len, mut target_len) = (copies[0].1, copies[1].1);
            if base_len == target_len {
                target_len += INSPECT_TARGET_PAD;
                copies[1].0.set_len(target_len).map_err(|e| {
                    StoreError::io_or_enospc(format!("padding {}", paths[1].display()), e)
                })?;
            }
            Ok((base_len, target_len))
        })();
        match res {
            Ok((base_len, target_len)) => {
                let [base, target] = paths;
                Ok(InspectScratch {
                    base,
                    target,
                    base_len,
                    target_len,
                })
            }
            Err(e) => {
                for p in &paths[..made] {
                    let _ = self.destroy_image(p);
                }
                Err(e)
            }
        }
    }

    /// Delete an Inspector's scratch copies. Tries both and returns the first error; a missing
    /// file is success.
    pub fn destroy_inspect_scratch(&self, id: &str) -> Result<()> {
        let mut first = None;
        for path in self.inspect_scratch_paths(id)? {
            if let Err(e) = self.destroy_image(&path) {
                first.get_or_insert(e);
            }
        }
        first.map_or(Ok(()), Err)
    }

    /// Delete a frame or world disk image: [`TreeStore::destroy_file_object`] (ballast retry on
    /// `ENOSPC`, parent `fsync`; `NotFound` is success).
    pub fn destroy_image(&self, path: &Path) -> Result<()> {
        self.store.destroy_file_object(path)
    }

    fn create_object(&self, root: &OwnedFd, frame: FrameId, kind: ObjectKind) -> Result<File> {
        let name = ManagedObject::new(frame, kind).name();
        at::create_file_in_root(root, &format!("{OBJECTS_DIR}/{name}")).map_err(|e| {
            let path = self.store.objects_dir().join(&name);
            if e.kind() == io::ErrorKind::AlreadyExists {
                StoreError::AlreadyExists { path }
            } else {
                StoreError::io_or_enospc(format!("creating {}", path.display()), e)
            }
        })
    }

    /// Open `frame`'s object of `kind` read-only without following symlinks, require a regular
    /// file with one link whose size passes `rule`, then `fchown(0, 0)`, `fchmod(0444)` and
    /// `fsync` it and `objects/`.
    fn seal_object(
        &self,
        root: &OwnedFd,
        frame: FrameId,
        kind: ObjectKind,
        rule: SizeRule,
    ) -> Result<Persisted<BlockImageHandle>> {
        let object = ManagedObject::new(frame, kind);
        let name = object.name();
        let path = self.frame_object_path(frame, kind);
        let ctx = |what: &str| format!("sealing {}: {what}", path.display());
        let file = at::open_file_in_root_readonly(root, &format!("{OBJECTS_DIR}/{name}"))
            .map_err(|e| StoreError::io(ctx("open"), e))?;
        let st = at::fstat_fd(&file).map_err(|e| StoreError::io(ctx("fstat"), e))?;
        let problem = if st.st_mode & libc::S_IFMT != libc::S_IFREG {
            Some("not a regular file".to_owned())
        } else if st.st_nlink != 1 {
            Some(format!("{} links, expected 1", st.st_nlink))
        } else {
            rule.problem(u64::try_from(st.st_size).unwrap_or(u64::MAX))
        };
        if let Some(p) = problem {
            return Err(refused(ctx("refused"), p));
        }
        at::fchown_fd(&file, 0, 0).map_err(|e| StoreError::io(ctx("fchown 0:0"), e))?;
        at::fchmod_exact(&file, 0o444).map_err(|e| StoreError::io(ctx("fchmod 0444"), e))?;
        let proof = PersistProof::fsync_file_and_parent(&path)
            .map_err(|e| StoreError::io_or_enospc(ctx("fsync"), e))?;
        // The proof re-opened the path; make sure it proved the inode checked above.
        let now = std::fs::symlink_metadata(&path).map_err(|e| StoreError::io(ctx("lstat"), e))?;
        if now.dev() != st.st_dev || now.ino() != st.st_ino {
            return Err(refused(ctx("refused"), "replaced while sealing".to_owned()));
        }
        Ok(Persisted::new(
            BlockImageHandle::new(path, name, Some(object), true),
            proof,
        ))
    }

    fn root(&self) -> Result<OwnedFd> {
        at::open_root_dir(self.store.pool_root()).map_err(|e| {
            StoreError::io(format!("opening pool root {}", self.store.pool_root().display()), e)
        })
    }
}

/// Copy `src` into `dst` from their current offsets in [`SCRATCH_COPY_CHUNK`] chunks, calling
/// `check` before each chunk.
fn copy_checked(src: &File, dst: &File, check: &dyn Fn() -> io::Result<()>) -> io::Result<()> {
    use std::io::Write;
    let mut buf = vec![0u8; SCRATCH_COPY_CHUNK];
    loop {
        check()?;
        let n = (&*src).read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        (&*dst).write_all(&buf[..n])?;
    }
}

fn refused(context: String, problem: String) -> StoreError {
    StoreError::io(context, io::Error::new(io::ErrorKind::InvalidData, problem))
}

fn frame_image_name(frame: FrameId) -> String {
    ManagedObject::new(frame, ObjectKind::DiskImage).name()
}

fn world_file_name(world: &str, suffix: &str) -> Result<String> {
    let name = format!("{world}{suffix}");
    validate_single_name(&name)?;
    Ok(name)
}
