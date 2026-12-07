//! `BlockStore`: raw ext4 disk images in the pool for Firecracker worlds (R-012 design §4.2,
//! §4.3). The host never mounts them; [`BlockImageHandle`] has no mount API.
//!
//! * Frame object: `objects/f-<frame>-disk.img`, created after T1 by
//!   [`BlockStore::create_image_target`], written by the isolated materialize worker, sealed
//!   by [`BlockStore::seal_image`] (`0444`, root-owned, `fsync`ed).
//! * World disk: `worlds/<world>.disk.img`, a `FICLONE` of the frame image owned by the
//!   world's host id ([`BlockStore::clone_image_for_world`]).
//!
//! Every open goes through the pool root fd with `openat2(RESOLVE_IN_ROOT |
//! RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`. Deletes go through
//! [`TreeStore::destroy_file_object`] (ballast retry, parent `fsync`).

use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use aos_meta::{ManagedObject, ObjectKind};
use aos_types::{FrameId, PersistProof, Persisted};

use crate::error::{Result, StoreError};
use crate::kind::BlockImageHandle;
use crate::openat2::linux_impl as at;
use crate::tree_store::{OBJECTS_DIR, TreeStore, WORLDS_DIR, validate_single_name};

/// Suffix of a world's disk image under `worlds/`.
pub const WORLD_DISK_SUFFIX: &str = ".disk.img";

/// Disk images in a [`TreeStore`] pool.
#[derive(Debug, Clone)]
pub struct BlockStore {
    store: TreeStore,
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
        self.store.objects_dir().join(frame_image_name(frame))
    }

    /// `worlds/<world>.disk.img`.
    pub fn world_image_path(&self, world: &str) -> Result<PathBuf> {
        Ok(self.store.worlds_dir().join(world_image_name(world)?))
    }

    /// Create `objects/f-<frame>-disk.img` (`O_CREAT | O_EXCL`, `0600`, root-owned) and
    /// `ftruncate` it to `disk_size`. Call it only after T1 recorded the frame, so R3 deletes a
    /// half-written image after a crash. The returned file is open for writing.
    pub fn create_image_target(&self, frame: FrameId, disk_size: u64) -> Result<File> {
        let name = frame_image_name(frame);
        let rel = format!("{OBJECTS_DIR}/{name}");
        let path = self.frame_image_path(frame);
        let file = at::create_file_in_root(&self.root()?, &rel).map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                StoreError::AlreadyExists { path: path.clone() }
            } else {
                StoreError::io_or_enospc(format!("creating {}", path.display()), e)
            }
        })?;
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

    /// Seal a written frame image: open it read-only without following symlinks, require a
    /// regular file with one link and exactly `disk_size` bytes, then `fchown(0, 0)`,
    /// `fchmod(0444)` and `fsync` it and `objects/`. Call it only once the worker's cgroup is
    /// empty. On failure the image is left for the caller to delete with the frame.
    pub fn seal_image(&self, frame: FrameId, disk_size: u64) -> Result<Persisted<BlockImageHandle>> {
        let name = frame_image_name(frame);
        let path = self.frame_image_path(frame);
        let ctx = |what: &str| format!("sealing {}: {what}", path.display());
        let file = at::open_file_in_root_readonly(&self.root()?, &format!("{OBJECTS_DIR}/{name}"))
            .map_err(|e| StoreError::io(ctx("open"), e))?;
        let st = at::fstat_fd(&file).map_err(|e| StoreError::io(ctx("fstat"), e))?;
        let problem = if st.st_mode & libc::S_IFMT != libc::S_IFREG {
            Some("not a regular file".to_owned())
        } else if st.st_nlink != 1 {
            Some(format!("{} links, expected 1", st.st_nlink))
        } else if u64::try_from(st.st_size).ok() != Some(disk_size) {
            Some(format!("{} bytes, expected {disk_size}", st.st_size))
        } else {
            None
        };
        if let Some(p) = problem {
            return Err(StoreError::io(
                ctx("refused"),
                io::Error::new(io::ErrorKind::InvalidData, p),
            ));
        }
        at::fchown_fd(&file, 0, 0).map_err(|e| StoreError::io(ctx("fchown 0:0"), e))?;
        at::fchmod_exact(&file, 0o444).map_err(|e| StoreError::io(ctx("fchmod 0444"), e))?;
        let proof = PersistProof::fsync_file_and_parent(&path)
            .map_err(|e| StoreError::io_or_enospc(ctx("fsync"), e))?;
        // The proof re-opened the path; make sure it proved the inode checked above.
        let now = std::fs::symlink_metadata(&path).map_err(|e| StoreError::io(ctx("lstat"), e))?;
        if now.dev() != st.st_dev || now.ino() != st.st_ino {
            return Err(StoreError::io(
                ctx("refused"),
                io::Error::new(io::ErrorKind::InvalidData, "replaced while sealing"),
            ));
        }
        let object = ManagedObject::new(frame, ObjectKind::DiskImage);
        Ok(Persisted::new(
            BlockImageHandle::new(path, name, Some(object), true),
            proof,
        ))
    }

    /// Make `worlds/<world>.disk.img` a `FICLONE` of the sealed frame image (a plain copy on a
    /// non-Btrfs test pool), owned by `uid:uid` with mode `0600`. Fails if it already exists.
    pub fn clone_image_for_world(
        &self,
        frame: FrameId,
        world: &str,
        uid: u32,
    ) -> Result<BlockImageHandle> {
        let name = world_image_name(world)?;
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

    /// Delete a frame or world disk image: [`TreeStore::destroy_file_object`] (ballast retry on
    /// `ENOSPC`, parent `fsync`; `NotFound` is success).
    pub fn destroy_image(&self, path: &Path) -> Result<()> {
        self.store.destroy_file_object(path)
    }

    fn root(&self) -> Result<OwnedFd> {
        at::open_root_dir(self.store.pool_root()).map_err(|e| {
            StoreError::io(format!("opening pool root {}", self.store.pool_root().display()), e)
        })
    }
}

fn frame_image_name(frame: FrameId) -> String {
    ManagedObject::new(frame, ObjectKind::DiskImage).name()
}

fn world_image_name(world: &str) -> Result<String> {
    let name = format!("{world}{WORLD_DISK_SUFFIX}");
    validate_single_name(&name)?;
    Ok(name)
}
