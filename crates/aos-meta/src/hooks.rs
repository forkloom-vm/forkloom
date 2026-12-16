//! Side-effect hooks driven by recovery and garbage collection.

use std::collections::HashSet;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use aos_types::EpochId;

use crate::model::ManagedObject;

/// Physical side effects the metadata engine needs but does not own.
///
/// `NotFound` from any `destroy_*` / `purge_*` method is treated as success (deletion is
/// idempotent across crashes); any other error aborts the current step (garbage collection:
/// skips the object) and leaves the metadata in a state from which the step is retried.
pub trait RecoveryHooks: Send {
    /// R2: tell `aos-gw` to revoke every `(slot, world, epoch)` binding older than `epoch`.
    /// Must not return `Ok` before the gateway has acknowledged.
    fn fence_gateway(&mut self, epoch: EpochId) -> io::Result<()>;

    /// R2: `cgroup.kill` every `epoch-<n>` cgroup with `n < current`.
    fn kill_stale_epochs(&mut self, current: EpochId) -> io::Result<()>;

    /// Destroy a pool object located at `path` (`pool_root/objects/<name>`).
    fn destroy_pool_object(&mut self, path: &Path, object: &ManagedObject) -> io::Result<()>;

    /// Destroy a volatile (tmpfs) object. While the tmpfs is unavailable this run
    /// ([`Self::volatile_available`] is `false`) it must succeed without touching anything: the
    /// object cannot be reached, and recovery must not stop on it (R-016 design §六).
    fn destroy_volatile_object(&mut self, object: &ManagedObject) -> io::Result<()>;

    /// Whether the tmpfs holding volatile objects passed its checks this run. Only then do the
    /// `VolatileMissing` step and the tmpfs part of R6 run (R-016 design §六, §八).
    fn volatile_available(&self) -> bool {
        false
    }

    /// Whether `object`'s tmpfs file exists. Asked only while [`Self::volatile_available`].
    fn volatile_object_exists(&mut self, _object: &ManagedObject) -> io::Result<bool> {
        Ok(true)
    }

    /// R6: delete every entry of the tmpfs object directory whose name is not in `known`,
    /// whatever the name, and say what was deleted and which directories were kept. Asked
    /// only while [`Self::volatile_available`]. Not counted by the orphan circuit breaker
    /// (R-016 D8).
    fn remove_volatile_orphans(&mut self, _known: &HashSet<String>) -> io::Result<VolatileSweep> {
        Ok(VolatileSweep::default())
    }

    /// R6: move an orphaned pool object into the quarantine directory.
    fn quarantine_object(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        std::fs::rename(from, to)
    }

    /// Physically purge a quarantined entry whose grace period has elapsed.
    fn purge_quarantined(&mut self, path: &Path) -> io::Result<()> {
        remove_path(path)
    }
}

/// Remove a file or directory tree without following symlinks.
pub fn remove_path(path: &Path) -> io::Result<()> {
    let md = std::fs::symlink_metadata(path)?;
    if md.is_dir() {
        std::fs::remove_dir_all(path)
    } else {
        std::fs::remove_file(path)
    }
}

/// Plain filesystem implementation (local development and tests): objects are ordinary files
/// / directories, gateway fencing and cgroup killing are no-ops.
#[derive(Debug, Clone)]
pub struct FsArtifactBackend {
    volatile_root: PathBuf,
}

/// Subdirectory of the volatile root holding frame memory objects (R-016 design §六).
pub const VOLATILE_OBJECTS_DIR: &str = "objects";

impl FsArtifactBackend {
    /// `volatile_root` is the tmpfs directory holding volatile memory images.
    pub fn new(volatile_root: impl Into<PathBuf>) -> Self {
        Self {
            volatile_root: volatile_root.into(),
        }
    }

    /// Path of a volatile object: `<volatile_root>/objects/<name>`.
    #[must_use]
    pub fn volatile_path(&self, object: &ManagedObject) -> PathBuf {
        self.volatile_root
            .join(VOLATILE_OBJECTS_DIR)
            .join(object.name())
    }
}

impl RecoveryHooks for FsArtifactBackend {
    fn fence_gateway(&mut self, _epoch: EpochId) -> io::Result<()> {
        Ok(())
    }

    fn kill_stale_epochs(&mut self, _current: EpochId) -> io::Result<()> {
        Ok(())
    }

    fn destroy_pool_object(&mut self, path: &Path, _object: &ManagedObject) -> io::Result<()> {
        remove_path(path)
    }

    fn destroy_volatile_object(&mut self, object: &ManagedObject) -> io::Result<()> {
        remove_path(&self.volatile_path(object))
    }

    fn volatile_available(&self) -> bool {
        true
    }

    fn volatile_object_exists(&mut self, object: &ManagedObject) -> io::Result<bool> {
        match std::fs::symlink_metadata(self.volatile_path(object)) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn remove_volatile_orphans(&mut self, known: &HashSet<String>) -> io::Result<VolatileSweep> {
        let dir = self.volatile_root.join(VOLATILE_OBJECTS_DIR);
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(VolatileSweep::default()),
            Err(e) => return Err(e),
        };
        let mut removed = Vec::new();
        for entry in entries {
            let name = entry?.file_name();
            if name.to_str().is_some_and(|n| known.contains(n)) {
                continue;
            }
            ignore_not_found(remove_path(&dir.join(&name)))?;
            removed.push(name);
        }
        Ok(VolatileSweep {
            removed,
            kept_dirs: Vec::new(),
        })
    }
}

/// What R6 did in the tmpfs object directory (R-016 design §八).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VolatileSweep {
    /// Entries deleted, whatever their names.
    pub removed: Vec<OsString>,
    /// Directories found there and kept, for agentd to log (R-017 P2 N1).
    pub kept_dirs: Vec<OsString>,
}

pub(crate) fn ignore_not_found(r: io::Result<()>) -> io::Result<()> {
    match r {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}
