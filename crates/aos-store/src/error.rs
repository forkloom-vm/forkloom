//! Error types for `aos-store`.

use std::io;
use std::path::PathBuf;

use aos_types::PatchPathError;
use thiserror::Error;

/// Crate result alias.
pub type Result<T> = std::result::Result<T, StoreError>;

/// Errors returned by `TreeStore` and its storage primitives.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Pool root is on a forbidden path or filesystem (e.g. WSL2 `/mnt/*` or 9p/DrvFs).
    #[error("forbidden pool root {path}: {reason}")]
    ForbiddenPoolRoot {
        /// Offending path.
        path: PathBuf,
        /// Explanation.
        reason: String,
    },

    /// Pool root is not on a Btrfs filesystem, nor on another one that will do (Linux guardrail).
    #[error("pool root {path} has to be on Btrfs, XFS or ext4 (f_type=0x{fs_magic:x})")]
    NotBtrfs {
        /// Pool path.
        path: PathBuf,
        /// Observed `statfs::f_type`.
        fs_magic: u64,
    },

    /// Worlds in a pool of layers can use all of its space.
    #[error(
        "pool root {path}: nothing limits the space of a world there, so that a single one can fill \
         the pool. On XFS mount it with the option prjquota; ext4 also has to be made with `mkfs.ext4 \
         -O quota,project -E quotatype=prjquota`. Both \
         take Linux 5.14. --allow-unlimited-disk accepts it for a trial"
    )]
    NoDiskLimits {
        /// Pool path.
        path: PathBuf,
    },

    /// The pool holds data that was written on another kind of filesystem.
    #[error("pool root {path} {reason}: use an empty directory")]
    OtherLayout {
        /// Pool path.
        path: PathBuf,
        /// What it holds.
        reason: &'static str,
    },

    /// Btrfs qgroups are enabled on the pool (forbidden by ARCHITECTURE_V2 §3.1).
    #[error("btrfs qgroups are enabled on pool {pool_root}: {detail}")]
    QgroupsEnabled {
        /// Pool root.
        pool_root: PathBuf,
        /// Diagnostic detail.
        detail: String,
    },

    /// Unable to verify qgroups state (fail closed).
    #[error("could not verify btrfs qgroups are disabled on {pool_root}: {detail}")]
    QgroupsCheckFailed {
        /// Pool root.
        pool_root: PathBuf,
        /// Diagnostic detail.
        detail: String,
    },

    /// Btrfs `autodefrag` mount option is active on the pool (forbidden by ARCHITECTURE_V2 §3.1).
    #[error("btrfs autodefrag mount option is enabled for {pool_root} (mount {mount_point})")]
    AutodefragEnabled {
        /// Pool root.
        pool_root: PathBuf,
        /// Matched mount point.
        mount_point: PathBuf,
    },

    /// Could not locate or validate the mount entry for `pool_root` in `/proc/self/mountinfo`.
    #[error("mountinfo guardrail check failed for {pool_root}: {detail}")]
    MountInfoCheckFailed {
        /// Pool root.
        pool_root: PathBuf,
        /// Diagnostic detail.
        detail: String,
    },

    /// Pool ran out of space (`ENOSPC`).
    #[error("no space left on pool during {operation} (ballast_released={ballast_released}): {source}")]
    NoSpace {
        /// Operation that hit `ENOSPC`.
        operation: String,
        /// Whether the emergency ballast file was released during handling.
        ballast_released: bool,
        /// Underlying OS error.
        #[source]
        source: io::Error,
    },

    /// Invalid subvolume or target name.
    #[error("invalid name {name:?}: {reason}")]
    InvalidName {
        /// Offending name.
        name: String,
        /// Reason.
        reason: String,
    },

    /// Path escapes or violates pool boundaries.
    #[error("path {path} is outside managed pool boundaries: {reason}")]
    OutsidePool {
        /// Offending path.
        path: PathBuf,
        /// Reason.
        reason: String,
    },

    /// Target subvolume or object already exists.
    #[error("subvolume already exists: {path}")]
    AlreadyExists {
        /// Existing path.
        path: PathBuf,
    },

    /// Requested subvolume or object was not found.
    #[error("subvolume not found: {path}")]
    NotFound {
        /// Missing path.
        path: PathBuf,
    },

    /// Operation required a sealed read-only subvolume.
    #[error("subvolume {path} must be sealed read-only")]
    NotReadOnly {
        /// Offending path.
        path: PathBuf,
    },

    /// Untrusted tar archive contained a rejected entry or exceeded resource limits.
    #[error("unsafe tar entry {path:?}: {reason}")]
    UnsafeTarEntry {
        /// Entry path (or archive context).
        path: String,
        /// Why it was rejected.
        reason: String,
    },

    /// Exported patch failed zero-trust `PatchPathValidator` checks.
    #[error("exported patch rejected by zero-trust path validator: {0}")]
    PatchValidation(#[from] PatchPathError),

    /// Error computing tree diff during `export_patch`.
    #[error("patch diff error at {path:?}: {reason}")]
    DiffError {
        /// Offending relative path.
        path: String,
        /// Reason.
        reason: String,
    },

    /// The directory to export is in neither tree.
    #[error("/{directory} is in neither of the two trees")]
    NoSuchDirectory {
        /// Relative to the root of the trees.
        directory: String,
    },

    /// Something else is where the directory to export should be, or above it.
    #[error("/{directory} is not a directory in both trees, or is behind a symlink: export one above it")]
    NotADirectory {
        /// Relative to the root of the trees.
        directory: String,
    },

    /// This process may not read something of a tree.
    #[error("{path:?} cannot be read here ({source}): export a directory without it, or leave it out")]
    Unreadable {
        /// Relative path.
        path: String,
        /// Underlying OS error.
        #[source]
        source: io::Error,
    },

    /// A tree or the patch between two trees is larger than `ExportPatchOptions` allows.
    #[error("patch limit at {path:?}: {reason}")]
    PatchTooLarge {
        /// Relative path where the limit was passed.
        path: String,
        /// Which limit.
        reason: String,
    },

    /// An OCI image was malformed, failed digest verification, or exceeded an import limit.
    #[error("invalid OCI image: {reason}")]
    InvalidImage {
        /// What was wrong.
        reason: String,
    },

    /// The import was cancelled (the client went away) before it finished.
    #[error("import cancelled")]
    Cancelled,

    /// Generic I/O failure with context.
    #[error("{context}: {source}")]
    Io {
        /// Operation description.
        context: String,
        /// Underlying OS error.
        #[source]
        source: io::Error,
    },
}

impl StoreError {
    pub(crate) fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    pub(crate) fn io_or_enospc(context: impl Into<String>, source: io::Error) -> Self {
        if is_enospc(&source) {
            Self::NoSpace {
                operation: context.into(),
                ballast_released: false,
                source,
            }
        } else {
            Self::Io {
                context: context.into(),
                source,
            }
        }
    }
}

/// Returns `true` if `err` represents `ENOSPC` (`ErrorKind::StorageFull` or raw errno `ENOSPC`).
#[must_use]
pub fn is_enospc(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::StorageFull {
        return true;
    }
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::ENOSPC) {
        return true;
    }
    false
}
