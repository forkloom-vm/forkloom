//! Forkloom Phase 1 type-safe storage engine (`aos-store`).
//!
//! | module | purpose |
//! | --- | --- |
//! | [`kind`] | Compile-time separation between `kind::Tree` (`TreeStore`) and `kind::Block` (`BlockStore`) |
//! | [`btrfs`] | Linux Btrfs uapi ioctl wrappers + `/proc/self/mountinfo` (`autodefrag`) & `qgroups` guardrails |
//! | [`openat2`] | Linux `openat2(2)` (`RESOLVE_IN_ROOT \| RESOLVE_NO_MAGICLINKS`) confined unpacking helpers |
//! | [`safe_tar`] | Untrusted tar stream unpacking (symlink/hardlink/special-node/traversal/`.git`/limit guards) |
//! | [`oci`] | OCI image import: layout and digest checks, layer merge, create-only unpack |
//! | [`patch`] | Zero-trust `export_patch` (`Untrusted<RawPatchBundle>` -> `PatchPathValidator` -> `PatchBundle`) |
//! | `layer_jobs` | What `aos-unpack` does for them: copy and delete the tree of a layer |
//! | [`quota`] | Limits on the space of worlds on XFS and ext4: project quotas |
//! | [`layered`] | Pools on XFS and ext4: frames made of layers for OverlayFS, and who uses which layer |
//! | [`tree_store`] | `TreeStore`: Btrfs pool guardrails, ballast management, cold-fork snapshots, subvolume destroy |
//!
//! All core logic is `#![deny(unsafe_code)]`; minimal Linux syscall wrappers are isolated in
//! `btrfs::linux_impl`, `openat2::linux_impl` and `quota::sys` with explicit `// SAFETY:` comments
//! and locked ABI layout tests.

#![deny(unsafe_code)]

#[cfg(target_os = "linux")]
pub mod block_store;
pub mod btrfs;
pub mod error;
pub mod kind;
#[cfg(target_os = "linux")]
pub mod layer_jobs;
pub mod layered;
pub mod oci;
pub mod openat2;
pub mod patch;
pub mod quota;
pub mod safe_tar;
#[cfg(test)]
mod test_fault;
pub mod tree_store;
pub mod unpack_ipc;
#[cfg(target_os = "linux")]
pub mod volatile_store;

#[cfg(target_os = "linux")]
pub use block_store::{
    BlockStore, INSPECT_BASE_SUFFIX, INSPECT_TARGET_PAD, INSPECT_TARGET_SUFFIX, InspectScratch,
    MAX_VMSTATE_BYTES, SealedSnapshot, SnapshotSizes, SnapshotTargets,
};
pub use error::{Result, StoreError, is_enospc};

/// Suffix of a Firecracker world's disk image under `worlds/` (`w-<id>.disk.img`).
pub const WORLD_DISK_SUFFIX: &str = ".disk.img";
/// Suffix of a Firecracker world's memory snapshot staging file (`w-<id>.mem.snap`).
pub const WORLD_MEM_STAGING_SUFFIX: &str = ".mem.snap";
/// Suffix of a Firecracker world's `vmstate` staging file (`w-<id>.vmstate.snap`).
pub const WORLD_VMSTATE_STAGING_SUFFIX: &str = ".vmstate.snap";
/// Suffix of a Firecracker world's tmpfs memory staging file for `Volatile` snapshots
/// (`VOL/worlds/w-<id>.mem.vsnap`, R-016 design §六).
pub const WORLD_VMEM_STAGING_SUFFIX: &str = ".mem.vsnap";
#[cfg(target_os = "linux")]
pub use volatile_store::{
    MountFacts, OrphanSweep, TMPFS_MAGIC, VOLATILE_WORLDS_DIR, VolatileStore, check_mount,
    mem_total_bytes,
};
pub use kind::{BlockImageHandle, StorageKind, StoreObject, SubvolHandle};
pub use oci::{
    DEFAULT_MAX_OCI_UNPACKED_BYTES, MAX_IMAGE_CONFIG_BYTES, MAX_IMAGE_CONFIG_ITEMS,
    MAX_IMAGE_CONFIG_STRING_BYTES, OciImageConfig, OciImportOptions, OciPlan, OciPlanSummary,
    OciPlatform, is_sha256_digest, plan_oci_import,
};
#[cfg(target_os = "linux")]
pub use oci::write_plan_into;
#[cfg(target_os = "linux")]
pub use safe_tar::unpack_tar_into;
pub use patch::{
    DEFAULT_MAX_PATCH_BYTES, DEFAULT_MAX_PATCH_ENTRIES, ExportPatchOptions, ExportedChanges, PatchBundle,
    PatchBundleValidator, PatchFileChange, RawPatchBundle, export_changes, export_patch_cancellable,
    patch_path_validator, validate_raw_bundle,
};
pub use safe_tar::{
    DEFAULT_MAX_IMPORT_BYTES, DEFAULT_MAX_IMPORT_ENTRIES, DEFAULT_MAX_IMPORT_FILE_BYTES,
    TarImportOptions,
};
pub use tree_store::{
    BALLAST_FILE, BallastStatus, DEFAULT_BALLAST_BYTES, OBJECTS_DIR, QUARANTINE_DIR, StagedTree,
    TreeStore, TreeStoreConfig, TreeStoreRecoveryHooks, WORLDS_DIR,
};
