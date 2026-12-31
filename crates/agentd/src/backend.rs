//! Clean storage (`TreeBackend`) and sandbox (`SandboxBackend`) trait interfaces for `agentd`,
//! designed so `aos-store`'s Btrfs `TreeStore` and `aos-sandbox`'s `NamespaceDriver` plug in
//! directly without changing control-plane orchestration.
//!
//! Also provides safe cross-platform local/in-memory implementations (`LocalDevTreeBackend`,
//! `InMemorySandboxBackend`) used by control-plane tests and development environments; even in
//! dev mode, `LocalDevTreeBackend` enforces `PersistProof::fsync_subvolume` and
//! `Untrusted<RawPatch>` -> `PatchPathValidator`!

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aos_guest::{ErrorCode as GuestErrorCode, OutputStream, Unpacked};
use aos_meta::{ManagedObject, RecoveryHooks};
use aos_sandbox::{
    DEFAULT_CGROUP_SLICE_ROOT, DEFAULT_HANDSHAKE_TIMEOUT, ExecRequest as SbxExecRequest, FileOp,
    FileReply, FreezeOptions, GuestAgentSource, NamespaceDriver, NetnsMode, ResourceLimits,
    SandboxDriver, SandboxError, SeccompPolicy, SpawnWorldSpec as DriverSpawnSpec, WorldHandle,
};
use aos_store::layered::{KeptUntilDeleted, WorldLayers};
use aos_store::quota::{DEFAULT_WORLD_DISK_BYTES, DiskUse, MIN_WORLD_DISK_BYTES};
use aos_store::{
    ExportPatchOptions, ExportedChanges, OciImportOptions, OciPlanSummary, OciPlatform,
    PatchFileChange, StoreError, TarImportOptions, TreeStore, TreeStoreRecoveryHooks,
};
use std::sync::atomic::AtomicBool;
use aos_types::patch_path::{BaseKind, BaseTree, PatchEntry, PatchPathValidator, PatchSet};
use aos_types::{EpochId, ExportScope, FrameId, PersistProof, Untrusted, WorldId};
use tokio::sync::{mpsc, watch};

use crate::dev_files;
use crate::error::BackendError;
use crate::inspect::sanitize_guest_message;
use crate::materialize::MaterializeSettings;
use crate::proto::{BoundedOutput, DriverKind, OutputStreamKind};
use crate::space::{DEFAULT_RESERVE_PERCENT, Floor, PoolSpace, PoolStatus};
use crate::unpack::UnpackSettings;

/// How a merge of layers ended, once it has.
pub type MergeResult = watch::Receiver<Option<Result<(), BackendError>>>;

/// One validated file change entry in an exported patch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedPatchEntry {
    /// Repository-relative POSIX path (validated through `PatchPathValidator`).
    pub path: String,
    /// `"add"` | `"modify"` | `"delete"`.
    pub kind: &'static str,
    /// Size in bytes (0 for deletes).
    pub size_bytes: u64,
}

/// Validated patch bundle returned by [`TreeBackend::export_patch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedPatchBundle {
    /// Unified diff text bytes.
    pub unified_diff: Vec<u8>,
    /// Validated per-file change summary.
    pub entries: Vec<ValidatedPatchEntry>,
    /// Hex-encoded BLAKE3 digest of `unified_diff`.
    pub blake3_hex: String,
}

/// How large one [`TreeBackend::export_patch`] may get.
#[derive(Debug, Clone)]
pub struct PatchLimits {
    /// Path policy, and limits of the trees and of the changed contents.
    pub options: ExportPatchOptions,
    /// Bytes of the rendered diff.
    pub max_diff_bytes: usize,
}

/// An `ImportTar` stream as received: in memory (dev backend), or in a sealed `memfd` the
/// unpack worker reads (production backend).
#[derive(Debug)]
pub enum ImportInput {
    /// Bytes held in memory.
    Memory(Vec<u8>),
    /// Bytes written to `file`, `len` of them.
    File {
        /// The `memfd`.
        file: fs::File,
        /// Bytes written so far.
        len: u64,
    },
    /// Bytes written to an unnamed file of the pool, which unlike a `memfd` can leave memory.
    Spool {
        /// The `O_TMPFILE` file.
        file: fs::File,
        /// Bytes written so far.
        len: u64,
    },
}

impl ImportInput {
    /// Bytes received so far.
    #[must_use]
    pub fn len(&self) -> u64 {
        match self {
            Self::Memory(v) => v.len() as u64,
            Self::File { len, .. } | Self::Spool { len, .. } => *len,
        }
    }

    /// Whether nothing was received.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Add received bytes.
    pub fn append(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Memory(v) => v.extend_from_slice(data),
            Self::File { file, len } | Self::Spool { file, len } => {
                io::Write::write_all(file, data)?;
                *len += data.len() as u64;
            }
        }
        Ok(())
    }

    /// The bytes received, from the first one on.
    pub fn reader(&mut self) -> io::Result<Box<dyn io::Read + Send + '_>> {
        match self {
            Self::Memory(v) => Ok(Box::new(v.as_slice())),
            Self::File { file, .. } | Self::Spool { file, .. } => {
                io::Seek::rewind(file)?;
                Ok(Box::new(file))
            }
        }
    }

    /// The stream ended: make a `memfd` immutable from here on.
    pub fn seal(&self) -> io::Result<()> {
        match self {
            Self::Memory(_) | Self::Spool { .. } => Ok(()),
            #[cfg(target_os = "linux")]
            Self::File { file, .. } => aos_sandbox::linux_sys::seal_memfd(file),
            #[cfg(not(target_os = "linux"))]
            Self::File { .. } => Ok(()),
        }
    }
}

/// An `ImportOci` after pass 1 (verification and planning), waiting for its target.
pub trait OciImportSession {
    /// What pass 1 established: digests, run settings, skipped entries.
    fn summary(&self) -> &OciPlanSummary;

    /// Pass 2 into a new sealed subvolume at `target_path`; returns its [`PersistProof`].
    fn write(self: Box<Self>, target_path: &Path) -> Result<PersistProof, BackendError>;
}

/// The tree of a running world on its way to a sealed frame, see
/// [`SandboxBackend::checkpoint_tree`]. Dropped before [`Self::finish`], it leaves nothing.
pub trait TreeCapture {
    /// While the world runs, but starts no command: everything that need not wait for the freeze.
    fn prepare(&mut self) -> Result<(), BackendError> {
        Ok(())
    }

    /// Whether what the world wrote has to be on disk before [`Self::copy`].
    fn needs_sync(&self) -> bool;

    /// While the world is frozen.
    fn copy(&mut self) -> Result<(), BackendError>;

    /// The world runs again. Returns the [`PersistProof`] of the frame's tree
    /// (`ProofKind::Subvolume`).
    fn finish(self: Box<Self>) -> Result<PersistProof, BackendError>;
}

/// [`TreeBackend::snapshot_readonly`] does it all at once.
struct Snapshot<F> {
    take: F,
    proof: Option<PersistProof>,
}

impl<F: Fn() -> Result<PersistProof, BackendError>> TreeCapture for Snapshot<F> {
    fn needs_sync(&self) -> bool {
        true
    }

    fn copy(&mut self) -> Result<(), BackendError> {
        self.proof = Some((self.take)()?);
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<PersistProof, BackendError> {
        self.proof
            .ok_or_else(|| BackendError::Internal("the snapshot was not taken".into()))
    }
}

fn snapshot<'a, T: TreeBackend + ?Sized>(
    of: &'a T,
    live_path: &'a Path,
    target_path: &'a Path,
) -> Box<dyn TreeCapture + 'a> {
    Box::new(Snapshot {
        take: move || of.snapshot_readonly(live_path, target_path),
        proof: None,
    })
}

/// Storage backend interface for `TreeStore` (Phase 1 cold fork).
pub trait TreeBackend: Send + Sync {
    /// The block store of the pool, for Firecracker snapshots; `None` if images are not kept.
    #[cfg(target_os = "linux")]
    fn block_store(&self) -> Option<aos_store::BlockStore> {
        None
    }

    /// Where to collect an `ImportTar` stream; `on_disk` if it must not take up memory.
    fn new_tar_input(&self, on_disk: bool) -> Result<ImportInput, BackendError> {
        let _ = on_disk;
        Ok(ImportInput::Memory(Vec::new()))
    }

    /// `ResourceExhausted` if less than `floor` is left of the pool.
    fn room(&self, floor: Floor) -> Result<(), BackendError> {
        let _ = floor;
        Ok(())
    }

    /// The space of the pool.
    fn pool_status(&self) -> Result<PoolStatus, BackendError> {
        Err(BackendError::FailedPrecondition(
            "this backend has no pool".into(),
        ))
    }

    /// The limit on the space of a world for which `asked` bytes were asked, or 0 for no wish;
    /// `None` if nothing limits worlds here.
    fn world_disk_limit(&self, asked: u64) -> Result<Option<u64>, BackendError> {
        match asked {
            0 => Ok(None),
            _ => Err(BackendError::FailedPrecondition(
                "disk_limit_bytes needs a pool on XFS or ext4 with project quotas".into(),
            )),
        }
    }

    /// What the world at `root` uses, if that is limited.
    fn world_disk(&self, root: &Path) -> Result<Option<DiskUse>, BackendError> {
        let _ = root;
        Ok(None)
    }

    /// Whether imports can run here at all; checked before any data is received.
    fn unpack_precheck(&self) -> Result<(), BackendError> {
        Ok(())
    }

    /// Safely unpack a received tar stream into a sealed subvolume at `target_path` and return
    /// its [`PersistProof`] (`ProofKind::Subvolume`). Stops early once `cancel` is set.
    fn import_tar(
        &self,
        target_path: &Path,
        input: &ImportInput,
        cancel: &AtomicBool,
    ) -> Result<PersistProof, BackendError>;

    /// Create an O(1) writable clone of `base_path` for `world_id` and return the live root path.
    /// `limit` is what [`Self::world_disk_limit`] returned.
    fn create_writable_clone(
        &self,
        base_path: &Path,
        world_id: WorldId,
        limit: Option<u64>,
    ) -> Result<PathBuf, BackendError>;

    /// The layers that the world whose root [`Self::create_writable_clone`] returned as `root` is
    /// made of; `None` if `root` has everything itself.
    fn world_layers(&self, root: &Path) -> Result<Option<WorldLayers>, BackendError> {
        let _ = root;
        Ok(None)
    }

    /// Snapshot `live_path` into a sealed read-only subvolume at `target_path` and return its
    /// [`PersistProof`] (`ProofKind::Subvolume`).
    fn snapshot_readonly(
        &self,
        live_path: &Path,
        target_path: &Path,
    ) -> Result<PersistProof, BackendError>;

    /// What has to end before a world can be made of `owner`'s frame at `base`, if anything. It goes
    /// on if nobody waits for it.
    fn merge_layers(&self, base: &Path, owner: &str) -> Result<Option<MergeResult>, BackendError> {
        let _ = (base, owner);
        Ok(None)
    }

    /// Make a sealed tree at `target_path` of what `owner`'s world at `live_path` contains.
    /// A copy that takes long ends early once `cancel` is set.
    fn capture<'a>(
        &'a self,
        live_path: &'a Path,
        target_path: &'a Path,
        owner: &'a str,
        cancel: &'a AtomicBool,
    ) -> Result<Box<dyn TreeCapture + 'a>, BackendError> {
        let _ = (owner, cancel);
        Ok(snapshot(self, live_path, target_path))
    }

    /// Destroy a subvolume or writable world root (idempotent on `NotFound`).
    fn destroy_subvolume(&self, path: &Path) -> Result<(), BackendError>;

    /// Destroy the root of a world, or have that done later: `kept` is dropped when its files are
    /// gone.
    fn destroy_world_root(
        &self,
        path: &Path,
        kept: Option<KeptUntilDeleted>,
    ) -> Result<(), BackendError> {
        let _kept = kept;
        self.destroy_subvolume(path)
    }

    /// Compute and validate a zero-trust patch bundle from `base_path` to `target_path`.
    /// Every implementation MUST validate all paths through `Untrusted` + `PatchPathValidator`.
    /// May give up once `cancel` is set.
    fn export_patch(
        &self,
        base_path: &Path,
        target_path: &Path,
        limits: &PatchLimits,
        cancel: &AtomicBool,
    ) -> Result<ValidatedPatchBundle, BackendError>;

    /// Compare the directory of `scope` in two trees, with `options` as [`Self::patch_options`] or
    /// lower. May give up once `cancel` is set.
    fn export_changes(
        &self,
        base_path: &Path,
        target_path: &Path,
        options: &ExportPatchOptions,
        scope: &ExportScope,
        cancel: &AtomicBool,
    ) -> Result<ExportedChanges, BackendError> {
        aos_store::export_changes(base_path, target_path, options, scope, cancel)
            .map_err(map_store_error)
    }

    /// The path policy and patch limits for [`Self::export_patch`], which the Inspector path
    /// applies too (R-020 design D9). The caller may lower the limits.
    fn patch_options(&self) -> ExportPatchOptions {
        ExportPatchOptions::default()
    }

    /// Whether `ImportOci` is available. Only the production `TreeStore` backend has the
    /// `O_TMPFILE` spool and the `openat2` unpacker it needs.
    fn supports_oci(&self) -> bool {
        false
    }

    /// Anonymous file to spool an `ImportOci` stream into.
    fn create_oci_spool(&self) -> Result<fs::File, BackendError> {
        Err(oci_unsupported())
    }

    /// Verify the spooled OCI archive and run pass 1 (pass 2 comes with
    /// [`OciImportSession::write`]). Call, use and drop the session on one thread.
    fn start_oci_import<'a>(
        &'a self,
        spool: &fs::File,
        platform: &OciPlatform,
        opts: &OciImportOptions,
        cancel: &'a AtomicBool,
    ) -> Result<Box<dyn OciImportSession + 'a>, BackendError> {
        let _ = (spool, platform, opts, cancel);
        Err(oci_unsupported())
    }

    /// Whether `MaterializeBlock` can run here; checked before T1.
    fn materialize_precheck(&self) -> Result<(), BackendError> {
        Err(materialize_unsupported())
    }

    /// Write an ext4 image of the sealed tree at `src_path` into a new sealed file at
    /// `target_path` (the `DiskImage` object of `frame`) of exactly `disk_size` bytes and
    /// return its [`PersistProof`] (`ProofKind::FileAndParent`). Nothing is left at
    /// `target_path` on failure. Stops early once `cancel` is set.
    fn materialize_block(
        &self,
        src_path: &Path,
        target_path: &Path,
        frame: FrameId,
        disk_size: u64,
        cancel: &AtomicBool,
    ) -> Result<PersistProof, BackendError> {
        let _ = (src_path, target_path, frame, disk_size, cancel);
        Err(materialize_unsupported())
    }

    /// Make the disk of Firecracker world `world_id`: a `FICLONE` of the sealed image
    /// `base_image` (the `DiskImage` object of `base_frame`), owned by root with mode `0600`
    /// (the driver hands it to the world's host id). Returns its path.
    fn create_world_disk(
        &self,
        base_image: &Path,
        base_frame: FrameId,
        world_id: WorldId,
    ) -> Result<PathBuf, BackendError> {
        let _ = (base_image, base_frame, world_id);
        Err(world_disk_unsupported())
    }

    /// Delete a world disk made by [`Self::create_world_disk`] (`NotFound` is success).
    fn destroy_world_disk(&self, path: &Path) -> Result<(), BackendError> {
        let _ = path;
        Err(world_disk_unsupported())
    }
}

/// The disk and staging files of the Firecracker world whose disk is `disk`
/// (`worlds/w-<id>.disk.img` with `w-<id>.mem.snap` and `w-<id>.vmstate.snap`, R-014 §六).
pub fn firecracker_world_files(
    disk: &Path,
) -> Result<aos_sandbox::firecracker::WorldFiles, BackendError> {
    let stem = disk
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(aos_store::WORLD_DISK_SUFFIX))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            BackendError::InvalidArgument(format!("{} is not a world disk", disk.display()))
        })?;
    let dir = disk.parent().unwrap_or(Path::new(""));
    Ok(aos_sandbox::firecracker::WorldFiles {
        disk: disk.to_path_buf(),
        mem_staging: dir.join(format!("{stem}{}", aos_store::WORLD_MEM_STAGING_SUFFIX)),
        vmstate_staging: dir.join(format!("{stem}{}", aos_store::WORLD_VMSTATE_STAGING_SUFFIX)),
        vmem_staging: None,
    })
}

fn world_disk_unsupported() -> BackendError {
    BackendError::FailedPrecondition("this tree backend has no world disks".into())
}

fn materialize_unsupported() -> BackendError {
    BackendError::FailedPrecondition(
        "MaterializeBlock needs the production tree backend with --mkfs-ext4-bin".into(),
    )
}

fn oci_unsupported() -> BackendError {
    BackendError::DriverUnavailable("ImportOci needs the production tree backend".into())
}

/// The last component of a subvolume target path.
pub(crate) fn target_name(target_path: &Path) -> Result<&str, BackendError> {
    target_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| {
            BackendError::InvalidArgument(format!(
                "invalid subvolume target path {}",
                target_path.display()
            ))
        })
}

/// Specification handed to [`SandboxBackend::spawn_world`].
#[derive(Debug, Clone)]
pub struct SpawnWorldSpec {
    /// World id.
    pub world_id: WorldId,
    /// Requested driver (`Namespace` / `Firecracker`).
    pub driver: DriverKind,
    /// Writable rootfs path created by [`TreeBackend::create_writable_clone`].
    pub rootfs_path: PathBuf,
    /// From [`TreeBackend::world_layers`].
    pub layers: Option<WorldLayers>,
    /// The frame objects a Firecracker world is restored from; `None` boots it.
    pub snapshot: Option<SnapshotFiles>,
    /// A Firecracker world's tmpfs staging file (`VOL/worlds/w-<id>.mem.vsnap`), opened
    /// through the `VOL` root fd; `None` when `Volatile` is off (R-016 design §六).
    pub vmem_staging: Option<Arc<std::fs::File>>,
    /// Starts the world's egress gateway; `None` for a world without egress.
    #[cfg(target_os = "linux")]
    pub egress: Option<Arc<dyn aos_sandbox::egress::EgressLauncher>>,
}

/// The sealed `MemImage` and `VmState` objects of a snapshot frame (R-014 design §五), opened
/// read-only through the pool root (`BlockStore::open_frame_object`, R-015-N1).
#[derive(Debug, Clone)]
pub struct SnapshotFiles {
    /// `objects/f-<frame>-mem.img`.
    pub mem: Arc<std::fs::File>,
    /// `objects/f-<frame>-vmstate`.
    pub vmstate: Arc<std::fs::File>,
}

/// Asked when it is the turn of a request, after which nothing else is done in the world until it
/// ends: whether it may still act on the world. A request can wait for long, and its world get a
/// new holder meanwhile.
#[derive(Clone)]
pub struct Admission(Arc<dyn Fn() -> Result<(), BackendError> + Send + Sync>);

impl Admission {
    /// One that asks `check`, which must not wait for a world.
    pub fn new(check: impl Fn() -> Result<(), BackendError> + Send + Sync + 'static) -> Self {
        Self(Arc::new(check))
    }

    /// One that never refuses.
    #[must_use]
    pub fn always() -> Self {
        Self::new(|| Ok(()))
    }

    /// Ask.
    pub fn check(&self) -> Result<(), BackendError> {
        (self.0)()
    }
}

impl std::fmt::Debug for Admission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Admission")
    }
}

/// Command request handed to [`SandboxBackend::exec`].
#[derive(Debug, Clone)]
pub struct SandboxExecRequest {
    /// Unique exec id for sub-cgroup isolation.
    pub exec_id: String,
    /// Command argv (non-empty).
    pub argv: Vec<String>,
    /// Extra environment variables.
    pub env: BTreeMap<String, String>,
    /// Optional working directory inside the sandbox.
    pub cwd: Option<String>,
    /// Execution timeout in milliseconds.
    pub timeout_ms: u64,
    /// Maximum retained bytes per output stream.
    pub max_output_bytes: usize,
    /// Whether to emit live [`SandboxOutputChunk`]s over the channel.
    pub stream: bool,
    /// Start in the background; `timeout_ms` then bounds only the start.
    pub detached: bool,
    /// To be asked before the command starts.
    pub admission: Admission,
}

/// One streamed stdout/stderr chunk from `aos-guest`.
#[derive(Debug, Clone)]
pub struct SandboxOutputChunk {
    /// Stdout or stderr.
    pub stream: OutputStreamKind,
    /// Monotonic sequence number.
    pub seq: u64,
    /// Chunk bytes.
    pub data: Vec<u8>,
}

/// Terminal execution result returned by [`SandboxBackend::exec`].
#[derive(Debug, Clone)]
pub struct SandboxExecResult {
    /// Exec id.
    pub exec_id: String,
    /// Exit code, if exited normally.
    pub exit_code: Option<i32>,
    /// Terminating signal, if killed by signal.
    pub signal: Option<i32>,
    /// True iff killed due to timeout.
    pub timed_out: bool,
    /// True iff `cgroup.kill` actually terminated live processes or forced teardown ran.
    pub cgroup_killed: bool,
    /// Elapsed wall duration in ms.
    pub duration_ms: u64,
    /// Bounded stdout.
    pub stdout: BoundedOutput,
    /// Bounded stderr.
    pub stderr: BoundedOutput,
}

/// Sandbox driver interface (`NamespaceDriver` in Phase 1, `FirecrackerDriver` in Phase 2).
pub trait SandboxBackend: Send + Sync {
    /// Enabled driver names reported in `SystemService::NegotiateVersion`.
    fn enabled_drivers(&self) -> Vec<String>;

    /// Spawn a live sandbox for `spec` and verify `aos-guest` readiness (`Ping -> Pong`).
    fn spawn_world(&self, spec: SpawnWorldSpec) -> Result<(), BackendError>;

    /// Execute a command inside `world_id` via `aos-guest`, streaming chunks to `chunk_tx`.
    fn exec(
        &self,
        world_id: WorldId,
        req: SandboxExecRequest,
        chunk_tx: mpsc::Sender<SandboxOutputChunk>,
    ) -> Result<SandboxExecResult, BackendError>;

    /// Read or write files inside `world_id` via `aos-guest`, once `admission` agrees.
    fn files(
        &self,
        world_id: WorldId,
        op: FileOp<'_>,
        admission: &Admission,
    ) -> Result<FileReply, BackendError> {
        let _ = (world_id, op, admission);
        Err(BackendError::DriverUnavailable(
            "this sandbox backend has no file operations".to_owned(),
        ))
    }

    /// Freeze workload cgroup and optionally flush dirty filesystem pages (`syncfs`).
    /// Returns `disk_clean` (`true` iff `perform_syncfs` was requested and succeeded).
    fn freeze_and_sync(&self, world_id: WorldId, perform_syncfs: bool) -> Result<bool, BackendError>;

    /// Unfreeze workload cgroup after snapshot capture completes (or fails).
    fn unfreeze(&self, world_id: WorldId) -> Result<(), BackendError>;

    /// Freeze `world_id`, have `capture` copy its tree, and thaw it, whatever happened to the
    /// copy. A world that does not thaw is unusable from then on; the copy is still good.
    /// Returns `disk_clean` as [`Self::freeze_and_sync`] does.
    fn checkpoint_tree(
        &self,
        world_id: WorldId,
        perform_syncfs: bool,
        capture: &mut dyn TreeCapture,
    ) -> Result<bool, BackendError> {
        capture.prepare()?;
        let disk_clean = self.freeze_and_sync(world_id, perform_syncfs)?;
        let copied = capture.copy();
        if let Err(e) = self.unfreeze(world_id) {
            eprintln!("agentd: world {world_id} does not thaw: {e}");
        }
        copied.map(|()| disk_clean)
    }

    /// Deterministically destroy the sandbox (`cgroup.kill` + `netns` teardown; idempotent).
    fn destroy_world(&self, world_id: WorldId) -> Result<(), BackendError>;

    /// Whether worlds of `driver` can have a network, or why not.
    #[cfg(target_os = "linux")]
    fn network(&self, _driver: DriverKind) -> Result<(), String> {
        Err("this sandbox backend has no networks".to_owned())
    }

    /// What a Firecracker snapshot taken here records, and what a restore here must match
    /// (R-014 D3).
    fn vm_fingerprint(&self) -> Result<aos_meta::VmSnapshotMeta, BackendError> {
        Err(BackendError::DriverUnavailable(
            "this sandbox backend takes no VM snapshots".to_owned(),
        ))
    }

    /// Snapshot the running Firecracker world `world_id` into `targets`; the world runs on
    /// (R-014 design §四, step 3). For `Volatile` targets `vmem` is the world's reserved tmpfs
    /// staging file, truncated on an error as `WorldBackend::checkpoint_vm` says: the caller
    /// never truncates it after an error.
    #[cfg(target_os = "linux")]
    fn checkpoint_vm(
        &self,
        world_id: WorldId,
        store: &aos_store::BlockStore,
        targets: &aos_store::SnapshotTargets,
        perform_syncfs: bool,
        vmem: Option<&std::fs::File>,
    ) -> Result<aos_sandbox::VmCheckpoint, BackendError> {
        let _ = (world_id, store, targets, perform_syncfs);
        if let Some(f) = vmem {
            let _ = f.set_len(0);
        }
        Err(BackendError::DriverUnavailable(
            "this sandbox backend takes no VM snapshots".to_owned(),
        ))
    }

    /// What a `Volatile` checkpoint of the running Firecracker world `world_id` needs to know
    /// about it (R-016 design §四); `None` for a world this backend does not run as a VM.
    fn vm_world_status(&self, world_id: WorldId) -> Option<VmWorldStatus> {
        let _ = world_id;
        None
    }

    /// The whole-request limit of an Inspector VM (`--fc-inspect-timeout-secs`); `None` when
    /// this backend runs none, so `ExportPatch` of `DiskImage` frames is unavailable.
    fn inspect_timeout(&self) -> Option<std::time::Duration> {
        None
    }

    /// Boot an Inspector VM over the scratch copies `base` and `target` and send it `req`
    /// (`FirecrackerDriver::inspect`, R-020 design §四 steps 4–6).
    #[cfg(target_os = "linux")]
    fn inspect(
        &self,
        id: &str,
        base: &Path,
        target: &Path,
        req: aos_sandbox::InspectRequest,
        deadline: std::time::Instant,
        cancel: Arc<AtomicBool>,
    ) -> Result<aos_sandbox::firecracker::InspectStream, SandboxError> {
        let _ = (id, base, target, req, deadline, cancel);
        Err(SandboxError::InvalidConfig(
            "this sandbox backend runs no Inspector".to_owned(),
        ))
    }
}

/// See [`SandboxBackend::vm_world_status`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmWorldStatus {
    /// The world is unusable until destroyed; its Firecracker may still write a snapshot.
    pub poisoned: bool,
    /// The host uid the world runs as, which owns its staging files.
    pub host_uid: u32,
}

// ============================================================================
// LocalDevTreeBackend: safe cross-platform directory-based implementation
// ============================================================================

/// Cross-platform filesystem tree backend for control-plane integration tests and local dev
/// until `aos-store`'s Btrfs `TreeStore` is plugged in.
///
/// Enforces:
/// * Safe tar extraction (regular files & directories only; rejects `..`, absolute paths,
///   symlinks, hardlinks, device nodes, and `.git` via `PatchPathValidator`).
/// * Genuine `PersistProof::fsync_subvolume` on every imported/snapshotted frame.
/// * Mandatory `Untrusted<RawDiff>` -> `PatchPathValidator` validation on every `export_patch`.
#[derive(Debug, Clone)]
pub struct LocalDevTreeBackend {
    worlds_root: PathBuf,
}

impl LocalDevTreeBackend {
    /// Create a local tree backend storing writable world clones under `worlds_root`.
    pub fn new(worlds_root: impl Into<PathBuf>) -> Self {
        Self {
            worlds_root: worlds_root.into(),
        }
    }

    /// Canonical writable directory path for `world_id`.
    #[must_use]
    pub fn world_path(&self, world_id: WorldId) -> PathBuf {
        self.worlds_root.join(format!("w-{world_id}"))
    }

    /// Where the disk of Firecracker world `world_id` lives.
    #[must_use]
    pub fn world_disk_path(&self, world_id: WorldId) -> PathBuf {
        self.worlds_root
            .join(format!("w-{world_id}{}", aos_store::WORLD_DISK_SUFFIX))
    }
}

/// Minimal USTAR tar extractor supporting regular files (`0` / `\0`) and directories (`5`).
/// Rejects symlinks, hardlinks, devices, FIFOs, PAX global escape tricks, and unsafe paths.
pub(crate) fn extract_ustar_safely(
    target_dir: &Path,
    tar_bytes: &[u8],
) -> Result<Unpacked, BackendError> {
    if tar_bytes.is_empty() {
        return Err(BackendError::InvalidArgument("empty tar stream".into()));
    }
    if !tar_bytes.len().is_multiple_of(512) {
        return Err(BackendError::InvalidArgument(format!(
            "tar stream length {} is not a multiple of 512 bytes",
            tar_bytes.len()
        )));
    }
    fs::create_dir_all(target_dir)
        .map_err(|e| BackendError::Internal(format!("create {}: {e}", target_dir.display())))?;

    let validator = PatchPathValidator::default();
    let mut entries = Vec::new();
    let mut parsed_files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut parsed_dirs: Vec<String> = Vec::new();

    let mut pos = 0usize;
    while pos + 512 <= tar_bytes.len() {
        let hdr = &tar_bytes[pos..pos + 512];
        pos += 512;
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let name = read_cstr(&hdr[0..100]);
        let prefix = read_cstr(&hdr[345..500]);
        let full_raw = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let cleaned = full_raw
            .trim_start_matches("./")
            .trim_end_matches('/')
            .to_owned();

        let size_str = read_cstr(&hdr[124..136]);
        let size = parse_octal(&size_str)?;
        let padded = size.div_ceil(512) * 512;
        if pos + padded > tar_bytes.len() {
            return Err(BackendError::InvalidArgument(
                "truncated tar entry payload".into(),
            ));
        }
        let payload = &tar_bytes[pos..pos + size];
        pos += padded;

        let typeflag = hdr[156];
        match typeflag {
            b'5' => {
                if !cleaned.is_empty() && cleaned != "." {
                    entries.push(PatchEntry::file(format!("{cleaned}/.dircheck")));
                    parsed_dirs.push(cleaned);
                }
            }
            b'0' | 0 => {
                if cleaned.is_empty() || cleaned == "." {
                    return Err(BackendError::InvalidArgument(
                        "tar regular file entry has empty path".into(),
                    ));
                }
                entries.push(PatchEntry::file(cleaned.clone()));
                parsed_files.push((cleaned, payload.to_vec()));
            }
            other => {
                return Err(BackendError::UnsafePatch(format!(
                    "unsupported/unsafe tar entry type 0x{other:02x} for {full_raw:?}"
                )));
            }
        }
    }

    // Validate EVERY path through `Untrusted<PatchSet>` + `PatchPathValidator` BEFORE touching disk!
    let _validated = Untrusted::new(PatchSet { entries })
        .validate(&validator)
        .map_err(|e| BackendError::UnsafePatch(e.to_string()))?;

    let unpacked = Unpacked {
        entries: (parsed_dirs.len() + parsed_files.len()) as u64,
        bytes: parsed_files.iter().map(|(_, data)| data.len() as u64).sum(),
    };
    for d in parsed_dirs {
        fs::create_dir_all(target_dir.join(&d))
            .map_err(|e| BackendError::Internal(format!("mkdir {d}: {e}")))?;
    }
    for (rel, data) in parsed_files {
        let dest = target_dir.join(&rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| BackendError::Internal(format!("mkdir parent of {rel}: {e}")))?;
        }
        fs::write(&dest, &data)
            .map_err(|e| BackendError::Internal(format!("write {rel}: {e}")))?;
    }
    Ok(unpacked)
}

fn read_cstr(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).trim().to_owned()
}

fn parse_octal(s: &str) -> Result<usize, BackendError> {
    let trimmed = s.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\0');
    if trimmed.is_empty() {
        return Ok(0);
    }
    usize::from_str_radix(trimmed, 8)
        .map_err(|e| BackendError::InvalidArgument(format!("invalid tar octal size {s:?}: {e}")))
}

fn copy_dir_no_symlinks(src: &Path, dst: &Path) -> Result<(), BackendError> {
    fs::create_dir_all(dst)
        .map_err(|e| BackendError::Internal(format!("create {}: {e}", dst.display())))?;
    for entry in fs::read_dir(src)
        .map_err(|e| BackendError::Internal(format!("read_dir {}: {e}", src.display())))?
    {
        let entry = entry.map_err(|e| BackendError::Internal(e.to_string()))?;
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        let md = fs::symlink_metadata(&sp)
            .map_err(|e| BackendError::Internal(format!("lstat {}: {e}", sp.display())))?;
        if md.file_type().is_symlink() {
            return Err(BackendError::UnsafePatch(format!(
                "refusing to copy symlink {}",
                sp.display()
            )));
        }
        if md.is_dir() {
            copy_dir_no_symlinks(&sp, &dp)?;
        } else if md.is_file() {
            fs::copy(&sp, &dp)
                .map_err(|e| BackendError::Internal(format!("copy {}: {e}", sp.display())))?;
        }
    }
    Ok(())
}

fn walk_regular_files(
    root: &Path,
    cur: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), BackendError> {
    if !cur.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(cur)
        .map_err(|e| BackendError::Internal(format!("read_dir {}: {e}", cur.display())))?
    {
        let entry = entry.map_err(|e| BackendError::Internal(e.to_string()))?;
        let p = entry.path();
        let md = fs::symlink_metadata(&p)
            .map_err(|e| BackendError::Internal(format!("lstat {}: {e}", p.display())))?;
        if md.file_type().is_symlink() {
            return Err(BackendError::UnsafePatch(format!(
                "symlink encountered during patch walk: {}",
                p.display()
            )));
        }
        if md.is_dir() {
            walk_regular_files(root, &p, out)?;
        } else if md.is_file() {
            let rel = p
                .strip_prefix(root)
                .map_err(|e| BackendError::Internal(e.to_string()))?;
            let posix = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            let data = fs::read(&p)
                .map_err(|e| BackendError::Internal(format!("read {}: {e}", p.display())))?;
            out.insert(posix, data);
        }
    }
    Ok(())
}

impl TreeBackend for LocalDevTreeBackend {
    fn import_tar(
        &self,
        target_path: &Path,
        input: &ImportInput,
        _cancel: &AtomicBool,
    ) -> Result<PersistProof, BackendError> {
        let ImportInput::Memory(tar_bytes) = input else {
            return Err(BackendError::Internal("the dev backend takes its tar input in memory".into()));
        };
        extract_ustar_safely(target_path, tar_bytes)?;
        PersistProof::fsync_subvolume(target_path)
            .map_err(|e| BackendError::Internal(format!("fsync_subvolume {}: {e}", target_path.display())))
    }

    fn materialize_precheck(&self) -> Result<(), BackendError> {
        Ok(())
    }

    /// Development stand-in: a sparse file of `disk_size` bytes, not a filesystem (the dev
    /// backend has no Firecracker driver to boot it). Lets the control plane's
    /// `MaterializeBlock` path run anywhere.
    fn materialize_block(
        &self,
        src_path: &Path,
        target_path: &Path,
        _frame: FrameId,
        disk_size: u64,
        _cancel: &AtomicBool,
    ) -> Result<PersistProof, BackendError> {
        if !src_path.is_dir() {
            return Err(BackendError::InvalidArgument(format!(
                "{} is not a frame tree",
                src_path.display()
            )));
        }
        let io_err = |e: io::Error| {
            BackendError::Internal(format!("dev image {}: {e}", target_path.display()))
        };
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(target_path)
            .map_err(io_err)?;
        file.set_len(disk_size).map_err(io_err)?;
        drop(file);
        PersistProof::fsync_file_and_parent(target_path).map_err(io_err)
    }

    /// Development stand-in: a new sparse file as long as the base image.
    fn create_world_disk(
        &self,
        base_image: &Path,
        _base_frame: FrameId,
        world_id: WorldId,
    ) -> Result<PathBuf, BackendError> {
        let dst = self.world_disk_path(world_id);
        let io_err = |e: io::Error| {
            BackendError::Internal(format!("dev world disk {}: {e}", dst.display()))
        };
        let len = fs::metadata(base_image).map_err(io_err)?.len();
        fs::create_dir_all(&self.worlds_root).map_err(io_err)?;
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dst)
            .map_err(io_err)?;
        file.set_len(len).map_err(io_err)?;
        Ok(dst)
    }

    fn destroy_world_disk(&self, path: &Path) -> Result<(), BackendError> {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(BackendError::Internal(format!("remove {}: {e}", path.display()))),
        }
    }

    fn create_writable_clone(
        &self,
        base_path: &Path,
        world_id: WorldId,
        _: Option<u64>,
    ) -> Result<PathBuf, BackendError> {
        let dst = self.world_path(world_id);
        let _ = fs::remove_dir_all(&dst);
        copy_dir_no_symlinks(base_path, &dst)?;
        Ok(dst)
    }

    fn snapshot_readonly(
        &self,
        live_path: &Path,
        target_path: &Path,
    ) -> Result<PersistProof, BackendError> {
        let _ = fs::remove_dir_all(target_path);
        copy_dir_no_symlinks(live_path, target_path)?;
        PersistProof::fsync_subvolume(target_path)
            .map_err(|e| BackendError::Internal(format!("fsync_subvolume {}: {e}", target_path.display())))
    }

    fn destroy_subvolume(&self, path: &Path) -> Result<(), BackendError> {
        match fs::remove_dir_all(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(BackendError::Internal(format!("remove {}: {e}", path.display()))),
        }
    }

    fn export_patch(
        &self,
        base_path: &Path,
        target_path: &Path,
        _limits: &PatchLimits,
        _cancel: &AtomicBool,
    ) -> Result<ValidatedPatchBundle, BackendError> {
        let mut base_files = BTreeMap::new();
        let mut target_files = BTreeMap::new();
        walk_regular_files(base_path, base_path, &mut base_files)?;
        walk_regular_files(target_path, target_path, &mut target_files)?;

        let all_keys: BTreeSet<String> = base_files
            .keys()
            .chain(target_files.keys())
            .cloned()
            .collect();

        let mut raw_ops = Vec::new();
        let mut raw_entries = Vec::new();
        let mut diff = String::new();

        for path in all_keys {
            match (base_files.get(&path), target_files.get(&path)) {
                (None, Some(new_bytes)) => {
                    raw_ops.push(PatchEntry::file(path.clone()));
                    raw_entries.push(ValidatedPatchEntry {
                        path: path.clone(),
                        kind: "add",
                        size_bytes: new_bytes.len() as u64,
                    });
                    diff.push_str(&format!("--- /dev/null\n+++ b/{path}\n"));
                    for line in String::from_utf8_lossy(new_bytes).lines() {
                        diff.push('+');
                        diff.push_str(line);
                        diff.push('\n');
                    }
                }
                (Some(old_bytes), None) => {
                    raw_ops.push(PatchEntry::remove(path.clone()));
                    raw_entries.push(ValidatedPatchEntry {
                        path: path.clone(),
                        kind: "delete",
                        size_bytes: 0,
                    });
                    diff.push_str(&format!("--- a/{path}\n+++ /dev/null\n"));
                    for line in String::from_utf8_lossy(old_bytes).lines() {
                        diff.push('-');
                        diff.push_str(line);
                        diff.push('\n');
                    }
                }
                (Some(old_bytes), Some(new_bytes)) if old_bytes != new_bytes => {
                    raw_ops.push(PatchEntry::file(path.clone()));
                    raw_entries.push(ValidatedPatchEntry {
                        path: path.clone(),
                        kind: "modify",
                        size_bytes: new_bytes.len() as u64,
                    });
                    diff.push_str(&format!("--- a/{path}\n+++ b/{path}\n"));
                    for line in String::from_utf8_lossy(old_bytes).lines() {
                        diff.push('-');
                        diff.push_str(line);
                        diff.push('\n');
                    }
                    for line in String::from_utf8_lossy(new_bytes).lines() {
                        diff.push('+');
                        diff.push_str(line);
                        diff.push('\n');
                    }
                }
                _ => {}
            }
        }

        // Mandatory zero-trust validation through Untrusted<PatchSet> + PatchPathValidator (with base tree)!
        let base_tree = BaseTree::from_entries(base_files.keys().map(|p| (p.clone(), BaseKind::File)));
        let validator = PatchPathValidator::default().with_base_tree(base_tree);
        let _validated = Untrusted::new(PatchSet { entries: raw_ops })
            .validate(&validator)
            .map_err(|e| BackendError::UnsafePatch(e.to_string()))?;

        let diff_bytes = diff.into_bytes();
        let blake3_hex = blake3::hash(&diff_bytes).to_hex().to_string();
        Ok(ValidatedPatchBundle {
            unified_diff: diff_bytes,
            entries: raw_entries,
            blake3_hex,
        })
    }
}

/// Build a valid USTAR tar archive from `(path, content)` pairs (helper for tests & CLI).
#[must_use]
pub fn build_ustar_archive(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (path, data) in files {
        let mut hdr = [0u8; 512];
        let pbytes = path.as_bytes();
        let copy_len = pbytes.len().min(100);
        hdr[..copy_len].copy_from_slice(&pbytes[..copy_len]);
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(size_oct.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].copy_from_slice(b"        ");
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let csum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let csum_str = format!("{csum:06o}\0 ");
        hdr[148..156].copy_from_slice(csum_str.as_bytes());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            out.extend(std::iter::repeat_n(0u8, 512 - rem));
        }
    }
    out.extend(std::iter::repeat_n(0u8, 1024));
    out
}

// ============================================================================
// InMemorySandboxBackend: deterministic mock sandbox driver for control-plane tests
// ============================================================================

#[derive(Debug, Clone)]
struct LiveWorld {
    rootfs_path: PathBuf,
    frozen: bool,
}

/// Deterministic cross-platform sandbox backend for Phase 1 control-plane testing prior to
/// plugging in `aos-sandbox::NamespaceDriver`.
///
/// Supports synthetic commands inside the world's `rootfs_path`:
/// * `echo <args...>` -> streams joined args on stdout
/// * `write-file <rel_path> <content>` -> writes a file inside `rootfs_path` (for Checkpoint/ExportPatch tests!)
/// * `fail <exit_code>` -> emits stderr and exits non-zero
/// * any other argv -> echoes `exec: <argv>` on stdout
///
/// The file operations are those of a world without links, see [`crate::dev_files`].
#[derive(Debug, Default)]
pub struct InMemorySandboxBackend {
    worlds: Mutex<BTreeMap<WorldId, LiveWorld>>,
}

impl InMemorySandboxBackend {
    /// Construct an empty sandbox backend advertising the `namespace` driver.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl SandboxBackend for InMemorySandboxBackend {
    fn enabled_drivers(&self) -> Vec<String> {
        vec!["namespace".to_owned()]
    }

    fn spawn_world(&self, spec: SpawnWorldSpec) -> Result<(), BackendError> {
        if spec.driver == DriverKind::Firecracker {
            return Err(BackendError::DriverUnavailable(
                "firecracker driver lands in Phase 2; use namespace driver in Phase 1".into(),
            ));
        }
        self.worlds.lock().unwrap().insert(
            spec.world_id,
            LiveWorld {
                rootfs_path: spec.rootfs_path,
                frozen: false,
            },
        );
        Ok(())
    }

    fn exec(
        &self,
        world_id: WorldId,
        req: SandboxExecRequest,
        chunk_tx: mpsc::Sender<SandboxOutputChunk>,
    ) -> Result<SandboxExecResult, BackendError> {
        let rootfs = {
            let worlds = self.worlds.lock().unwrap();
            let w = worlds
                .get(&world_id)
                .ok_or(BackendError::WorldNotRunning(world_id))?;
            if w.frozen {
                return Err(BackendError::InvalidArgument(
                    "world is currently frozen for checkpoint".into(),
                ));
            }
            w.rootfs_path.clone()
        };
        if req.argv.is_empty() {
            return Err(BackendError::InvalidArgument("argv must not be empty".into()));
        }
        req.admission.check()?;

        if req.detached {
            return Ok(SandboxExecResult {
                exec_id: req.exec_id,
                exit_code: None,
                signal: None,
                timed_out: false,
                cgroup_killed: false,
                duration_ms: 1,
                stdout: BoundedOutput::default(),
                stderr: BoundedOutput::default(),
            });
        }

        let mut stdout_bytes = Vec::new();
        let mut stderr_bytes = Vec::new();
        let mut exit_code = 0i32;

        match req.argv[0].as_str() {
            "echo" => {
                stdout_bytes = format!("{}\n", req.argv[1..].join(" ")).into_bytes();
            }
            "write-file" => {
                if req.argv.len() < 3 {
                    return Err(BackendError::InvalidArgument(
                        "write-file requires <rel_path> <content>".into(),
                    ));
                }
                let rel = &req.argv[1];
                let content = req.argv[2..].join(" ");
                let validator = PatchPathValidator::default();
                validator
                    .validate_entries(&[PatchEntry::file(rel.clone())])
                    .map_err(|e| BackendError::UnsafePatch(e.to_string()))?;
                let dest = rootfs.join(rel);
                if let Some(p) = dest.parent() {
                    fs::create_dir_all(p)
                        .map_err(|e| BackendError::Internal(format!("mkdir: {e}")))?;
                }
                fs::write(&dest, content.as_bytes())
                    .map_err(|e| BackendError::Internal(format!("write: {e}")))?;
                stdout_bytes = format!("wrote {rel} ({} bytes)\n", content.len()).into_bytes();
            }
            "fail" => {
                exit_code = req
                    .argv
                    .get(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1);
                stderr_bytes = format!("command failed with exit {exit_code}\n").into_bytes();
            }
            _ => {
                stdout_bytes = format!("exec: {}\n", req.argv.join(" ")).into_bytes();
            }
        }

        if req.stream {
            if !stdout_bytes.is_empty() {
                let _ = chunk_tx.try_send(SandboxOutputChunk {
                    stream: OutputStreamKind::OutputStreamStdout,
                    seq: 0,
                    data: stdout_bytes.clone(),
                });
            }
            if !stderr_bytes.is_empty() {
                let _ = chunk_tx.try_send(SandboxOutputChunk {
                    stream: OutputStreamKind::OutputStreamStderr,
                    seq: 1,
                    data: stderr_bytes.clone(),
                });
            }
        }

        let bound = |bytes: Vec<u8>| -> BoundedOutput {
            let total = bytes.len() as u64;
            if bytes.len() <= req.max_output_bytes || req.max_output_bytes == 0 {
                BoundedOutput {
                    head: bytes,
                    tail: Vec::new(),
                    total_bytes: total,
                    omitted_bytes: 0,
                    truncated: false,
                }
            } else {
                let half = req.max_output_bytes / 2;
                let head = bytes[..half].to_vec();
                let tail = bytes[bytes.len() - (req.max_output_bytes - half)..].to_vec();
                let omitted = total - (head.len() + tail.len()) as u64;
                BoundedOutput {
                    head,
                    tail,
                    total_bytes: total,
                    omitted_bytes: omitted,
                    truncated: true,
                }
            }
        };

        Ok(SandboxExecResult {
            exec_id: req.exec_id,
            exit_code: Some(exit_code),
            signal: None,
            timed_out: false,
            cgroup_killed: false,
            duration_ms: 1,
            stdout: bound(stdout_bytes),
            stderr: bound(stderr_bytes),
        })
    }

    fn files(
        &self,
        world_id: WorldId,
        op: FileOp<'_>,
        admission: &Admission,
    ) -> Result<FileReply, BackendError> {
        let rootfs = {
            let worlds = self.worlds.lock().unwrap();
            let w = worlds.get(&world_id);
            w.ok_or(BackendError::WorldNotRunning(world_id))?
                .rootfs_path
                .clone()
        };
        admission.check()?;
        dev_files::run(&rootfs, op)
    }

    fn freeze_and_sync(&self, world_id: WorldId, perform_syncfs: bool) -> Result<bool, BackendError> {
        let mut worlds = self.worlds.lock().unwrap();
        let w = worlds
            .get_mut(&world_id)
            .ok_or(BackendError::WorldNotRunning(world_id))?;
        w.frozen = true;
        Ok(perform_syncfs)
    }

    fn unfreeze(&self, world_id: WorldId) -> Result<(), BackendError> {
        if let Some(w) = self.worlds.lock().unwrap().get_mut(&world_id) {
            w.frozen = false;
        }
        Ok(())
    }

    fn destroy_world(&self, world_id: WorldId) -> Result<(), BackendError> {
        self.worlds.lock().unwrap().remove(&world_id);
        Ok(())
    }
}

// ============================================================================
// Production Phase 1 Backends: TreeStoreBackend + ProductionRecoveryHooks + NamespaceSandboxBackend
// ============================================================================

/// Convert an [`aos_store::StoreError`] into a control-plane [`BackendError`].
#[must_use]
pub fn map_store_error(err: StoreError) -> BackendError {
    match err {
        StoreError::UnsafeTarEntry { .. }
        | StoreError::PatchValidation(_)
        | StoreError::DiffError { .. }
        | StoreError::OutsidePool { .. } => BackendError::UnsafePatch(err.to_string()),
        StoreError::NoSpace { .. } | StoreError::PatchTooLarge { .. } => BackendError::ResourceExhausted(err.to_string()),
        StoreError::InvalidName { .. }
        | StoreError::NotReadOnly { .. }
        | StoreError::InvalidImage { .. } => BackendError::InvalidArgument(err.to_string()),
        StoreError::NoSuchDirectory { .. } => BackendError::FileNotFound(err.to_string()),
        StoreError::NotADirectory { .. } | StoreError::Unreadable { .. } => {
            BackendError::FileRefused(err.to_string())
        }
        // Only reached once the client has gone away, so nobody reads the status.
        StoreError::Cancelled => BackendError::Internal(err.to_string()),
        StoreError::ForbiddenPoolRoot { .. }
        | StoreError::NotBtrfs { .. }
        | StoreError::NoDiskLimits { .. }
        | StoreError::OtherLayout { .. }
        | StoreError::QgroupsEnabled { .. }
        | StoreError::QgroupsCheckFailed { .. }
        | StoreError::AutodefragEnabled { .. }
        | StoreError::MountInfoCheckFailed { .. }
        | StoreError::AlreadyExists { .. }
        | StoreError::NotFound { .. }
        | StoreError::Io { .. } => BackendError::Internal(err.to_string()),
    }
}

/// Convert an [`aos_sandbox::SandboxError`] into a control-plane [`BackendError`].
#[must_use]
///
/// `world_id` is the world the operation was for: one destroyed while the operation waited for
/// it is not running, as if it had been gone already.
pub fn map_sandbox_error(world_id: WorldId, err: SandboxError) -> BackendError {
    match err {
        SandboxError::UnsupportedPlatform(msg) => BackendError::DriverUnavailable(msg.to_owned()),
        SandboxError::InvalidConfig(msg) => BackendError::InvalidArgument(msg),
        SandboxError::WorldDestroyed => BackendError::WorldNotRunning(world_id),
        SandboxError::ResourceExhausted(msg) => BackendError::ResourceExhausted(msg),
        SandboxError::UploadTooSlow(_) => BackendError::DeadlineExceeded(err.to_string()),
        SandboxError::GuestError { code, message }
            if matches!(
                code,
                GuestErrorCode::FileNotFound
                    | GuestErrorCode::FileRefused
                    | GuestErrorCode::NoSpace
                    | GuestErrorCode::InvalidArchive
            ) =>
        {
            let message = sanitize_guest_message(&message);
            match code {
                GuestErrorCode::FileNotFound => BackendError::FileNotFound(message),
                GuestErrorCode::FileRefused => BackendError::FileRefused(message),
                GuestErrorCode::NoSpace => BackendError::ResourceExhausted(message),
                _ => BackendError::InvalidArgument(message),
            }
        }
        SandboxError::SpawnFailed { .. }
        | SandboxError::SnapshotFailed { .. }
        | SandboxError::Cgroup { .. }
        | SandboxError::HandshakeFailed(_)
        | SandboxError::ProtocolViolation(_)
        | SandboxError::GuestError { .. }
        | SandboxError::Codec(_)
        | SandboxError::UploadFailed(_)
        | SandboxError::Io(_) => BackendError::Internal(err.to_string()),
    }
}

/// Production [`TreeBackend`] wrapping [`aos_store::TreeStore`] (Btrfs subvolumes, `openat2`
/// confined tar unpack, O(1) writable snapshots, read-only checkpoints, and zero-trust
/// `export_patch`).
#[derive(Debug, Clone)]
///
/// `ImportTar` and `ImportOci` run only through the isolated unpack worker
/// ([`Self::with_unpack_worker`]); without one they fail with `FailedPrecondition`.
pub struct TreeStoreBackend {
    store: TreeStore,
    tar_opts: TarImportOptions,
    patch_opts: ExportPatchOptions,
    unpack: Option<UnpackSettings>,
    materialize: Option<MaterializeSettings>,
    imports_on_disk: bool,
    space: Arc<PoolSpace>,
    world_disk_max: u64,
    #[cfg(target_os = "linux")]
    copies: Option<Arc<crate::layers::Copies>>,
    #[cfg(target_os = "linux")]
    merges: Option<Arc<crate::layers::Merges>>,
}

impl TreeStoreBackend {
    /// Construct a production tree backend around an open [`TreeStore`].
    pub fn new(store: TreeStore) -> Self {
        Self::with_options(
            store,
            TarImportOptions::default(),
            ExportPatchOptions::default(),
        )
    }

    /// Construct with custom tar import and patch export options.
    pub fn with_options(
        store: TreeStore,
        tar_opts: TarImportOptions,
        patch_opts: ExportPatchOptions,
    ) -> Self {
        Self {
            space: PoolSpace::new(store.pool_root().to_path_buf(), DEFAULT_RESERVE_PERCENT),
            world_disk_max: DEFAULT_WORLD_DISK_BYTES,
            store,
            tar_opts,
            patch_opts,
            unpack: None,
            materialize: None,
            imports_on_disk: false,
            #[cfg(target_os = "linux")]
            copies: None,
            #[cfg(target_os = "linux")]
            merges: None,
        }
    }

    /// Run `compare` on the trees of two frames.
    fn with_frames<T: Send>(
        &self,
        base: &Path,
        target: &Path,
        compare: impl FnOnce(&Path, &Path) -> Result<T, StoreError> + Send,
    ) -> Result<T, BackendError> {
        let open = |path| self.store.open_subvolume(path).map_err(map_store_error);
        let (base, target) = (open(base)?, open(target)?);
        #[cfg(target_os = "linux")]
        if self.store.layered().is_some() {
            let hold = |f| self.store.frame_layers(f).map_err(map_store_error);
            let (base, target) = (hold(&base)?, hold(&target)?);
            return aos_sandbox::layers::with_trees([&base, &target], compare)
                .map_err(|e| BackendError::Internal(format!("mounting the frames: {e}")))?
                .map_err(map_store_error);
        }
        compare(base.path(), target.path()).map_err(map_store_error)
    }

    /// Run imports through the isolated unpack worker configured by `settings`.
    #[must_use]
    pub fn with_unpack_worker(mut self, settings: UnpackSettings) -> Self {
        self.unpack = Some(settings);
        self
    }

    /// Keep the stream of every `ImportTar` in the pool, not only an owner's: `agentd` has a memory
    /// limit of its own.
    #[must_use]
    pub fn with_imports_on_disk(mut self) -> Self {
        self.imports_on_disk = true;
        self
    }

    /// Leave `reserve_percent` of the pool to checkpoints, and let no world use more than
    /// `world_max` bytes, where that can be limited.
    #[must_use]
    pub fn with_disk_limits(mut self, reserve_percent: u8, world_max: u64) -> Self {
        self.space = PoolSpace::new(self.store.pool_root().to_path_buf(), reserve_percent);
        self.world_disk_max = world_max;
        self
    }

    /// Copy the layers of worlds for checkpoints as `copies` says. Only a pool of layers needs it.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn with_copies(mut self, copies: crate::layers::Copies) -> Self {
        self.copies = Some(Arc::new(copies));
        self
    }

    /// Merge the layers of frames as `merges` says. Only a pool of layers needs it.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn with_merges(mut self, merges: crate::layers::Merges) -> Self {
        self.merges = Some(Arc::new(merges));
        self
    }

    fn unpack_settings(&self) -> Result<&UnpackSettings, BackendError> {
        self.unpack
            .as_ref()
            .ok_or_else(|| BackendError::FailedPrecondition("no unpack worker is configured".into()))
    }

    /// Run `MaterializeBlock` through the isolated materialize worker configured by `settings`.
    #[must_use]
    pub fn with_materialize_worker(mut self, settings: MaterializeSettings) -> Self {
        self.materialize = Some(settings);
        self
    }

    fn materialize_settings(&self) -> Result<&MaterializeSettings, BackendError> {
        self.materialize.as_ref().ok_or_else(materialize_unsupported)
    }

    /// Underlying [`TreeStore`].
    #[must_use]
    pub fn store(&self) -> &TreeStore {
        &self.store
    }
}

impl TreeBackend for TreeStoreBackend {
    #[cfg(target_os = "linux")]
    fn block_store(&self) -> Option<aos_store::BlockStore> {
        // Images need the clones that every Btrfs has.
        let layered = self.store.layered().is_some();
        (!layered).then(|| aos_store::BlockStore::new(self.store.clone()))
    }

    fn new_tar_input(&self, on_disk: bool) -> Result<ImportInput, BackendError> {
        if on_disk || self.imports_on_disk {
            let file = self.create_oci_spool()?;
            return Ok(ImportInput::Spool { file, len: 0 });
        }
        #[cfg(target_os = "linux")]
        {
            let file = aos_sandbox::linux_sys::create_sealable_memfd(c"forkloom-import-tar")
                .map_err(|e| BackendError::Internal(format!("memfd for the ImportTar stream: {e}")))?;
            Ok(ImportInput::File { file, len: 0 })
        }
        #[cfg(not(target_os = "linux"))]
        Ok(ImportInput::Memory(Vec::new()))
    }

    fn room(&self, floor: Floor) -> Result<(), BackendError> {
        self.space.check(floor)
    }

    fn pool_status(&self) -> Result<PoolStatus, BackendError> {
        self.space.status()
    }

    fn world_disk_limit(&self, asked: u64) -> Result<Option<u64>, BackendError> {
        let max = self.world_disk_max;
        let why = match (self.store.has_disk_limits(), asked) {
            (false, 0) => return Ok(None),
            (true, 0) => return Ok(Some(max)),
            (true, n) if (MIN_WORLD_DISK_BYTES..=max).contains(&n) => return Ok(Some(n)),
            (true, _) => {
                return Err(BackendError::InvalidArgument(format!(
                    "disk_limit_bytes must be 0, or from {MIN_WORLD_DISK_BYTES} to {max}"
                )));
            }
            (false, _) if self.store.layered().is_some() => {
                "its pool is mounted without project quotas (prjquota)"
            }
            (false, _) => "that takes a pool on XFS or ext4",
        };
        Err(BackendError::FailedPrecondition(format!(
            "this agentd cannot limit the disk space of a world: {why}"
        )))
    }

    fn world_disk(&self, root: &Path) -> Result<Option<DiskUse>, BackendError> {
        self.store.world_disk(root).map_err(map_store_error)
    }

    fn unpack_precheck(&self) -> Result<(), BackendError> {
        self.unpack_settings()?.precheck()?;
        self.room(Floor::Reserve)
    }

    fn import_tar(
        &self,
        target_path: &Path,
        input: &ImportInput,
        cancel: &AtomicBool,
    ) -> Result<PersistProof, BackendError> {
        let settings = self.unpack_settings()?;
        if input.is_empty() {
            return Err(BackendError::InvalidArgument("empty tar stream".into()));
        }
        let target_name = target_name(target_path)?;
        #[cfg(target_os = "linux")]
        {
            let (ImportInput::File { file, .. } | ImportInput::Spool { file, .. }) = input else {
                return Err(BackendError::Internal(
                    "the production backend takes its tar input from new_tar_input".into(),
                ));
            };
            crate::unpack::import_tar(
                settings,
                &self.store,
                &self.space,
                target_name,
                file,
                &self.tar_opts,
                cancel,
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (settings, target_name, cancel);
            Err(BackendError::FailedPrecondition("the unpack worker needs Linux".into()))
        }
    }

    fn supports_oci(&self) -> bool {
        cfg!(target_os = "linux")
    }

    fn create_oci_spool(&self) -> Result<fs::File, BackendError> {
        self.store.create_spool_file().map_err(map_store_error)
    }

    fn start_oci_import<'a>(
        &'a self,
        spool: &fs::File,
        platform: &OciPlatform,
        opts: &OciImportOptions,
        cancel: &'a AtomicBool,
    ) -> Result<Box<dyn OciImportSession + 'a>, BackendError> {
        let settings = self.unpack_settings()?;
        #[cfg(target_os = "linux")]
        {
            let (store, space) = (&self.store, &self.space);
            let s =
                crate::unpack::start_oci(settings, store, space, spool, platform, opts, cancel)?;
            Ok(Box::new(s))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (settings, spool, platform, opts, cancel);
            Err(BackendError::FailedPrecondition("the unpack worker needs Linux".into()))
        }
    }

    fn materialize_precheck(&self) -> Result<(), BackendError> {
        if self.store.layered().is_some() {
            return Err(BackendError::FailedPrecondition(
                "MaterializeBlock needs a pool on Btrfs".into(),
            ));
        }
        self.materialize_settings()?.precheck()?;
        self.room(Floor::Reserve)
    }

    fn materialize_block(
        &self,
        src_path: &Path,
        target_path: &Path,
        frame: FrameId,
        disk_size: u64,
        cancel: &AtomicBool,
    ) -> Result<PersistProof, BackendError> {
        let settings = self.materialize_settings()?;
        #[cfg(target_os = "linux")]
        {
            // The source must be a sealed frame subvolume of this pool.
            let src = self.store.open_subvolume(src_path).map_err(map_store_error)?;
            if !src.is_readonly() || src.object().is_none() {
                return Err(BackendError::InvalidArgument(format!(
                    "{} is not a sealed frame tree",
                    src_path.display()
                )));
            }
            crate::materialize::materialize(
                settings, &self.store, src_path, target_path, frame, disk_size, cancel,
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (settings, src_path, target_path, frame, disk_size, cancel);
            Err(BackendError::FailedPrecondition("the materialize worker needs Linux".into()))
        }
    }

    fn create_writable_clone(
        &self,
        base_path: &Path,
        world_id: WorldId,
        limit: Option<u64>,
    ) -> Result<PathBuf, BackendError> {
        let base = self.store.open_subvolume(base_path).map_err(map_store_error)?;
        let target_name = format!("w-{world_id}");
        let clone = self
            .store
            .create_world(&base, &target_name, limit)
            .map_err(map_store_error)?;
        Ok(clone.path().to_path_buf())
    }

    fn world_layers(&self, root: &Path) -> Result<Option<WorldLayers>, BackendError> {
        self.store.world_layers(root).map_err(map_store_error)
    }

    fn snapshot_readonly(
        &self,
        live_path: &Path,
        target_path: &Path,
    ) -> Result<PersistProof, BackendError> {
        let live = self.store.open_subvolume(live_path).map_err(map_store_error)?;
        let target_name = target_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| {
                BackendError::InvalidArgument(format!(
                    "invalid snapshot target path {}",
                    target_path.display()
                ))
            })?;
        let persisted = self
            .store
            .snapshot_readonly(&live, target_name)
            .map_err(map_store_error)?;
        Ok(persisted.into_parts().1)
    }

    #[cfg(target_os = "linux")]
    fn merge_layers(&self, base: &Path, owner: &str) -> Result<Option<MergeResult>, BackendError> {
        match &self.merges {
            Some(m) if self.store.layered().is_some() => {
                m.merge(&self.store, &self.space, base, owner)
            }
            _ => Ok(None),
        }
    }

    #[cfg(target_os = "linux")]
    fn capture<'a>(
        &'a self,
        live_path: &'a Path,
        target_path: &'a Path,
        owner: &'a str,
        cancel: &'a AtomicBool,
    ) -> Result<Box<dyn TreeCapture + 'a>, BackendError> {
        if self.store.layered().is_none() {
            return Ok(snapshot(self, live_path, target_path));
        }
        let copies = self.copies.as_ref().ok_or_else(|| {
            BackendError::FailedPrecondition("no worker is configured to copy layers".into())
        })?;
        let name = target_name(target_path)?;
        Ok(Box::new(copies.capture(
            &self.store,
            &self.space,
            live_path,
            name,
            owner,
            cancel,
        )))
    }

    fn destroy_subvolume(&self, path: &Path) -> Result<(), BackendError> {
        self.store.destroy_subvolume(path).map_err(map_store_error)
    }

    fn destroy_world_root(
        &self,
        path: &Path,
        kept: Option<KeptUntilDeleted>,
    ) -> Result<(), BackendError> {
        self.store
            .destroy_world(path, kept)
            .map_err(map_store_error)
    }

    fn create_world_disk(
        &self,
        base_image: &Path,
        base_frame: FrameId,
        world_id: WorldId,
    ) -> Result<PathBuf, BackendError> {
        #[cfg(target_os = "linux")]
        {
            let block = aos_store::BlockStore::new(self.store.clone());
            if block.frame_image_path(base_frame) != base_image {
                return Err(BackendError::InvalidArgument(format!(
                    "{} is not the image of frame {base_frame}",
                    base_image.display()
                )));
            }
            let world = format!("w-{world_id}");
            let disk = block
                .clone_image_for_world(base_frame, &world, 0)
                .map(|h| h.path().to_path_buf())
                .map_err(map_store_error)?;
            // The staging files go with the disk (R-014 design §六).
            if let Err(e) = block.create_world_staging(&world) {
                let _ = block.destroy_image(&disk);
                return Err(map_store_error(e));
            }
            Ok(disk)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (base_image, base_frame, world_id);
            Err(BackendError::FailedPrecondition("world disks need Linux".into()))
        }
    }

    /// Deletes the staging files with the disk; tries all three.
    fn destroy_world_disk(&self, path: &Path) -> Result<(), BackendError> {
        let files = firecracker_world_files(path)?;
        let mut first = None;
        for p in [&files.disk, &files.mem_staging, &files.vmstate_staging] {
            if let Err(e) = self.store.destroy_file_object(p) {
                first.get_or_insert(e);
            }
        }
        first.map_or(Ok(()), |e| Err(map_store_error(e)))
    }

    fn export_patch(
        &self,
        base_path: &Path,
        target_path: &Path,
        limits: &PatchLimits,
        cancel: &AtomicBool,
    ) -> Result<ValidatedPatchBundle, BackendError> {
        let bundle = self.with_frames(base_path, target_path, |base, target| {
            aos_store::export_patch_cancellable(base, target, &limits.options, cancel)
        })?;
        render_patch(bundle, limits.max_diff_bytes)
    }

    fn export_changes(
        &self,
        base_path: &Path,
        target_path: &Path,
        options: &ExportPatchOptions,
        scope: &ExportScope,
        cancel: &AtomicBool,
    ) -> Result<ExportedChanges, BackendError> {
        self.with_frames(base_path, target_path, |base, target| {
            aos_store::export_changes(base, target, options, scope, cancel)
        })
    }

    fn patch_options(&self) -> ExportPatchOptions {
        self.patch_opts.clone()
    }
}

/// The `ExportPatch` reply of a validated bundle: one entry per change, the unified diff and
/// its BLAKE3. Shared by the tree path and the Inspector path (R-020 design D9). Contents are
/// freed as they are rendered; a diff of more than `max_diff_bytes` is refused.
pub fn render_patch(
    bundle: aos_store::PatchBundle,
    max_diff_bytes: usize,
) -> Result<ValidatedPatchBundle, BackendError> {
    let mut entries = Vec::with_capacity(bundle.len());
    let mut diff = BoundedDiff {
        out: Vec::new(),
        max: max_diff_bytes,
    };
    for change in bundle.into_changes() {
        let (path, kind, size_bytes) = match change {
            PatchFileChange::PutFile {
                path,
                contents,
                modified,
                ..
            } => {
                diff.put_header(&path, modified)?;
                for line in contents.split_inclusive(|&b| b == b'\n') {
                    // As `str::lines`: a `\r` only goes together with its `\n`.
                    let line = match line.strip_suffix(b"\n") {
                        Some(l) => l.strip_suffix(b"\r").unwrap_or(l),
                        None => line,
                    };
                    diff.push(b"+")?;
                    diff.push_lossy(line)?;
                    diff.push(b"\n")?;
                }
                (path, put_kind(modified), contents.len() as u64)
            }
            PatchFileChange::PutSymlink {
                path,
                target,
                modified,
            } => {
                diff.put_header(&path, modified)?;
                diff.push(format!("+{target}\n").as_bytes())?;
                (path, put_kind(modified), target.len() as u64)
            }
            PatchFileChange::Remove { path } => {
                diff.push(format!("--- a/{path}\n+++ /dev/null\n").as_bytes())?;
                (path, "delete", 0)
            }
        };
        entries.push(ValidatedPatchEntry {
            path,
            kind,
            size_bytes,
        });
    }

    let unified_diff = diff.out;
    let blake3_hex = blake3::hash(&unified_diff).to_hex().to_string();
    Ok(ValidatedPatchBundle {
        unified_diff,
        entries,
        blake3_hex,
    })
}

fn put_kind(modified: bool) -> &'static str {
    if modified { "modify" } else { "add" }
}

struct BoundedDiff {
    out: Vec<u8>,
    max: usize,
}

impl BoundedDiff {
    fn push(&mut self, bytes: &[u8]) -> Result<(), BackendError> {
        if bytes.len() > self.max - self.out.len() {
            return Err(BackendError::ResourceExhausted(format!(
                "the rendered patch exceeds {} bytes",
                self.max
            )));
        }
        self.out.extend_from_slice(bytes);
        Ok(())
    }

    /// `String::from_utf8_lossy` without the copy, which can be three times as large.
    fn push_lossy(&mut self, bytes: &[u8]) -> Result<(), BackendError> {
        for chunk in bytes.utf8_chunks() {
            self.push(chunk.valid().as_bytes())?;
            if !chunk.invalid().is_empty() {
                self.push("\u{fffd}".as_bytes())?;
            }
        }
        Ok(())
    }

    fn put_header(&mut self, path: &str, modified: bool) -> Result<(), BackendError> {
        let header = if modified {
            format!("--- a/{path}\n+++ b/{path}\n")
        } else {
            format!("--- /dev/null\n+++ b/{path}\n")
        };
        self.push(header.as_bytes())
    }
}

/// Composite [`aos_meta::RecoveryHooks`] combining:
/// * **R2**: stale-epoch cgroup v2 `cgroup.kill` (`<cgroup_root>/epoch-<n>` for `n < current`), the
///   Firecracker jail root's teardown, and stale world reclamation under `pool_root/worlds/`;
/// * **R3–R6**: Btrfs subvolume and volatile artifact cleanup via [`TreeStoreRecoveryHooks`].
#[derive(Debug, Clone)]
pub struct ProductionRecoveryHooks {
    store: TreeStore,
    tree_hooks: TreeStoreRecoveryHooks,
    cgroup_root: PathBuf,
    /// Where the workers for layers have theirs, if not there.
    layer_workers: Option<PathBuf>,
    stale_kill_timeout: Duration,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fc_jail_root: Option<PathBuf>,
    /// The checked tmpfs, when `Volatile` is available this run.
    #[cfg(target_os = "linux")]
    volatile: Option<aos_store::VolatileStore>,
}

/// Default upper bound for R2 to see a stale epoch cgroup empty (`--stale-kill-timeout-secs`).
pub const DEFAULT_STALE_KILL_TIMEOUT: Duration = Duration::from_secs(30);

impl ProductionRecoveryHooks {
    /// Construct production recovery hooks for `store` and `cgroup_root`, with `Volatile`
    /// disabled until [`Self::with_volatile`].
    pub fn new(store: TreeStore, cgroup_root: impl Into<PathBuf>) -> Self {
        let tree_hooks = TreeStoreRecoveryHooks::new(store.clone());
        Self {
            store,
            tree_hooks,
            cgroup_root: cgroup_root.into(),
            layer_workers: None,
            stale_kill_timeout: DEFAULT_STALE_KILL_TIMEOUT,
            fc_jail_root: None,
            #[cfg(target_os = "linux")]
            volatile: None,
        }
    }

    /// Use the tmpfs `VolatileStore::open` checked for volatile objects, and have R2 clear its
    /// World staging files (R-016 design §六, §八).
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn with_volatile(mut self, volatile: aos_store::VolatileStore) -> Self {
        self.tree_hooks = self.tree_hooks.with_volatile(volatile.clone());
        self.volatile = Some(volatile);
        self
    }

    /// Have R2 kill what an earlier run left in `cgroup_root` too.
    #[must_use]
    pub fn with_layer_workers(mut self, cgroup_root: Option<PathBuf>) -> Self {
        self.layer_workers = cgroup_root;
        self
    }

    /// Have R2 unmount and delete the Firecracker jail root `root` (and every mount below it)
    /// after the stale epochs are gone. `agentd` always sets it in production mode, also when
    /// the Firecracker driver is off; without it R2 leaves the jail root alone (tests).
    #[must_use]
    pub fn with_fc_jail_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.fc_jail_root = Some(root.into());
        self
    }

    /// How long R2 waits for a stale epoch cgroup to report `populated 0` after `cgroup.kill`
    /// before it fails recovery.
    #[must_use]
    pub fn with_stale_kill_timeout(mut self, timeout: Duration) -> Self {
        self.stale_kill_timeout = timeout;
        self
    }
}

impl RecoveryHooks for ProductionRecoveryHooks {
    /// Nothing to do: a gateway's binding to its world is its process, which lives in the
    /// epoch's cgroup. [`Self::kill_stale_epochs`] runs next and does not return before all of
    /// them are gone.
    fn fence_gateway(&mut self, _epoch: EpochId) -> io::Result<()> {
        Ok(())
    }

    fn kill_stale_epochs(&mut self, current: EpochId) -> io::Result<()> {
        // 1. R2: kill every `<cgroup_root>/epoch-<n>` with `n < current`, wait until it reports
        //    `populated 0`, then remove its cgroups deepest first. Any failure stops recovery:
        //    agentd must not start while processes of an old epoch may still run.
        let mut entries = Vec::new();
        for root in std::iter::once(&self.cgroup_root).chain(&self.layer_workers) {
            match fs::read_dir(root) {
                Ok(list) => entries.extend(list),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        for entry in entries {
            let path = entry?.path();
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let Some(num_str) = name.strip_prefix("epoch-") else {
                continue;
            };
            let Ok(epoch_num) = num_str.parse::<u64>() else {
                continue;
            };
            if epoch_num < current.get() {
                aos_sandbox::cgroup_wait::kill_cgroup_and_wait(&path, self.stale_kill_timeout)
                    .and_then(|()| aos_sandbox::cgroup_wait::remove_cgroup_tree(&path))
                    .map_err(|e| {
                        io::Error::new(
                            e.kind(),
                            format!("R2: stale cgroup {}: {e}", path.display()),
                        )
                    })?;
            }
        }

        // 2. R2: unmount everything under the Firecracker jail root and the root itself (non-lazy,
        //    deepest first, stacked mounts top first; `EBUSY` fails recovery), then delete it.
        //    Step 1 already proved every jailer and Firecracker process gone. This runs whether
        //    or not the Firecracker driver is enabled this time.
        #[cfg(target_os = "linux")]
        if let Some(jail) = &self.fc_jail_root {
            aos_sandbox::jail_mounts::remove_jail_root(jail).map_err(|e| {
                io::Error::new(e.kind(), format!("R2: jail root {}: {e}", jail.display()))
            })?;
        }

        // 3. R2 (R-016 design §七, §八): kill whatever an earlier run left in
        //    `<cgroup_root>/volatile` (a helper child) and wait for `populated 0`, keeping the
        //    directory and the pages charged to it. Then, with `Volatile` available, delete the
        //    tmpfs staging files of the old epoch's Worlds, which are all `Lost`; a failure there
        //    is logged like step 4.
        let volatile_cg = self
            .cgroup_root
            .join(aos_sandbox::firecracker::VOLATILE_CGROUP);
        if volatile_cg.exists() {
            aos_sandbox::cgroup_wait::kill_cgroup_and_wait(&volatile_cg, self.stale_kill_timeout)
                .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("R2: volatile cgroup {}: {e}", volatile_cg.display()),
                )
            })?;
        }
        #[cfg(target_os = "linux")]
        if let Some(vol) = &self.volatile
            && let Err(e) = vol.clear_world_staging()
        {
            eprintln!("agentd: warning: R2 could not clear the tmpfs staging files: {e}");
        }

        // 4. Reclaim leftover world disks and subvolumes under `pool/worlds/`, after step 2 so
        //    no bind mount still pins a disk image's space. A failure does not stop agentd
        //    (it may need to run to free space) but is logged (R-013-C8/N5).
        let worlds_dir = self.store.worlds_dir();
        if worlds_dir.exists() {
            match fs::read_dir(&worlds_dir) {
                Ok(entries) => {
                    for entry in entries.flatten() {
                        let path = entry.path();
                        if let Err(e) = self.store.destroy_subvolume(&path) {
                            eprintln!(
                                "agentd: warning: R2 could not reclaim {}: {e}",
                                path.display()
                            );
                        }
                    }
                }
                Err(e) => eprintln!(
                    "agentd: warning: R2 could not list {}: {e}",
                    worlds_dir.display()
                ),
            }
        }
        Ok(())
    }

    fn destroy_pool_object(&mut self, path: &Path, object: &ManagedObject) -> io::Result<()> {
        self.tree_hooks.destroy_pool_object(path, object)
    }

    fn destroy_volatile_object(&mut self, object: &ManagedObject) -> io::Result<()> {
        self.tree_hooks.destroy_volatile_object(object)
    }

    fn volatile_available(&self) -> bool {
        self.tree_hooks.volatile_available()
    }

    fn volatile_object_exists(&mut self, object: &ManagedObject) -> io::Result<bool> {
        self.tree_hooks.volatile_object_exists(object)
    }

    fn remove_volatile_orphans(
        &mut self,
        known: &std::collections::HashSet<String>,
    ) -> io::Result<aos_meta::VolatileSweep> {
        self.tree_hooks.remove_volatile_orphans(known)
    }

    fn quarantine_object(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        self.tree_hooks.quarantine_object(from, to)
    }

    fn purge_quarantined(&mut self, path: &Path) -> io::Result<()> {
        self.tree_hooks.purge_quarantined(path)
    }
}

/// Configuration for [`NamespaceSandboxBackend`].
#[derive(Debug, Clone)]
pub struct NamespaceSandboxConfig {
    /// Current `agentd` daemon epoch.
    pub epoch: EpochId,
    /// How `aos-guest` is located inside spawned worlds.
    pub guest_agent: GuestAgentSource,
    /// Host cgroup v2 slice root (`/sys/fs/cgroup/forkloom.slice`).
    pub cgroup_root: PathBuf,
    /// Enable `clone3(CLONE_INTO_CGROUP)` + `cgroup.kill`.
    pub enable_cgroup: bool,
    /// Per-world cgroup resource limits.
    pub limits: ResourceLimits,
    /// See [`aos_sandbox::SpawnWorldSpec::memory_total`].
    pub memory_total: Option<u64>,
    /// Enable `CLONE_NEWUSER`.
    pub enable_userns: bool,
    /// Network namespace mode.
    pub netns_mode: NetnsMode,
    /// Seccomp-BPF policy.
    pub seccomp_policy: SeccompPolicy,
    /// Initial `Ping -> Pong` handshake timeout.
    pub handshake_timeout: Duration,
}

impl NamespaceSandboxConfig {
    /// Production defaults for `epoch` with `aos-guest` at `/sbin/init` inside rootfs.
    pub fn new(epoch: EpochId) -> Self {
        Self {
            epoch,
            guest_agent: GuestAgentSource::InRootfs(PathBuf::from("/sbin/init")),
            cgroup_root: PathBuf::from(DEFAULT_CGROUP_SLICE_ROOT),
            enable_cgroup: true,
            limits: ResourceLimits::default(),
            memory_total: None,
            enable_userns: true,
            netns_mode: NetnsMode::IsolatedLoopback,
            seccomp_policy: SeccompPolicy::StrictBaseline,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }
}

/// How long the processes of a world may take to run again.
const THAW_TIMEOUT: Duration = Duration::from_secs(5);

/// Production [`SandboxBackend`] wrapping [`aos_sandbox::NamespaceDriver`] and, when enabled,
/// [`aos_sandbox::firecracker::FirecrackerDriver`]; each world goes to the driver it asked for.
pub struct NamespaceSandboxBackend {
    driver: NamespaceDriver,
    cfg: NamespaceSandboxConfig,
    #[cfg(target_os = "linux")]
    firecracker: Option<aos_sandbox::firecracker::FirecrackerDriver>,
    worlds: Mutex<HashMap<WorldId, NamespaceWorld>>,
}

/// Thaws the world when it goes away.
struct Frozen<'a>(&'a mut WorldHandle, WorldId);

impl Drop for Frozen<'_> {
    fn drop(&mut self) {
        if let Err(e) = self.0.unfreeze(THAW_TIMEOUT) {
            eprintln!(
                "agentd: world {} does not thaw and is unusable: {e}",
                self.1
            );
        }
    }
}

struct NamespaceWorld {
    /// Locked for the whole duration of an `Exec`.
    handle: Arc<Mutex<WorldHandle>>,
    cgroup: Option<PathBuf>,
}

impl NamespaceSandboxBackend {
    /// Construct a production namespace sandbox backend.
    pub fn new(cfg: NamespaceSandboxConfig) -> Self {
        Self {
            driver: NamespaceDriver::new(),
            cfg,
            #[cfg(target_os = "linux")]
            firecracker: None,
            worlds: Mutex::new(HashMap::new()),
        }
    }

    /// Also run `FIRECRACKER` worlds, on `driver` (already initialized after recovery).
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn with_firecracker(mut self, driver: aos_sandbox::firecracker::FirecrackerDriver) -> Self {
        self.firecracker = Some(driver);
        self
    }

    #[cfg(target_os = "linux")]
    fn spawn_firecracker(&self, spec: &SpawnWorldSpec) -> Result<WorldHandle, BackendError> {
        let driver = self.firecracker.as_ref().ok_or_else(|| {
            BackendError::DriverUnavailable("the firecracker driver is not enabled".to_owned())
        })?;
        let mut files = firecracker_world_files(&spec.rootfs_path)?;
        files.vmem_staging = spec
            .vmem_staging
            .as_ref()
            .map(|f| f.try_clone())
            .transpose()
            .map_err(|e| {
                BackendError::Internal(format!("duplicating the tmpfs staging file: {e}"))
            })?;
        let egress = spec.egress.as_deref();
        match &spec.snapshot {
            None => driver.spawn(spec.world_id, &files, egress),
            Some(s) => driver.restore(spec.world_id, &files, egress, &s.mem, &s.vmstate),
        }
        .map_err(|e| map_sandbox_error(spec.world_id, e))
    }

    #[cfg(not(target_os = "linux"))]
    fn spawn_firecracker(&self, _spec: &SpawnWorldSpec) -> Result<WorldHandle, BackendError> {
        Err(BackendError::DriverUnavailable(
            "the firecracker driver needs Linux".to_owned(),
        ))
    }

    fn get_world(&self, world_id: WorldId) -> Result<Arc<Mutex<WorldHandle>>, BackendError> {
        self.worlds
            .lock()
            .unwrap()
            .get(&world_id)
            .map(|w| w.handle.clone())
            .ok_or(BackendError::WorldNotRunning(world_id))
    }
}

impl SandboxBackend for NamespaceSandboxBackend {
    fn enabled_drivers(&self) -> Vec<String> {
        let namespace = self.driver.driver_name().to_owned();
        #[cfg(target_os = "linux")]
        if self.firecracker.is_some() {
            return vec![namespace, "firecracker".to_owned()];
        }
        vec![namespace]
    }

    fn spawn_world(&self, spec: SpawnWorldSpec) -> Result<(), BackendError> {
        if spec.driver == DriverKind::Firecracker {
            // The boot runs without the worlds lock held.
            let handle = self.spawn_firecracker(&spec)?;
            let world = NamespaceWorld {
                cgroup: handle.info().cgroup_path.clone(),
                handle: Arc::new(Mutex::new(handle)),
            };
            self.worlds.lock().unwrap().insert(spec.world_id, world);
            return Ok(());
        }
        if spec.driver != DriverKind::Namespace && spec.driver != DriverKind::Unspecified {
            return Err(BackendError::DriverUnavailable(format!(
                "driver {:?} is not supported by NamespaceSandboxBackend",
                spec.driver
            )));
        }

        let mut drv_spec = DriverSpawnSpec::new(
            spec.world_id,
            self.cfg.epoch,
            &spec.rootfs_path,
            self.cfg.guest_agent.clone(),
        );
        drv_spec.layers = spec.layers;
        drv_spec.cgroup_root = self.cfg.cgroup_root.clone();
        drv_spec.enable_cgroup = self.cfg.enable_cgroup;
        drv_spec.limits = self.cfg.limits;
        drv_spec.memory_total = self.cfg.memory_total;
        drv_spec.enable_userns = self.cfg.enable_userns;
        drv_spec.netns_mode = self.cfg.netns_mode;
        drv_spec.seccomp_policy = self.cfg.seccomp_policy;
        drv_spec.handshake_timeout = self.cfg.handshake_timeout;
        #[cfg(target_os = "linux")]
        {
            drv_spec.egress = spec.egress;
        }

        let handle = self
            .driver
            .spawn_world(drv_spec)
            .map_err(|e| map_sandbox_error(spec.world_id, e))?;
        let world = NamespaceWorld {
            cgroup: handle.info().cgroup_path.clone(),
            handle: Arc::new(Mutex::new(handle)),
        };
        self.worlds.lock().unwrap().insert(spec.world_id, world);
        Ok(())
    }

    fn exec(
        &self,
        world_id: WorldId,
        req: SandboxExecRequest,
        chunk_tx: mpsc::Sender<SandboxOutputChunk>,
    ) -> Result<SandboxExecResult, BackendError> {
        let world_arc = self.get_world(world_id)?;
        let mut handle = world_arc.lock().unwrap();
        req.admission.check()?;

        let mut sbx_req = SbxExecRequest::new(req.exec_id.clone(), req.argv);
        sbx_req.env = req.env;
        sbx_req.cwd = req.cwd;
        sbx_req.timeout = Some(Duration::from_millis(req.timeout_ms));
        sbx_req.max_output_bytes = Some(req.max_output_bytes);
        sbx_req.stream = req.stream;
        sbx_req.detached = req.detached;

        let reply = if req.stream {
            handle
                .exec_streaming(sbx_req, |chunk| {
                    let stream = match chunk.stream {
                        OutputStream::Stdout => OutputStreamKind::OutputStreamStdout,
                        OutputStream::Stderr => OutputStreamKind::OutputStreamStderr,
                    };
                    // The queue is counted in chunks, so a larger one than the guest agent makes
                    // is dropped like one that finds the queue full.
                    if chunk.data.len() > aos_guest::protocol::DEFAULT_STREAM_CHUNK_BYTES {
                        return;
                    }
                    let _ = chunk_tx.try_send(SandboxOutputChunk {
                        stream,
                        seq: chunk.seq,
                        data: chunk.data,
                    });
                })
                .map_err(|e| map_sandbox_error(world_id, e))?
        } else {
            handle.exec(sbx_req).map_err(|e| map_sandbox_error(world_id, e))?
        };

        let map_bounded = |b: aos_guest::BoundedOutput| BoundedOutput {
            head: b.head.0,
            tail: b.tail.0,
            total_bytes: b.total_bytes,
            omitted_bytes: b.omitted_bytes,
            truncated: b.truncated,
        };

        Ok(SandboxExecResult {
            exec_id: reply.exec_id,
            exit_code: reply.exit_code,
            signal: reply.signal,
            timed_out: reply.timed_out,
            cgroup_killed: reply.cgroup_killed,
            duration_ms: reply.duration_ms,
            stdout: map_bounded(reply.stdout),
            stderr: map_bounded(reply.stderr),
        })
    }

    fn files(
        &self,
        world_id: WorldId,
        op: FileOp<'_>,
        admission: &Admission,
    ) -> Result<FileReply, BackendError> {
        let world_arc = self.get_world(world_id)?;
        let mut handle = world_arc.lock().unwrap();
        admission.check()?;
        handle.files(op).map_err(|e| map_sandbox_error(world_id, e))
    }

    fn freeze_and_sync(&self, world_id: WorldId, perform_syncfs: bool) -> Result<bool, BackendError> {
        let world_arc = self.get_world(world_id)?;
        let mut handle = world_arc.lock().unwrap();
        let opts = if perform_syncfs {
            FreezeOptions::disk_clean()
        } else {
            FreezeOptions::default()
        };
        let reply = handle.freeze_and_sync(opts).map_err(|e| map_sandbox_error(world_id, e))?;
        Ok(reply.disk_clean)
    }

    #[cfg(target_os = "linux")]
    fn network(&self, driver: DriverKind) -> Result<(), String> {
        if driver != DriverKind::Firecracker {
            let own = self.cfg.enable_userns && self.cfg.netns_mode == NetnsMode::IsolatedLoopback;
            return own.then_some(()).ok_or_else(|| {
                "worlds have no network without namespaces of their own".to_owned()
            });
        }
        match &self.firecracker {
            Some(d) if d.has_net() => Ok(()),
            Some(d) => Err(match d.net_error() {
                Some(why) => format!("worlds have no network on this host: {why}"),
                None => "worlds have no network: agentd runs without --fc-net".to_owned(),
            }),
            None => Err("FIRECRACKER worlds are not enabled".to_owned()),
        }
    }

    fn vm_fingerprint(&self) -> Result<aos_meta::VmSnapshotMeta, BackendError> {
        #[cfg(target_os = "linux")]
        if let Some(driver) = &self.firecracker {
            let f = driver
                .fingerprint()
                .map_err(|e| BackendError::FailedPrecondition(e.to_string()))?;
            return Ok(aos_meta::VmSnapshotMeta {
                firecracker_version: f.firecracker_version,
                kernel_sha256: f.kernel_sha256,
                initrd_sha256: f.initrd_sha256,
                vcpus: f.vcpus,
                mem_mib: f.mem_mib,
                cpu_id_sha256: f.cpu_id_sha256,
                net: f.net,
            });
        }
        Err(BackendError::DriverUnavailable(
            "the firecracker driver is not enabled".to_owned(),
        ))
    }

    /// Holds the world's handle lock for the whole snapshot, so an `Exec` waits for it.
    #[cfg(target_os = "linux")]
    fn checkpoint_vm(
        &self,
        world_id: WorldId,
        store: &aos_store::BlockStore,
        targets: &aos_store::SnapshotTargets,
        perform_syncfs: bool,
        vmem: Option<&std::fs::File>,
    ) -> Result<aos_sandbox::VmCheckpoint, BackendError> {
        let world_arc = match self.get_world(world_id) {
            Ok(w) => w,
            Err(e) => {
                // Nothing reached a Firecracker.
                if let Some(f) = vmem {
                    let _ = f.set_len(0);
                }
                return Err(e);
            }
        };
        let mut handle = world_arc.lock().unwrap();
        let opts = if perform_syncfs {
            FreezeOptions::disk_clean()
        } else {
            FreezeOptions::default()
        };
        handle
            .checkpoint_vm(store, targets, opts, vmem)
            .map_err(|e| map_sandbox_error(world_id, e))
    }

    fn vm_world_status(&self, world_id: WorldId) -> Option<VmWorldStatus> {
        let world_arc = self.get_world(world_id).ok()?;
        let handle = world_arc.lock().unwrap();
        handle.host_uid().map(|host_uid| VmWorldStatus {
            poisoned: handle.is_poisoned(),
            host_uid,
        })
    }

    fn inspect_timeout(&self) -> Option<Duration> {
        #[cfg(target_os = "linux")]
        if let Some(driver) = &self.firecracker {
            return driver.inspect_timeout();
        }
        None
    }

    #[cfg(target_os = "linux")]
    fn inspect(
        &self,
        id: &str,
        base: &Path,
        target: &Path,
        req: aos_sandbox::InspectRequest,
        deadline: std::time::Instant,
        cancel: Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<aos_sandbox::firecracker::InspectStream, SandboxError> {
        let driver = self.firecracker.as_ref().ok_or_else(|| {
            SandboxError::InvalidConfig("the firecracker driver is not enabled".to_owned())
        })?;
        driver.inspect(id, base, target, req, deadline, cancel)
    }

    fn unfreeze(&self, world_id: WorldId) -> Result<(), BackendError> {
        let world_arc = self.get_world(world_id)?;
        let mut handle = world_arc.lock().unwrap();
        handle
            .unfreeze(THAW_TIMEOUT)
            .map_err(|e| map_sandbox_error(world_id, e))
    }

    /// Holds the world's handle lock from before the preparations until it is thawed: an `Exec`
    /// that comes in the meantime waits, and one that runs is over before anybody waits for this.
    fn checkpoint_tree(
        &self,
        world_id: WorldId,
        perform_syncfs: bool,
        capture: &mut dyn TreeCapture,
    ) -> Result<bool, BackendError> {
        let world_arc = self.get_world(world_id)?;
        let mut handle = world_arc.lock().unwrap();
        capture.prepare()?;
        let opts = if perform_syncfs && capture.needs_sync() {
            FreezeOptions::disk_clean()
        } else {
            FreezeOptions::default()
        };
        handle
            .freeze_and_sync(opts)
            .map_err(|e| map_sandbox_error(world_id, e))?;
        let _frozen = Frozen(&mut handle, world_id);
        capture.copy()?;
        // What needs no sync now is on disk before the frame is.
        Ok(perform_syncfs)
    }

    fn destroy_world(&self, world_id: WorldId) -> Result<(), BackendError> {
        let removed = self.worlds.lock().unwrap().remove(&world_id);
        if let Some(world) = removed {
            // Kill first: an in-flight Exec holds the handle until its processes are gone. A
            // world frozen for a checkpoint is thawed so its killed tasks can exit.
            if let Some(cg) = &world.cgroup {
                let _ = fs::write(cg.join("cgroup.kill"), "1");
                let _ = fs::write(cg.join("cgroup.freeze"), "0");
            }
            let mut handle = world.handle.lock().unwrap();
            handle.destroy().map_err(|e| map_sandbox_error(world_id, e))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod render_tests {
    use aos_store::{PatchBundleValidator, RawPatchBundle};

    use super::*;

    fn bundle(files: &[&[u8]]) -> aos_store::PatchBundle {
        let changes = files
            .iter()
            .enumerate()
            .map(|(i, c)| PatchFileChange::PutFile {
                path: format!("f{i}"),
                contents: c.to_vec(),
                executable: false,
                modified: false,
            })
            .collect();
        Untrusted::new(RawPatchBundle { changes })
            .validate(&PatchBundleValidator::new(PatchPathValidator::default()))
            .unwrap()
    }

    /// The lines are those of `String::from_utf8_lossy(..).lines()`.
    #[test]
    fn a_diff_has_the_lines_of_the_lossy_text() {
        let files: &[&[u8]] = &[
            b"",
            b"\n",
            b"a",
            b"a\n",
            b"a\r\nb\r",
            b"\r\n\n\r",
            b"\xff\n\xe4\xb8\n\xad\xe4\xb8\xad",
            b"\xf0\x9f\x98",
            b"x\r\r\ny",
        ];
        for f in files {
            let mut want = String::from("--- /dev/null\n+++ b/f0\n");
            for line in String::from_utf8_lossy(f).lines() {
                want += &format!("+{line}\n");
            }
            let got = render_patch(bundle(&[f]), usize::MAX).unwrap();
            assert_eq!(String::from_utf8(got.unified_diff.clone()).unwrap(), want, "{f:?}");
            assert_eq!(got.entries[0].size_bytes, f.len() as u64);
            render_patch(bundle(&[f]), got.unified_diff.len()).unwrap();
            let e = render_patch(bundle(&[f]), got.unified_diff.len() - 1).unwrap_err();
            assert!(matches!(e, BackendError::ResourceExhausted(_)), "{e:?}");
        }
    }
}
