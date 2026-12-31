//! `forkloom.v1` gRPC services (`SystemService`, `FrameService`, `WorldService`) wired to
//! `aos-meta::MetaEngine` and pluggable `TreeBackend` + `SandboxBackend`.

#![forbid(unsafe_code)]
// `tonic::Status` is 176 bytes and mandated by tonic's generated gRPC service traits.
#![allow(clippy::result_large_err)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use aos_meta::{
    CommitFrameRequest, CommitProofBundle, CreateWorldRequest as MetaCreateWorldRequest,
    DeleteOutcome, FencingToken as MetaFencingToken, FrameDurability as MetaDurability,
    FrameRecord, FrameState, GcPass, GcReport, Hold, IdempotencyKey as MetaIdempotencyKey, Labels,
    ManagedObject, MetaEngine, ObjectKind, PinSpec as MetaPinSpec, PrepareFrameRequest,
    PreparedFrame, TimelineTarget, WorldFence, WorldRecord, WorldState,
};
use aos_store::layered::KeptUntilDeleted;
use aos_types::{FrameId, Persisted, WorldId};
use tokio::sync::{mpsc, Mutex as AsyncMutex, OwnedMutexGuard};
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;
use tonic::{Code, Request, Response, Status, Streaming};

use crate::backend::{
    Admission, SandboxBackend, SandboxExecRequest, SandboxExecResult, SandboxOutputChunk,
    SnapshotFiles, SpawnWorldSpec, TreeBackend,
};
#[cfg(target_os = "linux")]
use crate::egress::{Egress, EgressError, EgressStatus};
use crate::error::{map_meta_error, simple_status, world_lost_status, BackendError};
use crate::proto::frame_service_server::FrameService;
use crate::proto::system_service_server::SystemService;
use crate::proto::world_service_server::WorldService;
use crate::proto::{
    self, AcquireFenceRequest, AcquireFenceResponse, AdvanceTimelineRequest,
    AdvanceTimelineResponse, CheckpointRequest, CheckpointResponse, CreateWorldRequest,
    CreateWorldResponse, DeleteFrameRequest, DeleteFrameResponse, DeleteTimelineRequest,
    DeleteTimelineResponse, DestroyWorldRequest, DestroyWorldResponse, DriverKind, EgressRoute,
    EgressState, ErrorCode, ExecEvent, ExecOutputChunk, ExecRequest, ExecResult,
    ExportChangesRequest, ExportPatchRequest, ExportPatchResponse, FrameDurability, FrameInfo,
    FrameStateKind, GetFrameRequest, GetFrameResponse, GetPoolStatusRequest, GetPoolStatusResponse,
    GetWorldRequest, GetWorldResponse, HoldInfo, ImportTarRequest, ImportTarResponse,
    ListDirectoryRequest, ListDirectoryResponse, ListFramesRequest, ListFramesResponse,
    NegotiateVersionRequest, NegotiateVersionResponse, PatchEntry, PinFrameRequest,
    PinFrameResponse, ReadFileRequest, ReadFileResponse, RenewPinRequest, RenewPinResponse,
    RenewWorldLeaseRequest, RenewWorldLeaseResponse, TcpRoute, TimelineInfo, TlsRoute,
    UnpackTarRequest, UnpackTarResponse, WorldInfo, WorldStateKind, WriteFileRequest,
    WriteFileResponse,
};
use crate::space::Floor;
use crate::{API_MAJOR, API_MINOR};

mod caller;
mod changes;
mod files;
#[cfg(target_os = "linux")]
mod inspect;
pub mod limits;
mod materialize;
mod oci;
mod tar;

/// Default most Inspector VMs at once (`--max-concurrent-inspections`, R-020 design §七 1).
pub const DEFAULT_MAX_CONCURRENT_INSPECTIONS: usize = 2;
/// `ExportPatch`es of trees that run at once; more wait their turn.
const MAX_CONCURRENT_TREE_EXPORTS: usize = 4;
pub use caller::Caller;
pub(crate) use limits::{ExportPermit, Slot};
use limits::{ExecCache, IdemDigests, Reply, Slots, WorldSlot};
pub use oci::{DEFAULT_MAX_OCI_SPOOL_BYTES, LABEL_CONFIG_DIGEST, LABEL_MANIFEST_DIGEST};
pub use tar::DEFAULT_MAX_CONCURRENT_TAR_IMPORTS;

/// Default maximum streaming tar size accepted by `ImportTar` (256 MiB).
pub const DEFAULT_MAX_IMPORT_BYTES: usize = 256 * 1024 * 1024;
/// Default world lease TTL when caller omits `lease_ttl_ms` (10 minutes).
pub const DEFAULT_WORLD_LEASE_TTL_MS: u64 = 10 * 60 * 1000;
/// Default `Exec` timeout when caller omits `timeout_ms` (60 seconds).
pub const DEFAULT_EXEC_TIMEOUT_MS: u64 = 60 * 1000;
/// Longest `Exec` timeout accepted (1 hour). A running `Exec` postpones the lease reaper, so
/// this bounds how long a world can outlive its lease.
pub const MAX_EXEC_TIMEOUT_MS: u64 = 60 * 60 * 1000;
/// How long starting a detached command may take.
const DETACHED_START_TIMEOUT_MS: u64 = 10 * 1000;
/// Physical deletions per `meta` lock hold during garbage collection.
const GC_BATCH: usize = 4;
/// Batches per pass; anything left waits for the next pass.
const GC_MAX_BATCHES: usize = 64;
const GC_BATCH_PAUSE: Duration = Duration::from_millis(5);
/// Default `Exec` max retained bytes per stream (64 KiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
struct LiveWorldMeta {
    driver: DriverKind,
    rootfs_path: PathBuf,
    lease_ttl_ms: u64,
    /// Whether the world has a tmpfs staging file, so `Volatile` checkpoints (R-016 §六).
    vmem: bool,
    /// One `Checkpoint` of the world at a time (R-016 design §四, D14).
    checkpoint_lock: Arc<AsyncMutex<()>>,
    /// Set once nobody needs a checkpoint of the world any more.
    cancel: Arc<AtomicBool>,
    /// Its place among the worlds of its owner, if it was made through the owner's socket.
    slot: Option<WorldSlot>,
    /// Present when the world was created with egress routes.
    #[cfg(target_os = "linux")]
    egress: Option<Arc<EgressStatus>>,
}

/// What a `Volatile` capture of a Firecracker world needs (R-016 design §四).
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
struct VolatileCapture {
    /// Bytes of guest memory, from this host's VM fingerprint.
    mem_bytes: u64,
    /// The world's host uid, which owns its tmpfs staging file.
    host_uid: u32,
}

type IdemKey = (String, String);

/// What `Volatile` checkpoints of Firecracker worlds use, once `--tmpfs-dir` and
/// `<cgroup_root>/volatile` passed the checks of R-016 design §六.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub struct VolatileResources {
    /// The checked tmpfs.
    pub store: aos_store::VolatileStore,
    /// `<cgroup_root>/volatile`, where the helper children run (R-016 design §七).
    pub cgroup: Arc<std::os::fd::OwnedFd>,
}

struct AgentdInner {
    meta: Mutex<MetaEngine>,
    tree: Arc<dyn TreeBackend>,
    sandbox: Arc<dyn SandboxBackend>,
    max_import_bytes: usize,
    /// One `ImportOci` at a time, apart from the owners'.
    oci_permits: Arc<tokio::sync::Semaphore>,
    /// Concurrent `ImportTar`s and `MaterializeBlock`s, apart from the owners'.
    tar_permits: Arc<tokio::sync::Semaphore>,
    /// The same for the owners' sockets.
    owner_oci_slots: Slots,
    owner_tar_slots: Slots,
    /// Uploads to worlds that are on disk.
    owner_upload_slots: Slots,
    owner_import_deadline: Duration,
    /// `ListFrames` of the owners.
    owner_lists: Slots,
    /// Worlds made through the owners' sockets, until they are gone.
    owner_worlds: Slots,
    /// Those whose files are being deleted, see [`WorldSlot`].
    owner_deleting: Slots,
    /// Concurrent Inspector VMs (`ExportPatch` of `DiskImage` frames).
    inspect_permits: Arc<tokio::sync::Semaphore>,
    /// Concurrent `ExportPatch`es of trees.
    export_permits: Arc<tokio::sync::Semaphore>,
    /// `ExportPatch`es of owners, until their reply was sent.
    owner_export_permits: Arc<tokio::sync::Semaphore>,
    max_oci_spool_bytes: u64,
    oci_opts: aos_store::OciImportOptions,
    /// Upper bound on `MaterializeBlock.disk_size_mib`.
    max_disk_size_mib: u64,
    live_worlds: Mutex<HashMap<WorldId, LiveWorldMeta>>,
    /// Per-`(owner, request_id)` async locks serializing in-flight idempotent RPCs.
    idem_locks: Mutex<HashMap<IdemKey, Arc<AsyncMutex<()>>>>,
    /// Full RPC request digests keyed by `(owner, request_id)` -> `(op_name, blake3_digest)`.
    idem_digests: Mutex<IdemDigests>,
    /// Number of in-flight operations per world; see [`WorldOp`].
    busy_worlds: Mutex<HashMap<WorldId, usize>>,
    /// World-lifetime Exec dedup cache keyed by `(world_id, owner, request_id)` (ARCHITECTURE_V2 §7.2).
    exec_cache: Mutex<ExecCache>,
    /// Requests of owners in progress.
    slots: Slots,
    /// Held while a world is torn down, so a second teardown waits instead of skipping ahead.
    teardowns: Mutex<HashMap<WorldId, Arc<Mutex<()>>>>,
    exec_seq: AtomicU64,
    /// `agentd` ends soon, see [`AgentdService::stop_copies`].
    stopping: AtomicBool,
    /// Egress gateways of Firecracker worlds, or why there are none.
    #[cfg(target_os = "linux")]
    egress: Result<Arc<Egress>, String>,
    /// `Volatile` checkpoints of Firecracker worlds, or why they are off.
    #[cfg(target_os = "linux")]
    volatile: Result<VolatileResources, String>,
}

/// `n` for all owners together, of which one gets half.
fn owner_tar_slots(n: usize) -> Slots {
    Slots::new("imports and materializations in progress", n.div_ceil(2), n)
}

fn owner_worlds(max_per_owner: usize) -> Slots {
    Slots::new(
        "worlds, running or still being deleted",
        max_per_owner,
        tokio::sync::Semaphore::MAX_PERMITS,
    )
}

/// Keeps the lease reaper away from a world while an operation on it is in flight.
///
/// Must be taken under the `meta` lock that validated the operation; the reaper looks at
/// `busy_worlds` under that same lock.
struct WorldOp {
    inner: Arc<AgentdInner>,
    world: WorldId,
}

impl WorldOp {
    fn begin(inner: &Arc<AgentdInner>, world: WorldId) -> Self {
        *inner.busy_worlds.lock().unwrap().entry(world).or_default() += 1;
        Self {
            inner: inner.clone(),
            world,
        }
    }
}

impl Drop for WorldOp {
    fn drop(&mut self) {
        let mut busy = self.inner.busy_worlds.lock().unwrap();
        if let Some(n) = busy.get_mut(&self.world) {
            *n -= 1;
            if *n == 0 {
                busy.remove(&self.world);
            }
        }
    }
}

/// A world whose lease was marked with `begin_checkpoint`. Never dropped under the `meta` lock.
struct LeaseMark(Arc<AgentdInner>, WorldId);

impl Drop for LeaseMark {
    fn drop(&mut self) {
        if let Ok(mut meta) = self.0.meta.lock() {
            meta.end_checkpoint(self.1);
        }
    }
}

/// Shared gRPC control-plane service implementing `SystemService`, `FrameService`, and `WorldService`.
#[derive(Clone)]
pub struct AgentdService {
    inner: Arc<AgentdInner>,
    caller: Caller,
    /// The request this clone works for, if it counts.
    slot: Option<Arc<Slot>>,
}

impl AgentdService {
    /// Construct a new control-plane service over an already-recovered [`MetaEngine`].
    pub fn new(
        meta: MetaEngine,
        tree: Arc<dyn TreeBackend>,
        sandbox: Arc<dyn SandboxBackend>,
    ) -> Self {
        Self::with_max_import_bytes(meta, tree, sandbox, DEFAULT_MAX_IMPORT_BYTES)
    }

    /// Construct with a custom `ImportTar` byte cap.
    pub fn with_max_import_bytes(
        meta: MetaEngine,
        tree: Arc<dyn TreeBackend>,
        sandbox: Arc<dyn SandboxBackend>,
        max_import_bytes: usize,
    ) -> Self {
        Self {
            inner: Arc::new(AgentdInner {
                meta: Mutex::new(meta),
                tree,
                sandbox,
                max_import_bytes,
                oci_permits: Arc::new(tokio::sync::Semaphore::new(1)),
                tar_permits: Arc::new(tokio::sync::Semaphore::new(DEFAULT_MAX_CONCURRENT_TAR_IMPORTS)),
                owner_oci_slots: Slots::new(
                    "ImportOci requests in progress",
                    limits::MAX_OCI_IMPORTS_PER_OWNER,
                    limits::MAX_OCI_IMPORTS,
                ),
                owner_tar_slots: owner_tar_slots(DEFAULT_MAX_CONCURRENT_TAR_IMPORTS),
                owner_upload_slots: Slots::new(
                    "uploads of more than 512 KiB in progress",
                    limits::MAX_SPOOLED_UPLOADS_PER_OWNER,
                    limits::MAX_SPOOLED_UPLOADS,
                ),
                owner_import_deadline: limits::IMPORT_RECEIVE_DEADLINE,
                owner_lists: Slots::new("ListFrames requests in progress", 1, 1),
                owner_worlds: owner_worlds(limits::DEFAULT_MAX_WORLDS_PER_OWNER),
                owner_deleting: owner_worlds(limits::DEFAULT_MAX_WORLDS_PER_OWNER),
                inspect_permits: Arc::new(tokio::sync::Semaphore::new(
                    DEFAULT_MAX_CONCURRENT_INSPECTIONS,
                )),
                export_permits: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_TREE_EXPORTS)),
                owner_export_permits: Arc::new(tokio::sync::Semaphore::new(1)),
                max_oci_spool_bytes: DEFAULT_MAX_OCI_SPOOL_BYTES,
                oci_opts: aos_store::OciImportOptions::default(),
                max_disk_size_mib: crate::materialize::DEFAULT_MAX_DISK_SIZE_MIB,
                live_worlds: Mutex::new(HashMap::new()),
                idem_locks: Mutex::new(HashMap::new()),
                idem_digests: Mutex::default(),
                busy_worlds: Mutex::new(HashMap::new()),
                exec_cache: Mutex::default(),
                slots: Slots::new(
                    "requests in progress",
                    limits::MAX_REQUESTS_PER_OWNER,
                    limits::MAX_REQUESTS,
                ),
                teardowns: Mutex::new(HashMap::new()),
                exec_seq: AtomicU64::new(1),
                stopping: AtomicBool::new(false),
                #[cfg(target_os = "linux")]
                egress: Err("egress gateways are not set up".into()),
                #[cfg(target_os = "linux")]
                volatile: Err("Volatile checkpoints of Firecracker worlds are not set up".into()),
            }),
            caller: Caller::Admin,
            slot: None,
        }
    }

    /// Take `Volatile` checkpoints of Firecracker worlds with `volatile`, or refuse them with
    /// its reason (R-016 design §三.1).
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn with_volatile(mut self, volatile: Result<VolatileResources, String>) -> Self {
        let inner = Arc::get_mut(&mut self.inner)
            .expect("AgentdService::with_volatile must be called before cloning the service");
        inner.volatile = volatile;
        self
    }

    /// Give Firecracker worlds egress through `egress`, or refuse it with its reason.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn with_egress(mut self, egress: Result<Arc<Egress>, String>) -> Self {
        let inner = Arc::get_mut(&mut self.inner)
            .expect("AgentdService::with_egress must be called before cloning the service");
        inner.egress = egress;
        self
    }

    /// Set the `ImportOci` caps: spooled stream bytes and decompressed layer bytes per pass.
    #[must_use]
    pub fn with_oci_limits(mut self, max_spool_bytes: u64, max_unpacked_bytes: u64) -> Self {
        let inner = Arc::get_mut(&mut self.inner)
            .expect("AgentdService::with_oci_limits must be called before cloning the service");
        inner.max_oci_spool_bytes = max_spool_bytes;
        inner.oci_opts.max_unpacked_bytes = max_unpacked_bytes;
        self
    }

    /// Set how many `ImportTar`s may run at once; more are refused with `ResourceExhausted`.
    #[must_use]
    pub fn with_max_concurrent_tar_imports(mut self, n: usize) -> Self {
        let inner = Arc::get_mut(&mut self.inner)
            .expect("AgentdService::with_max_concurrent_tar_imports must be called before cloning the service");
        inner.tar_permits = Arc::new(tokio::sync::Semaphore::new(n));
        inner.owner_tar_slots = owner_tar_slots(n);
        self
    }

    /// Set how many worlds one owner may have at a time; `0` is as many as fit.
    #[must_use]
    pub fn with_max_worlds_per_owner(mut self, n: usize) -> Self {
        let inner = Arc::get_mut(&mut self.inner).expect(
            "AgentdService::with_max_worlds_per_owner must be called before cloning the service",
        );
        let n = match n {
            0 => tokio::sync::Semaphore::MAX_PERMITS,
            n => n,
        };
        inner.owner_worlds = owner_worlds(n);
        inner.owner_deleting = owner_worlds(n);
        self
    }

    /// Set how long an owner may take to send an import.
    #[must_use]
    pub fn with_owner_import_deadline(mut self, limit: Duration) -> Self {
        let inner = Arc::get_mut(&mut self.inner).expect(
            "AgentdService::with_owner_import_deadline must be called before cloning the service",
        );
        inner.owner_import_deadline = limit;
        self
    }

    /// Set how many Inspector VMs may run at once; more are refused with `ResourceExhausted`.
    #[must_use]
    pub fn with_max_concurrent_inspections(mut self, n: usize) -> Self {
        let inner = Arc::get_mut(&mut self.inner).expect(
            "AgentdService::with_max_concurrent_inspections must be called before cloning the service",
        );
        inner.inspect_permits = Arc::new(tokio::sync::Semaphore::new(n));
        self
    }

    /// Set the largest `MaterializeBlock.disk_size_mib` accepted (`--max-disk-size-mib`).
    #[must_use]
    pub fn with_max_disk_size_mib(mut self, mib: u64) -> Self {
        let inner = Arc::get_mut(&mut self.inner)
            .expect("AgentdService::with_max_disk_size_mib must be called before cloning the service");
        inner.max_disk_size_mib = mib;
        self
    }

    /// Number of cached `Exec` results (for tests).
    #[doc(hidden)]
    #[must_use]
    pub fn cached_exec_count(&self) -> usize {
        self.inner.exec_cache.lock().unwrap().len()
    }

    /// End every world whose lease ran out and tear down its sandbox, gateway and rootfs.
    ///
    /// Worlds with an in-flight `CreateWorld`, `Exec` or `Checkpoint` are postponed until it ends.
    pub fn reap_expired_worlds(&self) -> Result<Vec<WorldId>, aos_meta::MetaError> {
        let expired = {
            let mut meta = self.inner.meta.lock().unwrap();
            let busy = self.inner.busy_worlds.lock().unwrap();
            meta.expire_idle_world_leases(|w| busy.contains_key(w))?
        };
        for wid in &expired {
            self.teardown_world(*wid);
        }
        Ok(expired)
    }

    /// Run one garbage-collection pass, releasing `meta` between batches of physical deletions.
    /// A pass runs at most [`GC_MAX_BATCHES`] batches.
    pub fn collect_garbage(&self) -> Result<GcReport, aos_meta::MetaError> {
        let mut total = GcReport::default();
        let mut pass = GcPass::default();
        for _ in 0..GC_MAX_BATCHES {
            let r = self
                .inner
                .meta
                .lock()
                .unwrap()
                .collect_garbage_batch(GC_BATCH, &mut pass)?;
            total.pins_expired += r.pins_expired;
            total.frames_deleted += r.frames_deleted;
            total.quarantine_purged += r.quarantine_purged;
            total.tombstones_purged += r.tombstones_purged;
            total.idempotency_purged += r.idempotency_purged;
            total.failures.extend(r.failures);
            total.more = r.more;
            if !r.more {
                break;
            }
            // The mutex is not fair: give waiting requests a chance to take it.
            std::thread::sleep(GC_BATCH_PAUSE);
        }
        Ok(total)
    }

    /// Release everything a world that already ended in `meta` still occupies.
    ///
    /// A concurrent call for the same world (a retried `DestroyWorld`, the lease reaper) waits
    /// for this one: the sandbox backend returns at once for a world it already dropped, and the
    /// rootfs must not be deleted while the sandbox is still being torn down.
    /// Delete a world's writable root: a subvolume, or a Firecracker world's disk.
    /// A Firecracker world's tmpfs staging file goes with its disk (R-016 design §六).
    fn destroy_world_root(
        &self,
        driver: DriverKind,
        wid: WorldId,
        path: &Path,
        slot: Option<WorldSlot>,
    ) -> Result<(), BackendError> {
        // Until its files are deleted, which nobody waits for, it counts among the worlds being
        // deleted, so that its owner can have a new one at once. If those are too many, it goes on
        // counting as a world.
        let mut _until_moved = None;
        let kept = slot.map(|WorldSlot { owner, slot }| -> KeptUntilDeleted {
            match self.inner.owner_deleting.take(&owner) {
                Ok(other) => {
                    _until_moved = Some(slot);
                    Box::new(other)
                }
                Err(_) => Box::new(slot),
            }
        });
        match driver {
            DriverKind::Firecracker => {
                let disk = self.inner.tree.destroy_world_disk(path);
                let vmem = self.destroy_world_vmem(wid);
                disk.and(vmem)
            }
            DriverKind::Namespace | DriverKind::Unspecified => {
                self.inner.tree.destroy_world_root(path, kept)
            }
        }
    }

    /// Create Firecracker world `wid`'s tmpfs staging file when `Volatile` is available and
    /// open it through the `VOL` root fd (R-016 design §六, R-016-N4): empty and root-owned;
    /// the driver hands it to the world's host id.
    #[cfg(target_os = "linux")]
    fn create_world_vmem(
        &self,
        driver: DriverKind,
        wid: WorldId,
    ) -> Result<Option<Arc<std::fs::File>>, BackendError> {
        let (DriverKind::Firecracker, Ok(vol)) = (driver, &self.inner.volatile) else {
            return Ok(None);
        };
        let world = format!("w-{wid}");
        vol.store
            .create_world_staging(&world)
            .map_err(crate::backend::map_store_error)?;
        match vol.store.open_world_staging(&world, 0) {
            Ok(f) => Ok(Some(Arc::new(f))),
            Err(e) => {
                let _ = vol.store.destroy_world_staging(&world);
                Err(crate::backend::map_store_error(e))
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn create_world_vmem(
        &self,
        _driver: DriverKind,
        _wid: WorldId,
    ) -> Result<Option<Arc<std::fs::File>>, BackendError> {
        Ok(None)
    }

    /// Delete world `wid`'s tmpfs staging file, if `Volatile` is available; a missing one is
    /// success.
    #[cfg(target_os = "linux")]
    fn destroy_world_vmem(&self, wid: WorldId) -> Result<(), BackendError> {
        match &self.inner.volatile {
            Ok(vol) => vol
                .store
                .destroy_world_staging(&format!("w-{wid}"))
                .map_err(crate::backend::map_store_error),
            Err(_) => Ok(()),
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn destroy_world_vmem(&self, _wid: WorldId) -> Result<(), BackendError> {
        Ok(())
    }

    /// Check the routes a world asks for, before anything of it exists.
    #[cfg(target_os = "linux")]
    fn approve_egress(
        &self,
        driver: DriverKind,
        routes: &[EgressRoute],
        tls_routes: &[TlsRoute],
        tcp_routes: &[TcpRoute],
    ) -> Result<Option<(Arc<Egress>, crate::egress::Approved)>, Status> {
        if routes.is_empty() && tls_routes.is_empty() && tcp_routes.is_empty() {
            return Ok(None);
        }
        if driver == DriverKind::Firecracker && !tcp_routes.is_empty() {
            return Err(no_egress("only NAMESPACE worlds can have TCP routes"));
        }
        let egress = self.inner.egress.as_ref().map_err(|why| no_egress(why))?;
        // The HTTP routes of a FIRECRACKER world do without.
        if driver != DriverKind::Firecracker || !tls_routes.is_empty() {
            self.inner
                .sandbox
                .network(driver)
                .map_err(|why| no_egress(&why))?;
        }
        let approved = egress.approve(routes, tls_routes, tcp_routes, self.bound());
        let approved = approved.map_err(|e| {
            let (grpc, code, msg) = match e {
                EgressError::Invalid(m) => (Code::InvalidArgument, ErrorCode::InvalidArgument, m),
                EgressError::Config(mut m) => {
                    // It may name other owners' credentials and servers.
                    if let Some(owner) = self.bound() {
                        eprintln!("agentd: owner {owner:?} cannot have egress: {m}");
                        m = "the administrator's egress configuration is not valid; agentd's log \
                             says why"
                            .to_owned();
                    }
                    (Code::FailedPrecondition, ErrorCode::InvalidArgument, m)
                }
                EgressError::NoSpace(m) => {
                    (Code::ResourceExhausted, ErrorCode::ResourceExhausted, m)
                }
            };
            simple_status(grpc, code, msg, "")
        })?;
        Ok(Some((Arc::clone(egress), approved)))
    }

    /// Undo what [`Egress::world`] stored for a world that did not come up.
    #[cfg(target_os = "linux")]
    fn forget_egress(&self, wid: WorldId) {
        if let Ok(egress) = &self.inner.egress {
            egress.forget(wid);
        }
    }

    fn egress_state(&self, rec: &WorldRecord) -> EgressState {
        #[cfg(target_os = "linux")]
        if matches!(rec.state, WorldState::Running { .. })
            && let Some(live) = self.inner.live_worlds.lock().unwrap().get(&rec.world_id)
            && let Some(status) = &live.egress
        {
            return if status.failed() {
                EgressState::Failed
            } else {
                EgressState::Active
            };
        }
        let _ = rec;
        EgressState::None
    }

    /// `agentd` was told to end: give up the checkpoints that are waiting for their turn or being
    /// copied, now and from now on.
    pub fn stop_copies(&self) {
        self.inner.stopping.store(true, Ordering::SeqCst);
        for live in self.inner.live_worlds.lock().unwrap().values() {
            live.cancel.store(true, Ordering::Relaxed);
        }
    }

    /// If `owner`'s frame `base` has as many layers as it can have, wait until they are merged. What
    /// is wrong with the frame otherwise is for `create_world` to say.
    async fn merge_layers(&self, base: FrameId, owner: &str) -> Result<(), Status> {
        let path = {
            let meta = self.inner.meta.lock().unwrap();
            let Some(rec) = meta.frame(base).map_err(map_meta_error)? else {
                return Ok(());
            };
            let tree = rec
                .state
                .objects()
                .iter()
                .find(|o| o.kind == ObjectKind::TreeSubvol);
            match (&rec.state, tree) {
                (FrameState::Committed { owner: of, .. }, Some(tree)) if of == owner => {
                    meta.config().objects_dir().join(tree.name())
                }
                _ => return Ok(()),
            }
        };
        let Some(mut merge) = self.inner.tree.merge_layers(&path, owner)? else {
            return Ok(());
        };
        loop {
            if self.inner.stopping.load(Ordering::SeqCst) {
                return Err(BackendError::Internal("agentd is stopping".into()).into());
            }
            let ended = merge.wait_for(Option::is_some);
            return match tokio::time::timeout(Duration::from_millis(100), ended).await {
                Err(_) => continue,
                Ok(Ok(result)) => result.clone().unwrap_or(Ok(())).map_err(Into::into),
                Ok(Err(_)) => Err(BackendError::Internal(
                    "merging the layers of the frame failed".into(),
                )
                .into()),
            };
        }
    }

    fn teardown_world(&self, wid: WorldId) {
        let lock = self
            .inner
            .teardowns
            .lock()
            .unwrap()
            .entry(wid)
            .or_default()
            .clone();
        let _serialized = lock.lock().unwrap_or_else(PoisonError::into_inner);
        // Before its processes are killed and thawed: a copy of the world is whole, or is dropped.
        if let Some(live) = self.inner.live_worlds.lock().unwrap().get(&wid) {
            live.cancel.store(true, Ordering::Relaxed);
        }
        if let Err(e) = self.inner.sandbox.destroy_world(wid) {
            eprintln!("agentd: destroying sandbox of world {wid} failed: {e}");
        }
        let live = self.inner.live_worlds.lock().unwrap().remove(&wid);
        if let Some(live) = live {
            if let Err(e) = self.destroy_world_root(live.driver, wid, &live.rootfs_path, live.slot)
            {
                eprintln!("agentd: destroying rootfs of world {wid} failed: {e}");
            }
            // The gateway went with the sandbox, and has said its last.
            #[cfg(target_os = "linux")]
            if let (Some(_), Ok(egress)) = (&live.egress, &self.inner.egress) {
                egress.forget(wid);
            }
        }
        self.inner
            .exec_cache
            .lock()
            .unwrap()
            .forget_world(wid);
        // Later teardowns of this world find nothing left to release.
        self.inner.teardowns.lock().unwrap().remove(&wid);
    }

    fn check_idem_digest(
        &self,
        idem: Option<&MetaIdempotencyKey>,
        caller_owner: &str,
        op: &'static str,
        digest: [u8; 32],
    ) -> Result<(), Status> {
        let Some(k) = idem else {
            return Ok(());
        };
        if k.owner != caller_owner {
            return Err(simple_status(
                Code::PermissionDenied,
                ErrorCode::OwnerMismatch,
                format!("idempotency key owner {:?} does not match caller {:?}", k.owner, caller_owner),
                k.request_id.clone(),
            ));
        }
        let guard = self.inner.idem_digests.lock().unwrap();
        if let Some((prev_op, prev_digest)) = guard.get(k)
            && (*prev_op != op || *prev_digest != digest)
        {
            return Err(simple_status(
                Code::AlreadyExists,
                ErrorCode::IdempotencyConflict,
                format!(
                    "idempotency key ({:?}, {:?}) reused with different request parameters",
                    k.owner, k.request_id
                ),
                k.request_id.clone(),
            ));
        }
        Ok(())
    }

    fn store_idem_digest(
        &self,
        idem: Option<&MetaIdempotencyKey>,
        op: &'static str,
        digest: [u8; 32],
    ) {
        if let Some(k) = idem {
            self.inner
                .idem_digests
                .lock()
                .unwrap()
                .insert(
                    k,
                    op,
                    digest,
                    self.bound().is_some(),
                );
        }
    }

    fn clear_idem_digest(&self, idem: Option<&MetaIdempotencyKey>) {
        if let Some(k) = idem {
            self.inner.idem_digests.lock().unwrap().remove(k);
        }
    }

    /// Current daemon epoch assigned by `aos-meta` R1 recovery.
    #[must_use]
    pub fn daemon_epoch(&self) -> u64 {
        self.inner.meta.lock().unwrap().daemon_epoch().get()
    }

    fn frame_to_proto(&self, meta: &MetaEngine, rec: &FrameRecord) -> Result<FrameInfo, Status> {
        let holds_raw = meta.holds(rec.frame_id).map_err(map_meta_error)?;
        let marked = meta
            .is_marked_for_reclaim(rec.frame_id)
            .map_err(map_meta_error)?;
        let holds = holds_raw.iter().map(hold_to_proto).collect();
        let objects = rec
            .state
            .objects()
            .iter()
            .map(ManagedObject::name)
            .collect();

        let (owner, durability, state, parent, labels, disk_clean, created_epoch, committed_at_ms) =
            match &rec.state {
                FrameState::Preparing {
                    durability,
                    parent,
                    created_epoch,
                    labels,
                    owner,
                    ..
                } => (
                    owner.clone(),
                    *durability,
                    FrameStateKind::FrameStatePreparing,
                    *parent,
                    labels.clone(),
                    false,
                    created_epoch.get(),
                    0,
                ),
                FrameState::Committed {
                    durability,
                    parent,
                    disk_clean,
                    created_epoch,
                    committed_at_ms,
                    labels,
                    owner,
                    ..
                } => (
                    owner.clone(),
                    *durability,
                    FrameStateKind::FrameStateCommitted,
                    *parent,
                    labels.clone(),
                    *disk_clean,
                    created_epoch.get(),
                    *committed_at_ms,
                ),
                FrameState::Deleting {
                    durability, owner, ..
                } => (
                    owner.clone().unwrap_or_default(),
                    *durability,
                    FrameStateKind::FrameStateDeleting,
                    None,
                    Labels::new(),
                    false,
                    0,
                    0,
                ),
            };

        Ok(FrameInfo {
            frame_id: rec.frame_id.to_string(),
            owner,
            durability: durability_to_proto(durability) as i32,
            state: state as i32,
            parent_frame_id: parent.map(|id| id.to_string()).unwrap_or_default(),
            labels: labels.into_iter().collect(),
            disk_clean,
            created_epoch,
            committed_at_ms,
            objects,
            holds,
            marked_for_reclaim: marked,
        })
    }

    fn world_to_proto(&self, rec: &WorldRecord) -> WorldInfo {
        // The persisted driver, so destroyed and lost worlds report it too.
        let driver = match rec.driver.as_str() {
            "firecracker" => DriverKind::Firecracker,
            _ => DriverKind::Namespace,
        };
        let (state, origin_epoch, lost_in_epoch, ended_at_ms, end_reason) = match &rec.state {
            WorldState::Running { epoch } => (
                WorldStateKind::WorldStateRunning,
                epoch.get(),
                0,
                0,
                String::new(),
            ),
            WorldState::Destroyed {
                epoch,
                destroyed_at_ms,
                reason,
            } => (
                WorldStateKind::WorldStateDestroyed,
                epoch.get(),
                0,
                *destroyed_at_ms,
                format!("{reason:?}"),
            ),
            WorldState::Lost {
                origin_epoch,
                lost_in_epoch,
                lost_at_ms,
            } => (
                WorldStateKind::WorldStateLost,
                origin_epoch.get(),
                lost_in_epoch.get(),
                *lost_at_ms,
                "DaemonRestart".to_owned(),
            ),
        };
        WorldInfo {
            world_id: rec.world_id.to_string(),
            owner: rec.owner.clone(),
            base_frame_id: rec.base_frame.to_string(),
            driver: driver as i32,
            state: state as i32,
            labels: rec
                .labels
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            egress_state: self.egress_state(rec) as i32,
            fencing_token: Some(proto::FencingToken {
                value: rec.fencing_token.get(),
            }),
            origin_epoch,
            lost_in_epoch,
            ended_at_ms,
            end_reason,
            disk_used_bytes: 0,
            disk_limit_bytes: 0,
        }
    }

    /// [`Self::world_to_proto`] with what the world uses of the disk. Not to be called with the
    /// `meta` lock: a disk may be slow.
    async fn world_with_disk(&self, rec: &WorldRecord) -> Result<WorldInfo, Status> {
        let mut info = self.world_to_proto(rec);
        let (svc, wid) = (self.clone(), rec.world_id);
        let add = move || {
            svc.add_disk_use(wid, &mut info);
            info
        };
        tokio::task::spawn_blocking(add)
            .await
            .map_err(|e| Status::internal(format!("looking up a world's disk usage: {e}")))
    }

    /// Fill in the disk usage of a world that runs, and may be gone any moment.
    fn add_disk_use(&self, wid: WorldId, info: &mut WorldInfo) {
        let live = self.inner.live_worlds.lock().unwrap();
        let root = live.get(&wid).map(|w| w.rootfs_path.clone());
        drop(live);
        if let Some(Ok(Some(disk))) = root.map(|r| self.inner.tree.world_disk(&r)) {
            (info.disk_used_bytes, info.disk_limit_bytes) = (disk.used, disk.limit);
        }
    }

    /// Check if a world record is `WorldState::Lost`; if so, emit explicit `WorldLost` or
    /// `OutcomeUnknown` error per ARCHITECTURE_V2 §7.2.
    fn check_not_lost(
        meta: &MetaEngine,
        world_id: WorldId,
        outcome_unknown: bool,
    ) -> Result<(), Status> {
        if let Some(rec) = meta.world(world_id).map_err(map_meta_error)?
            && let WorldState::Lost {
                origin_epoch,
                lost_in_epoch,
                ..
            } = rec.state
        {
            return Err(world_lost_status(
                world_id,
                origin_epoch.get(),
                lost_in_epoch.get(),
                outcome_unknown,
            ));
        }
        Ok(())
    }
}

fn hold_to_proto(h: &Hold) -> HoldInfo {
    match h {
        Hold::TimelineHead { timeline_name } => HoldInfo {
            kind: "timeline_head".into(),
            detail: timeline_name.clone(),
            expires_at_ms: 0,
        },
        Hold::WorldBase { world_id, epoch } => HoldInfo {
            kind: "world_base".into(),
            detail: format!("{world_id}@epoch-{epoch}"),
            expires_at_ms: 0,
        },
        Hold::Pin {
            pin_id,
            owner,
            expires_at_ms,
            ..
        } => HoldInfo {
            kind: "pin".into(),
            detail: format!("{pin_id} (owner={owner})"),
            expires_at_ms: *expires_at_ms,
        },
        Hold::PreparingParent { child_frame } => HoldInfo {
            kind: "preparing_parent".into(),
            detail: child_frame.to_string(),
            expires_at_ms: 0,
        },
    }
}

fn parse_frame_id(s: &str, field: &str) -> Result<FrameId, Status> {
    s.parse::<FrameId>().map_err(|e| {
        simple_status(
            Code::InvalidArgument,
            ErrorCode::InvalidArgument,
            format!("invalid {field} {s:?}: {e}"),
            s,
        )
    })
}

fn parse_opt_frame_id(s: &str, field: &str) -> Result<Option<FrameId>, Status> {
    if s.is_empty() {
        Ok(None)
    } else {
        parse_frame_id(s, field).map(Some)
    }
}

fn parse_world_id(s: &str) -> Result<WorldId, Status> {
    s.parse::<WorldId>().map_err(|e| {
        simple_status(
            Code::InvalidArgument,
            ErrorCode::InvalidArgument,
            format!("invalid world_id {s:?}: {e}"),
            s,
        )
    })
}

fn parse_fence(tok: Option<proto::FencingToken>) -> Result<MetaFencingToken, Status> {
    let val = tok.map_or(0, |t| t.value);
    MetaFencingToken::new(val).ok_or_else(|| {
        simple_status(
            Code::InvalidArgument,
            ErrorCode::InvalidArgument,
            "fencing_token must be non-zero",
            "",
        )
    })
}

fn parse_durability(raw: i32) -> Result<MetaDurability, Status> {
    match FrameDurability::try_from(raw).unwrap_or(FrameDurability::Unspecified) {
        FrameDurability::Unspecified | FrameDurability::Durable => Ok(MetaDurability::Durable),
        FrameDurability::Volatile => Ok(MetaDurability::Volatile),
    }
}

fn durability_to_proto(d: MetaDurability) -> FrameDurability {
    match d {
        MetaDurability::Durable => FrameDurability::Durable,
        MetaDurability::Volatile => FrameDurability::Volatile,
    }
}

fn parse_idem(k: Option<proto::IdempotencyKey>) -> Option<MetaIdempotencyKey> {
    k.filter(|k| !k.request_id.is_empty())
        .map(|k| MetaIdempotencyKey::new(k.owner, k.request_id))
}

fn parse_pin(p: Option<proto::PinSpec>) -> Option<MetaPinSpec> {
    p.filter(|p| !p.pin_id.is_empty()).map(|p| MetaPinSpec {
        pin_id: p.pin_id,
        owner: p.owner,
        lease_ttl_ms: p.lease_ttl_ms,
    })
}

fn parse_labels(m: HashMap<String, String>) -> Labels {
    m.into_iter().collect()
}

/// What a committed frame holds, for `ExportPatch` (R-020 design D3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameKind {
    Tree,
    Disk,
    Other,
}

fn frame_kind(objects: &[ManagedObject]) -> FrameKind {
    if objects.iter().any(|o| o.kind == ObjectKind::TreeSubvol) {
        FrameKind::Tree
    } else if objects.iter().any(|o| o.kind == ObjectKind::DiskImage) {
        FrameKind::Disk
    } else {
        FrameKind::Other
    }
}

/// Two committed frames of one owner, and what they hold.
struct FramePair {
    base_id: FrameId,
    target_id: FrameId,
    base: Vec<ManagedObject>,
    target: Vec<ManagedObject>,
    base_clean: bool,
}

impl FramePair {
    /// The frames that an export compares: without `base_id` the parent of the target.
    fn find(
        meta: &MetaEngine,
        owner: &str,
        target_id: FrameId,
        base_id: Option<FrameId>,
    ) -> Result<Self, Status> {
        let target_rec = meta
            .frame(target_id)
            .map_err(map_meta_error)?
            .ok_or_else(|| map_meta_error(aos_meta::MetaError::FrameNotFound(target_id)))?;
        let (target_owner, target_parent, target_objs, disk_clean) = match &target_rec.state {
            FrameState::Committed {
                owner,
                parent,
                objects,
                disk_clean,
                ..
            } => (owner.as_str(), *parent, objects.as_slice(), *disk_clean),
            other => {
                return Err(simple_status(
                    Code::FailedPrecondition,
                    ErrorCode::InvalidArgument,
                    format!(
                        "target frame {target_id} is {}, expected Committed",
                        other.name()
                    ),
                    target_id.to_string(),
                ));
            }
        };
        if !owner.is_empty() && owner != target_owner {
            return Err(simple_status(
                Code::PermissionDenied,
                ErrorCode::OwnerMismatch,
                format!("frame {target_id} is not owned by {:?}", owner),
                target_id.to_string(),
            ));
        }
        // ARCHITECTURE_V2 §3.4 A6b: refuse patch extraction on frames not captured DiskClean.
        if !disk_clean {
            return Err(simple_status(
                Code::FailedPrecondition,
                ErrorCode::DiskNotClean,
                format!("frame {target_id} was not captured with disk_clean=true"),
                target_id.to_string(),
            ));
        }

        let base_id = base_id.or(target_parent).ok_or_else(|| {
            simple_status(
                Code::InvalidArgument,
                ErrorCode::InvalidArgument,
                "base_frame_id is required when target frame has no lineage parent",
                target_id.to_string(),
            )
        })?;
        let base_rec = meta
            .frame(base_id)
            .map_err(map_meta_error)?
            .ok_or_else(|| map_meta_error(aos_meta::MetaError::FrameNotFound(base_id)))?;
        let (base_owner, base_objs, base_clean) = match &base_rec.state {
            FrameState::Committed {
                owner,
                objects,
                disk_clean,
                ..
            } => (owner.as_str(), objects.as_slice(), *disk_clean),
            other => {
                return Err(simple_status(
                    Code::FailedPrecondition,
                    ErrorCode::InvalidArgument,
                    format!(
                        "base frame {base_id} is {}, expected Committed",
                        other.name()
                    ),
                    base_id.to_string(),
                ));
            }
        };
        if !owner.is_empty() && owner != base_owner {
            return Err(simple_status(
                Code::PermissionDenied,
                ErrorCode::OwnerMismatch,
                format!("base frame {base_id} is not owned by {:?}", owner),
                base_id.to_string(),
            ));
        }

        // R-020 design D13: one owner, whether or not the request names it.
        if base_owner != target_owner {
            return Err(simple_status(
                Code::PermissionDenied,
                ErrorCode::OwnerMismatch,
                format!("base frame {base_id} and target frame {target_id} have different owners"),
                base_id.to_string(),
            ));
        }
        Ok(Self {
            base_id,
            target_id,
            base: base_objs.to_vec(),
            target: target_objs.to_vec(),
            base_clean,
        })
    }

    /// Where the trees of both are.
    fn trees(&self, meta: &MetaEngine) -> Result<(PathBuf, PathBuf), Status> {
        let base_subvol = self
            .base
            .iter()
            .find(|o| o.kind == ObjectKind::TreeSubvol)
            .ok_or_else(|| {
                simple_status(
                    Code::FailedPrecondition,
                    ErrorCode::DriverUnavailable,
                    "base frame has no TreeSubvol",
                    self.base_id.to_string(),
                )
            })?;
        let target_subvol = self
            .target
            .iter()
            .find(|o| o.kind == ObjectKind::TreeSubvol)
            .ok_or_else(|| {
                simple_status(
                    Code::FailedPrecondition,
                    ErrorCode::DriverUnavailable,
                    "target frame has no TreeSubvol",
                    self.target_id.to_string(),
                )
            })?;
        let dir = meta.config().objects_dir();
        Ok((dir.join(base_subvol.name()), dir.join(target_subvol.name())))
    }
}

/// What `ExportPatch` compares.
enum PatchSource {
    /// Two sealed subvolumes.
    Trees(PathBuf, PathBuf),
    /// Two `DiskImage` objects, and the Inspector's time limit.
    #[cfg(target_os = "linux")]
    Disks(Duration, inspect::DiskPair),
}

impl AgentdService {
    /// Under the `meta` lock: the Inspector must be available, then both frames' `DiskImage`
    /// objects are opened through the pool root, each on its own (a shared offset would end
    /// the second copy at EOF), and checked: root-owned `0444`, one link, a non-zero multiple
    /// of 512 bytes (R-020 design §四 step 1). Later deletion only unlinks them.
    #[cfg(target_os = "linux")]
    fn disk_source(&self, base_id: FrameId, target_id: FrameId) -> Result<PatchSource, Status> {
        let unavailable = || {
            simple_status(
                Code::Unimplemented,
                ErrorCode::DriverUnavailable,
                "ExportPatch of DiskImage frames needs the Firecracker driver with \
                 --fc-inspector-initrd",
                "",
            )
        };
        let timeout = self
            .inner
            .sandbox
            .inspect_timeout()
            .ok_or_else(unavailable)?;
        let store = self.inner.tree.block_store().ok_or_else(unavailable)?;
        let open = |id: FrameId| -> Result<std::fs::File, Status> {
            let f = store
                .open_frame_object(id, ObjectKind::DiskImage)
                .map_err(|e| Status::from(crate::backend::map_store_error(e)))?;
            let bad = |why: String| {
                simple_status(
                    Code::Internal,
                    ErrorCode::Internal,
                    format!("the disk image of frame {id}: {why}"),
                    id.to_string(),
                )
            };
            aos_sandbox::firecracker::check_frame_object(&f, "disk image", 512, u64::MAX)
                .map_err(|e| bad(e.to_string()))?;
            let len = f.metadata().map_err(|e| bad(e.to_string()))?.len();
            if len % 512 != 0 {
                return Err(bad(format!("{len} bytes is not a multiple of 512")));
            }
            Ok(f)
        };
        let pair = inspect::DiskPair {
            base_id,
            target_id,
            base: open(base_id)?,
            target: open(target_id)?,
        };
        Ok(PatchSource::Disks(timeout, pair))
    }

    #[cfg(not(target_os = "linux"))]
    fn disk_source(&self, _base_id: FrameId, _target_id: FrameId) -> Result<PatchSource, Status> {
        Err(simple_status(
            Code::Unimplemented,
            ErrorCode::DriverUnavailable,
            "ExportPatch of DiskImage frames needs the Firecracker driver on Linux",
            "",
        ))
    }
}

fn hash_str(h: &mut blake3::Hasher, s: &str) {
    h.update(&(s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
}

fn hash_labels(h: &mut blake3::Hasher, labels: &Labels) {
    h.update(&(labels.len() as u64).to_le_bytes());
    for (k, v) in labels {
        hash_str(h, k);
        hash_str(h, v);
    }
}

fn hash_opt_pin(h: &mut blake3::Hasher, pin: Option<&MetaPinSpec>) {
    match pin {
        Some(p) => {
            h.update(&[1]);
            hash_str(h, &p.pin_id);
            hash_str(h, &p.owner);
            h.update(&p.lease_ttl_ms.to_le_bytes());
        }
        None => {
            h.update(&[0]);
        }
    }
}

fn hash_opt_timeline(h: &mut blake3::Hasher, tl: Option<&TimelineTarget>) {
    match tl {
        Some(t) => {
            h.update(&[1]);
            hash_str(h, &t.timeline);
            let exp = t.expected_old.map_or(String::new(), |f| f.to_string());
            hash_str(h, &exp);
        }
        None => {
            h.update(&[0]);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn import_tar_request_digest(
    owner: &str,
    durability: MetaDurability,
    parent: Option<FrameId>,
    labels: &Labels,
    pin: Option<&MetaPinSpec>,
    timeline: Option<&TimelineTarget>,
    len: u64,
    stream: &blake3::Hash,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    hash_str(&mut h, "import_tar");
    hash_str(&mut h, owner);
    h.update(&[match durability {
        MetaDurability::Durable => 1,
        MetaDurability::Volatile => 2,
    }]);
    let p_str = parent.map_or(String::new(), |f| f.to_string());
    hash_str(&mut h, &p_str);
    hash_labels(&mut h, labels);
    hash_opt_pin(&mut h, pin);
    hash_opt_timeline(&mut h, timeline);
    h.update(&len.to_le_bytes());
    h.update(stream.as_bytes());
    *h.finalize().as_bytes()
}

#[allow(clippy::too_many_arguments)]
fn checkpoint_request_digest(
    wid: WorldId,
    owner: &str,
    token: MetaFencingToken,
    durability: MetaDurability,
    labels: &Labels,
    pin: Option<&MetaPinSpec>,
    timeline: Option<&TimelineTarget>,
    perform_syncfs: bool,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    hash_str(&mut h, "checkpoint");
    hash_str(&mut h, &wid.to_string());
    hash_str(&mut h, owner);
    h.update(&token.get().to_le_bytes());
    h.update(&[match durability {
        MetaDurability::Durable => 1,
        MetaDurability::Volatile => 2,
    }]);
    hash_labels(&mut h, labels);
    hash_opt_pin(&mut h, pin);
    hash_opt_timeline(&mut h, timeline);
    h.update(&[u8::from(perform_syncfs)]);
    *h.finalize().as_bytes()
}

fn no_egress(why: &str) -> Status {
    simple_status(Code::Unimplemented, ErrorCode::DriverUnavailable, why, "")
}

#[allow(clippy::too_many_arguments)]
fn create_world_request_digest(
    owner: &str,
    base_frame: FrameId,
    driver: DriverKind,
    labels: &Labels,
    lease_ttl_ms: u64,
    egress: &[EgressRoute],
    tls_routes: &[TlsRoute],
    tcp_routes: &[TcpRoute],
    disk_limit_bytes: u64,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    hash_str(&mut h, "create_world");
    hash_str(&mut h, owner);
    hash_str(&mut h, &base_frame.to_string());
    h.update(&(driver as i32).to_le_bytes());
    hash_labels(&mut h, labels);
    h.update(&lease_ttl_ms.to_le_bytes());
    h.update(&(egress.len() as u64).to_le_bytes());
    for r in egress {
        hash_str(&mut h, &r.host);
        h.update(&r.port.to_le_bytes());
        hash_str(&mut h, &r.path_prefix);
        h.update(&(r.methods.len() as u64).to_le_bytes());
        for m in &r.methods {
            hash_str(&mut h, m);
        }
        hash_str(&mut h, &r.credential);
    }
    // Nothing without them: a key from before there were any still stands for the same request.
    for r in tls_routes {
        hash_str(&mut h, &r.host);
        h.update(&r.port.to_le_bytes());
    }
    if !tcp_routes.is_empty() {
        // No name of a TLS route, so that none of those can be taken for one of these.
        hash_str(&mut h, "tcp routes");
        h.update(&(tcp_routes.len() as u64).to_le_bytes());
    }
    for r in tcp_routes {
        hash_str(&mut h, &r.host);
        h.update(&r.port.to_le_bytes());
    }
    if disk_limit_bytes != 0 {
        hash_str(&mut h, "disk limit");
        h.update(&disk_limit_bytes.to_le_bytes());
    }
    *h.finalize().as_bytes()
}

fn exec_request_digest(req: &ExecRequest) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hash_str(&mut hasher, "exec");
    hash_str(&mut hasher, &req.world_id);
    hash_str(&mut hasher, &req.owner);
    hasher.update(&(req.argv.len() as u64).to_le_bytes());
    for arg in &req.argv {
        hash_str(&mut hasher, arg);
    }
    let sorted_env: BTreeMap<&String, &String> = req.env.iter().collect();
    hasher.update(&(sorted_env.len() as u64).to_le_bytes());
    for (k, v) in sorted_env {
        hash_str(&mut hasher, k);
        hash_str(&mut hasher, v);
    }
    hash_str(&mut hasher, &req.cwd);
    hasher.update(&req.timeout_ms.to_le_bytes());
    hasher.update(&req.max_output_bytes.to_le_bytes());
    hasher.update(&[u8::from(req.detached)]);
    *hasher.finalize().as_bytes()
}

// ============================================================================ SystemService

#[tonic::async_trait]
impl SystemService for AgentdService {
    async fn negotiate_version(
        &self,
        request: Request<NegotiateVersionRequest>,
    ) -> Result<Response<NegotiateVersionResponse>, Status> {
        let req = request.into_inner();
        if req.supported_api_major != 0 && req.supported_api_major != API_MAJOR {
            return Err(simple_status(
                Code::FailedPrecondition,
                ErrorCode::InvalidArgument,
                format!(
                    "incompatible api_major: client supports {}, daemon serves {}",
                    req.supported_api_major, API_MAJOR
                ),
                req.client_name,
            ));
        }
        let daemon_epoch = self.daemon_epoch();
        Ok(Response::new(NegotiateVersionResponse {
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            api_major: API_MAJOR,
            api_minor: API_MINOR,
            daemon_epoch,
            enabled_drivers: self.inner.sandbox.enabled_drivers(),
        }))
    }

    async fn get_pool_status(
        &self,
        _: Request<GetPoolStatusRequest>,
    ) -> Result<Response<GetPoolStatusResponse>, Status> {
        let s = self.inner.tree.pool_status()?;
        Ok(Response::new(GetPoolStatusResponse {
            total_bytes: s.total,
            free_bytes: s.free,
            reserve_bytes: s.reserve,
            accepts_worlds: s.accepts_worlds,
        }))
    }
}

impl AgentdService {
    /// Compare the trees of `pair` on a blocking thread, in turn; given up once the caller is gone.
    async fn compare_trees<T: Send + 'static>(
        &self,
        pair: &FramePair,
        reply_permit: Option<&ExportPermit>,
        compare: impl FnOnce(&dyn TreeBackend, &AtomicBool) -> Result<T, BackendError> + Send + 'static,
    ) -> Result<T, Status> {
        let permit = self
            .inner
            .export_permits
            .clone()
            .acquire_owned()
            .await
            .expect("never closed");
        let cancel = Arc::new(AtomicBool::new(false));
        let _cancel_on_drop = oci::CancelOnDrop(cancel.clone());
        // A caller that goes away frees its reply permit while the comparison may still run.
        let reply_permit = reply_permit.cloned();
        let tree = self.inner.tree.clone();
        let slot = self.slot();
        let found = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let _permits = (permit, reply_permit);
            compare(&*tree, &cancel)
        })
        .await
        .map_err(|e| Status::internal(format!("the comparison failed: {e}")))?;
        // The trees were read without a hold. Deletion is recorded before it starts, so
        // if both frames are still committed neither was touched while the diff was
        // computed.
        {
            let meta = self.inner.meta.lock().unwrap();
            for id in [pair.base_id, pair.target_id] {
                let intact = meta
                    .frame(id)
                    .map_err(map_meta_error)?
                    .is_some_and(|f| matches!(f.state, FrameState::Committed { .. }));
                if !intact {
                    return Err(map_meta_error(aos_meta::MetaError::FrameNotFound(id)));
                }
            }
        }
        Ok(found?)
    }
}

// ============================================================================ FrameService

#[tonic::async_trait]
impl FrameService for AgentdService {
    async fn import_tar(
        &self,
        request: Request<Streaming<ImportTarRequest>>,
    ) -> Result<Response<ImportTarResponse>, Status> {
        self.import_tar_stream(request).await
    }

    async fn import_oci(
        &self,
        request: Request<Streaming<proto::ImportOciRequest>>,
    ) -> Result<Response<proto::ImportOciResponse>, Status> {
        self.import_oci_stream(request).await
    }

    async fn materialize_block(
        &self,
        request: Request<proto::MaterializeBlockRequest>,
    ) -> Result<Response<proto::MaterializeBlockResponse>, Status> {
        self.materialize_block_rpc(request).await
    }

    async fn get_frame(
        &self,
        request: Request<GetFrameRequest>,
    ) -> Result<Response<GetFrameResponse>, Status> {
        let req = request.into_inner();
        let fid = parse_frame_id(&req.frame_id, "frame_id")?;
        let meta = self.inner.meta.lock().unwrap();
        let rec = meta
            .frame(fid)
            .map_err(map_meta_error)?
            .filter(|r| self.sees(r.state.owner()))
            .ok_or_else(|| map_meta_error(aos_meta::MetaError::FrameNotFound(fid)))?;
        let frame = self.frame_to_proto(&meta, &rec)?;
        Ok(Response::new(GetFrameResponse { frame: Some(frame) }))
    }

    async fn list_frames(
        &self,
        request: Request<ListFramesRequest>,
    ) -> Result<Response<ListFramesResponse>, Status> {
        let mut req = request.into_inner();
        self.own(&mut req.owner)?;
        let selector = parse_labels(req.label_selector);
        // It reads the whole table with `meta` locked, which everyone else waits for.
        let _slot = match &self.caller {
            Caller::Admin => None,
            Caller::Bound(owner) => Some(self.inner.owner_lists.wait(owner).await),
        };
        let meta = self.inner.meta.lock().unwrap();
        // One frame at a time: the table and its labels may be far larger than the reply.
        let mut ids = Vec::new();
        meta.frames_where(|rec| {
            let labels = match &rec.state {
                FrameState::Committed { labels, .. } | FrameState::Preparing { labels, .. } => {
                    Some(labels)
                }
                FrameState::Deleting { .. } => None,
            };
            let wanted = (req.include_non_committed
                || matches!(rec.state, FrameState::Committed { .. }))
                && (req.owner.is_empty() || rec.state.owner() == Some(req.owner.as_str()))
                && (selector.is_empty()
                    || labels
                        .is_some_and(|l| selector.iter().all(|(k, v)| l.get(k) == Some(v))));
            if wanted {
                ids.push(rec.frame_id);
            }
            false
        })
        .map_err(map_meta_error)?;
        let mut frames = Vec::new();
        let mut bytes = 0;
        for id in ids {
            let Some(rec) = meta.frame(id).map_err(map_meta_error)? else {
                continue;
            };
            let frame = self.frame_to_proto(&meta, &rec)?;
            bytes += prost::Message::encoded_len(&frame);
            if self.bound().is_some() && bytes > limits::MAX_LIST_BYTES {
                return Err(limits::exhausted(format!(
                    "the list exceeds {} bytes; narrow it with label_selector",
                    limits::MAX_LIST_BYTES
                )));
            }
            frames.push(frame);
        }
        Ok(Response::new(ListFramesResponse { frames }))
    }

    async fn pin_frame(
        &self,
        request: Request<PinFrameRequest>,
    ) -> Result<Response<PinFrameResponse>, Status> {
        let mut req = request.into_inner();
        self.own_pin(&mut req.pin)?;
        let fid = parse_frame_id(&req.frame_id, "frame_id")?;
        let spec = parse_pin(req.pin).ok_or_else(|| {
            simple_status(
                Code::InvalidArgument,
                ErrorCode::InvalidArgument,
                "pin spec is required",
                &req.frame_id,
            )
        })?;
        let mut meta = self.inner.meta.lock().unwrap();
        self.room_for_pin(&meta, fid, &spec)?;
        let hold = meta.pin_frame(fid, &spec).map_err(map_meta_error)?;
        Ok(Response::new(PinFrameResponse {
            hold: Some(hold_to_proto(&hold)),
        }))
    }

    async fn renew_pin(
        &self,
        request: Request<RenewPinRequest>,
    ) -> Result<Response<RenewPinResponse>, Status> {
        let mut req = request.into_inner();
        self.own(&mut req.owner)?;
        let fid = parse_frame_id(&req.frame_id, "frame_id")?;
        let mut meta = self.inner.meta.lock().unwrap();
        let r = meta
            .renew_pin_lease(fid, &req.pin_id, &req.owner)
            .map_err(map_meta_error)?;
        Ok(Response::new(RenewPinResponse {
            expires_at_ms: r.expires_at_ms,
            persisted_to_disk: r.flushed,
        }))
    }

    async fn delete_frame(
        &self,
        request: Request<DeleteFrameRequest>,
    ) -> Result<Response<DeleteFrameResponse>, Status> {
        let mut req = request.into_inner();
        self.own(&mut req.owner)?;
        self.own_key(&mut req.idempotency_key)?;
        let fid = parse_frame_id(&req.frame_id, "frame_id")?;
        let idem = parse_idem(req.idempotency_key);
        let mut meta = self.inner.meta.lock().unwrap();
        // `delete_frame` takes the word of the caller for a frame whose owner is not known. A
        // frame that is gone goes on to it: the key may have deleted it.
        if self.bound().is_some()
            && let Some(rec) = meta.frame(fid).map_err(map_meta_error)?
            && rec.state.owner().is_none()
        {
            return Err(map_meta_error(aos_meta::MetaError::FrameNotFound(fid)));
        }
        let outcome = meta
            .delete_frame(fid, &req.owner, idem.as_ref())
            .map_err(map_meta_error)?;
        let resp = match outcome {
            DeleteOutcome::Deleted => DeleteFrameResponse {
                deleted: true,
                deferred: false,
                remaining_holds: 0,
            },
            DeleteOutcome::Deferred { holds } => DeleteFrameResponse {
                deleted: false,
                deferred: true,
                remaining_holds: u32::try_from(holds).unwrap_or(u32::MAX),
            },
        };
        Ok(Response::new(resp))
    }

    async fn advance_timeline(
        &self,
        request: Request<AdvanceTimelineRequest>,
    ) -> Result<Response<AdvanceTimelineResponse>, Status> {
        let mut req = request.into_inner();
        self.own(&mut req.owner)?;
        self.own_key(&mut req.idempotency_key)?;
        let expected_old =
            parse_opt_frame_id(&req.expected_old_frame_id, "expected_old_frame_id")?;
        let new_head = parse_frame_id(&req.new_head_frame_id, "new_head_frame_id")?;
        let idem = parse_idem(req.idempotency_key);
        let mut meta = self.inner.meta.lock().unwrap();
        if !self.is_replay(&meta, idem.as_ref())? {
            self.room_for_timeline(&meta, &req.owner, &req.timeline)?;
        }
        let adv = meta
            .advance_timeline_cas(
                &req.timeline,
                &req.owner,
                expected_old,
                new_head,
                idem.as_ref(),
            )
            .map_err(map_meta_error)?;
        Ok(Response::new(AdvanceTimelineResponse {
            timeline: Some(TimelineInfo {
                name: adv.timeline,
                owner: req.owner,
                head_frame_id: adv.head.to_string(),
            }),
            previous_head_frame_id: adv.previous.map(|id| id.to_string()).unwrap_or_default(),
        }))
    }

    async fn delete_timeline(
        &self,
        request: Request<DeleteTimelineRequest>,
    ) -> Result<Response<DeleteTimelineResponse>, Status> {
        let mut req = request.into_inner();
        self.own(&mut req.owner)?;
        self.own_key(&mut req.idempotency_key)?;
        let idem = parse_idem(req.idempotency_key);
        let mut meta = self.inner.meta.lock().unwrap();
        let released = meta
            .delete_timeline(&req.timeline, &req.owner, idem.as_ref())
            .map_err(map_meta_error)?;
        Ok(Response::new(DeleteTimelineResponse {
            released_head_frame_id: released.to_string(),
        }))
    }

    async fn export_patch(
        &self,
        request: Request<ExportPatchRequest>,
    ) -> Result<Response<ExportPatchResponse>, Status> {
        let mut req = request.into_inner();
        self.own(&mut req.owner)?;
        let target_id = parse_frame_id(&req.target_frame_id, "target_frame_id")?;
        let explicit_base = parse_opt_frame_id(&req.base_frame_id, "base_frame_id")?;
        let reply_permit = self.export_permit()?;

        let (pair, source) = {
            let meta = self.inner.meta.lock().unwrap();
            let pair = FramePair::find(&meta, &req.owner, target_id, explicit_base)?;
            let base_id = pair.base_id;

            // R-020 design D3: trees with trees, disk images with disk images.
            let source = match (frame_kind(&pair.base), frame_kind(&pair.target)) {
                (FrameKind::Disk, FrameKind::Disk) => {
                    // D4: the base's journal must hold everything too.
                    if !pair.base_clean {
                        return Err(simple_status(
                            Code::FailedPrecondition,
                            ErrorCode::DiskNotClean,
                            format!("frame {base_id} was not captured with disk_clean=true"),
                            base_id.to_string(),
                        ));
                    }
                    self.disk_source(base_id, target_id)?
                }
                (FrameKind::Disk, _) | (_, FrameKind::Disk) => {
                    return Err(simple_status(
                        Code::FailedPrecondition,
                        ErrorCode::InvalidArgument,
                        format!(
                            "ExportPatch compares trees with trees and disk images with disk \
                             images; {base_id} and {target_id} differ"
                        ),
                        target_id.to_string(),
                    ));
                }
                _ => {
                    let (base, target) = pair.trees(&meta)?;
                    PatchSource::Trees(base, target)
                }
            };
            (pair, source)
        };

        let bundle = match source {
            PatchSource::Trees(base_path, target_path) => {
                let limits = self.patch_limits();
                self.compare_trees(&pair, reply_permit.as_ref(), move |tree, cancel| {
                    tree.export_patch(&base_path, &target_path, &limits, cancel)
                })
                .await?
            }
            // The objects were opened under the lock; a later deletion only unlinks them, so
            // the copies are of the committed images (D6).
            #[cfg(target_os = "linux")]
            PatchSource::Disks(timeout, pair) => {
                self.export_disk_patch(pair, timeout, reply_permit.as_ref())
                    .await?
            },
        };
        let entries = bundle
            .entries
            .into_iter()
            .map(|e| PatchEntry {
                path: e.path,
                kind: e.kind.to_owned(),
                size_bytes: e.size_bytes,
            })
            .collect();
        let mut reply = Response::new(ExportPatchResponse {
            base_frame_id: pair.base_id.to_string(),
            target_frame_id: target_id.to_string(),
            unified_diff: bundle.unified_diff,
            entries,
            blake3_hex: bundle.blake3_hex,
        });
        if let Some(permit) = reply_permit {
            reply.extensions_mut().insert(permit);
        }
        Ok(reply)
    }

    type ExportChangesStream = changes::ChangesStream;

    async fn export_changes(
        &self,
        request: Request<ExportChangesRequest>,
    ) -> Result<Response<Self::ExportChangesStream>, Status> {
        self.export_frame_changes(request.into_inner()).await
    }
}

// ============================================================================ WorldService

#[tonic::async_trait]
impl WorldService for AgentdService {
    type ExecStream = ReceiverStream<Result<ExecEvent, Status>>;

    async fn create_world(
        &self,
        request: Request<CreateWorldRequest>,
    ) -> Result<Response<CreateWorldResponse>, Status> {
        let mut req = request.into_inner();
        self.own(&mut req.owner)?;
        self.own_key(&mut req.idempotency_key)?;
        let base_frame = parse_frame_id(&req.base_frame_id, "base_frame_id")?;
        let driver = match DriverKind::try_from(req.driver).unwrap_or(DriverKind::Unspecified) {
            DriverKind::Unspecified | DriverKind::Namespace => DriverKind::Namespace,
            DriverKind::Firecracker => DriverKind::Firecracker,
        };
        let lease_ttl_ms = if req.lease_ttl_ms == 0 {
            DEFAULT_WORLD_LEASE_TTL_MS
        } else {
            req.lease_ttl_ms
        };
        let idem = parse_idem(req.idempotency_key);
        let labels = parse_labels(req.labels);

        let idem_guard = self.lock_idem(idem.as_ref()).await;
        let full_digest = create_world_request_digest(
            &req.owner,
            base_frame,
            driver,
            &labels,
            lease_ttl_ms,
            &req.egress,
            &req.tls_routes,
            &req.tcp_routes,
            req.disk_limit_bytes,
        );
        self.check_idem_digest(idem.as_ref(), &req.owner, "create_world", full_digest)?;

        let driver_name = match driver {
            DriverKind::Namespace | DriverKind::Unspecified => "namespace",
            DriverKind::Firecracker => "firecracker",
        };
        let meta_req = MetaCreateWorldRequest {
            owner: req.owner.clone(),
            base_frame,
            labels,
            lease_ttl_ms,
            driver: driver_name.to_owned(),
        };

        // Durable idempotent replay BEFORE validating driver / creating world. After a daemon
        // restart this returns the original world in its current (`Lost`) state.
        if let Some(ref k) = idem {
            let replayed = (self.inner.meta.lock().unwrap())
                .replay_create_world(&meta_req, k)
                .map_err(map_meta_error)?;
            if let Some(rec) = replayed {
                let info = self.world_with_disk(&rec).await?;
                return Ok(Response::new(CreateWorldResponse { world: Some(info) }));
            }
        }

        let slot = match &self.caller {
            Caller::Admin => None,
            Caller::Bound(owner) => {
                let slot = self.inner.owner_worlds.take(owner);
                Some(WorldSlot {
                    owner: owner.clone(),
                    slot: Arc::new(slot.map_err(limits::exhausted)?),
                })
            }
        };

        // Validate driver is enabled BEFORE calling meta.create_world.
        if !self
            .inner
            .sandbox
            .enabled_drivers()
            .iter()
            .any(|d| d == driver_name)
        {
            return Err(BackendError::DriverUnavailable(format!(
                "driver {driver_name:?} is not enabled on this agentd"
            ))
            .into());
        }
        let disk_limit = self.inner.tree.world_disk_limit(req.disk_limit_bytes)?;
        // It can take minutes: what follows may have changed by then, and the lease of the world is
        // not to begin before. What is refused now need not wait for it.
        if driver == DriverKind::Namespace {
            self.inner.tree.room(Floor::Reserve)?;
            #[cfg(target_os = "linux")]
            self.approve_egress(driver, &req.egress, &req.tls_routes, &req.tcp_routes)?;
            self.merge_layers(base_frame, &req.owner).await?;
        }
        self.inner.tree.room(Floor::Reserve)?;

        #[cfg(target_os = "linux")]
        let approved =
            self.approve_egress(driver, &req.egress, &req.tls_routes, &req.tcp_routes)?;
        #[cfg(not(target_os = "linux"))]
        if !(req.egress.is_empty() && req.tls_routes.is_empty() && req.tcp_routes.is_empty()) {
            return Err(no_egress("egress gateways need Linux"));
        }

        let (world_rec, base_subvol_path, snapshot, op) = {
            let mut meta = self.inner.meta.lock().unwrap();
            let base_rec = meta
                .frame(base_frame)
                .map_err(map_meta_error)?
                .ok_or_else(|| map_meta_error(aos_meta::MetaError::FrameNotFound(base_frame)))?;
            let (kind, missing) = match driver {
                DriverKind::Firecracker => (
                    ObjectKind::DiskImage,
                    "base frame has no DiskImage for a Firecracker world; MaterializeBlock it first",
                ),
                DriverKind::Namespace | DriverKind::Unspecified => (
                    ObjectKind::TreeSubvol,
                    "base frame has no TreeSubvol for Namespace cold fork",
                ),
            };
            let base_obj = base_rec
                .state
                .objects()
                .iter()
                .find(|o| o.kind == kind)
                .ok_or_else(|| {
                    simple_status(
                        Code::FailedPrecondition,
                        ErrorCode::DriverUnavailable,
                        missing,
                        base_frame.to_string(),
                    )
                })?;
            let objects_dir = meta.config().objects_dir();
            let subvol_path = objects_dir.join(base_obj.name());
            // A snapshot frame is restored, after its fingerprint is checked against this host
            // and before the world claims anything (R-014 design §三.2, N3; R-016 design §五).
            let snapshot = match driver {
                DriverKind::Firecracker => crate::snapshot::restore_objects(
                    &base_rec,
                    meta.current_boot(),
                    self.volatile_unavailable().as_deref(),
                    || self.inner.sandbox.vm_fingerprint(),
                )?
                .map(|o| self.open_snapshot_files(o))
                .transpose()?,
                DriverKind::Namespace | DriverKind::Unspecified => None,
            };
            let rec = meta
                .create_world(&meta_req, idem.as_ref())
                .map_err(map_meta_error)?;
            let op = WorldOp::begin(&self.inner, rec.world_id);
            (rec, subvol_path, snapshot, op)
        };

        // The clone, the boot (seconds for a Firecracker handshake) and their rollback run on a
        // blocking thread, not an async worker (R-013-N3). The task owns the idempotency lock
        // and the WorldOp, so a client that goes away does not stop it half way.
        let svc = self.clone();
        tokio::task::spawn_blocking(move || {
            let _idem = idem_guard;
            let _op = op;
            // A world whose sandbox did not come up must not be what the key replays to.
            let abort = || {
                let mut meta = svc.inner.meta.lock().unwrap();
                if let Err(e) =
                    meta.abort_create_world(world_rec.world_id, &req.owner, idem.as_ref())
                {
                    eprintln!("agentd: aborting world {} failed: {e}", world_rec.world_id);
                }
            };

            let created = match driver {
                DriverKind::Firecracker => svc.inner.tree.create_world_disk(
                    &base_subvol_path,
                    base_frame,
                    world_rec.world_id,
                ),
                DriverKind::Namespace | DriverKind::Unspecified => svc
                    .inner
                    .tree
                    .create_writable_clone(&base_subvol_path, world_rec.world_id, disk_limit),
            };
            let rootfs_path = match created {
                Ok(p) => p,
                Err(e) => {
                    abort();
                    return Err(e.into());
                }
            };
            // Its failure deletes the disk and both pool staging files too (R-016 design §六).
            let vmem_staging = match svc.create_world_vmem(driver, world_rec.world_id) {
                Ok(v) => v,
                Err(e) => {
                    let _ = svc.destroy_world_root(driver, world_rec.world_id, &rootfs_path, slot);
                    abort();
                    return Err(e.into());
                }
            };
            let vmem = vmem_staging.is_some();
            // The audit key exists before the gateway does, and a clone's gateway serves it from
            // its first instruction.
            #[cfg(target_os = "linux")]
            let egress = match approved
                .map(|(gw, a)| {
                    let tcp = driver != DriverKind::Firecracker;
                    gw.world(world_rec.world_id, &req.owner, a, tcp)
                })
                .transpose()
            {
                Ok(e) => e.map(Arc::new),
                Err(e) => {
                    svc.forget_egress(world_rec.world_id);
                    let _ = svc.destroy_world_root(driver, world_rec.world_id, &rootfs_path, slot);
                    abort();
                    return Err(
                        BackendError::Internal(format!("creating the audit key: {e}")).into(),
                    );
                }
            };
            #[cfg(target_os = "linux")]
            let egress_status = egress.as_ref().map(|e| e.status());
            let spawned = svc
                .inner
                .tree
                .world_layers(&rootfs_path)
                .and_then(|layers| {
                    svc.inner.sandbox.spawn_world(SpawnWorldSpec {
                        world_id: world_rec.world_id,
                        driver,
                        rootfs_path: rootfs_path.clone(),
                        layers,
                        snapshot,
                        vmem_staging,
                        #[cfg(target_os = "linux")]
                        egress: egress.map(|e| e as _),
                    })
                });
            if let Err(e) = spawned {
                #[cfg(target_os = "linux")]
                if egress_status.is_some() {
                    svc.forget_egress(world_rec.world_id);
                }
                let _ = svc.destroy_world_root(driver, world_rec.world_id, &rootfs_path, slot);
                abort();
                return Err(e.into());
            }
            svc.inner.live_worlds.lock().unwrap().insert(
                world_rec.world_id,
                LiveWorldMeta {
                    driver,
                    rootfs_path,
                    lease_ttl_ms,
                    vmem,
                    checkpoint_lock: Arc::default(),
                    cancel: Arc::default(),
                    slot,
                    #[cfg(target_os = "linux")]
                    egress: egress_status,
                },
            );
            svc.store_idem_digest(idem.as_ref(), "create_world", full_digest);

            let mut info = svc.world_to_proto(&world_rec);
            svc.add_disk_use(world_rec.world_id, &mut info);
            Ok(Response::new(CreateWorldResponse { world: Some(info) }))
        })
        .await
        .map_err(|e| Status::internal(format!("CreateWorld task failed: {e}")))?
    }

    async fn get_world(
        &self,
        request: Request<GetWorldRequest>,
    ) -> Result<Response<GetWorldResponse>, Status> {
        let req = request.into_inner();
        let wid = parse_world_id(&req.world_id)?;
        let rec = (self.inner.meta.lock().unwrap())
            .world(wid)
            .map_err(map_meta_error)?
            .filter(|w| self.sees(Some(&w.owner)))
            .ok_or_else(|| map_meta_error(aos_meta::MetaError::WorldNotFound(wid)))?;
        let info = self.world_with_disk(&rec).await?;
        Ok(Response::new(GetWorldResponse { world: Some(info) }))
    }

    async fn destroy_world(
        &self,
        request: Request<DestroyWorldRequest>,
    ) -> Result<Response<DestroyWorldResponse>, Status> {
        let mut req = request.into_inner();
        self.own(&mut req.owner)?;
        self.own_key(&mut req.idempotency_key)?;
        let wid = parse_world_id(&req.world_id)?;
        let token = parse_fence(req.fencing_token)?;
        let idem = parse_idem(req.idempotency_key);

        // `destroy_world` checks owner and fence before anything is torn down, and returns the
        // tombstone of a world that already ended, with or without a key.
        let rec = {
            let mut meta = self.inner.meta.lock().unwrap();
            Self::check_not_lost(&meta, wid, false)?;
            meta.destroy_world(wid, &req.owner, token, idem.as_ref())
                .map_err(map_meta_error)?
        };

        // Off the async workers: a teardown waits for the VM or the sandbox to die (R-013-N3).
        let svc = self.clone();
        tokio::task::spawn_blocking(move || svc.teardown_world(wid))
            .await
            .map_err(|e| Status::internal(format!("DestroyWorld task failed: {e}")))?;

        let info = self.world_to_proto(&rec);
        Ok(Response::new(DestroyWorldResponse { world: Some(info) }))
    }

    async fn acquire_fence(
        &self,
        request: Request<AcquireFenceRequest>,
    ) -> Result<Response<AcquireFenceResponse>, Status> {
        let mut req = request.into_inner();
        self.own(&mut req.owner)?;
        let wid = parse_world_id(&req.world_id)?;
        let mut meta = self.inner.meta.lock().unwrap();
        Self::check_not_lost(&meta, wid, false)?;
        let token = meta
            .acquire_world_fence(wid, &req.owner)
            .map_err(map_meta_error)?;
        Ok(Response::new(AcquireFenceResponse {
            fencing_token: Some(proto::FencingToken { value: token.get() }),
        }))
    }

    async fn renew_world_lease(
        &self,
        request: Request<RenewWorldLeaseRequest>,
    ) -> Result<Response<RenewWorldLeaseResponse>, Status> {
        let mut req = request.into_inner();
        self.own(&mut req.owner)?;
        let wid = parse_world_id(&req.world_id)?;
        let token = parse_fence(req.fencing_token)?;
        let mut meta = self.inner.meta.lock().unwrap();
        Self::check_not_lost(&meta, wid, false)?;
        meta.renew_world_lease(wid, &req.owner, token)
            .map_err(map_meta_error)?;
        let ttl = self
            .inner
            .live_worlds
            .lock()
            .unwrap()
            .get(&wid)
            .map_or(DEFAULT_WORLD_LEASE_TTL_MS, |w| w.lease_ttl_ms);
        Ok(Response::new(RenewWorldLeaseResponse {
            renewed_ttl_ms: ttl,
        }))
    }

    async fn exec(
        &self,
        request: Request<ExecRequest>,
    ) -> Result<Response<Self::ExecStream>, Status> {
        let mut req = request.into_inner();
        self.own(&mut req.owner)?;
        self.own_key(&mut req.idempotency_key)?;
        let wid = parse_world_id(&req.world_id)?;
        let token = parse_fence(req.fencing_token)?;
        if req.argv.is_empty() {
            return Err(simple_status(
                Code::InvalidArgument,
                ErrorCode::InvalidArgument,
                "Exec argv must not be empty",
                wid.to_string(),
            ));
        }

        if req.detached && req.timeout_ms != 0 {
            return Err(simple_status(
                Code::InvalidArgument,
                ErrorCode::InvalidArgument,
                "a detached Exec runs until its world ends; timeout_ms must be 0",
                wid.to_string(),
            ));
        }
        if req.timeout_ms > MAX_EXEC_TIMEOUT_MS {
            return Err(simple_status(
                Code::InvalidArgument,
                ErrorCode::InvalidArgument,
                format!("Exec timeout_ms must not exceed {MAX_EXEC_TIMEOUT_MS}"),
                wid.to_string(),
            ));
        }

        let bounded = self.bound().is_some();
        let max_output_bytes = match req.max_output_bytes as usize {
            0 => DEFAULT_MAX_OUTPUT_BYTES,
            n if bounded && n > limits::MAX_EXEC_OUTPUT_BYTES => {
                return Err(simple_status(
                    Code::InvalidArgument,
                    ErrorCode::InvalidArgument,
                    format!(
                        "Exec max_output_bytes must not exceed {}",
                        limits::MAX_EXEC_OUTPUT_BYTES
                    ),
                    wid.to_string(),
                ));
            }
            n => n,
        };

        let idem = parse_idem(req.idempotency_key.clone());
        let has_idem = idem.is_some();

        // Check WorldLost / OutcomeUnknown first (ARCHITECTURE_V2 §7.2: never auto-replay across restart!).
        let op = {
            let meta = self.inner.meta.lock().unwrap();
            Self::check_not_lost(&meta, wid, has_idem)?;
            meta.check_world_mutation(wid, &req.owner, token)
                .map_err(map_meta_error)?;
            WorldOp::begin(&self.inner, wid)
        };

        let digest = exec_request_digest(&req);
        let idem_guard = self.lock_idem(idem.as_ref()).await;
        if let Some(ref k) = idem
            && let Some(Reply::Exec(mut replayed)) =
                self.answered("Exec", wid, &req.owner, k, digest)?
        {
            replayed.replayed_from_cache = true;
            let (tx, rx) = mpsc::channel(2);
            let _ = tx
                .send(Ok(ExecEvent {
                    event: Some(proto::exec_event::Event::Result(replayed)),
                }))
                .await;
            return Ok(Response::new(ReceiverStream::new(rx)));
        }

        let seq = self.inner.exec_seq.fetch_add(1, Ordering::Relaxed);
        let exec_id = format!("exec-{seq}");
        let sbx_req = SandboxExecRequest {
            exec_id: exec_id.clone(),
            argv: req.argv.clone(),
            env: req.env.into_iter().collect(),
            cwd: (!req.cwd.is_empty()).then_some(req.cwd),
            timeout_ms: if req.detached {
                DETACHED_START_TIMEOUT_MS
            } else if req.timeout_ms == 0 {
                DEFAULT_EXEC_TIMEOUT_MS
            } else {
                req.timeout_ms
            },
            max_output_bytes,
            stream: req.stream && !req.detached,
            detached: req.detached,
            admission: self.admission(wid, req.owner, token),
        };

        let (tx, rx) = mpsc::channel::<Result<ExecEvent, Status>>(32);
        let (chunk_tx, mut chunk_rx) = mpsc::channel::<SandboxOutputChunk>(32);
        let inner = self.inner.clone();
        let slot = self.slot();

        tokio::spawn(async move {
            // It runs on when the caller goes away.
            let _slot = slot;
            let _hold_idem_guard = idem_guard;
            let _op = op;
            let fwd_tx = tx.clone();
            let forwarder = tokio::spawn(async move {
                while let Some(c) = chunk_rx.recv().await {
                    let ev = ExecEvent {
                        event: Some(proto::exec_event::Event::Chunk(ExecOutputChunk {
                            stream: c.stream as i32,
                            seq: c.seq,
                            data: c.data,
                        })),
                    };
                    if fwd_tx.send(Ok(ev)).await.is_err() {
                        break;
                    }
                }
            });

            let sbx = inner.sandbox.clone();
            let exec_out =
                tokio::task::spawn_blocking(move || sbx.exec(wid, sbx_req, chunk_tx)).await;
            let _ = forwarder.await;

            match exec_out {
                Ok(Ok(mut res)) => {
                    if bounded {
                        limits::clamp_output(&mut res.stdout, max_output_bytes);
                        limits::clamp_output(&mut res.stderr, max_output_bytes);
                    }
                    let proto_res = sandbox_exec_to_proto(res);
                    if let Some(k) = idem {
                        let reply = Reply::Exec(proto_res.clone());
                        limits::remember(&inner, wid, &k, digest, reply, bounded);
                    }
                    let _ = tx
                        .send(Ok(ExecEvent {
                            event: Some(proto::exec_event::Event::Result(proto_res)),
                        }))
                        .await;
                }
                Ok(Err(e)) => {
                    let _ = tx.send(Err(e.into())).await;
                }
                Err(join_err) => {
                    let _ = tx
                        .send(Err(Status::internal(format!("exec task panicked: {join_err}"))))
                        .await;
                }
            }
        });

        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn read_file(
        &self,
        request: Request<ReadFileRequest>,
    ) -> Result<Response<ReadFileResponse>, Status> {
        self.read_world_file(request.into_inner()).await
    }

    async fn list_directory(
        &self,
        request: Request<ListDirectoryRequest>,
    ) -> Result<Response<ListDirectoryResponse>, Status> {
        self.list_world_directory(request.into_inner()).await
    }

    async fn write_file(
        &self,
        request: Request<Streaming<WriteFileRequest>>,
    ) -> Result<Response<WriteFileResponse>, Status> {
        self.write_world_file(request.into_inner()).await
    }

    async fn unpack_tar(
        &self,
        request: Request<Streaming<UnpackTarRequest>>,
    ) -> Result<Response<UnpackTarResponse>, Status> {
        self.unpack_into_world(request.into_inner()).await
    }

    async fn checkpoint(
        &self,
        request: Request<CheckpointRequest>,
    ) -> Result<Response<CheckpointResponse>, Status> {
        let mut req = request.into_inner();
        self.own(&mut req.owner)?;
        self.own_key(&mut req.idempotency_key)?;
        self.own_pin(&mut req.pin)?;
        let idem = parse_idem(req.idempotency_key.clone());
        let idem_guard = self.lock_idem(idem.as_ref()).await;
        // R-016 design §四 (C1/N1, D14): one Checkpoint of a world at a time, for every
        // durability. Taken after the idempotency lock and before the blocking thread, so a
        // queued Checkpoint waits here without holding a thread. Every check below runs again
        // under it (R-016 P2 C6.2); a world that is not live gets no lock and is refused there,
        // even if it is live by then (R-017 P2 C1).
        let checkpoint_lock = parse_world_id(&req.world_id).ok().and_then(|wid| {
            self.inner
                .live_worlds
                .lock()
                .unwrap()
                .get(&wid)
                .map(|w| w.checkpoint_lock.clone())
        });
        let checkpoint_guard = match checkpoint_lock {
            Some(lock) => Some(lock.lock_owned().await),
            None => None,
        };
        // The capture (seconds for a Firecracker snapshot) runs on a blocking thread that owns
        // the idempotency lock, so a client that goes away does not stop it half way (R-014 D6).
        let svc = self.clone();
        tokio::task::spawn_blocking(move || {
            let _idem = idem_guard;
            let held = checkpoint_guard.as_ref().map(OwnedMutexGuard::mutex);
            svc.checkpoint_blocking(req, held)
        })
        .await
        .map_err(|e| Status::internal(format!("Checkpoint task failed: {e}")))?
    }
}

impl AgentdService {
    /// `Checkpoint` once the caller holds the idempotency lock, and `held`, the Checkpoint lock
    /// of the world it names if that world was live.
    fn checkpoint_blocking(
        &self,
        req: CheckpointRequest,
        held: Option<&Arc<AsyncMutex<()>>>,
    ) -> Result<Response<CheckpointResponse>, Status> {
        let wid = parse_world_id(&req.world_id)?;
        let token = parse_fence(req.fencing_token)?;
        let durability = parse_durability(req.durability)?;
        let pin = parse_pin(req.pin);
        let idem = parse_idem(req.idempotency_key);
        let labels = parse_labels(req.labels);
        let timeline = if req.timeline_name.is_empty() {
            None
        } else {
            let expected_old =
                parse_opt_frame_id(&req.expected_old_timeline_head, "expected_old_timeline_head")?;
            Some(TimelineTarget {
                timeline: req.timeline_name.clone(),
                expected_old,
            })
        };

        let full_digest = checkpoint_request_digest(
            wid,
            &req.owner,
            token,
            durability,
            &labels,
            pin.as_ref(),
            timeline.as_ref(),
            req.perform_syncfs,
        );
        self.check_idem_digest(idem.as_ref(), &req.owner, "checkpoint", full_digest)?;
        // Taken before the `meta` lock: it waits for the world's handle lock (R-016 design §四).
        let vm_status = (durability == MetaDurability::Volatile)
            .then(|| self.inner.sandbox.vm_world_status(wid))
            .flatten();

        let room = self.inner.tree.room(Floor::Quarter);

        let (prepared, target_path, live_rootfs, cancel, newly_created, is_vm, _op, _mark) = {
            let mut meta = self.inner.meta.lock().unwrap();
            Self::check_not_lost(&meta, wid, false)?;
            let world_rec = meta
                .world(wid)
                .map_err(map_meta_error)?
                .ok_or_else(|| map_meta_error(aos_meta::MetaError::WorldNotFound(wid)))?;
            meta.check_world_mutation(wid, &req.owner, token)
                .map_err(map_meta_error)?;
            // A Firecracker world is captured as a VM snapshot that records the fingerprint a
            // restore must match (R-014 design §三.1). Nothing below leaves a Preparing frame or
            // an idempotency record when it fails (D7).
            let is_vm = world_rec.driver == "firecracker";
            // Check live_worlds BEFORE calling meta.prepare_frame so a missing live session
            // never leaks a Preparing frame or PreparingParent hold! The world counts as live
            // only under the Checkpoint lock this call holds (R-017 P2 C1).
            let (live_rootfs, live_vmem, cancel) = self
                .inner
                .live_worlds
                .lock()
                .unwrap()
                .get(&wid)
                .filter(|w| held.is_some_and(|l| Arc::ptr_eq(l, &w.checkpoint_lock)))
                .map(|w| (w.rootfs_path.clone(), w.vmem, w.cancel.clone()))
                .ok_or_else(|| {
                    simple_status(
                        Code::FailedPrecondition,
                        ErrorCode::WorldNotRunning,
                        format!("world {wid} has no active rootfs session"),
                        wid.to_string(),
                    )
                })?;
            if is_vm && durability == MetaDurability::Volatile {
                self.volatile_precheck(wid, live_vmem, vm_status)?;
            }
            if !self.is_replay(&meta, idem.as_ref())? {
                room?;
            }
            let before_ids = self.frames_before(
                &meta,
                &req.owner,
                idem.as_ref(),
                pin.as_ref(),
                timeline.as_ref(),
            )?;
            let prep = meta
                .prepare_frame(
                    &PrepareFrameRequest {
                        owner: req.owner.clone(),
                        durability,
                        parent: Some(world_rec.base_frame),
                        object_kinds: if is_vm {
                            vec![
                                ObjectKind::DiskImage,
                                ObjectKind::MemImage,
                                ObjectKind::VmState,
                            ]
                        } else {
                            vec![ObjectKind::TreeSubvol]
                        },
                        labels,
                        source_world: Some(WorldFence {
                            world_id: wid,
                            token,
                        }),
                    },
                    idem.as_ref(),
                )
                .map_err(map_meta_error)?;
            self.store_idem_digest(idem.as_ref(), "checkpoint", full_digest);
            let obj = prep.expected_objects[0];
            let path = meta.config().objects_dir().join(obj.name());
            let is_new = !before_ids.contains(&prep.frame_id);
            if is_new && let Err(e) = meta.begin_checkpoint(wid, &req.owner, token) {
                let _ = meta.delete_frame(prep.frame_id, &req.owner, None);
                self.clear_idem_digest(idem.as_ref());
                return Err(map_meta_error(e));
            }
            // Last in this block: it takes the `meta` lock when it goes.
            let mark = is_new.then(|| LeaseMark(self.inner.clone(), wid));
            (
                prep,
                path,
                live_rootfs,
                cancel,
                is_new,
                is_vm,
                WorldOp::begin(&self.inner, wid),
                mark,
            )
        };

        // Check idempotent replay of an already-existing checkpoint.
        if !newly_created {
            let meta = self.inner.meta.lock().unwrap();
            if let Some(rec) = meta.frame(prepared.frame_id).map_err(map_meta_error)? {
                if let FrameState::Committed { disk_clean, .. } = &rec.state {
                    if *disk_clean != req.perform_syncfs {
                        return Err(simple_status(
                            Code::AlreadyExists,
                            ErrorCode::IdempotencyConflict,
                            "checkpoint idempotency key replayed with different perform_syncfs",
                            prepared.frame_id.to_string(),
                        ));
                    }
                    let frame = self.frame_to_proto(&meta, &rec)?;
                    let tl = if let Some(t) = &timeline {
                        meta.timeline(&req.owner, &t.timeline)
                            .map_err(map_meta_error)?
                            .map(|r| TimelineInfo {
                                name: t.timeline.clone(),
                                owner: r.owner,
                                head_frame_id: r.head.to_string(),
                            })
                    } else {
                        None
                    };
                    return Ok(Response::new(CheckpointResponse {
                        frame: Some(frame),
                        timeline: tl,
                    }));
                }
                return Err(simple_status(
                    Code::Aborted,
                    ErrorCode::PreparedFrameAborted,
                    format!("checkpoint frame {} is already Preparing", prepared.frame_id),
                    prepared.frame_id.to_string(),
                ));
            }
        }

        if vm_status.as_ref().is_some_and(|s| s.poisoned) {
            let mut meta = self.inner.meta.lock().unwrap();
            let _ = meta.delete_frame(prepared.frame_id, &req.owner, None);
            self.clear_idem_digest(idem.as_ref());
            return Err(Self::volatile_poisoned(wid));
        }
        let captured = if is_vm {
            // Read only now, so a replay above never depends on this host's fingerprint.
            self.inner
                .sandbox
                .vm_fingerprint()
                .map_err(Status::from)
                .and_then(|f| {
                    let c = self.capture_vm(
                        wid,
                        prepared.frame_id,
                        req.perform_syncfs,
                        durability,
                        f.mem_mib,
                        vm_status,
                    )?;
                    Ok((c, Some(f)))
                })
        } else {
            self.capture_tree(
                wid,
                &live_rootfs,
                &target_path,
                &prepared,
                &req.owner,
                req.perform_syncfs,
                &cancel,
            )
            .map(|c| (c, None))
        };
        let ((disk_clean, bundle), vm_snapshot) = match captured {
            Ok(c) => c,
            Err(e) => {
                // Deleting the Preparing frame deletes whatever objects the capture created.
                let mut meta = self.inner.meta.lock().unwrap();
                let _ = meta.delete_frame(prepared.frame_id, &req.owner, None);
                self.clear_idem_digest(idem.as_ref());
                return Err(e);
            }
        };

        let mut meta = self.inner.meta.lock().unwrap();
        let committed = match meta.commit_frame(
            &CommitFrameRequest {
                frame_id: prepared.frame_id,
                owner: req.owner.clone(),
                disk_clean,
                fence: Some(token),
                pin,
                timeline,
                vm_snapshot,
            },
            bundle,
            None,
        ) {
            Ok(c) => c,
            Err(e) => {
                let _ = meta.delete_frame(prepared.frame_id, &req.owner, None);
                self.clear_idem_digest(idem.as_ref());
                return Err(map_meta_error(e));
            }
        };

        let rec = meta
            .frame(committed.frame_id)
            .map_err(map_meta_error)?
            .ok_or_else(|| Status::internal("checkpoint frame missing after T2"))?;
        let frame = self.frame_to_proto(&meta, &rec)?;
        let tl_info = committed.timeline.map(|t| TimelineInfo {
            name: t.timeline,
            owner: req.owner,
            head_frame_id: t.head.to_string(),
        });
        Ok(Response::new(CheckpointResponse {
            frame: Some(frame),
            timeline: tl_info,
        }))
    }

    /// Namespace capture: freeze, snapshot or copy, thaw; then what is left to do for the frame to
    /// be on disk. Returns `disk_clean` and the proof for T2.
    #[allow(clippy::too_many_arguments)]
    fn capture_tree(
        &self,
        wid: WorldId,
        live_rootfs: &Path,
        target_path: &Path,
        prepared: &PreparedFrame,
        owner: &str,
        perform_syncfs: bool,
        cancel: &AtomicBool,
    ) -> Result<(bool, CommitProofBundle), Status> {
        // Either `stop_copies` finds the world, or this finds what it stored before.
        if self.inner.stopping.load(Ordering::SeqCst) {
            cancel.store(true, Ordering::Relaxed);
        }
        let tree = &self.inner.tree;
        let captured = tree
            .capture(live_rootfs, target_path, owner, cancel)
            .and_then(|mut c| {
                let sandbox = &self.inner.sandbox;
                let disk_clean = sandbox.checkpoint_tree(wid, perform_syncfs, &mut *c)?;
                Ok((disk_clean, c.finish()?))
            });
        let (disk_clean, proof) = captured.map_err(|e| {
            if !cancel.load(Ordering::Relaxed) {
                e
            } else if self.inner.stopping.load(Ordering::SeqCst) {
                BackendError::Internal("agentd is stopping".into())
            } else {
                BackendError::WorldNotRunning(wid)
            }
        })?;
        let obj = prepared.expected_objects[0];
        Ok((
            disk_clean,
            CommitProofBundle::new().with_persisted(Persisted::new(obj, proof)),
        ))
    }

    /// R-016 design §三.1: a `Volatile` Checkpoint of Firecracker world `wid` needs `Volatile`
    /// on this agentd and a tmpfs staging file on the world (`vmem`). Runs before T1; a
    /// poisoned world is refused after the idempotency replay ([`Self::volatile_poisoned`]).
    fn volatile_precheck(
        &self,
        wid: WorldId,
        vmem: bool,
        status: Option<crate::backend::VmWorldStatus>,
    ) -> Result<(), Status> {
        let refuse = |why: String| -> Result<(), Status> {
            Err(BackendError::FailedPrecondition(format!(
                "Volatile Checkpoint of Firecracker world {wid}: {why}"
            ))
            .into())
        };
        if let Some(why) = self.volatile_unavailable() {
            return refuse(why);
        }
        if !vmem {
            return refuse(
                "the world was created while Volatile checkpoints were unavailable".into(),
            );
        }
        match status {
            None => refuse("the world is not running".into()),
            Some(_) => Ok(()),
        }
    }

    /// On top of R-016 design §三.1, a `Volatile` Checkpoint of a poisoned world is refused: its
    /// Firecracker may still be writing an earlier snapshot into the staging file, which step 4
    /// would truncate. Checked after the idempotency replay, so a frame committed before the
    /// world was poisoned is still returned for its key (R-017 P2 C2).
    fn volatile_poisoned(wid: WorldId) -> Status {
        BackendError::FailedPrecondition(format!(
            "Volatile Checkpoint of Firecracker world {wid}: the world is unusable after an \
             earlier failure; destroy it"
        ))
        .into()
    }

    /// Why this agentd takes no `Volatile` checkpoints of Firecracker worlds, if it takes none.
    fn volatile_unavailable(&self) -> Option<String> {
        #[cfg(target_os = "linux")]
        {
            self.inner.volatile.as_ref().err().cloned()
        }
        #[cfg(not(target_os = "linux"))]
        {
            Some("Volatile checkpoints of Firecracker worlds need Linux".to_owned())
        }
    }

    /// Firecracker capture into the frame's objects (R-014 design §四, steps 2 to 4): all three
    /// in the pool, created and sealed by its block store, or for a `Volatile` frame the memory
    /// in the tmpfs (R-016 design §四).
    #[cfg(target_os = "linux")]
    fn capture_vm(
        &self,
        wid: WorldId,
        frame: FrameId,
        perform_syncfs: bool,
        durability: MetaDurability,
        mem_mib: u64,
        status: Option<crate::backend::VmWorldStatus>,
    ) -> Result<(bool, CommitProofBundle), Status> {
        let store = self.inner.tree.block_store().ok_or_else(|| {
            BackendError::DriverUnavailable("this tree backend keeps no block images".to_owned())
        })?;
        let volatile = match durability {
            MetaDurability::Volatile => Some(VolatileCapture {
                mem_bytes: mem_mib.saturating_mul(1 << 20),
                host_uid: status.ok_or(BackendError::WorldNotRunning(wid))?.host_uid,
            }),
            _ => None,
        };
        let objects_dir = self.inner.meta.lock().unwrap().config().objects_dir();
        let kinds = [
            ObjectKind::DiskImage,
            ObjectKind::MemImage,
            ObjectKind::VmState,
        ];
        let pool_kinds: &[ObjectKind] = match volatile {
            Some(_) => &[ObjectKind::DiskImage, ObjectKind::VmState],
            None => &kinds,
        };
        for &kind in pool_kinds {
            let obj = ManagedObject::new(frame, kind);
            if store.frame_object_path(frame, kind) != objects_dir.join(obj.name()) {
                return Err(BackendError::Internal(format!(
                    "the block store does not keep {} in the meta objects directory",
                    obj.name()
                ))
                .into());
            }
        }
        if let Some(v) = volatile {
            return self.capture_vm_volatile(wid, frame, perform_syncfs, &store, v);
        }
        let targets = store
            .create_snapshot_targets(frame)
            .map_err(crate::backend::map_store_error)?;
        let cp = self
            .inner
            .sandbox
            .checkpoint_vm(wid, &store, &targets, perform_syncfs, None)?;
        let sizes = aos_store::SnapshotSizes {
            disk: cp.disk_bytes,
            mem: cp.mem_bytes,
        };
        let sealed = store
            .seal_snapshot(targets, sizes)
            .map_err(crate::backend::map_store_error)?;
        let mut bundle = CommitProofBundle::new();
        let mem = sealed
            .mem
            .ok_or_else(|| Status::internal("a Durable snapshot has no memory object"))?;
        for (kind, handle) in kinds.into_iter().zip([sealed.disk, mem, sealed.vmstate]) {
            let proof = handle.into_parts().1;
            bundle = bundle.with_persisted(Persisted::new(ManagedObject::new(frame, kind), proof));
        }
        Ok((cp.disk_clean, bundle))
    }

    /// R-016 design §四 steps 3–8 for a `Volatile` frame, after T1. Every object made here
    /// goes with the Preparing frame when the caller deletes it on an error. After a driver
    /// error the tmpfs staging file is left as the driver left it.
    #[cfg(target_os = "linux")]
    fn capture_vm_volatile(
        &self,
        wid: WorldId,
        frame: FrameId,
        perform_syncfs: bool,
        store: &aos_store::BlockStore,
        v: VolatileCapture,
    ) -> Result<(bool, CommitProofBundle), Status> {
        use crate::backend::map_store_error;
        let vol = self
            .inner
            .volatile
            .as_ref()
            .map_err(|why| BackendError::FailedPrecondition(why.clone()))?;
        let internal =
            |what: &str, e: std::io::Error| BackendError::Internal(format!("{what}: {e}"));
        // Step 3.
        let targets = store
            .create_volatile_snapshot_targets(frame)
            .map_err(map_store_error)?;
        let object = vol.store.create_object(frame).map_err(map_store_error)?;
        // Step 4. The staging file stays open until the copy. Truncated first, so every page
        // reserved below is charged to `<cgroup_root>/volatile` and none to the world.
        let vmem = vol
            .store
            .open_world_staging(&format!("w-{wid}"), v.host_uid)
            .map_err(map_store_error)?;
        vmem.set_len(0)
            .map_err(|e| internal("truncating the tmpfs staging file", e))?;
        if let Err(e) =
            aos_sandbox::linux_sys::volatile_reserve(&*vol.cgroup, [&object, &vmem], v.mem_bytes)
        {
            let _ = vmem.set_len(0);
            return Err(if e.kind() == std::io::ErrorKind::StorageFull {
                BackendError::ResourceExhausted(format!(
                    "the tmpfs {} has no room for this checkpoint ({} bytes of memory, twice \
                     while it runs)",
                    vol.store.path().display(),
                    v.mem_bytes
                ))
            } else {
                internal("reserving tmpfs memory", e)
            }
            .into());
        }
        // Step 5: the driver truncates the staging file itself when it fails.
        let cp =
            self.inner
                .sandbox
                .checkpoint_vm(wid, store, &targets, perform_syncfs, Some(&vmem))?;
        // Step 6: exactly the memory, from a staging file nobody shortened or lengthened.
        let copied = (|| {
            if cp.mem_bytes != v.mem_bytes {
                return Err(BackendError::Internal(format!(
                    "the driver took {} bytes of memory, the fingerprint says {}",
                    cp.mem_bytes, v.mem_bytes
                )));
            }
            let len = vmem
                .metadata()
                .map_err(|e| internal("fstat of the tmpfs staging file", e))?
                .len();
            if len != v.mem_bytes {
                return Err(BackendError::Internal(format!(
                    "the tmpfs staging file has {len} bytes, expected {}",
                    v.mem_bytes
                )));
            }
            aos_sandbox::linux_sys::volatile_copy(&*vol.cgroup, &vmem, &object, v.mem_bytes)
                .map_err(|e| internal("copying the memory into the tmpfs object", e))
        })();
        let _ = vmem.set_len(0);
        drop(vmem);
        copied?;
        vol.store
            .seal_object(frame, &object, v.mem_bytes)
            .map_err(map_store_error)?;
        drop(object);
        // Step 7.
        let sizes = aos_store::SnapshotSizes {
            disk: cp.disk_bytes,
            mem: cp.mem_bytes,
        };
        let sealed = store
            .seal_snapshot(targets, sizes)
            .map_err(map_store_error)?;
        // Step 8's proofs: the memory is bound to this boot.
        let boot = self.inner.meta.lock().unwrap().current_boot();
        let mut bundle =
            CommitProofBundle::new().with_ephemeral(aos_types::Ephemeral::new_for_boot(
                ManagedObject::new(frame, ObjectKind::MemImage),
                boot,
            ));
        for (kind, handle) in [
            (ObjectKind::DiskImage, sealed.disk),
            (ObjectKind::VmState, sealed.vmstate),
        ] {
            let proof = handle.into_parts().1;
            bundle = bundle.with_persisted(Persisted::new(ManagedObject::new(frame, kind), proof));
        }
        Ok((cp.disk_clean, bundle))
    }

    #[cfg(not(target_os = "linux"))]
    fn capture_vm(
        &self,
        _wid: WorldId,
        _frame: FrameId,
        _perform_syncfs: bool,
        _durability: MetaDurability,
        _mem_mib: u64,
        _status: Option<crate::backend::VmWorldStatus>,
    ) -> Result<(bool, CommitProofBundle), Status> {
        Err(BackendError::DriverUnavailable("VM snapshots need Linux".to_owned()).into())
    }

    /// Open a snapshot frame's `MemImage` and `VmState` for a restore: through the pool root
    /// (R-015-N1), a `Volatile` frame's memory through the tmpfs root (R-016 design §五.2). The
    /// driver checks them on the open files.
    #[cfg(target_os = "linux")]
    fn open_snapshot_files(
        &self,
        objects: crate::snapshot::SnapshotObjects,
    ) -> Result<SnapshotFiles, Status> {
        let store = self.inner.tree.block_store().ok_or_else(|| {
            BackendError::DriverUnavailable("this tree backend keeps no block images".to_owned())
        })?;
        let open = |o: ManagedObject| {
            store
                .open_frame_object(o.frame, o.kind)
                .map(std::sync::Arc::new)
                .map_err(|e| Status::from(crate::backend::map_store_error(e)))
        };
        let mem = if objects.volatile {
            // `restore_objects` refused this frame if Volatile is unavailable.
            let vol = self
                .inner
                .volatile
                .as_ref()
                .map_err(|why| BackendError::FailedPrecondition(why.clone()))?;
            vol.store
                .open_frame_object(objects.mem.frame)
                .map(std::sync::Arc::new)
                .map_err(|e| Status::from(crate::backend::map_store_error(e)))?
        } else {
            open(objects.mem)?
        };
        Ok(SnapshotFiles {
            mem,
            vmstate: open(objects.vmstate)?,
        })
    }

    #[cfg(not(target_os = "linux"))]
    fn open_snapshot_files(
        &self,
        _objects: crate::snapshot::SnapshotObjects,
    ) -> Result<SnapshotFiles, Status> {
        Err(BackendError::DriverUnavailable("VM snapshots need Linux".to_owned()).into())
    }
}

fn sandbox_exec_to_proto(r: SandboxExecResult) -> ExecResult {
    ExecResult {
        exec_id: r.exec_id,
        has_exit_code: r.exit_code.is_some(),
        exit_code: r.exit_code.unwrap_or(0),
        has_signal: r.signal.is_some(),
        signal: r.signal.unwrap_or(0),
        timed_out: r.timed_out,
        cgroup_killed: r.cgroup_killed,
        duration_ms: r.duration_ms,
        stdout: Some(r.stdout),
        stderr: Some(r.stderr),
        replayed_from_cache: false,
    }
}
